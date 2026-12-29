package archive

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netsa/internal/model"
	"netsa/internal/safe"
)

// ClickHouseOptions 配置零重型依赖的 ClickHouse HTTP JSONEachRow 归档写入器，
// 支持亿级/日企业海量告警与 AI 推理会话的列式冷热分层存储，同时保持 NETSA 单二进制轻量交付基因。
type ClickHouseOptions struct {
	URL           string // 如 http://10.0.0.50:8123
	Database      string // 默认 netsa
	Username      string
	Password      string
	RetentionDays int // 默认 180 天（TTL 自动过期）
	BatchSize     int // 默认 2000
	FlushInterval time.Duration
	QueueSize     int
}

// ClickHouseStatus 返回 ClickHouse 分层归档实时健康状态。
type ClickHouseStatus struct {
	Enabled   bool      `json:"enabled"`
	Database  string    `json:"database,omitempty"`
	Ready     bool      `json:"ready"`
	Written   int64     `json:"written"`
	AIWritten int64     `json:"ai_written"`
	Dropped   int64     `json:"dropped"`
	Failed    int64     `json:"failed"`
	LastWrite time.Time `json:"last_write,omitzero"`
	LastError string    `json:"last_error,omitempty"`
}

// ClickHouseArchive 是基于原生 HTTP JSONEachRow 接口的异步批量归档器。
type ClickHouseArchive struct {
	opt    ClickHouseOptions
	client *http.Client
	q      chan *model.Alert
	aiq    chan AISessionRecord

	ready     atomic.Bool
	written   atomic.Int64
	aiWritten atomic.Int64
	dropped   atomic.Int64
	failed    atomic.Int64

	mu        sync.Mutex
	lastErr   string
	lastWrite time.Time
	cancel    context.CancelFunc
	done      chan struct{}
}

var chIdentRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// OpenClickHouse 校验地址（含 SSRF 检查）并启动异步批量写入协程。
func OpenClickHouse(ctx context.Context, opt ClickHouseOptions) (*ClickHouseArchive, error) {
	opt.URL = strings.TrimRight(strings.TrimSpace(opt.URL), "/")
	if opt.URL == "" {
		return nil, nil
	}
	u, err := url.Parse(opt.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, fmt.Errorf("archive.clickhouse_url 无效: 必须为 http(s):// 地址")
	}
	if err := safe.CheckHost(u.Hostname()); err != nil {
		return nil, fmt.Errorf("archive.clickhouse_url 被安全策略拒绝: %w", err)
	}
	if opt.Database == "" {
		opt.Database = "netsa"
	}
	if !chIdentRe.MatchString(opt.Database) {
		return nil, fmt.Errorf("archive.clickhouse_db 名称无效: %q", opt.Database)
	}
	if opt.RetentionDays <= 0 {
		opt.RetentionDays = 180
	}
	if opt.BatchSize <= 0 {
		opt.BatchSize = 2000
	}
	if opt.FlushInterval <= 0 {
		opt.FlushInterval = 3 * time.Second
	}
	if opt.QueueSize <= 0 {
		opt.QueueSize = 100000
	}
	cctx, cancel := context.WithCancel(ctx)
	c := &ClickHouseArchive{
		opt:    opt,
		client: safe.HTTPClient(15 * time.Second),
		q:      make(chan *model.Alert, opt.QueueSize),
		aiq:    make(chan AISessionRecord, min(opt.QueueSize, 50000)),
		cancel: cancel,
		done:   make(chan struct{}),
	}
	go c.loop(cctx)
	return c, nil
}

// Add 将告警放入 ClickHouse 异步队列（永不阻塞检测流水线）。
func (c *ClickHouseArchive) Add(a *model.Alert) {
	if c == nil || a == nil {
		return
	}
	select {
	case c.q <- a:
	default:
		c.dropped.Add(1)
	}
}

// AddAISession 将 AI 审计会话放入 ClickHouse 异步队列。
func (c *ClickHouseArchive) AddAISession(rec AISessionRecord) {
	if c == nil {
		return
	}
	select {
	case c.aiq <- rec:
	default:
		c.dropped.Add(1)
	}
}

// Close 优雅停止写入并刷盘缓冲批次。
func (c *ClickHouseArchive) Close() {
	if c == nil {
		return
	}
	c.cancel()
	<-c.done
}

// Status 返回当前 ClickHouse 归档状态。
func (c *ClickHouseArchive) Status() ClickHouseStatus {
	if c == nil {
		return ClickHouseStatus{Enabled: false}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return ClickHouseStatus{
		Enabled:   true,
		Database:  c.opt.Database,
		Ready:     c.ready.Load(),
		Written:   c.written.Load(),
		AIWritten: c.aiWritten.Load(),
		Dropped:   c.dropped.Load(),
		Failed:    c.failed.Load(),
		LastWrite: c.lastWrite,
		LastError: c.lastErr,
	}
}

func (c *ClickHouseArchive) ensureSchema(ctx context.Context) error {
	db := c.opt.Database
	ddls := []string{
		fmt.Sprintf(`CREATE DATABASE IF NOT EXISTS %s`, db),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s.netsa_alerts (
			ts DateTime64(3),
			alert_id UInt64,
			src_ip String,
			location String,
			rule_id LowCardinality(String),
			name String,
			category LowCardinality(String),
			severity LowCardinality(String),
			phase LowCardinality(String),
			result LowCardinality(String),
			proven UInt8,
			target String,
			method LowCardinality(String),
			status Int32,
			evidence String,
			source LowCardinality(String),
			asset String,
			vuln String
		) ENGINE = MergeTree()
		PARTITION BY toYYYYMM(ts)
		ORDER BY (ts, severity, src_ip)
		TTL toDateTime(ts) + INTERVAL %d DAY`, db, c.opt.RetentionDays),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s.netsa_ai_sessions (
			ts DateTime64(3),
			src_ip String,
			user_name String,
			provider LowCardinality(String),
			model LowCardinality(String),
			endpoint String,
			action LowCardinality(String),
			risk_level LowCardinality(String),
			risk_flags Array(String),
			prompt_tokens Int64,
			completion_tokens Int64,
			total_tokens Int64,
			latency_ms Int64,
			prompt_preview String
		) ENGINE = MergeTree()
		PARTITION BY toYYYYMM(ts)
		ORDER BY (ts, provider, src_ip)
		TTL toDateTime(ts) + INTERVAL %d DAY`, db, c.opt.RetentionDays),
	}
	for _, q := range ddls {
		if err := c.execHTTP(ctx, q, nil); err != nil {
			return err
		}
	}
	c.ready.Store(true)
	return nil
}

func (c *ClickHouseArchive) loop(ctx context.Context) {
	defer close(c.done)
	tick := time.NewTicker(c.opt.FlushInterval)
	defer tick.Stop()

	var alertBuf []*model.Alert
	var aiBuf []AISessionRecord

	flush := func(fctx context.Context) {
		if len(alertBuf) == 0 && len(aiBuf) == 0 {
			return
		}
		if !c.ready.Load() {
			if err := c.ensureSchema(fctx); err != nil {
				c.noteErr(err)
				return
			}
		}
		if len(alertBuf) > 0 {
			if err := c.flushAlerts(fctx, alertBuf); err != nil {
				c.noteErr(err)
			} else {
				c.written.Add(int64(len(alertBuf)))
				c.noteOK()
				alertBuf = alertBuf[:0]
			}
		}
		if len(aiBuf) > 0 {
			if err := c.flushAI(fctx, aiBuf); err != nil {
				c.noteErr(err)
			} else {
				c.aiWritten.Add(int64(len(aiBuf)))
				c.noteOK()
				aiBuf = aiBuf[:0]
			}
		}
	}

	maxBuf := c.opt.BatchSize * 4
	if maxBuf < 4000 {
		maxBuf = 4000
	}
	for {
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			flush(fctx)
			cancel()
			return
		case a := <-c.q:
			if len(alertBuf) >= maxBuf {
				// ClickHouse 持续不可用时丢弃最老批次，确保内存绝对有界
				drop := len(alertBuf) / 2
				alertBuf = append(alertBuf[:0], alertBuf[drop:]...)
				c.dropped.Add(int64(drop))
			}
			alertBuf = append(alertBuf, a)
			if len(alertBuf) >= c.opt.BatchSize {
				flush(ctx)
			}
		case s := <-c.aiq:
			if len(aiBuf) >= maxBuf {
				drop := len(aiBuf) / 2
				aiBuf = append(aiBuf[:0], aiBuf[drop:]...)
				c.dropped.Add(int64(drop))
			}
			aiBuf = append(aiBuf, s)
			if len(aiBuf) >= c.opt.BatchSize {
				flush(ctx)
			}
		case <-tick.C:
			flush(ctx)
		}
	}
}

func (c *ClickHouseArchive) flushAlerts(ctx context.Context, list []*model.Alert) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, a := range list {
		proven := uint8(0)
		if a.Proven {
			proven = 1
		}
		_ = enc.Encode(map[string]any{
			"ts":       a.Time.UTC().Format("2006-01-02 15:04:05.000"),
			"alert_id": a.ID,
			"src_ip":   a.SrcIP,
			"location": a.Location,
			"rule_id":  a.RuleID,
			"name":     a.Name,
			"category": a.Category,
			"severity": a.Severity.String(),
			"phase":    a.Phase,
			"result":   a.Result,
			"proven":   proven,
			"target":   a.Target,
			"method":   a.Method,
			"status":   a.Status,
			"evidence": a.Evidence,
			"source":   a.Source,
			"asset":    a.Asset,
			"vuln":     a.Vuln,
		})
	}
	return c.execHTTP(ctx, fmt.Sprintf("INSERT INTO %s.netsa_alerts FORMAT JSONEachRow", c.opt.Database), buf.Bytes())
}

func (c *ClickHouseArchive) flushAI(ctx context.Context, list []AISessionRecord) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, s := range list {
		flags := s.RiskFlags
		if flags == nil {
			flags = []string{}
		}
		_ = enc.Encode(map[string]any{
			"ts":                s.Time.UTC().Format("2006-01-02 15:04:05.000"),
			"src_ip":            s.SrcIP,
			"user_name":         s.User,
			"provider":          s.Provider,
			"model":             s.Model,
			"endpoint":          s.Endpoint,
			"action":            s.Action,
			"risk_level":        s.RiskLevel,
			"risk_flags":        flags,
			"prompt_tokens":     s.PromptTokens,
			"completion_tokens": s.CompletionTokens,
			"total_tokens":      s.TotalTokens,
			"latency_ms":        s.LatencyMS,
			"prompt_preview":    s.PromptPreview,
		})
	}
	return c.execHTTP(ctx, fmt.Sprintf("INSERT INTO %s.netsa_ai_sessions FORMAT JSONEachRow", c.opt.Database), buf.Bytes())
}

func (c *ClickHouseArchive) execHTTP(ctx context.Context, query string, body []byte) error {
	u := c.opt.URL + "/?query=" + url.QueryEscape(query)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if c.opt.Username != "" {
		req.Header.Set("X-ClickHouse-User", c.opt.Username)
		if c.opt.Password != "" {
			req.Header.Set("X-ClickHouse-Key", c.opt.Password)
		}
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("ClickHouse HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
}

func (c *ClickHouseArchive) noteErr(err error) {
	c.failed.Add(1)
	c.mu.Lock()
	c.lastErr = err.Error()
	c.mu.Unlock()
}

func (c *ClickHouseArchive) noteOK() {
	c.mu.Lock()
	c.lastErr = ""
	c.lastWrite = time.Now()
	c.mu.Unlock()
}
