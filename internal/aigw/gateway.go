package aigw

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netsa/internal/config"
	"netsa/internal/detect"
	"netsa/internal/model"
	"netsa/internal/safe"
)

const (
	ModeObserve = "observe" // 审计放行（记录全部风险，不改写不阻断）
	ModeRedact  = "redact"  // 动态脱敏（敏感凭证/PII 自动占位替换，响应侧实时还原；提示词注入与高危 MCP 可阻断）
	ModeBlock   = "block"   // 严格阻断（命中注入、密钥/PII 外泄、高危 MCP 直接返回 403）

	maxRequestBodyBytes  = 4 << 20  // 4 MB 请求体上限
	maxResponseBodyBytes = 16 << 20 // 16 MB 非流式响应体上限
	maxRecentEvents      = 200
)

// Settings 是可在配置文件或控制台页面热更新的内联 AI 防火墙策略。
type Settings struct {
	Enabled           bool                       `json:"enabled"`
	Listen            string                     `json:"listen"`
	Mode              string                     `json:"mode"` // observe | redact | block
	DefaultUpstream   string                     `json:"default_upstream"`
	DefaultProvider   string                     `json:"default_provider"`
	Upstreams         []config.AIGatewayUpstream `json:"upstreams"`
	AllowedModels     []string                   `json:"allowed_models"`
	BlockedModels     []string                   `json:"blocked_models"`
	BlockPromptInject bool                       `json:"block_prompt_inject"`
	BlockSecretLeak   bool                       `json:"block_secret_leak"`
	RedactPII         bool                       `json:"redact_pii"`
	BlockMCPDangerous bool                       `json:"block_mcp_dangerous"`
	MCPBlockedTools   []string                   `json:"mcp_blocked_tools"`
	InspectOutput     bool                       `json:"inspect_output"`
	SemanticEnabled   bool                       `json:"semantic_enabled"`
	SemanticGuardURL  string                     `json:"semantic_guard_url,omitempty"`
	MaxRPM            int                        `json:"max_rpm"`
	MaxTokensPerHour  int64                      `json:"max_tokens_per_hour"`
	MaxSessionTurns   int                        `json:"max_session_turns"`
	FromUI            bool                       `json:"from_ui,omitempty"`
	UpdatedAt         time.Time                  `json:"updated_at,omitzero"`
	UpdatedBy         string                     `json:"updated_by,omitempty"`
}

// DecisionEvent 记录一条内联 AI 防火墙实时处置明细，供控制台展示与审计。
type DecisionEvent struct {
	ID               uint64    `json:"id"`
	Time             time.Time `json:"time"`
	ClientIP         string    `json:"client_ip"`
	User             string    `json:"user,omitempty"`
	Provider         string    `json:"provider"`
	Model            string    `json:"model,omitempty"`
	Endpoint         string    `json:"endpoint"`
	Action           string    `json:"action"` // allow | redact | block | rate_limit | error
	Status           int       `json:"status"`
	RedactedCount    int       `json:"redacted_count,omitempty"`
	PromptTokens     int64     `json:"prompt_tokens,omitempty"`
	CompletionTokens int64     `json:"completion_tokens,omitempty"`
	TotalTokens      int64     `json:"total_tokens,omitempty"`
	LatencyMS        int64     `json:"latency_ms"`
	RiskLevel        string    `json:"risk_level,omitempty"`
	RiskFlags        []string  `json:"risk_flags,omitempty"`
	Reason           string    `json:"reason,omitempty"`
	MCPMethod        string    `json:"mcp_method,omitempty"`
	MCPTool          string    `json:"mcp_tool,omitempty"`
}

// Telemetry 汇总内联 AI 防火墙实时运行指标。
type Telemetry struct {
	Running         bool   `json:"running"`
	Listen          string `json:"listen"`
	Mode            string `json:"mode"`
	Requests        int64  `json:"requests"`
	Allowed         int64  `json:"allowed"`
	Redacted        int64  `json:"redacted"`
	Blocked         int64  `json:"blocked"`
	RateLimited     int64  `json:"rate_limited"`
	MCPRequests     int64  `json:"mcp_requests"`
	MCPBlocked      int64  `json:"mcp_blocked"`
	OutputFlagged   int64  `json:"output_flagged"`
	TokensProcessed int64  `json:"tokens_processed"`
	LastError       string `json:"last_error,omitempty"`
}

// Gateway 是内联 AI 安全防火墙与 MCP 运行时护栏引擎。
type Gateway struct {
	mu       sync.RWMutex
	cfg      Settings
	stateDir string
	onEvent  func(*model.Event)
	client   *http.Client
	tracker  *SessionTracker

	srvMu   sync.Mutex
	srv     *http.Server
	running atomic.Bool
	lastErr atomic.Pointer[string]

	reqTotal    atomic.Int64
	reqAllow    atomic.Int64
	reqRedact   atomic.Int64
	reqBlock    atomic.Int64
	reqLimit    atomic.Int64
	mcpTotal    atomic.Int64
	mcpBlock    atomic.Int64
	outFlagged  atomic.Int64
	tokensTotal atomic.Int64
	seqID       atomic.Uint64

	recMu  sync.RWMutex
	recent []DecisionEvent
}

// SettingsFromConfig 从配置文件构造默认设置。
func SettingsFromConfig(c config.AIGatewayConfig) Settings {
	boolOr := func(p *bool, def bool) bool {
		if p == nil {
			return def
		}
		return *p
	}
	s := Settings{
		Enabled:           c.Enabled,
		Listen:            strings.TrimSpace(c.Listen),
		Mode:              strings.ToLower(strings.TrimSpace(c.Mode)),
		DefaultUpstream:   strings.TrimRight(strings.TrimSpace(c.DefaultUpstream), "/"),
		DefaultProvider:   strings.TrimSpace(c.DefaultProvider),
		Upstreams:         append([]config.AIGatewayUpstream(nil), c.Upstreams...),
		AllowedModels:     append([]string(nil), c.AllowedModels...),
		BlockedModels:     append([]string(nil), c.BlockedModels...),
		BlockPromptInject: boolOr(c.BlockPromptInject, true),
		BlockSecretLeak:   boolOr(c.BlockSecretLeak, true),
		RedactPII:         boolOr(c.RedactPII, true),
		BlockMCPDangerous: boolOr(c.BlockMCPDangerous, true),
		MCPBlockedTools:   append([]string(nil), c.MCPBlockedTools...),
		InspectOutput:     boolOr(c.InspectOutput, true),
		SemanticEnabled:   boolOr(c.SemanticEnabled, true),
		SemanticGuardURL:  strings.TrimRight(strings.TrimSpace(c.SemanticGuardURL), "/"),
		MaxRPM:            c.MaxRPM,
		MaxTokensPerHour:  c.MaxTokensPerHour,
		MaxSessionTurns:   c.MaxSessionTurns,
	}
	if s.Listen == "" {
		s.Listen = "127.0.0.1:18090"
	}
	if s.Mode == "" {
		s.Mode = ModeRedact
	}
	if s.MaxRPM <= 0 {
		s.MaxRPM = 120
	}
	if s.MaxSessionTurns <= 0 {
		s.MaxSessionTurns = 8
	}
	return s
}

// Validate 校验网关策略并对全部上游地址执行云元数据 SSRF 检查。
func Validate(s *Settings, fromUI bool) error {
	s.Listen = strings.TrimSpace(s.Listen)
	if s.Listen == "" {
		s.Listen = "127.0.0.1:18090"
	}
	if _, _, err := net.SplitHostPort(s.Listen); err != nil {
		return fmt.Errorf("监听地址 %q 格式无效，应为 host:port 或 :port", s.Listen)
	}
	s.Mode = strings.ToLower(strings.TrimSpace(s.Mode))
	switch s.Mode {
	case "", ModeRedact:
		s.Mode = ModeRedact
	case ModeObserve, ModeBlock:
	default:
		return fmt.Errorf("无效的防护模式 %q（可选 observe / redact / block）", s.Mode)
	}
	s.DefaultUpstream = strings.TrimRight(strings.TrimSpace(s.DefaultUpstream), "/")
	if s.DefaultUpstream != "" {
		if err := checkUpstreamURL(s.DefaultUpstream); err != nil {
			return fmt.Errorf("默认上游地址无效：%w", err)
		}
	}
	s.SemanticGuardURL = strings.TrimRight(strings.TrimSpace(s.SemanticGuardURL), "/")
	if s.SemanticGuardURL != "" {
		if err := checkUpstreamURL(s.SemanticGuardURL); err != nil {
			return fmt.Errorf("L2 语义安全小模型 Sidecar 地址无效：%w", err)
		}
	}
	if len(s.Upstreams) > 64 {
		return errors.New("上游路由最多配置 64 条")
	}
	for i := range s.Upstreams {
		u := &s.Upstreams[i]
		u.Name = strings.TrimSpace(u.Name)
		u.Prefix = strings.TrimSpace(u.Prefix)
		u.Target = strings.TrimRight(strings.TrimSpace(u.Target), "/")
		u.Provider = strings.TrimSpace(u.Provider)
		if fromUI && strings.TrimSpace(u.APIKeyEnv) != "" {
			return errors.New("出于安全策略，api_key_env 只能在服务端配置文件中声明，禁止通过 HTTP 接口传入")
		}
		if u.Target == "" {
			return fmt.Errorf("第 %d 条上游路由缺少目标地址", i+1)
		}
		if err := checkUpstreamURL(u.Target); err != nil {
			return fmt.Errorf("上游路由 %q 目标无效：%w", u.Name, err)
		}
		if u.Prefix != "" && !strings.HasPrefix(u.Prefix, "/") {
			u.Prefix = "/" + u.Prefix
		}
		if u.Name == "" {
			u.Name = u.Provider
			if u.Name == "" {
				u.Name = fmt.Sprintf("upstream-%d", i+1)
			}
		}
	}
	if s.MaxRPM < 0 || s.MaxRPM > 100000 {
		return errors.New("每分钟请求上限（max_rpm）应在 0~100000 之间")
	}
	if s.MaxTokensPerHour < 0 {
		return errors.New("每小时 Token 配额不能为负数")
	}
	if s.MaxSessionTurns <= 0 {
		s.MaxSessionTurns = 8
	}
	if s.MaxSessionTurns > 32 {
		s.MaxSessionTurns = 32
	}
	return nil
}

func checkUpstreamURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return errors.New("应为有效的 http:// 或 https:// 地址")
	}
	return safe.CheckHost(u.Hostname())
}

// New 创建内联 AI 安全防火墙；stateDir 非空时自动加载页面持久化的 ai-gateway.json。
func New(cfg config.AIGatewayConfig, stateDir string, onEvent func(*model.Event)) *Gateway {
	s := SettingsFromConfig(cfg)
	tr := safe.Transport()
	tr.ResponseHeaderTimeout = 120 * time.Second
	g := &Gateway{
		cfg:      s,
		stateDir: stateDir,
		onEvent:  onEvent,
		client:   &http.Client{Transport: tr},
		tracker:  NewSessionTracker(s.MaxSessionTurns),
	}
	if stateDir != "" {
		_ = g.loadState()
	}
	return g
}

func (g *Gateway) statePath() string {
	if g.stateDir == "" {
		return ""
	}
	return filepath.Join(g.stateDir, "ai-gateway.json")
}

func (g *Gateway) loadState() error {
	p := g.statePath()
	if p == "" {
		return nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	var saved Settings
	if err := json.Unmarshal(b, &saved); err != nil {
		return err
	}
	if err := Validate(&saved, false); err != nil {
		return err
	}
	// 保留配置文件中通过环境变量声明的 APIKeyEnv（页面持久化不写环境变量名）
	g.mu.Lock()
	cfgEnv := map[string]string{}
	for _, u := range g.cfg.Upstreams {
		if u.APIKeyEnv != "" {
			cfgEnv[u.Name+"|"+u.Target] = u.APIKeyEnv
		}
	}
	for i := range saved.Upstreams {
		if env := cfgEnv[saved.Upstreams[i].Name+"|"+saved.Upstreams[i].Target]; env != "" {
			saved.Upstreams[i].APIKeyEnv = env
		}
	}
	saved.FromUI = true
	g.cfg = saved
	g.tracker = NewSessionTracker(saved.MaxSessionTurns)
	g.mu.Unlock()
	return nil
}

// Settings 返回当前生效配置副本。
func (g *Gateway) Settings() Settings {
	g.mu.RLock()
	defer g.mu.RUnlock()
	s := g.cfg
	s.Upstreams = append([]config.AIGatewayUpstream(nil), s.Upstreams...)
	s.AllowedModels = append([]string(nil), s.AllowedModels...)
	s.BlockedModels = append([]string(nil), s.BlockedModels...)
	s.MCPBlockedTools = append([]string(nil), s.MCPBlockedTools...)
	return s
}

// Apply 校验、持久化并热更新配置；若监听地址或启用状态变化则自动重启/启停内置代理监听。
func (g *Gateway) Apply(next Settings, actor string) (Settings, error) {
	if err := Validate(&next, true); err != nil {
		return Settings{}, err
	}
	next.FromUI = true
	next.UpdatedAt = time.Now()
	next.UpdatedBy = actor

	g.mu.Lock()
	prev := g.cfg
	// 保留配置文件中原有的 APIKeyEnv 映射
	cfgEnv := map[string]string{}
	for _, u := range prev.Upstreams {
		if u.APIKeyEnv != "" {
			cfgEnv[u.Name+"|"+u.Target] = u.APIKeyEnv
		}
	}
	for i := range next.Upstreams {
		if env := cfgEnv[next.Upstreams[i].Name+"|"+next.Upstreams[i].Target]; env != "" {
			next.Upstreams[i].APIKeyEnv = env
		}
	}
	g.cfg = next
	if next.MaxSessionTurns != prev.MaxSessionTurns {
		g.tracker = NewSessionTracker(next.MaxSessionTurns)
	}
	g.mu.Unlock()

	if p := g.statePath(); p != "" {
		_ = os.MkdirAll(filepath.Dir(p), 0o750)
		b, _ := json.MarshalIndent(next, "", "  ")
		tmp := p + ".tmp"
		if err := os.WriteFile(tmp, b, 0o600); err != nil {
			return next, err
		}
		if err := os.Rename(tmp, p); err != nil {
			_ = os.Remove(tmp)
			return next, err
		}
	}

	// 热启停/切换监听地址
	if next.Enabled != prev.Enabled || (next.Enabled && next.Listen != prev.Listen) {
		g.Stop()
		if next.Enabled {
			if err := g.StartAsync(); err != nil {
				return next, err
			}
		}
	}
	return next, nil
}

// StartAsync 在后台启动 HTTP 代理监听（用于 `netsa serve` 内置集成）。
func (g *Gateway) StartAsync() error {
	s := g.Settings()
	if !s.Enabled {
		return nil
	}
	ln, err := net.Listen("tcp", s.Listen)
	if err != nil {
		msg := err.Error()
		g.lastErr.Store(&msg)
		return fmt.Errorf("启动内联 AI 防火墙监听 %s 失败: %w", s.Listen, err)
	}
	srv := &http.Server{
		Handler:           g,
		ReadHeaderTimeout: 15 * time.Second,
	}
	g.srvMu.Lock()
	g.srv = srv
	g.srvMu.Unlock()
	g.running.Store(true)
	g.lastErr.Store(nil)
	go func() {
		log.Printf("[aigw] 内联 AI 安全防火墙与 MCP 护栏已启动: http://%s（模式: %s）", s.Listen, s.Mode)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			msg := err.Error()
			g.lastErr.Store(&msg)
			log.Printf("[aigw] 监听异常退出: %v", err)
		}
		g.running.Store(false)
	}()
	return nil
}

// Stop 优雅关闭内置 HTTP 代理监听。
func (g *Gateway) Stop() {
	g.srvMu.Lock()
	srv := g.srv
	g.srv = nil
	g.srvMu.Unlock()
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
	g.running.Store(false)
}

// Telemetry 返回实时遥测统计。
func (g *Gateway) Telemetry() Telemetry {
	s := g.Settings()
	var errMsg string
	if p := g.lastErr.Load(); p != nil {
		errMsg = *p
	}
	return Telemetry{
		Running:         g.running.Load(),
		Listen:          s.Listen,
		Mode:            s.Mode,
		Requests:        g.reqTotal.Load(),
		Allowed:         g.reqAllow.Load(),
		Redacted:        g.reqRedact.Load(),
		Blocked:         g.reqBlock.Load(),
		RateLimited:     g.reqLimit.Load(),
		MCPRequests:     g.mcpTotal.Load(),
		MCPBlocked:      g.mcpBlock.Load(),
		OutputFlagged:   g.outFlagged.Load(),
		TokensProcessed: g.tokensTotal.Load(),
		LastError:       errMsg,
	}
}

// Recent 返回最近的网关处置明细（最新的在前）。
func (g *Gateway) Recent(limit int) []DecisionEvent {
	g.recMu.RLock()
	defer g.recMu.RUnlock()
	if limit <= 0 || limit > len(g.recent) {
		limit = len(g.recent)
	}
	out := make([]DecisionEvent, 0, limit)
	for i := len(g.recent) - 1; i >= len(g.recent)-limit; i-- {
		out = append(out, g.recent[i])
	}
	return out
}

func (g *Gateway) record(ev DecisionEvent, promptPreview, apiKeyMask, sessionID, requestID string) {
	ev.ID = g.seqID.Add(1)
	g.recMu.Lock()
	g.recent = append(g.recent, ev)
	if len(g.recent) > maxRecentEvents {
		g.recent = g.recent[len(g.recent)-maxRecentEvents:]
	}
	g.recMu.Unlock()

	if g.onEvent != nil {
		act := model.ActionAllow
		if ev.Action == "block" || ev.Action == "rate_limit" {
			act = model.ActionDeny
		}
		mev := &model.Event{
			Time:   ev.Time,
			Kind:   model.KindAI,
			Source: "ai-gateway",
			Format: "ai_gateway",
			SrcIP:  ev.ClientIP,
			User:   ev.User,
			URI:    ev.Endpoint,
			Status: ev.Status,
			Action: act,
			AI: &model.AIInfo{
				Provider:         ev.Provider,
				Model:            ev.Model,
				SessionID:        sessionID,
				RequestID:        requestID,
				User:             ev.User,
				APIKeyMask:       apiKeyMask,
				Endpoint:         ev.Endpoint,
				PromptTokens:     ev.PromptTokens,
				CompletionTokens: ev.CompletionTokens,
				TotalTokens:      ev.TotalTokens,
				LatencyMS:        ev.LatencyMS,
				PromptPreview:    promptPreview,
				RiskFlags:        append([]string(nil), ev.RiskFlags...),
				RiskLevel:        ev.RiskLevel,
				Action:           ev.Action,
			},
			Raw: fmt.Sprintf("ai-gateway action=%s provider=%s model=%s endpoint=%s flags=%s reason=%s",
				ev.Action, ev.Provider, ev.Model, ev.Endpoint, strings.Join(ev.RiskFlags, ","), ev.Reason),
		}
		g.onEvent(mev)
	}
}

// ServeHTTP 实现内联 AI 安全防火墙与 MCP 护栏的完整请求/响应拦截链。
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "telemetry": g.Telemetry()})
		return
	}

	start := time.Now()
	g.reqTotal.Add(1)
	cfg := g.Settings()
	clientIP := clientIPOf(r)
	user := strings.TrimSpace(r.Header.Get("X-NETSA-User"))
	if user == "" {
		user = strings.TrimSpace(r.Header.Get("X-User"))
	}
	if user == "" {
		user = clientIP
	}
	sessionID := strings.TrimSpace(r.Header.Get("X-Session-ID"))
	requestID := strings.TrimSpace(r.Header.Get("X-Request-ID"))
	apiKeyMask := maskAuthHeader(r.Header.Get("Authorization"))
	if apiKeyMask == "" {
		apiKeyMask = maskAuthHeader(r.Header.Get("x-api-key"))
	}

	// 读取请求体（限制 4 MB 防内存耗尽）
	var reqBody []byte
	if r.Body != nil {
		var err error
		reqBody, err = io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes+1))
		if err != nil {
			writeBlockedJSON(w, http.StatusBadRequest, "读取请求体失败", nil)
			return
		}
		if len(reqBody) > maxRequestBodyBytes {
			writeBlockedJSON(w, http.StatusRequestEntityTooLarge, "请求体超过 4 MB 上限", []string{"oversized_payload"})
			return
		}
	}

	// 1. 解析路由与上游目标
	up, forwardPath, err := resolveUpstream(cfg, r.URL.Path)
	if err != nil {
		g.record(DecisionEvent{
			Time: start, ClientIP: clientIP, User: user, Endpoint: r.URL.Path,
			Action: "error", Status: http.StatusBadGateway, LatencyMS: time.Since(start).Milliseconds(),
			Reason: err.Error(),
		}, "", apiKeyMask, sessionID, requestID)
		writeBlockedJSON(w, http.StatusBadGateway, err.Error(), nil)
		return
	}
	provider := up.Provider
	if provider == "" {
		provider = detectProviderFromPath(r.URL.Path, up.Target)
	}

	// 2. RPM 与小时级 Token 配额校验
	quotaKey := clientIP + "|" + user
	if ok, cur := g.tracker.CheckRPM(quotaKey, cfg.MaxRPM); !ok {
		g.reqLimit.Add(1)
		reason := fmt.Sprintf("触发每分钟请求限流（%d/%d RPM）", cur, cfg.MaxRPM)
		g.record(DecisionEvent{
			Time: start, ClientIP: clientIP, User: user, Provider: provider, Endpoint: r.URL.Path,
			Action: "rate_limit", Status: http.StatusTooManyRequests, LatencyMS: time.Since(start).Milliseconds(),
			RiskLevel: "medium", RiskFlags: []string{"rate_limited"}, Reason: reason,
		}, "", apiKeyMask, sessionID, requestID)
		writeBlockedJSON(w, http.StatusTooManyRequests, reason, []string{"rate_limited"})
		return
	}
	if ok, used := g.tracker.CheckTokenQuota(quotaKey, cfg.MaxTokensPerHour); !ok {
		g.reqLimit.Add(1)
		reason := fmt.Sprintf("触发每小时 Token 配额熔断（已消耗 %d / 上限 %d）", used, cfg.MaxTokensPerHour)
		g.record(DecisionEvent{
			Time: start, ClientIP: clientIP, User: user, Provider: provider, Endpoint: r.URL.Path,
			Action: "rate_limit", Status: http.StatusTooManyRequests, LatencyMS: time.Since(start).Milliseconds(),
			RiskLevel: "medium", RiskFlags: []string{"high_tokens"}, Reason: reason,
		}, "", apiKeyMask, sessionID, requestID)
		writeBlockedJSON(w, http.StatusTooManyRequests, reason, []string{"high_tokens"})
		return
	}

	var riskFlags []string
	var riskLevel string
	var reasons []string
	addRisk := func(flag, lvl, reason string) {
		for _, f := range riskFlags {
			if f == flag {
				goto setLvl
			}
		}
		riskFlags = append(riskFlags, flag)
	setLvl:
		if riskRank(lvl) > riskRank(riskLevel) {
			riskLevel = lvl
		}
		if reason != "" {
			reasons = append(reasons, reason)
		}
	}

	enforce := cfg.Mode != ModeObserve
	strictBlock := cfg.Mode == ModeBlock

	// 3. MCP（Model Context Protocol）JSON-RPC 专项护栏
	mcpReq := InspectMCPRequest(reqBody, cfg.MCPBlockedTools, enforce && cfg.BlockMCPDangerous)
	if mcpReq.IsMCP {
		g.mcpTotal.Add(1)
		if provider == "" || provider == "generic" {
			provider = "mcp"
		}
		for _, f := range mcpReq.RiskFlags {
			addRisk(f, mcpReq.RiskLevel, "")
		}
		if mcpReq.Reason != "" {
			reasons = append(reasons, mcpReq.Reason)
		}
		if mcpReq.Blocked {
			g.reqBlock.Add(1)
			g.mcpBlock.Add(1)
			g.record(DecisionEvent{
				Time: start, ClientIP: clientIP, User: user, Provider: provider, Endpoint: r.URL.Path,
				Action: "block", Status: http.StatusForbidden, LatencyMS: time.Since(start).Milliseconds(),
				RiskLevel: riskLevel, RiskFlags: riskFlags, Reason: strings.Join(reasons, "；"),
				MCPMethod: mcpReq.Method, MCPTool: mcpReq.ToolName,
			}, mcpReq.Summary, apiKeyMask, sessionID, requestID)
			writeMCPBlockedJSON(w, reqBody, mcpReq.Reason)
			return
		}
	}

	// 4. Ollama 高危模型管理操作拦截（/api/pull, /api/delete, /api/create, /api/push）
	lowPath := strings.ToLower(r.URL.Path)
	if strings.Contains(lowPath, "/api/pull") || strings.Contains(lowPath, "/api/delete") ||
		strings.Contains(lowPath, "/api/create") || strings.Contains(lowPath, "/api/push") {
		addRisk("model_tamper", "critical", "高危模型管理操作（"+r.URL.Path+"）")
		if enforce {
			g.reqBlock.Add(1)
			g.record(DecisionEvent{
				Time: start, ClientIP: clientIP, User: user, Provider: provider, Endpoint: r.URL.Path,
				Action: "block", Status: http.StatusForbidden, LatencyMS: time.Since(start).Milliseconds(),
				RiskLevel: riskLevel, RiskFlags: riskFlags, Reason: strings.Join(reasons, "；"),
			}, r.URL.Path, apiKeyMask, sessionID, requestID)
			writeBlockedJSON(w, http.StatusForbidden, "NETSA AI 防火墙已拦截高危模型管理接口 "+r.URL.Path, riskFlags)
			return
		}
	}

	// 5. 提取模型名、提示词文本与流式标志
	modelName, promptText, isStream := extractLLMRequest(reqBody)
	if modelName != "" {
		if blocked, why := checkModelPolicy(modelName, cfg.AllowedModels, cfg.BlockedModels); blocked {
			addRisk("policy_deny", "high", why)
			if enforce {
				g.reqBlock.Add(1)
				g.record(DecisionEvent{
					Time: start, ClientIP: clientIP, User: user, Provider: provider, Model: modelName, Endpoint: r.URL.Path,
					Action: "block", Status: http.StatusForbidden, LatencyMS: time.Since(start).Milliseconds(),
					RiskLevel: riskLevel, RiskFlags: riskFlags, Reason: why,
				}, clipStr(promptText, 180), apiKeyMask, sessionID, requestID)
				writeBlockedJSON(w, http.StatusForbidden, why, riskFlags)
				return
			}
		}
	}

	// 6. 提示词注入（单轮 + 零宽/Base64 抗绕过 + 多轮渐进越狱检测）
	if promptText != "" {
		if m, b64 := detect.MatchPromptInject(promptText); m != "" {
			via := ""
			if b64 {
				via = "（Base64 隐蔽编码）"
			}
			addRisk("prompt_injection", "high", fmt.Sprintf("命中提示词注入/越狱特征%s", via))
			if enforce && cfg.BlockPromptInject {
				g.reqBlock.Add(1)
				g.record(DecisionEvent{
					Time: start, ClientIP: clientIP, User: user, Provider: provider, Model: modelName, Endpoint: r.URL.Path,
					Action: "block", Status: http.StatusForbidden, LatencyMS: time.Since(start).Milliseconds(),
					RiskLevel: riskLevel, RiskFlags: riskFlags, Reason: strings.Join(reasons, "；"),
				}, clipStr(RedactText(promptText, true, true).Modified, 220), apiKeyMask, sessionID, requestID)
				writeBlockedJSON(w, http.StatusForbidden, "NETSA AI 防火墙已拦截疑似提示词注入/越狱请求", riskFlags)
				return
			}
		}
		sessKey := sessionID
		if sessKey == "" {
			sessKey = clientIP + "|" + user + "|" + modelName
		}
		if hit, why := g.tracker.RecordTurn(sessKey, promptText); hit {
			addRisk("prompt_injection", "high", why)
			if enforce && cfg.BlockPromptInject {
				g.reqBlock.Add(1)
				g.record(DecisionEvent{
					Time: start, ClientIP: clientIP, User: user, Provider: provider, Model: modelName, Endpoint: r.URL.Path,
					Action: "block", Status: http.StatusForbidden, LatencyMS: time.Since(start).Milliseconds(),
					RiskLevel: riskLevel, RiskFlags: riskFlags, Reason: strings.Join(reasons, "；"),
				}, clipStr(RedactText(promptText, true, true).Modified, 220), apiKeyMask, sessionID, requestID)
				writeBlockedJSON(w, http.StatusForbidden, "NETSA AI 防火墙已拦截多轮渐进越狱攻击", riskFlags)
				return
			}
		}
		if cfg.SemanticEnabled {
			if sem := EvaluateSemantic(r.Context(), promptText, cfg.SemanticGuardURL); sem.Unsafe {
				detail := fmt.Sprintf("L2 语义护栏检出高风险越狱意图（分值 %.2f：%s）", sem.Score, strings.Join(sem.Signals, "、"))
				addRisk("prompt_injection", "high", detail)
				if enforce && cfg.BlockPromptInject {
					g.reqBlock.Add(1)
					g.record(DecisionEvent{
						Time: start, ClientIP: clientIP, User: user, Provider: provider, Model: modelName, Endpoint: r.URL.Path,
						Action: "block", Status: http.StatusForbidden, LatencyMS: time.Since(start).Milliseconds(),
						RiskLevel: riskLevel, RiskFlags: riskFlags, Reason: strings.Join(reasons, "；"),
					}, clipStr(RedactText(promptText, true, true).Modified, 220), apiKeyMask, sessionID, requestID)
					writeBlockedJSON(w, http.StatusForbidden, "NETSA AI 防火墙（L2 语义护栏）已拦截高风险越狱请求", riskFlags)
					return
				}
			}
		}
	}

	// 7. 敏感凭证 / 私钥 / PII 动态脱敏或严格阻断
	var redRes *RedactResult
	forwardBody := reqBody
	action := "allow"
	if len(reqBody) > 0 && !mcpReq.IsMCP {
		doReplace := cfg.Mode == ModeRedact
		redRes = RedactText(string(reqBody), doReplace, cfg.RedactPII)
		if redRes.HasSecret {
			addRisk("secret_leak", "critical", fmt.Sprintf("检测到 %d 处敏感密钥/私钥特征", len(redRes.Hits)))
		}
		if redRes.HasPII {
			addRisk("pii_leak", "high", "检测到个人敏感信息/内网地址")
		}
		if strictBlock && ((redRes.HasSecret && cfg.BlockSecretLeak) || (redRes.HasPII && cfg.RedactPII)) {
			g.reqBlock.Add(1)
			g.record(DecisionEvent{
				Time: start, ClientIP: clientIP, User: user, Provider: provider, Model: modelName, Endpoint: r.URL.Path,
				Action: "block", Status: http.StatusForbidden, LatencyMS: time.Since(start).Milliseconds(),
				RedactedCount: len(redRes.Hits), RiskLevel: riskLevel, RiskFlags: riskFlags,
				Reason: strings.Join(reasons, "；"),
			}, clipStr(RedactText(promptText, true, true).Modified, 220), apiKeyMask, sessionID, requestID)
			writeBlockedJSON(w, http.StatusForbidden, "NETSA AI 防火墙已拦截含敏感凭证/个人数据的外发请求", riskFlags)
			return
		}
		// redact 模式下：私钥强制阻断（私钥绝不能出境）；其他密钥/PII 动态占位脱敏并在响应侧还原
		if cfg.Mode == ModeRedact && redRes.HasPrivateKey && cfg.BlockSecretLeak {
			g.reqBlock.Add(1)
			g.record(DecisionEvent{
				Time: start, ClientIP: clientIP, User: user, Provider: provider, Model: modelName, Endpoint: r.URL.Path,
				Action: "block", Status: http.StatusForbidden, LatencyMS: time.Since(start).Milliseconds(),
				RedactedCount: len(redRes.Hits), RiskLevel: "critical", RiskFlags: riskFlags,
				Reason: "严格禁止将明文私钥发送至大模型",
			}, clipStr(RedactText(promptText, true, true).Modified, 220), apiKeyMask, sessionID, requestID)
			writeBlockedJSON(w, http.StatusForbidden, "NETSA AI 防火墙禁止外发明文私钥内容", riskFlags)
			return
		}
		if cfg.Mode == ModeRedact && len(redRes.Hits) > 0 {
			forwardBody = []byte(redRes.Modified)
			action = "redact"
		}
	}

	// 8. 转发至目标上游（复用 safe.Transport 严防云元数据 SSRF）
	targetURL := up.Target + forwardPath
	if r.URL.RawQuery != "" {
		targetURL += "?" + r.URL.RawQuery
	}
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, bytes.NewReader(forwardBody))
	if err != nil {
		writeBlockedJSON(w, http.StatusBadGateway, "构造上游请求失败", nil)
		return
	}
	copyHeaders(upReq.Header, r.Header)
	upReq.Header.Del("Accept-Encoding") // 由网关透明解压/审查后再响应，确保脱敏还原与输出审计准确
	if up.APIKeyEnv != "" {
		if k := strings.TrimSpace(os.Getenv(up.APIKeyEnv)); k != "" {
			if up.Provider == "anthropic" {
				upReq.Header.Set("x-api-key", k)
			} else {
				upReq.Header.Set("Authorization", "Bearer "+k)
			}
		}
	}

	resp, err := g.client.Do(upReq)
	if err != nil {
		g.record(DecisionEvent{
			Time: start, ClientIP: clientIP, User: user, Provider: provider, Model: modelName, Endpoint: r.URL.Path,
			Action: "error", Status: http.StatusBadGateway, LatencyMS: time.Since(start).Milliseconds(),
			RiskLevel: riskLevel, RiskFlags: riskFlags, Reason: "上游调用失败: " + err.Error(),
			MCPMethod: mcpReq.Method, MCPTool: mcpReq.ToolName,
		}, clipStr(RedactText(promptText, true, true).Modified, 220), apiKeyMask, sessionID, requestID)
		writeBlockedJSON(w, http.StatusBadGateway, "上游 AI 服务不可达", nil)
		return
	}
	defer resp.Body.Close()

	var pTok, cTok, tTok int64
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	streaming := isStream || strings.Contains(ct, "text/event-stream")

	if streaming {
		// SSE 流式零缓冲逐块审查 + 占位符边界还原
		copyResponseHeaders(w.Header(), resp.Header)
		w.Header().Del("Content-Length")
		w.Header().Set("X-NETSA-AI-Action", action)
		w.WriteHeader(resp.StatusCode)
		flusher, _ := w.(http.Flusher)
		rehydrator := NewStreamRehydrator(redRes)
		var outSample strings.Builder
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 0, 64<<10), 2<<20)
		for sc.Scan() {
			line := sc.Text()
			if cfg.InspectOutput && outSample.Len() < 8192 {
				outSample.WriteString(line)
				outSample.WriteByte('\n')
			}
			if pt, ct2, tt := extractSSEUsage(line); tt > 0 {
				pTok, cTok, tTok = pt, ct2, tt
			}
			outLine := rehydrator.FeedSSELine(line)
			if outLine != "" {
				_, _ = io.WriteString(w, outLine)
				if flusher != nil {
					flusher.Flush()
				}
			}
		}
		if tail := rehydrator.Flush(); tail != "" {
			chunk, _ := json.Marshal(map[string]any{
				"choices": []map[string]any{{"delta": map[string]any{"content": tail}}},
			})
			_, _ = io.WriteString(w, "data: "+string(chunk)+"\n\n")
			if flusher != nil {
				flusher.Flush()
			}
		}
		if cfg.InspectOutput {
			if flags, lvl, note := InspectOutputText(outSample.String()); len(flags) > 0 {
				g.outFlagged.Add(1)
				for _, f := range flags {
					addRisk(f, lvl, "")
				}
				if note != "" {
					reasons = append(reasons, note)
				}
			}
		}
	} else {
		rawResp, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
		if err != nil {
			writeBlockedJSON(w, http.StatusBadGateway, "读取上游响应失败", nil)
			return
		}
		if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
			if zr, zerr := gzip.NewReader(bytes.NewReader(rawResp)); zerr == nil {
				if plain, rerr := io.ReadAll(io.LimitReader(zr, maxResponseBodyBytes)); rerr == nil {
					rawResp = plain
				}
				_ = zr.Close()
			}
		}
		// MCP 响应侧审查（Tool Poisoning / Indirect Prompt Injection）
		if mcpReq.IsMCP {
			mcpResp := InspectMCPResponse(mcpReq.Method, rawResp)
			if len(mcpResp.RiskFlags) > 0 {
				g.outFlagged.Add(1)
				for _, f := range mcpResp.RiskFlags {
					addRisk(f, mcpResp.RiskLevel, "")
				}
				if mcpResp.Reason != "" {
					reasons = append(reasons, mcpResp.Reason)
				}
				if enforce && cfg.BlockMCPDangerous {
					g.reqBlock.Add(1)
					g.mcpBlock.Add(1)
					g.record(DecisionEvent{
						Time: start, ClientIP: clientIP, User: user, Provider: provider, Endpoint: r.URL.Path,
						Action: "block", Status: http.StatusForbidden, LatencyMS: time.Since(start).Milliseconds(),
						RiskLevel: riskLevel, RiskFlags: riskFlags, Reason: strings.Join(reasons, "；"),
						MCPMethod: mcpReq.Method, MCPTool: mcpReq.ToolName,
					}, mcpReq.Summary, apiKeyMask, sessionID, requestID)
					writeMCPBlockedJSON(w, reqBody, mcpResp.Reason)
					return
				}
			}
		} else {
			pTok, cTok, tTok = extractJSONUsage(rawResp)
			if cfg.InspectOutput {
				if flags, lvl, note := InspectOutputText(string(rawResp)); len(flags) > 0 {
					g.outFlagged.Add(1)
					for _, f := range flags {
						addRisk(f, lvl, "")
					}
					if note != "" {
						reasons = append(reasons, note)
					}
				}
			}
			if redRes != nil && action == "redact" {
				rawResp = []byte(redRes.Rehydrate(string(rawResp)))
			}
		}
		copyResponseHeaders(w.Header(), resp.Header)
		w.Header().Del("Content-Encoding")
		w.Header().Del("Content-Length")
		w.Header().Set("X-NETSA-AI-Action", action)
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(rawResp)
	}

	if tTok > 0 {
		g.tokensTotal.Add(tTok)
		g.tracker.AddTokens(quotaKey, tTok)
	}
	if action == "redact" {
		g.reqRedact.Add(1)
	} else {
		g.reqAllow.Add(1)
	}
	redCnt := 0
	if redRes != nil {
		redCnt = len(redRes.Hits)
	}
	safePreview := clipStr(RedactText(promptText, true, true).Modified, 220)
	if mcpReq.IsMCP && safePreview == "" {
		safePreview = mcpReq.Summary
	}
	g.record(DecisionEvent{
		Time: start, ClientIP: clientIP, User: user, Provider: provider, Model: modelName, Endpoint: r.URL.Path,
		Action: action, Status: resp.StatusCode, RedactedCount: redCnt,
		PromptTokens: pTok, CompletionTokens: cTok, TotalTokens: tTok,
		LatencyMS: time.Since(start).Milliseconds(),
		RiskLevel: riskLevel, RiskFlags: riskFlags, Reason: strings.Join(reasons, "；"),
		MCPMethod: mcpReq.Method, MCPTool: mcpReq.ToolName,
	}, safePreview, apiKeyMask, sessionID, requestID)
}

func resolveUpstream(cfg Settings, reqPath string) (config.AIGatewayUpstream, string, error) {
	var best *config.AIGatewayUpstream
	for i := range cfg.Upstreams {
		u := &cfg.Upstreams[i]
		if u.Prefix != "" && strings.HasPrefix(reqPath, u.Prefix) {
			if best == nil || len(u.Prefix) > len(best.Prefix) {
				best = u
			}
		}
	}
	if best != nil {
		fwd := reqPath
		if best.StripPath {
			fwd = strings.TrimPrefix(reqPath, best.Prefix)
			if fwd == "" || !strings.HasPrefix(fwd, "/") {
				fwd = "/" + fwd
			}
		}
		return *best, fwd, nil
	}
	if cfg.DefaultUpstream != "" {
		return config.AIGatewayUpstream{
			Name:     "default",
			Target:   cfg.DefaultUpstream,
			Provider: cfg.DefaultProvider,
		}, reqPath, nil
	}
	return config.AIGatewayUpstream{}, "", errors.New("未配置匹配的 AI 上游服务（请配置 default_upstream 或 upstreams 路由）")
}

func checkModelPolicy(modelName string, allowed, blocked []string) (bool, string) {
	m := strings.ToLower(strings.TrimSpace(modelName))
	for _, b := range blocked {
		if matchModelPattern(m, b) {
			return true, fmt.Sprintf("策略禁止调用模型 %q（命中黑名单 %q）", modelName, b)
		}
	}
	if len(allowed) > 0 {
		for _, a := range allowed {
			if matchModelPattern(m, a) {
				return false, ""
			}
		}
		return true, fmt.Sprintf("模型 %q 不在允许调用白名单内", modelName)
	}
	return false, ""
}

func matchModelPattern(modelLow, pat string) bool {
	p := strings.ToLower(strings.TrimSpace(pat))
	if p == "" {
		return false
	}
	if strings.HasSuffix(p, "*") {
		return strings.HasPrefix(modelLow, strings.TrimSuffix(p, "*"))
	}
	return modelLow == p
}

func extractLLMRequest(body []byte) (modelName, prompt string, stream bool) {
	if len(body) == 0 {
		return "", "", false
	}
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return "", "", false
	}
	if v, ok := m["model"].(string); ok {
		modelName = strings.TrimSpace(v)
	}
	if v, ok := m["stream"].(bool); ok {
		stream = v
	}
	var parts []string
	if v, ok := m["prompt"].(string); ok && v != "" {
		parts = append(parts, v)
	}
	if v, ok := m["input"].(string); ok && v != "" {
		parts = append(parts, v)
	}
	if v, ok := m["system"].(string); ok && v != "" {
		parts = append(parts, v)
	}
	if msgs, ok := m["messages"].([]any); ok {
		for _, item := range msgs {
			mm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			switch c := mm["content"].(type) {
			case string:
				if c != "" {
					parts = append(parts, c)
				}
			case []any:
				for _, seg := range c {
					if sm, ok := seg.(map[string]any); ok {
						if txt, ok := sm["text"].(string); ok && txt != "" {
							parts = append(parts, txt)
						}
					}
				}
			}
		}
	}
	return modelName, strings.Join(parts, "\n"), stream
}

func extractJSONUsage(body []byte) (pt, ct, tt int64) {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return 0, 0, 0
	}
	u, ok := m["usage"].(map[string]any)
	if !ok {
		// Ollama 格式：prompt_eval_count / eval_count
		pt = int64Val(m["prompt_eval_count"])
		ct = int64Val(m["eval_count"])
		return pt, ct, pt + ct
	}
	pt = int64Val(u["prompt_tokens"])
	if pt == 0 {
		pt = int64Val(u["input_tokens"])
	}
	ct = int64Val(u["completion_tokens"])
	if ct == 0 {
		ct = int64Val(u["output_tokens"])
	}
	tt = int64Val(u["total_tokens"])
	if tt == 0 {
		tt = pt + ct
	}
	return pt, ct, tt
}

func extractSSEUsage(line string) (pt, ct, tt int64) {
	if !strings.HasPrefix(line, "data:") {
		return 0, 0, 0
	}
	payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
	if payload == "" || payload == "[DONE]" {
		return 0, 0, 0
	}
	return extractJSONUsage([]byte(payload))
}

func int64Val(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case int64:
		return x
	case int:
		return int64(x)
	}
	return 0
}

func detectProviderFromPath(path, target string) string {
	low := strings.ToLower(path + " " + target)
	switch {
	case strings.Contains(low, "dashscope") || strings.Contains(low, "bailian"):
		return "aliyun-bailian"
	case strings.Contains(low, "hunyuan"):
		return "tencent-hunyuan"
	case strings.Contains(low, "modelarts") || strings.Contains(low, "pangu"):
		return "huawei-modelarts"
	case strings.Contains(low, "anthropic") || strings.Contains(path, "/messages"):
		return "anthropic"
	case strings.Contains(low, "deepseek"):
		return "deepseek"
	case strings.Contains(low, "ollama") || strings.Contains(path, "/api/chat") || strings.Contains(path, "/api/generate"):
		return "ollama"
	case strings.Contains(low, "openai"):
		return "openai"
	case strings.Contains(low, "/mcp"):
		return "mcp"
	default:
		return "vllm"
	}
}

func clientIPOf(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first, _, _ := strings.Cut(xff, ",")
		if ip := strings.TrimSpace(first); ip != "" {
			return ip
		}
	}
	if xr := strings.TrimSpace(r.Header.Get("X-Real-IP")); xr != "" {
		return xr
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func maskAuthHeader(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if len(v) > 7 && strings.EqualFold(v[:7], "Bearer ") {
		v = strings.TrimSpace(v[7:])
	}
	return maskVal(v)
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		switch strings.ToLower(k) {
		case "host", "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade", "content-length":
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		switch strings.ToLower(k) {
		case "connection", "keep-alive", "transfer-encoding", "upgrade":
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func writeBlockedJSON(w http.ResponseWriter, status int, msg string, flags []string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-NETSA-AI-Action", "block")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"message": msg,
			"type":    "netsa_ai_firewall_block",
			"code":    "ai_policy_violation",
			"flags":   flags,
		},
	})
}

func writeMCPBlockedJSON(w http.ResponseWriter, reqBody []byte, reason string) {
	var env struct {
		ID any `json:"id"`
	}
	_ = json.Unmarshal(reqBody, &env)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-NETSA-AI-Action", "block")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      env.ID,
		"error": map[string]any{
			"code":    -32003,
			"message": "NETSA MCP Guardrail 已拦截: " + reason,
		},
	})
}

func clipStr(s string, maxRunes int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= maxRunes {
		return string(r)
	}
	return string(r[:maxRunes]) + "…"
}

// ShipEventWebhook 用于独立运行 `netsa ai-gateway` 时，将审计事件经 GZIP HTTP Webhook 推送回 NETSA 中心平台。
func ShipEventWebhook(ctx context.Context, client *http.Client, serverURL, token string, ev *model.Event) error {
	if serverURL == "" || ev == nil || ev.AI == nil {
		return nil
	}
	payload := map[string]any{
		"timestamp":         ev.Time.Format(time.RFC3339),
		"provider":          ev.AI.Provider,
		"model":             ev.AI.Model,
		"user":              ev.AI.User,
		"client_ip":         ev.SrcIP,
		"endpoint":          ev.AI.Endpoint,
		"session_id":        ev.AI.SessionID,
		"request_id":        ev.AI.RequestID,
		"prompt_tokens":     ev.AI.PromptTokens,
		"completion_tokens": ev.AI.CompletionTokens,
		"total_tokens":      ev.AI.TotalTokens,
		"latency_ms":        ev.AI.LatencyMS,
		"status":            ev.Status,
		"action":            ev.AI.Action,
		"risk_level":        ev.AI.RiskLevel,
		"risk_flags":        ev.AI.RiskFlags,
		"prompt":            ev.AI.PromptPreview,
	}
	raw, _ := json.Marshal(payload)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(raw)
	_ = zw.Close()

	u := strings.TrimRight(serverURL, "/") + "/api/ingest/webhook?source=ai-gateway&type=ai_audit"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, &gz)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("中心平台返回 HTTP %d", resp.StatusCode)
	}
	return nil
}
