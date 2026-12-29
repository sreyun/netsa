package archive

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"
)

// AISessionsTable 是 AI 推理与 MCP 审计会话在 PostgreSQL 中的长期归档表名。
const AISessionsTable = "netsa_ai_sessions"

// AISessionRecord 是写入归档库的脱敏 AI 推理 / MCP 会话记录。
type AISessionRecord struct {
	Time             time.Time `json:"time"`
	Instance         string    `json:"instance,omitempty"`
	SrcIP            string    `json:"src_ip"`
	User             string    `json:"user,omitempty"`
	APIKeyMask       string    `json:"api_key_mask,omitempty"`
	Provider         string    `json:"provider"`
	ServiceID        string    `json:"service_id,omitempty"`
	Model            string    `json:"model"`
	Endpoint         string    `json:"endpoint,omitempty"`
	SessionID        string    `json:"session_id,omitempty"`
	RequestID        string    `json:"request_id,omitempty"`
	PromptTokens     int64     `json:"prompt_tokens,omitempty"`
	CompletionTokens int64     `json:"completion_tokens,omitempty"`
	TotalTokens      int64     `json:"total_tokens,omitempty"`
	LatencyMS        int64     `json:"latency_ms,omitempty"`
	Status           int       `json:"status,omitempty"`
	Action           string    `json:"action,omitempty"`
	RiskLevel        string    `json:"risk_level,omitempty"`
	RiskFlags        []string  `json:"risk_flags,omitempty"`
	PromptPreview    string    `json:"prompt_preview,omitempty"`
	Source           string    `json:"source,omitempty"`
}

// AISessionFilter 是归档库 AI 会话查询条件。
type AISessionFilter struct {
	From, To time.Time
	Provider string
	Model    string
	Risk     string // all | risky | <flag>
	Q        string
	Limit    int
	Offset   int
}

var aiSessionDDL = []string{
	`CREATE TABLE IF NOT EXISTS ` + AISessionsTable + ` (
		id                bigserial PRIMARY KEY,
		time              timestamptz NOT NULL,
		instance          text NOT NULL DEFAULT '',
		src_ip            text NOT NULL DEFAULT '',
		username          text NOT NULL DEFAULT '',
		api_key_mask      text NOT NULL DEFAULT '',
		provider          text NOT NULL DEFAULT '',
		service_id        text NOT NULL DEFAULT '',
		model             text NOT NULL DEFAULT '',
		endpoint          text NOT NULL DEFAULT '',
		session_id        text NOT NULL DEFAULT '',
		request_id        text NOT NULL DEFAULT '',
		prompt_tokens     bigint NOT NULL DEFAULT 0,
		completion_tokens bigint NOT NULL DEFAULT 0,
		total_tokens      bigint NOT NULL DEFAULT 0,
		latency_ms        bigint NOT NULL DEFAULT 0,
		status            integer NOT NULL DEFAULT 0,
		action            text NOT NULL DEFAULT '',
		risk_level        text NOT NULL DEFAULT 'none',
		risk_flags        text NOT NULL DEFAULT '[]',
		prompt_preview    text NOT NULL DEFAULT '',
		source            text NOT NULL DEFAULT ''
	)`,
	`CREATE INDEX IF NOT EXISTS ` + AISessionsTable + `_time_idx ON ` + AISessionsTable + ` (time DESC)`,
	`CREATE INDEX IF NOT EXISTS ` + AISessionsTable + `_model_idx ON ` + AISessionsTable + ` (provider, model, time DESC)`,
	`CREATE INDEX IF NOT EXISTS ` + AISessionsTable + `_risk_idx ON ` + AISessionsTable + ` (risk_level, time DESC)`,
}

// AddAISession 非阻塞投递一条 AI 推理/MCP 会话进入 PostgreSQL 长期归档队列。
func (a *Archive) AddAISession(rec AISessionRecord) {
	if a == nil || a.aiq == nil {
		return
	}
	if rec.Instance == "" {
		rec.Instance = a.opt.Instance
	}
	select {
	case a.aiq <- rec:
	default:
		if n := a.aiDropped.Add(1); n == 1 || n%1000 == 0 {
			log.Printf("[archive] AI 会话归档队列已满，已丢弃 %d 条", n)
		}
	}
}

func (a *Archive) runAISessions(ctx context.Context) {
	select {
	case <-a.readyCh:
	case <-ctx.Done():
		return
	}
	t := time.NewTicker(a.opt.FlushInterval)
	defer t.Stop()
	var buf []AISessionRecord
	flush := func() {
		if len(buf) == 0 {
			return
		}
		c, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		err := a.writeAISessions(c, buf)
		cancel()
		if err != nil {
			a.setErr(fmt.Errorf("归档 AI 会话失败: %w", err))
		} else {
			a.aiWritten.Add(int64(len(buf)))
		}
		buf = buf[:0]
	}
	for {
		select {
		case rec := <-a.aiq:
			buf = append(buf, rec)
			if len(buf) >= 200 {
				flush()
			}
		case <-t.C:
			flush()
		case <-ctx.Done():
			for {
				select {
				case rec := <-a.aiq:
					buf = append(buf, rec)
					if len(buf) >= 200 {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

func (a *Archive) writeAISessions(ctx context.Context, list []AISessionRecord) error {
	if len(list) == 0 {
		return nil
	}
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	const q = `INSERT INTO ` + AISessionsTable + `
		(time, instance, src_ip, username, api_key_mask, provider, service_id, model, endpoint, session_id, request_id,
		 prompt_tokens, completion_tokens, total_tokens, latency_ms, status, action, risk_level, risk_flags, prompt_preview, source)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)`
	for _, r := range list {
		flagsJSON, _ := json.Marshal(r.RiskFlags)
		if r.RiskLevel == "" {
			r.RiskLevel = "none"
		}
		if _, err := tx.Exec(ctx, q, r.Time, r.Instance, r.SrcIP, r.User, r.APIKeyMask, r.Provider, r.ServiceID, r.Model,
			r.Endpoint, r.SessionID, r.RequestID, r.PromptTokens, r.CompletionTokens, r.TotalTokens, r.LatencyMS,
			r.Status, r.Action, r.RiskLevel, string(flagsJSON), r.PromptPreview, r.Source); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// QueryAISessions 从 PostgreSQL 归档库检索长期留存的 AI 推理与 MCP 审计会话。
func (a *Archive) QueryAISessions(ctx context.Context, f AISessionFilter) ([]AISessionRecord, int64, error) {
	if a == nil || !a.ready.Load() {
		return nil, 0, ErrNotReady
	}
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	var conds []string
	var args []any
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if !f.From.IsZero() {
		conds = append(conds, "time >= "+arg(f.From))
	}
	if !f.To.IsZero() {
		conds = append(conds, "time <= "+arg(f.To))
	}
	if f.Provider != "" {
		conds = append(conds, "provider = "+arg(f.Provider))
	}
	if f.Model != "" {
		conds = append(conds, "model = "+arg(f.Model))
	}
	switch f.Risk {
	case "", "all":
	case "risky":
		conds = append(conds, "(risk_level <> 'none' AND risk_level <> '')")
	default:
		conds = append(conds, "risk_flags LIKE "+arg("%\""+f.Risk+"\"%"))
	}
	if kw := strings.TrimSpace(f.Q); kw != "" {
		p := arg("%" + kw + "%")
		conds = append(conds, fmt.Sprintf("(src_ip ILIKE %s OR username ILIKE %s OR model ILIKE %s OR provider ILIKE %s OR request_id ILIKE %s OR prompt_preview ILIKE %s)", p, p, p, p, p, p))
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	var total int64
	if err := a.pool.QueryRow(ctx, "SELECT count(*) FROM "+AISessionsTable+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	q := `SELECT time, instance, src_ip, username, api_key_mask, provider, service_id, model, endpoint, session_id, request_id,
		prompt_tokens, completion_tokens, total_tokens, latency_ms, status, action, risk_level, risk_flags, prompt_preview, source
		FROM ` + AISessionsTable + where + ` ORDER BY time DESC LIMIT ` + arg(f.Limit) + ` OFFSET ` + arg(max(0, f.Offset))
	rows, err := a.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]AISessionRecord, 0, f.Limit)
	for rows.Next() {
		var r AISessionRecord
		var flagsRaw string
		if err := rows.Scan(&r.Time, &r.Instance, &r.SrcIP, &r.User, &r.APIKeyMask, &r.Provider, &r.ServiceID, &r.Model,
			&r.Endpoint, &r.SessionID, &r.RequestID, &r.PromptTokens, &r.CompletionTokens, &r.TotalTokens, &r.LatencyMS,
			&r.Status, &r.Action, &r.RiskLevel, &flagsRaw, &r.PromptPreview, &r.Source); err != nil {
			return nil, 0, err
		}
		_ = json.Unmarshal([]byte(flagsRaw), &r.RiskFlags)
		out = append(out, r)
	}
	return out, total, rows.Err()
}
