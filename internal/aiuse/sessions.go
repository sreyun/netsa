package aiuse

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"netsa/internal/model"
)

// AI 推理调用会话审计：记录经由 Kafka / Redis / 云日志平台 / Webhook / 网关接入的每一次大模型推理调用，
// 汇总模型分布、Token 消耗（输入 / 输出）、平均耗时以及提示词注入、凭证外泄、未授权暴露、违规调用等风险明细。

const (
	maxSessions = 5000 // 内存中保留的最近 AI 推理会话明细条数上限
)

// RiskFlagLabel 是 AI 推理风险标签的中文说明。
var RiskFlagLabel = map[string]string{
	"prompt_injection":          "提示词注入/越狱",
	"indirect_prompt_injection": "间接提示词注入",
	"secret_leak":               "密钥/凭证外泄",
	"pii_leak":                  "敏感信息外泄",
	"model_tamper":              "模型管理暴露",
	"unauth_model":              "未授权模型调用",
	"high_tokens":               "异常海量 Token",
	"policy_deny":               "违规调用禁止服务",
	"rate_limited":              "频率/配额限流",
	"mcp_dangerous_tool":        "MCP 高危工具调用",
	"mcp_sensitive_path":        "MCP 敏感文件越权",
	"mcp_ssrf_metadata":         "MCP 云元数据 SSRF",
	"mcp_command_inject":        "MCP 命令注入",
	"mcp_destructive_sql":       "MCP 破坏性 SQL",
	"mcp_tool_poisoning":        "MCP 工具描述投毒",
	"output_system_leak":        "输出泄露系统提示词",
	"output_secret_leak":        "输出包含明文密钥",
	"output_malicious_payload":  "输出包含恶意脚本",
}

// SetSessionSink 注册 AI 推理/MCP 会话落库回调（例如写入 PostgreSQL 长期归档表）。
func (m *Manager) SetSessionSink(fn func(AISession)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.sessionSink = fn
	m.mu.Unlock()
}

// appendSessionJSONL 将每一条脱敏后的 AI 会话追加到本地滚动 JSONL（突破 5000 条内存上限，单机离线亦可长期留存）。
func (m *Manager) appendSessionJSONL(path string, sess AISession) {
	if path == "" {
		return
	}
	logPath := filepath.Join(filepath.Dir(path), "ai-sessions.jsonl")
	b, err := json.Marshal(sess)
	if err != nil {
		return
	}
	b = append(b, '\n')
	m.sessFileMu.Lock()
	defer m.sessFileMu.Unlock()
	if st, err := os.Stat(logPath); err == nil && st.Size() >= 32<<20 {
		// 简单 3 份滚动归档：.3 <- .2 <- .1 <- current
		_ = os.Remove(logPath + ".3")
		_ = os.Rename(logPath+".2", logPath+".3")
		_ = os.Rename(logPath+".1", logPath+".2")
		_ = os.Rename(logPath, logPath+".1")
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(b)
	_ = f.Close()
	m.sessLogged++
}

// AISession 是一条脱敏后的 AI 推理调用会话审计记录。
type AISession struct {
	ID               uint64    `json:"id"`
	Time             time.Time `json:"time"`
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
	// Asset / Owner / Dept 由接口层按资产台账动态补齐
	Asset string `json:"asset,omitempty"`
	Owner string `json:"owner,omitempty"`
	Dept  string `json:"dept,omitempty"`
}

// ModelRow 是某个大模型在查询范围内的调用汇总。
type ModelRow struct {
	Model            string    `json:"model"`
	Provider         string    `json:"provider"`
	Calls            int64     `json:"calls"`
	Users            int       `json:"users"`
	PromptTokens     int64     `json:"prompt_tokens"`
	CompletionTokens int64     `json:"completion_tokens"`
	TotalTokens      int64     `json:"total_tokens"`
	AvgLatencyMS     int64     `json:"avg_latency_ms"`
	RiskCalls        int64     `json:"risk_calls"`
	BlockedCalls     int64     `json:"blocked_calls"`
	Last             time.Time `json:"last"`
}

// SessionTotals 是查询范围内的 AI 推理会话审计汇总。
type SessionTotals struct {
	Calls            int64 `json:"calls"`
	Users            int   `json:"users"`
	Models           int   `json:"models"`
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
	TotalTokens      int64 `json:"total_tokens"`
	RiskCalls        int64 `json:"risk_calls"`
	BlockedCalls     int64 `json:"blocked_calls"`
	AvgLatencyMS     int64 `json:"avg_latency_ms"`
	SecretLeaks      int64 `json:"secret_leaks,omitempty"`
	PIILeaks         int64 `json:"pii_leaks,omitempty"`
	PromptInjections int64 `json:"prompt_injections,omitempty"`
	ModelTampers     int64 `json:"model_tampers,omitempty"`
}

// SessionQuery 是 AI 推理会话审计查询条件。
type SessionQuery struct {
	From, To time.Time
	Model    string
	Provider string
	Risk     string // all / risky / prompt_injection / secret_leak / ...
	Q        string
	Limit    int
}

// providerToServiceID 把 AI 推理日志的 provider 映射到内置服务目录 ID，使总览使用统计与策略联动。
func providerToServiceID(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "aliyun-bailian", "dashscope":
		return "dashscope"
	case "tencent-hunyuan", "hunyuan":
		return "hunyuan"
	case "huawei-modelarts", "pangu", "modelarts":
		return "modelarts"
	case "openai":
		return "openai-api"
	case "anthropic":
		return "anthropic-api"
	case "deepseek":
		return "deepseek-api"
	case "google-gemini", "gemini":
		return "gemini-api"
	case "aws-bedrock", "bedrock":
		return "bedrock"
	case "azure-openai":
		return "azure-openai"
	case "zhipu":
		return "bigmodel"
	case "volcengine-ark":
		return "ark"
	case "moonshot":
		return "moonshot-api"
	case "ollama":
		return "ollama"
	default:
		return ""
	}
}

// observeAI 记录携带 AIInfo 的推理调用事件（KindAI 或携带推理请求体的 KindWeb）。
func (m *Manager) observeAI(ev *model.Event) {
	if ev == nil || ev.AI == nil {
		return
	}
	ai := ev.AI
	t := ev.Time
	now := m.now()
	if t.IsZero() || t.After(now.Add(time.Hour)) || t.Year() < 2000 {
		t = now
	}
	svcID := providerToServiceID(ai.Provider)

	m.mu.Lock()

	flags := append([]string(nil), ai.RiskFlags...)
	riskLvl := ai.RiskLevel
	if riskLvl == "" {
		riskLvl = "none"
	}
	// 与 AI 服务目录策略联动：命中“禁止”类服务时自动追加 policy_deny 风险标签
	if svcID != "" {
		if svc, ok := m.services[svcID]; ok {
			if svc.Policy == PolicyDeny {
				has := false
				for _, f := range flags {
					if f == "policy_deny" {
						has = true
						break
					}
				}
				if !has {
					flags = append(flags, "policy_deny")
				}
				if riskLvl == "none" || riskLvl == "low" {
					riskLvl = "high"
				}
			}
			// 同步计入 AI 服务使用统计（即使未接入 DNS / Zeek，也能反映云 MaaS 与 AI 网关调用量）
			ip := ev.SrcIP
			if ip == "" {
				ip = "127.0.0.1"
			}
			denied := ai.Action == model.ActionDeny || ev.Status == 401 || ev.Status == 403 || ev.Status == 429
			m.recordLocked(t, svcID, ip, func(c *cell) {
				if denied {
					c.denied++
				} else {
					c.conns++
				}
				// 按每 Token 约 4 字节估算上传/下载字节（仅当原始网络字节未记录时辅助统计）
				if ai.PromptTokens > 0 {
					c.up = satAdd(c.up, ai.PromptTokens*4)
				}
				if ai.CompletionTokens > 0 {
					c.down = satAdd(c.down, ai.CompletionTokens*4)
				}
			})
		}
	}

	m.nextSessionID++
	sess := AISession{
		ID:               m.nextSessionID,
		Time:             t,
		SrcIP:            strings.Clone(ev.SrcIP),
		User:             strings.Clone(ai.User),
		APIKeyMask:       strings.Clone(ai.APIKeyMask),
		Provider:         strings.Clone(ai.Provider),
		ServiceID:        svcID,
		Model:            strings.Clone(ai.Model),
		Endpoint:         strings.Clone(ai.Endpoint),
		SessionID:        strings.Clone(ai.SessionID),
		RequestID:        strings.Clone(ai.RequestID),
		PromptTokens:     ai.PromptTokens,
		CompletionTokens: ai.CompletionTokens,
		TotalTokens:      ai.TotalTokens,
		LatencyMS:        ai.LatencyMS,
		Status:           ev.Status,
		Action:           strings.Clone(ai.Action),
		RiskLevel:        riskLvl,
		RiskFlags:        flags,
		PromptPreview:    strings.Clone(ai.PromptPreview),
		Source:           strings.Clone(ev.Source),
	}
	if len(m.sessions) >= maxSessions {
		// 保留最新 80%，平滑淘汰最旧记录，避免每次 append 整片前移
		drop := maxSessions / 5
		copy(m.sessions, m.sessions[drop:])
		m.sessions = m.sessions[:len(m.sessions)-drop]
	}
	m.sessions = append(m.sessions, sess)
	m.dirty = true
	sink := m.sessionSink
	statePath := m.path
	m.mu.Unlock()
	if statePath != "" {
		m.appendSessionJSONL(statePath, sess)
	}
	if sink != nil {
		sink(sess)
	}
}

// summarizeSessions 汇总查询时间范围内的 AI 推理会话、模型排行与最近明细（调用方不持锁）。
func (m *Manager) summarizeSessions(from, to time.Time, ipFilter, svcFilter string, maxList int) (SessionTotals, []ModelRow, []AISession) {
	if m == nil {
		return SessionTotals{}, []ModelRow{}, []AISession{}
	}
	d0, d1 := m.dayOf(from), m.dayOf(to)
	m.mu.Lock()
	snap := append([]AISession(nil), m.sessions...)
	m.mu.Unlock()

	type mAgg struct {
		row    ModelRow
		latSum int64
		latCnt int64
		users  map[string]struct{}
	}
	models := map[string]*mAgg{}
	allUsers := map[string]struct{}{}
	var totals SessionTotals
	var latSum, latCnt int64
	recent := make([]AISession, 0, min(len(snap), maxList))

	for i := len(snap) - 1; i >= 0; i-- {
		s := snap[i]
		d := m.dayOf(s.Time)
		if d < d0 || d > d1 {
			continue
		}
		if ipFilter != "" && s.SrcIP != ipFilter {
			continue
		}
		if svcFilter != "" && s.ServiceID != svcFilter && s.Provider != svcFilter {
			continue
		}
		totals.Calls++
		totals.PromptTokens = satAdd(totals.PromptTokens, s.PromptTokens)
		totals.CompletionTokens = satAdd(totals.CompletionTokens, s.CompletionTokens)
		totals.TotalTokens = satAdd(totals.TotalTokens, s.TotalTokens)
		if len(s.RiskFlags) > 0 || (s.RiskLevel != "" && s.RiskLevel != "none") {
			totals.RiskCalls++
		}
		if s.Action == model.ActionDeny || s.Status == 401 || s.Status == 403 || s.Status == 429 {
			totals.BlockedCalls++
		}
		if s.LatencyMS > 0 {
			latSum += s.LatencyMS
			latCnt++
		}
		uKey := s.User
		if uKey == "" {
			uKey = s.SrcIP
		}
		if uKey != "" {
			allUsers[uKey] = struct{}{}
		}

		mk := s.Provider + "|" + s.Model
		ma := models[mk]
		if ma == nil {
			ma = &mAgg{
				row:   ModelRow{Model: s.Model, Provider: s.Provider, Last: s.Time},
				users: map[string]struct{}{},
			}
			models[mk] = ma
		}
		ma.row.Calls++
		ma.row.PromptTokens = satAdd(ma.row.PromptTokens, s.PromptTokens)
		ma.row.CompletionTokens = satAdd(ma.row.CompletionTokens, s.CompletionTokens)
		ma.row.TotalTokens = satAdd(ma.row.TotalTokens, s.TotalTokens)
		if len(s.RiskFlags) > 0 {
			ma.row.RiskCalls++
		}
		if s.Action == model.ActionDeny || s.Status == 403 || s.Status == 429 {
			ma.row.BlockedCalls++
		}
		if s.LatencyMS > 0 {
			ma.latSum += s.LatencyMS
			ma.latCnt++
		}
		if s.Time.After(ma.row.Last) {
			ma.row.Last = s.Time
		}
		if uKey != "" && len(ma.users) < 2000 {
			ma.users[uKey] = struct{}{}
		}
		if maxList > 0 && len(recent) < maxList {
			recent = append(recent, s)
		}
	}

	totals.Users = len(allUsers)
	totals.Models = len(models)
	if latCnt > 0 {
		totals.AvgLatencyMS = latSum / latCnt
	}
	modelList := make([]ModelRow, 0, len(models))
	for _, ma := range models {
		ma.row.Users = len(ma.users)
		if ma.latCnt > 0 {
			ma.row.AvgLatencyMS = ma.latSum / ma.latCnt
		}
		modelList = append(modelList, ma.row)
	}
	sort.Slice(modelList, func(i, j int) bool {
		if modelList[i].TotalTokens != modelList[j].TotalTokens {
			return modelList[i].TotalTokens > modelList[j].TotalTokens
		}
		if modelList[i].Calls != modelList[j].Calls {
			return modelList[i].Calls > modelList[j].Calls
		}
		return modelList[i].Model < modelList[j].Model
	})
	return totals, modelList, recent
}

// QuerySessions 按模型、供应商、风险标记与关键字检索 AI 推理会话审计记录（按时间倒序）。
func (m *Manager) QuerySessions(q SessionQuery) ([]AISession, int) {
	if m == nil {
		return []AISession{}, 0
	}
	if q.To.IsZero() {
		_, q.To = m.Range("7d")
	}
	if q.From.IsZero() || q.From.After(q.To) {
		q.From = q.To
	}
	if q.Limit <= 0 {
		q.Limit = 200
	}
	d0, d1 := m.dayOf(q.From), m.dayOf(q.To)
	mdl := strings.ToLower(strings.TrimSpace(q.Model))
	prov := strings.ToLower(strings.TrimSpace(q.Provider))
	risk := strings.ToLower(strings.TrimSpace(q.Risk))
	kw := strings.ToLower(strings.TrimSpace(q.Q))

	m.mu.Lock()
	snap := append([]AISession(nil), m.sessions...)
	m.mu.Unlock()

	var out []AISession
	total := 0
	for i := len(snap) - 1; i >= 0; i-- {
		s := snap[i]
		d := m.dayOf(s.Time)
		if d < d0 || d > d1 {
			continue
		}
		if mdl != "" && !strings.Contains(strings.ToLower(s.Model), mdl) {
			continue
		}
		if prov != "" && strings.ToLower(s.Provider) != prov {
			continue
		}
		if risk != "" && risk != "all" {
			if risk == "risky" {
				if len(s.RiskFlags) == 0 && (s.RiskLevel == "" || s.RiskLevel == "none") {
					continue
				}
			} else {
				matched := false
				for _, f := range s.RiskFlags {
					if f == risk {
						matched = true
						break
					}
				}
				if !matched {
					continue
				}
			}
		}
		if kw != "" {
			hay := strings.ToLower(s.SrcIP + " " + s.User + " " + s.Model + " " + s.Provider + " " + s.Endpoint + " " + s.PromptPreview + " " + s.RequestID + " " + s.SessionID + " " + s.Source)
			if !strings.Contains(hay, kw) {
				continue
			}
		}
		total++
		if len(out) < q.Limit {
			out = append(out, s)
		}
	}
	if out == nil {
		out = []AISession{}
	}
	return out, total
}

// SessionMetrics 返回内存中 AI 推理会话审计的轻量级指标汇总（供 Prometheus /metrics 低开销采集）。
func (m *Manager) SessionMetrics() SessionTotals {
	if m == nil {
		return SessionTotals{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var t SessionTotals
	models := map[string]struct{}{}
	for _, s := range m.sessions {
		t.Calls++
		t.PromptTokens += s.PromptTokens
		t.CompletionTokens += s.CompletionTokens
		t.TotalTokens += s.TotalTokens
		if len(s.RiskFlags) > 0 || (s.RiskLevel != "" && s.RiskLevel != "none") {
			t.RiskCalls++
		}
		for _, f := range s.RiskFlags {
			switch f {
			case "secret_leak":
				t.SecretLeaks++
			case "pii_leak":
				t.PIILeaks++
			case "prompt_injection":
				t.PromptInjections++
			case "model_tamper":
				t.ModelTampers++
			}
		}
		if s.Action == model.ActionDeny {
			t.BlockedCalls++
		}
		if s.Model != "" {
			models[s.Provider+"|"+s.Model] = struct{}{}
		}
	}
	t.Models = len(models)
	return t
}
