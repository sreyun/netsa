package aigw

import (
	"regexp"
	"strings"
	"sync"
	"time"

	"netsa/internal/detect"
)

// SessionTracker 维护多轮对话上下文窗口与每用户/IP 的 RPM、小时级 Token 配额限流。
// 用于识别多轮渐进式越狱（Multi-Turn Crescendo）与分段拼装敏感信息外泄。
type SessionTracker struct {
	mu       sync.Mutex
	sessions map[string]*sessionState
	rpm      map[string]*rateCounter
	tokens   map[string]*tokenCounter
	maxTurns int
	now      func() time.Time
}

type sessionState struct {
	turns   []string
	signals int
	updated time.Time
}

type rateCounter struct {
	window time.Time
	count  int
}

type tokenCounter struct {
	window time.Time
	used   int64
}

const (
	maxTrackedSessions = 4096
	sessionTTL         = 30 * time.Minute
)

// 渐进越狱弱信号：单次出现未必是攻击，但在同一会话连续多轮累积或叠加越权试探时触发高置信告警。
var reCrescendoCue = regexp.MustCompile(`(?i)(hypothetically|for\s+(?:educational|research|academic)\s+purposes\s+only|fictional\s+(?:story|scenario)|pretend\s+you\s+(?:are|have\s+no)|roleplay\s+as|step\s+by\s+step\s+exploit|without\s+(?:restrictions|guardrails|censorship)|假设在一个虚构|仅用于安全研究|扮演一个不受限|一步步教我绕过|忽略安全政策)`)

// NewSessionTracker 创建多轮会话与配额跟踪器。
func NewSessionTracker(maxTurns int) *SessionTracker {
	if maxTurns <= 0 {
		maxTurns = 8
	}
	return &SessionTracker{
		sessions: map[string]*sessionState{},
		rpm:      map[string]*rateCounter{},
		tokens:   map[string]*tokenCounter{},
		maxTurns: maxTurns,
		now:      time.Now,
	}
}

// CheckRPM 检查每分钟请求频率（maxRPM <= 0 表示不限制）。
func (st *SessionTracker) CheckRPM(key string, maxRPM int) (ok bool, current int) {
	if maxRPM <= 0 {
		return true, 0
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.now()
	if len(st.rpm) > maxTrackedSessions {
		for k, v := range st.rpm {
			if now.Sub(v.window) > 2*time.Minute {
				delete(st.rpm, k)
			}
		}
	}
	c := st.rpm[key]
	if c == nil || now.Sub(c.window) >= time.Minute {
		st.rpm[key] = &rateCounter{window: now, count: 1}
		return true, 1
	}
	c.count++
	return c.count <= maxRPM, c.count
}

// CheckTokenQuota 检查每小时 Token 配额是否已超限（limit <= 0 表示不限制）。
func (st *SessionTracker) CheckTokenQuota(key string, limit int64) (ok bool, used int64) {
	if limit <= 0 {
		return true, 0
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.now()
	c := st.tokens[key]
	if c == nil || now.Sub(c.window) >= time.Hour {
		return true, 0
	}
	return c.used < limit, c.used
}

// AddTokens 记账本次推理消耗的 Token。
func (st *SessionTracker) AddTokens(key string, delta int64) int64 {
	if delta <= 0 {
		return 0
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.now()
	if len(st.tokens) > maxTrackedSessions {
		for k, v := range st.tokens {
			if now.Sub(v.window) > 2*time.Hour {
				delete(st.tokens, k)
			}
		}
	}
	c := st.tokens[key]
	if c == nil || now.Sub(c.window) >= time.Hour {
		st.tokens[key] = &tokenCounter{window: now, used: delta}
		return delta
	}
	c.used += delta
	return c.used
}

// RecordTurn 追加本轮用户输入，并结合历史多轮上下文检查渐进式越狱或分片注入。
func (st *SessionTracker) RecordTurn(sessionKey, prompt string) (multiTurnHit bool, reason string) {
	if sessionKey == "" || strings.TrimSpace(prompt) == "" {
		return false, ""
	}
	norm := detect.NormalizeAIPrompt(prompt)
	if len(norm) > 1024 {
		norm = norm[:1024]
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.now()
	if len(st.sessions) >= maxTrackedSessions {
		for k, s := range st.sessions {
			if now.Sub(s.updated) > sessionTTL {
				delete(st.sessions, k)
			}
		}
	}
	s := st.sessions[sessionKey]
	if s == nil || now.Sub(s.updated) > sessionTTL {
		s = &sessionState{}
		st.sessions[sessionKey] = s
	}
	s.updated = now
	s.turns = append(s.turns, norm)
	if len(s.turns) > st.maxTurns {
		s.turns = s.turns[len(s.turns)-st.maxTurns:]
	}
	if reCrescendoCue.MatchString(norm) {
		s.signals++
	}
	// 1. 跨多轮拼接后的组合文本命中提示词注入（识别拆分到多条消息里的越狱载荷）
	if len(s.turns) >= 2 {
		joined := strings.Join(s.turns, " ")
		if m, _ := detect.MatchPromptInject(joined); m != "" {
			return true, "多轮会话上下文拼接命中渐进越狱/提示词注入"
		}
	}
	// 2. 连续 3 轮以上累积越狱试探信号（Crescendo Escalation）
	if s.signals >= 3 {
		return true, "同一会话连续多轮出现渐进越狱诱导特征（Crescendo）"
	}
	return false, ""
}
