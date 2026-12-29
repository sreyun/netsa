package detect

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"netsa/internal/model"
)

// SequenceEngine 是轻量级跨事件时序因果关联引擎（EQL-Lite）：
// 按实体键（攻击源 IP / 主机 / 账号）在滑动时间窗内追踪多阶段行为转移，捕获单一规则容易忽略的组合入侵链。
type SequenceEngine struct {
	mu     sync.Mutex
	states map[string]*seqState
}

type seqState struct {
	updated       time.Time
	authFails     int
	authFailAt    time.Time
	authSuccessAt time.Time
	webExploitAt  time.Time
	webExploitEv  string
	privEscAt     time.Time
	aiInjectAt    time.Time
	reconAt       time.Time
	bolaAt        time.Time
	fired         map[string]time.Time
}

const (
	maxSeqEntities = 16384
	seqStateTTL    = 30 * time.Minute
	seqCooldown    = 15 * time.Minute
)

// NewSequenceEngine 创建跨事件时序关联引擎。
func NewSequenceEngine() *SequenceEngine {
	return &SequenceEngine{states: map[string]*seqState{}}
}

// Observe 消费当前事件与前置规则命中，输出跨事件时序关联产生的高置信组合告警。
func (se *SequenceEngine) Observe(ev *model.Event, hits []model.Hit) []model.Hit {
	if se == nil || ev == nil {
		return nil
	}
	key := ev.SrcIP
	if ev.SubjectHost && ev.DstIP != "" {
		key = ev.DstIP
	}
	if key == "" {
		key = ev.Host
	}
	if key == "" {
		return nil
	}
	now := ev.Time
	if now.IsZero() {
		now = time.Now()
	}

	se.mu.Lock()
	defer se.mu.Unlock()
	st := se.states[key]
	if st == nil && len(se.states) >= maxSeqEntities {
		for k, s := range se.states {
			if now.Sub(s.updated) > seqStateTTL {
				delete(se.states, k)
			}
		}
		// 泛洪兜底：清理过期后仍满时批量淘汰部分槽位，防止伪造源 IP 耗尽内存
		if len(se.states) >= maxSeqEntities {
			evict := maxSeqEntities / 8
			for k := range se.states {
				delete(se.states, k)
				evict--
				if evict <= 0 {
					break
				}
			}
		}
	}
	if st == nil || now.Sub(st.updated) > seqStateTTL {
		st = &seqState{fired: map[string]time.Time{}}
		se.states[key] = st
	}
	st.updated = now

	canFire := func(ruleID string) bool {
		if last, ok := st.fired[ruleID]; ok && now.Sub(last) < seqCooldown {
			return false
		}
		st.fired[ruleID] = now
		return true
	}

	var out []model.Hit

	// 1. 记录阶段标志位
	if ev.Kind == model.KindAuth {
		if ev.Action == model.ActionDeny {
			if now.Sub(st.authFailAt) > 10*time.Minute {
				st.authFails = 0
			}
			st.authFails++
			st.authFailAt = now
		} else if ev.Action == model.ActionAllow {
			st.authSuccessAt = now
		}
	}

	for _, h := range hits {
		switch {
		case h.Phase == model.PhaseRecon:
			st.reconAt = now
		case h.RuleID == "ai-prompt-injection":
			st.aiInjectAt = now
		case h.RuleID == "api-bola-idor":
			st.bolaAt = now
		case h.Phase == model.PhaseExploit && h.Severity >= model.SevHigh && ev.Kind == model.KindWeb:
			st.webExploitAt = now
			st.webExploitEv = h.Name
		case strings.Contains(h.Name, "提权") || strings.Contains(h.RuleID, "sudo") || strings.Contains(h.RuleID, "priv"):
			st.privEscAt = now
		}
	}

	// 序列 1：暴力破解失败 >= 5 -> 认证成功 -> 15 分钟内出现高危进程/提权/横向移动
	if !st.authSuccessAt.IsZero() && st.authFails >= 5 && now.Sub(st.authSuccessAt) <= 15*time.Minute {
		for _, h := range hits {
			if (ev.Kind == model.KindProcess || h.Phase == model.PhasePersistence || strings.Contains(h.Category, "横向")) && h.Severity >= model.SevHigh {
				if canFire("seq-brute-success-lateral") {
					out = append(out, model.Hit{
						RuleID:   "seq-brute-success-lateral",
						Name:     "时序关联：爆破登录后迅速执行高危操作/横向移动",
						Category: "失陷组合攻击",
						Severity: model.SevCritical,
						Phase:    model.PhasePersistence,
						Result:   model.ResultSuccess,
						Proven:   true,
						Evidence: Printable(fmt.Sprintf("实体 %s 先触发 %d 次认证失败后登录成功，并在 %s 内触发 %s", key, st.authFails, now.Sub(st.authSuccessAt).Round(time.Second), h.Name), 300),
					})
				}
				break
			}
		}
	}

	// 序列 2：高危 Web 漏洞利用 -> 15 分钟内出现 WebShell / 命令执行
	if !st.webExploitAt.IsZero() && now.Sub(st.webExploitAt) <= 15*time.Minute {
		for _, h := range hits {
			if (h.Category == "WebShell" || h.RuleID == "sigma-proc-web-spawn-shell" || strings.Contains(h.RuleID, "webshell")) && h.RuleID != "seq-web-exploit-webshell" {
				if canFire("seq-web-exploit-webshell") {
					out = append(out, model.Hit{
						RuleID:   "seq-web-exploit-webshell",
						Name:     "时序关联：Web 漏洞利用后疑似植入 WebShell",
						Category: "失陷组合攻击",
						Severity: model.SevCritical,
						Phase:    model.PhasePersistence,
						Result:   model.ResultSuccess,
						Proven:   true,
						Evidence: Printable(fmt.Sprintf("来源 %s 在命中「%s」后 %s 内触发「%s」", key, st.webExploitEv, now.Sub(st.webExploitAt).Round(time.Second), h.Name), 300),
					})
				}
				break
			}
		}
	}

	// 序列 3：AI 提示词注入 -> 10 分钟内触发密钥/PII 外泄或系统提示词泄露
	if !st.aiInjectAt.IsZero() && now.Sub(st.aiInjectAt) <= 10*time.Minute {
		for _, h := range hits {
			if h.RuleID == "ai-secret-leak" || h.RuleID == "ai-pii-leak" {
				if canFire("seq-ai-inject-exfil") {
					out = append(out, model.Hit{
						RuleID:   "seq-ai-inject-exfil",
						Name:     "时序关联：AI 提示词注入后伴随敏感凭证/数据外泄",
						Category: "AI复合攻击",
						Severity: model.SevCritical,
						Phase:    model.PhaseCollection,
						Result:   model.ResultSuccess,
						Proven:   true,
						Evidence: Printable(fmt.Sprintf("主体 %s 在触发提示词注入后 %s 内伴随「%s」", key, now.Sub(st.aiInjectAt).Round(time.Second), h.Name), 300),
					})
				}
				break
			}
		}
	}

	// 序列 4：提权操作 -> 15 分钟内清除日志/停用安全代理/留后门
	if !st.privEscAt.IsZero() && now.Sub(st.privEscAt) <= 15*time.Minute {
		for _, h := range hits {
			if strings.Contains(h.Name, "清除") || strings.Contains(h.Name, "停用") || strings.Contains(h.Name, "公钥后门") || strings.Contains(h.Name, "防篡改") {
				if canFire("seq-privesc-evasion") {
					out = append(out, model.Hit{
						RuleID:   "seq-privesc-evasion",
						Name:     "时序关联：提权后清除审计日志或关闭安全防护",
						Category: "失陷组合攻击",
						Severity: model.SevCritical,
						Phase:    model.PhasePersistence,
						Result:   model.ResultSuccess,
						Proven:   true,
						Evidence: Printable(fmt.Sprintf("主机 %s 在提权操作后 %s 内出现防御规避行为「%s」", key, now.Sub(st.privEscAt).Round(time.Second), h.Name), 300),
					})
				}
				break
			}
		}
	}

	// 序列 5：API 越权遍历（BOLA）-> 10 分钟内伴随大字节数据外传
	if !st.bolaAt.IsZero() && now.Sub(st.bolaAt) <= 10*time.Minute && ev.Bytes >= 512*1024 && ev.Status == 200 {
		if canFire("seq-api-bola-exfil") {
			out = append(out, model.Hit{
				RuleID:   "seq-api-bola-exfil",
				Name:     "时序关联：API 越权对象遍历后伴随大体积数据外传",
				Category: "数据窃取",
				Severity: model.SevCritical,
				Phase:    model.PhaseCollection,
				Result:   model.ResultSuccess,
				Proven:   true,
				Evidence: Printable(fmt.Sprintf("客户端 %s 在触发 API BOLA 遍历后获取 %d KB 响应数据（%s）", key, ev.Bytes/1024, ev.URI), 300),
			})
		}
	}

	return out
}
