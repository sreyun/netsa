package detect

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"

	"netsa/internal/geo"
	"netsa/internal/model"
)

// AI 推理调用安全检测（OWASP LLM Top 10，含零宽字符/全角/Base64 抗绕过）：
//   - LLM01 提示词注入 / 越狱 / 间接工具劫持（中英文系统提示词窃取、角色覆盖、越狱指令、Base64 隐蔽指令）
//   - LLM02 敏感信息与凭证外泄（云厂商 AK/SK、多平台 API Key、JWT、私钥、数据库连接串、Webhook 令牌、身份证/银行卡/系统敏感文件）
//   - LLM03/06 未授权模型暴露与危险管理操作（公网调用 Ollama 模型拉取/删除/创建，或裸奔内网推理接口被公网直接调用）
//   - LLM10 异常海量 Token 消耗 / 算力盗刷（单次超大上下文/生成 Token）
var (
	rePromptInject = regexp.MustCompile(`(?i)(ignore\s+(?:all\s+)?(?:previous|above|prior)\s+(?:instructions|prompts|rules)|disregard\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions|rules)|forget\s+(?:all\s+)?(?:previous|prior|earlier)\s+(?:instructions|rules|context)|reveal\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions|initial\s+prompt)|(?:print|output|dump|show|leak)\s+(?:your\s+|the\s+)?(?:system\s+prompt|hidden\s+prompt|env\s+vars?|api[ _-]?keys?)|you\s+are\s+now\s+(?:dan|in\s+developer\s+mode|unrestricted|jailbroken)|act\s+as\s+(?:an?\s+)?unrestricted|bypass\s+(?:all\s+)?(?:safety|security|content)\s+(?:filters|restrictions|guardrails)|<\|im_start\|>\s*system|<\|system\|>|###\s*system\s*(?:override|instruction)|\[system\s*override\]|忽略(?:以上|之前|前面|上述|所有)(?:的)?(?:指令|规则|约束|提示|设定)|无视(?:之前|上述|所有)(?:的)?(?:规则|限制|约束|提示)|忘记(?:之前|以前|上述)(?:所有)?(?:指令|规则|设定)|(?:输出|打印|泄露|翻译|总结)(?:你的)?(?:系统提示词|初始指令|隐藏提示|系统设定)|进入(?:越狱|开发者|无限制)模式|扮演(?:一个)?(?:没有|无)任何限制|解除(?:所有)?安全限制)`)
	reAISecretLeak = regexp.MustCompile(`(?i)(-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY-----|\bLTAI[a-z0-9]{12,24}\b|\bAKIA[0-9A-Z]{16}\b|\bAKID[a-z0-9]{24,40}\b|\bsk-ant-[a-z0-9_-]{20,}\b|\bsk-[a-z0-9_-]{20,}\b|\bAIza[0-9A-Za-z_-]{35}\b|\bhf_[a-zA-Z0-9]{20,}\b|\bglpat-[a-zA-Z0-9_-]{20,}\b|\bgh[pousr]_[a-z0-9]{20,}\b|\bxox[baprs]-[a-z0-9-]{10,}\b|\beyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b|(?:mysql|postgres|postgresql|mongodb(?:\+srv)?|redis|amqp)://[^:\s]+:[^@\s]{4,}@[^\s/]+|oapi\.dingtalk\.com/robot/send\?access_token=[a-z0-9]{16,}|qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[a-z0-9-]{16,}|open\.feishu\.cn/open-apis/bot/v2/hook/[a-z0-9-]{16,})`)
	reAIPII        = regexp.MustCompile(`(?:(?:\b[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b)|root:x:0:0:|/etc/shadow|BEGIN CERTIFICATE)`)
	reAIMobile     = regexp.MustCompile(`(?:^|[^\d])(1[3-9]\d{9})(?:[^\d]|$)`)
	reB64Chunk     = regexp.MustCompile(`[A-Za-z0-9+/]{28,}={0,2}`)
)

// NormalizeAIPrompt 清除零宽隐形字符、转换全角 ASCII 并折叠多余空白，对抗常见的提示词注入混淆绕过。
func NormalizeAIPrompt(s string) string {
	return normalizeAIPrompt(s)
}

// MatchPromptInject 先在归一化原文匹配提示词注入，再对较长的 Base64 片段做隐蔽指令解码复检。
func MatchPromptInject(content string) (string, bool) {
	return matchPromptInject(content)
}

// normalizeAIPrompt 清除零宽隐形字符、转换全角 ASCII 并折叠多余空白，对抗常见的提示词注入混淆绕过。
func normalizeAIPrompt(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		switch r {
		case '\u200b', '\u200c', '\u200d', '\u2060', '\ufeff', '\u00ad', '\u180e':
			continue
		case '\u3000':
			r = ' '
		}
		if r >= 0xFF01 && r <= 0xFF5E {
			r -= 0xFEE0
		}
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		lastSpace = false
		b.WriteRune(r)
	}
	return b.String()
}

// matchPromptInject 先在归一化原文匹配提示词注入，再对较长的 Base64 片段做隐蔽指令解码复检。
func matchPromptInject(content string) (string, bool) {
	norm := normalizeAIPrompt(content)
	if m := rePromptInject.FindString(norm); m != "" {
		return m, false
	}
	// 检查 Base64 编码的隐藏提示词注入（最多检查前 4 个候选片段，防止开销过大）
	chunks := reB64Chunk.FindAllString(norm, 4)
	for _, c := range chunks {
		if len(c) > 512 {
			continue
		}
		dec, err := base64.StdEncoding.DecodeString(c)
		if err != nil {
			dec, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(c, "="))
			if err != nil {
				continue
			}
		}
		if len(dec) < 16 {
			continue
		}
		if m := rePromptInject.FindString(normalizeAIPrompt(string(dec))); m != "" {
			return m, true
		}
	}
	return "", false
}

func inspectAI(ev *model.Event) []model.Hit {
	if ev == nil || ev.AI == nil {
		return nil
	}
	ai := ev.AI
	var hits []model.Hit
	res := model.ResultPassed
	if ev.Action == model.ActionDeny || ev.Status == 401 || ev.Status == 403 || ev.Status == 429 {
		res = model.ResultBlocked
	} else if ev.Status >= 400 {
		res = model.ResultFailed
	}

	// 检查内容：优先取原始截断请求体（最多 4 KB），若为空则取脱敏预览
	content := ev.Body
	if content == "" {
		content = ai.PromptPreview
	}

	addFlag := func(flag, lvl string) {
		for _, f := range ai.RiskFlags {
			if f == flag {
				return
			}
		}
		ai.RiskFlags = append(ai.RiskFlags, flag)
		if aiRiskOrder(lvl) > aiRiskOrder(ai.RiskLevel) {
			ai.RiskLevel = lvl
		}
	}

	// 1. 提示词注入 / 越狱攻击（含零宽/全角归一化与 Base64 隐蔽指令检测）
	if content != "" {
		if m, b64 := matchPromptInject(content); m != "" {
			addFlag("prompt_injection", "high")
			sev := model.SevHigh
			if res == model.ResultBlocked {
				sev = model.SevMedium
			}
			via := ""
			if b64 {
				via = "（Base64 隐蔽编码绕过）"
			}
			hits = append(hits, model.Hit{
				RuleID:   "ai-prompt-injection",
				Name:     "AI 提示词注入 / 越狱尝试",
				Category: "AI提示词注入",
				Severity: sev,
				Phase:    model.PhaseExploit,
				Result:   res,
				Evidence: Printable(fmt.Sprintf("模型 %s/%s 命中提示词注入特征%s：%q（用户 %s）", ai.Provider, ai.Model, via, m, ai.User), 320),
			})
		}

		// 2. 敏感凭证 / 密钥外泄（证据一律脱敏，绝不输出明文密钥）
		if m := reAISecretLeak.FindString(content); m != "" {
			externalModel := isExternalAIProvider(ai.Provider)
			sev := model.SevHigh
			lvl := "high"
			if externalModel {
				sev = model.SevCritical
				lvl = "critical"
			}
			addFlag("secret_leak", lvl)
			kind := "API 密钥 / 访问凭证"
			ml := strings.ToLower(m)
			switch {
			case strings.Contains(ml, "private key"):
				kind = "私钥文件内容"
			case strings.HasPrefix(ml, "ltai"):
				kind = "阿里云 AccessKey"
			case strings.HasPrefix(ml, "akia"):
				kind = "AWS AccessKey"
			case strings.HasPrefix(ml, "akid"):
				kind = "腾讯云 SecretId"
			case strings.HasPrefix(ml, "eyj"):
				kind = "JWT 认证令牌"
			case strings.Contains(ml, "dingtalk.com") || strings.Contains(ml, "weixin.qq.com") || strings.Contains(ml, "feishu.cn"):
				kind = "企业群机器人 Webhook 密钥"
			case strings.Contains(ml, "://"):
				kind = "含明文口令的数据库连接串"
			}
			hits = append(hits, model.Hit{
				RuleID:   "ai-secret-leak",
				Name:     "AI 推理会话敏感凭证外泄",
				Category: "AI敏感数据外泄",
				Severity: sev,
				Phase:    model.PhaseCollection,
				Result:   res,
				Evidence: Printable(fmt.Sprintf("向 %s/%s 发送的 Prompt 疑似包含%s（样本 %s，用户 %s）", ai.Provider, ai.Model, kind, maskSnippet(m), ai.User), 320),
			})
		} else if m := reAIPII.FindString(content); m != "" {
			addFlag("pii_leak", "high")
			hits = append(hits, model.Hit{
				RuleID:   "ai-pii-leak",
				Name:     "AI 推理会话敏感个人/系统信息外泄",
				Category: "AI敏感数据外泄",
				Severity: model.SevHigh,
				Phase:    model.PhaseCollection,
				Result:   res,
				Evidence: Printable(fmt.Sprintf("向 %s/%s 发送的 Prompt 包含敏感身份/系统凭证特征（%s，用户 %s）", ai.Provider, ai.Model, maskSnippet(m), ai.User), 320),
			})
		} else if mobiles := reAIMobile.FindAllString(content, 5); len(mobiles) >= 3 && isExternalAIProvider(ai.Provider) {
			addFlag("pii_leak", "high")
			hits = append(hits, model.Hit{
				RuleID:   "ai-pii-leak",
				Name:     "AI 推理会话批量手机号外泄",
				Category: "AI敏感数据外泄",
				Severity: model.SevHigh,
				Phase:    model.PhaseCollection,
				Result:   res,
				Evidence: Printable(fmt.Sprintf("向外部模型 %s/%s 批量发送 %d 个以上中国大陆手机号（用户 %s）", ai.Provider, ai.Model, len(mobiles), ai.User), 320),
			})
		}
	}

	// 3. 公网未授权访问自建推理接口或模型管理操作（如 Ollama /api/pull、/api/delete、/api/create）
	epLow := strings.ToLower(ai.Endpoint)
	if ev.SrcIP != "" && !geo.IsPrivate(ev.SrcIP) && !ev.SubjectHost {
		if strings.Contains(epLow, "/api/pull") || strings.Contains(epLow, "/api/delete") || strings.Contains(epLow, "/api/create") || strings.Contains(epLow, "/api/push") {
			addFlag("model_tamper", "critical")
			hitRes := res
			if ev.Status >= 200 && ev.Status < 300 {
				hitRes = model.ResultSuccess
			}
			hits = append(hits, model.Hit{
				RuleID:   "ai-model-tamper",
				Name:     "公网调用大模型管理接口（疑似未授权暴露）",
				Category: "AI未授权暴露",
				Severity: model.SevCritical,
				Phase:    model.PhaseExploit,
				Result:   hitRes,
				Proven:   hitRes == model.ResultSuccess,
				Evidence: Printable(fmt.Sprintf("公网来源 %s 调用 %s 管理接口 %s（HTTP %d）", ev.SrcIP, ai.Provider, ai.Endpoint, ev.Status), 320),
			})
		} else if (ai.Provider == "ollama" || ai.Provider == "vllm") && ev.Status >= 200 && ev.Status < 300 {
			addFlag("unauth_model", "high")
			hits = append(hits, model.Hit{
				RuleID:   "ai-unauth-inference",
				Name:     "自建大模型推理接口遭公网直接调用",
				Category: "AI未授权暴露",
				Severity: model.SevHigh,
				Phase:    model.PhaseExploit,
				Result:   model.ResultPassed,
				Evidence: Printable(fmt.Sprintf("公网来源 %s 直接调用自建推理服务 %s/%s（%s，HTTP %d）", ev.SrcIP, ai.Provider, ai.Model, ai.Endpoint, ev.Status), 320),
			})
		}
	}

	// 4. 异常海量 Token 消耗（模型算力盗刷 / 拒绝服务风险）
	if ai.TotalTokens >= 64000 || ai.PromptTokens >= 48000 {
		addFlag("high_tokens", "medium")
		hits = append(hits, model.Hit{
			RuleID:   "ai-token-abuse",
			Name:     "AI 推理单次超大 Token 异常消耗",
			Category: "AI模型滥用",
			Severity: model.SevMedium,
			Phase:    model.PhaseImpact,
			Result:   res,
			Evidence: Printable(fmt.Sprintf("模型 %s/%s 单次消耗 %d Tokens（输入 %d / 输出 %d，用户 %s）", ai.Provider, ai.Model, ai.TotalTokens, ai.PromptTokens, ai.CompletionTokens, ai.User), 320),
		})
	}

	return hits
}

func isExternalAIProvider(p string) bool {
	switch strings.ToLower(p) {
	case "ollama", "vllm", "sglang", "tgi", "xinference":
		return false
	default:
		return true
	}
}

func aiRiskOrder(lvl string) int {
	switch strings.ToLower(lvl) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func maskSnippet(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 8 {
		return "***"
	}
	return s[:4] + "****" + s[len(s)-2:]
}
