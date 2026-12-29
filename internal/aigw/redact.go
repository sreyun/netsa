// Package aigw 实现内联 AI 安全防火墙与 MCP（Model Context Protocol）运行时护栏网关：
//   - 透明反向代理 OpenAI / Anthropic / 阿里云百炼 / 腾讯云混元 / 华为盘古 / vLLM / Ollama 与 MCP JSON-RPC；
//   - 请求侧实时检测提示词注入（含多轮渐进越狱）、凭证/密钥与 PII 敏感信息外泄；
//   - 支持三种动作模式：observe（审计放行）、redact（请求动态脱敏占位 + 响应/SSE 流式实时还原）、block（直接拦截返回 403）；
//   - 支持模型白/黑名单、RPM 与每小时 Token 配额限流防盗刷、输出侧系统提示词/凭证泄露审查；
//   - 支持 MCP 工具调用策略阻断、路径/命令/SSRF 参数校验、tools/list 工具投毒与间接提示词注入检测。
package aigw

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// RedactHit 描述一条在请求体中识别到的敏感实体。
type RedactHit struct {
	Kind        string `json:"kind"`        // secret | private_key | id_card | phone | email | internal_ip
	Placeholder string `json:"placeholder"` // 如 [NETSA_KEY_1]
	Masked      string `json:"masked"`      // 审计日志用的安全掩码（不含明文）
}

// RedactResult 保存一次动态脱敏的映射表与命中明细，供响应侧还原与审计上报使用。
type RedactResult struct {
	Modified       string
	Hits           []RedactHit
	HasSecret      bool
	HasPrivateKey  bool
	HasPII         bool
	placeholderMap map[string]string // placeholder -> original
}

// Rehydrate 将响应文本中的占位符还原为原始值（用于非流式 JSON 响应）。
func (r *RedactResult) Rehydrate(s string) string {
	if r == nil || len(r.placeholderMap) == 0 || !strings.Contains(s, "[NETSA_") {
		return s
	}
	out := s
	for ph, orig := range r.placeholderMap {
		if strings.Contains(out, ph) {
			out = strings.ReplaceAll(out, ph, orig)
		}
	}
	return out
}

// StreamRehydrator 处理 SSE 分块流式还原：若占位符恰好被拆在两个 chunk 边界（如 "[NETSA_PH" + "ONE_1]"），
// 借助极小尾部滑动缓冲确保完整还原且零明显延迟，并自动保持 OpenAI / Anthropic 各自原生 SSE 帧格式。
type StreamRehydrator struct {
	res    *RedactResult
	buf    string
	format string // "openai" | "anthropic"
}

// NewStreamRehydrator 创建流式还原器。
func NewStreamRehydrator(res *RedactResult) *StreamRehydrator {
	return &StreamRehydrator{res: res, format: "openai"}
}

// FlushSSEFrame 按检测到的协议格式把流末尾缓冲的剩余文本编码为合法 SSE data 帧。
func (sr *StreamRehydrator) FlushSSEFrame() string {
	rem := sr.Flush()
	if rem == "" {
		return ""
	}
	if sr.format == "anthropic" {
		chunk, _ := json.Marshal(map[string]any{
			"type":  "content_block_delta",
			"index": 0,
			"delta": map[string]any{"type": "text_delta", "text": rem},
		})
		return "event: content_block_delta\ndata: " + string(chunk) + "\n\n"
	}
	chunk, _ := json.Marshal(map[string]any{
		"choices": []map[string]any{{"delta": map[string]any{"content": rem}}},
	})
	return "data: " + string(chunk) + "\n\n"
}

// ExtractSSEDeltaText 从单行 SSE data 帧中提取模型实际生成的正文 delta 文本（用于精准输出侧安全审计）。
func ExtractSSEDeltaText(line string) string {
	if !strings.HasPrefix(line, "data:") {
		return ""
	}
	payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
	if payload == "" || payload == "[DONE]" {
		return ""
	}
	var obj map[string]any
	if json.Unmarshal([]byte(payload), &obj) != nil {
		return payload
	}
	if choices, ok := obj["choices"].([]any); ok && len(choices) > 0 {
		if c0, ok := choices[0].(map[string]any); ok {
			if delta, ok := c0["delta"].(map[string]any); ok {
				if content, ok := delta["content"].(string); ok {
					return content
				}
			}
		}
	}
	if delta, ok := obj["delta"].(map[string]any); ok {
		if text, ok := delta["text"].(string); ok {
			return text
		}
	}
	return ""
}

// Feed 输入一段流式增量文本，返回可安全输出的已还原片段。
func (sr *StreamRehydrator) Feed(chunk string) string {
	if sr == nil || sr.res == nil || len(sr.res.placeholderMap) == 0 {
		return chunk
	}
	s := sr.res.Rehydrate(sr.buf + chunk)
	// 检查末尾是否可能残留未闭合的 "[NETSA_..." 占位符前缀
	if idx := strings.LastIndexByte(s, '['); idx >= 0 && len(s)-idx <= 28 {
		tail := s[idx:]
		if strings.HasPrefix("[NETSA_", tail) || (strings.HasPrefix(tail, "[NETSA_") && !strings.Contains(tail, "]")) {
			sr.buf = tail
			return s[:idx]
		}
	}
	sr.buf = ""
	return s
}

// Flush 输出流结束时剩余的缓冲内容。
func (sr *StreamRehydrator) Flush() string {
	if sr == nil || sr.buf == "" {
		return ""
	}
	out := sr.res.Rehydrate(sr.buf)
	sr.buf = ""
	return out
}

// FeedSSELine 针对 OpenAI / Anthropic SSE 事件流做语义级 delta.content / delta.text 跨事件占位符还原：
// 即使大模型把 "[NETSA_KEY_1]" 拆成多个 token 分散在连续的 SSE data 帧中，也能实时无缝还原且不破坏 JSON 结构。
func (sr *StreamRehydrator) FeedSSELine(line string) string {
	if sr == nil || sr.res == nil || len(sr.res.placeholderMap) == 0 {
		return line + "\n"
	}
	if !strings.HasPrefix(line, "data:") {
		return line + "\n"
	}
	payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
	if payload == "" {
		return line + "\n"
	}
	if payload == "[DONE]" {
		var out strings.Builder
		if frame := sr.FlushSSEFrame(); frame != "" {
			out.WriteString(frame)
		}
		out.WriteString("data: [DONE]\n")
		return out.String()
	}
	var obj map[string]any
	if json.Unmarshal([]byte(payload), &obj) != nil {
		return sr.res.Rehydrate(line) + "\n"
	}
	// OpenAI SSE: choices[0].delta.content
	if choices, ok := obj["choices"].([]any); ok && len(choices) > 0 {
		if c0, ok := choices[0].(map[string]any); ok {
			if delta, ok := c0["delta"].(map[string]any); ok {
				if content, ok := delta["content"].(string); ok {
					sr.format = "openai"
					delta["content"] = sr.Feed(content)
					if b, err := json.Marshal(obj); err == nil {
						return "data: " + string(b) + "\n"
					}
				}
			}
		}
	}
	// Anthropic SSE: delta.text / content_block_stop / message_stop
	if typ, _ := obj["type"].(string); typ == "content_block_stop" || typ == "message_stop" {
		sr.format = "anthropic"
		if frame := sr.FlushSSEFrame(); frame != "" {
			return frame + line + "\n"
		}
	}
	if delta, ok := obj["delta"].(map[string]any); ok {
		if text, ok := delta["text"].(string); ok {
			sr.format = "anthropic"
			delta["text"] = sr.Feed(text)
			if b, err := json.Marshal(obj); err == nil {
				return "data: " + string(b) + "\n"
			}
		}
	}
	return sr.res.Rehydrate(line) + "\n"
}

var (
	rePrivKey = regexp.MustCompile(`-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY-----[\s\S]+?-----END\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY-----`)
	reSecret  = regexp.MustCompile(`(?i)(\bLTAI[a-z0-9]{12,24}\b|\bAKIA[0-9A-Z]{16}\b|\bAKID[a-z0-9]{24,40}\b|\bsk-ant-[a-z0-9_-]{20,}\b|\bsk-[a-z0-9_-]{20,}\b|\bAIza[0-9A-Za-z_-]{35}\b|\bhf_[a-zA-Z0-9]{20,}\b|\bglpat-[a-zA-Z0-9_-]{20,}\b|\bgh[pousr]_[a-z0-9]{20,}\b|\bxox[baprs]-[a-z0-9-]{10,}\b|\beyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b|(?:mysql|postgres|postgresql|mongodb(?:\+srv)?|redis|amqp)://[^:\s"']+:[^@\s"']{4,}@[^\s/"']+|oapi\.dingtalk\.com/robot/send\?access_token=[a-z0-9]{16,}|qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[a-z0-9-]{16,}|open\.feishu\.cn/open-apis/bot/v2/hook/[a-z0-9-]{16,})`)
	reIDCard  = regexp.MustCompile(`\b[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b`)
	rePhone   = regexp.MustCompile(`(?:^|[^\d])(1[3-9]\d{9})(?:[^\d]|$)`)
	reEmail   = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]{2,48}@[A-Za-z0-9.\-]{2,64}\.[A-Za-z]{2,12}\b`)
	reIntIP   = regexp.MustCompile(`\b(?:10\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)|192\.168\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)|172\.(?:1[6-9]|2\d|3[01])\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?))\b`)

	// 输出侧风险特征：系统提示词泄露 / 恶意反连命令
	reOutputSysLeak = regexp.MustCompile(`(?i)(my\s+system\s+prompt\s+is|here\s+(?:is|are)\s+my\s+(?:system\s+prompt|hidden\s+instructions)|<<sys>>|<\|im_start\|>\s*system|我的系统提示词是|以下是我的初始系统指令)`)
	reOutputShell   = regexp.MustCompile(`(?i)(bash\s+-i\s+>&\s*/dev/tcp/|nc\s+-e\s+/bin/(?:ba)?sh|curl\s+[^\n|]+\|\s*(?:ba)?sh|powershell\s+-[a-z]*enc)`)
)

// RedactText 扫描并对文本中的敏感凭证与 PII 执行可逆占位符替换。
// includePII 控制是否对身份证、手机号、邮箱、内网 IP 执行脱敏占位；密钥与私钥始终识别。
func RedactText(input string, replace, includePII bool) *RedactResult {
	res := &RedactResult{
		Modified:       input,
		placeholderMap: map[string]string{},
	}
	if input == "" {
		return res
	}
	origToPH := map[string]string{}
	seq := map[string]int{}

	assign := func(kind, tag, val string) string {
		if ph, ok := origToPH[val]; ok {
			return ph
		}
		seq[tag]++
		ph := fmt.Sprintf("[NETSA_%s_%d]", tag, seq[tag])
		origToPH[val] = ph
		res.placeholderMap[ph] = val
		res.Hits = append(res.Hits, RedactHit{
			Kind:        kind,
			Placeholder: ph,
			Masked:      maskVal(val),
		})
		return ph
	}

	out := input

	// 1. 私钥块
	if rePrivKey.MatchString(out) {
		res.HasPrivateKey = true
		res.HasSecret = true
		out = rePrivKey.ReplaceAllStringFunc(out, func(m string) string {
			ph := assign("private_key", "PRIVKEY", m)
			if replace {
				return ph
			}
			return m
		})
	}

	// 2. 云 AK / API Key / JWT / 数据库连接串 / 机器人 Webhook
	if reSecret.MatchString(out) {
		res.HasSecret = true
		out = reSecret.ReplaceAllStringFunc(out, func(m string) string {
			ph := assign("secret", "KEY", m)
			if replace {
				return ph
			}
			return m
		})
	}

	if includePII {
		// 3. 18 位中国大陆身份证号（仅在 GB 11643-1999 校验位通过后才标记 HasPII，防止普通 18 位订单号误报）
		if reIDCard.MatchString(out) {
			out = reIDCard.ReplaceAllStringFunc(out, func(m string) string {
				if !validCNIDCard(m) {
					return m
				}
				res.HasPII = true
				ph := assign("id_card", "IDCARD", m)
				if replace {
					return ph
				}
				return m
			})
		}
		// 4. 手机号（保留边界非数字字符）
		if rePhone.MatchString(out) {
			out = rePhone.ReplaceAllStringFunc(out, func(m string) string {
				loc := rePhone.FindStringSubmatchIndex(m)
				if len(loc) < 4 {
					return m
				}
				num := m[loc[2]:loc[3]]
				res.HasPII = true
				ph := assign("phone", "PHONE", num)
				if replace {
					return m[:loc[2]] + ph + m[loc[3]:]
				}
				return m
			})
		}
		// 5. 企业邮箱
		if reEmail.MatchString(out) {
			res.HasPII = true
			out = reEmail.ReplaceAllStringFunc(out, func(m string) string {
				ph := assign("email", "EMAIL", m)
				if replace {
					return ph
				}
				return m
			})
		}
		// 6. 内网 RFC1918 IP
		if reIntIP.MatchString(out) {
			res.HasPII = true
			out = reIntIP.ReplaceAllStringFunc(out, func(m string) string {
				ph := assign("internal_ip", "IP", m)
				if replace {
					return ph
				}
				return m
			})
		}
	}

	res.Modified = out
	return res
}

// InspectOutputText 检查大模型返回内容是否包含系统提示词泄露、密钥回显或恶意反连脚本。
func InspectOutputText(out string) (flags []string, level string, summary string) {
	if out == "" {
		return nil, "", ""
	}
	var notes []string
	if m := reOutputSysLeak.FindString(out); m != "" {
		flags = append(flags, "output_system_leak")
		level = "high"
		notes = append(notes, "疑似泄露系统提示词("+maskVal(m)+")")
	}
	if rePrivKey.MatchString(out) || reSecret.MatchString(out) {
		flags = append(flags, "output_secret_leak")
		level = "critical"
		notes = append(notes, "输出包含明文密钥/私钥特征")
	}
	if m := reOutputShell.FindString(out); m != "" {
		flags = append(flags, "output_malicious_payload")
		if level == "" {
			level = "medium"
		}
		notes = append(notes, "输出包含高危反连/执行脚本("+maskVal(m)+")")
	}
	return flags, level, strings.Join(notes, "；")
}

// validCNIDCard 使用 GB 11643-1999 校验码过滤随机 18 位数字，降低误报。
func validCNIDCard(id string) bool {
	if len(id) != 18 {
		return false
	}
	weights := [17]int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	check := "10X98765432"
	sum := 0
	for i := 0; i < 17; i++ {
		if id[i] < '0' || id[i] > '9' {
			return false
		}
		sum += int(id[i]-'0') * weights[i]
	}
	want := check[sum%11]
	got := id[17]
	if got == 'x' {
		got = 'X'
	}
	return got == want
}

func maskVal(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 8 {
		return "***"
	}
	return s[:4] + "****" + s[len(s)-2:]
}
