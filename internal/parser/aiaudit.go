package parser

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"

	"netsa/internal/model"
)

// AIAudit 解析企业级 AI 网关、自建推理服务与主流云平台的大模型推理会话审计日志：
//   - 阿里云百炼（DashScope / Bailian）SLS / 网关审计日志
//   - 腾讯云混元（Hunyuan） / TI 平台 CLS / 网关审计日志
//   - 华为云 ModelArts / 盘古（Pangu）LTS / APIG 审计日志
//   - AI 网关：One-API / New-API、LiteLLM、Higress AI Gateway、APISIX / Kong AI Proxy、Dify / FastGPT
//   - 自建推理引擎：vLLM、SGLang、Ollama（含 GIN 访问日志）
//   - 国际云平台：AWS Bedrock ModelInvocationLog、Azure OpenAI Diagnostic Logs
//
// 所有 API Key 均自动脱敏为前缀+后两位掩码，Prompt 内容截取并做敏感凭证脱敏后用于审计留证与安全检测。
type AIAudit struct{}

func (AIAudit) Name() string { return "ai_audit" }

var reOllamaGIN = regexp.MustCompile(`^\[GIN\]\s+(\d{4}/\d{2}/\d{2}\s*-\s*\d{2}:\d{2}:\d{2})\s*\|\s*(\d{3})\s*\|\s*([^|]+)\|\s*([0-9a-fA-F.:]+)\s*\|\s*(\w+)\s+"([^"]+)"`)

func (AIAudit) Parse(line string) (*model.Event, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, false
	}
	// Ollama 默认 GIN 日志：[GIN] 2026/12/25 - 10:00:00 | 200 | 1.25s | 203.0.113.10 | POST "/api/generate"
	if strings.HasPrefix(line, "[GIN]") {
		return parseOllamaGIN(line)
	}
	if !strings.HasPrefix(line, "{") {
		return nil, false
	}
	// 快速预筛：必须包含典型的 AI 推理审计字段，避免干扰普通 Web / 防火墙 JSON
	low := strings.ToLower(line)
	hasAIKey := strings.Contains(low, `"prompt_tokens"`) || strings.Contains(low, `"completion_tokens"`) ||
		strings.Contains(low, `"input_tokens"`) || strings.Contains(low, `"output_tokens"`) ||
		strings.Contains(low, `"inputtokencount"`) || strings.Contains(low, `"prompttokens"`) ||
		strings.Contains(low, `"total_tokens"`) || strings.Contains(low, `"totaltokens"`) ||
		strings.Contains(low, `"modelinvocationlog"`) || strings.Contains(low, `"llm_model"`) ||
		strings.Contains(low, `"ai_model"`) ||
		(strings.Contains(low, `"model"`) && (strings.Contains(low, `"messages"`) || strings.Contains(low, `"prompt"`) ||
			strings.Contains(low, `"dashscope"`) || strings.Contains(low, `"hunyuan"`) || strings.Contains(low, `"modelarts"`) ||
			strings.Contains(low, `"pangu"`) || strings.Contains(low, `"chat/completions"`) || strings.Contains(low, `"api/generate"`) ||
			strings.Contains(low, `"api/chat"`) || strings.Contains(low, `"token_name"`) || strings.Contains(low, `"one-api"`)))
	if !hasAIKey {
		return nil, false
	}
	m, ok := unmarshalLog(line)
	if !ok {
		return nil, false
	}
	kv := flattenLower(m)

	mdl := pick(kv, "model", "model_name", "modelid", "llm_model", "ai_model", "request.model", "body.model", "properties.modeldeploymentname")
	pt := parseInt64(pick(kv, "prompt_tokens", "usage.prompt_tokens", "usage.input_tokens", "input_tokens", "prompttokens", "usage.prompttokens", "input.inputtokencount", "tokens.prompt"))
	ct := parseInt64(pick(kv, "completion_tokens", "usage.completion_tokens", "usage.output_tokens", "output_tokens", "completiontokens", "usage.completiontokens", "output.outputtokencount", "tokens.completion"))
	tt := parseInt64(pick(kv, "total_tokens", "usage.total_tokens", "totaltokens", "usage.totaltokens", "tokens.total"))
	if tt == 0 && (pt > 0 || ct > 0) {
		tt = pt + ct
	}
	endpoint := pick(kv, "endpoint", "path", "uri", "request_uri", "url", "operation", "operationname", "api_path")
	if mdl == "" && tt == 0 && !isAIEndpointPath(endpoint) {
		return nil, false
	}

	provider := detectAIProvider(kv, mdl, low)
	if mdl == "" {
		mdl = "unknown"
	}
	srcIP := firstIP(pick(kv, "client_ip", "src_ip", "remote_addr", "source_ip", "sourceipaddress", "calleripaddress", "x_forwarded_for", "ip", "__source__", "host_ip"))
	user := pick(kv, "user", "username", "user_name", "user_id", "userid", "token_name", "caller", "tenant", "workspace_id", "appid", "uin", "identity.arn", "account")
	apiKey := maskAPIKey(pick(kv, "api_key", "apikey", "api_key_id", "key_prefix", "token_prefix", "authorization"))
	reqID := pick(kv, "request_id", "requestid", "req_id", "trace_id", "traceid", "id")
	sessID := pick(kv, "session_id", "sessionid", "conversation_id", "conversationid", "chat_id")
	status, _ := strconv.Atoi(pick(kv, "status", "status_code", "http_status", "response_status", "code"))
	if status == 0 {
		status = 200
	}
	latency := parseLatencyMS(pick(kv, "latency_ms", "duration_ms", "elapsed_ms", "cost_ms", "use_time", "latency", "response_time", "duration"))
	stream := kv["stream"] == "true" || kv["request.stream"] == "true"
	promptText := extractPromptText(m, kv)
	action := strings.ToLower(pick(kv, "action", "waf_action", "guard_action", "decision", "result"))
	switch {
	case strings.Contains(action, "block") || strings.Contains(action, "deny") || strings.Contains(action, "reject") || status == 403 || status == 429:
		action = model.ActionDeny
	case status >= 400:
		action = "error"
	default:
		action = model.ActionAllow
	}

	ai := &model.AIInfo{
		Provider:         provider,
		Model:            Printable(mdl, 80),
		SessionID:        Printable(sessID, 64),
		RequestID:        Printable(reqID, 64),
		User:             Printable(user, 64),
		APIKeyMask:       apiKey,
		Endpoint:         Printable(endpoint, 120),
		PromptTokens:     pt,
		CompletionTokens: ct,
		TotalTokens:      tt,
		LatencyMS:        latency,
		Stream:           stream,
		PromptPreview:    RedactAndClipPrompt(promptText, 240),
		Action:           action,
		RiskLevel:        "none",
	}

	ev := &model.Event{
		Kind:   model.KindAI,
		Format: "ai_audit",
		SrcIP:  srcIP,
		DstIP:  firstIP(pick(kv, "dst_ip", "server_ip", "upstream_ip")),
		Host:   strings.ToLower(pick(kv, "host", "server_name", "hostname", "service_id", "region", "provider")),
		Method: strings.ToUpper(pick(kv, "method", "http_method")),
		URI:    endpoint,
		Status: status,
		Action: action,
		User:   ai.User,
		Body:   truncBody(promptText), // 供 detect/aidetect.go 检查提示词注入与敏感数据外泄
		AI:     ai,
		Time:   ParseTime(pick(kv, "time", "timestamp", "@timestamp", "created_at", "event_time", "request_time", "start_time", "__time__")),
	}
	if ev.SrcIP == "" {
		ev.SrcIP = "127.0.0.1"
		ev.SubjectHost = true
	}
	if ev.Method == "" {
		ev.Method = "POST"
	}
	if ev.Host == "" {
		ev.Host = provider
	}
	return ev, true
}

func parseOllamaGIN(line string) (*model.Event, bool) {
	m := reOllamaGIN.FindStringSubmatch(line)
	if m == nil {
		return nil, false
	}
	path := m[6]
	if !isAIEndpointPath(path) {
		return nil, false
	}
	status, _ := strconv.Atoi(m[2])
	srcIP := m[4]
	if !isIP(srcIP) {
		return nil, false
	}
	act := model.ActionAllow
	if status == 401 || status == 403 || status == 429 {
		act = model.ActionDeny
	}
	ai := &model.AIInfo{
		Provider:  "ollama",
		Model:     "ollama",
		Endpoint:  Printable(path, 120),
		LatencyMS: parseDurationStringMS(strings.TrimSpace(m[3])),
		Action:    act,
		RiskLevel: "none",
	}
	t := ParseTime(strings.ReplaceAll(strings.ReplaceAll(m[1], "/", "-"), " - ", " "))
	return &model.Event{
		Kind:    model.KindAI,
		Format:  "ollama",
		Time:    t,
		SrcIP:   srcIP,
		DstPort: 11434,
		Host:    "ollama",
		Method:  m[5],
		URI:     path,
		Status:  status,
		Action:  act,
		AI:      ai,
	}, true
}

// EnrichWebAI 检查常规 Web 访问日志（Nginx / APISIX / Envoy / Kong / Zeek）：当命中大模型推理接口且包含请求体时，
// 自动提取模型名与脱敏 Prompt 摘要挂载到 ev.AI，零额外配置即可纳入 AI 推理会话审计与提示词/数据泄露检测。
func EnrichWebAI(ev *model.Event) {
	if ev == nil || ev.AI != nil || ev.Kind != model.KindWeb {
		return
	}
	if !isAIEndpointPath(ev.URI) {
		return
	}
	// 无请求体时，对公网访问 Ollama 管理接口或高危推理路径仍标记为 AIInfo 以便审计与暴露检测
	var mdl, prompt string
	var stream bool
	if body := strings.TrimSpace(ev.Body); strings.HasPrefix(body, "{") {
		if m, ok := unmarshalLog(body); ok {
			kv := flattenLower(m)
			mdl = pick(kv, "model", "model_name")
			stream = kv["stream"] == "true"
			prompt = extractPromptText(m, kv)
		}
	}
	if mdl == "" && prompt == "" && ev.DstPort != 11434 && !strings.Contains(strings.ToLower(ev.URI), "/api/pull") && !strings.Contains(strings.ToLower(ev.URI), "/api/delete") {
		return
	}
	prov := detectAIProvider(map[string]string{"host": strings.ToLower(ev.Host)}, mdl, strings.ToLower(ev.Host+" "+ev.URI))
	if mdl == "" {
		mdl = prov
	}
	act := model.ActionAllow
	if ev.Action == model.ActionDeny || ev.Status == 401 || ev.Status == 403 || ev.Status == 429 {
		act = model.ActionDeny
	}
	ev.AI = &model.AIInfo{
		Provider:      prov,
		Model:         Printable(mdl, 80),
		User:          Printable(ev.User, 64),
		Endpoint:      Printable(stripQuery(ev.URI), 120),
		LatencyMS:     int64(ev.ReqTime * 1000),
		Stream:        stream,
		PromptPreview: RedactAndClipPrompt(prompt, 240),
		Action:        act,
		RiskLevel:     "none",
	}
}

func isAIEndpointPath(uri string) bool {
	p := strings.ToLower(stripQuery(uri))
	if len(p) < 7 {
		return false
	}
	for _, s := range []string{
		"/chat/completions", "/v1/completions", "/v1/embeddings", "/v1/responses",
		"/v1/messages", "/v1/chat-messages", "/v1/workflows/run",
		"/services/aigc/", "/api/generate", "/api/chat", "/api/pull", "/api/push", "/api/create", "/api/delete", "/api/embed",
		":generatecontent", ":streamgeneratecontent", "/openai/deployments/",
	} {
		if strings.Contains(p, s) {
			return true
		}
	}
	return false
}

func stripQuery(u string) string {
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		return u[:i]
	}
	return u
}

func detectAIProvider(kv map[string]string, mdl, rawLow string) string {
	if p := strings.ToLower(pick(kv, "provider", "ai_provider", "llm_provider", "vendor", "channel_type", "channel")); p != "" && len(p) <= 32 {
		switch {
		case strings.Contains(p, "aliyun"), strings.Contains(p, "dashscope"), strings.Contains(p, "bailian"), strings.Contains(p, "qwen"):
			return "aliyun-bailian"
		case strings.Contains(p, "tencent"), strings.Contains(p, "hunyuan"):
			return "tencent-hunyuan"
		case strings.Contains(p, "huawei"), strings.Contains(p, "modelarts"), strings.Contains(p, "pangu"):
			return "huawei-modelarts"
		case strings.Contains(p, "bedrock"):
			return "aws-bedrock"
		case strings.Contains(p, "azure"):
			return "azure-openai"
		case strings.Contains(p, "deepseek"):
			return "deepseek"
		case strings.Contains(p, "anthropic"), strings.Contains(p, "claude"):
			return "anthropic"
		case strings.Contains(p, "openai"):
			return "openai"
		case strings.Contains(p, "gemini"), strings.Contains(p, "google"):
			return "google-gemini"
		case strings.Contains(p, "ollama"):
			return "ollama"
		case strings.Contains(p, "vllm"):
			return "vllm"
		default:
			return p
		}
	}
	ml := strings.ToLower(mdl)
	switch {
	case strings.Contains(rawLow, "dashscope") || strings.Contains(rawLow, "bailian") || strings.HasPrefix(ml, "qwen"):
		return "aliyun-bailian"
	case strings.Contains(rawLow, "hunyuan") || strings.HasPrefix(ml, "hunyuan"):
		return "tencent-hunyuan"
	case strings.Contains(rawLow, "modelarts") || strings.Contains(rawLow, "pangu") || strings.HasPrefix(ml, "pangu"):
		return "huawei-modelarts"
	case strings.Contains(rawLow, "modelinvocationlog") || strings.Contains(rawLow, "bedrock"):
		return "aws-bedrock"
	case strings.Contains(rawLow, "azure") || strings.Contains(rawLow, "cognitiveservices"):
		return "azure-openai"
	case strings.Contains(ml, "deepseek"):
		return "deepseek"
	case strings.Contains(ml, "claude"):
		return "anthropic"
	case strings.Contains(ml, "gemini"):
		return "google-gemini"
	case strings.Contains(ml, "gpt-") || strings.HasPrefix(ml, "o1") || strings.HasPrefix(ml, "o3") || strings.HasPrefix(ml, "o4"):
		return "openai"
	case strings.Contains(ml, "glm"):
		return "zhipu"
	case strings.Contains(ml, "doubao"):
		return "volcengine-ark"
	case strings.Contains(ml, "moonshot") || strings.Contains(ml, "kimi"):
		return "moonshot"
	case strings.Contains(rawLow, "ollama") || strings.Contains(rawLow, "/api/generate"):
		return "ollama"
	case strings.Contains(rawLow, "vllm"):
		return "vllm"
	case strings.Contains(rawLow, "one-api") || strings.Contains(rawLow, "token_name"):
		return "one-api"
	case strings.Contains(rawLow, "litellm"):
		return "litellm"
	default:
		return "ai-gateway"
	}
}

func extractPromptText(m map[string]any, kv map[string]string) string {
	// 优先直接字符串字段
	if p := pick(kv, "prompt", "input.prompt", "request.prompt", "query", "question", "user_prompt", "input_text", "input.inputbodyjson.prompt"); p != "" {
		return p
	}
	// 提取 OpenAI / Anthropic / DashScope / Hunyuan 格式的 messages 数组
	for _, key := range []string{"messages", "Messages"} {
		if arr, ok := m[key].([]any); ok {
			if s := joinMessages(arr); s != "" {
				return s
			}
		}
	}
	for _, wrap := range []string{"input", "request", "body", "request_body"} {
		if sub, ok := m[wrap].(map[string]any); ok {
			for _, key := range []string{"messages", "Messages"} {
				if arr, ok := sub[key].([]any); ok {
					if s := joinMessages(arr); s != "" {
						return s
					}
				}
			}
			if s, ok := sub["inputBodyJson"].(map[string]any); ok {
				if arr, ok := s["messages"].([]any); ok {
					if txt := joinMessages(arr); txt != "" {
						return txt
					}
				}
			}
		} else if rawStr, ok := m[wrap].(string); ok && strings.HasPrefix(strings.TrimSpace(rawStr), "{") {
			var subMap map[string]any
			if json.Unmarshal([]byte(rawStr), &subMap) == nil {
				if arr, ok := subMap["messages"].([]any); ok {
					if txt := joinMessages(arr); txt != "" {
						return txt
					}
				}
				if p, ok := subMap["prompt"].(string); ok && p != "" {
					return p
				}
			}
		}
	}
	return pick(kv, "content", "input")
}

func joinMessages(arr []any) string {
	var parts []string
	total := 0
	for _, item := range arr {
		mm, ok := item.(map[string]any)
		if !ok {
			continue
		}
		role, _ := mm["role"].(string)
		if role == "" {
			role, _ = mm["Role"].(string)
		}
		var content string
		switch c := mm["content"].(type) {
		case string:
			content = c
		case []any:
			for _, blk := range c {
				if bm, ok := blk.(map[string]any); ok {
					if t, ok := bm["text"].(string); ok {
						content += t + " "
					}
				}
			}
		default:
			if s, ok := mm["Content"].(string); ok {
				content = s
			}
		}
		content = strings.TrimSpace(content)
		if content == "" {
			continue
		}
		seg := content
		if role != "" {
			seg = "[" + role + "] " + content
		}
		parts = append(parts, seg)
		total += len(seg)
		if total >= 2048 {
			break
		}
	}
	return strings.Join(parts, " | ")
}

var (
	reMaskSecret  = regexp.MustCompile(`(?i)\b(sk-ant-[a-z0-9_-]{8,}|sk-[a-z0-9_-]{8,}|LTAI[a-z0-9]{8,}|AKIA[0-9A-Z]{12,}|AKID[a-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,}|hf_[a-zA-Z0-9]{16,}|glpat-[a-zA-Z0-9_-]{16,}|gh[pousr]_[a-z0-9]{16,}|xox[baprs]-[a-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,})\b`)
	reMaskDSN     = regexp.MustCompile(`(?i)((?:mysql|postgres|postgresql|mongodb(?:\+srv)?|redis|amqp)://[^:\s]+:)[^@\s]{3,}(@[^\s/]+)`)
	reMaskWebhook = regexp.MustCompile(`(?i)((?:access_token=|webhook/send\?key=|bot/v2/hook/))[a-z0-9-]{12,}`)
	reMaskPriv    = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`)
)

// RedactAndClipPrompt 对 AI 推理 Prompt 摘要执行凭证脱敏并截断，防止将泄露的真实密钥明文展示在界面或审计日志中。
func RedactAndClipPrompt(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = reMaskPriv.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY]")
	s = reMaskDSN.ReplaceAllString(s, "${1}****${2}")
	s = reMaskWebhook.ReplaceAllString(s, "${1}****")
	s = reMaskSecret.ReplaceAllStringFunc(s, func(tok string) string {
		if len(tok) <= 8 {
			return "***"
		}
		return tok[:5] + "****" + tok[len(tok)-2:]
	})
	s = strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(s)
	return Printable(s, maxLen)
}

func maskAPIKey(k string) string {
	k = strings.TrimSpace(k)
	k = strings.TrimPrefix(k, "Bearer ")
	k = strings.TrimPrefix(k, "bearer ")
	k = strings.TrimSpace(k)
	if k == "" {
		return ""
	}
	if len(k) <= 6 {
		return "***"
	}
	return k[:4] + "***" + k[len(k)-2:]
}

func firstIP(raw string) string {
	for _, part := range strings.Split(raw, ",") {
		p := stripPortIP(strings.TrimSpace(part))
		if isIP(p) {
			return p
		}
	}
	return ""
}

func parseInt64(s string) int64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	if i := strings.IndexByte(s, '.'); i > 0 {
		s = s[:i]
	}
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

func parseLatencyMS(s string) int64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	if strings.HasSuffix(s, "ms") || strings.HasSuffix(s, "s") {
		return parseDurationStringMS(s)
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f <= 0 {
		return 0
	}
	if f < 60 && strings.Contains(s, ".") {
		return int64(f * 1000) // 浮点小数通常为秒
	}
	return int64(f)
}

func parseDurationStringMS(s string) int64 {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasSuffix(s, "µs") || strings.HasSuffix(s, "us"):
		return 1
	case strings.HasSuffix(s, "ms"):
		f, _ := strconv.ParseFloat(strings.TrimSuffix(s, "ms"), 64)
		return int64(f)
	case strings.HasSuffix(s, "s"):
		f, _ := strconv.ParseFloat(strings.TrimSuffix(s, "s"), 64)
		return int64(f * 1000)
	}
	return 0
}
