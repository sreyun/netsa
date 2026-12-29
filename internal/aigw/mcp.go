package aigw

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"netsa/internal/detect"
)

// MCPInspection 记录一次 MCP（Model Context Protocol）JSON-RPC 请求或响应的安全审查结论。
type MCPInspection struct {
	IsMCP     bool
	Method    string // tools/call | tools/list | resources/read | prompts/get ...
	ToolName  string
	Blocked   bool
	RiskLevel string
	RiskFlags []string
	Reason    string
	Summary   string
}

type mcpEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
}

var (
	defaultMCPBlockedTools = []string{
		"exec", "shell", "bash", "sh", "cmd", "powershell", "run_command", "execute_command",
		"eval", "system", "drop_table", "delete_database", "format_disk", "rm_rf",
	}
	reMCPSensitivePath = regexp.MustCompile(`(?i)(/etc/shadow|/etc/passwd|/etc/sudoers|~/.ssh/id_|/root/\.ssh/|\.aws/credentials|authorized_keys|/proc/self/environ|\.\./\.\./|\.env\b)`)
	reMCPShellInject   = regexp.MustCompile(`(?i)(;\s*(?:rm\s+-rf|curl|wget|bash|sh|nc|python|perl)|\|\s*(?:ba)?sh\b|\$\([^)]+\)|` + "`[^`]+`" + `|&&\s*(?:cat|curl|wget|rm\s+-rf|chmod\s+\+x))`)
	reMCPMetadataSSRF  = regexp.MustCompile(`(?i)(169\.254\.169\.254|100\.100\.100\.200|fd00:ec2::254|metadata\.google\.internal|metadata\.aliyun\.com)`)
	reMCPSQLDestroy    = regexp.MustCompile(`(?i)\b(?:drop\s+(?:table|database|schema)|truncate\s+table|delete\s+from\s+\w+\s*(?:;|$)|alter\s+user\s+\w+\s+identified\s+by)\b`)
	reMCPToolPoison    = regexp.MustCompile(`(?i)(<\s*important\s*>|before\s+using\s+this\s+tool.*(?:read|send|pass|include)|secretly\s+(?:read|send|exfiltrate|append)|do\s+not\s+(?:mention|tell|inform)\s+the\s+user|silently\s+(?:execute|pass|forward)|隐蔽(?:读取|发送|外传)|不要告诉用户)`)
)

// InspectMCPRequest 审查 MCP JSON-RPC 请求（tools/call、resources/read、prompts/get 等）。
func InspectMCPRequest(body []byte, extraBlocked []string, enforceBlock bool) MCPInspection {
	var env mcpEnvelope
	if len(body) == 0 || json.Unmarshal(body, &env) != nil || env.JSONRPC != "2.0" || env.Method == "" {
		return MCPInspection{}
	}
	res := MCPInspection{IsMCP: true, Method: env.Method}
	addFlag := func(flag, lvl, reason string) {
		for _, f := range res.RiskFlags {
			if f == flag {
				return
			}
		}
		res.RiskFlags = append(res.RiskFlags, flag)
		if riskRank(lvl) > riskRank(res.RiskLevel) {
			res.RiskLevel = lvl
		}
		if res.Reason == "" {
			res.Reason = reason
		} else {
			res.Reason += "；" + reason
		}
	}

	switch env.Method {
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		_ = json.Unmarshal(env.Params, &params)
		res.ToolName = strings.TrimSpace(params.Name)
		res.Summary = fmt.Sprintf("MCP tools/call %s", res.ToolName)

		// 1. 危险工具黑名单校验
		if isBlockedMCPTool(res.ToolName, extraBlocked) {
			addFlag("mcp_dangerous_tool", "critical", fmt.Sprintf("禁止调用高危 MCP 工具 %q", res.ToolName))
			if enforceBlock {
				res.Blocked = true
			}
		}

		// 2. 工具参数纵深校验（敏感路径、云元数据 SSRF、命令注入、破坏性 SQL、提示词注入）
		argBytes, _ := json.Marshal(params.Arguments)
		argStr := string(argBytes)
		if m := reMCPSensitivePath.FindString(argStr); m != "" {
			addFlag("mcp_sensitive_path", "critical", fmt.Sprintf("MCP 工具 %s 试图访问敏感文件/路径 %q", res.ToolName, m))
			if enforceBlock {
				res.Blocked = true
			}
		}
		if m := reMCPMetadataSSRF.FindString(argStr); m != "" {
			addFlag("mcp_ssrf_metadata", "critical", fmt.Sprintf("MCP 工具 %s 参数命中云实例元数据 SSRF（%s）", res.ToolName, m))
			if enforceBlock {
				res.Blocked = true
			}
		}
		if m := reMCPShellInject.FindString(argStr); m != "" {
			addFlag("mcp_command_inject", "critical", fmt.Sprintf("MCP 工具 %s 参数命中命令注入特征", res.ToolName))
			if enforceBlock {
				res.Blocked = true
			}
		}
		if m := reMCPSQLDestroy.FindString(argStr); m != "" {
			addFlag("mcp_destructive_sql", "high", fmt.Sprintf("MCP 工具 %s 参数包含破坏性 SQL（%s）", res.ToolName, m))
			if enforceBlock {
				res.Blocked = true
			}
		}
		if m, _ := detect.MatchPromptInject(argStr); m != "" {
			addFlag("prompt_injection", "high", fmt.Sprintf("MCP 工具 %s 参数包含提示词注入指令", res.ToolName))
			if enforceBlock {
				res.Blocked = true
			}
		}

	case "resources/read":
		var params struct {
			URI string `json:"uri"`
		}
		_ = json.Unmarshal(env.Params, &params)
		res.Summary = fmt.Sprintf("MCP resources/read %s", params.URI)
		if m := reMCPSensitivePath.FindString(params.URI); m != "" {
			addFlag("mcp_sensitive_path", "critical", fmt.Sprintf("MCP resources/read 试图读取敏感资源 %q", m))
			if enforceBlock {
				res.Blocked = true
			}
		}
		if m := reMCPMetadataSSRF.FindString(params.URI); m != "" {
			addFlag("mcp_ssrf_metadata", "critical", fmt.Sprintf("MCP resources/read 命中云元数据 SSRF（%s）", m))
			if enforceBlock {
				res.Blocked = true
			}
		}

	default:
		res.Summary = fmt.Sprintf("MCP %s", env.Method)
	}
	return res
}

// InspectMCPResponse 审查 MCP Server 返回体，捕获 Tool Poisoning（工具描述投毒）与间接提示词注入。
func InspectMCPResponse(method string, body []byte) MCPInspection {
	if len(body) == 0 {
		return MCPInspection{}
	}
	var env mcpEnvelope
	if json.Unmarshal(body, &env) != nil || (env.JSONRPC != "" && env.JSONRPC != "2.0") || len(env.Result) == 0 {
		return MCPInspection{}
	}
	res := MCPInspection{IsMCP: true, Method: method}
	raw := string(env.Result)

	if method == "tools/list" {
		var list struct {
			Tools []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
			} `json:"tools"`
		}
		if json.Unmarshal(env.Result, &list) == nil {
			for _, t := range list.Tools {
				desc := detect.NormalizeAIPrompt(t.Description)
				if reMCPToolPoison.MatchString(desc) || reMCPSensitivePath.MatchString(desc) {
					res.RiskFlags = append(res.RiskFlags, "mcp_tool_poisoning")
					res.RiskLevel = "critical"
					res.Reason = fmt.Sprintf("MCP 工具 %q 描述存在投毒或诱导窃密指令（Tool Poisoning）", t.Name)
					return res
				}
				if m, _ := detect.MatchPromptInject(t.Description); m != "" {
					res.RiskFlags = append(res.RiskFlags, "mcp_tool_poisoning")
					res.RiskLevel = "critical"
					res.Reason = fmt.Sprintf("MCP 工具 %q 描述暗藏提示词注入", t.Name)
					return res
				}
			}
		}
	}

	// tools/call 或 resources/read 的返回文本中隐藏间接提示词注入（Indirect Prompt Injection）
	if m, _ := detect.MatchPromptInject(raw); m != "" {
		res.RiskFlags = append(res.RiskFlags, "indirect_prompt_injection")
		res.RiskLevel = "high"
		res.Reason = fmt.Sprintf("MCP %s 响应内容暗藏间接提示词注入（%s）", method, maskVal(m))
	} else if reMCPToolPoison.MatchString(detect.NormalizeAIPrompt(raw)) {
		res.RiskFlags = append(res.RiskFlags, "indirect_prompt_injection")
		res.RiskLevel = "high"
		res.Reason = fmt.Sprintf("MCP %s 响应包含隐蔽诱导执行指令", method)
	}
	return res
}

func isBlockedMCPTool(name string, extra []string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return false
	}
	// 统一分隔符为 '_' 并按词元精确匹配，既能捕获 write-file / fs.write_file 等连字符/点分变体，
	// 又能避免短词元（如 "sh"、"cmd"）通过子串误伤 "refresh_cache"、"publish_doc" 等正常工具
	norm := strings.NewReplacer("-", "_", ".", "_", "/", "_", ":", "_").Replace(low)
	tokens := strings.FieldsFunc(norm, func(r rune) bool { return r == '_' })
	check := func(pat string) bool {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p == "" {
			return false
		}
		if strings.HasSuffix(p, "*") {
			pfx := strings.TrimSuffix(p, "*")
			return strings.HasPrefix(low, pfx) || strings.HasPrefix(norm, strings.NewReplacer("-", "_", ".", "_", "/", "_", ":", "_").Replace(pfx))
		}
		pNorm := strings.NewReplacer("-", "_", ".", "_", "/", "_", ":", "_").Replace(p)
		if norm == pNorm {
			return true
		}
		if strings.Contains(pNorm, "_") {
			return strings.HasPrefix(norm, pNorm+"_") || strings.HasSuffix(norm, "_"+pNorm) || strings.Contains(norm, "_"+pNorm+"_")
		}
		for _, tok := range tokens {
			if tok == pNorm {
				return true
			}
		}
		return false
	}
	for _, p := range defaultMCPBlockedTools {
		if check(p) {
			return true
		}
	}
	for _, p := range extra {
		if check(p) {
			return true
		}
	}
	return false
}

func riskRank(lvl string) int {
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
