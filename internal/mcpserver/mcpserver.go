// Package mcpserver 将 NETSA 自身暴露为标准 Model Context Protocol (MCP) JSON-RPC 2.0 服务端，
// 供企业级 AI 平台、IDE Agent 与 ChatOps 通过 Bearer API 令牌安全调用态势查询、事件检索、IP 溯源、
// 自然语言威胁狩猎、AI 防火墙遥测与受控 IPS 封禁申请能力。
package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// ToolDef 描述单个对外暴露的 MCP 工具定义。
type ToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// Backend 注入平台内部安全能力的只读与受控写入接口。
type Backend struct {
	ServerVersion string
	GetOverview   func(ctx context.Context) (any, error)
	ListIncidents func(ctx context.Context, status, severity string, limit int) (any, error)
	InspectIP     func(ctx context.Context, ip string) (any, error)
	Hunt          func(ctx context.Context, question string) (any, error)
	GetAIGWStatus func(ctx context.Context, limit int) (any, error)
	RequestBlock  func(ctx context.Context, ip, reason string, ttlHours int, actor string) (any, error)
	RunMicroBAS   func(ctx context.Context) (any, error)
}

// Handler 实现标准 MCP JSON-RPC 2.0 协议分发器。
type Handler struct {
	b Backend
}

// New 创建 NETSA MCP Server 处理器。
func New(b Backend) *Handler {
	if b.ServerVersion == "" {
		b.ServerVersion = "2.1.0"
	}
	return &Handler{b: b}
}

// RPCRequest 是 JSON-RPC 2.0 请求结构。
type RPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// RPCResponse 是 JSON-RPC 2.0 响应结构。
type RPCResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id,omitempty"`
	Result  any       `json:"result,omitempty"`
	Error   *RPCError `json:"error,omitempty"`
}

// RPCError 是标准 JSON-RPC 2.0 错误对象。
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Tools 返回全部受控暴露的 NETSA SOC 工具清单。
func (h *Handler) Tools() []ToolDef {
	return []ToolDef{
		{
			Name:        "netsa_get_overview",
			Description: "获取 NETSA 当前实时态势总览（总事件、告警统计、威胁指数、疑似成功待核查数与 AI 防火墙状态）。",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "netsa_list_incidents",
			Description: "按状态与等级检索安全事件列表（默认返回未关闭的高危及以上事件）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"status":   map[string]any{"type": "string", "description": "active | open | investigating | closed"},
					"severity": map[string]any{"type": "string", "description": "critical | high | medium | low"},
					"limit":    map[string]any{"type": "integer", "description": "返回条数（1~50）"},
				},
			},
		},
		{
			Name:        "netsa_inspect_ip",
			Description: "查询单个攻击源或内网主机 IP 的完整画像、归属地、攻击分类、近期告警与封禁状态。",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"ip"},
				"properties": map[string]any{
					"ip": map[string]any{"type": "string", "description": "目标 IPv4 或 IPv6 地址"},
				},
			},
		},
		{
			Name:        "netsa_hunt",
			Description: "使用自然语言执行跨数据源威胁狩猎（支持告警、攻击源、事件、攻击链路、AI 会话与原始日志）。",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"question"},
				"properties": map[string]any{
					"question": map[string]any{"type": "string", "description": "自然语言威胁狩猎问题"},
				},
			},
		},
		{
			Name:        "netsa_get_aigw_telemetry",
			Description: "查询内联 AI 安全防火墙与 MCP 运行时护栏的实时阻断、脱敏还原统计及近期处置事件。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"limit": map[string]any{"type": "integer", "description": "返回近期记录条数（1~50）"},
				},
			},
		},
		{
			Name:        "netsa_request_block",
			Description: "提交受控 IPS 封禁申请（进入审批队列或按策略生效，全量写入防篡改审计链；永不封禁内网与白名单）。",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"ip", "reason"},
				"properties": map[string]any{
					"ip":        map[string]any{"type": "string", "description": "要封禁的外部攻击源 IP"},
					"reason":    map[string]any{"type": "string", "description": "封禁理由与证据摘要"},
					"ttl_hours": map[string]any{"type": "integer", "description": "封禁时长（小时，默认 24）"},
				},
			},
		},
		{
			Name:        "netsa_run_micro_bas",
			Description: "执行 18 项零侵入纯内存安全防护有效性自验证（Web/API/主机容器/AI 与 MCP），返回量化评分报告。",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
	}
}

// Handle 处理单条 MCP JSON-RPC 2.0 请求并返回结构化响应。
func (h *Handler) Handle(ctx context.Context, raw []byte, actor string) RPCResponse {
	var req RPCRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return RPCResponse{JSONRPC: "2.0", Error: &RPCError{Code: -32700, Message: "无效的 JSON-RPC 请求体"}}
	}
	if req.JSONRPC == "" {
		req.JSONRPC = "2.0"
	}
	switch req.Method {
	case "initialize":
		return RPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
				"serverInfo":      map[string]any{"name": "netsa-soc-mcp", "version": h.b.ServerVersion},
			},
		}
	case "notifications/initialized", "ping":
		return RPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"ok": true}}
	case "tools/list":
		return RPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": h.Tools()}}
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			return RPCResponse{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: -32602, Message: "tools/call 缺少有效参数"}}
		}
		res, err := h.invokeTool(ctx, params.Name, params.Arguments, actor)
		if err != nil {
			return RPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"isError": true,
					"content": []map[string]any{{"type": "text", "text": err.Error()}},
				},
			}
		}
		b, _ := json.MarshalIndent(res, "", "  ")
		return RPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"isError": false,
				"content": []map[string]any{{"type": "text", "text": string(b)}},
			},
		}
	default:
		return RPCResponse{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: -32601, Message: "不支持的 MCP 方法: " + req.Method}}
	}
}

func (h *Handler) invokeTool(ctx context.Context, name string, args map[string]any, actor string) (any, error) {
	strArg := func(k string) string {
		if args == nil {
			return ""
		}
		v, _ := args[k].(string)
		return strings.TrimSpace(v)
	}
	intArg := func(k string, def int) int {
		if args == nil {
			return def
		}
		switch v := args[k].(type) {
		case float64:
			if v > 0 {
				return int(v)
			}
		case int:
			if v > 0 {
				return v
			}
		}
		return def
	}

	switch name {
	case "netsa_get_overview":
		if h.b.GetOverview == nil {
			return nil, fmt.Errorf("overview 能力未初始化")
		}
		return h.b.GetOverview(ctx)
	case "netsa_list_incidents":
		if h.b.ListIncidents == nil {
			return nil, fmt.Errorf("incidents 能力未初始化")
		}
		return h.b.ListIncidents(ctx, strArg("status"), strArg("severity"), min(max(intArg("limit", 20), 1), 50))
	case "netsa_inspect_ip":
		ip := strArg("ip")
		if ip == "" {
			return nil, fmt.Errorf("缺少必需参数 ip")
		}
		if h.b.InspectIP == nil {
			return nil, fmt.Errorf("inspect_ip 能力未初始化")
		}
		return h.b.InspectIP(ctx, ip)
	case "netsa_hunt":
		q := strArg("question")
		if q == "" {
			return nil, fmt.Errorf("缺少必需参数 question")
		}
		if h.b.Hunt == nil {
			return nil, fmt.Errorf("hunt 能力未初始化")
		}
		return h.b.Hunt(ctx, q)
	case "netsa_get_aigw_telemetry":
		if h.b.GetAIGWStatus == nil {
			return nil, fmt.Errorf("aigw 能力未初始化")
		}
		return h.b.GetAIGWStatus(ctx, min(max(intArg("limit", 20), 1), 50))
	case "netsa_request_block":
		ip, reason := strArg("ip"), strArg("reason")
		if ip == "" || reason == "" {
			return nil, fmt.Errorf("缺少必需参数 ip 或 reason")
		}
		if h.b.RequestBlock == nil {
			return nil, fmt.Errorf("联动封禁能力未启用")
		}
		return h.b.RequestBlock(ctx, ip, reason, min(max(intArg("ttl_hours", 24), 1), 720), actor)
	case "netsa_run_micro_bas":
		if h.b.RunMicroBAS == nil {
			return nil, fmt.Errorf("Micro-BAS 能力未初始化")
		}
		return h.b.RunMicroBAS(ctx)
	default:
		return nil, fmt.Errorf("未知的 MCP 工具: %s", name)
	}
}
