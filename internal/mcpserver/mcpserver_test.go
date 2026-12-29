package mcpserver

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPServerProtocolAndTools(t *testing.T) {
	blocked := ""
	h := New(Backend{
		ServerVersion: "2.0.0",
		GetOverview:   func(ctx context.Context) (any, error) { return map[string]any{"alerts": 12}, nil },
		RequestBlock: func(ctx context.Context, ip, reason string, ttlHours int, actor string) (any, error) {
			blocked = ip
			return map[string]any{"status": "pending", "ip": ip}, nil
		},
	})

	// 1. initialize
	resp := h.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`), "analyst")
	if resp.Error != nil {
		t.Fatalf("initialize 失败: %+v", resp.Error)
	}

	// 2. tools/list
	resp = h.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`), "analyst")
	raw, _ := json.Marshal(resp.Result)
	if !strings.Contains(string(raw), "netsa_hunt") || !strings.Contains(string(raw), "netsa_request_block") {
		t.Fatalf("tools/list 缺少预期工具: %s", string(raw))
	}

	// 3. tools/call -> netsa_request_block
	resp = h.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"netsa_request_block","arguments":{"ip":"203.0.113.88","reason":"MCP 自动化研判封禁","ttl_hours":12}}}`), "mcp-bot")
	if resp.Error != nil || blocked != "203.0.113.88" {
		t.Fatalf("tools/call 执行异常: blocked=%s resp=%+v", blocked, resp)
	}

	// 4. 未知方法返回 -32601
	resp = h.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":4,"method":"unknown/op"}`), "analyst")
	if resp.Error == nil || resp.Error.Code != -32601 {
		t.Fatalf("未知方法应返回 -32601: %+v", resp)
	}
}
