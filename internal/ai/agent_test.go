package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"netsa/internal/config"
)

func TestAgentInvestigateMultiStep(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		var reply string
		if n == 1 {
			reply = `{"thought":"先查该来源的原始日志核实是否返回敏感数据","tool":"search_raw_logs","args":{"ip":"203.0.113.9"}}`
		} else {
			reply = `{"final":{"verdict":"confirmed_compromise","confidence":92,"summary":"确认发生 SQL 注入数据外泄并伴随外连","root_cause":"接口 /api/item 未做参数化查询","impact_scope":"app.test 核心业务库","attack_narrative":"攻击者先探测后利用 UNION 注入拖库","evidence_refs":["rawlog: 200 30000B"],"actions":[{"type":"block_ip","label":"封禁攻击源 IP","target":"203.0.113.9","reason":"确认利用成功","risk":"low"}]}}`
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"content": reply}, "finish_reason": "stop"}},
		})
	}))
	defer srv.Close()

	c := New(config.AIConfig{}, nil)
	if _, _, err := c.Apply(Update{
		Enabled:    true,
		Protocol:   ProtoOpenAI,
		BaseURL:    srv.URL + "/v1",
		Model:      "test-model",
		APIKey:     "sk-test-000000",
		MaxPerHour: 100,
	}, "test"); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	tools := []ToolDef{
		{Name: "search_raw_logs", Description: "检索原始日志", ArgsHint: "ip"},
	}
	rep, err := c.Investigate(context.Background(), "事件 #1 来源 203.0.113.9", tools, func(ctx context.Context, tool string, args map[string]string) (string, error) {
		if tool != "search_raw_logs" || args["ip"] != "203.0.113.9" {
			t.Fatalf("unexpected tool call: %s %v", tool, args)
		}
		return "2026-12-28 GET /api/item?id=1+union+select HTTP/1.1 200 30000", nil
	})
	if err != nil {
		t.Fatalf("Investigate failed: %v", err)
	}
	if rep.Verdict != "confirmed_compromise" || rep.Confidence != 92 || len(rep.Steps) != 1 || len(rep.Actions) != 1 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if rep.Actions[0].Type != "block_ip" || rep.Actions[0].Target != "203.0.113.9" {
		t.Fatalf("unexpected action: %+v", rep.Actions[0])
	}
}

func TestCompileHuntLocalAndDraftRuleLocal(t *testing.T) {
	p1 := CompileHuntLocal("查近 7 天所有高危疑似成功的 SQL 注入，来源 203.0.113.5 访问 /api/order")
	if p1.Scope != "alerts" || p1.Hours != 168 || p1.Severity != "high" || p1.Result != "success" || p1.IP != "203.0.113.5" || p1.Query != "/api/order" {
		t.Fatalf("unexpected hunt plan: %+v", p1)
	}
	p2 := CompileHuntLocal("统计最近 48 小时所有 AI 提示词注入或密钥外泄会话")
	if p2.Scope != "ai_sessions" || p2.Hours != 48 || p2.Risk != "prompt_injection" {
		t.Fatalf("unexpected AI hunt plan: %+v", p2)
	}

	c := New(config.AIConfig{}, nil) // 离线模式降级
	draft, err := c.DraftRule(context.Background(), "CVE-2026-12345 某 OA 任意文件读取 PoC: GET /seeyon/webmail.do?method=doDownloadAtt&filename=../../etc/passwd HTTP/1.1")
	if err != nil {
		t.Fatalf("DraftRule failed: %v", err)
	}
	if draft.ID != "custom-cve-2026-12345" || draft.Pattern == "" || draft.SuricataPreview == "" {
		t.Fatalf("unexpected draft: %+v", draft)
	}
}
