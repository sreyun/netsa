package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"netsa/internal/alert"
)

func TestAIGatewayHuntRuleForgeAndWarRoom(t *testing.T) {
	s, _ := testServer(t, "admin", "Adm1n-secret")
	h := s.Handler()
	admin := login(t, h, "admin", "Adm1n-secret")

	// 1. 内联 AI 防火墙 GET & PUT（含 SSRF 校验拒绝云元数据）
	rec := do(h, http.MethodGet, "/api/aigw", "", admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/aigw failed: %d %s", rec.Code, rec.Body.String())
	}
	badGW := `{"enabled":false,"listen":"127.0.0.1:18091","mode":"redact","default_upstream":"http://169.254.169.254"}`
	if rec := do(h, http.MethodPut, "/api/aigw", badGW, admin); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on metadata upstream, got %d", rec.Code)
	}
	goodGW := `{"enabled":false,"listen":"127.0.0.1:18091","mode":"block","default_upstream":"https://api.openai.com","block_prompt_inject":true,"block_mcp_dangerous":true,"max_rpm":60}`
	if rec := do(h, http.MethodPut, "/api/aigw", goodGW, admin); rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/aigw valid failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. 自然语言威胁狩猎（NL2Hunt 离线降级编译 + 安全执行）
	rec = do(h, http.MethodPost, "/api/ai/hunt", `{"question":"查近 7 天所有高危 SQL 注入告警"}`, admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/ai/hunt failed: %d %s", rec.Code, rec.Body.String())
	}
	var huntResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &huntResp); err != nil || huntResp["plan"] == nil {
		t.Fatalf("unexpected hunt response: %s", rec.Body.String())
	}

	// 3. AI 规则工坊 + 历史日志影子回放
	rec = do(h, http.MethodPost, "/api/ai/rule-draft", `{"advisory":"CVE-2026-9999 GET /seeyon/ajax.do?method=ajaxAction&managerName=test HTTP/1.1"}`, admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/ai/rule-draft failed: %d %s", rec.Code, rec.Body.String())
	}
	var draft map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &draft)
	pat, _ := draft["pattern"].(string)
	if pat == "" {
		t.Fatalf("expected non-empty pattern in rule draft: %s", rec.Body.String())
	}
	replayBody, _ := json.Marshal(map[string]any{"target": "uri", "pattern": pat, "hours": 24})
	rec = do(h, http.MethodPost, "/api/rules/replay", string(replayBody), admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/rules/replay failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. 护网重保模式切换 + 导出重保每日战报（HTML 与 Word .doc，零内联脚本）
	warBody := `{"enabled":true,"title":"2026 重保值守演练","duty_lead":"张工","duty_contact":"13800000000","strict_alert":true}`
	if rec := do(h, http.MethodPut, "/api/settings/war-mode", warBody, admin); rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings/war-mode failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(h, http.MethodGet, "/api/reports/war-brief", "", admin)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "2026 重保值守演练") || strings.Contains(rec.Body.String(), "<script") {
		t.Fatalf("unexpected war brief HTML: code=%d", rec.Code)
	}
	rec = do(h, http.MethodGet, "/api/reports/war-brief?format=doc", "", admin)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Disposition"), ".doc") {
		t.Fatalf("unexpected war brief DOC: code=%d ct=%s", rec.Code, rec.Header().Get("Content-Disposition"))
	}

	// 5. IM 快捷审批令牌签名、防伪造与防重放校验 + create_suppression 动作闭环
	tok := s.SignIMAction("mark_fp", "203.0.113.5", 999)
	if _, err := alert.VerifyActionToken(s.actionSecret(), tok, time.Now()); err != nil {
		t.Fatalf("VerifyActionToken failed: %v", err)
	}
	if _, err := alert.VerifyActionToken(s.actionSecret(), tok+"tampered", time.Now()); err == nil {
		t.Fatal("expected tampered token rejection")
	}

	// create_suppression 动作执行
	if s.Suppress != nil {
		supBody := `{"action":"create_suppression","rule_id":"sqli-union","target":"/api/search","reason":"AI 深度调查确认为搜索关键字误报"}`
		rec = do(h, http.MethodPost, "/api/alert/action", supBody, admin)
		if rec.Code != http.StatusOK {
			t.Fatalf("create_suppression action failed: %d %s", rec.Code, rec.Body.String())
		}
	}

	// 一次性令牌消费后再次提交必须返回 409 Conflict 防重放
	supTok := s.SignIMAction("create_suppression", "/healthz", 0)
	tokReq, _ := json.Marshal(map[string]any{"token": supTok, "rule_id": "xss-script", "reason": "健康检查误报"})
	if s.Suppress != nil {
		rec1 := do(h, http.MethodPost, "/api/alert/action", string(tokReq), admin)
		if rec1.Code != http.StatusOK {
			t.Fatalf("first token action expected 200, got %d %s", rec1.Code, rec1.Body.String())
		}
		rec2 := do(h, http.MethodPost, "/api/alert/action", string(tokReq), admin)
		if rec2.Code != http.StatusConflict {
			t.Fatalf("replayed token expected 409 Conflict, got %d %s", rec2.Code, rec2.Body.String())
		}
	}
}
