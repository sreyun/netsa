package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestPhase4MCPTenantsAndMultiComplianceAPI(t *testing.T) {
	s, _ := testServer(t, "admin", "Adm1n-secret")
	h := s.Handler()
	admin := login(t, h, "admin", "Adm1n-secret")

	// 1. NETSA MCP Server: initialize -> tools/list -> tools/call (netsa_get_overview & netsa_run_micro_bas)
	rec := do(h, http.MethodPost, "/api/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`, admin)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "netsa-soc-mcp") {
		t.Fatalf("MCP initialize failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(h, http.MethodPost, "/api/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, admin)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "netsa_run_micro_bas") {
		t.Fatalf("MCP tools/list failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(h, http.MethodPost, "/api/mcp", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"netsa_get_overview","arguments":{}}}`, admin)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"isError":true`) {
		t.Fatalf("MCP tools/call failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. 企业多租户空间 CRUD + 联邦概览
	rec = do(h, http.MethodPost, "/api/admin/tenants", `{"id":"fin-east","name":"华东金融部","sources":["fin-"],"hosts":["fin.corp.local"],"members":["alice"]}`, admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/admin/tenants failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(h, http.MethodGet, "/api/tenants", "", admin)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "fin-east") {
		t.Fatalf("GET /api/tenants failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(h, http.MethodDelete, "/api/admin/tenants/fin-east", "", admin); rec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/admin/tenants failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. 多框架合规检查包：生成式 AI 合规（genai）与数据安全法/PIPL（dsl），校验 JSON 与可打印 HTML（零内联脚本）
	for _, fw := range []string{"genai", "dsl"} {
		rec = do(h, http.MethodGet, "/api/compliance/frameworks?framework="+fw, "", admin)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET compliance framework=%s failed: %d %s", fw, rec.Code, rec.Body.String())
		}
		var cr ComplianceReport
		if err := json.Unmarshal(rec.Body.Bytes(), &cr); err != nil || len(cr.Items) < 5 {
			t.Fatalf("unexpected compliance report for %s: %s", fw, rec.Body.String())
		}
		recHTML := do(h, http.MethodGet, "/api/compliance/frameworks?framework="+fw+"&format=html", "", admin)
		if recHTML.Code != http.StatusOK || !strings.Contains(recHTML.Body.String(), cr.Title) || strings.Contains(recHTML.Body.String(), "<script>") {
			t.Fatalf("unexpected HTML compliance report for %s: code=%d", fw, recHTML.Code)
		}
	}
}
