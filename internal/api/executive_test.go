package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"netsa/internal/auth"
)

func TestExecutiveTelemetryAndAutopilot(t *testing.T) {
	s, _ := testServer(t, "admin", "Adm1n-secret")
	h := s.Handler()
	admin := login(t, h, "admin", "Adm1n-secret")
	viewer := newLocalUser(t, h, admin, "cio_view", auth.RoleViewer)

	// 1. 高管只读账号可访问 /api/executive，获得全链路流向、ROI 与简报
	rec := do(h, http.MethodGet, "/api/executive", "", viewer)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/executive failed for viewer: %d %s", rec.Code, rec.Body.String())
	}
	var ex ExecutiveResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &ex); err != nil {
		t.Fatalf("unmarshal executive response: %v", err)
	}
	if ex.Guard.ExecutiveBrief == "" || !strings.Contains(ex.Guard.ExecutiveBrief, "NETSA 安全运营简报") {
		t.Fatalf("expected non-empty executive brief, got %q", ex.Guard.ExecutiveBrief)
	}
	if ex.Flow.Detect.ActiveEngines != 6 || len(ex.Autopilot.Capabilities) != 6 || len(ex.Autopilot.Decisions) == 0 {
		t.Fatalf("unexpected flow/autopilot payload: engines=%d caps=%d decisions=%d",
			ex.Flow.Detect.ActiveEngines, len(ex.Autopilot.Capabilities), len(ex.Autopilot.Decisions))
	}

	// 2. 只读账号禁止切换自动驾驶模式
	if rec := do(h, http.MethodPost, "/api/autopilot", `{"level":"balanced"}`, viewer); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer should get 403 on POST /api/autopilot, got %d", rec.Code)
	}

	// 3. 管理员一键切换自动驾驶三档并验证联动状态生效
	if rec := do(h, http.MethodPost, "/api/autopilot", `{"level":"invalid"}`, admin); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid autopilot level should return 400, got %d", rec.Code)
	}
	for _, lvl := range []string{"balanced", "autonomous", "observe"} {
		rec := do(h, http.MethodPost, "/api/autopilot", `{"level":"`+lvl+`"}`, admin)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/autopilot (%s) failed: %d %s", lvl, rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out["level"] != lvl {
			t.Fatalf("unexpected autopilot response for %s: %s", lvl, rec.Body.String())
		}
	}
}
