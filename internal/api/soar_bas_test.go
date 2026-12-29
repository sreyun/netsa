package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"netsa/internal/guard"
)

func TestPhase3SOARBASAndGuard2API(t *testing.T) {
	s, _ := testServer(t, "admin", "Adm1n-secret")
	s.Guard = guard.NewRegistry("")
	h := s.Handler()
	admin := login(t, h, "admin", "Adm1n-secret")

	// 1. SOAR: GET /api/soar
	rec := do(h, http.MethodGet, "/api/soar", "", admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/soar failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. SOAR: SSRF 拦截校验
	badPB := `{"id":"ssrf-test","name":"坏剧本","enabled":true,"trigger":{"min_severity":"high"},"actions":[{"type":"cloud_waf_block","vendor":"aliyun","endpoint":"http://169.254.169.254/meta"}]}`
	if rec := do(h, http.MethodPost, "/api/soar/playbooks", badPB, admin); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF connector endpoint, got %d", rec.Code)
	}

	// 3. SOAR: 创建剧本 -> 模拟演练 -> 删除
	goodPB := `{"id":"auto-contain","name":"严重入侵自动处置","enabled":true,"require_approval":true,"cooldown_minutes":15,"trigger":{"min_severity":"high","only_proven":true},"actions":[{"type":"block_ip","ttl_hours":24},{"type":"im_notify"}]}`
	if rec := do(h, http.MethodPost, "/api/soar/playbooks", goodPB, admin); rec.Code != http.StatusOK {
		t.Fatalf("POST /api/soar/playbooks failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(h, http.MethodPost, "/api/soar/playbooks/auto-contain/run", `{"ip":"198.51.100.55","dry_run":true}`, admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/soar/playbooks/{id}/run failed: %d %s", rec.Code, rec.Body.String())
	}
	var runResp struct {
		Status string `json:"status"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &runResp)
	if runResp.Status != "dry_run" {
		t.Fatalf("expected dry_run status, got %s", rec.Body.String())
	}
	if rec := do(h, http.MethodDelete, "/api/soar/playbooks/auto-contain", "", admin); rec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/soar/playbooks failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Micro-BAS: 运行 18 项安全自测并验证缓存读取
	rec = do(h, http.MethodPost, "/api/bas/run", "{}", admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/bas/run failed: %d %s", rec.Code, rec.Body.String())
	}
	var basResp struct {
		Total    int    `json:"total"`
		Detected int    `json:"detected"`
		Score    int    `json:"score"`
		Grade    string `json:"grade"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &basResp); err != nil {
		t.Fatal(err)
	}
	if basResp.Total != 18 || basResp.Detected < 17 {
		t.Fatalf("unexpected BAS report: %+v", basResp)
	}
	rec = do(h, http.MethodGet, "/api/bas/last", "", admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/bas/last failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Guard 2.0 跨平台主机遥测（OS/Arch/Group/CPUs）
	rec = do(h, http.MethodGet, "/api/guard/sync?name=win-edge-01&version=1.29.0&backends=winfw&applied=12&os=windows&arch=amd64&group=dmz-win&cpus=8", "", admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/guard/sync failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(h, http.MethodGet, "/api/guard/agents", "", admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/guard/agents failed: %d %s", rec.Code, rec.Body.String())
	}
	var agResp struct {
		Agents []struct {
			Name     string `json:"name"`
			OS       string `json:"os"`
			Arch     string `json:"arch"`
			Group    string `json:"group"`
			CPUCores int    `json:"cpu_cores"`
		} `json:"agents"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &agResp)
	if len(agResp.Agents) != 1 || agResp.Agents[0].OS != "windows" || agResp.Agents[0].Group != "dmz-win" || agResp.Agents[0].CPUCores != 8 {
		t.Fatalf("Guard 2.0 遥测未正确记录: %+v", agResp.Agents)
	}
}
