package api

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"

	"netsa/internal/rulemgr"
)

func TestPhase2UEBAAndSigmaFullAPI(t *testing.T) {
	s, _ := testServer(t, "admin", "Adm1n-secret")
	rm, err := rulemgr.New(rulemgr.Options{Path: filepath.Join(t.TempDir(), "rules.json")})
	if err != nil {
		t.Fatal(err)
	}
	s.Rules = rm
	h := s.Handler()
	admin := login(t, h, "admin", "Adm1n-secret")

	// 1. GET /api/ueba
	rec := do(h, http.MethodGet, "/api/ueba", "", admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/ueba failed: %d %s", rec.Code, rec.Body.String())
	}
	var uebaResp struct {
		MultiBuiltin   int   `json:"multi_rules_builtin"`
		SequenceChains []any `json:"sequence_chains"`
		OWASPAPIChecks []any `json:"owasp_api_checks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &uebaResp); err != nil {
		t.Fatal(err)
	}
	if uebaResp.MultiBuiltin < 5 || len(uebaResp.SequenceChains) < 5 || len(uebaResp.OWASPAPIChecks) < 5 {
		t.Fatalf("unexpected /api/ueba summary: %+v", uebaResp)
	}

	// 2. POST /api/rules/sigma-full (preview -> apply -> delete)
	yamlStr := "title: Linux Netcat Reverse Shell\nid: 99887766-5544-3322-1100-aabbccddeeff\nlevel: critical\nlogsource:\n  category: process_creation\n  product: linux\ndetection:\n  selection:\n    Image|endswith:\n      - /nc\n      - /ncat\n    CommandLine|contains:\n      - -e /bin/sh\n  condition: selection\n"
	bodyPreview, _ := json.Marshal(map[string]any{"yaml": yamlStr, "apply": false})
	rec = do(h, http.MethodPost, "/api/rules/sigma-full", string(bodyPreview), admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("sigma-full preview failed: %d %s", rec.Code, rec.Body.String())
	}
	var pre struct {
		MultiRules []struct {
			ID string `json:"id"`
		} `json:"multi_rules"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pre)
	if len(pre.MultiRules) != 1 {
		t.Fatalf("expected 1 multi_rule in preview, got %s", rec.Body.String())
	}

	bodyApply, _ := json.Marshal(map[string]any{"yaml": yamlStr, "apply": true, "shadow": true})
	rec = do(h, http.MethodPost, "/api/rules/sigma-full", string(bodyApply), admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("sigma-full apply failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = do(h, http.MethodDelete, "/api/rules/multi/"+pre.MultiRules[0].ID, "", admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/rules/multi failed: %d %s", rec.Code, rec.Body.String())
	}
}
