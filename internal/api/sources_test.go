package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"netsa/internal/config"
	"netsa/internal/srcui"
)

// 页面添加数据源：试读、添加后立即启动、重名与目录限制返回原因、删除后停止；上线检查列出各项状态。
func TestSourcesUIAPI(t *testing.T) {
	s, _ := testServer(t, "", "")
	dir := t.TempDir()
	logs := filepath.Join(dir, "logs")
	os.MkdirAll(logs, 0o755)
	f := filepath.Join(logs, "access.log")
	os.WriteFile(f, []byte(`203.0.113.5 - - [05/Nov/2026:10:00:00 +0800] "GET /a HTTP/1.1" 200 12 "-" "curl/8.0"`+"\n"), 0o644)
	started := 0
	stopped := 0
	s.SourcesUI = srcui.New(filepath.Join(dir, "state", "sources-ui.json"), func(sc config.SourceConfig) (func(), error) {
		started++
		return func() { stopped++ }, nil
	}, []string{logs}, []string{filepath.Join(dir, "state")}, nil)
	h := s.Handler()
	body := func(v map[string]any) string { b, _ := json.Marshal(v); return string(b) }

	rec := do(h, http.MethodPost, "/api/sources/preview", body(map[string]any{"path": f}), nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"parsed":1`) {
		t.Fatalf("试读: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(h, http.MethodPost, "/api/sources/ui", body(map[string]any{"name": "app", "path": "/etc/passwd"}), nil); rec.Code != 400 || !strings.Contains(rec.Body.String(), "只能读取") {
		t.Fatalf("目录之外应拒绝: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(h, http.MethodPost, "/api/sources/ui", body(map[string]any{"name": "app", "path": f, "host": "www.example.com"}), nil); rec.Code != 200 || started != 1 {
		t.Fatalf("添加: %d %s", rec.Code, rec.Body.String())
	}
	if rec := get(h, "/api/sources/ui"); !strings.Contains(rec.Body.String(), `"name":"app"`) || !strings.Contains(rec.Body.String(), `"running":true`) {
		t.Fatalf("列表: %s", rec.Body.String())
	}
	if rec := do(h, http.MethodDelete, "/api/sources/ui/nope", "", nil); rec.Code != 404 {
		t.Fatalf("不存在的数据源: %d", rec.Code)
	}
	if rec := do(h, http.MethodDelete, "/api/sources/ui/app", "", nil); rec.Code != 200 || stopped != 1 {
		t.Fatalf("删除: %d %s", rec.Code, rec.Body.String())
	}

	rec = get(h, "/api/setup")
	var res struct {
		Items []setupItem `json:"items"`
		Total int         `json:"total"`
	}
	decode(t, rec.Body.Bytes(), &res)
	keys := map[string]string{}
	for _, it := range res.Items {
		keys[it.Key] = it.Status
	}
	if res.Total == 0 || keys["auth"] != "warn" || keys["https"] != "warn" || keys["robots"] != "todo" || keys["sources"] != "todo" {
		t.Fatalf("上线检查: %+v", res.Items)
	}

	s.SourcesUI = nil
	if rec := do(s.Handler(), http.MethodPost, "/api/sources/ui", body(map[string]any{"path": f}), nil); rec.Code != 503 {
		t.Fatalf("不可用时应返回 503: %d", rec.Code)
	}
}
