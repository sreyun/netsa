package api

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"netsa/internal/block"
	"netsa/internal/config"
	"netsa/internal/guard"
	"netsa/internal/shield"
)

// 执行代理同步接口：返回生效中的地址与版本，并登记代理状态；自动封禁的设置与一键解除。
func TestGuardAndAutoBlockAPI(t *testing.T) {
	s, _ := testServer(t, "", "")
	s.Shield, _ = shield.New("")
	h := s.Handler()
	// 没有启用联动封禁时名单为空，虚拟补丁、Suricata 规则与文件监控照常同步
	if rec := get(h, "/api/guard/sync?name=web-1&shield=1"); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"items":[]`) || !strings.Contains(rec.Body.String(), `"shield"`) {
		t.Fatalf("未启用联动封禁时应返回空名单与虚拟补丁: %d %s", rec.Code, rec.Body.String()[:min(300, len(rec.Body.String()))])
	}
	var err error
	s.Block, err = block.New(block.Options{Cfg: config.BlockConfig{Enabled: true}, Path: filepath.Join(t.TempDir(), "block.json")})
	if err != nil {
		t.Fatal(err)
	}
	s.Guard = guard.NewRegistry("")
	h = s.Handler()

	rec := do(h, http.MethodPut, "/api/block/auto", `{"mode":"enforce","ttl_hours":2,"max_per_hour":10,"triggers":["decoy"]}`, nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"mode":"enforce"`) {
		t.Fatalf("修改设置: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(h, http.MethodPut, "/api/block/auto", `{"mode":"nope","max_per_hour":10}`, nil); rec.Code != 400 {
		t.Fatalf("未知模式应返回 400: %d", rec.Code)
	}
	if s.Block.AutoBlock("203.0.113.7", block.TriggerDecoy, "访问 /backup.zip", 0) == nil {
		t.Fatal("应自动封禁")
	}

	rec = get(h, "/api/guard/sync?name=web-1&version=1.20.0&backends=nft&applied=0")
	var res guard.SyncResponse
	decode(t, rec.Body.Bytes(), &res)
	if rec.Code != 200 || len(res.Items) != 1 || res.Items[0].IP != "203.0.113.7" || res.Version == "" || res.Interval == 0 {
		t.Fatalf("同步: %d %s", rec.Code, rec.Body.String())
	}
	if rec := get(h, "/api/guard/sync?name=bad%20name"); rec.Code != 400 {
		t.Fatalf("非法代理名称应返回 400: %d", rec.Code)
	}
	rec = get(h, "/api/guard/agents")
	if !strings.Contains(rec.Body.String(), `"name":"web-1"`) || !strings.Contains(rec.Body.String(), `"backends":"nft"`) {
		t.Fatalf("代理列表: %s", rec.Body.String())
	}
	rec = get(h, "/api/block")
	var bl map[string]any
	json.Unmarshal(rec.Body.Bytes(), &bl)
	if auto, _ := bl["auto"].(map[string]any); auto["mode"] != "enforce" || bl["agents"].(float64) != 1 {
		t.Fatalf("封禁列表中的自动封禁状态: %s", rec.Body.String())
	}

	if rec := do(h, http.MethodPost, "/api/block/release-auto", "", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"released":1`) {
		t.Fatalf("一键解除: %d %s", rec.Code, rec.Body.String())
	}
	if len(s.Block.Active()) != 0 {
		t.Fatal("解除后名单应为空")
	}
	if rec := do(h, http.MethodDelete, "/api/guard/agents/web-1", "", nil); rec.Code != 200 {
		t.Fatalf("删除代理: %d", rec.Code)
	}
	if rec := do(h, http.MethodDelete, "/api/guard/agents/web-1", "", nil); rec.Code != 404 {
		t.Fatalf("重复删除: %d", rec.Code)
	}
}

// 文件变化上报：转为主机事件送入检测流水线；缺少内容时返回 400。
func TestGuardEvents(t *testing.T) {
	s, _ := testServer(t, "", "")
	h := s.Handler()
	if rec := do(h, http.MethodPost, "/api/guard/events", `{"name":"web-1","events":[]}`, nil); rec.Code != 400 {
		t.Fatalf("空上报: %d", rec.Code)
	}
	go func() { <-s.Ingest.Out }()
	rec := do(h, http.MethodPost, "/api/guard/events", `{"name":"web-1","events":[{"path":"/var/www/upload/x.php","change":"created","size":30,"sha256":"ab","markers":["执行请求参数"]}]}`, nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"accepted":1`) {
		t.Fatalf("上报: %d %s", rec.Code, rec.Body.String())
	}
}
