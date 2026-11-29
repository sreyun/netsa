package api

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"netsa/internal/block"
	"netsa/internal/config"
	"netsa/internal/whitelist"
)

// 全局白名单接口：登记后立即生效（查询命中）、名单内地址的封禁随之解除；无效写法返回原因；配置文件中的条目不能删除。
func TestWhitelistAPI(t *testing.T) {
	s, _ := testServer(t, "", "")
	wl, err := whitelist.New([]string{"10.0.0.0/8"}, filepath.Join(t.TempDir(), "whitelist.json"))
	if err != nil {
		t.Fatal(err)
	}
	s.Whitelist = wl
	s.Block, err = block.New(block.Options{Cfg: config.BlockConfig{Enabled: true, AllowSelfApprove: true}, Trusted: wl.Contains})
	if err != nil {
		t.Fatal(err)
	}
	it, err := s.Block.Request("203.0.113.7", "x", 0, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Block.Approve(it.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	h := s.Handler()

	rec := do(h, http.MethodPost, "/api/whitelist", `{"value":"203.0.113.0-203.0.113.15","note":"合作方监控"}`, nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"released_blocks":1`) {
		t.Fatalf("登记: %d %s", rec.Code, rec.Body.String())
	}
	if len(s.Block.Active()) != 0 {
		t.Fatal("名单内地址的封禁应解除")
	}
	if rec := do(h, http.MethodPost, "/api/whitelist", `{"value":"0.0.0.0/0","note":"x"}`, nil); rec.Code != 400 || !strings.Contains(rec.Body.String(), "范围过大") {
		t.Fatalf("范围过大: %d %s", rec.Code, rec.Body.String())
	}
	var chk struct {
		Matched bool            `json:"matched"`
		Entry   whitelist.Entry `json:"entry"`
	}
	rec = get(h, "/api/whitelist/check?ip=203.0.113.9")
	if json.Unmarshal(rec.Body.Bytes(), &chk); !chk.Matched || chk.Entry.Note != "合作方监控" {
		t.Fatalf("查询: %s", rec.Body.String())
	}
	if rec := get(h, "/api/whitelist/check?ip=10.0.0.0/8"); rec.Code != 400 {
		t.Fatalf("查询只接受单个地址: %d", rec.Code)
	}
	var list struct {
		Entries []whitelist.Entry `json:"entries"`
	}
	json.Unmarshal(get(h, "/api/whitelist").Body.Bytes(), &list)
	if len(list.Entries) != 2 || list.Entries[0].Source != "config" || list.Entries[1].Scope != "public" {
		t.Fatalf("列表: %+v", list.Entries)
	}
	if rec := do(h, http.MethodDelete, "/api/whitelist/"+list.Entries[0].ID, "", nil); rec.Code != 400 {
		t.Fatalf("配置文件中的条目不能删除: %d", rec.Code)
	}
	if rec := do(h, http.MethodDelete, "/api/whitelist/"+list.Entries[1].ID, "", nil); rec.Code != 200 {
		t.Fatalf("删除: %d %s", rec.Code, rec.Body.String())
	}
	if wl.Contains("203.0.113.9") {
		t.Fatal("删除后立即恢复检测")
	}
}
