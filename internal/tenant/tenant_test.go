package tenant

import "testing"

func TestTenantLifecycleIsolationAndMatching(t *testing.T) {
	dir := t.TempDir()
	m := New(dir)

	_, err := m.Upsert(Tenant{
		ID: "corp-a", Name: "华东金融子公司", Sources: []string{"fin-nginx"}, Hosts: []string{"fin.corp.local"}, Members: []string{"alice"},
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.Upsert(Tenant{
		ID: "corp-b", Name: "华南制造事业部", Sources: []string{"mfg-"}, Hosts: []string{"mfg.corp.local"}, Members: []string{"bob"},
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}

	if got := m.VisibleFor("alice", false); len(got) != 1 || got[0].ID != "corp-a" {
		t.Fatalf("alice 应仅见 corp-a: %+v", got)
	}
	if got := m.VisibleFor("admin", true); len(got) != 2 {
		t.Fatalf("admin 应见全部 2 个租户: %+v", got)
	}
	if !m.List()[0].Match("fin-nginx:access", "10.0.0.1") || !m.List()[0].Match("other", "https://fin.corp.local/api") {
		t.Fatalf("租户匹配规则未生效")
	}

	// 重载持久化验证 + 删除
	m2 := New(dir)
	if len(m2.List()) != 2 {
		t.Fatalf("重载后租户数不匹配: %d", len(m2.List()))
	}
	if err := m2.Delete("corp-b"); err != nil || len(m2.List()) != 1 {
		t.Fatalf("删除租户失败: %v", err)
	}
}
