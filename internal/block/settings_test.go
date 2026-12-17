package block

import (
	"path/filepath"
	"testing"
	"time"

	"netsa/internal/config"
)

// 联动封禁可以在页面上启用、停用并修改保护名单，保存后立即生效，重启后保持页面上的设置。
func TestSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "block.json")
	m, err := New(Options{Cfg: config.BlockConfig{Enabled: false}, Path: path})
	if err != nil || m == nil {
		t.Fatalf("未启用时也应返回管理器: %v %v", m, err)
	}
	if m.Enabled() {
		t.Fatal("配置文件未启用")
	}
	if _, err := m.Request("198.51.100.7", "x", 0, 0, "a"); err != ErrDisabled {
		t.Fatalf("未启用时不能申请: %v", err)
	}
	if _, err := m.SetSettings(Settings{Enabled: true, Protect: []string{"bad"}}, "admin"); err == nil {
		t.Fatal("无效的保护名单应被拒绝")
	}
	if m.Enabled() {
		t.Fatal("保存失败时设置不应改变")
	}
	if _, err := m.SetSettings(Settings{Enabled: true, DefaultTTL: 48 * time.Hour, MaxTTL: 24 * time.Hour}, "admin"); err == nil {
		t.Fatal("默认时长超过上限应被拒绝")
	}
	st, err := m.SetSettings(Settings{Enabled: true, Protect: []string{" 203.0.113.0/24 ", ""}, DefaultTTL: 2 * time.Hour, AllowSelfApprove: true}, "admin")
	if err != nil || !st.Enabled || !st.FromUI || st.ChangedBy != "admin" || len(st.Protect) != 1 || st.Protect[0] != "203.0.113.0/24" || st.MaxTTL != defaultMax {
		t.Fatalf("保存设置: %+v %v", st, err)
	}
	if _, err := m.Request("203.0.113.9", "x", 0, 0, "a"); err == nil {
		t.Fatal("保护名单中的地址不能封禁")
	}
	it, err := m.Request("198.51.100.7", "扫描", 0, 0, "a")
	if err != nil || it.TTL != 2*time.Hour {
		t.Fatalf("启用后可以申请，默认时长按页面设置: %+v %v", it, err)
	}
	if _, err := m.Approve(it.ID, "a"); err != nil {
		t.Fatalf("允许自己审批: %v", err)
	}
	if !m.Blocked("198.51.100.7") || len(m.Active()) != 1 {
		t.Fatal("批准后应生效")
	}

	// 停用：名单立即清空，记录保留
	if _, err := m.SetSettings(Settings{Enabled: false, Protect: st.Protect}, "admin"); err != nil {
		t.Fatal(err)
	}
	if m.Blocked("198.51.100.7") || len(m.Active()) != 0 || len(m.List(10)) != 1 {
		t.Fatal("停用后名单应为空、记录保留")
	}

	// 重启后使用页面上的设置（配置文件写的是启用）
	m2, err := New(Options{Cfg: config.BlockConfig{Enabled: true}, Path: path})
	if err != nil || m2.Enabled() || !m2.Settings().FromUI || len(m2.Settings().Protect) != 1 {
		t.Fatalf("重启后应保持页面设置: %+v %v", m2.Settings(), err)
	}
	// 再次启用：没到期的封禁恢复生效
	if _, err := m2.SetSettings(Settings{Enabled: true}, "admin"); err != nil || !m2.Blocked("198.51.100.7") {
		t.Fatalf("再次启用后封禁应恢复: %v", err)
	}
	// 加入保护名单的地址立即解除
	if _, err := m2.SetSettings(Settings{Enabled: true, Protect: []string{"198.51.100.0/24"}}, "admin"); err != nil || m2.Blocked("198.51.100.7") {
		t.Fatalf("加入保护名单后应解除: %v", err)
	}

	var nilM *Manager
	if nilM.Enabled() || nilM.Blocked("1.2.3.4") {
		t.Fatal("nil 管理器视为未启用")
	}
}
