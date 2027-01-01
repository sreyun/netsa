package auth

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSessionIdentitySurvivesRestartButNotRecreation(t *testing.T) {
	opt := Options{File: filepath.Join(t.TempDir(), "users.json"), ConfigUser: "operator", ConfigPassword: "Demo-pass1"}
	m, _ := newMgr(t, opt)
	if err := m.CreateUser("staff", RoleViewer, "View3r-pass"); err != nil {
		t.Fatal(err)
	}
	_, original, err := m.Login("staff", "View3r-pass", "192.0.2.11", "")
	if err != nil {
		t.Fatal(err)
	}
	m, _ = newMgr(t, opt)
	if _, _, ok := m.Verify(original); !ok {
		t.Fatal("同一账号重启后应保留会话")
	}
	if err := m.DeleteUser("staff"); err != nil {
		t.Fatal(err)
	}
	if err := m.CreateUser("staff", RoleAnalyst, "NewViewer-42"); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := m.Verify(original); ok {
		t.Fatal("同名重建的账号不应继承原会话")
	}
	if s, _, err := m.Login("staff", "NewViewer-42", "192.0.2.11", ""); err != nil || s.Role != RoleAnalyst {
		t.Fatalf("新账号应能正常登录: %v", err)
	}
}

func TestLegacySessionAndAbsoluteExpiration(t *testing.T) {
	m, _ := newMgr(t, Options{ConfigUser: "operator", ConfigPassword: "Demo-pass1", TTL: time.Hour, MaxAge: 10 * time.Minute})
	now := time.Now().Truncate(time.Second)
	m.nowFunc = func() time.Time { return now }
	s, tok, err := m.Login("operator", "Demo-pass1", "192.0.2.11", "")
	if err != nil || !s.Expires.Equal(now.Add(10*time.Minute)) {
		t.Fatalf("首次登录应遵守最长有效期: %v", err)
	}
	// 不含账号实例标识的旧格式仍应可读。
	legacy := m.signClaims(claims{U: "operator", G: 0, SID: randomID(), IAT: now.Unix(), EXP: now.Add(time.Hour).Unix()})
	now = s.Expires.Add(-time.Second)
	for _, v := range []string{tok, legacy} {
		if _, next, ok := m.Verify(v); !ok || next != "" {
			t.Fatal("到达最长有效期之前可用，但不能重复签发相同到期时间的凭据")
		}
	}
	now = s.Expires
	for _, v := range []string{tok, legacy} {
		if _, _, ok := m.Verify(v); ok {
			t.Fatal("到达最长有效期时应失效")
		}
	}
}

func TestBasicReloadAndDirectoryChange(t *testing.T) {
	file := filepath.Join(t.TempDir(), "users.json")
	m, initial := newMgr(t, Options{File: file})
	if _, err := m.CheckBasic("admin", initial, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if err := SetPassword(file, "admin", "New-passw0rd!"); err != nil {
		t.Fatal(err)
	}
	// 文件系统时间戳精度可能较低，显式改变修改时间并让下次请求进行检查。
	touch := m.fileMod.Add(10 * time.Second)
	if err := os.Chtimes(file, touch, touch); err != nil {
		t.Fatal(err)
	}
	m.statAt = time.Time{}
	if _, err := m.CheckBasic("admin", initial, "192.0.2.1"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("热重载后旧缓存应失效: %v", err)
	}
	if _, err := m.CheckBasic("admin", "New-passw0rd!", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	m.SetExternalAuth(func(string, string) (string, error) { return RoleViewer, nil })
	if _, err := m.CheckBasic("staff", "demo", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	m.SetExternalAuth(nil)
	if _, err := m.CheckBasic("staff", "demo", "192.0.2.1"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("停用目录认证后缓存应失效: %v", err)
	}
}

func TestDirectoryResultRecheckedBeforeIssuingSession(t *testing.T) {
	m, _ := newMgr(t, Options{ConfigUser: "operator", ConfigPassword: "Demo-pass1"})
	m.SetExternalAuth(func(string, string) (string, error) { m.SetExternalAuth(nil); return RoleViewer, nil })
	if _, _, err := m.Login("staff", "demo", "192.0.2.1", ""); !errors.Is(err, ErrBadCredentials) || m.HasUser("staff") {
		t.Fatal("不应接受配置改变前的目录查询结果")
	}
	m.SetExternalAuth(func(string, string) (string, error) { return "unknown", nil })
	if _, _, err := m.Login("other", "demo", "192.0.2.1", ""); !errors.Is(err, ErrBadCredentials) || m.HasUser("other") {
		t.Fatal("目录返回未知角色不应创建账号")
	}
	_, old, err := m.ExternalLogin("staff", RoleViewer, "192.0.2.1", "")
	if err != nil {
		t.Fatal(err)
	}
	_, current, err := m.ExternalLogin("STAFF", RoleAnalyst, "192.0.2.1", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := m.Verify(old); ok {
		t.Fatal("旧会话不能自动继承提升后的权限")
	}
	if s, _, ok := m.Verify(current); !ok || s.Role != RoleAnalyst {
		t.Fatal("应保留新角色登录会话")
	}
	if RoleAtLeast(RoleAdmin, "unknown") || RoleAtLeast("unknown", RoleViewer) || !RoleAtLeast(RoleAdmin, RoleViewer) {
		t.Fatal("角色比较错误")
	}
}

func TestTokenActivityPersistenceAndExpiration(t *testing.T) {
	file := filepath.Join(t.TempDir(), "users.json")
	m, _ := newMgr(t, Options{File: file, ConfigUser: "operator", ConfigPassword: "Demo-pass1"})
	start := time.Now().Truncate(time.Second)
	now := start
	m.nowFunc = func() time.Time { return now }
	raw, v, err := m.CreateToken("operator", "monitor", RoleMetrics, "operator", 1)
	if err != nil {
		t.Fatal(err)
	}
	persisted := func() *APIToken {
		t.Helper()
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var d fileData
		if err := json.Unmarshal(b, &d); err != nil || len(d.Tokens) != 1 {
			t.Fatalf("令牌文件读取失败: %v", err)
		}
		return d.Tokens[0]
	}
	for i := range 5 {
		now = start.Add(time.Duration(i) * 15 * time.Minute)
		if _, ok := m.VerifyToken(raw, "192.0.2.1"); !ok {
			t.Fatal("令牌意外失效")
		}
		want := start
		if i == 4 {
			want = now
		}
		if seen := persisted().LastUsed; !seen.Equal(want) {
			t.Fatalf("第 %d 次访问落盘时间 %v，期望 %v", i+1, seen, want)
		}
	}
	now = v.Expires.Add(-time.Second)
	if s, ok := m.VerifyToken(raw, "192.0.2.2"); !ok || !s.Expires.Equal(v.Expires) {
		t.Fatal("令牌会话有效期不得超过令牌有效期")
	}
	now = v.Expires
	if _, ok := m.VerifyToken(raw, "192.0.2.3"); ok {
		t.Fatal("到期时刻仍接受了令牌")
	}
	if v := m.Tokens()[0]; !v.Expired || v.LastIP != "192.0.2.2" {
		t.Fatal("视图过期判定不一致或无效请求污染了最近使用信息")
	}
}

func TestInMemoryRevocationsExpire(t *testing.T) {
	m, _ := newMgr(t, Options{ConfigUser: "operator", ConfigPassword: "Demo-pass1", TTL: time.Minute})
	now := time.Now().Truncate(time.Second)
	m.nowFunc = func() time.Time { return now }
	s, tok, err := m.Login("operator", "Demo-pass1", "192.0.2.11", "")
	if err != nil {
		t.Fatal(err)
	}
	m.Logout(s)
	if _, _, ok := m.Verify(tok); ok {
		t.Fatal("退出后会话应失效")
	}
	now = now.Add(3 * time.Minute)
	m.LogAction("operator", "192.0.2.11", "test", "", true, "")
	if len(m.revoked) != 0 {
		t.Fatal("纯内存实例未清理过期吊销记录")
	}
}
