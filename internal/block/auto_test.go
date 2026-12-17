package block

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netsa/internal/config"
)

// 自动封禁：关闭时忽略；观察模式只记录（同一地址一天一条）；执行模式直接生效并进入名单；
// 未开启的触发条件、保护名单与内网地址不封；超过每小时上限的只记录；人工解除后一个封禁时长内不再自动封禁。
func TestAutoBlock(t *testing.T) {
	m := newManager(t, config.BlockConfig{Protect: []string{"203.0.113.200"}})
	if st, _ := m.Auto(); st.Mode != ModeOff || len(st.Triggers) != 4 || st.TTL != 24*time.Hour || st.MaxPerHour != 30 {
		t.Fatalf("默认设置: %+v", st)
	}
	if it := m.AutoBlock("203.0.113.1", TriggerProven, "x", 0); it != nil {
		t.Fatal("关闭时不应处理")
	}

	if _, err := m.SetAuto(ModeObserve, time.Hour, 2, []string{TriggerDecoy, TriggerProven}, "admin"); err != nil {
		t.Fatal(err)
	}
	it := m.AutoBlock("203.0.113.1", TriggerProven, "命令注入成功", 7)
	if it == nil || it.Status != StatusObserved || !it.Auto || it.IncidentID != 7 || !strings.Contains(it.Reason, "有证据的攻击成功") {
		t.Fatalf("观察模式应记录: %+v", it)
	}
	if m.AutoBlock("203.0.113.1", TriggerProven, "again", 0) != nil {
		t.Fatal("观察模式同一地址一天只记录一条")
	}
	if len(m.Active()) != 0 || m.Blocked("203.0.113.1") {
		t.Fatal("观察模式不应下发")
	}
	if m.AutoBlock("203.0.113.2", TriggerBrute, "x", 0) != nil {
		t.Fatal("未开启的触发条件不应处理")
	}
	for _, ip := range []string{"10.0.0.5", "203.0.113.200", "198.51.100.9", "bad"} {
		if m.AutoBlock(ip, TriggerDecoy, "x", 0) != nil {
			t.Fatalf("%s 不能封禁", ip)
		}
	}

	if _, err := m.SetAuto(ModeEnforce, time.Hour, 2, nil, "admin"); err != nil {
		t.Fatal(err)
	}
	a := m.AutoBlock("203.0.113.1", TriggerProven, "x", 0)
	b := m.AutoBlock("203.0.113.3", TriggerDecoy, "x", 0)
	if a == nil || a.Status != StatusActive || b == nil || b.Status != StatusActive || a.Expires.Sub(a.Decided) != time.Hour {
		t.Fatalf("执行模式应直接生效: %+v %+v", a, b)
	}
	if !m.Blocked("203.0.113.1") || len(m.Active()) != 2 {
		t.Fatalf("名单: %v", m.Active())
	}
	if m.AutoBlock("203.0.113.1", TriggerDecoy, "x", 0) != nil {
		t.Fatal("已封禁的地址不重复处理")
	}
	c := m.AutoBlock("203.0.113.4", TriggerConfirmed, "x", 0)
	if c == nil || c.Status != StatusObserved || !strings.Contains(c.Note, "上限") {
		t.Fatalf("超过每小时上限应只记录: %+v", c)
	}
	if _, stats := m.Auto(); stats.LastHour != 2 || stats.Throttled != 1 {
		t.Fatalf("统计: %+v", stats)
	}

	if n := m.ReleaseAuto("admin", ""); n != 2 || len(m.Active()) != 0 || m.Blocked("203.0.113.1") {
		t.Fatalf("一键解除: %d %v", n, m.Active())
	}
	if m.AutoBlock("203.0.113.1", TriggerDecoy, "x", 0) != nil {
		t.Fatal("人工解除后一个封禁时长内不再自动封禁")
	}

	// 设置保存后重新加载
	m2, err := New(Options{Cfg: config.BlockConfig{Enabled: true}, Path: m.opt.Path})
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := m2.Auto(); st.Mode != ModeEnforce || !st.FromUI || st.MaxPerHour != 2 {
		t.Fatalf("重启后的设置: %+v", st)
	}
	if _, err := m.SetAuto("bad", 0, 1, nil, "a"); err == nil {
		t.Fatal("未知模式应报错")
	}
	if _, err := m.SetAuto(ModeEnforce, 0, 1, []string{"nope"}, "a"); err == nil {
		t.Fatal("未知触发条件应报错")
	}
	if _, err := m.SetAuto(ModeEnforce, 0, 0, nil, "a"); err == nil {
		t.Fatal("每小时上限为 0 应报错")
	}
	if _, err := New(Options{Cfg: config.BlockConfig{Enabled: true, Auto: config.AutoBlockConfig{Mode: "x"}}, Path: filepath.Join(t.TempDir(), "b.json")}); err == nil {
		t.Fatal("配置文件中未知模式应报错")
	}
}

// 封禁效果确认：生效后两分钟内的访问不计入，之后到达业务的计为仍有访问、被拒绝的计为已拦截；不在名单中的地址不受影响。
func TestEffect(t *testing.T) {
	m := newManager(t, config.BlockConfig{AllowSelfApprove: true})
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	m.nowFunc = func() time.Time { return now }
	it, _ := m.Request("203.0.113.9", "x", time.Hour, 0, "admin")
	if _, err := m.Approve(it.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	m.Seen("203.0.113.9", now.Add(time.Minute), true) // 宽限期内
	m.Seen("203.0.113.9", now.Add(5*time.Minute), true)
	m.Seen("203.0.113.9", now.Add(6*time.Minute), false)
	m.Seen("203.0.113.9", now.Add(7*time.Minute), false)
	m.Seen("203.0.113.10", now.Add(7*time.Minute), true)
	got := m.List(1)[0]
	if got.Effect == nil || got.Effect.Leaked != 1 || got.Effect.Blocked != 2 || !got.Effect.Last.Equal(now.Add(7*time.Minute)) {
		t.Fatalf("效果: %+v", got.Effect)
	}
	if m.Leaking() != 1 {
		t.Fatal("应有 1 条仍有访问的封禁")
	}
	if items := m.ActiveItems(); len(items) != 1 || items[0].IP != "203.0.113.9" || !items[0].Expires.Equal(now.Add(time.Hour)) {
		t.Fatalf("生效名单: %+v", items)
	}
	// 效果统计在 Tick 时保存
	m.Tick()
	m2, _ := New(Options{Cfg: config.BlockConfig{Enabled: true}, Path: m.opt.Path})
	if e := m2.List(1)[0].Effect; e == nil || e.Leaked != 1 {
		t.Fatalf("重启后的效果统计: %+v", e)
	}
	if !m2.Blocked("203.0.113.9") {
		t.Fatal("重启后名单快照应恢复")
	}
	var nilm *Manager
	nilm.Seen("1.2.3.4", now, true)
	if nilm.Blocked("1.2.3.4") || nilm.Leaking() != 0 || nilm.ActiveItems() != nil || nilm.AutoBlock("1.2.3.4", TriggerDecoy, "", 0) != nil {
		t.Fatal("nil 方法应安全")
	}
}
