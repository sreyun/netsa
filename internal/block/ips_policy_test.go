package block

import (
	"testing"
	"time"

	"netsa/internal/config"
)

func TestIPSPolicyHighFreqAndPromote(t *testing.T) {
	m := newManager(t, config.BlockConfig{Protect: []string{"203.0.113.250"}})
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	m.nowFunc = func() time.Time { return now }

	// 配置观察模式 + 高频攻击阈值（3 分钟内 >= 4 次） + 严重级告警
	st, err := m.SetAutoPolicy(AutoPolicy{
		Mode:          ModeObserve,
		TTL:           2 * time.Hour,
		MaxPerHour:    20,
		Triggers:      []string{TriggerCritical, TriggerHighFreq, TriggerIntel},
		FreqWindow:    3 * time.Minute,
		FreqThreshold: 4,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if st.FreqWindow != 3*time.Minute || st.FreqThreshold != 4 {
		t.Fatalf("高频策略未生效: %+v", st)
	}

	// 内网 / 保护名单地址不计入滑动窗口
	for i := 0; i < 6; i++ {
		if _, hit := m.RecordAttack("10.0.0.9", now.Add(time.Duration(i)*time.Second)); hit {
			t.Fatal("内网地址不应触发高频 IPS")
		}
		if _, hit := m.RecordAttack("203.0.113.250", now.Add(time.Duration(i)*time.Second)); hit {
			t.Fatal("保护名单地址不应触发高频 IPS")
		}
	}

	// 外部攻击者在窗口内累计 4 次触发 high_freq_attack
	for i := 0; i < 3; i++ {
		if n, hit := m.RecordAttack("203.0.113.88", now.Add(time.Duration(i)*10*time.Second)); hit || n != i+1 {
			t.Fatalf("第 %d 次不应触发: n=%d hit=%v", i+1, n, hit)
		}
	}
	cnt, hit := m.RecordAttack("203.0.113.88", now.Add(40*time.Second))
	if !hit || cnt != 4 {
		t.Fatalf("第 4 次应触发高频阈值: cnt=%d hit=%v", cnt, hit)
	}
	obs := m.AutoBlock("203.0.113.88", TriggerHighFreq, "高频扫描", 12)
	if obs == nil || obs.Status != StatusObserved || obs.Trigger != TriggerHighFreq {
		t.Fatalf("观察模式应生成 observed 记录: %+v", obs)
	}
	if stOf := m.StatusOf("203.0.113.88"); stOf == nil || stOf.Status != StatusObserved {
		t.Fatalf("StatusOf 应返回 observed 记录: %+v", stOf)
	}

	// 管理员一键将 observed 转为正式封禁（Promote）
	promoted, err := m.Promote(obs.ID, 0, "admin", "确认恶意扫描，转正式封禁")
	if err != nil {
		t.Fatal(err)
	}
	if promoted.Status != StatusActive || !m.Blocked("203.0.113.88") || promoted.TTL != 2*time.Hour {
		t.Fatalf("Promote 后应立即生效: %+v", promoted)
	}
	if stOf := m.StatusOf("203.0.113.88"); stOf == nil || stOf.Status != StatusActive {
		t.Fatalf("StatusOf 应返回 active 记录: %+v", stOf)
	}

	// AutoBlockAny 应跳过未勾选的触发条件，命中第一个勾选的扩展触发条件
	item := m.AutoBlockAny("203.0.113.99", []TriggerMatch{
		{Trigger: TriggerProven, Reason: "not enabled"},
		{Trigger: TriggerCritical, Reason: "严重 RCE 告警"},
	}, 20)
	if item == nil || item.Trigger != TriggerCritical {
		t.Fatalf("AutoBlockAny 应命中已启用的 TriggerCritical: %+v", item)
	}

	// 重启后高频窗口与阈值应保持
	m2, err := New(Options{Cfg: config.BlockConfig{Enabled: true}, Path: m.opt.Path})
	if err != nil {
		t.Fatal(err)
	}
	if st2, _ := m2.Auto(); st2.FreqWindow != 3*time.Minute || st2.FreqThreshold != 4 {
		t.Fatalf("重启后高频策略丢失: %+v", st2)
	}
}
