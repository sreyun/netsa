package detect

import (
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"netsa/internal/config"
	"netsa/internal/model"
)

func TestLoginResponseIsolation(t *testing.T) {
	th := config.Default().Detect.Thresholds
	th.BruteLogin = 10
	now := time.Now()
	for _, tc := range []struct {
		name, otherHost, otherPath string
	}{
		{"同路径不同站点", "b.example", "/login"},
		{"同站点不同接口", "a.example", "/api/login"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := NewBehavior(th)
			post := func(host, uri string, code int) model.Hit {
				e := &model.Event{Kind: model.KindWeb, Time: now, SrcIP: "198.51.100.55", Host: host, URI: uri, Method: "POST", Status: code}
				return hitIDs(b.Observe(e))["bhv-webbrute-ok"]
			}
			for range 40 {
				post("a.example", "/login", 401)
			}
			for range 4 {
				if h := post(tc.otherHost, tc.otherPath, 200); h.RuleID != "" {
					t.Fatalf("混用其他接口响应或提交次数: %+v", h)
				}
			}
			h := post("a.example", "/login?lang=zh", 200)
			if h.Result != model.ResultSuccess || !strings.Contains(h.Evidence, "40 次") {
				t.Fatalf("原站点登录响应变化未被独立识别: %+v", h)
			}
			if h := post("a.example", "/login", 200); h.RuleID != "" {
				t.Fatalf("同一窗口重复告警: %+v", h)
			}
		})
	}
	for _, status := range []int{0, 503} {
		if looksLikeLoginSuccess(map[int]int{status: 40}, 200) {
			t.Fatalf("缺失响应或服务恢复不应作为登录成功证据: %d", status)
		}
	}
}

func TestDistributedLoginOnlyAllocatesOnFailure(t *testing.T) {
	th := config.Default().Detect.Thresholds
	th.DistBruteIPs, th.DistBruteLogins = 2, 3
	b := NewBehavior(th)
	ev := &model.Event{Host: "demo.example", SrcIP: "198.51.100.1", Status: 200, Time: time.Now()}
	for i := range 5001 {
		b.distBrute(ev, fmt.Sprintf("/tenant/%d/login", i))
	}
	if len(b.logins) != 0 {
		t.Fatalf("正常登录占用了 %d 个失败窗口", len(b.logins))
	}
	for i, status := range []int{401, 403, 429, 401} {
		ev.Status = status
		if i == 2 {
			ev.SrcIP = "198.51.100.2"
		}
		h, got := b.distBrute(ev, "/login")
		if got != (i == 2) || got && h.RuleID != "bhv-distbrute" {
			t.Fatalf("第 %d 次失败的阈值或去重错误: %+v", i+1, h)
		}
	}
}

func TestFirewallTargetPromotion(t *testing.T) {
	th := config.Default().Detect.Thresholds
	th.BruteConns, th.HostSweep, th.PortScanPorts = 3, 3, 2
	b := NewBehavior(th)
	e := &model.Event{Kind: model.KindFirewall, Time: time.Now(), SrcIP: "198.51.100.1", Proto: "tcp", Action: model.ActionDeny}
	observe := func(ip string, port int) map[string]model.Hit {
		e.DstIP, e.DstPort = ip, port
		return hitIDs(b.Observe(e))
	}
	for range 2 {
		observe("10.0.0.1", 22)
	}
	w := b.fw[e.SrcIP]
	if w.ports != nil || w.sweep != nil || w.authHost != nil || w.portCount() != 1 || b.SweepHosts(e.SrcIP, 22) != 1 || b.SweepHosts(e.SrcIP, 80) != 0 {
		t.Fatalf("单目标路径应内联且仍可查询: %+v", w)
	}
	if h := observe("10.0.0.2", 22)["bhv-fwbrute"]; h.RuleID != "" {
		t.Fatalf("不同主机连接不能合并: %+v", h)
	}
	if h := observe("10.0.0.1", 22)["bhv-fwbrute"]; h.RuleID == "" {
		t.Fatal("首次目标转入多目标窗口后丢失计数")
	}
	if h := observe("10.0.0.3", 22)["bhv-hostsweep"]; h.RuleID == "" || b.SweepHosts(e.SrcIP, 22) != 3 {
		t.Fatal("同端口主机统计丢失")
	}
	if h := observe("10.0.0.1", 443)["bhv-portscan"]; h.RuleID == "" {
		t.Fatal("端口统计丢失")
	}
	e.Time = e.Time.Add(th.FwWindow + time.Second)
	for range 5 {
		if h := observe("", 22)["bhv-fwbrute"]; h.RuleID != "" {
			t.Fatalf("目的地址缺失不能认定为同一主机: %+v", h)
		}
	}
	if b.SweepHosts(e.SrcIP, 22) != 0 {
		t.Fatal("空目的地址被计为主机或旧窗口未清空")
	}
}

func TestFirewallTargetLimits(t *testing.T) {
	var w fwWin
	first := dstKey{"10.0.0.1", 22}
	w.recordTarget(first, true, 8, 4)
	for i := range maxAuthHosts * 3 {
		w.recordTarget(dstKey{fmt.Sprintf("host-%d", i), 22 + i%100}, true, 8, 4)
	}
	if len(w.authHost) != maxAuthHosts || w.portCount() != 8 || len(w.sweep) != 64 || w.hostCount(22) != 4 {
		t.Fatalf("上限错误: auth=%d ports=%d sweep=%d hosts=%d", len(w.authHost), w.portCount(), len(w.sweep), w.hostCount(22))
	}
	if n := w.recordTarget(first, true, 8, 4); n != 2 {
		t.Fatalf("达到上限后已跟踪目标应继续更新: %d", n)
	}
}

func TestBandwidthEvidenceBoundsAndRefire(t *testing.T) {
	th := config.Default().Detect.Thresholds
	th.DDoSBps, th.DDoSPps = 1000, 0
	b := NewBehavior(th)
	t0 := time.Now().Add(-time.Hour).Truncate(time.Minute)
	e := &model.Event{Kind: model.KindFirewall, Response: true, Time: t0, DstIP: "10.0.0.11", Proto: "tcp", SentBytes: 60}
	for i := range 96 {
		// 明细满后，余下 32 条都是同一个来源，不能将每次会话都算作一个新地址。
		e.SrcIP = fmt.Sprintf("198.51.100.%d", min(i+1, maxBWSrcs+1))
		e.SrcPort = 40000 + i
		b.Observe(e)
	}
	if got := b.TakeLate(); len(got) != 0 {
		t.Fatal("未达到流量阈值")
	}
	e.Proto, e.SrcPort, e.SentBytes = "udp", 123, 96*60
	b.Observe(e)
	late := b.TakeLate()
	if len(late) != 1 || late[0].Ev.Bps != 1536 {
		t.Fatalf("带宽阈值判定错误: %+v", late)
	}
	w := b.bw[e.DstIP]
	text := late[0].Hits[0].Evidence
	if w.nsrc != maxBWSrcs || len(w.ports) != 2 || !strings.Contains(text, "64 以上") || !strings.Contains(text, "TCP 50%") || !strings.Contains(text, "NTP 反射） 50%") {
		t.Fatalf("来源或协议归因错误: %s", text)
	}
	e.Time = t0.Add(time.Minute + time.Second)
	e.SentBytes = 60000
	b.Observe(e)
	if len(b.TakeLate()) != 0 || w.peakBps != 8000 || !strings.Contains(b.DDoSContext(e.DstIP, e.Time), "64 以上") {
		t.Fatal("触发后应抑制重复告警、更新峰值并保留判定时的来源计数")
	}
	e.Time = t0.Add(bwRefire + time.Minute)
	e.SentBytes = 9000
	b.Observe(e)
	if len(b.TakeLate()) != 1 || w.peakBps != 1200 || w.nsrc != 1 {
		t.Fatalf("新告警不应沿用旧的峰值与来源数: peak=%d nsrc=%d", w.peakBps, w.nsrc)
	}
}

func TestResponseOnlyBandwidthPruningAndInvalidSamples(t *testing.T) {
	th := config.Default().Detect.Thresholds
	th.DDoSBps, th.DDoSPps = 1000, 0
	b := NewBehavior(th)
	now := time.Now().Add(-time.Minute)
	e := &model.Event{Kind: model.KindFirewall, Response: true, Time: now, SrcIP: "198.51.100.1", DstIP: "10.0.0.11", SrcZone: "trust", Proto: "tcp", SentBytes: 9000}
	b.Observe(e)
	e.SrcZone, e.Time = "untrust", now.Add(2*time.Hour)
	b.Observe(e)
	if len(b.bw) != 0 || len(b.TakeLate()) != 0 {
		t.Fatal("内部安全域、异常未来时间不应占用带宽窗口")
	}
	b.bw["10.0.0.12"] = &bwWin{lastSeen: now.Add(-2 * time.Hour)}
	b.lastPrune = time.Time{}
	e.Time, e.SentBytes, e.Packets = now, -9000, 1
	b.Observe(e)
	if len(b.bw) != 1 || b.bw[e.DstIP] == nil || b.bw[e.DstIP].cur != 0 {
		t.Fatal("仅应答流也要回收过期窗口，不应累计负字节数")
	}
	e.SentBytes = 9000
	b.Observe(e)
	if late := b.TakeLate(); len(late) != 1 || late[0].Ev.Bps != 1200 {
		t.Fatal("无效样本不应抵消正常流量")
	}
}

func TestBytePercentLargeCounts(t *testing.T) {
	for _, tc := range []struct{ part, total, want int64 }{
		{math.MaxInt64, math.MaxInt64, 100},
		{math.MaxInt64 - 1, math.MaxInt64, 99},
		{math.MaxInt64 / 2, math.MaxInt64, 49},
		{2, 3, 66}, {-1, 8, 0}, {1, 0, 0}, {8, 7, 100},
	} {
		if got := bytePercent(tc.part, tc.total); got != tc.want {
			t.Errorf("bytePercent(%d,%d)=%d, want %d", tc.part, tc.total, got, tc.want)
		}
	}
}

func BenchmarkFirewallTarget(b *testing.B) {
	for _, size := range []int{1, 4, 128} {
		keys := make([]dstKey, size)
		for i := range keys {
			keys[i] = dstKey{fmt.Sprintf("10.0.0.%d", i+1), 3306}
		}
		b.Run(fmt.Sprintf("hosts=%d", size), func(b *testing.B) {
			b.ReportAllocs()
			var w fwWin
			i := 0
			for b.Loop() {
				w.recordTarget(keys[i%size], true, 100, 32)
				i++
			}
		})
	}
}
