package store

import (
	"path/filepath"
	"testing"
	"time"

	"netsa/internal/model"
)

func TestSuccessDismissalByAlertReview(t *testing.T) {
	s := newTestStore()
	now := time.Now().Truncate(time.Minute)
	size := int64(1000)
	rec := func(ip, uri string, at time.Time, result string) *model.Alert {
		size += 173
		r := s.Record(
			&model.Event{Kind: model.KindWeb, SrcIP: ip, Host: "app.example.com", Method: "GET", URI: uri, Status: 200, Bytes: size, Time: at},
			[]model.Hit{{RuleID: "sqli-1", Name: "SQL注入", Category: "SQL注入", Severity: model.SevHigh, Phase: model.PhaseExploit, Result: result, Evidence: uri}},
		)
		if len(r.Alerts) != 1 {
			t.Fatalf("应生成 1 条告警: %+v", r)
		}
		return r.Alerts[0]
	}

	aOld := rec("198.51.100.1", "/a?id=1", now.Add(-3*time.Hour), model.ResultSuccess)
	aRec1 := rec("198.51.100.2", "/b?id=1", now.Add(-10*time.Minute), model.ResultSuccess)
	aRec2 := rec("198.51.100.3", "/c?id=1", now.Add(-5*time.Minute), model.ResultSuccess)
	aBlk := rec("198.51.100.4", "/d?id=1", now.Add(-2*time.Minute), model.ResultBlocked)

	if o := s.Overview(); o.Totals.Success != 3 || o.RecentSuccess != 2 || o.SuccessDismissed != 0 {
		t.Fatalf("初始总览不符: success=%d recent=%d dismissed=%d", o.Totals.Success, o.RecentSuccess, o.SuccessDismissed)
	}
	if sum := s.AlertSummary(); sum.SuccessPending != 3 || sum.SuccessDismissed != 0 {
		t.Fatalf("告警汇总不符: %+v", sum)
	}

	// 非疑似成功告警不能走消减接口
	if _, err := s.ReviewAlerts([]uint64{aBlk.ID}, "alice", AlertReviewUpdate{Review: ReviewExcluded}); err != ErrNotSuccessAlert {
		t.Fatalf("非疑似成功告警应报错: %v", err)
	}
	if _, err := s.ReviewAlerts([]uint64{aRec1.ID}, "alice", AlertReviewUpdate{Review: "bogus"}); err != ErrAlertReview {
		t.Fatalf("无效结论应报错: %v", err)
	}

	// 复核排除 1 条近 1 小时告警 + 标记误报 1 条历史告警
	res, err := s.ReviewAlerts([]uint64{aRec1.ID}, "alice", AlertReviewUpdate{Review: ReviewExcluded, Note: "响应为兜底页"})
	if err != nil || len(res.Alerts) != 1 || res.Alerts[0].Review != ReviewExcluded || res.Alerts[0].ReviewBy != "alice" {
		t.Fatalf("核查失败: %v %+v", err, res)
	}
	if _, err := s.ReviewAlerts([]uint64{aOld.ID}, "alice", AlertReviewUpdate{Review: ReviewFalsePositive, Note: "业务参数"}); err != nil {
		t.Fatal(err)
	}

	o := s.Overview()
	if o.Totals.Success != 1 || o.RecentSuccess != 1 || o.SuccessDismissed != 2 || o.SuccessRaw != 3 {
		t.Fatalf("消减后总览不符: success=%d recent=%d dismissed=%d raw=%d", o.Totals.Success, o.RecentSuccess, o.SuccessDismissed, o.SuccessRaw)
	}
	// 待核查与已消减筛选
	pending := s.Alerts(AlertQuery{Result: model.ResultSuccess, Handled: "0"})
	if len(pending) != 1 || pending[0].ID != aRec2.ID {
		t.Fatalf("待核查筛选不符: %+v", pending)
	}
	handled := s.Alerts(AlertQuery{Result: model.ResultSuccess, Handled: "1"})
	if len(handled) != 2 {
		t.Fatalf("已消减筛选应为 2 条，实际 %d", len(handled))
	}
	// 安全评估的失陷风险维度同样反映消减后的疑似攻击成功数
	as := s.Assess(Visibility{ParseRate: 1})
	foundMetric := false
	for _, d := range as.Dimensions {
		if d.Key == "compromise" {
			for _, m := range d.Metrics {
				if m.Name == "疑似攻击成功" {
					foundMetric = true
					if m.Value != "1 次" {
						t.Fatalf("安全评估应为 1 次，实际 %q", m.Value)
					}
				}
			}
		}
	}
	if !foundMetric {
		t.Fatal("未找到安全评估的疑似攻击成功指标")
	}

	// 撤销消减（恢复待核查）：大屏计数与近 1 小时计数同步恢复
	if _, err := s.ReviewAlerts([]uint64{aRec1.ID}, "alice", AlertReviewUpdate{Review: ""}); err != nil {
		t.Fatal(err)
	}
	o = s.Overview()
	if o.Totals.Success != 2 || o.RecentSuccess != 2 || o.SuccessDismissed != 1 {
		t.Fatalf("恢复后总览不符: success=%d recent=%d dismissed=%d", o.Totals.Success, o.RecentSuccess, o.SuccessDismissed)
	}
}

func TestSuccessDismissalByIncidentLinkage(t *testing.T) {
	s := New(1000, 1000, 2, 24*time.Hour) // perRule = 2：4 次命中生成 2 条告警 + 2 次节流命中
	now := time.Now().Truncate(time.Minute)
	var alerts []*model.Alert
	for i := 0; i < 4; i++ {
		r := s.Record(
			&model.Event{Kind: model.KindWeb, SrcIP: "203.0.113.88", Host: "app.example.com", Method: "GET", URI: "/x?id=" + itoa(i), Status: 200, Bytes: int64(2000 + i*211), Time: now.Add(time.Duration(i) * time.Second)},
			[]model.Hit{{RuleID: "rfi-1", Name: "远程文件包含", Category: "目录穿越/文件包含", Severity: model.SevHigh, Phase: model.PhaseExploit, Result: model.ResultSuccess, Evidence: "x"}},
		)
		alerts = append(alerts, r.Alerts...)
	}
	if len(alerts) != 2 {
		t.Fatalf("应生成 2 条告警，实际 %d", len(alerts))
	}
	incID := alerts[0].IncidentID
	if o := s.Overview(); o.Totals.Success != 4 || o.RecentSuccess != 4 {
		t.Fatalf("初始计数应为 4: %+v", o)
	}

	// 先对其中 1 条告警单独消减：大屏减少 1
	if _, err := s.ReviewAlerts([]uint64{alerts[0].ID}, "bob", AlertReviewUpdate{Review: ReviewExcluded, Note: "单条排查"}); err != nil {
		t.Fatal(err)
	}
	if o := s.Overview(); o.Totals.Success != 3 || o.RecentSuccess != 3 || o.SuccessDismissed != 1 {
		t.Fatalf("单条消减后应为 3: success=%d recent=%d dismissed=%d", o.Totals.Success, o.RecentSuccess, o.SuccessDismissed)
	}

	// 再将所属事件整体标记为已处置：整件 4 次全部消减，不能与前面单条重复扣成 5
	if _, err := s.UpdateIncidents([]uint64{incID}, "bob", IncidentUpdate{Status: IncResolved, Note: "已封禁并确认无失陷"}); err != nil {
		t.Fatal(err)
	}
	if o := s.Overview(); o.Totals.Success != 0 || o.RecentSuccess != 0 || o.SuccessDismissed != 4 || o.SuccessRaw != 4 {
		t.Fatalf("关闭事件后应清零且不双重扣减: success=%d recent=%d dismissed=%d raw=%d", o.Totals.Success, o.RecentSuccess, o.SuccessDismissed, o.SuccessRaw)
	}
	if p := s.Alerts(AlertQuery{Result: model.ResultSuccess, Handled: "0"}); len(p) != 0 {
		t.Fatalf("关闭事件后待核查告警应为空: %d", len(p))
	}
	if h := s.Alerts(AlertQuery{Result: model.ResultSuccess, Handled: "1"}); len(h) != 2 || h[0].IncidentStatus != IncResolved {
		t.Fatalf("已消减告警应带上事件状态: %+v", h)
	}

	// 重新打开事件：未单独核查的 3 次恢复计入，已单独核查的 1 条仍保持消减
	if _, err := s.UpdateIncidents([]uint64{incID}, "bob", IncidentUpdate{Status: IncOpen, Note: "复查"}); err != nil {
		t.Fatal(err)
	}
	if o := s.Overview(); o.Totals.Success != 3 || o.RecentSuccess != 3 || o.SuccessDismissed != 1 {
		t.Fatalf("重新打开事件后应恢复 3 次: success=%d recent=%d dismissed=%d", o.Totals.Success, o.RecentSuccess, o.SuccessDismissed)
	}

	// 通过明细联动关闭事件（复核排除 → 忽略，并撤销攻击面中无证据的疑似成功发现）
	res, err := s.ReviewAlerts([]uint64{alerts[1].ID}, "bob", AlertReviewUpdate{Review: ReviewExcluded, Note: "全部复核排除", LinkIncident: true})
	if err != nil || len(res.Incidents) != 1 || res.Incidents[0].Status != IncIgnored {
		t.Fatalf("联动关闭失败: %v %+v", err, res)
	}
	// 联动关闭后：大屏疑似成功与疑似失陷资产同步清零
	if o := s.Overview(); o.Totals.Success != 0 || o.RecentSuccess != 0 || o.SuccessDismissed != 4 || o.Compromised != 0 {
		t.Fatalf("联动关闭后应清零: success=%d recent=%d dismissed=%d comp=%d", o.Totals.Success, o.RecentSuccess, o.SuccessDismissed, o.Compromised)
	}
	for _, f := range s.Surface().Findings {
		if f.Category == "攻击成功研判" {
			t.Fatalf("联动忽略后无证据的疑似成功发现应撤销: %+v", f)
		}
	}
}

// 活跃事件下所有可见疑似成功告警全部核查完毕（即使未关闭事件），该事件的节流合并命中一并消减；
// 一旦恢复某条告警或该来源再次出现新疑似成功告警，大屏计数立刻恢复。
func TestThrottledHitsClearedWhenAllVisibleAlertsReviewed(t *testing.T) {
	s := New(1000, 1000, 2, 24*time.Hour) // perRule = 2
	now := time.Now().Truncate(time.Minute)
	var alerts []*model.Alert
	for i := 0; i < 6; i++ {
		r := s.Record(
			&model.Event{Kind: model.KindWeb, SrcIP: "203.0.113.90", Host: "app.example.com", Method: "GET", URI: "/q?id=" + itoa(i), Status: 200, Bytes: int64(2500 + i*199), Time: now.Add(time.Duration(i) * time.Second)},
			[]model.Hit{{RuleID: "sqli-9", Name: "SQL注入", Category: "SQL注入", Severity: model.SevHigh, Phase: model.PhaseExploit, Result: model.ResultSuccess, Evidence: "x"}},
		)
		alerts = append(alerts, r.Alerts...)
	}
	if len(alerts) != 2 {
		t.Fatalf("应生成 2 条告警，实际 %d", len(alerts))
	}
	if o := s.Overview(); o.Totals.Success != 6 || o.RecentSuccess != 6 {
		t.Fatalf("初始计数应为 6: %+v", o)
	}

	// 只核查 1 条且不关闭事件：仅消减 1 次
	if _, err := s.ReviewAlerts([]uint64{alerts[0].ID}, "alice", AlertReviewUpdate{Review: ReviewExcluded, LinkIncident: false}); err != nil {
		t.Fatal(err)
	}
	if o := s.Overview(); o.Totals.Success != 5 || o.RecentSuccess != 5 {
		t.Fatalf("核查 1 条后应剩 5: success=%d recent=%d", o.Totals.Success, o.RecentSuccess)
	}

	// 把第 2 条也核查（仍不关闭事件）：全部可见疑似成功告警已核查完毕，6 次（含 4 次节流）全部消减
	if _, err := s.ReviewAlerts([]uint64{alerts[1].ID}, "alice", AlertReviewUpdate{Review: ReviewExcluded, LinkIncident: false}); err != nil {
		t.Fatal(err)
	}
	if o := s.Overview(); o.Totals.Success != 0 || o.RecentSuccess != 0 || o.SuccessDismissed != 6 {
		t.Fatalf("全部可见告警核查后节流命中应同步消减: success=%d recent=%d dismissed=%d", o.Totals.Success, o.RecentSuccess, o.SuccessDismissed)
	}

	// 恢复第 2 条告警：计数立即恢复为 5
	if _, err := s.ReviewAlerts([]uint64{alerts[1].ID}, "alice", AlertReviewUpdate{Review: ""}); err != nil {
		t.Fatal(err)
	}
	if o := s.Overview(); o.Totals.Success != 5 || o.RecentSuccess != 5 {
		t.Fatalf("恢复一条后应为 5: success=%d recent=%d", o.Totals.Success, o.RecentSuccess)
	}
}

// 已标误报或忽略的事件在节流窗口内再次出现疑似成功命中时，不产生无法消减的“幽灵数字”。
func TestMutedSuccessOnClosedFalsePositiveDoesNotLeak(t *testing.T) {
	s := New(1000, 1000, 1, 24*time.Hour) // perRule = 1
	now := time.Now().Truncate(time.Minute)
	r := s.Record(
		&model.Event{Kind: model.KindWeb, SrcIP: "203.0.113.91", Host: "app.example.com", Method: "GET", URI: "/fp", Status: 200, Bytes: 3100, Time: now},
		[]model.Hit{{RuleID: "r-fp", Name: "SQL注入", Category: "SQL注入", Severity: model.SevHigh, Phase: model.PhaseExploit, Result: model.ResultSuccess, Evidence: "x"}},
	)
	incID := r.Alerts[0].IncidentID
	if _, err := s.UpdateIncidents([]uint64{incID}, "alice", IncidentUpdate{Status: IncFalsePositive, Note: "业务误报"}); err != nil {
		t.Fatal(err)
	}
	if o := s.Overview(); o.Totals.Success != 0 || o.RecentSuccess != 0 {
		t.Fatalf("标误报后应清零: success=%d recent=%d", o.Totals.Success, o.RecentSuccess)
	}
	// 10 分钟节流窗口内同一来源再次命中同一规则（不生成告警）
	for i := 1; i <= 5; i++ {
		s.Record(
			&model.Event{Kind: model.KindWeb, SrcIP: "203.0.113.91", Host: "app.example.com", Method: "GET", URI: "/fp", Status: 200, Bytes: 3100 + int64(i*101), Time: now.Add(time.Duration(i) * time.Second)},
			[]model.Hit{{RuleID: "r-fp", Name: "SQL注入", Category: "SQL注入", Severity: model.SevHigh, Phase: model.PhaseExploit, Result: model.ResultSuccess, Evidence: "x"}},
		)
	}
	if o := s.Overview(); o.Totals.Success != 0 || o.RecentSuccess != 0 {
		t.Fatalf("已标误报来源的节流命中不应回流大屏: success=%d recent=%d", o.Totals.Success, o.RecentSuccess)
	}
}

// 全部消减（含历史/节流残留核销）、崩溃恢复（WAL + 快照）与一键撤销恢复。
func TestReviewAllSuccessResidualAndUndo(t *testing.T) {
	dir := t.TempDir()
	snapPath := filepath.Join(dir, "state.json.gz")
	jPath := filepath.Join(dir, "incidents.jsonl")

	s := New(1000, 100, 5, 24*time.Hour)
	if _, err := s.OpenIncidentJournal(jPath); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Minute)
	// 正常记录 2 条疑似成功告警，并模拟历史快照中残留的 10 次无对应告警的历史疑似成功 + 3 次近 1 小时无源节流命中
	s.Record(
		&model.Event{Kind: model.KindWeb, SrcIP: "203.0.113.92", Host: "app.example.com", Method: "GET", URI: "/a", Status: 200, Bytes: 4100, Time: now.Add(-2 * time.Hour)},
		[]model.Hit{{RuleID: "r1", Name: "SQL注入", Category: "SQL注入", Severity: model.SevHigh, Phase: model.PhaseExploit, Result: model.ResultSuccess, Proven: true, Evidence: "x"}},
	)
	s.Record(
		&model.Event{Kind: model.KindWeb, SrcIP: "203.0.113.93", Host: "app.example.com", Method: "GET", URI: "/b", Status: 200, Bytes: 4300, Time: now},
		[]model.Hit{{RuleID: "r1", Name: "SQL注入", Category: "SQL注入", Severity: model.SevHigh, Phase: model.PhaseExploit, Result: model.ResultSuccess, Evidence: "y"}},
	)
	s.mu.Lock()
	s.totals.Success += 13
	if b := s.buckets[now.Unix()/60]; b != nil {
		b.Success += 3
	}
	s.mu.Unlock()
	if err := s.Save(snapPath); err != nil {
		t.Fatal(err)
	}

	if o := s.Overview(); o.Totals.Success != 15 || o.RecentSuccess != 4 || o.Compromised == 0 {
		t.Fatalf("核销前总览不符: success=%d recent=%d comp=%d", o.Totals.Success, o.RecentSuccess, o.Compromised)
	}

	// 一键全部消减（联动关闭事件 + 核销残留）
	res, err := s.ReviewAllSuccess(AlertQuery{}, "alice", AlertReviewUpdate{Review: ReviewResolved, Note: "全部复核完毕", LinkIncident: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.ReviewedCount != 2 || res.ResidualCleared != 13 || res.ClearID == 0 || res.SuccessPending != 0 || res.RecentSuccess != 0 {
		t.Fatalf("全部消减结果不符: %+v", res)
	}
	if o := s.Overview(); o.Totals.Success != 0 || o.RecentSuccess != 0 || o.Compromised != 0 {
		t.Fatalf("全部消减后大屏应全部清零: success=%d recent=%d comp=%d", o.Totals.Success, o.RecentSuccess, o.Compromised)
	}
	s.CloseJournal()

	// 模拟崩溃重启（从旧快照 + WAL 恢复）：应仍为清零状态，且可撤销核销
	s2 := New(1000, 100, 5, 24*time.Hour)
	if err := s2.Load(snapPath); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.OpenIncidentJournal(jPath); err != nil {
		t.Fatal(err)
	}
	defer s2.CloseJournal()
	if o := s2.Overview(); o.Totals.Success != 0 || o.RecentSuccess != 0 || o.Compromised != 0 {
		t.Fatalf("WAL 恢复后应保持清零: success=%d recent=%d comp=%d", o.Totals.Success, o.RecentSuccess, o.Compromised)
	}

	// 撤销上次核销：不仅恢复残留 13 次与近期 3 次，同时重新打开被联动关闭的 2 个事件，恢复为全部 15 次、近期 4 次、失陷资产同步恢复
	undoRes, err := s2.UndoSuccessClear(res.ClearID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if undoRes.SuccessPending != 15 || undoRes.RecentSuccess != 4 || len(undoRes.Incidents) != 2 {
		t.Fatalf("撤销核销后应完整恢复事件与残留计数: %+v", undoRes)
	}
	if o := s2.Overview(); o.Totals.Success != 15 || o.RecentSuccess != 4 || o.Compromised == 0 {
		t.Fatalf("撤销核销后总览与失陷资产应恢复: success=%d recent=%d comp=%d", o.Totals.Success, o.RecentSuccess, o.Compromised)
	}
	// 重复撤销应报 ErrNoClearRecord
	if _, err := s2.UndoSuccessClear(res.ClearID, "alice"); err != ErrNoClearRecord {
		t.Fatalf("重复撤销应返回 ErrNoClearRecord: %v", err)
	}
}

// 活跃事件全部可见告警核查完毕（锁定历史节流消减）后，同一事件再出现 1 次新疑似成功：
// 历史已消减的 4 次节流命中不应复活，大屏应精准显示 1。
func TestNewAttackAfterAllAlertsReviewedDoesNotResurrectOldMuted(t *testing.T) {
	s := New(1000, 1000, 2, 24*time.Hour)
	base := time.Now().Add(-20 * time.Minute).Truncate(time.Minute)
	var alerts []*model.Alert
	for i := 0; i < 6; i++ {
		r := s.Record(
			&model.Event{Kind: model.KindWeb, SrcIP: "203.0.113.95", Host: "app.example.com", Method: "GET", URI: "/x?i=" + itoa(i), Status: 200, Bytes: int64(2100 + i*193), Time: base.Add(time.Duration(i) * time.Second)},
			[]model.Hit{{RuleID: "sqli-lock", Name: "SQL注入", Category: "SQL注入", Severity: model.SevHigh, Phase: model.PhaseExploit, Result: model.ResultSuccess, Evidence: "x"}},
		)
		alerts = append(alerts, r.Alerts...)
	}
	if len(alerts) != 2 {
		t.Fatalf("应生成 2 条告警: %d", len(alerts))
	}
	// 不关闭事件，把 2 条可见告警都核查排除
	if _, err := s.ReviewAlerts([]uint64{alerts[0].ID, alerts[1].ID}, "alice", AlertReviewUpdate{Review: ReviewExcluded, LinkIncident: false}); err != nil {
		t.Fatal(err)
	}
	if o := s.Overview(); o.Totals.Success != 0 || o.RecentSuccess != 0 || o.Compromised != 0 {
		t.Fatalf("全部核查后应清零: success=%d recent=%d comp=%d", o.Totals.Success, o.RecentSuccess, o.Compromised)
	}
	// 15 分钟后（超过节流窗口，但仍在同一事件 24h 内）新来 1 次疑似成功攻击
	s.Record(
		&model.Event{Kind: model.KindWeb, SrcIP: "203.0.113.95", Host: "app.example.com", Method: "GET", URI: "/x?new=1", Status: 200, Bytes: 4999, Time: base.Add(15 * time.Minute)},
		[]model.Hit{{RuleID: "sqli-lock", Name: "SQL注入", Category: "SQL注入", Severity: model.SevHigh, Phase: model.PhaseExploit, Result: model.ResultSuccess, Evidence: "new"}},
	)
	if o := s.Overview(); o.Totals.Success != 1 || o.RecentSuccess != 1 {
		t.Fatalf("新攻击不应复活旧节流，大屏应精准显示 1: success=%d recent=%d", o.Totals.Success, o.RecentSuccess)
	}
}

// 按真实分钟桶核销近期残留：旧桶滑出近 60 分钟窗口后，未来新来的疑似成功攻击绝不会被旧核销吞掉。
func TestClearBucketsDoNotSwallowFutureAttacks(t *testing.T) {
	s := New(1000, 1000, 5, 24*time.Hour)
	t0 := time.Now().Add(-70 * time.Minute).Truncate(time.Minute)
	// t0 发生 5 次残留疑似成功，t0+50m 有一条正常流量推进 maxTime
	s.Record(&model.Event{Kind: model.KindWeb, SrcIP: "198.51.100.1", Host: "app.example.com", Method: "GET", URI: "/", Status: 200, Time: t0}, nil)
	s.mu.Lock()
	s.totals.Success += 5
	s.buckets[t0.Unix()/60].Success += 5
	s.mu.Unlock()
	s.Record(&model.Event{Kind: model.KindWeb, SrcIP: "198.51.100.1", Host: "app.example.com", Method: "GET", URI: "/", Status: 200, Time: t0.Add(50 * time.Minute)}, nil)
	if o := s.Overview(); o.Totals.Success != 5 || o.RecentSuccess != 5 {
		t.Fatalf("核销前应为 5: success=%d recent=%d", o.Totals.Success, o.RecentSuccess)
	}
	if _, err := s.ReviewAllSuccess(AlertQuery{}, "alice", AlertReviewUpdate{Review: ReviewExcluded}); err != nil {
		t.Fatal(err)
	}
	if o := s.Overview(); o.Totals.Success != 0 || o.RecentSuccess != 0 {
		t.Fatalf("核销后应清零: success=%d recent=%d", o.Totals.Success, o.RecentSuccess)
	}
	// 推进到 t0+65m（t0 已滑出 60 分钟窗口）：新发生 2 次真实疑似成功，绝不能被之前的核销吞掉
	tFuture := t0.Add(65 * time.Minute)
	for i := 0; i < 2; i++ {
		s.Record(
			&model.Event{Kind: model.KindWeb, SrcIP: "198.51.100." + itoa(80+i), Host: "app.example.com", Method: "GET", URI: "/new" + itoa(i), Status: 200, Bytes: int64(3300 + i*211), Time: tFuture},
			[]model.Hit{{RuleID: "r-new", Name: "SQL注入", Category: "SQL注入", Severity: model.SevHigh, Phase: model.PhaseExploit, Result: model.ResultSuccess, Evidence: "x"}},
		)
	}
	if o := s.Overview(); o.Totals.Success != 2 || o.RecentSuccess != 2 {
		t.Fatalf("未来新攻击不应被旧核销吞掉，应为 2: success=%d recent=%d", o.Totals.Success, o.RecentSuccess)
	}
}

// 每日安全日报、Prometheus 指标与攻击溯源列表的待核查疑似成功数均与消减联动保持一致。
func TestDailyMetricsAndAttackerPendingConsistency(t *testing.T) {
	s := newTestStore()
	now := time.Now().Add(-5 * time.Minute).Truncate(time.Minute)
	r := s.Record(
		&model.Event{Kind: model.KindWeb, SrcIP: "203.0.113.99", Host: "app.example.com", Method: "GET", URI: "/p", Status: 200, Bytes: 4100, Time: now},
		[]model.Hit{{RuleID: "r1", Name: "SQL注入", Category: "SQL注入", Severity: model.SevHigh, Phase: model.PhaseExploit, Result: model.ResultSuccess, Evidence: "x"}},
	)
	if d := s.DailySummary(24 * time.Hour); d.Success != 1 || d.DismissedSuccess != 0 {
		t.Fatalf("消减前日报不符: %+v", d)
	}
	if _, err := s.ReviewAlerts([]uint64{r.Alerts[0].ID}, "alice", AlertReviewUpdate{Review: ReviewResolved, LinkIncident: true}); err != nil {
		t.Fatal(err)
	}
	if d := s.DailySummary(24 * time.Hour); d.Success != 0 || d.DismissedSuccess != 1 {
		t.Fatalf("消减后日报应同步扣减: %+v", d)
	}
	if m := s.Metrics(); m.SuccessPending != 0 || m.RecentSuccess != 0 || m.SuccessDismissed != 1 {
		t.Fatalf("Metrics 应同步反映消减: %+v", m)
	}
	list, _ := s.Attackers(AttackerQuery{Search: "203.0.113.99"})
	if len(list) != 1 || list[0].Successes != 1 || list[0].SuccessPending != 0 {
		t.Fatalf("攻击溯源列表 SuccessPending 应为 0: %+v", list)
	}
	if det := s.IPDetail("203.0.113.99"); det == nil || det.Summary.SuccessPending != 0 {
		t.Fatalf("IP 详情 SuccessPending 应为 0: %+v", det)
	}
}

// 误报抑制规则自动联动消减内存中所有匹配的疑似成功告警。
func TestApplySuppressionToSuccess(t *testing.T) {
	s := newTestStore()
	now := time.Now().Truncate(time.Minute)
	for i := 0; i < 3; i++ {
		s.Record(
			&model.Event{Kind: model.KindWeb, SrcIP: "198.51.100." + itoa(50+i), Host: "app.example.com", Method: "GET", URI: "/api/search?q=select", Status: 200, Bytes: int64(2000 + i*177), Time: now},
			[]model.Hit{{RuleID: "sqli-kw", Name: "SQL注入", Category: "SQL注入", Severity: model.SevHigh, Phase: model.PhaseExploit, Result: model.ResultSuccess, Evidence: "select"}},
		)
	}
	s.Record(
		&model.Event{Kind: model.KindWeb, SrcIP: "198.51.100.60", Host: "app.example.com", Method: "GET", URI: "/admin?id=1", Status: 200, Bytes: 2999, Time: now},
		[]model.Hit{{RuleID: "sqli-kw", Name: "SQL注入", Category: "SQL注入", Severity: model.SevHigh, Phase: model.PhaseExploit, Result: model.ResultSuccess, Evidence: "union"}},
	)
	if o := s.Overview(); o.Totals.Success != 4 {
		t.Fatalf("初始应为 4: %d", o.Totals.Success)
	}
	n := s.ApplySuppressionToSuccess("sqli-kw", "", "", "/api/search", "搜索框误报", "alice")
	if n != 3 {
		t.Fatalf("应匹配并消减 3 条，实际 %d", n)
	}
	if o := s.Overview(); o.Totals.Success != 1 || o.SuccessDismissed != 3 {
		t.Fatalf("抑制联动后应只剩 1 条: success=%d dismissed=%d", o.Totals.Success, o.SuccessDismissed)
	}
}

func TestSuccessDismissalSurvivesSnapshotJournalAndEviction(t *testing.T) {
	dir := t.TempDir()
	snapPath := filepath.Join(dir, "state.json.gz")
	jPath := filepath.Join(dir, "incidents.jsonl")

	s := New(1000, 3, 5, 24*time.Hour) // maxAlerts = 3，用于验证告警淘汰后消减计数不反弹
	if _, err := s.OpenIncidentJournal(jPath); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Minute)
	rec := func(ip, uri string) *model.Alert {
		r := s.Record(
			&model.Event{Kind: model.KindWeb, SrcIP: ip, Host: "app.example.com", Method: "GET", URI: uri, Status: 200, Bytes: 3100, Time: now},
			[]model.Hit{{RuleID: "r1", Name: "SQL注入", Category: "SQL注入", Severity: model.SevHigh, Phase: model.PhaseExploit, Result: model.ResultSuccess, Evidence: uri}},
		)
		return r.Alerts[0]
	}
	a1 := rec("198.51.100.10", "/1")
	a2 := rec("198.51.100.11", "/2")
	// 先保存一份尚未核查的快照，再核查 a1、核查后又恢复 a2（仅写在预写日志里，模拟崩溃）
	if err := s.Save(snapPath); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReviewAlerts([]uint64{a1.ID}, "alice", AlertReviewUpdate{Review: ReviewResolved, Note: "已确认"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReviewAlerts([]uint64{a2.ID}, "alice", AlertReviewUpdate{Review: ReviewExcluded, Note: "临时"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReviewAlerts([]uint64{a2.ID}, "alice", AlertReviewUpdate{Review: ""}); err != nil {
		t.Fatal(err)
	}
	s.CloseJournal()

	// 重启恢复：快照 + 重放预写日志，a1 应保持已处置、a2 应保持已恢复
	s2 := New(1000, 3, 5, 24*time.Hour)
	if err := s2.Load(snapPath); err != nil {
		t.Fatal(err)
	}
	replayed, err := s2.OpenIncidentJournal(jPath)
	if err != nil || replayed == 0 {
		t.Fatalf("重放失败: replayed=%d err=%v", replayed, err)
	}
	defer s2.CloseJournal()
	if o := s2.Overview(); o.Totals.Success != 1 || o.RecentSuccess != 1 || o.SuccessDismissed != 1 {
		t.Fatalf("崩溃恢复后计数不符: success=%d recent=%d dismissed=%d", o.Totals.Success, o.RecentSuccess, o.SuccessDismissed)
	}

	// 再写入 3 条普通告警把已核查的 a1 挤出环形缓冲区：已消减计数不应反弹
	for i := 0; i < 3; i++ {
		s2.Record(
			&model.Event{Kind: model.KindWeb, SrcIP: "198.51.100." + itoa(20+i), Host: "app.example.com", Method: "GET", URI: "/blk", Status: 403, Time: now.Add(time.Minute)},
			[]model.Hit{{RuleID: "r2", Name: "XSS", Category: "XSS", Severity: model.SevMedium, Phase: model.PhaseExploit, Result: model.ResultBlocked, Evidence: "x"}},
		)
	}
	if o := s2.Overview(); o.Totals.Success != 1 || o.SuccessDismissed != 1 {
		t.Fatalf("告警淘汰后消减计数不应反弹: success=%d dismissed=%d", o.Totals.Success, o.SuccessDismissed)
	}
	// 保存并再次载入，确认淘汰保留的计数也随快照持久化
	if err := s2.Save(snapPath); err != nil {
		t.Fatal(err)
	}
	s3 := New(1000, 3, 5, 24*time.Hour)
	if err := s3.Load(snapPath); err != nil {
		t.Fatal(err)
	}
	if o := s3.Overview(); o.Totals.Success != 1 || o.SuccessDismissed != 1 {
		t.Fatalf("二次快照恢复后计数不符: success=%d dismissed=%d", o.Totals.Success, o.SuccessDismissed)
	}
}
