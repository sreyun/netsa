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
	if o := s.Overview(); o.Totals.Success != 0 || o.RecentSuccess != 0 || o.SuccessDismissed != 4 {
		t.Fatalf("联动关闭后应清零: success=%d recent=%d dismissed=%d", o.Totals.Success, o.RecentSuccess, o.SuccessDismissed)
	}
	for _, f := range s.Surface().Findings {
		if f.Category == "攻击成功研判" {
			t.Fatalf("联动忽略后无证据的疑似成功发现应撤销: %+v", f)
		}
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
