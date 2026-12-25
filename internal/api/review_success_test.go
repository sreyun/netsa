package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"netsa/internal/auth"
	"netsa/internal/model"
	"netsa/internal/store"
	"netsa/internal/suppress"
)

func TestAlertReviewAndOverviewCacheInvalidation(t *testing.T) {
	s, _ := testServer(t, "admin", "secret")
	h := s.Handler()
	admin := login(t, h, "admin", "secret")
	analyst := newLocalUser(t, h, admin, "anna", auth.RoleAnalyst)
	viewer := newLocalUser(t, h, admin, "vera", auth.RoleViewer)

	now := time.Now().Truncate(time.Minute)
	rec := func(ip, uri string) *model.Alert {
		r := s.Store.Record(
			&model.Event{Kind: model.KindWeb, SrcIP: ip, Host: "www.example.com", Method: "GET", URI: uri, Status: 200, Bytes: 4096, Time: now},
			[]model.Hit{{RuleID: "sqli-1", Name: "SQL注入", Category: "SQL注入", Severity: model.SevHigh, Phase: model.PhaseExploit, Result: model.ResultSuccess, Evidence: uri}},
		)
		return r.Alerts[0]
	}
	a1 := rec("203.0.113.10", "/a?id=1")
	a2 := rec("203.0.113.11", "/b?id=1")

	getOverview := func() store.Overview {
		rec := do(h, http.MethodGet, "/api/overview", "", viewer)
		if rec.Code != http.StatusOK {
			t.Fatalf("overview: %d %s", rec.Code, rec.Body.String())
		}
		var o store.Overview
		if err := json.Unmarshal(rec.Body.Bytes(), &o); err != nil {
			t.Fatal(err)
		}
		return o
	}

	// 先触发一次 GET /api/overview 写入响应缓存
	if o := getOverview(); o.Totals.Success != 2 || o.RecentSuccess != 2 {
		t.Fatalf("初始总览应为 2: %+v", o)
	}

	// 只读账号无权核查消减
	if rec := do(h, http.MethodPost, "/api/alerts/review", `{"ids":[`+strconv.FormatUint(a1.ID, 10)+`],"review":"excluded"}`, viewer); rec.Code != http.StatusForbidden {
		t.Fatalf("只读账号应返回 403，实际 %d", rec.Code)
	}

	// 运营分析员核查消减第 1 条告警后，立刻请求 /api/overview 必须拿到消减后的值（缓存已失效）
	body := `{"ids":[` + strconv.FormatUint(a1.ID, 10) + `],"review":"excluded","note":"核查为业务兜底页"}`
	if rec := do(h, http.MethodPost, "/api/alerts/review", body, analyst); rec.Code != http.StatusOK {
		t.Fatalf("核查告警失败: %d %s", rec.Code, rec.Body.String())
	}
	if o := getOverview(); o.Totals.Success != 1 || o.RecentSuccess != 1 || o.SuccessDismissed != 1 {
		t.Fatalf("核查后大屏应立即消减为 1: success=%d recent=%d dismissed=%d", o.Totals.Success, o.RecentSuccess, o.SuccessDismissed)
	}

	// 告警列表按 handled=0 / handled=1 筛选
	var pending, handled []*model.Alert
	if rec := do(h, http.MethodGet, "/api/alerts?result=success&handled=0", "", viewer); rec.Code != http.StatusOK {
		t.Fatalf("pending alerts: %d", rec.Code)
	} else if err := json.Unmarshal(rec.Body.Bytes(), &pending); err != nil || len(pending) != 1 || pending[0].ID != a2.ID {
		t.Fatalf("待核查告警应只剩 a2: %v %+v", err, pending)
	}
	if rec := do(h, http.MethodGet, "/api/alerts?result=success&handled=1", "", viewer); rec.Code != http.StatusOK {
		t.Fatalf("handled alerts: %d", rec.Code)
	} else if err := json.Unmarshal(rec.Body.Bytes(), &handled); err != nil || len(handled) != 1 || handled[0].ID != a1.ID || handled[0].Review != store.ReviewExcluded {
		t.Fatalf("已消减告警应为 a1: %v %+v", err, handled)
	}

	// 在事件处置中关闭第 2 条告警所属事件：大屏计数应立即清零
	incBody := `{"status":"resolved","note":"已封禁攻击源并完成排查"}`
	if rec := do(h, http.MethodPost, "/api/incidents/"+strconv.FormatUint(a2.IncidentID, 10), incBody, analyst); rec.Code != http.StatusOK {
		t.Fatalf("关闭事件失败: %d %s", rec.Code, rec.Body.String())
	}
	if o := getOverview(); o.Totals.Success != 0 || o.RecentSuccess != 0 || o.SuccessDismissed != 2 {
		t.Fatalf("关闭事件后大屏应立即清零: success=%d recent=%d dismissed=%d", o.Totals.Success, o.RecentSuccess, o.SuccessDismissed)
	}

	// 边界校验：空列表返回 400，不存在的告警返回 404
	if rec := do(h, http.MethodPost, "/api/alerts/review", `{"ids":[],"review":"excluded"}`, analyst); rec.Code != http.StatusBadRequest {
		t.Fatalf("空列表应返回 400，实际 %d", rec.Code)
	}
	if rec := do(h, http.MethodPost, "/api/alerts/review", `{"ids":[999999],"review":"excluded"}`, analyst); rec.Code != http.StatusNotFound {
		t.Fatalf("不存在的告警应返回 404，实际 %d", rec.Code)
	}
}

func TestAlertReviewAllUndoAndSuppressionLinkage(t *testing.T) {
	s, _ := testServer(t, "admin", "secret")
	s.Suppress, _ = suppress.Load("")
	h := s.Handler()
	admin := login(t, h, "admin", "secret")
	analyst := newLocalUser(t, h, admin, "anna", auth.RoleAnalyst)
	viewer := newLocalUser(t, h, admin, "vera", auth.RoleViewer)

	now := time.Now().Truncate(time.Minute)
	for i := 0; i < 3; i++ {
		s.Store.Record(
			&model.Event{Kind: model.KindWeb, SrcIP: "203.0.113." + strconv.Itoa(20+i), Host: "www.example.com", Method: "GET", URI: "/search?q=1", Status: 200, Bytes: int64(3000 + i*151), Time: now},
			[]model.Hit{{RuleID: "sqli-search", Name: "SQL注入", Category: "SQL注入", Severity: model.SevHigh, Phase: model.PhaseExploit, Result: model.ResultSuccess, Evidence: "x"}},
		)
	}
	s.Store.Record(
		&model.Event{Kind: model.KindWeb, SrcIP: "203.0.113.30", Host: "www.example.com", Method: "GET", URI: "/login", Status: 200, Bytes: 4999, Time: now},
		[]model.Hit{{RuleID: "sqli-login", Name: "SQL注入", Category: "SQL注入", Severity: model.SevHigh, Phase: model.PhaseExploit, Result: model.ResultSuccess, Evidence: "y"}},
	)

	getOverview := func() store.Overview {
		rec := do(h, http.MethodGet, "/api/overview", "", viewer)
		if rec.Code != http.StatusOK {
			t.Fatalf("overview: %d %s", rec.Code, rec.Body.String())
		}
		var o store.Overview
		if err := json.Unmarshal(rec.Body.Bytes(), &o); err != nil {
			t.Fatal(err)
		}
		return o
	}

	if o := getOverview(); o.Totals.Success != 4 {
		t.Fatalf("初始总览应为 4: %d", o.Totals.Success)
	}

	// 新增误报抑制规则：自动消减匹配的 3 条疑似成功并立即刷新缓存
	if rec := do(h, http.MethodPost, "/api/suppressions", `{"rule_id":"sqli-search","target":"/search","reason":"搜索业务误报","days":30}`, analyst); rec.Code != http.StatusOK {
		t.Fatalf("新增抑制失败: %d %s", rec.Code, rec.Body.String())
	}
	if o := getOverview(); o.Totals.Success != 1 || o.SuccessDismissed != 3 {
		t.Fatalf("误报抑制后应只剩 1: success=%d dismissed=%d", o.Totals.Success, o.SuccessDismissed)
	}

	// 一键全部消减：剩余 1 条与关联事件一并清零
	rec := do(h, http.MethodPost, "/api/alerts/review", `{"all":true,"review":"resolved","note":"全部确认完毕","link_incident":true}`, analyst)
	if rec.Code != http.StatusOK {
		t.Fatalf("全部消减失败: %d %s", rec.Code, rec.Body.String())
	}
	var res store.AlertReviewResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.SuccessPending != 0 || res.RecentSuccess != 0 || res.ClearID == 0 {
		t.Fatalf("全部消减返回值应清零并记录 ClearID: %+v", res)
	}
	if o := getOverview(); o.Totals.Success != 0 || o.RecentSuccess != 0 {
		t.Fatalf("全部消减后总览应为 0: success=%d recent=%d", o.Totals.Success, o.RecentSuccess)
	}

	// 验证 Prometheus /metrics 输出新增的 pending / dismissed 指标且格式规范
	mrec := do(h, http.MethodGet, "/metrics", "", viewer)
	if mrec.Code != http.StatusOK {
		t.Fatalf("/metrics: %d", mrec.Code)
	}
	mbody := mrec.Body.String()
	checkExposition(t, mbody)
	for _, want := range []string{"netsa_attacks_success_pending 0", "netsa_attacks_success_recent_pending 0", "netsa_attacks_success_dismissed 4"} {
		if !strings.Contains(mbody, want) {
			t.Fatalf("/metrics 缺少期望指标 %q", want)
		}
	}

	// 验证通过 API 撤销全部消减：重新打开联动关闭的事件，待核查数恢复为 1
	urec := do(h, http.MethodPost, "/api/alerts/review", `{"undo_clear_id":`+strconv.FormatUint(res.ClearID, 10)+`}`, analyst)
	if urec.Code != http.StatusOK {
		t.Fatalf("撤销核销失败: %d %s", urec.Code, urec.Body.String())
	}
	if o := getOverview(); o.Totals.Success != 1 || o.RecentSuccess != 1 {
		t.Fatalf("撤销核销后应恢复为 1: success=%d recent=%d", o.Totals.Success, o.RecentSuccess)
	}
}
