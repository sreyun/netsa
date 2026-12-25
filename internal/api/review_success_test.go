package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	"netsa/internal/auth"
	"netsa/internal/model"
	"netsa/internal/store"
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
