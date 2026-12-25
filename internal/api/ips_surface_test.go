package api

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netsa/internal/block"
	"netsa/internal/config"
	"netsa/internal/model"
	"netsa/internal/shield"
	"netsa/internal/store"
)

func TestIPSSurfaceDisposalAndWebhookAPI(t *testing.T) {
	s, _ := testServer(t, "admin", "secret")
	dir := t.TempDir()
	var err error
	s.Block, err = block.New(block.Options{
		Cfg:  config.BlockConfig{Enabled: true, AllowSelfApprove: true, DefaultTTL: 24 * time.Hour, MaxTTL: 720 * time.Hour},
		Path: filepath.Join(dir, "block.json"),
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Shield, err = shield.New(filepath.Join(dir, "shield.json"))
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	admin := login(t, h, "admin", "secret")

	// 1. 注入一条敏感文件暴露 + 一条有证据的攻击成功
	now := time.Now().Add(-time.Minute)
	s.Store.Record(&model.Event{
		Time: now, Kind: model.KindWeb, SrcIP: "203.0.113.71", Host: "portal.example.com",
		Method: "GET", URI: "/.env", Status: 200, Bytes: 320,
	}, nil)
	s.Store.Record(&model.Event{
		Time: now, Kind: model.KindWeb, SrcIP: "203.0.113.72", Host: "portal.example.com",
		Method: "POST", URI: "/shell.jsp", Status: 200, Bytes: 640,
	}, []model.Hit{{
		RuleID: "webshell-exec", Name: "WebShell 命令执行", Category: "WebShell后门", Severity: model.SevCritical,
		Phase: model.PhaseExploit, Result: model.ResultSuccess, Proven: true, Evidence: "POST /shell.jsp",
	}})

	// 2. 通过 API 处置敏感资源风险发现
	rec := do(h, http.MethodPost, "/api/surface/findings/review", `{"ids":["sens:portal.example.com /.env"],"status":"fixed","note":"已删除"}`, admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("处置风险发现失败: %d %s", rec.Code, rec.Body.String())
	}
	var fr store.FindingReviewResult
	_ = json.Unmarshal(rec.Body.Bytes(), &fr)
	if fr.Updated != 1 || fr.FindingsDismissed != 1 {
		t.Fatalf("风险发现处置结果异常: %+v", fr)
	}

	// 3. 通过 API 处置疑似失陷资产（联动关闭事件）
	rec = do(h, http.MethodPost, "/api/compromised/dispose", `{"asset":"portal.example.com/shell.jsp","kind":"web","status":"fixed","note":"已清理","link_incident":true}`, admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("处置失陷资产失败: %d %s", rec.Code, rec.Body.String())
	}
	var cr store.CompromisedDisposeResult
	_ = json.Unmarshal(rec.Body.Bytes(), &cr)
	if cr.Compromised != 0 || cr.SuccessPending != 0 {
		t.Fatalf("失陷处置后大屏失陷与疑似成功应归零: %+v", cr)
	}

	// 4. 手动立即封禁（immediate=true） + 观察记录转正式封禁（promote）
	rec = do(h, http.MethodPost, "/api/block", `{"ip":"203.0.113.72","reason":"WebShell 攻击源","ttl_hours":12,"immediate":true}`, admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("立即封禁失败: %d %s", rec.Code, rec.Body.String())
	}
	var bk block.Item
	_ = json.Unmarshal(rec.Body.Bytes(), &bk)
	if bk.Status != block.StatusActive {
		t.Fatalf("管理员允许自批时 immediate 应直接生效: %+v", bk)
	}

	// IP 详情应包含 block 状态
	rec = do(h, http.MethodGet, "/api/ip/203.0.113.72", "", admin)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"active"`) {
		t.Fatalf("IP 详情应包含封禁状态: %d %s", rec.Code, rec.Body.String())
	}

	// 创建一条观察记录并 promote
	_, _ = s.Block.SetAuto(block.ModeObserve, time.Hour, 20, []string{block.TriggerCritical}, "admin")
	obs := s.Block.AutoBlock("203.0.113.73", block.TriggerCritical, "严重告警", 0)
	if obs == nil || obs.Status != block.StatusObserved {
		t.Fatalf("应生成观察记录: %+v", obs)
	}
	rec = do(h, http.MethodPost, "/api/block/"+jsonID(obs.ID)+"/promote", `{"note":"转正式拦截"}`, admin)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"active"`) {
		t.Fatalf("Promote 失败: %d %s", rec.Code, rec.Body.String())
	}

	// 5. 虚拟补丁批量切换 + IPS 态势摘要 + Suricata / Shield 导出
	rec = do(h, http.MethodPost, "/api/shield/batch", `{"preset":"critical"}`, admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("虚拟补丁批量切严重级失败: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(h, http.MethodGet, "/api/ips/summary", "", admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("获取 IPS 摘要失败: %d %s", rec.Code, rec.Body.String())
	}
	var sum IPSSummary
	_ = json.Unmarshal(rec.Body.Bytes(), &sum)
	if sum.Mode != "ips" || sum.BlockActive != 2 || sum.ShieldBlock == 0 {
		t.Fatalf("IPS 摘要状态不符: %+v", sum)
	}

	rec = do(h, http.MethodGet, "/api/ips/suricata?mode=ips&download=1", "", admin)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "drop ip [203.0.113.72,203.0.113.73]") {
		t.Fatalf("Suricata IPS 规则导出异常: %d", rec.Code)
	}
	rec = do(h, http.MethodGet, "/api/ips/shield-bundle?file=lua&download=1", "", admin)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "netsa-shield") {
		t.Fatalf("OpenResty Lua 导出异常: %d", rec.Code)
	}

	// 6. Webhook HTTP 日志推送接口
	payload := `CEF:0|Vendor|WAF|1.0|101|SQLi Blocked|8|src=203.0.113.80 dst=10.0.0.5 dpt=443 act=drop request=/login?id=1'`
	rec = do(h, http.MethodPost, "/api/ingest/webhook?source=waf-edge&type=auto", payload, admin)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"accepted":1`) {
		t.Fatalf("Webhook 推送解析失败: %d %s", rec.Code, rec.Body.String())
	}

	// 7. Prometheus 指标包含新增攻击面与 IPS 指标
	rec = do(h, http.MethodGet, "/metrics", "", admin)
	body := rec.Body.String()
	for _, metric := range []string{"netsa_surface_score", "netsa_surface_findings_pending", "netsa_surface_findings_dismissed", "netsa_block_observed", "netsa_shield_rules"} {
		if !strings.Contains(body, metric) {
			t.Errorf("/metrics 缺少指标 %s", metric)
		}
	}
}

func jsonID(id uint64) string {
	b, _ := json.Marshal(id)
	return string(b)
}
