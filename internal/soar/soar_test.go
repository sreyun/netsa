package soar

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"netsa/internal/model"
)

func TestSOARPlaybookLifecycleAndConnectors(t *testing.T) {
	var gotSig string
	var gotPayload map[string]any
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sig := r.Header.Get("X-NETSA-Signature"); sig != "" {
			gotSig = sig
		}
		_ = json.NewDecoder(r.Body).Decode(&gotPayload)
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	blockedIP := ""
	dir := t.TempDir()
	eng := New(dir, Hooks{
		RequestBlock: func(ip, reason string, ttlHours int, incidentID uint64, requireApproval bool, actor string) (string, error) {
			blockedIP = ip
			return "已提交封禁 " + ip, nil
		},
	})

	// 1. SSRF 校验必须拒绝云元数据地址
	bad := Playbook{
		ID: "bad-ssrf", Name: "恶意连接器", Enabled: true,
		Trigger: Trigger{MinSeverity: "high"},
		Actions: []Action{{Type: "cloud_waf_block", Vendor: "aliyun", Endpoint: "http://169.254.169.254/latest/meta-data/"}},
	}
	if _, err := eng.Upsert(bad, "admin"); err == nil {
		t.Fatalf("应拒绝云元数据 SSRF 连接器地址")
	}

	// 2. 正常创建含多连接器剧本并校验 Secret 不回显
	pb := Playbook{
		ID: "waf-and-k8s", Name: "严重失陷多维隔离", Enabled: true, CooldownMinutes: 15,
		Trigger: Trigger{MinSeverity: "high", OnlyProven: true},
		Actions: []Action{
			{Type: "block_ip", TTLHours: 48},
			{Type: "cloud_waf_block", Vendor: "aliyun", Endpoint: hookSrv.URL, Secret: "top-secret-key"},
			{Type: "k8s_isolate", Vendor: "k8s", Endpoint: hookSrv.URL, Target: "prod"},
		},
	}
	saved, err := eng.Upsert(pb, "admin")
	if err != nil {
		t.Fatalf("Upsert 失败: %v", err)
	}
	if saved.Actions[1].Secret != "" || !saved.Actions[1].HasSec {
		t.Fatalf("返回结果不得回显明文 Secret 且应标记 HasSec: %+v", saved.Actions[1])
	}

	// 3. 触发自动编排并校验冷却防抖
	runs := eng.Dispatch(context.Background(), EventContext{
		IncidentID: 42, IP: "203.0.113.99", Target: "api-pod", Title: "WebShell 植入",
		Category: "WebShell", Severity: model.SevCritical, Proven: true,
	})
	if len(runs) != 1 || runs[0].Status != "success" {
		t.Fatalf("自动编排执行失败: %+v", runs)
	}
	if blockedIP != "203.0.113.99" || !strings.HasPrefix(gotSig, "sha256=") {
		t.Fatalf("连接器未按预期执行: blockedIP=%s sig=%s", blockedIP, gotSig)
	}
	if gotPayload["network_policy"] == nil {
		t.Fatalf("K8s 隔离连接器缺少 NetworkPolicy 载荷: %+v", gotPayload)
	}
	// 冷却窗口内重复事件不再重复触发
	if dup := eng.Dispatch(context.Background(), EventContext{IP: "203.0.113.99", Severity: model.SevCritical, Proven: true}); len(dup) != 0 {
		t.Fatalf("冷却窗口内不应重复触发: %+v", dup)
	}

	// 4. 模拟演练（dry_run）+ 持久化重载 + 删除
	dr, err := eng.RunManual(context.Background(), "waf-and-k8s", EventContext{IP: "198.51.100.1"}, "analyst", true)
	if err != nil || dr.Status != "dry_run" {
		t.Fatalf("演练失败: %v %+v", err, dr)
	}

	eng2 := New(filepath.Dir(eng.path), Hooks{})
	books, _ := eng2.List()
	if len(books) != 1 || !books[0].Actions[1].HasSec {
		t.Fatalf("持久化重载后剧本或密钥状态丢失: %+v", books)
	}
	if err := eng2.Delete("waf-and-k8s"); err != nil {
		t.Fatalf("删除剧本失败: %v", err)
	}
}

func TestSanitizeK8sLabel(t *testing.T) {
	got := sanitizeK8sLabel("https://Api.Corp:8443/v1/Orders?id=1", "unknown")
	if strings.ContainsAny(got, ":/?A ") || len(got) > 63 || got == "" {
		t.Fatalf("K8s 标签清洗不合法: %q", got)
	}
	if empty := sanitizeK8sLabel("///:::", "fallback-val"); empty != "fallback-val" {
		t.Fatalf("全非法字符应回退默认值: %q", empty)
	}
}
