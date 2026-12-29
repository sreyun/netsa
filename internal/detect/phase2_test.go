package detect

import (
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"netsa/internal/config"
	"netsa/internal/model"
)

func TestMultiRuleASTAndBuiltin(t *testing.T) {
	eng, err := NewEngine("", 0)
	if err != nil {
		t.Fatal(err)
	}
	// 1. Web 进程派生 Shell 应命中 sigma-proc-web-spawn-shell
	ev1 := &model.Event{
		Time:  time.Now(),
		Kind:  model.KindProcess,
		SrcIP: "10.0.1.8",
		Proc: &model.ProcInfo{
			Parent:      "/usr/sbin/nginx",
			Image:       "/bin/bash",
			CommandLine: "/bin/bash -c id",
		},
	}
	hits1 := eng.Inspect(ev1)
	found := false
	for _, h := range hits1 {
		if h.RuleID == "sigma-proc-web-spawn-shell" {
			found = true
		}
	}
	if !found {
		t.Fatalf("应命中内置多字段规则 sigma-proc-web-spawn-shell，实际命中: %+v", hits1)
	}

	// 2. 命中 Negate 排除条件（healthcheck）不应误报
	ev2 := &model.Event{
		Time:  time.Now(),
		Kind:  model.KindProcess,
		SrcIP: "10.0.1.8",
		Proc: &model.ProcInfo{
			Parent:      "/usr/sbin/nginx",
			Image:       "/bin/sh",
			CommandLine: "/bin/sh /usr/local/bin/healthcheck.sh",
		},
	}
	for _, h := range eng.Inspect(ev2) {
		if h.RuleID == "sigma-proc-web-spawn-shell" {
			t.Fatalf("命中 filter_health 排除条件时不应触发 sigma-proc-web-spawn-shell")
		}
	}

	// 3. 自定义 CIDR + 数值 + All 组合多字段规则
	custom := MultiRule{
		ID: "custom-cidr-all", Name: "高端口大流量测试", Category: "异常外联",
		Severity: model.SevHigh, Phase: model.PhaseCollection,
		Kinds: []model.Kind{model.KindFirewall},
		Selections: []Selection{{
			Name: "sel",
			Preds: []FieldPred{
				{Field: "src_ip", Op: "cidr", Values: []string{"10.20.0.0/16"}},
				{Field: "dst_port", Op: "gte", Values: []string{"8000"}},
				{Field: "raw", Op: "contains", Values: []string{"upload", "bulk"}, All: true},
			},
		}},
	}
	eng2, err := NewEngineWithAll("", nil, []MultiRule{custom}, 0)
	if err != nil {
		t.Fatal(err)
	}
	ev3 := &model.Event{
		Time: time.Now(), Kind: model.KindFirewall, SrcIP: "10.20.5.9", DstIP: "198.51.100.1", DstPort: 8443,
		Action: model.ActionAllow, Raw: "bulk upload transfer",
	}
	ok := false
	for _, h := range eng2.Inspect(ev3) {
		if h.RuleID == "custom-cidr-all" {
			ok = true
		}
	}
	if !ok {
		t.Fatalf("自定义 CIDR + 数值 + All 多字段规则未命中")
	}
}

func TestOWASPAPIDetection(t *testing.T) {
	eng, err := NewEngine("", 0)
	if err != nil {
		t.Fatal(err)
	}
	// JWT alg:none + kid 注入 + jku SSRF
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"../../etc/passwd","jku":"https://evil.example/jwks.json"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin","role":"admin"}`))
	jwtTok := hdr + "." + pay + "."

	evJWT := &model.Event{
		Time: time.Now(), Kind: model.KindWeb, SrcIP: "203.0.113.50", Method: "GET",
		URI: "/api/v1/profile?token=" + jwtTok, Status: 200,
	}
	got := map[string]bool{}
	for _, h := range eng.Inspect(evJWT) {
		got[h.RuleID] = true
	}
	for _, want := range []string{"api-jwt-alg-none", "api-jwt-kid-inject", "api-jwt-jku-ssrf"} {
		if !got[want] {
			t.Errorf("JWT 测试缺少命中 %s（实际 %v）", want, got)
		}
	}

	// GraphQL 内省 + 超深嵌套 DoS
	evGQL := &model.Event{
		Time: time.Now(), Kind: model.KindWeb, SrcIP: "203.0.113.51", Method: "POST",
		URI: "/graphql", Status: 200,
		Body: `{"query":"{ __schema { a { b { c { d { e { f { g } } } } } } } }"}`,
	}
	gotGQL := map[string]bool{}
	for _, h := range eng.Inspect(evGQL) {
		gotGQL[h.RuleID] = true
	}
	if !gotGQL["api-graphql-introspection"] || !gotGQL["api-graphql-nested-dos"] {
		t.Errorf("GraphQL 内省与超深嵌套未同时命中: %v", gotGQL)
	}

	// Mass Assignment + Swagger 公网暴露
	evMass := &model.Event{
		Time: time.Now(), Kind: model.KindWeb, SrcIP: "203.0.113.52", Method: "POST",
		URI: "/api/v1/users/update", Status: 200, Body: `{"name":"alice","is_admin":true}`,
	}
	foundMass := false
	for _, h := range eng.Inspect(evMass) {
		if h.RuleID == "api-mass-assignment" {
			foundMass = true
		}
	}
	if !foundMass {
		t.Errorf("Mass Assignment 未命中")
	}

	evSwag := &model.Event{
		Time: time.Now(), Kind: model.KindWeb, SrcIP: "203.0.113.53", Method: "GET",
		URI: "/swagger-ui/index.html", Status: 200, Bytes: 4096,
	}
	foundSwag := false
	for _, h := range eng.Inspect(evSwag) {
		if h.RuleID == "api-swagger-exposed" {
			foundSwag = true
		}
	}
	if !foundSwag {
		t.Errorf("公网 Swagger 暴露未命中")
	}
}

func TestBehaviorSequenceUEBAAndBOLA(t *testing.T) {
	bhv := NewBehavior(config.Default().Detect.Thresholds)
	base := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)

	// 1. BOLA 对象 ID 遍历 + 随后大体积外传 -> 触发 api-bola-idor + seq-api-bola-exfil
	var bolaHit, seqExfilHit bool
	for i := 1; i <= 26; i++ {
		ev := &model.Event{
			Time: base.Add(time.Duration(i) * time.Second), Kind: model.KindWeb,
			SrcIP: "198.51.100.77", Host: "api.corp.local", Method: "GET",
			URI: fmt.Sprintf("/api/v1/orders/%d", 10000+i), Status: 200, Bytes: 1200 + int64(i*7),
		}
		for _, h := range bhv.ObserveHits(ev, nil) {
			if h.RuleID == "api-bola-idor" {
				bolaHit = true
			}
		}
	}
	if !bolaHit {
		t.Fatalf("应触发 api-bola-idor 越权遍历告警")
	}
	bigEv := &model.Event{
		Time: base.Add(40 * time.Second), Kind: model.KindWeb,
		SrcIP: "198.51.100.77", Host: "api.corp.local", Method: "GET",
		URI: "/api/v1/orders/export", Status: 200, Bytes: 1024 * 1024,
	}
	for _, h := range bhv.ObserveHits(bigEv, nil) {
		if h.RuleID == "seq-api-bola-exfil" {
			seqExfilHit = true
		}
	}
	if !seqExfilHit {
		t.Fatalf("BOLA 遍历后伴随大体积外传应触发 seq-api-bola-exfil")
	}

	// 2. 时序链：5 次认证失败 -> 登录成功 -> 高危进程
	for i := 0; i < 5; i++ {
		bhv.ObserveHits(&model.Event{
			Time: base.Add(time.Duration(i) * time.Second), Kind: model.KindAuth,
			SrcIP: "198.51.100.88", User: "ops", Action: model.ActionDeny,
		}, nil)
	}
	bhv.ObserveHits(&model.Event{
		Time: base.Add(10 * time.Second), Kind: model.KindAuth,
		SrcIP: "198.51.100.88", User: "ops", Action: model.ActionAllow,
	}, nil)
	procHits := bhv.ObserveHits(&model.Event{
		Time: base.Add(30 * time.Second), Kind: model.KindProcess, SrcIP: "198.51.100.88",
	}, []model.Hit{{RuleID: "proc-rce", Name: "反弹 Shell", Severity: model.SevCritical, Phase: model.PhasePersistence}})
	foundBruteSeq := false
	for _, h := range procHits {
		if h.RuleID == "seq-brute-success-lateral" {
			foundBruteSeq = true
		}
	}
	if !foundBruteSeq {
		t.Fatalf("爆破登录后高危进程未触发 seq-brute-success-lateral")
	}

	// 3. UEBA：AI Token 基线学习（14 个正常样本）后突发巨量 Token 消耗
	for i := 0; i < 14; i++ {
		hits := bhv.ObserveHits(&model.Event{
			Time: base.Add(time.Duration(i) * time.Minute), Kind: model.KindAI, SrcIP: "10.0.2.5",
			AI: &model.AIInfo{User: "alice", Model: "qwen-max", TotalTokens: 900 + int64(i%3)*50},
		}, nil)
		if len(hits) != 0 {
			t.Fatalf("正常基线样本不应产生 UEBA 异常: %+v", hits)
		}
	}
	spikeHits := bhv.ObserveHits(&model.Event{
		Time: base.Add(20 * time.Minute), Kind: model.KindAI, SrcIP: "10.0.2.5",
		AI: &model.AIInfo{User: "alice", Model: "qwen-max", TotalTokens: 60000},
	}, nil)
	foundSpike := false
	for _, h := range spikeHits {
		if h.RuleID == "ueba-ai-token-spike" {
			foundSpike = true
		}
	}
	if !foundSpike {
		t.Fatalf("AI Token 巨量突增应触发 ueba-ai-token-spike")
	}
	sum := bhv.UEBASummary(10)
	if sum.MatureEntities == 0 || sum.TotalAnomalies == 0 {
		t.Fatalf("UEBA Summary 异常: %+v", sum)
	}
}
