package rulemgr

import (
	"path/filepath"
	"testing"
	"time"

	"netsa/internal/model"
)

func TestConvertSigmaFullAndHotLoad(t *testing.T) {
	yamlDoc := `
title: Suspicious Linux Reverse Shell via Python
id: 11223344-5566-7788-99aa-bbccddeeff00
status: experimental
level: critical
tags:
  - attack.execution
  - attack.t1059.006
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    Image|endswith:
      - /python
      - /python3
    CommandLine|contains|all:
      - socket
      - /bin/sh
  filter_test:
    CommandLine|contains:
      - pytest
  condition: selection and not filter_test
---
title: Classic Web SQLi Probe
id: aabbccdd-1122-3344-5566-778899001122
level: high
logsource:
  category: webserver
detection:
  selection:
    cs-uri-query|contains:
      - 'union select'
  condition: selection
`
	res, err := ConvertSigmaFull([]byte(yamlDoc))
	if err != nil {
		t.Fatalf("ConvertSigmaFull 失败: %v", err)
	}
	if len(res.Rules) != 1 {
		t.Fatalf("期望 1 条传统 Web 规则，实际 %d", len(res.Rules))
	}
	if len(res.MultiRules) != 1 {
		t.Fatalf("期望 1 条全品类 MultiRule，实际 %d（跳过 %+v）", len(res.MultiRules), res.Skipped)
	}

	path := filepath.Join(t.TempDir(), "rules.json")
	mgr, err := New(Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.ImportRules(res.Rules, "sigma", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.ImportMultiRules(res.MultiRules, "sigma-ast", "admin"); err != nil {
		t.Fatal(err)
	}

	// 验证热加载后的引擎正确命中恶意进程并跳过 filter_test
	eng := mgr.Engine()
	badEv := &model.Event{
		Time: time.Now(), Kind: model.KindProcess, SrcIP: "10.0.0.5",
		Proc: &model.ProcInfo{Image: "/usr/bin/python3", CommandLine: "python3 -c 'import socket,os;os.system(\"/bin/sh\")'"},
	}
	hit := false
	for _, h := range eng.Inspect(badEv) {
		if h.RuleID == res.MultiRules[0].ID {
			hit = true
		}
	}
	if !hit {
		t.Fatalf("导入的 Linux Sigma AST 规则未命中恶意事件")
	}

	safeEv := &model.Event{
		Time: time.Now(), Kind: model.KindProcess, SrcIP: "10.0.0.5",
		Proc: &model.ProcInfo{Image: "/usr/bin/python3", CommandLine: "python3 -m pytest test_socket_bin_sh /bin/sh socket"},
	}
	for _, h := range eng.Inspect(safeEv) {
		if h.RuleID == res.MultiRules[0].ID {
			t.Fatalf("命中 filter_test 排除条件时不应触发告警")
		}
	}

	// 验证持久化重新加载与删除
	mgr2, err := New(Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	if len(mgr2.ListMulti()) != 1 {
		t.Fatalf("持久化重载后多字段规则丢失")
	}
	if err := mgr2.DeleteMulti(res.MultiRules[0].ID); err != nil {
		t.Fatal(err)
	}
	if len(mgr2.ListMulti()) != 0 {
		t.Fatalf("删除多字段规则失败")
	}
}
