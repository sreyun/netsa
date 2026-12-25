package detect

import (
	"testing"

	"netsa/internal/model"
)

func TestEnterpriseAuthAndCloudDetections(t *testing.T) {
	eng, err := NewEngine("", 0)
	if err != nil {
		t.Fatal(err)
	}

	// 1. sudo 越权被拒
	hits := eng.Inspect(&model.Event{
		Kind: model.KindAuth, Format: "linux_auth", Service: "sudo", SrcIP: "10.0.0.10",
		Host: "web-01", User: "dev", Action: model.ActionDeny, EventID: 4625, URI: "/bin/bash", SubjectHost: true,
	})
	if len(hits) == 0 || hits[0].RuleID != "host-sudo-denied" {
		t.Fatalf("sudo 越权应触发 host-sudo-denied: %+v", hits)
	}

	// 2. sudo 执行高危命令
	hits = eng.Inspect(&model.Event{
		Kind: model.KindAuth, Format: "linux_auth", Service: "sudo", SrcIP: "10.0.0.10",
		Host: "web-01", User: "www-data→root", Action: model.ActionAllow, EventID: 4672, URI: "/bin/bash -i", SubjectHost: true,
	})
	if len(hits) == 0 || hits[0].RuleID != "host-sudo-danger" || hits[0].Severity < model.SevHigh {
		t.Fatalf("sudo 高危命令应触发高危告警: %+v", hits)
	}

	// 3. AD Kerberos 4769 Kerberoasting
	hits = eng.Inspect(&model.Event{
		Kind: model.KindAuth, Format: "windows_security", Service: "Kerberos", SrcIP: "10.0.0.55",
		Host: "DC01", User: "bob", Action: model.ActionAllow, EventID: 4769, URI: "MSSQLSvc", Flags: "enc=0x17",
	})
	if len(hits) == 0 || hits[0].RuleID != "ad-kerberoast" || hits[0].Category != CatCredTheft {
		t.Fatalf("4769 RC4 应触发 Kerberoasting 告警: %+v", hits)
	}

	// 4. AD Kerberos 4768 AS-REP Roasting
	hits = eng.Inspect(&model.Event{
		Kind: model.KindAuth, Format: "windows_security", Service: "Kerberos", SrcIP: "10.0.0.56",
		Host: "DC01", User: "svc_old", Action: model.ActionAllow, EventID: 4768, Flags: "enc=0x17;pre=0",
	})
	if len(hits) == 0 || hits[0].RuleID != "ad-asrep-roast" || hits[0].Category != CatCredTheft {
		t.Fatalf("4768 pre=0 RC4 应触发 AS-REP Roasting 告警: %+v", hits)
	}

	// 5. Falco / K8s / CloudAudit 通过 edrAlertHit 产生高危告警
	hits = eng.Inspect(&model.Event{
		Kind: model.KindProcess, Format: "cloud_audit", SrcIP: "203.0.113.90", Host: "aws cloudtrail",
		Threat: "AWS CloudTrail 停用审计日志",
		Proc:   &model.ProcInfo{Op: "alert", Rule: "cloud-audit-tamper", Level: 12, Mitre: []string{"T1562.008"}},
	})
	if len(hits) == 0 || hits[0].Category != CatEvasion || hits[0].Severity < model.SevHigh {
		t.Fatalf("云审计停用日志应触发高危/严重痕迹清除告警: %+v", hits)
	}

	// 6. netsa-shield 虚拟补丁拦截回流
	hits = eng.Inspect(&model.Event{
		Kind: model.KindWeb, Format: "netsa_shield", SrcIP: "203.0.113.42", Host: "web.example.com",
		Method: "GET", URI: "/login?id=1", Status: 403, Action: model.ActionDeny,
		Threat: "netsa 虚拟补丁拦截（sqli-union）", ThreatCategory: "netsa-shield sqli-union", ThreatSeverity: "high",
	})
	if len(hits) == 0 || hits[0].Result != model.ResultBlocked {
		t.Fatalf("netsa-shield 拦截日志应生成已拦截命中: %+v", hits)
	}
}
