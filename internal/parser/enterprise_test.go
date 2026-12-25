package parser

import (
	"testing"

	"netsa/internal/model"
)

func TestEnterpriseAndCloudNativeParsers(t *testing.T) {
	t.Run("CEF_Web_And_Firewall", func(t *testing.T) {
		p := CEF{}
		// WAF CEF（Web）
		webLine := `CEF:0|Qianxin|SkyEyeWAF|5.0|10001|SQL Injection Attack|8|src=203.0.113.10 dst=10.0.0.5 dpt=443 act=blocked requestMethod=POST request=/api/login?id=1' or '1'='1 dhost=shop.example.com requestClientApplication=sqlmap/1.7`
		ev, ok := p.Parse(webLine)
		if !ok || ev.Kind != model.KindWeb || ev.SrcIP != "203.0.113.10" || ev.Action != model.ActionDeny || ev.Threat != "SQL Injection Attack" || ev.ThreatSeverity != "high" || ev.Host != "shop.example.com" {
			t.Fatalf("CEF Web 解析不符: ok=%v ev=%+v", ok, ev)
		}
		// IPS CEF（Firewall）
		fwLine := `CEF:0|Sangfor|NGAF|8.0|20002|EternalBlue SMB Exploit|10|src=198.51.100.7 dst=10.0.0.20 dpt=445 proto=TCP act=drop cat=exploit`
		ev2, ok := p.Parse(fwLine)
		if !ok || ev2.Kind != model.KindFirewall || ev2.DstPort != 445 || ev2.ThreatSeverity != "critical" || ev2.Action != model.ActionDeny {
			t.Fatalf("CEF Firewall 解析不符: ok=%v ev=%+v", ok, ev2)
		}
	})

	t.Run("LEEF_1_And_2", func(t *testing.T) {
		p := LEEF{}
		l1 := "LEEF:1.0|Imperva|SecureSphere|14.0|XSS_BLOCK|src=203.0.113.20\tdst=10.0.0.8\tdstPort=443\taction=block\tsev=8\turl=/search?q=<script>"
		ev, ok := p.Parse(l1)
		if !ok || ev.Kind != model.KindWeb || ev.SrcIP != "203.0.113.20" || ev.Action != model.ActionDeny || ev.Threat != "XSS_BLOCK" {
			t.Fatalf("LEEF 1.0 解析不符: ok=%v ev=%+v", ok, ev)
		}
		l2 := "LEEF:2.0|TrendMicro|DeepSecurity|20.0|IPS-100|0x7C|src=203.0.113.21|dst=10.0.0.9|dstPort=22|proto=tcp|action=drop|sev=9"
		ev2, ok := p.Parse(l2)
		if !ok || ev2.Kind != model.KindFirewall || ev2.DstPort != 22 || ev2.ThreatSeverity != "critical" {
			t.Fatalf("LEEF 2.0 解析不符: ok=%v ev=%+v", ok, ev2)
		}
	})

	t.Run("HAProxy_And_Envoy", func(t *testing.T) {
		hp := HAProxy{}
		httpLine := `203.0.113.30:54321 [01/Dec/2026:10:00:00.123] fe_https be_web/srv1 0/0/1/12/13 200 1024 - - ---- 1/1/0/0/0 0/0 {api.example.com|curl/8.0} "GET /v1/users HTTP/1.1"`
		ev, ok := hp.Parse(httpLine)
		if !ok || ev.Kind != model.KindWeb || ev.SrcIP != "203.0.113.30" || ev.Status != 200 || ev.Host != "api.example.com" || ev.URI != "/v1/users" {
			t.Fatalf("HAProxy HTTP 解析不符: ok=%v ev=%+v", ok, ev)
		}
		tcpLine := `203.0.113.31:41234 [01/Dec/2026:10:00:01.000] fe_ssh be_ssh/srv1 1/0/250 1024 PR 1/1/0/0/0 0/0`
		evTCP, ok := hp.Parse(tcpLine)
		if !ok || evTCP.Kind != model.KindFirewall || evTCP.Action != model.ActionDeny {
			t.Fatalf("HAProxy TCP 解析不符: ok=%v ev=%+v", ok, evTCP)
		}
		en := Envoy{}
		envoyLine := `[2026-12-01T10:00:00.123Z] "POST /admin/exec HTTP/1.1" 403 - via_upstream - 128 512 15 10 "203.0.113.32, 10.0.0.1" "Mozilla/5.0" "req-1" "portal.example.com" "10.0.0.2:8080"`
		evEn, ok := en.Parse(envoyLine)
		if !ok || evEn.Kind != model.KindWeb || evEn.SrcIP != "203.0.113.32" || evEn.Host != "portal.example.com" || evEn.Status != 403 {
			t.Fatalf("Envoy 解析不符: ok=%v ev=%+v", ok, evEn)
		}
	})

	t.Run("Cloudflare_SafeLine_And_NetsaShield", func(t *testing.T) {
		nj := NginxJSON{}
		cf := `{"ClientIP":"203.0.113.40","ClientRequestHost":"cdn.example.com","ClientRequestMethod":"GET","ClientRequestURI":"/wp-login.php?id=1+union+select","EdgeResponseStatus":403,"EdgeResponseBytes":120,"ClientRequestUserAgent":"sqlmap","SecurityAction":"block","SecurityRuleID":"waf-sqli-1","EdgeStartTimestamp":"2026-12-01T10:00:00Z"}`
		evCF, ok := nj.Parse(cf)
		if !ok || evCF.Format != "cloudflare_waf" || evCF.Action != model.ActionDeny || evCF.Host != "cdn.example.com" || evCF.Threat == "" {
			t.Fatalf("Cloudflare JSON 解析不符: ok=%v ev=%+v", ok, evCF)
		}
		sl := `{"src_ip":"203.0.113.41","host":"oa.example.com","method":"POST","url_path":"/api/upload","status_code":403,"attack_type":"webshell_upload","waf_action":"block","rule_id":"sl-102"}`
		evSL, ok := nj.Parse(sl)
		if !ok || evSL.Format != "cloud_waf" || evSL.Action != model.ActionDeny || evSL.Threat == "" {
			t.Fatalf("云 WAF JSON 解析不符: ok=%v ev=%+v", ok, evSL)
		}
		ne := NginxError{}
		shLine := `2026/12/01 10:00:00 [warn] 123#0: *45 [lua] netsa_shield.lua:200: netsa-shield block rule=sqli-union client=203.0.113.42 request=GET /login?id=1%20union%20select, client: 203.0.113.42, server: web.example.com, request: "GET /login?id=1%20union%20select HTTP/1.1", host: "web.example.com"`
		evSh, ok := ne.Parse(shLine)
		if !ok || evSh.Format != "netsa_shield" || evSh.Action != model.ActionDeny || evSh.Status != 403 || evSh.Threat == "" {
			t.Fatalf("netsa-shield 错误日志解析不符: ok=%v ev=%+v", ok, evSh)
		}
	})

	t.Run("K8sAudit_And_Falco", func(t *testing.T) {
		k8s := K8sAudit{}
		execLog := `{"kind":"Event","apiVersion":"audit.k8s.io/v1","stage":"ResponseComplete","verb":"create","requestURI":"/api/v1/namespaces/prod/pods/web-0/exec?command=sh","user":{"username":"ops"},"sourceIPs":["203.0.113.50"],"objectRef":{"resource":"pods","namespace":"prod","name":"web-0","subresource":"exec"},"responseStatus":{"code":101}}`
		ev, ok := k8s.Parse(execLog)
		if !ok || ev.Kind != model.KindProcess || ev.Proc == nil || ev.Proc.Rule != "k8s-pod-exec" || ev.SrcIP != "203.0.113.50" || ev.SubjectHost {
			t.Fatalf("K8s Audit exec 解析不符: ok=%v ev=%+v", ok, ev)
		}
		healthz := `{"kind":"Event","apiVersion":"audit.k8s.io/v1","stage":"ResponseComplete","verb":"get","requestURI":"/healthz","user":{"username":"system:anonymous"},"sourceIPs":["127.0.0.1"],"responseStatus":{"code":200}}`
		if _, ok := k8s.Parse(healthz); ok {
			t.Fatal("K8s healthz 不应产生安全告警事件")
		}
		fl := Falco{}
		falcoLog := `{"output":"Terminal shell in container","priority":"Critical","rule":"Terminal shell in container","time":"2026-12-01T10:00:00Z","tags":["container","mitre_T1059"],"output_fields":{"container.name":"api-pod","proc.cmdline":"bash -i","user.name":"root","fd.lip":"10.0.1.15"}}`
		evF, ok := fl.Parse(falcoLog)
		if !ok || evF.Kind != model.KindProcess || evF.Proc.Level < 12 || len(evF.Proc.Mitre) != 1 || evF.Proc.Mitre[0] != "T1059" {
			t.Fatalf("Falco 解析不符: ok=%v ev=%+v", ok, evF)
		}
	})

	t.Run("LinuxSudo_And_DatabaseAuth", func(t *testing.T) {
		la := LinuxAuth{}
		sudoDenied := `dev : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/dev ; USER=root ; COMMAND=/bin/bash`
		ev1, ok := la.Parse(sudoDenied)
		if !ok || ev1.Kind != model.KindAuth || ev1.Service != "sudo" || ev1.Action != model.ActionDeny || ev1.EventID != 4625 {
			t.Fatalf("sudo 越权解析不符: ok=%v ev=%+v", ok, ev1)
		}
		sudoExec := `www-data : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash -i`
		ev2, ok := la.Parse(sudoExec)
		if !ok || ev2.Kind != model.KindAuth || ev2.Service != "sudo" || ev2.EventID != 4672 {
			t.Fatalf("sudo 命令解析不符: ok=%v ev=%+v", ok, ev2)
		}

		va := VPNAuth{}
		for _, tc := range []struct {
			svc, line, ip string
		}{
			{"MySQL", `2026-12-01T10:00:00Z 42 [Note] Access denied for user 'root'@'203.0.113.60' (using password: YES)`, "203.0.113.60"},
			{"PostgreSQL", `2026-12-01 10:00:00 UTC [1234] [203.0.113.61] FATAL:  password authentication failed for user "postgres"`, "203.0.113.61"},
			{"Redis", `1234:M 01 Dec 2026 10:00:00.000 # WRONGPASS invalid username-password pair from addr=203.0.113.62:51234`, "203.0.113.62"},
			{"MongoDB", `{"msg":"Authentication failed","attr":{"user":"admin","remote":"203.0.113.63:44123"}}`, "203.0.113.63"},
			{"SMTP", `postfix/smtpd[2345]: warning: unknown[203.0.113.64]: SASL LOGIN authentication failed: authentication failure, sasl_username=admin@example.com`, "203.0.113.64"},
			{"IMAP", `dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<ops@example.com>, method=PLAIN, rip=203.0.113.65, lip=10.0.0.10`, "203.0.113.65"},
		} {
			ev, ok := va.Parse(tc.line)
			if !ok || ev.Service != tc.svc || ev.SrcIP != tc.ip || ev.Action != model.ActionDeny {
				t.Fatalf("%s 解析不符: ok=%v ev=%+v", tc.svc, ok, ev)
			}
		}
	})

	t.Run("CloudAudit_Bastion_And_ADKerberos", func(t *testing.T) {
		ca := CloudAudit{}
		// AWS CloudTrail 停用审计日志
		aws := `{"eventVersion":"1.08","eventSource":"cloudtrail.amazonaws.com","eventName":"StopLogging","sourceIPAddress":"203.0.113.90","userIdentity":{"userName":"attacker"},"eventTime":"2026-12-01T10:00:00Z"}`
		evAWS, ok := ca.Parse(aws)
		if !ok || evAWS.Proc.Rule != "cloud-audit-tamper" || evAWS.Proc.Level < 12 || evAWS.SrcIP != "203.0.113.90" {
			t.Fatalf("AWS CloudTrail 解析不符: ok=%v ev=%+v", ok, evAWS)
		}
		// 阿里云 ActionTrail 安全组放通 0.0.0.0/0
		ali := `{"eventName":"AuthorizeSecurityGroup","serviceName":"Ecs","acsRegion":"cn-hangzhou","sourceIpAddress":"203.0.113.91","requestParameters":{"SourceCidrIp":"0.0.0.0/0","PortRange":"22/22"},"userIdentity":{"userName":"dev"}}`
		evAli, ok := ca.Parse(ali)
		if !ok || evAli.Proc.Rule != "cloud-sg-open" || evAli.Host != "阿里云 actiontrail" {
			t.Fatalf("阿里云 ActionTrail 解析不符: ok=%v ev=%+v", ok, evAli)
		}
		// 华为云 CTS 创建 AK/SK
		hw := `{"trace_name":"CreateAccessKey","service_type":"IAM","source_ip":"203.0.113.92","user":{"name":"ops"},"trace_status":"normal"}`
		evHW, ok := ca.Parse(hw)
		if !ok || evHW.Proc.Rule != "cloud-iam-priv" || evHW.SrcIP != "203.0.113.92" {
			t.Fatalf("华为云 CTS 解析不符: ok=%v ev=%+v", ok, evHW)
		}
		// 常规只读 API 不应告警，但应被识别为已知格式跳过（不计解析失败）
		benignCloud := `{"eventSource":"ec2.amazonaws.com","eventName":"DescribeInstances","sourceIPAddress":"203.0.113.90"}`
		if _, ok := ca.Parse(benignCloud); ok {
			t.Fatal("常规云只读 API 不应产生安全告警")
		}
		auto, err := NewAuto("auto", "")
		if err != nil {
			t.Fatal(err)
		}
		if !auto.Known(benignCloud) {
			t.Fatal("常规云审计日志应计为跳过而非解析失败")
		}

		// JumpServer 堡垒机高危命令
		ba := BastionAudit{}
		js := `{"user":"dev","asset":"prod-db-01","remote_addr":"203.0.113.93","input":"cat /etc/shadow","risk_level":5,"timestamp":"2026-12-01T10:00:00Z"}`
		evJS, ok := ba.Parse(js)
		if !ok || evJS.Proc.Rule != "bastion-high-risk-cmd" || evJS.Action != model.ActionDeny {
			t.Fatalf("堡垒机高危命令解析不符: ok=%v ev=%+v", ok, evJS)
		}
		benignJS := `{"user":"dev","asset":"prod-db-01","remote_addr":"10.0.0.5","input":"ls -la","risk_level":0}`
		if _, ok := ba.Parse(benignJS); ok {
			t.Fatal("堡垒机普通只读命令不应告警")
		}
		if !auto.Known(benignJS) {
			t.Fatal("堡垒机常规命令应计为跳过而非解析失败")
		}

		// AD Kerberos 4769 RC4 票据（Kerberoasting）
		ws := WindowsSecurity{}
		k4769 := `{"EventID":4769,"TargetUserName":"bob@CORP.LOCAL","ServiceName":"MSSQLSvc","TicketEncryptionType":"0x17","IpAddress":"::ffff:10.0.0.55","Status":"0x0","Computer":"DC01.corp.local"}`
		evK, ok := ws.Parse(k4769)
		if !ok || evK.EventID != 4769 || evK.Service != "Kerberos" || evK.URI != "MSSQLSvc" || evK.Flags != "enc=0x17" {
			t.Fatalf("AD Kerberos 4769 解析不符: ok=%v ev=%+v", ok, evK)
		}
	})
}
