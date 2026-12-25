package parser

import (
	"strconv"
	"strings"

	"netsa/internal/model"
)

// ---------------- 多云平台控制面操作审计（AWS CloudTrail / 阿里云 ActionTrail / 腾讯云 CloudAudit / 华为云 CTS） ----------------

// CloudAudit 解析主流云平台控制面审计 JSON 日志，聚焦高危云安全事件：
//   - 审计日志/流日志被停用或删除（痕迹清除）；
//   - 安全组 / 防火墙放通 0.0.0.0/0 或 ::/0（暴露面扩大）；
//   - IAM / RAM / CAM 创建访问密钥、新建用户、绑定高权策略（云上提权持久化）；
//   - 控制台 MFA 被停用或控制台登录失败；
//   - 未授权 / 拒绝访问 API（AccessDenied / UnauthorizedOperation）。
//
// 日常只读 Describe/List/Get 调用不产生安全事件，避免噪声。
type CloudAudit struct{}

func (CloudAudit) Name() string { return "cloud_audit" }

// Skip 标记无需产生告警的常规只读云 API 审计日志，避免触发数据源“解析失败率过高”告警。
func (CloudAudit) Skip(line string) bool {
	t := strings.TrimSpace(line)
	if !strings.HasPrefix(t, "{") {
		return false
	}
	return strings.Contains(t, `"eventSource"`) && strings.Contains(t, `"eventName"`) ||
		strings.Contains(t, `"serviceName"`) && strings.Contains(t, `"eventName"`) && strings.Contains(t, `"acsRegion"`) ||
		strings.Contains(t, `"trace_name"`) && strings.Contains(t, `"service_type"`)
}

func (CloudAudit) Parse(line string) (*model.Event, bool) {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "{") {
		return nil, false
	}
	// 预筛：要求出现 CloudTrail / ActionTrail / CloudAudit / CTS 的特征键，避免干扰其他 JSON 日志
	hasCloudKey := strings.Contains(line, `"eventSource"`) && strings.Contains(line, `"eventName"`) ||
		strings.Contains(line, `"serviceName"`) && strings.Contains(line, `"eventName"`) && strings.Contains(line, `"acsRegion"`) ||
		strings.Contains(line, `"trace_name"`) && strings.Contains(line, `"service_type"`)
	if !hasCloudKey {
		return nil, false
	}
	m, ok := unmarshalLog(line)
	if !ok {
		return nil, false
	}
	kv := flattenLower(m)
	eventName := pick(kv, "eventname", "trace_name")
	if eventName == "" {
		return nil, false
	}
	service := pick(kv, "eventsource", "servicename", "service_type")
	srcIP := pick(kv, "sourceipaddress", "source_ip")
	user := pick(kv, "useridentity.username", "useridentity.principalid", "useridentity.arn", "user.name", "user.domain.name")
	errCode := pick(kv, "errorcode", "code")
	traceStatus := strings.ToLower(kv["trace_status"])
	provider := detectCloudProvider(kv)

	evLow := strings.ToLower(eventName)
	errLow := strings.ToLower(errCode)
	lineLow := strings.ToLower(line)

	var ruleID, threat string
	var level int
	var mitre []string
	denied := false

	switch {
	case evLow == "stoplogging" || evLow == "deletetrail" || evLow == "stopactiontrail" || evLow == "deletetracker" || evLow == "deleteflowlogs" || evLow == "updatetracker" && strings.Contains(lineLow, "disabled"):
		ruleID, threat, level, mitre = "cloud-audit-tamper", provider+" 停用或删除审计日志（"+eventName+"）", 12, []string{"T1562.008"}
	case evLow == "deactivatemfadevice" || evLow == "deletevirtualmfadevice" || evLow == "unbindmfadevice" || evLow == "updateloginprofile":
		ruleID, threat, level, mitre = "cloud-mfa-tamper", provider+" 变更/停用登录认证或 MFA（"+eventName+"）", 11, []string{"T1556"}
	case strings.Contains(evLow, "securitygroup") && (strings.Contains(evLow, "authorize") || strings.Contains(evLow, "create") || strings.Contains(evLow, "modify")) &&
		(strings.Contains(line, "0.0.0.0/0") || strings.Contains(line, "::/0")):
		ruleID, threat, level, mitre = "cloud-sg-open", provider+" 安全组向全网放通（"+eventName+"）", 11, []string{"T1562.007"}
	case evLow == "createaccesskey" || evLow == "createuser" || evLow == "attachuserpolicy" || evLow == "attachrolepolicy" || evLow == "attachpolicytouser" ||
		evLow == "putuserpolicy" || evLow == "addusertogroup" || evLow == "attachgrouppolicy" || evLow == "createapikey":
		ruleID, threat, level, mitre = "cloud-iam-priv", provider+" IAM/RAM 账号与权限高危变更（"+eventName+"）", 10, []string{"T1098"}
	case strings.Contains(evLow, "consolelogin") && (strings.Contains(lineLow, `"consolelogin":"failure"`) || errCode != "" || traceStatus == "warning" || traceStatus == "incident"):
		ruleID, threat, level, mitre = "cloud-login-fail", provider+" 控制台登录失败（"+user+"）", 8, []string{"T1110"}
		denied = true
	case strings.Contains(errLow, "accessdenied") || strings.Contains(errLow, "unauthorized") || strings.Contains(errLow, "forbidden"):
		ruleID, threat, level, mitre = "cloud-authz-denied", provider+" API 未授权调用（"+eventName+" / "+errCode+"）", 7, []string{"T1078"}
		denied = true
	default:
		return nil, false
	}

	p := &model.ProcInfo{
		Op:          "alert",
		Rule:        ruleID,
		Level:       level,
		User:        user,
		Target:      service + ":" + eventName,
		CommandLine: eventName + " (" + service + ")",
		Mitre:       mitre,
	}
	ev := procEvent("cloud_audit", srcIP, provider, p)
	if isIP(srcIP) {
		ev.SrcIP, ev.SubjectHost = srcIP, false
	}
	ev.Threat = threat
	ev.ThreatCategory = "cloud " + service
	ev.ThreatSeverity = strconv.Itoa(level)
	if denied {
		ev.Action = model.ActionDeny
	}
	ev.Time = ParseTime(pick(kv, "eventtime", "time", "record_time"))
	return ev, true
}

func detectCloudProvider(kv map[string]string) string {
	switch {
	case kv["acsregion"] != "" || strings.Contains(kv["eventtype"], "ApiCall"):
		return "阿里云 ActionTrail"
	case kv["trace_name"] != "" || kv["service_type"] != "":
		return "华为云 CTS"
	case kv["eventregion"] != "" || kv["requestid"] != "" && kv["eventsource"] != "" && !strings.Contains(kv["eventsource"], ".amazonaws.com"):
		return "腾讯云 CloudAudit"
	default:
		return "AWS CloudTrail"
	}
}

// ---------------- 堡垒机高危运维审计（JumpServer / 齐治等 JSON 审计日志） ----------------

// BastionAudit 解析堡垒机命令审计 JSON（如 JumpServer 命令记录）：识别高危命令拦截或危险运维操作。
type BastionAudit struct{}

func (BastionAudit) Name() string { return "bastion_audit" }

// Skip 标记常规低风险堡垒机运维命令，计为跳过而非解析失败。
func (BastionAudit) Skip(line string) bool {
	t := strings.TrimSpace(line)
	return strings.HasPrefix(t, "{") && strings.Contains(t, `"input"`) && (strings.Contains(t, `"risk_level"`) || strings.Contains(t, `"asset"`))
}

func (BastionAudit) Parse(line string) (*model.Event, bool) {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "{") || !strings.Contains(line, `"input"`) || (!strings.Contains(line, `"risk_level"`) && !strings.Contains(line, `"asset"`)) {
		return nil, false
	}
	m, ok := unmarshalLog(line)
	if !ok {
		return nil, false
	}
	kv := flattenLower(m)
	cmd := strings.TrimSpace(kv["input"])
	asset := pick(kv, "asset", "asset_name", "host")
	user := pick(kv, "user", "username", "account")
	if cmd == "" || asset == "" || user == "" {
		return nil, false
	}
	riskLvl, _ := strconv.Atoi(kv["risk_level"])
	if riskLvl < 4 && !isDangerousBastionCmd(cmd) {
		return nil, false // 常规低风险堡垒机命令不刷告警
	}
	level := 8
	if riskLvl >= 5 {
		level = 11
	} else if riskLvl >= 4 {
		level = 10
	}
	srcIP := pick(kv, "remote_addr", "src_ip", "client_ip")
	p := &model.ProcInfo{
		Op:          "alert",
		Rule:        "bastion-high-risk-cmd",
		Level:       level,
		User:        user,
		Target:      asset,
		CommandLine: Printable(cmd, 240),
		Mitre:       []string{"T1059"},
	}
	ev := procEvent("bastion_audit", srcIP, asset, p)
	if isIP(srcIP) {
		ev.SrcIP, ev.SubjectHost = srcIP, false
	}
	ev.Threat = "堡垒机高危命令审计：" + Printable(cmd, 80)
	ev.ThreatCategory = "bastion audit"
	ev.ThreatSeverity = strconv.Itoa(level)
	if riskLvl >= 5 || strings.Contains(strings.ToLower(kv["action"]), "reject") || strings.Contains(strings.ToLower(kv["action"]), "deny") {
		ev.Action = model.ActionDeny
	}
	ev.Time = ParseTime(pick(kv, "timestamp", "datetime", "time", "created_at"))
	return ev, true
}

func isDangerousBastionCmd(cmd string) bool {
	c := strings.ToLower(cmd)
	for _, k := range []string{"rm -rf /", "mkfs.", "dd if=", "/etc/shadow", "chmod 777 /", "chmod +s", "useradd ", "passwd root", "iptables -f", "history -c", "/dev/tcp/", "nc -e", "curl ", "wget "} {
		if strings.Contains(c, k) {
			return true
		}
	}
	return false
}
