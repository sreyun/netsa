package parser

import (
	"regexp"
	"strconv"
	"strings"

	"netsa/internal/model"
)

// ServerAudit 解析 Linux 服务器运行与安全运维日志（cron 定时任务持久化、systemd 关键安全服务停用/异常单元、
// 内核混杂模式抓包与可疑内核模块加载），配合阿里云 SLS / 腾讯云 CLS / 华为云 LTS / systemd-journald 拆包，
// 补齐云服务器主机侧持续监控能力。
type ServerAudit struct{}

func (ServerAudit) Name() string { return "server_audit" }

// Skip 标记常规无害的 cron / systemd / kernel 系统运行日志，避免接入 /var/log/messages 或 journald 时误报解析失败。
func (ServerAudit) Skip(line string) bool {
	return strings.Contains(line, "CRON[") || strings.Contains(line, "CROND[") ||
		strings.Contains(line, "systemd[") || strings.Contains(line, "systemd:") ||
		strings.Contains(line, "crontab[") || strings.Contains(line, "kernel:")
}

var (
	reCronCmd     = regexp.MustCompile(`(?i)(?:CRON|CROND)\[\d+\]:\s*\(([^)]+)\)\s*CMD\s*\((.+)\)\s*$`)
	reCrontabEdit = regexp.MustCompile(`(?i)crontab\[\d+\]:\s*\(([^)]+)\)\s*(REPLACE|EDIT|BEGIN EDIT)\s*\(([^)]+)\)`)
	reSysdStop    = regexp.MustCompile(`(?i)systemd(?:\[\d+\])?:\s*(?:Stopped|Stopping|Deactivated successfully.*)\s+.*?(firewalld|ufw|iptables|nftables|auditd|wazuh-agent|falco|ossec|crowdsec|fail2ban|aegis|barad_agent|hostguard)`)
	reSysdTmp     = regexp.MustCompile(`(?i)systemd(?:\[\d+\])?:.*?(?:Started|Starting|ExecStart).*?(/tmp/|/dev/shm/|/var/tmp/)`)
	rePromisc     = regexp.MustCompile(`(?i)(?:device\s+(\S+)\s+entered promiscuous mode|type=ANOM_PROMISCUOUS)`)
)

func (ServerAudit) Parse(line string) (*model.Event, bool) {
	switch {
	case strings.Contains(line, "CRON[") || strings.Contains(line, "CROND["):
		m := reCronCmd.FindStringSubmatch(line)
		if m == nil {
			return nil, false
		}
		user, cmd := strings.TrimSpace(m[1]), strings.TrimSpace(m[2])
		if !isSuspiciousCronCmd(cmd) {
			return nil, false
		}
		p := &model.ProcInfo{
			Op:          "alert",
			Rule:        "server-cron-malicious",
			Level:       12,
			User:        user,
			Target:      "cron",
			CommandLine: Printable(cmd, 240),
			Mitre:       []string{"T1053.003"},
		}
		ev := procEvent("server_audit", "", "", p)
		ev.Threat = "服务器定时任务执行高危/疑似持久化命令（" + user + "）"
		ev.ThreatCategory = "persistence cron"
		ev.ThreatSeverity = strconv.Itoa(p.Level)
		return ev, true

	case strings.Contains(line, "crontab["):
		m := reCrontabEdit.FindStringSubmatch(line)
		if m == nil || strings.EqualFold(m[2], "BEGIN EDIT") {
			return nil, false
		}
		user, target := strings.TrimSpace(m[1]), strings.TrimSpace(m[3])
		p := &model.ProcInfo{
			Op:          "alert",
			Rule:        "server-crontab-modify",
			Level:       8,
			User:        user,
			Target:      "crontab:" + target,
			CommandLine: m[2] + " crontab (" + target + ")",
			Mitre:       []string{"T1053.003"},
		}
		ev := procEvent("server_audit", "", "", p)
		ev.Threat = "服务器定时任务 crontab 被修改（" + user + " → " + target + "）"
		ev.ThreatCategory = "persistence cron"
		ev.ThreatSeverity = strconv.Itoa(p.Level)
		return ev, true

	case strings.Contains(line, "systemd"):
		if m := reSysdStop.FindStringSubmatch(line); m != nil {
			svc := m[1]
			p := &model.ProcInfo{
				Op:          "alert",
				Rule:        "server-security-svc-stop",
				Level:       11,
				Target:      svc,
				CommandLine: Printable(line, 200),
				Mitre:       []string{"T1562.001"},
			}
			ev := procEvent("server_audit", "", "", p)
			ev.Threat = "服务器安全防护/审计服务被停止（" + svc + "）"
			ev.ThreatCategory = "defense evasion"
			ev.ThreatSeverity = strconv.Itoa(p.Level)
			return ev, true
		}
		if m := reSysdTmp.FindStringSubmatch(line); m != nil {
			p := &model.ProcInfo{
				Op:          "alert",
				Rule:        "server-systemd-tmp-exec",
				Level:       11,
				Target:      m[1],
				CommandLine: Printable(line, 200),
				Mitre:       []string{"T1543.002"},
			}
			ev := procEvent("server_audit", "", "", p)
			ev.Threat = "systemd 从临时目录启动可疑服务（" + m[1] + "）"
			ev.ThreatCategory = "persistence systemd"
			ev.ThreatSeverity = strconv.Itoa(p.Level)
			return ev, true
		}

	case strings.Contains(line, "promiscuous mode") || strings.Contains(line, "ANOM_PROMISCUOUS"):
		if m := rePromisc.FindStringSubmatch(line); m != nil {
			iface := m[1]
			if iface == "" {
				iface = "nic"
			}
			p := &model.ProcInfo{
				Op:          "alert",
				Rule:        "server-nic-promisc",
				Level:       9,
				Target:      iface,
				CommandLine: Printable(line, 200),
				Mitre:       []string{"T1040"},
			}
			ev := procEvent("server_audit", "", "", p)
			ev.Threat = "服务器网卡进入混杂模式（疑似流量嗅探：" + iface + "）"
			ev.ThreatCategory = "credential sniffing"
			ev.ThreatSeverity = strconv.Itoa(p.Level)
			return ev, true
		}
	}
	return nil, false
}

func isSuspiciousCronCmd(cmd string) bool {
	c := strings.ToLower(cmd)
	for _, k := range []string{
		"curl ", "wget ", "/dev/tcp/", "nc -e", "ncat ", "bash -i", "sh -i",
		"base64 -d", "base64 --decode", "python -c", "python3 -c", "perl -e", "php -r",
		"xmrig", "minerd", "kdevtmpfsi", "kinsing", "/tmp/.", "/dev/shm/", "chmod +x /tmp",
	} {
		if strings.Contains(c, k) {
			return true
		}
	}
	return false
}
