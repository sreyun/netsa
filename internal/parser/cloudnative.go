package parser

import (
	"strconv"
	"strings"

	"netsa/internal/model"
)

// ---------------- Kubernetes API Server 审计日志（audit.k8s.io/v1） ----------------

// K8sAudit 解析 Kubernetes API Server 的 JSON 审计日志，识别高危容器集群操作：
//   - 在 Pod 中执行命令 / 附加终端 / 端口转发（exec / attach / portforward）；
//   - 创建特权容器或挂载宿主机目录 / 宿主机 PID 命名空间（容器逃逸前置）；
//   - 修改 ClusterRoleBinding / RoleBinding（集群提权）；
//   - 批量读取或获取集群 Secrets（凭证窃取）；
//   - 匿名或未授权访问 API Server（401 / 403 / system:anonymous）。
//
// 日常的集群内部健康检查、只读 list/watch 不产生事件，避免淹没安全信号。
type K8sAudit struct{}

func (K8sAudit) Name() string { return "k8s_audit" }

// Skip 标记无需生成安全告警的常规 K8s 审计记录（如健康检查、只读 list/watch），避免被误记为解析失败。
func (K8sAudit) Skip(line string) bool {
	t := strings.TrimSpace(line)
	return strings.HasPrefix(t, "{") && strings.Contains(t, `"audit.k8s.io/`) && strings.Contains(t, `"verb"`)
}

func (K8sAudit) Parse(line string) (*model.Event, bool) {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "{") || !strings.Contains(line, `"audit.k8s.io/`) || !strings.Contains(line, `"verb"`) {
		return nil, false
	}
	m, ok := unmarshalLog(line)
	if !ok {
		return nil, false
	}
	if kind, _ := m["kind"].(string); kind != "Event" {
		return nil, false
	}
	// 只在 ResponseComplete（或未设置 stage）时处理一次，避免 RequestReceived 与 ResponseComplete 重复告警
	if stage, _ := m["stage"].(string); stage != "" && stage != "ResponseComplete" && stage != "Panic" {
		return nil, false
	}
	kv := flattenLower(m)
	verb := strings.ToLower(kv["verb"])
	uri := kv["requesturi"]
	user := kv["user.username"]
	res := strings.ToLower(kv["objectref.resource"])
	sub := strings.ToLower(kv["objectref.subresource"])
	ns := kv["objectref.namespace"]
	objName := kv["objectref.name"]
	code, _ := strconv.Atoi(kv["responsestatus.code"])

	var srcIP string
	if ips, ok := m["sourceIPs"].([]any); ok {
		for _, x := range ips {
			if s, ok := x.(string); ok && isIP(s) {
				srcIP = s
				break
			}
		}
	}
	target := res
	if ns != "" {
		target = ns + "/" + target
	}
	if objName != "" {
		target += "/" + objName
	}
	if sub != "" {
		target += "/" + sub
	}

	var ruleID, threat string
	var level int
	var mitre []string

	switch {
	case sub == "exec" || sub == "attach" || sub == "portforward" ||
		strings.Contains(uri, "/exec?") || strings.HasSuffix(uri, "/exec") || strings.Contains(uri, "/attach?") || strings.Contains(uri, "/portforward"):
		ruleID, threat, level, mitre = "k8s-pod-exec", "Kubernetes 容器交互执行（"+verb+" "+target+"）", 11, []string{"T1609"}
	case (res == "pods" || res == "daemonsets" || res == "deployments") && (verb == "create" || verb == "update" || verb == "patch") &&
		(strings.Contains(line, `"privileged":true`) || strings.Contains(line, `"hostPID":true`) || strings.Contains(line, `"hostPath"`)):
		ruleID, threat, level, mitre = "k8s-priv-pod", "Kubernetes 创建特权容器或挂载宿主机资源（"+target+"）", 12, []string{"T1611"}
	case (res == "clusterrolebindings" || res == "rolebindings" || res == "clusterroles") && (verb == "create" || verb == "update" || verb == "patch"):
		ruleID, threat, level, mitre = "k8s-rbac-escalate", "Kubernetes 变更集群 RBAC 权限绑定（"+verb+" "+target+"）", 11, []string{"T1098"}
	case res == "secrets" && (verb == "list" || verb == "get") && !strings.HasPrefix(user, "system:serviceaccount:kube-system:") && !strings.HasPrefix(user, "system:kube-"):
		ruleID, threat, level, mitre = "k8s-secrets-read", "Kubernetes 读取敏感凭证 Secrets（"+verb+" "+target+"）", 10, []string{"T1552"}
	case user == "system:anonymous" && code >= 200 && code < 300 && uri != "/healthz" && uri != "/livez" && uri != "/readyz" && uri != "/version":
		ruleID, threat, level, mitre = "k8s-anon-access", "Kubernetes API 匿名访问成功（"+verb+" "+uri+"）", 11, []string{"T1078"}
	case code == 401 || code == 403:
		ruleID, threat, level, mitre = "k8s-authz-denied", "Kubernetes API 未授权/拒绝访问（HTTP "+strconv.Itoa(code)+" "+verb+" "+uri+"）", 8, []string{"T1078"}
	default:
		return nil, false
	}

	p := &model.ProcInfo{
		Op:          "alert",
		Rule:        ruleID,
		Level:       level,
		User:        user,
		Target:      target,
		CommandLine: verb + " " + uri,
		Mitre:       mitre,
	}
	ev := procEvent("k8s_audit", srcIP, "k8s-apiserver", p)
	if isIP(srcIP) && srcIP != "127.0.0.1" && srcIP != "::1" {
		ev.SrcIP, ev.SubjectHost = srcIP, false
	}
	ev.Threat = threat
	ev.ThreatCategory = "kubernetes " + res
	ev.ThreatSeverity = strconv.Itoa(level)
	ev.Status = code
	ev.URI = uri
	if code == 401 || code == 403 {
		ev.Action = model.ActionDeny
	}
	ev.Time = ParseTime(pick(kv, "stagetimestamp", "requestreceivedtimestamp"))
	return ev, true
}

// ---------------- Falco 容器与主机运行时 IDS 告警 ----------------

// Falco 解析 Falco 的 JSON 告警输出（json_output: true），将容器逃逸、容器内起 Shell、
// 敏感文件读取、异常网络外连等运行时安全事件纳入平台检测与失陷研判。
type Falco struct{}

func (Falco) Name() string { return "falco" }

func (Falco) Parse(line string) (*model.Event, bool) {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "{") || !strings.Contains(line, `"output_fields"`) || !strings.Contains(line, `"priority"`) || !strings.Contains(line, `"rule"`) {
		return nil, false
	}
	m, ok := unmarshalLog(line)
	if !ok {
		return nil, false
	}
	rule, _ := m["rule"].(string)
	prio, _ := m["priority"].(string)
	output, _ := m["output"].(string)
	if rule == "" || prio == "" {
		return nil, false
	}
	kv := flattenLower(m)
	lvl := falcoLevel(prio)
	var mitre []string
	if tags, ok := m["tags"].([]any); ok {
		for _, t := range tags {
			if s, ok := t.(string); ok {
				s = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(s)), "MITRE_")
				if strings.HasPrefix(s, "T1") && len(mitre) < 8 {
					mitre = append(mitre, s)
				}
			}
		}
	}
	host := pick(kv, "hostname", "output_fields.k8s.pod.name", "output_fields.container.name")
	hostIP := pick(kv, "output_fields.fd.lip", "output_fields.fd.cip", "output_fields.k8s.pod.ip")
	p := &model.ProcInfo{
		Op:          "alert",
		Rule:        falcoRuleID(rule),
		Level:       lvl,
		User:        pick(kv, "output_fields.user.name"),
		Image:       pick(kv, "output_fields.proc.exepath", "output_fields.proc.name"),
		CommandLine: pick(kv, "output_fields.proc.cmdline"),
		Target:      pick(kv, "output_fields.fd.name", "output_fields.k8s.pod.name", "output_fields.container.name"),
		Mitre:       mitre,
	}
	ev := procEvent("falco", hostIP, host, p)
	ev.Threat = rule
	ev.ThreatCategory = "falco runtime"
	ev.ThreatSeverity = strconv.Itoa(lvl)
	if rip := pick(kv, "output_fields.fd.rip", "output_fields.fd.sip"); isIP(rip) && rip != hostIP {
		ev.DstIP = rip
	}
	if output != "" {
		ev.Raw = Printable(output, 300)
	}
	ev.Time = ParseTime(pick(kv, "time", "output_fields.evt.time"))
	return ev, true
}

func falcoLevel(prio string) int {
	switch strings.ToLower(strings.TrimSpace(prio)) {
	case "emergency", "alert", "critical":
		return 13
	case "error":
		return 11
	case "warning":
		return 8
	case "notice":
		return 6
	case "informational", "info":
		return 4
	}
	return 6
}

func falcoRuleID(rule string) string {
	var b strings.Builder
	for i := 0; i < len(rule) && b.Len() < 30; i++ {
		c := rule[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			b.WriteByte(c)
		case c >= 'A' && c <= 'Z':
			b.WriteByte(c + 32)
		case c == ' ' || c == '_' || c == '-':
			if b.Len() > 0 && b.String()[b.Len()-1] != '-' {
				b.WriteByte('-')
			}
		}
	}
	return strings.TrimRight(b.String(), "-")
}
