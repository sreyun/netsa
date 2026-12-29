package rulemgr

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"netsa/internal/detect"
	"netsa/internal/model"
)

// SigmaFullResult 保存全品类 Sigma 规则转换结果：
// 简单 Web 单字段规则可直接转为传统 detect.Rule，复杂多字段/排除条件/跨品类（Linux/Windows/K8s/Cloud/DNS/Auth/AI）规则转为 detect.MultiRule。
type SigmaFullResult struct {
	Rules      []detect.Rule      `json:"rules"`
	MultiRules []detect.MultiRule `json:"multi_rules"`
	Skipped    []SigmaSkip        `json:"skipped"`
}

// sigmaFieldMap 将常见 Sigma 字段名映射到 detect.MultiRule 统一事件字段名。
var sigmaFieldMap = map[string]string{
	// Web
	"cs-uri-query": "uri", "c-uri-query": "uri", "cs-uri": "uri", "c-uri": "uri", "url": "uri", "uri": "uri", "request_uri": "uri",
	"cs-uri-stem": "path", "c-uri-stem": "path", "c-uri-path": "path", "uri_path": "path", "path": "path",
	"c-useragent": "ua", "cs-user-agent": "ua", "useragent": "ua", "user-agent": "ua", "http_user_agent": "ua", "ua": "ua",
	"cs-referrer": "referer", "cs-referer": "referer", "c-referer": "referer", "referer": "referer",
	"cs-method": "method", "http_method": "method", "method": "method",
	"sc-status": "status", "http_status": "status", "status": "status",
	"cs-host": "host", "host": "host", "hostname": "host", "request_body": "body", "body": "body",
	// 进程 / EDR / Linux auditd / Windows Sysmon
	"image": "proc.image", "process_name": "proc.image", "exe": "proc.image", "proc.image": "proc.image",
	"commandline": "proc.cmdline", "cmdline": "proc.cmdline", "command": "proc.cmdline", "proc.cmdline": "proc.cmdline",
	"parentimage": "proc.parent", "parent_image": "proc.parent", "parentprocessname": "proc.parent", "proc.parent": "proc.parent",
	"parentcommandline": "proc.parent_cmd", "proc.parent_cmd": "proc.parent_cmd",
	"targetfilename": "proc.target", "targetobject": "proc.target", "targetimage": "proc.target", "proc.target": "proc.target",
	"op": "proc.op", "proc.op": "proc.op",
	// 认证与账号
	"user": "user", "username": "user", "targetusername": "user", "subjectusername": "user", "accountname": "user",
	"eventid": "event_id", "event_id": "event_id", "service": "service",
	// 网络 / 防火墙 / DNS
	"sourceip": "src_ip", "source_ip": "src_ip", "src_ip": "src_ip", "c-ip": "src_ip", "client_ip": "src_ip",
	"destinationip": "dst_ip", "destination_ip": "dst_ip", "dst_ip": "dst_ip", "dest_ip": "dst_ip",
	"destinationport": "dst_port", "destination_port": "dst_port", "dst_port": "dst_port", "dest_port": "dst_port",
	"sourceport": "src_port", "src_port": "src_port",
	"protocol": "proto", "proto": "proto", "action": "action",
	"queryname": "host", "dns.question.name": "host", "query": "host", "domain": "host",
	"querytype": "qtype", "qtype": "qtype", "rcode": "rcode",
	"sni": "sni", "ja3": "tls", "ja4": "tls",
	// AI 审计
	"ai.provider": "ai.provider", "ai.model": "ai.model", "ai.prompt": "ai.prompt", "ai.tokens": "ai.tokens",
	// 原始日志兜底（K8s / 云审计 JSON 等）
	"raw": "raw", "message": "raw", "keywords": "raw",
}

// ConvertSigmaFull 将任意品类（Web / Linux / Windows / K8s / Cloud / DNS / Firewall / Auth / AI）
// 的 Sigma YAML（支持多字段 AND、多 selection、and not filter* 排除与 |contains|all / |re / |cidr 修饰符）转换为可执行规则。
func ConvertSigmaFull(data []byte) (*SigmaFullResult, error) {
	res := &SigmaFullResult{}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	docs := 0
	for {
		var doc sigmaDoc
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("不是有效的 YAML（Sigma 规则）: %w", err)
		}
		docs++
		if doc.Detection == nil {
			continue
		}
		// 优先尝试传统单字段 Web 转换；失败则升级为全品类 MultiRule AST 转换
		if r, err := convertSigmaDoc(&doc); err == nil {
			res.Rules = append(res.Rules, *r)
			continue
		}
		mr, err := convertSigmaToMulti(&doc)
		if err != nil {
			res.Skipped = append(res.Skipped, SigmaSkip{Title: doc.Title, Reason: err.Error()})
			continue
		}
		res.MultiRules = append(res.MultiRules, *mr)
	}
	if docs == 0 {
		return nil, errors.New("没有找到 Sigma 规则")
	}
	return res, nil
}

func convertSigmaToMulti(d *sigmaDoc) (*detect.MultiRule, error) {
	if strings.TrimSpace(d.Title) == "" {
		return nil, errors.New("缺少 title")
	}
	if d.Status == "deprecated" || d.Status == "unsupported" {
		return nil, fmt.Errorf("规则状态是 %s", d.Status)
	}
	condRaw, _ := d.Detection["condition"].(string)
	cond := strings.TrimSpace(condRaw)
	if cond == "" {
		return nil, errors.New("缺少 condition")
	}
	if strings.Contains(cond, "|") {
		return nil, errors.New("暂不支持带管道聚合（count/near）的 Sigma condition")
	}

	posNames, negNames, requireAll, err := parseSigmaCondition(cond, d.Detection)
	if err != nil {
		return nil, err
	}

	var sels []detect.Selection
	for _, name := range posNames {
		list, err := buildSelectionsFromNode(name, d.Detection[name], false)
		if err != nil {
			return nil, fmt.Errorf("条件 %s: %w", name, err)
		}
		sels = append(sels, list...)
	}
	for _, name := range negNames {
		list, err := buildSelectionsFromNode(name, d.Detection[name], true)
		if err != nil {
			return nil, fmt.Errorf("排除条件 %s: %w", name, err)
		}
		sels = append(sels, list...)
	}
	if len(sels) == 0 {
		return nil, errors.New("没有解析到有效的匹配条件")
	}

	id := sigmaIDRe.ReplaceAllString(strings.ReplaceAll(d.ID, "-", ""), "")
	if len(id) > 12 {
		id = id[:12]
	}
	if id == "" {
		id = sigmaIDRe.ReplaceAllString(strings.ToLower(d.Title), "-")
		if len(id) > 40 {
			id = id[:40]
		}
	}
	sev := model.SevMedium
	switch strings.ToLower(d.Level) {
	case "informational", "info":
		sev = model.SevInfo
	case "low":
		sev = model.SevLow
	case "high":
		sev = model.SevHigh
	case "critical":
		sev = model.SevCritical
	}

	var mitre []string
	for _, t := range d.Tags {
		lt := strings.ToLower(strings.TrimSpace(t))
		if strings.HasPrefix(lt, "attack.t") {
			mitre = append(mitre, strings.ToUpper(strings.TrimPrefix(lt, "attack.")))
		}
	}

	mr := &detect.MultiRule{
		ID:         "sigma-ast-" + id,
		Name:       d.Title,
		Category:   sigmaFullCategory(d),
		Severity:   sev,
		Phase:      sigmaPhase(d),
		Kinds:      sigmaKinds(d.LogSource),
		Selections: sels,
		RequireAll: requireAll,
		Mitre:      mitre,
	}
	if err := mr.Compile(); err != nil {
		return nil, err
	}
	return mr, nil
}

// parseSigmaCondition 解析 Sigma condition 中的正选与排除块（支持 selection、sel1 and sel2、sel1 or sel2、
// 1 of selection*、all of selection*、以及 and not filter* / and not 1 of filter*）。
func parseSigmaCondition(cond string, det map[string]any) (pos, neg []string, requireAll bool, err error) {
	clean := strings.TrimSpace(cond)
	// 剥离最外层括号
	clean = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(clean, "("), ")"))

	low := strings.ToLower(clean)
	mainPart := clean
	negPart := ""
	if idx := strings.Index(low, " and not "); idx >= 0 {
		mainPart = strings.TrimSpace(clean[:idx])
		negPart = strings.TrimSpace(clean[idx+len(" and not "):])
	}

	expandKeys := func(expr string) ([]string, bool, error) {
		e := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(expr, "("), ")"))
		le := strings.ToLower(e)
		if rest, ok := strings.CutPrefix(le, "all of "); ok {
			ks := matchDetKeys(det, strings.TrimSpace(rest))
			if len(ks) == 0 {
				return nil, true, fmt.Errorf("未找到匹配 %q 的条件块", rest)
			}
			return ks, true, nil
		}
		if rest, ok := strings.CutPrefix(le, "1 of "); ok {
			ks := matchDetKeys(det, strings.TrimSpace(rest))
			if len(ks) == 0 {
				return nil, false, fmt.Errorf("未找到匹配 %q 的条件块", rest)
			}
			return ks, false, nil
		}
		if strings.Contains(le, " and ") {
			parts := splitCaseInsensitive(e, " and ")
			var ks []string
			for _, p := range parts {
				p = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(p, "("), ")"))
				if _, ok := det[p]; !ok {
					return nil, true, fmt.Errorf("条件块 %q 不存在", p)
				}
				ks = append(ks, p)
			}
			return ks, true, nil
		}
		if strings.Contains(le, " or ") {
			parts := splitCaseInsensitive(e, " or ")
			var ks []string
			for _, p := range parts {
				p = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(p, "("), ")"))
				if _, ok := det[p]; !ok {
					return nil, false, fmt.Errorf("条件块 %q 不存在", p)
				}
				ks = append(ks, p)
			}
			return ks, false, nil
		}
		if _, ok := det[e]; ok {
			return []string{e}, false, nil
		}
		return nil, false, fmt.Errorf("不支持的 Sigma condition 表达式 %q", expr)
	}

	pos, requireAll, err = expandKeys(mainPart)
	if err != nil {
		return nil, nil, false, err
	}
	if negPart != "" {
		// 支持 "not filter" / "not (filter1 or filter2)" / "not 1 of filter*"
		neg, _, err = expandKeys(negPart)
		if err != nil {
			return nil, nil, false, err
		}
	}
	return pos, neg, requireAll, nil
}

func splitCaseInsensitive(s, sep string) []string {
	low := strings.ToLower(s)
	var out []string
	for {
		idx := strings.Index(low, sep)
		if idx < 0 {
			out = append(out, s)
			break
		}
		out = append(out, s[:idx])
		s = s[idx+len(sep):]
		low = low[idx+len(sep):]
	}
	return out
}

func matchDetKeys(det map[string]any, pat string) []string {
	pat = strings.TrimSpace(pat)
	if pat == "them" {
		var ks []string
		for k := range det {
			if k != "condition" && !strings.HasPrefix(strings.ToLower(k), "filter") {
				ks = append(ks, k)
			}
		}
		sort.Strings(ks)
		return ks
	}
	prefix, wild := strings.CutSuffix(pat, "*")
	var ks []string
	for k := range det {
		if k == "condition" {
			continue
		}
		lk := strings.ToLower(k)
		if (wild && strings.HasPrefix(lk, prefix)) || (!wild && lk == prefix) {
			ks = append(ks, k)
		}
	}
	sort.Strings(ks)
	return ks
}

func buildSelectionsFromNode(name string, node any, negate bool) ([]detect.Selection, error) {
	switch x := node.(type) {
	case map[string]any:
		sel, err := buildSelectionFromMap(name, x, negate)
		if err != nil {
			return nil, err
		}
		return []detect.Selection{sel}, nil
	case []any:
		// 列表可能是纯关键字列表（[]string -> raw contains OR），也可能是多个 map 条件（OR 组合）
		var scalars []string
		var out []detect.Selection
		for i, item := range x {
			switch it := item.(type) {
			case map[string]any:
				sel, err := buildSelectionFromMap(fmt.Sprintf("%s_%d", name, i+1), it, negate)
				if err != nil {
					return nil, err
				}
				out = append(out, sel)
			case string, int, float64, bool:
				scalars = append(scalars, fmt.Sprint(it))
			default:
				return nil, fmt.Errorf("不支持的列表项类型 %T", item)
			}
		}
		if len(scalars) > 0 {
			out = append(out, detect.Selection{
				Name:   name,
				Negate: negate,
				Preds:  []detect.FieldPred{{Field: "raw", Op: "contains", Values: scalars}},
			})
		}
		return out, nil
	case string:
		return []detect.Selection{{
			Name:   name,
			Negate: negate,
			Preds:  []detect.FieldPred{{Field: "raw", Op: "contains", Values: []string{x}}},
		}}, nil
	}
	return nil, fmt.Errorf("不支持的条件结构 %T", node)
}

func buildSelectionFromMap(name string, m map[string]any, negate bool) (detect.Selection, error) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var preds []detect.FieldPred
	for _, k := range keys {
		parts := strings.Split(k, "|")
		rawField := strings.ToLower(strings.TrimSpace(parts[0]))
		field, ok := sigmaFieldMap[rawField]
		if !ok {
			return detect.Selection{}, fmt.Errorf("暂不支持字段 %q", parts[0])
		}
		op := "eq"
		all := false
		for _, mod := range parts[1:] {
			switch strings.ToLower(strings.TrimSpace(mod)) {
			case "contains":
				op = "contains"
			case "startswith":
				op = "startswith"
			case "endswith":
				op = "endswith"
			case "re":
				op = "re"
			case "cidr":
				op = "cidr"
			case "all":
				all = true
			case "windash":
				// 忽略修饰符提示，仍按子串/等值处理
			default:
				return detect.Selection{}, fmt.Errorf("暂不支持修饰符 %q", mod)
			}
		}
		vals, err := sigmaStrings(m[k])
		if err != nil {
			return detect.Selection{}, err
		}
		// Sigma eq 允许 * 通配符，遇到通配符自动转为 re
		if op == "eq" {
			hasWild := false
			for _, v := range vals {
				if strings.ContainsAny(v, "*?") {
					hasWild = true
					break
				}
			}
			if hasWild {
				op = "re"
				for i, v := range vals {
					q := strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(v), ".", `\.`), "*", ".*")
					q = strings.ReplaceAll(q, "?", ".")
					vals[i] = "^" + q + "$"
				}
			}
		}
		preds = append(preds, detect.FieldPred{
			Field:  field,
			Op:     op,
			Values: vals,
			All:    all,
		})
	}
	return detect.Selection{Name: name, Preds: preds, Negate: negate}, nil
}

func sigmaKinds(ls map[string]any) []model.Kind {
	if ls == nil {
		return nil
	}
	cat := strings.ToLower(fmt.Sprint(ls["category"]))
	prod := strings.ToLower(fmt.Sprint(ls["product"]))
	svc := strings.ToLower(fmt.Sprint(ls["service"]))
	switch {
	case cat == "webserver" || cat == "proxy":
		return []model.Kind{model.KindWeb}
	case cat == "dns" || cat == "dns_query":
		return []model.Kind{model.KindDNS}
	case cat == "firewall" || cat == "network_connection":
		return []model.Kind{model.KindFirewall}
	case cat == "authentication" || cat == "logon" || svc == "sshd" || svc == "auth":
		return []model.Kind{model.KindAuth, model.KindProcess}
	case cat == "process_creation" || cat == "file_event" || cat == "registry_event" || svc == "auditd" || svc == "sysmon" || prod == "kubernetes" || prod == "linux" || prod == "windows":
		return []model.Kind{model.KindProcess}
	case prod == "ai" || cat == "ai" || cat == "llm":
		return []model.Kind{model.KindAI, model.KindWeb}
	}
	return nil
}

func sigmaFullCategory(d *sigmaDoc) string {
	cat := sigmaCategory(d)
	if cat != "自定义规则" {
		return cat
	}
	text := strings.ToLower(d.Title + " " + strings.Join(d.Tags, " "))
	switch {
	case strings.Contains(text, "credential") || strings.Contains(text, "lsass") || strings.Contains(text, "mimikatz") || strings.Contains(text, "password"):
		return "凭证窃取"
	case strings.Contains(text, "privilege") || strings.Contains(text, "sudo") || strings.Contains(text, "escape") || strings.Contains(text, "privileged"):
		return "权限提升"
	case strings.Contains(text, "persistence") || strings.Contains(text, "cron") || strings.Contains(text, "backdoor"):
		return "持久化后门"
	case strings.Contains(text, "powershell") || strings.Contains(text, "shell") || strings.Contains(text, "exec"):
		return detect.CatCmdExec
	case strings.Contains(text, "dns") || strings.Contains(text, "tunnel") || strings.Contains(text, "c2"):
		return "隐蔽信道"
	case strings.Contains(text, "kubernetes") || strings.Contains(text, "container") || strings.Contains(text, "docker"):
		return "容器安全"
	}
	return "Sigma 规则"
}

func sigmaPhase(d *sigmaDoc) string {
	text := strings.ToLower(strings.Join(d.Tags, " ") + " " + d.Title)
	switch {
	case strings.Contains(text, "reconnaissance") || strings.Contains(text, "discovery"):
		return model.PhaseRecon
	case strings.Contains(text, "credential"):
		return model.PhaseCredential
	case strings.Contains(text, "persistence") || strings.Contains(text, "privilege_escalation") || strings.Contains(text, "defense_evasion"):
		return model.PhasePersistence
	case strings.Contains(text, "exfiltration") || strings.Contains(text, "collection"):
		return model.PhaseCollection
	case strings.Contains(text, "impact"):
		return model.PhaseImpact
	}
	return model.PhaseExploit
}
