package detect

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"netsa/internal/model"
)

// FieldPred 描述单个字段的匹配谓词（支持多字段 AND/OR/NOT 组合与全品类日志，突破单字段正则局限）。
type FieldPred struct {
	Field     string   `json:"field" yaml:"field"`
	Op        string   `json:"op" yaml:"op"` // eq | contains | startswith | endswith | re | cidr | gt | gte | lt | lte
	Values    []string `json:"values" yaml:"values"`
	All       bool     `json:"all,omitempty" yaml:"all,omitempty"` // true 时要求 Values 全部命中（默认任一命中）
	Negate    bool     `json:"negate,omitempty" yaml:"negate,omitempty"`
	reList    []*regexp.Regexp
	cidrList  []netip.Prefix
	numTarget float64
	hasNum    bool
}

// Selection 是一组必须同时满足（AND）的字段谓词（对应 Sigma 的一个 selection / filter 块）。
type Selection struct {
	Name   string      `json:"name" yaml:"name"`
	Preds  []FieldPred `json:"preds" yaml:"preds"`
	Negate bool        `json:"negate,omitempty" yaml:"negate,omitempty"`
}

// MultiRule 是一条全品类多字段布尔 AST 检测规则（支持 Web / Firewall / DNS / Auth / Process / AI）。
type MultiRule struct {
	ID         string         `json:"id" yaml:"id"`
	Name       string         `json:"name" yaml:"name"`
	Category   string         `json:"category" yaml:"category"`
	Severity   model.Severity `json:"severity" yaml:"severity"`
	Phase      string         `json:"phase" yaml:"phase"`
	Kinds      []model.Kind   `json:"kinds,omitempty" yaml:"kinds,omitempty"` // 为空表示匹配全部日志类型
	Selections []Selection    `json:"selections" yaml:"selections"`           // 任一正选 Selection 命中且不命中任何 Negate Filter
	RequireAll bool           `json:"require_all,omitempty" yaml:"require_all,omitempty"`
	Mitre      []string       `json:"mitre,omitempty" yaml:"mitre,omitempty"`
	Shadow     bool           `json:"shadow,omitempty" yaml:"shadow,omitempty"`
	kindSet    map[model.Kind]bool
}

// Compile 编译并校验多字段规则中的全部正则、CIDR 与数值阈值。
func (r *MultiRule) Compile() error {
	if strings.TrimSpace(r.ID) == "" || strings.TrimSpace(r.Name) == "" {
		return fmt.Errorf("规则缺少 id 或 name")
	}
	if len(r.Selections) == 0 {
		return fmt.Errorf("规则 %s 缺少 selections 条件", r.ID)
	}
	if len(r.Kinds) > 0 {
		r.kindSet = make(map[model.Kind]bool, len(r.Kinds))
		for _, k := range r.Kinds {
			r.kindSet[k] = true
		}
	}
	for si := range r.Selections {
		sel := &r.Selections[si]
		for pi := range sel.Preds {
			p := &sel.Preds[pi]
			p.Field = strings.ToLower(strings.TrimSpace(p.Field))
			p.Op = strings.ToLower(strings.TrimSpace(p.Op))
			if p.Op == "" {
				p.Op = "contains"
			}
			switch p.Op {
			case "re":
				p.reList = make([]*regexp.Regexp, 0, len(p.Values))
				for _, v := range p.Values {
					re, err := regexp.Compile("(?i)" + v)
					if err != nil {
						return fmt.Errorf("规则 %s 字段 %s 正则 %q 无效: %w", r.ID, p.Field, v, err)
					}
					p.reList = append(p.reList, re)
				}
			case "cidr":
				p.cidrList = make([]netip.Prefix, 0, len(p.Values))
				for _, v := range p.Values {
					pfx, err := netip.ParsePrefix(strings.TrimSpace(v))
					if err != nil {
						return fmt.Errorf("规则 %s 字段 %s CIDR %q 无效: %w", r.ID, p.Field, v, err)
					}
					p.cidrList = append(p.cidrList, pfx)
				}
			case "gt", "gte", "lt", "lte":
				if len(p.Values) == 0 {
					return fmt.Errorf("规则 %s 数值比较缺少阈值", r.ID)
				}
				n, err := strconv.ParseFloat(strings.TrimSpace(p.Values[0]), 64)
				if err != nil {
					return fmt.Errorf("规则 %s 数值阈值 %q 无效: %w", r.ID, p.Values[0], err)
				}
				p.numTarget = n
				p.hasNum = true
			case "eq", "contains", "startswith", "endswith":
				for vi := range p.Values {
					p.Values[vi] = strings.ToLower(p.Values[vi])
				}
			default:
				return fmt.Errorf("规则 %s 不支持的操作符 %q", r.ID, p.Op)
			}
		}
	}
	return nil
}

// Match 评估事件是否命中该多字段布尔规则。
func (r *MultiRule) Match(ev *model.Event) (bool, string) {
	if ev == nil {
		return false, ""
	}
	if len(r.kindSet) > 0 && !r.kindSet[ev.Kind] {
		return false, ""
	}
	var posTotal, posHit int
	var evidence []string
	for i := range r.Selections {
		sel := &r.Selections[i]
		ok, evText := sel.match(ev)
		if sel.Negate {
			if ok {
				return false, "" // 命中排除条件（filter）
			}
			continue
		}
		posTotal++
		if ok {
			posHit++
			if evText != "" && len(evidence) < 3 {
				evidence = append(evidence, evText)
			}
		}
	}
	if posTotal == 0 {
		return false, ""
	}
	if r.RequireAll && posHit < posTotal {
		return false, ""
	}
	if !r.RequireAll && posHit == 0 {
		return false, ""
	}
	return true, strings.Join(evidence, " | ")
}

func (s *Selection) match(ev *model.Event) (bool, string) {
	if len(s.Preds) == 0 {
		return false, ""
	}
	var matchedParts []string
	for i := range s.Preds {
		p := &s.Preds[i]
		ok, val := p.match(ev)
		if p.Negate {
			ok = !ok
		}
		if !ok {
			return false, ""
		}
		if val != "" && len(matchedParts) < 2 {
			matchedParts = append(matchedParts, p.Field+"="+Printable(val, 80))
		}
	}
	return true, strings.Join(matchedParts, ", ")
}

func (p *FieldPred) match(ev *model.Event) (bool, string) {
	val, numVal, isNum := extractEventField(ev, p.Field)
	if p.hasNum {
		if !isNum {
			return false, ""
		}
		switch p.Op {
		case "gt":
			return numVal > p.numTarget, strconv.FormatFloat(numVal, 'f', -1, 64)
		case "gte":
			return numVal >= p.numTarget, strconv.FormatFloat(numVal, 'f', -1, 64)
		case "lt":
			return numVal < p.numTarget, strconv.FormatFloat(numVal, 'f', -1, 64)
		case "lte":
			return numVal <= p.numTarget, strconv.FormatFloat(numVal, 'f', -1, 64)
		}
		return false, ""
	}
	if val == "" {
		return false, ""
	}
	if p.Op == "cidr" {
		addr, err := netip.ParseAddr(strings.TrimSpace(val))
		if err != nil {
			return false, ""
		}
		for _, pfx := range p.cidrList {
			if pfx.Contains(addr) {
				return true, val
			}
		}
		return false, ""
	}
	if p.Op == "re" {
		hitCount := 0
		for _, re := range p.reList {
			if re.MatchString(val) {
				hitCount++
				if !p.All {
					return true, val
				}
			} else if p.All {
				return false, ""
			}
		}
		return hitCount == len(p.reList) && hitCount > 0, val
	}
	low := strings.ToLower(val)
	hitCount := 0
	for _, want := range p.Values {
		var ok bool
		switch p.Op {
		case "eq":
			ok = low == want
		case "contains":
			ok = strings.Contains(low, want)
		case "startswith":
			ok = strings.HasPrefix(low, want)
		case "endswith":
			ok = strings.HasSuffix(low, want)
		}
		if ok {
			hitCount++
			if !p.All {
				return true, val
			}
		} else if p.All {
			return false, ""
		}
	}
	return hitCount == len(p.Values) && hitCount > 0, val
}

// extractEventField 统一提取 Web / 防火墙 / DNS / 主机认证 / 进程 EDR / AI 审计全品类事件字段。
func extractEventField(ev *model.Event, field string) (strVal string, numVal float64, isNum bool) {
	switch field {
	case "kind":
		return string(ev.Kind), 0, false
	case "source":
		return ev.Source, 0, false
	case "format":
		return ev.Format, 0, false
	case "src_ip", "source_ip", "client_ip", "c-ip":
		return ev.SrcIP, 0, false
	case "dst_ip", "dest_ip", "destination_ip":
		return ev.DstIP, 0, false
	case "dst_port", "dest_port", "destination_port":
		return strconv.Itoa(ev.DstPort), float64(ev.DstPort), true
	case "src_port", "source_port":
		return strconv.Itoa(ev.SrcPort), float64(ev.SrcPort), true
	case "proto", "protocol":
		return ev.Proto, 0, false
	case "action":
		return ev.Action, 0, false
	case "host", "hostname", "domain", "query", "queryname":
		return ev.Host, 0, false
	case "uri", "url", "cs-uri", "cs-uri-query", "request_uri":
		return ev.URI, 0, false
	case "path", "cs-uri-stem", "uri_path":
		p, _, _ := strings.Cut(ev.URI, "?")
		return p, 0, false
	case "method", "cs-method", "http_method":
		return ev.Method, 0, false
	case "status", "sc-status", "http_status":
		return strconv.Itoa(ev.Status), float64(ev.Status), true
	case "bytes", "sc-bytes":
		return strconv.FormatInt(ev.Bytes, 10), float64(ev.Bytes), true
	case "ua", "useragent", "user-agent", "cs-user-agent", "c-useragent":
		return ev.UA, 0, false
	case "referer", "cs-referer", "c-referer":
		return ev.Referer, 0, false
	case "body", "request_body":
		return ev.Body, 0, false
	case "user", "username", "targetusername", "subjectusername":
		if ev.User != "" {
			return ev.User, 0, false
		}
		if ev.Proc != nil && ev.Proc.User != "" {
			return ev.Proc.User, 0, false
		}
		if ev.AI != nil && ev.AI.User != "" {
			return ev.AI.User, 0, false
		}
		return "", 0, false
	case "service":
		return ev.Service, 0, false
	case "event_id", "eventid":
		return strconv.Itoa(ev.EventID), float64(ev.EventID), true
	case "qtype", "dns.qtype":
		return ev.QType, 0, false
	case "rcode", "dns.rcode":
		return ev.RCode, 0, false
	case "sni":
		return ev.SNI, 0, false
	case "tls", "ja3", "ja4":
		return ev.TLSFinger, 0, false
	case "proc.op", "op":
		if ev.Proc != nil {
			return ev.Proc.Op, 0, false
		}
	case "proc.image", "image", "process_name":
		if ev.Proc != nil {
			return ev.Proc.Image, 0, false
		}
	case "proc.cmdline", "commandline", "cmdline":
		if ev.Proc != nil {
			return ev.Proc.CommandLine, 0, false
		}
	case "proc.parent", "parentimage", "parent_image":
		if ev.Proc != nil {
			return ev.Proc.Parent, 0, false
		}
	case "proc.parent_cmd", "parentcommandline":
		if ev.Proc != nil {
			return ev.Proc.ParentCmd, 0, false
		}
	case "proc.target", "targetfilename", "targetobject", "targetimage":
		if ev.Proc != nil {
			return ev.Proc.Target, 0, false
		}
	case "ai.provider":
		if ev.AI != nil {
			return ev.AI.Provider, 0, false
		}
	case "ai.model":
		if ev.AI != nil {
			return ev.AI.Model, 0, false
		}
	case "ai.prompt":
		if ev.AI != nil {
			return ev.AI.PromptPreview, 0, false
		}
	case "ai.tokens":
		if ev.AI != nil {
			return strconv.FormatInt(ev.AI.TotalTokens, 10), float64(ev.AI.TotalTokens), true
		}
	case "raw", "message":
		return ev.Raw, 0, false
	}
	return "", 0, false
}

// BuiltinMultiRules 返回开箱即用的跨品类高置信 Sigma AST 规则（覆盖 Linux/Windows 进程、云审计、DNS、AI）。
func BuiltinMultiRules() []MultiRule {
	raw := []MultiRule{
		{
			ID: "sigma-proc-curl-pipe-sh", Name: "主机高危下载并管道执行脚本（Sigma）", Category: "命令执行",
			Severity: model.SevCritical, Phase: model.PhaseExploit, Kinds: []model.Kind{model.KindProcess},
			Mitre: []string{"T1059.004", "T1105"},
			Selections: []Selection{
				{Name: "sel", Preds: []FieldPred{
					{Field: "proc.cmdline", Op: "re", Values: []string{`(?:curl|wget)\s+[^\n|]+\|\s*(?:ba|da|z)?sh\b`}},
				}},
			},
		},
		{
			ID: "sigma-win-encoded-powershell", Name: "Windows 混淆编码 PowerShell 执行（Sigma）", Category: "命令执行",
			Severity: model.SevHigh, Phase: model.PhaseExploit, Kinds: []model.Kind{model.KindProcess},
			Mitre: []string{"T1059.001"},
			Selections: []Selection{
				{Name: "sel", Preds: []FieldPred{
					{Field: "proc.image", Op: "contains", Values: []string{"powershell", "pwsh"}},
					{Field: "proc.cmdline", Op: "re", Values: []string{`(?:-enc|-encodedcommand|-e\s+[a-z0-9+/]{24,}|downloadstring|iex\s*\()`}},
				}},
			},
		},
		{
			ID: "sigma-proc-web-spawn-shell", Name: "Web 服务异常派生交互式 Shell（疑似 WebShell）", Category: "WebShell",
			Severity: model.SevCritical, Phase: model.PhasePersistence, Kinds: []model.Kind{model.KindProcess},
			Mitre: []string{"T1505.003"},
			Selections: []Selection{
				{Name: "sel", Preds: []FieldPred{
					{Field: "proc.parent", Op: "contains", Values: []string{"nginx", "apache", "httpd", "php-fpm", "tomcat", "w3wp", "openresty", "caddy", "lighttpd"}},
					{Field: "proc.image", Op: "endswith", Values: []string{"/sh", "/bash", "/dash", "/zsh", "cmd.exe", "powershell.exe"}},
				}},
				{Name: "filter_health", Negate: true, Preds: []FieldPred{
					{Field: "proc.cmdline", Op: "contains", Values: []string{"healthcheck", "logrotate"}},
				}},
			},
		},
		{
			ID: "sigma-win-lsass-dump", Name: "疑似转储 LSASS 进程凭据（Sigma）", Category: "凭证窃取",
			Severity: model.SevCritical, Phase: model.PhaseCredential, Kinds: []model.Kind{model.KindProcess},
			Mitre: []string{"T1003.001"},
			Selections: []Selection{
				{Name: "sel", Preds: []FieldPred{
					{Field: "proc.cmdline", Op: "contains", Values: []string{"lsass", "comsvcs.dll", "minidump", "sekurlsa"}},
					{Field: "proc.cmdline", Op: "contains", Values: []string{"procdump", "rundll32", "mimikatz", "nanodump", "dump"}},
				}},
			},
		},
		{
			ID: "sigma-k8s-priv-pod", Name: "Kubernetes 创建特权容器或宿主机挂载（Sigma）", Category: "容器逃逸",
			Severity: model.SevCritical, Phase: model.PhasePersistence, Kinds: []model.Kind{model.KindProcess},
			Mitre: []string{"T1611"},
			Selections: []Selection{
				{Name: "sel", Preds: []FieldPred{
					{Field: "raw", Op: "contains", Values: []string{"\"privileged\":true", "\"hostpid\":true", "\"hostnetwork\":true"}},
					{Field: "raw", Op: "contains", Values: []string{"pods", "daemonsets", "deployments"}},
				}},
			},
		},
	}
	out := make([]MultiRule, 0, len(raw))
	for i := range raw {
		if err := raw[i].Compile(); err == nil {
			out = append(out, raw[i])
		}
	}
	return out
}
