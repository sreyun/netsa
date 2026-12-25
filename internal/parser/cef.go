package parser

import (
	"strconv"
	"strings"

	"netsa/internal/model"
)

// ---------------- CEF（Common Event Format）与 LEEF（Log Event Extended Format） ----------------
// 商业 WAF、IPS、IDS、下一代防火墙、堡垒机与数据库审计（奇安信、绿盟、启明星辰、天融信、深信服、
// Imperva、F5 ASM、FortiWeb、ArcSight、Check Point、IBM QRadar 等）广泛支持通过 syslog 输出 CEF / LEEF。

// CEF 解析 ArcSight Common Event Format：
//
//	CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|Extension
type CEF struct{}

func (CEF) Name() string { return "cef" }

func (CEF) Parse(line string) (*model.Event, bool) {
	idx := strings.Index(line, "CEF:")
	if idx < 0 {
		return nil, false
	}
	body := line[idx+4:]
	fields := splitCEFFields(body, 8)
	if len(fields) < 7 {
		return nil, false
	}
	// 版本号通常为 0 或 1
	if fields[0] != "0" && fields[0] != "1" {
		return nil, false
	}
	product, sigID, name, sevRaw := strings.TrimSpace(fields[2]), strings.TrimSpace(fields[4]), strings.TrimSpace(fields[5]), strings.TrimSpace(fields[6])
	ext := ""
	if len(fields) == 8 {
		ext = fields[7]
	}
	kv := parseCEFExtension(ext)
	src := pick(kv, "src", "sourceaddress", "srcip", "c6a2", "shost")
	if !isIP(src) {
		// 仅含攻击者/客户端地址写在其他字段时尝试提取
		if ip := pick(kv, "clientip", "attacker", "dvchost"); isIP(ip) && src == "" {
			src = ip
		}
	}
	if !isIP(src) {
		return nil, false
	}
	dst := pick(kv, "dst", "destinationaddress", "dstip", "c6a3")
	if !isIP(dst) {
		dst = ""
	}
	reqURL := pick(kv, "request", "requesturl", "uri")
	reqMethod := pick(kv, "requestmethod", "method")
	act := pick(kv, "act", "action", "outcome", "deviceaction")

	ev := &model.Event{
		Format:         "cef",
		SrcIP:          src,
		DstIP:          dst,
		Proto:          normProto(pick(kv, "proto", "app", "protocol")),
		Action:         normAction(act),
		Threat:         name,
		ThreatSeverity: cefSeverity(sevRaw),
		User:           pick(kv, "suser", "duser", "suid"),
		Time:           ParseTime(pick(kv, "rt", "end", "start", "devicecustomdate1")),
	}
	ev.SrcPort, _ = strconv.Atoi(pick(kv, "spt", "sourceport"))
	ev.DstPort, _ = strconv.Atoi(pick(kv, "dpt", "destinationport"))
	ev.SentBytes = atoi64(pick(kv, "out", "bytesout", "sent"))
	ev.RecvBytes = atoi64(pick(kv, "in", "bytesin", "rcvd"))
	ev.Policy = pick(kv, "cs1", "rulename", "policy")
	if cat := pick(kv, "cat", "deviceeventcategory"); cat != "" {
		ev.ThreatCategory = cat
	} else if product != "" {
		ev.ThreatCategory = product
	}
	if sigID != "" && ev.Threat == "" {
		ev.Threat = product + " " + sigID
	}

	if reqURL != "" || reqMethod != "" {
		ev.Kind = model.KindWeb
		ev.Method = strings.ToUpper(reqMethod)
		if ev.Method == "" {
			ev.Method = "GET"
		}
		ev.URI = reqURL
		ev.Host = hostOnly(pick(kv, "dhost", "dsthost", "host", "cs2"))
		ev.UA = pick(kv, "requestclientapplication", "ua")
		ev.Status, _ = strconv.Atoi(pick(kv, "status", "httpstatus", "cn1"))
		if ev.Action == model.ActionDeny && ev.Status == 0 {
			ev.Status = 403
		}
	} else {
		ev.Kind = model.KindFirewall
		ev.Host = pick(kv, "dhost", "dvchost")
	}
	return ev, true
}

// splitCEFFields 按未转义的 | 最多切分出 limit 段（最后一段包含全部扩展字段，不再按 | 切分）。
func splitCEFFields(s string, limit int) []string {
	out := make([]string, 0, limit)
	var cur strings.Builder
	for i := 0; i < len(s); i++ {
		if len(out) == limit-1 {
			out = append(out, s[i:])
			return out
		}
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '|' || s[i+1] == '\\') {
			cur.WriteByte(s[i+1])
			i++
			continue
		}
		if s[i] == '|' {
			out = append(out, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(s[i])
	}
	out = append(out, cur.String())
	return out
}

// parseCEFExtension 解析 CEF 扩展区 key=value（值中可包含空格，下一个 key= 边界结束当前值）。
func parseCEFExtension(ext string) map[string]string {
	kv := map[string]string{}
	ext = strings.TrimSpace(ext)
	if ext == "" {
		return kv
	}
	// 找到所有合法的未转义 key= 位置
	type tok struct {
		keyStart, valStart int
		key                string
	}
	var toks []tok
	for i := 0; i < len(ext); i++ {
		if ext[i] != '=' {
			continue
		}
		if i > 0 && ext[i-1] == '\\' {
			continue
		}
		// 向前找到 key 起始位置（到空白或字符串开头）
		j := i - 1
		for j >= 0 && isCEFKeyChar(ext[j]) {
			j--
		}
		ks := j + 1
		if ks == i || (ks > 0 && ext[ks-1] != ' ' && ext[ks-1] != '\t') {
			continue
		}
		toks = append(toks, tok{keyStart: ks, valStart: i + 1, key: strings.ToLower(ext[ks:i])})
	}
	for i, t := range toks {
		end := len(ext)
		if i+1 < len(toks) {
			end = toks[i+1].keyStart
		}
		val := strings.TrimSpace(ext[t.valStart:end])
		val = strings.NewReplacer(`\=`, `=`, `\\`, `\`, `\n`, ` `, `\r`, ` `).Replace(val)
		if _, exists := kv[t.key]; !exists {
			kv[t.key] = val
		}
	}
	return kv
}

func isCEFKeyChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.'
}

// cefSeverity 将 CEF 的 0~10 数值等级或英文词归一化为标准等级文本。
func cefSeverity(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if n, err := strconv.Atoi(s); err == nil {
		switch {
		case n >= 9:
			return "critical"
		case n >= 7:
			return "high"
		case n >= 4:
			return "medium"
		case n >= 1:
			return "low"
		default:
			return "info"
		}
	}
	switch {
	case strings.Contains(s, "very-high"), strings.Contains(s, "crit"):
		return "critical"
	case strings.Contains(s, "high"):
		return "high"
	case strings.Contains(s, "med"):
		return "medium"
	case strings.Contains(s, "low"):
		return "low"
	}
	return "medium"
}

// LEEF 解析 IBM QRadar Log Event Extended Format（1.0 与 2.0）：
//
//	LEEF:1.0|Vendor|Product|Version|EventID|src=1.2.3.4\tdst=10.0.0.1\tdstPort=443\t...
type LEEF struct{}

func (LEEF) Name() string { return "leef" }

func (LEEF) Parse(line string) (*model.Event, bool) {
	idx := strings.Index(line, "LEEF:")
	if idx < 0 {
		return nil, false
	}
	body := line[idx+5:]
	// LEEF 1.0 有 5 个头字段 + 扩展区（共 6 段，默认 Tab 分隔）；LEEF 2.0 第 6 段是自定义分隔符，第 7 段是扩展区
	parts := strings.SplitN(body, "|", 7)
	if len(parts) < 6 {
		return nil, false
	}
	ver := strings.TrimSpace(parts[0])
	delim := "\t"
	ext := ""
	switch {
	case strings.HasPrefix(ver, "2") && len(parts) == 7:
		if d := parts[5]; d != "" {
			if strings.HasPrefix(d, "0x") || strings.HasPrefix(d, "x") {
				if v, err := strconv.ParseInt(strings.TrimPrefix(strings.TrimPrefix(d, "0x"), "x"), 16, 8); err == nil && v > 0 {
					delim = string(byte(v))
				}
			} else {
				delim = d
			}
		}
		ext = parts[6]
	case strings.HasPrefix(ver, "1"):
		ext = parts[5]
		if len(parts) == 7 {
			ext += "|" + parts[6]
		}
	default:
		return nil, false
	}
	kv := map[string]string{}
	for _, seg := range strings.Split(ext, delim) {
		k, v, ok := strings.Cut(strings.TrimSpace(seg), "=")
		if !ok {
			continue
		}
		k = strings.ToLower(kvKey.Replace(strings.TrimSpace(k)))
		if _, exists := kv[k]; !exists {
			kv[k] = strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	src := pick(kv, "src", "srcip", "sourceip", "clientip")
	if !isIP(src) {
		return nil, false
	}
	dst := pick(kv, "dst", "dstip", "destinationip")
	if !isIP(dst) {
		dst = ""
	}
	product, eventID := strings.TrimSpace(parts[2]), strings.TrimSpace(parts[4])
	ev := &model.Event{
		Kind:           model.KindFirewall,
		Format:         "leef",
		SrcIP:          src,
		DstIP:          dst,
		Proto:          normProto(pick(kv, "proto", "protocol")),
		Action:         normAction(pick(kv, "action", "act", "disposition")),
		Threat:         pick(kv, "name", "threat", "attack", "msg"),
		ThreatCategory: pick(kv, "cat", "category"),
		ThreatSeverity: cefSeverity(pick(kv, "sev", "severity")),
		User:           pick(kv, "usrname", "username", "user"),
		Time:           ParseTime(pick(kv, "devtime", "timestamp", "time")),
	}
	ev.SrcPort, _ = strconv.Atoi(pick(kv, "srcport", "spt"))
	ev.DstPort, _ = strconv.Atoi(pick(kv, "dstport", "dpt"))
	if ev.Threat == "" && eventID != "" {
		ev.Threat = eventID
	}
	if ev.ThreatCategory == "" {
		ev.ThreatCategory = product
	}
	if u := pick(kv, "url", "uri", "request"); u != "" {
		ev.Kind = model.KindWeb
		ev.URI = u
		ev.Method = strings.ToUpper(pick(kv, "method", "httpmethod"))
		if ev.Method == "" {
			ev.Method = "GET"
		}
		ev.Host = hostOnly(pick(kv, "host", "dhost"))
		ev.Status, _ = strconv.Atoi(pick(kv, "status", "httpstatus"))
		if ev.Action == model.ActionDeny && ev.Status == 0 {
			ev.Status = 403
		}
	}
	return ev, true
}
