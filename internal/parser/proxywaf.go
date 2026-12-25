package parser

import (
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"netsa/internal/model"
)

// ---------------- HAProxy（HTTP 与 TCP 访问日志） ----------------

var (
	// HAProxy HTTP 日志：
	//   203.0.113.5:54321 [01/Dec/2026:10:00:00.123] fe_https be_web/srv1 0/0/1/12/13 200 1024 - - ---- 1/1/0/0/0 0/0 "GET /api/login HTTP/1.1"
	reHAProxyHTTP = regexp.MustCompile(`^(?:haproxy\[\d+\]:\s*)?([0-9a-fA-F.:]+):\d+\s+\[([^\]]+)\]\s+(\S+)\s+(\S+)\s+[\d-]+/[\d-]+/[\d-]+/[\d-]+/([\d-]+)\s+(\d{3})\s+(\d+|-)\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+(?:\s+\{([^}]*)\})?(?:\s+\{[^}]*\})?\s+"((?:[^"\\]|\\.)*)"`)
	// HAProxy TCP 日志：
	//   203.0.113.5:54321 [01/Dec/2026:10:00:00.123] fe_ssh be_ssh/srv1 1/0/250 1024 -- 1/1/0/0/0 0/0
	reHAProxyTCP = regexp.MustCompile(`^(?:haproxy\[\d+\]:\s*)?([0-9a-fA-F.:]+):\d+\s+\[([^\]]+)\]\s+(\S+)\s+(\S+)\s+[\d-]+/[\d-]+/([\d-]+)\s+(\d+)\s+([A-Za-z-]{2})\s+\d+/\d+/\d+/\d+/\d+\s+\d+/\d+\s*$`)
)

// HAProxy 解析 HAProxy 标准 HTTP 与 TCP 代理日志。
type HAProxy struct{}

func (HAProxy) Name() string { return "haproxy" }

func (HAProxy) Parse(line string) (*model.Event, bool) {
	if !strings.Contains(line, " [") || !strings.Contains(line, "/") {
		return nil, false
	}
	if m := reHAProxyHTTP.FindStringSubmatch(line); m != nil && isIP(m[1]) {
		ev := &model.Event{
			Time:   parseHAProxyTime(m[2]),
			Kind:   model.KindWeb,
			Format: "haproxy",
			SrcIP:  m[1],
		}
		ev.Status, _ = strconv.Atoi(m[6])
		ev.Bytes, _ = strconv.ParseInt(m[7], 10, 64)
		if ms, err := strconv.ParseFloat(m[5], 64); err == nil && ms >= 0 {
			ev.ReqTime = ms / 1000
		}
		setRequest(ev, unescapeNginx(m[9]))
		// 捕获的请求头常见格式：{example.com|Mozilla/5.0 ...} 或 {example.com}
		if capHdr := strings.TrimSpace(m[8]); capHdr != "" {
			parts := strings.Split(capHdr, "|")
			for _, p := range parts {
				p = strings.TrimSpace(p)
				if p == "" || p == "-" {
					continue
				}
				if ev.Host == "" && looksLikeHost(p) {
					ev.Host = hostOnly(p)
				} else if ev.UA == "" && (strings.Contains(p, "/") || strings.Contains(p, "Mozilla") || strings.Contains(p, "curl")) {
					ev.UA = p
				}
			}
		}
		return ev, true
	}
	if m := reHAProxyTCP.FindStringSubmatch(line); m != nil && isIP(m[1]) {
		act := model.ActionAllow
		if strings.HasPrefix(m[7], "P") || strings.HasPrefix(m[7], "R") { // PR / PT：ACL 拒绝或资源限制
			act = model.ActionDeny
		}
		ev := &model.Event{
			Time:      parseHAProxyTime(m[2]),
			Kind:      model.KindFirewall,
			Format:    "haproxy_tcp",
			SrcIP:     m[1],
			Proto:     "tcp",
			Action:    act,
			Policy:    m[3],
			Host:      m[4],
			SentBytes: atoi64(m[6]),
		}
		if ms, err := strconv.ParseFloat(m[5], 64); err == nil && ms > 0 {
			ev.Duration = ms / 1000
		}
		return ev, true
	}
	return nil, false
}

func parseHAProxyTime(s string) time.Time {
	loc := locOrLocal()
	for _, layout := range []string{"02/Jan/2006:15:04:05.000", "02/Jan/2006:15:04:05"} {
		if t, err := time.ParseInLocation(layout, s, loc); err == nil {
			return t
		}
	}
	return ParseTime(s)
}

// ---------------- Envoy / Istio 默认文本访问日志 ----------------

var reEnvoy = regexp.MustCompile(`^\[(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\]\s+"([^"]+)"\s+(\d{3})\s+(\S+)\s+(?:\S+\s+\S+\s+)?(\d+|-)\s+(\d+|-)\s+(\d+|-)\s+(\S+)\s+"([^"]*)"\s+"([^"]*)"\s+"([^"]*)"\s+"([^"]*)"\s+"([^"]*)"`)

// Envoy 解析 Envoy / Istio 默认文本访问日志（JSON 格式的 Envoy 日志由 NginxJSON 兼容解析）。
type Envoy struct{}

func (Envoy) Name() string { return "envoy" }

func (Envoy) Parse(line string) (*model.Event, bool) {
	if len(line) < 40 || line[0] != '[' || !strings.Contains(line, `] "`) {
		return nil, false
	}
	m := reEnvoy.FindStringSubmatch(line)
	if m == nil {
		return nil, false
	}
	// Envoy 默认日志将客户端 IP 放在 X-Forwarded-For（第 9 组）中；取最左端合法地址
	xff := dash(m[9])
	src := ""
	for _, part := range strings.Split(xff, ",") {
		p := strings.TrimSpace(part)
		if h, _, err := net.SplitHostPort(p); err == nil {
			p = h
		}
		if isIP(p) {
			src = p
			break
		}
	}
	if src == "" {
		return nil, false
	}
	ev := &model.Event{
		Time:   ParseTime(m[1]),
		Kind:   model.KindWeb,
		Format: "envoy",
		SrcIP:  src,
		XFF:    xff,
		UA:     dash(m[10]),
		Host:   hostOnly(dash(m[12])),
	}
	setRequest(ev, unescapeNginx(m[2]))
	ev.Status, _ = strconv.Atoi(m[3])
	ev.ReqLength, _ = strconv.ParseInt(m[5], 10, 64)
	ev.Bytes, _ = strconv.ParseInt(m[6], 10, 64)
	if ms, err := strconv.ParseFloat(m[7], 64); err == nil && ms >= 0 {
		ev.ReqTime = ms / 1000
	}
	if up := dash(m[13]); up != "" {
		if h, p, err := net.SplitHostPort(up); err == nil && isIP(h) {
			ev.DstIP = h
			ev.DstPort, _ = strconv.Atoi(p)
		}
	}
	return ev, true
}
