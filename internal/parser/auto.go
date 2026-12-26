package parser

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netsa/internal/model"
)

// WebParsers 返回内置的 Web 访问日志解析器（顺序即识别优先级）。
func WebParsers() []Parser {
	return []Parser{Nginx{}, NginxJSON{}, APISIX{}, NginxProxyManager{}, HAProxy{}, Envoy{}, NginxError{}, DefaultW3C()}
}

// FirewallParsers 返回内置的防火墙/安全设备日志解析器，顺序即识别优先级。
func FirewallParsers() []Parser {
	return []Parser{CEF{}, LEEF{}, Netfilter{}, PFSense{}, WindowsFirewall{}, CiscoASA{}, PaloAlto{}, SnortFast{}, CloudDDoS{}, OpenCanary{}, JSONFirewall{}, AttackDefense{}, KVFirewall{}}
}

// AllParsers 返回全部内置解析器。
func AllParsers() []Parser {
	// Zeek 与 AIAudit 在 Web 之前：Zeek 要求 id.orig_h，AIAudit 要求明确的模型/Token 审计字段，
	// 避免被通用的 NginxJSON 解析器截走而丢失 Token 消耗与推理会话上下文。
	all := append(ZeekParsers(), AIAudit{})
	all = append(all, WebParsers()...)
	all = append(all, HostParsers()...)
	all = append(all, ProcessParsers()...)
	return append(all, FirewallParsers()...)
}

// Skippable 判断是否为空行或注释行（例如 W3C / Windows 防火墙日志头）。
func Skippable(line string) bool {
	t := strings.TrimSpace(strings.TrimPrefix(line, "\uFEFF"))
	return t == "" || t[0] == '#'
}

type parserBox struct{ p Parser }

// Auto 是带格式自动识别的解析器：先在全部候选解析器中试探，某一格式连续命中后锁定，
// 锁定的格式持续失败时再重新识别。锁定后的热路径无锁，可被多个 goroutine 并发调用。
type Auto struct {
	locked   atomic.Pointer[parserBox]
	mu       sync.Mutex
	cands    []Parser
	hits     map[string]int
	miss     int
	wrap     atomic.Int32 // 识别出的包装格式（Docker / 采集器 / CRI），wrapNone 表示未包装
	zeekPath string       // Zeek 表头中最近的 #path（mu 保护）
}

// NewAuto 根据数据源类型构造解析器。typ 取值 auto / nginx / web / firewall / dns / auth 或具体解析器名；
// logFormat 非空时优先使用自定义 nginx log_format。
func NewAuto(typ, logFormat string) (*Auto, error) {
	var cands []Parser
	if logFormat != "" {
		lf, err := CompileLogFormat(logFormat)
		if err != nil {
			return nil, err
		}
		cands = append(cands, lf)
	}
	switch strings.ToLower(typ) {
	case "", "auto":
		cands = append(cands, AllParsers()...)
	case "nginx", "web", "apache", "iis", "proxy", "waf":
		cands = append(cands, WebParsers()...)
		if strings.ToLower(typ) == "waf" {
			cands = append(cands, CEF{}, LEEF{}, JSONFirewall{})
		}
	case "firewall", "fw", "ids", "ips":
		cands = append(cands, FirewallParsers()...)
	case "dns":
		cands = append(cands, BindDNS{}, Dnsmasq{}, CoreDNS{}, WindowsDNS{}, ZeekDNS{}, JSONDNS{})
	case "auth", "host", "secure", "vpn", "db", "database", "mail":
		cands = append(cands, LinuxAuth{}, WindowsSecurity{}, VPNAuth{}, AppLogin{})
	case "edr", "hids", "process", "sysmon", "k8s", "kubernetes", "container", "cloud", "bastion", "server":
		cands = append(cands, ProcessParsers()...)
	case "ai", "llm", "aiaudit", "ai_audit":
		cands = append(cands, AIAudit{}, NginxJSON{}, Nginx{})
	case "zeek", "bro":
		cands = append(append(cands, ZeekParsers()...), ZeekDNS{})
	default:
		found := false
		for _, p := range AllParsers() {
			if p.Name() == typ {
				cands = append(cands, p)
				found = true
			}
		}
		if !found && logFormat == "" {
			return nil, fmt.Errorf("未知的日志类型 %q", typ)
		}
	}
	return &Auto{cands: cands, hits: map[string]int{}}, nil
}

// Detected 返回当前识别出的格式名，日志被包装时注明包装格式。
func (a *Auto) Detected() string {
	name := a.detected()
	if w := a.wrap.Load(); w != wrapNone && name != "" {
		name += "（" + wrapLabel[w] + "）"
	}
	return name
}

func (a *Auto) detected() string {
	if b := a.locked.Load(); b != nil {
		return b.p.Name()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	best, n := "", 0
	for k, v := range a.hits {
		if v > n {
			best, n = k, v
		}
	}
	return best
}

// Directive 处理日志中的指令行。目前支持 W3C 扩展日志（IIS）的 "#Fields:"：
// 按声明的字段顺序重建 IIS 解析器，兼容管理员自定义的记录字段。
func (a *Auto) Directive(line string) {
	if strings.HasPrefix(line, "#path") || strings.HasPrefix(line, "#fields") {
		a.zeekDirective(line)
		return
	}
	w, ok := NewW3C(line)
	if !ok {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, p := range a.cands {
		if _, isW3C := p.(*W3C); isW3C {
			a.cands[i] = w
		}
	}
	if b := a.locked.Load(); b != nil {
		if _, isW3C := b.p.(*W3C); isW3C {
			a.locked.Store(&parserBox{w})
		}
	}
}

// zeekDirective 处理 Zeek 的表头：#path 声明日志类型，#fields 声明字段顺序。按表头重建同类型的解析器并优先使用。
func (a *Auto) zeekDirective(line string) {
	line = strings.TrimRight(line, "\r\n")
	a.mu.Lock()
	defer a.mu.Unlock()
	if rest, ok := strings.CutPrefix(line, "#path"); ok {
		a.zeekPath = strings.TrimSpace(rest)
		return
	}
	z := NewZeekHeader(a.zeekPath, line)
	if z == nil {
		return
	}
	out := []Parser{z}
	for _, p := range a.cands {
		if old, ok := p.(*ZeekTSV); ok && (old.kind == z.kind || old.header) {
			continue // 同类型的默认解析器与之前文件的表头解析器被替换
		}
		out = append(out, p)
	}
	a.cands = out
	if b := a.locked.Load(); b != nil {
		if _, ok := b.p.(*ZeekTSV); ok {
			a.locked.Store(&parserBox{z})
		}
	}
}

// Parse 解析一行日志。日志被容器运行时或采集器包装（Docker json-file、Filebeat 的 message 字段、CRI 前缀）时，
// 取出原始日志再识别；识别出包装格式后先拆包装再解析，未包装的行照常解析。
func (a *Auto) Parse(line string) (*model.Event, bool) {
	line = strings.TrimRight(strings.TrimPrefix(line, "\uFEFF"), "\r\n")
	if a.wrap.Load() != wrapNone || criPrefix(line) > 0 {
		if ev, ok := a.parseWrapped(line); ok {
			return ev, true
		}
		return a.parseLine(line)
	}
	if ev, ok := a.parseLine(line); ok {
		return ev, true
	}
	return a.parseWrapped(line)
}

// parseWrapped 拆开包装后解析（最多两层，例如 Fluent Bit / 阿里云 SLS 转发的 Docker 或服务器日志），
// 并把外层信封携带的宿主机名、IP 与时间戳回填到缺失对应字段的事件上。
func (a *Auto) parseWrapped(line string) (*model.Event, bool) {
	outer := wrapNone // 记录最外层的包装格式
	var meta wrapMeta
	for range 2 {
		inner, kind, m := unwrapLineMeta(line)
		if kind == wrapNone {
			return nil, false
		}
		if outer == wrapNone {
			outer = kind
		}
		if meta.Host == "" && m.Host != "" {
			meta.Host = m.Host
		}
		if meta.HostIP == "" && m.HostIP != "" {
			meta.HostIP = m.HostIP
		}
		if meta.Time == "" && m.Time != "" {
			meta.Time = m.Time
		}
		if ev, ok := a.parseLine(inner); ok {
			if a.wrap.Load() == wrapNone {
				a.wrap.Store(outer)
			}
			applyWrapMeta(ev, meta)
			return ev, true
		}
		line = inner
	}
	return nil, false
}

func applyWrapMeta(ev *model.Event, meta wrapMeta) {
	if ev == nil {
		return
	}
	if ev.Host == "" && meta.Host != "" {
		ev.Host = strings.ToLower(meta.Host)
	}
	if isIP(meta.HostIP) {
		if ip, ok := NormIP(meta.HostIP); ok {
			if ev.SubjectHost && (ev.SrcIP == "" || ev.SrcIP == "127.0.0.1") {
				ev.SrcIP = ip
			}
			if ev.DstIP == "" && (ev.Kind == model.KindAuth || ev.Kind == model.KindProcess || ev.Kind == model.KindWeb) {
				ev.DstIP = ip
			}
		}
	}
	if meta.Time != "" && (ev.Time.IsZero() || time.Since(ev.Time) < 2*time.Second && ev.Time.Nanosecond() != 0) {
		if t := ParseTime(meta.Time); !t.IsZero() {
			ev.Time = t
		}
	}
}

func (a *Auto) parseLine(line string) (*model.Event, bool) {
	msg, hdr, sys := StripSyslog(line)

	locked := a.locked.Load()
	if locked != nil {
		if ev, ok := parseWith(locked.p, line, msg, hdr, sys); ok {
			return ev, true
		}
	}
	a.mu.Lock()
	cands := a.cands
	a.mu.Unlock()
	for _, p := range cands {
		if locked != nil && p == locked.p {
			continue
		}
		ev, ok := parseWith(p, line, msg, hdr, sys)
		if !ok {
			continue
		}
		a.mu.Lock()
		a.hits[p.Name()]++
		if locked != nil {
			a.miss++
		}
		if locked == nil && a.hits[p.Name()] >= 3 || a.miss > 20 {
			a.locked.Store(&parserBox{p})
			a.miss = 0
		}
		a.mu.Unlock()
		return ev, true
	}
	return nil, false
}

// Skipper 由能识别“格式正确、但不产生事件”的日志行的解析器实现，如 nginx 错误日志中与安全无关的行。
type Skipper interface {
	Skip(line string) bool
}

// Known 判断一行解析失败的日志是否属于已识别的格式、只是不需要产生事件（如 nginx 错误日志中的“文件不存在”），
// 这类行计为跳过而不是解析失败，不会触发“日志格式可能已变更”的提醒。只在解析失败时调用。
func (a *Auto) Known(line string) bool {
	line = strings.TrimRight(line, "\r\n")
	a.mu.Lock()
	cands := a.cands
	a.mu.Unlock()
	var skippers []Skipper
	for _, p := range cands {
		if s, ok := p.(Skipper); ok {
			skippers = append(skippers, s)
		}
	}
	if len(skippers) == 0 {
		return false
	}
	lines := []string{line}
	if msg, _, sys := StripSyslog(line); sys {
		lines = append(lines, msg)
	}
	if inner, kind := unwrapLine(line); kind != wrapNone {
		lines = append(lines, inner)
		if msg, _, sys := StripSyslog(inner); sys {
			lines = append(lines, msg)
		}
	}
	for _, s := range skippers {
		for _, l := range lines {
			if s.Skip(l) {
				return true
			}
		}
	}
	return false
}

func parseWith(p Parser, line, msg string, hdr SyslogHeader, sys bool) (*model.Event, bool) {
	var ev *model.Event
	ok := false
	if sys {
		ev, ok = p.Parse(msg)
	}
	if !ok {
		if ev, ok = p.Parse(line); !ok {
			return nil, false
		}
	}
	if ev.SrcIP == "" && ev.SubjectHost {
		ev.SrcIP = "127.0.0.1" // 本机事件；经 syslog 接收时由采集层替换为发送端地址
	}
	// 统一规范化地址：IPv4 映射地址、方括号、区域标识，保证同一来源只对应一个画像。
	// 设备只记录了目的地址的多源洪泛日志（NoSource）没有来源，必须有合法的目的地址
	if ev.NoSource && ev.SrcIP == "" {
		if _, ok := NormIP(ev.DstIP); !ok {
			return nil, false
		}
	} else {
		src, valid := NormIP(ev.SrcIP)
		if !valid {
			return nil, false
		}
		ev.SrcIP = src
		ev.NoSource = false
	}
	if ev.DstIP != "" {
		ev.DstIP, _ = NormIP(ev.DstIP)
	}
	if ev.PeerIP != "" {
		ev.PeerIP, _ = NormIP(ev.PeerIP)
	}
	if ev.Time.IsZero() {
		ev.Time = hdr.Time
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	if ev.Host == "" && (ev.Kind == model.KindFirewall || ev.Kind == model.KindAuth) && hdr.Host != "" {
		ev.Host = hdr.Host
	}
	if ev.Kind == model.KindWeb {
		EnrichWebAI(ev)
	}
	ev.Raw = line
	return ev, true
}
