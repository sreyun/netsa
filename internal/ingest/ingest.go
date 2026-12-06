// Package ingest 负责采集日志：实时跟踪文件（支持通配符、轮转、截断）、批量读取（支持 .gz）与 syslog 接收。
// 解析后的事件按批投递（每批最多 BatchSize 条），降低高吞吐下的通道与调度开销。
package ingest

import (
	"compress/gzip"
	"context"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"netsa/internal/config"
	"netsa/internal/model"
	"netsa/internal/parser"
	"netsa/internal/safe"
)

// BatchSize 是单批投递的最大事件数。
const BatchSize = 256

// Stat 是数据源运行状态。
type Stat struct {
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	Type      string    `json:"type"`
	Detected  string    `json:"detected"`
	Status    string    `json:"status"`
	Lines     int64     `json:"lines"`
	Parsed    int64     `json:"parsed"`
	Failed    int64     `json:"failed"`
	Skipped   int64     `json:"skipped"`
	LastEvent time.Time `json:"last_event"`
	LastError string    `json:"last_error,omitempty"`
	Sample    string    `json:"sample_failed,omitempty"` // 最近一条无法解析的日志，便于排查格式
	// TimeOffset 为自动校正的时区偏差（如 "+8 小时"），syslog 按发送端列出
	TimeOffset string `json:"time_offset,omitempty"`
	// 断流检测：Silence 为生效的阈值（off 为关闭），Silent 表示已超过阈值没有新日志，LastActive 为最近一次读到新日志的时间（分钟精度）
	Silence    string    `json:"silence,omitempty"`
	Silent     bool      `json:"silent,omitempty"`
	LastActive time.Time `json:"last_active,omitempty"`
	// Group 为断流检测的分组：配置的数据源名称（通配符匹配到的多个文件同属一组）或 syslog；离线分析为空
	Group string `json:"group,omitempty"`
	// Web 为解析出的 Web 访问事件数，Fields 为其中记录了各字段的事件数（数据质量：缺少哪些字段、补上后能多发现什么）
	Web    int64            `json:"web,omitempty"`
	Fields map[string]int64 `json:"fields,omitempty"`
}

// WebFields 是数据质量统计的 Web 日志字段，顺序即页面展示顺序。
var WebFields = []string{"host", "ua", "client_ip", "request_time", "upstream", "request_length", "body", "tls"}

// webCov 统计 Web 事件中各字段的记录情况（原子计数，热路径无锁）。
type webCov struct {
	n                                                          atomic.Int64
	host, ua, clientIP, reqTime, upstream, reqLen, body, tlsFp atomic.Int64
}

func (c *webCov) add(ev *model.Event) {
	c.n.Add(1)
	if ev.Host != "" {
		c.host.Add(1)
	}
	if ev.UA != "" && ev.UA != "-" {
		c.ua.Add(1)
	}
	if ev.XFF != "" || ev.XRealIP != "" || len(ev.ClientHeaders) > 0 || ev.PeerIP != "" {
		c.clientIP.Add(1)
	}
	if ev.ReqTime > 0 {
		c.reqTime.Add(1)
	}
	if ev.Upstream != 0 {
		c.upstream.Add(1)
	}
	if ev.ReqLength > 0 {
		c.reqLen.Add(1)
	}
	if ev.Body != "" {
		c.body.Add(1)
	}
	if ev.TLSProto != "" || ev.TLSFinger != "" {
		c.tlsFp.Add(1)
	}
}

func (c *webCov) fill(st *Stat) {
	if st.Web = c.n.Load(); st.Web == 0 {
		return
	}
	st.Fields = map[string]int64{"host": c.host.Load(), "ua": c.ua.Load(), "client_ip": c.clientIP.Load(), "request_time": c.reqTime.Load(),
		"upstream": c.upstream.Load(), "request_length": c.reqLen.Load(), "body": c.body.Load(), "tls": c.tlsFp.Load()}
}

type source struct {
	name, path, typ, host string
	group                 string        // 断流检测的分组：配置的数据源名称（通配符匹配的多个文件合并判断）/ syslog 监听；离线分析为空
	silence               time.Duration // 断流阈值；-1 使用默认值，0 关闭
	parser                *parser.Auto

	lines, parsed, failed, skipped atomic.Int64
	lastEvent                      atomic.Int64 // UnixNano
	cov                            webCov

	mu        sync.Mutex // 保护以下低频字段
	status    string
	lastError string
	sample    string

	batch []*model.Event // 仅由该数据源的读取协程（或 syslog 汇聚协程）访问
	// 文件数据源的读取断点（tracker.go）：track 记录每批送出后的读取位置，pos 返回当前位置（只在读取协程中调用）
	track    *offsetTracker
	pos      func() (checkpoint, bool)
	live     atomic.Bool   // 已追上文件末尾，之后读到的都是实时写入的日志
	auto     bool          // 自动发现（discover）的文件
	tf       timeFix       // 时区偏差自动校正
	offsetFn func() string // 非空时用于展示时区校正情况（syslog 汇总多个发送端）
	detectFn func() string // 非空时用于展示识别出的格式（syslog 汇总多个发送端）
}

func (s *source) setStatus(status, errMsg string) {
	s.mu.Lock()
	s.status, s.lastError = status, errMsg
	s.mu.Unlock()
}

func (s *source) stat() Stat {
	s.mu.Lock()
	st := Stat{Name: s.name, Path: s.path, Type: s.typ, Status: s.status, LastError: s.lastError, Sample: s.sample}
	s.mu.Unlock()
	st.Lines, st.Parsed, st.Failed, st.Skipped = s.lines.Load(), s.parsed.Load(), s.failed.Load(), s.skipped.Load()
	s.cov.fill(&st)
	if ns := s.lastEvent.Load(); ns != 0 {
		st.LastEvent = time.Unix(0, ns)
	}
	if s.detectFn != nil {
		st.Detected = s.detectFn()
	} else {
		st.Detected = s.parser.Detected()
	}
	if s.offsetFn != nil {
		st.TimeOffset = s.offsetFn()
	} else {
		st.TimeOffset = describeOffset(s.tf.current())
	}
	return st
}

// Manager 管理所有数据源，并把解析后的事件批量写入 Out。
type Manager struct {
	Out chan []*model.Event
	// AutoTime 开启实时日志的时区偏差自动校正（配置项 time_correction）
	AutoTime bool
	// Senders 管理 syslog 发送端（登记、白名单、限速与画像）；为空时 StartSyslog 创建一个不限制的默认实例
	Senders *Senders
	// DefaultSilence 为数据源断流告警的默认阈值（alert.source_silence），0 表示关闭
	DefaultSilence time.Duration
	// Checkpoints 保存文件数据源的读取断点（checkpoint.go）：重启后从上次读到的位置继续，为空时按原来的规则从末尾开始
	Checkpoints *Checkpoints
	// batches 是文件数据源送入处理队列、还没处理完的批次（以第一条事件标识，tracker.go）：读取断点只越过处理完的日志
	tmu     sync.Mutex
	batches map[*model.Event]batchRef
	mu      sync.Mutex
	sources []*source
	// retired 是各断流分组中已移除的数据源（通配符匹配的文件已删除）读过的行数，由 mu 保护：
	// 分组的累计行数因此不会因移除文件而减少，否则移除的那一分钟里其他文件的新日志会被抵消，误判为没有新日志
	retired map[string]lineCount
	smu     sync.Mutex
	silence map[string]*silenceState
	wg      sync.WaitGroup
	// 测试中缩短文件被删除后的处理时限与重新匹配通配符的间隔（零值使用 rotateGrace / fileGoneAfter / rescanEvery）
	goneGrace, goneAfter, rescan time.Duration
}

// lineCount 是读取的行数与其中无法解析的行数。
type lineCount struct{ lines, failed int64 }

// NewManager 创建管理器，buffer 为输出通道可缓存的批数。
func NewManager(buffer int) *Manager {
	return &Manager{Out: make(chan []*model.Event, buffer)}
}

func (m *Manager) add(name, path, typ, logFormat, host string) (*source, error) {
	p, err := parser.NewAuto(typ, logFormat)
	if err != nil {
		return nil, err
	}
	s := &source{name: name, path: path, typ: typ, host: host, parser: p, status: "starting"}
	s.tf.name = name
	m.mu.Lock()
	m.sources = append(m.sources, s)
	m.mu.Unlock()
	return s, nil
}

// remove 移除不再跟踪的数据源（通配符匹配到的文件已被删除）。
func (m *Manager) remove(s *source) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, x := range m.sources {
		if x == s {
			m.sources = append(m.sources[:i:i], m.sources[i+1:]...)
			if s.group != "" {
				if m.retired == nil {
					m.retired = map[string]lineCount{}
				}
				r := m.retired[s.group]
				r.lines += s.lines.Load()
				r.failed += s.failed.Load()
				m.retired[s.group] = r
			}
			return
		}
	}
}

// RemoveGroup 移除一个数据源（配置的名称）下的全部文件条目：页面删除数据源、停止跟踪后调用。
func (m *Manager) RemoveGroup(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := m.sources[:0:0]
	for _, s := range m.sources {
		if s.group != name {
			kept = append(kept, s)
		}
	}
	m.sources = kept
	delete(m.retired, name)
}

// ReadBy 返回已在读取文件 path 的数据源名称（配置的名称，按文件身份判断，含自动发现的文件）；没有时返回空。
func (m *Manager) ReadBy(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		return ""
	}
	m.mu.Lock()
	srcs := append([]*source(nil), m.sources...)
	m.mu.Unlock()
	for _, s := range srcs {
		if s.group == "" {
			continue
		}
		if si, err := os.Stat(s.path); err == nil && os.SameFile(fi, si) {
			return s.group
		}
	}
	return ""
}

// readBy 返回已在读取文件 path 的、明确配置的数据源名称（同一个文件，按文件身份判断）；没有时返回空。
func (m *Manager) readBy(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		return ""
	}
	m.mu.Lock()
	srcs := append([]*source(nil), m.sources...)
	m.mu.Unlock()
	for _, s := range srcs {
		if s.auto || s.group == "" {
			continue
		}
		if si, err := os.Stat(s.path); err == nil && os.SameFile(fi, si) {
			return s.name
		}
	}
	return ""
}

// QueueLen / QueueCap 返回事件投递通道的当前批次数与容量：长度持续接近容量说明下游处理不过来。
func (m *Manager) QueueLen() int { return len(m.Out) }

// QueueCap 返回事件投递通道容量。
func (m *Manager) QueueCap() int { return cap(m.Out) }

// Stats 返回所有数据源状态。
func (m *Manager) Stats() []Stat {
	m.mu.Lock()
	srcs := append([]*source(nil), m.sources...)
	m.mu.Unlock()
	out := make([]Stat, 0, len(srcs))
	for _, s := range srcs {
		st := s.stat()
		if s.group != "" {
			st.Group = s.group
			st.Silence, st.Silent, st.LastActive = m.silenceView(s.group, s.silence)
		}
		out = append(out, st)
	}
	return out
}

// Wait 等待所有批量读取任务结束。
func (m *Manager) Wait() { m.wg.Wait() }

// Close 在全部批量读取结束后关闭输出通道，通知下游处理完毕（仅用于离线分析）。
func (m *Manager) Close() { close(m.Out) }

// parseLine 解析一行，成功时返回事件（不投递）。
func (s *source) parseLine(line string) *model.Event { return s.parseLineWith(s.parser, line) }

// 单行解析结果。
const (
	lineParsed = iota
	lineSkipped
	lineFailed
)

// parseLineWith 使用指定解析器解析（syslog 按发送端分别识别格式）。
func (s *source) parseLineWith(p *parser.Auto, line string) *model.Event {
	ev, _ := s.parseLineStatus(p, line)
	return ev
}

func truncateLine(line string) string {
	if len(line) > 300 {
		n := 300
		for n > 0 && !utf8.RuneStart(line[n]) { // 不截断多字节字符
			n--
		}
		line = line[:n]
	}
	return line
}

// parseLineStatus 解析一行并返回结果类别（解析成功 / 跳过 / 失败）。
func (s *source) parseLineStatus(p *parser.Auto, line string) (ev *model.Event, status int) {
	// 畸形日志触发解析异常时按解析失败处理，不影响后续日志
	defer func() {
		if r := recover(); r != nil {
			safe.Report("解析 "+s.name, r)
			s.failed.Add(1)
			ev = nil
			status = lineFailed
		}
	}()
	s.lines.Add(1)
	if strings.HasPrefix(line, "#Fields:") || strings.HasPrefix(line, "#fields") || strings.HasPrefix(line, "#path") {
		p.Directive(line) // W3C（IIS）、Zeek 的字段声明
	}
	if parser.Skippable(line) {
		s.skipped.Add(1)
		return nil, lineSkipped
	}
	ev, ok := p.Parse(line)
	if !ok && p.Known(line) { // 已识别格式中不产生事件的行（如 nginx 错误日志里的普通错误）
		s.skipped.Add(1)
		return nil, lineSkipped
	}
	if !ok {
		s.failed.Add(1)
		line = truncateLine(line)
		s.mu.Lock()
		s.sample = model.Printable(line, 0) // 页面显示：控制字符转义
		s.mu.Unlock()
		return nil, lineFailed
	}
	s.parsed.Add(1)
	ev.Source = s.name
	if ev.Kind == model.KindWeb {
		if ev.Host == "" && s.host != "" {
			ev.Host = s.host
		}
		s.cov.add(ev)
	}
	return ev, lineParsed
}

// touch 记录最近事件时间（在时区校正之后调用，状态页展示的是校正后的时间）。
func (s *source) touch(ev *model.Event) {
	if ns := ev.Time.UnixNano(); ns > s.lastEvent.Load() {
		s.lastEvent.Store(ns)
	}
}

// handle 解析一行并放入当前批次，批次满时投递。
func (m *Manager) handle(ctx context.Context, s *source, line string) {
	if ev := s.parseLine(line); ev != nil {
		if m.AutoTime && s.live.Load() {
			s.tf.apply(ev, time.Now())
		}
		s.touch(ev)
		s.batch = append(s.batch, ev)
		if len(s.batch) >= BatchSize {
			m.flush(ctx, s)
		}
	}
}

// flush 投递当前批次。
func (m *Manager) flush(ctx context.Context, s *source) {
	if len(s.batch) == 0 {
		return
	}
	first := s.batch[0]
	m.trackBatch(s, first)
	select {
	case m.Out <- s.batch:
	case <-ctx.Done():
		m.untrackBatch(first) // 没有送出：不算处理完，断点停在它之前
	}
	s.batch = make([]*model.Event, 0, BatchSize)
}

// ReadFile 一次性读取整个文件（支持 .gz），用于离线分析。
func (m *Manager) ReadFile(ctx context.Context, path, typ, logFormat, host string) error {
	s, err := m.add(filepath.Base(path), path, typ, logFormat, host)
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		s.setStatus("error", err.Error())
		return err
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		defer f.Close()
		s.setStatus("reading", "")
		var r io.Reader = f
		if strings.HasSuffix(path, ".gz") {
			gz, err := gzip.NewReader(f)
			if err != nil {
				s.setStatus("error", err.Error())
				return
			}
			defer gz.Close()
			r = gz
		}
		lr := newLineReader(r)
		status, msg := "done", ""
		for ctx.Err() == nil {
			line, _, ok, err := lr.next()
			if ok {
				m.handle(ctx, s, line)
				continue
			}
			if last, has := lr.flush(); has {
				m.handle(ctx, s, last)
			}
			if err != nil && !errors.Is(err, io.EOF) {
				status, msg = "error", err.Error()
			}
			break
		}
		m.flush(ctx, s)
		s.setStatus(status, msg)
	}()
	return nil
}

// StartSource 启动一个配置的文件数据源：展开通配符并持续跟踪，周期性发现新文件。
func (m *Manager) StartSource(ctx context.Context, sc config.SourceConfig) error {
	// 预先校验 log_format / 类型是否合法
	if _, err := parser.NewAuto(sc.Type, sc.LogFormat); err != nil {
		return err
	}
	silence := time.Duration(-1)
	if strings.TrimSpace(sc.Silence) != "" {
		silence, _ = config.ParseSilence(sc.Silence, 0)
	}
	pats := make([]pathPattern, len(sc.Paths))
	kinds, _ := config.DiscoverKinds(sc.Discover)
	// 含 {host} 或自动发现的数据源：其他路径匹配到的文件也按 名称:文件名 命名，便于与各站点区分
	hostPaths := len(kinds) > 0
	for i, p := range sc.Paths {
		pats[i] = newPathPattern(p)
		hostPaths = hostPaths || pats[i].host
	}
	var auto []pathPattern // 自动发现的日志（discover），每 discoverEvery 次扫描重新查找一次
	lastFound := ""
	rediscover := func() {
		res := Discover(kinds, sc.DiscoverRoot)
		auto = make([]pathPattern, 0, len(res.Logs))
		for i := range res.Logs {
			auto = append(auto, res.Logs[i].pattern())
		}
		if sum := summarizeDiscovery(res); sum != lastFound { // 结果有变化时才记录日志
			lastFound = sum
			for _, line := range strings.Split(sum, "\n") {
				log.Printf("[ingest] 数据源 %s %s", sc.Name, line)
			}
		}
	}
	var smu sync.Mutex // 保护 started：跟踪协程在通配符文件消失后会移除记录
	started := map[string]bool{}
	seen := &fileSet{}
	scans := 0
	scan := func(first bool) {
		if ctx.Err() != nil { // 数据源已停止（页面删除）：不再登记新文件，否则会在状态页留下不再读取的条目
			return
		}
		if len(kinds) > 0 && scans%discoverEvery == 0 {
			rediscover()
		}
		scans++
		all := pats
		if len(auto) > 0 {
			all = append(append(make([]pathPattern, 0, len(pats)+len(auto)), pats...), auto...)
		}
		// 先汇总各条路径的匹配结果：同一个文件被多条路径匹配时，默认归第一条；涉及 {host} 时归更具体（固定字符更多）的一条，
		// 例如宝塔的 {host}.error.log 与 {host}.log 都能匹配 a.com.error.log，站点名应取 a.com 而不是 a.com.error
		type found struct {
			pat   *pathPattern
			multi bool // 该路径匹配到多个文件
		}
		cands := map[string]found{}
		var order []string
		for i := range all {
			pp := &all[i]
			matches, _ := filepath.Glob(pp.glob)
			if len(matches) == 0 && !pp.wild {
				matches = []string{pp.glob} // 文件尚不存在，等待创建
			}
			sort.Strings(matches)
			for _, path := range matches {
				if strings.HasSuffix(path, ".gz") {
					continue
				}
				c, ok := cands[path]
				if !ok {
					order = append(order, path)
				} else if !(c.pat.host || pp.host) || pp.literal <= c.pat.literal {
					continue
				}
				cands[path] = found{pp, len(matches) > 1}
			}
		}
		for _, path := range order {
			if ctx.Err() != nil {
				return
			}
			pp, multi := cands[path].pat, cands[path].multi
			smu.Lock()
			skip := started[path]
			started[path] = true
			smu.Unlock()
			if skip {
				continue
			}
			// 轮转后被重命名的旧文件（如 access.log → access.log.1）已经读过，再次被通配符匹配时跳过
			if !first && seen.contains(path) {
				continue
			}
			// 自动发现的文件已由其他配置的数据源读取（同一个文件经不同路径挂载）：以明确配置的为准，不重复读取
			if pp.auto {
				if other := m.readBy(path); other != "" {
					log.Printf("[ingest] 数据源 %s 自动发现的 %s 已由数据源 %s 读取，跳过", sc.Name, path, other)
					continue
				}
			}
			name, host := sc.Name, sc.Host
			switch {
			case pp.host:
				host = pp.hostOf(path)
				name = sc.Name + ":" + hostFileName(path, host)
			case multi || pp.wild || hostPaths:
				name = sc.Name + ":" + filepath.Base(path)
			}
			s, err := m.add(name, path, sc.Type, sc.LogFormat, host)
			if err != nil {
				log.Printf("[ingest] %s: %v", path, err)
				continue
			}
			s.group, s.silence, s.auto = sc.Name, silence, pp.auto
			if ctx.Err() != nil { // 登记期间数据源被停止
				m.remove(s)
				return
			}
			if !first {
				site := ""
				if host != "" {
					site = "（站点 " + host + "）"
				}
				log.Printf("[ingest] 数据源 %s 发现新文件 %s%s，从头读取", sc.Name, path, site)
			}
			// 通配符匹配到的文件（如按日期命名、按保留期删除的日志、面板中删除的站点）长期不存在时停止跟踪并移除，
			// 否则每个删除过的文件都会留下一个空转的跟踪协程与状态页条目；再次出现时由下一轮扫描重新发现。
			// 明确配置的单个文件始终等待其出现
			var gone func()
			if pp.wild {
				p := path
				gone = func() {
					smu.Lock()
					delete(started, p)
					smu.Unlock()
					m.remove(s)
				}
			}
			// 首轮发现的文件按配置决定是否从头读取；之后新出现的文件（如面板中新建的站点）总是从头读取
			go m.tail(ctx, s, path, sc.FromBeginning || !first, seen, gone)
		}
	}
	scan(true)
	every := rescanEvery
	if m.rescan > 0 {
		every = m.rescan
	}
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				scan(false)
			}
		}
	}()
	return nil
}

// tail 以轮询方式跟踪文件（跨平台），处理 logrotate 的重命名与 copytruncate 两种轮转方式。
// 持续有数据时连续读取并按批投递；读到末尾时先投递未满的批次再等待，保证实时性。
// 文件被删除时：超过 rotateGrace 后关闭已打开的文件；gone 不为空（通配符匹配到的文件）时，
// 路径持续不存在超过 fileGoneAfter 后调用 gone 并结束跟踪。
func (m *Manager) tail(ctx context.Context, s *source, path string, fromStart bool, seen *fileSet, gone func()) {
	var (
		f       *os.File
		fi      os.FileInfo
		lr      *lineReader
		offset  int64
		first   = true
		old     *rotated // 已被轮转、仍在收尾读取的旧文件
		busy    int
		missing time.Time // 路径开始不存在的时间
	)
	// release 关闭文件。文件已被删除（而不是重命名）时同时移出已跟踪集合：删除后 inode 可能被新文件复用，
	// 通配符再发现的新文件会被误认为已读过的旧文件，从此不被跟踪
	release := func(f *os.File) {
		if st, err := f.Stat(); err == nil && unlinked(st) {
			seen.remove(st)
		}
		f.Close()
	}
	grace, goneAfter := rotateGrace, fileGoneAfter
	if m.goneGrace > 0 {
		grace = m.goneGrace
	}
	if m.goneAfter > 0 {
		goneAfter = m.goneAfter
	}
	defer func() {
		if f != nil {
			f.Close()
		}
		if old != nil {
			old.f.Close()
		}
	}()
	sleep := func(d time.Duration) bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(d):
			return true
		}
	}
	// drainOld 读取旧文件中新写入的内容；旧文件安静 5 秒或已过 30 秒宽限期时读完剩余内容并关闭。
	drainOld := func(final bool) {
		if old == nil {
			return
		}
		got := false
		for {
			line, _, ok, _ := old.lr.next()
			if !ok {
				break
			}
			m.handle(ctx, s, line)
			got = true
		}
		now := time.Now()
		if got {
			old.lastData = now
		}
		if final || now.After(old.deadline) || now.Sub(old.lastData) > rotateQuiet {
			if line, has := old.lr.flush(); has {
				m.handle(ctx, s, line)
			}
			release(old.f)
			old = nil
		}
	}
	// 断点：停在已读完整行的末尾（不含还没写完的半行）。每批送出时记下当时的位置，处理流水线报告处理完后才生效
	// （tracker.go）；读到末尾时没有新批次，也记下当前位置（跳过、无法解析的行同样算读过）
	var prefix string
	var prefixGot int
	if m.Checkpoints != nil {
		s.track = &offsetTracker{path: path, cps: m.Checkpoints}
		s.pos = func() (checkpoint, bool) {
			if f == nil || lr == nil {
				return checkpoint{}, false
			}
			if prefixGot < prefixLen && fi != nil {
				if st, err := f.Stat(); err == nil && st.Size() > int64(prefixGot) {
					prefix, prefixGot = filePrefix(f, prefixLen)
				}
			}
			pos := offset - lr.partialBytes()
			return checkpoint{Offset: pos, PrefixLen: prefixGot, Prefix: prefix}, prefixGot > 0 && pos >= 0
		}
	}
	mark := func() {
		if s.track != nil && ctx.Err() == nil {
			s.track.idle(s.pos())
		}
	}
	idle := 250 * time.Millisecond
	for {
		if f == nil {
			var err error
			f, err = os.Open(path)
			if err != nil {
				s.setStatus("waiting", err.Error())
				// 启动时文件尚不存在：之后创建的文件内容全部是新数据，需要从头读取
				fromStart = true
				drainOld(false)
				m.flush(ctx, s)
				if missing.IsZero() {
					missing = time.Now()
				}
				if gone != nil && old == nil && time.Since(missing) > goneAfter {
					log.Printf("[ingest] %s 已不存在超过 %s，停止跟踪（再次出现时自动恢复）", path, fmtDur(goneAfter))
					gone()
					return
				}
				if !sleep(2 * time.Second) {
					return
				}
				continue
			}
			missing = time.Time{}
			fi, _ = f.Stat()
			seen.add(fi)
			offset = 0
			prefix, prefixGot = "", 0
			skipPartial := false
			if first {
				resumed := false
				if cp, ok := m.Checkpoints.get(path); ok && fi != nil {
					pos, why, use := resumeAt(f, fi.Size(), cp)
					if use {
						offset, _ = f.Seek(pos, io.SeekStart)
						resumed, skipPartial = true, pos > 0 && pos != cp.Offset
						log.Printf("[ingest] %s: %s（%d 字节待读）", path, why, fi.Size()-pos)
					} else if why != "" {
						log.Printf("[ingest] %s: %s", path, why)
					}
				}
				if !resumed && !fromStart {
					offset, _ = f.Seek(0, io.SeekEnd)
				}
			}
			first = false
			lr = newLineReader(f)
			if skipPartial { // 从文件中间开始读：第一行可能不完整，丢弃
				_, n, _, _ := lr.next()
				offset += int64(n)
			}
			s.setStatus("tailing", "")
		}
		line, n, ok, err := lr.next()
		offset += int64(n)
		if ok {
			m.handle(ctx, s, line)
			idle = 250 * time.Millisecond
			// 持续有新数据时也定期收尾旧文件，避免轮转后旧文件的内容长时间得不到处理
			if busy++; old != nil && busy%2048 == 0 {
				drainOld(false)
			}
			continue
		}
		if err != nil && !errors.Is(err, io.EOF) {
			s.setStatus("tailing", err.Error())
		}
		s.live.Store(true) // 已读到末尾：此后读到的行都是新写入的
		drainOld(false)
		m.flush(ctx, s)
		mark()
		// 空闲时逐步拉长轮询间隔（最长 1 秒），有新数据时立即恢复
		if !sleep(idle) {
			return
		}
		if idle < time.Second {
			idle += 250 * time.Millisecond
		}
		nfi, err := os.Stat(path)
		if err == nil {
			missing = time.Time{}
		}
		switch {
		case err != nil:
			// 文件被移走或删除，等待新文件出现。宽限期内继续读取已打开的文件（写入方可能尚未重新打开日志）；
			// 超过宽限期后读完剩余内容并关闭：否则已删除的文件一直处于打开状态，占用的磁盘空间永远无法释放
			if missing.IsZero() {
				missing = time.Now()
			} else if time.Since(missing) > grace {
				for {
					line, _, ok, _ := lr.next()
					if !ok {
						break
					}
					m.handle(ctx, s, line)
				}
				if line, has := lr.flush(); has {
					m.handle(ctx, s, line)
				}
				m.flush(ctx, s)
				release(f)
				f = nil
			}
		case !os.SameFile(fi, nfi):
			// 文件被轮转（重命名后新建）。nginx 等程序在收到重新打开日志的信号之前仍会向旧文件写入，
			// 因此旧文件不立即关闭，而是在宽限期内继续读取，同时从头读取新文件。
			drainOld(true)
			old = &rotated{f: f, lr: lr, deadline: time.Now().Add(rotateGrace), lastData: time.Now()}
			f = nil
		case nfi.Size() < offset:
			// copytruncate：文件被截断，从头读取
			f.Seek(0, io.SeekStart)
			lr.reset(f)
			offset = 0
			prefix, prefixGot = "", 0
		}
	}
}

const (
	rotateGrace   = 30 * time.Second // 轮转后继续读取旧文件的最长时间；文件被删除后继续读取已打开文件的宽限期
	rotateQuiet   = 5 * time.Second  // 旧文件持续无新内容达到该时间即关闭
	fileGoneAfter = 10 * time.Minute // 通配符匹配到的文件持续不存在超过该时间即停止跟踪
	rescanEvery   = 10 * time.Second // 重新匹配通配符、发现新文件的间隔
	discoverEvery = 6                // 自动发现（discover）每隔几次扫描重新查找一次（约 1 分钟）
	fileSetMax    = 4096             // 每个数据源记住的文件身份数：覆盖一个数据源跟踪数百个站点日志及其轮转
)

// pathPattern 是数据源 paths 中的一条，或自动发现的一条日志。
type pathPattern struct {
	glob    string                   // 传给 filepath.Glob 的模式（{host} 换成 *）
	wild    bool                     // 匹配不到时不等待；匹配到的文件长期不存在时停止跟踪
	host    bool                     // 站点名取自文件路径（{host}、自动发现）
	hostOf  func(path string) string // host 为 true 时返回文件的站点名
	literal int                      // 固定字符个数，同一个文件被多条路径匹配时用来挑选更具体的一条
	auto    bool                     // 自动发现
}

func newPathPattern(p string) pathPattern {
	if hp, ok, err := config.ParseHostPath(p); ok && err == nil {
		return pathPattern{glob: hp.Glob, wild: true, host: true, hostOf: hp.Host, literal: hp.Literal}
	}
	return pathPattern{glob: p, wild: strings.ContainsAny(p, "*?["), literal: literalLen(p)}
}

func literalLen(p string) int { return len(p) - strings.Count(p, "*") - strings.Count(p, "?") }

// pattern 把自动发现的日志转为扫描用的路径模式：配置中明确写出的文件（固定字符最多）优先于目录推断的通配符。
func (l *DiscoveredLog) pattern() pathPattern {
	g := l.glob()
	return pathPattern{glob: g, wild: true, host: true, hostOf: l.HostOf, literal: literalLen(g), auto: true}
}

// summarizeDiscovery 把自动发现的结果写成几行日志。
func summarizeDiscovery(res Discovery) string {
	if len(res.Logs) == 0 {
		return "自动发现没有找到 1Panel / 宝塔 / Nginx UI / nginx 的网站日志；Docker 部署时请把宿主机上的配置与日志目录按原路径只读挂载进容器（见 docs/configuration.md）"
	}
	type group struct {
		kind, from string
		n          int
		hosts      map[string]bool
		patterns   []string
	}
	var groups []*group
	idx := map[string]*group{}
	for _, l := range res.Logs {
		k := l.Kind + "\x00" + l.From
		g := idx[k]
		if g == nil {
			g = &group{kind: l.Kind, from: l.From, hosts: map[string]bool{}}
			idx[k] = g
			groups = append(groups, g)
		}
		g.n++
		if l.Host != "" {
			g.hosts[l.Host] = true
		}
		if l.Host == "" {
			g.patterns = append(g.patterns, l.Path)
		}
	}
	var lines []string
	for _, g := range groups {
		line := "自动发现 " + KindLabel(g.kind) + "：" + g.from + " → " + strconv.Itoa(g.n) + " 个日志"
		if len(g.hosts) > 0 {
			line += "（" + strconv.Itoa(len(g.hosts)) + " 个站点）"
		}
		if len(g.patterns) > 0 && len(g.patterns) <= 4 {
			line += "：" + strings.Join(g.patterns, "、")
		}
		lines = append(lines, line)
	}
	for _, n := range res.Notes {
		lines = append(lines, "自动发现提示："+n)
	}
	return strings.Join(lines, "\n")
}

// hostFileName 是站点名取自路径的文件在状态页与事件中的数据源名称（拼在配置的名称之后）：
// 文件名已含站点名时直接用文件名（宝塔 a.com.error.log），否则为“站点名/文件名”（1Panel a.com/access.log）。
func hostFileName(path, host string) string {
	base := filepath.Base(path)
	if host == "" || strings.Contains(base, host) {
		return base
	}
	return host + "/" + base
}

// rotated 是已被轮转但仍在收尾读取的旧文件。
type rotated struct {
	f        *os.File
	lr       *lineReader
	deadline time.Time
	lastData time.Time
}

// fileSet 记录一个数据源已跟踪过的文件，避免轮转后的旧文件（如 access.log.1）被通配符再次发现时重复读取。
type fileSet struct {
	mu    sync.Mutex
	infos []os.FileInfo
}

func (fs *fileSet) add(fi os.FileInfo) {
	if fi == nil {
		return
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.infos = append(fs.infos, fi)
	if len(fs.infos) > fileSetMax {
		fs.infos = fs.infos[len(fs.infos)-fileSetMax:]
	}
}

// remove 移除一个文件身份（文件已被删除，其 inode 可能被复用）。
func (fs *fileSet) remove(fi os.FileInfo) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	out := fs.infos[:0]
	for _, x := range fs.infos {
		if !os.SameFile(x, fi) {
			out = append(out, x)
		}
	}
	fs.infos = out
}

// contains 判断 path 是否为已跟踪过的文件（按文件身份而非文件名判断，重命名后仍能识别）。
func (fs *fileSet) contains(path string) bool {
	fi, err := os.Stat(path)
	if err != nil {
		return false
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	for _, x := range fs.infos {
		if os.SameFile(x, fi) {
			return true
		}
	}
	return false
}
