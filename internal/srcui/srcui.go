// Package srcui 管理在页面上添加的文件数据源：保存到状态目录，启动时与配置文件中的数据源一起启动，
// 增删立即生效，不需要改配置文件、不需要重启。
package srcui

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"netsa/internal/config"
	"netsa/internal/model"
	"netsa/internal/parser"
)

// Source 是页面添加的一个文件数据源。
type Source struct {
	Name          string    `json:"name"`
	Type          string    `json:"type"`
	Path          string    `json:"path"`
	Host          string    `json:"host,omitempty"`
	LogFormat     string    `json:"log_format,omitempty"`
	FromBeginning bool      `json:"from_beginning,omitempty"`
	Silence       string    `json:"silence,omitempty"`
	User          string    `json:"user,omitempty"`
	Created       time.Time `json:"created"`
}

// Config 返回对应的数据源配置。
func (s Source) Config() config.SourceConfig {
	return config.SourceConfig{Name: s.Name, Type: s.Type, Paths: []string{s.Path}, Host: s.Host, LogFormat: s.LogFormat,
		FromBeginning: s.FromBeginning, Silence: s.Silence}
}

// Starter 启动一个数据源，返回停止它的函数。
type Starter func(sc config.SourceConfig) (stop func(), err error)

// Store 保存页面添加的数据源并负责启停。
type Store struct {
	mu      sync.Mutex
	path    string            // 保存文件；为空时只在内存中（重启后丢失）
	items   []Source          // 按添加顺序
	stops   map[string]func() // 正在运行的数据源
	start   Starter
	roots   []string        // 允许读取的目录
	deny    []string        // 不允许读取的目录（状态目录：账号、密钥、快照）
	taken   map[string]bool // 配置文件中的数据源名称
	running map[string]bool
	// InUse 返回已在读取该文件的数据源名称（没有时为空）：同一个文件重复添加会被重复统计
	InUse func(path string) string
}

// New 创建数据源管理。roots 是允许读取的目录，deny 是不允许读取的目录，taken 是配置文件中已有的数据源名称。
func New(path string, start Starter, roots, deny []string, taken []string) *Store {
	s := &Store{path: path, start: start, stops: map[string]func(){}, taken: map[string]bool{}, running: map[string]bool{}}
	for _, r := range roots {
		if r = strings.TrimSpace(r); r != "" {
			if abs, err := filepath.Abs(r); err == nil && !slices.Contains(s.roots, filepath.Clean(abs)) {
				s.roots = append(s.roots, filepath.Clean(abs))
			}
		}
	}
	for _, d := range deny {
		if d = strings.TrimSpace(d); d != "" {
			if abs, err := filepath.Abs(d); err == nil {
				s.deny = append(s.deny, filepath.Clean(abs))
			}
		}
	}
	for _, n := range taken {
		s.taken[n] = true
	}
	return s
}

// Roots 返回允许读取的目录。
func (s *Store) Roots() []string { return append([]string(nil), s.roots...) }

// Load 读取保存的数据源并启动。单个数据源启动失败（名称与配置文件冲突、路径不再允许）只记录在返回的错误列表中。
func (s *Store) Load() []error {
	if s.path == "" {
		return nil
	}
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return []error{err}
	}
	var items []Source
	if err := json.Unmarshal(raw, &items); err != nil {
		return []error{fmt.Errorf("%s: %w", s.path, err)}
	}
	var errs []error
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, it := range items {
		if err := s.checkLocked(it, true); err != nil {
			errs = append(errs, fmt.Errorf("页面添加的数据源 %s 未启动: %w", it.Name, err))
			continue
		}
		s.items = append(s.items, it)
		if err := s.runLocked(it); err != nil {
			errs = append(errs, fmt.Errorf("页面添加的数据源 %s 未启动: %w", it.Name, err))
		}
	}
	return errs
}

// List 返回页面添加的数据源（附运行状态）。
func (s *Store) List() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]map[string]any, 0, len(s.items))
	for _, it := range s.items {
		out = append(out, map[string]any{"name": it.Name, "type": it.Type, "path": it.Path, "host": it.Host, "log_format": it.LogFormat,
			"from_beginning": it.FromBeginning, "silence": it.Silence, "user": it.User, "created": it.Created, "running": s.running[it.Name]})
	}
	return out
}

var badName = regexp.MustCompile(`[^\p{Han}A-Za-z0-9_.@:-]+`)

var nameRe = regexp.MustCompile(`^[\p{Han}A-Za-z0-9][\p{Han}A-Za-z0-9_.@:-]{0,63}$`)

// Normalize 补全默认值并做格式校验（不检查名称冲突与路径范围）。
func Normalize(it *Source) error {
	it.Name, it.Path, it.Host = strings.TrimSpace(it.Name), strings.TrimSpace(it.Path), strings.TrimSpace(it.Host)
	it.Type, it.Silence = strings.TrimSpace(it.Type), strings.TrimSpace(it.Silence)
	it.LogFormat = strings.TrimSpace(it.LogFormat)
	if it.Type == "" {
		it.Type = "auto"
	}
	if it.Path == "" {
		return errors.New("请填写日志文件路径")
	}
	if it.Name == "" { // 默认用文件名，通配符等字符换成 _
		it.Name = strings.Trim(badName.ReplaceAllString(filepath.Base(it.Path), "_"), "_.-:@")
		if len(it.Name) > 64 {
			it.Name = it.Name[:64]
		}
		if it.Name == "" {
			it.Name = "log"
		}
	}
	if !nameRe.MatchString(it.Name) {
		return errors.New("名称只能包含中文、字母、数字与 _ . @ : -，最长 64 个字符")
	}
	if len(it.Host) > 253 || strings.ContainsAny(it.Host, " /\\\"'<>") {
		return errors.New("站点名应为域名，如 www.example.com")
	}
	if len(it.LogFormat) > 4096 {
		return errors.New("log_format 过长")
	}
	if _, err := parser.NewAuto(it.Type, it.LogFormat); err != nil {
		return err
	}
	if _, err := config.ParseSilence(it.Silence, 0); err != nil {
		return fmt.Errorf("断流阈值: %w", err)
	}
	if strings.HasSuffix(it.Path, ".gz") {
		return errors.New("不支持压缩文件（.gz），请填写正在写入的日志文件")
	}
	return nil
}

// Allowed 检查路径（可含 * 通配符）是否位于允许读取的目录内。
func (s *Store) Allowed(path string) error {
	if strings.Contains(path, "..") {
		return errors.New("路径不能包含 ..")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	abs = filepath.Clean(abs)
	// 通配符之前的固定部分决定实际能匹配到的范围
	fixed := abs
	if i := strings.IndexAny(abs, "*?["); i >= 0 {
		fixed = filepath.Dir(abs[:i] + "x")
	}
	for _, d := range s.deny {
		if within(fixed, d) || within(d, fixed) {
			return errors.New("不能读取状态目录（账号、密钥与快照所在目录）")
		}
	}
	for _, r := range s.roots {
		if within(fixed, r) {
			return nil
		}
	}
	if len(s.roots) == 0 {
		return errors.New("没有允许读取的目录：在配置文件的 source_roots 中登记")
	}
	return fmt.Errorf("只能读取以下目录中的日志：%s（可在配置文件的 source_roots 中增加；Docker 中需先把宿主机目录挂载进容器）", strings.Join(s.roots, "、"))
}

func within(path, dir string) bool {
	if path == dir {
		return true
	}
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != "." && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel)
}

// checkLocked 校验名称冲突与路径范围（调用方持锁）。
func (s *Store) checkLocked(it Source, loading bool) error {
	if err := Normalize(&it); err != nil {
		return err
	}
	if s.taken[it.Name] {
		return fmt.Errorf("配置文件中已有名为 %s 的数据源", it.Name)
	}
	if !loading {
		for _, x := range s.items {
			if x.Name == it.Name {
				return fmt.Errorf("已有名为 %s 的数据源", it.Name)
			}
		}
	}
	return s.Allowed(it.Path)
}

func (s *Store) runLocked(it Source) error {
	if s.start == nil {
		return nil
	}
	stop, err := s.start(it.Config())
	if err != nil {
		return err
	}
	s.stops[it.Name], s.running[it.Name] = stop, true
	return nil
}

// Add 添加并立即启动一个数据源。
func (s *Store) Add(it Source) (Source, error) {
	if err := Normalize(&it); err != nil {
		return it, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkLocked(it, false); err != nil {
		return it, err
	}
	if s.InUse != nil {
		files := []string{it.Path}
		if strings.ContainsAny(it.Path, "*?[") {
			files, _ = filepath.Glob(it.Path)
		}
		for _, f := range files {
			if other := s.InUse(f); other != "" {
				return it, fmt.Errorf("%s 已由数据源 %s 读取，重复添加会被重复统计", f, other)
			}
		}
	}
	if it.Created.IsZero() {
		it.Created = time.Now()
	}
	if err := s.runLocked(it); err != nil {
		return it, err
	}
	s.items = append(s.items, it)
	if err := s.saveLocked(); err != nil {
		return it, fmt.Errorf("数据源已启动，但保存失败（重启后不会保留）: %w", err)
	}
	return it, nil
}

// Delete 停止并删除一个数据源。
func (s *Store) Delete(name string) (Source, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, it := range s.items {
		if it.Name != name {
			continue
		}
		if stop := s.stops[name]; stop != nil {
			stop()
		}
		delete(s.stops, name)
		delete(s.running, name)
		s.items = append(s.items[:i:i], s.items[i+1:]...)
		return it, true, s.saveLocked()
	}
	return Source{}, false, nil
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	raw, err := json.MarshalIndent(s.items, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Preview 是试读结果。
type Preview struct {
	File     string          `json:"file"`
	Files    int             `json:"files"` // 通配符匹配到的文件数
	Size     int64           `json:"size"`
	Modified time.Time       `json:"modified"`
	Lines    int             `json:"lines"`
	Parsed   int             `json:"parsed"`
	Skipped  int             `json:"skipped"`
	Failed   int             `json:"failed"`
	Detected string          `json:"detected"`
	Samples  []PreviewSample `json:"samples"`
	FailedAt []string        `json:"failed_samples"`
	Note     string          `json:"note,omitempty"`
}

// PreviewSample 是一条解析结果的摘要。
type PreviewSample struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"`
	Src    string    `json:"src"`
	Dst    string    `json:"dst,omitempty"`
	Host   string    `json:"host,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

const previewBytes = 128 << 10

// Preview 读取文件末尾的若干行，按所选类型解析，用于添加前确认路径、权限与格式。
func (s *Store) Preview(it Source) (*Preview, error) {
	if err := Normalize(&it); err != nil {
		return nil, err
	}
	if err := s.Allowed(it.Path); err != nil {
		return nil, err
	}
	matches := []string{it.Path}
	if strings.ContainsAny(it.Path, "*?[") {
		m, err := filepath.Glob(it.Path)
		if err != nil {
			return nil, fmt.Errorf("通配符写法有误: %w", err)
		}
		matches = matches[:0]
		for _, f := range m {
			if !strings.HasSuffix(f, ".gz") {
				matches = append(matches, f)
			}
		}
		if len(matches) == 0 {
			return &Preview{Note: "目前没有匹配的文件：添加后会周期性查找，文件出现后开始读取"}, nil
		}
		sort.Slice(matches, func(i, j int) bool { return modTime(matches[i]).After(modTime(matches[j])) })
	}
	file := matches[0]
	fi, err := os.Stat(file)
	if errors.Is(err, os.ErrNotExist) {
		return &Preview{File: file, Note: "文件还不存在：添加后会等待它出现。Docker 部署时确认已把宿主机目录挂载进容器"}, nil
	}
	if err != nil {
		return nil, err
	}
	if fi.IsDir() {
		return nil, errors.New("这是一个目录：请填写日志文件，或用 * 匹配目录中的多个文件（如 /logs/app/*.log）")
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, fmt.Errorf("无法读取（检查文件权限；容器内以普通用户运行）: %w", err)
	}
	defer f.Close()
	off := int64(0)
	if fi.Size() > previewBytes {
		off = fi.Size() - previewBytes
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return nil, err
	}
	p, err := parser.NewAuto(it.Type, it.LogFormat)
	if err != nil {
		return nil, err
	}
	res := &Preview{File: file, Files: len(matches), Size: fi.Size(), Modified: fi.ModTime(), Samples: []PreviewSample{}, FailedAt: []string{}}
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	first := off > 0
	for sc.Scan() {
		if first { // 从文件中间开始读时第一行不完整
			first = false
			continue
		}
		if l := strings.TrimRight(sc.Text(), "\r"); strings.TrimSpace(l) != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) > 200 {
		lines = lines[len(lines)-200:]
	}
	for _, line := range lines {
		res.Lines++
		if strings.HasPrefix(line, "#Fields:") || strings.HasPrefix(line, "#fields") || strings.HasPrefix(line, "#path") {
			p.Directive(line)
		}
		if parser.Skippable(line) {
			res.Skipped++
			continue
		}
		ev, ok := p.Parse(line)
		if !ok {
			if p.Known(line) {
				res.Skipped++
				continue
			}
			res.Failed++
			if len(res.FailedAt) < 3 {
				if len(line) > 300 {
					line = line[:300] + "…"
				}
				res.FailedAt = append(res.FailedAt, model.Printable(line, 0))
			}
			continue
		}
		res.Parsed++
		if it.Host != "" && ev.Host == "" && ev.Kind == model.KindWeb {
			ev.Host = it.Host
		}
		res.Samples = append(res.Samples, sample(ev))
		if len(res.Samples) > 5 {
			res.Samples = res.Samples[1:]
		}
	}
	res.Detected = p.Detected()
	if res.Lines == 0 {
		res.Note = "文件是空的：添加后从新写入的日志开始读取"
	}
	return res, nil
}

func sample(ev *model.Event) PreviewSample {
	ps := PreviewSample{Time: ev.Time, Kind: string(ev.Kind), Src: ev.SrcIP, Host: model.Printable(ev.Host, 0)}
	if ev.DstIP != "" {
		ps.Dst = ev.DstIP
		if ev.DstPort > 0 {
			ps.Dst = fmt.Sprintf("%s:%d", ev.DstIP, ev.DstPort)
		}
	}
	switch {
	case ev.URI != "":
		ps.Detail = fmt.Sprintf("%s %s %d", ev.Method, ev.URI, ev.Status)
	case ev.User != "":
		ps.Detail = ev.Service + " " + ev.User + " " + ev.Action
	case ev.Threat != "":
		ps.Detail = ev.Threat
	default:
		ps.Detail = strings.TrimSpace(ev.Proto + " " + ev.Action)
	}
	if len(ps.Detail) > 200 {
		ps.Detail = ps.Detail[:200] + "…"
	}
	ps.Detail = model.Printable(ps.Detail, 0)
	return ps
}

func modTime(p string) time.Time {
	if fi, err := os.Stat(p); err == nil {
		return fi.ModTime()
	}
	return time.Time{}
}
