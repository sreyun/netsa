// Package whitelist 管理全局白名单：名单内的来源地址（单个 IP、网段、地址范围，IPv4 与 IPv6，内网与公网均可）
// 只统计流量、不做攻击检测，不告警、不计入攻击统计与威胁评分、不参与自学习，也不能被封禁。
//
// 名单有两个来源：配置文件 detect.whitelist（只读）与页面登记（保存在状态目录的 whitelist.json，立即生效，不需要重启）。
// 写法：203.0.113.10、10.0.0.0/8、2001:db8::/32、192.168.1.10-192.168.1.50（IPv4 可简写为 192.168.1.10-50）、172.16.*.*。
//
// 与授权扫描（有时间窗、到期自动恢复检测）和误报抑制（按规则 / 目标抑制某一类误报）不同，白名单是永久信任某些来源。
// 匹配在每条日志的处理路径上：名单按地址排序后二分查找，读取无锁，修改时整体替换索引。
package whitelist

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	maxEntries = 5000 // 页面登记的条目上限
	maxNote    = 200  // 说明的最大字数
	minBits4   = 8    // 范围上限：IPv4 最大 /8（约 1677 万个地址）
	minBits6   = 7    // IPv6 最大 /7（如 fc00::/7）
)

// 条目来源。
const (
	SourceConfig = "config" // 配置文件 detect.whitelist
	SourcePage   = "page"   // 页面登记
)

// Range 是一个连续的地址范围（同一地址族，Lo ≤ Hi）。
type Range struct {
	Lo, Hi netip.Addr
}

// Contains 判断地址是否在范围内。
func (r Range) Contains(a netip.Addr) bool { return r.Lo.Compare(a) <= 0 && a.Compare(r.Hi) <= 0 }

// String 返回范围的规范写法：单个地址、网段（恰好对齐时）或 起始-结束。
func (r Range) String() string {
	if r.Lo == r.Hi {
		return r.Lo.String()
	}
	if p, ok := r.prefix(); ok {
		return p.String()
	}
	return r.Lo.String() + "-" + r.Hi.String()
}

// prefix 在范围恰好是一个网段时返回该网段。
func (r Range) prefix() (netip.Prefix, bool) {
	for bits := 0; bits <= r.Lo.BitLen(); bits++ {
		p := netip.PrefixFrom(r.Lo, bits).Masked()
		if p.Addr() == r.Lo && lastAddr(p) == r.Hi {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// Size 返回范围内的地址数（超过 2^63 时返回 math.MaxInt64 的近似值，仅用于展示）。
func (r Range) Size() uint64 {
	if r.Lo.Is4() {
		return uint64(v4(r.Hi)) - uint64(v4(r.Lo)) + 1
	}
	lo, hi := r.Lo.As16(), r.Hi.As16()
	hHi, hLo := binary.BigEndian.Uint64(hi[:8]), binary.BigEndian.Uint64(hi[8:])
	lHi, lLo := binary.BigEndian.Uint64(lo[:8]), binary.BigEndian.Uint64(lo[8:])
	if hHi != lHi {
		return 1<<63 - 1
	}
	if d := hLo - lLo; d < 1<<63-1 {
		return d + 1
	}
	return 1<<63 - 1
}

func v4(a netip.Addr) uint32 { b := a.As4(); return binary.BigEndian.Uint32(b[:]) }

// lastAddr 返回网段的最后一个地址。
func lastAddr(p netip.Prefix) netip.Addr {
	p = p.Masked()
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// commonBits 返回两个同族地址的公共前缀长度。
func commonBits(a, b netip.Addr) int {
	x, y := a.AsSlice(), b.AsSlice()
	for i := range x {
		if d := x[i] ^ y[i]; d != 0 {
			n := i * 8
			for d&0x80 == 0 {
				d <<= 1
				n++
			}
			return n
		}
	}
	return len(x) * 8
}

func normAddr(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

// Parse 解析一条白名单：单个 IP、网段（CIDR）、地址范围（a-b；IPv4 结束地址可只写最后一段）或 IPv4 通配（10.1.*.*）。
func Parse(s string) (Range, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Range{}, errors.New("地址为空")
	}
	r, err := parse(s)
	if err != nil {
		return Range{}, err
	}
	if r.Lo.Compare(r.Hi) > 0 {
		return Range{}, fmt.Errorf("%q 的起始地址大于结束地址", s)
	}
	limit := minBits4
	if r.Lo.Is6() {
		limit = minBits6
	}
	if commonBits(r.Lo, r.Hi) < limit && !(r.Lo.Is4() && r.Size() <= 1<<(32-minBits4)) {
		return Range{}, fmt.Errorf("%q 范围过大（IPv4 最大 /%d，IPv6 最大 /%d）：会让大量来源不再检测", s, minBits4, minBits6)
	}
	return r, nil
}

func parse(s string) (Range, error) {
	bad := fmt.Errorf("无效的地址 %q：应为 IP、网段（如 10.0.0.0/8、2001:db8::/32）、地址范围（如 192.168.1.10-192.168.1.50）或 IPv4 通配（如 172.16.*.*）", s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return Range{}, bad
		}
		if a := p.Addr(); a.Is4In6() { // ::ffff:10.0.0.0/104 → 10.0.0.0/8
			if p.Bits() < 96 {
				return Range{}, bad
			}
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		p = netip.PrefixFrom(p.Addr().WithZone(""), p.Bits()).Masked()
		return Range{p.Addr(), lastAddr(p)}, nil
	}
	if strings.Contains(s, "*") {
		parts := strings.Split(s, ".")
		if len(parts) != 4 {
			return Range{}, bad
		}
		fixed := 0
		for fixed < 4 && parts[fixed] != "*" {
			fixed++
		}
		for _, p := range parts[fixed:] {
			if p != "*" {
				return Range{}, bad // 只支持末尾连续的 *，如 10.1.*.*
			}
		}
		for i := fixed; i < 4; i++ {
			parts[i] = "0"
		}
		a, err := netip.ParseAddr(strings.Join(parts, "."))
		if err != nil || !a.Is4() {
			return Range{}, bad
		}
		p := netip.PrefixFrom(a, fixed*8)
		return Range{p.Addr(), lastAddr(p)}, nil
	}
	if lo, hi, ok := strings.Cut(s, "-"); ok {
		a, err := netip.ParseAddr(strings.TrimSpace(lo))
		if err != nil {
			return Range{}, bad
		}
		a = normAddr(a)
		hi = strings.TrimSpace(hi)
		b, err := netip.ParseAddr(hi)
		if err != nil {
			// IPv4 简写：192.168.1.10-50
			n, err2 := strconv.Atoi(hi)
			if !a.Is4() || err2 != nil || n < 0 || n > 255 {
				return Range{}, bad
			}
			x := a.As4()
			x[3] = byte(n)
			b = netip.AddrFrom4(x)
		}
		b = normAddr(b)
		if a.Is4() != b.Is4() {
			return Range{}, fmt.Errorf("%q 的起止地址不是同一类（IPv4 / IPv6）", s)
		}
		return Range{a, b}, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return Range{}, bad
	}
	a = normAddr(a)
	return Range{a, a}, nil
}

// Entry 是一条白名单（展示用的副本）。
type Entry struct {
	ID      string    `json:"id"`
	Value   string    `json:"value"`  // 登记时的写法
	Range   string    `json:"range"`  // 规范写法
	Size    uint64    `json:"size"`   // 地址数
	Family  string    `json:"family"` // ipv4 / ipv6
	Scope   string    `json:"scope"`  // private 内网 / public 公网 / mixed 混合
	Source  string    `json:"source"` // config 配置文件 / page 页面登记
	Note    string    `json:"note,omitempty"`
	Creator string    `json:"creator,omitempty"`
	Created time.Time `json:"created,omitzero"`
	Hits    int64     `json:"hits"`              // 命中（不再检测）的日志条数
	LastHit time.Time `json:"last_hit,omitzero"` // 最近一次命中
}

type item struct {
	Entry
	r       Range
	hits    atomic.Int64
	lastHit atomic.Int64 // UnixNano
}

func (it *item) view(scope func(Range) string) Entry {
	e := it.Entry
	e.Range, e.Size, e.Family, e.Scope = it.r.String(), it.r.Size(), "ipv4", scope(it.r)
	if it.r.Lo.Is6() {
		e.Family = "ipv6"
	}
	e.Hits = it.hits.Load()
	if ns := it.lastHit.Load(); ns > 0 {
		e.LastHit = time.Unix(0, ns)
	}
	return e
}

// span 是索引中的一个范围；maxHi 为排序后到它为止（含）的最大结束地址，用于在可能重叠的范围中二分查找。
type span struct {
	r     Range
	maxHi netip.Addr
	it    *item
}

type index struct{ v4, v6 []span }

func buildIndex(items []*item) *index {
	ix := &index{}
	for _, it := range items {
		if it.r.Lo.Is4() {
			ix.v4 = append(ix.v4, span{r: it.r, it: it})
		} else {
			ix.v6 = append(ix.v6, span{r: it.r, it: it})
		}
	}
	for _, list := range [][]span{ix.v4, ix.v6} {
		sort.SliceStable(list, func(i, j int) bool { return list[i].r.Lo.Compare(list[j].r.Lo) < 0 })
		for i := range list {
			list[i].maxHi = list[i].r.Hi
			if i > 0 && list[i-1].maxHi.Compare(list[i].maxHi) > 0 {
				list[i].maxHi = list[i-1].maxHi
			}
		}
	}
	return ix
}

func (ix *index) find(a netip.Addr) *item {
	if ix == nil {
		return nil
	}
	list := ix.v6
	if a.Is4() {
		list = ix.v4
	}
	i := sort.Search(len(list), func(i int) bool { return list[i].r.Lo.Compare(a) > 0 }) - 1
	for j := i; j >= 0 && list[j].maxHi.Compare(a) >= 0; j-- {
		if list[j].r.Hi.Compare(a) >= 0 {
			return list[j].it
		}
	}
	return nil
}

// Manager 管理白名单，可并发匹配。nil 的 Manager 不匹配任何地址。
type Manager struct {
	// IsPrivate 判断地址是否为内网（用于展示内网 / 公网），为空时按保留地址判断
	IsPrivate func(string) bool

	mu    sync.Mutex
	path  string
	cfg   []*item // 配置文件中的条目（只读）
	page  []*item // 页面登记的条目
	idx   atomic.Pointer[index]
	dirty atomic.Bool // 命中统计或条目有变化，需要保存
}

// stored 是 whitelist.json 的内容。
type stored struct {
	Entries    []storedEntry       `json:"entries"`
	ConfigHits map[string]hitStats `json:"config_hits,omitempty"` // 配置文件条目的命中统计（按写法）
}

type storedEntry struct {
	Entry
	LastHit time.Time `json:"last_hit,omitzero"`
}

type hitStats struct {
	Hits    int64     `json:"hits"`
	LastHit time.Time `json:"last_hit,omitzero"`
}

// New 创建白名单：cfg 为配置文件 detect.whitelist，path 为页面登记的保存位置（为空时不保存，只用于离线分析与测试）。
func New(cfg []string, path string) (*Manager, error) {
	m := &Manager{path: path}
	seen := map[string]bool{}
	for _, v := range cfg {
		r, err := Parse(v)
		if err != nil {
			return nil, fmt.Errorf("detect.whitelist: %w", err)
		}
		if seen[r.String()] {
			continue
		}
		seen[r.String()] = true
		m.cfg = append(m.cfg, &item{Entry: Entry{ID: "cfg-" + strconv.Itoa(len(m.cfg)+1), Value: strings.TrimSpace(v), Source: SourceConfig}, r: r})
	}
	if path != "" {
		data, err := os.ReadFile(path)
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			return nil, err
		default:
			var st stored
			if err := json.Unmarshal(data, &st); err != nil {
				return nil, fmt.Errorf("读取白名单 %s: %w", path, err)
			}
			for _, e := range st.Entries {
				r, err := Parse(e.Value)
				if err != nil {
					continue
				}
				it := &item{Entry: e.Entry, r: r}
				it.Source = SourcePage
				it.hits.Store(e.Hits)
				if !e.LastHit.IsZero() {
					it.lastHit.Store(e.LastHit.UnixNano())
				}
				m.page = append(m.page, it)
			}
			for _, it := range m.cfg {
				if h, ok := st.ConfigHits[it.r.String()]; ok {
					it.hits.Store(h.Hits)
					if !h.LastHit.IsZero() {
						it.lastHit.Store(h.LastHit.UnixNano())
					}
				}
			}
		}
	}
	m.reindexLocked()
	return m, nil
}

func (m *Manager) reindexLocked() {
	all := make([]*item, 0, len(m.cfg)+len(m.page))
	all = append(append(all, m.cfg...), m.page...)
	m.idx.Store(buildIndex(all))
}

func (m *Manager) lookup(ip string) *item {
	if m == nil {
		return nil
	}
	ix := m.idx.Load()
	if ix == nil || len(ix.v4)+len(ix.v6) == 0 {
		return nil
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return nil
	}
	return ix.find(normAddr(a))
}

// Match 判断地址是否在白名单中，并计入该条目的命中统计（日志处理路径调用）。
func (m *Manager) Match(ip string) bool {
	it := m.lookup(ip)
	if it == nil {
		return false
	}
	it.hits.Add(1)
	it.lastHit.Store(time.Now().UnixNano())
	m.dirty.Store(true)
	return true
}

// Contains 判断地址是否在白名单中（不计入命中统计）。
func (m *Manager) Contains(ip string) bool { return m.lookup(ip) != nil }

// Lookup 返回地址命中的条目。
func (m *Manager) Lookup(ip string) (Entry, bool) {
	it := m.lookup(ip)
	if it == nil {
		return Entry{}, false
	}
	return it.view(m.scope), true
}

// Len 返回条目数。
func (m *Manager) Len() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.cfg) + len(m.page)
}

// scope 判断范围属于内网、公网还是两者都有（只看起止地址，用于展示）。
func (m *Manager) scope(r Range) string {
	priv := func(a netip.Addr) bool {
		if m.IsPrivate != nil {
			return m.IsPrivate(a.String())
		}
		return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast()
	}
	lo, hi := priv(r.Lo), priv(r.Hi)
	switch {
	case lo && hi:
		return "private"
	case !lo && !hi:
		return "public"
	}
	return "mixed"
}

// List 返回所有条目：配置文件中的在前，页面登记的按登记时间新的在前。
func (m *Manager) List() []Entry {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Entry, 0, len(m.cfg)+len(m.page))
	for _, it := range m.cfg {
		out = append(out, it.view(m.scope))
	}
	for i := len(m.page) - 1; i >= 0; i-- {
		out = append(out, m.page[i].view(m.scope))
	}
	return out
}

// Add 登记一条白名单，立即生效。
func (m *Manager) Add(value, note, creator string) (Entry, error) {
	if m == nil {
		return Entry{}, errors.New("白名单未启用")
	}
	value, note = strings.TrimSpace(value), strings.TrimSpace(note)
	r, err := Parse(value)
	if err != nil {
		return Entry{}, err
	}
	if note == "" {
		return Entry{}, errors.New("请填写说明（来源用途，如 内部漏洞扫描器、合作方监控）")
	}
	if utf8.RuneCountInString(note) > maxNote {
		return Entry{}, fmt.Errorf("说明不能超过 %d 字", maxNote)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, it := range append(append([]*item(nil), m.cfg...), m.page...) {
		if it.r == r {
			where := "页面登记"
			if it.Source == SourceConfig {
				where = "配置文件"
			}
			return Entry{}, fmt.Errorf("%s 已在白名单中（%s：%s）", r.String(), where, it.Value)
		}
	}
	if len(m.page) >= maxEntries {
		return Entry{}, fmt.Errorf("页面登记的白名单已达上限 %d 条，请合并为网段或地址范围", maxEntries)
	}
	b := make([]byte, 6)
	rand.Read(b)
	it := &item{Entry: Entry{ID: hex.EncodeToString(b), Value: value, Source: SourcePage, Note: note, Creator: creator, Created: time.Now()}, r: r}
	m.page = append(m.page, it)
	m.reindexLocked()
	if err := m.saveLocked(); err != nil {
		m.page = m.page[:len(m.page)-1]
		m.reindexLocked()
		return Entry{}, err
	}
	return it.view(m.scope), nil
}

// Delete 删除一条页面登记的白名单，立即恢复检测。配置文件中的条目只能修改配置文件。
func (m *Manager) Delete(id string) (Entry, error) {
	if m == nil {
		return Entry{}, errors.New("白名单不存在")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, it := range m.cfg {
		if it.ID == id {
			return Entry{}, errors.New("该条目来自配置文件 detect.whitelist，请修改配置文件后重启")
		}
	}
	for i, it := range m.page {
		if it.ID == id {
			m.page = append(m.page[:i:i], m.page[i+1:]...)
			m.reindexLocked()
			if err := m.saveLocked(); err != nil {
				return Entry{}, err
			}
			return it.view(m.scope), nil
		}
	}
	return Entry{}, errors.New("白名单不存在")
}

// Flush 保存命中统计（有变化时）。
func (m *Manager) Flush() error {
	if m == nil || !m.dirty.Load() {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.saveLocked()
}

func (m *Manager) saveLocked() error {
	if m.path == "" {
		return nil
	}
	m.dirty.Store(false)
	st := stored{Entries: make([]storedEntry, 0, len(m.page)), ConfigHits: map[string]hitStats{}}
	for _, it := range m.page {
		e := it.view(m.scope)
		st.Entries = append(st.Entries, storedEntry{Entry: Entry{ID: e.ID, Value: e.Value, Note: e.Note, Creator: e.Creator, Created: e.Created, Hits: e.Hits}, LastHit: e.LastHit})
	}
	for _, it := range m.cfg {
		if n := it.hits.Load(); n > 0 {
			h := hitStats{Hits: n}
			if ns := it.lastHit.Load(); ns > 0 {
				h.LastHit = time.Unix(0, ns)
			}
			st.ConfigHits[it.r.String()] = h
		}
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0o700); err != nil {
		return err
	}
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, m.path); err != nil {
		m.dirty.Store(true)
		return fmt.Errorf("保存白名单: %w", err)
	}
	return nil
}
