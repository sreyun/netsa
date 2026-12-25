package store

import (
	"fmt"
	"maps"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"netsa/internal/geo"
	"netsa/internal/model"
)

// KV 是排行榜条目。
type KV struct {
	Name  string `json:"name"`
	Value int64  `json:"value"`
	// Alerts 仅用于「规则 → 命中次数」这类既需要命中数、又需要告警数的场景
	Alerts int64 `json:"alerts,omitempty"`
}

// topN 返回按次数降序（相同按名称升序）排列的前 n 项，n <= 0 时返回全部。只取前若干项时用有界堆选出，
// 不复制、不整体排序整张表：目标表可达几十万项，总览每次请求都要在读锁内取一次前 10。
func topN[K comparable](m map[K]int64, n int, name func(K) string) []KV {
	before := func(a, b KV) bool {
		if a.Value != b.Value {
			return a.Value > b.Value
		}
		return a.Name < b.Name
	}
	if n > 0 && len(m) > n {
		t := newTopK(n, before)
		for k, v := range m {
			t.add(KV{Name: name(k), Value: v})
		}
		return t.sorted()
	}
	out := make([]KV, 0, len(m))
	for k, v := range m {
		out = append(out, KV{Name: name(k), Value: v})
	}
	sort.Slice(out, func(i, j int) bool { return before(out[i], out[j]) })
	return out
}

func ident(s string) string { return s }

// Overview 是态势总览数据。
type Overview struct {
	Totals       Totals           `json:"totals"`
	UniqueIPs    int              `json:"unique_ips"`
	Attackers    int              `json:"attackers"`
	LevelCounts  map[string]int   `json:"level_counts"`
	SevCounts    map[string]int64 `json:"sev_counts"`
	Categories   []KV             `json:"categories"`
	Phases       map[string]int64 `json:"phases"`
	Results      map[string]int64 `json:"results"`
	TopRules     []KV             `json:"top_rules"`
	TopCountries []KV             `json:"top_countries"`
	TopProvinces []KV             `json:"top_provinces"`
	TopCities    []KV             `json:"top_cities"`
	TopISPs      []KV             `json:"top_isps"`
	TopNetTypes  []KV             `json:"top_net_types"`
	TopPorts     []KV             `json:"top_ports"`
	TopTargets   []KV             `json:"top_targets"`
	ThreatIndex  float64          `json:"threat_index"`
	ThreatLevel  string           `json:"threat_level"`
	BlockRate    float64          `json:"block_rate"`
	Recent       struct {
		Attacks   int64 `json:"attacks"`
		Attackers int   `json:"attackers"`
	} `json:"recent"` // 最近 60 分钟
	From              time.Time `json:"from"`
	To                time.Time `json:"to"`
	SurfaceScore      int       `json:"surface_score"`
	Findings          int       `json:"findings"`
	FindingsDismissed int       `json:"findings_dismissed,omitempty"`
	CountryCount      int       `json:"country_count"` // 攻击来源国家/地区数
	CityCount         int       `json:"city_count"`    // 攻击来源城市数

	// 态势研判：最近 60 分钟与再往前 60 分钟对比
	Prev struct {
		Attacks     int64   `json:"attacks"`
		ThreatIndex float64 `json:"threat_index"`
	} `json:"prev"`
	NewAttackers     int   `json:"new_attackers"`               // 最近 60 分钟首次出现的攻击源
	ActiveHigh       int   `json:"active_high"`                 // 最近 60 分钟仍在活动的高危以上攻击源
	RecentSuccess    int64 `json:"recent_success"`              // 最近 60 分钟待核查的疑似攻击成功次数
	SuccessDismissed int64 `json:"success_dismissed,omitempty"` // 已通过事件处置或明细核查消减的疑似攻击成功次数
	SuccessRaw       int64 `json:"success_raw,omitempty"`       // 消减前的疑似攻击成功累计次数（已剔除停用误报规则）
	Compromised      int   `json:"compromised"`                 // 疑似失陷资产数
}

// threatIndex 把按严重程度加权的攻击量经指数饱和映射到 0-100。
func threatIndex(weighted float64) float64 { return math.Round(100 * (1 - math.Exp(-weighted/600))) }

func bucketWeight(b *Bucket) float64 {
	return float64(b.Sev[1]) + 3*float64(b.Sev[2]) + 8*float64(b.Sev[3]) + 20*float64(b.Sev[4])
}

// isAttacker 判断画像是否算作攻击源：有攻击命中或情报命中；全部命中都来自停用的误报规则的不算。
func isAttacker(p *IPProfile) bool { return (p.Attacks > 0 || len(p.Intel) > 0) && !p.retractedOnly }

func (s *Store) Overview() *Overview {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o := &Overview{
		Totals: s.totals, UniqueIPs: len(s.ips), LevelCounts: map[string]int{}, SevCounts: map[string]int64{},
		Phases: copyMap(s.phases), Results: copyMap(s.results), From: s.minTime, To: s.maxTime,
	}
	for i, v := range s.sevCount {
		o.SevCounts[model.Severity(i).String()] = v
	}
	cats, rules := s.categories, s.rules
	if len(s.excluded) > 0 { // 停用的误报规则不进入高频规则与攻击类型排行（攻击总数等原始命中统计不变）
		cats, rules = maps.Clone(s.categories), maps.Clone(s.rules)
		for r := range s.excluded {
			n := rules[r]
			delete(rules, r)
			if c := s.ruleMeta[r].Category; c != "" && n > 0 {
				aggBump(cats, c, -n)
			}
		}
	}
	o.Categories = topN(cats, 0, ident)
	o.TopRules = topN(rules, 10, func(id string) string { return s.ruleNames[id] })

	// 攻击源画像的分布统计由增量计数器维护（写入 / 淘汰 / 归属地更新时更新），
	// 这里只做一次小规模拷贝与排序，不再遍历全部画像。
	recentCut := s.maxTime.Add(-time.Hour)
	o.Attackers = s.agg.attackers
	for i, n := range s.agg.levels {
		if n > 0 {
			o.LevelCounts[model.Severity(i).String()] = n
		}
	}
	o.Recent.Attackers, o.ActiveHigh, o.NewAttackers = s.agg.recent(recentCut.Unix() / 60)
	o.TopCountries = topN(s.agg.countries, 15, ident)
	o.TopProvinces = topN(s.agg.provinces, 15, ident)
	o.TopCities = topN(s.agg.cities, 15, ident)
	o.CountryCount, o.CityCount = len(s.agg.countries), len(s.agg.cities)
	o.Findings, o.FindingsDismissed = s.findingCountsLocked()
	if _, ok := s.agg.countries["未知"]; ok {
		o.CountryCount--
	}
	o.TopISPs = topN(s.agg.isps, 10, ident)
	o.TopNetTypes = topN(s.agg.nettypes, 0, ident)
	o.TopTargets = topN(s.excludedTargetsLocked(), 10, ident)
	o.TopPorts = topN(s.surf.Ports, 10, func(p int) string {
		name, _ := serviceInfo(p)
		return itoa(p) + "/" + name
	})
	s.excludeTotalsLocked(o)
	if o.Totals.Attacks > 0 {
		o.BlockRate = math.Round(float64(o.Totals.Blocked)/float64(o.Totals.Attacks)*1000) / 10
	}

	// 威胁指数：最近 60 分钟按严重程度加权的攻击量，经指数饱和映射到 0-100。
	var weighted, prevWeighted float64
	cut := recentCut.Unix() / 60
	for k, b := range s.buckets {
		switch {
		case k >= cut:
			o.Recent.Attacks += b.Attacks
			o.RecentSuccess += b.Success
			weighted += bucketWeight(b)
		case k >= cut-60:
			o.Prev.Attacks += b.Attacks
			prevWeighted += bucketWeight(b)
		}
	}
	// 扣除已通过事件处置、疑似成功明细核查或手动核销消减的数量：大屏展示待核查剩余数，原始数与消减数另行返回
	pendingSuccess, recentSuccess, deductTotal, rawSuccess := s.successStatsLocked()
	if deductTotal > 0 {
		o.SuccessRaw = rawSuccess
		o.SuccessDismissed = deductTotal
		o.Totals.Success = pendingSuccess
		if pendingSuccess > 0 {
			o.Results[model.ResultSuccess] = pendingSuccess
		} else {
			delete(o.Results, model.ResultSuccess)
		}
	}
	o.RecentSuccess = recentSuccess
	o.ThreatIndex, o.Prev.ThreatIndex = threatIndex(weighted), threatIndex(prevWeighted)
	o.Compromised = len(s.compromisedLocked())
	switch {
	case o.ThreatIndex >= 80:
		o.ThreatLevel = "critical"
	case o.ThreatIndex >= 60:
		o.ThreatLevel = "high"
	case o.ThreatIndex >= 35:
		o.ThreatLevel = "medium"
	case o.ThreatIndex >= 10:
		o.ThreatLevel = "low"
	default:
		o.ThreatLevel = "info"
	}
	o.SurfaceScore = s.surfaceScoreLocked()
	return o
}

// excludeTotalsLocked 从总览的攻击次数、等级分布、阶段与研判结果中剔除停用的误报规则的命中（调用方持读锁），
// 与攻击类型、高频规则排行的口径一致：被业务轮询停用的观察规则累计几万次命中时，总览不再显示几万次“攻击”。
// 原始计数保持不变，规则重新启用后恢复计入。
func (s *Store) excludeTotalsLocked(o *Overview) {
	sub := func(m map[string]int64, k string, n int64) {
		if v := m[k] - n; v > 0 {
			m[k] = v
		} else {
			delete(m, k)
		}
	}
	for r := range s.excluded {
		n := s.rules[r]
		if n <= 0 {
			continue
		}
		o.Totals.Attacks = max(o.Totals.Attacks-n, 0)
		if ph := s.ruleMeta[r].Phase; ph != "" {
			sub(o.Phases, ph, n)
		}
		t := s.tally[r]
		if t == nil { // 旧版本没有记录命中构成：按观察规则生成命中时的取值（低危、结果未知）剔除
			t = &ruleTally{Results: map[string]int64{model.ResultUnknown: n}}
			t.Sev[model.SevLow] = n
		}
		for i, v := range t.Sev {
			if v > 0 {
				name := model.Severity(i).String()
				o.SevCounts[name] = max(o.SevCounts[name]-v, 0)
			}
		}
		for k, v := range t.Results {
			sub(o.Results, k, v)
		}
		o.Totals.Blocked = max(o.Totals.Blocked-t.Results[model.ResultBlocked], 0)
		o.Totals.Success = max(o.Totals.Success-t.Results[model.ResultSuccess], 0)
	}
}

// excludedTargetsLocked 返回总览目标排行用的计数：剔除停用规则在仍算作攻击源的画像上留下的目标命中
// （只剩停用规则命中的画像已整体移出统计）。没有停用规则时直接返回增量统计。
func (s *Store) excludedTargetsLocked() map[string]int64 {
	if len(s.excluded) == 0 {
		return s.agg.targets
	}
	var out map[string]int64
	for r := range s.excluded {
		t := s.tally[r]
		if t == nil {
			continue
		}
		for tg, n := range t.Targets {
			for ip := range s.retracted { // 已移出统计的画像在这个目标上的命中不再重复扣除
				if p := s.ips[ip]; p != nil {
					n -= int64(p.Targets[tg])
				}
			}
			if n <= 0 || s.agg.targets[tg] == 0 {
				continue
			}
			if out == nil {
				out = maps.Clone(s.agg.targets)
			}
			if v := out[tg] - n; v > 0 {
				out[tg] = v
			} else {
				delete(out, tg)
			}
		}
	}
	if out == nil {
		return s.agg.targets
	}
	return out
}

// geoKeys 返回攻击源在总览排行中的国家、省份、城市、运营商与网络类型。总览下钻时按相同的值筛选攻击源，
// 保证点击排行条目后列出的攻击源数量与图表一致。
func geoKeys(p *IPProfile) (country, prov, city, isp, nt string) {
	return geoKeysInfo(p.Geo)
}

// geoKeysInfo 与 geoKeys 相同，但直接接受归属地对象（增量统计在替换归属地时需要分别计算新旧值）。
func geoKeysInfo(g *geo.Info) (country, prov, city, isp, nt string) {
	country, nt = "未知", "未知"
	if g == nil {
		return
	}
	if g.Country != "" {
		country = g.Country
	}
	// 省份使用中国地图中的规范名称（"广东省" 与 "广东" 合并统计）
	prov = g.ProvinceMap
	if g.City != "" {
		if prov != "" {
			c := g.City
			if g.CityMap != "" { // 城市同样用地图中的规范名称（"广州市" 与 "广州" 合并统计）
				c = g.CityMap
			}
			city = placeName(prov, "", c)
		} else {
			city = placeName(country, g.Province, g.City)
		}
	}
	isp = g.ISP
	if g.NetType != "" {
		nt = g.NetType
	}
	return
}

// mapKey 返回攻击源在地图上所属地点的聚合键（与 MapData 一致）；不上图时返回空。
func mapKey(g *geo.Info) string {
	if g == nil || g.Private && g.Label == "" || !g.HasCoord {
		return ""
	}
	switch {
	case g.Label != "":
		return "label|" + g.Label
	case g.City == "" && g.Province == "" && g.CoordSource != "country":
		// 只有精确坐标、没有地名时按约 10km 网格聚合
		return fmt.Sprintf("xy|%.1f|%.1f", g.Lat, g.Lon)
	}
	// 国内地点按地名库归一后的省、市聚合：同一地点不因数据源写法不同而拆成几个标注
	prov, city := g.PlaceKey()
	return g.CountryCode + "|" + prov + "|" + city
}

// betterPlaceName 在同一地点的多个写法中选出展示名：取更完整的写法（"中国 广东省 广州市" 优于 "中国 广东 广州市"），
// 长度相同时取字典序靠前的，结果不随遍历顺序变化。
func betterPlaceName(cur, cand string) string {
	if cur == "" || len(cand) > len(cur) || len(cand) == len(cur) && cand < cur {
		return cand
	}
	return cur
}

func copyMap[K comparable, V any](m map[K]V) map[K]V {
	out := make(map[K]V, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func itoa(n int) string { return strconv.Itoa(n) }

// Timeline 返回最近 minutes 分钟（以最新日志时间为基准）的趋势数据。
func (s *Store) Timeline(minutes int) []Bucket {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.maxTime.IsZero() {
		return nil
	}
	if minutes <= 0 {
		minutes = 60
	}
	end := s.maxTime.Unix() / 60
	start := end - int64(minutes) + 1
	if min := s.minTime.Unix() / 60; start < min && minutes > 60 {
		start = min
	}
	step := int64(1)
	if n := end - start + 1; n > 360 {
		step = (n + 359) / 360
	}
	var out []Bucket
	for t := start; t <= end; t += step {
		agg := Bucket{T: t * 60}
		for k := t; k < t+step; k++ {
			if b := s.buckets[k]; b != nil {
				agg.Web += b.Web
				agg.Fw += b.Fw
				agg.Attacks += b.Attacks
				agg.Blocked += b.Blocked
				for i := range agg.Sev {
					agg.Sev[i] += b.Sev[i]
				}
			}
		}
		out = append(out, agg)
	}
	return out
}

// AttackerSummary 是攻击者列表条目。
type AttackerSummary struct {
	IP             string         `json:"ip"`
	Score          float64        `json:"score"`
	Level          model.Severity `json:"level"`
	MaxSev         model.Severity `json:"max_severity"`
	Attacks        int64          `json:"attacks"`
	Events         int64          `json:"events"`
	Successes      int64          `json:"successes"`
	SuccessPending int64          `json:"success_pending"` // 待核查的疑似成功数（扣除事件关闭与明细核查）
	FirstSeen      time.Time      `json:"first_seen"`
	LastSeen       time.Time      `json:"last_seen"`
	Categories     []string       `json:"categories"`
	Phases         []string       `json:"phases"`
	Tags           []string       `json:"tags"`
	Intel          []string       `json:"intel,omitempty"`
	Location       string         `json:"location"`
	Country        string         `json:"country"`
	Province       string         `json:"province,omitempty"`
	City           string         `json:"city,omitempty"`
	ISP            string         `json:"isp,omitempty"`
	ASN            uint           `json:"asn,omitempty"`
	NetType        string         `json:"net_type,omitempty"`
	Confidence     string         `json:"confidence,omitempty"`
	Lat            float64        `json:"lat,omitempty"`
	Lon            float64        `json:"lon,omitempty"`
	HasCoord       bool           `json:"has_coord"`
	ViaProxy       bool           `json:"via_proxy,omitempty"`
}

var phaseOrder = []string{model.PhaseRecon, model.PhaseCredential, model.PhaseExploit, model.PhasePersistence, model.PhaseCollection, model.PhaseImpact}

func summarize(p *IPProfile) AttackerSummary {
	a := AttackerSummary{
		IP: p.IP, Score: p.Score, Level: p.Level, MaxSev: p.MaxSev, Attacks: p.Attacks, Events: p.Events,
		Successes: p.Successes, SuccessPending: p.Successes, FirstSeen: p.FirstSeen, LastSeen: p.LastSeen, Intel: p.Intel, ViaProxy: len(p.Proxies) > 0,
	}
	cats := make(map[string]int64, len(p.Categories))
	for k, v := range p.Categories {
		cats[k] = int64(v)
	}
	for _, kv := range topN(cats, 4, ident) {
		a.Categories = append(a.Categories, kv.Name)
	}
	for _, ph := range phaseOrder {
		if p.Phases[ph] > 0 {
			a.Phases = append(a.Phases, ph)
		}
	}
	for t := range p.Tags {
		a.Tags = append(a.Tags, t)
	}
	sort.Strings(a.Tags)
	if g := p.Geo; g != nil {
		a.Location, a.Country, a.Province, a.City = g.Location(), g.Country, g.Province, g.City
		a.ISP, a.ASN, a.NetType, a.Confidence = g.ISP, g.ASN, g.NetType, g.Confidence
		a.Lat, a.Lon, a.HasCoord = g.Lat, g.Lon, g.HasCoord
	}
	return a
}

// AttackerQuery 攻击者查询条件。地域、网络类型、攻击类型与阶段条件用于态势总览各图表的下钻，取值与总览统计一致。
type AttackerQuery struct {
	MinLevel model.Severity
	Search   string
	Sort     string // score | attacks | last
	Limit    int
	Offset   int

	Country   string // 国家 / 地区（总览“来源国家/地区”，未定位为“未知”）
	City      string // 城市（总览“攻击来源城市”）
	NetType   string // 网络类型（总览“攻击源网络类型”，未知为“未知”）
	ISP       string
	World     string // 世界地图区域名
	Province  string // 中国地图省份名
	CityMap   string // 省级地图地市名
	Place     string // 地图地点聚合键
	Category  string // 攻击类型
	Phase     string // 攻击链阶段
	Technique string // ATT&CK 技术编号（如 T1190）
}

// geoFiltered 判断是否设置了地域类条件。
func (q *AttackerQuery) geoFiltered() bool {
	return q.Country != "" || q.City != "" || q.NetType != "" || q.ISP != "" || q.World != "" || q.Province != "" || q.CityMap != "" || q.Place != ""
}

func (q *AttackerQuery) match(p *IPProfile) bool {
	if q.Category != "" && p.Categories[q.Category] == 0 || q.Phase != "" && p.Phases[q.Phase] == 0 ||
		q.Technique != "" && !matchTechnique(p.Categories, q.Technique) {
		return false
	}
	if !q.geoFiltered() {
		return true
	}
	country, _, city, isp, nt := geoKeys(p)
	if q.Country != "" && country != q.Country || q.City != "" && city != q.City || q.NetType != "" && nt != q.NetType || q.ISP != "" && isp != q.ISP {
		return false
	}
	g := p.Geo
	if q.World != "" || q.Province != "" || q.CityMap != "" { // 与地图着色一致：内网地址不参与国家 / 省份统计
		if g == nil || g.Private || q.World != "" && g.WorldName != q.World || q.Province != "" && g.ProvinceMap != q.Province ||
			q.CityMap != "" && g.CityMap != q.CityMap {
			return false
		}
	}
	return q.Place == "" || mapKey(g) == q.Place
}

// profileMatch 判断攻击源是否匹配关键字（已转为小写）：逐个字段比较并短路，不为每个画像拼接、转换字符串
// （全局搜索每次输入都会在读锁内扫描全部画像）。关键字含空格时可能跨字段，按拼接后的文本比较。
func profileMatch(p *IPProfile, q string) bool {
	if strings.ContainsRune(q, ' ') {
		return strings.Contains(searchText(p), q)
	}
	if containsLower(p.IP, q) {
		return true
	}
	if g := p.Geo; g != nil && (containsLower(g.Label, q) || containsLower(g.Country, q) || containsLower(g.Province, q) ||
		containsLower(g.City, q) || containsLower(g.ISP, q)) {
		return true
	}
	for t := range p.Tags {
		if containsLower(t, q) {
			return true
		}
	}
	for c := range p.Categories {
		if containsLower(c, q) {
			return true
		}
	}
	return false
}

// containsLower 判断 s 忽略大小写后是否包含 sub（sub 已转为小写）；s 中没有大写字母时不分配内存。
func containsLower(s, sub string) bool {
	for _, r := range s {
		if unicode.IsUpper(r) || unicode.IsTitle(r) {
			return strings.Contains(strings.ToLower(s), sub)
		}
	}
	return strings.Contains(s, sub)
}

// searchText 返回攻击源用于关键字搜索的文本（IP、归属地、标签与全部攻击类型）。
func searchText(p *IPProfile) string {
	var b strings.Builder
	b.WriteString(p.IP)
	b.WriteByte(' ')
	b.WriteString(p.Geo.Location())
	for t := range p.Tags {
		b.WriteByte(' ')
		b.WriteString(t)
	}
	for c := range p.Categories {
		b.WriteByte(' ')
		b.WriteString(c)
	}
	return strings.ToLower(b.String())
}

// Attackers 查询攻击源列表。先按条件筛选与排序画像，只为当前页生成摘要：
// 攻击源数量很多（数万）时避免为每个画像构造摘要，减少读锁占用时间与内存分配。
func (s *Store) Attackers(q AttackerQuery) ([]AttackerSummary, int) {
	search := strings.ToLower(strings.TrimSpace(q.Search))
	// 读锁内只做筛选并复制排序键：排序（O(n log n)）与分页在锁外完成，
	// 翻页时再短暂加锁取摘要。20 万画像下读锁持有时长从「扫描 + 排序」降到「扫描」。
	type cand struct {
		p       *IPProfile
		ip      string
		score   float64
		attacks int64
		last    time.Time
	}
	before := func(x, y cand) bool { // x 排在 y 之前
		switch q.Sort {
		case "attacks":
			if x.attacks != y.attacks {
				return x.attacks > y.attacks
			}
		case "last":
			if !x.last.Equal(y.last) {
				return x.last.After(y.last)
			}
		}
		if x.score != y.score {
			return x.score > y.score
		}
		if x.attacks != y.attacks {
			return x.attacks > y.attacks
		}
		return x.ip < y.ip // 排序稳定，翻页时不会重复或遗漏
	}
	// 只取一页时只保留排在前 Offset+Limit 位的候选（topK）：不再复制并排序全部匹配的画像。
	// 5 万攻击源取前 50 个，耗时降到约四分之一、内存分配降到原来的零头；不分页时仍完整排序。
	k := 0
	if q.Limit > 0 {
		k = q.Offset + q.Limit
	}
	sel := newTopK(k, before)
	total := 0
	// 分批在读锁内筛选（批间放锁）：20 万个画像逐个比较关键字要几百毫秒，一次持锁做完会挡住日志入库
	s.chunked(s.profileList(), func(p *IPProfile) {
		if !isAttacker(p) || p.Level < q.MinLevel || !q.match(p) {
			return
		}
		if search != "" && !profileMatch(p, search) {
			return
		}
		total++
		sel.add(cand{p: p, ip: p.IP, score: p.Score, attacks: p.Attacks, last: p.LastSeen})
	})

	list := sel.sorted()
	if q.Offset > 0 {
		if q.Offset >= len(list) {
			return nil, total
		}
		list = list[q.Offset:]
	}
	if q.Limit > 0 && len(list) > q.Limit {
		list = list[:q.Limit]
	}
	out := make([]AttackerSummary, len(list))
	s.mu.RLock()
	for i := range list {
		p := list[i].p
		if cur := s.ips[list[i].ip]; cur != nil { // 期间被淘汰时不再有写者，读取快照对象是安全的
			p = cur
		}
		out[i] = summarize(p)
		if p.Successes > 0 {
			out[i].SuccessPending = s.ipPendingSuccessLocked(p)
		}
	}
	s.mu.RUnlock()
	return out, total
}

// IPDetail 是 IP 溯源详情。
type IPDetail struct {
	Summary    AttackerSummary `json:"summary"`
	Techniques []TechniqueRef  `json:"techniques"` // 使用过的 ATT&CK 技术
	Profile    *IPProfile      `json:"profile"`
	Chain      []ChainStep     `json:"chain"`
	Rules      []RuleHit       `json:"rules"`
	Related    *Correlation    `json:"related"` // 同源关联分析
}

type ChainStep struct {
	Phase string    `json:"phase"`
	First time.Time `json:"first"`
	Count int       `json:"count"`
}

// RuleHits 返回本次运行以来各规则的命中次数（副本，可直接序列化）。
// 用于识别长期未触发的规则——规则写错、被封禁绕过或已失效时，命中数会一直是 0。
func (s *Store) RuleHits() map[string]int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]int64, len(s.rules))
	for k, v := range s.rules {
		out[k] = v
	}
	return out
}

type RuleHit struct {
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	Severity model.Severity `json:"severity"`
	Count    int            `json:"count"`  // 命中次数（含按规则节流、未生成告警的重复命中）
	Alerts   int            `json:"alerts"` // 生成告警的条数
}

// IPDetail 返回 IP 溯源详情。同源关联分析在释放读锁后分批进行，不会长时间阻塞日志写入。
func (s *Store) IPDetail(ip string) *IPDetail {
	d := s.ipDetail(ip)
	if d != nil && isAttacker(d.Profile) {
		d.Related = s.correlate(d.Profile)
		s.addOASTMates(ip, d.Related)
	}
	return d
}

func (s *Store) ipDetail(ip string) *IPDetail {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p := s.ips[ip]
	if p == nil {
		return nil
	}
	cp := *p
	cp.Categories, cp.Rules, cp.RuleNames, cp.RuleSev = copyMap(p.Categories), copyMap(p.Rules), copyMap(p.RuleNames), copyMap(p.RuleSev)
	cp.Phases, cp.PhaseFirst, cp.Results, cp.Targets = copyMap(p.Phases), copyMap(p.PhaseFirst), copyMap(p.Results), copyMap(p.Targets)
	cp.Ports, cp.Status, cp.UAs, cp.Tags = copyMap(p.Ports), copyMap(p.Status), copyMap(p.UAs), copyMap(p.Tags)
	cp.RuleAlerts = copyMap(p.RuleAlerts)
	cp.Proxies = copyMap(p.Proxies)
	cp.TLS = copyMap(p.TLS)
	if p.Rhythm != nil {
		r := *p.Rhythm
		cp.Rhythm = &r
	}
	cp.CatSev, cp.CatPhase = copyMap(p.CatSev), copyMap(p.CatPhase)
	cp.Recent = make([]*model.Alert, 0, len(p.Recent))
	for _, a := range p.Recent {
		cp.Recent = append(cp.Recent, s.alertViewLocked(a))
	}
	cp.Intel = append([]string(nil), p.Intel...)
	sum := summarize(p)
	if p.Successes > 0 {
		sum.SuccessPending = s.ipPendingSuccessLocked(p)
	}
	d := &IPDetail{Summary: sum, Profile: &cp, Techniques: techniquesOf(p.Categories)}
	for _, ph := range phaseOrder {
		if n := p.Phases[ph]; n > 0 {
			d.Chain = append(d.Chain, ChainStep{ph, p.PhaseFirst[ph], n})
		}
	}
	for id, n := range p.Rules {
		// 旧快照没有 rule_alerts，退化为「命中即告警」，避免详情页出现「命中 5 / 告警 0」
		alerts, ok := p.RuleAlerts[id]
		if !ok {
			alerts = n
		}
		d.Rules = append(d.Rules, RuleHit{ID: id, Name: p.RuleNames[id], Severity: p.RuleSev[id], Count: n, Alerts: alerts})
	}
	sort.Slice(d.Rules, func(i, j int) bool {
		if d.Rules[i].Severity != d.Rules[j].Severity {
			return d.Rules[i].Severity > d.Rules[j].Severity
		}
		return d.Rules[i].Count > d.Rules[j].Count
	})
	return d
}

// AlertQuery 告警查询条件。
type AlertQuery struct {
	MinSeverity model.Severity
	Category    string
	IP          string
	Result      string
	Kind        string
	Search      string
	SinceID     uint64
	Limit       int
	// 以下条件用于态势总览下钻
	Phase     string
	Target    string    // 被攻击目标（总览“被攻击目标 TOP”的条目）
	From, To  time.Time // 告警时间范围 [From, To)
	Technique string    // ATT&CK 技术编号
	Asset     string    // 目标资产名称
	Incident  uint64    // 所属事件
	Handled   string    // 核查消减状态：0 / pending 仅看待核查；1 / handled 仅看已消减；空为全部
}

// matchTarget 判断告警目标是否为总览排行中的目标条目（排行中的目标最长 200 字节，超长时按前缀匹配）。
func matchTarget(alertTarget, t string) bool {
	return alertTarget == t || len(t) >= 190 && strings.HasPrefix(alertTarget, t)
}

// AlertSummary 说明告警列表与攻击命中计数之间的关系：同一 IP 同一规则在节流窗口内只记录前若干条告警，
// 其余重复命中只累加计数，因此“告警条数”少于“攻击命中次数”。
type AlertSummary struct {
	Retained               map[string]int       `json:"retained"`       // 当前保留的告警（按等级）
	RetainedTotal          int                  `json:"retained_total"` // 当前保留的告警条数（受 max_alerts 限制）
	Recorded               int64                `json:"recorded"`       // 累计生成的告警条数
	Hits                   map[string]int64     `json:"hits"`           // 攻击命中次数（按等级，含被节流的重复命中）
	HitsTotal              int64                `json:"hits_total"`
	PerRule                int                  `json:"per_rule"` // 同一 IP 同一规则在窗口内最多记录的告警数
	Window                 string               `json:"window"`
	MaxAlerts              int                  `json:"max_alerts"`
	SuccessPending         int64                `json:"success_pending,omitempty"`          // 待核查的疑似攻击成功次数（与大屏一致）
	RecentSuccess          int64                `json:"recent_success,omitempty"`           // 近 60 分钟待核查的疑似攻击成功次数（与大屏一致）
	SuccessDismissed       int64                `json:"success_dismissed,omitempty"`        // 已消减 / 已处置的疑似攻击成功次数
	RetainedSuccessPending int                  `json:"retained_success_pending,omitempty"` // 当前内存中保留的待核查疑似成功告警条数
	SuccessClears          []SuccessClearRecord `json:"success_clears,omitempty"`           // 可撤销的手动核销记录
}

func (s *Store) AlertSummary() *AlertSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	res := &AlertSummary{Retained: map[string]int{}, Hits: map[string]int64{}, Recorded: s.totals.Alerts, HitsTotal: s.totals.Attacks,
		PerRule: s.perRule, Window: throttleWindow.String(), MaxAlerts: s.maxAlerts, RetainedTotal: len(s.alerts)}
	for _, a := range s.alerts {
		if a == nil {
			continue
		}
		res.Retained[a.Severity.String()]++
		if a.Result == model.ResultSuccess && !s.excluded[a.RuleID] && !s.alertHandledLocked(a) {
			res.RetainedSuccessPending++
		}
	}
	for sev, n := range s.sevCount {
		res.Hits[model.Severity(sev).String()] = n
	}
	res.SuccessPending, res.RecentSuccess, res.SuccessDismissed, _ = s.successStatsLocked()
	for i := len(s.successClears) - 1; i >= 0; i-- {
		if !s.successClears[i].Undone {
			rec := s.successClears[i]
			rec.AlertIDs = nil
			rec.IncidentIDs = nil
			rec.PrevStatuses = nil
			rec.Buckets = nil
			res.SuccessClears = append(res.SuccessClears, rec)
		}
	}
	return res
}

func (s *Store) Alerts(q AlertQuery) []*model.Alert {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if q.Limit <= 0 {
		q.Limit = 200
	}
	search := strings.ToLower(q.Search)
	var out []*model.Alert
	n := len(s.alerts)
	for i := 0; i < n && len(out) < q.Limit; i++ {
		// 从最新往前遍历环形缓冲区
		idx := (s.alertHead - 1 - i + 2*n) % n
		if n < s.maxAlerts {
			idx = n - 1 - i
		}
		a := s.alerts[idx]
		if !matchAlertQuery(a, q, search) {
			continue
		}
		switch q.Handled {
		case "0", "pending":
			if s.alertHandledLocked(a) {
				continue
			}
		case "1", "handled":
			if !s.alertHandledLocked(a) {
				continue
			}
		}
		out = append(out, s.alertViewLocked(a))
	}
	return out
}

// MapIP 是某一地点下的攻击源摘要。
type MapIP struct {
	IP      string         `json:"ip"`
	Score   float64        `json:"score"`
	Level   model.Severity `json:"level"`
	Attacks int64          `json:"attacks"`
	ISP     string         `json:"isp,omitempty"`
}

// MapPoint 是攻击来源地图上的一个地点（按 国家/省/市 聚合，城市未知时按省或国家）。
type MapPoint struct {
	Key         string         `json:"key"` // 地点聚合键，下钻查询该地点的全部攻击源
	Name        string         `json:"name"`
	Label       string         `json:"label,omitempty"`    // 自定义网段名称
	Internal    bool           `json:"internal,omitempty"` // 内网攻击源（命中自定义网段）
	Country     string         `json:"country"`
	Province    string         `json:"province,omitempty"`
	City        string         `json:"city,omitempty"`
	WorldName   string         `json:"world_name,omitempty"`
	ProvinceMap string         `json:"province_map,omitempty"`
	CityMap     string         `json:"city_map,omitempty"`
	Lat         float64        `json:"lat"`
	Lon         float64        `json:"lon"`
	CoordSource string         `json:"coord_source"` // maxmind / ip-api（精确）或 city / province / country（区划中心）
	Attackers   int            `json:"attackers"`
	Attacks     int64          `json:"attacks"`
	Level       model.Severity `json:"level"`
	IPs         []MapIP        `json:"ips"`
	top         *topK[MapIP]   // 评分最高的 10 个攻击源（定长堆选择：攻击源集中在少数地点时不复制、排序全部攻击源）
	sumLat      float64        // 精确坐标累加
	sumLon      float64
	exact       int
}

// MapRegion 是用于地图着色的区域统计。
type MapRegion struct {
	Name      string         `json:"name"`     // 展示名称
	MapName   string         `json:"map_name"` // 地图中的区域名
	Attackers int            `json:"attackers"`
	Attacks   int64          `json:"attacks"`
	Level     model.Severity `json:"level"`
}

// MapResult 是地图接口返回的数据。
type MapResult struct {
	Points    []*MapPoint  `json:"points"`
	Countries []*MapRegion `json:"countries"`
	Provinces []*MapRegion `json:"provinces"`
	NoCoord   int          `json:"no_coord"`
	Total     int          `json:"total"`
	// 内部对外：内网主机攻击、异常连接的外部目标（按地点汇总），地图上从受保护资产飞向这些地点
	Outbound   []*MapOutbound `json:"outbound"`
	OutTotal   int            `json:"out_total"`
	OutNoCoord int            `json:"out_no_coord"`
}

func addRegion(m map[string]*MapRegion, key, name string, p *IPProfile) {
	if key == "" {
		return
	}
	r := m[key]
	if r == nil {
		r = &MapRegion{Name: name, MapName: key}
		m[key] = r
	}
	r.Attackers++
	r.Attacks += p.Attacks
	if p.Level > r.Level {
		r.Level = p.Level
	}
}

func sortedRegions(m map[string]*MapRegion) []*MapRegion {
	out := make([]*MapRegion, 0, len(m))
	for _, r := range m {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Attacks > out[j].Attacks })
	return out
}

// mapPointIPs 是每个地点返回的攻击源个数。
const mapPointIPs = 10

// mapIPBefore 是地点内攻击源的顺序：评分、攻击次数降序，同分按地址（顺序固定）。
func mapIPBefore(a, b MapIP) bool {
	if a.Score != b.Score {
		return a.Score > b.Score
	}
	if a.Attacks != b.Attacks {
		return a.Attacks > b.Attacks
	}
	return a.IP < b.IP
}

// MapData 返回攻击来源地图数据：地点（带 IP 列表）、国家与中国省份的着色统计。
func (s *Store) MapData(minLevel model.Severity) *MapResult {
	res := &MapResult{}
	pts := map[string]*MapPoint{}
	countries, provinces := map[string]*MapRegion{}, map[string]*MapRegion{}
	// 攻击源分批在读锁内汇总（批间放锁）：20 万个攻击源一次持锁汇总要上百毫秒，期间日志入库只能等待
	s.chunked(s.profileList(), func(p *IPProfile) {
		if !isAttacker(p) || p.Level < minLevel {
			return
		}
		res.Total++
		g := p.Geo
		// 内网地址只有命中自定义网段（有具体办公地点）时才上图，且不参与国家 / 省份着色
		if g == nil || g.Private && g.Label == "" {
			res.NoCoord++
			return
		}
		if !g.Private {
			addRegion(countries, g.WorldName, g.Country, p)
			addRegion(provinces, g.ProvinceMap, g.ProvinceMap, p)
		}
		key := mapKey(g)
		if key == "" {
			res.NoCoord++
			return
		}
		mp := pts[key]
		if mp == nil {
			mp = &MapPoint{Key: key, Country: g.Country, Province: g.Province, City: g.City, WorldName: g.WorldName,
				ProvinceMap: g.ProvinceMap, CityMap: g.CityMap, CoordSource: g.CoordSource}
			if g.Label != "" {
				mp.Label, mp.Internal, mp.Name = g.Label, g.Private, g.Label
			}
			pts[key] = mp
		}
		if g.Label == "" {
			// 同一地点的成员可能来自写法不同的数据源：展示名取更完整的写法，不随遍历顺序变化
			if name := placeName(g.Country, g.Province, g.City); betterPlaceName(mp.Name, name) != mp.Name {
				mp.Name, mp.Province, mp.City = name, g.Province, g.City
			}
		}
		if g.CoordSource == "maxmind" || g.CoordSource == "ip-api" {
			// 精确坐标优先：同一城市多个 IP 取精确坐标的均值
			mp.exact++
			mp.sumLat += g.Lat
			mp.sumLon += g.Lon
			mp.CoordSource = g.CoordSource
		} else if mp.exact == 0 {
			// 区划中心点：同一地点的近似坐标相同
			mp.Lat, mp.Lon = g.Lat, g.Lon
		}
		mp.Attackers++
		mp.Attacks += p.Attacks
		if p.Level > mp.Level {
			mp.Level = p.Level
		}
		if mp.top == nil {
			mp.top = newTopK(mapPointIPs, mapIPBefore)
		}
		mp.top.add(MapIP{IP: p.IP, Score: p.Score, Level: p.Level, Attacks: p.Attacks, ISP: g.ISP})
	})
	for _, mp := range pts {
		if mp.exact > 0 {
			mp.Lat, mp.Lon = mp.sumLat/float64(mp.exact), mp.sumLon/float64(mp.exact)
		}
		if mp.top != nil {
			mp.IPs = mp.top.sorted()
		}
		res.Points = append(res.Points, mp)
	}
	sort.Slice(res.Points, func(i, j int) bool {
		if res.Points[i].Attacks != res.Points[j].Attacks {
			return res.Points[i].Attacks > res.Points[j].Attacks
		}
		return res.Points[i].Key < res.Points[j].Key // 攻击次数相同时顺序固定：超出上限时每次截掉的是同一批
	})
	if len(res.Points) > 800 {
		res.Points = res.Points[:800]
	}
	s.mu.RLock()
	res.Outbound, res.OutTotal, res.OutNoCoord = s.outboundPoints(minLevel)
	s.mu.RUnlock()
	res.Countries, res.Provinces = sortedRegions(countries), sortedRegions(provinces)
	return res
}

// profileList 返回全部画像（读锁内复制指针数组，20 万个约 0.5ms），供分批扫描使用。
// 批间放锁时画像可能被更新或淘汰：被淘汰的画像不再有写者，读取它是安全的；统计按扫描时的状态。
func (s *Store) profileList() []*IPProfile {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.ipList) == len(s.ips) {
		return append([]*IPProfile(nil), s.ipList...)
	}
	list := make([]*IPProfile, 0, len(s.ips)) // 不一致时（测试直接写入 map）按 map 复制
	for _, p := range s.ips {
		list = append(list, p)
	}
	return list
}

// placeName 生成地点展示名，例如 "中国 广东省 深圳市"，省市相同（直辖市）时去重：
// "北京市 / 北京市"、"北京 / 北京市"、"北京市 / 北京" 都只保留一个。
func placeName(country, province, city string) string {
	parts := []string{country}
	for _, s := range []string{province, city} {
		last := parts[len(parts)-1]
		if s == "" || s == last || strings.HasPrefix(s, last) || s == strings.TrimSuffix(last, "市") {
			continue
		}
		parts = append(parts, s)
	}
	return strings.TrimSpace(strings.Join(parts, " "))
}

// SurfaceReport 是攻击面分析结果。
type SurfaceReport struct {
	Score             int            `json:"score"`
	Findings          []*Finding     `json:"findings"`
	DismissedFindings []*Finding     `json:"dismissed_findings,omitempty"`
	Services          []*Service     `json:"services"`
	Endpoints         []*Endpoint    `json:"endpoints"`
	EndpointTotal     int            `json:"endpoint_total"`
	FindingTotal      int            `json:"finding_total"`               // 待处置发现总数（接口只返回排在前面的一部分）
	FindingDismissed  int            `json:"finding_dismissed,omitempty"` // 已处置 / 消减的发现总数
	Hosts             []KV           `json:"hosts"`
	Tech              []KV           `json:"tech"`
	TopPorts          []KV           `json:"top_ports"`
	ExploitBlocked    int64          `json:"exploit_blocked"`
	ExploitPassed     int64          `json:"exploit_passed"`
	SeverityCount     map[string]int `json:"severity_count"`
}

var findingWeight = [...]int{0, 2, 5, 12, 25}

func (s *Store) surfaceScoreLocked() int {
	activeStats, _, _ := s.collectActiveAlertStatsLocked(false)
	clearedBefore := s.successClearedBeforeLocked()
	score := 0
	for _, f := range s.surf.Findings {
		if dis, _ := s.findingEffectiveDismissedLocked(f, activeStats, clearedBefore); dis {
			continue
		}
		score += findingWeight[f.effectiveSev()]
	}
	if s.surf.ExploitPassed > 20 && s.surf.ExploitBlocked == 0 {
		score += 10
	}
	if score > 100 {
		score = 100
	}
	return score
}

func (s *Store) Surface() *SurfaceReport {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sf := s.surf
	activeStats, _, _ := s.collectActiveAlertStatsLocked(false)
	clearedBefore := s.successClearedBeforeLocked()
	score := 0
	r := &SurfaceReport{
		ExploitBlocked: sf.ExploitBlocked, ExploitPassed: sf.ExploitPassed,
		EndpointTotal: len(sf.Endpoints), SeverityCount: map[string]int{},
	}
	for _, f := range sf.Findings {
		c := *f
		c.Severity = f.effectiveSev()
		if dis, linked := s.findingEffectiveDismissedLocked(f, activeStats, clearedBefore); dis {
			if linked {
				c.Status = FindingFixed
				c.StatusBy = "处置联动"
				c.StatusNote = "关联事件已关闭或疑似成功已核查消减"
				c.Linked = true
			}
			r.DismissedFindings = append(r.DismissedFindings, &c)
			continue
		}
		score += findingWeight[c.Severity]
		r.Findings = append(r.Findings, &c)
		r.SeverityCount[c.Severity.String()]++
	}
	if s.surf.ExploitPassed > 20 && s.surf.ExploitBlocked == 0 {
		score += 10
	}
	if score > 100 {
		score = 100
	}
	r.Score = score
	sort.Slice(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		return a.Count > b.Count
	})
	sort.Slice(r.DismissedFindings, func(i, j int) bool {
		a, b := r.DismissedFindings[i], r.DismissedFindings[j]
		if !a.StatusAt.Equal(b.StatusAt) {
			return a.StatusAt.After(b.StatusAt)
		}
		return a.ID < b.ID
	})
	r.FindingDismissed = len(r.DismissedFindings)
	if s.surf.ExploitPassed > 20 && s.surf.ExploitBlocked == 0 {
		r.Findings = append(r.Findings, &Finding{
			ID: "waf", Title: "未观测到 WAF 拦截", Category: "防护缺失", Severity: model.SevMedium, Asset: "全部站点",
			Evidence:    itoa(int(sf.ExploitPassed)) + " 次漏洞利用请求均未被拦截（无 403/406 等拦截响应）",
			Remediation: "部署 WAF（如 ModSecurity、云 WAF）或在 nginx 中配置基础拦截规则",
			Count:       sf.ExploitPassed,
		})
	}
	// 服务与入口各有上万个，页面只显示排在前面的：先按指针选出前 300 / 500 个，只复制选中的（topK），
	// 不再复制全部（含各自的 map）后整体排序。同分时按地址、路径排序，结果稳定。
	svSel := newTopK(300, func(a, b *Service) bool {
		if a.Exposed != b.Exposed {
			return a.Exposed
		}
		if a.Risk != b.Risk {
			return a.Risk > b.Risk
		}
		if a.Sources != b.Sources {
			return a.Sources > b.Sources
		}
		if a.DstIP != b.DstIP {
			return a.DstIP < b.DstIP
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Proto < b.Proto
	})
	for _, sv := range sf.Services {
		svSel.add(sv)
	}
	for _, sv := range svSel.sorted() {
		c := *sv
		r.Services = append(r.Services, &c)
	}
	hosts := map[string]int64{}
	epSel := newTopK(500, func(a, b *Endpoint) bool {
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Attacks != b.Attacks {
			return a.Attacks > b.Attacks
		}
		if a.Hits != b.Hits {
			return a.Hits > b.Hits
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		return a.Path < b.Path
	})
	for _, ep := range sf.Endpoints {
		if ep.Host != "-" { // 没有 Host 头、或 Host 是虚构的请求不列为站点
			hosts[ep.Host] += ep.Hits
		}
		epSel.add(ep)
	}
	for _, ep := range epSel.sorted() {
		c := *ep
		c.Methods, c.Status, c.Tech = copyMap(ep.Methods), copyMap(ep.Status), append([]string(nil), ep.Tech...)
		r.Endpoints = append(r.Endpoints, &c)
	}
	r.Hosts = topN(hosts, 50, ident)
	tech := map[string]int64{}
	for k, v := range sf.Tech {
		tech[k] = int64(v)
	}
	r.Tech = topN(tech, 0, ident)
	r.TopPorts = topN(sf.Ports, 15, func(p int) string {
		name, _ := serviceInfo(p)
		return itoa(p) + "/" + name
	})
	r.FindingTotal = len(r.Findings)
	return r
}

// Summary 返回单个 IP 的摘要。
func (s *Store) Summary(ip string) (AttackerSummary, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p := s.ips[ip]
	if p == nil {
		return AttackerSummary{}, false
	}
	return summarize(p), true
}

// AttackCount 返回来源已记录的攻击次数（不含只打标签的观察），没有记录时为 0。
func (s *Store) AttackCount(ip string) int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if p := s.ips[ip]; p != nil {
		return p.Attacks
	}
	return 0
}

// RegularUser 判断来源是否为站点的常客：Web 请求不少于 1000 次，攻击命中不到一成。
// 线上实例：员工出口地址的长连接重连、浏览器插件探测 /.git/HEAD 触发了几条告警，模型据此以 95% 置信度判为攻击，
// 自动确认后它的业务接口被学成“未知攻击”，一天多出上千条告警。漏洞扫描器的攻击命中通常占三成以上。
func (s *Store) RegularUser(ip string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p := s.ips[ip]
	return p != nil && p.WebReqs >= 1000 && p.Attacks*10 < p.WebReqs
}

// AttackerLike 判断来源的行为本身像攻击者：攻击命中不少于 20 次，且占其 Web 请求的三成以上
// （只有防火墙日志的来源，如端口扫描器，只看攻击次数）。模型的判断经核实误判较多时，只自动确认这样的来源。
func (s *Store) AttackerLike(ip string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p := s.ips[ip]
	return p != nil && p.Attacks >= 20 && (p.WebReqs == 0 || p.Attacks*10 >= p.WebReqs*3)
}

// Blocklist 返回达到指定等级的攻击者（不含内网地址），按评分降序。
func (s *Store) Blocklist(min model.Severity) []AttackerSummary {
	list, _ := s.Attackers(AttackerQuery{MinLevel: min, Sort: "score"})
	out := list[:0]
	for _, a := range list {
		if a.NetType == "内网" {
			continue
		}
		skip := false
		for _, t := range a.Tags {
			if strings.HasPrefix(t, "搜索引擎爬虫") {
				skip = true
			}
		}
		if !skip {
			out = append(out, a)
		}
	}
	return out
}
