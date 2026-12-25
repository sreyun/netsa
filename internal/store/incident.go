package store

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"netsa/internal/model"
	"netsa/internal/risk"
)

// 事件处置状态。
const (
	IncOpen          = "open"           // 待处理
	IncInvestigating = "investigating"  // 处置中
	IncResolved      = "resolved"       // 已处置
	IncFalsePositive = "false_positive" // 误报
	IncIgnored       = "ignored"        // 忽略
)

// IncidentStatusLabel 是状态的中文名称。
var IncidentStatusLabel = map[string]string{IncOpen: "待处理", IncInvestigating: "处置中", IncResolved: "已处置", IncFalsePositive: "误报", IncIgnored: "忽略"}

// incidentSLA 是各等级事件的处置时限（从事件创建起）。
var incidentSLA = [...]time.Duration{7 * 24 * time.Hour, 72 * time.Hour, 24 * time.Hour, 4 * time.Hour, time.Hour}

// SLA 返回该等级事件的处置时限。
func SLA(s model.Severity) time.Duration { return incidentSLA[max(min(int(s), 4), 0)] }

// slaFor 返回事件的处置时限：涉及核心资产时按高一级的等级计算。
func slaFor(s model.Severity, assetLevel string) time.Duration {
	if assetLevel == "core" && s < model.SevCritical {
		s++
	}
	return SLA(s)
}

func assetRank(l string) int {
	switch l {
	case "core":
		return 3
	case "important":
		return 2
	case "normal":
		return 1
	}
	return 0
}

const (
	incidentGap   = 24 * time.Hour // 同一来源超过该时间没有新告警时，再出现的告警归入新事件
	maxIncidents  = 20000
	maxIncNotes   = 200
	maxIncTargets = 20
	maxIncRules   = 30
)

// IncidentNote 是一条处置记录。
type IncidentNote struct {
	Time   time.Time `json:"time"`
	User   string    `json:"user"`
	Action string    `json:"action,omitempty"` // 状态变化、指派等（系统生成的说明）
	Text   string    `json:"text,omitempty"`   // 处置人填写的备注
}

// Incident 是一个安全事件：同一来源在一段时间内的告警合并在一起处置。
type Incident struct {
	ID               uint64         `json:"id"`
	Key              string         `json:"key"` // 来源 IP
	Location         string         `json:"location,omitempty"`
	Severity         model.Severity `json:"severity"`
	Status           string         `json:"status"`
	Assignee         string         `json:"assignee,omitempty"`
	Alerts           int            `json:"alerts"`                       // 生成的告警条数（受 detect.alerts_per_rule 节流）
	Hits             int            `json:"hits"`                         // 命中次数：含被规则节流、未生成告警的重复命中
	Muted            int            `json:"muted"`                        // 其中未生成告警的命中数（Hits - Alerts）
	Success          int            `json:"success"`                      // 疑似攻击成功（只凭 2xx 或有证据）的告警数
	SuccessAt        map[int64]int  `json:"success_at,omitempty"`         // 按分钟记录的疑似成功命中数（用于联动消减近 60 分钟计数）
	DismissedEvicted int            `json:"dismissed_evicted,omitempty"`  // 已被人工核查且随后从告警环形缓冲区淘汰的疑似成功告警数
	DismissedMuted   int            `json:"dismissed_muted,omitempty"`    // 活跃事件全部可见疑似成功告警核查完毕时锁定的节流合并消减数
	DismissedMutedAt map[int64]int  `json:"dismissed_muted_at,omitempty"` // 上述锁定节流消减的按分钟分布
	Proven           int            `json:"proven,omitempty"`             // 其中有第二份证据（响应码之外）的告警数
	Categories       map[string]int `json:"categories"`
	Phases           map[string]int `json:"phases"`
	Rules            map[string]int `json:"rules"`       // 规则 → 命中次数（含被节流的重复命中）
	RuleAlerts       map[string]int `json:"rule_alerts"` // 规则 → 告警条数
	Targets          map[string]int `json:"targets"`
	Assets           map[string]int `json:"assets,omitempty"`      // 涉及的资产
	Feeds            map[string]int `json:"feeds,omitempty"`       // 命中的威胁情报源 → 次数（自学习据此统计情报源的准确率）
	AssetLevel       string         `json:"asset_level,omitempty"` // 涉及资产的最高重要性
	FirstSeen        time.Time      `json:"first_seen"`            // 首条告警的日志时间
	LastSeen         time.Time      `json:"last_seen"`
	Created          time.Time      `json:"created"` // 以下为系统时间
	Updated          time.Time      `json:"updated"`
	Due              time.Time      `json:"due"` // 处置截止时间
	Closed           time.Time      `json:"closed,omitempty"`
	Reminded         bool           `json:"reminded,omitempty"` // 已发送超时提醒
	Notes            []IncidentNote `json:"notes"`
	ClosedSev        model.Severity `json:"closed_severity,omitempty"` // 关闭时的最高等级：之后出现更高等级的告警时自动重新打开
	// AIFrom 是外部模型判为误报、等级被自动下调前的等级；为 0 表示没有下调
	AIFrom model.Severity `json:"ai_from,omitempty"`
	// GradeV 是事件按哪一版定级规则生成，用于升级时修正旧事件的等级
	GradeV int `json:"grade_v,omitempty"`
}

// ensureMaps 补全旧快照中缺失的字段。
func (i *Incident) ensureMaps() {
	for _, m := range []*map[string]int{&i.Categories, &i.Phases, &i.Rules, &i.Targets, &i.RuleAlerts} {
		if *m == nil {
			*m = map[string]int{}
		}
	}
	// 旧快照只有告警计数：命中数按告警数回填，保证 Hits >= Alerts
	if i.Hits < i.Alerts {
		i.Hits = i.Alerts
	}
	if i.Muted < 0 || i.Muted > i.Hits-i.Alerts {
		i.Muted = i.Hits - i.Alerts
	}
	if i.Notes == nil {
		i.Notes = []IncidentNote{}
	}
	if IncidentStatusLabel[i.Status] == "" {
		i.Status = IncOpen
	}
}

// touch 记录事件的更新时间，保证同一事件的更新时间严格递增：Windows 的系统时钟精度较粗，同一时刻的两次改动
// 时间相同，重放处置记录日志时会把分析员的改动当成“不比快照新”而丢弃。
func (i *Incident) touch(now time.Time) {
	if !now.After(i.Updated) {
		now = i.Updated.Add(time.Nanosecond)
	}
	i.Updated = now
}

// active 判断事件是否仍需处置。
func (i *Incident) active() bool { return i.Status == IncOpen || i.Status == IncInvestigating }

// IncidentView 是列表中的事件摘要。
type IncidentView struct {
	ID         uint64         `json:"id"`
	Key        string         `json:"key"`
	Title      string         `json:"title"`
	Location   string         `json:"location,omitempty"`
	Severity   model.Severity `json:"severity"`
	Status     string         `json:"status"`
	Assignee   string         `json:"assignee,omitempty"`
	Alerts     int            `json:"alerts"`
	Hits       int            `json:"hits"`
	Muted      int            `json:"muted"`
	Success    int            `json:"success"`
	Proven     int            `json:"proven,omitempty"`
	Categories []string       `json:"categories"`
	Phases     []string       `json:"phases"`
	FirstSeen  time.Time      `json:"first_seen"`
	LastSeen   time.Time      `json:"last_seen"`
	Created    time.Time      `json:"created"`
	Updated    time.Time      `json:"updated"`
	Due        time.Time      `json:"due"`
	Closed     time.Time      `json:"closed,omitempty"`
	Overdue    bool           `json:"overdue"`
	Assets     []string       `json:"assets,omitempty"`
	AssetLevel string         `json:"asset_level,omitempty"`
	Notes      int            `json:"notes"`
	AIFrom     model.Severity `json:"ai_from,omitempty"` // 模型判为误报前的等级，0 表示没有下调
}

// rankKeys 按计数从多到少（相同时按名称）返回前 n 个键。
// matches 判断事件是否匹配关键字（已转为小写）：逐个字段比较并短路，不排序、不拼接（全局搜索每次输入都会在读锁内
// 扫描全部事件）。关键字含空格时可能跨字段，按原来拼接后的文本比较。
func (i *Incident) matches(q string) bool {
	if strings.ContainsRune(q, ' ') {
		return strings.Contains(strings.ToLower(i.Key+" "+i.Location+" "+strings.Join(rankKeys(i.Categories, 50), " ")+" "+
			strings.Join(rankKeys(i.Assets, 50), " ")+" "+itoa(int(i.ID))), q)
	}
	if containsLower(i.Key, q) || containsLower(i.Location, q) || strings.Contains(itoa(int(i.ID)), q) {
		return true
	}
	for k := range i.Categories {
		if containsLower(k, q) {
			return true
		}
	}
	for k := range i.Assets {
		if containsLower(k, q) {
			return true
		}
	}
	return false
}

func rankKeys(m map[string]int, n int) []string {
	kv := make([]KV, 0, len(m))
	for k, v := range m {
		kv = append(kv, KV{Name: k, Value: int64(v)})
	}
	sort.Slice(kv, func(i, j int) bool {
		if kv[i].Value != kv[j].Value {
			return kv[i].Value > kv[j].Value
		}
		return kv[i].Name < kv[j].Name
	})
	out := []string{}
	for i := 0; i < len(kv) && i < n; i++ {
		out = append(out, kv[i].Name)
	}
	return out
}

func (i *Incident) view(now time.Time) IncidentView {
	cats := rankKeys(i.Categories, 4)
	title := i.Key
	switch {
	case len(i.Categories) > 1:
		title += " · " + cats[0] + " 等 " + itoa(len(i.Categories)) + " 类攻击"
	case len(cats) == 1:
		title += " · " + cats[0]
	}
	switch {
	case i.Proven > 0:
		title += "（有证据证明成功）"
	case i.Success > 0:
		title += "（疑似成功）"
	}
	var phases []string
	for _, ph := range phaseOrder {
		if i.Phases[ph] > 0 {
			phases = append(phases, ph)
		}
	}
	return IncidentView{ID: i.ID, Key: i.Key, Title: title, Location: i.Location, Severity: i.Severity, Status: i.Status, Assignee: i.Assignee,
		Alerts: i.Alerts, Hits: i.Hits, Muted: i.Muted, Success: i.Success, Proven: i.Proven, Categories: cats, Phases: phases, FirstSeen: i.FirstSeen, LastSeen: i.LastSeen,
		Created: i.Created, Updated: i.Updated, Due: i.Due, Closed: i.Closed, Overdue: i.active() && now.After(i.Due), AIFrom: i.AIFrom, Notes: len(i.Notes), Assets: rankKeys(i.Assets, 5), AssetLevel: i.AssetLevel}
}

// attachIncidentLocked 把告警归入事件（调用方持写锁），返回事件编号。
func (s *Store) attachIncidentLocked(a *model.Alert, p *IPProfile) uint64 {
	now := time.Now()
	inc := s.incidents[s.incByKey[a.SrcIP]]
	if inc != nil && (inc.Status == IncResolved || a.Time.Sub(inc.LastSeen) > incidentGap) {
		inc = nil // 已处置后再次出现、或长时间未活动后再次出现：作为新事件
	}
	if inc == nil {
		s.nextInc++
		inc = &Incident{ID: s.nextInc, Key: a.SrcIP, Severity: a.Severity, Status: IncOpen, Categories: map[string]int{}, Phases: map[string]int{},
			Rules: map[string]int{}, Targets: map[string]int{}, FirstSeen: a.Time, LastSeen: a.Time, Created: now, Updated: now,
			GradeV: gradeVersion,
			Due:    now.Add(slaFor(a.Severity, a.AssetLevel)), Notes: []IncidentNote{}, AssetLevel: a.AssetLevel}
		s.incidents[inc.ID] = inc
		s.incByKey[a.SrcIP] = inc.ID
		s.evictIncidentsLocked()
	}
	if p != nil && p.Geo != nil {
		inc.Location = p.Geo.Location()
	}
	inc.Alerts++
	inc.Hits++
	incBounded(&inc.RuleAlerts, a.RuleID, maxIncRules)
	if a.Result == model.ResultSuccess {
		inc.Success++
		inc.addSuccessAt(a.Time)
	}
	if a.Proven {
		inc.Proven++
	}
	incBounded(&inc.Categories, a.Category, 50)
	incBounded(&inc.Phases, a.Phase, 10)
	incBounded(&inc.Rules, a.RuleID, maxIncRules)
	incBounded(&inc.Targets, a.Target, maxIncTargets)
	if a.Asset != "" {
		incBounded(&inc.Assets, a.Asset, maxIncTargets)
	}
	if assetRank(a.AssetLevel) > assetRank(inc.AssetLevel) {
		inc.AssetLevel = a.AssetLevel
		if due := inc.Created.Add(slaFor(inc.Severity, inc.AssetLevel)); inc.active() && due.Before(inc.Due) {
			inc.Due, inc.Reminded = due, false
		}
	}
	if a.Time.Before(inc.FirstSeen) {
		inc.FirstSeen = a.Time
	}
	if a.Time.After(inc.LastSeen) {
		inc.LastSeen = a.Time
	}
	// 模型判为误报而下调的事件：出现成功利用、失陷迹象或比下调前更高的等级时，证据优先，撤销下调
	if inc.AIFrom != 0 && (a.Severity > inc.AIFrom || a.Proven || risk.CompromiseEvidence(a.Category)) {
		inc.restoreAI(now, "系统", "出现"+a.Severity.Label()+"告警「"+a.Name+"」")
	}
	if a.Severity > inc.Severity && inc.AIFrom == 0 {
		inc.Severity = a.Severity
		if inc.active() { // 等级升高后处置时限相应缩短
			if due := inc.Created.Add(slaFor(a.Severity, inc.AssetLevel)); due.Before(inc.Due) {
				inc.Due, inc.Reminded = due, false
			}
		} else if a.Severity > inc.ClosedSev {
			// 标记为误报 / 忽略的事件出现了更高等级的告警：自动重新打开
			inc.Notes = appendNote(inc.Notes, IncidentNote{Time: now, User: "系统", Action: "出现" + a.Severity.Label() + "告警「" + a.Name + "」，自动重新打开（原状态：" + IncidentStatusLabel[inc.Status] + "）"})
			inc.Status, inc.Closed, inc.Due, inc.Reminded = IncOpen, time.Time{}, now.Add(slaFor(a.Severity, inc.AssetLevel)), false
		}
	}
	inc.touch(now)
	return inc.ID
}

// incidentHit 是一次未生成告警的命中。事件内的攻击类型、阶段、目标、疑似成功、资产
// 全部按「命中」口径累计，避免同一个事件里同时出现告警口径与命中口径两套数字。
type incidentHit struct {
	rule, category, phase, target, result string
	proven                                bool
	asset                                 *model.AssetRef
	at                                    time.Time
	feeds                                 []string
}

// addFeeds 累计事件命中的情报源。
func (i *Incident) addFeeds(feeds []string) {
	for _, f := range feeds {
		incBounded(&i.Feeds, f, 20)
	}
}

// muteIncidentLocked 记录一次「命中但未生成告警」的重复命中（调用方持写锁）。
// 只有仍在处置中的事件才累计；已标记为误报或忽略的事件若在节流窗口内再次出现疑似成功命中，
// 将其同步计入已消减计数，避免大屏凭空出现无法核查的“幽灵”疑似成功数字。
func (s *Store) muteIncidentLocked(ip string, h incidentHit) {
	id, ok := s.incByKey[ip]
	if !ok {
		return
	}
	inc := s.incidents[id]
	if inc == nil {
		return
	}
	if !inc.active() {
		if h.result == model.ResultSuccess && (inc.Status == IncFalsePositive || inc.Status == IncIgnored) {
			s.dismissedSuccess++
			s.addDismissedBucketLocked(h.at.Unix()/60, 1)
		}
		return
	}
	inc.Hits++
	inc.Muted++
	inc.addFeeds(h.feeds)
	incBounded(&inc.Rules, h.rule, maxIncRules)
	incBounded(&inc.Targets, h.target, maxIncTargets)
	incBounded(&inc.Categories, h.category, 50)
	incBounded(&inc.Phases, h.phase, 10)
	if h.result == model.ResultSuccess {
		inc.Success++
		inc.addSuccessAt(h.at)
	}
	if h.proven {
		inc.Proven++
		if inc.AIFrom != 0 {
			inc.restoreAI(time.Now(), "系统", "出现有证据证明攻击成功的命中")
		}
	}
	if h.asset != nil {
		incBounded(&inc.Assets, h.asset.Name, maxIncTargets)
		if assetRank(h.asset.Level) > assetRank(inc.AssetLevel) {
			inc.AssetLevel = h.asset.Level
			if due := inc.Created.Add(slaFor(inc.Severity, inc.AssetLevel)); inc.active() && due.Before(inc.Due) {
				inc.Due, inc.Reminded = due, false
			}
		}
	}
	if h.at.After(inc.LastSeen) {
		inc.LastSeen = h.at
	}
	inc.touch(time.Now())
}

func appendNote(notes []IncidentNote, n IncidentNote) []IncidentNote {
	notes = append(notes, n)
	if len(notes) > maxIncNotes {
		notes = append([]IncidentNote(nil), notes[len(notes)-maxIncNotes:]...)
	}
	return notes
}

// evictIncidentsLocked 事件数超过上限时一次淘汰一成：先淘汰已关闭的，再按最后更新时间从早到晚淘汰
// （批量淘汰使大量新来源涌入时每条告警的摊还开销保持在常数级）。
func (s *Store) evictIncidentsLocked() {
	if len(s.incidents) <= maxIncidents {
		return
	}
	list := make([]*Incident, 0, len(s.incidents))
	for _, i := range s.incidents {
		list = append(list, i)
	}
	sort.Slice(list, func(a, b int) bool {
		if x, y := list[a], list[b]; x.active() != y.active() {
			return !x.active()
		}
		return list[a].Updated.Before(list[b].Updated)
	})
	for _, victim := range list[:len(list)-maxIncidents*9/10] {
		// 淘汰已关闭事件（或含已淘汰核查记录/锁定节流消减的活跃事件）前保留其消减计数，避免淘汰后大屏数字反弹
		if !victim.active() && victim.Success > 0 {
			s.dismissedSuccess += int64(victim.Success)
		} else if victim.active() && (victim.DismissedEvicted > 0 || victim.DismissedMuted > 0) {
			s.dismissedSuccess += int64(min(victim.DismissedEvicted+victim.DismissedMuted, victim.Success))
		}
		delete(s.incidents, victim.ID)
		if s.incByKey[victim.Key] == victim.ID {
			delete(s.incByKey, victim.Key)
		}
	}
}

// IncidentQuery 是事件查询条件。
type IncidentQuery struct {
	Status      string // open / investigating / resolved / false_positive / ignored；active 为待处理 + 处置中；closed 为其余；空为全部
	MinSeverity model.Severity
	Assignee    string
	Search      string
	Overdue     bool
	Limit       int
	Offset      int
}

// IncidentCounts 是各状态的事件数。
type IncidentCounts struct {
	Open          int `json:"open"`
	Investigating int `json:"investigating"`
	Resolved      int `json:"resolved"`
	FalsePositive int `json:"false_positive"`
	Ignored       int `json:"ignored"`
	Overdue       int `json:"overdue"`
	Total         int `json:"total"`
}

func (s *Store) incidentCountsLocked(now time.Time) IncidentCounts {
	var c IncidentCounts
	for _, i := range s.incidents {
		c.Total++
		switch i.Status {
		case IncOpen:
			c.Open++
		case IncInvestigating:
			c.Investigating++
		case IncResolved:
			c.Resolved++
		case IncFalsePositive:
			c.FalsePositive++
		case IncIgnored:
			c.Ignored++
		}
		if i.active() && now.After(i.Due) {
			c.Overdue++
		}
	}
	return c
}

// Incidents 查询事件：处置中的事件按超时、等级、更新时间排序，已关闭的按关闭时间倒序。
func (s *Store) Incidents(q IncidentQuery) ([]IncidentView, int, IncidentCounts) {
	now := time.Now()
	search := strings.ToLower(strings.TrimSpace(q.Search))
	s.mu.RLock()
	counts := s.incidentCountsLocked(now)
	all := make([]*Incident, 0, len(s.incidents))
	for _, i := range s.incidents {
		all = append(all, i)
	}
	s.mu.RUnlock()
	// 分批在读锁内筛选并复制排序键（批间放锁）：2 万个事件逐个比较关键字要近百毫秒；排序在锁外进行
	type cand struct {
		i               *Incident
		active, overdue bool
		sev             model.Severity
		updated         time.Time
		id              uint64
	}
	var list []cand
	for c := 0; c < len(all); c += incidentChunk {
		s.mu.RLock()
		for _, i := range all[c:min(c+incidentChunk, len(all))] {
			if s.incidents[i.ID] != i { // 批间已被淘汰
				continue
			}
			switch q.Status {
			case "":
			case "active":
				if !i.active() {
					continue
				}
			case "closed":
				if i.active() {
					continue
				}
			default:
				if i.Status != q.Status {
					continue
				}
			}
			if i.Severity < q.MinSeverity || q.Assignee != "" && i.Assignee != q.Assignee || q.Overdue && !(i.active() && now.After(i.Due)) {
				continue
			}
			if search != "" && !i.matches(search) {
				continue
			}
			list = append(list, cand{i: i, active: i.active(), overdue: i.active() && now.After(i.Due), sev: i.Severity, updated: i.Updated, id: i.ID})
		}
		s.mu.RUnlock()
	}
	sort.Slice(list, func(a, b int) bool {
		x, y := list[a], list[b]
		if x.active != y.active {
			return x.active
		}
		if x.active {
			if x.overdue != y.overdue {
				return x.overdue
			}
			if x.sev != y.sev {
				return x.sev > y.sev
			}
		}
		if !x.updated.Equal(y.updated) {
			return x.updated.After(y.updated)
		}
		return x.id > y.id
	})
	total := len(list)
	if q.Offset > 0 {
		list = list[min(q.Offset, len(list)):]
	}
	if q.Limit > 0 && len(list) > q.Limit {
		list = list[:q.Limit]
	}
	out := make([]IncidentView, len(list))
	for c := 0; c < len(list); c += incidentChunk / 8 { // 不分页（导出）时也分批生成，每个事件要复制几张表
		s.mu.RLock()
		for k := c; k < min(c+incidentChunk/8, len(list)); k++ {
			out[k] = list[k].i.view(now)
		}
		s.mu.RUnlock()
	}
	return out, total, counts
}

// incidentChunk 是分批筛选事件时每批的数量。
const incidentChunk = 2048

// IncidentDetail 是事件详情：事件信息、处置记录、相关告警与命中规则。
type IncidentDetail struct {
	IncidentView
	Notes     []IncidentNote `json:"notes_list"`
	Rules     []KV           `json:"rules"`
	Targets   []KV           `json:"targets"`
	Feeds     []string       `json:"feeds,omitempty"` // 命中的威胁情报源
	AlertList []*model.Alert `json:"alert_list"`      // 事件中仍保留在内存中的告警（最近 200 条）
	SLA       string         `json:"sla"`
}

// Incident 返回事件详情。
func (s *Store) Incident(id uint64) *IncidentDetail {
	s.mu.RLock()
	defer s.mu.RUnlock()
	i := s.incidents[id]
	if i == nil {
		return nil
	}
	d := &IncidentDetail{IncidentView: i.view(time.Now()), Notes: append([]IncidentNote{}, i.Notes...), AlertList: []*model.Alert{}, SLA: slaFor(i.Severity, i.AssetLevel).String()}
	for k, v := range i.Rules {
		name := incidentRuleName(k, s.ruleNames[k])
		if name == "" {
			name = k
		} else {
			name = k + " " + name
		}
		alerts, ok := i.RuleAlerts[k]
		if !ok {
			alerts = v // 旧快照没有 rule_alerts
		}
		d.Rules = append(d.Rules, KV{Name: name, Value: int64(v), Alerts: int64(alerts)})
	}
	sort.Slice(d.Rules, func(a, b int) bool { return d.Rules[a].Value > d.Rules[b].Value })
	d.Targets = topN(intMap(i.Targets), 10, ident)
	for f := range i.Feeds {
		d.Feeds = append(d.Feeds, f)
	}
	sort.Strings(d.Feeds)
	n := len(s.alerts)
	for k := 0; k < n && len(d.AlertList) < 200; k++ {
		idx := (s.alertHead - 1 - k + 2*n) % n
		if n < s.maxAlerts {
			idx = n - 1 - k
		}
		if a := s.alerts[idx]; a.IncidentID == id {
			d.AlertList = append(d.AlertList, s.alertViewLocked(a))
		}
	}
	return d
}

func intMap(m map[string]int) map[string]int64 {
	out := make(map[string]int64, len(m))
	for k, v := range m {
		out[k] = int64(v)
	}
	return out
}

// IncidentUpdate 是一次处置操作：修改状态、指派与 / 或填写备注（为空的字段不修改）。
type IncidentUpdate struct {
	// Mark 是系统动作的说明，写在处置记录最前面（如“已执行处置剧本”），不能由接口提交
	Mark     string  `json:"-"`
	Status   string  `json:"status"`
	Assignee *string `json:"assignee"`
	Note     string  `json:"note"`
	// RestoreAI 撤销模型判为误报造成的等级下调
	RestoreAI bool `json:"restore_ai,omitempty"`
}

// 处置错误。
var (
	ErrNoIncident = errors.New("事件不存在")
	ErrIncStatus  = errors.New("无效的事件状态")
	ErrIncEmpty   = errors.New("请选择状态、负责人或填写处置备注")
	ErrIncNote    = errors.New("处置备注不能超过 1000 个字符")
	ErrIncClose   = errors.New("标记为已处置、误报或忽略时请填写处置说明")
)

// UpdateIncidents 对一个或多个事件执行处置操作，返回更新后的事件。关闭事件（已处置 / 误报 / 忽略）必须填写说明。
func (s *Store) UpdateIncidents(ids []uint64, user string, u IncidentUpdate) ([]IncidentView, error) {
	u.Note = strings.TrimSpace(u.Note)
	if u.Status != "" && IncidentStatusLabel[u.Status] == "" {
		return nil, ErrIncStatus
	}
	if u.Status == "" && u.Assignee == nil && u.Note == "" && !u.RestoreAI {
		return nil, ErrIncEmpty
	}
	if utf8.RuneCountInString(u.Note) > 1000 {
		return nil, ErrIncNote
	}
	if (u.Status == IncResolved || u.Status == IncFalsePositive || u.Status == IncIgnored) && u.Note == "" {
		return nil, ErrIncClose
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	// 先确认全部事件存在再修改：批量处置中途遇到不存在（已被淘汰）的事件时，前面的事件不能已经被改掉，
	// 否则接口报错、研判反馈与审计都按失败处理，事件状态却已部分变更。重复的编号只处理一次
	var touched []*Incident
	list := make([]*Incident, 0, len(ids))
	seen := make(map[uint64]bool, len(ids))
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		i := s.incidents[id]
		if i == nil {
			return nil, ErrNoIncident
		}
		list = append(list, i)
	}
	var out []IncidentView
	for _, i := range list {
		restored := false
		if u.RestoreAI && i.AIFrom != 0 {
			i.restoreAI(now, user, "人工撤销")
			restored = true
		}
		var actions []string
		if u.Status != "" && u.Status != i.Status {
			actions = append(actions, "状态："+IncidentStatusLabel[i.Status]+" → "+IncidentStatusLabel[u.Status])
			wasActive := i.active()
			i.Status = u.Status
			switch {
			case !i.active():
				i.Closed, i.ClosedSev = now, i.Severity
			case !wasActive: // 重新打开
				i.Closed, i.Due, i.Reminded = time.Time{}, now.Add(slaFor(i.Severity, i.AssetLevel)), false
			}
			if u.Status == IncFalsePositive || u.Status == IncIgnored {
				if n := s.surf.retractSuccess(i.Key); n > 0 {
					actions = append(actions, fmt.Sprintf("撤销该来源 %d 条没有证据的疑似攻击成功记录", n))
				}
			}
			if i.Success > 0 {
				switch {
				case wasActive && !i.active():
					actions = append(actions, fmt.Sprintf("同步消减疑似攻击成功计数 %d 次", i.Success))
				case !wasActive && i.active():
					actions = append(actions, fmt.Sprintf("恢复疑似攻击成功计数 %d 次", i.Success))
				}
			}
		}
		if u.Assignee != nil && *u.Assignee != i.Assignee {
			a := strings.TrimSpace(*u.Assignee)
			if a == "" {
				actions = append(actions, "取消指派")
			} else {
				actions = append(actions, "指派给 "+a)
			}
			i.Assignee = a
		}
		if len(actions) == 0 && u.Note == "" {
			out = append(out, i.view(now))
			if restored { // 只撤销了模型的下调：同样写入处置记录日志，崩溃后不丢失
				touched = append(touched, i)
			}
			continue
		}
		if u.Mark != "" {
			actions = append([]string{u.Mark}, actions...)
		}
		i.Notes = appendNote(i.Notes, IncidentNote{Time: now, User: user, Action: strings.Join(actions, "；"), Text: u.Note})
		i.touch(now)
		out = append(out, i.view(now))
		touched = append(touched, i)
	}
	s.journalLocked(touched...)
	return out, nil
}

// TakeOverdue 返回新超时（尚未提醒）的事件并标记为已提醒，供后台任务推送超时提醒。
func (s *Store) TakeOverdue() []IncidentView {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []IncidentView
	for _, i := range s.incidents {
		if i.active() && !i.Reminded && now.After(i.Due) {
			i.Reminded = true
			out = append(out, i.view(now))
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Severity > out[b].Severity })
	return out
}

// IncidentPeriod 是一段时间内的事件处置统计（报表使用）。
type IncidentPeriod struct {
	Created       int            `json:"created"`        // 期间新建的事件
	Closed        int            `json:"closed"`         // 期间关闭的事件
	BySeverity    map[string]int `json:"by_severity"`    // 期间新建事件的等级分布
	ByStatus      map[string]int `json:"by_status"`      // 期间新建事件的当前状态
	FalsePositive int            `json:"false_positive"` // 期间关闭为误报的事件
	OnTime        int            `json:"on_time"`        // 在处置时限内关闭的事件
	MTTR          string         `json:"mttr,omitempty"` // 平均处置时长（创建到关闭）
	SLARate       float64        `json:"sla_rate"`       // 按时关闭率（0~1，没有关闭的事件时为 -1）
	OpenNow       int            `json:"open_now"`       // 当前仍未关闭的事件
	OverdueNow    int            `json:"overdue_now"`
	Top           []IncidentView `json:"top"` // 期间等级最高的事件
}

// IncidentStats 返回 [from, to) 期间的事件处置统计。
func (s *Store) IncidentStats(from, to time.Time) IncidentPeriod {
	now := time.Now()
	st := IncidentPeriod{BySeverity: map[string]int{}, ByStatus: map[string]int{}, SLARate: -1}
	var total time.Duration
	var top []*Incident
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, i := range s.incidents {
		if i.active() {
			st.OpenNow++
			if now.After(i.Due) {
				st.OverdueNow++
			}
		}
		if !i.Created.Before(from) && i.Created.Before(to) {
			st.Created++
			st.BySeverity[i.Severity.String()]++
			st.ByStatus[i.Status]++
			top = append(top, i)
		}
		if !i.active() && !i.Closed.Before(from) && i.Closed.Before(to) {
			st.Closed++
			total += i.Closed.Sub(i.Created)
			if !i.Closed.After(i.Due) {
				st.OnTime++
			}
			if i.Status == IncFalsePositive {
				st.FalsePositive++
			}
		}
	}
	if st.Closed > 0 {
		st.MTTR = (total / time.Duration(st.Closed)).Round(time.Minute).String()
		st.SLARate = float64(st.OnTime) / float64(st.Closed)
	}
	sort.Slice(top, func(a, b int) bool {
		if top[a].Severity != top[b].Severity {
			return top[a].Severity > top[b].Severity
		}
		return top[a].Alerts > top[b].Alerts
	})
	for k := 0; k < len(top) && k < 10; k++ {
		st.Top = append(st.Top, top[k].view(now))
	}
	return st
}

// incidentRuleName 返回事件中展示的规则名称。这几条规则一个 ID 覆盖多个端口，名称却带具体端口，
// 按 ID 汇总时只能显示最后一次的端口（目标都是 5432 却显示 MySQL），因此去掉端口。
func incidentRuleName(id, name string) string {
	switch id {
	case "fw-riskport":
		return "高危服务端口探测"
	case "fw-iot":
		return "IoT僵尸网络端口探测"
	case "bhv-fwbrute":
		return "端口暴力破解"
	}
	return name
}

// restoreAI 撤销模型判为误报造成的等级下调。调用方持写锁。
func (i *Incident) restoreAI(now time.Time, user, why string) {
	from := i.AIFrom
	i.AIFrom = 0
	if from <= i.Severity {
		i.touch(now) // 记录已经变化（AIFrom 清零）：更新时间要比快照里的新，重放日志时才会采用
		return
	}
	i.Severity = from
	if i.active() {
		if due := i.Created.Add(slaFor(from, i.AssetLevel)); due.Before(i.Due) {
			i.Due, i.Reminded = due, false
		}
	}
	i.Notes = appendNote(i.Notes, IncidentNote{Time: now, User: user, Action: "撤销模型的等级下调，恢复为" + from.Label() + "（" + why + "）"})
	i.touch(now)
}

// AIDowngrade 在外部模型把事件判为误报时把等级下调一级，处置时限随之放宽，事件仍保留待分析员确认。
//
// 送给模型的日志内容可能被攻击者控制，因此只用于没有实证的事件：有疑似成功或失陷迹象、已是严重、
// 涉及核心资产的事件一律不下调；之后出现相应证据时自动撤销。返回下调前的等级与是否下调。
func (s *Store) AIDowngrade(id uint64, reason string) (model.Severity, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.incidents[id]
	if i == nil || !i.active() || i.AIFrom != 0 || i.Proven > 0 || i.AssetLevel == "core" || i.Severity < model.SevMedium || i.Severity > model.SevHigh {
		return 0, false
	}
	for c := range i.Categories {
		if risk.CompromiseEvidence(c) {
			return 0, false
		}
	}
	from, now := i.Severity, time.Now()
	i.AIFrom, i.Severity = from, from-1
	i.Due, i.Reminded = i.Created.Add(slaFor(i.Severity, i.AssetLevel)), false
	defer s.journalLocked(i)
	i.Notes = appendNote(i.Notes, IncidentNote{Time: now, User: "系统", Action: "等级由" + from.Label() + "下调为" + i.Severity.Label() + "：" + reason + "；出现成功利用或更高等级的告警时自动恢复，也可人工撤销"})
	i.touch(now)
	return from, true
}

// gradeVersion 是当前的定级规则版本。版本 1 起，只有响应码的“疑似成功”最高为高危。
const gradeVersion = 1

// migrateGrade 修正旧版本生成的待处理事件：旧规则只凭 2xx 就判严重，而且没有记录证据。
// 除了失陷迹象类事件，都先回落到高危；之后出现有证据的告警时会升回严重。已关闭的事件保持原样。
func (i *Incident) migrateGrade(now time.Time) {
	if i.GradeV >= gradeVersion {
		return
	}
	i.GradeV = gradeVersion
	if !i.active() || i.Severity < model.SevCritical {
		return
	}
	for c := range i.Categories {
		if risk.CompromiseEvidence(c) {
			return
		}
	}
	i.Severity = model.SevHigh
	i.Due, i.Reminded = i.Created.Add(slaFor(i.Severity, i.AssetLevel)), false
	i.Notes = appendNote(i.Notes, IncidentNote{Time: now, User: "系统", Action: "定级规则升级：严重需要响应码之外的证据，等级由严重调整为高危；出现有证据的告警时自动升回"})
	i.touch(now)
}

// ---------------- 自学习纠错回溯与自动归档 ----------------

// escalatedByAuto 判断告警是否因来源被自动确认为攻击源而升级过一级（旧版本没有 Learned 字段，按证据中的说明识别）。
func escalatedByAuto(a *model.Alert) bool {
	if a.Learned > 0 {
		return !strings.Contains(a.Evidence, "曾被分析员确认为攻击")
	}
	return strings.Contains(a.Evidence, "已被自动确认为攻击源") && strings.Contains(a.Evidence, "等级上调一级")
}

// 回溯时对一条告警的处理：整条撤销（不计入事件等级）、撤销其中的一级升级。
const (
	retractNone = iota
	retractFull
	retractEsc
)

// Retract 在自学习撤销了自己学到的东西之后，回溯修正仍在处置的事件（返回调整的事件数）：
//   - rule 非空：观察规则被停用（被业务接口的轮询触发、或管理员停用），它生成的告警标记为已撤销、不再计入事件等级；
//   - ip 非空：只凭模型判断确认的攻击源被撤销（站点常客），该来源因此升级过一级的告警按原等级计算。
//
// 事件等级按保留的告警重新计算，只会下调；全部告警都被撤销的事件标为误报（之后出现更高等级的告警会自动重新打开）。
// 告警已被淘汰、无从核对的事件不动；被模型下调过的事件以下调记录为准，不重复调整。
// 停用的规则同时不再计入攻击源评分与总览排行（见 ExcludeRule）。
func (s *Store) Retract(rule, ip, why string) int {
	if rule == "" && ip == "" {
		return 0
	}
	if rule != "" {
		s.ExcludeRule(rule, true)
	}
	return s.retractWhere(why, func(a *model.Alert) int {
		switch {
		case rule != "" && a.RuleID == rule:
			return retractFull
		case ip != "" && a.SrcIP == ip && escalatedByAuto(a):
			return retractEsc
		}
		return retractNone
	})
}

// ExcludeRule 设置规则的命中是否计入攻击源评分与总览排行，返回等级发生变化的攻击源数。
// 停用的自学习观察规则被判定为误报（如业务轮询）：它累计的命中保留在原始统计中，但不再抬高攻击源的评分与等级，
// 也不出现在高频规则与攻击类型排行里；规则重新启用后恢复计入。幂等。
func (s *Store) ExcludeRule(rule string, on bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.excludeRuleLocked(rule, on)
}

func (s *Store) excludeRuleLocked(rule string, on bool) int {
	if rule == "" || s.excluded[rule] == on {
		return 0
	}
	if on {
		s.excluded[rule] = true
		if _, ok := s.ruleMeta[rule]; !ok && strings.HasPrefix(rule, "learn-") {
			// 告警已全部淘汰、快照里也没有记录：自学习观察规则的类型与阶段是固定的
			s.ruleMeta[rule] = ruleMeta{Category: "未知攻击（自学习）", Phase: model.PhaseExploit}
		}
	} else {
		delete(s.excluded, rule)
	}
	changed := 0
	for _, p := range s.ips {
		if p.Rules[rule] <= 0 {
			continue
		}
		s.markDirty(p)
		old := p.Level
		was, now := p.retractedOnly, retractedOnlyOf(p, s.excluded)
		if now && !was {
			// 全部命中都来自停用的规则：不再算作攻击源。按原等级移出统计，再重算评分
			s.agg.remove(p)
			p.retractedOnly = true
			s.retracted[p.IP] = true
		}
		p.recompute(s.excluded, s.ruleMeta)
		if was && !now { // 规则重新启用：恢复为攻击源，按新等级计入统计
			p.retractedOnly = false
			delete(s.retracted, p.IP)
			s.agg.add(p)
		} else {
			s.agg.setLevel(p, old)
		}
		if p.Level != old {
			changed++
		}
	}
	return changed
}

// RetractLegacyCC 修正旧版本把长连接 / 轮询传输（SockJS xhr_send、SSE、WebSocket 降级）上的消息请求判成的 CC 告警
// （启动时调用，幂等）：页面实时通道每条消息一个请求，聊天类业务一分钟几百次是正常的。
func (s *Store) RetractLegacyCC() int {
	return s.retractWhere("长连接 / 轮询传输（SockJS、SSE、WebSocket 降级）上的高频请求是页面实时通道的消息请求，旧版本判为 CC 攻击",
		func(a *model.Alert) int {
			if a.RuleID == "bhv-cc" && a.Severity > model.SevLow && longLivedTarget(a.Target) {
				return retractFull
			}
			return retractNone
		})
}

// retractWhere 按 match 撤销告警（或其中的升级）并重新计算涉及的、仍在处置的事件的等级。
// 告警按下标收集，标记撤销时写入副本（写时复制）：事件详情、攻击源详情在解锁后序列化的仍是原来的告警对象，不会读写冲突。
func (s *Store) retractWhere(why string, match func(*model.Alert) int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	byInc := map[uint64][]int{}
	for _, a := range s.alerts {
		if a != nil && a.IncidentID != 0 && match(a) != retractNone {
			byInc[a.IncidentID] = nil // 先记下涉及的事件，下面再收集它们的全部告警
		}
	}
	if len(byInc) == 0 {
		return 0
	}
	for idx, a := range s.alerts {
		if a != nil {
			if _, ok := byInc[a.IncidentID]; ok {
				byInc[a.IncidentID] = append(byInc[a.IncidentID], idx)
			}
		}
	}
	now := time.Now()
	n := 0
	for id, list := range byInc {
		// 告警的撤销标记与事件状态无关：已关闭、被模型调整过的事件里的告警同样标记，
		// 告警列表、攻击源详情里才不会一部分显示“已撤销”、一部分不显示
		marked, sev, kept := 0, model.SevInfo, 0
		for _, idx := range list {
			a := s.alerts[idx]
			switch match(a) {
			case retractFull: // 此前只撤销了升级的告警同样改为整条撤销
				if a.Retracted == "" || strings.HasPrefix(a.Retracted, escPrefix) {
					s.markAlertLocked(idx, why)
					marked++
				}
			case retractEsc:
				if a.Retracted == "" {
					s.markAlertLocked(idx, escPrefix+why)
					marked++
				}
			}
			if as, ok := countedSev(s.alerts[idx]); ok {
				kept++
				sev = max(sev, as)
			}
		}
		inc := s.incidents[id]
		if inc == nil || !inc.active() || inc.AIFrom != 0 {
			continue
		}
		// 只按这一次新撤销的告警调整：启动时重放的纠错不再把分析员重新打开的事件又关掉
		if marked == 0 {
			continue
		}
		// 事件更早的告警已被淘汰、无从核对：只标记保留的告警，不下调、不关闭。按残缺的告警重算，
		// 会把高危告警已被淘汰的事件下调或标为误报（如有证据的成功利用之后，只剩下观察规则的告警）
		if len(list) < inc.Alerts {
			continue
		}
		if kept > 0 && sev >= inc.Severity || kept == 0 && inc.Proven > 0 {
			continue
		}
		old := inc.Severity
		if kept == 0 {
			inc.Status, inc.Closed, inc.ClosedSev = IncFalsePositive, now, old
			inc.Notes = appendNote(inc.Notes, IncidentNote{Time: now, User: "自学习", Action: "自学习纠错：" + why + "，事件的告警全部撤销，标为误报（之后出现更高等级的告警会自动重新打开）"})
		} else {
			inc.Severity = sev
			inc.Due, inc.Reminded = inc.Created.Add(slaFor(sev, inc.AssetLevel)), false
			inc.Notes = appendNote(inc.Notes, IncidentNote{Time: now, User: "自学习", Action: "自学习纠错：" + why + "，事件等级由" + old.Label() + "调整为" + sev.Label() + "，处置时限相应放宽"})
		}
		inc.touch(now)
		n++
	}
	return n
}

// escPrefix 是“只撤销其中一级升级”的撤销说明前缀：告警按原等级计入事件，而不是整条撤销。
const escPrefix = "升级已撤销："

// markAlertLocked 写时复制地修改告警的撤销说明（reason 为空表示恢复）：事件详情、攻击源详情在解锁后序列化的
// 仍是原来的告警对象，不会读写冲突。攻击源详情里的最近告警同样换成副本。调用方持写锁。
func (s *Store) markAlertLocked(idx int, reason string) {
	old := s.alerts[idx]
	c := *old
	c.Retracted = reason
	s.alerts[idx] = &c
	if p := s.ips[old.SrcIP]; p != nil {
		s.markDirty(p)
		for k, r := range p.Recent {
			if r == old {
				p.Recent[k] = &c
			}
		}
	}
}

// countedSev 返回告警计入事件等级的值：整条撤销的不计入（ok 为 false），撤销了升级的按原等级。
func countedSev(a *model.Alert) (model.Severity, bool) {
	switch {
	case a.Retracted == "":
		return a.Severity, true
	case strings.HasPrefix(a.Retracted, escPrefix):
		return max(a.Severity-1, model.SevInfo), true
	}
	return 0, false
}

// closedByRetract 判断事件是否因自学习纠错撤销了全部告警而被标为误报（之后没有人工处理过）。
func closedByRetract(i *Incident) bool {
	if i.Status != IncFalsePositive || len(i.Notes) == 0 {
		return false
	}
	n := i.Notes[len(i.Notes)-1]
	return n.User == "自学习" && strings.HasPrefix(n.Action, "自学习纠错：") && strings.Contains(n.Action, "标为误报")
}

// Restore 撤销自学习的纠错（返回调整的事件数），与 Retract 对称，纠错本身也可以被纠正：
//   - rule 非空：管理员重新启用了被停用的观察规则，它生成的告警恢复计入事件等级；
//   - ip 非空：被撤销自动确认（站点常客）的来源之后出现了攻击的客观证据（成功利用、回连、诱饵），
//     它因自动确认升级过一级的告警恢复为升级后的等级。
//
// 事件等级只会上调；因纠错全部撤销而标为误报、之后没有人工处理过的事件重新打开（仍是该来源当前的事件时）。
// 分析员已经关闭的事件保持原状，只清除告警上的撤销标记；被模型下调过的事件以下调记录为准。
func (s *Store) Restore(rule, ip, why string) int {
	if rule == "" && ip == "" {
		return 0
	}
	match := func(a *model.Alert) bool {
		if a == nil || a.Retracted == "" || a.IncidentID == 0 {
			return false
		}
		esc := strings.HasPrefix(a.Retracted, escPrefix)
		return rule != "" && a.RuleID == rule && !esc || ip != "" && a.SrcIP == ip && esc
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.excludeRuleLocked(rule, false) // 重新启用的规则恢复计入攻击源评分与排行
	byInc := map[uint64][]int{}
	for _, a := range s.alerts {
		if match(a) {
			byInc[a.IncidentID] = nil
		}
	}
	if len(byInc) == 0 {
		return 0
	}
	for idx, a := range s.alerts {
		if a != nil {
			if _, ok := byInc[a.IncidentID]; ok {
				byInc[a.IncidentID] = append(byInc[a.IncidentID], idx)
			}
		}
	}
	now := time.Now()
	var touched []*Incident
	for id, list := range byInc {
		for _, idx := range list {
			if match(s.alerts[idx]) {
				s.markAlertLocked(idx, "")
			}
		}
		inc := s.incidents[id]
		if inc == nil || inc.AIFrom != 0 {
			continue
		}
		reopen := closedByRetract(inc) && s.incByKey[inc.Key] == inc.ID
		if !inc.active() && !reopen {
			continue
		}
		sev, kept := model.SevInfo, 0
		for _, idx := range list {
			if as, ok := countedSev(s.alerts[idx]); ok {
				kept++
				sev = max(sev, as)
			}
		}
		if kept == 0 {
			continue
		}
		old := inc.Severity
		switch {
		case reopen:
			inc.Status, inc.Closed, inc.ClosedSev = IncOpen, time.Time{}, 0
			inc.Severity = sev
			inc.Due, inc.Reminded = now.Add(slaFor(sev, inc.AssetLevel)), false
			inc.Notes = appendNote(inc.Notes, IncidentNote{Time: now, User: "自学习", Action: "撤销自学习纠错：" + why + "，告警重新计入，事件重新打开（" + sev.Label() + "）"})
		case sev > old:
			inc.Severity = sev
			if due := inc.Created.Add(slaFor(sev, inc.AssetLevel)); due.Before(inc.Due) {
				inc.Due, inc.Reminded = due, false
			}
			inc.Notes = appendNote(inc.Notes, IncidentNote{Time: now, User: "自学习", Action: "撤销自学习纠错：" + why + "，事件等级由" + old.Label() + "恢复为" + sev.Label()})
		default:
			continue
		}
		inc.touch(now)
		touched = append(touched, inc)
	}
	s.journalLocked(touched...) // 恢复很少发生且不能从日志重新推导，与人工处置一样先落盘
	return len(touched)
}

// archivePhases 是自动归档允许的攻击阶段：只有侦察与口令尝试、没有越过这一步的事件。
var archivePhases = map[string]bool{"recon": true, "credential": true}

// AutoArchive 自动归档已经结束的低风险事件（返回归档的事件）：只有侦察（端口扫描、目录扫描、漏洞探测）与口令尝试、
// 没有疑似成功、中危及以下、不涉及核心资产、没有指派也没有人工备注，且 idle 时间内没有新的活动。
// 互联网上的背景扫描每天产生大量这样的事件，待处置列表被它们淹没后，真正需要处置的事件反而被忽略。
// 归档为“已处置”并写明原因；之后同一来源再出现会作为新事件，不会被归档吞掉。
func (s *Store) AutoArchive(now time.Time, idle time.Duration) []IncidentView {
	if idle <= 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []IncidentView
	for _, inc := range s.incidents {
		if !inc.active() || inc.Assignee != "" || inc.Success > 0 || inc.Proven > 0 || max(inc.Severity, inc.AIFrom) > model.SevMedium || // 模型下调过的按下调前的等级：模型的结论不触发自动处置

			assetRank(inc.AssetLevel) >= assetRank("core") || now.Sub(inc.LastSeen) < idle || len(inc.Phases) == 0 {
			continue
		}
		ok := true
		for ph, c := range inc.Phases {
			if c > 0 && !archivePhases[ph] {
				ok = false
				break
			}
		}
		for _, nt := range inc.Notes {
			// 模型备注的作者固定写作“AI（模型名）”：账号名不含全角括号，AIden 这类账号的备注照样算人工处理
			if nt.User != "系统" && nt.User != "自学习" && !strings.HasPrefix(nt.User, "AI（") {
				ok = false // 有人处理过（写了备注、改过状态或指派）；系统说明与 AI 研判记录不算
				break
			}
		}
		if !ok {
			continue
		}
		days := int(idle.Hours() / 24)
		inc.Status, inc.Closed, inc.ClosedSev = IncResolved, now, inc.Severity
		inc.Notes = appendNote(inc.Notes, IncidentNote{Time: now, User: "自学习", Action: fmt.Sprintf("自动归档：只有侦察或口令尝试、没有疑似成功、%s，且 %d 天没有新的活动；同一来源之后再出现会作为新事件", inc.Severity.Label(), days)})
		inc.touch(now)
		out = append(out, inc.view(now))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
