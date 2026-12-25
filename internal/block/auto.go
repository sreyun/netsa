package block

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 自动封禁：高置信度的攻击（有证据的成功利用、命中诱饵、暴力破解成功、已确认的攻击者再次攻击）不用等人审批。
//
// 自动封禁的代价是误封，所以默认关闭；开启时先用“观察”模式：只记录本来会封禁的地址，不下发，看一段时间确认
// 没有误封再切换为“执行”。执行模式下仍然有这些边界：保护名单、白名单与内网地址永不封禁；每条都有有效期；
// 每小时自动封禁的数量有上限，超过上限的只记录不执行（大规模扫描或检测异常时不会把半个互联网封掉）；
// 页面可以一键切回观察 / 关闭，并一键解除全部自动封禁。

// 自动封禁的模式。
const (
	ModeOff     = "off"     // 关闭
	ModeObserve = "observe" // 只记录本来会封禁的地址，不下发
	ModeEnforce = "enforce" // 直接生效
)

// StatusObserved 是观察模式下的记录：本来会封禁，没有下发。
const StatusObserved = "observed"

// 自动封禁的触发条件。
const (
	TriggerProven    = "proven_success"     // 有第二份证据的攻击成功
	TriggerDecoy     = "decoy"              // 命中诱饵
	TriggerBrute     = "bruteforce_success" // 暴力破解成功
	TriggerConfirmed = "confirmed_repeat"   // 已确认的攻击者再次发起高危攻击
	// 以下为专业 IPS 扩展触发条件（需在策略中显式勾选开启）
	TriggerSuspected = "suspected_success" // 疑似攻击成功（高危及以上）
	TriggerCritical  = "critical_alert"    // 严重级告警（如 WebShell、命令执行、反序列化）
	TriggerIntel     = "threat_intel"      // 高危威胁情报命中（远控、恶意软件、已知攻击源等）
	TriggerHighFreq  = "high_freq_attack"  // 滑动窗口内高频中高危攻击 / 爆破 / 扫描
)

// TriggerNames 是触发条件的说明。
var TriggerNames = map[string]string{
	TriggerProven:    "有证据的攻击成功",
	TriggerDecoy:     "命中诱饵",
	TriggerBrute:     "暴力破解成功",
	TriggerConfirmed: "已确认的攻击者再次攻击",
	TriggerSuspected: "疑似攻击成功（高危+）",
	TriggerCritical:  "严重级告警",
	TriggerIntel:     "高危威胁情报命中",
	TriggerHighFreq:  "高频攻击 / 爆破 / 扫描",
}

// AutoTriggers 是默认开启的高置信触发条件（留空时采用，防止误封）。
var AutoTriggers = []string{TriggerProven, TriggerDecoy, TriggerBrute, TriggerConfirmed}

// AllAutoTriggers 是全部可用触发条件（按展示顺序排列）。
var AllAutoTriggers = []string{
	TriggerProven, TriggerDecoy, TriggerBrute, TriggerConfirmed,
	TriggerSuspected, TriggerCritical, TriggerIntel, TriggerHighFreq,
}

const (
	defaultAutoTTL       = 24 * time.Hour
	defaultAutoPerHour   = 30
	defaultFreqWindow    = 5 * time.Minute
	defaultFreqThreshold = 10
	maxFreqIPs           = 4096
	// 观察模式下同一地址的记录在这段时间内只保留一条
	observeDedup = 24 * time.Hour
)

// AutoUser 是自动封禁在记录与审计中的操作人。
const AutoUser = "自动处置"

// AutoState 是自动封禁的当前设置。
type AutoState struct {
	Mode          string        `json:"mode"`
	TTL           time.Duration `json:"ttl"`
	MaxPerHour    int           `json:"max_per_hour"`
	Triggers      []string      `json:"triggers"`
	FreqWindow    time.Duration `json:"freq_window,omitempty"`
	FreqThreshold int           `json:"freq_threshold,omitempty"`
	FromUI        bool          `json:"from_ui"` // 来自页面设置（否则来自配置文件）
	Changed       time.Time     `json:"changed,omitzero"`
	ChangedBy     string        `json:"changed_by,omitempty"`
}

// AutoPolicy 是修改自动封禁策略的入参。
type AutoPolicy struct {
	Mode          string
	TTL           time.Duration
	MaxPerHour    int
	Triggers      []string
	FreqWindow    time.Duration
	FreqThreshold int
}

// TriggerMatch 表示一次告警命中的自动封禁候选条件。
type TriggerMatch struct {
	Trigger string
	Reason  string
}

// AutoStats 是最近一小时的自动封禁统计。
type AutoStats struct {
	LastHour  int `json:"last_hour"` // 最近一小时自动生效的封禁数
	Throttled int `json:"throttled"` // 超过每小时上限、只记录未执行的次数（本次启动以来）
	Observed  int `json:"observed"`  // 观察模式下记录的地址数（最近 24 小时）
}

// NormalizeMode 校验模式。
func NormalizeMode(s string) (string, error) {
	switch s = strings.ToLower(strings.TrimSpace(s)); s {
	case "", ModeOff:
		return ModeOff, nil
	case ModeObserve, ModeEnforce:
		return s, nil
	}
	return "", fmt.Errorf("自动封禁模式只能是 off（关闭）/ observe（观察）/ enforce（执行）：%q", s)
}

// NormalizeTriggers 校验触发条件；为空表示全部。
func NormalizeTriggers(list []string) ([]string, error) {
	if len(list) == 0 {
		return append([]string(nil), AutoTriggers...), nil
	}
	seen := map[string]bool{}
	var out []string
	for _, t := range list {
		t = strings.TrimSpace(t)
		if _, ok := TriggerNames[t]; !ok {
			return nil, fmt.Errorf("未知的自动封禁触发条件 %q（可选：%s）", t, strings.Join(AllAutoTriggers, "、"))
		}
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out, nil
}

// initAuto 按配置与页面保存的设置初始化自动封禁（New 中调用）。
func (m *Manager) initAuto() error {
	c := m.opt.Cfg.Auto
	mode, err := NormalizeMode(c.Mode)
	if err != nil {
		return fmt.Errorf("block.auto.mode: %w", err)
	}
	trig, err := NormalizeTriggers(c.Triggers)
	if err != nil {
		return fmt.Errorf("block.auto.triggers: %w", err)
	}
	st := AutoState{Mode: mode, TTL: c.TTL, MaxPerHour: c.MaxPerHour, Triggers: trig, FreqWindow: c.FreqWindow, FreqThreshold: c.FreqThreshold}
	if st.TTL <= 0 {
		st.TTL = defaultAutoTTL
	}
	if st.TTL > m.opt.Cfg.MaxTTL {
		st.TTL = m.opt.Cfg.MaxTTL
	}
	if st.MaxPerHour <= 0 {
		st.MaxPerHour = defaultAutoPerHour
	}
	if st.FreqWindow <= 0 {
		st.FreqWindow = defaultFreqWindow
	}
	if st.FreqThreshold <= 0 {
		st.FreqThreshold = defaultFreqThreshold
	}
	m.auto = st
	if p := m.autoPath(); p != "" {
		if data, err := os.ReadFile(p); err == nil {
			var saved AutoState
			if err := json.Unmarshal(data, &saved); err != nil {
				return fmt.Errorf("读取自动封禁设置 %s: %w", p, err)
			}
			if saved.Mode, err = NormalizeMode(saved.Mode); err != nil {
				return err
			}
			if saved.Triggers, err = NormalizeTriggers(saved.Triggers); err != nil {
				return err
			}
			if saved.TTL <= 0 || saved.TTL > m.opt.Cfg.MaxTTL {
				saved.TTL = st.TTL
			}
			if saved.MaxPerHour <= 0 {
				saved.MaxPerHour = st.MaxPerHour
			}
			if saved.FreqWindow <= 0 {
				saved.FreqWindow = st.FreqWindow
			}
			if saved.FreqThreshold <= 0 {
				saved.FreqThreshold = st.FreqThreshold
			}
			saved.FromUI = true
			m.auto = saved
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (m *Manager) autoPath() string {
	if m.opt.Path == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(m.opt.Path), "block-auto.json")
}

// Auto 返回自动封禁的当前设置与统计。
func (m *Manager) Auto() (AutoState, AutoStats) {
	if m == nil {
		return AutoState{Mode: ModeOff}, AutoStats{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.auto
	st.Triggers = append([]string(nil), st.Triggers...)
	now := m.nowFunc()
	stats := AutoStats{Throttled: m.throttled, LastHour: m.autoCountLocked(now)}
	for _, it := range m.items {
		if it.Status == StatusObserved && now.Sub(it.Created) < observeDedup {
			stats.Observed++
		}
	}
	return st, stats
}

// SetAuto 修改自动封禁设置（页面操作，管理员）。切换为关闭或观察时不解除已经生效的封禁，需要时用 ReleaseAuto。
func (m *Manager) SetAuto(mode string, ttl time.Duration, perHour int, triggers []string, user string) (AutoState, error) {
	return m.SetAutoPolicy(AutoPolicy{Mode: mode, TTL: ttl, MaxPerHour: perHour, Triggers: triggers}, user)
}

// SetAutoPolicy 修改自动封禁完整策略（含高频攻击滑动窗口与次数阈值）。
func (m *Manager) SetAutoPolicy(p AutoPolicy, user string) (AutoState, error) {
	if m == nil {
		return AutoState{}, ErrDisabled
	}
	mode, err := NormalizeMode(p.Mode)
	if err != nil {
		return AutoState{}, err
	}
	trig, err := NormalizeTriggers(p.Triggers)
	if err != nil {
		return AutoState{}, err
	}
	ttl := p.TTL
	if ttl <= 0 {
		ttl = defaultAutoTTL
	}
	m.mu.Lock()
	maxTTL := m.opt.Cfg.MaxTTL
	curWin, curThr := m.auto.FreqWindow, m.auto.FreqThreshold
	m.mu.Unlock()
	if ttl > maxTTL {
		return AutoState{}, fmt.Errorf("自动封禁时长不能超过封禁时长上限 %s", maxTTL)
	}
	if p.MaxPerHour <= 0 || p.MaxPerHour > 1000 {
		return AutoState{}, errors.New("每小时上限应在 1~1000 之间")
	}
	freqWin := p.FreqWindow
	if freqWin <= 0 {
		freqWin = curWin
	}
	if freqWin <= 0 {
		freqWin = defaultFreqWindow
	}
	if freqWin < time.Minute || freqWin > time.Hour {
		return AutoState{}, errors.New("高频攻击统计窗口应在 1 ~ 60 分钟之间")
	}
	freqThr := p.FreqThreshold
	if freqThr <= 0 {
		freqThr = curThr
	}
	if freqThr <= 0 {
		freqThr = defaultFreqThreshold
	}
	if freqThr < 3 || freqThr > 500 {
		return AutoState{}, errors.New("高频攻击触发次数应在 3 ~ 500 之间")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.auto.Mode
	m.auto = AutoState{
		Mode: mode, TTL: ttl, MaxPerHour: p.MaxPerHour, Triggers: trig,
		FreqWindow: freqWin, FreqThreshold: freqThr,
		FromUI: true, Changed: m.nowFunc(), ChangedBy: user,
	}
	if path := m.autoPath(); path != "" {
		data, _ := json.MarshalIndent(m.auto, "", " ")
		if err := os.WriteFile(path+".tmp", data, 0o600); err != nil {
			return m.auto, err
		}
		if err := os.Rename(path+".tmp", path); err != nil {
			return m.auto, err
		}
	}
	m.audit(user, fmt.Sprintf("自动封禁：%s → %s，时长 %s，每小时上限 %d，高频阈值 %d次/%s，触发条件 %s", modeName(old), modeName(mode), ttl, p.MaxPerHour, freqThr, freqWin, strings.Join(trig, "、")))
	return m.auto, nil
}

func modeName(m string) string {
	switch m {
	case ModeObserve:
		return "观察"
	case ModeEnforce:
		return "执行"
	}
	return "关闭"
}

// autoCountLocked 返回最近一小时自动生效的封禁数（调用方持锁）。
func (m *Manager) autoCountLocked(now time.Time) int {
	n := 0
	for _, it := range m.items {
		if it.Auto && it.Status != StatusObserved && now.Sub(it.Created) < time.Hour {
			n++
		}
	}
	return n
}

// AutoBlock 按自动封禁设置处理一次高置信度攻击：关闭时忽略；观察模式记录本来会封禁的地址；执行模式直接生效。
// 不能封禁的地址（内网、保护名单、白名单）、已经封禁或已记录的地址、未开启的触发条件都返回 nil。
// 由流水线的告警回调调用，只做内存操作与一次小文件写入（受每小时上限约束）。
func (m *Manager) AutoBlock(ip, trigger, reason string, incident uint64) *Item {
	if m.off() {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.auto
	if st.Mode == ModeOff || !contains(st.Triggers, trigger) {
		return nil
	}
	addr, err := m.check(ip)
	if err != nil {
		return nil
	}
	now := m.nowFunc()
	for _, it := range m.items {
		if it.IP != addr {
			continue
		}
		switch {
		case it.Status == StatusPending || it.Status == StatusActive:
			return nil
		case it.Status == StatusObserved && st.Mode == ModeObserve && now.Sub(it.Created) < observeDedup:
			return nil
		case it.Auto && (it.Status == StatusReleased) && now.Sub(it.Closed) < st.TTL:
			// 人工解除过的自动封禁：在一个封禁时长内不再自动封禁同一地址（解除通常意味着误封）
			return nil
		}
	}
	reason = clip(TriggerNames[trigger]+"："+reason, 500)
	if len(m.items) >= maxItems {
		m.pruneLocked()
	}
	m.next++
	it := &Item{ID: m.next, IP: addr, Reason: reason, IncidentID: incident, RequestedBy: AutoUser, TTL: st.TTL, Created: now, Auto: true, Trigger: trigger}
	switch {
	case st.Mode == ModeObserve:
		it.Status, it.Closed, it.Note = StatusObserved, now, "观察模式：本来会自动封禁，没有下发"
	case m.autoCountLocked(now) >= st.MaxPerHour:
		m.throttled++
		it.Status, it.Closed, it.Note = StatusObserved, now, fmt.Sprintf("超过每小时 %d 条的自动封禁上限，只记录未执行", st.MaxPerHour)
		if m.throttled == 1 || m.throttled%100 == 0 {
			log.Printf("[block] 自动封禁超过每小时 %d 条的上限，后续只记录不执行（累计 %d 次）", st.MaxPerHour, m.throttled)
		}
	default:
		it.Status, it.DecidedBy, it.Decided, it.Expires = StatusActive, AutoUser, now, now.Add(st.TTL)
		m.emit(event{Action: "block", ID: it.ID, IP: it.IP, Reason: it.Reason, Expires: it.Expires})
		m.rebuildActiveLocked()
	}
	m.items[it.ID] = it
	if err := m.saveLocked(); err != nil {
		log.Printf("[block] 保存封禁记录失败: %v", err)
	}
	if it.Status == StatusActive {
		m.audit(AutoUser, fmt.Sprintf("自动封禁 #%d %s，%s 到期（%s）", it.ID, it.IP, it.Expires.Format(time.DateTime), reason))
	}
	cp := *it
	return &cp
}

// AutoBlockAny 按优先级依次检查候选触发条件，命中第一个已开启的触发条件时执行自动封禁 / 观察记录。
func (m *Manager) AutoBlockAny(ip string, candidates []TriggerMatch, incident uint64) *Item {
	if m.off() || len(candidates) == 0 {
		return nil
	}
	m.mu.Lock()
	st := m.auto
	m.mu.Unlock()
	if st.Mode == ModeOff {
		return nil
	}
	for _, c := range candidates {
		if contains(st.Triggers, c.Trigger) {
			return m.AutoBlock(ip, c.Trigger, c.Reason, incident)
		}
	}
	return nil
}

// RecordAttack 记录外部攻击源一次中高危告警，用于 high_freq_attack（高频攻击 / 爆破 / 扫描）IPS 滑动窗口判定。
// 内网、白名单、保护名单地址直接忽略；窗口内达到阈值时返回 (累计次数, true) 并清空该地址的窗口缓冲。
func (m *Manager) RecordAttack(ip string, at time.Time) (int, bool) {
	if m.off() {
		return 0, false
	}
	addr, err := m.check(ip)
	if err != nil {
		return 0, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.auto.Mode == ModeOff || !contains(m.auto.Triggers, TriggerHighFreq) {
		return 0, false
	}
	if at.IsZero() {
		at = m.nowFunc()
	}
	win := m.auto.FreqWindow
	if win <= 0 {
		win = defaultFreqWindow
	}
	thr := m.auto.FreqThreshold
	if thr <= 0 {
		thr = defaultFreqThreshold
	}
	if m.freq == nil {
		m.freq = map[string][]time.Time{}
	}
	cut := at.Add(-win)
	if _, exists := m.freq[addr]; !exists && len(m.freq) >= maxFreqIPs {
		for k, ts := range m.freq {
			if len(ts) == 0 || ts[len(ts)-1].Before(cut) {
				delete(m.freq, k)
			}
		}
		if len(m.freq) >= maxFreqIPs {
			for k := range m.freq {
				delete(m.freq, k)
				break
			}
		}
	}
	ts := m.freq[addr]
	keep := ts[:0]
	for _, t := range ts {
		if !t.Before(cut) {
			keep = append(keep, t)
		}
	}
	keep = append(keep, at)
	if len(keep) >= thr {
		n := len(keep)
		delete(m.freq, addr)
		return n, true
	}
	m.freq[addr] = keep
	return len(keep), false
}

// ReleaseAuto 一键解除全部生效中的自动封禁，返回解除的条数。
func (m *Manager) ReleaseAuto(user, note string) int {
	if m == nil {
		return 0
	}
	if note == "" {
		note = "一键解除全部自动封禁"
	}
	return m.ReleaseWhere(func(it *Item) bool { return it.Auto }, user, note)
}

// ReleaseWhere 解除生效中、且 match 返回 true 的封禁，返回解除的条数。
func (m *Manager) ReleaseWhere(match func(*Item) bool, user, note string) int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now, n := m.nowFunc(), 0
	for _, it := range m.items {
		if it.Status != StatusActive || !match(it) {
			continue
		}
		it.Status, it.Closed, it.Note = StatusReleased, now, note
		m.emit(event{Action: "unblock", ID: it.ID, IP: it.IP})
		n++
	}
	if n > 0 {
		m.rebuildActiveLocked()
		if err := m.saveLocked(); err != nil {
			log.Printf("[block] 保存封禁记录失败: %v", err)
		}
		m.audit(user, fmt.Sprintf("解除 %d 条封禁（%s）", n, note))
	}
	return n
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}
