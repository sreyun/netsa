package block

import (
	"sort"
	"time"
)

// 封禁效果确认：封禁生效后继续看日志。来源的请求仍然到达了业务（Web 访问成功、防火墙放行）说明执行端没有拦住
// （防火墙没有拉取名单、代理没有运行、规则顺序不对……），在封禁记录上标注“仍有访问”；请求被拒绝（403 / 444、
// 防火墙丢弃）则说明已拦截。这是只看单台设备的 WAF / 防火墙做不到的闭环。

// propagation 是封禁生效后、执行端拉取到名单之前的宽限时间：这段时间内的访问不计入
const propagation = 2 * time.Minute

// Effect 是一条封禁生效后观察到的访问。
type Effect struct {
	Blocked int64     `json:"blocked"` // 被拒绝的请求（已拦截）
	Leaked  int64     `json:"leaked"`  // 仍然到达业务的请求（没有拦住）
	Last    time.Time `json:"last,omitzero"`
}

// rebuildActiveLocked 重建生效中地址的快照（调用方持锁），供 Seen 在热路径上无锁查询。
func (m *Manager) rebuildActiveLocked() {
	set := make(map[string]uint64, 16)
	for _, it := range m.items {
		if it.Status == StatusActive {
			set[it.IP] = it.ID
		}
	}
	m.active.Store(&set)
}

// Blocked 判断地址当前是否在生效中的封禁名单里（无锁）。
func (m *Manager) Blocked(ip string) bool {
	if m.off() {
		return false
	}
	p := m.active.Load()
	if p == nil {
		return false
	}
	_, ok := (*p)[ip]
	return ok
}

// Seen 记录封禁生效后来源的一次访问：reached 表示请求到达了业务（没有被拦住）。
// 由流水线对每个事件调用：来源不在名单中时只是一次无锁的 map 查询。
func (m *Manager) Seen(ip string, at time.Time, reached bool) {
	if m.off() {
		return
	}
	p := m.active.Load()
	if p == nil {
		return
	}
	id, ok := (*p)[ip]
	if !ok {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	it := m.items[id]
	if it == nil || it.Status != StatusActive || at.Before(it.Decided.Add(propagation)) {
		return
	}
	if it.Effect == nil {
		it.Effect = &Effect{}
	}
	if reached {
		it.Effect.Leaked++
	} else {
		it.Effect.Blocked++
	}
	if at.After(it.Effect.Last) {
		it.Effect.Last = at
	}
	m.dirty = true
}

// Leaking 返回生效中、但仍有访问到达业务的封禁数。
func (m *Manager) Leaking() int {
	if m.off() {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, it := range m.items {
		if it.Status == StatusActive && it.Effect != nil && it.Effect.Leaked > 0 {
			n++
		}
	}
	return n
}

// ActiveItem 是生效中的一条封禁（执行代理同步用）。
type ActiveItem struct {
	IP      string
	Expires time.Time
}

// ActiveItems 返回生效中的封禁与到期时间，按地址排序。
func (m *Manager) ActiveItems() []ActiveItem {
	if m.off() {
		return nil
	}
	now := m.nowFunc()
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []ActiveItem
	for _, it := range m.items {
		if it.Status == StatusActive && !now.After(it.Expires) {
			out = append(out, ActiveItem{IP: it.IP, Expires: it.Expires})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

// StatusOf 返回指定 IP 当前最优先的封禁状态记录（生效中 > 待审批 > 近 24 小时观察记录），无记录时返回 nil。
func (m *Manager) StatusOf(ip string) *Item {
	if m == nil || ip == "" {
		return nil
	}
	now := m.nowFunc()
	m.mu.Lock()
	defer m.mu.Unlock()
	var best *Item
	rank := func(it *Item) int {
		switch it.Status {
		case StatusActive:
			if !now.After(it.Expires) {
				return 3
			}
		case StatusPending:
			return 2
		case StatusObserved:
			if now.Sub(it.Created) < observeDedup {
				return 1
			}
		}
		return 0
	}
	bestRank := 0
	for _, it := range m.items {
		if it.IP != ip {
			continue
		}
		r := rank(it)
		if r > bestRank || (r > 0 && r == bestRank && it.ID > best.ID) {
			best, bestRank = it, r
		}
	}
	if best == nil {
		return nil
	}
	cp := *best
	if best.Effect != nil {
		ef := *best.Effect
		cp.Effect = &ef
	}
	return &cp
}

// EffectTotals 汇总全部记录的封禁拦截请求数、仍有访问请求数以及生效中的自动封禁数（供 IPS 态势与监控指标使用）。
func (m *Manager) EffectTotals() (blockedHits, leakedHits int64, activeAuto int) {
	if m == nil {
		return 0, 0, 0
	}
	now := m.nowFunc()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, it := range m.items {
		if it.Effect != nil {
			blockedHits += it.Effect.Blocked
			leakedHits += it.Effect.Leaked
		}
		if it.Status == StatusActive && !now.After(it.Expires) && it.Auto {
			activeAuto++
		}
	}
	return blockedHits, leakedHits, activeAuto
}
