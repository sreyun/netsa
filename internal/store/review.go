package store

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"netsa/internal/model"
)

// 疑似成功告警的人工核查 / 消减结论。
const (
	ReviewExcluded      = "excluded"       // 复核排除（如响应为兜底页、参数被忽略，攻击未实际成功）
	ReviewFalsePositive = "false_positive" // 误报（业务正常流量误判）
	ReviewResolved      = "resolved"       // 确认处置（已排查、封禁或修复）
)

// AlertReviewLabel 是告警核查结论的中文名称。
var AlertReviewLabel = map[string]string{
	ReviewExcluded:      "复核排除",
	ReviewFalsePositive: "误报",
	ReviewResolved:      "已处置",
}

// 告警核查错误。
var (
	ErrNoAlert         = errors.New("告警不存在或已超出内存保留范围")
	ErrNotSuccessAlert = errors.New("仅支持对研判结果为“疑似成功”的告警执行消减处置")
	ErrAlertReview     = errors.New("无效的核查结论")
	ErrAlertReviewNote = errors.New("核查说明不能超过 500 个字符")
	ErrNoClearRecord   = errors.New("未找到对应的核销记录")
)

// AlertReviewUpdate 是一次疑似成功告警核查 / 消减操作。Review 为空表示撤销消减、恢复待核查。
type AlertReviewUpdate struct {
	Review       string `json:"review"`
	Note         string `json:"note"`
	LinkIncident bool   `json:"link_incident"`
}

// SuccessClearRecord 记录一次「全部消减 / 批量核销疑似成功」操作，支持审计查看与一键完整撤销。
type SuccessClearRecord struct {
	ID            uint64            `json:"id"`
	Time          time.Time         `json:"time"`
	User          string            `json:"user"`
	Review        string            `json:"review"`
	Note          string            `json:"note,omitempty"`
	Residual      int64             `json:"residual"`                 // 除明细与关闭事件外额外核销的历史/节流残留计数
	Alerts        int               `json:"alerts"`                   // 本次同步核查的告警条数
	Incidents     int               `json:"incidents,omitempty"`      // 本次联动关闭的事件数
	AlertIDs      []uint64          `json:"alert_ids,omitempty"`      // 本次核查的告警 ID（撤销时恢复）
	IncidentIDs   []uint64          `json:"incident_ids,omitempty"`   // 本次联动关闭的事件 ID（撤销时重新打开）
	PrevStatuses  map[uint64]string `json:"prev_statuses,omitempty"`  // 联动关闭前各事件原状态
	Buckets       map[int64]int64   `json:"buckets,omitempty"`        // 本次按真实分钟桶核销的近期计数
	ClearedBefore time.Time         `json:"cleared_before,omitempty"` // 全局核销时的日志时间水位（用于消减陈年失陷发现）
	Undone        bool              `json:"undone,omitempty"`
}

// AlertReviewResult 返回受影响的告警、联动更新后的事件以及最新大屏计数。
type AlertReviewResult struct {
	Alerts          []*model.Alert `json:"alerts"`
	Incidents       []IncidentView `json:"incidents,omitempty"`
	ReviewedCount   int            `json:"reviewed_count"`
	ResidualCleared int64          `json:"residual_cleared,omitempty"`
	ClearID         uint64         `json:"clear_id,omitempty"`
	SuccessPending  int64          `json:"success_pending"`
	RecentSuccess   int64          `json:"recent_success"`
	SuccessDismiss  int64          `json:"success_dismissed"`
}

const (
	maxIncSuccessBuckets = 180 // 近 60 分钟统计只需最近几小时的分钟桶，设上限防止长期活跃事件无限增长
	maxSuccessClears     = 20
)

// addSuccessAt 记录事件在某一分钟内的疑似成功命中数（用于联动消减近 60 分钟的疑似成功计数）。
func (i *Incident) addSuccessAt(t time.Time) {
	if i.SuccessAt == nil {
		i.SuccessAt = map[int64]int{}
	}
	m := t.Unix() / 60
	i.SuccessAt[m]++
	if len(i.SuccessAt) > maxIncSuccessBuckets {
		cut := m - 120
		for k := range i.SuccessAt {
			if k < cut {
				delete(i.SuccessAt, k)
			}
		}
	}
}

// addDismissedBucketLocked 记录分钟级的手动核销 / 已关闭来源节流消减计数（调用方持写锁）。
func (s *Store) addDismissedBucketLocked(minute int64, delta int64) {
	if delta == 0 {
		return
	}
	if s.dismissedBuckets == nil {
		s.dismissedBuckets = map[int64]int64{}
	}
	if v := s.dismissedBuckets[minute] + delta; v > 0 {
		s.dismissedBuckets[minute] = v
	} else {
		delete(s.dismissedBuckets, minute)
	}
}

// alertHandledLocked 判断告警是否已消减 / 处置（自身已核查，或所属事件已关闭）。调用方持读锁或写锁。
func (s *Store) alertHandledLocked(a *model.Alert) bool {
	if a == nil {
		return false
	}
	if a.Review != "" {
		return true
	}
	if a.IncidentID != 0 {
		if inc := s.incidents[a.IncidentID]; inc != nil && !inc.active() {
			return true
		}
	}
	return false
}

// alertViewLocked 返回供接口返回的告警副本，填充所属事件当前状态（不修改环形缓冲区中的共享对象）。调用方持读锁或写锁。
func (s *Store) alertViewLocked(a *model.Alert) *model.Alert {
	if a == nil {
		return nil
	}
	c := *a
	if a.IncidentID != 0 {
		if inc := s.incidents[a.IncidentID]; inc != nil {
			c.IncidentStatus = inc.Status
		}
	}
	return &c
}

// activeIncAlertStat 汇总单个活跃事件在内存中保留的疑似成功告警核查情况。
type activeIncAlertStat struct {
	reviewed  int
	pending   int
	revBucket map[int64]int64
}

// collectActiveAlertStatsLocked 收集活跃事件在内存告警缓冲区中的疑似成功核查状态，以及无所属事件的孤立已核查告警。
func (s *Store) collectActiveAlertStatsLocked(needBuckets bool) (stats map[uint64]*activeIncAlertStat, orphanTotal int64, orphanBuckets map[int64]int64) {
	stats = map[uint64]*activeIncAlertStat{}
	if needBuckets {
		orphanBuckets = map[int64]int64{}
	}
	for _, a := range s.alerts {
		if a == nil || a.Result != model.ResultSuccess || s.excluded[a.RuleID] {
			continue
		}
		if a.IncidentID != 0 {
			if inc := s.incidents[a.IncidentID]; inc != nil {
				if !inc.active() {
					continue // 已关闭事件按整件 inc.Success 统一扣减
				}
				st := stats[a.IncidentID]
				if st == nil {
					st = &activeIncAlertStat{}
					stats[a.IncidentID] = st
				}
				if a.Review != "" {
					st.reviewed++
					if needBuckets {
						if st.revBucket == nil {
							st.revBucket = map[int64]int64{}
						}
						st.revBucket[a.Time.Unix()/60]++
					}
				} else {
					st.pending++
				}
				continue
			}
		}
		if a.Review != "" {
			orphanTotal++
			if needBuckets {
				orphanBuckets[a.Time.Unix()/60]++
			}
		}
	}
	return stats, orphanTotal, orphanBuckets
}

// dismissedDetailsLocked 计算全量已消减疑似成功数、recentCut 之后的近期消减数，
// 以及可选的逐分钟消减分布（用于精准时间窗核销与 24 小时日报扣减，绝不吞掉未来新攻击）。调用方持读锁或写锁。
func (s *Store) dismissedDetailsLocked(recentCut int64, needByMinute bool) (total, recent int64, byMinute map[int64]int64) {
	trackMin := needByMinute || recentCut > 0
	if needByMinute {
		byMinute = map[int64]int64{}
	}
	addMin := func(m, c int64) {
		if c <= 0 {
			return
		}
		if recentCut > 0 && m >= recentCut {
			recent += c
		}
		if needByMinute {
			byMinute[m] += c
		}
	}

	total = s.dismissedSuccess + s.manualDismissed
	if trackMin {
		for m, c := range s.dismissedBuckets {
			addMin(m, c)
		}
	}

	stats, orphanTotal, orphanBuckets := s.collectActiveAlertStatsLocked(trackMin)
	total += orphanTotal
	if trackMin {
		for m, c := range orphanBuckets {
			addMin(m, c)
		}
	}

	for id, inc := range s.incidents {
		if inc == nil || inc.Success <= 0 {
			continue
		}
		if !inc.active() {
			total += int64(inc.Success)
			if trackMin {
				for m, c := range inc.SuccessAt {
					addMin(m, int64(c))
				}
			}
			continue
		}
		st := stats[id]
		rev, pend := 0, 0
		if st != nil {
			rev, pend = st.reviewed, st.pending
		}
		// 活跃事件下已无待核查的疑似成功告警，且至少存在核查记录：整件（含节流）均已消减。
		// 否则按「已核查告警数 + 已淘汰核查数 + 此前全部核查时锁定的历史节流数」扣减，新攻击进来不会复活旧节流。
		if pend == 0 && (rev > 0 || inc.DismissedEvicted > 0 || inc.DismissedMuted > 0) {
			total += int64(inc.Success)
			if trackMin {
				// 逐分钟取 SuccessAt 与已核查告警分钟桶的较大值，兼容旧快照缺分钟桶的情况
				seen := map[int64]bool{}
				for m, c := range inc.SuccessAt {
					v := int64(c)
					if st != nil && st.revBucket[m] > v {
						v = st.revBucket[m]
					}
					addMin(m, v)
					seen[m] = true
				}
				if st != nil {
					for m, c := range st.revBucket {
						if !seen[m] {
							addMin(m, c)
						}
					}
				}
			}
		} else {
			sub := int64(min(rev+inc.DismissedEvicted+inc.DismissedMuted, inc.Success))
			total += sub
			if trackMin {
				if st != nil {
					for m, c := range st.revBucket {
						addMin(m, c)
					}
				}
				for m, c := range inc.DismissedMutedAt {
					addMin(m, int64(c))
				}
			}
		}
	}
	return total, recent, byMinute
}

// dismissedSuccessLocked 兼容封装，返回总消减数与近 60 分钟消减数。
func (s *Store) dismissedSuccessLocked(recentCut int64) (total, recent int64) {
	total, recent, _ = s.dismissedDetailsLocked(recentCut, false)
	return total, recent
}

// successStatsLocked 计算当前大屏待核查疑似成功数、近 60 分钟待核查疑似成功数以及已消减总数（调用方持读锁或写锁）。
func (s *Store) successStatsLocked() (pending, recentPending, dismissed, raw int64) {
	raw = s.totals.Success
	for r := range s.excluded {
		if t := s.tally[r]; t != nil {
			raw = max(raw-t.Results[model.ResultSuccess], 0)
		}
	}
	var cut int64
	var rawRecent int64
	if !s.maxTime.IsZero() {
		cut = s.maxTime.Add(-time.Hour).Unix() / 60
		for k, b := range s.buckets {
			if k >= cut {
				rawRecent += b.Success
			}
		}
	}
	deductTotal, deductRecent, _ := s.dismissedDetailsLocked(cut, false)
	if deductTotal > raw {
		deductTotal = raw
	}
	dismissed = deductTotal
	pending = raw - deductTotal
	recentPending = max(rawRecent-deductRecent, 0)
	if recentPending > pending {
		recentPending = pending
	}
	return pending, recentPending, dismissed, raw
}

// successClearedBeforeLocked 返回当前生效（未撤销）的全局核销记录中最新的日志时间水位（调用方持读锁或写锁）。
func (s *Store) successClearedBeforeLocked() time.Time {
	var best time.Time
	for i := range s.successClears {
		rec := &s.successClears[i]
		if !rec.Undone && rec.ClearedBefore.After(best) {
			best = rec.ClearedBefore
		}
	}
	return best
}

// ipSuccessClearedLocked 判断某个来源 IP 的疑似成功是否已通过事件关闭或全部明细核查处置完毕（调用方持读锁）。
func (s *Store) ipSuccessClearedLocked(ip string, stats map[uint64]*activeIncAlertStat) bool {
	id, ok := s.incByKey[ip]
	if !ok {
		return false
	}
	inc := s.incidents[id]
	if inc == nil {
		return false
	}
	if !inc.active() {
		return true
	}
	if inc.Success <= 0 {
		return false
	}
	st := stats[id]
	rev, pend := 0, 0
	if st != nil {
		rev, pend = st.reviewed, st.pending
	}
	return pend == 0 && (rev > 0 || inc.DismissedEvicted > 0 || inc.DismissedMuted > 0)
}

// ipPendingSuccessLocked 计算单个攻击源当前待核查的疑似成功数（用于攻击溯源列表与 IP 详情，调用方持读锁）。
func (s *Store) ipPendingSuccessLocked(p *IPProfile) int64 {
	if p == nil || p.Successes <= 0 {
		return 0
	}
	if cb := s.successClearedBeforeLocked(); !cb.IsZero() && !p.LastSeen.After(cb) {
		return 0
	}
	var dismissed int64
	for id, inc := range s.incidents {
		if inc == nil || inc.Key != p.IP || inc.Success <= 0 {
			continue
		}
		if !inc.active() {
			dismissed += int64(inc.Success)
			continue
		}
		var rev, pend int
		for _, a := range s.alerts {
			if a != nil && a.IncidentID == id && a.Result == model.ResultSuccess && !s.excluded[a.RuleID] {
				if a.Review != "" {
					rev++
				} else {
					pend++
				}
			}
		}
		if pend == 0 && (rev > 0 || inc.DismissedEvicted > 0 || inc.DismissedMuted > 0) {
			dismissed += int64(inc.Success)
		} else {
			dismissed += int64(min(rev+inc.DismissedEvicted+inc.DismissedMuted, inc.Success))
		}
	}
	return max(p.Successes-dismissed, 0)
}

// settleActiveIncidentMutedLocked 在活跃事件的告警核查状态发生变化后，锁定或释放其节流合并消减数（调用方持写锁）：
//   - 当所有内存中保留的疑似成功告警均已核查（pend == 0）时，将当前未覆盖的节流差额锁定进 DismissedMuted / DismissedMutedAt，
//     避免日后同一事件下新来 1 条疑似成功告警时，先前已消减的节流计数重新复活；
//   - 当撤销某条告警核查（restoring == true）时，清空 DismissedMuted / DismissedMutedAt 恢复原状。
func (s *Store) settleActiveIncidentMutedLocked(inc *Incident, restoring bool) {
	if inc == nil || !inc.active() || inc.Success <= 0 {
		return
	}
	if restoring {
		inc.DismissedMuted = 0
		inc.DismissedMutedAt = nil
		return
	}
	var rev, pend int
	revAt := map[int64]int{}
	for _, a := range s.alerts {
		if a == nil || a.IncidentID != inc.ID || a.Result != model.ResultSuccess || s.excluded[a.RuleID] {
			continue
		}
		if a.Review != "" {
			rev++
			revAt[a.Time.Unix()/60]++
		} else {
			pend++
		}
	}
	if pend != 0 || (rev == 0 && inc.DismissedEvicted == 0) {
		return
	}
	gap := inc.Success - (rev + inc.DismissedEvicted + inc.DismissedMuted)
	if gap > 0 {
		inc.DismissedMuted += gap
	}
	// 同步锁定节流差额对应的分钟桶
	for m, c := range inc.SuccessAt {
		already := revAt[m] + inc.DismissedMutedAt[m]
		if diff := c - already; diff > 0 {
			if inc.DismissedMutedAt == nil {
				inc.DismissedMutedAt = map[int64]int{}
			}
			inc.DismissedMutedAt[m] += diff
		}
	}
}

// reviewAlertLocked 写时复制地更新告警的核查结论，并同步替换攻击源画像最近告警中的指针。调用方持写锁。
func (s *Store) reviewAlertLocked(idx int, review, note, user string, at time.Time) *model.Alert {
	old := s.alerts[idx]
	if !at.After(old.ReviewAt) {
		at = old.ReviewAt.Add(time.Nanosecond) // 保证严格递增，崩溃重放日志时能正确识别最新操作（含撤销）
	}
	c := *old
	c.Review = review
	if review == "" {
		c.ReviewNote, c.ReviewBy = "", ""
	} else {
		c.ReviewNote, c.ReviewBy = note, user
	}
	c.ReviewAt = at
	s.alerts[idx] = &c
	if p := s.ips[old.SrcIP]; p != nil {
		s.markDirty(p)
		for k, r := range p.Recent {
			if r == old {
				p.Recent[k] = &c
			}
		}
	}
	return &c
}

// reviewToIncidentStatus 把告警核查结论映射为联动关闭事件时的事件状态：
// 误报 → 误报；复核排除 → 忽略（不影响规则准确率学习，同时撤销无证据的疑似成功发现）；已处置 → 已处置。
func reviewToIncidentStatus(review string) string {
	switch review {
	case ReviewFalsePositive:
		return IncFalsePositive
	case ReviewExcluded:
		return IncIgnored
	case ReviewResolved:
		return IncResolved
	}
	return ""
}

// ReviewAlerts 对一条或多条疑似成功告警执行核查 / 消减（或撤销消减），并可选择联动关闭所属事件。
func (s *Store) ReviewAlerts(ids []uint64, user string, u AlertReviewUpdate) (*AlertReviewResult, error) {
	u.Note = strings.TrimSpace(u.Note)
	if u.Review != "" && AlertReviewLabel[u.Review] == "" {
		return nil, ErrAlertReview
	}
	if utf8.RuneCountInString(u.Note) > 500 {
		return nil, ErrAlertReviewNote
	}
	if len(ids) == 0 {
		return nil, ErrNoAlert
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	// 先建立索引，确认全部告警均存在且为疑似成功后再修改，避免批量操作部分生效
	index := make(map[uint64]int, len(s.alerts))
	for i, a := range s.alerts {
		if a != nil {
			index[a.ID] = i
		}
	}
	seen := make(map[uint64]bool, len(ids))
	targets := make([]int, 0, len(ids))
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		idx, ok := index[id]
		if !ok {
			return nil, ErrNoAlert
		}
		if s.alerts[idx].Result != model.ResultSuccess {
			return nil, ErrNotSuccessAlert
		}
		targets = append(targets, idx)
	}

	res, _ := s.applyReviewLocked(targets, user, u, now)
	res.SuccessPending, res.RecentSuccess, res.SuccessDismiss, _ = s.successStatsLocked()
	return res, nil
}

// applyReviewLocked 对指定下标的疑似成功告警执行核查并写入事件时间线与预写日志（调用方持写锁），
// 同时返回本次联动关闭的事件原状态映射（供全量核销记录实现完整撤销）。
func (s *Store) applyReviewLocked(targets []int, user string, u AlertReviewUpdate, now time.Time) (*AlertReviewResult, map[uint64]string) {
	res := &AlertReviewResult{Alerts: make([]*model.Alert, 0, min(len(targets), 200)), ReviewedCount: len(targets)}
	closedPrev := map[uint64]string{}
	var reviewLogs []alertReviewJournal
	incAlerts := map[uint64][]uint64{}
	incOrder := make([]uint64, 0)
	for _, idx := range targets {
		updated := s.reviewAlertLocked(idx, u.Review, u.Note, user, now)
		reviewLogs = append(reviewLogs, alertReviewJournal{
			ID: updated.ID, Review: updated.Review, ReviewNote: updated.ReviewNote, ReviewBy: updated.ReviewBy, ReviewAt: updated.ReviewAt,
		})
		if updated.IncidentID != 0 {
			if _, ok := incAlerts[updated.IncidentID]; !ok {
				incOrder = append(incOrder, updated.IncidentID)
			}
			incAlerts[updated.IncidentID] = append(incAlerts[updated.IncidentID], updated.ID)
		}
	}

	// 记录到所属事件时间线；如勾选联动关闭且事件仍在处理中，则同步关闭事件；否则结算/回退活跃事件节流消减数
	var touchedInc []*Incident
	linkStatus := reviewToIncidentStatus(u.Review)
	for _, incID := range incOrder {
		inc := s.incidents[incID]
		if inc == nil {
			continue
		}
		aids := incAlerts[incID]
		var action string
		if u.Review == "" {
			action = fmt.Sprintf("恢复 %d 条疑似成功告警为待核查", len(aids))
		} else {
			action = fmt.Sprintf("疑似成功明细核查（%d 条）：%s", len(aids), AlertReviewLabel[u.Review])
		}
		if u.LinkIncident && linkStatus != "" && inc.active() {
			closedPrev[inc.ID] = inc.Status
			s.closeIncidentFromReviewLocked(inc, linkStatus, action, u.Review, u.Note, user, now)
			touchedInc = append(touchedInc, inc)
			res.Incidents = append(res.Incidents, inc.view(now))
		} else {
			s.settleActiveIncidentMutedLocked(inc, u.Review == "")
			inc.Notes = appendNote(inc.Notes, IncidentNote{Time: now, User: user, Action: action, Text: u.Note})
			inc.touch(now)
			touchedInc = append(touchedInc, inc)
		}
	}

	for _, idx := range targets {
		if len(res.Alerts) < 200 {
			res.Alerts = append(res.Alerts, s.alertViewLocked(s.alerts[idx]))
		}
	}
	s.journalReviewsLocked(reviewLogs...)
	s.journalLocked(touchedInc...)
	return res, closedPrev
}

// closeIncidentFromReviewLocked 联动关闭一个未关闭事件（调用方持写锁）。
func (s *Store) closeIncidentFromReviewLocked(inc *Incident, linkStatus, prefixAction, review, note, user string, now time.Time) {
	var actions []string
	if prefixAction != "" {
		actions = append(actions, prefixAction)
	}
	actions = append(actions, "状态："+IncidentStatusLabel[inc.Status]+" → "+IncidentStatusLabel[linkStatus])
	inc.Status = linkStatus
	inc.Closed, inc.ClosedSev = now, inc.Severity
	if linkStatus == IncFalsePositive || linkStatus == IncIgnored {
		if n := s.surf.retractSuccess(inc.Key); n > 0 {
			actions = append(actions, fmt.Sprintf("撤销该来源 %d 条没有证据的疑似攻击成功记录", n))
		}
	}
	if inc.Success > 0 {
		actions = append(actions, fmt.Sprintf("同步消减疑似攻击成功计数 %d 次", inc.Success))
	}
	if note == "" {
		note = "由疑似成功明细联动" + AlertReviewLabel[review]
	}
	inc.Notes = appendNote(inc.Notes, IncidentNote{Time: now, User: user, Action: strings.Join(actions, "；"), Text: note})
	inc.touch(now)
}

// matchAlertQuery 判断单条告警是否符合查询条件（不包含 handled 过滤）。
func matchAlertQuery(a *model.Alert, q AlertQuery, search string) bool {
	if a == nil ||
		a.ID <= q.SinceID ||
		a.Severity < q.MinSeverity ||
		(q.Category != "" && a.Category != q.Category) ||
		(q.IP != "" && a.SrcIP != q.IP) ||
		(q.Result != "" && a.Result != q.Result) ||
		(q.Kind != "" && string(a.Kind) != q.Kind) ||
		(q.Phase != "" && a.Phase != q.Phase) ||
		(q.Technique != "" && !categoryInTechnique(a.Category, q.Technique)) ||
		(q.Target != "" && !matchTarget(a.Target, q.Target)) ||
		(q.Asset != "" && a.Asset != q.Asset) ||
		(q.Incident != 0 && a.IncidentID != q.Incident) ||
		(!q.From.IsZero() && a.Time.Before(q.From)) ||
		(!q.To.IsZero() && !a.Time.Before(q.To)) {
		return false
	}
	if search != "" && !strings.Contains(strings.ToLower(a.Name+" "+a.Target+" "+a.Evidence+" "+a.SrcIP+" "+a.Location), search) {
		return false
	}
	return true
}

// hasNarrowFilter 判断是否带有除时间范围外的局部筛选条件。
func hasNarrowFilter(q AlertQuery) bool {
	return q.MinSeverity > model.SevInfo || q.Category != "" || q.IP != "" || q.Kind != "" ||
		strings.TrimSpace(q.Search) != "" || q.Phase != "" || q.Target != "" ||
		q.Technique != "" || q.Asset != "" || q.Incident != 0
}

// ReviewAllSuccess 批量消减所有符合条件的待核查疑似成功告警；
//   - 如勾选 link_incident，同时联动关闭关联的未关闭事件（全局清零时也关闭告警已被环形缓冲区淘汰但仍有疑似成功计数的未关闭事件）；
//   - 如未加窄筛选（全量清零或仅按时间范围如“近 60 分钟”下钻），按真实分钟桶精准核销因节流、告警淘汰、旧快照或无源攻击残留的待核查计数
//     （绝不把旧分钟的消减堆到当前分钟，避免未来新攻击被吞单），并生成可完整撤销的 SuccessClearRecord 写入预写日志与快照。
func (s *Store) ReviewAllSuccess(q AlertQuery, user string, u AlertReviewUpdate) (*AlertReviewResult, error) {
	u.Note = strings.TrimSpace(u.Note)
	if u.Review == "" || AlertReviewLabel[u.Review] == "" {
		return nil, ErrAlertReview
	}
	if utf8.RuneCountInString(u.Note) > 500 {
		return nil, ErrAlertReviewNote
	}
	q.Result = model.ResultSuccess
	search := strings.ToLower(strings.TrimSpace(q.Search))
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	var targets []int
	var alertIDs []uint64
	for idx, a := range s.alerts {
		if !matchAlertQuery(a, q, search) || s.alertHandledLocked(a) {
			continue
		}
		targets = append(targets, idx)
		alertIDs = append(alertIDs, a.ID)
	}

	res, closedPrev := s.applyReviewLocked(targets, user, u, now)
	narrow := hasNarrowFilter(q)
	global := !narrow && q.From.IsZero() && q.To.IsZero()

	// 全局清零且勾选联动关闭事件时：把内存中所有仍有疑似成功且未关闭的事件（即使其告警已超出内存保留条数）也联动关闭
	linkStatus := reviewToIncidentStatus(u.Review)
	if global && u.LinkIncident && linkStatus != "" {
		var extraClosed []*Incident
		for _, inc := range s.incidents {
			if inc == nil || !inc.active() || inc.Success <= 0 {
				continue
			}
			closedPrev[inc.ID] = inc.Status
			s.closeIncidentFromReviewLocked(inc, linkStatus, "疑似成功全部消减联动："+AlertReviewLabel[u.Review], u.Review, u.Note, user, now)
			extraClosed = append(extraClosed, inc)
			res.Incidents = append(res.Incidents, inc.view(now))
		}
		s.journalLocked(extraClosed...)
	}

	// 全局消减或纯时间范围消减（如大屏「近 1 小时疑似成功」下钻）：逐分钟精准核销净剩余计数
	var residual int64
	var clearedBuckets map[int64]int64
	var clearedBefore time.Time
	if !narrow {
		remTotal, _, _, _ := s.successStatsLocked()
		var cut int64
		if !s.maxTime.IsZero() {
			cut = s.maxTime.Add(-time.Hour).Unix() / 60
		}
		_, _, byMin := s.dismissedDetailsLocked(cut, true)
		if global {
			if !s.maxTime.IsZero() {
				clearedBefore = s.maxTime
			}
			if remTotal > 0 {
				residual = remTotal
				s.manualDismissed += remTotal
			}
			// 按真实分钟桶写入每一分钟的净剩余，确保窗口滑动后不会吞掉未来新攻击
			if !s.maxTime.IsZero() {
				for m, b := range s.buckets {
					if m < cut || b.Success <= 0 {
						continue
					}
					if net := b.Success - byMin[m]; net > 0 {
						s.addDismissedBucketLocked(m, net)
						if clearedBuckets == nil {
							clearedBuckets = map[int64]int64{}
						}
						clearedBuckets[m] += net
					}
				}
			}
		} else if !q.From.IsZero() {
			fromM := q.From.Unix() / 60
			toM := s.maxTime.Unix() / 60
			if !q.To.IsZero() {
				// [From, To) 半开区间：若 To 恰好落在整分钟起点，取前一分钟
				if q.To.Unix()%60 == 0 && q.To.After(q.From) {
					toM = q.To.Unix()/60 - 1
				} else {
					toM = q.To.Unix() / 60
				}
			}
			var sumNet int64
			for m, b := range s.buckets {
				if m < fromM || m > toM || b.Success <= 0 {
					continue
				}
				if net := b.Success - byMin[m]; net > 0 {
					if remTotal-sumNet < net {
						net = remTotal - sumNet
					}
					if net <= 0 {
						break
					}
					s.addDismissedBucketLocked(m, net)
					if clearedBuckets == nil {
						clearedBuckets = map[int64]int64{}
					}
					clearedBuckets[m] += net
					sumNet += net
				}
			}
			if sumNet > 0 {
				residual = sumNet
				s.manualDismissed += sumNet
			}
		}
	}

	// 只要发生了核查、关闭事件、残留核销或全局水位更新，均记录可审计、可一键撤销的核销记录
	if len(targets) > 0 || len(closedPrev) > 0 || residual > 0 || len(clearedBuckets) > 0 || !clearedBefore.IsZero() {
		incIDs := make([]uint64, 0, len(closedPrev))
		for id := range closedPrev {
			incIDs = append(incIDs, id)
		}
		s.nextClearID++
		rec := SuccessClearRecord{
			ID: s.nextClearID, Time: now, User: user, Review: u.Review, Note: u.Note,
			Residual: residual, Alerts: len(targets), Incidents: len(incIDs),
			AlertIDs: alertIDs, IncidentIDs: incIDs, PrevStatuses: closedPrev,
			Buckets: clearedBuckets, ClearedBefore: clearedBefore,
		}
		s.successClears = append(s.successClears, rec)
		if len(s.successClears) > maxSuccessClears {
			s.successClears = append([]SuccessClearRecord(nil), s.successClears[len(s.successClears)-maxSuccessClears:]...)
		}
		res.ResidualCleared = residual
		res.ClearID = rec.ID
		s.journalClearLocked(&rec)
	}

	res.SuccessPending, res.RecentSuccess, res.SuccessDismiss, _ = s.successStatsLocked()
	return res, nil
}

// UndoSuccessClear 完整撤销一次历史核销记录：恢复被核销的残留计数、分钟桶、核查标记的告警以及被联动关闭的事件。
func (s *Store) UndoSuccessClear(clearID uint64, user string) (*AlertReviewResult, error) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	pos := -1
	for i := range s.successClears {
		if s.successClears[i].ID == clearID {
			pos = i
			break
		}
	}
	if pos < 0 || s.successClears[pos].Undone {
		return nil, ErrNoClearRecord
	}
	rec := &s.successClears[pos]
	rec.Undone = true
	if rec.Residual > 0 {
		s.manualDismissed = max(s.manualDismissed-rec.Residual, 0)
	}
	for m, c := range rec.Buckets {
		s.addDismissedBucketLocked(m, -c)
	}
	// 同步恢复该次核销标记的告警（仍保留在内存中的）
	var reviewLogs []alertReviewJournal
	touchedIncMap := map[uint64]*Incident{}
	if len(rec.AlertIDs) > 0 {
		want := make(map[uint64]bool, len(rec.AlertIDs))
		for _, id := range rec.AlertIDs {
			want[id] = true
		}
		for idx, a := range s.alerts {
			if a != nil && want[a.ID] && a.Review != "" {
				updated := s.reviewAlertLocked(idx, "", "", user, now)
				reviewLogs = append(reviewLogs, alertReviewJournal{
					ID: updated.ID, Review: "", ReviewAt: updated.ReviewAt,
				})
				if updated.IncidentID != 0 {
					if inc := s.incidents[updated.IncidentID]; inc != nil && inc.active() {
						s.settleActiveIncidentMutedLocked(inc, true)
						touchedIncMap[inc.ID] = inc
					}
				}
			}
		}
	}
	// 同步重新打开被该次核销联动关闭、且当前仍处于关闭状态的事件
	var reopenedViews []IncidentView
	for _, id := range rec.IncidentIDs {
		inc := s.incidents[id]
		if inc == nil || inc.active() {
			continue
		}
		prev := rec.PrevStatuses[id]
		if prev != IncOpen && prev != IncInvestigating {
			prev = IncOpen
		}
		oldStatus := inc.Status
		inc.Status = prev
		inc.Closed, inc.Due, inc.Reminded = time.Time{}, now.Add(slaFor(inc.Severity, inc.AssetLevel)), false
		inc.DismissedMuted = 0
		inc.DismissedMutedAt = nil
		inc.Notes = appendNote(inc.Notes, IncidentNote{
			Time: now, User: user,
			Action: fmt.Sprintf("撤销疑似成功核销 #%d：状态 %s → %s", clearID, IncidentStatusLabel[oldStatus], IncidentStatusLabel[prev]),
		})
		inc.touch(now)
		touchedIncMap[inc.ID] = inc
		reopenedViews = append(reopenedViews, inc.view(now))
	}
	var touchedIncs []*Incident
	for _, inc := range touchedIncMap {
		touchedIncs = append(touchedIncs, inc)
	}
	s.journalReviewsLocked(reviewLogs...)
	s.journalLocked(touchedIncs...)
	s.journalClearLocked(rec)

	res := &AlertReviewResult{Alerts: []*model.Alert{}, Incidents: reopenedViews, ReviewedCount: len(reviewLogs), ClearID: clearID}
	res.SuccessPending, res.RecentSuccess, res.SuccessDismiss, _ = s.successStatsLocked()
	return res, nil
}

// ApplySuppressionToSuccess 新增误报抑制规则后，自动把内存中匹配该规则的待核查疑似成功告警标记为误报，同步消减大屏计数。
func (s *Store) ApplySuppressionToSuccess(ruleID, category, ipFilter, targetSub, reason, user string) int {
	var prefix netip.Prefix
	if ipFilter = strings.TrimSpace(ipFilter); ipFilter != "" {
		if p, err := netip.ParsePrefix(ipFilter); err == nil {
			prefix = p.Masked()
		} else if a, err := netip.ParseAddr(ipFilter); err == nil {
			a = a.Unmap()
			prefix = netip.PrefixFrom(a, a.BitLen())
		}
	}
	targetLower := strings.ToLower(strings.TrimSpace(targetSub))
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	var targets []int
	for idx, a := range s.alerts {
		if a == nil || a.Result != model.ResultSuccess || a.Review != "" {
			continue
		}
		if ruleID != "" && a.RuleID != ruleID {
			continue
		}
		if category != "" && a.Category != category {
			continue
		}
		if prefix.IsValid() {
			addr, err := netip.ParseAddr(a.SrcIP)
			if err != nil || !prefix.Contains(addr.Unmap()) {
				continue
			}
		}
		if targetLower != "" && !strings.Contains(strings.ToLower(a.Target), targetLower) {
			continue
		}
		targets = append(targets, idx)
	}
	if len(targets) == 0 {
		return 0
	}
	note := "误报抑制"
	if strings.TrimSpace(reason) != "" {
		note += "：" + strings.TrimSpace(reason)
	}
	s.applyReviewLocked(targets, user, AlertReviewUpdate{Review: ReviewFalsePositive, Note: note}, now)
	return len(targets)
}
