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

// SuccessClearRecord 记录一次「全部消减 / 核销剩余历史疑似成功」操作，支持审计与一键撤销。
type SuccessClearRecord struct {
	ID       uint64          `json:"id"`
	Time     time.Time       `json:"time"`
	User     string          `json:"user"`
	Review   string          `json:"review"`
	Note     string          `json:"note,omitempty"`
	Residual int64           `json:"residual"` // 除明细与关闭事件外额外核销的历史/节流残留计数
	Alerts   int             `json:"alerts"`   // 本次同步核查的告警条数
	AlertIDs []uint64        `json:"alert_ids,omitempty"`
	Buckets  map[int64]int64 `json:"buckets,omitempty"` // 本次按分钟桶核销的近期计数
	Undone   bool            `json:"undone,omitempty"`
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

// dismissedSuccessLocked 统计已通过「事件关闭」、「疑似成功明细人工核查」及「手动核销」消减的疑似攻击成功次数。
//   - 所属事件已关闭时整件按 inc.Success 扣减，不再重复计算该事件下单独核查过的告警，避免双重消减；
//   - 活跃事件若其保留在内存中的所有疑似成功告警均已人工核查（0 条待核查且至少 1 条已核查/已淘汰核查），
//     则该事件下因节流合并未生成告警的疑似成功命中一并消减，避免“列表已清空、大屏仍残留节流数字”；
//   - recentCut > 0 时同时统计最近 60 分钟（minute >= recentCut）的消减次数。调用方持读锁或写锁。
func (s *Store) dismissedSuccessLocked(recentCut int64) (total, recent int64) {
	total = s.dismissedSuccess + s.manualDismissed
	if recentCut > 0 {
		for m, c := range s.dismissedBuckets {
			if m >= recentCut && c > 0 {
				recent += c
			}
		}
	}

	// 统计各活跃事件在内存中保留的疑似成功告警：已核查条数 vs 待核查条数
	type incAlertStat struct {
		reviewed int
		pending  int
		recRev   int64
	}
	activeStats := map[uint64]*incAlertStat{}
	var orphanTotal, orphanRecent int64
	for _, a := range s.alerts {
		if a == nil || a.Result != model.ResultSuccess || s.excluded[a.RuleID] {
			continue
		}
		if a.IncidentID != 0 {
			inc := s.incidents[a.IncidentID]
			if inc != nil {
				if !inc.active() {
					continue // 已关闭事件按整件 inc.Success 统一扣减
				}
				st := activeStats[a.IncidentID]
				if st == nil {
					st = &incAlertStat{}
					activeStats[a.IncidentID] = st
				}
				if a.Review != "" {
					st.reviewed++
					if recentCut > 0 && a.Time.Unix()/60 >= recentCut {
						st.recRev++
					}
				} else {
					st.pending++
				}
				continue
			}
		}
		if a.Review != "" {
			orphanTotal++
			if recentCut > 0 && a.Time.Unix()/60 >= recentCut {
				orphanRecent++
			}
		}
	}
	total += orphanTotal
	recent += orphanRecent

	for id, inc := range s.incidents {
		if inc == nil || inc.Success <= 0 {
			continue
		}
		if !inc.active() {
			total += int64(inc.Success)
			if recentCut > 0 {
				for m, c := range inc.SuccessAt {
					if m >= recentCut {
						recent += int64(c)
					}
				}
			}
			continue
		}
		st := activeStats[id]
		rev := 0
		pend := 0
		var recRev int64
		if st != nil {
			rev, pend, recRev = st.reviewed, st.pending, st.recRev
		}
		// 活跃事件下没有任何待核查的疑似成功告警，且至少有人工核查记录：
		// 该事件全部疑似成功（含节流未生成告警的重复命中）均已消减。
		if pend == 0 && (rev > 0 || inc.DismissedEvicted > 0) {
			total += int64(inc.Success)
			if recentCut > 0 {
				var byBucket int64
				for m, c := range inc.SuccessAt {
					if m >= recentCut {
						byBucket += int64(c)
					}
				}
				if byBucket < recRev {
					byBucket = recRev
				}
				recent += byBucket
			}
		} else {
			sub := int64(min(rev+inc.DismissedEvicted, inc.Success))
			total += sub
			recent += recRev
		}
	}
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
	deductTotal, deductRecent := s.dismissedSuccessLocked(cut)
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

	res := s.applyReviewLocked(targets, user, u, now)
	res.SuccessPending, res.RecentSuccess, res.SuccessDismiss, _ = s.successStatsLocked()
	return res, nil
}

// applyReviewLocked 对指定下标的疑似成功告警执行核查并写入事件时间线与预写日志（调用方持写锁）。
func (s *Store) applyReviewLocked(targets []int, user string, u AlertReviewUpdate, now time.Time) *AlertReviewResult {
	res := &AlertReviewResult{Alerts: make([]*model.Alert, 0, len(targets)), ReviewedCount: len(targets)}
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

	// 记录到所属事件时间线；如勾选联动关闭且事件仍在处理中，则同步关闭事件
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
			s.closeIncidentFromReviewLocked(inc, linkStatus, action, u.Review, u.Note, user, now)
			touchedInc = append(touchedInc, inc)
			res.Incidents = append(res.Incidents, inc.view(now))
		} else {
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
	return res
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
//   - 如未加窄筛选（全量清零或仅按时间范围如“近 60 分钟”下钻），同时核销因节流、告警淘汰、旧快照或无源攻击残留的待核查计数，
//     并生成可撤销的 SuccessClearRecord 写入预写日志与快照。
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

	res := s.applyReviewLocked(targets, user, u, now)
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
			s.closeIncidentFromReviewLocked(inc, linkStatus, "疑似成功全部消减联动："+AlertReviewLabel[u.Review], u.Review, u.Note, user, now)
			extraClosed = append(extraClosed, inc)
			res.Incidents = append(res.Incidents, inc.view(now))
		}
		s.journalLocked(extraClosed...)
	}

	// 全局消减或纯时间范围消减（如大屏「近 1 小时疑似成功」下钻）：核销残留的历史/节流计数，确保大屏精准下降/归零
	var residual int64
	var clearedBuckets map[int64]int64
	if !narrow {
		remTotal, remRecent, _, _ := s.successStatsLocked()
		if global {
			if remTotal > 0 {
				residual = remTotal
				s.manualDismissed += remTotal
			}
			if remRecent > 0 && !s.maxTime.IsZero() {
				m := s.maxTime.Unix() / 60
				s.addDismissedBucketLocked(m, remRecent)
				clearedBuckets = map[int64]int64{m: remRecent}
			}
		} else if !q.From.IsZero() {
			// 纯时间范围消减（例如近 60 分钟）：按时间窗核销剩余的近期疑似成功计数
			var want int64
			fromM := q.From.Unix() / 60
			toM := s.maxTime.Unix() / 60
			if !q.To.IsZero() {
				toM = q.To.Unix() / 60
			}
			for m, b := range s.buckets {
				if m >= fromM && m <= toM && b.Success > 0 {
					want += b.Success
				}
			}
			// 若窗口覆盖近 60 分钟，以当前剩余的 remRecent 为上限避免超扣
			if !s.maxTime.IsZero() && fromM <= s.maxTime.Add(-time.Hour).Unix()/60+1 && remRecent < want {
				want = remRecent
			}
			if want > remTotal {
				want = remTotal
			}
			if want > 0 {
				residual = want
				s.manualDismissed += want
				m := toM
				if m <= 0 && !s.maxTime.IsZero() {
					m = s.maxTime.Unix() / 60
				}
				if m > 0 {
					s.addDismissedBucketLocked(m, want)
					clearedBuckets = map[int64]int64{m: want}
				}
			}
		}
	}

	if residual > 0 || len(clearedBuckets) > 0 {
		s.nextClearID++
		rec := SuccessClearRecord{
			ID: s.nextClearID, Time: now, User: user, Review: u.Review, Note: u.Note,
			Residual: residual, Alerts: len(targets), AlertIDs: alertIDs, Buckets: clearedBuckets,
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

// UndoSuccessClear 撤销一次历史核销记录，恢复被核销的残留计数及该次核查标记的告警。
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
			}
		}
	}
	s.journalReviewsLocked(reviewLogs...)
	s.journalClearLocked(rec)

	res := &AlertReviewResult{Alerts: []*model.Alert{}, ReviewedCount: len(reviewLogs), ClearID: clearID}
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
