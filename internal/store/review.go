package store

import (
	"errors"
	"fmt"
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
)

// AlertReviewUpdate 是一次疑似成功告警核查 / 消减操作。Review 为空表示撤销消减、恢复待核查。
type AlertReviewUpdate struct {
	Review       string `json:"review"`
	Note         string `json:"note"`
	LinkIncident bool   `json:"link_incident"`
}

// AlertReviewResult 返回受影响的告警及联动更新后的事件。
type AlertReviewResult struct {
	Alerts    []*model.Alert `json:"alerts"`
	Incidents []IncidentView `json:"incidents,omitempty"`
}

const maxIncSuccessBuckets = 180 // 近 60 分钟统计只需最近几小时的分钟桶，设上限防止长期活跃事件无限增长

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

// dismissedSuccessLocked 统计已通过「事件关闭」或「疑似成功明细人工核查」消减的疑似攻击成功次数。
// 所属事件已关闭时整件按 inc.Success 扣减，不再重复计算该事件下单独核查过的告警，避免双重消减；
// recentCut > 0 时同时统计最近 60 分钟（minute >= recentCut）的消减次数。调用方持读锁或写锁。
func (s *Store) dismissedSuccessLocked(recentCut int64) (total, recent int64) {
	total = s.dismissedSuccess
	for _, inc := range s.incidents {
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
		} else if inc.DismissedEvicted > 0 {
			total += int64(min(inc.DismissedEvicted, inc.Success))
		}
	}
	for _, a := range s.alerts {
		if a == nil || a.Result != model.ResultSuccess || a.Review == "" || s.excluded[a.RuleID] {
			continue
		}
		if a.IncidentID != 0 {
			if inc := s.incidents[a.IncidentID]; inc != nil && !inc.active() {
				continue
			}
		}
		total++
		if recentCut > 0 && a.Time.Unix()/60 >= recentCut {
			recent++
		}
	}
	return total, recent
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

	res := &AlertReviewResult{Alerts: make([]*model.Alert, 0, len(targets))}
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
			actions := []string{
				action,
				"状态：" + IncidentStatusLabel[inc.Status] + " → " + IncidentStatusLabel[linkStatus],
			}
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
			note := u.Note
			if note == "" {
				note = "由疑似成功明细联动" + AlertReviewLabel[u.Review]
			}
			inc.Notes = appendNote(inc.Notes, IncidentNote{Time: now, User: user, Action: strings.Join(actions, "；"), Text: note})
			inc.touch(now)
			touchedInc = append(touchedInc, inc)
			res.Incidents = append(res.Incidents, inc.view(now))
		} else {
			inc.Notes = appendNote(inc.Notes, IncidentNote{Time: now, User: user, Action: action, Text: u.Note})
			inc.touch(now)
			touchedInc = append(touchedInc, inc)
		}
	}

	for _, idx := range targets {
		res.Alerts = append(res.Alerts, s.alertViewLocked(s.alerts[idx]))
	}
	s.journalReviewsLocked(reviewLogs...)
	s.journalLocked(touchedInc...)
	return res, nil
}
