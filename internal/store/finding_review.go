package store

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"netsa/internal/model"
)

// 攻击面风险发现与失陷研判的人工处置状态。
const (
	FindingFixed         = "fixed"          // 已修复（端口关闭、文件删除、漏洞修复等；若后续再次出现自动重新打开）
	FindingAccepted      = "accepted"       // 风险接受（业务确需开放或已采取补偿控制）
	FindingFalsePositive = "false_positive" // 误报排除（业务正常路径 / 非真实风险）
)

// FindingStatusLabel 是风险发现处置状态的中文名称。
var FindingStatusLabel = map[string]string{
	FindingFixed:         "已修复",
	FindingAccepted:      "风险接受",
	FindingFalsePositive: "误报排除",
}

// 风险发现与失陷处置错误。
var (
	ErrNoFinding     = errors.New("未找到对应的风险发现")
	ErrFindingStatus = errors.New("无效的风险发现处置状态")
	ErrFindingNote   = errors.New("处置说明不能超过 500 个字符")
	ErrCompromiseArg = errors.New("缺少有效的失陷资产标识或类型")
)

// FindingReviewUpdate 是单条或批量处置攻击面风险发现的请求。Status 为空表示恢复为待处置。
type FindingReviewUpdate struct {
	Status string `json:"status"`
	Note   string `json:"note"`
}

// FindingReviewResult 返回处置后最新的攻击面与失陷汇总指标。
type FindingReviewResult struct {
	Updated           int `json:"updated"`
	FindingsPending   int `json:"findings_pending"`
	FindingsDismissed int `json:"findings_dismissed"`
	SurfaceScore      int `json:"surface_score"`
	Compromised       int `json:"compromised"`
}

// CompromisedDisposeResult 返回失陷资产一键处置后的各联动指标。
type CompromisedDisposeResult struct {
	FindingsUpdated   int            `json:"findings_updated"`
	Incidents         []IncidentView `json:"incidents,omitempty"`
	Compromised       int            `json:"compromised"`
	FindingsPending   int            `json:"findings_pending"`
	FindingsDismissed int            `json:"findings_dismissed"`
	SurfaceScore      int            `json:"surface_score"`
	SuccessPending    int64          `json:"success_pending"`
}

// findingEffectiveDismissedLocked 判断风险发现是否已在攻击面维度消减（人工在攻击面 / 失陷研判直接处置，
// 或已随关联事件「已处置」/ 疑似成功核查联动消减）。
// 注意：有第二份证据的攻击成功（Proven）在仅将事件标为误报/忽略时保留在攻击面中待二次确认（与 retractSuccess 口径一致），
// 除非分析员将其事件标为“已处置”、执行全量核销或在攻击面/失陷研判中显式处置。调用方持读锁或写锁。
func (s *Store) findingEffectiveDismissedLocked(f *Finding, activeStats map[uint64]*activeIncAlertStat, clearedBefore time.Time) (dismissed bool, linked bool) {
	if f == nil {
		return false, false
	}
	if f.dismissed() {
		return true, false
	}
	switch f.Category {
	case "攻击成功研判":
		if !s.findingResolvedLocked(f, "web", activeStats, clearedBefore) {
			return false, false
		}
		if f.Proven {
			// 有证据的成功：只有在全局核销水位覆盖，或所有关联来源的事件明确“已处置” / 明细全量核查时才自动联动消减
			if !clearedBefore.IsZero() && !f.LastSeen.IsZero() && !f.LastSeen.After(clearedBefore) {
				return true, true
			}
			for _, ip := range f.IPs {
				id, ok := s.incByKey[ip]
				if !ok {
					return false, false
				}
				inc := s.incidents[id]
				if inc == nil || inc.Status == IncFalsePositive || inc.Status == IncIgnored {
					return false, false
				}
			}
		}
		return true, true
	case "失陷迹象":
		if f.effectiveSev() >= model.SevHigh && s.findingResolvedLocked(f, "host", activeStats, clearedBefore) {
			return true, true
		}
	}
	return false, false
}

// findingCountsLocked 返回攻击面待处置与已处置风险发现的数量（含关联事件 / 疑似成功联动消减，调用方持读锁或写锁）。
func (s *Store) findingCountsLocked() (pending, dismissed int) {
	activeStats, _, _ := s.collectActiveAlertStatsLocked(false)
	clearedBefore := s.successClearedBeforeLocked()
	for _, f := range s.surf.Findings {
		if dis, _ := s.findingEffectiveDismissedLocked(f, activeStats, clearedBefore); dis {
			dismissed++
		} else {
			pending++
		}
	}
	return pending, dismissed
}

// setFindingStatusLocked 更新单条风险发现的处置状态并返回预写日志条目（调用方持写锁）。
func setFindingStatusLocked(f *Finding, status, note, user string, at time.Time) findingReviewJournal {
	if !at.After(f.StatusAt) {
		at = f.StatusAt.Add(time.Nanosecond)
	}
	f.Status = status
	if status == "" {
		f.StatusNote, f.StatusBy = "", ""
	} else {
		f.StatusNote, f.StatusBy = note, user
	}
	f.StatusAt = at
	return findingReviewJournal{
		ID: f.ID, Status: f.Status, StatusNote: f.StatusNote, StatusBy: f.StatusBy, StatusAt: f.StatusAt,
	}
}

// ReviewFindings 对一条或多条攻击面风险发现执行处置消减或恢复待处置（Status 为空表示恢复）。
func (s *Store) ReviewFindings(ids []string, user string, u FindingReviewUpdate) (*FindingReviewResult, error) {
	u.Note = strings.TrimSpace(u.Note)
	if u.Status != "" && FindingStatusLabel[u.Status] == "" {
		return nil, ErrFindingStatus
	}
	if utf8.RuneCountInString(u.Note) > 500 {
		return nil, ErrFindingNote
	}
	if len(ids) == 0 {
		return nil, ErrNoFinding
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	seen := make(map[string]bool, len(ids))
	targets := make([]*Finding, 0, len(ids))
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		f := s.surf.Findings[id]
		if f == nil {
			return nil, ErrNoFinding
		}
		targets = append(targets, f)
	}

	var logs []findingReviewJournal
	for _, f := range targets {
		logs = append(logs, setFindingStatusLocked(f, u.Status, u.Note, user, now))
	}
	s.journalFindingReviewsLocked(logs...)

	pending, dismissed := s.findingCountsLocked()
	return &FindingReviewResult{
		Updated:           len(targets),
		FindingsPending:   pending,
		FindingsDismissed: dismissed,
		SurfaceScore:      s.surfaceScoreLocked(),
		Compromised:       len(s.compromisedLocked()),
	}, nil
}

// ReviewAllFindings 批量处置符合可选分类 / 最低等级条件的全部待处置攻击面风险发现。
func (s *Store) ReviewAllFindings(category string, minSev model.Severity, user string, u FindingReviewUpdate) (*FindingReviewResult, error) {
	u.Note = strings.TrimSpace(u.Note)
	if u.Status == "" || FindingStatusLabel[u.Status] == "" {
		return nil, ErrFindingStatus
	}
	if utf8.RuneCountInString(u.Note) > 500 {
		return nil, ErrFindingNote
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	var logs []findingReviewJournal
	for _, f := range s.surf.Findings {
		if f.dismissed() {
			continue
		}
		if category != "" && f.Category != category {
			continue
		}
		if minSev > model.SevInfo && f.effectiveSev() < minSev {
			continue
		}
		logs = append(logs, setFindingStatusLocked(f, u.Status, u.Note, user, now))
	}
	s.journalFindingReviewsLocked(logs...)

	pending, dismissed := s.findingCountsLocked()
	return &FindingReviewResult{
		Updated:           len(logs),
		FindingsPending:   pending,
		FindingsDismissed: dismissed,
		SurfaceScore:      s.surfaceScoreLocked(),
		Compromised:       len(s.compromisedLocked()),
	}, nil
}

// findingToIncidentStatus 将风险发现处置状态映射为联动关闭安全事件时的状态。
func findingToIncidentStatus(status string) string {
	switch status {
	case FindingFixed:
		return IncResolved
	case FindingAccepted:
		return IncIgnored
	case FindingFalsePositive:
		return IncFalsePositive
	}
	return ""
}

// DisposeCompromised 从安全评估「失陷研判」直接处置一个疑似失陷资产（Web 资产或主机）：
//   - 将该资产下所有匹配的失陷 / 攻击成功风险发现标记为已修复、风险接受或误报排除；
//   - 如勾选 linkIncidents，同步关闭关联的未关闭安全事件（主机事件或关联攻击源事件），联动消减大屏疑似成功与失陷资产计数。
func (s *Store) DisposeCompromised(asset, kind, status, note, user string, linkIncidents bool) (*CompromisedDisposeResult, error) {
	asset = strings.TrimSpace(asset)
	note = strings.TrimSpace(note)
	if asset == "" || (kind != "web" && kind != "host") {
		return nil, ErrCompromiseArg
	}
	if status == "" || FindingStatusLabel[status] == "" {
		return nil, ErrFindingStatus
	}
	if utf8.RuneCountInString(note) > 500 {
		return nil, ErrFindingNote
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	var matched []*Finding
	incKeys := map[string]bool{}
	if kind == "host" {
		incKeys[asset] = true
	}
	for _, f := range s.surf.Findings {
		if f.dismissed() || f.Asset != asset {
			continue
		}
		switch kind {
		case "web":
			if f.Category != "攻击成功研判" {
				continue
			}
			for _, ip := range f.IPs {
				if ip != "" {
					incKeys[ip] = true
				}
			}
		case "host":
			if f.Category != "失陷迹象" || f.effectiveSev() < model.SevHigh {
				continue
			}
		}
		matched = append(matched, f)
	}
	if len(matched) == 0 {
		return nil, ErrNoFinding
	}

	var logs []findingReviewJournal
	for _, f := range matched {
		logs = append(logs, setFindingStatusLocked(f, status, note, user, now))
	}
	s.journalFindingReviewsLocked(logs...)

	res := &CompromisedDisposeResult{FindingsUpdated: len(matched)}
	if linkIncidents {
		linkStatus := findingToIncidentStatus(status)
		var closedIncs []*Incident
		for key := range incKeys {
			id, ok := s.incByKey[key]
			if !ok {
				continue
			}
			inc := s.incidents[id]
			if inc == nil || !inc.active() {
				continue
			}
			incNote := note
			if incNote == "" {
				incNote = fmt.Sprintf("失陷研判处置联动（%s → %s）", asset, FindingStatusLabel[status])
			}
			var actions []string
			actions = append(actions, fmt.Sprintf("失陷研判处置联动（%s）：%s", asset, FindingStatusLabel[status]))
			actions = append(actions, "状态："+IncidentStatusLabel[inc.Status]+" → "+IncidentStatusLabel[linkStatus])
			inc.Status = linkStatus
			inc.Closed, inc.ClosedSev = now, inc.Severity
			if inc.Success > 0 {
				actions = append(actions, fmt.Sprintf("同步消减疑似攻击成功计数 %d 次", inc.Success))
			}
			inc.Notes = appendNote(inc.Notes, IncidentNote{Time: now, User: user, Action: strings.Join(actions, "；"), Text: incNote})
			inc.touch(now)
			closedIncs = append(closedIncs, inc)
			res.Incidents = append(res.Incidents, inc.view(now))
		}
		s.journalLocked(closedIncs...)
	}

	res.FindingsPending, res.FindingsDismissed = s.findingCountsLocked()
	res.SurfaceScore = s.surfaceScoreLocked()
	res.Compromised = len(s.compromisedLocked())
	res.SuccessPending, _, _, _ = s.successStatsLocked()
	return res, nil
}
