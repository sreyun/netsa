package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"netsa/internal/alert"
	"netsa/internal/bas"
	"netsa/internal/block"
	"netsa/internal/model"
	"netsa/internal/soar"
	"netsa/internal/store"
)

func (s *Server) ensureSOAR() *soar.Engine {
	s.soarMu.Lock()
	defer s.soarMu.Unlock()
	if s.SOAR != nil {
		return s.SOAR
	}
	s.SOAR = soar.New(s.StateDir, soar.Hooks{
		RequestBlock: func(ip, reason string, ttlHours int, incidentID uint64, requireApproval bool, actor string) (string, error) {
			if s.Block == nil || !s.Block.Enabled() {
				return "", fmt.Errorf("联动封禁未启用")
			}
			it, err := s.Block.Request(ip, reason, time.Duration(ttlHours)*time.Hour, incidentID, actor)
			if err != nil {
				return "", err
			}
			if !requireApproval && it.Status == block.StatusPending {
				approver := actor
				if approver == "" || approver == it.RequestedBy {
					approver = "soar-auto"
				}
				if approved, aerr := s.Block.Approve(it.ID, approver); aerr == nil {
					it = approved
				} else if errors.Is(aerr, block.ErrSelf) {
					if approved, aerr2 := s.Block.Approve(it.ID, "soar-auto"); aerr2 == nil {
						it = approved
					}
				}
			}
			s.cache.clear()
			return fmt.Sprintf("封禁单 #%d（状态：%s）", it.ID, it.Status), nil
		},
		NotifyIM: func(title, detail, ip string, sev model.Severity, incidentID uint64) error {
			if s.Notifier == nil {
				return fmt.Errorf("通知器未初始化")
			}
			s.Notifier.Notify(fmt.Sprintf("soar|%s|%d|%d", ip, incidentID, time.Now().Unix()/60), alert.Event{
				Kind: "alert", Severity: sev, Title: title, Category: "SOAR 联动",
				IP: ip, Evidence: detail, Time: time.Now(),
			})
			return nil
		},
		AssignIncident: func(incidentID uint64, assignee, note, actor string) error {
			if s.Store == nil {
				return fmt.Errorf("事件存储未初始化")
			}
			u := store.IncidentUpdate{Note: note, Status: store.IncInvestigating}
			if strings.TrimSpace(assignee) != "" {
				a := strings.TrimSpace(assignee)
				u.Assignee = &a
			}
			_, err := s.Store.UpdateIncidents([]uint64{incidentID}, actor, u)
			return err
		},
	})
	return s.SOAR
}

// StartSOAR 启动后台动态 SOAR 异步编排消费协程。
func (s *Server) StartSOAR(ctx context.Context) {
	if s == nil {
		return
	}
	s.ensureSOAR().Start(ctx)
}

// OnAlertSOAR 由主流水线在产生新告警时调用，异步投递至动态 SOAR 引擎（绝不阻塞检测）。
func (s *Server) OnAlertSOAR(a *model.Alert) {
	if s == nil || a == nil {
		return
	}
	eng := s.ensureSOAR()
	isAI := strings.HasPrefix(a.RuleID, "ai-") || strings.Contains(strings.ToLower(a.Category), "ai")
	eng.Enqueue(soar.EventContext{
		IncidentID: a.IncidentID,
		IP:         a.SrcIP,
		Target:     a.Target,
		Title:      a.Name,
		Category:   a.Category,
		Severity:   a.Severity,
		Proven:     a.Proven || a.Result == model.ResultSuccess,
		IsAIRisk:   isAI,
		Evidence:   a.Evidence,
	})
}

func (s *Server) soarList(w http.ResponseWriter, r *http.Request) {
	eng := s.ensureSOAR()
	books, runs := eng.List()
	if books == nil {
		books = []soar.Playbook{}
	}
	if runs == nil {
		runs = []soar.RunRecord{}
	}
	writeJSON(w, map[string]any{
		"playbooks":  books,
		"runs":       runs,
		"connectors": soar.ConnectorCatalog(),
	})
}

func (s *Server) soarUpsert(w http.ResponseWriter, r *http.Request) {
	var pb soar.Playbook
	if !decodeForm(w, r, &pb) {
		return
	}
	eng := s.ensureSOAR()
	saved, err := eng.Upsert(pb, s.user(r))
	s.audit(r, "保存 SOAR 编排剧本", pb.ID, err)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, saved)
}

func (s *Server) soarDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.ensureSOAR().Delete(id)
	s.audit(r, "删除 SOAR 编排剧本", id, err)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) soarRun(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		IP         string `json:"ip"`
		User       string `json:"user"`
		Target     string `json:"target"`
		IncidentID uint64 `json:"incident_id"`
		DryRun     bool   `json:"dry_run"`
	}
	if r.ContentLength > 0 && !decodeForm(w, r, &req) {
		return
	}
	if req.IP == "" {
		req.IP = "198.51.100.10"
	}
	if req.Target == "" {
		req.Target = "demo-service"
	}
	rec, err := s.ensureSOAR().RunManual(r.Context(), id, soar.EventContext{
		IncidentID: req.IncidentID,
		IP:         req.IP,
		User:       req.User,
		Target:     req.Target,
		Title:      "手动触发 / 演练测试",
		Category:   "安全响应演练",
		Severity:   model.SevHigh,
		Proven:     true,
	}, s.user(r), req.DryRun)
	s.audit(r, "执行 SOAR 剧本", fmt.Sprintf("%s (dry_run=%v)", id, req.DryRun), err)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, rec)
}

// ---------------- Micro-BAS 安全攻防自验证 ----------------

func (s *Server) basRun(w http.ResponseWriter, r *http.Request) {
	rep := bas.Run(r.Context(), s.engine(), s.Shield, s.AIGateway)
	s.basMu.Lock()
	s.basLast = &rep
	s.basMu.Unlock()
	s.audit(r, "运行 Micro-BAS 防护有效性自测", fmt.Sprintf("得分 %d（%s），检出 %d/%d", rep.Score, rep.Grade, rep.Detected, rep.Total), nil)
	writeJSON(w, rep)
}

func (s *Server) basLastReport(w http.ResponseWriter, r *http.Request) {
	s.basMu.RLock()
	rep := s.basLast
	s.basMu.RUnlock()
	if rep == nil {
		writeJSON(w, map[string]any{"ready": false})
		return
	}
	writeJSON(w, map[string]any{"ready": true, "report": rep})
}
