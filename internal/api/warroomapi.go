package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"netsa/internal/alert"
	"netsa/internal/auth"
	"netsa/internal/block"
	"netsa/internal/store"
	"netsa/internal/suppress"
)

func actorOf(r *http.Request) string {
	if sess := sessionOf(r); sess != nil && sess.User != "" {
		return sess.User
	}
	return "anonymous"
}

// WarModeSettings 是护网行动 / 重保战情模式的配置（持久化至 war-mode.json）。
type WarModeSettings struct {
	Enabled     bool      `json:"enabled"`
	Title       string    `json:"title"`        // 如：2026 年度攻防演练重保值守
	DutyLead    string    `json:"duty_lead"`    // 值班负责人
	DutyContact string    `json:"duty_contact"` // 应急值班电话 / 群号
	EndTime     string    `json:"end_time"`     // 重保截止时间（YYYY-MM-DD HH:MM，可选）
	StrictAlert bool      `json:"strict_alert"` // 重保模式自动强化告警关注提示
	UpdatedAt   time.Time `json:"updated_at,omitzero"`
	UpdatedBy   string    `json:"updated_by,omitempty"`
}

const warModeFile = "war-mode.json"

func (s *Server) warMode() WarModeSettings {
	s.warMu.RLock()
	if s.warLoaded {
		cur := s.warCur
		s.warMu.RUnlock()
		return cur
	}
	s.warMu.RUnlock()

	s.warMu.Lock()
	defer s.warMu.Unlock()
	if s.warLoaded {
		return s.warCur
	}
	s.warCur = WarModeSettings{Title: "网络安全重保战情值守", StrictAlert: true}
	if s.StateDir != "" {
		if b, err := os.ReadFile(filepath.Join(s.StateDir, warModeFile)); err == nil {
			var saved WarModeSettings
			if json.Unmarshal(b, &saved) == nil {
				s.warCur = saved
			}
		}
	}
	s.warLoaded = true
	return s.warCur
}

func (s *Server) warModeGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.warMode())
}

func (s *Server) warModeUpdate(w http.ResponseWriter, r *http.Request) {
	var f WarModeSettings
	if !decodeForm(w, r, &f) {
		return
	}
	f.Title = strings.TrimSpace(f.Title)
	if f.Title == "" {
		f.Title = "网络安全重保战情值守"
	}
	f.DutyLead = strings.TrimSpace(f.DutyLead)
	f.DutyContact = strings.TrimSpace(f.DutyContact)
	f.EndTime = strings.TrimSpace(f.EndTime)
	f.UpdatedAt = time.Now()
	f.UpdatedBy = actorOf(r)

	s.warMu.Lock()
	s.warCur = f
	s.warLoaded = true
	s.warMu.Unlock()

	var saveErr error
	if s.StateDir != "" {
		_ = os.MkdirAll(s.StateDir, 0o750)
		p := filepath.Join(s.StateDir, warModeFile)
		b, _ := json.MarshalIndent(f, "", "  ")
		tmp := p + ".tmp"
		if err := os.WriteFile(tmp, b, 0o600); err != nil {
			saveErr = err
		} else if err := os.Rename(tmp, p); err != nil {
			_ = os.Remove(tmp)
			saveErr = err
		}
	}
	s.audit(r, "切换重保战情模式", fmt.Sprintf("enabled=%v title=%s", f.Enabled, f.Title), saveErr)
	if saveErr != nil {
		writeError(w, http.StatusInternalServerError, "保存重保配置失败："+saveErr.Error())
		return
	}
	writeJSON(w, f)
}

// warBriefReport 导出《网络安全重保每日战报》（GET /api/reports/war-brief?format=html|doc），
// 纯静态 HTML/CSS（无内联脚本，完全兼容严格 CSP），支持浏览器一键打印/另存 PDF 或直接以 Word .doc 打开汇报。
func (s *Server) warBriefReport(w http.ResponseWriter, r *http.Request) {
	wm := s.warMode()
	now := s.now()
	ov := s.Store.Overview()
	as := s.Store.Assess(s.visibility(nil))
	day := s.Store.DailySummary(24 * time.Hour)

	var aiLine string
	if s.AIGateway != nil {
		tel := s.AIGateway.Telemetry()
		aiLine = fmt.Sprintf("内联 AI 防火墙处理 %d 次（实时阻断 %d 次，动态脱敏还原 %d 次，MCP 工具拦截 %d 次）",
			tel.Requests, tel.Blocked, tel.Redacted, tel.MCPBlocked)
	} else {
		aiLine = "未启用内联 AI 防火墙"
	}
	var ipsLine string
	if s.Block != nil && s.Block.Enabled() {
		var active, pending, autoCnt int
		for _, it := range s.Block.List(0) {
			switch it.Status {
			case block.StatusActive:
				active++
				if it.Auto {
					autoCnt++
				}
			case block.StatusPending:
				pending++
			}
		}
		ipsLine = fmt.Sprintf("联动封禁生效 %d 个攻击 IP（待审批 %d · 自动封禁 %d 个）", active, pending, autoCnt)
	} else {
		ipsLine = "当前为 IDS 监测模式"
	}

	var topRows strings.Builder
	for i, a := range day.TopAttackers {
		if i >= 10 {
			break
		}
		topRows.WriteString(fmt.Sprintf("<tr><td>%d</td><td><code>%s</code></td><td>%s</td><td>%.0f</td><td>%d</td></tr>",
			i+1, html.EscapeString(a.IP), html.EscapeString(strings.TrimSpace(a.Country+" "+a.City)), a.Score, a.Attacks))
	}
	if topRows.Len() == 0 {
		topRows.WriteString(`<tr><td colspan="5" style="text-align:center;color:#64748b">近 24 小时暂无高危攻击源</td></tr>`)
	}

	var actRows strings.Builder
	for i, act := range as.Actions {
		if i >= 10 {
			break
		}
		actRows.WriteString(fmt.Sprintf("<tr><td><b>%s</b></td><td>%s</td><td>%s</td></tr>",
			html.EscapeString(act.Priority), html.EscapeString(act.Title), html.EscapeString(act.Reason)))
	}
	if actRows.Len() == 0 {
		actRows.WriteString(`<tr><td colspan="3" style="text-align:center;color:#15803d">当前无待处置 P0/P1 高危项</td></tr>`)
	}

	zeroCompBadge := `<span style="color:#15803d;font-weight:700">✓ 零失陷（防线稳固）</span>`
	if len(as.Compromised) > 0 {
		zeroCompBadge = fmt.Sprintf(`<span style="color:#dc2626;font-weight:700">⚠ 发现 %d 个疑似失陷资产，需立即排查</span>`, len(as.Compromised))
	}

	docHTML := fmt.Sprintf(`<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>%s · 每日战报 (%s)</title>
<style>
  body { font-family: "Microsoft YaHei", "PingFang SC", -apple-system, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 28px; line-height: 1.65; }
  .sheet { max-width: 960px; margin: 0 auto; background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 32px 36px; box-shadow: 0 8px 24px rgba(15,23,42,.06); }
  .head { border-bottom: 2px solid #0d9488; padding-bottom: 16px; margin-bottom: 22px; display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; }
  h1 { margin: 0; font-size: 22px; color: #0f172a; }
  .meta { font-size: 12.5px; color: #475569; margin-top: 6px; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 18px 0 24px; }
  .kpi { border: 1px solid #e2e8f0; border-top: 3px solid #0d9488; border-radius: 8px; padding: 12px 14px; background: #f8fafc; }
  .kpi .l { font-size: 12px; color: #64748b; }
  .kpi .v { font-size: 24px; font-weight: 700; margin: 4px 0; font-family: Consolas, monospace; }
  .kpi .s { font-size: 11.5px; color: #475569; }
  h2 { font-size: 15px; border-left: 4px solid #0d9488; padding-left: 10px; margin: 24px 0 10px; }
  table { width: 100%%; border-collapse: collapse; font-size: 13px; margin-bottom: 16px; }
  th, td { border: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; }
  th { background: #f1f5f9; color: #334155; font-weight: 600; }
  .box { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 16px; font-size: 13.5px; }
  .foot { margin-top: 28px; border-top: 1px solid #e2e8f0; padding-top: 12px; font-size: 12px; color: #64748b; display: flex; justify-content: space-between; }
  @media print { body { background: #fff; padding: 0; } .sheet { border: 0; box-shadow: none; padding: 12px; } }
</style>
</head>
<body>
<div class="sheet">
  <div class="head">
    <div>
      <h1>%s · 安全重保每日战报</h1>
      <div class="meta">报告周期：%s ~ %s · 值班负责人：%s %s</div>
    </div>
    <div style="text-align:right;font-size:13px">失陷防线研判：%s</div>
  </div>
  <div class="kpis">
    <div class="kpi"><div class="l">安全基线评分</div><div class="v">%d 分</div><div class="s">%s %s</div></div>
    <div class="kpi"><div class="l">近 24 小时攻击</div><div class="v">%d</div><div class="s">已拦截 %d（拦截率 %.1f%%）</div></div>
    <div class="kpi"><div class="l">疑似成功待核查</div><div class="v" style="color:%s">%d</div><div class="s">已消减处置 %d 次</div></div>
    <div class="kpi"><div class="l">活跃攻击源</div><div class="v">%d</div><div class="s">新增 %d · 高危以上 %d</div></div>
  </div>
  <h2>一、全域防线与 AI 防护战果</h2>
  <div class="box">
    <div>• <b>整体研判</b>：%s</div>
    <div>• <b>IPS 主动拦截</b>：%s</div>
    <div>• <b>AI 安全防护</b>：%s</div>
    <div>• <b>累计日志处理</b>：Web %d · 防火墙 %d · 覆盖 %d 国家/地区</div>
  </div>
  <h2>二、近 24 小时高危攻击源 TOP 10</h2>
  <table><thead><tr><th>#</th><th>攻击源 IP</th><th>归属地</th><th>威胁评分</th><th>攻击次数</th></tr></thead><tbody>%s</tbody></table>
  <h2>三、优先整改与待办清单</h2>
  <table><thead><tr><th>优先级</th><th>事项</th><th>摘要说明</th></tr></thead><tbody>%s</tbody></table>
  <div class="foot"><span>由 NETSA XDR · IPS 智能安全运营平台自动生成</span><span>生成时间：%s</span></div>
</div>
</body>
</html>`,
		html.EscapeString(wm.Title), now.Format("2006-01-02"),
		html.EscapeString(wm.Title),
		now.Add(-24*time.Hour).Format("2006-01-02 15:04"), now.Format("2006-01-02 15:04"),
		html.EscapeString(firstNonEmpty(wm.DutyLead, "安全运营值班组")), html.EscapeString(wm.DutyContact),
		zeroCompBadge,
		as.Score, html.EscapeString(as.Grade), html.EscapeString(as.GradeLabel),
		day.Attacks, day.Blocked, pctFloat(day.Blocked, day.Attacks),
		colorIf(day.Success > 0, "#dc2626", "#15803d"), day.Success, day.DismissedSuccess,
		day.Attackers, day.NewAttackers, day.HighActive,
		html.EscapeString(as.Verdict), html.EscapeString(ipsLine), html.EscapeString(aiLine),
		ov.Totals.Web, ov.Totals.Firewall, ov.CountryCount,
		topRows.String(), actRows.String(), now.Format("2006-01-02 15:04:05"),
	)

	s.audit(r, "导出重保每日战报", "format="+r.URL.Query().Get("format"), nil)
	if strings.EqualFold(r.URL.Query().Get("format"), "doc") {
		w.Header().Set("Content-Type", "application/msword; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="netsa-war-brief-`+now.Format("20060102")+`.doc"`)
	} else {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	}
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(docHTML))
}

func (s *Server) actionSecret() []byte {
	s.warMu.Lock()
	defer s.warMu.Unlock()
	if len(s.actSecret) > 0 {
		return s.actSecret
	}
	var key []byte
	if s.StateDir != "" {
		p := filepath.Join(s.StateDir, "im-action.key")
		if b, err := os.ReadFile(p); err == nil && len(b) >= 32 {
			key = b[:32]
		} else {
			key = make([]byte, 32)
			_, _ = rand.Read(key)
			_ = os.MkdirAll(s.StateDir, 0o750)
			_ = os.WriteFile(p, key, 0o600)
		}
	} else {
		key = make([]byte, 32)
		_, _ = rand.Read(key)
	}
	s.actSecret = key
	return s.actSecret
}

// SignIMAction 为告警通知卡片签发短期一次性快捷处置令牌。
func (s *Server) SignIMAction(action, target string, incID uint64) string {
	return alert.SignActionToken(s.actionSecret(), alert.ActionPayload{
		Action: action, Target: target, IncID: incID,
	}, 2*time.Hour)
}

type quickActionForm struct {
	Token  string `json:"token,omitempty"`
	Action string `json:"action,omitempty"` // block_ip | mark_fp | resolve | enable_vpatch | create_suppression
	Target string `json:"target,omitempty"`
	IncID  uint64 `json:"incident_id,omitempty"`
	RuleID string `json:"rule_id,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// consumeActionToken 校验一次性 IM 快捷处置令牌尚未被消费，防止同一签名链接被重放提交。
func (s *Server) consumeActionToken(tok string, expUnix int64) bool {
	sum := sha256.Sum256([]byte(tok))
	key := hex.EncodeToString(sum[:16])
	now := time.Now()
	exp := time.Unix(expUnix, 0)
	if exp.Before(now) {
		exp = now.Add(2 * time.Hour)
	}
	s.warMu.Lock()
	defer s.warMu.Unlock()
	if s.usedTokens == nil {
		s.usedTokens = map[string]time.Time{}
	}
	if len(s.usedTokens) > 4096 {
		for k, t := range s.usedTokens {
			if now.After(t) {
				delete(s.usedTokens, k)
			}
		}
	}
	if _, used := s.usedTokens[key]; used {
		return false
	}
	s.usedTokens[key] = exp
	return true
}

// alertQuickAction 执行来自 IM 审批卡片（校验签名令牌）或 AI 深度调查建议的一键联动处置（POST /api/alert/action）。
func (s *Server) alertQuickAction(w http.ResponseWriter, r *http.Request) {
	var f quickActionForm
	if !decodeForm(w, r, &f) {
		return
	}
	if f.Token != "" {
		p, err := alert.VerifyActionToken(s.actionSecret(), f.Token, time.Now())
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if !s.consumeActionToken(f.Token, p.Exp) {
			writeError(w, http.StatusConflict, "该快捷处置令牌已使用，请勿重复提交")
			return
		}
		f.Action, f.Target, f.IncID = p.Action, p.Target, p.IncID
	}
	actor := actorOf(r)
	reason := strings.TrimSpace(f.Reason)
	if reason == "" {
		reason = "一键联动处置（" + actor + "）"
	}

	switch f.Action {
	case "block_ip":
		if s.Block == nil || !s.Block.Enabled() {
			writeError(w, http.StatusBadRequest, "联动封禁未启用，请先在「主动防护 IPS」开启联动封禁")
			return
		}
		ip := strings.TrimSpace(f.Target)
		if ip == "" {
			writeError(w, http.StatusBadRequest, "缺少封禁目标 IP")
			return
		}
		rec, err := s.Block.Request(ip, reason, 24*time.Hour, f.IncID, actor)
		s.audit(r, "快捷联动封禁", ip+" incident=#"+strconv.FormatUint(f.IncID, 10), err)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.cache.clear()
		writeJSON(w, map[string]any{"ok": true, "message": "已提交封禁申请：" + ip, "record": rec})

	case "mark_fp", "mark_false_positive":
		if f.IncID == 0 {
			writeError(w, http.StatusBadRequest, "缺少事件编号")
			return
		}
		res, err := s.Store.UpdateIncidents([]uint64{f.IncID}, actor, store.IncidentUpdate{
			Status: store.IncFalsePositive, Note: reason,
		})
		s.audit(r, "快捷标记误报", "#"+strconv.FormatUint(f.IncID, 10), err)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.cache.clear()
		writeJSON(w, map[string]any{"ok": true, "message": "已将事件 #" + strconv.FormatUint(f.IncID, 10) + " 标记为误报", "incidents": res})

	case "resolve", "resolve_incident":
		if f.IncID == 0 {
			writeError(w, http.StatusBadRequest, "缺少事件编号")
			return
		}
		res, err := s.Store.UpdateIncidents([]uint64{f.IncID}, actor, store.IncidentUpdate{
			Status: store.IncResolved, Note: reason,
		})
		s.audit(r, "快捷确认处置", "#"+strconv.FormatUint(f.IncID, 10), err)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.cache.clear()
		writeJSON(w, map[string]any{"ok": true, "message": "已将事件 #" + strconv.FormatUint(f.IncID, 10) + " 标记为已处置", "incidents": res})

	case "create_suppression":
		if s.Suppress == nil {
			writeError(w, http.StatusBadRequest, "误报抑制模块未初始化")
			return
		}
		sr := suppress.Rule{
			RuleID:  strings.TrimSpace(f.RuleID),
			Reason:  clipRunes(reason, 180),
			Creator: actor,
		}
		tgt := strings.TrimSpace(f.Target)
		if tgt != "" {
			if _, err := netip.ParseAddr(tgt); err == nil {
				sr.IP = tgt
			} else if _, err := netip.ParsePrefix(tgt); err == nil {
				sr.IP = tgt
			} else {
				sr.Target = tgt
			}
		}
		created, err := s.Suppress.Add(sr, 30)
		s.audit(r, "快捷创建误报抑制", fmt.Sprintf("rule=%s ip=%s target=%s", sr.RuleID, sr.IP, sr.Target), err)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.cache.clear()
		writeJSON(w, map[string]any{"ok": true, "message": "已创建 30 天误报抑制规则（#" + created.ID + "）", "rule": created})

	case "enable_vpatch":
		if sess := sessionOf(r); sess != nil && !auth.RoleAtLeast(sess.Role, auth.RoleAdmin) {
			writeError(w, http.StatusForbidden, "切换虚拟补丁模式需要管理员权限")
			return
		}
		if s.Shield == nil || strings.TrimSpace(f.RuleID) == "" {
			writeError(w, http.StatusBadRequest, "缺少虚拟补丁规则编号或虚拟补丁未就绪")
			return
		}
		if err := s.Shield.SetRule(strings.TrimSpace(f.RuleID), "block", actor); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.audit(r, "快捷启用虚拟补丁拦截", f.RuleID, nil)
		s.cache.clear()
		writeJSON(w, map[string]any{"ok": true, "message": "已将虚拟补丁 " + f.RuleID + " 切为拦截模式"})

	default:
		writeError(w, http.StatusBadRequest, "不支持的快捷处置动作："+f.Action)
	}
}

func pctFloat(part, whole int64) float64 {
	if whole <= 0 {
		return 0
	}
	return float64(part) * 100 / float64(whole)
}

func colorIf(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}
