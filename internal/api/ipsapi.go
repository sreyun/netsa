package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"netsa/internal/block"
	"netsa/internal/model"
	"netsa/internal/shield"
	"netsa/internal/store"
)

// ---------------- 攻击面风险发现与失陷资产处置 ----------------

type findingReviewForm struct {
	IDs      []string `json:"ids"`
	All      bool     `json:"all"`
	Category string   `json:"category"`
	Severity string   `json:"severity"`
	Status   string   `json:"status"`
	Note     string   `json:"note"`
}

// surfaceFindingsReview 单条或批量处置攻击面风险发现（POST /api/surface/findings/review）。
// status 为空表示恢复为待处置；all=true 按可选分类与最低等级批量消减所有待处置发现。
func (s *Server) surfaceFindingsReview(w http.ResponseWriter, r *http.Request) {
	var f findingReviewForm
	if !decodeForm(w, r, &f) {
		return
	}
	user := s.user(r)
	if f.All {
		res, err := s.Store.ReviewAllFindings(strings.TrimSpace(f.Category), model.ParseSeverity(f.Severity), user, store.FindingReviewUpdate{
			Status: f.Status, Note: f.Note,
		})
		detail := "全部待处置风险发现 → " + store.FindingStatusLabel[f.Status]
		if f.Category != "" {
			detail = "分类「" + f.Category + "」" + detail
		}
		if res != nil {
			detail += "（" + strconv.Itoa(res.Updated) + " 项）"
		}
		s.audit(r, "批量处置攻击面风险发现", detail, err)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.cache.clear()
		writeJSON(w, res)
		return
	}
	if len(f.IDs) == 0 || len(f.IDs) > 500 {
		writeError(w, http.StatusBadRequest, "请选择 1 ~ 500 项风险发现")
		return
	}
	res, err := s.Store.ReviewFindings(f.IDs, user, store.FindingReviewUpdate{Status: f.Status, Note: f.Note})
	label := store.FindingStatusLabel[f.Status]
	if f.Status == "" {
		label = "恢复待处置"
	}
	s.audit(r, "处置攻击面风险发现", strconv.Itoa(len(f.IDs))+" 项 → "+label, err)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, store.ErrNoFinding) {
			code = http.StatusNotFound
		}
		writeError(w, code, err.Error())
		return
	}
	s.cache.clear()
	writeJSON(w, res)
}

type compromisedDisposeForm struct {
	Asset        string `json:"asset"`
	Kind         string `json:"kind"` // web / host
	Status       string `json:"status"`
	Note         string `json:"note"`
	LinkIncident bool   `json:"link_incident"`
}

// compromisedDispose 从安全评估「失陷研判」直接处置疑似失陷资产（POST /api/compromised/dispose）。
func (s *Server) compromisedDispose(w http.ResponseWriter, r *http.Request) {
	var f compromisedDisposeForm
	if !decodeForm(w, r, &f) {
		return
	}
	user := s.user(r)
	res, err := s.Store.DisposeCompromised(f.Asset, f.Kind, f.Status, f.Note, user, f.LinkIncident)
	detail := f.Asset + "（" + f.Kind + "）→ " + store.FindingStatusLabel[f.Status]
	if f.LinkIncident {
		detail += "（联动关闭事件）"
	}
	s.audit(r, "处置疑似失陷资产", detail, err)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, store.ErrNoFinding) {
			code = http.StatusNotFound
		}
		writeError(w, code, err.Error())
		return
	}
	if len(res.Incidents) > 0 {
		s.learnFeedback(res.Incidents, user)
	}
	s.cache.clear()
	writeJSON(w, res)
}

// ---------------- 虚拟补丁批量切换与 IDS/IPS 态势 ----------------

// shieldBatch 批量切换虚拟补丁模式（POST /api/shield/batch，管理员）：
//   - preset="recommended"：将近 7 天命中多个来源或疑似成功且 0 误报的观察规则一键切为拦截；
//   - preset="critical"：将所有严重级虚拟补丁一键切为拦截；
//   - preset="observe_all"：将默认模式设为观察并清空所有单条覆写（一键回退纯观察 IDS 模式）；
//   - 或显式传入 ids + mode（block / observe / off / ""）。
func (s *Server) shieldBatch(w http.ResponseWriter, r *http.Request) {
	if s.Shield == nil {
		writeError(w, http.StatusNotFound, "虚拟补丁未启用")
		return
	}
	var f struct {
		Preset string   `json:"preset"`
		IDs    []string `json:"ids"`
		Mode   string   `json:"mode"`
	}
	if !decodeForm(w, r, &f) {
		return
	}
	user := s.user(r)
	patches := s.engine().VirtualPatches()
	valid := make(map[string]bool, len(patches))
	for _, p := range patches {
		valid[p.ID] = true
	}

	var updated int
	var desc string
	var err error
	switch strings.ToLower(strings.TrimSpace(f.Preset)) {
	case "observe_all":
		updated, err = s.Shield.ResetAll(shield.ModeObserve, user)
		desc = "一键全部切回观察（重置 " + strconv.Itoa(updated) + " 条覆写）"
	case "critical":
		var ids []string
		for _, p := range patches {
			if p.Severity == "critical" {
				ids = append(ids, p.ID)
			}
		}
		updated, err = s.Shield.SetBatch(ids, shield.ModeBlock, user)
		desc = fmt.Sprintf("严重级规则一键拦截（变更 %d / %d 条）", updated, len(ids))
	case "recommended":
		rq, _, _, _, _ := s.collectRuleQuality()
		stats := make(map[string]ruleQuality, len(rq))
		for _, q := range rq {
			stats[q.Rule] = q
		}
		var ids []string
		for _, p := range patches {
			m, _ := s.Shield.ModeOf(p.ID)
			if m != shield.ModeObserve {
				continue
			}
			st, ok := stats[p.ID]
			if ok && st.FP == 0 && (st.Sources >= 3 || st.Success > 0) {
				ids = append(ids, p.ID)
			}
		}
		updated, err = s.Shield.SetBatch(ids, shield.ModeBlock, user)
		desc = fmt.Sprintf("推荐规则一键拦截（变更 %d 条）", updated)
	case "":
		if len(f.IDs) == 0 || len(f.IDs) > 2000 {
			writeError(w, http.StatusBadRequest, "请选择 1 ~ 2000 条虚拟补丁或指定预设策略")
			return
		}
		var ids []string
		for _, id := range f.IDs {
			if valid[id] {
				ids = append(ids, id)
			}
		}
		if len(ids) == 0 {
			writeError(w, http.StatusNotFound, "没有匹配的虚拟补丁规则")
			return
		}
		updated, err = s.Shield.SetBatch(ids, f.Mode, user)
		desc = fmt.Sprintf("批量修改 %d 条虚拟补丁 → %s", updated, f.Mode)
	default:
		writeError(w, http.StatusBadRequest, "未知预设策略："+f.Preset)
		return
	}
	s.audit(r, "批量修改虚拟补丁模式", desc, err)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.cache.clear()
	counts := map[string]int{}
	for _, p := range patches {
		m, _ := s.Shield.ModeOf(p.ID)
		counts[m]++
	}
	writeJSON(w, map[string]any{"updated": updated, "default": s.Shield.Default(), "counts": counts})
}

// IPSSummary 汇总平台的 IDS（检测）与 IPS（主动拦截）整体防护态势，供大屏与联动防护页使用。
type IPSSummary struct {
	Mode            string `json:"mode"` // ips（主动拦截）/ ids（检测观察）/ off
	BlockEnabled    bool   `json:"block_enabled"`
	AutoMode        string `json:"auto_mode"`
	BlockActive     int    `json:"block_active"`
	BlockActiveAuto int    `json:"block_active_auto"`
	BlockPending    int    `json:"block_pending"`
	BlockObserved   int    `json:"block_observed"`
	BlockLeaking    int    `json:"block_leaking"`
	BlockAuto1h     int    `json:"block_auto_1h"`
	BlockHits       int64  `json:"block_hits"`
	BlockLeakedHits int64  `json:"block_leaked_hits"`
	ShieldDefault   string `json:"shield_default"`
	ShieldTotal     int    `json:"shield_total"`
	ShieldBlock     int    `json:"shield_block"`
	ShieldObserve   int    `json:"shield_observe"`
	ShieldOff       int    `json:"shield_off"`
	AgentsTotal     int    `json:"agents_total"`
	AgentsOnline    int    `json:"agents_online"`
	AgentsError     int    `json:"agents_error"`
	IDSRulesTotal   int    `json:"ids_rules_total"`
	IDSRulesHit     int    `json:"ids_rules_hit"`
	IDSManagedRules int    `json:"ids_managed_rules"`
}

func (s *Server) collectIPSSummary() IPSSummary {
	var out IPSSummary
	out.AutoMode = block.ModeOff
	if s.Block != nil {
		out.BlockEnabled = s.Block.Enabled()
		out.BlockPending, out.BlockActive = s.Block.Counts()
		auto, stats := s.Block.Auto()
		out.AutoMode = auto.Mode
		out.BlockObserved = stats.Observed
		out.BlockAuto1h = stats.LastHour
		out.BlockLeaking = s.Block.Leaking()
		out.BlockHits, out.BlockLeakedHits, out.BlockActiveAuto = s.Block.EffectTotals()
	}
	patches := s.engine().VirtualPatches()
	out.ShieldTotal = len(patches)
	if s.Shield != nil {
		out.ShieldDefault = s.Shield.Default()
		for _, p := range patches {
			m, _ := s.Shield.ModeOf(p.ID)
			switch m {
			case shield.ModeBlock:
				out.ShieldBlock++
			case shield.ModeObserve:
				out.ShieldObserve++
			case shield.ModeOff:
				out.ShieldOff++
			}
		}
	}
	if s.Guard != nil {
		now := time.Now()
		for _, g := range s.Guard.List() {
			out.AgentsTotal++
			if now.Sub(g.Last) <= 5*time.Minute {
				out.AgentsOnline++
			}
			if g.Error != "" {
				out.AgentsError++
			}
		}
	}
	out.IDSRulesTotal, out.IDSRulesHit, _ = s.ruleStats()
	if s.Rules != nil {
		rules, _ := s.Rules.List()
		out.IDSManagedRules = len(rules)
	}
	switch {
	case (out.BlockEnabled && (out.AutoMode == block.ModeEnforce || out.BlockActive > 0)) || out.ShieldBlock > 0:
		out.Mode = "ips"
	case out.IDSRulesTotal > 0 || out.ShieldObserve > 0 || out.AutoMode == block.ModeObserve:
		out.Mode = "ids"
	default:
		out.Mode = "off"
	}
	return out
}

func (s *Server) ipsSummary(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.collectIPSSummary())
}

// ipsSuricata 预览或导出 Suricata IDS/IPS 规则文件（GET /api/ips/suricata?mode=auto|ids|ips&download=1）。
func (s *Server) ipsSuricata(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	mode := strings.ToLower(strings.TrimSpace(q.Get("mode")))
	if mode != "ids" && mode != "ips" {
		mode = "auto"
	}
	var ips []string
	if s.Block != nil && s.Block.Enabled() {
		ips = s.Block.Active()
	}
	sh := s.Shield
	if sh == nil {
		sh, _ = shield.New("")
	}
	payload := sh.Build(s.engine().VirtualPatches(), ips)
	text, n, skipped := shield.SuricataRulesWithMode(payload, mode)
	if q.Get("download") == "1" {
		s.audit(r, "导出 Suricata 规则", fmt.Sprintf("模式 %s，规则 %d 条，封禁 IP %d 个", mode, n, len(payload.IPs)), nil)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="netsa-%s.rules"`, mode))
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(text))
		return
	}
	preview := text
	lines := strings.Split(text, "\n")
	truncated := false
	if len(lines) > 60 {
		preview = strings.Join(lines[:60], "\n") + fmt.Sprintf("\n# …… 另有 %d 行，请点击“下载 .rules”获取完整规则文件\n", len(lines)-60)
		truncated = true
	}
	writeJSON(w, map[string]any{
		"version":    payload.Version,
		"mode":       mode,
		"count":      n,
		"ip_count":   len(payload.IPs),
		"rule_count": len(payload.Rules),
		"skipped":    len(skipped),
		"truncated":  truncated,
		"preview":    preview,
	})
}

// ipsShieldBundle 导出 OpenResty / nginx 虚拟补丁配置包（netsa-shield.json 或 netsa_shield.lua）。
func (s *Server) ipsShieldBundle(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	file := strings.ToLower(strings.TrimSpace(q.Get("file")))
	if file == "lua" {
		if q.Get("download") == "1" {
			s.audit(r, "导出 OpenResty 虚拟补丁模块", "netsa_shield.lua", nil)
			w.Header().Set("Content-Disposition", `attachment; filename="netsa_shield.lua"`)
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(shield.Lua))
		return
	}
	var ips []string
	if s.Block != nil && s.Block.Enabled() {
		ips = s.Block.Active()
	}
	sh := s.Shield
	if sh == nil {
		sh, _ = shield.New("")
	}
	payload := sh.Build(s.engine().VirtualPatches(), ips)
	if q.Get("download") == "1" {
		s.audit(r, "导出虚拟补丁配置", fmt.Sprintf("netsa-shield.json（版本 %s，规则 %d 条，封禁 IP %d 个）", payload.Version, len(payload.Rules), len(payload.IPs)), nil)
		w.Header().Set("Content-Disposition", `attachment; filename="netsa-shield.json"`)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	b, _ := json.MarshalIndent(payload, "", "  ")
	_, _ = w.Write(b)
}
