package api

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"netsa/internal/ai"
	"netsa/internal/aiuse"
	"netsa/internal/model"
	"netsa/internal/rawlog"
	"netsa/internal/store"
)

// incidentInvestigate 启动 Agentic SOC 自主调查副驾驶（POST /api/incidents/{id}/investigate）：
// 在严格受控的 6 个只读安全工具与步数上限内交叉核实画像、原始日志、攻击链路、异常外连与 AI 会话，
// 返回透明的调查轨迹、证据链根因报告及可一键审批执行的处置清单。
func (s *Server) incidentInvestigate(w http.ResponseWriter, r *http.Request) {
	if s.AI == nil || !s.AI.Enabled() {
		writeError(w, http.StatusBadRequest, "未启用外部大模型，请先在「接入与策略 → 自学习与模型 → 外部大模型研判」中配置并启用")
		return
	}
	id, _ := strconv.ParseUint(r.PathValue("id"), 10, 64)
	d := s.Store.Incident(id)
	if d == nil {
		writeError(w, http.StatusNotFound, store.ErrNoIncident.Error())
		return
	}
	extendDeadline(w, 3*time.Minute)
	masker := ai.NewMasker(s.AI.Status().Desensitize)
	initialFacts := s.incidentFacts(d, masker)

	tools := []ai.ToolDef{
		{Name: "get_attacker_profile", Description: "查询攻击源 IP 的完整画像、归属地、工具指纹、JA3/JA4、威胁情报与同源关联", ArgsHint: `{"ip":"攻击源IP"}`},
		{Name: "get_asset_attack_chain", Description: "查询受攻击站点或主机的 8 阶段攻击链路与失陷研判结论", ArgsHint: `{"asset":"站点域名或主机IP"}`},
		{Name: "search_raw_logs", Description: "在留存的原始日志中检索攻击发生前后时间窗内的真实请求与响应原文", ArgsHint: `{"ip":"IP","q":"可选关键字"}`},
		{Name: "check_outbound_and_ai", Description: "检查该来源或受攻击资产是否存在攻击后异常外连或高风险 AI 推理会话", ArgsHint: `{"ip":"IP"}`},
		{Name: "get_similar_history", Description: "查询平台自学习中该来源、规则与目标的历史人工研判误报率与相似案例", ArgsHint: `{"ip":"攻击源IP"}`},
	}

	execTool := func(ctx context.Context, tool string, args map[string]string) (string, error) {
		switch tool {
		case "get_attacker_profile":
			ip := strings.TrimSpace(args["ip"])
			if ip == "" {
				ip = d.Key
			}
			p := s.Store.IPDetail(ip)
			if p == nil || p.Profile == nil {
				return "未找到该 IP 画像", nil
			}
			pr := p.Profile
			var sb strings.Builder
			sb.WriteString(fmt.Sprintf("IP=%s 归属地=%s 等级=%s 评分=%.0f 总事件=%d 攻击=%d 疑似成功=%d 已拦截=%d\n",
				masker.Mask(pr.IP), pr.Geo.Location(), pr.Level.Label(), pr.Score, pr.Events, pr.Attacks, pr.Successes, pr.Denied))
			if len(pr.Intel) > 0 {
				sb.WriteString("威胁情报命中：" + strings.Join(pr.Intel, "、") + "\n")
			}
			if len(pr.Tags) > 0 {
				var tags []string
				for k, v := range pr.Tags {
					tags = append(tags, k+"="+v)
				}
				sb.WriteString("特征标签：" + strings.Join(tags, "、") + "\n")
			}
			if p.Related != nil && p.Related.Total > 0 {
				sb.WriteString(fmt.Sprintf("同源关联 IP 共 %d 个（强关联 %d 个）\n", p.Related.Total, p.Related.Strong))
			}
			return sb.String(), nil

		case "get_asset_attack_chain":
			asset := strings.TrimSpace(args["asset"])
			if asset == "" && len(d.Assets) > 0 {
				asset = d.Assets[0]
			}
			if asset == "" && len(d.Targets) > 0 {
				asset = d.Targets[0].Name
			}
			if asset == "" {
				return "事件未关联具体站点或主机资产", nil
			}
			c := s.Store.AssetChain(asset)
			if c == nil {
				return "该资产暂无攻击链路记录", nil
			}
			var sb strings.Builder
			sb.WriteString(fmt.Sprintf("资产=%s 失陷置信度=%s 结论=%s 涉及来源=%d 总步数=%d\n",
				masker.Mask(c.Name), c.Confidence, masker.Mask(c.Verdict), len(c.SourceList), c.StepsTotal))
			for i, st := range c.Path {
				if i >= 8 {
					break
				}
				sb.WriteString(fmt.Sprintf("- [%s/%s] %s %s -> %s 证据:%s\n",
					st.StageName, st.Severity.Label(), st.Name, masker.Mask(st.Src), fence(masker.Mask(st.Target)), fence(clipRunes(masker.Mask(st.Evidence), 180))))
			}
			return sb.String(), nil

		case "search_raw_logs":
			if s.RawLog == nil {
				return "平台未启用原始日志留存（rawlog）", nil
			}
			ip := strings.TrimSpace(args["ip"])
			if ip == "" {
				ip = d.Key
			}
			from := d.FirstSeen.Add(-30 * time.Minute)
			to := d.LastSeen.Add(30 * time.Minute)
			res, err := s.RawLog.Search(ctx, rawlog.Query{
				From: from, To: to, IP: ip, Keyword: strings.TrimSpace(args["q"]), Limit: 12, MaxRaw: 400,
			})
			if err != nil {
				return "", err
			}
			if len(res.Records) == 0 {
				return "指定时间窗内未检索到原始日志", nil
			}
			var sb strings.Builder
			sb.WriteString(fmt.Sprintf("命中原始日志 %d 条（仅展示脱敏摘录）：\n", len(res.Records)))
			for _, rec := range res.Records {
				sb.WriteString(fmt.Sprintf("- %s [%s/%s] %s\n",
					rec.Time.Format("01-02 15:04:05"), rec.Kind, rec.Source, fence(clipRunes(masker.Mask(rec.Raw), 260))))
			}
			return sb.String(), nil

		case "check_outbound_and_ai":
			ip := strings.TrimSpace(args["ip"])
			if ip == "" {
				ip = d.Key
			}
			var sb strings.Builder
			if p := s.Store.IPDetail(ip); p != nil && p.Profile != nil {
				sb.WriteString(fmt.Sprintf("IP=%s 历史攻击次数=%d 疑似成功=%d\n", masker.Mask(ip), p.Profile.Attacks, p.Profile.Successes))
			}
			if s.AIUse != nil {
				now := s.now()
				sess, _ := s.AIUse.QuerySessions(aiuse.SessionQuery{
					From: now.Add(-72 * time.Hour), To: now, Q: ip, Limit: 8,
				})
				if len(sess) > 0 {
					sb.WriteString(fmt.Sprintf("近 72 小时关联 AI 推理/MCP 会话 %d 条：\n", len(sess)))
					for _, x := range sess {
						sb.WriteString(fmt.Sprintf("- %s %s/%s action=%s risk=%s flags=%s preview=%s\n",
							x.Time.Format("01-02 15:04"), x.Provider, x.Model, x.Action, x.RiskLevel, strings.Join(x.RiskFlags, ","), fence(clipRunes(masker.Mask(x.PromptPreview), 120))))
					}
				} else {
					sb.WriteString("近 72 小时无关联 AI 推理或 MCP 异常会话。\n")
				}
			}
			return sb.String(), nil

		case "get_similar_history":
			if s.Learn == nil {
				return "未启用自学习历史库", nil
			}
			var ids, targets []string
			for _, kv := range d.Rules {
				rid, _, _ := strings.Cut(kv.Name, " ")
				ids = append(ids, rid)
			}
			for _, kv := range d.Targets {
				targets = append(targets, kv.Name)
			}
			h := s.Learn.History(d.Key, ids, targets, d.ID)
			var sb strings.Builder
			sb.WriteString(fmt.Sprintf("该来源历史结论：确认攻击 %d 次，误报 %d 次\n", h.SourceTP, h.SourceFP))
			for _, c := range h.Contexts {
				sb.WriteString(fmt.Sprintf("- 规则 %s @ %s：确认 %d / 误报 %d\n", c.Rule, fence(masker.Mask(c.Target)), c.TP, c.FP))
			}
			return sb.String(), nil

		default:
			return "", fmt.Errorf("未知工具 %s", tool)
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	rep, err := s.AI.Investigate(ctx, initialFacts, tools, execTool)
	s.audit(r, "AI 深度调查事件", fmt.Sprintf("#%d %s verdict=%s steps=%d", d.ID, d.Key, rep.Verdict, len(rep.Steps)), err)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	// 将精炼的深度调查结论写入事件处置时间线，便于多人交接追溯
	note := fmt.Sprintf("[AI 自主调查 · %s · 置信度 %d%% · %d 步取证] %s",
		ai.InvestigationVerdictLabel[rep.Verdict], rep.Confidence, len(rep.Steps), rep.Summary)
	_, _ = s.Store.UpdateIncidents([]uint64{d.ID}, "AI调查副驾驶("+actorOf(r)+")", store.IncidentUpdate{Note: note})
	writeJSON(w, rep)
}

type huntForm struct {
	Question string `json:"question"`
}

// aiHunt 执行自然语言威胁狩猎（POST /api/ai/hunt）：将自然语言编译为严格受控的只读查询计划，安全执行并返回结构化结果与摘要。
func (s *Server) aiHunt(w http.ResponseWriter, r *http.Request) {
	var f huntForm
	if !decodeForm(w, r, &f) {
		return
	}
	f.Question = strings.TrimSpace(f.Question)
	if f.Question == "" || len(f.Question) > 400 {
		writeError(w, http.StatusBadRequest, "请输入 1~400 字符的威胁狩猎问题")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	plan := s.AI.CompileHunt(ctx, f.Question)
	now := s.now()
	from := now.Add(-time.Duration(plan.Hours) * time.Hour)

	var items []any
	var total int
	var digest strings.Builder
	drillHash := "#tab=" + plan.Scope

	switch plan.Scope {
	case "attackers":
		list, n := s.Store.Attackers(store.AttackerQuery{
			MinLevel: model.ParseSeverity(plan.Severity),
			Search:   firstNonEmpty(plan.IP, plan.Query),
			Category: plan.Category,
			Sort:     "score",
			Limit:    30,
		})
		total = n
		for _, a := range list {
			items = append(items, a)
			digest.WriteString(fmt.Sprintf("IP=%s loc=%s score=%.0f attacks=%d level=%s\n", a.IP, a.Location, a.Score, a.Attacks, a.Level.Label()))
		}
		drillHash = "#tab=attackers"

	case "incidents":
		list, n, _ := s.Store.Incidents(store.IncidentQuery{
			Status:      "active",
			MinSeverity: model.ParseSeverity(plan.Severity),
			Search:      firstNonEmpty(plan.IP, plan.Query, plan.Category),
			Limit:       30,
		})
		total = n
		for _, ic := range list {
			items = append(items, ic)
			digest.WriteString(fmt.Sprintf("#%d %s key=%s sev=%s status=%s hits=%d\n", ic.ID, ic.Title, ic.Key, ic.Severity.Label(), ic.Status, ic.Hits))
		}
		drillHash = "#tab=incidents"

	case "chains":
		res := s.Store.ChainList(store.ChainQuery{
			Search:      firstNonEmpty(plan.IP, plan.Query),
			Compromised: strings.Contains(f.Question, "失陷"),
			Limit:       30,
		})
		total = res.Total
		for _, c := range res.Chains {
			items = append(items, c)
			digest.WriteString(fmt.Sprintf("asset=%s conf=%s sev=%s sources=%d verdict=%s\n", c.Name, c.Confidence, c.Severity.Label(), c.Sources, c.Verdict))
		}
		drillHash = "#tab=chains"

	case "rawlog":
		if s.RawLog != nil {
			res, err := s.RawLog.Search(ctx, rawlog.Query{
				From: from, To: now, IP: plan.IP, Keyword: plan.Query, Limit: 30, MaxRaw: 300,
			})
			if err == nil {
				total = len(res.Records)
				for _, rec := range res.Records {
					items = append(items, rec)
					digest.WriteString(fmt.Sprintf("%s [%s] %s\n", rec.Time.Format("01-02 15:04:05"), rec.Source, clipRunes(rec.Raw, 180)))
				}
			}
		}
		drillHash = "#tab=rawlog"

	case "ai_sessions":
		if s.AIUse != nil {
			list, n := s.AIUse.QuerySessions(aiuse.SessionQuery{
				From: from, To: now, Risk: plan.Risk, Q: firstNonEmpty(plan.IP, plan.Query), Limit: 30,
			})
			total = n
			for _, x := range list {
				items = append(items, x)
				digest.WriteString(fmt.Sprintf("%s %s/%s user=%s action=%s risk=%s flags=%s\n",
					x.Time.Format("01-02 15:04"), x.Provider, x.Model, x.User, x.Action, x.RiskLevel, strings.Join(x.RiskFlags, ",")))
			}
		}
		drillHash = "#tab=aiuse"

	default: // alerts
		list := s.Store.Alerts(store.AlertQuery{
			MinSeverity: model.ParseSeverity(plan.Severity),
			Category:    plan.Category,
			IP:          plan.IP,
			Result:      plan.Result,
			Search:      plan.Query,
			From:        from,
			To:          now,
			Limit:       30,
		})
		total = len(list)
		for _, a := range list {
			items = append(items, a)
			digest.WriteString(fmt.Sprintf("%s [%s/%s] %s %s -> %s\n",
				a.Time.Format("01-02 15:04"), a.Severity.Label(), a.Result, a.Name, a.SrcIP, clipRunes(a.Target, 80)))
		}
		drillHash = "#tab=alerts"
	}

	if items == nil {
		items = []any{}
	}
	masker := ai.NewMasker(s.AI.Status().Desensitize)
	summary := s.AI.SummarizeHunt(ctx, f.Question, plan, masker.Mask(digest.String()))
	if summary == "" {
		summary = fmt.Sprintf("已完成「%s」，共匹配 %d 条记录。", plan.Explain, total)
	}
	s.audit(r, "AI 威胁狩猎", fmt.Sprintf("scope=%s total=%d q=%s", plan.Scope, total, clipRunes(f.Question, 80)), nil)
	writeJSON(w, map[string]any{
		"plan":       plan,
		"total":      total,
		"items":      items,
		"summary":    summary,
		"drill_hash": drillHash,
	})
}

type ruleDraftForm struct {
	Advisory string `json:"advisory"`
}

// aiRuleDraft 根据 CVE / PoC / 攻击日志自动生成经 RE2 编译校验的 NETSA 规则草稿与虚拟补丁/Suricata 预览（POST /api/ai/rule-draft）。
func (s *Server) aiRuleDraft(w http.ResponseWriter, r *http.Request) {
	var f ruleDraftForm
	if !decodeForm(w, r, &f) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	draft, err := s.AI.DraftRule(ctx, f.Advisory)
	s.audit(r, "AI 规则工坊生成草稿", draft.ID+" ("+draft.Engine+")", err)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, draft)
}

type ruleReplayForm struct {
	Target   string   `json:"target"`
	Pattern  string   `json:"pattern"`
	Keywords []string `json:"keywords"`
	Hours    int      `json:"hours"`
}

type replaySample struct {
	Time   time.Time `json:"time"`
	SrcIP  string    `json:"src_ip,omitempty"`
	Source string    `json:"source,omitempty"`
	Text   string    `json:"text"`
}

// ruleReplay 对草稿规则在历史留存原始日志（或近期告警缓存）上执行无侵入影子回放，量化误报风险（POST /api/rules/replay）。
func (s *Server) ruleReplay(w http.ResponseWriter, r *http.Request) {
	var f ruleReplayForm
	if !decodeForm(w, r, &f) {
		return
	}
	f.Pattern = strings.TrimSpace(f.Pattern)
	if f.Pattern == "" || len(f.Pattern) > 1000 {
		writeError(w, http.StatusBadRequest, "请提供有效的正则表达式（1~1000 字符）")
		return
	}
	re, err := regexp.Compile("(?i)" + f.Pattern)
	if err != nil {
		writeError(w, http.StatusBadRequest, "正则表达式不兼容 Go RE2："+err.Error())
		return
	}
	hours := f.Hours
	if hours <= 0 {
		hours = 24
	}
	if hours > 168 {
		hours = 168
	}
	var kws []string
	for _, k := range f.Keywords {
		if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
			kws = append(kws, k)
		}
	}
	matchText := func(txt string) bool {
		low := strings.ToLower(txt)
		if len(kws) > 0 {
			hitKw := false
			for _, k := range kws {
				if strings.Contains(low, k) {
					hitKw = true
					break
				}
			}
			if !hitKw {
				return false
			}
		}
		return re.MatchString(low)
	}

	start := time.Now()
	now := s.now()
	from := now.Add(-time.Duration(hours) * time.Hour)
	var scanned, matched int
	ips := map[string]bool{}
	samples := make([]replaySample, 0, 20)
	corpus := "rawlog"

	if s.RawLog != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		res, err := s.RawLog.Search(ctx, rawlog.Query{From: from, To: now, Limit: 5000, MaxRaw: 1024})
		if err == nil {
			for _, rec := range res.Records {
				scanned++
				if matchText(rec.Raw) {
					matched++
					if rec.SrcIP != "" {
						ips[rec.SrcIP] = true
					}
					if len(samples) < 20 {
						samples = append(samples, replaySample{Time: rec.Time, SrcIP: rec.SrcIP, Source: rec.Source, Text: clipRunes(rec.Raw, 220)})
					}
				}
			}
		}
	}
	if scanned == 0 {
		corpus = "alerts_memory"
		alerts := s.Store.Alerts(store.AlertQuery{From: from, To: now, Limit: 5000})
		for _, a := range alerts {
			scanned++
			candidate := a.Target + " " + a.Evidence + " " + a.UA
			if matchText(candidate) {
				matched++
				if a.SrcIP != "" {
					ips[a.SrcIP] = true
				}
				if len(samples) < 20 {
					samples = append(samples, replaySample{Time: a.Time, SrcIP: a.SrcIP, Source: a.Source, Text: clipRunes(a.Target+" | "+a.Evidence, 220)})
				}
			}
		}
	}

	fpRisk := "low"
	fpNote := "历史回放命中极少或为零，误报风险低，适合直接上线观察或启用。"
	if scanned > 0 {
		rate := float64(matched) * 100 / float64(scanned)
		if matched >= 50 && rate >= 5 {
			fpRisk = "high"
			fpNote = fmt.Sprintf("回放命中率偏高（%.1f%%，%d 条），建议先收窄正则表达式或以“影子运行”模式观察。", rate, matched)
		} else if matched >= 10 && rate >= 1 {
			fpRisk = "medium"
			fpNote = fmt.Sprintf("回放命中 %d 条（涉及 %d 个 IP），请抽检下方样本确认非正常业务请求。", matched, len(ips))
		}
	}
	writeJSON(w, map[string]any{
		"corpus":      corpus,
		"hours":       hours,
		"scanned":     scanned,
		"matched":     matched,
		"unique_ips":  len(ips),
		"fp_risk":     fpRisk,
		"fp_note":     fpNote,
		"samples":     samples,
		"duration_ms": time.Since(start).Milliseconds(),
	})
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}
