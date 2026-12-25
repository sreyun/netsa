package api

import (
	"fmt"
	"net/http"
	"sort"
	"time"

	"netsa/internal/model"
	"netsa/internal/store"
)

// ruleQuality 是一条规则在近期告警中的表现：告警量、来源与目标的集中度、研判结论，以及处理建议。
type ruleQuality struct {
	Rule       string   `json:"rule"`
	Name       string   `json:"name"`
	Category   string   `json:"category"`
	Severity   string   `json:"severity"` // 近期告警中最高的等级
	Alerts     int      `json:"alerts"`
	PerDay     float64  `json:"per_day"`
	Share      float64  `json:"share"` // 占全部告警的比例
	Sources    int      `json:"sources"`
	Targets    int      `json:"targets"`
	TopSource  string   `json:"top_source,omitempty"`
	SourceTop  float64  `json:"source_top"` // 最多的来源占该规则告警的比例
	TopTarget  string   `json:"top_target,omitempty"`
	TargetTop  float64  `json:"target_top"`
	Success    int      `json:"success"` // 疑似成功
	Failed     int      `json:"failed"`  // 失败、被拦截
	TP         int      `json:"tp"`
	FP         int      `json:"fp"`
	Precision  float64  `json:"precision"` // 分析员结论的准确率；样本不足为 -1
	Calibrated bool     `json:"calibrated"`
	Advice     []string `json:"advice"`
}

const rqWindow = 7 * 24 * time.Hour

// collectRuleQuality 计算近 7 天规则质量统计（供页面展示与虚拟补丁智能推荐共用）。
func (s *Server) collectRuleQuality() (out []ruleQuality, total int, days float64, first, now time.Time) {
	// 统计窗口以最新一条告警为终点（离线分析、补读的历史日志同样适用），向前 7 天
	all := s.Store.Alerts(store.AlertQuery{Limit: 1 << 20})
	for _, a := range all {
		if a.Time.After(now) {
			now = a.Time
		}
	}
	if now.IsZero() {
		now = time.Now()
	}
	alerts := all[:0:0]
	for _, a := range all {
		if !a.Time.Before(now.Add(-rqWindow)) {
			alerts = append(alerts, a)
		}
	}
	type agg struct {
		q       ruleQuality
		sev     model.Severity
		sources map[string]int
		targets map[string]int
	}
	rules := map[string]*agg{}
	first = now
	for _, a := range alerts {
		if a.RuleID == "" {
			continue
		}
		g := rules[a.RuleID]
		if g == nil {
			g = &agg{q: ruleQuality{Rule: a.RuleID, Name: a.Name, Category: a.Category, Precision: -1}, sources: map[string]int{}, targets: map[string]int{}}
			rules[a.RuleID] = g
		}
		g.q.Alerts++
		g.sev = max(g.sev, a.Severity)
		if a.SrcIP != "" {
			g.sources[a.SrcIP]++
		}
		if a.Target != "" {
			g.targets[a.Target]++
		}
		switch a.Result {
		case model.ResultSuccess:
			g.q.Success++
		case model.ResultFailed, model.ResultBlocked:
			g.q.Failed++
		}
		if a.Time.Before(first) {
			first = a.Time
		}
	}
	days = max(now.Sub(first).Hours()/24, 1)
	if s.Learn != nil {
		for _, st := range s.Learn.Report().Rules {
			if g := rules[st.Rule]; g != nil {
				g.q.TP, g.q.FP, g.q.Precision, g.q.Calibrated = st.TP, st.FP, st.Precision, st.Calibrated
			}
		}
	}
	for _, g := range rules {
		total += g.q.Alerts
	}
	out = make([]ruleQuality, 0, len(rules))
	for _, g := range rules {
		q := g.q
		q.Severity = g.sev.String()
		q.PerDay = float64(q.Alerts) / days
		q.Share = float64(q.Alerts) / float64(max(total, 1))
		q.Sources, q.Targets = len(g.sources), len(g.targets)
		q.TopSource, q.SourceTop = top(g.sources, q.Alerts)
		q.TopTarget, q.TargetTop = top(g.targets, q.Alerts)
		q.Advice = ruleAdvice(q)
		out = append(out, q)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Alerts != out[j].Alerts {
			return out[i].Alerts > out[j].Alerts
		}
		return out[i].Rule < out[j].Rule
	})
	return out, total, days, first, now
}

// rulesQuality 统计最近 7 天（内存中保留的告警范围内）各规则的告警质量，按告警量排序，帮助找出噪声最大的规则。
func (s *Server) rulesQuality(w http.ResponseWriter, r *http.Request) {
	out, total, days, first, now := s.collectRuleQuality()
	top5 := 0
	for i := 0; i < len(out) && i < 5; i++ {
		top5 += out[i].Alerts
	}
	noisy := 0
	for _, q := range out {
		if len(q.Advice) > 0 && q.Success == 0 {
			noisy++
		}
	}
	if len(out) > 200 {
		out = out[:200]
	}
	writeJSON(w, map[string]any{"rules": out, "alerts": total, "days": days, "from": first, "to": now,
		"top5_share": float64(top5) / float64(max(total, 1)), "noisy": noisy})
}

func top(m map[string]int, total int) (string, float64) {
	best, n := "", 0
	for k, v := range m {
		if v > n || v == n && k < best {
			best, n = k, v
		}
	}
	return best, float64(n) / float64(max(total, 1))
}

// ruleAdvice 按告警量、结果与集中度给出处理建议；没有明显问题时为空。
func ruleAdvice(q ruleQuality) []string {
	tips := []string{}
	if q.Success > 0 {
		tips = append(tips, fmt.Sprintf("有 %d 次疑似攻击成功：优先核查（告警列表按结果筛选“疑似成功”）", q.Success))
	}
	if q.Alerts >= 50 && q.Success == 0 && float64(q.Failed) >= float64(q.Alerts)*0.9 {
		tips = append(tips, "命中几乎都是失败或被拦截的探测，不需要逐条处理：告警推送选“按事件”会合并；确认不影响业务后可在规则管理中调低等级")
	}
	if q.Alerts >= 20 && q.SourceTop >= 0.8 && q.TopSource != "" {
		tips = append(tips, fmt.Sprintf("%.0f%% 来自 %s：如果是自有监控、漏洞扫描或合作方，加入白名单或授权扫描登记", q.SourceTop*100, q.TopSource))
	}
	// 多个来源集中命中同一个接口、且多数请求成功响应（不是扫描器探测不存在的页面）：更像是该接口的正常写法
	if q.Alerts >= 20 && q.Sources >= 5 && q.TargetTop >= 0.8 && q.TopTarget != "" && float64(q.Failed) < float64(q.Alerts)*0.5 {
		tips = append(tips, fmt.Sprintf("%d 个来源都集中在 %s：可能是该接口的正常写法，核对后按“规则 + 目标”添加误报抑制", q.Sources, q.TopTarget))
	}
	if q.Precision >= 0 && q.Precision < 0.5 {
		state := "样本继续增加后自学习会自动下调一级"
		if q.Calibrated {
			state = "自学习已自动下调一级"
		}
		tips = append(tips, fmt.Sprintf("分析员判为误报的比例 %.0f%%（%d 次误报 / %d 次确认）：%s", (1-q.Precision)*100, q.FP, q.TP, state))
	}
	return tips
}
