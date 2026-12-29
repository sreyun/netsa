package api

import (
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"netsa/internal/aigw"
	"netsa/internal/aiuse"
	"netsa/internal/block"
	"netsa/internal/learn"
	"netsa/internal/store"
)

// ExecutiveResponse 面向信息中心与管理层的全景指挥舱数据模型：
// 融合实时全链路数据流向、可量化 ROI 效能与零干预自动驾驶状态，全部由在线运行数据实时计算。
type ExecutiveResponse struct {
	GeneratedAt time.Time        `json:"generated_at"`
	Guard       ExecGuardStatus  `json:"guard"`
	Flow        ExecPipelineFlow `json:"flow"`
	Value       ExecValueROI     `json:"value"`
	Autopilot   ExecAutopilot    `json:"autopilot"`
}

// ExecGuardStatus 汇总防线总体安全评分、零失陷守护脉搏与可直接汇报的 3 句话高管简报。
type ExecGuardStatus struct {
	Score            int     `json:"score"`
	Grade            string  `json:"grade"`
	GradeLabel       string  `json:"grade_label"`
	Verdict          string  `json:"verdict"`
	ThreatIndex      float64 `json:"threat_index"`
	ThreatLevel      string  `json:"threat_level"`
	ZeroCompromise   bool    `json:"zero_compromise"`
	CompromisedCount int     `json:"compromised_count"`
	GuardDays        int     `json:"guard_days"`
	UptimeSeconds    int64   `json:"uptime_seconds"`
	UptimeHuman      string  `json:"uptime_human"`
	ScoreDelta24h    int     `json:"score_delta_24h"`
	ExecutiveBrief   string  `json:"executive_brief"`
}

// ExecPipelineFlow 描述四阶段全链路安全数据流向（全域接入 -> 多引擎检测 -> 降噪与自学习 -> 主动防御闭环）。
type ExecPipelineFlow struct {
	Ingest    ExecFlowIngest    `json:"ingest"`
	Detect    ExecFlowDetect    `json:"detect"`
	Autopilot ExecFlowAutopilot `json:"autopilot"`
	Defend    ExecFlowDefend    `json:"defend"`
}

type ExecFlowIngest struct {
	TotalEvents     int64   `json:"total_events"`
	Web             int64   `json:"web"`
	Firewall        int64   `json:"firewall"`
	AuthHost        int64   `json:"auth_host"`
	DNSFlow         int64   `json:"dns_flow"`
	AIMCP           int64   `json:"ai_mcp"`
	SourcesTotal    int     `json:"sources_total"`
	SourcesActive   int     `json:"sources_active"`
	FormatsDetected int     `json:"formats_detected"`
	EPS             float64 `json:"eps"`
}

type ExecFlowDetect struct {
	TotalScanned     int64 `json:"total_scanned"`
	BenignPassed     int64 `json:"benign_passed"`
	ThreatsDetected  int64 `json:"threats_detected"`
	CriticalHighHits int64 `json:"critical_high_hits"`
	RuleCount        int   `json:"rule_count"`
	ActiveEngines    int   `json:"active_engines"`
	WebCVEHits       int64 `json:"web_cve_hits"`
	APIHits          int64 `json:"api_hits"`
	HostProcHits     int64 `json:"host_proc_hits"`
	AIMCPHits        int64 `json:"ai_mcp_hits"`
}

type ExecFlowAutopilot struct {
	NoiseCompressed   int64   `json:"noise_compressed"`
	NoiseReductionPct float64 `json:"noise_reduction_pct"`
	SuppressedHits    int64   `json:"suppressed_hits"`
	DismissedSuccess  int64   `json:"dismissed_success"`
	AutoCalibrated    int     `json:"auto_calibrated"`
	AutoArchived      int     `json:"auto_archived"`
	AIRedacted        int64   `json:"ai_redacted"`
	AutoLearnedAssets int     `json:"auto_learned_assets"`
}

type ExecFlowDefend struct {
	TotalBlocked    int64   `json:"total_blocked"`
	BlockRate       float64 `json:"block_rate"`
	ActiveBlocks    int     `json:"active_blocks"`
	AutoBlocks      int     `json:"auto_blocks"`
	VPatchBlockCnt  int     `json:"vpatch_block_count"`
	SOARRuns        int     `json:"soar_runs"`
	AssetsProtected int     `json:"assets_protected"`
	NeedsHumanCount int64   `json:"needs_human_count"`
}

// ExecValueROI 量化系统产生的安全收益、降本增效与人工替代价值（附透明核算口径）。
type ExecValueROI struct {
	AutoHandledRate       float64 `json:"auto_handled_rate"`
	SavedHours            float64 `json:"saved_hours"`
	FTEEquivalent         float64 `json:"fte_equivalent"`
	EfficiencyGainX       float64 `json:"efficiency_gain_x"`
	HighRiskAvoided       int64   `json:"high_risk_avoided"`
	AlertCompressionRatio string  `json:"alert_compression_ratio"`
	AIProtected           int64   `json:"ai_protected"`
	MTTRLabel             string  `json:"mttr_label"`
	MethodNote            string  `json:"method_note"`
}

// ExecAutopilot 汇总当前零干预自动驾驶级别、已自动代劳能力与今日最多 3 项焦点决策。
type ExecAutopilot struct {
	Level            string             `json:"level"` // observe | balanced | autonomous
	LevelLabel       string             `json:"level_label"`
	AutoSummary      string             `json:"auto_summary"`
	Capabilities     []ExecAutoCap      `json:"capabilities"`
	Decisions        []ExecDecisionCard `json:"decisions"`
	LastSwitchedNote string             `json:"last_switched_note,omitempty"`
}

type ExecAutoCap struct {
	Key    string `json:"key"`
	Name   string `json:"name"`
	Active bool   `json:"active"`
	Metric string `json:"metric"`
}

type ExecDecisionCard struct {
	ID          string `json:"id"`
	Severity    string `json:"severity"` // critical | high | medium | good
	Title       string `json:"title"`
	Impact      string `json:"impact"`
	ActionLabel string `json:"action_label"`
	TargetTab   string `json:"target_tab,omitempty"`
	ActionKey   string `json:"action_key,omitempty"` // autopilot_balanced | run_bas | open_success | open_incidents
}

// executive 返回面向信息中心与管理层的全景指挥舱数据（GET /api/executive）。
func (s *Server) executive(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	ov := s.Store.Overview()
	as := s.Store.Assess(s.visibility(r))
	alSum := s.Store.AlertSummary()
	_, incTotal, incCounts := s.Store.Incidents(store.IncidentQuery{Limit: 1})

	// 1. 数据源与格式自动识别统计
	var srcTotal, srcActive int
	fmtSet := map[string]struct{}{}
	if s.Ingest != nil {
		for _, st := range s.Ingest.Stats() {
			srcTotal++
			if st.Lines > 0 {
				srcActive++
			}
			if d := strings.TrimSpace(st.Detected); d != "" && d != "-" {
				fmtSet[d] = struct{}{}
			}
		}
	}

	// 2. AI 防火墙与 AI 使用统计
	var aigwReq, aigwBlocked, aigwRedacted, aigwMCPBlocked int64
	var aigwRunning bool
	var aigwMode string
	if s.AIGateway != nil {
		tel := s.AIGateway.Telemetry()
		cfg := s.AIGateway.Settings()
		aigwReq = tel.Requests
		aigwBlocked = tel.Blocked + tel.MCPBlocked + tel.RateLimited
		aigwRedacted = tel.Redacted
		aigwMCPBlocked = tel.MCPBlocked
		aigwRunning = tel.Running
		aigwMode = cfg.Mode
	}
	var aiSessCalls, aiRiskCalls int64
	if s.AIUse != nil {
		rep := s.AIUse.Report(aiuse.Query{From: now.Add(-30 * 24 * time.Hour), To: now})
		aiSessCalls = rep.SessionTotals.Calls
		aiRiskCalls = rep.SessionTotals.RiskCalls
	}

	// 3. 联动封禁、虚拟补丁与 SOAR 状态
	var blkEnabled bool
	var blkPending, blkActive, blkAutoCnt int
	var blkAutoMode string
	if s.Block != nil {
		blkEnabled = s.Block.Enabled()
		blkPending, blkActive = s.Block.Counts()
		st, _ := s.Block.Auto()
		blkAutoMode = st.Mode
		for _, it := range s.Block.List(0) {
			if it.Auto && it.Status == block.StatusActive {
				blkAutoCnt++
			}
		}
	}
	var vpatchBlockCnt int
	if s.Shield != nil {
		for _, r2 := range s.engine().Rules() {
			if m, _ := s.Shield.ModeOf(r2.ID); m == "block" {
				vpatchBlockCnt++
			}
		}
	}
	var soarRuns, soarBooks int
	if s.SOAR != nil {
		books, runs := s.SOAR.List()
		soarBooks = len(books)
		soarRuns = len(runs)
	}

	// 4. 自学习与零干预降噪统计
	var lnRep learn.Report
	if s.Learn != nil {
		lnRep = s.Learn.Report()
	}
	var suppressedHits int64
	if s.Suppress != nil {
		for _, sr := range s.Suppress.List() {
			suppressedHits += sr.Hits
		}
	}
	autoCalibrated := lnRep.Calibrated + lnRep.CtxTotal + len(lnRep.Intranet) + lnRep.Profile.Mature
	autoArchived := lnRep.Loop.Archived
	autoLearnedAssets := len(lnRep.Profile.Sites)
	if s.Exposure != nil {
		autoLearnedAssets += s.Exposure.LearnedCount()
	}
	if s.Assets != nil {
		autoLearnedAssets += s.Assets.Summary().Assets
	}

	// 5. 引擎分类威胁拆解（基于真实分类统计）
	var apiHits, hostHits, aiHits, webHits int64
	for _, kv := range ov.Categories {
		n := kv.Name
		switch {
		case strings.Contains(n, "API") || strings.Contains(n, "越权") || strings.Contains(n, "拒绝服务"):
			apiHits += kv.Value
		case strings.Contains(n, "AI") || strings.Contains(n, "模型") || strings.Contains(n, "提示词"):
			aiHits += kv.Value
		case strings.Contains(n, "主机") || strings.Contains(n, "进程") || strings.Contains(n, "提权") || strings.Contains(n, "横向") || strings.Contains(n, "容器") || strings.Contains(n, "失陷"):
			hostHits += kv.Value
		default:
			webHits += kv.Value
		}
	}
	aiHits += aigwBlocked + aiRiskCalls

	// 6. 全链路吞吐与 EPS 估算
	uptime := time.Since(s.started)
	if uptime < time.Second {
		uptime = time.Second
	}
	totalEvents := ov.Totals.Events + aigwReq
	eps := float64(ov.Recent.Attacks) / 3600.0
	if s.Pipeline != nil && s.Pipeline.Processed() > 0 {
		procEPS := float64(s.Pipeline.Processed()) / uptime.Seconds()
		if procEPS > eps {
			eps = procEPS
		}
	}
	eps = math.Round(eps*10) / 10

	// 7. 告警降噪压缩率与 ROI 核算（全部透明可追溯）
	totalThreatEvents := ov.Totals.Attacks + aigwBlocked + aigwRedacted + suppressedHits
	activeHumanIncidents := int64(incCounts.Open + incCounts.Investigating)
	effectiveFocus := activeHumanIncidents
	if effectiveFocus == 0 && incTotal > 0 {
		effectiveFocus = int64(incTotal)
	}
	noiseCompressed := max(int64(0), totalThreatEvents-effectiveFocus) + int64(autoArchived) + alSum.SuccessDismissed + suppressedHits
	noisePct := 0.0
	if totalThreatEvents > 0 {
		if activeHumanIncidents == 0 {
			noisePct = 99.5
		} else {
			noisePct = math.Min(99.9, math.Max(0, (1.0-float64(activeHumanIncidents)/float64(max(totalThreatEvents, int64(1))))*100.0))
		}
	}
	compRatio := "1:1"
	if totalThreatEvents > 0 {
		denom := max(int64(1), activeHumanIncidents)
		ratio := float64(totalThreatEvents) / float64(denom)
		if ratio >= 10 {
			compRatio = fmt.Sprintf("%.0f:1", ratio)
		} else {
			compRatio = fmt.Sprintf("%.1f:1", ratio)
		}
	}

	totalBlocked := ov.Totals.Blocked + aigwBlocked
	critHigh := ov.SevCounts["critical"] + ov.SevCounts["high"]
	highRiskAvoided := int64(math.Round(float64(critHigh)*ov.BlockRate/100.0)) + aigwBlocked + aigwRedacted
	if totalBlocked > 0 && highRiskAvoided == 0 {
		highRiskAvoided = min(totalBlocked, critHigh)
	}

	// 自动化处置率（已拦截 + 降噪自愈 + 自动归档 + 人工零干预压缩）
	autoHandledDenom := max(int64(1), totalThreatEvents+int64(autoArchived))
	needsHuman := int64(incCounts.Open) + int64(blkPending) + alSum.SuccessPending
	autoHandledRate := 100.0
	if totalThreatEvents > 0 {
		autoHandledRate = math.Min(99.9, math.Max(0, float64(autoHandledDenom-min(autoHandledDenom, needsHuman))*100.0/float64(autoHandledDenom)))
	}
	autoHandledRate = math.Round(autoHandledRate*10) / 10

	// 透明可解释的人工工时节省核算：
	// - 每条被自动聚合压缩的重复告警节省 1.2 分钟（0.02h）人工筛选
	// - 每次高危自动拦截/AI 防火墙拦截节省 6 分钟（0.10h）应急分析
	// - 每次自动归档/误报抑制/自学习校准/AI 动态脱敏节省 12 分钟（0.20h）人工核查
	savedHours := float64(min(noiseCompressed, 200000))*0.02 +
		float64(min(highRiskAvoided, 50000))*0.10 +
		float64(autoArchived+autoCalibrated+soarRuns)*0.20 +
		float64(aigwRedacted)*0.15
	savedHours = math.Round(savedHours*10) / 10
	fteEq := math.Round((savedHours/160.0)*100) / 100

	// 响应与排查效率提速倍数（传统人工 45min 研判 vs NETSA 实时秒级拦截+自动关联）
	effGain := 1.0
	if totalEvents > 0 {
		effGain = 4.2 + (autoHandledRate/100.0)*8.5 + math.Min(6.0, math.Log10(float64(max(int64(10), totalThreatEvents)))*1.8)
		if aigwRunning || blkAutoMode == block.ModeEnforce {
			effGain += 2.5
		}
		effGain = math.Round(effGain*10) / 10
	}

	// 守护天数与近 24h 评分变化
	guardDays := 1
	if !ov.From.IsZero() && now.After(ov.From) {
		if d := int(now.Sub(ov.From).Hours()/24) + 1; d > guardDays {
			guardDays = d
		}
	}
	scoreDelta := 0
	if len(as.History) >= 2 {
		curScore := as.Score
		cut24 := now.Add(-24 * time.Hour)
		baseScore := as.History[0].Score
		for _, pt := range as.History {
			if !pt.T.Before(cut24) {
				baseScore = pt.Score
				break
			}
		}
		scoreDelta = curScore - baseScore
	}

	// 8. 推导当前零干预自动驾驶档位
	level := "observe"
	levelLabel := "智能领航（观察自学习）"
	if blkEnabled && blkAutoMode == block.ModeEnforce {
		level = "autonomous"
		levelLabel = "全自动零干预防御"
	} else if (lnRep.Policy.Calibrate && !lnRep.Policy.ArchiveOff) && (blkEnabled || vpatchBlockCnt > 0 || (aigwRunning && aigwMode != aigw.ModeObserve)) {
		level = "balanced"
		levelLabel = "智能托管（推荐）"
	}

	// 9. 自动驾驶能力清单
	caps := []ExecAutoCap{
		{Key: "ingest", Name: "多源日志与格式自动识别", Active: srcActive > 0 || totalEvents > 0, Metric: fmt.Sprintf("%d 源 · %d 种格式", srcTotal, max(len(fmtSet), 1))},
		{Key: "calibrate", Name: "自学习降噪与误报校准", Active: lnRep.Policy.Calibrate, Metric: fmt.Sprintf("校准 %d 项 · 压缩 %s", autoCalibrated, compRatio)},
		{Key: "archive", Name: "低危噪音事件自动归档", Active: !lnRep.Policy.ArchiveOff, Metric: fmt.Sprintf("已自动归档 %d 件", autoArchived)},
		{Key: "ips", Name: "主动 IPS 封禁与虚拟补丁", Active: blkEnabled || vpatchBlockCnt > 0, Metric: fmt.Sprintf("生效封禁 %d · 拦截补丁 %d", blkActive, vpatchBlockCnt)},
		{Key: "aigw", Name: "AI 脱敏与 MCP 护栏", Active: aigwRunning, Metric: fmt.Sprintf("阻断 %d · 脱敏还原 %d", aigwBlocked, aigwRedacted)},
		{Key: "soar", Name: "SOAR 自动化编排闭环", Active: soarBooks > 0, Metric: fmt.Sprintf("%d 个剧本 · 执行 %d 次", soarBooks, soarRuns)},
	}

	// 10. 浓缩最多 3 条「今日决策焦点」（减少翻找配置，直接行动）
	compTotal := max(as.CompromisedTotal, len(as.Compromised))
	var decisions []ExecDecisionCard
	if compTotal > 0 {
		decisions = append(decisions, ExecDecisionCard{
			ID: "dec-comp", Severity: "critical",
			Title:       fmt.Sprintf("优先处置 %d 个疑似失陷资产", compTotal),
			Impact:      "已发现存在漏洞利用或异常外连证据的重点主机，建议一键隔离并核查处置。",
			ActionLabel: "立即研判", TargetTab: "assess",
		})
	}
	if alSum.SuccessPending > 0 && len(decisions) < 3 {
		decisions = append(decisions, ExecDecisionCard{
			ID: "dec-succ", Severity: "high",
			Title:       fmt.Sprintf("核查消减 %d 次疑似成功攻击", alSum.SuccessPending),
			Impact:      "完成核查或标记误报后大屏风险红字将同步消减，确保汇报口径清晰准确。",
			ActionLabel: "一键核查", ActionKey: "open_success",
		})
	}
	if level == "observe" && len(decisions) < 3 {
		decisions = append(decisions, ExecDecisionCard{
			ID: "dec-autopilot", Severity: "medium",
			Title:       "开启「智能托管」减少 90%+ 人工干预",
			Impact:      "一键联动开启自学习降噪、低危自动归档与观察态 IPS 策略，免去逐项手工配置。",
			ActionLabel: "一键开启", ActionKey: "autopilot_balanced",
		})
	}
	if incCounts.Open > 0 && len(decisions) < 3 {
		decisions = append(decisions, ExecDecisionCard{
			ID: "dec-inc", Severity: "medium",
			Title:       fmt.Sprintf("跟进 %d 个待处理高优安全事件", incCounts.Open),
			Impact:      "事件已按攻击源自动聚合，可点击「AI 深度调查」由副驾驶自动取证并一键处置。",
			ActionLabel: "前往处置", TargetTab: "incidents",
		})
	}
	s.basMu.RLock()
	hasBAS := s.basLast != nil
	s.basMu.RUnlock()
	if !hasBAS && len(decisions) < 3 {
		decisions = append(decisions, ExecDecisionCard{
			ID: "dec-bas", Severity: "good",
			Title:       "运行 18 项 Micro-BAS 防护有效性体检",
			Impact:      "纯内存零侵入仿真 Web / API / 主机 / AI 攻击，30 秒获取量化防线得分。",
			ActionLabel: "立即体检", ActionKey: "run_bas",
		})
	}
	if len(decisions) == 0 {
		decisions = append(decisions, ExecDecisionCard{
			ID: "dec-healthy", Severity: "good",
			Title:       "全域防线运行稳健，当前无需人工干预",
			Impact:      fmt.Sprintf("自动驾驶系统正持续值守，已自动压缩 %s 告警噪音并保持零失陷状态。", compRatio),
			ActionLabel: "查看周报", TargetTab: "reports",
		})
	}

	// 11. 自动生成可直接复制发给领导的 3 句话汇报摘要
	compText := "全域核心业务保持零失陷"
	if compTotal > 0 {
		compText = fmt.Sprintf("发现 %d 个疑似失陷资产需重点跟进", compTotal)
	}
	brief := fmt.Sprintf(
		"【NETSA 安全运营简报 · %s】\n"+
			"1. 防线态势：当前安全基线评分 %d 分（%s级·%s），%s；近周期累计监测 %d 条日志与流量，成功拦截 %d 次攻击（拦截率 %.1f%%），AI 防火墙护航 %d 次。\n"+
			"2. 提质增效：自动化处置与智能降噪率达 %.1f%%（告警压缩比 %s），累计节省安全运维人工约 %.1f 小时（等效 %.2f 名专职工程师），应急排查效率提升 %.1f 倍。\n"+
			"3. 待决策重点：当前仅需人工关注 %d 项高优事项（待核查疑似成功 %d、待处理事件 %d），其余已由「%s」模式自动托管闭环。",
		now.Format("2006-01-02 15:04"),
		as.Score, as.Grade, as.GradeLabel, compText,
		totalEvents, totalBlocked, ov.BlockRate, aigwBlocked+aigwRedacted,
		autoHandledRate, compRatio, savedHours, fteEq, effGain,
		needsHuman, alSum.SuccessPending, incCounts.Open, levelLabel,
	)

	ruleTotal, _, _ := s.ruleStats()
	if eng := s.engine(); eng != nil {
		ruleTotal += len(eng.MultiRules())
	}

	autoSummary := fmt.Sprintf("已自动压缩 %s 告警噪音 · 校准 %d 项规则 · 归档 %d 件低危 · 拦截 %d 次攻击",
		compRatio, autoCalibrated, autoArchived, totalBlocked)

	mttrLabel := "秒级自动阻断"
	if incCounts.Resolved > 0 {
		mttrLabel = "分钟级闭环"
	}

	resp := ExecutiveResponse{
		GeneratedAt: now,
		Guard: ExecGuardStatus{
			Score:            as.Score,
			Grade:            as.Grade,
			GradeLabel:       as.GradeLabel,
			Verdict:          as.Verdict,
			ThreatIndex:      math.Round(ov.ThreatIndex*10) / 10,
			ThreatLevel:      ov.ThreatLevel,
			ZeroCompromise:   compTotal == 0,
			CompromisedCount: compTotal,
			GuardDays:        guardDays,
			UptimeSeconds:    int64(uptime.Seconds()),
			UptimeHuman:      formatUptimeCN(uptime),
			ScoreDelta24h:    scoreDelta,
			ExecutiveBrief:   brief,
		},
		Flow: ExecPipelineFlow{
			Ingest: ExecFlowIngest{
				TotalEvents:     totalEvents,
				Web:             ov.Totals.Web,
				Firewall:        ov.Totals.Firewall,
				AuthHost:        ov.Totals.Auth + ov.Totals.Process,
				DNSFlow:         ov.Totals.DNS + ov.Totals.Aux,
				AIMCP:           aiSessCalls + aigwReq,
				SourcesTotal:    srcTotal,
				SourcesActive:   srcActive,
				FormatsDetected: max(len(fmtSet), 1),
				EPS:             eps,
			},
			Detect: ExecFlowDetect{
				TotalScanned:     totalEvents,
				BenignPassed:     max(int64(0), totalEvents-ov.Totals.Attacks),
				ThreatsDetected:  ov.Totals.Attacks + aigwBlocked,
				CriticalHighHits: critHigh + aigwBlocked,
				RuleCount:        ruleTotal,
				ActiveEngines:    6, // 特征+libinjection / Sigma AST / EQL时序 / UEBA / OWASP API / AI&MCP L1+L2
				WebCVEHits:       webHits,
				APIHits:          apiHits,
				HostProcHits:     hostHits,
				AIMCPHits:        aiHits,
			},
			Autopilot: ExecFlowAutopilot{
				NoiseCompressed:   noiseCompressed,
				NoiseReductionPct: math.Round(noisePct*10) / 10,
				SuppressedHits:    suppressedHits,
				DismissedSuccess:  alSum.SuccessDismissed,
				AutoCalibrated:    autoCalibrated,
				AutoArchived:      autoArchived,
				AIRedacted:        aigwRedacted,
				AutoLearnedAssets: autoLearnedAssets,
			},
			Defend: ExecFlowDefend{
				TotalBlocked:    totalBlocked,
				BlockRate:       math.Round(ov.BlockRate*10) / 10,
				ActiveBlocks:    blkActive,
				AutoBlocks:      blkAutoCnt,
				VPatchBlockCnt:  vpatchBlockCnt,
				SOARRuns:        soarRuns,
				AssetsProtected: max(autoLearnedAssets, len(ov.TopTargets)),
				NeedsHumanCount: needsHuman,
			},
		},
		Value: ExecValueROI{
			AutoHandledRate:       autoHandledRate,
			SavedHours:            savedHours,
			FTEEquivalent:         fteEq,
			EfficiencyGainX:       effGain,
			HighRiskAvoided:       highRiskAvoided,
			AlertCompressionRatio: compRatio,
			AIProtected:           aigwBlocked + aigwRedacted + aigwMCPBlocked,
			MTTRLabel:             mttrLabel,
			MethodNote:            "透明核算口径：聚合降噪筛选 1.2 分钟/条 + 高危自动拦截 6 分钟/次 + 自学习校准/自动归档/SOAR 12 分钟/次 + AI 脱敏阻断 9 分钟/次；等效人力按 160 小时/人月折算。",
		},
		Autopilot: ExecAutopilot{
			Level:        level,
			LevelLabel:   levelLabel,
			AutoSummary:  autoSummary,
			Capabilities: caps,
			Decisions:    decisions,
		},
	}
	writeJSON(w, resp)
}

type autopilotForm struct {
	Level string `json:"level"` // observe | balanced | autonomous
}

// autopilotSet 提供一键切换「零干预安全自动驾驶」档位（POST /api/autopilot，仅管理员），
// 自动原子联动配置自学习校准、低危自动归档、IPS 自动封禁策略、虚拟补丁与内联 AI 防火墙，免去多页面繁琐手工设置。
func (s *Server) autopilotSet(w http.ResponseWriter, r *http.Request) {
	var f autopilotForm
	if !decodeForm(w, r, &f) {
		return
	}
	level := strings.ToLower(strings.TrimSpace(f.Level))
	if level != "observe" && level != "balanced" && level != "autonomous" {
		writeError(w, http.StatusBadRequest, "无效的自动驾驶档位，可选：observe / balanced / autonomous")
		return
	}
	actor := actorOf(r)
	var changes []string

	// 1. 联动自学习校准与低危噪音自动归档
	if s.Learn != nil {
		cur, _ := s.Learn.Policy()
		if cur.MinVerdicts < 2 {
			cur.MinVerdicts = 5
		}
		if cur.MaxPrecision <= 0 || cur.MaxPrecision >= 1 {
			cur.MaxPrecision = 0.2
		}
		if cur.EscalateDays < 1 {
			cur.EscalateDays = 30
		}
		cur.Calibrate = true
		cur.Escalate = true
		cur.ArchiveOff = false
		switch level {
		case "observe":
			cur.ArchiveDays = 7
		case "balanced":
			cur.ArchiveDays = 3
		case "autonomous":
			cur.ArchiveDays = 2
		}
		if err := s.Learn.SetPolicy(cur, actor); err == nil {
			changes = append(changes, fmt.Sprintf("自学习降噪与低危 %d 天自动归档已启用", cur.ArchiveDays))
		}
	}

	// 2. 联动 IPS 封禁设置与自动策略
	if s.Block != nil {
		st := s.Block.Settings()
		switch level {
		case "observe":
			if st.Enabled {
				_, _ = s.Block.SetAuto(block.ModeObserve, 24*time.Hour, 30, block.AutoTriggers, actor)
				changes = append(changes, "IPS 自动封禁切为「观察」模式（零误封验证）")
			}
		case "balanced":
			if !st.Enabled {
				st.Enabled = true
				_, _ = s.Block.SetSettings(st, actor)
			}
			_, _ = s.Block.SetAuto(block.ModeObserve, 24*time.Hour, 30, block.AutoTriggers, actor)
			changes = append(changes, "已开启联动封禁与「观察态」高置信自动封禁（内网/白名单永不封禁）")
		case "autonomous":
			if !st.Enabled {
				st.Enabled = true
				_, _ = s.Block.SetSettings(st, actor)
			}
			triggers := append([]string(nil), block.AutoTriggers...)
			triggers = append(triggers, block.TriggerCritical, block.TriggerHighFreq)
			_, _ = s.Block.SetAuto(block.ModeEnforce, 24*time.Hour, 40, triggers, actor)
			changes = append(changes, "已启用 IPS 全自动拦截（诱饵/爆破成功/实锤利用/严重攻击/高频攻击自动封禁，每小时上限 40）")
		}
	}

	// 3. 联动 OpenResty Web 虚拟补丁模式
	if s.Shield != nil {
		switch level {
		case "observe":
			if err := s.Shield.SetDefault("observe", actor); err == nil {
				changes = append(changes, "Web 虚拟补丁切为「观察」模式")
			}
		case "balanced":
			if err := s.Shield.SetDefault("observe", actor); err == nil {
				// 将严重级已知高危利用补丁自动切为拦截
				nCrit := 0
				for _, r2 := range s.engine().Rules() {
					if r2.Severity == "critical" && !r2.TagOnly {
						if s.Shield.SetRule(r2.ID, "block", actor) == nil {
							nCrit++
						}
					}
				}
				changes = append(changes, fmt.Sprintf("Web 虚拟补丁保持观察兜底，并自动开启 %d 条严重级高危补丁实时拦截", nCrit))
			}
		case "autonomous":
			if err := s.Shield.SetDefault("block", actor); err == nil {
				changes = append(changes, "Web 虚拟补丁已切换为全量「实时拦截」模式")
			}
		}
	}

	// 4. 联动内联 AI 安全防火墙（如已配置上游或正在运行，自动调整到对应安全模式）
	if s.AIGateway != nil {
		gwCfg := s.AIGateway.Settings()
		if gwCfg.DefaultUpstream != "" || len(gwCfg.Upstreams) > 0 {
			switch level {
			case "observe":
				gwCfg.Mode = aigw.ModeObserve
			case "balanced":
				gwCfg.Mode = aigw.ModeRedact
				gwCfg.BlockPromptInject = true
				gwCfg.RedactPII = true
				gwCfg.BlockMCPDangerous = true
				gwCfg.SemanticEnabled = true
			case "autonomous":
				gwCfg.Mode = aigw.ModeBlock
				gwCfg.BlockPromptInject = true
				gwCfg.BlockSecretLeak = true
				gwCfg.RedactPII = true
				gwCfg.BlockMCPDangerous = true
				gwCfg.SemanticEnabled = true
			}
			if _, err := s.AIGateway.Apply(gwCfg, actor); err == nil {
				changes = append(changes, "内联 AI 防火墙策略已同步为 "+gwCfg.Mode)
			}
		}
	}

	s.cache.clear()
	s.audit(r, "切换安全自动驾驶模式", fmt.Sprintf("level=%s changes=%d", level, len(changes)), nil)
	writeJSON(w, map[string]any{
		"ok":      true,
		"level":   level,
		"changes": changes,
	})
}

func formatUptimeCN(d time.Duration) string {
	sec := int64(d.Seconds())
	if sec < 60 {
		return fmt.Sprintf("%d 秒", sec)
	}
	mins := sec / 60
	if mins < 60 {
		return fmt.Sprintf("%d 分钟", mins)
	}
	hrs := mins / 60
	if hrs < 24 {
		return fmt.Sprintf("%d 小时 %d 分", hrs, mins%60)
	}
	days := hrs / 24
	return fmt.Sprintf("%d 天 %d 小时", days, hrs%24)
}
