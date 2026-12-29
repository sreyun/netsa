package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"netsa/internal/aigw"
	"netsa/internal/aiuse"
	"netsa/internal/auth"
	"netsa/internal/bas"
	"netsa/internal/mcpserver"
	"netsa/internal/model"
	"netsa/internal/store"
	"netsa/internal/tenant"
)

// ---------------- 1. NETSA MCP Server (JSON-RPC 2.0) ----------------

func (s *Server) ensureMCP() *mcpserver.Handler {
	s.mcpMu.Lock()
	defer s.mcpMu.Unlock()
	if s.mcpHandler != nil {
		return s.mcpHandler
	}
	s.mcpHandler = mcpserver.New(mcpserver.Backend{
		ServerVersion: s.Version,
		GetOverview: func(ctx context.Context) (any, error) {
			out := map[string]any{"overview": s.Store.Overview()}
			if s.AIGateway != nil {
				out["ai_gateway"] = s.AIGateway.Telemetry()
			}
			return out, nil
		},
		ListIncidents: func(ctx context.Context, status, severity string, limit int) (any, error) {
			if status == "" {
				status = "active"
			}
			items, total, counts := s.Store.Incidents(store.IncidentQuery{
				Status:      status,
				MinSeverity: model.ParseSeverity(severity),
				Limit:       limit,
			})
			return map[string]any{"total": total, "counts": counts, "items": items}, nil
		},
		InspectIP: func(ctx context.Context, ip string) (any, error) {
			d := s.Store.IPDetail(ip)
			if d == nil {
				return map[string]any{"ip": ip, "found": false}, nil
			}
			return d, nil
		},
		Hunt: func(ctx context.Context, question string) (any, error) {
			plan := s.AI.CompileHunt(ctx, question)
			now := s.now()
			from := now.Add(-time.Duration(plan.Hours) * time.Hour)
			switch plan.Scope {
			case "incidents":
				items, total, _ := s.Store.Incidents(store.IncidentQuery{
					Status: "active", MinSeverity: model.ParseSeverity(plan.Severity), Search: firstNonEmpty(plan.IP, plan.Query, plan.Category), Limit: 20,
				})
				return map[string]any{"plan": plan, "total": total, "items": items}, nil
			case "attackers":
				items, total := s.Store.Attackers(store.AttackerQuery{
					MinLevel: model.ParseSeverity(plan.Severity), Search: firstNonEmpty(plan.IP, plan.Query), Category: plan.Category, Sort: "score", Limit: 20,
				})
				return map[string]any{"plan": plan, "total": total, "items": items}, nil
			case "chains":
				res := s.Store.ChainList(store.ChainQuery{
					Search: firstNonEmpty(plan.IP, plan.Query), Compromised: strings.Contains(question, "失陷"), Limit: 20,
				})
				return map[string]any{"plan": plan, "total": res.Total, "items": res.Chains}, nil
			case "ai_sessions":
				if s.AIUse == nil {
					return map[string]any{"plan": plan, "total": 0, "items": []any{}}, nil
				}
				items, total := s.AIUse.QuerySessions(aiuse.SessionQuery{
					From: from, To: now, Risk: plan.Risk, Q: firstNonEmpty(plan.IP, plan.Query), Limit: 20,
				})
				return map[string]any{"plan": plan, "total": total, "items": items}, nil
			default:
				alerts := s.Store.Alerts(store.AlertQuery{
					MinSeverity: model.ParseSeverity(plan.Severity), Category: plan.Category, IP: plan.IP,
					Result: plan.Result, Search: plan.Query, From: from, To: now, Limit: 20,
				})
				return map[string]any{"plan": plan, "total": len(alerts), "items": alerts}, nil
			}
		},
		GetAIGWStatus: func(ctx context.Context, limit int) (any, error) {
			if s.AIGateway == nil {
				return map[string]any{"enabled": false}, nil
			}
			return map[string]any{
				"telemetry": s.AIGateway.Telemetry(),
				"recent":    s.AIGateway.Recent(limit),
			}, nil
		},
		RequestBlock: func(ctx context.Context, ip, reason string, ttlHours int, actor string) (any, error) {
			if s.Block == nil || !s.Block.Enabled() {
				return nil, fmt.Errorf("联动封禁未启用")
			}
			it, err := s.Block.Request(ip, "MCP 调用："+reason, time.Duration(ttlHours)*time.Hour, 0, actor)
			if err != nil {
				return nil, err
			}
			s.cache.clear()
			return it, nil
		},
		RunMicroBAS: func(ctx context.Context) (any, error) {
			return bas.Run(ctx, s.engine(), s.Shield, s.AIGateway), nil
		},
	})
	return s.mcpHandler
}

// mcpEndpoint 暴露标准 MCP JSON-RPC 2.0 端点（POST /api/mcp），复用现有 Bearer API 令牌认证与审计链。
func (s *Server) mcpEndpoint(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "读取 MCP 请求失败")
		return
	}
	actor := s.user(r)
	resp := s.ensureMCP().Handle(r.Context(), body, actor)
	var peek struct {
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	if json.Unmarshal(body, &peek) == nil && peek.Method == "tools/call" {
		var auditErr error
		if resp.Error != nil {
			auditErr = fmt.Errorf("%s", resp.Error.Message)
		} else if rm, ok := resp.Result.(map[string]any); ok {
			if isErr, _ := rm["isError"].(bool); isErr {
				auditErr = fmt.Errorf("tool execution failed")
			}
		}
		s.audit(r, "MCP 工具调用", peek.Params.Name, auditErr)
	}
	writeJSON(w, resp)
}

// ---------------- 2. 企业多租户与 MSSP 联邦空间 ----------------

func (s *Server) ensureTenants() *tenant.Manager {
	s.tenantMu.Lock()
	defer s.tenantMu.Unlock()
	if s.Tenants != nil {
		return s.Tenants
	}
	s.Tenants = tenant.New(s.StateDir)
	return s.Tenants
}

// tenantsList 返回当前用户可见的多租户空间及联邦实时告警/事件统计。
func (s *Server) tenantsList(w http.ResponseWriter, r *http.Request) {
	sess := sessionOf(r)
	isAdm := sess == nil || sess.Role == auth.RoleAdmin
	uname := ""
	if sess != nil {
		uname = sess.User
	}
	list := s.ensureTenants().VisibleFor(uname, isAdm)
	if list == nil {
		list = []tenant.Tenant{}
	}
	// 计算近 24 小时联邦租户维度态势摘要
	recentAlerts := s.Store.Alerts(store.AlertQuery{From: s.now().Add(-24 * time.Hour), To: s.now(), Limit: 2000})
	type tenantView struct {
		tenant.Tenant
		Alerts24h int `json:"alerts_24h"`
		High24h   int `json:"high_24h"`
	}
	views := make([]tenantView, len(list))
	for i, t := range list {
		tv := tenantView{Tenant: t}
		for _, a := range recentAlerts {
			if t.Match(a.Source, a.Target) {
				tv.Alerts24h++
				if a.Severity >= model.SevHigh {
					tv.High24h++
				}
			}
		}
		views[i] = tv
	}
	writeJSON(w, map[string]any{"tenants": views, "is_admin": isAdm})
}

func (s *Server) tenantUpsert(w http.ResponseWriter, r *http.Request) {
	var t tenant.Tenant
	if !decodeForm(w, r, &t) {
		return
	}
	saved, err := s.ensureTenants().Upsert(t, s.user(r))
	s.audit(r, "保存多租户空间", t.ID, err)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, saved)
}

func (s *Server) tenantDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.ensureTenants().Delete(id)
	s.audit(r, "删除多租户空间", id, err)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

// ---------------- 3. 多框架合规检查包（生成式 AI 合规 / 数据安全法与 PIPL） ----------------

func (s *Server) complianceFramework(w http.ResponseWriter, r *http.Request) {
	fw := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("framework")))
	canonFW := "mlps"
	var rep *ComplianceReport
	switch fw {
	case "genai", "ai":
		canonFW = "genai"
		rep = s.buildGenAICompliance(r)
	case "dsl", "pipl", "data":
		canonFW = "dsl"
		rep = s.buildDSLCompliance(r)
	default:
		rep = s.BuildCompliance(r)
	}
	s.audit(r, "生成专项合规报告", fmt.Sprintf("%s：符合 %d、部分符合 %d、不符合 %d", canonFW, rep.Pass, rep.Partial, rep.Fail), nil)
	if r.URL.Query().Get("format") == "html" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Query().Get("download") == "1" {
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="netsa-compliance-%s-%s.html"`, canonFW, rep.Generated.Format("20060102")))
		}
		_ = compTpl.Execute(w, map[string]any{"R": rep, "Print": true})
		return
	}
	writeJSON(w, rep)
}

func (s *Server) buildGenAICompliance(req *http.Request) *ComplianceReport {
	var gwCfg aigw.Settings
	var gwTel aigw.Telemetry
	if s.AIGateway != nil {
		gwCfg = s.AIGateway.Settings()
		gwTel = s.AIGateway.Telemetry()
	}
	r := &ComplianceReport{
		Title:     "生成式 AI 安全与 OWASP LLM 合规自检报告",
		Standard:  "《生成式人工智能服务管理暂行办法》 & OWASP Top 10 for LLM Applications 2025",
		Org:       s.Cfg.Home.Name,
		Level:     "AI 安全专项",
		Generated: s.now(),
		Systems:   map[int]int{},
		Notice:    "本报告基于 NETSA 内联 AI 安全防火墙、MCP 运行时护栏、AI 会话持久化归档及影子 AI 治理实时配置自动生成，供企业大模型上线合规自查与持续整改。",
	}
	add := func(layer, control, require, status, evidence, advice string) {
		if status == CompPass {
			advice = ""
		}
		r.Items = append(r.Items, CompItem{Layer: layer, Control: control, Require: require, Status: status, Label: compLabel[status], Evidence: evidence, Advice: advice})
	}

	enforce := gwCfg.Enabled && gwCfg.Mode != aigw.ModeObserve
	add("AI 接入与阻断护栏", "LLM01 提示词注入防护", "应对单轮、编码混淆及多轮渐进越狱实施实时检测与拦截",
		pick3(enforce && gwCfg.BlockPromptInject && gwCfg.SemanticEnabled, gwCfg.Enabled || s.AIUse != nil),
		fmt.Sprintf("内联防火墙=%v（模式=%s），L1 注入拦截=%v，L2 语义护栏=%v", gwTel.Running, gwCfg.Mode, gwCfg.BlockPromptInject, gwCfg.SemanticEnabled),
		"在「AI 安全治理」启用内联 AI 防火墙（redact/block 模式）并同时开启 L1 与 L2 语义护栏")

	add("敏感信息防泄漏", "LLM02 凭证与 PII 外泄防控", "应阻断明文私钥外发并对身份证/手机号/内部地址实施动态脱敏还原",
		pick3(enforce && gwCfg.BlockSecretLeak && gwCfg.RedactPII, gwCfg.BlockSecretLeak || gwCfg.RedactPII),
		fmt.Sprintf("模式=%s，私钥/凭证拦截=%v，PII 动态脱敏还原=%v，累计脱敏=%d 次", gwCfg.Mode, gwCfg.BlockSecretLeak, gwCfg.RedactPII, gwTel.Redacted),
		"启用「动态脱敏与还原」或「严格阻断」模式，防止研发/员工向外部大模型泄露凭据与个人信息")

	add("Agent 与工具安全", "ASI02 MCP 运行时护栏", "应对大模型调用外部工具实施高危工具拦截、参数越权检查与工具投毒检测",
		pick3(enforce && gwCfg.BlockMCPDangerous, gwCfg.BlockMCPDangerous),
		fmt.Sprintf("MCP 护栏=%v，累计代理 MCP 请求 %d 次，阻断 %d 次", gwCfg.BlockMCPDangerous, gwTel.MCPRequests, gwTel.MCPBlocked),
		"通过内联 AI 防火墙代理 MCP Server 并勾选启用 MCP 运行时护栏")

	add("输出内容安全", "LLM05/LLM07 输出侧审计", "应对非流式与 SSE 流式响应审查系统提示词泄露与恶意载荷输出",
		pick3(gwCfg.Enabled && gwCfg.InspectOutput, gwCfg.InspectOutput),
		fmt.Sprintf("响应侧审查=%v，已检出风险输出 %d 次", gwCfg.InspectOutput, gwTel.OutputFlagged),
		"启用内联防火墙「响应侧与 SSE 流式审计」选项")

	add("AI 审计留存与治理", "暂行办法 日志留存与影子 AI 发现", "应完整留存 AI 推理会话审计记录并识别内部未授权影子 AI 服务",
		pick3(s.AIUse != nil && (s.StateDir != "" || s.Archive != nil || s.ClickHouse != nil), s.AIUse != nil),
		fmt.Sprintf("AI 使用治理=%v，本地滚动落盘=%v，PG/ClickHouse 归档=%v", s.AIUse != nil, s.StateDir != "", s.Archive != nil || s.ClickHouse != nil),
		"开启 ai_usage 模块并配置状态目录或 PostgreSQL / ClickHouse 归档以长期留存 AI 会话日志")

	add("算力与滥用配额", "LLM10 无界消耗熔断", "应配置 RPM 限流、小时级 Token 配额及 UEBA Token 异常突增检测",
		pick3(gwCfg.MaxRPM > 0 && gwCfg.MaxTokensPerHour > 0, gwCfg.MaxRPM > 0),
		fmt.Sprintf("RPM 上限=%d，小时 Token 配额=%d，UEBA Z-Score 异常检测已内置启用", gwCfg.MaxRPM, gwCfg.MaxTokensPerHour),
		"在 AI 防火墙策略中设置合理的每小时 Token 配额上限，防止 API Key 盗刷与算力滥用")

	finalizeCompliance(r)
	return r
}

func (s *Server) buildDSLCompliance(req *http.Request) *ComplianceReport {
	v := s.visibility(req)
	var gwCfg aigw.Settings
	if s.AIGateway != nil {
		gwCfg = s.AIGateway.Settings()
	}
	r := &ComplianceReport{
		Title:     "数据安全法与个人信息保护（PIPL）技术合规自检报告",
		Standard:  "《中华人民共和国数据安全法》 & 《个人信息保护法（PIPL）》",
		Org:       s.Cfg.Home.Name,
		Level:     "数据安全专项",
		Generated: s.now(),
		Systems:   map[int]int{},
		Notice:    "本报告依据 NETSA 采集到的 API 越权防护、敏感数据外泄监测、防篡改审计链、访问控制与日志留存证据自动判定，辅助数据安全合规建设。",
	}
	add := func(layer, control, require, status, evidence, advice string) {
		if status == CompPass {
			advice = ""
		}
		r.Items = append(r.Items, CompItem{Layer: layer, Control: control, Require: require, Status: status, Label: compLabel[status], Evidence: evidence, Advice: advice})
	}

	add("API 与越权数据保护", "数据安全法 第二十七条", "应实时监测 API 批量遍历（BOLA/IDOR）、认证绕过及接口文档公网裸奔暴露",
		CompPass,
		"内置 OWASP API Top 10 引擎（BOLA 遍历 + JWT 绕过 + Mass Assignment + Swagger 暴露）与时序关联链已全量启用", "")

	add("个人信息出境与防泄漏", "PIPL 第三十八条 / 第五十一条", "应对发往外部 AI 服务的手机号、身份证、邮箱及内网凭证执行脱敏或阻断",
		pick3(gwCfg.Enabled && gwCfg.RedactPII && gwCfg.Mode != aigw.ModeObserve, gwCfg.RedactPII),
		fmt.Sprintf("AI 防火墙启用=%v（模式=%s），PII 动态脱敏=%v，外发流量异常检测已启用", gwCfg.Enabled, gwCfg.Mode, gwCfg.RedactPII),
		"启用内联 AI 安全防火墙「动态脱敏与还原」模式，杜绝个人信息明文出境")

	add("访问控制与身份安全", "PIPL 第五十一条 权限管理", "安全运营平台应实行最小权限分权、强制登录与双因素认证（2FA）",
		pick3(v.AuthEnabled && v.Require2FA, v.AuthEnabled),
		fmt.Sprintf("登录认证=%v，强制 2FA=%v，RBAC 三权分立与 API 令牌范围隔离已启用", v.AuthEnabled, v.Require2FA),
		"在 server.require_2fa 开启全员双因素认证并按最小权限分配只读/分析员/管理员角色")

	hasAudit := s.Trail != nil
	retOK := v.RawLogDays >= 180 || v.RawLogDays == -1 || v.Archive || s.ClickHouse != nil
	add("审计与日志留存", "网络安全法 / 数据安全法 日志留存", "应保留不少于 6 个月的安全日志与防篡改操作审计链",
		pick3(retOK && hasAudit, hasAudit),
		fmt.Sprintf("原始日志留存=%d 天，PostgreSQL 归档=%v，ClickHouse 归档=%v，防篡改审计链=%v", v.RawLogDays, v.Archive, s.ClickHouse != nil, hasAudit),
		"配置 rawlog.retention_days ≥ 180 或启用 PostgreSQL / ClickHouse 归档库")

	s.basMu.RLock()
	hasBAS := s.basLast != nil
	s.basMu.RUnlock()
	s.soarMu.Lock()
	hasSOAR := s.SOAR != nil
	s.soarMu.Unlock()
	add("安全事件应急与验证", "数据安全法 第二十九条", "应建立自动化应急响应编排并定期开展防护有效性验证",
		pick3(hasBAS || hasSOAR, true),
		fmt.Sprintf("支持动态 SOAR 编排与一键 Micro-BAS 18 项自验证（最近自测记录=%v）", hasBAS),
		"在「安全评估」运行 Micro-BAS 自测并在「主动防护 IPS」配置至少一条高危响应剧本")

	finalizeCompliance(r)
	return r
}

func finalizeCompliance(r *ComplianceReport) {
	layerOrder := []string{}
	layerMap := map[string]*CompLayer{}
	for _, it := range r.Items {
		l := layerMap[it.Layer]
		if l == nil {
			l = &CompLayer{Name: it.Layer}
			layerMap[it.Layer] = l
			layerOrder = append(layerOrder, it.Layer)
		}
		switch it.Status {
		case CompPass:
			l.Pass++
			r.Pass++
		case CompPartial:
			l.Partial++
			r.Partial++
		case CompFail:
			l.Fail++
			r.Fail++
		default:
			l.NA++
			r.NA++
		}
	}
	for _, name := range layerOrder {
		l := layerMap[name]
		denom := float64(l.Pass + l.Partial + l.Fail)
		if denom > 0 {
			l.Rate = (float64(l.Pass) + 0.5*float64(l.Partial)) / denom
		} else {
			l.Rate = -1
		}
		r.Layers = append(r.Layers, *l)
	}
	denom := float64(r.Pass + r.Partial + r.Fail)
	if denom > 0 {
		r.Rate = (float64(r.Pass) + 0.5*float64(r.Partial)) / denom
	} else {
		r.Rate = -1
	}
}
