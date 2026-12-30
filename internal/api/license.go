package api

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"strings"
	"time"

	"netsa/internal/license"
)

func writeLicErr(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (s *Server) currentLicense() license.Status {
	demo := s.Cfg != nil && s.Cfg.Server.DemoLogin
	return license.Current(s.StateDir, demo)
}

func (s *Server) requirePro(feature string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st := s.currentLicense()
		if st.Edition == "community" {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusPaymentRequired)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":        fmt.Sprintf("%s属于 netsa Pro 商业版能力（¥69.9/月 或 ¥699/年，免登录直达微信/支付宝），请前往本机 /upgrade 一键订阅并激活", feature),
				"code":         "pro_required",
				"buy_url":      st.BuyURL,
				"upgrade_path": "/upgrade",
				"edition":      st.Edition,
			})
			return
		}
		next(w, r)
	}
}

func (s *Server) requireSourceQuota(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st := s.currentLicense()
		if st.Limits.MaxSources > 0 {
			count := 0
			if s.Cfg != nil {
				count += len(s.Cfg.Sources)
			}
			if s.SourcesUI != nil {
				count += len(s.SourcesUI.List())
			}
			if s.QueuesUI != nil && s.Cfg != nil {
				count += len(s.QueuesUI.List(s.Cfg.Queues))
			}
			if count >= st.Limits.MaxSources {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusPaymentRequired)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error":        fmt.Sprintf("开源社区版最多接入 %d 个日志源，请前往本机 /upgrade 订阅 netsa Pro（¥69.9/月，不限日志源）一键激活", st.Limits.MaxSources),
					"code":         "source_limit_reached",
					"buy_url":      st.BuyURL,
					"upgrade_path": "/upgrade",
				})
				return
			}
		}
		next(w, r)
	}
}

func sanitizeLicenseStatusForAPI(st license.Status) license.Status {
	if st.Edition != "community" || st.Serial != "" || strings.Contains(st.Customer, "@") {
		st.Customer = ""
	}
	if st.Edition != "community" && (st.State == "valid" || st.State == "grace") {
		st.BuyURL = ""
	}
	return st
}

func (s *Server) licenseGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, sanitizeLicenseStatusForAPI(s.currentLicense()))
}

func (s *Server) licenseInstall(w http.ResponseWriter, r *http.Request) {
	var body struct {
		License string `json:"license"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body); err != nil {
		writeLicErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	tok := strings.TrimSpace(body.License)
	if tok == "" {
		writeLicErr(w, http.StatusBadRequest, "请上传 .lic 授权文件或粘贴 License 内容")
		return
	}
	chk := license.Verify(license.TrustedKeys(), tok, time.Now())
	if chk.State != "valid" && chk.State != "grace" {
		writeLicErr(w, http.StatusBadRequest, chk.Reason)
		return
	}
	if err := license.Save(s.StateDir, tok); err != nil {
		writeLicErr(w, http.StatusInternalServerError, "保存 License 失败")
		return
	}
	writeJSON(w, sanitizeLicenseStatusForAPI(s.currentLicense()))
}

func (s *Server) licenseActivate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email          string `json:"email"`
		Password       string `json:"password"`
		TOTP           string `json:"totp"`
		ActivationCode string `json:"activation_code"`
		CodeAlt        string `json:"activationCode"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil {
		writeLicErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	code := strings.TrimSpace(body.ActivationCode)
	if code == "" {
		code = strings.TrimSpace(body.CodeAlt)
	}
	if code == "" {
		writeLicErr(w, http.StatusBadRequest, "请输入 20 位激活码")
		return
	}
	base := license.HubURL()
	if base == "" {
		writeLicErr(w, http.StatusConflict, "当前实例已关闭在线激活，请使用内网离线 .lic 导入")
		return
	}
	email := strings.TrimSpace(body.Email)
	var (
		tok         string
		verifyToken string
		err         error
	)
	mc := license.MachineCode(s.StateDir)
	if email == "" && body.Password == "" {
		tok, verifyToken, err = license.ActivateByCodeWithToken(r.Context(), base, code, mc)
	} else {
		if email == "" || body.Password == "" {
			writeLicErr(w, http.StatusBadRequest, "使用账号密码模式时，请同时填写思锐云商城邮箱与密码")
			return
		}
		tok, verifyToken, err = license.ActivateOnlineWithToken(r.Context(), base, email, body.Password, strings.TrimSpace(body.TOTP), code, mc)
	}
	if err != nil {
		writeLicErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	ps := license.ReadState(s.StateDir)
	chk := license.VerifyWithOptions(license.TrustedKeys(), ps.CachedKeys, tok, mc, time.Now(), ps.HighWatermarkUnix)
	if chk.State != "valid" && chk.State != "grace" {
		writeLicErr(w, http.StatusBadRequest, chk.Reason)
		return
	}
	if err := license.SaveWithToken(s.StateDir, tok, verifyToken); err != nil {
		writeLicErr(w, http.StatusInternalServerError, "保存 License 失败")
		return
	}
	writeJSON(w, sanitizeLicenseStatusForAPI(s.currentLicense()))
}

func (s *Server) licenseRemove(w http.ResponseWriter, r *http.Request) {
	_ = license.RemoveWithOnline(r.Context(), s.StateDir, license.HubURL())
	writeJSON(w, s.currentLicense())
}

func (s *Server) upgradePage(w http.ResponseWriter, r *http.Request) {
	st := s.currentLicense()
	hub := license.HubURL()
	if hub == "" {
		hub = license.DefaultHubURL
	}
	isActivated := st.Edition != "community" && (st.State == "valid" || st.State == "grace")
	edLabel := strings.ToUpper(st.Edition)
	switch strings.ToLower(st.Edition) {
	case "pro":
		edLabel = "Pro 专业版"
	case "enterprise":
		edLabel = "企业版"
	case "standard":
		edLabel = "标准版"
	}
	pillCls, pillText := "pill-comm", "开源社区版 · 免费"
	switch {
	case st.State == "demo":
		pillCls, pillText = "pill-demo", "演示模式 · Pro 能力已开放"
	case st.State == "grace":
		pillCls, pillText = "pill-warn", "已激活 · "+edLabel+"（宽限期内）"
	case isActivated:
		pillCls, pillText = "pill-ok", "已激活 · "+edLabel
	case st.State == "expired":
		pillCls, pillText = "pill-warn", "授权已过期 · 已平滑回退社区版"
	}

	srcQuota := "不限（65+ 安全源）"
	if st.Limits.MaxSources > 0 {
		srcQuota = fmt.Sprintf("最多 %d 个", st.Limits.MaxSources)
	}
	bt := func(b bool) string {
		if b {
			return "已解锁"
		}
		return "需 Pro 授权"
	}
	dash := func(v string) string {
		if strings.TrimSpace(v) == "" {
			return "—"
		}
		return v
	}
	metaHTML := ""
	if st.Serial != "" || st.Perpetual || st.ExpiresAt != "" {
		expStr := "永久有效（买断版）"
		if !st.Perpetual && st.ExpiresAt != "" {
			expStr = st.ExpiresAt[:min(10, len(st.ExpiresAt))]
		}
		metaHTML = fmt.Sprintf(`<div class="hero-meta"><span>序列号 <strong>%s</strong></span><span>有效期 <strong>%s</strong></span><span>验签 <strong>✓ Ed25519 官方公钥</strong></span></div>`,
			html.EscapeString(dash(st.Serial)), html.EscapeString(expStr))
	}
	reasonHTML := ""
	if st.Reason != "" && st.State != "demo" {
		reasonHTML = `<div class="hero-note">` + html.EscapeString(st.Reason) + `</div>`
	}
	removeBtnHTML := ""
	if st.Serial != "" || (st.Edition != "community" && st.State != "demo") {
		removeBtnHTML = `<button type="button" class="btn btn-danger-ghost" id="btnRemove">移除当前授权</button>`
	}
	topStoreBtn := ""
	heroTitle := "已激活 · " + edLabel
	heroSubtitle := "当前实例已完成正版商业授权激活。"
	plansBlock := ""
	dualOpen := `<details class="card" style="margin-top:16px"><summary style="cursor:pointer;font-weight:600;font-size:14px;color:var(--muted)">更换或重新导入授权</summary><div style="margin-top:16px">`
	dualClose := `</div></details>`
	trustBlock := ""
	mcDownloadLink := ""
	heroRemoveAction := ""
	if isActivated && removeBtnHTML != "" {
		heroRemoveAction = `<div style="margin-top:16px">` + removeBtnHTML + `</div>`
	}
	legacyBlock := ""
	onlineCardTitle := "在线更换激活密钥"
	onlineCardDesc := "输入新的 20 位激活密钥即可在线校验并更换本机授权。"
	onlineCodeLabel := "新 20 位授权激活密钥"
	onlineBtnText := "✓ 验证并更换密钥"
	offlineCardTitle := "离线更换 .lic 授权文件"
	offlineCardDesc := "复制本机机器码，上传或粘贴新的离线 .lic 授权文件即可完成替换。"
	if !isActivated {
		onlineCardTitle = "在线一键激活"
		onlineCardDesc = "粘贴获取的 20 位激活码即可自动绑定本机并生效（无需额外密码）。"
		onlineCodeLabel = "20 位授权激活码"
		onlineBtnText = "⚡ 立即在线激活"
		offlineCardTitle = "离线 .lic 文件导入"
		offlineCardDesc = "纯内网环境请复制本机机器码，获取离线 .lic 授权文件后拖入下方即可生效。"
		legacyBlock = `<details class="legacy">
        <summary>旧版兼容：使用授权账号邮箱 + 密码激活</summary>
        <label class="lbl" for="actEmail">授权账号邮箱</label>
        <input id="actEmail" type="email" placeholder="name@company.com">
        <label class="lbl" for="actPwd">账号密码</label>
        <input id="actPwd" type="password" placeholder="输入登录密码（不落盘）">
        <label class="lbl" for="actTotp">两步验证码（未开启可留空）</label>
        <input id="actTotp" inputmode="numeric" maxlength="6" placeholder="6 位动态码（可选）">
      </details>`
		topStoreBtn = fmt.Sprintf(`<a class="btn btn-soft btn-sm" href="%s/portal/products/netsa" target="_blank" rel="noopener">思锐云授权商城 ↗</a>`, hub)
		heroTitle = "NETSA 安全态势感知商业授权"
		heroSubtitle = "免登录直达微信 / 支付宝付款，付款后 3 秒认领获取 20 位激活码，或导出内网离线 .lic 授权文件。"
		dualOpen = `<div class="sec-head"><div><h2>激活本机授权</h2><p>支持外网 3 秒一键激活，也支持纯内网环境离线导入 .lic 授权文件（需以管理员身份登录本平台）。</p></div></div>`
		dualClose = ""
		mcDownloadLink = fmt.Sprintf(`<a class="btn btn-outline btn-sm" href="%s/portal/licenses" target="_blank" rel="noopener">去下载 .lic ↗</a>`, hub)
		plansBlock = fmt.Sprintf(`
  <div class="sec-head">
    <div><h2>选择版本并快速下单</h2><p>点击即可免登录直达微信 / 支付宝收银台，付款完成立即签发激活码与离线 .lic 文件。</p></div>
    <a class="btn btn-outline btn-sm" href="%s/portal/products/netsa" target="_blank" rel="noopener">对比全部规格与企业定制 ↗</a>
  </div>
  <section class="plans">
    <div class="plan">
      <div class="plan-name">Pro 订阅版 · 月付</div>
      <div class="plan-sub">按月灵活订阅，随时可停，绝不自动扣款</div>
      <div class="price">¥69.9<small>/ 月</small></div>
      <ul class="feat">
        <li>不限日志源，全量接入 75+ 种日志格式与多云队列（Kafka/Redis/SLS/CLS/LTS）</li>
        <li>解锁 AI 威胁研判与 IPS 自动封禁联动</li>
        <li>解锁企业级 OIDC/SSO 单点登录</li>
      </ul>
      <a class="btn btn-outline btn-full" href="%s/portal/checkout?product=netsa&amp;plan=pro-month&amp;currency=CNY" target="_blank" rel="noopener">⚡ 免登录直接支付</a>
    </div>
    <div class="plan rec">
      <span class="ribbon">推荐 · 省 2 个月</span>
      <div class="plan-name">Pro 订阅版 · 年付</div>
      <div class="plan-sub">立省 ¥139.8，支持开具企业增值税电子发票</div>
      <div class="price">¥699<small>/ 年</small></div>
      <ul class="feat">
        <li>解除社区版 3 日志源上限，全量接入不限数量</li>
        <li>全量解锁 AI 研判、自动封禁与 OIDC/SSO</li>
        <li>支持内网离线 .lic 验签与 7 天续费宽限</li>
      </ul>
      <a class="btn btn-primary btn-full" href="%s/portal/checkout?product=netsa&amp;plan=pro-year&amp;currency=CNY" target="_blank" rel="noopener">⚡ 免登录直接支付</a>
    </div>
    <div class="plan">
      <div class="plan-name">Pro 专业版 · 永久买断</div>
      <div class="plan-sub">按 5 年订阅费一次性买断，含 12 个月升级维护（企业定制版按需报价）</div>
      <div class="price">¥3,495<small>/ 买断</small></div>
      <ul class="feat">
        <li>包含 netsa Pro 全部商业能力，不限日志数据源与多云队列</li>
        <li>永久有效 Ed25519 商业授权，解锁 AI 威胁研判、自动封禁与 OIDC/SSO</li>
        <li>支持纯内网离线 .lic 验签与移动端 App 接入能力</li>
      </ul>
      <a class="btn btn-soft btn-full" href="%s/portal/checkout?product=netsa&amp;plan=pro-perpetual&amp;currency=CNY" target="_blank" rel="noopener">⚡ 免登录直接支付</a>
    </div>
  </section>`, hub, hub, hub, hub)
		trustBlock = `
  <section class="trust">
    <div class="trust-item"><b>Ed25519 离线数字验签</b>签发后纯内网隔离环境稳定运行，零外网回调依赖。</div>
    <div class="trust-item"><b>更换服务器自助迁移</b>在思锐云商城一键解绑旧设备即可释放名额，30 天内支持自助换绑 3 次。</div>
    <div class="trust-item"><b>到期平滑回退不丢数据</b>订阅到期享有 7 天宽限期，超期后仅回退开源社区版，历史事件与配置完整保留。</div>
  </section>`
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>授权中心 · NETSA 安全态势感知平台</title>
<style>
:root{--bg:#f4f7fe;--card:#ffffff;--ink:#0f172a;--muted:#64748b;--line:#e2e8f0;--brand:#2563eb;--brand-dark:#1d4ed8;--ok:#059669;--warn:#d97706;--err:#dc2626;--radius:16px}
*{box-sizing:border-box}html,body{margin:0;padding:0;background:var(--bg);color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;line-height:1.55;-webkit-font-smoothing:antialiased}
.topbar{background:#fff;border-bottom:1px solid var(--line);position:sticky;top:0;z-index:20}
.topbar-in{max-width:1080px;margin:0 auto;padding:14px 20px;display:flex;align-items:center;justify-content:space-between;gap:12px}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:15px;color:var(--ink);text-decoration:none}
.brand-dot{width:30px;height:30px;border-radius:9px;background:linear-gradient(135deg,#0f766e,#2563eb);color:#fff;display:grid;place-items:center;font-weight:800;font-size:13px}
.top-acts{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.wrap{max-width:1080px;margin:0 auto;padding:28px 20px 56px}
.hero{background:linear-gradient(135deg,#0f172a 0%%,#1e3a8a 60%%,#2563eb 100%%);color:#fff;border-radius:20px;padding:28px 30px;box-shadow:0 20px 44px -20px rgba(15,23,42,.45);margin-bottom:24px}
.pill{display:inline-flex;align-items:center;gap:6px;padding:5px 12px;border-radius:999px;font-size:12px;font-weight:600;margin-bottom:12px}
.pill-comm{background:rgba(255,255,255,.15);color:#e2e8f0}.pill-ok{background:rgba(16,185,129,.22);color:#a7f3d0;border:1px solid rgba(16,185,129,.35)}
.pill-warn{background:rgba(245,158,11,.24);color:#fde68a;border:1px solid rgba(245,158,11,.35)}.pill-demo{background:rgba(99,102,241,.28);color:#c7d2fe}
.hero h1{margin:0 0 6px;font-size:26px;letter-spacing:-.02em}.hero p{margin:0;color:rgba(226,232,240,.88);font-size:14px}
.hero-meta{display:flex;flex-wrap:wrap;gap:18px;margin-top:16px;padding-top:16px;border-top:1px solid rgba(255,255,255,.14);font-size:13px;color:rgba(226,232,240,.82)}
.hero-meta strong{color:#fff;font-weight:600;margin-left:4px}
.hero-note{margin-top:12px;background:rgba(255,255,255,.12);border-radius:10px;padding:9px 12px;font-size:13px;color:#fef3c7}
.quota-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin-top:18px}
.quota{background:rgba(255,255,255,.1);border:1px solid rgba(255,255,255,.14);border-radius:12px;padding:11px 14px}
.quota span{display:block;font-size:11px;color:rgba(226,232,240,.75)}.quota b{display:block;font-size:15px;font-weight:700;margin-top:2px;font-variant-numeric:tabular-nums}
.sec-head{display:flex;align-items:flex-end;justify-content:space-between;gap:12px;margin:26px 0 14px;flex-wrap:wrap}
.sec-head h2{margin:0;font-size:18px;font-weight:700}.sec-head p{margin:2px 0 0;font-size:13px;color:var(--muted)}
.plans{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px}
.plan{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:22px;display:flex;flex-direction:column;position:relative;transition:transform .16s ease,box-shadow .16s ease}
.plan:hover{transform:translateY(-2px);box-shadow:0 16px 32px -18px rgba(37,99,235,.28)}
.plan.rec{border:2px solid var(--brand);box-shadow:0 18px 36px -20px rgba(37,99,235,.35)}
.ribbon{position:absolute;top:14px;right:14px;background:linear-gradient(135deg,#2563eb,#1d4ed8);color:#fff;font-size:11px;font-weight:700;padding:4px 10px;border-radius:999px}
.plan-name{font-size:16px;font-weight:700;margin:0 0 4px}.plan-sub{font-size:12px;color:var(--muted);margin:0 0 14px}
.price{font-size:30px;font-weight:800;letter-spacing:-.02em;font-variant-numeric:tabular-nums;margin:0 0 14px;color:var(--ink)}
.price small{font-size:13px;font-weight:500;color:var(--muted);margin-left:4px}
.feat{list-style:none;padding:0;margin:0 0 18px;flex:1;display:flex;flex-direction:column;gap:8px;font-size:13px;color:#334155}
.feat li::before{content:"✓";color:var(--ok);font-weight:700;margin-right:8px}
.dual{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px;margin-top:8px}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:24px;box-shadow:0 12px 28px -18px rgba(15,23,42,.1)}
.card h3{margin:0 0 6px;font-size:17px;font-weight:700;display:flex;align-items:center;gap:8px}
.step-tag{background:#eff6ff;color:var(--brand);font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px}
.muted{color:var(--muted);font-size:13px;margin:0 0 16px}
label.lbl{display:block;font-size:12px;font-weight:600;color:#334155;margin:10px 0 6px}
input,textarea{width:100%%;background:#f8fafc;border:1px solid #cbd5e1;color:var(--ink);border-radius:10px;padding:11px 13px;font-size:14px;outline:none;transition:border-color .15s,box-shadow .15s}
input:focus,textarea:focus{background:#fff;border-color:var(--brand);box-shadow:0 0 0 3px rgba(37,99,235,.14)}
.code-inp{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:16px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;text-align:center}
.mc-box{display:flex;align-items:center;justify-content:space-between;gap:10px;background:#f8fafc;border:1px solid var(--line);border-radius:10px;padding:10px 12px;margin-bottom:14px}
.mc-code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;font-weight:700;color:var(--ink);word-break:break-all}
.dropzone{border:1.5px dashed #93c5fd;background:#f8fbff;border-radius:12px;padding:16px;text-align:center;cursor:pointer;transition:background .15s,border-color .15s;margin-bottom:12px}
.dropzone:hover,.dropzone.drag{background:#eff6ff;border-color:var(--brand)}
.dropzone strong{display:block;font-size:13px;color:var(--brand)}.dropzone span{font-size:12px;color:var(--muted)}
.file-badge{display:none;margin-top:8px;font-size:12px;font-weight:600;color:var(--ok)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;border:0;border-radius:10px;padding:10px 16px;font-size:14px;font-weight:600;cursor:pointer;text-decoration:none;transition:background .15s}
.btn:disabled{opacity:.6;cursor:not-allowed}
.btn-primary{background:var(--brand);color:#fff}.btn-primary:hover{background:var(--brand-dark)}
.btn-soft{background:#eff6ff;color:var(--brand)}.btn-soft:hover{background:#dbeafe}
.btn-outline{background:#fff;color:var(--ink);border:1px solid #cbd5e1}.btn-outline:hover{background:#f8fafc}
.btn-danger-ghost{background:#fef2f2;color:var(--err);border:1px solid #fecaca}.btn-danger-ghost:hover{background:#fee2e2}
.btn-full{width:100%%}.btn-sm{padding:7px 11px;font-size:12px;border-radius:8px}
.btn-row{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:12px}
details.legacy{margin-top:14px;border-top:1px solid var(--line);padding-top:12px}
details.legacy summary{cursor:pointer;font-size:12px;color:var(--muted);user-select:none}
.msg{margin-top:12px;font-size:13px;padding:10px 12px;border-radius:10px;display:none}
.msg.show{display:block}.msg.ok{background:#ecfdf5;color:#065f46;border:1px solid #a7f3d0}.msg.err{background:#fef2f2;color:#991b1b;border:1px solid #fecaca}.msg.info{background:#eff6ff;color:#1e40af;border:1px solid #bfdbfe}
.trust{margin-top:24px;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}
.trust-item{background:#fff;border:1px solid var(--line);border-radius:12px;padding:13px 15px;font-size:12px;color:var(--muted)}
.trust-item b{display:block;color:var(--ink);font-size:13px;margin-bottom:2px}
@media(max-width:860px){.plans,.dual,.quota-grid,.trust{grid-template-columns:1fr}}
</style></head><body>
<header class="topbar"><div class="topbar-in">
  <a class="brand" href="/"><span class="brand-dot">NS</span><span>NETSA · 授权中心</span></a>
  <div class="top-acts">
    <a class="btn btn-outline btn-sm" href="/">← 返回态势控制台</a>
    %s
  </div>
</div></header>
<main class="wrap" id="upgradeApp"
  data-activate-url="/api/admin/license/activate"
  data-install-url="/api/admin/license"
  data-install-method="PUT"
  data-delete-url="/api/admin/license"
  data-login-url="/login.html">
  <section class="hero">
    <span class="pill %s">%s</span>
    <h1>%s</h1>
    <p>%s</p>
    <div class="quota-grid">
      <div class="quota"><span>安全日志源接入</span><b>%s</b></div>
      <div class="quota"><span>AI 威胁研判分析</span><b>%s</b></div>
      <div class="quota"><span>IPS 自动封禁联动</span><b>%s</b></div>
      <div class="quota"><span>企业级 OIDC / SSO</span><b>%s</b></div>
    </div>
    %s%s%s
  </section>
  %s
  %s
  <section class="dual">
    <div class="card">
      <h3><span class="step-tag">方式一 · 推荐</span> %s</h3>
      <p class="muted">%s</p>
      <label class="lbl" for="actCode">%s</label>
      <input id="actCode" class="code-inp" maxlength="29" autocomplete="off" placeholder="XXXXX-XXXXX-XXXXX-XXXXX">
      <div class="btn-row">
        <button type="button" class="btn btn-primary btn-full" id="btnOnline">%s</button>
      </div>
      %s
      <div id="msgOnline" class="msg" role="status"></div>
    </div>

    <div class="card">
      <h3><span class="step-tag">方式二 · 内网适用</span> %s</h3>
      <p class="muted">%s</p>
      <label class="lbl">本机机器码（Machine Code）</label>
      <div class="mc-box">
        <span class="mc-code" id="mcText">%s</span>
        <div style="display:flex;gap:6px;flex-shrink:0">
          <button type="button" class="btn btn-soft btn-sm" id="btnCopyMc">复制机器码</button>
          %s
        </div>
      </div>
      <div class="dropzone" id="dropzone" tabindex="0" role="button" aria-label="点击或拖拽上传 .lic 授权文件">
        <strong>点击选择或拖拽 .lic 授权文件到此处</strong>
        <span>支持 .lic / .txt 文本，系统将在浏览器本地读取后交由服务端 Ed25519 离线验签</span>
        <div class="file-badge" id="fileBadge"></div>
        <input type="file" id="licFile" accept=".lic,.txt,.json,text/plain" style="display:none">
      </div>
      <label class="lbl" for="licText">或直接粘贴 License Token 内容</label>
      <textarea id="licText" rows="3" spellcheck="false" placeholder="NETSA-LIC1.eyJ..."></textarea>
      <div class="btn-row">
        <button type="button" class="btn btn-primary" id="btnOffline">✓ 验证并立即导入</button>
        %s
      </div>
      <div id="msgOffline" class="msg" role="status"></div>
    </div>
  </section>
  %s
  %s
</main>
<script src="/upgrade.js" defer></script>
</body></html>`,
		topStoreBtn, pillCls, pillText, html.EscapeString(heroTitle), html.EscapeString(heroSubtitle),
		srcQuota, bt(st.Limits.AllowAI), bt(st.Limits.AllowAutoBlock), bt(st.Limits.AllowSSO),
		metaHTML, reasonHTML, heroRemoveAction,
		plansBlock, dualOpen,
		onlineCardTitle, onlineCardDesc, onlineCodeLabel, onlineBtnText, legacyBlock,
		offlineCardTitle, offlineCardDesc,
		html.EscapeString(st.MachineCode), mcDownloadLink, removeBtnHTML,
		dualClose, trustBlock)
}

func (s *Server) upgradeJS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, netsaUpgradeJS)
}

const netsaUpgradeJS = `(function(){
  const root = document.getElementById('upgradeApp');
  if (!root) return;
  const cfg = {
    activateUrl: root.dataset.activateUrl,
    installUrl: root.dataset.installUrl,
    installMethod: root.dataset.installMethod || 'PUT',
    deleteUrl: root.dataset.deleteUrl,
    loginUrl: root.dataset.loginUrl || '/login.html'
  };
  function showMsg(el, type, text, withLogin) {
    if (!el) return;
    el.className = 'msg show ' + type;
    el.textContent = text;
    if (withLogin) {
      const a = document.createElement('a');
      a.href = cfg.loginUrl;
      a.textContent = ' 前往管理员登录 →';
      a.style.marginLeft = '6px';
      a.style.fontWeight = '700';
      a.style.color = 'inherit';
      el.appendChild(a);
    }
  }
  const codeInp = document.getElementById('actCode');
  if (codeInp) {
    codeInp.addEventListener('input', function () {
      const raw = codeInp.value.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 20);
      codeInp.value = raw.replace(/(.{5})(?=.)/g, '$1-');
    });
  }
  const btnCopy = document.getElementById('btnCopyMc');
  const mcText = document.getElementById('mcText');
  if (btnCopy && mcText) {
    btnCopy.addEventListener('click', async function () {
      const val = mcText.textContent.trim();
      try { await navigator.clipboard.writeText(val); } catch (_) {
        const ta = document.createElement('textarea'); ta.value = val; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); document.body.removeChild(ta);
      }
      const old = btnCopy.textContent; btnCopy.textContent = '已复制 ✓';
      setTimeout(function () { btnCopy.textContent = old; }, 1600);
    });
  }
  const dz = document.getElementById('dropzone'), fileInp = document.getElementById('licFile'), licText = document.getElementById('licText'), fileBadge = document.getElementById('fileBadge');
  function loadLicFile(file) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = function () {
      if (licText) licText.value = String(reader.result || '').trim();
      if (fileBadge) { fileBadge.textContent = '✓ 已读取文件：' + file.name; fileBadge.style.display = 'block'; }
    };
    reader.readAsText(file);
  }
  if (dz && fileInp) {
    dz.addEventListener('click', function () { fileInp.click(); });
    dz.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileInp.click(); } });
    fileInp.addEventListener('change', function () { if (fileInp.files && fileInp.files[0]) loadLicFile(fileInp.files[0]); });
    dz.addEventListener('dragover', function (e) { e.preventDefault(); dz.classList.add('drag'); });
    dz.addEventListener('dragleave', function () { dz.classList.remove('drag'); });
    dz.addEventListener('drop', function (e) { e.preventDefault(); dz.classList.remove('drag'); if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) loadLicFile(e.dataTransfer.files[0]); });
  }
  const btnOnline = document.getElementById('btnOnline'), msgOnline = document.getElementById('msgOnline');
  if (btnOnline) {
    btnOnline.addEventListener('click', async function () {
      const code = (codeInp && codeInp.value || '').trim();
      const email = (document.getElementById('actEmail')?.value || '').trim();
      const password = document.getElementById('actPwd')?.value || '';
      const totp = (document.getElementById('actTotp')?.value || '').trim();
      if (!code) { showMsg(msgOnline, 'err', '请先输入 20 位激活码'); return; }
      btnOnline.disabled = true; showMsg(msgOnline, 'info', '正在在线验证激活密钥并校验 Ed25519 签名...');
      try {
        const r = await fetch(cfg.activateUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ activation_code: code, email: email, password: password, totp: totp }) });
        const d = await r.json().catch(function () { return {}; });
        if (r.ok) { showMsg(msgOnline, 'ok', '✓ 商业授权激活成功！正在刷新授权状态...'); setTimeout(function () { location.reload(); }, 900); }
        else { showMsg(msgOnline, 'err', d.error || ('激活失败（HTTP ' + r.status + '），请先以管理员身份登录本平台'), r.status === 401 || r.status === 403); }
      } catch (e) { showMsg(msgOnline, 'err', '网络请求失败：' + (e && e.message || e)); }
      finally { btnOnline.disabled = false; }
    });
  }
  const btnOffline = document.getElementById('btnOffline'), msgOffline = document.getElementById('msgOffline');
  if (btnOffline) {
    btnOffline.addEventListener('click', async function () {
      const raw = (licText && licText.value || '').trim();
      if (!raw) { showMsg(msgOffline, 'err', '请先拖入 .lic 授权文件或粘贴 License 内容'); return; }
      btnOffline.disabled = true; showMsg(msgOffline, 'info', '正在离线校验 Ed25519 签名并导入...');
      try {
        const r = await fetch(cfg.installUrl, { method: cfg.installMethod, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ license: raw }) });
        const d = await r.json().catch(function () { return {}; });
        if (r.ok) { showMsg(msgOffline, 'ok', '✓ 离线授权验签通过并已生效！正在刷新...'); setTimeout(function () { location.reload(); }, 900); }
        else { showMsg(msgOffline, 'err', d.error || ('导入失败（HTTP ' + r.status + '），请先以管理员身份登录本平台'), r.status === 401 || r.status === 403); }
      } catch (e) { showMsg(msgOffline, 'err', '网络请求失败：' + (e && e.message || e)); }
      finally { btnOffline.disabled = false; }
    });
  }
  const btnRemove = document.getElementById('btnRemove');
  if (btnRemove) {
    btnRemove.addEventListener('click', async function () {
      if (!confirm('确认移除本机商业授权？移除后将平滑回退至开源社区版，历史安全事件完整保留。')) return;
      btnRemove.disabled = true;
      try {
        const r = await fetch(cfg.deleteUrl, { method: 'DELETE' });
        const d = await r.json().catch(function () { return {}; });
        if (r.ok) { showMsg(msgOffline, 'ok', '已移除授权，正在刷新...'); setTimeout(function () { location.reload(); }, 800); }
        else { showMsg(msgOffline, 'err', d.error || ('移除失败（HTTP ' + r.status + '）'), r.status === 401 || r.status === 403); }
      } finally { btnRemove.disabled = false; }
    });
  }
})();
`
