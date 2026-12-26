package api

import (
	"encoding/json"
	"fmt"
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
				"error":        fmt.Sprintf("%s属于 netsa Pro 订阅版能力（¥69.9/月 或 ¥699/年，支持微信/支付宝），请前往 %s 扫码订阅后在本机 /upgrade 一键激活", feature, st.BuyURL),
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
					"error":        fmt.Sprintf("开源社区版最多接入 %d 个日志源，请前往 %s 订阅 netsa Pro（¥69.9/月，不限日志源）并在本机 /upgrade 激活", st.Limits.MaxSources, st.BuyURL),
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

func (s *Server) licenseGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.currentLicense())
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
	chk := license.Verify(license.TrustedKeys(), tok, time.Now())
	if chk.State != "valid" && chk.State != "grace" {
		writeLicErr(w, http.StatusBadRequest, chk.Reason)
		return
	}
	if err := license.Save(s.StateDir, tok); err != nil {
		writeLicErr(w, http.StatusInternalServerError, "保存 License 失败")
		return
	}
	writeJSON(w, s.currentLicense())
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
	if strings.TrimSpace(body.Email) == "" || body.Password == "" || code == "" {
		writeLicErr(w, http.StatusBadRequest, "请填写思锐云商店账号邮箱、密码和激活码")
		return
	}
	base := license.HubURL()
	if base == "" {
		writeLicErr(w, http.StatusConflict, "当前实例已关闭在线激活，请使用离线粘贴方式")
		return
	}
	tok, err := license.ActivateOnline(r.Context(), base, strings.TrimSpace(body.Email), body.Password, strings.TrimSpace(body.TOTP), code, license.MachineCode(s.StateDir))
	if err != nil {
		writeLicErr(w, http.StatusUnprocessableEntity, err.Error())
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
	writeJSON(w, s.currentLicense())
}

func (s *Server) licenseRemove(w http.ResponseWriter, r *http.Request) {
	_ = license.Remove(s.StateDir)
	writeJSON(w, s.currentLicense())
}

func (s *Server) upgradePage(w http.ResponseWriter, r *http.Request) {
	st := s.currentLicense()
	badge := "当前版本：开源社区版（免费）"
	pillBg := "#1c2b4f;color:#93c5fd"
	if st.Edition != "community" {
		badge = "当前版本：" + strings.ToUpper(st.Edition) + "（有效）"
		pillBg = "#113b2d;color:#6ee7b7"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>netsa Pro 升级与激活</title>
<style>
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC",sans-serif;background:#0b1020;color:#e8eefc;margin:0;padding:32px 16px}
.wrap{max-width:760px;margin:0 auto}.card{background:#131b31;border:1px solid #243152;border-radius:14px;padding:24px;margin-bottom:18px}
h1{font-size:24px;margin:0 0 8px}h2{font-size:16px;margin:0 0 12px}.muted{color:#94a7cf;font-size:13px;line-height:1.6}
.pill{display:inline-block;padding:4px 12px;border-radius:999px;font-size:12px;background:%s;margin-bottom:14px}
.price{font-size:28px;font-weight:700;color:#60a5fa;margin:8px 0}.btn{display:inline-block;background:#2563eb;color:#fff;text-decoration:none;border:0;border-radius:8px;padding:10px 18px;font-size:14px;font-weight:600;cursor:pointer}
.btn.sec{background:#1e293b}input,textarea{width:100%%;box-sizing:border-box;background:#0b1224;border:1px solid #2c3c63;color:#e8eefc;border-radius:8px;padding:10px;margin:6px 0 12px;font-size:13px}
ul{padding-left:18px;margin:8px 0 16px;color:#c7d6f5;font-size:13px;line-height:1.8}.msg{margin-top:10px;font-size:13px}
</style></head><body><div class="wrap">
<div class="card"><span class="pill">%s</span><h1>升级 netsa Pro</h1>
<p class="price">¥69.9 <span style="font-size:14px;font-weight:400;color:#94a7cf">/ 月 · 年付仅 ¥699（支持微信支付 / 支付宝）</span></p>
<ul><li>解除社区版 3 个日志源上限，全量接入 <strong>65+ 种安全日志与 Kafka/Redis 队列</strong></li><li>解锁 <strong>AI 威胁研判分析、IDS/IPS 自动封禁联动</strong>与企业级 OIDC/SSO 单点登录</li><li>到期绝不丢失历史事件与配置，平滑回退开源社区版</li></ul>
<a class="btn" href="%s" target="_blank" rel="noopener">微信 / 支付宝立即购买激活码 ↗</a>
<a class="btn sec" href="/" style="margin-left:8px">返回控制台</a></div>
<div class="card"><h2>方式一：10 秒一键在线激活（推荐）</h2>
<input id="email" placeholder="思锐云商店账号邮箱"><input id="pwd" type="password" placeholder="思锐云商店密码">
<input id="code" placeholder="购买获得的激活码">
<button class="btn" onclick="actOnline()">一键在线激活</button><div id="m1" class="msg"></div></div>
<div class="card"><h2>方式二：离线粘贴 License 激活</h2>
<p class="muted">本机安装标识：<code>%s</code></p>
<textarea id="lic" rows="4" placeholder="粘贴 License Token..."></textarea>
<button class="btn" onclick="actPaste()">立即生效</button><div id="m2" class="msg"></div></div>
</div><script>
async function actOnline(){const m=document.getElementById('m1');m.textContent='正在激活...';
const r=await fetch('/api/admin/license/activate',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:email.value,password:pwd.value,activation_code:code.value})});
const d=await r.json().catch(()=>({}));m.textContent=r.ok?'激活成功！正在刷新...':(d.error||'激活失败，请先以管理员身份登录本系统');if(r.ok)setTimeout(()=>location.reload(),900);}
async function actPaste(){const m=document.getElementById('m2');m.textContent='正在校验...';
const r=await fetch('/api/admin/license',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({license:lic.value})});
const d=await r.json().catch(()=>({}));m.textContent=r.ok?'激活成功！正在刷新...':(d.error||'激活失败，请先以管理员身份登录本系统');if(r.ok)setTimeout(()=>location.reload(),900);}
</script></body></html>`, pillBg, badge, st.BuyURL, st.MachineCode)
}
