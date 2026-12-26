package api

import (
	"net/http"
	"strings"
	"time"

	"netsa/internal/auth"
	"netsa/internal/srcui"
)

// sourcesUI 列出页面添加的数据源与允许读取的目录。
func (s *Server) sourcesUI(w http.ResponseWriter, r *http.Request) {
	if s.SourcesUI == nil {
		writeJSON(w, map[string]any{"available": false, "sources": []any{}, "roots": []string{}})
		return
	}
	writeJSON(w, map[string]any{"available": true, "sources": s.SourcesUI.List(), "roots": s.SourcesUI.Roots()})
}

func (s *Server) decodeSource(w http.ResponseWriter, r *http.Request) (srcui.Source, bool) {
	var f srcui.Source
	if s.SourcesUI == nil {
		writeError(w, http.StatusServiceUnavailable, "当前运行模式不支持在页面添加数据源")
		return f, false
	}
	return f, decodeForm(w, r, &f)
}

// sourcePreview 试读：读取文件末尾的若干行并按所选类型解析，添加前确认路径、权限与格式。
func (s *Server) sourcePreview(w http.ResponseWriter, r *http.Request) {
	f, ok := s.decodeSource(w, r)
	if !ok {
		return
	}
	res, err := s.SourcesUI.Preview(f)
	s.audit(r, "试读日志", f.Path, err) // 试读会返回无法解析的原始行：记入审计
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, res)
}

// sourceUICreate 添加并立即启动一个数据源。
func (s *Server) sourceUICreate(w http.ResponseWriter, r *http.Request) {
	f, ok := s.decodeSource(w, r)
	if !ok {
		return
	}
	if sess := sessionOf(r); sess != nil {
		f.User = sess.User
	}
	f.Created = time.Time{}
	it, err := s.SourcesUI.Add(f)
	s.audit(r, "添加数据源", it.Name+" "+it.Path+"（"+it.Type+"）", err)
	if err != nil {
		code := http.StatusBadRequest
		if strings.HasPrefix(err.Error(), "数据源已启动") {
			code = http.StatusInternalServerError
		}
		writeError(w, code, err.Error())
		return
	}
	writeJSON(w, it)
}

// sourceUIDelete 停止并删除一个页面添加的数据源（配置文件中的数据源不能在页面删除）。
func (s *Server) sourceUIDelete(w http.ResponseWriter, r *http.Request) {
	if s.SourcesUI == nil {
		writeError(w, http.StatusServiceUnavailable, "当前运行模式不支持在页面管理数据源")
		return
	}
	name := r.PathValue("name")
	it, found, err := s.SourcesUI.Delete(name)
	if !found {
		writeError(w, http.StatusNotFound, "没有名为 "+name+" 的页面添加的数据源（配置文件中的数据源需在配置文件中删除）")
		return
	}
	s.audit(r, "删除数据源", it.Name+" "+it.Path, err)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "已停止读取，但保存失败（重启后会恢复）: "+err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

// setupItem 是上线检查的一项。
type setupItem struct {
	Key    string `json:"key"`
	Group  string `json:"group"`
	Title  string `json:"title"`
	Status string `json:"status"` // ok / todo（建议处理）/ warn（有风险）/ info（视情况）
	Detail string `json:"detail"`
	Tab    string `json:"tab,omitempty"` // 处理入口（页面标签）
}

// setupCheck 上线检查：交付、上线前需要确认的账号安全、数据接入、告警推送与数据保存。
func (s *Server) setupCheck(w http.ResponseWriter, r *http.Request) {
	var items []setupItem
	add := func(key, group, title, status, detail, tab string) {
		items = append(items, setupItem{key, group, title, status, detail, tab})
	}
	cfg := s.Cfg

	// ---- 账号与访问安全
	if s.Auth == nil {
		add("auth", "账号安全", "登录认证", "warn", "已关闭登录认证（server.auth: false），任何能访问该端口的人都可以查看和修改配置", "")
	} else {
		var initial, admins, admins2FA []string
		for _, u := range s.Auth.Users() {
			if u.Role != auth.RoleAdmin || u.External != "" {
				continue
			}
			admins = append(admins, u.Name)
			if u.MustChange {
				initial = append(initial, u.Name)
			}
			if u.TwoFactor || u.Source == "config" {
				admins2FA = append(admins2FA, u.Name)
			}
		}
		if len(initial) > 0 {
			add("password", "账号安全", "修改初始密码", "warn", "管理员 "+strings.Join(initial, "、")+" 仍在使用初始密码", "users")
		} else {
			add("password", "账号安全", "修改初始密码", "ok", "管理员都已设置自己的密码", "users")
		}
		switch {
		case cfg.Server.Require2FA:
			add("2fa", "账号安全", "管理员双因素认证", "ok", "已要求所有本地账号启用双因素认证（server.require_2fa）", "users")
		case len(admins) > 0 && len(admins2FA) == len(admins):
			add("2fa", "账号安全", "管理员双因素认证", "ok", "管理员都已启用双因素认证", "users")
		default:
			add("2fa", "账号安全", "管理员双因素认证", "todo", "建议在右上角账号菜单中为管理员绑定身份验证器；对外开放的平台建议开启 server.require_2fa", "users")
		}
		if cfg.Server.DemoLogin {
			if cfg.Server.DemoUser != "" {
				add("demo", "账号安全", "登录页公开账号", "info", "登录页显示只读演示账号 "+cfg.Server.DemoUser+"（server.demo_login），只用于对外演示", "")
			} else {
				add("demo", "账号安全", "登录页公开账号", "warn", "登录页公开显示的是管理员密码，任何访客都能修改配置：改用只读的 server.demo_user，生产环境关闭 demo_login", "")
			}
		}
	}
	https := cfg.Server.TLSCert != "" || r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	if https {
		add("https", "账号安全", "HTTPS", "ok", "当前通过 HTTPS 访问", "")
	} else {
		add("https", "账号安全", "HTTPS", "warn", "当前通过 HTTP 访问，登录口令与会话以明文传输：配置 server.tls_cert，或放在 HTTPS 反向代理之后", "")
	}

	// ---- 数据接入
	var stats = s.Ingest.Stats()
	var parsed, files int64
	var bad, silent []string
	groups := map[string][3]int64{} // 尝试解析 / 成功 / 文件数
	for _, st := range stats {
		key := st.Group
		if key == "" {
			key = st.Name
		}
		g := groups[key]
		g[0] += st.Lines - st.Skipped
		g[1] += st.Parsed
		g[2]++
		groups[key] = g
		parsed += st.Parsed
		files++
		if st.Silent {
			silent = append(silent, key)
		}
	}
	for name, g := range groups {
		if g[0] >= 50 && float64(g[1]) < float64(g[0])*0.95 {
			bad = append(bad, name)
		}
	}
	switch {
	case files == 0:
		add("sources", "数据接入", "接入日志", "todo", "还没有任何数据源：在“数据源”页面添加日志文件，或配置 sources / syslog", "sources")
	case parsed == 0:
		add("sources", "数据接入", "接入日志", "todo", "已配置数据源，但还没有解析出任何日志：确认路径、权限与日志是否在写入（数据源页面可查看状态）", "sources")
	default:
		add("sources", "数据接入", "接入日志", "ok", "已接入 "+itoa(len(groups))+" 个数据源，共解析 "+itoa64(parsed)+" 条日志", "sources")
	}
	if len(bad) > 0 {
		add("parse", "数据接入", "解析成功率", "warn", "解析失败较多："+strings.Join(limitList(bad, 5), "、")+"（数据源页面的数据质量面板有失败样例与建议）", "sources")
	} else if parsed > 0 {
		add("parse", "数据接入", "解析成功率", "ok", "各数据源的解析成功率都在 95% 以上", "sources")
	}
	if len(silent) > 0 {
		add("silent", "数据接入", "断流", "warn", "已断流："+strings.Join(limitList(silent, 5), "、"), "sources")
	}
	var queueTotal int
	var queueBad []string
	for _, st := range stats {
		if strings.HasPrefix(st.Name, "kafka:") || strings.HasPrefix(st.Name, "redis:") {
			queueTotal++
			if st.Status == "error" || st.Status == "reconnecting" {
				queueBad = append(queueBad, st.Name+"("+st.Status+")")
			}
		}
	}
	if queueTotal > 0 {
		if len(queueBad) > 0 {
			add("queues", "数据接入", "集中式队列与云日志通道", "warn", "以下队列通道连接异常或正在重连："+strings.Join(limitList(queueBad, 5), "、"), "sources")
		} else {
			add("queues", "数据接入", "集中式队列与云日志通道", "ok", "已正常运行 "+itoa(queueTotal)+" 条 Kafka / 云日志 / Redis 消费通道", "sources")
		}
	}
	pending := 0
	for _, p := range s.proxyPeers() {
		if !p.Trusted {
			pending++
		}
	}
	if pending > 0 {
		add("realip", "数据接入", "真实来源地址", "warn", "发现 "+itoa(pending)+" 个疑似未配置的 CDN / 代理节点：攻击会记在节点地址上，确认后加入 real_ip.trusted_proxies（数据源页面“反向代理识别”）", "sources")
	}
	if cfg.Syslog.Enabled && !(s.Ingest.Senders != nil && s.Ingest.Senders.Allowlist()) {
		add("syslog", "数据接入", "Syslog 发送端白名单", "todo", "syslog 端口对外可达时任何主机都能写入伪造日志：在数据源页面登记发送端后开启白名单", "sources")
	}
	if s.Assets != nil {
		if sum := s.Assets.Summary(); sum.Assets == 0 {
			add("assets", "数据接入", "资产台账", "todo", "登记重要的站点与服务器（及负责人），告警会标注受影响的资产、按重要程度提级", "assets")
		} else {
			add("assets", "数据接入", "资产台账", "ok", "已登记 "+itoa(sum.Assets)+" 个资产", "assets")
		}
	}

	// ---- 告警推送
	info := s.Notifier.Info()
	enabled := 0
	for _, rb := range info.Robots {
		if rb.Enabled {
			enabled++
		}
	}
	if enabled == 0 {
		add("robots", "告警推送", "告警机器人", "todo", "还没有启用的告警机器人：在“告警推送”页面添加钉钉 / 企业微信 / 飞书群机器人并测试", "alerts")
	} else {
		add("robots", "告警推送", "告警机器人", "ok", "已启用 "+itoa(enabled)+" 个告警机器人", "alerts")
	}
	if info.BaseURL == "" {
		add("base_url", "告警推送", "告警中的详情链接", "todo", "设置 alert.base_url（平台的访问地址），告警消息会附带“查看详情”链接", "alerts")
	} else {
		add("base_url", "告警推送", "告警中的详情链接", "ok", "告警消息附带 "+info.BaseURL+" 的详情链接", "alerts")
	}

	// ---- 联动防护
	if !s.Block.Enabled() {
		add("block", "联动防护", "联动封禁", "todo", "还没有启用：在“联动防护”页打开开关，才能审批或自动封禁攻击来源", "protect")
	} else {
		st, _ := s.Block.Auto()
		detail := "已启用，自动封禁为" + map[string]string{"off": "关闭", "observe": "观察", "enforce": "执行"}[st.Mode]
		add("block", "联动防护", "联动封禁", "ok", detail, "protect")
	}
	if n := len(s.Guard.List()); n == 0 {
		add("guard", "联动防护", "执行代理", "info", "还没有执行代理：在被保护的服务器上运行 netsa guard，名单才会同步到 nftables / nginx（或由防火墙拉取 /api/block/edl）", "protect")
	} else {
		add("guard", "联动防护", "执行代理", "ok", "已有 "+itoa(n)+" 个执行代理", "protect")
	}

	// ---- 数据保存
	if cfg.Storage.Snapshot == "" {
		add("snapshot", "数据保存", "状态保存", "warn", "没有配置 storage.snapshot：重启后统计、事件与处置记录都会丢失", "")
	} else {
		add("snapshot", "数据保存", "状态保存", "ok", "每 "+cfg.Storage.Interval.String()+" 保存一次到 "+cfg.Storage.Snapshot, "")
	}
	if cfg.Storage.BackupDir == "" {
		add("backup", "数据保存", "定时备份", "todo", "建议配置 storage.backup_dir 定时备份（账号、配置与状态），或定期执行 netsa backup", "")
	} else {
		add("backup", "数据保存", "定时备份", "ok", "定时备份到 "+cfg.Storage.BackupDir, "")
	}
	if s.Archive == nil {
		add("archive", "数据保存", "告警长期归档", "info", "未启用 PostgreSQL 告警归档：内存中只保留最近的告警；需要按《网络安全法》留存六个月以上时配置 archive.dsn", "")
	} else {
		add("archive", "数据保存", "告警长期归档", "ok", "告警归档到 PostgreSQL", "")
	}

	done := 0
	for _, it := range items {
		if it.Status == "ok" || it.Status == "info" {
			done++
		}
	}
	writeJSON(w, map[string]any{"items": items, "done": done, "total": len(items)})
}

func itoa(n int) string     { return itoa64(int64(n)) }
func itoa64(n int64) string { return strings.TrimSpace(formatInt(n)) }

func formatInt(n int64) string {
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for i := 0; ; i++ {
		if i > 0 && i%3 == 0 {
			b = append([]byte{','}, b...)
		}
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
		if n == 0 {
			break
		}
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}

func limitList(list []string, n int) []string {
	if len(list) <= n {
		return list
	}
	return append(append([]string(nil), list[:n]...), "等 "+itoa(len(list))+" 个")
}
