package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"netsa/internal/config"
)

// 推送与报告设置（“告警推送 → 推送与报告设置”）：告警消息中的详情链接地址、推送去重窗口、每日安全日报时间、
// 数据源断流阈值、周报 / 月报的收件人、发送时间与发信服务器。管理员在页面上修改，保存在状态目录的
// ops-settings.json（含发信口令，文件权限 0600），优先于配置文件的 alert / report 段，保存后立即生效、不需要重启。

// OpsSettings 是页面上可以修改的推送与报告设置。
type OpsSettings struct {
	BaseURL       string       `json:"base_url"`
	DedupWindow   string       `json:"dedup_window"`   // 如 10m
	ReportTime    string       `json:"report_time"`    // HH:MM，off 关闭
	SourceSilence string       `json:"source_silence"` // 如 30m，off 关闭
	Recipients    []string     `json:"recipients"`
	Weekly        string       `json:"weekly"`  // 如 mon 09:00，off 关闭
	Monthly       string       `json:"monthly"` // 如 1 09:00，off 关闭
	SMTP          SMTPSettings `json:"smtp"`
	FromUI        bool         `json:"from_ui"`
	Changed       time.Time    `json:"changed,omitzero"`
	ChangedBy     string       `json:"changed_by,omitempty"`
}

// SMTPSettings 是发信服务器。口令不回显到页面（PasswordSet 表示已设置）。
type SMTPSettings struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	Password    string `json:"password,omitempty"`
	From        string `json:"from"`
	TLS         string `json:"tls"`
	Insecure    bool   `json:"insecure_skip_verify"`
	PasswordSet bool   `json:"password_set"`
}

const opsFile = "ops-settings.json"

// opsFromConfig 返回配置文件中的设置。
func opsFromConfig(c *config.Config) OpsSettings {
	if c == nil {
		return OpsSettings{DedupWindow: "10m"}
	}
	d := c.Alert.DedupWindow
	if d <= 0 {
		d = 10 * time.Minute
	}
	sm := c.Report.SMTP
	return OpsSettings{BaseURL: c.Alert.BaseURL, DedupWindow: d.String(), ReportTime: c.Alert.ReportTime, SourceSilence: c.Alert.SourceSilence,
		Recipients: append([]string{}, c.Report.Recipients...), Weekly: c.Report.Weekly, Monthly: c.Report.Monthly,
		SMTP: SMTPSettings{Host: sm.Host, Port: sm.Port, Username: sm.Username, Password: sm.Password, From: sm.From, TLS: sm.TLS, Insecure: sm.Insecure}}
}

// ops 返回生效中的设置（没有加载页面设置时使用配置文件）。
func (s *Server) ops() OpsSettings {
	s.opsMu.RLock()
	defer s.opsMu.RUnlock()
	if !s.opsLoaded {
		return opsFromConfig(s.Cfg)
	}
	o := s.opsCur
	o.Recipients = append([]string{}, o.Recipients...)
	return o
}

func (s *Server) opsPath() string {
	if s.StateDir == "" {
		return ""
	}
	return filepath.Join(s.StateDir, opsFile)
}

// normalizeOps 校验并规范设置。
func normalizeOps(o OpsSettings) (OpsSettings, error) {
	o.BaseURL = strings.TrimRight(strings.TrimSpace(o.BaseURL), "/")
	if o.BaseURL != "" {
		u, err := url.Parse(o.BaseURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return o, errors.New("访问地址应以 http:// 或 https:// 开头，如 https://soc.example.com")
		}
	}
	o.DedupWindow = strings.TrimSpace(o.DedupWindow)
	if o.DedupWindow == "" {
		o.DedupWindow = "10m"
	}
	d, err := time.ParseDuration(o.DedupWindow)
	if err != nil || d < time.Minute || d > 24*time.Hour {
		return o, errors.New("推送去重窗口应在 1m~24h 之间，如 10m")
	}
	o.DedupWindow = d.String()
	o.ReportTime = strings.TrimSpace(o.ReportTime)
	if o.ReportTime != "" && o.ReportTime != "off" {
		t, err := time.Parse("15:04", o.ReportTime)
		if err != nil {
			return o, errors.New("日报时间应为 HH:MM（如 09:00），或填 off 关闭")
		}
		o.ReportTime = t.Format("15:04")
	}
	o.SourceSilence = strings.TrimSpace(o.SourceSilence)
	if _, err := config.ParseSilence(o.SourceSilence, 0); err != nil {
		return o, fmt.Errorf("断流告警阈值：%w", err)
	}
	var to []string
	for _, r := range o.Recipients {
		if r = strings.TrimSpace(r); r == "" {
			continue
		}
		if !strings.Contains(r, "@") || strings.ContainsAny(r, " <>,;\r\n") || len(r) > 254 {
			return o, fmt.Errorf("收件人 %q 不是有效的邮箱地址", r)
		}
		to = append(to, r)
	}
	if len(to) > 50 {
		return o, errors.New("收件人最多 50 个")
	}
	o.Recipients = to
	o.Weekly, o.Monthly = strings.TrimSpace(o.Weekly), strings.TrimSpace(o.Monthly)
	if _, _, _, err := config.ParseWeekly(o.Weekly); err != nil {
		return o, fmt.Errorf("周报发送时间：%w", err)
	}
	if _, _, _, err := config.ParseMonthly(o.Monthly); err != nil {
		return o, fmt.Errorf("月报发送时间：%w", err)
	}
	sm := &o.SMTP
	sm.Host, sm.Username, sm.From, sm.TLS = strings.TrimSpace(sm.Host), strings.TrimSpace(sm.Username), strings.TrimSpace(sm.From), strings.TrimSpace(sm.TLS)
	switch sm.TLS {
	case "", "ssl", "starttls", "none":
	default:
		return o, errors.New("加密方式只能为 ssl、starttls 或 none")
	}
	if sm.Port < 0 || sm.Port > 65535 {
		return o, errors.New("发信端口无效")
	}
	if sm.Port == 0 && sm.Host != "" {
		sm.Port = 465
	}
	if sm.Host != "" && (sm.From == "" || !strings.Contains(sm.From, "@")) {
		return o, errors.New("请填写发件人邮箱")
	}
	if strings.ContainsAny(sm.Host+sm.Username+sm.From, "\r\n") {
		return o, errors.New("发信服务器设置中不能包含换行")
	}
	return o, nil
}

// applyOps 让设置在各组件中生效。
func (s *Server) applyOps(o OpsSettings) {
	d, _ := time.ParseDuration(o.DedupWindow)
	if s.Notifier != nil {
		s.Notifier.SetOptions(o.BaseURL, d)
	}
	if s.Ingest != nil {
		sil, _ := config.ParseSilence(o.SourceSilence, 0)
		s.Ingest.SetDefaultSilence(sil)
	}
}

// LoadOps 加载页面保存的推送与报告设置（启动时调用）；没有保存过时使用配置文件。
func (s *Server) LoadOps() error {
	o := opsFromConfig(s.Cfg)
	if p := s.opsPath(); p != "" {
		data, err := os.ReadFile(p)
		switch {
		case err == nil:
			var saved OpsSettings
			if err := json.Unmarshal(data, &saved); err != nil {
				return fmt.Errorf("读取推送与报告设置 %s: %w", p, err)
			}
			if saved, err = normalizeOps(saved); err != nil {
				return fmt.Errorf("推送与报告设置 %s: %w", p, err)
			}
			saved.FromUI = true
			o = saved
			log.Printf("[settings] 已加载页面保存的推送与报告设置（%s）", p)
		case !errors.Is(err, os.ErrNotExist):
			return err
		}
	}
	s.opsMu.Lock()
	s.opsCur, s.opsLoaded = o, true
	s.opsMu.Unlock()
	s.applyOps(o)
	return nil
}

// opsView 返回页面展示用的设置（口令不回显）。
func opsView(o OpsSettings) OpsSettings {
	o.SMTP.PasswordSet = o.SMTP.Password != "" || os.Getenv("NETSA_SMTP_PASSWORD") != ""
	o.SMTP.Password = ""
	if o.Recipients == nil {
		o.Recipients = []string{}
	}
	return o
}

func (s *Server) opsGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, opsView(s.ops()))
}

// opsUpdate 修改推送与报告设置（管理员）。smtp.password 为空时保留原口令；clear_password 为 true 时清除。
func (s *Server) opsUpdate(w http.ResponseWriter, r *http.Request) {
	var f struct {
		OpsSettings
		ClearPassword bool `json:"clear_password"`
	}
	if !decodeForm(w, r, &f) {
		return
	}
	o, err := normalizeOps(f.OpsSettings)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.opsMu.Lock()
	cur := s.opsCur
	if !s.opsLoaded {
		cur = opsFromConfig(s.Cfg)
	}
	switch {
	case f.ClearPassword:
		o.SMTP.Password = ""
	case o.SMTP.Password == "":
		o.SMTP.Password = cur.SMTP.Password
	}
	o.SMTP.PasswordSet = false
	o.FromUI, o.Changed, o.ChangedBy = true, time.Now(), s.user(r)
	if p := s.opsPath(); p != "" {
		data, _ := json.MarshalIndent(o, "", " ")
		if err = os.WriteFile(p+".tmp", data, 0o600); err == nil {
			err = os.Rename(p+".tmp", p)
		}
	}
	if err == nil {
		s.opsCur, s.opsLoaded = o, true
	}
	s.opsMu.Unlock()
	s.audit(r, "修改推送与报告设置", fmt.Sprintf("访问地址 %s，去重 %s，日报 %s，断流 %s，收件人 %d 个，发信服务器 %s", orDash(o.BaseURL), o.DedupWindow, orDash(o.ReportTime), orDash(o.SourceSilence), len(o.Recipients), orDash(o.SMTP.Host)), err)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "保存失败："+err.Error())
		return
	}
	s.applyOps(o)
	writeJSON(w, opsView(o))
}
