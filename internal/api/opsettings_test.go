package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netsa/internal/alert"
	"netsa/internal/config"
)

// 推送与报告设置在页面上修改：校验、口令不回显、保存后立即生效，重启后保持页面上的设置。
func TestOpsSettings(t *testing.T) {
	s, _ := testServer(t, "", "")
	s.StateDir = t.TempDir()
	var err error
	if s.Notifier, err = alert.New(config.AlertConfig{}, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.LoadOps(); err != nil {
		t.Fatal(err)
	}
	h := s.Handler()

	for _, body := range []string{
		`{"base_url":"ftp://x"}`, `{"dedup_window":"5s"}`, `{"report_time":"25:00"}`, `{"source_silence":"abc"}`,
		`{"recipients":["not-mail"]}`, `{"weekly":"xyz 09:00"}`, `{"smtp":{"host":"smtp.example.com","port":465}}`, `{"smtp":{"tls":"tls13"}}`,
	} {
		if rec := do(h, http.MethodPut, "/api/settings/ops", body, nil); rec.Code != 400 {
			t.Fatalf("%s 应被拒绝: %d %s", body, rec.Code, rec.Body.String())
		}
	}
	body := `{"base_url":"https://soc.example.com/","dedup_window":"30m","report_time":"8:30","source_silence":"1h","recipients":["a@example.com"," "],
		"weekly":"mon 09:00","monthly":"off","smtp":{"host":"smtp.example.com","port":465,"username":"u","password":"p@ss","from":"soc@example.com","tls":"ssl"}}`
	rec := do(h, http.MethodPut, "/api/settings/ops", body, nil)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "p@ss") {
		t.Fatalf("保存: %d %s", rec.Code, rec.Body.String())
	}
	var v OpsSettings
	json.Unmarshal(get(h, "/api/settings/ops").Body.Bytes(), &v)
	if v.BaseURL != "https://soc.example.com" || v.DedupWindow != "30m0s" || v.ReportTime != "08:30" || len(v.Recipients) != 1 || !v.SMTP.PasswordSet || v.SMTP.Password != "" || !v.FromUI {
		t.Fatalf("读取: %+v", v)
	}
	// 立即生效
	if info := s.Notifier.Info(); info.BaseURL != "https://soc.example.com" || info.DedupWindow != "30m0s" {
		t.Fatalf("推送设置未生效: %+v", info)
	}
	if s.Ingest.DefaultSilence() != time.Hour || s.smtpConfig().Password != "p@ss" || s.emailInfo()["configured"] != true {
		t.Fatal("断流阈值或发信设置未生效")
	}
	// 口令为空时保留，clear_password 时清除
	do(h, http.MethodPut, "/api/settings/ops", strings.Replace(body, `"password":"p@ss",`, "", 1), nil)
	if s.smtpConfig().Password != "p@ss" {
		t.Fatal("未填写口令时应保留原口令")
	}
	p := filepath.Join(s.StateDir, opsFile)
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("设置文件应为 0600: %v", err)
	}
	// 重启后使用页面设置
	s2, _ := testServer(t, "", "")
	s2.StateDir = s.StateDir
	if err := s2.LoadOps(); err != nil || s2.ops().ReportTime != "08:30" || s2.Ingest.DefaultSilence() != time.Hour {
		t.Fatalf("重启后应保持页面设置: %+v %v", s2.ops(), err)
	}
	do(h, http.MethodPut, "/api/settings/ops", `{"clear_password":true}`, nil)
	if s.smtpConfig().Password != "" && os.Getenv("NETSA_SMTP_PASSWORD") == "" {
		t.Fatal("应清除口令")
	}
}
