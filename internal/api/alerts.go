package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"netsa/internal/alert"
)

// robotForm 是界面提交的机器人表单。编辑时 url / secret 留空表示保持原值。
type robotForm struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	URL         string   `json:"url"`
	Secret      string   `json:"secret"`
	ClearSecret bool     `json:"clear_secret"`
	Levels      []string `json:"levels"`
	Enabled     bool     `json:"enabled"`
	Report      bool     `json:"report"`
	Mode        string   `json:"mode"`
}

func (f robotForm) robot() alert.Robot {
	return alert.Robot{Name: f.Name, Type: f.Type, URL: f.URL, Secret: f.Secret, Levels: f.Levels, Enabled: f.Enabled, Report: f.Report, Mode: f.Mode}
}

func decodeForm(w http.ResponseWriter, r *http.Request, v any) bool {
	return decodeFormMax(w, r, v, 16<<10)
}

// decodeFormMax 与 decodeForm 相同，请求体上限为 limit 字节（批量上报使用）。
func decodeFormMax(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || len(r.Header.Values("Content-Type")) != 1 || media != "application/json" ||
		(params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) {
		writeError(w, http.StatusUnsupportedMediaType, "请求体必须为 JSON")
		return false
	}
	// Check the full envelope before decoding into the caller's form. A valid
	// prefix must not be accepted if the body is over the limit or ambiguous.
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil || !json.Valid(data) || bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return false
	}
	return true
}

func (s *Server) alertError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, alert.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, alert.ErrReadOnly):
		writeError(w, http.StatusForbidden, err.Error())
	default:
		writeError(w, http.StatusBadRequest, err.Error())
	}
}

func (s *Server) alertInfo(w http.ResponseWriter, r *http.Request) {
	info := s.Notifier.Info()
	info.ReportTime = s.ops().ReportTime
	writeJSON(w, info)
}

func (s *Server) robotCreate(w http.ResponseWriter, r *http.Request) {
	var f robotForm
	if !decodeForm(w, r, &f) {
		return
	}
	v, err := s.Notifier.Create(f.robot())
	s.audit(r, "添加告警机器人", f.Name+"（"+f.Type+"）", errIfNoID(v, err))
	if err != nil && v.ID == "" {
		s.alertError(w, err)
		return
	}
	writeJSON(w, map[string]any{"robot": v, "warning": errText(err)})
}

func (s *Server) robotUpdate(w http.ResponseWriter, r *http.Request) {
	var f robotForm
	if !decodeForm(w, r, &f) {
		return
	}
	v, err := s.Notifier.Update(r.PathValue("id"), f.robot(), f.ClearSecret)
	s.audit(r, "修改告警机器人", f.Name, errIfNoID(v, err))
	if err != nil && v.ID == "" {
		s.alertError(w, err)
		return
	}
	writeJSON(w, map[string]any{"robot": v, "warning": errText(err)})
}

func (s *Server) robotDelete(w http.ResponseWriter, r *http.Request) {
	err := s.Notifier.Delete(r.PathValue("id"))
	s.audit(r, "删除告警机器人", r.PathValue("id"), err)
	if err != nil && !errors.Is(err, alert.ErrSaveFailed) {
		s.alertError(w, err)
		return
	}
	// 已删除但没能写入配置文件：明确提示，重启后会恢复（与创建、修改一致），不当作完全成功
	writeJSON(w, map[string]any{"ok": true, "warning": errText(err)})
}

// robotTest 发送测试消息。路径中带 id 时测试已保存的机器人（表单中未填写的地址与密钥沿用已保存的值）。
func (s *Server) robotTest(w http.ResponseWriter, r *http.Request) {
	var f robotForm
	if r.ContentLength != 0 && !decodeForm(w, r, &f) {
		return
	}
	err := s.Notifier.Test(r.Context(), r.PathValue("id"), f.robot())
	s.audit(r, "发送测试消息", f.Name, err)
	if errors.Is(err, alert.ErrNotFound) {
		s.alertError(w, err)
		return
	}
	writeJSON(w, map[string]any{"ok": err == nil, "error": errText(err)})
}

// errIfNoID 返回操作是否失败：保存文件失败但配置已生效（返回了机器人）时视为成功。
func errIfNoID(v alert.RobotView, err error) error {
	if v.ID != "" {
		return nil
	}
	return err
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// sameOrigin 拒绝跨站提交的写请求（CSRF）。浏览器带 Sec-Fetch-Site 时以它为准（网页无法伪造）：same-origin / none 放行，
// 其余拒绝；没有该头的旧浏览器与非浏览器客户端，带 Origin 时要求与本站 Host 一致。
// 先比较 Origin 与 Host 的话，放在改写 Host 的反向代理之后（nginx proxy_pass 默认把 Host 改为上游地址）时，
// 包括登录在内的所有写请求都会被判为跨站。
func sameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			if len(r.Header.Values("Sec-Fetch-Site")) > 1 || len(r.Header.Values("Origin")) > 1 {
				writeError(w, http.StatusForbidden, "拒绝跨站请求")
				return
			}
			if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
				if site != "same-origin" && site != "none" {
					writeError(w, http.StatusForbidden, "拒绝跨站请求")
					return
				}
			}
			if o := r.Header.Get("Origin"); o != "" {
				if u, err := url.Parse(o); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil ||
					u.Path != "" || u.RawQuery != "" || u.Fragment != "" || !strings.EqualFold(u.Host, r.Host) ||
					(r.TLS != nil && u.Scheme != "https") {
					writeError(w, http.StatusForbidden, "拒绝跨站请求")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}
