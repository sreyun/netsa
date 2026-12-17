package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"netsa/internal/block"
	"netsa/internal/guard"
)

// guardSync 是执行代理（netsa guard）拉取封禁名单的接口：返回生效中的地址与到期时间，同时记录代理上报的状态。
// 只需要只读令牌；名单本身就是 /api/block/edl 的内容。
func (s *Server) guardSync(w http.ResponseWriter, r *http.Request) {
	if s.Block == nil {
		writeError(w, http.StatusNotFound, block.ErrDisabled.Error())
		return
	}
	q := r.URL.Query()
	applied, _ := strconv.Atoi(q.Get("applied"))
	st := guard.Status{Name: q.Get("name"), Version: q.Get("version"), Backends: q.Get("backends"), Applied: applied, List: q.Get("list"), Error: q.Get("error")}
	if err := s.Guard.Report(st, s.clientIP(r), s.user(r)); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	items := []guard.Entry{}
	for _, it := range s.Block.ActiveItems() {
		items = append(items, guard.Entry{IP: it.IP, Expires: it.Expires})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, guard.SyncResponse{Version: guard.Version(items), Items: items, Interval: 30, Time: time.Now()})
}

// guardAgents 列出执行代理与它们的同步状态。
func (s *Server) guardAgents(w http.ResponseWriter, r *http.Request) {
	list := s.Guard.List()
	if list == nil {
		list = []guard.Agent{}
	}
	version := ""
	if s.Block != nil {
		items := []guard.Entry{}
		for _, it := range s.Block.ActiveItems() {
			items = append(items, guard.Entry{IP: it.IP, Expires: it.Expires})
		}
		version = guard.Version(items)
	}
	writeJSON(w, map[string]any{"agents": list, "version": version, "now": time.Now()})
}

// guardAgentDelete 删除一个执行代理的登记（代理已下线；仍在运行的代理下次同步时会重新登记）。
func (s *Server) guardAgentDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !s.Guard.Delete(name) {
		writeError(w, http.StatusNotFound, "执行代理不存在")
		return
	}
	s.audit(r, "删除执行代理登记", name, nil)
	writeJSON(w, map[string]any{"ok": true})
}

// blockAutoUpdate 修改自动封禁的设置（管理员）。
func (s *Server) blockAutoUpdate(w http.ResponseWriter, r *http.Request) {
	var f struct {
		Mode       string   `json:"mode"`
		TTLHours   float64  `json:"ttl_hours"`
		MaxPerHour int      `json:"max_per_hour"`
		Triggers   []string `json:"triggers"`
	}
	if !decodeForm(w, r, &f) {
		return
	}
	st, err := s.Block.SetAuto(f.Mode, time.Duration(f.TTLHours*float64(time.Hour)), f.MaxPerHour, f.Triggers, s.user(r))
	s.audit(r, "修改自动封禁设置", f.Mode, err)
	if err != nil {
		code := blockStatus(err)
		if code == http.StatusInternalServerError && !strings.Contains(err.Error(), "保存") {
			code = http.StatusBadRequest
		}
		writeError(w, code, err.Error())
		return
	}
	writeJSON(w, st)
}

// blockReleaseAuto 一键解除全部生效中的自动封禁（管理员）：误封或检测异常时使用。
func (s *Server) blockReleaseAuto(w http.ResponseWriter, r *http.Request) {
	if s.Block == nil {
		writeError(w, http.StatusNotFound, block.ErrDisabled.Error())
		return
	}
	n := s.Block.ReleaseAuto(s.user(r), "一键解除全部自动封禁")
	s.audit(r, "一键解除全部自动封禁", strconv.Itoa(n)+" 条", nil)
	writeJSON(w, map[string]any{"released": n})
}
