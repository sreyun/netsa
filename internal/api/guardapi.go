package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"netsa/internal/block"
	"netsa/internal/detect"
	"netsa/internal/guard"
	"netsa/internal/model"
)

// guardSync 是执行代理（netsa guard）拉取封禁名单的接口：返回生效中的地址与到期时间，同时记录代理上报的状态。
// 只需要只读令牌；名单本身就是 /api/block/edl 的内容。
func (s *Server) guardSync(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	applied, _ := strconv.Atoi(q.Get("applied"))
	cpus, _ := strconv.Atoi(q.Get("cpus"))
	st := guard.Status{Name: q.Get("name"), Version: q.Get("version"), Backends: q.Get("backends"), Applied: applied, List: q.Get("list"),
		OS: q.Get("os"), Arch: q.Get("arch"), Group: q.Get("group"), CPUCores: cpus, Error: q.Get("error")}
	if err := s.Guard.Report(st, s.clientIP(r), s.user(r)); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	items := []guard.Entry{}
	for _, it := range s.Block.ActiveItems() {
		items = append(items, guard.Entry{IP: it.IP, Expires: it.Expires})
	}
	res := guard.SyncResponse{Version: guard.Version(items), Items: items, Interval: 30, Time: time.Now()}
	if q.Get("shield") == "1" && s.Shield != nil {
		res.Shield = s.shieldPayload(items)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, res)
}

// guardAgents 列出执行代理与它们的同步状态。
func (s *Server) guardAgents(w http.ResponseWriter, r *http.Request) {
	list := s.Guard.List()
	if list == nil {
		list = []guard.AgentInfo{}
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

// blockSettingsUpdate 启用或停用联动封禁、修改保护名单与封禁时长（管理员），立即生效，不需要重启。
func (s *Server) blockSettingsUpdate(w http.ResponseWriter, r *http.Request) {
	var f struct {
		Enabled          bool     `json:"enabled"`
		Protect          []string `json:"protect"`
		DefaultTTLHours  float64  `json:"default_ttl_hours"`
		MaxTTLHours      float64  `json:"max_ttl_hours"`
		AllowSelfApprove bool     `json:"allow_self_approve"`
	}
	if !decodeForm(w, r, &f) {
		return
	}
	st, err := s.Block.SetSettings(block.Settings{Enabled: f.Enabled, Protect: f.Protect, AllowSelfApprove: f.AllowSelfApprove,
		DefaultTTL: time.Duration(f.DefaultTTLHours * float64(time.Hour)), MaxTTL: time.Duration(f.MaxTTLHours * float64(time.Hour))}, s.user(r))
	s.audit(r, "修改联动封禁设置", map[bool]string{true: "启用", false: "停用"}[f.Enabled], err)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.cache.clear()
	writeJSON(w, st)
}

// blockAutoUpdate 修改自动封禁的设置（管理员）。
func (s *Server) blockAutoUpdate(w http.ResponseWriter, r *http.Request) {
	var f struct {
		Mode          string   `json:"mode"`
		TTLHours      float64  `json:"ttl_hours"`
		MaxPerHour    int      `json:"max_per_hour"`
		Triggers      []string `json:"triggers"`
		FreqWindowMin int      `json:"freq_window_min"`
		FreqThreshold int      `json:"freq_threshold"`
	}
	if !decodeForm(w, r, &f) {
		return
	}
	st, err := s.Block.SetAutoPolicy(block.AutoPolicy{
		Mode:          f.Mode,
		TTL:           time.Duration(f.TTLHours * float64(time.Hour)),
		MaxPerHour:    f.MaxPerHour,
		Triggers:      f.Triggers,
		FreqWindow:    time.Duration(f.FreqWindowMin) * time.Minute,
		FreqThreshold: f.FreqThreshold,
	}, s.user(r))
	s.audit(r, "修改自动封禁设置", f.Mode, err)
	if err != nil {
		code := blockStatus(err)
		if code == http.StatusInternalServerError && !strings.Contains(err.Error(), "保存") {
			code = http.StatusBadRequest
		}
		writeError(w, code, err.Error())
		return
	}
	s.cache.clear()
	writeJSON(w, st)
}

// blockReleaseAuto 一键解除全部生效中的自动封禁（管理员）：误封或检测异常时使用。
func (s *Server) blockReleaseAuto(w http.ResponseWriter, r *http.Request) {
	if !s.Block.Enabled() {
		writeError(w, http.StatusNotFound, block.ErrDisabled.Error())
		return
	}
	n := s.Block.ReleaseAuto(s.user(r), "一键解除全部自动封禁")
	s.audit(r, "一键解除全部自动封禁", strconv.Itoa(n)+" 条", nil)
	s.cache.clear()
	writeJSON(w, map[string]any{"released": n})
}

// ---------------- 虚拟补丁（netsa shield） ----------------

// shieldRules 列出可以下发的虚拟补丁与各自的模式。
func (s *Server) shieldRules(w http.ResponseWriter, r *http.Request) {
	patches := s.engine().VirtualPatches()
	type row struct {
		detect.VPatch
		Mode   string `json:"mode"`
		Custom bool   `json:"custom"` // 单独设置过（否则跟随默认模式）
	}
	rows := make([]row, 0, len(patches))
	counts := map[string]int{}
	for _, p := range patches {
		m, custom := s.Shield.ModeOf(p.ID)
		counts[m]++
		rows = append(rows, row{p, m, custom})
	}
	writeJSON(w, map[string]any{"default": s.Shield.Default(), "rules": rows, "counts": counts})
}

// shieldDefault 修改默认模式（管理员）。
func (s *Server) shieldDefault(w http.ResponseWriter, r *http.Request) {
	var f struct {
		Mode string `json:"mode"`
	}
	if !decodeForm(w, r, &f) {
		return
	}
	err := s.Shield.SetDefault(f.Mode, s.user(r))
	s.audit(r, "修改虚拟补丁默认模式", f.Mode, err)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.cache.clear()
	writeJSON(w, map[string]any{"default": s.Shield.Default()})
}

// shieldRuleMode 修改一条规则的模式（管理员）；mode 为空表示恢复为跟随默认。
func (s *Server) shieldRuleMode(w http.ResponseWriter, r *http.Request) {
	var f struct {
		Mode string `json:"mode"`
	}
	if !decodeForm(w, r, &f) {
		return
	}
	id := r.PathValue("id")
	found := false
	for _, p := range s.engine().VirtualPatches() {
		if p.ID == id {
			found = true
			break
		}
	}
	if !found {
		writeError(w, http.StatusNotFound, "没有这条虚拟补丁："+id)
		return
	}
	err := s.Shield.SetRule(id, f.Mode, s.user(r))
	s.audit(r, "修改虚拟补丁模式", id+" → "+f.Mode, err)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	m, custom := s.Shield.ModeOf(id)
	s.cache.clear()
	writeJSON(w, map[string]any{"id": id, "mode": m, "custom": custom})
}

// shieldPayload 生成下发给执行代理的虚拟补丁配置。
func (s *Server) shieldPayload(items []guard.Entry) []byte {
	ips := make([]string, 0, len(items))
	for _, it := range items {
		ips = append(ips, it.IP)
	}
	b, _ := json.Marshal(s.Shield.Build(s.engine().VirtualPatches(), ips))
	return b
}

// guardEvents 接收执行代理上报的网站目录文件变化（运营分析员以上权限的令牌），转为主机事件交给检测流水线：
// 带 WebShell 特征的为严重，其余新脚本为高危（需要核对是否为正常发布）。
func (s *Server) guardEvents(w http.ResponseWriter, r *http.Request) {
	var req guard.EventsRequest
	if !decodeFormMax(w, r, &req, 2<<20) {
		return
	}
	if req.Name == "" || len(req.Events) == 0 {
		writeError(w, http.StatusBadRequest, "缺少代理名称或文件变化")
		return
	}
	if len(req.Events) > 1000 {
		req.Events = req.Events[:1000]
	}
	addr := s.clientIP(r)
	batch := make([]*model.Event, 0, len(req.Events))
	for _, e := range req.Events {
		t := e.Time
		if t.IsZero() || t.After(time.Now().Add(time.Hour)) {
			t = time.Now()
		}
		markers := make([]string, 0, len(e.Markers))
		for _, m := range e.Markers {
			if len(markers) < 8 {
				markers = append(markers, guardClean(m, 60))
			}
		}
		batch = append(batch, &model.Event{Time: t, Kind: model.KindProcess, Source: "guard:" + guardClean(req.Name, 64), Format: "netsa-guard",
			SrcIP: addr, Host: guardClean(req.Name, 64), SubjectHost: true,
			Proc: &model.ProcInfo{Op: "fim", Target: guardClean(e.Path, 400), Access: guardClean(e.Change, 20), CommandLine: strings.Join(markers, "、"),
				Rule: guardClean(e.SHA256, 64)}})
	}
	select {
	case s.Ingest.Out <- batch:
	case <-time.After(5 * time.Second):
		writeError(w, http.StatusServiceUnavailable, "检测流水线繁忙，请稍后重试")
		return
	}
	writeJSON(w, map[string]any{"accepted": len(batch)})
}

func guardClean(s string, n int) string {
	s = model.Printable(s, 0)
	if r := []rune(s); len(r) > n {
		s = string(r[:n])
	}
	return s
}
