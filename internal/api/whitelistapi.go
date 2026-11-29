package api

import (
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"netsa/internal/whitelist"
)

// whitelistList 返回全局白名单：配置文件中的条目（只读）与页面登记的条目，含命中统计。
func (s *Server) whitelistList(w http.ResponseWriter, r *http.Request) {
	list := s.Whitelist.List()
	var hits int64
	for _, e := range list {
		hits += e.Hits
	}
	if list == nil {
		list = []whitelist.Entry{}
	}
	writeJSON(w, map[string]any{"entries": list, "hits": hits, "enabled": s.Whitelist != nil})
}

// whitelistCheck 查询一个地址是否在白名单中（命中哪一条）。
func (s *Server) whitelistCheck(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if _, err := netip.ParseAddr(ip); err != nil {
		writeError(w, http.StatusBadRequest, "请输入单个 IP 地址（IPv4 或 IPv6）")
		return
	}
	e, ok := s.Whitelist.Lookup(ip)
	out := map[string]any{"ip": ip, "matched": ok}
	if ok {
		out["entry"] = e
	}
	writeJSON(w, out)
}

type whitelistForm struct {
	Value string `json:"value"` // IP、网段、地址范围或 IPv4 通配
	Note  string `json:"note"`
}

// whitelistCreate 登记一条白名单（管理员）：立即生效；名单内地址生效中的封禁随之解除、待审批的申请驳回。
func (s *Server) whitelistCreate(w http.ResponseWriter, r *http.Request) {
	if s.Whitelist == nil {
		writeError(w, http.StatusServiceUnavailable, "白名单未启用")
		return
	}
	var f whitelistForm
	if !decodeForm(w, r, &f) {
		return
	}
	user := s.user(r)
	e, err := s.Whitelist.Add(f.Value, f.Note, user)
	detail := "地址 " + strings.TrimSpace(f.Value) + "，说明：" + strings.TrimSpace(f.Note)
	if err == nil {
		detail += "（" + e.Range + "，" + strconv.FormatUint(e.Size, 10) + " 个地址）"
	}
	s.audit(r, "添加白名单", detail, err)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rg, _ := whitelist.Parse(e.Value)
	inRange := func(ip string) bool {
		a, err := netip.ParseAddr(ip)
		return err == nil && rg.Contains(a.Unmap())
	}
	released := s.Block.ReleaseMatching(inRange, user, "加入白名单："+e.Note)
	if e.Size == 1 && s.Learn != nil { // 客观结论：白名单来源不是攻击者，模型此前的“攻击”判断据此评估
		s.Learn.NoteOutcome(e.Range, false, "加入白名单："+e.Note)
	}
	writeJSON(w, map[string]any{"entry": e, "released_blocks": released})
}

// whitelistDelete 删除一条页面登记的白名单（管理员），立即恢复检测。
func (s *Server) whitelistDelete(w http.ResponseWriter, r *http.Request) {
	e, err := s.Whitelist.Delete(r.PathValue("id"))
	s.audit(r, "删除白名单", "地址 "+e.Value+"，说明："+e.Note, err)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
