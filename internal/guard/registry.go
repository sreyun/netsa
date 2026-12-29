package guard

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"
)

// AgentInfo 是平台上登记的一个执行代理。
type AgentInfo struct {
	Name     string    `json:"name"`
	Addr     string    `json:"addr"`     // 最近一次连接的来源地址
	Version  string    `json:"version"`  // 代理程序版本
	Backends string    `json:"backends"` // 执行方式
	Applied  int       `json:"applied"`  // 已下发的地址数
	List     string    `json:"list"`     // 已下发名单的版本
	OS       string    `json:"os,omitempty"`
	Arch     string    `json:"arch,omitempty"`
	Group    string    `json:"group,omitempty"`
	CPUCores int       `json:"cpu_cores,omitempty"`
	Error    string    `json:"error,omitempty"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	User     string    `json:"user,omitempty"` // 使用的令牌所属账号
}

// Registry 记录各执行代理的状态（随同步请求上报），保存在状态目录。
type Registry struct {
	path string
	now  func() time.Time
	mu   sync.Mutex
	m    map[string]*AgentInfo
	save time.Time
}

const maxAgents = 500

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,63}$`)

// ErrName 表示代理名称不合法。
var ErrName = errors.New("代理名称只能包含字母、数字与 _ . : @ -，最长 64 个字符")

// NewRegistry 创建代理登记表，path 为空时只在内存中。
func NewRegistry(path string) *Registry {
	r := &Registry{path: path, now: time.Now, m: map[string]*AgentInfo{}}
	if path != "" {
		if data, err := os.ReadFile(path); err == nil {
			var list []*AgentInfo
			if json.Unmarshal(data, &list) == nil {
				for _, a := range list {
					if a != nil && nameRe.MatchString(a.Name) {
						r.m[a.Name] = a
					}
				}
			}
		}
	}
	return r
}

// Report 记录一次同步请求带来的状态。
func (r *Registry) Report(st Status, addr, user string) error {
	if r == nil {
		return nil
	}
	if !nameRe.MatchString(st.Name) {
		return ErrName
	}
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	a := r.m[st.Name]
	if a == nil {
		if len(r.m) >= maxAgents {
			return errors.New("执行代理数量已达上限")
		}
		a = &AgentInfo{Name: st.Name, First: now}
		r.m[st.Name] = a
	}
	a.Addr, a.User, a.Last = addr, user, now
	a.Version, a.Backends = clean(st.Version, 40), clean(st.Backends, 80)
	a.OS, a.Arch, a.Group = clean(st.OS, 20), clean(st.Arch, 20), clean(st.Group, 40)
	a.CPUCores = max(st.CPUCores, 0)
	a.Applied, a.List, a.Error = max(st.Applied, 0), clean(st.List, 20), clean(st.Error, 300)
	if r.path != "" && now.Sub(r.save) > time.Minute { // 心跳很频繁，最多每分钟写一次
		r.save = now
		r.saveLocked()
	}
	return nil
}

// Delete 删除一个代理的登记（代理已下线）。
func (r *Registry) Delete(name string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.m[name]; !ok {
		return false
	}
	delete(r.m, name)
	r.saveLocked()
	return true
}

// List 返回所有代理，按名称排序。
func (r *Registry) List() []AgentInfo {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]AgentInfo, 0, len(r.m))
	for _, a := range r.m {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Flush 保存登记表（退出时调用）。
func (r *Registry) Flush() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.saveLocked()
}

func (r *Registry) saveLocked() {
	if r.path == "" {
		return
	}
	list := make([]*AgentInfo, 0, len(r.m))
	for _, a := range r.m {
		list = append(list, a)
	}
	data, err := json.MarshalIndent(list, "", " ")
	if err != nil {
		return
	}
	os.MkdirAll(filepath.Dir(r.path), 0o700)
	if os.WriteFile(r.path+".tmp", data, 0o600) == nil {
		os.Rename(r.path+".tmp", r.path)
	}
}
