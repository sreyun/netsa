// Package tenant 实现企业多租户与 MSSP 托管运营隔离注册表：
// 支持按数据源名称/前缀、站点域名或主机 IP 将告警与资产归属到独立租户空间，
// 超级管理员与集团安全中心可跨租户联邦总览，租户绑定账号仅见其授权工作空间。
package tenant

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const maxTenants = 200

var idRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,47}$`)

// Tenant 描述一个独立租户/子公司/业务单元安全运营空间。
type Tenant struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Org          string    `json:"org,omitempty"`
	QuotaSources int       `json:"quota_sources,omitempty"` // 0 表示不限
	Sources      []string  `json:"sources,omitempty"`       // 归属的数据源名称或前缀（如 corp-a:）
	Hosts        []string  `json:"hosts,omitempty"`         // 归属的站点域名或网段/IP 前缀
	Members      []string  `json:"members,omitempty"`       // 绑定到该租户的平台用户名列表
	Contact      string    `json:"contact,omitempty"`
	Note         string    `json:"note,omitempty"`
	UpdatedAt    time.Time `json:"updated_at,omitzero"`
	UpdatedBy    string    `json:"updated_by,omitempty"`
}

// Manager 维护租户目录并持久化至 tenants.json（0600）。
type Manager struct {
	mu   sync.RWMutex
	path string
	list []Tenant
}

// New 加载或初始化多租户管理器。
func New(stateDir string) *Manager {
	p := ""
	if stateDir != "" {
		p = filepath.Join(stateDir, "tenants.json")
	}
	m := &Manager{path: p}
	if p != "" {
		if b, err := os.ReadFile(p); err == nil {
			var saved []Tenant
			if json.Unmarshal(b, &saved) == nil {
				m.list = saved
			}
		}
	}
	return m
}

func (m *Manager) saveLocked() error {
	if m.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m.list, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.path)
}

// List 返回所有租户副本。
func (m *Manager) List() []Tenant {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Tenant, len(m.list))
	for i, t := range m.list {
		cp := t
		cp.Sources = append([]string(nil), t.Sources...)
		cp.Hosts = append([]string(nil), t.Hosts...)
		cp.Members = append([]string(nil), t.Members...)
		out[i] = cp
	}
	return out
}

// VisibleFor 返回指定用户可见的租户列表（管理员返回全部；非管理员若绑定了租户则只返回其归属租户，未绑定任何租户的共享账号可看全部）。
func (m *Manager) VisibleFor(username string, isAdmin bool) []Tenant {
	all := m.List()
	if isAdmin || len(all) == 0 {
		return all
	}
	var scoped []Tenant
	for _, t := range all {
		for _, mem := range t.Members {
			if strings.EqualFold(strings.TrimSpace(mem), strings.TrimSpace(username)) {
				scoped = append(scoped, t)
				break
			}
		}
	}
	if len(scoped) == 0 {
		return all
	}
	return scoped
}

// Upsert 新增或更新租户空间配置。
func (m *Manager) Upsert(t Tenant, actor string) (Tenant, error) {
	t.ID = strings.TrimSpace(t.ID)
	t.Name = strings.TrimSpace(t.Name)
	if !idRe.MatchString(t.ID) {
		return Tenant{}, errors.New("租户 ID 只能包含字母、数字、下划线、点和短横线，最长 48 字符")
	}
	if t.Name == "" || len([]rune(t.Name)) > 64 {
		return Tenant{}, errors.New("请填写 1~64 字的租户名称")
	}
	if t.QuotaSources < 0 {
		return Tenant{}, errors.New("数据源配额不能为负数")
	}
	t.UpdatedAt = time.Now()
	t.UpdatedBy = actor

	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.list {
		if m.list[i].ID == t.ID {
			m.list[i] = t
			return t, m.saveLocked()
		}
	}
	if len(m.list) >= maxTenants {
		return Tenant{}, fmt.Errorf("租户数量已达上限（%d）", maxTenants)
	}
	m.list = append(m.list, t)
	sort.Slice(m.list, func(i, j int) bool { return m.list[i].ID < m.list[j].ID })
	return t, m.saveLocked()
}

// Delete 删除指定租户空间。
func (m *Manager) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := make([]Tenant, 0, len(m.list))
	found := false
	for _, t := range m.list {
		if t.ID == id {
			found = true
			continue
		}
		next = append(next, t)
	}
	if !found {
		return errors.New("租户不存在")
	}
	m.list = next
	return m.saveLocked()
}

// Match 判断一条记录的 source / target 是否归属于该租户。
func (t Tenant) Match(source, target string) bool {
	ls := strings.ToLower(strings.TrimSpace(source))
	lt := strings.ToLower(strings.TrimSpace(target))
	for _, s := range t.Sources {
		p := strings.ToLower(strings.TrimSpace(s))
		if p != "" && (ls == p || strings.HasPrefix(ls, p)) {
			return true
		}
	}
	for _, h := range t.Hosts {
		p := strings.ToLower(strings.TrimSpace(h))
		if p != "" && (lt == p || strings.Contains(lt, p)) {
			return true
		}
	}
	return false
}
