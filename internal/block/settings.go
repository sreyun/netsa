package block

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 联动封禁的开关与参数可以在页面上修改（“系统配置 → 联动防护”），保存在状态目录的 block-settings.json，
// 优先于配置文件的 block 段：运维人员不需要改配置文件、不需要重启。停用后名单立即清空（记录保留），
// 再次启用时没到期的封禁恢复生效。

// Settings 是联动封禁的基本设置。
type Settings struct {
	Enabled          bool          `json:"enabled"`
	Protect          []string      `json:"protect"`            // 永不封禁的地址或网段（另外还有配置文件中的白名单）
	DefaultTTL       time.Duration `json:"default_ttl"`        // 人工封禁的默认时长
	MaxTTL           time.Duration `json:"max_ttl"`            // 封禁时长上限
	AllowSelfApprove bool          `json:"allow_self_approve"` // 允许申请人批准自己的申请（只有一位管理员时）
	FromUI           bool          `json:"from_ui"`            // 来自页面设置（否则来自配置文件）
	Changed          time.Time     `json:"changed,omitzero"`
	ChangedBy        string        `json:"changed_by,omitempty"`
}

func (m *Manager) settingsPath() string {
	if m.opt.Path == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(m.opt.Path), "block-settings.json")
}

// parseProtect 校验并解析保护名单。
func parseProtect(list []string) ([]netip.Prefix, []string, error) {
	var out []netip.Prefix
	var clean []string
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := parsePrefix(s)
		if err != nil {
			return nil, nil, fmt.Errorf("保护名单中的 %q 不是有效的地址或网段", s)
		}
		out = append(out, p)
		clean = append(clean, p.String())
	}
	return out, clean, nil
}

// applySettingsLocked 让设置生效（调用方持锁或处于初始化阶段）。
func (m *Manager) applySettingsLocked(st Settings) error {
	prot, clean, err := parseProtect(st.Protect)
	if err != nil {
		return err
	}
	wl, _, err := parseProtect(m.opt.Whitelist)
	if err != nil {
		return err
	}
	if st.DefaultTTL <= 0 {
		st.DefaultTTL = defaultTTL
	}
	if st.MaxTTL <= 0 {
		st.MaxTTL = defaultMax
	}
	if st.DefaultTTL > st.MaxTTL {
		return errors.New("默认封禁时长不能超过封禁时长上限")
	}
	st.Protect = clean
	m.opt.Cfg.DefaultTTL, m.opt.Cfg.MaxTTL, m.opt.Cfg.AllowSelfApprove = st.DefaultTTL, st.MaxTTL, st.AllowSelfApprove
	all := append(prot, wl...)
	m.protect.Store(&all)
	m.settings = st
	m.enabled.Store(st.Enabled)
	if m.auto.TTL > st.MaxTTL {
		m.auto.TTL = st.MaxTTL
	}
	return nil
}

// loadSettings 读取页面保存的设置；没有时使用配置文件（New 中调用）。
func (m *Manager) loadSettings() error {
	c := m.opt.Cfg
	st := Settings{Enabled: c.Enabled, Protect: c.Protect, DefaultTTL: c.DefaultTTL, MaxTTL: c.MaxTTL, AllowSelfApprove: c.AllowSelfApprove}
	if p := m.settingsPath(); p != "" {
		data, err := os.ReadFile(p)
		switch {
		case err == nil:
			var saved Settings
			if err := json.Unmarshal(data, &saved); err != nil {
				return fmt.Errorf("读取联动封禁设置 %s: %w", p, err)
			}
			saved.FromUI = true
			st = saved
		case !errors.Is(err, os.ErrNotExist):
			return err
		}
	}
	if err := m.applySettingsLocked(st); err != nil {
		return fmt.Errorf("block: %w", err)
	}
	return nil
}

// Enabled 返回联动封禁是否启用。
func (m *Manager) Enabled() bool { return m != nil && m.enabled.Load() }

// off 表示未启用（方法据此返回 ErrDisabled 或空结果）。
func (m *Manager) off() bool { return !m.Enabled() }

// Settings 返回当前设置。
func (m *Manager) Settings() Settings {
	if m == nil {
		return Settings{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.settings
	st.Protect = append([]string{}, st.Protect...)
	return st
}

// SetSettings 修改设置（页面操作，管理员），立即生效并保存。停用时名单立即清空，记录保留。
func (m *Manager) SetSettings(st Settings, user string) (Settings, error) {
	if m == nil {
		return Settings{}, ErrDisabled
	}
	if st.MaxTTL > 365*24*time.Hour {
		return Settings{}, errors.New("封禁时长上限不能超过 365 天")
	}
	if len(st.Protect) > 1000 {
		return Settings{}, errors.New("保护名单最多 1000 条")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.settings
	st.FromUI, st.Changed, st.ChangedBy = true, m.nowFunc(), user
	if err := m.applySettingsLocked(st); err != nil {
		_ = m.applySettingsLocked(old)
		return old, err
	}
	m.rebuildActiveLocked()
	// 启用状态变化时通知 Webhook 接收方：停用撤销全部生效中的封禁，再次启用时恢复没到期的
	if old.Enabled != st.Enabled {
		now := m.nowFunc()
		for _, it := range m.items {
			if it.Status == StatusActive && now.Before(it.Expires) {
				if st.Enabled {
					m.emit(event{Action: "block", ID: it.ID, IP: it.IP, Reason: it.Reason, Expires: it.Expires})
				} else {
					m.emit(event{Action: "unblock", ID: it.ID, IP: it.IP})
				}
			}
		}
	}
	if p := m.settingsPath(); p != "" {
		data, _ := json.MarshalIndent(m.settings, "", " ")
		if err := os.WriteFile(p+".tmp", data, 0o600); err != nil {
			return m.settings, err
		}
		if err := os.Rename(p+".tmp", p); err != nil {
			return m.settings, err
		}
	}
	// 保护名单变化后，名单中已有的地址立即解除
	n := 0
	for _, it := range m.items {
		if it.Status == StatusActive {
			if _, err := m.check(it.IP); err != nil {
				it.Status, it.Closed, it.Note = StatusReleased, m.nowFunc(), "地址加入了保护名单"
				m.emit(event{Action: "unblock", ID: it.ID, IP: it.IP})
				n++
			}
		}
	}
	if n > 0 {
		m.rebuildActiveLocked()
		m.saveLocked()
	}
	state := "停用"
	if st.Enabled {
		state = "启用"
	}
	m.audit(user, fmt.Sprintf("联动封禁设置：%s，保护名单 %d 条，默认时长 %s，上限 %s，允许自己审批 %v", state, len(m.settings.Protect), m.settings.DefaultTTL, m.settings.MaxTTL, st.AllowSelfApprove))
	return m.settings, nil
}
