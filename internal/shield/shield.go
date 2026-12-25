// Package shield 管理下发到 Web 服务器的虚拟补丁（netsa shield）：每条规则的模式（观察 / 拦截 / 停用）、
// 默认模式，以及生成执行代理写入 Web 服务器的配置（规则与封禁名单）。规则在 OpenResty 中由 netsa_shield.lua 执行。
//
// 默认模式是观察：命中只记录到 Web 服务器的错误日志，请求照常到达业务，netsa 仍按访问日志检测与研判；
// 管理员结合“规则质量”的数据（误报、成功与失败的比例）逐条切换为拦截，或把默认模式改为拦截。
package shield

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"netsa/internal/detect"
)

// Lua 是在 OpenResty 中执行的模块，由执行代理写入 Web 服务器。
//
//go:embed netsa_shield.lua
var Lua string

// 规则模式。
const (
	ModeObserve = "observe" // 只记录，不拦截
	ModeBlock   = "block"   // 返回 403
	ModeOff     = "off"     // 不下发
)

// Rule 是下发的一条规则。
type Rule struct {
	ID       string   `json:"id"`
	Name     string   `json:"name,omitempty"`
	Severity string   `json:"severity,omitempty"`
	Mode     string   `json:"mode"`
	Kind     string   `json:"kind"`
	Target   string   `json:"target,omitempty"`
	Pattern  string   `json:"pattern,omitempty"`
	Methods  []string `json:"methods,omitempty"`
	Path     string   `json:"path,omitempty"`
	PathRe   string   `json:"path_re,omitempty"`
	Query    []string `json:"query,omitempty"`
}

// Payload 是写入 Web 服务器的配置（netsa-shield.json）。
type Payload struct {
	Version string   `json:"version"`
	Mode    string   `json:"mode"` // 默认模式
	IPs     []string `json:"ips"`  // 封禁名单（同时由 Lua 拦截，适合没有主机防火墙权限的环境）
	Rules   []Rule   `json:"rules"`
}

// Store 保存默认模式与逐条设置的模式。
type Store struct {
	path string
	mu   sync.Mutex
	def  string
	mode map[string]string
	by   string
	at   time.Time
}

type saved struct {
	Default string            `json:"default"`
	Modes   map[string]string `json:"modes"`
	By      string            `json:"by,omitempty"`
	At      time.Time         `json:"at,omitzero"`
}

// NormalizeMode 校验模式；allowEmpty 时空串表示“跟随默认”。
func NormalizeMode(m string, allowEmpty bool) (string, error) {
	switch m = strings.ToLower(strings.TrimSpace(m)); m {
	case ModeObserve, ModeBlock, ModeOff:
		return m, nil
	case "":
		if allowEmpty {
			return "", nil
		}
	}
	return "", fmt.Errorf("模式只能是 observe（观察）/ block（拦截）/ off（停用）：%q", m)
}

// New 创建规则模式存储，path 为空时只在内存中。
func New(path string) (*Store, error) {
	s := &Store{path: path, def: ModeObserve, mode: map[string]string{}}
	if path == "" {
		return s, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var v saved
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("读取虚拟补丁设置 %s: %w", path, err)
	}
	if d, err := NormalizeMode(v.Default, false); err == nil {
		s.def = d
	}
	for id, m := range v.Modes {
		if m, err := NormalizeMode(m, false); err == nil {
			s.mode[id] = m
		}
	}
	s.by, s.at = v.By, v.At
	return s, nil
}

// Default 返回默认模式。
func (s *Store) Default() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.def
}

// ModeOf 返回规则的生效模式与是否单独设置过。
func (s *Store) ModeOf(id string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m, ok := s.mode[id]; ok {
		return m, true
	}
	return s.def, false
}

// SetDefault 修改默认模式。
func (s *Store) SetDefault(m, user string) error {
	m, err := NormalizeMode(m, false)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.def, s.by, s.at = m, user, time.Now()
	return s.saveLocked()
}

// SetRule 修改一条规则的模式；空串表示恢复为跟随默认。
func (s *Store) SetRule(id, m, user string) error {
	m, err := NormalizeMode(m, true)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if m == "" {
		delete(s.mode, id)
	} else {
		s.mode[id] = m
	}
	s.by, s.at = user, time.Now()
	return s.saveLocked()
}

// SetBatch 批量修改多条规则的模式（空串表示恢复为跟随默认），原子写盘一次并返回更新条数。
func (s *Store) SetBatch(ids []string, m, user string) (int, error) {
	m, err := NormalizeMode(m, true)
	if err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, id := range ids {
		if id == "" {
			continue
		}
		if m == "" {
			if _, ok := s.mode[id]; ok {
				delete(s.mode, id)
				n++
			}
		} else if s.mode[id] != m {
			s.mode[id] = m
			n++
		}
	}
	s.by, s.at = user, time.Now()
	return n, s.saveLocked()
}

// ResetAll 将默认模式设为 m 并清空所有单条规则覆写（用于一键全部切回观察或重置为默认）。
func (s *Store) ResetAll(m, user string) (int, error) {
	m, err := NormalizeMode(m, false)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cleared := len(s.mode)
	s.def = m
	s.mode = map[string]string{}
	s.by, s.at = user, time.Now()
	return cleared, s.saveLocked()
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(saved{Default: s.def, Modes: s.mode, By: s.by, At: s.at}, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(s.path+".tmp", data, 0o600); err != nil {
		return err
	}
	return os.Rename(s.path+".tmp", s.path)
}

// Build 生成下发的配置：停用的规则不下发，名单排序去重。版本是内容的摘要，执行代理据此判断是否需要更新。
func (s *Store) Build(patches []detect.VPatch, ips []string) Payload {
	s.mu.Lock()
	def := s.def
	modes := make(map[string]string, len(s.mode))
	for k, v := range s.mode {
		modes[k] = v
	}
	s.mu.Unlock()
	p := Payload{Mode: def, IPs: []string{}, Rules: []Rule{}}
	seen := map[string]bool{}
	for _, ip := range ips {
		if ip != "" && !seen[ip] {
			seen[ip] = true
			p.IPs = append(p.IPs, ip)
		}
	}
	sort.Strings(p.IPs)
	for _, v := range patches {
		m, ok := modes[v.ID]
		if !ok {
			m = def
		}
		if m == ModeOff {
			continue
		}
		p.Rules = append(p.Rules, Rule{ID: v.ID, Name: v.Name, Severity: v.Severity, Mode: m, Kind: v.Kind, Target: v.Target, Pattern: v.Pattern,
			Methods: v.Methods, Path: v.Path, PathRe: v.PathRe, Query: v.Query})
	}
	sort.Slice(p.Rules, func(i, j int) bool { return p.Rules[i].ID < p.Rules[j].ID })
	body, _ := json.Marshal(struct {
		Mode  string
		IPs   []string
		Rules []Rule
	}{p.Mode, p.IPs, p.Rules})
	sum := sha256.Sum256(append(body, Lua...)) // 模块更新时同样需要重新下发
	p.Version = hex.EncodeToString(sum[:])[:16]
	return p
}
