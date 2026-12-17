package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"netsa/internal/shield"
)

// Backend 是一种执行方式：把生效中的地址同步到本机。Apply 必须是幂等的全量同步（名单中没有的地址要移除）。
type Backend interface {
	Name() string
	Apply(ctx context.Context, v4, v6 []string) error
}

// Runner 执行外部命令（测试中替换）。stdin 为空时不提供标准输入。
type Runner func(ctx context.Context, stdin string, name string, args ...string) (string, error)

// ExecRunner 是默认的命令执行方式。
func ExecRunner(ctx context.Context, stdin string, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if err != nil {
		return out.String(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, clean(out.String(), 300))
	}
	return out.String(), nil
}

// ---------------- nftables ----------------

// NFT 把名单同步到 nftables 的独立表 inet netsa：两个地址集合与 input / forward 两个链（优先级 -10，
// 先于 Docker 与 ufw 的规则），来源在集合中的包直接丢弃。经 Docker 端口映射的流量走 forward 链，同样会被丢弃。
// 每次同步用一个 nft 脚本原子地替换集合内容，不会出现短暂放空的窗口。
type NFT struct {
	Run   Runner
	Table string // 默认 netsa
	ready bool
}

func (n *NFT) Name() string { return "nft" }

func (n *NFT) table() string {
	if n.Table == "" {
		return "netsa"
	}
	return n.Table
}

// Script 生成一次同步的 nft 脚本（测试用）。
func (n *NFT) Script(v4, v6 []string, create bool) string {
	t := n.table()
	var b strings.Builder
	if create {
		fmt.Fprintf(&b, "add table inet %s\n", t)
		fmt.Fprintf(&b, "add set inet %s block4 { type ipv4_addr; }\n", t)
		fmt.Fprintf(&b, "add set inet %s block6 { type ipv6_addr; }\n", t)
		for _, hook := range []string{"input", "forward"} {
			fmt.Fprintf(&b, "add chain inet %s %s { type filter hook %s priority -10; policy accept; }\n", t, hook, hook)
			fmt.Fprintf(&b, "flush chain inet %s %s\n", t, hook)
			fmt.Fprintf(&b, "add rule inet %s %s ip saddr @block4 counter drop\n", t, hook)
			fmt.Fprintf(&b, "add rule inet %s %s ip6 saddr @block6 counter drop\n", t, hook)
		}
	}
	fmt.Fprintf(&b, "flush set inet %s block4\n", t)
	fmt.Fprintf(&b, "flush set inet %s block6\n", t)
	if len(v4) > 0 {
		fmt.Fprintf(&b, "add element inet %s block4 { %s }\n", t, strings.Join(v4, ", "))
	}
	if len(v6) > 0 {
		fmt.Fprintf(&b, "add element inet %s block6 { %s }\n", t, strings.Join(v6, ", "))
	}
	return b.String()
}

func (n *NFT) Apply(ctx context.Context, v4, v6 []string) error {
	run := n.Run
	if run == nil {
		run = ExecRunner
	}
	// 第一次同步时建表建链（幂等）；之后只替换集合内容。表被别人删掉时重新创建
	_, err := run(ctx, n.Script(v4, v6, !n.ready), "nft", "-f", "-")
	if err != nil && n.ready {
		n.ready = false
		_, err = run(ctx, n.Script(v4, v6, true), "nft", "-f", "-")
	}
	if err != nil {
		return err
	}
	n.ready = true
	return nil
}

// Remove 删除 netsa 表（停用代理时使用）。
func (n *NFT) Remove(ctx context.Context) error {
	run := n.Run
	if run == nil {
		run = ExecRunner
	}
	_, err := run(ctx, "", "nft", "delete", "table", "inet", n.table())
	return err
}

// ---------------- ipset ----------------

// IPSet 把名单同步到 ipset 集合 netsa4 / netsa6（先写入临时集合再 swap，原子替换），并在 iptables / ip6tables 的
// INPUT 与 DOCKER-USER 链最前面插入丢弃规则（已存在时不重复插入）。适用于还在使用 iptables 的系统。
type IPSet struct {
	Run   Runner
	Rules bool // 是否插入 iptables 规则（false 时只维护集合，由使用者自己引用）
}

func (s *IPSet) Name() string { return "ipset" }

// RestoreScript 生成 ipset restore 的输入（测试用）。
func (s *IPSet) RestoreScript(set, family string, ips []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "create %s hash:ip family %s -exist\n", set, family)
	fmt.Fprintf(&b, "create %s-tmp hash:ip family %s -exist\n", set, family)
	fmt.Fprintf(&b, "flush %s-tmp\n", set)
	for _, ip := range ips {
		fmt.Fprintf(&b, "add %s-tmp %s\n", set, ip)
	}
	fmt.Fprintf(&b, "swap %s-tmp %s\n", set, set)
	fmt.Fprintf(&b, "destroy %s-tmp\n", set)
	return b.String()
}

func (s *IPSet) Apply(ctx context.Context, v4, v6 []string) error {
	run := s.Run
	if run == nil {
		run = ExecRunner
	}
	for _, x := range []struct {
		set, family, tool string
		ips               []string
	}{{"netsa4", "inet", "iptables", v4}, {"netsa6", "inet6", "ip6tables", v6}} {
		if _, err := run(ctx, s.RestoreScript(x.set, x.family, x.ips), "ipset", "restore"); err != nil {
			return err
		}
		if !s.Rules {
			continue
		}
		for _, chain := range []string{"INPUT", "DOCKER-USER"} {
			rule := []string{chain, "-m", "set", "--match-set", x.set, "src", "-j", "DROP"}
			if _, err := run(ctx, "", x.tool, append([]string{"-C"}, rule...)...); err == nil {
				continue // 规则已存在
			}
			if _, err := run(ctx, "", x.tool, append([]string{"-I"}, rule...)...); err != nil && chain == "INPUT" {
				return err // DOCKER-USER 链不存在（没有 Docker）时忽略
			}
		}
	}
	return nil
}

// ---------------- nginx / OpenResty ----------------

// NginxDeny 把名单写成 nginx 的 deny 文件（每行 deny 地址;），内容变化时执行重载命令。
// 在 nginx.conf 的 http 段（或需要保护的 server 段）中 include 这个文件即可；1Panel / 宝塔的 OpenResty 同样适用。
// 写入用临时文件加重命名，nginx 不会读到写了一半的文件；重载失败时恢复旧文件，避免下次重启时配置无效。
type NginxDeny struct {
	Path   string   // deny 文件路径
	Reload []string // 重载命令，默认 nginx -s reload；1Panel：docker exec openresty nginx -s reload
	Run    Runner
	last   string
}

func (n *NginxDeny) Name() string { return "nginx" }

// Content 生成 deny 文件的内容（测试用）。
func (n *NginxDeny) Content(v4, v6 []string) string {
	var b strings.Builder
	b.WriteString("# 由 netsa guard 自动生成，请勿手工修改：内容会在下次同步时被覆盖\n")
	for _, ip := range append(append([]string(nil), v4...), v6...) {
		fmt.Fprintf(&b, "deny %s;\n", ip)
	}
	return b.String()
}

func (n *NginxDeny) Apply(ctx context.Context, v4, v6 []string) error {
	if n.Path == "" {
		return errors.New("没有指定 nginx deny 文件的路径（-nginx-file）")
	}
	content := n.Content(v4, v6)
	old, _ := os.ReadFile(n.Path)
	if string(old) == content && n.last == content {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(n.Path), 0o755); err != nil {
		return err
	}
	tmp := n.Path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, n.Path); err != nil {
		return err
	}
	reload := n.Reload
	if len(reload) == 0 {
		reload = []string{"nginx", "-s", "reload"}
	}
	run := n.Run
	if run == nil {
		run = ExecRunner
	}
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, err := run(rctx, "", reload[0], reload[1:]...); err != nil {
		if old != nil { // 恢复旧文件：不能让一个无法加载的文件留到下次重启
			os.WriteFile(n.Path, old, 0o644)
		}
		return fmt.Errorf("重载 nginx 失败（已恢复原来的 deny 文件）: %w", err)
	}
	n.last = content
	return nil
}

// ---------------- 文件 ----------------

// File 把名单写成纯文本文件（每行一个地址），供其他程序读取（如防火墙的外部名单、自定义脚本）。
type File struct{ Path string }

func (f *File) Name() string { return "file" }

func (f *File) Apply(_ context.Context, v4, v6 []string) error {
	if f.Path == "" {
		return errors.New("没有指定名单文件的路径（-file）")
	}
	content := strings.Join(append(append([]string(nil), v4...), v6...), "\n")
	if content != "" {
		content += "\n"
	}
	if err := os.MkdirAll(filepath.Dir(f.Path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(f.Path+".tmp", []byte(content), 0o644); err != nil {
		return err
	}
	return os.Rename(f.Path+".tmp", f.Path)
}

// ---------------- netsa shield（OpenResty 虚拟补丁） ----------------

// ShieldBackend 是需要虚拟补丁配置的执行方式：代理会在同步请求中要求平台附带配置。
type ShieldBackend interface {
	ApplyShield(ctx context.Context, payload []byte) error
}

// Shield 把虚拟补丁与封禁名单写到 OpenResty 能读取的目录：netsa_shield.lua（执行模块）与 netsa-shield.json（规则与名单）。
// Lua 每 5 秒检查一次新版本，不需要重载 nginx；第一次接入时按文档在 nginx.conf 中加入三行配置并重载一次。
type Shield struct {
	Dir  string
	last string
}

func (s *Shield) Name() string { return "shield" }

// Apply 不做事：名单随虚拟补丁配置一起由 ApplyShield 写入。
func (s *Shield) Apply(context.Context, []string, []string) error { return nil }

func (s *Shield) ApplyShield(_ context.Context, payload []byte) error {
	if s.Dir == "" {
		return errors.New("没有指定 netsa shield 的目录（-shield-dir）")
	}
	if len(payload) == 0 {
		return errors.New("平台没有返回虚拟补丁配置（平台版本过旧？）")
	}
	var head struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(payload, &head); err != nil || head.Version == "" {
		return errors.New("虚拟补丁配置无效")
	}
	if head.Version == s.last {
		return nil
	}
	if err := os.MkdirAll(s.Dir, 0o755); err != nil {
		return err
	}
	// 先写模块再写配置：Lua 读到新配置时，模块已经是新的
	for _, f := range []struct {
		name string
		data []byte
	}{{"netsa_shield.lua", []byte(shield.Lua)}, {"netsa-shield.json", payload}} {
		p := filepath.Join(s.Dir, f.name)
		if old, err := os.ReadFile(p); err == nil && string(old) == string(f.data) {
			continue
		}
		if err := os.WriteFile(p+".tmp", f.data, 0o644); err != nil {
			return err
		}
		if err := os.Rename(p+".tmp", p); err != nil {
			return err
		}
	}
	s.last = head.Version
	return nil
}

// ---------------- Suricata（网络入侵检测探针） ----------------

// Suricata 把虚拟补丁与封禁名单转换为 Suricata 规则写入规则文件，内容变化时让 Suricata 重新加载规则。
// 在 suricata.yaml 的 rule-files 中加入这个文件即可；探针输出的 EVE 告警（eve.json）照常接入 netsa。
// 重新加载失败时恢复原来的规则文件。
type Suricata struct {
	Path   string   // 规则文件，默认 /etc/suricata/rules/netsa.rules
	Reload []string // 重新加载规则的命令，默认 suricatasc -c reload-rules
	Run    Runner
	last   string
}

func (s *Suricata) Name() string { return "suricata" }

// Apply 不做事：名单随规则一起由 ApplyShield 写入。
func (s *Suricata) Apply(context.Context, []string, []string) error { return nil }

func (s *Suricata) ApplyShield(ctx context.Context, payload []byte) error {
	if len(payload) == 0 {
		return errors.New("平台没有返回规则（平台版本过旧？）")
	}
	var p shield.Payload
	if err := json.Unmarshal(payload, &p); err != nil || p.Version == "" {
		return errors.New("规则配置无效")
	}
	if p.Version == s.last {
		return nil
	}
	path := s.Path
	if path == "" {
		path = "/etc/suricata/rules/netsa.rules"
	}
	text, _, _ := shield.SuricataRules(p)
	old, oldErr := os.ReadFile(path)
	if oldErr == nil && string(old) == text {
		s.last = p.Version
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", []byte(text), 0o644); err != nil {
		return err
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		return err
	}
	reload := s.Reload
	if len(reload) == 0 {
		reload = []string{"suricatasc", "-c", "reload-rules"}
	}
	run := s.Run
	if run == nil {
		run = ExecRunner
	}
	rctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if _, err := run(rctx, "", reload[0], reload[1:]...); err != nil {
		if oldErr == nil {
			os.WriteFile(path, old, 0o644)
		}
		return fmt.Errorf("Suricata 重新加载规则失败（已恢复原来的规则文件）: %w", err)
	}
	s.last = p.Version
	return nil
}
