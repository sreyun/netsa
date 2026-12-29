package guard

import (
	"context"
	"fmt"
	"strings"
)

// ---------------- Windows 防火墙（netsh advfirewall） ----------------

// WinFW 将封禁名单幂等同步至 Windows Defender 高级防火墙（netsh advfirewall firewall），
// 使 `netsa guard -backend winfw` 可在 Windows Server 生产主机上零依赖原生执行入站封禁。
// 为兼容 netsh 单条命令参数长度上限，每 200 个 IP 自动分片生成独立规则（NETSA-Block-v4-1 等），
// 并在每次同步前清理旧的 NETSA-Block-* 分片规则。
type WinFW struct {
	Run        Runner
	RulePrefix string // 默认 NETSA-Block
	lastHash   string
}

func (w *WinFW) Name() string { return "winfw" }

func (w *WinFW) prefix() string {
	if strings.TrimSpace(w.RulePrefix) == "" {
		return "NETSA-Block"
	}
	return strings.TrimSpace(w.RulePrefix)
}

// Commands 生成一次完整同步需要执行的 netsh 命令列表（便于测试与审计预览）。
func (w *WinFW) Commands(v4, v6 []string) [][]string {
	pfx := w.prefix()
	const chunkSize = 200
	var cmds [][]string
	// 先清理历史分片（按固定前缀删除已存在的旧规则，忽略不存在的错误）
	addChunks := func(family string, ips []string) {
		for i := 0; i < len(ips); i += chunkSize {
			end := min(i+chunkSize, len(ips))
			idx := i/chunkSize + 1
			name := fmt.Sprintf("%s-%s-%d", pfx, family, idx)
			cmds = append(cmds, []string{
				"advfirewall", "firewall", "add", "rule",
				"name=" + name,
				"dir=in",
				"action=block",
				"remoteip=" + strings.Join(ips[i:end], ","),
				"enable=yes",
				"profile=any",
				"description=NETSA Guard automated IPS blocklist",
			})
		}
	}
	addChunks("v4", v4)
	addChunks("v6", v6)
	return cmds
}

func (w *WinFW) Apply(ctx context.Context, v4, v6 []string) error {
	sig := strings.Join(v4, ",") + "|" + strings.Join(v6, ",")
	if sig == w.lastHash && w.lastHash != "" {
		return nil
	}
	run := w.Run
	if run == nil {
		run = ExecRunner
	}
	// 先删除旧规则（netsh delete rule 支持按前缀逐个分片清理或全名清理）
	_ = w.Remove(ctx)
	for _, args := range w.Commands(v4, v6) {
		if _, err := run(ctx, "", "netsh", args...); err != nil {
			return fmt.Errorf("Windows 防火墙下发失败: %w", err)
		}
	}
	w.lastHash = sig
	return nil
}

// Remove 清理本机全部由 NETSA Guard 创建的 Windows 防火墙封禁分片规则。
func (w *WinFW) Remove(ctx context.Context) error {
	run := w.Run
	if run == nil {
		run = ExecRunner
	}
	pfx := w.prefix()
	// 查询当前已存在的 NETSA 规则名并精确删除
	out, err := run(ctx, "", "netsh", "advfirewall", "firewall", "show", "rule", "name=all")
	if err == nil && out != "" {
		seen := map[string]bool{}
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(line)
			// 兼容英文 "Rule Name:" 与中文 Windows "规则名称:"
			if idx := strings.IndexAny(line, ":："); idx > 0 {
				val := strings.TrimSpace(line[idx+1:])
				if strings.HasPrefix(val, pfx+"-") && !seen[val] {
					seen[val] = true
					_, _ = run(ctx, "", "netsh", "advfirewall", "firewall", "delete", "rule", "name="+val)
				}
			}
		}
		return nil
	}
	// 降级：尝试清理默认前 5 组分片
	for _, fam := range []string{"v4", "v6"} {
		for i := 1; i <= 5; i++ {
			_, _ = run(ctx, "", "netsh", "advfirewall", "firewall", "delete", "rule", fmt.Sprintf("name=%s-%s-%d", pfx, fam, i))
		}
	}
	return nil
}
