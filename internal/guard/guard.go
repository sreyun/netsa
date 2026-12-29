// Package guard 是联动封禁的执行端：服务端提供名单同步接口并登记各执行代理的状态（registry.go），
// 执行代理（netsa guard，运行在被保护的服务器上）定期拉取生效中的封禁名单，同步到本机的
// nftables / ipset 或 nginx / OpenResty 的 deny 文件（agent.go、backend.go）。
//
// 设计上的边界：
//   - 代理主动连接平台（只需要平台的 HTTPS 地址与一个只读 API 令牌），平台不需要登录或管理被保护的服务器；
//   - 拉取失败时保留最后一次成功的名单（不会因为网络中断把封禁全部清空，也不会在恢复前一直封着已解除的地址：
//     名单中的每个地址带到期时间，代理按到期时间自己移除）；
//   - 只封禁来源地址（入站），不改动其他防火墙规则；nftables 使用独立的 netsa 表，ipset 使用独立的集合。
package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// Entry 是名单中的一个地址。
type Entry struct {
	IP      string    `json:"ip"`
	Expires time.Time `json:"expires"`
}

// SyncResponse 是名单同步接口的响应。
type SyncResponse struct {
	Version  string    `json:"version"`  // 名单内容的摘要：没有变化时代理不重新下发
	Items    []Entry   `json:"items"`    // 生效中的地址
	Interval int       `json:"interval"` // 建议的拉取间隔（秒）
	Time     time.Time `json:"time"`     // 平台时间（代理据此判断本机时钟偏差）

	// Shield 是虚拟补丁配置（代理请求时附带 shield=1 才返回），原样写入 Web 服务器
	Shield json.RawMessage `json:"shield,omitempty"`
}

// Status 是代理随同步请求上报的状态（查询参数）。
type Status struct {
	Name     string `json:"name"`
	Version  string `json:"version"`  // 代理程序版本
	Backends string `json:"backends"` // 使用的执行方式，如 nft,nginx,winfw
	Applied  int    `json:"applied"`  // 当前已下发的地址数
	List     string `json:"list"`     // 当前已下发名单的版本
	OS       string `json:"os,omitempty"`
	Arch     string `json:"arch,omitempty"`
	Group    string `json:"group,omitempty"`
	CPUCores int    `json:"cpu_cores,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Version 计算名单的版本（地址与到期时间按地址排序后的摘要）。
func Version(items []Entry) string {
	list := append([]Entry(nil), items...)
	sort.Slice(list, func(i, j int) bool { return list[i].IP < list[j].IP })
	h := sha256.New()
	for _, e := range list {
		h.Write([]byte(e.IP))
		h.Write([]byte{'|'})
		h.Write([]byte(e.Expires.UTC().Format(time.RFC3339)))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// live 返回未到期的地址，按 IPv4 / IPv6 分开、排序去重。
func live(items []Entry, now time.Time) (v4, v6 []string) {
	seen := map[string]bool{}
	for _, e := range items {
		if e.IP == "" || seen[e.IP] || (!e.Expires.IsZero() && !now.Before(e.Expires)) {
			continue
		}
		seen[e.IP] = true
		if strings.Contains(e.IP, ":") {
			v6 = append(v6, e.IP)
		} else {
			v4 = append(v4, e.IP)
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	return v4, v6
}

// clean 把上报的文字限制在一行、一定长度内（显示在页面上）。
func clean(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.TrimSpace(s))
	if r := []rune(s); len(r) > n {
		s = string(r[:n]) + "…"
	}
	return s
}
