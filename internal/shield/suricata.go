package shield

import (
	"fmt"
	"hash/fnv"
	"regexp"
	"sort"
	"strings"
)

// Suricata 规则：把虚拟补丁与封禁名单转换为 Suricata 规则，由执行代理写入网络入侵检测探针（-backend suricata），
// 探针输出的 EVE 告警再接入 netsa，与 Web 日志、防火墙日志的研判关联。观察模式的规则用 alert，拦截模式用 drop
// （只在 Suricata 以 IPS 模式运行时生效，IDS 模式下 drop 等同 alert）。

// SuricataSIDBase 是 netsa 规则使用的 SID 区间起点（900 万段，避开 ET Open 等公开规则集）。
const SuricataSIDBase = 9100000

// SuricataRules 生成规则文本（默认按虚拟补丁自身模式：拦截用 drop，观察用 alert，封禁名单用 drop），
// 返回生成的规则数与无法转换而跳过的规则编号。
func SuricataRules(p Payload) (text string, n int, skipped []string) {
	return SuricataRulesWithMode(p, "auto")
}

// SuricataRulesWithMode 按指定运行模式生成 Suricata 规则：
//   - "auto" / ""：遵循虚拟补丁逐条配置（block → drop，observe → alert），封禁名单为 drop；
//   - "ids"：纯 IDS 告警检测模式，全部规则与封禁名单均输出 alert；
//   - "ips"：全量 IPS 阻断模式，全部启用的规则与封禁名单均输出 drop。
func SuricataRulesWithMode(p Payload, mode string) (text string, n int, skipped []string) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "ids" && mode != "ips" {
		mode = "auto"
	}
	var b strings.Builder
	modeLabel := map[string]string{"auto": "按虚拟补丁配置（混合）", "ids": "IDS 告警模式（全部 alert）", "ips": "IPS 拦截模式（全部 drop）"}[mode]
	fmt.Fprintf(&b, "# 由 netsa 自动生成（版本 %s，模式：%s），请勿手工修改\n", p.Version, modeLabel)
	used := map[int]bool{}
	sid := func(id string) int {
		h := fnv.New32a()
		h.Write([]byte(id))
		s := SuricataSIDBase + 1 + int(h.Sum32()%800000)
		for used[s] {
			s++
		}
		used[s] = true
		return s
	}
	if len(p.IPs) > 0 {
		ips := append([]string(nil), p.IPs...)
		sort.Strings(ips)
		used[SuricataSIDBase] = true
		ipAct := "drop"
		if mode == "ids" {
			ipAct = "alert"
		}
		fmt.Fprintf(&b, "%s ip [%s] any -> $HOME_NET any (msg:\"netsa 封禁名单中的来源\"; classtype:misc-attack; sid:%d; rev:1;)\n", ipAct, strings.Join(ips, ","), SuricataSIDBase)
		n++
	}
	for _, r := range p.Rules {
		action := "alert"
		switch mode {
		case "ips":
			action = "drop"
		case "ids":
			action = "alert"
		default:
			if r.Mode == ModeBlock {
				action = "drop"
			}
		}
		var opts string
		switch r.Kind {
		case "regex":
			buf, ok := map[string]string{"uri": "http.uri", "path": "http.uri", "ua": "http.user_agent", "referer": "http.referer", "any": "http.uri"}[r.Target]
			if !ok || r.Pattern == "" || !pcreOK(r.Pattern) {
				skipped = append(skipped, r.ID)
				continue
			}
			opts = fmt.Sprintf("%s; pcre:\"/%s/i\";", buf, escPCRE(r.Pattern))
			if len(r.Methods) == 1 {
				opts = fmt.Sprintf("http.method; content:\"%s\"; %s", escContent(r.Methods[0]), opts)
			}
		case "path":
			if r.PathRe != "" {
				re := strings.TrimSuffix(strings.TrimPrefix(r.PathRe, "^"), "/?$")
				opts = fmt.Sprintf("http.uri; pcre:\"/^%s\\/?(?:\\?|$)/i\";", escPCRE(re))
			} else if r.Path != "" {
				opts = fmt.Sprintf("http.uri; content:\"%s\"; nocase; startswith;", escContent(r.Path))
			} else {
				skipped = append(skipped, r.ID)
				continue
			}
			for _, q := range r.Query {
				name, value, withValue := strings.Cut(q, "=")
				c := name + "="
				if withValue {
					c += value
				}
				opts += fmt.Sprintf(" content:\"%s\"; nocase;", escContent(c))
			}
		default:
			skipped = append(skipped, r.ID)
			continue
		}
		name := r.Name
		if name == "" {
			name = r.ID
		}
		fmt.Fprintf(&b, "%s http any any -> $HOME_NET any (msg:\"netsa %s [%s]\"; flow:established,to_server; %s classtype:web-application-attack; sid:%d; rev:1; metadata:netsa_rule %s;)\n",
			action, escMsg(name), escMsg(r.ID), opts, sid(r.ID), metaSafe(r.ID))
		n++
	}
	return b.String(), n, skipped
}

// pcreOK 排除 Suricata 规则语法中难以安全转义的正则（含反引号、换行或过长）。
func pcreOK(p string) bool {
	return len(p) <= 4000 && !strings.ContainsAny(p, "\n\r`")
}

// escPCRE 转义正则在 Suricata 规则中的特殊字符：/ 是 pcre 的定界符，" ; 是规则语法的分隔符。
func escPCRE(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch c {
		case '/':
			// 已经转义的 \/ 保持不变
			if i > 0 && p[i-1] == '\\' && !escapedBackslash(p, i-1) {
				b.WriteByte(c)
			} else {
				b.WriteString(`\/`)
			}
		case '"':
			b.WriteString(`\"`)
		case ';':
			b.WriteString(`\;`)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// escapedBackslash 判断 p[i] 处的反斜杠本身是否被转义（前面有奇数个反斜杠）。
func escapedBackslash(p string, i int) bool {
	n := 0
	for j := i - 1; j >= 0 && p[j] == '\\'; j-- {
		n++
	}
	return n%2 == 1
}

// escContent 把 content 中的特殊字符写成十六进制（|22| 等）。
func escContent(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"' || c == ';' || c == '\\' || c == '|' || c < 0x20 || c >= 0x7f:
			fmt.Fprintf(&b, "|%02X|", c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

var msgUnsafe = regexp.MustCompile(`[";\\|()\r\n]`)

func escMsg(s string) string { return msgUnsafe.ReplaceAllString(s, " ") }

var metaUnsafe = regexp.MustCompile(`[^A-Za-z0-9_.-]`)

func metaSafe(s string) string { return metaUnsafe.ReplaceAllString(s, "_") }
