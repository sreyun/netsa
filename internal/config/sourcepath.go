package config

import (
	"fmt"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// HostPlaceholder 是数据源 paths 中表示站点名的占位符：读取时按通配符 * 匹配（只匹配一级目录名或文件名中的一段），
// 匹配到的内容作为该文件中 Web 日志的站点名（日志自身带有 $host 时以日志为准）。
// 用于面板类主机的“每个站点一个日志文件”：1Panel 的 /www/sites/{host}/log/access.log、宝塔的 /www/wwwlogs/{host}.log。
const HostPlaceholder = "{host}"

// HostPath 是含 {host} 的数据源路径的解析结果。
type HostPath struct {
	Glob    string // 传给 filepath.Glob 的模式：{host} 换成 *，并已规范化（filepath.Clean）
	Seg     int    // {host} 所在的层级（Glob 按路径分隔符切分后的下标）
	Segs    int    // 总层级数（* 不跨越分隔符，匹配到的路径层级数与之相同）
	Prefix  string // 该层级中 {host} 之前的固定部分
	Suffix  string // 该层级中 {host} 之后的固定部分
	Literal int    // 模式中固定字符的个数：同一个文件被多条路径匹配时取更具体（更长）的一条
}

// ParseHostPath 解析数据源路径中的 {host}。路径不含 {host} 时 ok 为 false。
func ParseHostPath(p string) (hp HostPath, ok bool, err error) {
	switch strings.Count(p, HostPlaceholder) {
	case 0:
		return HostPath{}, false, nil
	case 1:
	default:
		return HostPath{}, false, fmt.Errorf("%q 中 %s 只能出现一次", p, HostPlaceholder)
	}
	c := filepath.Clean(p)
	if !strings.Contains(c, HostPlaceholder) {
		return HostPath{}, false, fmt.Errorf("%q 中 %s 之后不能是 ..", p, HostPlaceholder)
	}
	segs := strings.Split(c, string(filepath.Separator))
	hp.Segs = len(segs)
	for k, seg := range segs {
		if j := strings.Index(seg, HostPlaceholder); j >= 0 {
			hp.Seg, hp.Prefix, hp.Suffix = k, seg[:j], seg[j+len(HostPlaceholder):]
		}
	}
	// 同一级中再有通配符时无法确定哪一段是站点名（如 {host}-*.log 匹配 a-b.com-2026.log）
	if strings.ContainsAny(hp.Prefix+hp.Suffix, `*?[\`) {
		return HostPath{}, false, fmt.Errorf("%q 中 %s 所在的这一级不能再含通配符（* ? [），否则无法确定站点名", p, HostPlaceholder)
	}
	hp.Glob = strings.Replace(c, HostPlaceholder, "*", 1)
	if _, err := filepath.Match(hp.Glob, ""); err != nil {
		return HostPath{}, false, fmt.Errorf("%q 不是有效的通配符路径: %w", p, err)
	}
	hp.Literal = len(hp.Glob) - strings.Count(hp.Glob, "*") - strings.Count(hp.Glob, "?")
	return hp, true, nil
}

// Host 从匹配到的文件路径中取出站点名；路径与模式不对应时返回空。
func (hp HostPath) Host(path string) string {
	path = filepath.Clean(path)
	if m, _ := filepath.Match(hp.Glob, path); !m {
		return ""
	}
	segs := strings.Split(path, string(filepath.Separator))
	if len(segs) != hp.Segs {
		return ""
	}
	seg := segs[hp.Seg]
	if len(seg) <= len(hp.Prefix)+len(hp.Suffix) || !strings.HasPrefix(seg, hp.Prefix) || !strings.HasSuffix(seg, hp.Suffix) {
		return ""
	}
	return seg[len(hp.Prefix) : len(seg)-len(hp.Suffix)]
}

// validateSourcePaths 检查数据源的 {host} 写法。
func validateSourcePaths(i int, s SourceConfig) error {
	hostPaths := 0
	for _, p := range s.Paths {
		_, ok, err := ParseHostPath(p)
		if err != nil {
			return fmt.Errorf("sources[%d].paths: %w", i, err)
		}
		if ok {
			hostPaths++
		}
	}
	if strings.ContainsAny(s.Host, "{}") {
		return fmt.Errorf("sources[%d].host 不支持占位符：按文件路径区分站点时在 paths 中写 %s，例如 /www/sites/%s/log/access.log", i, HostPlaceholder, HostPlaceholder)
	}
	if hostPaths > 0 && strings.TrimSpace(s.Host) != "" {
		return fmt.Errorf("sources[%d]: host 与 paths 中的 %s 不能同时使用（站点名取自文件路径）", i, HostPlaceholder)
	}
	return nil
}

// 自动发现网站日志支持的类型（SourceConfig.Discover）。
const (
	DiscoverNginx   = "nginx"   // nginx / OpenResty / Tengine：解析 nginx.conf 及其 include 的配置
	DiscoverNginxUI = "nginxui" // Nginx UI：按其 app.ini 中的 nginx 配置目录与日志路径
	Discover1Panel  = "1panel"  // 1Panel：OpenResty 网站目录 sites/<网站代号>/log/
	DiscoverBT      = "bt"      // 宝塔：/www/server 下的 nginx / Apache 站点配置，找不到时按 /www/wwwlogs 的文件名
)

// DiscoverKinds 把 discover 的写法规范为类型列表（auto 展开为全部，去重，保持书写顺序）。
func DiscoverKinds(list []string) ([]string, error) {
	alias := map[string]string{
		"nginx":     DiscoverNginx,
		"openresty": DiscoverNginx,
		"tengine":   DiscoverNginx,
		"nginxui":   DiscoverNginxUI,
		"nginx-ui":  DiscoverNginxUI,
		"nginx_ui":  DiscoverNginxUI,
		"1panel":    Discover1Panel,
		"bt":        DiscoverBT,
		"baota":     DiscoverBT,
		"宝塔":        DiscoverBT,
	}
	var out []string
	seen := map[string]bool{}
	add := func(k string) {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	for _, v := range list {
		k := strings.ToLower(strings.TrimSpace(v))
		switch {
		case k == "":
		case k == "auto" || k == "all":
			for _, x := range []string{Discover1Panel, DiscoverBT, DiscoverNginxUI, DiscoverNginx} {
				add(x)
			}
		case alias[k] != "":
			add(alias[k])
		default:
			return nil, fmt.Errorf("不支持 %q（可选: auto、nginx、nginxui、1panel、bt）", v)
		}
	}
	return out, nil
}

// StringList 是字符串列表，配置中也可以写成一个字符串（逗号或空格分隔），如 discover: auto。
type StringList []string

// UnmarshalYAML 同时接受列表与单个字符串。
func (l *StringList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		var s string
		if err := n.Decode(&s); err != nil {
			return err
		}
		*l = strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '，' || r == ' ' || r == '\t' })
		return nil
	}
	var v []string
	if err := n.Decode(&v); err != nil {
		return err
	}
	*l = v
	return nil
}
