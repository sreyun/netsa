package detect

import (
	"regexp"
	"sort"
	"strings"

	"netsa/internal/model"
)

// VPatch 是可以下发到 Web 服务器（netsa shield）的一条虚拟补丁：在请求到达业务之前按特征拦截。
// 只导出高置信度、只看请求本身就能判断的规则：内置的高危 / 严重特征规则（不含只在请求失败时生效、只打标签与
// 影子运行的规则），以及已知漏洞接口的签名。
type VPatch struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Category string   `json:"category"`
	Severity string   `json:"severity"`
	Kind     string   `json:"kind"`              // regex：按特征匹配；path：已知漏洞接口
	Target   string   `json:"target,omitempty"`  // regex：uri / path / ua / referer / any
	Pattern  string   `json:"pattern,omitempty"` // regex：正则（RE2 / PCRE 通用写法，匹配解码、小写后的文本）
	Methods  []string `json:"methods,omitempty"` // regex：限定的请求方法
	Path     string   `json:"path,omitempty"`    // path：精确路径（小写，不含末尾 /）
	PathRe   string   `json:"path_re,omitempty"` // path：路径含通配符时的正则
	Query    []string `json:"query,omitempty"`   // path：必须出现的参数（名 或 名=值）
	Vendor   string   `json:"vendor,omitempty"`  // path：针对的产品
	Ref      string   `json:"ref,omitempty"`     // 漏洞编号
}

// pcreUnsafe 是 RE2 与 PCRE 含义不同、或 PCRE 不支持的写法：带这些写法的规则不下发
var pcreUnsafe = regexp.MustCompile(`\\[zCpP]|\(\?[^:)]*U`)

// VirtualPatches 返回可以下发的虚拟补丁：引擎中的内置高危规则与全部已知漏洞接口签名。
func (e *Engine) VirtualPatches() []VPatch {
	var out []VPatch
	if e != nil {
		for _, r := range e.rules {
			if !r.builtin || r.TagOnly || r.OnlyFailed || r.Shadow || r.sev < model.SevHigh || pcreUnsafe.MatchString(r.Pattern) {
				continue
			}
			target := r.Target
			if target == "" {
				target = "uri"
			}
			out = append(out, VPatch{ID: r.ID, Name: r.Name, Category: r.Category, Severity: r.sev.String(), Kind: "regex", Target: target,
				Pattern: r.Pattern, Methods: append([]string(nil), r.Methods...)})
		}
	}
	for id, s := range vulnDB.byID {
		p := VPatch{ID: id, Name: vulnName(s), Category: CatVulnEndpoint, Severity: s.sev, Kind: "path", Path: s.trim, Query: append([]string(nil), s.query...),
			Vendor: s.vendor, Ref: s.ref}
		if s.re != nil {
			p.PathRe = s.re.String()
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func vulnName(s *vulnSig) string {
	name := s.vendor
	if v, ok := vulnDB.vendors[s.vendor]; ok {
		name = v.Name
	}
	if s.vtype != "" {
		name += " " + s.vtype
	}
	if s.ref != "" {
		name += "（" + strings.ToUpper(s.ref) + "）"
	}
	return name
}
