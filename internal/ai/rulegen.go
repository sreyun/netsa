package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// RuleDraft 是 AI 规则工坊根据 CVE 通告、PoC 或攻击报文自动生成的 NETSA 检测规则草稿（经 RE2 编译校验）。
type RuleDraft struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Category        string   `json:"category"`
	Severity        string   `json:"severity"` // low | medium | high | critical
	Phase           string   `json:"phase"`    // recon | exploit | credential | persistence | collection | impact
	Target          string   `json:"target"`   // uri | path | ua | referer | any
	Pattern         string   `json:"pattern"`
	Keywords        []string `json:"keywords,omitempty"`
	Methods         []string `json:"methods,omitempty"`
	Description     string   `json:"description,omitempty"`
	SuricataPreview string   `json:"suricata_preview,omitempty"`
	VPathPreview    string   `json:"vpatch_preview,omitempty"`
	Engine          string   `json:"engine,omitempty"` // llm | local
}

const ruleDraftPrompt = `你是资深 Web 安全检测规则工程师。根据用户提供的漏洞通告、CVE 描述、PoC 或攻击请求报文，生成一条精准、低误报、兼容 Go RE2（严禁使用前瞻/后顾 (?= (?! (?<= (?<! 与反向引用 \1）的 NETSA 检测规则。
注意：NETSA 匹配的是已经过 URL 解码并转为小写的文本，因此 pattern 与 keywords 应使用小写。
只输出一个 JSON 对象：
{
  "id": "custom-cve-xxxx-xxxx（仅小写字母、数字、连字符）",
  "name": "中文规则名称（包含产品与漏洞类型）",
  "category": "漏洞利用 | 命令执行 | SQL注入 | 路径穿越 | SSRF | 反序列化 | WebShell | 信息泄露",
  "severity": "critical | high | medium | low",
  "phase": "exploit | recon | credential | persistence | collection | impact",
  "target": "uri | path | ua | referer | any",
  "pattern": "精准的 Go RE2 正则表达式（小写，非空）",
  "keywords": ["用于 AC 快速预筛的 1~3 个必现小写特征字面量"],
  "methods": ["可选，如 POST"],
  "description": "一句话说明该规则检测原理与适用场景"
}`

// DraftRule 根据漏洞描述/PoC 生成 NETSA 规则草稿；自动校验 RE2 语法并生成 Suricata 与 OpenResty 虚拟补丁预览。
func (c *Client) DraftRule(ctx context.Context, advisory string) (RuleDraft, error) {
	advisory = strings.TrimSpace(advisory)
	if advisory == "" {
		return RuleDraft{}, fmt.Errorf("请输入 CVE 通告、PoC 请求或攻击日志样本")
	}
	var draft RuleDraft
	if c != nil && c.Enabled() {
		r, _, err := c.complete(ctx, ruleDraftPrompt, "漏洞资料/样本：\n"+clip(advisory, 6000), callOpts{maxTokens: 1200, json: true})
		if err == nil {
			if js := extractJSON(r.Text); js != "" && json.Unmarshal([]byte(js), &draft) == nil && strings.TrimSpace(draft.Pattern) != "" {
				// 校验 Go RE2 语法；若不兼容则让模型修正一次
				if _, rerr := regexp.Compile(draft.Pattern); rerr != nil {
					fixUser := fmt.Sprintf("上一条正则 %q 在 Go RE2 编译失败：%v。请去掉环视/回溯，只输出修正后的完整 JSON。", draft.Pattern, rerr)
					if r2, _, err2 := c.complete(ctx, ruleDraftPrompt, fixUser, callOpts{maxTokens: 1000, json: true}); err2 == nil {
						if js2 := extractJSON(r2.Text); js2 != "" {
							_ = json.Unmarshal([]byte(js2), &draft)
						}
					}
				}
				if _, rerr := regexp.Compile(draft.Pattern); rerr == nil {
					draft.Engine = "llm"
					finalizeRuleDraft(&draft)
					return draft, nil
				}
			}
		}
	}
	draft = draftRuleLocal(advisory)
	finalizeRuleDraft(&draft)
	return draft, nil
}

var (
	reCVECode    = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,7}`)
	reHTTPReq    = regexp.MustCompile(`(?i)\b(GET|POST|PUT|DELETE|PATCH)\s+(/[^ \r\n"']{2,160})`)
	reSanitizeID = regexp.MustCompile(`[^a-z0-9-]+`)
)

// draftRuleLocal 在未配置外部大模型时提供离线启发式规则生成器（从 PoC/HTTP 报文提取路径、方法与特征参数）。
func draftRuleLocal(advisory string) RuleDraft {
	cve := strings.ToLower(reCVECode.FindString(advisory))
	id := "custom-poc-rule"
	name := "自定义漏洞利用检测规则"
	if cve != "" {
		id = "custom-" + cve
		name = strings.ToUpper(cve) + " 漏洞利用检测"
	}
	d := RuleDraft{
		ID:          id,
		Name:        name,
		Category:    "漏洞利用",
		Severity:    "high",
		Phase:       "exploit",
		Target:      "uri",
		Engine:      "local",
		Description: "基于漏洞 PoC / 样本自动提取的离线启发式规则（建议通过历史日志影子回放确认零误报后上线）",
	}
	if m := reHTTPReq.FindStringSubmatch(advisory); len(m) == 3 {
		d.Methods = []string{strings.ToUpper(m[1])}
		rawURI := strings.ToLower(m[2])
		pathOnly, query, _ := strings.Cut(rawURI, "?")
		escPath := regexp.QuoteMeta(pathOnly)
		if query != "" {
			k, _, _ := strings.Cut(query, "=")
			if len(k) >= 2 && len(k) <= 32 {
				d.Pattern = escPath + `[^ ]*` + regexp.QuoteMeta(k+"=")
				d.Keywords = []string{pathOnly}
			} else {
				d.Pattern = escPath
				d.Keywords = []string{pathOnly}
			}
		} else {
			d.Pattern = escPath
			d.Keywords = []string{pathOnly}
		}
		return d
	}
	// 无完整 HTTP 行时提取最显著路径特征
	if p := reHuntPath.FindString(advisory); p != "" {
		pl := strings.ToLower(p)
		d.Target = "path"
		d.Pattern = regexp.QuoteMeta(pl)
		d.Keywords = []string{pl}
		return d
	}
	// 兜底提取首行关键字
	first := strings.TrimSpace(strings.Split(advisory, "\n")[0])
	if len(first) > 48 {
		first = first[:48]
	}
	fl := strings.ToLower(first)
	d.Target = "any"
	d.Pattern = regexp.QuoteMeta(fl)
	if len(fl) >= 4 {
		d.Keywords = []string{fl}
	}
	return d
}

func finalizeRuleDraft(d *RuleDraft) {
	d.ID = strings.Trim(reSanitizeID.ReplaceAllString(strings.ToLower(strings.TrimSpace(d.ID)), "-"), "-")
	if d.ID == "" {
		d.ID = "custom-ai-rule"
	}
	if !strings.HasPrefix(d.ID, "custom-") {
		d.ID = "custom-" + d.ID
	}
	if strings.TrimSpace(d.Name) == "" {
		d.Name = d.ID
	}
	if strings.TrimSpace(d.Category) == "" {
		d.Category = "漏洞利用"
	}
	switch strings.ToLower(strings.TrimSpace(d.Severity)) {
	case "critical", "high", "medium", "low":
		d.Severity = strings.ToLower(strings.TrimSpace(d.Severity))
	default:
		d.Severity = "high"
	}
	switch strings.ToLower(strings.TrimSpace(d.Phase)) {
	case "recon", "exploit", "credential", "persistence", "collection", "impact":
		d.Phase = strings.ToLower(strings.TrimSpace(d.Phase))
	default:
		d.Phase = "exploit"
	}
	switch strings.ToLower(strings.TrimSpace(d.Target)) {
	case "uri", "path", "ua", "referer", "any":
		d.Target = strings.ToLower(strings.TrimSpace(d.Target))
	case "body":
		// detect.Rule 仅支持 uri/path/ua/referer/any；将模型输出的 body 归一化为 any 确保一键上线校验通过
		d.Target = "any"
	default:
		d.Target = "uri"
	}
	// 生成 Suricata 与 OpenResty 虚拟补丁一键预览
	buf := "http.uri"
	switch d.Target {
	case "ua":
		buf = "http.user_agent"
	case "referer":
		buf = "http.referer"
	}
	kwClause := ""
	if len(d.Keywords) > 0 && d.Keywords[0] != "" {
		kwClause = fmt.Sprintf(`content:"%s"; nocase; `, strings.ReplaceAll(d.Keywords[0], `"`, `\"`))
	}
	pcreEsc := strings.ReplaceAll(d.Pattern, `/`, `\/`)
	d.SuricataPreview = fmt.Sprintf(`drop http any any -> $HOME_NET any (msg:"NETSA %s"; flow:established,to_server; %s; %spcre:"/%s/i"; classtype:web-application-attack; sid:9900001; rev:1;)`,
		strings.ReplaceAll(d.Name, `"`, `'`), buf, kwClause, pcreEsc)
	d.VPathPreview = fmt.Sprintf(`{"id":%q,"name":%q,"mode":"observe","target":%q,"pattern":%q}`, d.ID, d.Name, d.Target, d.Pattern)
}
