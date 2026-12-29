package detect

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"netsa/internal/geo"
	"netsa/internal/model"
)

// OWASP API Security Top 10 深度检测模块：
//   - API1 BOLA / IDOR 越权对象 ID 遍历（滑窗追踪同一客户端访问大量不同数值/UUID 对象）
//   - API2 JWT 认证缺陷（alg:none、kid 注入、jku/x5u 外部密钥源 SSRF）
//   - API3/API6 Mass Assignment（批量赋值篡改管理员/余额字段、原型链污染、NoSQL 操作符注入）
//   - API4 GraphQL 生产内省探测与超深嵌套放大 DoS
//   - API9 影子/裸奔 OpenAPI & Swagger 文档公网暴露

var (
	reJWT            = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`)
	reGraphQLIntro   = regexp.MustCompile(`(?i)(?:__schema|__type\s*\(|introspectionquery)`)
	reMassAssign     = regexp.MustCompile(`(?i)"(?:is_?admin|is_?superuser|admin|role_?id|privilege|permissions|verified|__proto__|constructor\.prototype|"\$ne"|"\$where"|"\$gt")"\s*:\s*(?:true|1|"admin"|"superadmin"|"root"|\{)`)
	reNoSQLJSON      = regexp.MustCompile(`(?i)"\$(?:where|ne|gt|gte|lt|lte|regex|expr|function)"\s*:`)
	reSwaggerExpose  = regexp.MustCompile(`(?i)^/(?:swagger-ui(?:\.html|/index\.html)?|v[23]/api-docs|openapi\.json|swagger\.json|doc\.html|redoc|graphiql)(?:\?|$)`)
	reNumericPathSeg = regexp.MustCompile(`/(?:[0-9]{2,12}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?:/|$|\?)`)
)

// inspectAPI 对单条 Web 事件执行无状态 OWASP API 安全检测（JWT / GraphQL / Mass Assignment / Swagger 暴露）。
func inspectAPI(ev *model.Event) []model.Hit {
	if ev == nil || ev.Kind != model.KindWeb {
		return nil
	}
	var hits []model.Hit
	res := model.ResultPassed
	if ev.Status == 401 || ev.Status == 403 || ev.Status == 429 {
		res = model.ResultBlocked
	} else if ev.Status >= 400 {
		res = model.ResultFailed
	}

	// 1. JWT Header 篡改（alg:none / kid 路径或 SQL 注入 / jku/x5u 外部 URL）
	rawProbe := ev.Body + " " + ev.URI + " " + ev.Raw
	if tok := reJWT.FindString(rawProbe); tok != "" {
		hdrB64, _, _ := strings.Cut(tok, ".")
		if hdrRaw, err := base64.RawURLEncoding.DecodeString(hdrB64); err == nil && len(hdrRaw) < 1024 {
			var hdr map[string]any
			if json.Unmarshal(hdrRaw, &hdr) == nil {
				alg := strings.ToLower(fmt.Sprint(hdr["alg"]))
				if alg == "none" || alg == "" {
					hits = append(hits, model.Hit{
						RuleID:   "api-jwt-alg-none",
						Name:     "API 安全：JWT alg=none 签名绕过攻击",
						Category: "API认证绕过",
						Severity: model.SevCritical,
						Phase:    model.PhaseExploit,
						Result:   res,
						Evidence: Printable(fmt.Sprintf("请求携带 JWT 头部 alg=%q（目标 %s）", alg, ev.URI), 280),
					})
				}
				if kid, ok := hdr["kid"].(string); ok && (strings.Contains(kid, "../") || strings.Contains(kid, "'") || strings.Contains(kid, ";") || strings.Contains(kid, "|")) {
					hits = append(hits, model.Hit{
						RuleID:   "api-jwt-kid-inject",
						Name:     "API 安全：JWT kid 参数注入攻击",
						Category: "API认证绕过",
						Severity: model.SevCritical,
						Phase:    model.PhaseExploit,
						Result:   res,
						Evidence: Printable(fmt.Sprintf("JWT kid 字段含注入载荷 %q（目标 %s）", kid, ev.URI), 280),
					})
				}
				for _, k := range []string{"jku", "x5u"} {
					if u, ok := hdr[k].(string); ok && strings.HasPrefix(strings.ToLower(u), "http") {
						hits = append(hits, model.Hit{
							RuleID:   "api-jwt-jku-ssrf",
							Name:     "API 安全：JWT " + k + " 外部公钥源 SSRF 攻击",
							Category: "SSRF",
							Severity: model.SevHigh,
							Phase:    model.PhaseExploit,
							Result:   res,
							Evidence: Printable(fmt.Sprintf("JWT %s 指向外部地址 %q", k, u), 280),
						})
					}
				}
			}
		}
	}

	// 2. GraphQL 内省探测与深度嵌套放大 DoS
	lowURI := strings.ToLower(ev.URI)
	if strings.Contains(lowURI, "graphql") || strings.Contains(strings.ToLower(ev.Body), "\"query\"") {
		sample := ev.URI + " " + ev.Body
		if reGraphQLIntro.MatchString(sample) {
			hits = append(hits, model.Hit{
				RuleID:   "api-graphql-introspection",
				Name:     "API 安全：GraphQL 生产内省 Schema 探测",
				Category: "信息泄露",
				Severity: model.SevMedium,
				Phase:    model.PhaseRecon,
				Result:   res,
				Evidence: Printable("检测到 GraphQL Introspection 内省查询："+ev.URI, 280),
			})
		}
		if depth := maxBraceDepth(ev.Body); depth >= 7 {
			hits = append(hits, model.Hit{
				RuleID:   "api-graphql-nested-dos",
				Name:     "API 安全：GraphQL 超深嵌套放大 DoS 攻击",
				Category: "拒绝服务",
				Severity: model.SevHigh,
				Phase:    model.PhaseImpact,
				Result:   res,
				Evidence: Printable(fmt.Sprintf("GraphQL 查询嵌套深度达到 %d 层（目标 %s）", depth, ev.URI), 280),
			})
		}
	}

	// 3. Mass Assignment（权限/管理员字段恶意注入）与 NoSQL 操作符注入
	if ev.Body != "" {
		if m := reMassAssign.FindString(ev.Body); m != "" {
			hits = append(hits, model.Hit{
				RuleID:   "api-mass-assignment",
				Name:     "API 安全：Mass Assignment 越权字段/原型链注入",
				Category: "越权访问",
				Severity: model.SevHigh,
				Phase:    model.PhaseExploit,
				Result:   res,
				Evidence: Printable(fmt.Sprintf("请求 JSON 体包含高危提权/污染字段 %s（目标 %s）", m, ev.URI), 280),
			})
		} else if m := reNoSQLJSON.FindString(ev.Body); m != "" {
			hits = append(hits, model.Hit{
				RuleID:   "api-nosql-injection",
				Name:     "API 安全：JSON NoSQL 操作符注入攻击",
				Category: "注入攻击",
				Severity: model.SevHigh,
				Phase:    model.PhaseExploit,
				Result:   res,
				Evidence: Printable(fmt.Sprintf("请求体命中 NoSQL 注入操作符 %s（目标 %s）", m, ev.URI), 280),
			})
		}
	}

	// 4. 公网暴露 OpenAPI / Swagger 文档接口（返回 200）
	if ev.Status == 200 && ev.SrcIP != "" && !geo.IsPrivate(ev.SrcIP) && reSwaggerExpose.MatchString(ev.URI) {
		hits = append(hits, model.Hit{
			RuleID:   "api-swagger-exposed",
			Name:     "API 安全：OpenAPI / Swagger 接口文档公网暴露",
			Category: "信息泄露",
			Severity: model.SevMedium,
			Phase:    model.PhaseRecon,
			Result:   model.ResultSuccess,
			Evidence: Printable(fmt.Sprintf("公网来源 %s 访问 %s 返回 200（响应 %d 字节）", ev.SrcIP, ev.URI, ev.Bytes), 280),
		})
	}
	return hits
}

func maxBraceDepth(s string) int {
	cur, best := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{':
			cur++
			if cur > best {
				best = cur
			}
		case '}':
			if cur > 0 {
				cur--
			}
		}
	}
	return best
}

// BOLATracker 是有状态 BOLA / IDOR（越权遍历对象 ID）滑窗检测器。
type BOLATracker struct {
	mu   sync.Mutex
	wins map[string]*bolaWindow
}

type bolaWindow struct {
	start   time.Time
	ids     map[string]struct{}
	firedAt time.Time
}

const (
	maxBOLAKeys   = 8192
	bolaThreshold = 25 // 2 分钟内对同一 API 模板遍历 >= 25 个不同对象 ID 且均返回 200
)

// NewBOLATracker 创建 BOLA/IDOR 对象遍历检测器。
func NewBOLATracker() *BOLATracker {
	return &BOLATracker{wins: map[string]*bolaWindow{}}
}

// Observe 追踪同一客户端对 RESTful 对象路径（如 /api/v1/orders/{id}）的高速遍历。
func (b *BOLATracker) Observe(ev *model.Event) *model.Hit {
	if b == nil || ev == nil || ev.Kind != model.KindWeb || ev.Status != 200 || ev.SrcIP == "" {
		return nil
	}
	pathOnly, _, _ := strings.Cut(ev.URI, "?")
	loc := reNumericPathSeg.FindStringIndex(pathOnly)
	if loc == nil {
		return nil
	}
	seg := strings.Trim(pathOnly[loc[0]:loc[1]], "/?")
	tpl := pathOnly[:loc[0]] + "/{id}" + pathOnly[loc[1]:]
	key := ev.SrcIP + "|" + ev.Host + "|" + tpl
	now := ev.Time
	if now.IsZero() {
		now = time.Now()
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	w := b.wins[key]
	if w == nil && len(b.wins) >= maxBOLAKeys {
		for k, item := range b.wins {
			if now.Sub(item.start) > 3*time.Minute {
				delete(b.wins, k)
			}
		}
		// 泛洪兜底：若清理过期后仍达硬上限，批量淘汰部分旧槽位防止无界内存增长
		if len(b.wins) >= maxBOLAKeys {
			evict := maxBOLAKeys / 8
			for k := range b.wins {
				delete(b.wins, k)
				evict--
				if evict <= 0 {
					break
				}
			}
		}
	}
	if w == nil || now.Sub(w.start) > 2*time.Minute {
		w = &bolaWindow{start: now, ids: map[string]struct{}{}}
		b.wins[key] = w
	}
	if len(w.ids) < 64 {
		w.ids[seg] = struct{}{}
	}
	if len(w.ids) >= bolaThreshold && now.Sub(w.firedAt) > 10*time.Minute {
		w.firedAt = now
		return &model.Hit{
			RuleID:   "api-bola-idor",
			Name:     "API 安全：疑似 BOLA / IDOR 越权对象 ID 批量遍历",
			Category: "越权访问",
			Severity: model.SevHigh,
			Phase:    model.PhaseCollection,
			Result:   model.ResultPassed,
			Evidence: Printable(fmt.Sprintf("来源 %s 在 2 分钟内遍历 %s 超过 %d 个不同对象 ID 且均返回 200", ev.SrcIP, tpl, len(w.ids)), 280),
		}
	}
	return nil
}
