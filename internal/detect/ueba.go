package detect

import (
	"fmt"
	"math"
	"sort"
	"sync"
	"time"

	"netsa/internal/model"
)

// UEBAEngine 实现零外部依赖的轻量级用户与实体行为分析（UEBA）：
// 为账号（user）与 AI API Key 建立有界滑动基线（活跃时段、常驻 IP、常用模型、EWMA 均值/方差），
// 实时检测异常时段登录、新来源接管、异常海量 Token/数据外传突增（Z-Score > 3.5）。
type UEBAEngine struct {
	mu       sync.Mutex
	entities map[string]*entityProfile
}

type entityProfile struct {
	Key         string
	Kind        string // user | ai_user
	Samples     int64
	HoursMask   uint32         // 24 小时活跃位图（bit h 表示第 h 小时曾正常活跃）
	KnownIPs    map[string]int // 常见来源 IP 频次（上限 16）
	KnownModels map[string]int // 常见 AI 模型（上限 16）
	EWMAVal     float64        // Token 或响应字节 EWMA 均值
	EWMAVar     float64        // EWMA 方差估计
	LastIP      string         // 上一次成功登录/访问的 IP
	LastIPAt    time.Time      // 上一次访问时间
	Anomalies   int64          // 累计异常次数
	LastAnomaly string         // 最近一次异常说明
	LastSeen    time.Time
	cooldown    map[string]time.Time
}

// UEBAEntityView 供控制台展示的实体基线与风险摘要。
type UEBAEntityView struct {
	Key         string    `json:"key"`
	Kind        string    `json:"kind"`
	Samples     int64     `json:"samples"`
	KnownIPs    int       `json:"known_ips"`
	EWMA        float64   `json:"ewma"`
	Anomalies   int64     `json:"anomalies"`
	LastAnomaly string    `json:"last_anomaly,omitempty"`
	LastSeen    time.Time `json:"last_seen"`
}

// UEBASummary 返回 UEBA 引擎整体基线覆盖与高风险实体排行。
type UEBASummary struct {
	TrackedEntities int              `json:"tracked_entities"`
	MatureEntities  int              `json:"mature_entities"`
	TotalAnomalies  int64            `json:"total_anomalies"`
	TopRisky        []UEBAEntityView `json:"top_risky"`
}

const (
	maxUEBAEntities = 16384
	uebaMinSamples  = 12 // 至少积累 12 次基线样本后才开始报行为偏离，杜绝冷启动误报
	uebaAlpha       = 0.15
	uebaCooldown    = 30 * time.Minute
)

// NewUEBAEngine 创建轻量级 UEBA 行为分析引擎。
func NewUEBAEngine() *UEBAEngine {
	return &UEBAEngine{entities: map[string]*entityProfile{}}
}

// Observe 学习正常基线并检测显著行为偏离（仅关注认证成功事件与 AI 推理会话）。
func (u *UEBAEngine) Observe(ev *model.Event) []model.Hit {
	if u == nil || ev == nil {
		return nil
	}
	var key, kind string
	var metric float64
	var isAuthOK, isAI bool

	switch {
	case ev.Kind == model.KindAuth && ev.Action == model.ActionAllow && ev.User != "":
		key = "user:" + ev.User
		kind = "user"
		isAuthOK = true
	case ev.AI != nil && (ev.AI.User != "" || ev.AI.APIKeyMask != ""):
		who := ev.AI.User
		if who == "" {
			who = ev.AI.APIKeyMask
		}
		key = "ai:" + who
		kind = "ai_user"
		metric = float64(ev.AI.TotalTokens)
		isAI = true
	default:
		return nil
	}

	now := ev.Time
	if now.IsZero() {
		now = time.Now()
	}
	hour := uint32(now.Hour())

	u.mu.Lock()
	defer u.mu.Unlock()
	ep := u.entities[key]
	if ep == nil && len(u.entities) >= maxUEBAEntities {
		for k, e := range u.entities {
			if now.Sub(e.LastSeen) > 7*24*time.Hour {
				delete(u.entities, k)
			}
		}
		// 泛洪兜底：优先淘汰尚未成熟的冷启动实体，保证内存绝对有界
		if len(u.entities) >= maxUEBAEntities {
			evict := maxUEBAEntities / 8
			for k, e := range u.entities {
				if e.Samples < uebaMinSamples && e.Anomalies == 0 {
					delete(u.entities, k)
					evict--
					if evict <= 0 {
						break
					}
				}
			}
			if len(u.entities) >= maxUEBAEntities {
				return nil
			}
		}
	}
	if ep == nil {
		ep = &entityProfile{
			Key:         key,
			Kind:        kind,
			KnownIPs:    map[string]int{},
			KnownModels: map[string]int{},
			cooldown:    map[string]time.Time{},
		}
		u.entities[key] = ep
	}

	var hits []model.Hit
	fire := func(ruleID, name, cat string, sev model.Severity, phase, detail string) {
		if last, ok := ep.cooldown[ruleID]; ok && now.Sub(last) < uebaCooldown {
			return
		}
		ep.cooldown[ruleID] = now
		ep.Anomalies++
		ep.LastAnomaly = detail
		hits = append(hits, model.Hit{
			RuleID:   ruleID,
			Name:     name,
			Category: cat,
			Severity: sev,
			Phase:    phase,
			Result:   model.ResultPassed,
			Evidence: Printable(detail, 300),
		})
	}

	mature := ep.Samples >= uebaMinSamples

	// 1. 认证账号 UEBA：短时间异地/多 IP 切换登录（Impossible Travel 轻量版）+ 非常规时段新 IP 登录
	if isAuthOK && ev.SrcIP != "" {
		_, knownIP := ep.KnownIPs[ev.SrcIP]
		if mature && !knownIP {
			// 短时间（15 分钟内）切换全新来源 IP 登录
			if ep.LastIP != "" && ep.LastIP != ev.SrcIP && now.Sub(ep.LastIPAt) <= 15*time.Minute {
				fire("ueba-rapid-ip-switch", "UEBA 异常：账号短时间切换陌生 IP 登录", "账号异常", model.SevHigh, model.PhaseCredential,
					fmt.Sprintf("账号 %s 在 %s 内从 %s 切换为陌生来源 %s 登录成功（历史常驻 IP %d 个）",
						ev.User, now.Sub(ep.LastIPAt).Round(time.Second), ep.LastIP, ev.SrcIP, len(ep.KnownIPs)))
			} else if (ep.HoursMask&(1<<hour)) == 0 && (hour < 6 || hour >= 23) {
				fire("ueba-offhour-new-ip", "UEBA 异常：非常规深夜时段首次陌生 IP 登录", "账号异常", model.SevMedium, model.PhaseCredential,
					fmt.Sprintf("账号 %s 于 %02d:00 从从未出现过的 IP %s 登录成功（基线样本 %d 次）",
						ev.User, hour, ev.SrcIP, ep.Samples))
			}
		}
		if len(ep.KnownIPs) < 16 || knownIP {
			ep.KnownIPs[ev.SrcIP]++
		}
		ep.LastIP = ev.SrcIP
		ep.LastIPAt = now
	}

	// 2. AI 账号/API Key UEBA：Z-Score Token 突增异常（算力盗刷/批量拖库喂给大模型）
	if isAI && metric > 0 {
		if mature && ep.EWMAVal > 0 {
			stddev := math.Sqrt(math.Max(ep.EWMAVar, 1))
			z := (metric - ep.EWMAVal) / stddev
			if z >= 3.5 && metric >= 16000 && metric >= ep.EWMAVal*4 {
				fire("ueba-ai-token-spike", "UEBA 异常：AI 推理 Token 消耗显著偏离历史基线", "AI模型滥用", model.SevHigh, model.PhaseImpact,
					fmt.Sprintf("主体 %s 本次消耗 %.0f Tokens，显著偏离历史基线均值 %.0f（Z-Score=%.1f，模型 %s）",
						key, metric, ep.EWMAVal, z, ev.AI.Model))
			}
		}
		// 更新 EWMA 均值与方差
		if ep.Samples == 0 {
			ep.EWMAVal = metric
			ep.EWMAVar = metric * metric * 0.1
		} else {
			diff := metric - ep.EWMAVal
			ep.EWMAVal += uebaAlpha * diff
			ep.EWMAVar = (1 - uebaAlpha) * (ep.EWMAVar + uebaAlpha*diff*diff)
		}
		if ev.AI.Model != "" && (len(ep.KnownModels) < 16 || ep.KnownModels[ev.AI.Model] > 0) {
			ep.KnownModels[ev.AI.Model]++
		}
	}

	ep.HoursMask |= 1 << hour
	ep.Samples++
	ep.LastSeen = now
	return hits
}

// Summary 返回 UEBA 基线统计与高异常实体排行。
func (u *UEBAEngine) Summary(topN int) UEBASummary {
	if u == nil {
		return UEBASummary{}
	}
	if topN <= 0 {
		topN = 20
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	var res UEBASummary
	res.TrackedEntities = len(u.entities)
	list := make([]UEBAEntityView, 0, len(u.entities))
	for _, e := range u.entities {
		if e.Samples >= uebaMinSamples {
			res.MatureEntities++
		}
		res.TotalAnomalies += e.Anomalies
		if e.Anomalies > 0 || e.Samples >= uebaMinSamples {
			list = append(list, UEBAEntityView{
				Key:         e.Key,
				Kind:        e.Kind,
				Samples:     e.Samples,
				KnownIPs:    len(e.KnownIPs),
				EWMA:        math.Round(e.EWMAVal),
				Anomalies:   e.Anomalies,
				LastAnomaly: e.LastAnomaly,
				LastSeen:    e.LastSeen,
			})
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Anomalies != list[j].Anomalies {
			return list[i].Anomalies > list[j].Anomalies
		}
		return list[i].Samples > list[j].Samples
	})
	if len(list) > topN {
		list = list[:topN]
	}
	res.TopRisky = list
	return res
}
