// Package pipeline 将采集、真实 IP 还原、特征检测、行为分析、画像存储、溯源与告警串联起来。
package pipeline

import (
	"context"
	"log"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"netsa/internal/aiuse"
	"netsa/internal/alert"
	"netsa/internal/assets"
	"netsa/internal/authscan"
	"netsa/internal/deception"
	"netsa/internal/detect"
	"netsa/internal/exposure"
	"netsa/internal/geo"
	"netsa/internal/intel"
	"netsa/internal/learn"
	"netsa/internal/model"
	"netsa/internal/rawlog"
	"netsa/internal/risk"
	"netsa/internal/safe"
	"netsa/internal/store"
	"netsa/internal/suppress"
	"netsa/internal/whitelist"
)

type item struct {
	ev          *model.Event
	hits        []model.Hit
	whitelisted bool
}

// Pipeline 是事件处理流水线：多个 worker 并行做无状态检测，单个聚合协程做有状态分析与入库。
type Pipeline struct {
	Engine      *detect.Engine
	engine      atomic.Pointer[detect.Engine] // 热更新后的引擎，优先于 Engine
	Behavior    *detect.Behavior
	Store       *store.Store
	Geo         *geo.Resolver
	RealIP      *RealIP
	Notifier    *alert.Notifier
	EnrichLevel model.Severity
	OnAlert     func(*model.Alert)
	// BlockSeen 在每个入站事件后调用（可为空）：联动封禁据此确认封禁是否生效（来源的请求是否仍然到达业务）
	BlockSeen func(ip string, at time.Time, reached bool)
	// OnIntranetLearned 在自学习从防火墙日志识别出新的内网网段后调用（用于按新网段刷新已有攻击源的归属地）
	OnIntranetLearned func(prefix string)
	Suppress          *suppress.Manager  // 误报抑制规则（可为空）
	AuthScan          *authscan.Manager  // 授权扫描登记（可为空）：登记的时间窗内扫描源只记录、不告警
	Deception         *deception.Manager // 诱饵（可为空）：命中即高置信攻击者
	Raw               *rawlog.Store      // 原始日志留存（可为空）
	Assets            *assets.Manager    // 资产与漏洞（可为空）
	Exposure          *exposure.Manager  // 对外发布服务清单（DNAT 映射，可为空）
	Learn             *learn.Learner     // 自学习：按研判准确率校准规则等级（可为空）
	Intel             *intel.DB          // 威胁情报：DNS 查询与域名情报比对（可为空）
	AIUse             *aiuse.Manager     // AI 使用统计（可为空）：与攻击检测分开，只统计、不告警
	// BatchDone 在一批事件处理完（入库、告警）之后调用，参数是这一批的第一条事件（可为空）：文件数据源据此让读取断点生效，
	// 断点不会越过还在队列中、退出时可能被丢弃的日志
	BatchDone func(first *model.Event)
	// Drain 是退出（ctx 结束）后继续处理队列中已有日志的最长时间；0 表示立即停止（离线分析按 Ctrl+C 时）
	Drain time.Duration

	// Whitelist 是全局白名单（配置文件 detect.whitelist 与页面登记，可为空）：名单内的来源只统计流量，不做攻击检测
	Whitelist *whitelist.Manager
	processed atomic.Int64
	cb        callbacks // 防火墙与 Web 日志联动：被攻击后回连攻击者（见 callback.go）
}

// SetWhitelist 用一组地址设置白名单（只读，不保存；离线分析与测试使用，实时服务使用 Whitelist）。无效的写法忽略。
func (p *Pipeline) SetWhitelist(list []string) {
	var ok []string
	for _, s := range list {
		if _, err := whitelist.Parse(s); err == nil {
			ok = append(ok, s)
		}
	}
	p.Whitelist, _ = whitelist.New(ok, "")
}

// whitelisted 判断事件是否来自白名单：来源地址在名单中；或内网主机出站连接的公网目的地址在名单中（信任的外部服务，
// 如被情报误标的 CDN、合作方接口）。攻击白名单中服务器的流量照常检测：白名单信任的是来源，不是被访问的目标。
func (p *Pipeline) whitelisted(ev *model.Event) bool {
	if p.Whitelist == nil {
		return false
	}
	if p.Whitelist.Match(ev.SrcIP) {
		return true
	}
	return ev.Outbound && ev.DstIP != "" && !geo.IsPrivate(ev.DstIP) && p.Whitelist.Match(ev.DstIP)
}

// Processed 返回已处理事件数。
func (p *Pipeline) Processed() int64 { return p.processed.Load() }

// SetEngine 替换检测引擎（规则变更后热更新），不影响正在处理的批次。
func (p *Pipeline) SetEngine(e *detect.Engine) { p.engine.Store(e) }

// CurrentEngine 返回正在使用的检测引擎。
func (p *Pipeline) CurrentEngine() *detect.Engine {
	if e := p.engine.Load(); e != nil {
		return e
	}
	return p.Engine
}

// Run 启动流水线，in 关闭且全部处理完成后关闭返回的通道；ctx 取消时立即停止。
// 输入为事件批次：worker 并行完成真实 IP 还原与特征检测，聚合协程按批写入状态库（每批只加一次锁）。
func (p *Pipeline) Run(ctx context.Context, in <-chan []*model.Event, workers int) <-chan struct{} {
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	agg := make(chan []item, workers*4)
	// 退出时的排空期限：从第一次发现 ctx 结束开始计算
	var drainOnce sync.Once
	var drainUntil time.Time
	draining := func() bool {
		if p.Drain <= 0 {
			return false
		}
		drainOnce.Do(func() { drainUntil = time.Now().Add(p.Drain) })
		return time.Now().Before(drainUntil)
	}
	// recv 取下一批事件；ctx 结束后只取队列中已有的（排空期限内），队列空了就结束
	recv := func() ([]*model.Event, bool) {
		select {
		case b, ok := <-in:
			return b, ok
		case <-ctx.Done():
		}
		if !draining() {
			return nil, false
		}
		select {
		case b, ok := <-in:
			return b, ok
		default:
			return nil, false
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				batch, ok := recv()
				if !ok {
					return
				}
				items := make([]item, len(batch))
				for j, ev := range batch {
					items[j] = p.safeInspect(ev)
				}
				if p.Drain > 0 { // 汇总协程一直处理到 agg 关闭，阻塞发送不会卡死；已检测的一批不丢弃
					agg <- items
					continue
				}
				select {
				case agg <- items:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	go func() {
		wg.Wait()
		close(agg)
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for items := range agg {
			p.safeAggregate(items)
			if p.BatchDone != nil && len(items) > 0 {
				p.BatchDone(items[0].ev)
			}
		}
	}()
	return done
}

// safeInspect 对单条事件做异常保护：畸形日志触发的异常只丢弃该条的检测结果（事件仍会计入统计）。
func (p *Pipeline) safeInspect(ev *model.Event) (it item) {
	defer func() {
		if r := recover(); r != nil {
			safe.Report("检测事件 "+ev.SrcIP, r)
			it = item{ev: ev}
		}
	}()
	return p.inspect(ev)
}

// safeAggregate 对一批事件的入库与后续处理做异常保护，聚合协程不会因个别数据退出。
func (p *Pipeline) safeAggregate(items []item) {
	defer func() {
		if r := recover(); r != nil {
			safe.Report("汇总事件", r)
		}
	}()
	p.aggregate(items)
}

// inspect 是无状态处理：真实 IP 还原、白名单判断与特征检测。
func (p *Pipeline) inspect(ev *model.Event) item {
	it := item{ev: ev}
	if p.RealIP != nil {
		if h := p.RealIP.Apply(ev); h != nil {
			h.Result = p.CurrentEngine().Result(ev)
			it.hits = append(it.hits, *h)
		}
	}
	// 白名单用于信任的访问来源（如内部扫描器）；DNS 查询、主机事件与 AI 推理审计的主体可能是内网员工/主机（检测越狱、凭证外泄与失陷），不受白名单屏蔽
	if ev.Kind != model.KindDNS && ev.Kind != model.KindAI && !ev.SubjectHost && p.whitelisted(ev) {
		it.whitelisted, it.hits = true, nil
		return it
	}
	// 授权扫描：登记的时间窗内照常检测，命中只计入登记的统计，不告警、不计入攻击统计与评分、不参与自学习
	if ev.Kind != model.KindDNS && ev.Kind != model.KindAI && !ev.SubjectHost {
		if e := p.AuthScan.Match(ev.SrcIP, ev.Time); e != nil {
			p.AuthScan.Record(e, ev, p.CurrentEngine().Inspect(ev))
			it.whitelisted = true
			return it
		}
	}
	it.hits = append(it.hits, p.CurrentEngine().Inspect(ev)...)
	if h, ok := p.domainIntelHit(ev); ok { // 内网主机解析情报标记的域名
		it.hits = append(it.hits, h)
	}
	if h, ok := p.tlsIntelHit(ev); ok { // TLS 客户端指纹命中情报
		it.hits = append(it.hits, h)
	}
	it.hits = append(it.hits, p.Deception.Match(ev)...) // 诱饵路径、线索、账号与蜜罐
	return it
}

func (p *Pipeline) aggregate(items []item) {
	evs := make([]*model.Event, len(items))
	hits := make([][]model.Hit, len(items))
	var late []detect.Late // 服务器被判定失陷时补记的横向连接
	for i, it := range items {
		evs[i], hits[i] = it.ev, it.hits
		p.learnIntranet(it.ev)
		p.AIUse.Observe(it.ev) // 白名单来源同样统计：AI 使用统计不是攻击检测
		if !it.whitelisted && p.Behavior != nil {
			hits[i] = append(hits[i], p.Behavior.ObserveHits(it.ev, it.hits)...)
			late = append(late, p.Behavior.TakeLate()...) // 按目的地址告警的带宽型 DDoS
		}
		// 设备报告的洪泛：该地址正处在按会话日志判断的突增中时注明，两种判定相互印证，升为高危
		if it.ev.Kind == model.KindFirewall && p.Behavior != nil {
			for j := range hits[i] {
				if h := &hits[i][j]; detect.IsDeviceFlood(h) {
					if c := p.Behavior.DDoSContext(it.ev.DstIP, it.ev.Time); c != "" {
						h.Evidence += "；" + c
						h.Severity = max(h.Severity, model.SevHigh)
					}
				}
			}
		}
		reach, why := exposure.ReachUnknown, ""
		if it.ev.Kind == model.KindFirewall && !it.ev.Aux && !it.ev.Response {
			reach, why = p.reachOf(it.ev)
			it.ev.Reach = reach // 攻击面按同一证据判断服务是否真实对外开放
			if reach == exposure.ReachYes {
				p.Exposure.Learn(it.ev, why) // 有会话证据的对外服务自动识别，免手工登记
			}
			if reach == exposure.ReachNo {
				p.Exposure.RecordUnreached(it.ev) // 按策略汇总，提示源安全域配置过宽的放行策略
			}
			// 候选映射统计：外部来源访问公网地址端口且被放行，用于提示可能漏登记的 DNAT 映射。
			// 只记录不生效，避免误判成「已发布」后真实攻击不再告警；会话证据表明没有到达服务、或打到防火墙自身的放行不计入。
			p.Exposure.Observe(it.ev.DstIP, it.ev.DstPort, it.ev.Proto, it.ev.SrcIP,
				it.ev.Action == model.ActionAllow && reach != exposure.ReachNo && reach != exposure.ReachDevice, it.ev.Time)
		}
		hits[i] = p.gateExposure(it.ev, hits[i], reach, why)
		hits[i] = p.tuneFirewall(it.ev, hits[i], reach)
		hits[i] = p.Suppress.Filter(it.ev, hits[i])
		// 参数正常取值与站点产品：复核命中（降级、标注、发现取值异常），并用正常请求继续学习（白名单来源不学）
		hits[i] = p.Learn.Profile(it.ev, hits[i], !it.whitelisted)
		if !it.whitelisted {
			// 攻击活动关联、未知攻击发现：只追加命中（学到的观察规则），在校准之前，使学到的规则同样参与升级与等级裁决
			hits[i] = p.Learn.ObserveAttack(it.ev, hits[i])
		}
		hits[i] = p.Learn.Calibrate(it.ev, hits[i]) // 资产漏洞关联之前：有漏洞证据的升级不受校准影响
		if !it.whitelisted && it.ev.File != nil {
			if h, ok := p.fileHit(it.ev, it.ev.Time); ok { // 传输的文件：恶意文件哈希、攻击之后下载的载荷
				hits[i] = append(hits[i], h)
			}
		}
		// 诱饵命中即高置信攻击者：自动确认来源（之后的低危、中危命中升一级）；内网主机使用诱饵账号、连接蜜罐说明已经失陷
		if !it.whitelisted {
			for _, h := range hits[i] {
				if h.Category != deception.Category {
					continue
				}
				if src := it.ev.SrcIP; src != "" && !geo.IsPrivate(src) {
					p.Learn.ConfirmSource(src, "decoy", h.Name+"："+h.Evidence, it.ev.Time)
				} else if src != "" && h.Phase == model.PhaseExploit {
					late = append(late, p.Behavior.MarkAttacked(src, it.ev.Time, h.Name, true)...)
				}
				break
			}
		}
		// 主机侧的入侵证据（Web 进程执行命令、反弹 Shell、导出凭证、载荷落地）：主机已失陷，之后它发起的新内网连接按横向移动判断
		if !it.whitelisted && (it.ev.Kind == model.KindProcess || it.ev.File != nil) {
			for _, h := range hits[i] {
				if hostCompromised(&h) {
					late = append(late, p.Behavior.MarkAttacked(it.ev.SrcIP, it.ev.Time, h.Name, true)...)
					break
				}
			}
		}
		if !it.whitelisted && !it.ev.Aux && !it.ev.Response && it.ev.Kind != model.KindProcess {
			// 防火墙与 Web 日志联动：记录利用尝试，出站连接在攻击之后连接了攻击者或载荷中的回连地址时告警
			var confirm *attackMark
			if hits[i], confirm = p.observeCallback(it.ev, hits[i]); confirm != nil {
				p.Learn.ConfirmSource(confirm.src, "callback", "攻击之后内网主机 "+it.ev.SrcIP+" 连接了 "+it.ev.DstIP+"（"+confirm.name+"）", it.ev.Time)
				// 回连了攻击者的服务器：之后它发起的新内网连接按横向移动判断（高危）
				late = append(late, p.Behavior.MarkAttacked(it.ev.SrcIP, it.ev.Time, "回连攻击者 "+it.ev.DstIP, true)...)
			}
		}
		if p.Assets != nil && len(hits[i]) > 0 {
			hits[i] = p.enrichAssets(it.ev, hits[i])
		}
		// 资产与漏洞关联可能把命中抬到严重（目标确实存在未修复漏洞），必须再过一次等级裁决：
		// 已拦截的仍然只到高危，未拦截且可判定成功的才维持严重。
		for j := range hits[i] {
			risk.Finalize(&hits[i][j])
		}
	}
	p.Raw.Write(evs, hits)
	results := p.Store.RecordBatch(evs, hits)
	p.processed.Add(int64(len(items)))
	late = append(late, p.publish(evs, hits, results)...)
	// 补记的命中按同样的抑制、校准与定级入库（原事件已写入原始日志与事件量）；补记的告警不会再产生补记
	for len(late) > 0 {
		evs, hits = make([]*model.Event, 0, len(late)), make([][]model.Hit, 0, len(late)) // 原批次可能仍被异步写入引用
		for _, l := range late {
			h := p.Learn.Calibrate(l.Ev, p.Suppress.Filter(l.Ev, l.Hits))
			for j := range h {
				risk.Finalize(&h[j])
			}
			evs, hits = append(evs, l.Ev), append(hits, h)
		}
		late = p.publish(evs, hits, p.Store.RecordBatch(evs, hits))
	}
}

// publish 处理入库结果：推送告警、失陷判定、自动确认来源、补充定位与等级升级推送；返回失陷判定补记的命中。
func (p *Pipeline) publish(evs []*model.Event, hits [][]model.Hit, results []store.RecordResult) []detect.Late {
	var late []detect.Late
	for i, res := range results {
		ev := evs[i]
		if p.BlockSeen != nil && !ev.Outbound && !ev.Aux && !ev.Replay && ev.SrcIP != "" {
			p.BlockSeen(ev.SrcIP, ev.Time, reachedService(ev))
		}
		if ev.Outbound && len(res.Alerts) == 0 { // 出站流量只有外连威胁情报地址时才产生告警
			continue
		}
		for _, a := range res.Alerts {
			// 外连远控（情报标记的地址）的内网主机同样视为已失陷
			if a.Category == store.CatC2 && a.Severity >= model.SevHigh && geo.IsPrivate(a.SrcIP) {
				late = append(late, p.Behavior.MarkAttacked(a.SrcIP, a.Time, a.Name, true)...)
			}
			// 有证据的成功利用：自动确认来源，之后该来源的低危 / 中危命中升一级（只会让检测更敏感）
			if a.Proven && a.Result == model.ResultSuccess {
				p.Learn.ConfirmSource(a.SrcIP, "evidence", "攻击成功且有证据："+a.Name, a.Time)
			}
			if p.OnAlert != nil {
				p.OnAlert(a)
			}
			// 告警事件推送：按各机器人选择的等级过滤，同一 IP、规则、研判结果在去重窗口内只推送一次
			if p.Notifier.Wants(a.Severity) {
				p.Notifier.Notify(a.SrcIP+"|"+a.RuleID+"|"+a.Result, alert.Event{
					Kind: "alert", Severity: a.Severity, Title: a.Name, Category: a.Category, Result: a.Result, Phase: a.Phase,
					IP: a.SrcIP, Location: a.Location, Target: a.Target, Method: a.Method, Status: a.Status, Evidence: a.Evidence,
					Score: res.Score, Source: a.Source, Time: a.Time,
					Asset: assetText(a), Vuln: a.Vuln,
				})
			}
		}
		if (res.LevelUp || res.NewIP) && res.Level >= p.EnrichLevel && res.Level > model.SevInfo && p.Geo != nil {
			p.Geo.Enrich(ev.SrcIP)
		}
		if res.NewOutbound != "" && p.Geo != nil { // 内部对外的外部目标：在线溯源，地图上才能定位
			p.Geo.Enrich(res.NewOutbound)
		}
		// 攻击源威胁等级升级：仅在等级因多次攻击累积而高于本次命中的最高等级时推送
		// （由单条高危 / 严重告警直接触发的升级已由该告警本身推送，不重复）
		if res.LevelUp && res.Level >= model.SevMedium && res.Level > maxHitSev(hits[i]) && p.Notifier.Wants(res.Level) {
			if s, ok := p.Store.Summary(ev.SrcIP); ok {
				p.Notifier.Notify("escalation|"+s.IP+"|"+s.Level.String(), alert.Event{
					Kind: "escalation", Severity: s.Level, Title: "攻击源威胁等级升至" + s.Level.Label(), IP: s.IP, Location: s.Location,
					Score: s.Score, Attacks: s.Attacks, Categories: s.Categories, Time: s.LastSeen,
				})
			}
		}
	}
	return late
}

// internalTarget 在内网资产台账中使用 DNAT 映射后的私网地址匹配：
// 防火墙日志记录的是公网侧的目标地址，直接用它查资产会永远匹配不到内网资产。
// 仅当配置了精确映射（public_ip + public_port → private_ip）时生效，返回事件副本，不修改调用方数据。
func (p *Pipeline) internalTarget(ev *model.Event) *model.Event {
	// 防火墙日志记录了 DNAT 后的地址时直接使用（无需手工登记映射）
	if ev.NatDstIP != "" && ev.NatDstIP != ev.DstIP && geo.IsPrivate(ev.NatDstIP) {
		cp := *ev
		cp.DstIP = ev.NatDstIP
		return &cp
	}
	m, ok := p.Exposure.Lookup(ev.DstIP, ev.DstPort, ev.Proto)
	if !ok || m == nil || m.PrivateIP == "" || m.PrivateIP == ev.DstIP {
		return ev
	}
	cp := *ev
	cp.DstIP = m.PrivateIP
	if m.PrivatePort > 0 {
		cp.DstPort = m.PrivatePort
	}
	return &cp
}

// enrichAssets 为攻击事件标注目标资产，并关联目标上未修复的漏洞：
// 攻击利用的 CVE 在目标上存在时提升为严重，未被拦截时判定为疑似成功；攻击类型 / 组件与目标上的高危漏洞一致时等级提升一级。
// 需要修改命中时复制切片，不修改调用方的数据。
func (p *Pipeline) enrichAssets(ev *model.Event, hits []model.Hit) []model.Hit {
	attack := false
	for i := range hits {
		attack = attack || !hits[i].TagOnly
	}
	if !attack {
		return hits
	}
	mt := p.Assets.Lookup(p.internalTarget(ev))
	if mt == nil {
		return hits
	}
	if r := mt.Ref(); r != nil {
		ev.Asset = r
	}
	var out []model.Hit
	for i := range hits {
		v, exact := mt.Correlate(&hits[i])
		if v == nil {
			continue
		}
		if out == nil {
			out = append([]model.Hit(nil), hits...)
		}
		h := &out[i]
		h.Vuln = v.Name
		if len(v.CVE) > 0 && !strings.Contains(v.Name, v.CVE[0]) {
			h.Vuln = v.CVE[0] + " " + v.Name
		}
		switch {
		case exact:
			// 精确命中：目标确实存在该漏洞，这是响应码之外的第二份证据。是否达到「严重」交由统一策略判断——
			// 已拦截的探测只到高危，未拦截且分类可判定成功的才升为严重。
			// 已拦截、或响应表明请求失败（如 404：利用的路径不存在、防火墙会话无应答）的不改判为成功
			if h.Result != model.ResultBlocked && h.Result != model.ResultFailed {
				h.Result = model.ResultSuccess
				h.Proven = true
			}
			if h.Severity < model.SevHigh {
				h.Severity = model.SevHigh
			}
			h.Evidence = truncEvidence(h.Evidence + "；目标存在该漏洞且未修复")
		case v.Severity >= model.SevHigh && h.Severity < model.SevHigh:
			h.Severity = model.SevHigh
			h.Evidence = truncEvidence(h.Evidence + "；目标存在同类未修复漏洞")
		}
	}
	if out == nil {
		return hits
	}
	return out
}

// assetText 是告警推送中的目标资产描述。
func assetText(a *model.Alert) string {
	if a.Asset == "" {
		return ""
	}
	s := a.Asset + "（" + assets.LevelLabel[a.AssetLevel]
	if a.Owner != "" {
		s += "，负责人 " + a.Owner
	}
	return s + "）"
}

func truncEvidence(s string) string {
	if len(s) <= 400 {
		return s
	}
	n := 400
	for n > 0 && !utf8.RuneStart(s[n]) { // 不截断多字节字符
		n--
	}
	return s[:n]
}

// maxHitSev 返回命中中的最高攻击等级（不含仅打标签的命中）。
func maxHitSev(hits []model.Hit) model.Severity {
	m := model.SevInfo
	for _, h := range hits {
		if !h.TagOnly && h.Severity > m {
			m = h.Severity
		}
	}
	return m
}

// gateExposure 过滤「目标端口并未对外发布」的探测类命中。
//
// 互联网背景扫描会持续探测 1433 / 6379 / 3389 等端口，防火墙通常只是按默认策略记录并放行；
// 如果该端口没有 DNAT 映射，探测不可能到达任何服务，把它记成一条高危告警只会淹没有效信号。
// 这类命中降级为仅打标签（不生成告警、不计入威胁评分与攻击统计），仍然保留在画像标签与
// 攻击面的被探测端口统计中，便于事后回溯。
//
// 判断依据分两层：
//  1. 防火墙日志自身记录的会话证据（安全域、DNAT 后地址、应答包数，见 exposure.Reach）：
//     表明没有到达服务的降级为仅打标签；表明到达了服务（或打到防火墙自身）的保持告警，不再按清单过滤。
//  2. 没有会话证据时，按手工登记的 DNAT 清单（exposure.enabled）判断。
func (p *Pipeline) gateExposure(ev *model.Event, hits []model.Hit, reach exposure.Verdict, why string) []model.Hit {
	if ev.Kind != model.KindFirewall || len(hits) == 0 {
		return hits
	}
	switch reach {
	case exposure.ReachNo:
		out := rewriteProbes(hits, func(h *model.Hit) {
			h.TagOnly = true
			h.Severity = model.SevInfo
			h.Evidence = truncEvidence(h.Evidence + "；防火墙放行" + policyText(ev) + "，但" + why + "，不计入攻击统计")
		})
		if out != nil {
			p.Exposure.AddUnreached()
			return out
		}
		return hits
	case exposure.ReachDevice:
		// 打到防火墙自身的管理 / VPN 服务端口：互联网扫描的单次探测不可处置，只打标签；
		// 「管理服务对公网放行」作为暴露面风险单独记录（攻击面），针对该端口的暴力破解等行为照常告警
		out := rewriteSingleProbes(hits, func(h *model.Hit) {
			h.TagOnly = true
			h.Severity = model.SevInfo
			h.Evidence = truncEvidence(h.Evidence + "；会话证据：" + why + "，已作为暴露面风险记录（攻击面分析），单次探测不计入攻击统计")
		})
		if out != nil {
			p.Exposure.AddUnreached()
			return out
		}
		return hits
	case exposure.ReachYes:
		suffix := "；会话证据：" + why
		if out := rewriteProbes(hits, func(h *model.Hit) { h.Evidence = truncEvidence(h.Evidence + suffix) }); out != nil {
			return out
		}
		return hits
	}
	if !p.Exposure.Enforcing() {
		return hits
	}
	// 目标是内网地址：说明已经过 DNAT，或本身就是东西向流量，按真实暴露处理
	if ev.DstIP == "" || geo.IsPrivate(ev.DstIP) {
		return hits
	}
	if _, ok := p.Exposure.Lookup(ev.DstIP, ev.DstPort, ev.Proto); ok {
		return hits
	}
	out := rewriteProbes(hits, func(h *model.Hit) {
		h.TagOnly = true
		h.Severity = model.SevInfo
		h.Evidence = truncEvidence(h.Evidence + "；目标 " + ev.DstIP + ":" + strconv.Itoa(ev.DstPort) +
			" 未配置对外映射（DNAT），该端口没有对外服务，不计入攻击统计")
	})
	if out == nil {
		return hits
	}
	p.Exposure.AddMuted()
	return out
}

// bgScanHosts 是判定为互联网批量扫描的主机数：来源在窗口内探测同一端口的不同主机达到该数量。
const bgScanHosts = 5

// tuneFirewall 按证据调整防火墙命中的等级，让等级反映实际风险：
//   - 端口级暴力破解只看到连接次数。会话证据表明确实到达了服务时才按高危，否则保持中危；
//   - 外部来源批量探测多台主机的同一端口是互联网背景扫描，单次探测按低危。
//     到达了服务或端口确已对外发布的不降：真实服务被探测仍然值得关注。
func (p *Pipeline) tuneFirewall(ev *model.Event, hits []model.Hit, reach exposure.Verdict) []model.Hit {
	if ev.Kind != model.KindFirewall || len(hits) == 0 {
		return hits
	}
	var out []model.Hit
	edit := func(i int) *model.Hit {
		if out == nil {
			out = append([]model.Hit(nil), hits...)
		}
		return &out[i]
	}
	for i := range hits {
		h := &hits[i]
		if h.TagOnly {
			continue
		}
		switch {
		case h.RuleID == "bhv-fwbrute" && reach == exposure.ReachYes:
			edit(i).Severity = model.SevHigh
		case h.RuleID == "bhv-beacon" && p.Exposure != nil && p.Exposure.Own(ev.DstIP, ev.DstPort, ev.Proto):
			// 定时连接本单位自己对外发布的服务（如内部调用模型接口、监控探活）不是 C2 心跳
			e := edit(i)
			e.TagOnly = true
			e.Evidence = truncEvidence(e.Evidence + "；目的地址是本单位对外发布的服务（已登记或由会话证据识别），属于内部服务之间的定时调用，只打标签")
		case h.Category == detect.CatRiskService || h.Category == detect.CatIoT:
			if h.Severity <= model.SevLow || reach == exposure.ReachYes || p.Behavior == nil || detect.InternalSource(ev) {
				continue
			}
			if p.Exposure != nil {
				if _, published := p.Exposure.Lookup(ev.DstIP, ev.DstPort, ev.Proto); published {
					continue
				}
			}
			n := p.Behavior.SweepHosts(ev.SrcIP, ev.DstPort)
			if n < bgScanHosts {
				continue
			}
			e := edit(i)
			e.Severity = model.SevLow
			e.Evidence = truncEvidence(e.Evidence + "；同一来源已探测 " + strconv.Itoa(n) + " 台以上主机的该端口，属批量扫描，未发现到达服务的证据")
		}
	}
	if out == nil {
		return hits
	}
	return out
}

// reachOf 按会话证据判断一次放行的外部访问是否到达了服务。只看外部来源被放行的访问：
// 被拦截的访问已按拦截处理，内网来源属于东西向流量。
func (p *Pipeline) reachOf(ev *model.Event) (exposure.Verdict, string) {
	if !p.Exposure.ReachCheck() || ev.Action != model.ActionAllow || ev.SrcIP == "" || detect.InternalSource(ev) {
		return exposure.ReachUnknown, ""
	}
	return p.Exposure.Reach(ev)
}

// rewriteProbes 复制命中切片（不修改调用方的数据），对依赖「目标端口确有服务」的命中执行 fn；没有这类命中时返回 nil。
func rewriteProbes(hits []model.Hit, fn func(h *model.Hit)) []model.Hit {
	var out []model.Hit
	for i := range hits {
		if !exposureFilterable(hits[i]) {
			continue
		}
		if out == nil {
			out = append([]model.Hit(nil), hits...)
		}
		fn(&out[i])
	}
	return out
}

// rewriteSingleProbes 与 rewriteProbes 相同，但只处理单次的端口探测（不含端口级暴力破解等行为检测）。
func rewriteSingleProbes(hits []model.Hit, fn func(h *model.Hit)) []model.Hit {
	var out []model.Hit
	for i := range hits {
		if hits[i].Category != detect.CatRiskService && hits[i].Category != detect.CatIoT {
			continue
		}
		if out == nil {
			out = append([]model.Hit(nil), hits...)
		}
		fn(&out[i])
	}
	return out
}

// policyText 返回防火墙日志中命中的策略描述，例如「（策略：允许本地上外网）」。
func policyText(ev *model.Event) string {
	if ev.Policy == "" {
		return ""
	}
	return "（策略：" + ev.Policy + "）"
}

// exposureFilterable 判断命中是否依赖「目标端口确有服务」这一前提：只有端口探测与端口级
// 暴力破解会被未发布端口过滤；设备（IPS/IDS/WAF）明确判定的威胁、端口扫描、主机探测与
// 流量洪泛仍然告警——它们反映的是攻击者行为，与目标是否开放无关。
func exposureFilterable(h model.Hit) bool {
	switch h.Category {
	case detect.CatRiskService, detect.CatIoT:
		return true
	}
	return h.RuleID == "bhv-fwbrute"
}

// OnGeoUpdate 在在线溯源 / rDNS 完成后更新画像，并根据 rDNS 识别测绘机构与搜索引擎。
// 需在启动定位器前赋给 geo.Resolver.OnUpdate。
func (p *Pipeline) OnGeoUpdate(ip string, info *geo.Info) {
	p.Store.UpdateGeo(ip, info)
	if name := intel.ClassifyRDNS(info.RDNS); name != "" {
		tag := "网络空间测绘: " + name
		if intel.IsSearchEngine(name) {
			tag = "搜索引擎爬虫: " + name
		}
		p.Store.Tag(ip, tag, info.RDNS)
	}
	if info.Proxy {
		p.Store.Tag(ip, "代理/VPN出口", "")
	}
	if info.Hosting {
		p.Store.Tag(ip, "IDC/云主机", info.ISP)
	}
}

// learnIntranet 把出现在内部安全域、却不在已知内网段的来源地址交给自学习：同一网段多次出现后认定为内网，
// 立即按内部地址处理。见 learn.ObserveInternalZone。
func (p *Pipeline) learnIntranet(ev *model.Event) {
	if p.Learn == nil || ev.Kind != model.KindFirewall || !detect.InternalZone(ev.SrcZone) || ev.SrcIP == "" || geo.IsPrivate(ev.SrcIP) {
		return
	}
	pfx := p.Learn.ObserveInternalZone(ev.SrcIP, ev.SrcZone, ev.Time)
	if pfx == "" {
		return
	}
	geo.AddInternalNetworks([]string{pfx})
	log.Printf("[learn] 从防火墙日志识别内网网段 %s（来源安全域 %s）", pfx, ev.SrcZone)
	if p.OnIntranetLearned != nil {
		p.OnIntranetLearned(pfx)
	}
}

// reachedService 判断一个入站事件是否到达了业务（没有被拦住）：Web 请求被拒绝（403 / 444 / 429）、
// 防火墙丢弃或拒绝视为已拦截，其余（Web 正常响应、防火墙放行、认证尝试）视为到达。
func reachedService(ev *model.Event) bool {
	switch ev.Kind {
	case model.KindWeb:
		switch ev.Status {
		case 403, 444, 429, 0:
			return false
		}
		return true
	case model.KindFirewall:
		a := strings.ToLower(ev.Action)
		for _, w := range []string{"deny", "drop", "block", "reject", "discard"} {
			if strings.Contains(a, w) {
				return false
			}
		}
		return true
	}
	return true
}
