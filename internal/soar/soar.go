// Package soar 实现可视化编排的动态自动化安全编排响应引擎（SOAR）与云防火墙/身份/K8s/IPS 连接器。
// 所有页面创建的剧本与连接器凭据均以 0600 权限落盘于状态目录，对外查询严格脱敏绝不回显密钥，
// 全部出站 HTTP 调用统一经 internal/safe 校验以防云元数据 SSRF。
package soar

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netsa/internal/model"
	"netsa/internal/safe"
)

const (
	maxPlaybooks  = 100
	maxRunHistory = 200
)

var idRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// Trigger 定义剧本触发条件。
type Trigger struct {
	MinSeverity string   `json:"min_severity"`          // medium | high | critical
	Categories  []string `json:"categories,omitempty"`  // 为空表示不限分类
	OnlyProven  bool     `json:"only_proven,omitempty"` // 仅当存在实锤/疑似成功证据时触发
	OnlyAIRisk  bool     `json:"only_ai_risk,omitempty"`
}

// Action 定义编排步骤中的单个动作节点。
type Action struct {
	Type     string `json:"type"`               // block_ip | cloud_waf_block | identity_revoke | k8s_isolate | im_notify | assign_incident
	Vendor   string `json:"vendor,omitempty"`   // aliyun | tencent | huawei | cloudflare | generic | ad_oidc | k8s
	Endpoint string `json:"endpoint,omitempty"` // 外部 Webhook / 云 API 网关地址（严格经 safe.CheckHost SSRF 校验）
	Secret   string `json:"secret,omitempty"`   // Bearer Token 或 HMAC 签名密钥（仅写不回显）
	HasSec   bool   `json:"has_secret,omitempty"`
	Target   string `json:"target,omitempty"` // 可选固定参数，如指派负责人或 K8s 命名空间
	TTLHours int    `json:"ttl_hours,omitempty"`
	Note     string `json:"note,omitempty"`
}

// Playbook 是一条可在控制台可视化创建与启停的动态 SOAR 响应剧本。
type Playbook struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Description     string    `json:"description,omitempty"`
	Enabled         bool      `json:"enabled"`
	RequireApproval bool      `json:"require_approval,omitempty"` // true 时仅提交待审批/观察或推送审批卡片
	CooldownMinutes int       `json:"cooldown_minutes,omitempty"` // 同一目标冷却窗口，默认 30 分钟
	Trigger         Trigger   `json:"trigger"`
	Actions         []Action  `json:"actions"`
	UpdatedAt       time.Time `json:"updated_at,omitzero"`
	UpdatedBy       string    `json:"updated_by,omitempty"`
}

// StepResult 记录单个连接器动作的执行明细。
type StepResult struct {
	Type       string `json:"type"`
	Vendor     string `json:"vendor,omitempty"`
	Status     string `json:"status"` // ok | dry_run | error | skipped
	Detail     string `json:"detail"`
	DurationMS int64  `json:"duration_ms"`
}

// RunRecord 记录一次 SOAR 剧本的完整编排执行轨迹。
type RunRecord struct {
	ID           uint64       `json:"id"`
	PlaybookID   string       `json:"playbook_id"`
	PlaybookName string       `json:"playbook_name"`
	Time         time.Time    `json:"time"`
	TriggerMode  string       `json:"trigger_mode"` // auto | manual | dry_run
	Actor        string       `json:"actor"`
	TargetIP     string       `json:"target_ip,omitempty"`
	TargetUser   string       `json:"target_user,omitempty"`
	IncidentID   uint64       `json:"incident_id,omitempty"`
	Status       string       `json:"status"` // success | partial | failed | dry_run
	Steps        []StepResult `json:"steps"`
}

// EventContext 是传递给 SOAR 引擎的触发上下文。
type EventContext struct {
	IncidentID uint64
	IP         string
	User       string
	Target     string
	Title      string
	Category   string
	Severity   model.Severity
	Proven     bool
	IsAIRisk   bool
	Evidence   string
}

// Hooks 注入平台内部执行能力（封禁、IM 通知、事件更新）。
type Hooks struct {
	RequestBlock   func(ip, reason string, ttlHours int, incidentID uint64, requireApproval bool, actor string) (string, error)
	NotifyIM       func(title, detail, ip string, sev model.Severity, incidentID uint64) error
	AssignIncident func(incidentID uint64, assignee, note, actor string) error
}

// Engine 是动态 SOAR 编排与连接器执行引擎。
type Engine struct {
	mu       sync.RWMutex
	path     string
	books    []Playbook
	runs     []RunRecord
	cooldown map[string]time.Time
	hooks    Hooks
	client   *http.Client
	seq      atomic.Uint64
	queue    chan EventContext
}

// ConnectorMeta 描述内置支持的 SOAR 连接器目录（供前端可视化编排器下拉选择）。
type ConnectorMeta struct {
	Type    string   `json:"type"`
	Name    string   `json:"name"`
	Summary string   `json:"summary"`
	Vendors []string `json:"vendors,omitempty"`
}

// ConnectorCatalog 返回所有内置连接器元数据。
func ConnectorCatalog() []ConnectorMeta {
	return []ConnectorMeta{
		{Type: "block_ip", Name: "NETSA 联动 IPS 封禁", Summary: "下发至 nftables / ipset / winfw / OpenResty / Suricata / EDL 封禁名单"},
		{Type: "cloud_waf_block", Name: "云防火墙 / 云 WAF 联动阻断", Summary: "推送攻击源 IP 至阿里云 WAF、腾讯云 EdgeOne、华为云 WAF、Cloudflare 或通用防火墙 Webhook", Vendors: []string{"aliyun", "tencent", "huawei", "cloudflare", "generic"}},
		{Type: "identity_revoke", Name: "身份与账号应急熔断", Summary: "调用企业 IdP / OIDC / AD 网关 Webhook 吊销失陷会话或冻结异常账号", Vendors: []string{"ad_oidc", "generic"}},
		{Type: "k8s_isolate", Name: "Kubernetes Pod 网络隔离", Summary: "生成并推送默认拒绝 NetworkPolicy 隔离疑似失陷容器负载", Vendors: []string{"k8s", "generic"}},
		{Type: "im_notify", Name: "IM 战情群告警卡片", Summary: "经钉钉 / 企业微信 / 飞书机器人推送带处置上下文的高优通知"},
		{Type: "assign_incident", Name: "事件自动分派与状态推进", Summary: "自动指派责任人、流转为处置中并写入标准化处置记录"},
	}
}

// New 创建 SOAR 引擎；stateDir 非空时自动加载 soar-playbooks.json。
func New(stateDir string, hooks Hooks) *Engine {
	p := ""
	if stateDir != "" {
		p = filepath.Join(stateDir, "soar-playbooks.json")
	}
	e := &Engine{
		path:     p,
		cooldown: map[string]time.Time{},
		hooks:    hooks,
		client:   safe.HTTPClient(10 * time.Second),
		queue:    make(chan EventContext, 512),
	}
	if p != "" {
		_ = e.load()
	}
	return e
}

func (e *Engine) load() error {
	b, err := os.ReadFile(e.path)
	if err != nil {
		return err
	}
	var list []Playbook
	if err := json.Unmarshal(b, &list); err != nil {
		return err
	}
	e.mu.Lock()
	e.books = list
	e.mu.Unlock()
	return nil
}

func (e *Engine) saveLocked() error {
	if e.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(e.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(e.books, "", "  ")
	if err != nil {
		return err
	}
	tmp := e.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, e.path)
}

// List 返回所有剧本（严格清除 Secret 仅保留 HasSec 标记）与最近执行记录。
func (e *Engine) List() ([]Playbook, []RunRecord) {
	if e == nil {
		return nil, nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	books := make([]Playbook, len(e.books))
	for i, b := range e.books {
		cp := b
		cp.Trigger.Categories = append([]string(nil), b.Trigger.Categories...)
		cp.Actions = make([]Action, len(b.Actions))
		for j, a := range b.Actions {
			a.HasSec = a.Secret != ""
			a.Secret = ""
			cp.Actions[j] = a
		}
		books[i] = cp
	}
	runs := make([]RunRecord, len(e.runs))
	for i := range e.runs {
		runs[i] = e.runs[len(e.runs)-1-i]
	}
	return books, runs
}

// ValidatePlaybook 校验剧本语法与连接器地址（严防云元数据 SSRF）。
func ValidatePlaybook(pb *Playbook) error {
	pb.ID = strings.TrimSpace(pb.ID)
	pb.Name = strings.TrimSpace(pb.Name)
	if !idRe.MatchString(pb.ID) {
		return errors.New("剧本 ID 只能包含字母、数字、下划线、点、短横线，最长 64 字符")
	}
	if pb.Name == "" || len([]rune(pb.Name)) > 80 {
		return errors.New("请填写 1~80 字的剧本名称")
	}
	if len(pb.Actions) == 0 || len(pb.Actions) > 12 {
		return errors.New("每个剧本需配置 1~12 个联动动作")
	}
	if pb.Trigger.MinSeverity == "" {
		pb.Trigger.MinSeverity = "high"
	}
	switch strings.ToLower(pb.Trigger.MinSeverity) {
	case "low", "medium", "high", "critical":
		pb.Trigger.MinSeverity = strings.ToLower(pb.Trigger.MinSeverity)
	default:
		return fmt.Errorf("无效的最低等级 %q", pb.Trigger.MinSeverity)
	}
	if pb.CooldownMinutes <= 0 {
		pb.CooldownMinutes = 30
	}
	if pb.CooldownMinutes > 24*60 {
		pb.CooldownMinutes = 24 * 60
	}
	for i := range pb.Actions {
		a := &pb.Actions[i]
		a.Type = strings.ToLower(strings.TrimSpace(a.Type))
		a.Endpoint = strings.TrimSpace(a.Endpoint)
		switch a.Type {
		case "block_ip", "im_notify", "assign_incident":
		case "cloud_waf_block", "identity_revoke", "k8s_isolate":
			if a.Endpoint == "" {
				return fmt.Errorf("动作 #%d（%s）缺少外部连接器地址", i+1, a.Type)
			}
			u, err := url.Parse(a.Endpoint)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
				return fmt.Errorf("动作 #%d 连接器地址必须为 http(s)://", i+1)
			}
			if err := safe.CheckHost(u.Hostname()); err != nil {
				return fmt.Errorf("动作 #%d 连接器地址被安全策略拒绝: %w", i+1, err)
			}
		default:
			return fmt.Errorf("不支持的动作类型 %q", a.Type)
		}
	}
	return nil
}

// Upsert 新增或更新一条动态 SOAR 剧本（留空 Secret 时保留旧密钥）。
func (e *Engine) Upsert(pb Playbook, actor string) (Playbook, error) {
	if err := ValidatePlaybook(&pb); err != nil {
		return Playbook{}, err
	}
	pb.UpdatedAt = time.Now()
	pb.UpdatedBy = actor

	e.mu.Lock()
	defer e.mu.Unlock()
	idx := -1
	for i := range e.books {
		if e.books[i].ID == pb.ID {
			idx = i
			break
		}
	}
	if idx < 0 && len(e.books) >= maxPlaybooks {
		return Playbook{}, fmt.Errorf("SOAR 剧本数量已达上限（%d）", maxPlaybooks)
	}
	if idx >= 0 {
		prev := e.books[idx]
		// 保留未重新输入的密钥
		for i := range pb.Actions {
			if pb.Actions[i].Secret == "" && i < len(prev.Actions) && prev.Actions[i].Type == pb.Actions[i].Type && prev.Actions[i].Endpoint == pb.Actions[i].Endpoint {
				pb.Actions[i].Secret = prev.Actions[i].Secret
			}
		}
		e.books[idx] = pb
	} else {
		e.books = append(e.books, pb)
		sort.Slice(e.books, func(i, j int) bool { return e.books[i].ID < e.books[j].ID })
	}
	if err := e.saveLocked(); err != nil {
		return Playbook{}, err
	}
	cp := pb
	cp.Actions = append([]Action(nil), pb.Actions...)
	for i := range cp.Actions {
		cp.Actions[i].HasSec = cp.Actions[i].Secret != ""
		cp.Actions[i].Secret = ""
	}
	return cp, nil
}

// Delete 删除指定 SOAR 剧本。
func (e *Engine) Delete(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	next := make([]Playbook, 0, len(e.books))
	found := false
	for _, b := range e.books {
		if b.ID == id {
			found = true
			continue
		}
		next = append(next, b)
	}
	if !found {
		return errors.New("SOAR 剧本不存在")
	}
	e.books = next
	return e.saveLocked()
}

// Enqueue 将实时告警投递到异步 SOAR 编排队列（永不阻塞检测主流水线）。
func (e *Engine) Enqueue(ev EventContext) {
	if e == nil {
		return
	}
	select {
	case e.queue <- ev:
	default:
	}
}

// Start 启动后台异步编排消费协程。
func (e *Engine) Start(ctx context.Context) {
	if e == nil {
		return
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case ev := <-e.queue:
				e.Dispatch(ctx, ev)
			}
		}
	}()
}

// Dispatch 匹配所有启用的剧本并在冷却窗口外执行编排动作。
func (e *Engine) Dispatch(ctx context.Context, ev EventContext) []RunRecord {
	if e == nil {
		return nil
	}
	e.mu.RLock()
	var matched []Playbook
	for _, b := range e.books {
		if b.Enabled && matchesTrigger(b.Trigger, ev) {
			matched = append(matched, b)
		}
	}
	e.mu.RUnlock()

	var out []RunRecord
	now := time.Now()
	for _, pb := range matched {
		cdKey := pb.ID + "|" + ev.IP + "|" + ev.User
		cdDur := time.Duration(pb.CooldownMinutes) * time.Minute
		if cdDur <= 0 {
			cdDur = 30 * time.Minute
		}
		e.mu.Lock()
		if last, ok := e.cooldown[cdKey]; ok && now.Sub(last) < cdDur {
			e.mu.Unlock()
			continue
		}
		if len(e.cooldown) > 4096 {
			for k, t := range e.cooldown {
				if now.Sub(t) > 2*time.Hour {
					delete(e.cooldown, k)
				}
			}
		}
		e.cooldown[cdKey] = now
		e.mu.Unlock()

		rec := e.execPlaybook(ctx, pb, ev, "auto", "SOAR 引擎", false)
		out = append(out, rec)
	}
	return out
}

// RunManual 手动运行或模拟演练（dryRun=true）指定剧本。
func (e *Engine) RunManual(ctx context.Context, id string, ev EventContext, actor string, dryRun bool) (*RunRecord, error) {
	e.mu.RLock()
	var found *Playbook
	for i := range e.books {
		if e.books[i].ID == id {
			cp := e.books[i]
			found = &cp
			break
		}
	}
	e.mu.RUnlock()
	if found == nil {
		return nil, errors.New("SOAR 剧本不存在")
	}
	mode := "manual"
	if dryRun {
		mode = "dry_run"
	}
	rec := e.execPlaybook(ctx, *found, ev, mode, actor, dryRun)
	return &rec, nil
}

func matchesTrigger(tr Trigger, ev EventContext) bool {
	minSev := model.ParseSeverity(tr.MinSeverity)
	if ev.Severity < minSev {
		return false
	}
	if tr.OnlyProven && !ev.Proven {
		return false
	}
	if tr.OnlyAIRisk && !ev.IsAIRisk {
		return false
	}
	if len(tr.Categories) > 0 {
		ok := false
		for _, want := range tr.Categories {
			if strings.EqualFold(strings.TrimSpace(want), strings.TrimSpace(ev.Category)) || strings.Contains(strings.ToLower(ev.Category), strings.ToLower(strings.TrimSpace(want))) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func (e *Engine) execPlaybook(ctx context.Context, pb Playbook, ev EventContext, mode, actor string, dryRun bool) RunRecord {
	rec := RunRecord{
		ID:           e.seq.Add(1),
		PlaybookID:   pb.ID,
		PlaybookName: pb.Name,
		Time:         time.Now(),
		TriggerMode:  mode,
		Actor:        actor,
		TargetIP:     ev.IP,
		TargetUser:   ev.User,
		IncidentID:   ev.IncidentID,
	}
	okCnt, errCnt := 0, 0
	for _, a := range pb.Actions {
		t0 := time.Now()
		sr := e.execAction(ctx, pb, a, ev, actor, dryRun)
		sr.DurationMS = time.Since(t0).Milliseconds()
		if sr.Status == "error" {
			errCnt++
		} else {
			okCnt++
		}
		rec.Steps = append(rec.Steps, sr)
	}
	switch {
	case dryRun:
		rec.Status = "dry_run"
	case errCnt == 0:
		rec.Status = "success"
	case okCnt > 0:
		rec.Status = "partial"
	default:
		rec.Status = "failed"
	}
	e.mu.Lock()
	e.runs = append(e.runs, rec)
	if len(e.runs) > maxRunHistory {
		e.runs = e.runs[len(e.runs)-maxRunHistory:]
	}
	e.mu.Unlock()
	return rec
}

func (e *Engine) execAction(ctx context.Context, pb Playbook, a Action, ev EventContext, actor string, dryRun bool) StepResult {
	res := StepResult{Type: a.Type, Vendor: a.Vendor}
	if dryRun {
		res.Status = "dry_run"
		res.Detail = fmt.Sprintf("演练模式：将针对目标 IP=%q 账号=%q 执行 %s（%s）", ev.IP, ev.User, a.Type, a.Vendor)
		return res
	}
	switch a.Type {
	case "block_ip":
		if ev.IP == "" {
			res.Status, res.Detail = "skipped", "事件缺少来源 IP，跳过封禁"
			return res
		}
		if e.hooks.RequestBlock == nil {
			res.Status, res.Detail = "error", "未启用联动封禁模块"
			return res
		}
		ttl := a.TTLHours
		if ttl <= 0 {
			ttl = 24
		}
		reason := fmt.Sprintf("SOAR 剧本「%s」触发：%s", pb.Name, ev.Title)
		msg, err := e.hooks.RequestBlock(ev.IP, reason, ttl, ev.IncidentID, pb.RequireApproval, actor)
		if err != nil {
			res.Status, res.Detail = "error", err.Error()
		} else {
			res.Status, res.Detail = "ok", msg
		}
		return res

	case "im_notify":
		if e.hooks.NotifyIM == nil {
			res.Status, res.Detail = "skipped", "未配置 IM 机器人通知通道"
			return res
		}
		detail := fmt.Sprintf("SOAR 剧本「%s」触发联动响应｜目标=%s｜分类=%s｜证据=%s", pb.Name, ev.Target, ev.Category, ev.Evidence)
		if err := e.hooks.NotifyIM("SOAR 响应："+ev.Title, detail, ev.IP, ev.Severity, ev.IncidentID); err != nil {
			res.Status, res.Detail = "error", err.Error()
		} else {
			res.Status, res.Detail = "ok", "已推送 IM 告警卡片"
		}
		return res

	case "assign_incident":
		if ev.IncidentID == 0 || e.hooks.AssignIncident == nil {
			res.Status, res.Detail = "skipped", "无关联安全事件编号"
			return res
		}
		note := a.Note
		if note == "" {
			note = fmt.Sprintf("SOAR 剧本「%s」自动推进为处置中", pb.Name)
		}
		if err := e.hooks.AssignIncident(ev.IncidentID, a.Target, note, actor); err != nil {
			res.Status, res.Detail = "error", err.Error()
		} else {
			res.Status, res.Detail = "ok", "已更新事件负责人与处置记录"
		}
		return res

	case "cloud_waf_block", "identity_revoke", "k8s_isolate":
		payload := buildConnectorPayload(pb, a, ev)
		statusCode, err := e.postConnector(ctx, a.Endpoint, a.Secret, payload)
		if err != nil {
			res.Status, res.Detail = "error", err.Error()
		} else {
			res.Status, res.Detail = "ok", fmt.Sprintf("已推送至 %s 连接器（HTTP %d）", a.Vendor, statusCode)
		}
		return res
	}
	res.Status, res.Detail = "error", "未知连接器类型"
	return res
}

func buildConnectorPayload(pb Playbook, a Action, ev EventContext) map[string]any {
	base := map[string]any{
		"source":      "netsa-soar",
		"playbook_id": pb.ID,
		"playbook":    pb.Name,
		"action":      a.Type,
		"vendor":      a.Vendor,
		"timestamp":   time.Now().UTC().Format(time.RFC3339),
		"incident_id": ev.IncidentID,
		"ip":          ev.IP,
		"user":        ev.User,
		"target":      ev.Target,
		"category":    ev.Category,
		"severity":    ev.Severity.String(),
		"title":       ev.Title,
		"ttl_hours":   max(a.TTLHours, 24),
	}
	if a.Type == "k8s_isolate" {
		ns := sanitizeK8sLabel(a.Target, "default")
		lbl := sanitizeK8sLabel(ev.Target, sanitizeK8sLabel(ev.IP, "unknown"))
		base["network_policy"] = map[string]any{
			"apiVersion": "networking.k8s.io/v1",
			"kind":       "NetworkPolicy",
			"metadata": map[string]any{
				"name":      fmt.Sprintf("netsa-isolate-%d", time.Now().Unix()),
				"namespace": ns,
			},
			"spec": map[string]any{
				"podSelector": map[string]any{
					"matchLabels": map[string]any{"netsa.isolate.target": lbl},
				},
				"policyTypes": []string{"Ingress", "Egress"},
			},
		}
	}
	return base
}

var k8sLabelInvalidRe = regexp.MustCompile(`[^a-z0-9.-]+`)

// sanitizeK8sLabel 将任意主机名/路径/IP 清洗为严格符合 Kubernetes RFC 1123 规范的标签值（[a-z0-9][a-z0-9.-]{0,61}[a-z0-9]）。
func sanitizeK8sLabel(raw, fallback string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = k8sLabelInvalidRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-.")
	if len(s) > 63 {
		s = strings.Trim(s[:63], "-.")
	}
	if s == "" {
		return fallback
	}
	return s
}

func (e *Engine) postConnector(ctx context.Context, endpoint, secret string, payload map[string]any) (int, error) {
	raw, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "NETSA-SOAR/2.0")
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(raw)
		req.Header.Set("X-NETSA-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("连接器返回 HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}
