package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// AgentOptions 是执行代理的参数。
type AgentOptions struct {
	Server   string        // 平台地址，如 https://soc.example.com
	Token    string        // API 令牌（只读即可）
	Name     string        // 代理名称（默认主机名）
	Group    string        // 资产策略分组标签（如 prod-web / dmz-win）
	Version  string        // 程序版本
	Backends []Backend     // 执行方式
	Interval time.Duration // 拉取间隔（默认 30 秒，平台可以建议更长）
	State    string        // 最后一次成功名单的保存位置：重启后网络不通时先按它下发
	Client   *http.Client
	Now      func() time.Time
}

// Agent 是运行在被保护服务器上的执行代理。
type Agent struct {
	opt     AgentOptions
	items   []Entry // 最后一次成功拉取的名单
	version string  // 已下发的名单版本
	applied int
	lastErr string
	fimErr  atomic.Pointer[string] // 文件监控（另一个协程）最近一次上报失败的原因
}

// NewAgent 创建执行代理并读取上次保存的名单。
func NewAgent(opt AgentOptions) (*Agent, error) {
	u, err := url.Parse(strings.TrimRight(opt.Server, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("平台地址应为 http(s)://主机[:端口]，如 https://soc.example.com")
	}
	if opt.Token == "" {
		return nil, errors.New("缺少 API 令牌：在平台“系统管理 → API 令牌”中创建一个只读令牌")
	}
	if opt.Name == "" {
		opt.Name, _ = os.Hostname()
	}
	if !nameRe.MatchString(opt.Name) {
		return nil, ErrName
	}
	if opt.Interval <= 0 {
		opt.Interval = 30 * time.Second
	}
	if opt.Client == nil {
		opt.Client = &http.Client{Timeout: 20 * time.Second}
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	opt.Server = strings.TrimRight(opt.Server, "/")
	a := &Agent{opt: opt}
	if opt.State != "" {
		if data, err := os.ReadFile(opt.State); err == nil {
			var saved SyncResponse
			if json.Unmarshal(data, &saved) == nil {
				a.items = saved.Items
			}
		}
	}
	return a, nil
}

func (a *Agent) shield() []ShieldBackend {
	var out []ShieldBackend
	for _, b := range a.opt.Backends {
		if s, ok := b.(ShieldBackend); ok {
			out = append(out, s)
		}
	}
	return out
}

func (a *Agent) backends() string {
	names := make([]string, 0, len(a.opt.Backends))
	for _, b := range a.opt.Backends {
		names = append(names, b.Name())
	}
	return strings.Join(names, ",")
}

// Fetch 拉取一次名单，同时上报当前状态。
func (a *Agent) Fetch(ctx context.Context) (*SyncResponse, error) {
	q := url.Values{}
	q.Set("name", a.opt.Name)
	q.Set("version", a.opt.Version)
	q.Set("backends", a.backends())
	q.Set("applied", strconv.Itoa(a.applied))
	q.Set("list", a.version)
	q.Set("os", runtime.GOOS)
	q.Set("arch", runtime.GOARCH)
	q.Set("cpus", strconv.Itoa(runtime.NumCPU()))
	if a.opt.Group != "" {
		q.Set("group", a.opt.Group)
	}
	if a.shield() != nil {
		q.Set("shield", "1")
	}
	errs := a.lastErr
	if fe := a.fimErr.Load(); fe != nil {
		errs = strings.TrimPrefix(errs+"；"+*fe, "；")
	}
	if errs != "" {
		q.Set("error", clean(errs, 300))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.opt.Server+"/api/guard/sync?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.opt.Token)
	req.Header.Set("Accept", "application/json")
	resp, err := a.opt.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(body, &e)
		if e.Error == "" {
			e.Error = clean(string(body), 200)
		}
		return nil, fmt.Errorf("平台返回 HTTP %d：%s", resp.StatusCode, e.Error)
	}
	var res SyncResponse
	if err := json.Unmarshal(body, &res); err != nil {
		return nil, fmt.Errorf("无法解析平台的响应: %w", err)
	}
	return &res, nil
}

// Apply 把名单下发到全部执行方式。任一方式失败都返回错误（其他方式照常下发）。
func (a *Agent) Apply(ctx context.Context, items []Entry) error {
	v4, v6 := live(items, a.opt.Now())
	var errs []string
	for _, b := range a.opt.Backends {
		if err := b.Apply(ctx, v4, v6); err != nil {
			errs = append(errs, b.Name()+": "+err.Error())
		}
	}
	a.applied = len(v4) + len(v6)
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "；"))
	}
	return nil
}

// Once 拉取并下发一次；拉取失败时按最后一次成功的名单下发（其中到期的地址会被移除）。
func (a *Agent) Once(ctx context.Context) (time.Duration, error) {
	wait := a.opt.Interval
	res, err := a.Fetch(ctx)
	if err != nil {
		a.lastErr = err.Error()
		// 平台不可达：保持最后一次的名单，只移除其中已到期的地址
		if aerr := a.Apply(ctx, a.items); aerr != nil {
			a.lastErr += "；" + aerr.Error()
		}
		return wait, err
	}
	if res.Interval > 0 {
		if s := time.Duration(res.Interval) * time.Second; s > wait {
			wait = s
		}
	}
	a.items = res.Items
	err = a.Apply(ctx, res.Items)
	for _, s := range a.shield() {
		if serr := s.ApplyShield(ctx, res.Shield); serr != nil {
			err = errors.Join(err, errors.New("shield: "+serr.Error()))
		}
	}
	if err != nil {
		a.lastErr = err.Error()
		return wait, err
	}
	a.lastErr = ""
	if res.Version != a.version {
		log.Printf("[guard] 已下发 %d 个地址（名单版本 %s）", a.applied, res.Version)
	}
	a.version = res.Version
	if a.opt.State != "" {
		if data, err := json.Marshal(res); err == nil {
			os.MkdirAll(filepath.Dir(a.opt.State), 0o700)
			if os.WriteFile(a.opt.State+".tmp", data, 0o600) == nil {
				os.Rename(a.opt.State+".tmp", a.opt.State)
			}
		}
	}
	return wait, nil
}

// Run 循环拉取与下发，直到 ctx 结束。
func (a *Agent) Run(ctx context.Context) {
	failures := 0
	for {
		wait, err := a.Once(ctx)
		if err != nil {
			failures++
			if failures == 1 || failures%20 == 0 {
				log.Printf("[guard] %v（保持最后一次的名单，%s 后重试）", err, wait)
			}
		} else if failures > 0 {
			log.Printf("[guard] 已恢复与平台的同步")
			failures = 0
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
