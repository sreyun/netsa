package guard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type call struct {
	stdin string
	args  []string
}

type fakeRunner struct {
	calls []call
	fail  func(args []string) bool
}

func (f *fakeRunner) run(_ context.Context, stdin string, name string, args ...string) (string, error) {
	all := append([]string{name}, args...)
	f.calls = append(f.calls, call{stdin, all})
	if f.fail != nil && f.fail(all) {
		return "", errors.New("failed")
	}
	return "", nil
}

func TestVersionAndLive(t *testing.T) {
	exp := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	a := []Entry{{"203.0.113.2", exp}, {"203.0.113.1", exp}}
	b := []Entry{{"203.0.113.1", exp}, {"203.0.113.2", exp}}
	if Version(a) != Version(b) || Version(a) == Version(a[:1]) {
		t.Fatal("版本应与顺序无关、随内容变化")
	}
	now := exp.Add(-time.Hour)
	v4, v6 := live([]Entry{{"203.0.113.2", exp}, {"2001:db8::1", exp}, {"203.0.113.3", now}, {"203.0.113.2", exp}, {"203.0.113.4", time.Time{}}}, now)
	if strings.Join(v4, ",") != "203.0.113.2,203.0.113.4" || strings.Join(v6, ",") != "2001:db8::1" {
		t.Fatalf("v4=%v v6=%v", v4, v6)
	}
}

func TestNFT(t *testing.T) {
	f := &fakeRunner{}
	n := &NFT{Run: f.run}
	if err := n.Apply(context.Background(), []string{"203.0.113.1"}, []string{"2001:db8::1"}); err != nil {
		t.Fatal(err)
	}
	s := f.calls[0].stdin
	for _, want := range []string{"add table inet netsa", "hook input priority -10", "hook forward priority -10", "ip saddr @block4 counter drop",
		"flush set inet netsa block4", "add element inet netsa block4 { 203.0.113.1 }", "add element inet netsa block6 { 2001:db8::1 }"} {
		if !strings.Contains(s, want) {
			t.Fatalf("缺少 %q:\n%s", want, s)
		}
	}
	if strings.Join(f.calls[0].args, " ") != "nft -f -" {
		t.Fatalf("命令: %v", f.calls[0].args)
	}
	// 之后只替换集合；失败（表被删掉）时重新建表
	f.fail = func([]string) bool { return len(f.calls) == 2 }
	if err := n.Apply(context.Background(), nil, nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.calls[1].stdin, "add table") || !strings.Contains(f.calls[2].stdin, "add table") || strings.Contains(f.calls[2].stdin, "add element") {
		t.Fatalf("重建: %q / %q", f.calls[1].stdin, f.calls[2].stdin)
	}
}

func TestIPSet(t *testing.T) {
	f := &fakeRunner{fail: func(a []string) bool { return a[1] == "-C" || (a[1] == "-I" && a[2] == "DOCKER-USER") }}
	s := &IPSet{Run: f.run, Rules: true}
	if err := s.Apply(context.Background(), []string{"203.0.113.1"}, nil); err != nil {
		t.Fatal(err)
	}
	r := f.calls[0].stdin
	for _, want := range []string{"create netsa4 hash:ip family inet -exist", "add netsa4-tmp 203.0.113.1", "swap netsa4-tmp netsa4", "destroy netsa4-tmp"} {
		if !strings.Contains(r, want) {
			t.Fatalf("缺少 %q:\n%s", want, r)
		}
	}
	inserted := 0
	for _, c := range f.calls {
		if c.args[1] == "-I" && c.args[2] == "INPUT" {
			inserted++
		}
	}
	if inserted != 2 { // iptables 与 ip6tables 各一条
		t.Fatalf("应插入 INPUT 规则: %v", f.calls)
	}
}

func TestNginxDeny(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "deny.conf")
	f := &fakeRunner{}
	n := &NginxDeny{Path: path, Run: f.run, Reload: []string{"docker", "exec", "openresty", "nginx", "-s", "reload"}}
	if err := n.Apply(context.Background(), []string{"203.0.113.1"}, []string{"2001:db8::1"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), "deny 203.0.113.1;\ndeny 2001:db8::1;\n") || len(f.calls) != 1 || f.calls[0].args[0] != "docker" {
		t.Fatalf("文件 %q 命令 %v", b, f.calls)
	}
	if err := n.Apply(context.Background(), []string{"203.0.113.1"}, []string{"2001:db8::1"}); err != nil || len(f.calls) != 1 {
		t.Fatal("内容没有变化时不重载")
	}
	f.fail = func([]string) bool { return true }
	if err := n.Apply(context.Background(), []string{"203.0.113.9"}, nil); err == nil {
		t.Fatal("重载失败应报错")
	}
	if b2, _ := os.ReadFile(path); string(b2) != string(b) {
		t.Fatal("重载失败应恢复原来的文件")
	}
}

// 执行代理：拉取名单并下发、上报状态；平台不可达时保持最后一次的名单（只移除到期的地址），重启后从保存的名单恢复。
func TestAgent(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	items := []Entry{{"203.0.113.1", now.Add(time.Hour)}, {"203.0.113.2", now.Add(time.Minute)}}
	var gotQuery, gotAuth string
	up := true
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery, gotAuth = r.URL.RawQuery, r.Header.Get("Authorization")
		if !up {
			http.Error(w, `{"error":"down"}`, http.StatusBadGateway)
			return
		}
		json.NewEncoder(w).Encode(SyncResponse{Version: Version(items), Items: items, Interval: 60})
	}))
	defer ts.Close()
	file := &File{Path: filepath.Join(t.TempDir(), "list.txt")}
	state := filepath.Join(t.TempDir(), "state.json")
	opt := AgentOptions{Server: ts.URL, Token: "tok", Name: "web-1", Version: "1.20.0", Backends: []Backend{file}, State: state, Now: func() time.Time { return now }}
	a, err := NewAgent(opt)
	if err != nil {
		t.Fatal(err)
	}
	wait, err := a.Once(context.Background())
	if err != nil || wait != 60*time.Second {
		t.Fatalf("同步: %v %s", err, wait)
	}
	if b, _ := os.ReadFile(file.Path); string(b) != "203.0.113.1\n203.0.113.2\n" {
		t.Fatalf("名单: %q", b)
	}
	if gotAuth != "Bearer tok" || !strings.Contains(gotQuery, "name=web-1") {
		t.Fatalf("请求: %s %s", gotAuth, gotQuery)
	}
	a.Once(context.Background()) // 第二次同步上报已下发的数量与版本
	if !strings.Contains(gotQuery, "applied=2") || !strings.Contains(gotQuery, "list="+Version(items)) {
		t.Fatalf("上报: %s", gotQuery)
	}

	// 平台不可达：保持名单，其中到期的地址移除；下次请求上报错误
	up = false
	now = now.Add(2 * time.Minute)
	if _, err := a.Once(context.Background()); err == nil {
		t.Fatal("平台不可达应报错")
	}
	if b, _ := os.ReadFile(file.Path); string(b) != "203.0.113.1\n" {
		t.Fatalf("保持的名单: %q", b)
	}
	a.Once(context.Background())
	if !strings.Contains(gotQuery, "error=") {
		t.Fatalf("应上报错误: %s", gotQuery)
	}

	// 重启后平台仍不可达：按保存的名单下发
	os.Remove(file.Path)
	a2, _ := NewAgent(opt)
	a2.Once(context.Background())
	if b, _ := os.ReadFile(file.Path); string(b) != "203.0.113.1\n" {
		t.Fatalf("重启后的名单: %q", b)
	}

	for _, bad := range []AgentOptions{{Server: "ftp://x", Token: "t", Backends: opt.Backends}, {Server: ts.URL, Backends: opt.Backends},
		{Server: ts.URL, Token: "t", Backends: opt.Backends, Name: "bad name"}} {
		if _, err := NewAgent(bad); err == nil {
			t.Fatalf("应拒绝: %+v", bad)
		}
	}
}

func TestRegistry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agents.json")
	r := NewRegistry(path)
	if err := r.Report(Status{Name: "bad name"}, "1.1.1.1", "u"); err == nil {
		t.Fatal("非法名称应拒绝")
	}
	if err := r.Report(Status{Name: "web-1", Version: "1.20.0", Backends: "nft", Applied: 3, Error: "line1\nline2"}, "10.0.0.5", "guard"); err != nil {
		t.Fatal(err)
	}
	l := r.List()
	if len(l) != 1 || l[0].Applied != 3 || l[0].Addr != "10.0.0.5" || strings.Contains(l[0].Error, "\n") || l[0].First.IsZero() {
		t.Fatalf("%+v", l)
	}
	r.Flush()
	if l2 := NewRegistry(path).List(); len(l2) != 1 || l2[0].Name != "web-1" {
		t.Fatalf("重新加载: %+v", l2)
	}
	if !r.Delete("web-1") || r.Delete("web-1") || len(r.List()) != 0 {
		t.Fatal("删除")
	}
	var nilr *Registry
	if nilr.Report(Status{Name: "x"}, "", "") != nil || nilr.List() != nil || nilr.Delete("x") {
		t.Fatal("nil 方法应安全")
	}
}

// shield 执行方式：写入模块与配置，版本不变时不重写；代理请求时附带 shield=1。
func TestShieldBackend(t *testing.T) {
	dir := t.TempDir()
	s := &Shield{Dir: dir}
	if err := s.ApplyShield(context.Background(), []byte(`{"version":"v1","mode":"observe","ips":[],"rules":[]}`)); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "netsa_shield.lua")); err != nil || !strings.Contains(string(b), "netsa-shield") {
		t.Fatalf("模块: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "netsa-shield.json")); !strings.Contains(string(b), `"v1"`) {
		t.Fatalf("配置: %s", b)
	}
	if s.ApplyShield(context.Background(), nil) == nil || s.ApplyShield(context.Background(), []byte(`{}`)) == nil {
		t.Fatal("空配置应报错")
	}
	var q string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q = r.URL.RawQuery
		json.NewEncoder(w).Encode(SyncResponse{Version: "x", Items: []Entry{}, Shield: json.RawMessage(`{"version":"v2","mode":"block","ips":[],"rules":[]}`)})
	}))
	defer ts.Close()
	a, err := NewAgent(AgentOptions{Server: ts.URL, Token: "t", Name: "w", Backends: []Backend{s}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(q, "shield=1") {
		t.Fatalf("应请求虚拟补丁配置: %s", q)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "netsa-shield.json")); !strings.Contains(string(b), `"v2"`) {
		t.Fatalf("配置应更新: %s", b)
	}
}

// 网站目录文件监控：第一次扫描只建立基线；之后新出现、被修改的脚本上报，带 WebShell 特征的附上特征；
// 非脚本文件与内容没变的文件不上报；重启后与保存的基线比较。
func TestFIM(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(t.TempDir(), "fim.json")
	os.WriteFile(filepath.Join(dir, "index.php"), []byte("<?php echo 'hi';"), 0o644)
	f, err := NewFIM(FIMOptions{Dirs: []string{dir}, State: state})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if ev := f.Scan(now); len(ev) != 0 {
		t.Fatalf("第一次扫描只建立基线: %+v", ev)
	}
	os.MkdirAll(filepath.Join(dir, "upload"), 0o755)
	os.WriteFile(filepath.Join(dir, "upload", "x.php"), []byte(`<?php @eval($_POST['a']);`), 0o644)
	os.WriteFile(filepath.Join(dir, "upload", "a.jpg"), []byte("img"), 0o644)
	os.WriteFile(filepath.Join(dir, "index.php"), []byte("<?php echo 'hello world';"), 0o644)
	ev := f.Scan(now)
	if len(ev) != 2 {
		t.Fatalf("应上报 2 个变化: %+v", ev)
	}
	byName := map[string]FileEvent{}
	for _, e := range ev {
		byName[filepath.Base(e.Path)] = e
	}
	if e := byName["x.php"]; e.Change != "created" || len(e.Markers) == 0 || e.SHA256 == "" {
		t.Fatalf("新脚本: %+v", e)
	}
	if e := byName["index.php"]; e.Change != "modified" || len(e.Markers) != 0 {
		t.Fatalf("被修改的脚本: %+v", e)
	}
	if ev := f.Scan(now); len(ev) != 0 {
		t.Fatalf("没有变化时不上报: %+v", ev)
	}
	// 重启后与保存的基线比较
	os.WriteFile(filepath.Join(dir, "new.jsp"), []byte(`<% Runtime.getRuntime().exec(request.getParameter("c")); %>`), 0o644)
	f2, _ := NewFIM(FIMOptions{Dirs: []string{dir}, State: state})
	ev = f2.Scan(now)
	if len(ev) != 1 || filepath.Base(ev[0].Path) != "new.jsp" || len(ev[0].Markers) == 0 {
		t.Fatalf("重启后的变化: %+v", ev)
	}
	if _, err := NewFIM(FIMOptions{Dirs: []string{filepath.Join(dir, "none")}}); err == nil {
		t.Fatal("不存在的目录应报错")
	}
	if m := Markers([]byte(`<?php echo "normal page"; $x = $_GET['id'];`)); len(m) != 0 {
		t.Fatalf("正常脚本不应命中特征: %v", m)
	}
}
