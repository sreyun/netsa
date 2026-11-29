package ingest

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"netsa/internal/config"
	"netsa/internal/model"
)

// 1Panel 布局：一个数据源覆盖所有站点，站点名取自目录名；启动后新建的站点自动开始跟踪并从头读取，不需要改配置、重启。
func TestHostFromPathNewSite(t *testing.T) {
	dir := t.TempDir()
	site := func(host string) string {
		p := filepath.Join(dir, "sites", host, "log", "access.log")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	a := site("a.example.com")
	appendFile(t, a, 0, 2) // 启动前已有的内容：from_beginning 为 false，不读
	m := NewManager(100)
	m.rescan = 200 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sc := config.SourceConfig{Name: "1panel", Type: "nginx", Paths: []string{filepath.Join(dir, "sites", "{host}", "log", "access.log")}}
	if err := m.StartSource(ctx, sc); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond) // 等跟踪协程定位到文件末尾
	appendFile(t, a, 2, 3)
	ev := collect(t, m.Out, 1)[0]
	if ev.Host != "a.example.com" || ev.Source != "1panel:a.example.com/access.log" || ev.URI != "/p2" {
		t.Fatalf("已有站点: host=%q source=%q uri=%q", ev.Host, ev.Source, ev.URI)
	}

	b := site("shop.example.org") // 启动后在面板中新建的站点
	appendFile(t, b, 10, 12)
	evs := collect(t, m.Out, 2)
	if evs[0].Host != "shop.example.org" || evs[0].Source != "1panel:shop.example.org/access.log" || evs[0].URI != "/p10" {
		t.Fatalf("新站点应从头读取并带上站点名: host=%q source=%q uri=%q", evs[0].Host, evs[0].Source, evs[0].URI)
	}
	groups := map[string]bool{}
	for _, st := range m.Stats() {
		groups[st.Group] = true
	}
	if len(m.Stats()) != 2 || len(groups) != 1 || !groups["1panel"] {
		t.Fatalf("两个站点同属数据源 1panel 一组: %+v", m.Stats())
	}

	// 日志自带 $host 时以日志为准
	f, err := os.OpenFile(b, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`198.51.100.9 - - [22/Oct/2026:10:15:01 +0800] "GET /h HTTP/1.1" 200 5 "-" "ua" "-" 0.001 api.example.org` + "\n")
	f.Close()
	if ev := collect(t, m.Out, 1)[0]; ev.Host != "api.example.org" {
		t.Fatalf("日志中的 $host 优先: %q", ev.Host)
	}
}

// 宝塔布局：访问日志 a.com.log 与错误日志 a.com.error.log 在同一目录。两条路径都能匹配错误日志，
// 取更具体的 {host}.error.log，站点名是 a.com 而不是 a.com.error，与路径的书写顺序无关。
func TestHostFromPathMostSpecific(t *testing.T) {
	dir := t.TempDir()
	appendFile(t, filepath.Join(dir, "a.com.log"), 0, 1)
	appendFile(t, filepath.Join(dir, "a.com.error.log"), 1, 2)
	appendFile(t, filepath.Join(dir, "default.txt"), 2, 3) // 不匹配
	m := NewManager(100)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sc := config.SourceConfig{Name: "bt", Type: "nginx", FromBeginning: true,
		Paths: []string{filepath.Join(dir, "{host}.log"), filepath.Join(dir, "{host}.error.log")}}
	if err := m.StartSource(ctx, sc); err != nil {
		t.Fatal(err)
	}
	got := map[string]*model.Event{}
	for _, ev := range collect(t, m.Out, 2) {
		got[ev.URI] = ev
	}
	if ev := got["/p0"]; ev == nil || ev.Host != "a.com" || ev.Source != "bt:a.com.log" {
		t.Fatalf("访问日志: %+v", ev)
	}
	if ev := got["/p1"]; ev == nil || ev.Host != "a.com" || ev.Source != "bt:a.com.error.log" {
		t.Fatalf("错误日志的站点名: %+v", ev)
	}
	if n := len(m.Stats()); n != 2 {
		t.Fatalf("应跟踪 2 个文件: %d", n)
	}
}

// 不含 {host} 的配置保持原样：静态 host、数据源名称（多个文件时为 名称:文件名）不变。
func TestStaticHostUnchanged(t *testing.T) {
	dir := t.TempDir()
	appendFile(t, filepath.Join(dir, "x-access.log"), 0, 1)
	m := NewManager(100)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sc := config.SourceConfig{Name: "web", Type: "nginx", FromBeginning: true, Host: "www.example.com",
		Paths: []string{filepath.Join(dir, "*access*.log")}}
	if err := m.StartSource(ctx, sc); err != nil {
		t.Fatal(err)
	}
	if ev := collect(t, m.Out, 1)[0]; ev.Host != "www.example.com" || ev.Source != "web:x-access.log" {
		t.Fatalf("host=%q source=%q", ev.Host, ev.Source)
	}
}

func TestHostFileName(t *testing.T) {
	for _, c := range []struct{ path, host, want string }{
		{"/logs/sites/a.com/log/access.log", "a.com", "a.com/access.log"},
		{"/www/wwwlogs/a.com.error.log", "a.com", "a.com.error.log"},
		{"/logs/x.log", "", "x.log"},
	} {
		if got := hostFileName(filepath.FromSlash(c.path), c.host); got != c.want {
			t.Errorf("%s: %q，应为 %q", c.path, got, c.want)
		}
	}
}
