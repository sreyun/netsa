package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 面板类主机每个站点一个日志文件：paths 中的 {host} 按通配符匹配，匹配到的部分作为站点名。
func TestParseHostPath(t *testing.T) {
	cases := []struct {
		pattern, path, host string
	}{
		// 1Panel：站点目录名（网站代号，默认为主域名）
		{"/opt/1panel/apps/openresty/openresty/www/sites/{host}/log/access.log", "/opt/1panel/apps/openresty/openresty/www/sites/a.example.com/log/access.log", "a.example.com"},
		{"/logs/sites/{host}/log/access.log", "/logs/sites/b.org/log/access.log", "b.org"},
		{"/logs/sites/{host}/log/access.log", "/logs/sites/b.org/log/error.log", ""}, // 不是该模式匹配到的文件
		{"/logs/sites/{host}/log/access.log", "/logs/sites/b.org/x/log/access.log", ""},
		// 宝塔：文件名中的一段
		{"/www/wwwlogs/{host}.log", "/www/wwwlogs/a.com.log", "a.com"},
		{"/www/wwwlogs/{host}.error.log", "/www/wwwlogs/a.com.error.log", "a.com"},
		{"/www/wwwlogs/{host}-access_log", "/www/wwwlogs/shop.cn-access_log", "shop.cn"},
		{"/www/wwwlogs/{host}.log", "/www/wwwlogs/.log", ""}, // 站点名不能为空
		{"/www/wwwlogs/x-{host}.log", "/www/wwwlogs/y-a.com.log", ""},
		// 规范化：多余的分隔符、. 与 {host} 之前的 ..
		{"/www//wwwlogs/./{host}.log", "/www/wwwlogs/a.com.log", "a.com"},
		{"/www/tmp/../wwwlogs/{host}/x/../access.log", "/www/wwwlogs/a.com/access.log", "a.com"},
	}
	for _, c := range cases {
		hp, ok, err := ParseHostPath(c.pattern)
		if err != nil || !ok {
			t.Fatalf("%s: ok=%v err=%v", c.pattern, ok, err)
		}
		if got := hp.Host(c.path); got != c.host {
			t.Errorf("%s 匹配 %s: 站点名 %q，应为 %q", c.pattern, c.path, got, c.host)
		}
		if strings.Contains(hp.Glob, HostPlaceholder) || !strings.Contains(hp.Glob, "*") {
			t.Errorf("%s: 通配符模式 %q", c.pattern, hp.Glob)
		}
		if c.host != "" {
			if m, _ := filepath.Match(hp.Glob, filepath.Clean(c.path)); !m {
				t.Errorf("%s: 模式 %q 应匹配 %s", c.pattern, hp.Glob, c.path)
			}
		}
	}
	if _, ok, err := ParseHostPath("/var/log/nginx/*access*.log"); ok || err != nil {
		t.Fatalf("不含 {host} 的路径: ok=%v err=%v", ok, err)
	}
	a, _, _ := ParseHostPath("/www/wwwlogs/{host}.log")
	b, _, _ := ParseHostPath("/www/wwwlogs/{host}.error.log")
	if b.Literal <= a.Literal {
		t.Fatalf("{host}.error.log 应比 {host}.log 更具体: %d / %d", b.Literal, a.Literal)
	}
	for _, bad := range []string{
		"/logs/{host}/{host}.log",   // 只能出现一次
		"/www/wwwlogs/{host}-*.log", // 同一级还有通配符，站点名有歧义
		"/www/wwwlogs/?{host}.log",
		"/www/wwwlogs/{host}[0-9].log",
		"/logs/{host}/../access.log", // 规范化后 {host} 消失
		"/logs/[/{host}/access.log",  // 无效的通配符
	} {
		if _, _, err := ParseHostPath(bad); err == nil {
			t.Errorf("%s 应报错", bad)
		}
	}
}

func TestValidateHostPaths(t *testing.T) {
	ok := Default()
	ok.Sources = []SourceConfig{
		{Name: "1panel", Type: "nginx", Paths: []string{"/logs/sites/{host}/log/access.log"}},
		{Name: "bt", Type: "nginx", Paths: []string{"/www/wwwlogs/{host}.log", "/www/wwwlogs/{host}.error.log"}},
		{Name: "one", Type: "nginx", Paths: []string{"/var/log/nginx/access.log"}, Host: "www.example.com"},
	}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		src  SourceConfig
		want string
	}{
		{SourceConfig{Name: "x", Paths: []string{"/logs/sites/{host}/log/access.log"}, Host: "a.com"}, "不能同时使用"},
		{SourceConfig{Name: "x", Paths: []string{"/logs/sites/*/log/access.log"}, Host: "{dir}"}, "不支持占位符"},
		{SourceConfig{Name: "x", Paths: []string{"/www/wwwlogs/{host}-*.log"}}, "不能再含通配符"},
		{SourceConfig{Name: "x", Paths: []string{"/logs/{host}/{host}.log"}}, "只能出现一次"},
	} {
		cfg := Default()
		cfg.Sources = []SourceConfig{c.src}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v，应包含 %q", c.src, err, c.want)
		}
	}
}

// discover：可写成单个字符串或列表；未知类型、多个数据源同时使用、discover_root 单独使用时报错；没有名称时默认 sites。
func TestDiscoverConfig(t *testing.T) {
	f := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(f, []byte("sources:\n  - type: nginx\n    discover: auto\n"), 0o644)
	c, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	if s := c.Sources[0]; s.Name != "sites" || len(s.Discover) != 1 || s.Discover[0] != "auto" {
		t.Fatalf("%+v", s)
	}
	if k, _ := DiscoverKinds([]string{"auto", "nginx"}); strings.Join(k, ",") != "1panel,bt,nginxui,nginx" {
		t.Fatalf("auto 展开: %v", k)
	}
	if k, _ := DiscoverKinds([]string{"宝塔", "Nginx-UI", "openresty", "bt"}); strings.Join(k, ",") != "bt,nginxui,nginx" {
		t.Fatalf("别名与去重: %v", k)
	}
	os.WriteFile(f, []byte("sources:\n  - name: s\n    discover: 1panel, bt\n"), 0o644)
	if c, err := Load(f); err != nil || strings.Join(c.Sources[0].Discover, ",") != "1panel,bt" {
		t.Fatalf("逗号分隔: %v %v", c, err)
	}
	for _, c := range []struct {
		srcs []SourceConfig
		want string
	}{
		{[]SourceConfig{{Name: "a", Discover: StringList{"iis"}}}, "不支持"},
		{[]SourceConfig{{Name: "a", Discover: StringList{"bt"}}, {Name: "b", Discover: StringList{"nginx"}}}, "只能在一个数据源"},
		{[]SourceConfig{{Name: "a", Paths: []string{"/x.log"}, DiscoverRoot: "/host"}}, "discover_root"},
		{[]SourceConfig{{Name: "a"}}, "未配置 paths"},
	} {
		cfg := Default()
		cfg.Sources = c.srcs
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v，应包含 %q", c.srcs, err, c.want)
		}
	}
	// detect.whitelist 的写法同样在启动时校验
	cfg := Default()
	cfg.Detect.Whitelist = []string{"10.0.0.1-10.0.0.50", "2001:db8::/32", "172.16.*.*"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.Detect.Whitelist = []string{"10.0.0.0/7"}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "detect.whitelist[0]") {
		t.Fatalf("无效的白名单: %v", err)
	}
}
