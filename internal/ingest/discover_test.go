package ingest

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netsa/internal/config"
	"netsa/internal/model"
)

// writeTree 在 root 下按宿主机路径（/ 分隔）写入文件。
func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, content := range files {
		l := local(root, p)
		if err := os.MkdirAll(filepath.Dir(l), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(l, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// filesByHost 把发现的文件整理为 宿主机路径 → 站点名。
func filesByHost(root string, res Discovery) map[string]string {
	out := map[string]string{}
	for _, f := range res.Files() {
		rel, _ := filepath.Rel(root, f.Path)
		out["/"+filepath.ToSlash(rel)] = f.Host
	}
	return out
}

func sameMap(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func TestNginxTokens(t *testing.T) {
	conf := `# 注释 { ; }
log_format json escape=json '{"host":"$host","uri":"$uri"}';
location / { content_by_lua_block { ngx.say("}{") if a then b() end } }
access_log "/var/log/nginx/${host}.log" main; # 行尾注释
`
	var words []string
	for _, tk := range ngxTokens([]byte(conf)) {
		if tk.kind == 'w' {
			words = append(words, tk.s)
		} else {
			words = append(words, string(tk.kind))
		}
	}
	want := `log_format json escape=json {"host":"$host","uri":"$uri"} ; location / { content_by_lua_block { } } access_log /var/log/nginx/${host}.log main ;`
	if got := strings.Join(words, " "); got != want {
		t.Fatalf("\n得到 %s\n应为 %s", got, want)
	}
}

// nginx：按 nginx.conf 及 include 的配置找到每个 server 的日志与 server_name；stream 中的日志、off / syslog 不算；
// 日志路径中的 $host 视为站点名；多个站点共用的日志不带站点名并给出提示。
func TestDiscoverNginx(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"/etc/nginx/nginx.conf": `user www-data;
error_log /var/log/nginx/error.log warn;
events { worker_connections 1024; }
http {
    log_format main '{"t":"$time_iso8601"}';
    access_log /var/log/nginx/access.log main;
    include /etc/nginx/conf.d/*.conf;
    include sites-enabled/*;
}
stream { server { listen 53; access_log /var/log/nginx/stream.log; } }
`,
		"/etc/nginx/conf.d/a.conf": `server {
    listen 80;
    server_name a.example.com www.a.example.com;
    access_log /var/log/nginx/a.example.com.access.log;
    error_log  /var/log/nginx/a.example.com.error.log;
    location /x { content_by_lua_block { ngx.say("}") } }
}`,
		"/etc/nginx/sites-enabled/more": `server { server_name _; access_log /var/log/nginx/default.log; }
server { server_name "~^(?<sub>.+)\.b\.org$" *.b.org; location / { access_log logs/b.log; } }
server { server_name c.net; access_log /var/log/nginx/$host.access.log main; }
server { server_name d1.com; access_log /var/log/nginx/shared.log; }
server { server_name d2.com; access_log /var/log/nginx/shared.log; }
server { server_name off.com; access_log off; error_log syslog:server=10.0.0.1; access_log /var/log/$remote_addr.log; }
`,
		"/var/log/nginx/access.log":                 "",
		"/var/log/nginx/error.log":                  "",
		"/var/log/nginx/a.example.com.access.log":   "",
		"/var/log/nginx/a.example.com.error.log":    "",
		"/var/log/nginx/default.log":                "",
		"/etc/nginx/logs/b.log":                     "",
		"/var/log/nginx/c.net.access.log":           "",
		"/var/log/nginx/shared.log":                 "",
		"/var/log/nginx/stream.log":                 "",
		"/var/log/nginx/a.example.com.access.log.1": "", // 轮转后的旧文件不是配置中的日志
	})
	res := Discover([]string{config.DiscoverNginx}, root)
	want := map[string]string{
		"/var/log/nginx/error.log":                "",
		"/var/log/nginx/access.log":               "",
		"/var/log/nginx/a.example.com.access.log": "a.example.com",
		"/var/log/nginx/a.example.com.error.log":  "a.example.com",
		"/var/log/nginx/default.log":              "",
		"/etc/nginx/logs/b.log":                   "b.org", // 相对路径以安装前缀为准；只有通配符域名时去掉 *.
		"/var/log/nginx/c.net.access.log":         "c.net", // $host 视为站点名
		"/var/log/nginx/shared.log":               "",
	}
	if got := filesByHost(root, res); !sameMap(got, want) {
		t.Fatalf("\n得到 %v\n应为 %v", got, want)
	}
	if len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "2 个站点共用") {
		t.Fatalf("共用日志的提示: %v", res.Notes)
	}
	for _, l := range res.Logs {
		if l.Kind != config.DiscoverNginx || !strings.HasSuffix(filepath.ToSlash(l.From), "/etc/nginx/nginx.conf") {
			t.Fatalf("类型与依据: %+v", l)
		}
	}
}

// 1Panel：网站目录 sites/<网站代号>/log/ 下的访问与错误日志，代号即站点名。安装目录取自 1pctl 的 BASE_DIR，
// 容器中没有 1pctl 时也能找到装在 /opt/1panel/1panel、根目录下其他目录（/srv/1panel 等）的面板。
func TestDiscover1Panel(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"/opt/1panel/apps/openresty/openresty/www/sites/a.com/log/access.log": "",
		"/opt/1panel/apps/openresty/openresty/www/sites/a.com/log/error.log":  "",
		"/opt/1panel/apps/openresty/openresty/www/sites/a.com/index/x.html":   "",
		"/usr/local/bin/1pctl":                                               "#!/bin/bash\nBASE_DIR=/data\nORIGINAL_PORT=10086\n",
		"/data/1panel/www/sites/b.com/log/access.log":                        "",
		"/opt/1panel/1panel/www/sites/c.com/log/access.log":                  "", // 安装时填写了 /opt/1panel
		"/srv/1panel/apps/openresty/openresty/www/sites/e.com/log/error.log": "", // 根目录下其他目录
	})
	res := Discover([]string{config.Discover1Panel}, root)
	want := map[string]string{
		"/opt/1panel/apps/openresty/openresty/www/sites/a.com/log/access.log": "a.com",
		"/opt/1panel/apps/openresty/openresty/www/sites/a.com/log/error.log":  "a.com",
		"/data/1panel/www/sites/b.com/log/access.log":                         "b.com",
		"/opt/1panel/1panel/www/sites/c.com/log/access.log":                   "c.com",
		"/srv/1panel/apps/openresty/openresty/www/sites/e.com/log/error.log":  "e.com",
	}
	if got := filesByHost(root, res); !sameMap(got, want) {
		t.Fatalf("\n得到 %v\n应为 %v", got, want)
	}
}

// 宝塔：nginx 主配置 include 的站点配置、Apache 站点配置（只接入访问日志）。
func TestDiscoverBT(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"/www/server/nginx/conf/nginx.conf": `error_log /www/wwwlogs/nginx_error.log crit;
http {
    include /www/server/panel/vhost/nginx/*.conf;
    server { listen 888; server_name phpmyadmin; access_log /www/wwwlogs/access.log; }
}`,
		"/www/server/panel/vhost/nginx/a.com.conf": `server {
    listen 80;
    server_name a.com www.a.com;
    include /www/server/panel/vhost/rewrite/a.com.conf;
    access_log  /www/wwwlogs/a.com.log;
    error_log  /www/wwwlogs/a.com.error.log;
}`,
		"/www/server/panel/vhost/rewrite/a.com.conf": "location / { try_files $uri $uri/ /index.php; }\n",
		"/www/server/panel/vhost/apache/shop.cn.conf": `<VirtualHost *:80>
    ServerAdmin webmaster@example.com
    DocumentRoot "/www/wwwroot/shop.cn"
    ServerName 5f2a.shop.cn
    ServerAlias shop.cn www.shop.cn
    ErrorLog "/www/wwwlogs/shop.cn-error_log"
    CustomLog "/www/wwwlogs/shop.cn-access_log" combined
</VirtualHost>`,
		"/www/wwwlogs/nginx_error.log":    "",
		"/www/wwwlogs/access.log":         "",
		"/www/wwwlogs/a.com.log":          "",
		"/www/wwwlogs/a.com.error.log":    "",
		"/www/wwwlogs/shop.cn-access_log": "",
		"/www/wwwlogs/shop.cn-error_log":  "",
	})
	res := Discover([]string{config.DiscoverBT}, root)
	want := map[string]string{
		"/www/wwwlogs/nginx_error.log":    "",
		"/www/wwwlogs/access.log":         "phpmyadmin",
		"/www/wwwlogs/a.com.log":          "a.com",
		"/www/wwwlogs/a.com.error.log":    "a.com",
		"/www/wwwlogs/shop.cn-access_log": "5f2a.shop.cn",
	}
	if got := filesByHost(root, res); !sameMap(got, want) {
		t.Fatalf("\n得到 %v\n应为 %v", got, want)
	}
}

// 宝塔只挂载了日志目录：按文件名推断站点名，不属于站点的文件（access.log、nginx_error.log）不带站点名。
func TestDiscoverBTFallback(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"/www/wwwlogs/a.com.log":          "",
		"/www/wwwlogs/a.com.error.log":    "",
		"/www/wwwlogs/access.log":         "",
		"/www/wwwlogs/nginx_error.log":    "",
		"/www/wwwlogs/shop.cn-access_log": "",
		"/www/wwwlogs/shop.cn-error_log":  "", // Apache 错误日志无法解析，不接入
		"/www/wwwlogs/btwaf/a.com.log":    "",
	})
	res := Discover([]string{"bt"}, root)
	want := map[string]string{
		"/www/wwwlogs/a.com.log":          "a.com",
		"/www/wwwlogs/a.com.error.log":    "a.com",
		"/www/wwwlogs/access.log":         "",
		"/www/wwwlogs/nginx_error.log":    "",
		"/www/wwwlogs/shop.cn-access_log": "shop.cn",
	}
	if got := filesByHost(root, res); !sameMap(got, want) {
		t.Fatalf("\n得到 %v\n应为 %v", got, want)
	}
}

// Nginx UI：按 app.ini 的配置目录与日志路径；没有 app.ini 时按本机 nginx 的位置查找。
func TestDiscoverNginxUI(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"/usr/local/etc/nginx-ui/app.ini": "[app]\nPageSize = 10\n\n[nginx]\nAccessLogPath = /srv/logs/access.log\nErrorLogPath  = /srv/logs/error.log\nConfigDir     = /srv/nginx\n",
		"/srv/nginx/nginx.conf":           "http { include sites-enabled/*.conf; }",
		"/srv/nginx/sites-enabled/x.conf": "server { server_name x.org; access_log /srv/logs/x.org.log; }",
		"/srv/logs/access.log":            "",
		"/srv/logs/error.log":             "",
		"/srv/logs/x.org.log":             "",
	})
	res := Discover([]string{config.DiscoverNginxUI}, root)
	want := map[string]string{"/srv/logs/access.log": "", "/srv/logs/error.log": "", "/srv/logs/x.org.log": "x.org"}
	if got := filesByHost(root, res); !sameMap(got, want) {
		t.Fatalf("\n得到 %v\n应为 %v", got, want)
	}

	root2 := t.TempDir()
	writeTree(t, root2, map[string]string{
		"/etc/nginx/nginx.conf":   "http { server { server_name y.org; access_log /var/log/nginx/y.log; } }",
		"/var/log/nginx/y.log":    "",
		"/var/log/nginx/other.gz": "",
	})
	res = Discover([]string{config.DiscoverNginxUI}, root2)
	if got := filesByHost(root2, res); !sameMap(got, map[string]string{"/var/log/nginx/y.log": "y.org"}) || res.Logs[0].Kind != config.DiscoverNginxUI {
		t.Fatalf("没有 app.ini 时按 nginx 查找: %v %+v", got, res.Logs)
	}
}

// 什么都没找到、找到配置但日志目录没有挂载时给出说明（Docker 部署最常见的问题）。
func TestDiscoverHints(t *testing.T) {
	res := Discover([]string{config.Discover1Panel, config.DiscoverBT, config.DiscoverNginxUI, config.DiscoverNginx}, t.TempDir())
	if len(res.Logs) != 0 || !strings.Contains(summarizeDiscovery(res), "没有找到") {
		t.Fatalf("空目录: %+v", res)
	}
	root := t.TempDir()
	writeTree(t, root, map[string]string{"/etc/nginx/nginx.conf": "http { server { server_name a.com; access_log /var/log/nginx/a.log; } }"})
	res = Discover([]string{config.DiscoverNginx}, root)
	if len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "本机都不存在") || !strings.Contains(summarizeDiscovery(res), "1 个站点") {
		t.Fatalf("日志目录未挂载的提示: %+v / %s", res.Notes, summarizeDiscovery(res))
	}
}

func TestGuessHost(t *testing.T) {
	for base, want := range map[string]string{
		"a.com.log":               "a.com",
		"a.com.access.log":        "a.com",
		"a.com.error.log":         "a.com",
		"a.com-access.log":        "a.com",
		"a.com_error.log":         "a.com",
		"access_a.com.log":        "a.com",
		"Shop.CN-access_log":      "shop.cn",
		"a.com-ssl-access.log":    "a.com",
		"access.log":              "",
		"error.log":               "",
		"nginx_error.log":         "",
		"default.access.log":      "",
		"proxy-host-1_access.log": "",
		"10.0.0.5.log":            "10.0.0.5",
	} {
		if got := guessHost(base); got != want {
			t.Errorf("%s: %q，应为 %q", base, got, want)
		}
	}
}

func TestPickServerName(t *testing.T) {
	for _, c := range []struct {
		names []string
		want  string
	}{
		{[]string{"a.com", "www.a.com"}, "a.com"},
		{[]string{"_"}, ""},
		{[]string{"~^www\\d+\\.b\\.org$", "*.b.org"}, "b.org"},
		{[]string{".c.net"}, "c.net"},
		{[]string{"*.d.io", "d.io"}, "d.io"},
		{[]string{"E.COM:8080"}, "e.com"},
		{[]string{"www.f.*", "$hostname"}, ""},
	} {
		if got := pickServerName(c.names); got != c.want {
			t.Errorf("%v: %q，应为 %q", c.names, got, c.want)
		}
	}
}

// 实时：宝塔新建站点后（新增站点配置与日志）最迟一次重新查找后自动接入、从头读取并带上站点名；
// 已由明确配置的数据源读取的文件，自动发现不重复读取。
func TestStartSourceDiscover(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"/www/server/panel/vhost/nginx/a.com.conf": "server { server_name a.com; access_log /www/wwwlogs/a.com.log; }",
		"/www/server/panel/vhost/nginx/c.cn.conf":  "server { server_name c.cn; access_log /www/wwwlogs/c.cn.log; }",
		"/www/wwwlogs/.keep":                       "",
	})
	aLog := local(root, "/www/wwwlogs/a.com.log")
	appendFile(t, aLog, 0, 2)
	appendFile(t, local(root, "/www/wwwlogs/c.cn.log"), 2, 3)
	m := NewManager(100)
	m.rescan = 100 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// 明确配置的数据源先启动（与 serve 的顺序一致）
	if err := m.StartSource(ctx, config.SourceConfig{Name: "static", Type: "nginx", FromBeginning: true, Paths: []string{aLog}}); err != nil {
		t.Fatal(err)
	}
	sc := config.SourceConfig{Name: "sites", Type: "nginx", FromBeginning: true, Discover: config.StringList{"bt"}, DiscoverRoot: root}
	if err := m.StartSource(ctx, sc); err != nil {
		t.Fatal(err)
	}
	got := map[string]*model.Event{}
	for _, ev := range collect(t, m.Out, 3) {
		got[ev.URI] = ev
	}
	if ev := got["/p0"]; ev == nil || ev.Source != "static" {
		t.Fatalf("a.com.log 应只由明确配置的数据源读取: %+v", ev)
	}
	if ev := got["/p2"]; ev == nil || ev.Source != "sites:c.cn.log" || ev.Host != "c.cn" {
		t.Fatalf("自动发现的站点: %+v", ev)
	}

	// 新建站点
	writeTree(t, root, map[string]string{"/www/server/panel/vhost/nginx/b.org.conf": "server { server_name b.org www.b.org; access_log /www/wwwlogs/b.org.log; }"})
	appendFile(t, local(root, "/www/wwwlogs/b.org.log"), 10, 12)
	evs := collect(t, m.Out, 2)
	if evs[0].URI != "/p10" || evs[0].Host != "b.org" || evs[0].Source != "sites:b.org.log" {
		t.Fatalf("新站点应从头读取并带上站点名: %+v", evs[0])
	}
	select {
	case batch := <-m.Out:
		t.Fatalf("不应重复读取: %d 条，第一条 %s %s", len(batch), batch[0].Source, batch[0].URI)
	case <-time.After(1500 * time.Millisecond):
	}
	n := 0
	for _, st := range m.Stats() {
		if st.Group == "sites" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("自动发现的数据源应跟踪 c.cn 与 b.org 两个文件: %+v", m.Stats())
	}
}
