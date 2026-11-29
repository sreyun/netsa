package ingest

// 自动发现网站日志（数据源的 discover）：不用逐个填写日志路径，按 nginx 配置与面板的目录找到每个站点的访问日志、错误日志，
// 并给出站点名（日志格式中没有 $host 时用它区分站点）。
//
//   - nginx / OpenResty / Tengine：读取 nginx.conf 及其 include 的配置，每个 server 的 access_log / error_log 对应它的
//     server_name；日志路径中的 $host / $server_name 视为 {host}（站点名取自路径）。找不到配置文件时按 /var/log/nginx
//     下的文件名推断站点名（a.com.access.log、a.com-error.log 等）。
//   - Nginx UI：读取 app.ini 中 [nginx] 的 ConfigDir / ConfigPath 与 AccessLogPath / ErrorLogPath，再按上面的方式读取 nginx 配置。
//   - 1Panel：OpenResty 网站目录 sites/<网站代号>/log/access.log 与 error.log，网站代号（默认是主域名）即站点名；
//     安装目录取自 /usr/local/bin/1pctl 的 BASE_DIR，另外查找 /opt、/opt/1panel 与根目录下各目录中的 1panel。
//   - 宝塔：/www/server/nginx/conf/nginx.conf（含 panel/vhost/nginx 下的站点配置）与 panel/vhost/apache 下的 Apache 站点；
//     找不到配置时按 /www/wwwlogs 下的文件名推断（a.com.log、a.com.error.log、a.com-access_log）。
//
// Docker 部署时程序在容器中运行，需要把宿主机上的这些目录挂载进来：按原路径只读挂载（推荐，路径不用换算），
// 或把宿主机根目录只读挂载到 /host（discover_root 为空时原路径找不到会再到 /host 下找）。

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"netsa/internal/config"
)

// DiscoveredLog 是自动发现的一个日志文件或一组日志文件。
type DiscoveredLog struct {
	Kind  string `json:"kind"`            // nginx / nginxui / 1panel / bt
	Path  string `json:"path"`            // 本机路径：日志文件，或含 {host} / 通配符的路径
	Host  string `json:"host,omitempty"`  // 固定的站点名（配置中的 server_name）
	Guess bool   `json:"guess,omitempty"` // 站点名按文件名推断（没有找到配置文件）
	From  string `json:"from"`            // 依据：配置文件或目录
	hp    *config.HostPath
}

// HostOf 返回该条目匹配到的文件 path 的站点名。
func (l *DiscoveredLog) HostOf(path string) string {
	switch {
	case l.Host != "":
		return l.Host
	case l.hp != nil:
		return l.hp.Host(path)
	case l.Guess:
		return guessHost(filepath.Base(path))
	}
	return ""
}

// glob 返回用于匹配文件的通配符模式。
func (l *DiscoveredLog) glob() string {
	if l.hp != nil {
		return l.hp.Glob
	}
	return l.Path
}

// Discovery 是一次自动发现的结果。
type Discovery struct {
	Logs  []DiscoveredLog `json:"logs"`
	Notes []string        `json:"notes,omitempty"` // 提示：共用的日志需要记录 $host、找到配置但日志目录不存在等
}

// KindLabel 是发现类型的展示名称。
func KindLabel(kind string) string {
	switch kind {
	case config.DiscoverNginxUI:
		return "Nginx UI"
	case config.Discover1Panel:
		return "1Panel"
	case config.DiscoverBT:
		return "宝塔"
	}
	return kind
}

// Discover 按类型（config.DiscoverKinds 规范后的列表）查找网站日志。root 为宿主机根目录在本机的挂载位置，
// 为空时先找原路径，找不到再到 /host 下找。
func Discover(kinds []string, root string) Discovery {
	d := &discoverer{seen: map[string]bool{}}
	if root != "" {
		d.roots = []string{root}
	} else {
		d.roots = []string{""}
		if runtime.GOOS != "windows" {
			d.roots = append(d.roots, "/host")
		}
	}
	for _, k := range kinds {
		switch k {
		case config.Discover1Panel:
			d.onePanel()
		case config.DiscoverBT:
			d.bt()
		case config.DiscoverNginxUI:
			d.nginxUI()
		case config.DiscoverNginx:
			d.nginx(config.DiscoverNginx)
		}
	}
	return d.out
}

type discoverer struct {
	roots []string // 候选的宿主机根目录挂载位置，"" 为本机原路径
	out   Discovery
	seen  map[string]bool // 已加入的 Path（同一个日志只记一次，先发现的类型优先）
	files int             // 已读取的配置文件数（防止异常的 include 读取过多文件）
}

// local 把宿主机路径 p（/ 分隔）换算为挂载位置 root 下的本机路径。
func local(root, p string) string {
	if root == "" {
		return filepath.FromSlash(p)
	}
	return filepath.Join(root, filepath.FromSlash(p))
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// find 依次在各个挂载位置下查找宿主机路径 p，返回第一个存在的本机路径与所在的挂载位置。
func (d *discoverer) find(p string) (string, string, bool) {
	for _, r := range d.roots {
		if l := local(r, p); exists(l) {
			return l, r, true
		}
	}
	return "", "", false
}

func (d *discoverer) add(l DiscoveredLog) {
	if d.seen[l.Path] {
		return
	}
	if strings.Contains(l.Path, config.HostPlaceholder) {
		hp, ok, err := config.ParseHostPath(l.Path)
		if !ok || err != nil {
			return
		}
		l.hp = &hp
	}
	d.seen[l.Path] = true
	d.out.Logs = append(d.out.Logs, l)
}

func (d *discoverer) note(format string, args ...any) {
	d.out.Notes = append(d.out.Notes, fmt.Sprintf(format, args...))
}

// ---------------- 1Panel ----------------

func (d *discoverer) onePanel() {
	for _, b := range d.onePanelBases() {
		// v1 的网站目录在 OpenResty 应用目录下；v2 可在面板中设置，默认 <安装目录>/1panel/www
		for _, sub := range []string{"1panel/apps/openresty/openresty/www/sites", "1panel/www/sites"} {
			dir := path.Join(b, sub)
			l, _, ok := d.find(dir)
			if !ok {
				continue
			}
			for _, f := range []string{"access.log", "error.log"} {
				d.add(DiscoveredLog{Kind: config.Discover1Panel, Path: filepath.Join(l, config.HostPlaceholder, "log", f), From: dir})
			}
		}
	}
}

// onePanelBases 返回 1Panel 可能的安装基准目录（其下的 1panel 目录是安装目录，宿主机路径）：1pctl 中的 BASE_DIR、
// 默认的 /opt、常见的 /opt/1panel（安装时填写 /opt/1panel 得到 /opt/1panel/1panel），以及根目录下的各个目录（/data、/www 等）。
// 容器中通常没有挂载 1pctl，只靠 BASE_DIR 会漏掉安装在非默认位置的面板。
func (d *discoverer) onePanelBases() []string {
	var bases []string
	seen := map[string]bool{}
	add := func(b string) {
		if b = path.Clean(b); !seen[b] {
			seen[b] = true
			bases = append(bases, b)
		}
	}
	if l, _, ok := d.find("/usr/local/bin/1pctl"); ok {
		if b := shellVar(l, "BASE_DIR"); b != "" {
			add(b)
		}
	}
	add("/opt")
	add("/opt/1panel")
	skip := map[string]bool{"proc": true, "sys": true, "dev": true, "run": true, "tmp": true, "boot": true, "lost+found": true, "host": true}
	for _, r := range d.roots {
		entries, err := os.ReadDir(local(r, "/"))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if (e.IsDir() || e.Type()&os.ModeSymlink != 0) && !skip[e.Name()] { // 数据盘常以符号链接挂在根目录下
				add("/" + e.Name())
			}
		}
	}
	return bases
}

// shellVar 读取 shell 脚本中 NAME=value 形式的变量。
func shellVar(file, name string) string {
	data, err := os.ReadFile(file)
	if err != nil || len(data) > 1<<20 {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, name+"="); ok {
			v = strings.Trim(strings.TrimSpace(v), `"'`)
			if strings.HasPrefix(v, "/") && !strings.ContainsAny(v, "$`") {
				return path.Clean(v)
			}
		}
	}
	return ""
}

// ---------------- 宝塔 ----------------

func (d *discoverer) bt() {
	found := false
	if l, r, ok := d.find("/www/server/nginx/conf/nginx.conf"); ok {
		found = d.nginxConf(config.DiscoverBT, l, r, "/www/server/nginx/conf", "/www/server/nginx", "/www/server/nginx/conf/nginx.conf") || found
	} else if l, r, ok := d.find("/www/server/panel/vhost/nginx"); ok {
		// 只挂载了站点配置目录：逐个读取站点配置
		c := d.newConf(config.DiscoverBT, r, "/www/server/nginx/conf", "/www/server/nginx", "/www/server/panel/vhost/nginx")
		c.push("http")
		matches, _ := filepath.Glob(filepath.Join(l, "*.conf"))
		sort.Strings(matches)
		for _, m := range matches {
			c.feed(m, 0)
		}
		found = c.finish() || found
	}
	if l, r, ok := d.find("/www/server/panel/vhost/apache"); ok {
		found = d.apacheVhosts(l, r) || found
	}
	if found {
		return
	}
	if l, _, ok := d.find("/www/wwwlogs"); ok {
		from := "/www/wwwlogs（没有找到站点配置，按文件名推断站点名）"
		d.add(DiscoveredLog{Kind: config.DiscoverBT, Path: filepath.Join(l, "*.log"), Guess: true, From: from})
		d.add(DiscoveredLog{Kind: config.DiscoverBT, Path: filepath.Join(l, "*-access_log"), Guess: true, From: from})
	}
}

// apacheVhosts 读取宝塔的 Apache 站点配置：每个 <VirtualHost> 的 CustomLog 对应它的 ServerName。
// Apache 错误日志的格式与 nginx 不同、无法解析，不接入。
func (d *discoverer) apacheVhosts(dir, root string) bool {
	matches, _ := filepath.Glob(filepath.Join(dir, "*.conf"))
	sort.Strings(matches)
	logs := newLogSet()
	for _, m := range matches {
		data, err := os.ReadFile(m)
		if err != nil || len(data) > 4<<20 {
			continue
		}
		in := false
		var names, files []string
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() {
			f := apacheFields(sc.Text())
			if len(f) == 0 {
				continue
			}
			switch strings.ToLower(f[0]) {
			case "<virtualhost":
				in, names, files = true, nil, nil
			case "</virtualhost>":
				if in {
					host := pickServerName(names)
					for _, p := range files {
						logs.add(p, host)
					}
				}
				in = false
			case "servername", "serveralias":
				if in {
					names = append(names, f[1:]...)
				}
			case "customlog":
				if in && len(f) > 1 && strings.HasPrefix(f[1], "/") && !strings.Contains(f[1], "$") {
					files = append(files, path.Clean(f[1]))
				}
			}
		}
	}
	return d.addLogs(config.DiscoverBT, root, "/www/server/panel/vhost/apache", logs)
}

// apacheFields 切分 Apache 配置行（支持引号，忽略注释）。
func apacheFields(line string) []string {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return nil
	}
	line = strings.TrimSuffix(line, ">")
	if strings.HasPrefix(strings.ToLower(line), "</virtualhost") {
		return []string{"</virtualhost>"}
	}
	var out []string
	for line != "" {
		line = strings.TrimLeft(line, " \t")
		if line == "" {
			break
		}
		if line[0] == '"' {
			end := strings.IndexByte(line[1:], '"')
			if end < 0 {
				out = append(out, line[1:])
				break
			}
			out = append(out, line[1:1+end])
			line = line[2+end:]
			continue
		}
		end := strings.IndexAny(line, " \t")
		if end < 0 {
			out = append(out, line)
			break
		}
		out = append(out, line[:end])
		line = line[end:]
	}
	return out
}

// ---------------- Nginx UI 与 nginx ----------------

func (d *discoverer) nginxUI() {
	found := false
	for _, ini := range []string{"/usr/local/etc/nginx-ui/app.ini", "/etc/nginx-ui/app.ini"} {
		l, r, ok := d.find(ini)
		if !ok {
			continue
		}
		found = true
		sec := iniSection(l, "nginx")
		confDir := path.Clean(firstNonEmpty(sec["configdir"], "/etc/nginx"))
		conf := path.Clean(firstNonEmpty(sec["configpath"], confDir+"/nginx.conf"))
		if lc := local(r, conf); exists(lc) {
			d.nginxConf(config.DiscoverNginxUI, lc, r, path.Dir(conf), confDir, conf)
		}
		for _, k := range []string{"accesslogpath", "errorlogpath"} {
			if v := sec[k]; strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "/dev/") {
				d.add(DiscoveredLog{Kind: config.DiscoverNginxUI, Path: local(r, path.Clean(v)), From: ini})
			}
		}
	}
	if !found { // 没有 app.ini（如 Nginx UI 运行在容器中）：Nginx UI 管理的就是本机 nginx，按 nginx 的位置查找
		d.nginx(config.DiscoverNginxUI)
	}
}

func (d *discoverer) nginx(kind string) {
	found := false
	for _, c := range []struct{ conf, prefix string }{
		{"/etc/nginx/nginx.conf", "/etc/nginx"},
		{"/usr/local/nginx/conf/nginx.conf", "/usr/local/nginx"},
		{"/usr/local/openresty/nginx/conf/nginx.conf", "/usr/local/openresty/nginx"},
	} {
		if l, r, ok := d.find(c.conf); ok {
			d.nginxConf(kind, l, r, path.Dir(c.conf), c.prefix, c.conf)
			found = true
		}
	}
	if found {
		return
	}
	if l, _, ok := d.find("/var/log/nginx"); ok {
		d.add(DiscoveredLog{Kind: kind, Path: filepath.Join(l, "*.log"), Guess: true, From: "/var/log/nginx（没有找到 nginx 配置，按文件名推断站点名）"})
	}
}

// iniSection 读取 INI 文件中的一节（键名转为小写）。
func iniSection(file, section string) map[string]string {
	out := map[string]string{}
	data, err := os.ReadFile(file)
	if err != nil || len(data) > 1<<20 {
		return out
	}
	in := false
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			in = strings.EqualFold(strings.Trim(line, "[] "), section)
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && in {
			out[strings.ToLower(strings.TrimSpace(k))] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return out
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// nginxConf 读取一个 nginx 主配置（file 为本机路径，含 include），把找到的日志加入结果。confDir、prefix、from 为宿主机路径：
// 相对路径的 include 以 nginx.conf 所在目录为准，相对路径的日志以 nginx 的安装前缀为准，from 是展示的依据。
func (d *discoverer) nginxConf(kind, file, root, confDir, prefix, from string) bool {
	c := d.newConf(kind, root, confDir, prefix, from)
	c.feed(file, 0)
	return c.finish()
}

func (d *discoverer) newConf(kind, root, confDir, prefix, from string) *ngxConf {
	return &ngxConf{d: d, kind: kind, root: root, confDir: confDir, prefix: prefix, from: from, logs: newLogSet()}
}

// logSet 记录日志路径（宿主机路径）与使用它的站点名，保持发现顺序；站点名为空表示 http / 全局级别的日志。
type logSet struct {
	order []string
	hosts map[string]map[string]bool
}

func newLogSet() *logSet { return &logSet{hosts: map[string]map[string]bool{}} }

func (s *logSet) add(p, host string) {
	if s.hosts[p] == nil {
		s.hosts[p] = map[string]bool{}
		s.order = append(s.order, p)
	}
	s.hosts[p][host] = true
}

// addLogs 把一组日志加入结果：只被一个站点使用的日志带上站点名，多个站点共用的不带（需要日志格式记录 $host）。
func (d *discoverer) addLogs(kind, root, from string, s *logSet) bool {
	if len(s.order) == 0 {
		return false
	}
	present, sites := 0, map[string]bool{}
	for _, p := range s.order {
		host := ""
		var named []string
		for h := range s.hosts[p] {
			if h != "" {
				named = append(named, h)
			}
		}
		if len(named) == 1 && !s.hosts[p][""] {
			host = named[0]
			sites[host] = true
		} else if len(named) > 1 {
			sort.Strings(named)
			d.note("%s：%s 由 %d 个站点共用（%s 等），日志格式需要记录 $host 才能区分站点", KindLabel(kind), p, len(named), strings.Join(named[:min(len(named), 3)], "、"))
		}
		l := DiscoveredLog{Kind: kind, Path: local(root, p), Host: host, From: from}
		if strings.Contains(p, config.HostPlaceholder) {
			l.Host = ""
		}
		g := l.Path
		if strings.Contains(g, config.HostPlaceholder) {
			if hp, ok, err := config.ParseHostPath(g); ok && err == nil {
				g = hp.Glob
			}
		}
		if m, _ := filepath.Glob(g); len(m) > 0 {
			present++
		}
		d.add(l)
	}
	if present == 0 {
		d.note("%s：按 %s 找到 %d 个日志路径，但本机都不存在（Docker 部署需要把日志目录按原路径只读挂载进容器）", KindLabel(kind), from, len(s.order))
	}
	return true
}

// ngxConf 是读取中的一个 nginx 配置。
type ngxConf struct {
	d               *discoverer
	kind, root      string
	confDir, prefix string
	from            string
	logs            *logSet
	stack           []ngxFrame
}

type ngxFrame struct {
	name string
	srv  *ngxServer
}

type ngxServer struct {
	names []string
	logs  []string
}

const (
	maxConfFiles = 5000    // 一次发现最多读取的 nginx 配置文件数
	maxConfSize  = 4 << 20 // 单个配置文件的大小上限
	maxInclude   = 10      // include 的最大嵌套层数（防止循环 include）
)

func (c *ngxConf) push(name string) { c.stack = append(c.stack, ngxFrame{name: name}) }

// feed 读取一个配置文件（本机路径），include 的文件按出现位置递归读取，与 nginx 的处理一致。
func (c *ngxConf) feed(file string, depth int) {
	if depth > maxInclude || c.d.files >= maxConfFiles {
		return
	}
	data, err := os.ReadFile(file)
	if err != nil || len(data) > maxConfSize {
		return
	}
	c.d.files++
	base := len(c.stack) // 每个文件的大括号应自成配对：多出的 } 忽略，没有闭合的块在文件末尾闭合，不影响之后读取的文件
	var words []string
	for _, t := range ngxTokens(data) {
		switch t.kind {
		case 'w':
			words = append(words, t.s)
		case ';':
			c.statement(words, depth)
			words = nil
		case '{':
			c.open(words)
			words = nil
		case '}':
			if len(c.stack) > base {
				c.close()
			}
			words = nil
		}
	}
	for len(c.stack) > base {
		c.close()
	}
}

func (c *ngxConf) in(name string) bool {
	for _, f := range c.stack {
		if f.name == name {
			return true
		}
	}
	return false
}

func (c *ngxConf) server() *ngxServer {
	for i := len(c.stack) - 1; i >= 0; i-- {
		if c.stack[i].srv != nil {
			return c.stack[i].srv
		}
	}
	return nil
}

func (c *ngxConf) open(words []string) {
	f := ngxFrame{}
	if len(words) > 0 {
		f.name = words[0]
	}
	if f.name == "server" && c.in("http") && !c.in("stream") && c.server() == nil {
		f.srv = &ngxServer{}
	}
	c.stack = append(c.stack, f)
}

func (c *ngxConf) close() {
	if len(c.stack) == 0 {
		return
	}
	f := c.stack[len(c.stack)-1]
	c.stack = c.stack[:len(c.stack)-1]
	if f.srv != nil {
		host := pickServerName(f.srv.names)
		for _, p := range f.srv.logs {
			c.logs.add(p, host)
		}
	}
}

func (c *ngxConf) statement(words []string, depth int) {
	if len(words) == 0 {
		return
	}
	switch words[0] {
	case "include":
		for _, arg := range words[1:] {
			p := arg
			if !strings.HasPrefix(p, "/") {
				p = path.Join(c.confDir, p)
			}
			matches, _ := filepath.Glob(local(c.root, path.Clean(p)))
			sort.Strings(matches)
			for _, m := range matches {
				c.feed(m, depth+1)
			}
		}
	case "server_name":
		if s := c.server(); s != nil {
			s.names = append(s.names, words[1:]...)
		}
	case "access_log", "error_log":
		if len(words) < 2 || c.in("stream") || c.in("mail") {
			return
		}
		p := c.logPath(words[1])
		if p == "" {
			return
		}
		if s := c.server(); s != nil {
			s.logs = append(s.logs, p)
		} else if c.in("http") || (len(c.stack) == 0 && words[0] == "error_log") {
			c.logs.add(p, "") // http 级别的默认日志、全局错误日志：不属于某个站点
		}
	}
}

var hostVar = regexp.MustCompile(`\$\{(host|server_name|http_host)\}|\$(host|server_name|http_host)\b`)

// logPath 把 access_log / error_log 的路径换算为宿主机绝对路径；无法读取的目标（off、syslog、标准输出、含其他变量）返回空。
func (c *ngxConf) logPath(v string) string {
	switch {
	case v == "off" || v == "stderr" || strings.HasPrefix(v, "syslog:") || strings.HasPrefix(v, "memory:") || strings.HasPrefix(v, "/dev/"):
		return ""
	}
	v = hostVar.ReplaceAllString(v, config.HostPlaceholder)
	if strings.Contains(v, "$") || strings.Count(v, config.HostPlaceholder) > 1 {
		return ""
	}
	if !strings.HasPrefix(v, "/") {
		v = path.Join(c.prefix, v)
	}
	return path.Clean(v)
}

func (c *ngxConf) finish() bool { return c.d.addLogs(c.kind, c.root, c.from, c.logs) }

// pickServerName 从 server_name / ServerName 中选出站点名：第一个普通域名；只有通配符域名时去掉 *.；
// 正则、_ 与含变量的名称不算。
func pickServerName(names []string) string {
	wild := ""
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if i := strings.IndexByte(n, ':'); i > 0 && !strings.Contains(n[i+1:], ":") { // ServerName a.com:80
			n = n[:i]
		}
		switch {
		case n == "" || n == "_" || n == "\"\"" || strings.HasPrefix(n, "~") || strings.Contains(n, "$") || strings.HasSuffix(n, ".*"):
		case strings.HasPrefix(n, "*."):
			if wild == "" {
				wild = n[2:]
			}
		case strings.HasPrefix(n, "."):
			if wild == "" {
				wild = n[1:]
			}
		default:
			return n
		}
	}
	return wild
}

// ngxTok 是 nginx 配置的一个记号：'w' 为单词（已去掉引号），';'、'{'、'}' 为对应的符号。
type ngxTok struct {
	s    string
	kind byte
}

// ngxTokens 切分 nginx 配置：支持引号、转义、# 注释与 ${var}；*_by_lua_block 中的 Lua 代码整体跳过。
func ngxTokens(b []byte) []ngxTok {
	var out []ngxTok
	for i := 0; i < len(b); {
		switch c := b[i]; c {
		case ' ', '\t', '\r', '\n':
			i++
		case '#':
			for i < len(b) && b[i] != '\n' {
				i++
			}
		case ';', '{', '}':
			out = append(out, ngxTok{kind: c})
			i++
			if c == '{' && len(out) >= 2 && out[len(out)-2].kind == 'w' && strings.HasSuffix(out[len(out)-2].s, "_by_lua_block") {
				i = skipLua(b, i)
				out = append(out, ngxTok{kind: '}'})
			}
		case '"', '\'':
			var sb strings.Builder
			for i++; i < len(b) && b[i] != c; i++ {
				if b[i] == '\\' && i+1 < len(b) {
					i++
				}
				sb.WriteByte(b[i])
			}
			i++
			out = append(out, ngxTok{s: sb.String(), kind: 'w'})
		default:
			j := i
			for j < len(b) && !strings.ContainsRune(" \t\r\n;{}", rune(b[j])) {
				if b[j] == '$' && j+1 < len(b) && b[j+1] == '{' { // ${var}
					if k := bytes.IndexByte(b[j:], '}'); k > 0 {
						j += k + 1
						continue
					}
				}
				j++
			}
			out = append(out, ngxTok{s: string(b[i:j]), kind: 'w'})
			i = j
		}
	}
	return out
}

// skipLua 跳过 *_by_lua_block 的 Lua 代码（i 为左大括号之后的位置），返回匹配的右大括号之后的位置。
// Lua 字符串与注释中的大括号不计入。
func skipLua(b []byte, i int) int {
	for depth := 1; i < len(b); i++ {
		switch c := b[i]; {
		case c == '{':
			depth++
		case c == '}':
			if depth--; depth == 0 {
				return i + 1
			}
		case c == '"' || c == '\'':
			for i++; i < len(b) && b[i] != c && b[i] != '\n'; i++ {
				if b[i] == '\\' {
					i++
				}
			}
		case c == '-' && i+1 < len(b) && b[i+1] == '-': // 注释到行尾
			for i < len(b) && b[i] != '\n' {
				i++
			}
		}
	}
	return len(b)
}

// guessHost 按日志文件名推断站点名：a.com.log、a.com.access.log、a.com-error.log、a.com_access.log、a.com-access_log 等。
// 去掉 access / error / ssl 字样后剩下的部分像域名（含点、只有字母数字与 - .）才算，access.log、error.log 等返回空。
func guessHost(base string) string {
	s := strings.ToLower(base)
	s = strings.TrimSuffix(s, ".log")
	for _, suf := range []string{"-access_log", "-error_log", "_access_log", "_error_log"} {
		s = strings.TrimSuffix(s, suf)
	}
	for range 2 {
		for _, w := range []string{"access", "error", "ssl"} {
			for _, sep := range []string{".", "-", "_"} {
				s = strings.TrimSuffix(s, sep+w)
				s = strings.TrimPrefix(s, w+sep)
			}
		}
	}
	if !looksLikeHost(s) {
		return ""
	}
	return s
}

func looksLikeHost(s string) bool {
	if len(s) < 3 || len(s) > 253 || !strings.Contains(s, ".") || strings.Contains(s, "..") ||
		strings.Trim(s, ".-") != s {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
			return false
		}
	}
	return true
}

// DiscoveredFile 是自动发现当前匹配到的一个日志文件。
type DiscoveredFile struct {
	Path string `json:"path"`
	Host string `json:"host,omitempty"`
	Kind string `json:"kind"`
	From string `json:"from"`
}

// Files 列出当前匹配到的日志文件（不含 .gz）：同一个文件被多条匹配时取更具体的一条，与读取时的选择一致。
func (res Discovery) Files() []DiscoveredFile {
	type pick struct {
		f       DiscoveredFile
		literal int
	}
	var order []string
	picked := map[string]pick{}
	for i := range res.Logs {
		l := &res.Logs[i]
		pp := l.pattern()
		matches, _ := filepath.Glob(pp.glob)
		sort.Strings(matches)
		for _, m := range matches {
			if strings.HasSuffix(m, ".gz") {
				continue
			}
			old, ok := picked[m]
			if ok && pp.literal <= old.literal {
				continue
			}
			if !ok {
				order = append(order, m)
			}
			picked[m] = pick{DiscoveredFile{Path: m, Host: l.HostOf(m), Kind: l.Kind, From: l.From}, pp.literal}
		}
	}
	out := make([]DiscoveredFile, 0, len(order))
	for _, m := range order {
		out = append(out, picked[m].f)
	}
	return out
}
