package guard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// 网站目录文件监控（FIM）：定期扫描网站目录，新出现或被修改的脚本文件上报平台（疑似 WebShell 落地），
// 并检查文件开头是否带有常见 WebShell 的特征。只读取文件，不修改、不隔离：处置由分析员决定。

// FileEvent 是一次文件变化。
type FileEvent struct {
	Time    time.Time `json:"time"`
	Path    string    `json:"path"`
	Change  string    `json:"change"` // created / modified
	Size    int64     `json:"size"`
	SHA256  string    `json:"sha256"`
	Markers []string  `json:"markers,omitempty"` // 命中的 WebShell 特征
}

// EventsRequest 是上报文件变化的请求体。
type EventsRequest struct {
	Name   string      `json:"name"`
	Events []FileEvent `json:"events"`
}

// DefaultScriptExt 是默认监控的脚本扩展名（能被 Web 服务器执行的文件）。
var DefaultScriptExt = []string{".php", ".php3", ".php4", ".php5", ".php7", ".phtml", ".phar", ".jsp", ".jspx", ".jspf", ".asp", ".aspx", ".ashx", ".asmx", ".cer", ".asa", ".cfm", ".shtml"}

// webshellMarkers 是常见 WebShell 的特征（读取文件开头最多 256 KB，不区分大小写）。
var webshellMarkers = []struct {
	name string
	re   *regexp.Regexp
}{
	{"eval 执行解码内容", regexp.MustCompile(`(?i)\b(eval|assert)\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|strrev|hex2bin)\s*\(`)},
	{"执行请求参数", regexp.MustCompile(`(?i)\b(eval|assert|system|exec|shell_exec|passthru|popen|proc_open|create_function|call_user_func)\s*\(\s*@?\$_(get|post|request|cookie|server)\b`)},
	{"变量函数执行请求参数", regexp.MustCompile(`(?i)\$_(get|post|request|cookie)\s*\[[^\]]{1,40}\]\s*\(\s*\$_(get|post|request|cookie)`)},
	{"Java 执行系统命令", regexp.MustCompile(`(?i)runtime\s*\.\s*getruntime\s*\(\s*\)\s*\.\s*exec\s*\(\s*request\.getparameter|new\s+processbuilder\s*\(.{0,60}request\.getparameter`)},
	{"冰蝎 / 哥斯拉类加密 Shell", regexp.MustCompile(`(?i)(e45e329feb5d925b|3c6e0b8a9c15224a|class\s+u\s+extends\s+classloader|defineclass\s*\(.{0,80}base64)`)},
	{"ASP.NET 执行系统命令", regexp.MustCompile(`(?i)process\s*\.\s*start\s*\(.{0,80}request\s*[\[.(]|eval\s*\(\s*request\s*[\[.(]`)},
	{"文件管理 / 上传后门", regexp.MustCompile(`(?i)move_uploaded_file\s*\(\s*\$_files.{0,200}\$_(get|post|request)\[|file_put_contents\s*\(\s*\$_(get|post|request)\[`)},
	{"PHP 输入流 / 回调执行后门", regexp.MustCompile(`(?i)(?:eval|assert)\s*\(\s*@?file_get_contents\s*\(\s*['"]php://input['"]|preg_replace\s*\(\s*['"][^'"]{1,24}/e['"]|(?:array_map|array_filter|usort|uasort)\s*\(\s*['"](?:assert|system|exec|shell_exec|passthru)['"]`)},
	{"JSP ScriptEngine / 内存马特征", regexp.MustCompile(`(?i)(?:javax\.script\.ScriptEngineManager|ScriptEngineManager\s*\(\s*\).{0,160}eval\s*\(|getDeclaredMethod\s*\(\s*["']defineClass["'])`)},
	{"Node.js / Python 动态执行后门", regexp.MustCompile(`(?i)(?:require\s*\(\s*['"]child_process['"]\s*\)\s*\.\s*exec(?:Sync)?|__import__\s*\(\s*['"]os['"]\s*\)\s*\.\s*(?:popen|system))`)},
	{"反弹 Shell 持久化脚本（YARA-Lite）", regexp.MustCompile(`(?i)(?:/dev/tcp/\d{1,3}(?:\.\d{1,3}){3}/\d+|mkfifo\s+/tmp/|nc\s+-e\s+/bin/(?:ba)?sh|powershell[^\n]{0,80}TCPClient)`)},
	{"挖矿木马 / Stratum 矿池配置（YARA-Lite）", regexp.MustCompile(`(?i)(?:stratum\+(?:tcp|ssl)://|xmrig\b|minerd\b|cryptonight|pool\.supportxmr|nanopool\.org)`)},
	{"高频混淆字符串拼接后门（YARA-Lite）", regexp.MustCompile(`(?i)(?:chr\s*\(\s*\d+\s*\)\s*\.\s*chr\s*\(\s*\d+\s*\)\s*\.\s*chr\s*\(|String\.fromCharCode\s*\(\s*(?:\d+\s*,\s*){8,})`)},
}

const fimMaxRead = 256 << 10

// Markers 检查内容中的 WebShell 特征。
func Markers(data []byte) []string {
	var out []string
	for _, m := range webshellMarkers {
		if m.re.Match(data) {
			out = append(out, m.name)
		}
	}
	return out
}

// FIMOptions 是文件监控的参数。
type FIMOptions struct {
	Dirs     []string      // 监控的网站目录
	Ext      []string      // 监控的扩展名（小写，含点）
	Interval time.Duration // 扫描间隔（默认 60 秒）
	State    string        // 基线保存位置：重启后与之比较，不会漏掉停机期间的变化
	MaxFiles int           // 每次扫描最多处理的文件数（默认 200000）
}

type fileSig struct {
	Size int64     `json:"s"`
	Mod  time.Time `json:"m"`
	Hash string    `json:"h"`
}

// FIM 是网站目录的文件监控。
type FIM struct {
	opt      FIMOptions
	base     map[string]fileSig
	ready    bool
	Exceeded bool // 文件数超过上限，部分文件没有检查
}

// NewFIM 创建文件监控并读取保存的基线。
func NewFIM(opt FIMOptions) (*FIM, error) {
	if len(opt.Dirs) == 0 {
		return nil, errors.New("没有指定监控的网站目录")
	}
	for _, d := range opt.Dirs {
		if fi, err := os.Stat(d); err != nil || !fi.IsDir() {
			return nil, fmt.Errorf("网站目录 %s 不存在或不是目录", d)
		}
	}
	if len(opt.Ext) == 0 {
		opt.Ext = DefaultScriptExt
	}
	for i := range opt.Ext {
		opt.Ext[i] = strings.ToLower(opt.Ext[i])
	}
	if opt.Interval <= 0 {
		opt.Interval = time.Minute
	}
	if opt.MaxFiles <= 0 {
		opt.MaxFiles = 200000
	}
	f := &FIM{opt: opt, base: map[string]fileSig{}}
	if opt.State != "" {
		if data, err := os.ReadFile(opt.State); err == nil && json.Unmarshal(data, &f.base) == nil {
			f.ready = true
		}
	}
	return f, nil
}

func (f *FIM) watched(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	for _, e := range f.opt.Ext {
		if ext == e {
			return true
		}
	}
	return false
}

func hashFile(path string) (string, []byte, error) {
	fh, err := os.Open(path)
	if err != nil {
		return "", nil, err
	}
	defer fh.Close()
	h := sha256.New()
	var head bytes.Buffer
	if _, err := io.Copy(io.MultiWriter(h, &limitedWriter{&head, fimMaxRead}), fh); err != nil {
		return "", nil, err
	}
	return hex.EncodeToString(h.Sum(nil)), head.Bytes(), nil
}

type limitedWriter struct {
	b *bytes.Buffer
	n int
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	if room := w.n - w.b.Len(); room > 0 {
		if len(p) > room {
			w.b.Write(p[:room])
		} else {
			w.b.Write(p)
		}
	}
	return len(p), nil
}

// Scan 扫描一次，返回与基线相比新出现或被修改的脚本文件。第一次扫描（没有保存的基线）只建立基线，不上报。
func (f *FIM) Scan(now time.Time) []FileEvent {
	cur := make(map[string]fileSig, len(f.base))
	var events []FileEvent
	count := 0
	f.Exceeded = false
	for _, root := range f.opt.Dirs {
		filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // 读不到的目录跳过
			}
			if d.IsDir() {
				if n := d.Name(); path != root && (n == ".git" || n == "node_modules" || n == ".svn") {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || !f.watched(path) {
				return nil
			}
			if count++; count > f.opt.MaxFiles {
				f.Exceeded = true
				return filepath.SkipAll
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			old, seen := f.base[path]
			sig := fileSig{Size: info.Size(), Mod: info.ModTime()}
			if seen && old.Size == sig.Size && old.Mod.Equal(sig.Mod) {
				cur[path] = old // 没有变化：不重新计算摘要
				return nil
			}
			hash, head, err := hashFile(path)
			if err != nil {
				return nil
			}
			sig.Hash = hash
			cur[path] = sig
			if !f.ready || (seen && old.Hash == hash) {
				return nil
			}
			change := "created"
			if seen {
				change = "modified"
			}
			markers := Markers(head)
			if change == "created" && strings.HasPrefix(filepath.Base(path), ".") {
				markers = append(markers, "隐藏点文件名脚本")
			}
			events = append(events, FileEvent{Time: now, Path: path, Change: change, Size: sig.Size, SHA256: hash, Markers: markers})
			return nil
		})
	}
	if !f.Exceeded { // 超过上限时保留旧基线中没扫到的文件，避免下次误报为新文件
		f.base = cur
	} else {
		for k, v := range cur {
			f.base[k] = v
		}
	}
	f.ready = true
	if f.opt.State != "" {
		if data, err := json.Marshal(f.base); err == nil {
			os.MkdirAll(filepath.Dir(f.opt.State), 0o700)
			if os.WriteFile(f.opt.State+".tmp", data, 0o600) == nil {
				os.Rename(f.opt.State+".tmp", f.opt.State)
			}
		}
	}
	return events
}

// Report 把文件变化上报平台（需要运营分析员以上权限的令牌）。
func (a *Agent) Report(ctx context.Context, events []FileEvent) error {
	if len(events) == 0 {
		return nil
	}
	body, _ := json.Marshal(EventsRequest{Name: a.opt.Name, Events: events})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.opt.Server+"/api/guard/events", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.opt.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.opt.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2000))
		return fmt.Errorf("上报文件变化失败：HTTP %d %s", resp.StatusCode, clean(string(b), 200))
	}
	return nil
}

// RunFIM 循环扫描并上报；上报失败的事件保留到下次一起上报（最多 1000 条）。
func (a *Agent) RunFIM(ctx context.Context, f *FIM) {
	var pending []FileEvent
	for {
		pending = append(pending, f.Scan(time.Now())...)
		if len(pending) > 1000 {
			pending = pending[len(pending)-1000:]
		}
		if err := a.Report(ctx, pending); err != nil {
			msg := "文件监控：" + err.Error()
			a.fimErr.Store(&msg)
		} else {
			pending = nil
			a.fimErr.Store(nil)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(f.opt.Interval):
		}
	}
}
