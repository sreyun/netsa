package srcui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"netsa/internal/config"
)

func TestStoreAddDeleteReload(t *testing.T) {
	dir := t.TempDir()
	logs := filepath.Join(dir, "logs")
	state := filepath.Join(dir, "state")
	os.MkdirAll(logs, 0o755)
	os.MkdirAll(state, 0o755)
	file := filepath.Join(state, "sources-ui.json")
	started, stopped := map[string]int{}, map[string]int{}
	start := func(sc config.SourceConfig) (func(), error) {
		started[sc.Name]++
		return func() { stopped[sc.Name]++ }, nil
	}
	s := New(file, start, []string{logs}, []string{state}, []string{"nginx"})

	if _, err := s.Add(Source{Name: "nginx", Path: filepath.Join(logs, "a.log")}); err == nil || !strings.Contains(err.Error(), "配置文件") {
		t.Fatalf("与配置文件同名应拒绝: %v", err)
	}
	if _, err := s.Add(Source{Name: "x", Path: filepath.Join(dir, "other", "a.log")}); err == nil {
		t.Fatal("允许目录之外的路径应拒绝")
	}
	if _, err := s.Add(Source{Name: "x", Path: filepath.Join(state, "users.json")}); err == nil {
		t.Fatal("状态目录应拒绝")
	}
	if _, err := s.Add(Source{Name: "x", Path: logs + "/../state/users.json"}); err == nil {
		t.Fatal("包含 .. 的路径应拒绝")
	}
	if _, err := s.Add(Source{Name: "x", Path: filepath.Join(logs, "a.log"), Type: "nope"}); err == nil {
		t.Fatal("未知的日志类型应拒绝")
	}
	it, err := s.Add(Source{Name: "app", Path: filepath.Join(logs, "*.log"), Host: "www.example.com"})
	if err != nil || started["app"] != 1 || it.Type != "auto" || it.Created.IsZero() {
		t.Fatalf("添加: %v %+v %v", err, it, started)
	}
	if _, err := s.Add(Source{Name: "app", Path: filepath.Join(logs, "b.log")}); err == nil {
		t.Fatal("重名应拒绝")
	}
	if l := s.List(); len(l) != 1 || l[0]["running"] != true {
		t.Fatalf("列表: %v", l)
	}

	// 重启后恢复并启动
	s2 := New(file, start, []string{logs}, []string{state}, nil)
	if errs := s2.Load(); len(errs) != 0 || started["app"] != 2 || len(s2.List()) != 1 {
		t.Fatalf("重新加载: %v %v", errs, started)
	}
	// 配置文件后来有了同名数据源：页面添加的不启动
	s3 := New(file, start, []string{logs}, []string{state}, []string{"app"})
	if errs := s3.Load(); len(errs) != 1 || started["app"] != 2 {
		t.Fatalf("同名冲突应跳过: %v %v", errs, started)
	}

	if _, found, err := s2.Delete("app"); !found || err != nil || stopped["app"] != 1 {
		t.Fatalf("删除: %v %v %v", found, err, stopped)
	}
	if _, found, _ := s2.Delete("app"); found {
		t.Fatal("重复删除应找不到")
	}
	s4 := New(file, start, []string{logs}, []string{state}, nil)
	if s4.Load(); len(s4.List()) != 0 {
		t.Fatal("删除应持久化")
	}
}

func TestPreview(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "access.log")
	os.WriteFile(f, []byte(`203.0.113.5 - - [05/Nov/2026:10:00:00 +0800] "GET /a HTTP/1.1" 200 12 "-" "curl/8.0"
not a log line
203.0.113.6 - - [05/Nov/2026:10:00:01 +0800] "GET /etc/passwd HTTP/1.1" 404 12 "-" "Mozilla/5.0"
`), 0o644)
	s := New("", nil, []string{dir}, nil, nil)
	p, err := s.Preview(Source{Path: f, Host: "www.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Lines != 3 || p.Parsed != 2 || p.Failed != 1 || len(p.Samples) != 2 || p.Samples[0].Host != "www.example.com" || len(p.FailedAt) != 1 || p.Detected == "" {
		t.Fatalf("%+v", p)
	}
	if p, err := s.Preview(Source{Path: filepath.Join(dir, "none.log")}); err != nil || p.Note == "" {
		t.Fatalf("不存在的文件应给出说明: %v %+v", err, p)
	}
	if p, err := s.Preview(Source{Path: filepath.Join(dir, "*.txt")}); err != nil || p.Note == "" {
		t.Fatalf("没有匹配的文件应给出说明: %v %+v", err, p)
	}
	if _, err := s.Preview(Source{Path: dir}); err == nil {
		t.Fatal("目录应报错")
	}
	if _, err := s.Preview(Source{Path: filepath.Join(os.TempDir(), "x.log")}); err == nil && !strings.HasPrefix(os.TempDir(), dir) {
		t.Fatal("允许目录之外的路径应报错")
	}
}
