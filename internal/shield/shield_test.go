package shield

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"netsa/internal/detect"
)

func TestStoreAndBuild(t *testing.T) {
	eng, err := detect.NewEngine("", 0)
	if err != nil {
		t.Fatal(err)
	}
	patches := eng.VirtualPatches()
	kinds := map[string]int{}
	for _, p := range patches {
		kinds[p.Kind]++
		if p.Kind == "regex" {
			if _, err := regexp.Compile(p.Pattern); err != nil {
				t.Fatalf("%s 的正则无效: %v", p.ID, err)
			}
			if p.Severity != "high" && p.Severity != "critical" {
				t.Fatalf("%s 等级 %s 不应下发", p.ID, p.Severity)
			}
		}
		if p.Kind == "path" && p.Path == "" {
			t.Fatalf("%s 缺少路径", p.ID)
		}
	}
	if kinds["regex"] < 20 || kinds["path"] < 200 {
		t.Fatalf("导出的规则太少: %v", kinds)
	}

	path := filepath.Join(t.TempDir(), "shield.json")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if s.Default() != ModeObserve {
		t.Fatal("默认模式应为观察")
	}
	p1 := s.Build(patches, []string{"203.0.113.2", "203.0.113.1", "203.0.113.1"})
	if len(p1.Rules) != len(patches) || strings.Join(p1.IPs, ",") != "203.0.113.1,203.0.113.2" || p1.Rules[0].Mode != ModeObserve {
		t.Fatalf("配置: %d 条规则 %v", len(p1.Rules), p1.IPs)
	}
	if err := s.SetRule("sqli-union", ModeBlock, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRule("xss-script", ModeOff, "admin"); err != nil {
		t.Fatal(err)
	}
	p2 := s.Build(patches, nil)
	if p2.Version == p1.Version || len(p2.Rules) != len(patches)-1 {
		t.Fatalf("修改后版本应变化、停用的规则不下发: %d", len(p2.Rules))
	}
	for _, r := range p2.Rules {
		if r.ID == "sqli-union" && r.Mode != ModeBlock {
			t.Fatal("单独设置的模式应生效")
		}
	}
	if err := s.SetDefault(ModeBlock, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRule("sqli-union", "", "admin"); err != nil { // 恢复跟随默认
		t.Fatal(err)
	}
	s2, _ := New(path)
	if m, custom := s2.ModeOf("sqli-union"); m != ModeBlock || custom {
		t.Fatalf("重新加载: %s %v", m, custom)
	}
	if m, custom := s2.ModeOf("xss-script"); m != ModeOff || !custom {
		t.Fatalf("重新加载: %s %v", m, custom)
	}
	if s.SetDefault("x", "a") == nil || s.SetRule("a", "x", "a") == nil {
		t.Fatal("未知模式应报错")
	}
	b, _ := json.Marshal(p2)
	if !strings.Contains(string(b), `"kind":"path"`) || !strings.Contains(Lua, "netsa-shield") {
		t.Fatal("配置或模块内容不完整")
	}
}

// Suricata 规则：每条虚拟补丁一条规则，SID 不重复，拦截模式为 drop，名单为一条 drop ip 规则，特殊字符已转义。
func TestSuricataRules(t *testing.T) {
	eng, _ := detect.NewEngine("", 0)
	s, _ := New("")
	s.SetRule("sqli-union", ModeBlock, "a")
	p := s.Build(eng.VirtualPatches(), []string{"203.0.113.9"})
	text, n, skipped := SuricataRules(p)
	if n < len(p.Rules) && len(skipped) > 5 {
		t.Fatalf("跳过的规则过多: %v", skipped)
	}
	sids := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.Index(line, "sid:")
		j := strings.Index(line[i:], ";")
		sid := line[i : i+j]
		if sids[sid] {
			t.Fatalf("SID 重复: %s", sid)
		}
		sids[sid] = true
		if (strings.Count(line, `"`)-strings.Count(line, `\"`))%2 != 0 {
			t.Fatalf("引号不配对: %s", line)
		}
	}
	if !strings.Contains(text, "drop ip [203.0.113.9]") || !strings.Contains(text, "[sqli-union]") {
		t.Fatal("缺少名单或规则")
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "[sqli-union]") && !strings.HasPrefix(line, "drop ") {
			t.Fatalf("拦截模式应为 drop: %s", line)
		}
	}
	if got := escPCRE(`a/b;c"d\/e`); got != `a\/b\;c\"d\/e` {
		t.Fatalf("转义: %s", got)
	}
}
