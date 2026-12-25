package shield

import (
	"path/filepath"
	"strings"
	"testing"

	"netsa/internal/detect"
)

func TestBatchAndSuricataModes(t *testing.T) {
	eng, err := detect.NewEngine("", 0)
	if err != nil {
		t.Fatal(err)
	}
	patches := eng.VirtualPatches()
	path := filepath.Join(t.TempDir(), "shield.json")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}

	n, err := s.SetBatch([]string{"sqli-union", "xss-script"}, ModeBlock, "admin")
	if err != nil || n != 2 {
		t.Fatalf("批量切换失败: n=%d err=%v", n, err)
	}
	p := s.Build(patches, []string{"203.0.113.9"})

	// ids 模式：全部规则和封禁名单均应为 alert
	idsText, idsCount, _ := SuricataRulesWithMode(p, "ids")
	if idsCount == 0 || strings.Contains(idsText, "\ndrop ") || strings.HasPrefix(idsText, "drop ") {
		t.Fatalf("IDS 模式不应出现 drop 动作: count=%d", idsCount)
	}
	if !strings.Contains(idsText, "alert ip [203.0.113.9]") {
		t.Fatal("IDS 模式封禁名单应使用 alert")
	}

	// ips 模式：全部规则和封禁名单均应为 drop
	ipsText, ipsCount, _ := SuricataRulesWithMode(p, "ips")
	if ipsCount != idsCount || strings.Contains(ipsText, "\nalert ") {
		t.Fatalf("IPS 模式不应出现 alert 动作: ips=%d ids=%d", ipsCount, idsCount)
	}
	if !strings.Contains(ipsText, "drop ip [203.0.113.9]") {
		t.Fatal("IPS 模式封禁名单应使用 drop")
	}

	// ResetAll 一键切回观察
	cleared, err := s.ResetAll(ModeObserve, "admin")
	if err != nil || cleared != 2 {
		t.Fatalf("ResetAll 失败: cleared=%d err=%v", cleared, err)
	}
	s2, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if m, custom := s2.ModeOf("sqli-union"); m != ModeObserve || custom {
		t.Fatalf("ResetAll 后重启应恢复默认观察: %s %v", m, custom)
	}
}
