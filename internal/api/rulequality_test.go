package api

import (
	"strings"
	"testing"
)

func TestRuleAdvice(t *testing.T) {
	noisy := ruleQuality{Alerts: 300, Failed: 295, Sources: 40, TopSource: "203.0.113.1", SourceTop: 0.1, Precision: -1}
	if tips := ruleAdvice(noisy); len(tips) != 1 || !strings.Contains(tips[0], "失败或被拦截") {
		t.Fatalf("失败探测为主: %v", tips)
	}
	one := ruleQuality{Alerts: 40, Sources: 2, TopSource: "198.51.100.7", SourceTop: 0.9, Precision: -1}
	if tips := ruleAdvice(one); len(tips) != 1 || !strings.Contains(tips[0], "198.51.100.7") {
		t.Fatalf("单一来源: %v", tips)
	}
	api := ruleQuality{Alerts: 40, Sources: 12, TopTarget: "/search", TargetTop: 0.95, Precision: -1}
	if tips := ruleAdvice(api); len(tips) != 1 || !strings.Contains(tips[0], "/search") {
		t.Fatalf("集中在一个接口: %v", tips)
	}
	scan := ruleQuality{Alerts: 40, Sources: 12, TopTarget: "/wp-login.php", TargetTop: 0.95, Failed: 40, Precision: -1}
	for _, tip := range ruleAdvice(scan) {
		if strings.Contains(tip, "正常写法") {
			t.Fatalf("扫描器探测失败的页面不应建议为正常写法: %v", tip)
		}
	}
	fp := ruleQuality{Alerts: 5, Precision: 0.2, TP: 1, FP: 4, Calibrated: true, Success: 1}
	if tips := ruleAdvice(fp); len(tips) != 2 || !strings.Contains(tips[1], "已自动下调") {
		t.Fatalf("误报率高: %v", tips)
	}
	if tips := ruleAdvice(ruleQuality{Alerts: 3, Precision: -1}); len(tips) != 0 {
		t.Fatalf("正常规则不应有建议: %v", tips)
	}
	s, _ := testServer(t, "", "")
	if rec := get(s.Handler(), "/api/rules/quality"); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"rules":[]`) {
		t.Fatalf("没有告警时: %d %s", rec.Code, rec.Body.String())
	}
}
