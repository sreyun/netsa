package forward

import (
	"encoding/json"
	"testing"
	"time"

	"netsa/internal/model"
)

func TestFormatOCSF(t *testing.T) {
	al := &model.Alert{
		ID: 1001, Time: time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC),
		SrcIP: "203.0.113.45", Location: "中国 上海", RuleID: "sqli-union",
		Name: "SQL 联合查询注入", Category: "SQL注入", Severity: model.SevCritical,
		Phase: model.PhaseExploit, Result: model.ResultBlocked, Target: "api.corp.local/v1/users",
		Method: "GET", Status: 403, Evidence: "UNION SELECT", Source: "nginx",
	}
	raw := Format("ocsf", al, "soc-01", "2.0.0")
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("OCSF JSON 无效: %v (%s)", err, string(raw))
	}
	if doc["class_uid"] != float64(2001) || doc["severity_id"] != float64(5) || doc["status_id"] != float64(4) {
		t.Fatalf("OCSF 核心字段不符预期: %+v", doc)
	}
	meta, _ := doc["metadata"].(map[string]any)
	if meta["version"] != "1.1.0" {
		t.Fatalf("期望 OCSF 1.1.0 版本: %+v", meta)
	}
}
