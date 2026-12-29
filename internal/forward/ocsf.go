package forward

import (
	"encoding/json"
	"strconv"

	"netsa/internal/model"
)

// ocsfBody 将 NETSA 告警映射为 Open Cybersecurity Schema Framework (OCSF v1.1.0) Security Finding (class_uid=2001)，
// 便于无缝对接 AWS Security Lake、Elastic、Splunk、ClickHouse/Doris 安全数据湖。
func ocsfBody(a *model.Alert, version string) string {
	sevID := 1
	switch a.Severity {
	case model.SevCritical:
		sevID = 5
	case model.SevHigh:
		sevID = 4
	case model.SevMedium:
		sevID = 3
	case model.SevLow:
		sevID = 2
	}
	statusID := 1 // New
	if a.Result == model.ResultBlocked {
		statusID = 4 // Resolved / Blocked
	}
	doc := map[string]any{
		"class_uid":     2001,
		"class_name":    "Security Finding",
		"category_uid":  2,
		"category_name": "Findings",
		"activity_id":   1,
		"activity_name": "Create",
		"type_uid":      200101,
		"severity_id":   sevID,
		"severity":      a.Severity.String(),
		"status_id":     statusID,
		"status":        a.Result,
		"time":          a.Time.UTC().UnixMilli(),
		"message":       a.Name,
		"metadata": map[string]any{
			"version": "1.1.0",
			"product": map[string]any{
				"name":        "NETSA",
				"vendor_name": "SREYUN",
				"version":     version,
			},
		},
		"finding_info": map[string]any{
			"uid":   strconv.FormatUint(a.ID, 10),
			"title": a.Name,
			"types": []string{a.Category},
			"analytic": map[string]any{
				"uid":  a.RuleID,
				"name": a.Name,
			},
		},
		"src_endpoint": map[string]any{
			"ip":       a.SrcIP,
			"location": map[string]any{"desc": a.Location},
		},
		"dst_endpoint": map[string]any{
			"hostname": a.Target,
		},
		"unmapped": map[string]any{
			"phase":       a.Phase,
			"proven":      a.Proven,
			"method":      a.Method,
			"http_status": a.Status,
			"evidence":    a.Evidence,
			"source":      a.Source,
			"incident_id": a.IncidentID,
			"asset":       a.Asset,
			"vuln":        a.Vuln,
		},
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return `{"error":"ocsf_encode"}`
	}
	return string(b)
}
