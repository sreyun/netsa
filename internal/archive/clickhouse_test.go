package archive

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"netsa/internal/model"
)

func TestClickHouseArchiveBatchWriteAndSSRF(t *testing.T) {
	// 1. SSRF 检查拒绝云元数据
	if _, err := OpenClickHouse(context.Background(), ClickHouseOptions{URL: "http://169.254.169.254:8123"}); err == nil {
		t.Fatalf("应拒绝指向云元数据地址的 ClickHouse URL")
	}

	var mu sync.Mutex
	var queries []string
	var payloads []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		queries = append(queries, q)
		if len(b) > 0 {
			payloads = append(payloads, string(b))
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ch, err := OpenClickHouse(context.Background(), ClickHouseOptions{
		URL:           srv.URL,
		Database:      "netsa_test",
		RetentionDays: 90,
		BatchSize:     2,
		FlushInterval: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	ch.Add(&model.Alert{ID: 1, Time: time.Now(), SrcIP: "203.0.113.10", RuleID: "sqli-1", Name: "SQL注入", Severity: model.SevHigh})
	ch.Add(&model.Alert{ID: 2, Time: time.Now(), SrcIP: "203.0.113.11", RuleID: "xss-1", Name: "XSS", Severity: model.SevMedium})
	ch.AddAISession(AISessionRecord{Time: time.Now(), SrcIP: "10.0.0.8", Provider: "openai", Model: "gpt-4o", Action: "redact", TotalTokens: 1200})

	time.Sleep(350 * time.Millisecond)
	ch.Close()

	st := ch.Status()
	if !st.Ready || st.Written != 2 || st.AIWritten != 1 {
		t.Fatalf("ClickHouse 写入统计异常: %+v", st)
	}
	mu.Lock()
	defer mu.Unlock()
	hasDDL, hasAlertInsert, hasAIInsert := false, false, false
	for _, q := range queries {
		if strings.Contains(q, "CREATE TABLE IF NOT EXISTS netsa_test.netsa_alerts") {
			hasDDL = true
		}
		if strings.Contains(q, "INSERT INTO netsa_test.netsa_alerts FORMAT JSONEachRow") {
			hasAlertInsert = true
		}
		if strings.Contains(q, "INSERT INTO netsa_test.netsa_ai_sessions FORMAT JSONEachRow") {
			hasAIInsert = true
		}
	}
	if !hasDDL || !hasAlertInsert || !hasAIInsert {
		t.Fatalf("缺少预期 ClickHouse 语句: %v", queries)
	}
}
