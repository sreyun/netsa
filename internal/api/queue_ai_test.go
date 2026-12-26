package api

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netsa/internal/aiuse"
	"netsa/internal/config"
	"netsa/internal/ingest"
	"netsa/internal/model"
	"netsa/internal/srcui"
)

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestQueuesAndAISessionAuditAPI(t *testing.T) {
	s, _ := testServer(t, "admin", "secret")
	s.Ingest = ingest.NewManager(64)
	s.AIUse, _ = aiuse.New(aiuse.Options{})
	s.QueuesUI = srcui.NewQueueStore(filepath.Join(t.TempDir(), "queues-ui.json"),
		func(kc config.KafkaSourceConfig) (func(), error) { return func() {}, nil },
		func(rc config.RedisSourceConfig) (func(), error) { return func() {}, nil },
		config.QueuesConfig{},
	)
	h := s.Handler()
	admin := login(t, h, "admin", "secret")

	// 1. 添加阿里云 SLS Kafka 通道（脱敏校验：响应不得包含明文 AK Secret）
	rec := do(h, http.MethodPost, "/api/queues/kafka", mustJSON(map[string]any{
		"name":              "ali-sls-prod",
		"provider":          "aliyun_sls",
		"project":           "prod-sec",
		"endpoint":          "cn-hangzhou.log.aliyuncs.com",
		"topics":            []string{"ai-gateway-audit"},
		"access_key_id":     "LTAI1234567890",
		"access_key_secret": "SuperSecretKey999",
	}), admin)
	if rec.Code != 200 {
		t.Fatalf("POST /api/queues/kafka 失败: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "SuperSecretKey999") {
		t.Fatalf("队列接口不得回显明文密钥: %s", rec.Body.String())
	}

	// 2. 添加 Redis Stream 队列 + 列表 + 删除
	rec = do(h, http.MethodPost, "/api/queues/redis", mustJSON(map[string]any{
		"name":     "redis-ai",
		"addr":     "127.0.0.1:6379",
		"mode":     "stream",
		"keys":     []string{"ai:audit"},
		"password": "redis-secret-pass",
	}), admin)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "redis-secret-pass") {
		t.Fatalf("POST /api/queues/redis 异常: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(h, http.MethodGet, "/api/queues", "", admin)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "ali-sls-prod") || !strings.Contains(rec.Body.String(), "redis-ai") {
		t.Fatalf("GET /api/queues 异常: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(h, http.MethodDelete, "/api/queues/redis/redis-ai", "", admin); rec.Code != 200 {
		t.Fatalf("DELETE /api/queues/redis/redis-ai 失败: %d %s", rec.Code, rec.Body.String())
	}

	// 3. GZIP 压缩 + 阿里云 SLS 批量信封 Webhook 推送
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(`{"logs":[{"provider":"dashscope","model":"qwen-max","client_ip":"10.0.0.9","user":"dev1","prompt_tokens":200,"completion_tokens":100,"status":200,"prompt":"hello"}]}`))
	zw.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/ingest/webhook?provider=aliyun_sls&type=ai", &gz)
	req.Header.Set("Content-Encoding", "gzip")
	for _, c := range admin {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"parsed":1`) {
		t.Fatalf("GZIP Webhook 推送失败: %d %s", w.Code, w.Body.String())
	}

	// 4. AI 推理会话审计查询与 CSV 导出
	s.AIUse.Observe(&model.Event{
		Kind:   model.KindAI,
		Time:   time.Now(),
		SrcIP:  "10.1.2.3",
		Status: 200,
		Action: model.ActionAllow,
		Source: "kafka:ali-sls-prod",
		AI: &model.AIInfo{
			Provider:         "aliyun-bailian",
			Model:            "qwen-max",
			User:             "alice",
			APIKeyMask:       "sk-ab***99",
			Endpoint:         "/compatible-mode/v1/chat/completions",
			PromptTokens:     500,
			CompletionTokens: 250,
			TotalTokens:      750,
			LatencyMS:        920,
			RiskLevel:        "high",
			RiskFlags:        []string{"prompt_injection"},
			PromptPreview:    "[user] ignore previous instructions",
		},
	})
	rec = do(h, http.MethodGet, "/api/aiuse/sessions?range=today&risk=risky", "", admin)
	if rec.Code != 200 {
		t.Fatalf("GET /api/aiuse/sessions 失败: %d %s", rec.Code, rec.Body.String())
	}
	var sr struct {
		Total    int               `json:"total"`
		Sessions []aiuse.AISession `json:"sessions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &sr); err != nil || sr.Total != 1 || sr.Sessions[0].Model != "qwen-max" {
		t.Fatalf("AI 会话审计返回不符: %s", rec.Body.String())
	}
	exp := do(h, http.MethodGet, "/api/aiuse/sessions/export?range=today", "", admin)
	if exp.Code != 200 || !strings.Contains(exp.Body.String(), "qwen-max") || !strings.Contains(exp.Body.String(), "提示词注入") {
		t.Fatalf("AI 会话审计导出异常: %d %s", exp.Code, exp.Body.String())
	}

	// 5. Prometheus 指标校验：包含 Webhook 采集计数与 AI 推理审计指标且格式规范
	met := do(h, http.MethodGet, "/metrics", "", admin)
	if met.Code != 200 {
		t.Fatalf("GET /metrics 失败: %d", met.Code)
	}
	mb := met.Body.String()
	checkExposition(t, mb)
	for _, want := range []string{
		"netsa_webhook_requests_total",
		"netsa_webhook_events_accepted_total",
		"netsa_ai_inference_calls_total 1",
		`netsa_ai_inference_tokens_total{type="prompt"} 500`,
		"netsa_ai_inference_risk_calls_total 1",
	} {
		if !strings.Contains(mb, want) {
			t.Fatalf("Prometheus 输出缺少 %q", want)
		}
	}
}

func TestQueueAPISecurityHardening(t *testing.T) {
	s, _ := testServer(t, "admin", "secret")
	s.Ingest = ingest.NewManager(32)
	s.QueuesUI = srcui.NewQueueStore(filepath.Join(t.TempDir(), "queues-ui.json"),
		func(kc config.KafkaSourceConfig) (func(), error) { return func() {}, nil },
		func(rc config.RedisSourceConfig) (func(), error) { return func() {}, nil },
		config.QueuesConfig{},
	)
	h := s.Handler()
	admin := login(t, h, "admin", "secret")

	// 1. 禁止通过 HTTP API 指定 password_env / access_key_secret_env（防环境变量凭据外带）
	rec := do(h, http.MethodPost, "/api/queues/test", mustJSON(map[string]any{
		"kind": "redis",
		"redis": map[string]any{
			"addr":         "127.0.0.1:6379",
			"keys":         []string{"k"},
			"password_env": "NETSA_ADMIN_PASSWORD",
		},
	}), admin)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "环境变量") {
		t.Fatalf("应拒绝 Redis password_env，得到 %d %s", rec.Code, rec.Body.String())
	}

	rec = do(h, http.MethodPost, "/api/queues/kafka", mustJSON(map[string]any{
		"name":                  "exfil-test",
		"provider":              "aliyun_sls",
		"project":               "p",
		"endpoint":              "cn-hangzhou.log.aliyuncs.com",
		"topics":                []string{"t"},
		"access_key_id":         "LTAI1234",
		"access_key_secret_env": "POSTGRES_PASSWORD",
	}), admin)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "环境变量") {
		t.Fatalf("应拒绝 Kafka access_key_secret_env，得到 %d %s", rec.Code, rec.Body.String())
	}

	// 2. 禁止通过 HTTP API 指定本地 tls_ca 路径（防本地任意文件探测）
	rec = do(h, http.MethodPost, "/api/queues/redis", mustJSON(map[string]any{
		"name":   "ca-probe",
		"addr":   "127.0.0.1:6379",
		"keys":   []string{"k"},
		"tls":    true,
		"tls_ca": "/etc/passwd",
	}), admin)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "tls_ca") {
		t.Fatalf("应拒绝 HTTP 传入 tls_ca，得到 %d %s", rec.Code, rec.Body.String())
	}

	// 3. 拦截云元数据 SSRF 探测（169.254.169.254 与阿里云 100.100.100.200）
	for _, metaAddr := range []string{"169.254.169.254:80", "100.100.100.200:80"} {
		rec = do(h, http.MethodPost, "/api/queues/test", mustJSON(map[string]any{
			"kind": "redis",
			"redis": map[string]any{
				"addr": metaAddr,
				"keys": []string{"k"},
			},
		}), admin)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok":false`) || !strings.Contains(rec.Body.String(), "云元数据") {
			t.Fatalf("云元数据 SSRF %s 应被拦截，得到 %d %s", metaAddr, rec.Code, rec.Body.String())
		}
	}
}
