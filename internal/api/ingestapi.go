package api

import (
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netsa/internal/ingest"
	"netsa/internal/model"
	"netsa/internal/parser"
)

// webhookParsers 按来源名与类型缓存自动格式识别器，避免每次 HTTP 推送重新探测格式。
var (
	webhookParserMu sync.Mutex
	webhookParsers  = map[string]*parser.Auto{}

	webhookRateMu sync.Mutex
	webhookRates  = map[string]*webhookBucket{}

	whRequests    atomic.Int64
	whAccepted    atomic.Int64
	whFailed      atomic.Int64
	whRateLimited atomic.Int64
)

type webhookBucket struct {
	tokens float64
	last   time.Time
}

const (
	webhookRatePerSec = 60.0 // 单客户端/来源每秒持续推送上限
	webhookRateBurst  = 120.0
)

func allowWebhookRate(key string, now time.Time) bool {
	webhookRateMu.Lock()
	defer webhookRateMu.Unlock()
	if len(webhookRates) >= 1024 {
		for k, b := range webhookRates {
			if now.Sub(b.last) > 5*time.Minute {
				delete(webhookRates, k)
			}
		}
		if len(webhookRates) >= 1024 {
			for k := range webhookRates {
				delete(webhookRates, k)
				break
			}
		}
	}
	b := webhookRates[key]
	if b == nil {
		webhookRates[key] = &webhookBucket{tokens: webhookRateBurst - 1, last: now}
		return true
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * webhookRatePerSec
		if b.tokens > webhookRateBurst {
			b.tokens = webhookRateBurst
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func webhookTelemetrySnapshot() map[string]int64 {
	return map[string]int64{
		"requests":     whRequests.Load(),
		"accepted":     whAccepted.Load(),
		"failed":       whFailed.Load(),
		"rate_limited": whRateLimited.Load(),
	}
}

func getWebhookParser(source, typ string) (*parser.Auto, error) {
	key := source + "|" + typ
	webhookParserMu.Lock()
	defer webhookParserMu.Unlock()
	if p := webhookParsers[key]; p != nil {
		return p, nil
	}
	if len(webhookParsers) >= 200 {
		for k := range webhookParsers {
			delete(webhookParsers, k)
			break
		}
	}
	p, err := parser.NewAuto(typ, "")
	if err != nil {
		return nil, err
	}
	webhookParsers[key] = p
	return p, nil
}

// ingestWebhook 通过 HTTP POST 接收外部日志推送（POST /api/ingest/webhook?source=xxx&type=auto&provider=aliyun_sls|tencent_cls|huawei_lts）：
// 适配阿里云 SLS、腾讯云 CLS、华为云 LTS、Cloudflare Logpush、Fluent Bit、Vector、Filebeat、云 WAF、Falco、K8s Audit、AI 网关等场景。
// 请求体支持：gzip 压缩（Content-Encoding: gzip）、单条 JSON、JSON 数组、NDJSON、云日志批量信封（logs / events / Records / LogGroupList）或纯文本（上限 4 MB 压缩 / 16 MB 解压 / 2000 条）。
func (s *Server) ingestWebhook(w http.ResponseWriter, r *http.Request) {
	if s.Ingest == nil {
		writeError(w, http.StatusServiceUnavailable, "采集通道未就绪")
		return
	}
	whRequests.Add(1)
	q := r.URL.Query()
	source := strings.TrimSpace(q.Get("source"))
	if source == "" {
		source = strings.TrimSpace(q.Get("provider"))
	}
	if source == "" {
		source = "webhook"
	}
	source = "webhook:" + guardClean(source, 48)
	clientIP := s.clientIP(r)
	if !allowWebhookRate(clientIP+"|"+source, s.now()) {
		whRateLimited.Add(1)
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusTooManyRequests, "Webhook 推送速率超出上限，请稍后重试或改用 Kafka / Redis 队列通道")
		return
	}
	typ := strings.TrimSpace(q.Get("type"))
	if typ == "" {
		typ = "auto"
	}
	auto, err := getWebhookParser(source, typ)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var body io.Reader = io.LimitReader(r.Body, 4<<20+1)
	maxBytes := int64(4 << 20)
	if strings.Contains(strings.ToLower(r.Header.Get("Content-Encoding")), "gzip") {
		gr, err := gzip.NewReader(body)
		if err != nil {
			writeError(w, http.StatusBadRequest, "gzip 解压失败")
			return
		}
		defer gr.Close()
		maxBytes = 16 << 20
		body = io.LimitReader(gr, maxBytes+1)
	}
	raw, err := io.ReadAll(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "读取请求体失败")
		return
	}
	if int64(len(raw)) > maxBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "单次推送数据量超过上限")
		return
	}
	lines := ingest.ExtractPayloadLines(raw, 2000)
	if len(lines) == 0 {
		writeError(w, http.StatusBadRequest, "请求体为空")
		return
	}

	var batch []*model.Event
	var parsed, failed, skipped int
	for _, l := range lines {
		if parser.Skippable(l) {
			skipped++
			continue
		}
		if ev, ok := auto.Parse(l); ok {
			ev.Source = source
			if ev.SubjectHost && ev.SrcIP == "127.0.0.1" && clientIP != "" {
				ev.SrcIP = clientIP
			}
			batch = append(batch, ev)
			parsed++
		} else if auto.Known(l) {
			skipped++
		} else {
			failed++
		}
	}
	if len(batch) > 0 {
		select {
		case s.Ingest.Out <- batch:
			whAccepted.Add(int64(len(batch)))
		default:
			writeError(w, http.StatusServiceUnavailable, "检测流水线繁忙，请稍后重试")
			return
		}
	}
	if failed > 0 {
		whFailed.Add(int64(failed))
	}
	writeJSON(w, map[string]any{
		"source":   source,
		"accepted": len(batch),
		"parsed":   parsed,
		"failed":   failed,
		"skipped":  skipped,
		"detected": auto.Detected(),
	})
}
