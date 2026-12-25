package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"

	"netsa/internal/model"
	"netsa/internal/parser"
)

// webhookParsers 按来源名与类型缓存自动格式识别器，避免每次 HTTP 推送重新探测格式。
var (
	webhookParserMu sync.Mutex
	webhookParsers  = map[string]*parser.Auto{}
)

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

// ingestWebhook 通过 HTTP POST 接收外部日志推送（POST /api/ingest/webhook?source=xxx&type=auto）：
// 适配 Cloudflare Logpush、Fluent Bit、Vector、Filebeat、云 WAF、Falco、K8s Audit Webhook 等无 Syslog 条件的云原生场景。
// 请求体支持：单条 JSON 对象、JSON 数组、NDJSON（每行一条 JSON）或纯文本日志行（上限 4 MB / 2000 条）。
func (s *Server) ingestWebhook(w http.ResponseWriter, r *http.Request) {
	if s.Ingest == nil {
		writeError(w, http.StatusServiceUnavailable, "采集通道未就绪")
		return
	}
	q := r.URL.Query()
	source := strings.TrimSpace(q.Get("source"))
	if source == "" {
		source = "webhook"
	}
	source = "webhook:" + guardClean(source, 48)
	typ := strings.TrimSpace(q.Get("type"))
	if typ == "" {
		typ = "auto"
	}
	auto, err := getWebhookParser(source, typ)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "读取请求体失败")
		return
	}
	if len(raw) > 4<<20 {
		writeError(w, http.StatusRequestEntityTooLarge, "单次推送不能超过 4 MB")
		return
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		writeError(w, http.StatusBadRequest, "请求体为空")
		return
	}

	var lines []string
	if trimmed[0] == '[' {
		var arr []json.RawMessage
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			writeError(w, http.StatusBadRequest, "JSON 数组格式无效")
			return
		}
		for _, item := range arr {
			if len(lines) >= 2000 {
				break
			}
			lines = append(lines, string(bytes.TrimSpace(item)))
		}
	} else {
		for _, line := range bytes.Split(trimmed, []byte("\n")) {
			line = bytes.TrimSpace(line)
			if len(line) == 0 {
				continue
			}
			if len(lines) >= 2000 {
				break
			}
			lines = append(lines, string(line))
		}
	}

	var batch []*model.Event
	var parsed, failed, skipped int
	clientIP := s.clientIP(r)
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
		default:
			writeError(w, http.StatusServiceUnavailable, "检测流水线繁忙，请稍后重试")
			return
		}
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
