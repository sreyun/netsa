package api

import (
	"errors"
	"net/http"
	"os"
	"strings"

	"netsa/internal/config"
	"netsa/internal/ingest"
)

// ---------------- 高吞吐日志队列与云日志平台接入管理（Kafka / Redis / 阿里云 SLS / 腾讯云 CLS / 华为云 LTS） ----------------

func (s *Server) queuesList(w http.ResponseWriter, r *http.Request) {
	var cfg config.QueuesConfig
	if s.Cfg != nil {
		cfg = s.Cfg.Queues
	}
	res := s.QueuesUI.List(cfg)
	res["editable"] = s.QueuesUI != nil
	res["webhook"] = map[string]any{
		"endpoint": "/api/ingest/webhook?source=<来源名>&type=auto",
		"formats":  []string{"JSON 对象", "JSON 数组", "NDJSON", "GZIP 压缩", "阿里云 SLS logs", "腾讯云 CLS LogGroupList", "华为云 LTS events", "纯文本"},
	}
	writeJSON(w, res)
}

func (s *Server) queueKafkaCreate(w http.ResponseWriter, r *http.Request) {
	if s.QueuesUI == nil {
		writeError(w, http.StatusServiceUnavailable, "当前模式不支持在页面添加队列通道")
		return
	}
	var kc config.KafkaSourceConfig
	if !decodeForm(w, r, &kc) {
		return
	}
	it, err := s.QueuesUI.AddKafka(kc, s.user(r))
	s.audit(r, "添加 Kafka / 云日志通道", strings.TrimSpace(kc.Name)+"（"+strings.Join(kc.Topics, ",")+"）", err)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, it)
}

func (s *Server) queueRedisCreate(w http.ResponseWriter, r *http.Request) {
	if s.QueuesUI == nil {
		writeError(w, http.StatusServiceUnavailable, "当前模式不支持在页面添加队列通道")
		return
	}
	var rc config.RedisSourceConfig
	if !decodeForm(w, r, &rc) {
		return
	}
	it, err := s.QueuesUI.AddRedis(rc, s.user(r))
	s.audit(r, "添加 Redis 日志队列", strings.TrimSpace(rc.Name)+"（"+strings.TrimSpace(rc.Addr)+"）", err)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, it)
}

func (s *Server) queueDelete(w http.ResponseWriter, r *http.Request) {
	if s.QueuesUI == nil {
		writeError(w, http.StatusServiceUnavailable, "当前模式不支持删除队列通道")
		return
	}
	kind, name := r.PathValue("kind"), r.PathValue("name")
	err := s.QueuesUI.Delete(kind, name)
	s.audit(r, "删除队列日志通道", kind+":"+name, err)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, os.ErrNotExist) {
			code = http.StatusNotFound
		}
		writeError(w, code, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) queueTest(w http.ResponseWriter, r *http.Request) {
	var f struct {
		Kind  string                    `json:"kind"` // kafka | redis
		Kafka *config.KafkaSourceConfig `json:"kafka"`
		Redis *config.RedisSourceConfig `json:"redis"`
	}
	if !decodeForm(w, r, &f) {
		return
	}
	kind := strings.ToLower(strings.TrimSpace(f.Kind))
	var msg string
	var err error
	switch kind {
	case "kafka":
		if f.Kafka == nil {
			writeError(w, http.StatusBadRequest, "缺少 kafka 连接参数")
			return
		}
		msg, err = ingest.TestKafka(r.Context(), *f.Kafka)
		s.audit(r, "测试 Kafka / 云日志连通性", strings.TrimSpace(f.Kafka.Provider)+" "+strings.Join(f.Kafka.Brokers, ","), err)
	case "redis":
		if f.Redis == nil {
			writeError(w, http.StatusBadRequest, "缺少 redis 连接参数")
			return
		}
		msg, err = ingest.TestRedis(r.Context(), *f.Redis)
		s.audit(r, "测试 Redis 队列连通性", strings.TrimSpace(f.Redis.Addr), err)
	default:
		writeError(w, http.StatusBadRequest, "kind 只能是 kafka 或 redis")
		return
	}
	if err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "message": msg})
}
