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

// sanitizeKafkaAPIInput 阻止通过 HTTP 接口读取服务端环境变量或本地文件（防凭据外带与任意文件探测）。
func sanitizeKafkaAPIInput(kc *config.KafkaSourceConfig) error {
	if strings.TrimSpace(kc.PasswordEnv) != "" || strings.TrimSpace(kc.AccessKeySecretEnv) != "" {
		return errors.New("出于安全策略，HTTP 接口不允许引用服务端环境变量（password_env / access_key_secret_env），请直接填写凭据或在配置文件中声明")
	}
	if strings.TrimSpace(kc.TLSCA) != "" {
		return errors.New("出于安全策略，HTTP 接口不允许指定本地 tls_ca 文件路径，请在服务端配置文件中声明")
	}
	return nil
}

// sanitizeRedisAPIInput 阻止通过 HTTP 接口读取服务端环境变量或本地文件。
func sanitizeRedisAPIInput(rc *config.RedisSourceConfig) error {
	if strings.TrimSpace(rc.PasswordEnv) != "" {
		return errors.New("出于安全策略，HTTP 接口不允许引用服务端环境变量（password_env），请直接填写密码或在配置文件中声明")
	}
	if strings.TrimSpace(rc.TLSCA) != "" {
		return errors.New("出于安全策略，HTTP 接口不允许指定本地 tls_ca 文件路径，请在服务端配置文件中声明")
	}
	return nil
}

func (s *Server) queuesList(w http.ResponseWriter, r *http.Request) {
	var cfg config.QueuesConfig
	if s.Cfg != nil {
		cfg = s.Cfg.Queues
	}
	res := s.QueuesUI.List(cfg)
	// 注入实时消费观测数据（状态、已消费行数、解析成功/失败数、最新时间、错误信息）
	if s.Ingest != nil {
		statsByName := map[string]ingest.Stat{}
		for _, st := range s.Ingest.Stats() {
			statsByName[st.Name] = st
		}
		attach := func(prefix string, list any) {
			items, ok := list.([]map[string]any)
			if !ok {
				return
			}
			for _, it := range items {
				name, _ := it["name"].(string)
				if st, ok := statsByName[prefix+name]; ok {
					it["status"] = st.Status
					it["running"] = st.Status == "consuming" || st.Status == "connecting"
					it["lines"] = st.Lines
					it["parsed"] = st.Parsed
					it["failed"] = st.Failed
					it["skipped"] = st.Skipped
					it["silent"] = st.Silent
					it["last_event"] = st.LastEvent
					it["error"] = st.LastError
				}
			}
		}
		attach("kafka:", res["kafka"])
		attach("redis:", res["redis"])
	}
	res["editable"] = s.QueuesUI != nil
	res["webhook"] = map[string]any{
		"endpoint": "/api/ingest/webhook?source=<来源名>&type=auto",
		"formats":  []string{"JSON 对象", "JSON 数组", "NDJSON", "GZIP 压缩", "阿里云 SLS logs", "腾讯云 CLS LogGroupList", "华为云 LTS events", "纯文本"},
		"stats":    webhookTelemetrySnapshot(),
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
	if err := sanitizeKafkaAPIInput(&kc); err != nil {
		s.audit(r, "添加 Kafka / 云日志通道", strings.TrimSpace(kc.Name), err)
		writeError(w, http.StatusBadRequest, err.Error())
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
	if err := sanitizeRedisAPIInput(&rc); err != nil {
		s.audit(r, "添加 Redis 日志队列", strings.TrimSpace(rc.Name), err)
		writeError(w, http.StatusBadRequest, err.Error())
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
		if err := sanitizeKafkaAPIInput(f.Kafka); err != nil {
			s.audit(r, "测试 Kafka / 云日志连通性", strings.TrimSpace(f.Kafka.Provider), err)
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		msg, err = ingest.TestKafka(r.Context(), *f.Kafka)
		s.audit(r, "测试 Kafka / 云日志连通性", strings.TrimSpace(f.Kafka.Provider)+" "+strings.Join(f.Kafka.Brokers, ","), err)
	case "redis":
		if f.Redis == nil {
			writeError(w, http.StatusBadRequest, "缺少 redis 连接参数")
			return
		}
		if err := sanitizeRedisAPIInput(f.Redis); err != nil {
			s.audit(r, "测试 Redis 队列连通性", strings.TrimSpace(f.Redis.Addr), err)
			writeError(w, http.StatusBadRequest, err.Error())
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
