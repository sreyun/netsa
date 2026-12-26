package srcui

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"netsa/internal/config"
	"netsa/internal/parser"
)

// QueueKafkaItem 是页面维护的一条 Kafka / 云日志平台消费通道记录。
type QueueKafkaItem struct {
	config.KafkaSourceConfig
	User    string    `json:"user,omitempty"`
	Created time.Time `json:"created"`
}

// QueueRedisItem 是页面维护的一条 Redis 队列消费通道记录。
type QueueRedisItem struct {
	config.RedisSourceConfig
	User    string    `json:"user,omitempty"`
	Created time.Time `json:"created"`
}

type queueFile struct {
	Kafka []QueueKafkaItem `json:"kafka,omitempty"`
	Redis []QueueRedisItem `json:"redis,omitempty"`
}

// QueueStore 管理在页面上添加的 Kafka / Redis / 云日志平台消费通道：
// 保存在状态目录（0600 权限，密钥不回显到接口），增删立即生效，重启自动恢复。
type QueueStore struct {
	mu         sync.Mutex
	path       string
	kafka      []QueueKafkaItem
	redis      []QueueRedisItem
	stops      map[string]func() // key: "kafka:<name>" / "redis:<name>"
	running    map[string]bool
	taken      map[string]bool // 配置文件中已定义的队列名称
	startKafka func(config.KafkaSourceConfig) (func(), error)
	startRedis func(config.RedisSourceConfig) (func(), error)
}

// NewQueueStore 创建队列数据源存储。
func NewQueueStore(path string, startKafka func(config.KafkaSourceConfig) (func(), error), startRedis func(config.RedisSourceConfig) (func(), error), cfg config.QueuesConfig) *QueueStore {
	qs := &QueueStore{
		path:       path,
		stops:      map[string]func(){},
		running:    map[string]bool{},
		taken:      map[string]bool{},
		startKafka: startKafka,
		startRedis: startRedis,
	}
	for _, k := range cfg.Kafka {
		qs.taken["kafka:"+strings.TrimSpace(k.Name)] = true
	}
	for _, r := range cfg.Redis {
		qs.taken["redis:"+strings.TrimSpace(r.Name)] = true
	}
	return qs
}

// Load 从磁盘恢复页面添加的队列通道并启动。
func (s *QueueStore) Load() []error {
	if s == nil || s.path == "" {
		return nil
	}
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return []error{err}
	}
	var f queueFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return []error{fmt.Errorf("%s: %w", s.path, err)}
	}
	var errs []error
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, it := range f.Kafka {
		key := "kafka:" + strings.TrimSpace(it.Name)
		if s.taken[key] {
			errs = append(errs, fmt.Errorf("页面队列 %s 与配置文件重名，已跳过", key))
			continue
		}
		s.kafka = append(s.kafka, it)
		if s.startKafka != nil {
			stop, err := s.startKafka(it.KafkaSourceConfig)
			if err != nil {
				errs = append(errs, fmt.Errorf("页面队列 %s 启动失败: %w", key, err))
			} else {
				s.stops[key], s.running[key] = stop, true
			}
		}
	}
	for _, it := range f.Redis {
		key := "redis:" + strings.TrimSpace(it.Name)
		if s.taken[key] {
			errs = append(errs, fmt.Errorf("页面队列 %s 与配置文件重名，已跳过", key))
			continue
		}
		s.redis = append(s.redis, it)
		if s.startRedis != nil {
			stop, err := s.startRedis(it.RedisSourceConfig)
			if err != nil {
				errs = append(errs, fmt.Errorf("页面队列 %s 启动失败: %w", key, err))
			} else {
				s.stops[key], s.running[key] = stop, true
			}
		}
	}
	return errs
}

// List 返回脱敏后的队列通道清单（不含密码与 AK Secret，仅标记是否已配置）。
func (s *QueueStore) List(cfg config.QueuesConfig) map[string]any {
	kafkaOut := make([]map[string]any, 0, len(cfg.Kafka))
	redisOut := make([]map[string]any, 0, len(cfg.Redis))
	for _, k := range cfg.Kafka {
		kafkaOut = append(kafkaOut, kafkaView(k, "config", "", time.Time{}, true))
	}
	for _, r := range cfg.Redis {
		redisOut = append(redisOut, redisView(r, "config", "", time.Time{}, true))
	}
	if s != nil {
		s.mu.Lock()
		for _, it := range s.kafka {
			kafkaOut = append(kafkaOut, kafkaView(it.KafkaSourceConfig, "ui", it.User, it.Created, s.running["kafka:"+it.Name]))
		}
		for _, it := range s.redis {
			redisOut = append(redisOut, redisView(it.RedisSourceConfig, "ui", it.User, it.Created, s.running["redis:"+it.Name]))
		}
		s.mu.Unlock()
	}
	return map[string]any{
		"kafka":     kafkaOut,
		"redis":     redisOut,
		"providers": config.KafkaProviderLabel,
	}
}

func kafkaView(k config.KafkaSourceConfig, source, user string, created time.Time, running bool) map[string]any {
	prov := strings.ToLower(strings.TrimSpace(k.Provider))
	if prov == "" {
		prov = "kafka"
	}
	return map[string]any{
		"name":           k.Name,
		"provider":       prov,
		"provider_label": config.KafkaProviderLabel[prov],
		"brokers":        k.Brokers,
		"project":        k.Project,
		"endpoint":       k.Endpoint,
		"topics":         k.Topics,
		"group":          k.Group,
		"type":           k.Type,
		"host":           k.Host,
		"from_beginning": k.FromBeginning,
		"sasl_mechanism": k.SASLMechanism,
		"username":       k.Username,
		"access_key_id":  maskKey(k.AccessKeyID),
		"has_secret":     k.Password != "" || k.PasswordEnv != "" || k.AccessKeySecret != "" || k.AccessKeySecretEnv != "",
		"tls":            k.TLS,
		"tls_insecure":   k.TLSInsecure,
		"silence":        k.Silence,
		"source":         source,
		"user":           user,
		"created":        created,
		"running":        running,
	}
}

func redisView(r config.RedisSourceConfig, source, user string, created time.Time, running bool) map[string]any {
	mode := r.Mode
	if mode == "" {
		mode = "list"
	}
	return map[string]any{
		"name":         r.Name,
		"addr":         r.Addr,
		"mode":         mode,
		"keys":         r.Keys,
		"group":        r.Group,
		"direction":    r.Direction,
		"db":           r.DB,
		"username":     r.Username,
		"has_password": r.Password != "" || r.PasswordEnv != "",
		"tls":          r.TLS,
		"tls_insecure": r.TLSInsecure,
		"type":         r.Type,
		"host":         r.Host,
		"batch_size":   r.BatchSize,
		"silence":      r.Silence,
		"source":       source,
		"user":         user,
		"created":      created,
		"running":      running,
	}
}

func maskKey(k string) string {
	k = strings.TrimSpace(k)
	if len(k) <= 6 {
		return k
	}
	return k[:4] + "****" + k[len(k)-2:]
}

// AddKafka 添加并立即启动一条 Kafka / 云日志平台消费通道。
func (s *QueueStore) AddKafka(kc config.KafkaSourceConfig, user string) (map[string]any, error) {
	kc.Name = strings.TrimSpace(kc.Name)
	if !nameRe.MatchString(kc.Name) {
		return nil, errors.New("名称只能包含中文、字母、数字与 _ . @ : -，最长 64 个字符")
	}
	if kc.Type == "" {
		kc.Type = "auto"
	}
	if _, err := parser.NewAuto(kc.Type, kc.LogFormat); err != nil {
		return nil, err
	}
	if _, err := config.ParseSilence(kc.Silence, 0); err != nil {
		return nil, fmt.Errorf("断流阈值: %w", err)
	}
	if _, err := kc.Resolve(); err != nil {
		return nil, err
	}

	key := "kafka:" + kc.Name
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.taken[key] {
		return nil, fmt.Errorf("配置文件中已有名为 %s 的 Kafka 队列", kc.Name)
	}
	for _, x := range s.kafka {
		if x.Name == kc.Name {
			return nil, fmt.Errorf("已有名为 %s 的 Kafka 队列", kc.Name)
		}
	}
	if len(s.kafka) >= 64 {
		return nil, errors.New("最多可添加 64 条 Kafka 消费通道")
	}
	if s.startKafka != nil {
		stop, err := s.startKafka(kc)
		if err != nil {
			return nil, err
		}
		s.stops[key], s.running[key] = stop, true
	}
	it := QueueKafkaItem{KafkaSourceConfig: kc, User: user, Created: time.Now()}
	s.kafka = append(s.kafka, it)
	if err := s.saveLocked(); err != nil {
		if stop := s.stops[key]; stop != nil {
			stop()
			delete(s.stops, key)
			delete(s.running, key)
		}
		s.kafka = s.kafka[:len(s.kafka)-1]
		return nil, err
	}
	return kafkaView(kc, "ui", user, it.Created, s.running[key]), nil
}

// AddRedis 添加并立即启动一条 Redis 队列消费通道。
func (s *QueueStore) AddRedis(rc config.RedisSourceConfig, user string) (map[string]any, error) {
	rc.Name = strings.TrimSpace(rc.Name)
	if !nameRe.MatchString(rc.Name) {
		return nil, errors.New("名称只能包含中文、字母、数字与 _ . @ : -，最长 64 个字符")
	}
	if rc.Type == "" {
		rc.Type = "auto"
	}
	if _, err := parser.NewAuto(rc.Type, rc.LogFormat); err != nil {
		return nil, err
	}
	if _, err := config.ParseSilence(rc.Silence, 0); err != nil {
		return nil, fmt.Errorf("断流阈值: %w", err)
	}
	if _, err := rc.Resolve(); err != nil {
		return nil, err
	}

	key := "redis:" + rc.Name
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.taken[key] {
		return nil, fmt.Errorf("配置文件中已有名为 %s 的 Redis 队列", rc.Name)
	}
	for _, x := range s.redis {
		if x.Name == rc.Name {
			return nil, fmt.Errorf("已有名为 %s 的 Redis 队列", rc.Name)
		}
	}
	if len(s.redis) >= 64 {
		return nil, errors.New("最多可添加 64 条 Redis 消费通道")
	}
	if s.startRedis != nil {
		stop, err := s.startRedis(rc)
		if err != nil {
			return nil, err
		}
		s.stops[key], s.running[key] = stop, true
	}
	it := QueueRedisItem{RedisSourceConfig: rc, User: user, Created: time.Now()}
	s.redis = append(s.redis, it)
	if err := s.saveLocked(); err != nil {
		if stop := s.stops[key]; stop != nil {
			stop()
			delete(s.stops, key)
			delete(s.running, key)
		}
		s.redis = s.redis[:len(s.redis)-1]
		return nil, err
	}
	return redisView(rc, "ui", user, it.Created, s.running[key]), nil
}

// Delete 停止并移除一条页面添加的队列通道。
func (s *QueueStore) Delete(kind, name string) error {
	kind = strings.ToLower(strings.TrimSpace(kind))
	name = strings.TrimSpace(name)
	key := kind + ":" + name
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.taken[key] {
		return errors.New("配置文件中的队列通道请在配置文件中修改")
	}
	found := false
	switch kind {
	case "kafka":
		for i, x := range s.kafka {
			if x.Name == name {
				s.kafka = append(s.kafka[:i], s.kafka[i+1:]...)
				found = true
				break
			}
		}
	case "redis":
		for i, x := range s.redis {
			if x.Name == name {
				s.redis = append(s.redis[:i], s.redis[i+1:]...)
				found = true
				break
			}
		}
	default:
		return errors.New("队列类型只能是 kafka 或 redis")
	}
	if !found {
		return os.ErrNotExist
	}
	if stop := s.stops[key]; stop != nil {
		stop()
		delete(s.stops, key)
		delete(s.running, key)
	}
	return s.saveLocked()
}

func (s *QueueStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(queueFile{Kafka: s.kafka, Redis: s.redis}, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
