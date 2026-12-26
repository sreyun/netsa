package config

import (
	"fmt"
	"os"
	"strings"
)

// QueuesConfig 配置高吞吐集中式日志队列消费通道（Kafka / Redis 及阿里云 SLS、腾讯云 CLS、华为云 LTS 等云日志平台对接）。
type QueuesConfig struct {
	Kafka []KafkaSourceConfig `yaml:"kafka" json:"kafka,omitempty"`
	Redis []RedisSourceConfig `yaml:"redis" json:"redis,omitempty"`
}

// KafkaProviderLabel 是各 Kafka / 云日志平台预设的中文展示名。
var KafkaProviderLabel = map[string]string{
	"":               "Kafka",
	"kafka":          "Kafka",
	"aliyun_sls":     "阿里云 SLS（Kafka 协议）",
	"tencent_cls":    "腾讯云 CLS（Kafka 协议）",
	"huawei_lts":     "华为云 LTS / DMS Kafka",
	"aliyun_kafka":   "阿里云消息队列 Kafka",
	"tencent_ckafka": "腾讯云 CKafka",
	"huawei_dms":     "华为云 DMS Kafka",
}

// KafkaSourceConfig 描述一个 Kafka / 云日志平台消费通道。
//
// 阿里云 SLS Kafka 消费协议示例：
//
//	provider: aliyun_sls
//	project: my-sls-project
//	endpoint: cn-hangzhou.log.aliyuncs.com     # 自动拼接 project.endpoint:10012
//	topics: [nginx-access, ai-gateway-audit]
//	access_key_id: LTAI...
//	access_key_secret_env: ALIYUN_SLS_SECRET
//
// 腾讯云 CLS Kafka 消费协议示例：
//
//	provider: tencent_cls
//	project: <logset_id>
//	endpoint: ap-guangzhou.cls.tencentcs.com   # 自动拼接 :9096
//	topics: [<topic_id>]
//	access_key_id: AKID...
//	access_key_secret_env: TENCENT_CLS_SECRET
//
// 华为云 LTS（转储至 DMS Kafka）或自建 Kafka 示例：
//
//	provider: huawei_lts
//	brokers: [10.0.1.10:9093]
//	topics: [lts-server-logs, lts-modelarts-audit]
//	sasl_mechanism: scram-sha-512
//	username: lts-reader
//	password_env: HUAWEI_DMS_PASSWORD
//	tls: true
type KafkaSourceConfig struct {
	Name          string   `yaml:"name" json:"name"`
	Provider      string   `yaml:"provider" json:"provider,omitempty"`
	Brokers       []string `yaml:"brokers" json:"brokers,omitempty"`
	Topics        []string `yaml:"topics" json:"topics"`
	Group         string   `yaml:"group" json:"group,omitempty"`
	Type          string   `yaml:"type" json:"type,omitempty"` // auto | nginx | firewall | auth | edr | ai | ...
	Host          string   `yaml:"host" json:"host,omitempty"`
	LogFormat     string   `yaml:"log_format" json:"log_format,omitempty"`
	FromBeginning bool     `yaml:"from_beginning" json:"from_beginning,omitempty"`
	Silence       string   `yaml:"silence" json:"silence,omitempty"`

	// 云日志平台快捷参数（aliyun_sls / tencent_cls）
	Project            string `yaml:"project" json:"project,omitempty"`
	Endpoint           string `yaml:"endpoint" json:"endpoint,omitempty"`
	AccessKeyID        string `yaml:"access_key_id" json:"access_key_id,omitempty"`
	AccessKeySecret    string `yaml:"access_key_secret" json:"access_key_secret,omitempty"`
	AccessKeySecretEnv string `yaml:"access_key_secret_env" json:"access_key_secret_env,omitempty"`

	// 通用 SASL / TLS 认证参数
	SASLMechanism string `yaml:"sasl_mechanism" json:"sasl_mechanism,omitempty"` // none | plain | scram-sha-256 | scram-sha-512
	Username      string `yaml:"username" json:"username,omitempty"`
	Password      string `yaml:"password" json:"password,omitempty"`
	PasswordEnv   string `yaml:"password_env" json:"password_env,omitempty"`
	TLS           bool   `yaml:"tls" json:"tls,omitempty"`
	TLSCA         string `yaml:"tls_ca" json:"tls_ca,omitempty"`
	TLSInsecure   bool   `yaml:"tls_insecure" json:"tls_insecure,omitempty"`

	MaxPollRecords int `yaml:"max_poll_records" json:"max_poll_records,omitempty"`
}

// ResolvedKafka 是补齐云日志平台预设与环境变量后的最终连接参数。
type ResolvedKafka struct {
	Provider      string
	ProviderLabel string
	Brokers       []string
	Topics        []string
	Group         string
	SASLMechanism string
	Username      string
	Password      string
	TLS           bool
	TLSCA         string
	TLSInsecure   bool
	MaxPoll       int
}

// Resolve 按 provider 预设与环境变量补齐 Kafka 连接参数，不修改原配置结构体中的敏感字段。
func (k KafkaSourceConfig) Resolve() (ResolvedKafka, error) {
	prov := strings.ToLower(strings.TrimSpace(k.Provider))
	label, ok := KafkaProviderLabel[prov]
	if !ok {
		return ResolvedKafka{}, fmt.Errorf("不支持的 Kafka provider %q（可选 kafka / aliyun_sls / tencent_cls / huawei_lts / aliyun_kafka / tencent_ckafka / huawei_dms）", k.Provider)
	}
	r := ResolvedKafka{
		Provider:      prov,
		ProviderLabel: label,
		Group:         strings.TrimSpace(k.Group),
		SASLMechanism: strings.ToLower(strings.TrimSpace(k.SASLMechanism)),
		Username:      strings.TrimSpace(k.Username),
		Password:      k.Password,
		TLS:           k.TLS,
		TLSCA:         strings.TrimSpace(k.TLSCA),
		TLSInsecure:   k.TLSInsecure,
		MaxPoll:       k.MaxPollRecords,
	}
	if r.Password == "" && strings.TrimSpace(k.PasswordEnv) != "" {
		r.Password = os.Getenv(strings.TrimSpace(k.PasswordEnv))
	}
	akSecret := k.AccessKeySecret
	if akSecret == "" && strings.TrimSpace(k.AccessKeySecretEnv) != "" {
		akSecret = os.Getenv(strings.TrimSpace(k.AccessKeySecretEnv))
	}
	for _, b := range k.Brokers {
		if b = strings.TrimSpace(b); b != "" {
			r.Brokers = append(r.Brokers, b)
		}
	}
	for _, t := range k.Topics {
		if t = strings.TrimSpace(t); t != "" {
			r.Topics = append(r.Topics, t)
		}
	}

	proj := strings.TrimSpace(k.Project)
	ep := strings.TrimSpace(k.Endpoint)
	ep = strings.TrimPrefix(strings.TrimPrefix(ep, "https://"), "http://")
	ep = strings.TrimRight(ep, "/")

	switch prov {
	case "aliyun_sls":
		if len(r.Brokers) == 0 && proj != "" && ep != "" {
			host := ep
			if !strings.HasPrefix(strings.ToLower(host), strings.ToLower(proj)+".") {
				host = proj + "." + host
			}
			if !strings.Contains(host, ":") {
				host += ":10012"
			}
			r.Brokers = []string{host}
		}
		r.TLS = true
		if r.SASLMechanism == "" {
			r.SASLMechanism = "plain"
		}
		if r.Username == "" && proj != "" {
			r.Username = proj
		}
		if r.Password == "" && strings.TrimSpace(k.AccessKeyID) != "" && akSecret != "" {
			r.Password = strings.TrimSpace(k.AccessKeyID) + "#" + akSecret
		}
	case "tencent_cls":
		if len(r.Brokers) == 0 && ep != "" {
			host := ep
			if !strings.Contains(host, ":") {
				host += ":9096"
			}
			r.Brokers = []string{host}
		}
		r.TLS = true
		if r.SASLMechanism == "" {
			r.SASLMechanism = "plain"
		}
		if r.Username == "" && proj != "" {
			r.Username = proj
		}
		if r.Password == "" && strings.TrimSpace(k.AccessKeyID) != "" && akSecret != "" {
			r.Password = strings.TrimSpace(k.AccessKeyID) + "#" + akSecret
		}
	case "huawei_lts", "huawei_dms", "aliyun_kafka", "tencent_ckafka":
		if len(r.Brokers) == 0 && ep != "" {
			r.Brokers = []string{ep}
		}
		if r.Username != "" && r.SASLMechanism == "" {
			r.SASLMechanism = "plain"
		}
	}

	if len(r.Brokers) == 0 {
		return ResolvedKafka{}, fmt.Errorf("未配置 brokers（云日志平台也可填写 project 与 endpoint 自动推导）")
	}
	if len(r.Topics) == 0 {
		return ResolvedKafka{}, fmt.Errorf("未配置 topics（阿里云 SLS 填 Logstore，腾讯云 CLS 填 Topic ID）")
	}
	if r.Group == "" {
		r.Group = "netsa-consumer"
	}
	if r.MaxPoll <= 0 {
		r.MaxPoll = 1000
	} else if r.MaxPoll > 10000 {
		r.MaxPoll = 10000
	}
	switch r.SASLMechanism {
	case "", "none", "plain", "scram-sha-256", "scram-sha-512":
	default:
		return ResolvedKafka{}, fmt.Errorf("不支持的 sasl_mechanism %q（可选 none / plain / scram-sha-256 / scram-sha-512）", r.SASLMechanism)
	}
	if r.SASLMechanism != "" && r.SASLMechanism != "none" && (r.Username == "" || r.Password == "") {
		return ResolvedKafka{}, fmt.Errorf("启用 SASL 认证（%s）时须配置 username/password 或 access_key_id/access_key_secret", r.SASLMechanism)
	}
	return r, nil
}

// RedisSourceConfig 描述一个 Redis 队列 / Stream / PubSub 日志消费通道（常用于 Filebeat/Logstash/Fluentd 集中式缓冲层）。
type RedisSourceConfig struct {
	Name        string   `yaml:"name" json:"name"`
	Addr        string   `yaml:"addr" json:"addr"`           // host:port，如 127.0.0.1:6379
	Mode        string   `yaml:"mode" json:"mode,omitempty"` // list（默认 BLPOP/BRPOP）| stream（XREADGROUP/XACK）| pubsub（SUBSCRIBE）
	Keys        []string `yaml:"keys" json:"keys"`           // list 键名 / stream 键名 / pubsub 频道
	Group       string   `yaml:"group" json:"group,omitempty"`
	Consumer    string   `yaml:"consumer" json:"consumer,omitempty"`
	Direction   string   `yaml:"direction" json:"direction,omitempty"` // left（BLPOP，默认）| right（BRPOP）
	Username    string   `yaml:"username" json:"username,omitempty"`
	Password    string   `yaml:"password" json:"password,omitempty"`
	PasswordEnv string   `yaml:"password_env" json:"password_env,omitempty"`
	DB          int      `yaml:"db" json:"db,omitempty"`
	TLS         bool     `yaml:"tls" json:"tls,omitempty"`
	TLSCA       string   `yaml:"tls_ca" json:"tls_ca,omitempty"`
	TLSInsecure bool     `yaml:"tls_insecure" json:"tls_insecure,omitempty"`
	Type        string   `yaml:"type" json:"type,omitempty"`
	Host        string   `yaml:"host" json:"host,omitempty"`
	LogFormat   string   `yaml:"log_format" json:"log_format,omitempty"`
	BatchSize   int      `yaml:"batch_size" json:"batch_size,omitempty"`
	Silence     string   `yaml:"silence" json:"silence,omitempty"`
}

// Resolve 校验并补齐 Redis 消费参数。
func (r RedisSourceConfig) Resolve() (RedisSourceConfig, error) {
	out := r
	out.Name = strings.TrimSpace(out.Name)
	out.Addr = strings.TrimSpace(out.Addr)
	out.Mode = strings.ToLower(strings.TrimSpace(out.Mode))
	if out.Mode == "" {
		out.Mode = "list"
	}
	out.Direction = strings.ToLower(strings.TrimSpace(out.Direction))
	if out.Direction == "" {
		out.Direction = "left"
	}
	if out.Addr == "" {
		return out, fmt.Errorf("未配置 Redis 地址 addr（如 127.0.0.1:6379）")
	}
	if !strings.Contains(out.Addr, ":") {
		out.Addr += ":6379"
	}
	switch out.Mode {
	case "list", "stream", "pubsub":
	default:
		return out, fmt.Errorf("不支持的 Redis 消费模式 %q（可选 list / stream / pubsub）", out.Mode)
	}
	if out.Direction != "left" && out.Direction != "right" {
		return out, fmt.Errorf("direction 只能是 left 或 right")
	}
	var keys []string
	for _, k := range out.Keys {
		if k = strings.TrimSpace(k); k != "" {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return out, fmt.Errorf("未配置 keys（List 键名 / Stream 键名 / PubSub 频道）")
	}
	out.Keys = keys
	if out.DB < 0 || out.DB > 15 {
		return out, fmt.Errorf("db 应在 0 ~ 15 之间")
	}
	if out.Group == "" {
		out.Group = "netsa"
	}
	if out.Consumer == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			out.Consumer = "netsa-" + h
		} else {
			out.Consumer = "netsa-1"
		}
	}
	if out.Password == "" && strings.TrimSpace(out.PasswordEnv) != "" {
		out.Password = os.Getenv(strings.TrimSpace(out.PasswordEnv))
	}
	if out.BatchSize <= 0 {
		out.BatchSize = 200
	} else if out.BatchSize > 2000 {
		out.BatchSize = 2000
	}
	if out.Type == "" {
		out.Type = "auto"
	}
	return out, nil
}

func (c *Config) validateQueues() error {
	seen := map[string]bool{}
	for i, k := range c.Queues.Kafka {
		name := strings.TrimSpace(k.Name)
		if name == "" {
			return fmt.Errorf("queues.kafka[%d] 缺少 name", i)
		}
		if seen["kafka:"+name] {
			return fmt.Errorf("queues.kafka 名称重复: %s", name)
		}
		seen["kafka:"+name] = true
		if _, err := k.Resolve(); err != nil {
			return fmt.Errorf("queues.kafka[%s]: %w", name, err)
		}
		if _, err := ParseSilence(k.Silence, 0); err != nil {
			return fmt.Errorf("queues.kafka[%s].silence: %w", name, err)
		}
	}
	for i, r := range c.Queues.Redis {
		name := strings.TrimSpace(r.Name)
		if name == "" {
			return fmt.Errorf("queues.redis[%d] 缺少 name", i)
		}
		if seen["redis:"+name] {
			return fmt.Errorf("queues.redis 名称重复: %s", name)
		}
		seen["redis:"+name] = true
		if _, err := r.Resolve(); err != nil {
			return fmt.Errorf("queues.redis[%s]: %w", name, err)
		}
		if _, err := ParseSilence(r.Silence, 0); err != nil {
			return fmt.Errorf("queues.redis[%s].silence: %w", name, err)
		}
	}
	return nil
}
