package ingest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl/plain"
	"github.com/twmb/franz-go/pkg/sasl/scram"

	"netsa/internal/config"
	"netsa/internal/safe"
)

// StartKafka 启动一个 Kafka / 云日志平台（阿里云 SLS / 腾讯云 CLS / 华为云 LTS / DMS Kafka / CKafka）消费通道。
// 消息支持单行文本、多行文本、JSON 对象、JSON 数组以及云日志平台批量信封（{"logs":[...]} / {"events":[...]} / {"Records":[...]} / 腾讯云 LogGroupList）。
func (m *Manager) StartKafka(ctx context.Context, kc config.KafkaSourceConfig) error {
	res, err := kc.Resolve()
	if err != nil {
		return err
	}
	typ := strings.TrimSpace(kc.Type)
	if typ == "" {
		typ = "auto"
	}
	opts, err := buildKafkaOpts(res, kc.FromBeginning)
	if err != nil {
		return err
	}
	cl, err := kgo.NewClient(opts...)
	if err != nil {
		return fmt.Errorf("创建 Kafka 客户端失败: %w", err)
	}
	name := "kafka:" + strings.TrimSpace(kc.Name)
	path := fmt.Sprintf("%s %s [%s]", res.ProviderLabel, strings.Join(res.Brokers, ","), strings.Join(res.Topics, ","))
	s, err := m.add(name, path, typ, kc.LogFormat, kc.Host)
	if err != nil {
		cl.Close()
		return err
	}
	silence := time.Duration(-1)
	if strings.TrimSpace(kc.Silence) != "" {
		silence, _ = config.ParseSilence(kc.Silence, 0)
	}
	s.group = "queue:kafka:" + strings.TrimSpace(kc.Name)
	s.silence = silence
	s.live.Store(true)
	s.setStatus("connecting", "")

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				safe.Report("Kafka 消费 "+name, r)
				s.setStatus("error", fmt.Sprintf("异常退出: %v", r))
			}
			cl.Close()
		}()
		m.serveKafka(ctx, cl, s, res)
	}()
	log.Printf("[queue] %s 已启动: %s (group=%s)", name, path, res.Group)
	return nil
}

func (m *Manager) serveKafka(ctx context.Context, cl *kgo.Client, s *source, res config.ResolvedKafka) {
	// 首次连通性探测（不阻塞启动，失败自动重试消费）
	pctx, pcancel := context.WithTimeout(ctx, 8*time.Second)
	if err := cl.Ping(pctx); err != nil {
		s.setStatus("reconnecting", err.Error())
		log.Printf("[queue] %s 初始连接待就绪: %v（后台自动重连）", s.name, err)
	} else {
		s.setStatus("consuming", "")
	}
	pcancel()

	backoff := time.Second
	for ctx.Err() == nil {
		fetches := cl.PollRecords(ctx, res.MaxPoll)
		if ctx.Err() != nil {
			break
		}
		if errs := fetches.Errors(); len(errs) > 0 {
			var msgs []string
			for _, fe := range errs {
				if fe.Err == context.Canceled || fe.Err == context.DeadlineExceeded {
					continue
				}
				msgs = append(msgs, fmt.Sprintf("%s[%d]: %v", fe.Topic, fe.Partition, fe.Err))
			}
			if len(msgs) > 0 {
				errMsg := strings.Join(msgs, "; ")
				if len(errMsg) > 240 {
					errMsg = errMsg[:240]
				}
				s.setStatus("reconnecting", errMsg)
				if fetches.NumRecords() == 0 {
					select {
					case <-ctx.Done():
						return
					case <-time.After(backoff):
					}
					if backoff < 15*time.Second {
						backoff *= 2
					}
					continue
				}
			}
		} else {
			backoff = time.Second
			s.setStatus("consuming", "")
		}

		n := 0
		fetches.EachRecord(func(rec *kgo.Record) {
			if len(rec.Value) == 0 {
				return
			}
			for _, line := range ExtractPayloadLines(rec.Value, 4000) {
				m.handle(ctx, s, line)
				n++
			}
		})
		if n > 0 {
			m.flush(ctx, s)
		}
	}
	m.flush(ctx, s)
	s.setStatus("stopped", "")
}

// TestKafka 校验 Kafka / 云日志平台连接、TLS、SASL 认证是否正常（不创建消费组提交位点）。
func TestKafka(ctx context.Context, kc config.KafkaSourceConfig) (string, error) {
	res, err := kc.Resolve()
	if err != nil {
		return "", err
	}
	opts, err := buildKafkaOpts(res, false)
	if err != nil {
		return "", err
	}
	// 测试连接不需要加入消费组，避免触发重平衡
	opts = append(opts, kgo.ConnIdleTimeout(8*time.Second), kgo.DialTimeout(8*time.Second))
	cl, err := kgo.NewClient(opts...)
	if err != nil {
		return "", err
	}
	defer cl.Close()
	tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := cl.Ping(tctx); err != nil {
		return "", fmt.Errorf("连接 %s 失败: %w", strings.Join(res.Brokers, ","), err)
	}
	return fmt.Sprintf("连接成功：%s（%s，主题 %s）", res.ProviderLabel, strings.Join(res.Brokers, ","), strings.Join(res.Topics, "、")), nil
}

func buildKafkaOpts(res config.ResolvedKafka, fromBeginning bool) ([]kgo.Opt, error) {
	for _, b := range res.Brokers {
		if err := CheckQueueEndpoint(b); err != nil {
			return nil, err
		}
	}
	opts := []kgo.Opt{
		kgo.SeedBrokers(res.Brokers...),
		kgo.ConsumeTopics(res.Topics...),
		kgo.ConsumerGroup(res.Group),
		kgo.ClientID("netsa"),
		kgo.FetchMaxBytes(10 << 20),
		kgo.SessionTimeout(30 * time.Second),
	}
	if fromBeginning {
		opts = append(opts, kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	} else {
		opts = append(opts, kgo.ConsumeResetOffset(kgo.NewOffset().AtEnd()))
	}
	var tc *tls.Config
	if res.TLS {
		var err error
		tc, err = buildQueueTLS(res.TLSCA, res.TLSInsecure)
		if err != nil {
			return nil, err
		}
	}
	opts = append(opts, kgo.Dialer(func(ctx context.Context, network, host string) (net.Conn, error) {
		return SafeQueueDialContext(ctx, network, host, tc)
	}))
	switch res.SASLMechanism {
	case "", "none":
	case "plain":
		opts = append(opts, kgo.SASL(plain.Auth{User: res.Username, Pass: res.Password}.AsMechanism()))
	case "scram-sha-256":
		opts = append(opts, kgo.SASL(scram.Auth{User: res.Username, Pass: res.Password}.AsSha256Mechanism()))
	case "scram-sha-512":
		opts = append(opts, kgo.SASL(scram.Auth{User: res.Username, Pass: res.Password}.AsSha512Mechanism()))
	}
	return opts, nil
}

func buildQueueTLS(caFile string, insecure bool) (*tls.Config, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecure}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("读取 TLS CA 证书失败: %w", err)
		}
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("TLS CA 证书 %s 不是有效的 PEM 格式", caFile)
		}
		tc.RootCAs = pool
	}
	return tc, nil
}

// ExtractPayloadLines 将队列消息或 Webhook 载荷拆分为逐条待解析的日志行。
// 支持：
//   - JSON 数组（[...]）；
//   - 阿里云 SLS / 华为云 LTS / AWS CloudTrail 批量信封（{"logs":[...]} / {"events":[...]} / {"records":[...]} / {"Records":[...]} / {"data":[...]}）；
//   - 腾讯云 CLS 批量信封（{"LogGroupList":[{"Logs":[{"Time":...,"Contents":[{"Key":...,"Value":...}]}]}]}）；
//   - 单条 JSON 对象、NDJSON 或普通多行文本。
func ExtractPayloadLines(raw []byte, maxLines int) []string {
	if maxLines <= 0 {
		maxLines = 2000
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] == '[' {
		var arr []json.RawMessage
		if json.Unmarshal(trimmed, &arr) == nil {
			out := make([]string, 0, min(len(arr), maxLines))
			for _, item := range arr {
				if len(out) >= maxLines {
					break
				}
				item = bytes.TrimSpace(item)
				if len(item) == 0 {
					continue
				}
				if item[0] == '"' {
					var s string
					if json.Unmarshal(item, &s) == nil {
						if s = strings.TrimSpace(s); s != "" {
							out = append(out, s)
						}
						continue
					}
				}
				out = append(out, string(item))
			}
			return out
		}
	}
	if trimmed[0] == '{' && !bytes.Contains(trimmed, []byte("\n")) {
		if items, ok := unwrapBatchEnvelope(trimmed, maxLines); ok {
			return items
		}
		return []string{string(trimmed)}
	}
	// NDJSON 或多行文本（单条美化 JSON 也尝试先检查批量信封）
	if trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}' {
		if items, ok := unwrapBatchEnvelope(trimmed, maxLines); ok {
			return items
		}
		if json.Valid(trimmed) {
			// 压缩成单行供按行解析器使用
			var compact bytes.Buffer
			if json.Compact(&compact, trimmed) == nil {
				return []string{compact.String()}
			}
		}
	}
	var out []string
	for _, line := range bytes.Split(trimmed, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if len(out) >= maxLines {
			break
		}
		out = append(out, string(line))
	}
	return out
}

func unwrapBatchEnvelope(trimmed []byte, maxLines int) ([]string, bool) {
	// 快速预筛，避免普通单条 JSON 额外 Unmarshal
	hasBatchKey := bytes.Contains(trimmed, []byte(`"logs"`)) ||
		bytes.Contains(trimmed, []byte(`"Logs"`)) ||
		bytes.Contains(trimmed, []byte(`"LogGroupList"`)) ||
		bytes.Contains(trimmed, []byte(`"events"`)) ||
		bytes.Contains(trimmed, []byte(`"Records"`)) ||
		bytes.Contains(trimmed, []byte(`"records"`))
	if !hasBatchKey {
		return nil, false
	}
	var env map[string]json.RawMessage
	if json.Unmarshal(trimmed, &env) != nil {
		return nil, false
	}
	// 腾讯云 CLS LogGroupList 批量结构
	if lgRaw, ok := env["LogGroupList"]; ok {
		var groups []struct {
			Source   string `json:"Source"`
			FileName string `json:"FileName"`
			Logs     []struct {
				Time     int64 `json:"Time"`
				Contents []struct {
					Key   string `json:"Key"`
					Value string `json:"Value"`
				} `json:"Contents"`
			} `json:"Logs"`
		}
		if json.Unmarshal(lgRaw, &groups) == nil && len(groups) > 0 {
			var out []string
			for _, g := range groups {
				for _, lg := range g.Logs {
					if len(out) >= maxLines {
						return out, true
					}
					obj := make(map[string]any, len(lg.Contents)+3)
					if g.Source != "" {
						obj["__SOURCE__"] = g.Source
					}
					if g.FileName != "" {
						obj["__FILENAME__"] = g.FileName
					}
					if lg.Time > 0 {
						obj["__TIMESTAMP__"] = lg.Time
					}
					for _, kv := range lg.Contents {
						obj[kv.Key] = kv.Value
					}
					if b, err := json.Marshal(obj); err == nil {
						out = append(out, string(b))
					}
				}
			}
			if len(out) > 0 {
				return out, true
			}
		}
	}
	// 通用云日志批量数组（SLS {"logs":[...]}, LTS {"events":[...]}, AWS CloudTrail {"Records":[...]}）
	for _, key := range []string{"logs", "Logs", "events", "records", "Records"} {
		arrRaw, ok := env[key]
		if !ok {
			continue
		}
		arrRaw = bytes.TrimSpace(arrRaw)
		if len(arrRaw) == 0 || arrRaw[0] != '[' {
			continue
		}
		var arr []json.RawMessage
		if json.Unmarshal(arrRaw, &arr) != nil {
			continue
		}
		out := make([]string, 0, min(len(arr), maxLines))
		for _, item := range arr {
			if len(out) >= maxLines {
				break
			}
			item = bytes.TrimSpace(item)
			if len(item) == 0 {
				continue
			}
			if item[0] == '"' {
				var s string
				if json.Unmarshal(item, &s) == nil {
					if s = strings.TrimSpace(s); s != "" {
						out = append(out, s)
					}
					continue
				}
			}
			var compact bytes.Buffer
			if json.Compact(&compact, item) == nil {
				out = append(out, compact.String())
			} else {
				out = append(out, string(item))
			}
		}
		return out, true
	}
	return nil, false
}
