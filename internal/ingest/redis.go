package ingest

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"time"

	"netsa/internal/config"
	"netsa/internal/safe"
)

// StartRedis 启动一个 Redis 日志队列消费通道（零外部依赖纯 Go RESP2 实现）：
//   - list 模式：BLPOP / BRPOP 阻塞拉取 + 突发批量 LPOP/RPOP，对接 Filebeat / Logstash / Fluentd Redis 队列；
//   - stream 模式：XGROUP CREATE MKSTREAM + XREADGROUP + XACK 消费组模式，保障不丢消息；
//   - pubsub 模式：SUBSCRIBE 订阅实时日志频道。
func (m *Manager) StartRedis(ctx context.Context, rc config.RedisSourceConfig) error {
	cfg, err := rc.Resolve()
	if err != nil {
		return err
	}
	name := "redis:" + cfg.Name
	path := fmt.Sprintf("Redis(%s) %s [%s]", cfg.Mode, cfg.Addr, strings.Join(cfg.Keys, ","))
	s, err := m.add(name, path, cfg.Type, cfg.LogFormat, cfg.Host)
	if err != nil {
		return err
	}
	silence := time.Duration(-1)
	if strings.TrimSpace(cfg.Silence) != "" {
		silence, _ = config.ParseSilence(cfg.Silence, 0)
	}
	s.group = "queue:redis:" + cfg.Name
	s.silence = silence
	s.live.Store(true)
	s.setStatus("connecting", "")

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				safe.Report("Redis 消费 "+name, r)
				s.setStatus("error", fmt.Sprintf("异常退出: %v", r))
			}
		}()
		m.serveRedis(ctx, s, cfg)
	}()
	log.Printf("[queue] %s 已启动: %s", name, path)
	return nil
}

// TestRedis 测试 Redis 连接、TLS、认证与选库。
func TestRedis(ctx context.Context, rc config.RedisSourceConfig) (string, error) {
	cfg, err := rc.Resolve()
	if err != nil {
		return "", err
	}
	tctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cl, err := dialRedis(tctx, cfg)
	if err != nil {
		return "", err
	}
	defer cl.Close()
	if _, err := cl.cmd(tctx, "PING"); err != nil {
		return "", fmt.Errorf("PING 失败: %w", err)
	}
	return fmt.Sprintf("连接成功：Redis %s（模式 %s，DB %d，键/频道 %s）", cfg.Addr, cfg.Mode, cfg.DB, strings.Join(cfg.Keys, "、")), nil
}

func (m *Manager) serveRedis(ctx context.Context, s *source, cfg config.RedisSourceConfig) {
	backoff := time.Second
	for ctx.Err() == nil {
		cl, err := dialRedis(ctx, cfg)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			s.setStatus("reconnecting", err.Error())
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
		backoff = time.Second
		s.setStatus("consuming", "")

		var loopErr error
		switch cfg.Mode {
		case "list":
			loopErr = m.consumeRedisList(ctx, cl, s, cfg)
		case "stream":
			loopErr = m.consumeRedisStream(ctx, cl, s, cfg)
		case "pubsub":
			loopErr = m.consumeRedisPubSub(ctx, cl, s, cfg)
		}
		cl.Close()
		m.flush(ctx, s)
		if ctx.Err() != nil {
			break
		}
		if loopErr != nil {
			s.setStatus("reconnecting", loopErr.Error())
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 15*time.Second {
				backoff *= 2
			}
		}
	}
	m.flush(ctx, s)
	s.setStatus("stopped", "")
}

func (m *Manager) consumeRedisList(ctx context.Context, cl *respClient, s *source, cfg config.RedisSourceConfig) error {
	bcmd, pcmd := "BLPOP", "LPOP"
	if cfg.Direction == "right" {
		bcmd, pcmd = "BRPOP", "RPOP"
	}
	args := make([]string, 0, len(cfg.Keys)+2)
	args = append(args, bcmd)
	args = append(args, cfg.Keys...)
	args = append(args, "2") // 2 秒阻塞超时，保证退出响应迅速

	for ctx.Err() == nil {
		v, err := cl.cmdTimeout(ctx, 5*time.Second, args...)
		if err != nil {
			return err
		}
		if v.isNull || len(v.arr) < 2 {
			continue
		}
		key := v.arr[0].str
		n := m.ingestQueueRaw(ctx, s, []byte(v.arr[1].str))
		// 高吞吐批量排空：趁该 key 仍有积压，顺带非阻塞拉取一批
		for i := 1; i < cfg.BatchSize && ctx.Err() == nil; i++ {
			nv, err := cl.cmdTimeout(ctx, 3*time.Second, pcmd, key)
			if err != nil {
				m.flush(ctx, s)
				return err
			}
			if nv.isNull {
				break
			}
			n += m.ingestQueueRaw(ctx, s, []byte(nv.str))
		}
		if n > 0 {
			m.flush(ctx, s)
		}
	}
	return nil
}

func (m *Manager) consumeRedisStream(ctx context.Context, cl *respClient, s *source, cfg config.RedisSourceConfig) error {
	for _, key := range cfg.Keys {
		_, err := cl.cmd(ctx, "XGROUP", "CREATE", key, cfg.Group, "$", "MKSTREAM")
		if err != nil && !strings.Contains(err.Error(), "BUSYGROUP") {
			return fmt.Errorf("XGROUP CREATE %s: %w", key, err)
		}
	}
	readArgs := make([]string, 0, 8+len(cfg.Keys)*2)
	readArgs = append(readArgs, "XREADGROUP", "GROUP", cfg.Group, cfg.Consumer, "COUNT", strconv.Itoa(cfg.BatchSize), "BLOCK", "2000", "STREAMS")
	readArgs = append(readArgs, cfg.Keys...)
	for range cfg.Keys {
		readArgs = append(readArgs, ">")
	}

	for ctx.Err() == nil {
		v, err := cl.cmdTimeout(ctx, 6*time.Second, readArgs...)
		if err != nil {
			return err
		}
		if v.isNull || len(v.arr) == 0 {
			continue
		}
		ackMap := map[string][]string{}
		total := 0
		for _, streamEntry := range v.arr {
			if len(streamEntry.arr) < 2 {
				continue
			}
			streamKey := streamEntry.arr[0].str
			msgs := streamEntry.arr[1].arr
			for _, msg := range msgs {
				if len(msg.arr) < 2 {
					continue
				}
				msgID := msg.arr[0].str
				fields := msg.arr[1].arr
				raw := streamFieldsToPayload(fields)
				if len(raw) > 0 {
					total += m.ingestQueueRaw(ctx, s, raw)
				}
				ackMap[streamKey] = append(ackMap[streamKey], msgID)
			}
		}
		if total > 0 {
			m.flush(ctx, s)
		}
		for streamKey, ids := range ackMap {
			if len(ids) == 0 {
				continue
			}
			ackArgs := append([]string{"XACK", streamKey, cfg.Group}, ids...)
			if _, err := cl.cmd(ctx, ackArgs...); err != nil {
				return err
			}
		}
	}
	return nil
}

func streamFieldsToPayload(fields []respVal) []byte {
	if len(fields) == 0 {
		return nil
	}
	kv := make(map[string]string, len(fields)/2)
	for i := 0; i+1 < len(fields); i += 2 {
		kv[fields[i].str] = fields[i+1].str
	}
	// 如果只有单个载荷字段（如 message / log / content / raw / payload），直接返回原文；多字段则编码为 JSON 供解析器识别
	if len(kv) == 1 {
		for _, k := range []string{"message", "log", "content", "raw", "payload", "data", "body"} {
			if v, ok := kv[k]; ok && strings.TrimSpace(v) != "" {
				return []byte(v)
			}
		}
	}
	b, _ := json.Marshal(kv)
	return b
}

func (m *Manager) consumeRedisPubSub(ctx context.Context, cl *respClient, s *source, cfg config.RedisSourceConfig) error {
	subArgs := append([]string{"SUBSCRIBE"}, cfg.Keys...)
	if err := cl.writeCmd(subArgs...); err != nil {
		return err
	}
	for ctx.Err() == nil {
		_ = cl.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		v, err := cl.readVal()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				m.flush(ctx, s)
				continue
			}
			return err
		}
		if len(v.arr) >= 3 && strings.EqualFold(v.arr[0].str, "message") {
			if m.ingestQueueRaw(ctx, s, []byte(v.arr[2].str)) > 0 {
				m.flush(ctx, s)
			}
		}
	}
	return nil
}

func (m *Manager) ingestQueueRaw(ctx context.Context, s *source, raw []byte) int {
	lines := ExtractPayloadLines(raw, 2000)
	for _, line := range lines {
		m.handle(ctx, s, line)
	}
	return len(lines)
}

// ---------------- 轻量纯 Go RESP2 客户端 ----------------

type respVal struct {
	kind   byte // '+', '-', ':', '$', '*'
	str    string
	num    int64
	arr    []respVal
	isNull bool
}

type respClient struct {
	conn net.Conn
	r    *bufio.Reader
	w    *bufio.Writer
}

func dialRedis(ctx context.Context, cfg config.RedisSourceConfig) (*respClient, error) {
	if err := CheckQueueEndpoint(cfg.Addr); err != nil {
		return nil, err
	}
	var tc *tls.Config
	if cfg.TLS {
		var err error
		tc, err = buildQueueTLS(cfg.TLSCA, cfg.TLSInsecure)
		if err != nil {
			return nil, err
		}
	}
	conn, err := SafeQueueDialContext(ctx, "tcp", cfg.Addr, tc)
	if err != nil {
		return nil, fmt.Errorf("连接 Redis %s 失败: %w", cfg.Addr, err)
	}
	cl := &respClient{
		conn: conn,
		r:    bufio.NewReaderSize(conn, 64<<10),
		w:    bufio.NewWriterSize(conn, 16<<10),
	}
	if cfg.Password != "" {
		var authErr error
		if cfg.Username != "" {
			_, authErr = cl.cmd(ctx, "AUTH", cfg.Username, cfg.Password)
		} else {
			_, authErr = cl.cmd(ctx, "AUTH", cfg.Password)
		}
		if authErr != nil {
			conn.Close()
			return nil, fmt.Errorf("Redis 认证失败: %w", authErr)
		}
	}
	if cfg.DB > 0 {
		if _, err := cl.cmd(ctx, "SELECT", strconv.Itoa(cfg.DB)); err != nil {
			conn.Close()
			return nil, fmt.Errorf("Redis SELECT %d 失败: %w", cfg.DB, err)
		}
	}
	return cl, nil
}

func (c *respClient) Close() { _ = c.conn.Close() }

func (c *respClient) writeCmd(args ...string) error {
	if _, err := fmt.Fprintf(c.w, "*%d\r\n", len(args)); err != nil {
		return err
	}
	for _, a := range args {
		if _, err := fmt.Fprintf(c.w, "$%d\r\n%s\r\n", len(a), a); err != nil {
			return err
		}
	}
	return c.w.Flush()
}

func (c *respClient) cmd(ctx context.Context, args ...string) (respVal, error) {
	return c.cmdTimeout(ctx, 8*time.Second, args...)
}

func (c *respClient) cmdTimeout(ctx context.Context, timeout time.Duration, args ...string) (respVal, error) {
	dl := time.Now().Add(timeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = c.conn.SetDeadline(dl)
	if err := c.writeCmd(args...); err != nil {
		return respVal{}, err
	}
	v, err := c.readVal()
	if err != nil {
		return respVal{}, err
	}
	if v.kind == '-' {
		return v, errors.New(v.str)
	}
	return v, nil
}

const (
	maxRESPBulk  = 16 << 20 // 单条消息上限 16 MB，防止异常响应耗尽内存
	maxRESPLine  = 64 << 10 // 单行 RESP 头部上限 64 KB，防止恶意服务端无换行流触发 OOM
	maxRESPDepth = 8        // 嵌套数组深度上限，防止恶意响应导致栈溢出
)

func (c *respClient) readLine() (string, error) {
	var buf []byte
	for {
		frag, err := c.r.ReadSlice('\n')
		buf = append(buf, frag...)
		if len(buf) > maxRESPLine {
			return "", fmt.Errorf("RESP 响应行超过 %d 字节上限", maxRESPLine)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return "", err
		}
		s := string(buf)
		return strings.TrimSuffix(strings.TrimSuffix(s, "\n"), "\r"), nil
	}
}

func (c *respClient) readVal() (respVal, error) {
	return c.readValDepth(0)
}

func (c *respClient) readValDepth(depth int) (respVal, error) {
	if depth > maxRESPDepth {
		return respVal{}, fmt.Errorf("RESP 嵌套层级超过上限（%d）", maxRESPDepth)
	}
	line, err := c.readLine()
	if err != nil {
		return respVal{}, err
	}
	if len(line) == 0 {
		return respVal{}, io.ErrUnexpectedEOF
	}
	kind, body := line[0], line[1:]
	switch kind {
	case '+', '-':
		return respVal{kind: kind, str: body}, nil
	case ':':
		n, err := strconv.ParseInt(body, 10, 64)
		return respVal{kind: ':', num: n, str: body}, err
	case '$':
		n, err := strconv.Atoi(body)
		if err != nil {
			return respVal{}, err
		}
		if n < 0 {
			return respVal{kind: '$', isNull: true}, nil
		}
		if n > maxRESPBulk {
			return respVal{}, fmt.Errorf("RESP 消息过大（%d 字节）", n)
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(c.r, buf); err != nil {
			return respVal{}, err
		}
		return respVal{kind: '$', str: string(buf[:n])}, nil
	case '*':
		n, err := strconv.Atoi(body)
		if err != nil {
			return respVal{}, err
		}
		if n < 0 {
			return respVal{kind: '*', isNull: true}, nil
		}
		if n > 100000 {
			return respVal{}, fmt.Errorf("RESP 数组元素过多（%d）", n)
		}
		arr := make([]respVal, n)
		for i := 0; i < n; i++ {
			v, err := c.readValDepth(depth + 1)
			if err != nil {
				return respVal{}, err
			}
			arr[i] = v
		}
		return respVal{kind: '*', arr: arr}, nil
	default:
		return respVal{}, fmt.Errorf("无法识别的 RESP 前缀 %q", kind)
	}
}
