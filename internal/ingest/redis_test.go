package ingest

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"netsa/internal/config"
	"netsa/internal/model"
)

// mockRedisServer 是轻量内存 RESP2 测试桩，用于验证 List / Stream / PubSub / AUTH / SELECT 消费闭环，不依赖外部 Redis。
type mockRedisServer struct {
	ln       net.Listener
	mu       sync.Mutex
	lists    map[string][]string
	streams  map[string][]struct{ id, field, val string }
	acked    []string
	password string
	pubMsgs  []string
	stop     chan struct{}
}

func startMockRedis(t *testing.T, password string) *mockRedisServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &mockRedisServer{
		ln:       ln,
		lists:    map[string][]string{},
		streams:  map[string][]struct{ id, field, val string }{},
		password: password,
		stop:     make(chan struct{}),
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handleConn(c)
		}
	}()
	t.Cleanup(func() {
		close(s.stop)
		ln.Close()
	})
	return s
}

func (s *mockRedisServer) handleConn(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	w := bufio.NewWriter(c)
	authed := s.password == ""
	for {
		args, err := readRESPCommand(r)
		if err != nil || len(args) == 0 {
			return
		}
		cmd := strings.ToUpper(args[0])
		if cmd == "AUTH" {
			pass := args[len(args)-1]
			if pass == s.password {
				authed = true
				fmt.Fprint(w, "+OK\r\n")
			} else {
				fmt.Fprint(w, "-WRONGPASS invalid\r\n")
			}
			w.Flush()
			continue
		}
		if !authed {
			fmt.Fprint(w, "-NOAUTH Authentication required\r\n")
			w.Flush()
			continue
		}
		switch cmd {
		case "PING":
			fmt.Fprint(w, "+PONG\r\n")
		case "SELECT":
			fmt.Fprint(w, "+OK\r\n")
		case "BLPOP", "BRPOP":
			key := args[1]
			s.mu.Lock()
			q := s.lists[key]
			var item string
			var ok bool
			if len(q) > 0 {
				if cmd == "BLPOP" {
					item, s.lists[key] = q[0], q[1:]
				} else {
					item, s.lists[key] = q[len(q)-1], q[:len(q)-1]
				}
				ok = true
			}
			s.mu.Unlock()
			if !ok {
				time.Sleep(30 * time.Millisecond)
				fmt.Fprint(w, "*-1\r\n")
			} else {
				fmt.Fprintf(w, "*2\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n", len(key), key, len(item), item)
			}
		case "LPOP", "RPOP":
			key := args[1]
			s.mu.Lock()
			q := s.lists[key]
			var item string
			var ok bool
			if len(q) > 0 {
				if cmd == "LPOP" {
					item, s.lists[key] = q[0], q[1:]
				} else {
					item, s.lists[key] = q[len(q)-1], q[:len(q)-1]
				}
				ok = true
			}
			s.mu.Unlock()
			if !ok {
				fmt.Fprint(w, "$-1\r\n")
			} else {
				fmt.Fprintf(w, "$%d\r\n%s\r\n", len(item), item)
			}
		case "XGROUP":
			fmt.Fprint(w, "+OK\r\n")
		case "XREADGROUP":
			key := args[len(args)-2]
			s.mu.Lock()
			msgs := s.streams[key]
			s.streams[key] = nil
			s.mu.Unlock()
			if len(msgs) == 0 {
				time.Sleep(30 * time.Millisecond)
				fmt.Fprint(w, "*-1\r\n")
			} else {
				fmt.Fprintf(w, "*1\r\n*2\r\n$%d\r\n%s\r\n*%d\r\n", len(key), key, len(msgs))
				for _, m := range msgs {
					fmt.Fprintf(w, "*2\r\n$%d\r\n%s\r\n*2\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n",
						len(m.id), m.id, len(m.field), m.field, len(m.val), m.val)
				}
			}
		case "XACK":
			s.mu.Lock()
			s.acked = append(s.acked, args[3:]...)
			s.mu.Unlock()
			fmt.Fprintf(w, ":%d\r\n", len(args)-3)
		case "SUBSCRIBE":
			ch := args[1]
			fmt.Fprintf(w, "*3\r\n$9\r\nsubscribe\r\n$%d\r\n%s\r\n:1\r\n", len(ch), ch)
			s.mu.Lock()
			msgs := append([]string(nil), s.pubMsgs...)
			s.pubMsgs = nil
			s.mu.Unlock()
			for _, m := range msgs {
				fmt.Fprintf(w, "*3\r\n$7\r\nmessage\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n", len(ch), ch, len(m), m)
			}
			w.Flush()
			<-s.stop
			return
		default:
			fmt.Fprint(w, "-ERR unknown command\r\n")
		}
		w.Flush()
	}
}

func readRESPCommand(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "*") {
		return nil, fmt.Errorf("expected array, got %q", line)
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil {
		return nil, err
	}
	args := make([]string, n)
	for i := 0; i < n; i++ {
		l, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		sz, err := strconv.Atoi(strings.TrimRight(l[1:], "\r\n"))
		if err != nil {
			return nil, err
		}
		buf := make([]byte, sz+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args[i] = string(buf[:sz])
	}
	return args, nil
}

func TestRedisConsumers(t *testing.T) {
	srv := startMockRedis(t, "secret123")
	addr := srv.ln.Addr().String()

	// 1. TestRedis 连接测试（成功与密码错误）
	msg, err := TestRedis(context.Background(), config.RedisSourceConfig{
		Name: "t", Addr: addr, Mode: "list", Keys: []string{"logs"}, Password: "secret123", DB: 1,
	})
	if err != nil || !strings.Contains(msg, "连接成功") {
		t.Fatalf("TestRedis 失败: msg=%q err=%v", msg, err)
	}
	if _, err := TestRedis(context.Background(), config.RedisSourceConfig{
		Name: "t", Addr: addr, Mode: "list", Keys: []string{"logs"}, Password: "bad",
	}); err == nil {
		t.Fatal("错误密码应返回失败")
	}

	nginxLine := `203.0.113.88 - - [25/Dec/2026:10:00:00 +0800] "GET /login?id=1' or '1'='1 HTTP/1.1" 200 512 "-" "sqlmap/1.7"`
	srv.mu.Lock()
	srv.lists["web_logs"] = []string{nginxLine, nginxLine}
	srv.streams["sec_stream"] = []struct{ id, field, val string }{
		{id: "1-0", field: "message", val: nginxLine},
	}
	srv.pubMsgs = []string{nginxLine}
	srv.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mgr := NewManager(64)

	if err := mgr.StartRedis(ctx, config.RedisSourceConfig{
		Name: "r-list", Addr: addr, Mode: "list", Keys: []string{"web_logs"}, Password: "secret123", Type: "web",
	}); err != nil {
		t.Fatalf("StartRedis list: %v", err)
	}
	if err := mgr.StartRedis(ctx, config.RedisSourceConfig{
		Name: "r-stream", Addr: addr, Mode: "stream", Keys: []string{"sec_stream"}, Group: "g1", Consumer: "c1", Password: "secret123", Type: "web",
	}); err != nil {
		t.Fatalf("StartRedis stream: %v", err)
	}
	if err := mgr.StartRedis(ctx, config.RedisSourceConfig{
		Name: "r-pub", Addr: addr, Mode: "pubsub", Keys: []string{"live_ch"}, Password: "secret123", Type: "web",
	}); err != nil {
		t.Fatalf("StartRedis pubsub: %v", err)
	}

	got := map[string]int{}
	deadline := time.After(5 * time.Second)
	for got["redis:r-list"] < 2 || got["redis:r-stream"] < 1 || got["redis:r-pub"] < 1 {
		select {
		case batch := <-mgr.Out:
			for _, ev := range batch {
				if ev.Kind == model.KindWeb && ev.SrcIP == "203.0.113.88" {
					got[ev.Source]++
				}
			}
		case <-deadline:
			t.Fatalf("消费超时，已收到: %+v", got)
		}
	}
	cancel()
	mgr.Wait()

	srv.mu.Lock()
	acked := len(srv.acked)
	srv.mu.Unlock()
	if acked != 1 {
		t.Fatalf("Redis Stream 应执行 XACK 1 次，实际 %d", acked)
	}
}

func TestCloudLogEnvelopesAndKafkaPresets(t *testing.T) {
	// 阿里云 SLS 预设推导
	ali, err := (config.KafkaSourceConfig{
		Name:            "sls",
		Provider:        "aliyun_sls",
		Project:         "prod-sec",
		Endpoint:        "cn-hangzhou.log.aliyuncs.com",
		Topics:          []string{"nginx-logstore"},
		AccessKeyID:     "LTAI1234",
		AccessKeySecret: "SEC5678",
	}).Resolve()
	if err != nil {
		t.Fatalf("Aliyun SLS Resolve: %v", err)
	}
	if !ali.TLS || ali.SASLMechanism != "plain" || ali.Username != "prod-sec" || ali.Password != "LTAI1234#SEC5678" || ali.Brokers[0] != "prod-sec.cn-hangzhou.log.aliyuncs.com:10012" {
		t.Fatalf("Aliyun SLS 解析不符: %+v", ali)
	}

	// 腾讯云 CLS 预设推导
	tx, err := (config.KafkaSourceConfig{
		Name:            "cls",
		Provider:        "tencent_cls",
		Project:         "logset-uuid",
		Endpoint:        "ap-guangzhou.cls.tencentcs.com",
		Topics:          []string{"topic-uuid"},
		AccessKeyID:     "AKID123",
		AccessKeySecret: "KEY456",
	}).Resolve()
	if err != nil {
		t.Fatalf("Tencent CLS Resolve: %v", err)
	}
	if !tx.TLS || tx.Brokers[0] != "ap-guangzhou.cls.tencentcs.com:9096" || tx.Password != "AKID123#KEY456" {
		t.Fatalf("Tencent CLS 解析不符: %+v", tx)
	}

	// 批量信封解包：SLS {"logs":[...]}, CLS LogGroupList, AWS CloudTrail {"Records":[...]}
	clsBatch := `{"LogGroupList":[{"Source":"10.0.1.9","FileName":"/var/log/secure","Logs":[{"Time":1735100000,"Contents":[{"Key":"__CONTENT__","Value":"Failed password for root from 203.0.113.9 port 22 ssh2"}]}]}]}`
	lines := ExtractPayloadLines([]byte(clsBatch), 100)
	if len(lines) != 1 || !strings.Contains(lines[0], "__SOURCE__") || !strings.Contains(lines[0], "Failed password") {
		t.Fatalf("CLS LogGroupList 解包失败: %v", lines)
	}
	slsBatch := `{"logs":[{"__source__":"10.0.1.2","content":"line1"},{"__source__":"10.0.1.2","content":"line2"}]}`
	if got := ExtractPayloadLines([]byte(slsBatch), 100); len(got) != 2 {
		t.Fatalf("SLS logs 解包数量应为 2，实际 %d", len(got))
	}
	ctBatch := `{"Records":[{"eventName":"StopLogging","eventSource":"cloudtrail.amazonaws.com"}]}`
	if got := ExtractPayloadLines([]byte(ctBatch), 100); len(got) != 1 {
		t.Fatalf("CloudTrail Records 解包失败: %v", got)
	}
}
