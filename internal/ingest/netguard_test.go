package ingest

import (
	"bufio"
	"context"
	"strings"
	"testing"
)

func TestQueueNetGuardBlocksMetadataAndLinkLocal(t *testing.T) {
	blocked := []string{
		"169.254.169.254:80", // AWS / GCP / Azure / 腾讯云 / 华为云实例元数据
		"169.254.170.2:80",   // AWS ECS task metadata
		"100.100.100.200:80", // 阿里云 ECS 元数据服务
		"[fd00:ec2::254]:80", // AWS IMDSv2 IPv6
		"[fe80::1]:6379",     // IPv6 Link-Local
		"0.0.0.0:6379",       // Unspecified
		"[::]:9092",          // Unspecified IPv6
		"224.0.0.1:6379",     // Multicast
	}
	for _, addr := range blocked {
		if err := CheckQueueEndpoint(addr); err == nil {
			t.Errorf("高危地址 %s 应被 SSRF 防护拦截", addr)
		}
		if _, err := SafeQueueDialContext(context.Background(), "tcp", addr, nil); err == nil {
			t.Errorf("SafeQueueDialContext 应拒绝拨号高危地址 %s", addr)
		}
	}

	allowed := []string{
		"127.0.0.1:6379",
		"10.0.1.10:9092",
		"192.168.10.20:9093",
		"prod.cn-hangzhou.log.aliyuncs.com:10012",
	}
	for _, addr := range allowed {
		if err := CheckQueueEndpoint(addr); err != nil {
			t.Errorf("合法队列地址 %s 不应被拒绝: %v", addr, err)
		}
	}
}

func TestRedisRESPLineAndDepthLimits(t *testing.T) {
	// 1. 无换行的超长响应行必须触发上限拒绝，防止 OOM
	huge := "+" + strings.Repeat("A", maxRESPLine+1024)
	cl := &respClient{r: bufio.NewReaderSize(strings.NewReader(huge), 4096)}
	if _, err := cl.readVal(); err == nil || !strings.Contains(err.Error(), "上限") {
		t.Fatalf("超长无换行 RESP 响应应被拒绝，得到: %v", err)
	}

	// 2. 过度嵌套数组必须被深度上限拒绝，防止栈溢出
	nested := strings.Repeat("*1\r\n", maxRESPDepth+3) + "+OK\r\n"
	cl2 := &respClient{r: bufio.NewReader(strings.NewReader(nested))}
	if _, err := cl2.readVal(); err == nil || !strings.Contains(err.Error(), "嵌套层级") {
		t.Fatalf("过深嵌套 RESP 数组应被拒绝，得到: %v", err)
	}
}
