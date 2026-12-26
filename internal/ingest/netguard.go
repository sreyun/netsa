package ingest

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"

	"netsa/internal/safe"
)

// CheckQueueEndpoint 校验单个 host:port 地址是否合法且未指向云元数据等高危地址。
func CheckQueueEndpoint(addr string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("无效的地址格式 %q（须为 host:port）", addr)
	}
	return safe.CheckHost(host)
}

// SafeQueueDialContext 先解析并校验目标 IP，再直接拨号已校验的 IP（防云元数据 SSRF 与 DNS Rebinding）。
func SafeQueueDialContext(ctx context.Context, network, addr string, tlsCfg *tls.Config) (net.Conn, error) {
	return safe.DialTLSContext(ctx, network, addr, tlsCfg)
}
