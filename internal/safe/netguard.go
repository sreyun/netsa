package safe

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// blockedPrefixes 是云实例元数据与非单播地址段，禁止服务端主动发起连接（防 SSRF 窃取云主机凭据）：
//   - 169.254.0.0/16：AWS / GCP / Azure / 腾讯云 / 华为云实例元数据与 IPv4 链路本地地址
//   - 100.100.100.200/32：阿里云 ECS 实例元数据服务
//   - fd00:ec2::254/128：AWS IMDSv2 IPv6 元数据地址
//   - fe80::/10：IPv6 链路本地地址
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
	netip.MustParsePrefix("fe80::/10"),
}

// blockedHosts 是常见云实例元数据域名，在 DNS 解析前即直接拦截。
var blockedHosts = map[string]bool{
	"metadata.google.internal":   true,
	"metadata.goog":              true,
	"metadata.aliyun.com":        true,
	"instance-data":              true,
	"instance-data.ec2.internal": true,
}

// CheckIP 校验目标 IP 是否安全，拦截云元数据、链路本地、未指定与组播地址；
// 允许正常的公网地址、RFC1918 内网地址与本机回环地址（用于内网 Kafka / Redis / vLLM / Webhook 集成）。
func CheckIP(ip net.IP) error {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return fmt.Errorf("无效的目标 IP 地址 %q", ip.String())
	}
	addr = addr.Unmap()
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return fmt.Errorf("安全策略禁止连接云元数据/链路本地地址 %s", addr.String())
		}
	}
	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return fmt.Errorf("安全策略禁止连接链路本地、未指定或组播地址 %s", addr.String())
	}
	return nil
}

// CheckHost 对主机名或字面 IP 做静态安全校验。
func CheckHost(host string) error {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	if h == "" {
		return fmt.Errorf("目标主机地址不能为空")
	}
	low := strings.TrimSuffix(strings.ToLower(h), ".")
	if blockedHosts[low] {
		return fmt.Errorf("安全策略禁止连接云元数据主机 %s", host)
	}
	if ip := net.ParseIP(h); ip != nil {
		return CheckIP(ip)
	}
	return nil
}

// DialContext 解析并校验所有目标 IP 后直接拨号已校验 IP（防云元数据 SSRF 与 DNS Rebinding）。
func DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return DialTLSContext(ctx, network, addr, nil)
}

// DialTLSContext 与 DialContext 相同，当 tlsCfg 非空时在安全拨号后完成 TLS 握手并自动保留原始 SNI。
func DialTLSContext(ctx context.Context, network, addr string, tlsCfg *tls.Config) (net.Conn, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return nil, fmt.Errorf("无效的地址 %q: %w", addr, err)
	}
	if err := CheckHost(host); err != nil {
		return nil, err
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("域名 %q 未解析到有效 IP", host)
		}
		for _, a := range addrs {
			if err := CheckIP(a.IP); err != nil {
				return nil, fmt.Errorf("目标 %s 解析结果被拦截: %w", host, err)
			}
			ips = append(ips, a.IP)
		}
	}

	nd := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}
	var lastErr error
	for _, ip := range ips {
		target := net.JoinHostPort(ip.String(), port)
		rawConn, err := nd.DialContext(ctx, network, target)
		if err != nil {
			lastErr = err
			continue
		}
		if tlsCfg == nil {
			return rawConn, nil
		}
		cfg := tlsCfg.Clone()
		if cfg.ServerName == "" && net.ParseIP(host) == nil {
			cfg.ServerName = host
		}
		tlsConn := tls.Client(rawConn, cfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			lastErr = err
			continue
		}
		return tlsConn, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("无法连接 %s", addr)
	}
	return nil, lastErr
}

// Transport 返回内置云元数据 SSRF 与 DNS Rebinding 防护的 HTTP Transport。
func Transport() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = DialContext
	return tr
}

// HTTPClient 返回带云元数据 SSRF 防护与指定超时的 *http.Client。
func HTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: Transport(),
	}
}
