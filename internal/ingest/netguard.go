package ingest

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// blockedQueuePrefixes 是云实例元数据与链路本地地址段，禁止作为日志队列连接目标（防 SSRF 窃取云主机凭据）：
//   - 169.254.0.0/16：AWS / GCP / Azure / 腾讯云 / 华为云实例元数据与 IPv4 链路本地地址
//   - 100.100.100.200/32：阿里云 ECS 实例元数据服务
//   - fd00:ec2::254/128：AWS IMDSv2 IPv6 元数据地址
//   - fe80::/10：IPv6 链路本地地址
var blockedQueuePrefixes = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
	netip.MustParsePrefix("fe80::/10"),
}

func checkQueueIP(ip net.IP) error {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return fmt.Errorf("无效的目标 IP 地址 %q", ip.String())
	}
	addr = addr.Unmap()
	for _, p := range blockedQueuePrefixes {
		if p.Contains(addr) {
			return fmt.Errorf("安全策略禁止连接云元数据/链路本地地址 %s", addr.String())
		}
	}
	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return fmt.Errorf("安全策略禁止连接链路本地、未指定或组播地址 %s", addr.String())
	}
	return nil
}

// CheckQueueEndpoint 校验单个 host:port 地址是否合法且未指向云元数据等高危地址。
func CheckQueueEndpoint(addr string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("无效的地址格式 %q（须为 host:port）", addr)
	}
	if ip := net.ParseIP(host); ip != nil {
		return checkQueueIP(ip)
	}
	return nil
}

// SafeQueueDialContext 先解析并校验目标 IP，再直接拨号已校验的 IP（防云元数据 SSRF 与 DNS Rebinding）。
func SafeQueueDialContext(ctx context.Context, network, addr string, tlsCfg *tls.Config) (net.Conn, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return nil, fmt.Errorf("无效的地址 %q: %w", addr, err)
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		if err := checkQueueIP(ip); err != nil {
			return nil, err
		}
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
			if err := checkQueueIP(a.IP); err != nil {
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
