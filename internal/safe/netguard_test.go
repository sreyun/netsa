package safe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCheckHostAndDialSSRF(t *testing.T) {
	blocked := []string{
		"169.254.169.254",
		"169.254.170.2",
		"100.100.100.200",
		"fd00:ec2::254",
		"fe80::1",
		"0.0.0.0",
		"224.0.0.1",
		"metadata.google.internal",
		"metadata.goog.",
		"metadata.aliyun.com",
		"instance-data",
	}
	for _, h := range blocked {
		if err := CheckHost(h); err == nil {
			t.Errorf("预期拦截高危主机 %s，但实际放行", h)
		}
	}

	allowed := []string{
		"127.0.0.1",
		"::1",
		"10.0.0.20",
		"172.16.1.8",
		"192.168.10.5",
		"api.deepseek.com",
	}
	for _, h := range allowed {
		if err := CheckHost(h); err != nil {
			t.Errorf("预期放行合法主机 %s，但返回错误: %v", h, err)
		}
	}

	// 验证 HTTPClient 能拦截云元数据直连与 302 跳转至元数据
	cli := HTTPClient(3 * time.Second)
	if _, err := cli.Get("http://169.254.169.254/latest/meta-data/"); err == nil || !strings.Contains(err.Error(), "云元数据") {
		t.Fatalf("HTTPClient 应拦截 AWS 元数据请求，实际: %v", err)
	}
	if _, err := cli.Get("http://100.100.100.200/latest/meta-data/"); err == nil || !strings.Contains(err.Error(), "云元数据") {
		t.Fatalf("HTTPClient 应拦截阿里云元数据请求，实际: %v", err)
	}

	// 模拟恶意服务端 302 重定向到云元数据，验证 DialContext 拦截
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
			return
		}
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer srv.Close()

	// 本地正常请求应成功
	resp, err := cli.Get(srv.URL + "/ok")
	if err != nil {
		t.Fatalf("本地合法测试服务应可正常访问: %v", err)
	}
	_ = resp.Body.Close()

	// 重定向至元数据必须被拨号守卫拦截
	if _, err := cli.Get(srv.URL + "/redir"); err == nil || !strings.Contains(err.Error(), "云元数据") {
		t.Fatalf("重定向至云元数据必须被拦截，实际: %v", err)
	}

	if _, err := DialContext(context.Background(), "tcp", "169.254.169.254:80"); err == nil {
		t.Fatalf("DialContext 应直接拒绝云元数据 IP")
	}
}
