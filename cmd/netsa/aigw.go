package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"netsa/internal/aigw"
	"netsa/internal/config"
	"netsa/internal/model"
	"netsa/internal/safe"
)

// cmdAIGateway 运行独立的内联 AI 安全防火墙与 MCP 护栏代理（可旁挂部署在业务集群或办公网出口，并把脱敏审计事件推送回 NETSA 中心平台）。
func cmdAIGateway(args []string) error {
	fs := flag.NewFlagSet("ai-gateway", flag.ExitOnError)
	cfgPath := fs.String("c", "", "配置文件路径（读取 ai_gateway 段；可与命令行参数并用）")
	listen := fs.String("listen", "", "监听地址（如 :18090，默认 127.0.0.1:18090）")
	upstream := fs.String("upstream", "", "默认上游地址（如 https://api.openai.com 或 http://10.0.0.20:11434）")
	provider := fs.String("provider", "", "默认模型供应商标识（openai / anthropic / aliyun-bailian / vllm / ollama / mcp）")
	mode := fs.String("mode", "", "防护模式：observe（审计放行）/ redact（动态脱敏与还原，默认）/ block（严格阻断）")
	netsaServer := fs.String("netsa-server", os.Getenv("NETSA_SERVER"), "可选：NETSA 中心平台地址（用于回传 AI 推理审计日志）")
	tokenFile := fs.String("token-file", "", "可选：回传审计用的运营分析员 API 令牌文件（也可用 NETSA_TOKEN 环境变量）")
	fs.Parse(args)

	var gwCfg config.AIGatewayConfig
	if *cfgPath != "" {
		c, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		gwCfg = c.AIGateway
	}
	gwCfg.Enabled = true
	if *listen != "" {
		gwCfg.Listen = *listen
	}
	if *upstream != "" {
		gwCfg.DefaultUpstream = *upstream
	}
	if *provider != "" {
		gwCfg.DefaultProvider = *provider
	}
	if *mode != "" {
		gwCfg.Mode = *mode
	}

	s := aigw.SettingsFromConfig(gwCfg)
	if err := aigw.Validate(&s, false); err != nil {
		return err
	}
	if s.DefaultUpstream == "" && len(s.Upstreams) == 0 {
		return errors.New("请通过 -upstream 或配置文件 ai_gateway.upstreams 指定至少一个上游 AI / MCP 服务")
	}

	token := strings.TrimSpace(os.Getenv("NETSA_TOKEN"))
	if *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			return fmt.Errorf("读取令牌文件失败: %w", err)
		}
		token = strings.TrimSpace(string(b))
	}

	var onEvent func(*model.Event)
	shipCh := make(chan *model.Event, 2048)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if srvURL := strings.TrimRight(strings.TrimSpace(*netsaServer), "/"); srvURL != "" {
		shipClient := safe.HTTPClient(10 * time.Second)
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case ev := <-shipCh:
					if err := aigw.ShipEventWebhook(ctx, shipClient, srvURL, token, ev); err != nil {
						log.Printf("[ai-gateway] 上报审计事件至中心平台失败: %v", err)
					}
				}
			}
		}()
		onEvent = func(ev *model.Event) {
			select {
			case shipCh <- ev:
			default:
			}
		}
	}

	gw := aigw.New(gwCfg, "", onEvent)
	httpSrv := &http.Server{
		Addr:              s.Listen,
		Handler:           gw,
		ReadHeaderTimeout: 15 * time.Second,
	}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(c)
	}()

	log.Printf("[ai-gateway] NETSA 内联 AI 安全防火墙与 MCP 护栏启动于 http://%s（模式: %s，默认上游: %s）", s.Listen, s.Mode, s.DefaultUpstream)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
