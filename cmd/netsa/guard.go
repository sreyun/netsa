package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"netsa/internal/detect"
	"netsa/internal/guard"
	"netsa/internal/shield"
)

// cmdGuard 运行执行代理：定期从平台拉取生效中的封禁名单，同步到本机。
func cmdGuard(args []string) error {
	fs := flag.NewFlagSet("guard", flag.ExitOnError)
	server := fs.String("server", os.Getenv("NETSA_GUARD_SERVER"), "平台地址，如 https://soc.example.com（环境变量 NETSA_GUARD_SERVER）")
	tokenFile := fs.String("token-file", "", "API 令牌文件（也可用环境变量 NETSA_GUARD_TOKEN；不要把令牌写在命令行上）")
	name := fs.String("name", "", "代理名称，显示在平台上（默认主机名）")
	group := fs.String("group", "", "主机策略分组标签，如 prod-web / dmz-win")
	backends := fs.String("backend", "nft", "执行方式，可多选、逗号分隔：nft（nftables）/ ipset（iptables + ipset）/ winfw（Windows 防火墙）/ nginx（deny 文件）/ shield（OpenResty 虚拟补丁与名单）/ suricata（Suricata 规则）/ file（纯文本名单）")
	nginxFile := fs.String("nginx-file", "/etc/nginx/conf.d/netsa-deny.conf", "nginx 执行方式写入的 deny 文件（在 http 段中 include）")
	nginxReload := fs.String("nginx-reload", "nginx -s reload", "名单变化后重载 nginx 的命令；1Panel：docker exec openresty nginx -s reload")
	shieldDir := fs.String("shield-dir", "/etc/nginx/netsa", "shield 执行方式（OpenResty 虚拟补丁）写入 netsa_shield.lua 与 netsa-shield.json 的目录")
	suricataFile := fs.String("suricata-rules", "/etc/suricata/rules/netsa.rules", "suricata 执行方式写入的规则文件（在 suricata.yaml 的 rule-files 中加入）")
	suricataReload := fs.String("suricata-reload", "suricatasc -c reload-rules", "规则变化后让 Suricata 重新加载的命令")
	listFile := fs.String("file", "/var/lib/netsa-guard/blocklist.txt", "file 执行方式写入的名单文件")
	ipsetRules := fs.Bool("ipset-rules", true, "ipset 执行方式同时在 INPUT / DOCKER-USER 链插入丢弃规则")
	interval := fs.Duration("interval", 30*time.Second, "拉取间隔")
	state := fs.String("state", "/var/lib/netsa-guard/state.json", "最后一次成功名单的保存位置（重启后平台不可达时先按它下发）")
	once := fs.Bool("once", false, "只同步一次后退出（用于检查配置）")
	remove := fs.Bool("remove", false, "删除 nftables 中的 netsa 表后退出（停用代理时使用）")
	exportDir := fs.String("export-shield", "", "不连接平台，把内置的虚拟补丁直接导出到该目录后退出（离线环境或测试）")
	exportMode := fs.String("shield-mode", "observe", "导出时的默认模式：observe（只记录）/ block（拦截）")
	exportIPs := fs.String("shield-ips", "", "导出时附带的封禁地址，逗号分隔")
	exportSuricata := fs.String("export-suricata", "", "不连接平台，把内置的虚拟补丁转换为 Suricata 规则写入该文件后退出")
	watch := fs.String("watch", "", "网站目录文件监控：逗号分隔的网站根目录，新出现或被修改的脚本文件上报平台（令牌需要运营分析员以上权限）")
	watchExt := fs.String("watch-ext", strings.Join(guard.DefaultScriptExt, ","), "文件监控的扩展名，逗号分隔")
	watchEvery := fs.Duration("watch-interval", time.Minute, "文件监控的扫描间隔")
	fs.Parse(args)

	if *exportDir != "" || *exportSuricata != "" {
		return exportShield(*exportDir, *exportSuricata, *exportMode, *exportIPs)
	}

	if *remove {
		if strings.Contains(strings.ToLower(*backends), "winfw") {
			return (&guard.WinFW{}).Remove(context.Background())
		}
		return (&guard.NFT{}).Remove(context.Background())
	}
	token := strings.TrimSpace(os.Getenv("NETSA_GUARD_TOKEN"))
	if *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			return fmt.Errorf("读取令牌文件: %w", err)
		}
		token = strings.TrimSpace(string(b))
	}
	var list []guard.Backend
	for _, b := range strings.Split(*backends, ",") {
		switch strings.TrimSpace(b) {
		case "", "none":
		case "nft", "nftables":
			list = append(list, &guard.NFT{})
		case "ipset", "iptables":
			list = append(list, &guard.IPSet{Rules: *ipsetRules})
		case "winfw", "windows":
			list = append(list, &guard.WinFW{})
		case "nginx", "openresty":
			list = append(list, &guard.NginxDeny{Path: *nginxFile, Reload: strings.Fields(*nginxReload)})
		case "file":
			list = append(list, &guard.File{Path: *listFile})
		case "shield":
			list = append(list, &guard.Shield{Dir: *shieldDir})
		case "suricata":
			list = append(list, &guard.Suricata{Path: *suricataFile, Reload: strings.Fields(*suricataReload)})
		default:
			return fmt.Errorf("未知的执行方式 %q（可选 nft、ipset、winfw、nginx、shield、suricata、file）", b)
		}
	}
	var fim *guard.FIM
	if *watch != "" {
		var dirs, exts []string
		for _, d := range strings.Split(*watch, ",") {
			if d = strings.TrimSpace(d); d != "" {
				dirs = append(dirs, d)
			}
		}
		for _, e := range strings.Split(*watchExt, ",") {
			if e = strings.TrimSpace(e); e != "" {
				if !strings.HasPrefix(e, ".") {
					e = "." + e
				}
				exts = append(exts, e)
			}
		}
		var err error
		if fim, err = guard.NewFIM(guard.FIMOptions{Dirs: dirs, Ext: exts, Interval: *watchEvery, State: strings.TrimSuffix(*state, ".json") + "-fim.json"}); err != nil {
			return err
		}
	}
	if len(list) == 0 && fim == nil {
		return errors.New("至少指定一种执行方式（-backend nft、ipset、nginx、shield、suricata 或 file），或用 -watch 开启网站目录文件监控")
	}
	agent, err := guard.NewAgent(guard.AgentOptions{Server: *server, Token: token, Name: *name, Group: *group, Version: version, Backends: list, Interval: *interval, State: *state})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *once {
		if _, err := agent.Once(ctx); err != nil {
			return err
		}
		log.Printf("[guard] 同步成功")
		return nil
	}
	log.Printf("[guard] 执行代理已启动：平台 %s，执行方式 %s，每 %s 同步一次", *server, *backends, *interval)
	if fim != nil {
		log.Printf("[guard] 网站目录文件监控：%s，每 %s 扫描一次", *watch, *watchEvery)
		go agent.RunFIM(ctx, fim)
	}
	agent.Run(ctx)
	if errors.Is(ctx.Err(), context.Canceled) {
		log.Printf("[guard] 已停止（名单保留在本机，删除 nftables 规则请执行 netsa guard -remove）")
	}
	return nil
}

// exportShield 不连接平台，把内置的虚拟补丁导出为 OpenResty 可以加载的文件。
func exportShield(dir, suricataFile, mode, ips string) error {
	eng, err := detect.NewEngine("", 0)
	if err != nil {
		return err
	}
	st, _ := shield.New("")
	if err := st.SetDefault(mode, "cli"); err != nil {
		return err
	}
	var list []string
	for _, ip := range strings.Split(ips, ",") {
		if ip = strings.TrimSpace(ip); ip != "" {
			list = append(list, ip)
		}
	}
	p := st.Build(eng.VirtualPatches(), list)
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if suricataFile != "" {
		text, n, skipped := shield.SuricataRules(p)
		if err := os.WriteFile(suricataFile, []byte(text), 0o644); err != nil {
			return err
		}
		log.Printf("[guard] 已导出 %d 条 Suricata 规则到 %s（无法转换而跳过 %d 条）", n, suricataFile, len(skipped))
	}
	if dir == "" {
		return nil
	}
	if err := (&guard.Shield{Dir: dir}).ApplyShield(context.Background(), b); err != nil {
		return err
	}
	log.Printf("[guard] 已导出 %d 条虚拟补丁（默认模式 %s）与 %d 个封禁地址到 %s", len(p.Rules), p.Mode, len(p.IPs), dir)
	return nil
}
