package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"netsa/internal/config"
	"netsa/internal/ingest"
)

// cmdDiscover 预览自动发现（数据源的 discover）能找到的网站日志：在要部署的机器（或容器）中运行，确认路径与站点名。
func cmdDiscover(args []string) error {
	fs := flag.NewFlagSet("discover", flag.ExitOnError)
	cfgPath := fs.String("c", "", "配置文件：按其中使用 discover 的数据源的类型与 discover_root 查找（不指定时查找全部类型）")
	kindsFlag := fs.String("kinds", "", "查找的类型，逗号分隔：auto、nginx、nginxui、1panel、bt（默认 auto）")
	root := fs.String("root", "", "宿主机根目录在本机的挂载位置，如 /host（默认先找原路径，再找 /host 下）")
	fs.Parse(args)
	list, configured := []string{"auto"}, ""
	if *cfgPath != "" {
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		for _, src := range cfg.Sources {
			if len(src.Discover) > 0 {
				list, configured = src.Discover, src.Name
				if *root == "" {
					*root = src.DiscoverRoot
				}
			}
		}
	}
	if *kindsFlag != "" {
		list = strings.Split(*kindsFlag, ",")
	}
	kinds, err := config.DiscoverKinds(list)
	if err != nil {
		return err
	}
	res := ingest.Discover(kinds, *root)
	files := res.Files()
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "类型\t站点\t日志文件\t依据")
	sites := map[string]bool{}
	for _, f := range files {
		host := f.Host
		if host == "" {
			host = "-"
		} else {
			sites[host] = true
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", ingest.KindLabel(f.Kind), host, f.Path, f.From)
	}
	w.Flush()
	fmt.Printf("\n共 %d 个日志文件，%d 个站点。", len(files), len(sites))
	if len(files) > 0 {
		fmt.Print("站点为 - 的日志不属于某个站点或由多个站点共用，站点名以日志中的 $host 为准。")
	}
	fmt.Println()
	var pending []string // 还没有生成文件的路径：新建的站点产生日志后自动接入
	for _, l := range res.Logs {
		if strings.Contains(l.Path, config.HostPlaceholder) {
			pending = append(pending, l.Path)
		}
	}
	if len(pending) > 0 {
		fmt.Println("\n按目录持续发现（新建的站点产生日志后自动接入）：")
		for _, p := range pending {
			fmt.Println("  " + p)
		}
	}
	if len(res.Notes) > 0 {
		fmt.Println("\n提示：")
		for _, n := range res.Notes {
			fmt.Println("  - " + n)
		}
	}
	if configured == "" {
		fmt.Printf("\n在配置文件中加入以下数据源即可自动接入（每分钟重新查找，新建的站点自动接入）：\n\nsources:\n  - name: sites\n    type: nginx\n    discover: [%s]\n", strings.Join(kinds, ", "))
		if *root != "" {
			fmt.Printf("    discover_root: %s\n", *root)
		}
	}
	return nil
}
