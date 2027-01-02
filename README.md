<div align="center">

# NETSA

### 开源的企业级智能安全运营（XDR）、主动防御（IPS / SOAR）与 AI 运行时安全防火墙平台

**单二进制开箱即用，将全域 Web / API、WAF、防火墙 / IDS、主机 / K8s、多云日志总线（Kafka / Redis / 阿里 SLS / 腾讯 CLS / 华为 LTS）与大模型 / MCP 推理调用，统一收敛为面向信息中心与安全团队的“未来全景安全指挥舱 · 零干预自动驾驶 · 主动防御闭环”平台。**<br>
默认零外部依赖 5 分钟上线；按需通过 Docker Compose Profile 一键扩展内联 AI 防火墙、PostgreSQL 18 与 ClickHouse 亿级列式归档，全程支持内网 100% 离线运行。

[![CI](https://github.com/sreyun/netsa/actions/workflows/ci.yml/badge.svg)](https://github.com/sreyun/netsa/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/tag/sreyun/netsa?label=release&color=36cfc9)](https://github.com/sreyun/netsa/tags)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)
![Docker](https://img.shields.io/badge/docker-amd64%20%7C%20arm64-2496ED?logo=docker&logoColor=white)
[![Stars](https://img.shields.io/github/stars/sreyun/netsa?style=flat&logo=github&color=yellow)](https://github.com/sreyun/netsa/stargazers)
[![Last commit](https://img.shields.io/github/last-commit/sreyun/netsa)](https://github.com/sreyun/netsa/commits/master)

**简体中文** · [English](docs/i18n/README.en.md) · [繁體中文](docs/i18n/README.zh-TW.md) · [日本語](docs/i18n/README.ja.md) · [한국어](docs/i18n/README.ko.md) · [Español](docs/i18n/README.es.md) · [Français](docs/i18n/README.fr.md) · [Deutsch](docs/i18n/README.de.md) · [Русский](docs/i18n/README.ru.md)

[核心价值](#面向管理层与安全团队的核心价值v21-全景重构) · [界面实拍](#界面实拍v21-全景指挥舱与核心工作区) · [快速部署](#快速开始与生产级-docker-compose-部署) · [配置架构](#三层配置与容器安全基线) · [验收验证](#上线验证清单6-步闭环) · [排障手册](#生产排障手册) · [能力支柱](#四大核心能力支柱) · [支持格式](#支持的日志与接入通道) · [版本对比](#版本对比与商业授权)

[在线演示](https://netsa.demo.sreyun.com) · [产品主页](https://www.sreyun.com/product/netsa.html) · 由 [思锐云 SREYUN](https://www.sreyun.com) 出品

</div>

![NETSA v2.1 未来全景安全指挥舱：全链路实时光流拓扑、可量化 ROI 效能矩阵与零干预安全自动驾驶](docs/images/overview.png)

<div align="center">

| 全链路实时光流 | 零干预自动驾驶 | 75+ 自动识别格式 | AI 防火墙 + MCP 护栏 | ~46 万条/秒 |
|:---:|:---:|:---:|:---:|:---:|
| 接入→检测→降噪→防御闭环与 5 级漏斗 | 领航 / 智能托管 / 全自动一键三档 | Web · WAF · 防火墙 · K8s · 多云队列 | L1+L2 注入拦截 · 动态脱敏 SSE 还原 | 单机零外部依赖端到端吞吐 |

</div>

---

## 面向管理层与安全团队的核心价值（v2.1 全景重构）

- **在线体验**：https://netsa.demo.sreyun.com （只读体验账号：`demo` / 密码：`sreyun.com@2026`，内置 6 小时多源入侵剧本与每 2 秒实时攻击模拟器）
- **思锐云官网**：https://www.sreyun.com · **全产品演示中心**：https://index.demo.sreyun.com

传统安全平台往往只堆砌原始日志和告警红字，信息中心领导看不清“系统到底拦住了什么、省了多少人力、业务链路安不安全”，安全工程师则淹没在繁杂的配置与误报里。**NETSA v2.1** 从产品架构与视觉语言上彻底重构：

1. **一眼看穿全链路与闭环价值（高仿真实时光流拓扑 + 5 级降噪漏斗）**
   - 动态光纤粒子实时呈现「**01 全域接入 → 02 六引擎检测大脑 → 03 证据复核与自学习降噪 → 04 主动防御与受护资产盾**」的真实流量吞吐与阻断闭环，正常业务零延迟放行轨与底部 IPS/补丁/SOAR 反制回流轨清晰分离，任意节点点击即下钻溯源。
   - 一键切换 **「降噪与效能漏斗」**，把数万级原始事件如何层层收敛为极少数高优待办直观呈现给管理层。
2. **可量化 ROI 收益矩阵 + 一键高管汇报**
   - 基于在线运行数据透明核算（悬停可查计算口径）：**自动化处置与告警压缩比**、**累计节省运维工时与等效全职人力（FTE）**、**传统人工 45 分钟 vs NETSA 秒级/分钟级提速倍数**及**高危阻断与 AI 护航次数**。
   - 顶栏一键进入无侧栏沉浸式 **「高管汇报模式」**（`Esc` 退出），支持 **一键复制 3 句话领导运营简报**与**一键打印/Word 每日战报**。
3. **零干预「安全自动驾驶」三档一键托管**
   - 将分散在各模块的策略收口为 **「领航观察 / 智能托管（推荐）/ 全自动防御」** 三档一键切换（`POST /api/autopilot`），原子联动自学习降噪、低危自动归档、主动 IPS 封禁、高危 Web 虚拟补丁与内联 AI 脱敏护栏，极大降低日常维护门槛。
   - 首页底部自动提炼最多 3 张 **「今日决策焦点」**（如一键处置失陷资产、一键消减疑似成功、一键运行 18 项 Micro-BAS 体检），配合侧边栏常驻守护脉搏，让日常巡检从“翻十个页面”变成“30 秒闭环”。
4. **双主题旗舰美学与零依赖工程基因**
   - 原生提供 **Cyber Obsidian HUD（深色战术舱）** 与 **Swiss Aero Glass（浅色航空玻璃）** 双主题一键切换，严格遵守零内联脚本 CSP 策略；同时保留单二进制零外部依赖基因，支持企业多租户、ClickHouse 亿级分层归档、OCSF v1.1 数据湖导出与标准 MCP Server。

---

## 界面实拍（v2.1 全景指挥舱与核心工作区）

> 以下全部为内置 6 小时多源仿真数据实时渲染的 **1440×900 高清实拍**（零真实生产数据），访问 [在线演示](https://netsa.demo.sreyun.com) 即可交互体验。

### 全景指挥舱 · 双主题与多视图

| 浅色航空玻璃模式（Swiss Aero Glass） | 五级降噪与效能漏斗 + ROI 矩阵 |
|---|---|
| ![浅色航空玻璃全景指挥舱](docs/images/overview-light.png) | ![五级降噪与效能漏斗](docs/images/funnel.png) |
| **内外双向全球攻击来源态势地图** | **全局瞬时检索（`Ctrl+K` 跨资产/IP/事件/规则）** |
| ![内外双向攻击地图](docs/images/map.png) | ![全局搜索](docs/images/search.png) |

### 十大核心业务工作区

| 安全评估与 18 项 Micro-BAS 自测 | 攻击面分析与风险一键消减 |
|---|---|
| ![安全评估](docs/images/assess.png) | ![攻击面分析](docs/images/surface.png) |
| **事件处置、SLA 倒计时与 Agentic SOC 调查** | **告警分析、NL2Hunt 自然语言狩猎与证据复核** |
| ![事件处置](docs/images/incidents.png) | ![告警分析](docs/images/alerts.png) |
| **主动防护 IPS、动态 SOAR 编排与虚拟补丁** | **AI 安全治理、内联 AI 防火墙与 MCP 护栏** |
| ![主动防护 IPS](docs/images/protect.png) | ![AI 安全治理](docs/images/aiuse.png) |
| **同源攻击活动与团伙自动归并** | **单资产八阶段入侵杀伤链还原** |
| ![攻击活动](docs/images/campaigns.png) | ![资产攻击链路](docs/images/chains.png) |
| **数据接入、多云队列总线与质量诊断** | **自学习降噪、UEBA 基线、Sigma AST 与规则校准** |
| ![数据接入](docs/images/sources.png) | ![自学习与 UEBA](docs/images/learn.png) |

---

## 快速开始与生产级 Docker Compose 部署

### 部署规模与 Profile 选型

| 部署模式 | 启动命令 | 推荐规格 | 适用场景与新增组件 |
| :--- | :--- | :--- | :--- |
| **演示体验** | `docker compose -f docker-compose.demo.yml up -d` | 2 核 / 2 GB | 自带 6h 历史入侵剧本 + 每 2s 实时模拟攻击，零配置 3 分钟体验 |
| **标准生产（推荐起点）** | `docker compose up -d` | 4 核 / 4 GB / 50 GB+ | 单容器零外部依赖，开箱包含全部 XDR、IPS、SOAR、AI 治理与原始日志留存 |
| **+ 独立内联 AI 防火墙** | `docker compose --profile aigw up -d` | +2 核 / 1 GB | 增加独立 `netsa-aigw` 网关容器（`127.0.0.1:18090`），旁挂大模型与 MCP 流量 |
| **+ PostgreSQL 长期归档** | `docker compose --profile archive up -d` | +2 核 / 2 GB / 100 GB+ | 增加 `netsa-postgres`（PG 18），长周期持久化告警与 AI 推理会话检索 |
| **+ ClickHouse 亿级归档** | `docker compose --profile clickhouse up -d` | +2 核 / 2 GB / 200 GB+ | 增加 `netsa-clickhouse`（24.8），支持亿级/日列式冷热分层与高速聚合 |

> 以上 Profile 支持自由叠加（例如 `--profile archive --profile clickhouse --profile aigw`），均共享内部隔离网桥 `netsa-net`，数据库容器默认**零宿主机端口暴露**。

### 方式一：3 分钟零配置全景体验

```bash
git clone https://github.com/sreyun/netsa.git && cd netsa
docker compose -f docker-compose.demo.yml up -d
```

- 等待模拟器就绪（编排内置健康检查 `service_healthy`，首屏打开即见完整 6 小时态势与动态光流链路），浏览器访问 <http://localhost:8080>：
  - **只读体验账号**：`demo` / `Netsa@demo2026`（登录页一键填入）
  - **管理员账号**：`admin` / `Netsa@demo2026`（可体验三档自动驾驶切换、Micro-BAS 体检与全部配置）
- 体验完毕彻底清理：`docker compose -f docker-compose.demo.yml down -v`

### 方式二：生产环境 Docker Compose 一键部署（推荐）

**第 1 步：拉取编排与配置模板（目标服务器无需克隆源码，也无需安装 Go）**

```bash
mkdir -p /opt/netsa/configs && cd /opt/netsa
base=https://raw.githubusercontent.com/sreyun/netsa/master
curl -fsSLO $base/docker-compose.yml
curl -fsSL  $base/.env.example -o .env
curl -fsSL  $base/configs/docker.yaml -o configs/docker.yaml
```

> **注意**：启动前务必确保 `configs/docker.yaml` 文件已就位；若缺失，Docker 会自动创建同名空目录导致挂载报错。

**第 2 步：在 `.env` 中按需定制部署参数（零修改 `docker-compose.yml`，后续升级无冲突）**

```dotenv
# 固定明确版本标签，便于审计与一键回滚
NETSA_IMAGE=swr.cn-east-3.myhuaweicloud.com/sreyun/netsa:2.2.1

# 置于 HTTPS 反向代理（Nginx / 1Panel / 宝塔 / Caddy）之后时，限定仅监听本机回环
NETSA_HTTP_PORT=127.0.0.1:8080
# 若仅采集本机 Syslog，限定回环；对外接收设备日志时请在控制台开启发送端白名单
NETSA_SYSLOG_PORT=127.0.0.1:5514

# 资源配额：GOMEMLIMIT 保持为 NETSA_MEM_LIMIT 的 ~85%
NETSA_CPU_LIMIT=4
NETSA_MEM_LIMIT=4g
NETSA_GOMEMLIMIT=3400MiB

# 可选：宿主机非标准日志目录直接覆盖（无需改动 docker-compose.yml）
# NETSA_NGINX_LOG_DIR=/www/wwwlogs
# NETSA_HOST_LOG_DIR=/var/log
```

- 再核对 `configs/docker.yaml` 中的网络基线：可信代理网段（`real_ip.trusted_proxies`）、自定义内网地理段（`geo.custom`）；纯内网隔离环境将 `geo.online.enabled: false` 且 `intel.feeds: []`。

**第 3 步：拉取镜像并启动**

```bash
# A. 标准零外部依赖生产模式
docker compose pull && docker compose up -d

# B. 启用独立内联 AI 安全防火墙与 MCP 护栏（先在 .env 填写 AIGW_UPSTREAM 与可选 AIGW_TOKEN）
docker compose --profile aigw pull && docker compose --profile aigw up -d

# C. 启用 PostgreSQL 18 长期归档（先在 .env 设置强密码 POSTGRES_PASSWORD 与 NETSA_ARCHIVE_DSN）
docker compose --profile archive pull && docker compose --profile archive up -d

# D. 启用 ClickHouse 亿级列式归档（先在 .env 设置 CLICKHOUSE_PASSWORD 与 NETSA_CLICKHOUSE_URL）
docker compose --profile clickhouse pull && docker compose --profile clickhouse up -d
```

> **Windows PowerShell 5.1 提示**：请将 `&&` 拆分为两行执行，`cp` 改用 `Copy-Item`，`grep` 改用 `Select-String`。

### 方式三：独立运行扩展组件（AI 防火墙 / 执行代理 / 离线分析）

```bash
# 1. 从源码编译单二进制（Go 1.26+，纯 Go 无 CGO）
go build -o bin/netsa ./cmd/netsa

# 2. 独立部署「内联 AI 安全防火墙与 MCP 运行时护栏」（旁挂在应用与大模型 / MCP Server 之间）
./bin/netsa ai-gateway \
  -listen 127.0.0.1:18090 \
  -upstream https://dashscope.aliyuncs.com/compatible-mode \
  -provider aliyun-bailian \
  -mode redact \
  -netsa-server https://soc.example.com \
  -token-file /etc/netsa/ingest.token

# 3. 跨平台执行代理 netsa guard 2.0（每 30 秒热同步封禁名单 + 虚拟补丁 + FIM 网站木马监控）
#    Linux 主机（nftables + OpenResty Web 虚拟补丁）：
./bin/netsa guard -server https://soc.example.com -token-file /etc/netsa/guard.token -group prod-web -backend nft,shield -shield-dir /etc/nginx/netsa
#    Windows Server 主机（原生 Windows 高级防火墙 + WebShell 目录 FIM 监控）：
netsa.exe guard -server https://soc.example.com -token-file C:\netsa\guard.token -group dmz-win -backend winfw -watch C:\inetpub\wwwroot
#    Suricata 网络探针（自动同步 IDS/IPS .rules）：
./bin/netsa guard -server https://soc.example.com -token-file /etc/netsa/guard.token -group ids-probe -backend suricata -suricata-rules /etc/suricata/rules/netsa.rules

# 4. 零部署离线分析历史日志（支持通配符与 .gz，可选直接拉起实时 Web 控制台）
./bin/netsa analyze /var/log/nginx/access.log* /var/log/ufw.log -o report.json
./bin/netsa analyze -listen :8080 access.log
```

---

## 三层配置与容器安全基线

### 三层清晰分工（基础设施与运营彻底解耦）

| 配置层 | 存放位置 | 适用内容 | 生效方式 |
| :--- | :--- | :--- | :--- |
| **部署层** | `.env` & `docker-compose.yml` | 镜像版本、宿主机端口、CPU/内存与 `GOMEMLIMIT`、宿主机日志路径覆盖、归档库与 AI 网关 Profile | `docker compose up -d` |
| **基线层** | `configs/docker.yaml` | 初始文件数据源与面板自动发现（1Panel / 宝塔 / Nginx UI）、Syslog 监听、CDN/反代可信网段、内网地理段、情报源、原始日志留存策略、OCSF/SIEM 转发 | `docker compose restart netsa` |
| **热配置层（推荐）** | Web 控制台（`0600` 落盘于 `/app/state`） | **安全自动驾驶三档一键切换**、文件源在线试读、**Kafka / 阿里 SLS / 腾讯 CLS / 华为 LTS / Redis 队列热启停**、内联 AI 防火墙策略、动态 SOAR 剧本、外部大模型、钉钉/企微/飞书机器人、IPS 封禁与虚拟补丁、白名单、多租户与授权激活 | **保存即生效，无需重启，全量记入防篡改审计链** |

### 生产级容器安全加固基线

- **最小权限与只读根文件系统**：`netsa` 与 `ai-gateway` 均以非 root `uid 10001` 运行，强制启用 `cap_drop: ["ALL"]`、`no-new-privileges:true`、`read_only: true`、`init: true` 及 `64MB` 内存临时盘，仅 `/app/state` 状态卷可写。
- **防 OOM 与优雅退出零丢日志**：配置 `cpus`、`mem_limit`、`pids_limit` 与 Go 软内存上限 `GOMEMLIMIT`（~85%）；`stop_grace_period: 60s` 确保停机升级前完整排空日志队列、刷盘快照、保存文件读取断点（`ingest-offsets.json`）并刷写归档。
- **网络最小暴露面**：PostgreSQL、ClickHouse 默认仅挂载于内部 `netsa-net` 网桥零宿主机暴露；AI 防火墙网关默认仅绑定 `127.0.0.1:18090`；归档库密码使用 `${VAR:?提示}` 强制校验杜绝弱口令空启动；内置 `json-file` 日志轮转（`20m × 3`）防止容器日志打满宿主机磁盘。

> 完整 YAML 字段清单、离线导入导出镜像与主备温备方案见 [部署指南](docs/deployment.md) 与 [使用与配置指南](docs/configuration.md)。

---

## 上线验证清单（6 步闭环）

```bash
# 1. 检查容器状态（netsa 应为 Up (healthy)）
docker compose ps

# 2. 检查健康探针与实时状态
curl -fsS http://127.0.0.1:8080/healthz
# 若启用了 --profile aigw，同时检查 AI 网关健康：
curl -fsS http://127.0.0.1:18090/healthz

# 3. 获取首次随机生成的管理员初始密码（首次登录强制修改）
docker compose logs netsa | grep 初始密码
```

4. **一键开启零干预托管**：登录 **「安全驾驶舱」**，在右上角「安全自动驾驶」切换为 **「智能托管」**，自动联动开启自学习降噪、低危归档与高危虚拟补丁。
5. **上线交付与数据质量自检**：进入 **「系统管理 → 上线检查」** 逐项完成 2FA、HTTPS 反代、Syslog 白名单与备份确认；在 **「接入与策略 → 数据接入」** 核对日志解析成功率与反代真实 IP 还原。
6. **18 项 Micro-BAS 防护有效性自测**：进入 **「风险与资产 → 安全评估」** 点击 **「一键运行 18 项自测」**，纯内存零侵入验证 Web / OWASP API / 主机容器 / AI 与 MCP 全线检测与护栏能力。

**升级、回滚与热备份**：
- **平滑升级**：更新 `.env` 中 `NETSA_IMAGE` 标签 → `docker compose pull && docker compose up -d`（自动保留断点与全部配置）。
- **一键回滚**：改回旧标签 → `docker compose up -d`。
- **在线热备份**：`docker compose exec netsa /app/netsa backup -c /app/configs/docker.yaml -o /app/state/backup.tar.gz`。

---

## 生产排障手册

| 故障现象 | 根因定位与处理命令 |
| :--- | :--- |
| 容器反复重启或 `unhealthy` | 执行 `docker compose logs --tail 80 netsa` 查看精确报错；最常见是 `configs/docker.yaml` 缩进或字段值错误（日志会指明具体配置项）。 |
| 启动报 `not a directory` / 挂载目录冲突 | 未提前下载 `configs/docker.yaml` 即启动容器，Docker 自动建了同名空目录：`rm -rf configs/docker.yaml` 后重新下载配置再 `docker compose up -d`。 |
| `address already in use` / 端口冲突 | 在 `.env` 中修改 `NETSA_HTTP_PORT`（如 `127.0.0.1:8081`）、`NETSA_SYSLOG_PORT` 或 `NETSA_AIGW_PORT` 后重新 `docker compose up -d`。 |
| 启用 `--profile archive` / `clickhouse` / `aigw` 报变量缺失 | 生产编排强制校验必填参数：按提示在 `.env` 补齐 `POSTGRES_PASSWORD`、`CLICKHOUSE_PASSWORD` 或 `AIGW_UPSTREAM` 即可。 |
| 控制台大屏无数据或行数为 0 | 在 **「接入与策略 → 数据接入」** 查看状态与失败样例：确保按目录（非单文件）只读挂载，宿主机日志路径可在 `.env` 用 `NETSA_NGINX_LOG_DIR` / `NETSA_LOG_GID` 覆盖；文件源默认只追踪新写入日志。 |
| 告警时间比实际慢/快 8 小时 | 日志源以 UTC 写入：`configs/docker.yaml` 默认 `time_correction: auto` 会自动校正并标注；建议统一日志端时区与 `TZ=Asia/Shanghai`。 |
| 攻击源 IP 全是 CDN / 反代内网地址 | 在 `configs/docker.yaml` 的 `real_ip.trusted_proxies` 加入反代网段（Cloudflare 可直接配 `trusted_presets: [cloudflare]`），在「数据接入」核对真实 IP 识别状态。 |
| 收不到防火墙 / 设备 Syslog | 排查云安全组与宿主机防火墙是否放行 `5514/udp` 与 `5514/tcp`；检查 **「接入与策略 → 数据接入 → Syslog 发送端」** 是否开启了发送端白名单导致未登记设备被拒。 |
| 告警机器人收不到推送或无溯源链接 | 进入 **「系统管理 → 告警推送」** 点「发送测试消息」查看返回错误；核对加签密钥并在「推送与报告设置」填写 `平台访问地址`。 |
| 联动封禁或 `netsa guard` 无法同步 | 进入 **「主动防护 IPS → IPS 联动封禁设置」** 启用联动封禁并保存（热生效）；代理须使用「系统管理 → API 令牌」创建的运营分析员/管理员令牌。 |
| 独立 AI 防火墙（`--profile aigw`）无法回传审计 | 确认 `.env` 中 `AIGW_TOKEN` 已填入运营分析员令牌且 `netsa` 容器在同一 `netsa-net` 网络中处于 healthy 状态；执行 `docker compose logs netsa-aigw` 查看回传状态。 |
| 单容器内置 AI 防火墙外部连不上 18090 | 默认安全绑定 `127.0.0.1:18090`；容器场景需在控制台或配置将监听设为 `:18090` 并取消 `docker-compose.yml` 中 18090 映射注释（建议仅对业务内网开放）。 |
| AI 规则工坊或深度调查提示未配置模型 | 离线模式仍支持 PoC 离线规则提取与 NL2Hunt 本地编译；如需大模型增强，请在 **「接入与策略 → 自学习与模型」** 配置 OpenAI 兼容或 Anthropic 接口。 |
| 容器内存增长或被 OOM 重启 | 检查 `docker inspect netsa --format '{{.RestartCount}}'`；在 `.env` 调大 `NETSA_MEM_LIMIT`（如 `8g`）并同步设 `NETSA_GOMEMLIMIT=6800MiB`，或在 `configs/docker.yaml` 调小 `storage.max_ips`。 |
| 忘记管理员 `admin` 密码 | 执行重置命令：`docker compose exec netsa /app/netsa passwd -c /app/configs/docker.yaml -u admin`。 |
| 升级后前端页面未更新或离线部署拉不到镜像 | 浏览器按 `Ctrl+F5` 强制刷新缓存；纯离线环境导出导入镜像步骤见 [部署指南](docs/deployment.md#内网--离线部署)。 |

---

## 四大核心能力支柱

| 能力支柱 | 关键模块与企业级特性 |
| :--- | :--- |
| **1. 全域 XDR 多引擎检测与溯源** | **75+ 格式自动识别**（Web/WAF/防火墙/IDS/服务器/数据库/邮件/DNS/Zeek/NetFlow/K8s/Falco/多云审计/AI 网关）+ **Kafka / 阿里 SLS / 腾讯 CLS / 华为 LTS / Redis / Webhook GZIP** 集中式接入；**特征规则 + libinjection + 261 条国产 OA/中间件签名 + 全品类多字段布尔 Sigma AST + EQL-Lite 时序因果链 + 零依赖 UEBA 实体基线 + OWASP API Top 10**；证据复核排除“表面成功”，8 阶段资产攻击链路与同源团伙归并，内置 ip2region 离线定位 + 内外双向态势地图。 |
| **2. 主动防御 IPS / SOAR 与攻防自测** | **IPS 自动封禁**（8 项触发条件 + 滑动窗口高频拦截 + 先观察再执行 + 保护名单/内网永不误封）；**OpenResty Web 虚拟补丁**热加载与拦截回流验证 + **Suricata IDS/IPS 规则导出**；**可视化动态 SOAR 编排**（阿里云 WAF / 腾讯云 EdgeOne / 华为云 WAF / Cloudflare / AD·OIDC 身份熔断 / K8s `NetworkPolicy` 隔离 / IM 战情群）；跨平台 **`netsa guard 2.0`**（Linux `nftables`/`ipset`/`shield` + **Windows Server `winfw`** + YARA-Lite FIM）；零侵入 **Micro-BAS 18 项自验证**。 |
| **3. 内联 AI 防火墙、MCP 护栏与 Agentic SOC** | **内联 AI 安全防火墙（控制台内置 / `netsa ai-gateway` / `--profile aigw`）**：透明代理 OpenAI / Anthropic / 阿里云百炼 / 腾讯云混元 / 华为 ModelArts / DeepSeek / vLLM / Ollama / MCP Server；L1 抗绕过 + L2 本地混合语义分类器；多轮渐进越狱追踪；**凭证/AK/身份证（国标校验位）/手机号/邮箱/内网 IP 动态脱敏与非流式/SSE 流式跨帧无缝还原**；**MCP 运行时护栏**（高危工具词元级精确拦截、路径/命令/SSRF 校验、`tools/list` 投毒拦截）；**Agentic SOC 5 步 ReAct 自主调查**、**NL2Hunt 自然语言狩猎**、**AI 规则工坊 + 历史日志影子回放**与全网 70+ 影子 AI 治理。 |
| **4. 指挥舱运营、多租户与开放生态** | **Cyber Obsidian HUD + Swiss Aero Glass** 双主题全景驾驶舱、动态光流拓扑、可量化 ROI 矩阵、三档零干预自动驾驶与高管汇报模式；全链路**处置消减联动**；**护网重保战情模式**与一键打印/Word 每日战报；**防篡改 SHA-256 审计链** + 原始日志压缩留存；**等保 2.0 三级 / 生成式 AI 合规 / 数据安全法与 PIPL** 三框架自动合规包；**NETSA 标准 MCP Server**（7 大 SOC 工具）、**OCSF v1.1** 转发、**PostgreSQL + ClickHouse 亿级分层归档**与 **企业多租户 / MSSP 联邦隔离**。 |

---

## 为什么选择 NETSA

| 对比维度 | 自建日志平台 + 规则（如 ELK） | 传统重型商业 SOC / 主机套件 | **NETSA v2.1** |
| :--- | :--- | :--- | :--- |
| **部署架构** | 搜索集群 + 采集 + 看板，多组件重运维 | 管理端 + 索引 + 探针 + 每台装重型代理 | **单二进制 / 单容器零依赖开箱**，按需 Profile 扩展 AI 网关 / PG / ClickHouse |
| **管理层可见度与运营成本** | 只有原始图表，运维配置极其繁琐 | 报表滞后，规则维护高度依赖专职团队 | **全链路光流 + 量化 ROI 矩阵 + 三档零干预自动驾驶 + 3 句话高管简报** |
| **日志与云接入** | 逐类手写解析 Grok / Pipeline | 偏单一视角，跨源联动弱 | **75+ 格式自动识别** + 多云队列（SLS / CLS / LTS / Kafka / Redis） |
| **告警可信度** | 规则命中即刷屏，误报高 | 依赖人工长期维护白名单 | **证据复核 + 自学习自我纠错闭环** + 响应/参数基线 |
| **AI 与 API 防护** | 几乎空白 | 需另购昂贵 AI 网关与 API 安全产品 | **原生内置内联 AI 防火墙、MCP 护栏与 OWASP API Top 10** |
| **主动响应与验证** | 纯告警无阻断 | 封禁闭环复杂 | **IPS + 虚拟补丁 + 动态 SOAR + Linux/Windows Guard + Micro-BAS** |
| **离线与隐私** | 视组件依赖而定 | 常绑定云端授权与云端分析 | **100% 内网离线可用**，敏感数据永不出内网 |

---

## 工作原理

```mermaid
flowchart TB
  subgraph IN["01 · 全域多通道与内联接入"]
    direction LR
    I1["全域日志与流量<br/>Web · API · WAF · 防火墙 / IDS<br/>主机 · 数据库 · DNS · K8s · 多云"]
    I2["高吞吐总线<br/>文件跟踪 · Syslog · NetFlow/sFlow<br/>Kafka · SLS · CLS · LTS · Redis · Webhook"]
    I3["内联 AI 安全防火墙<br/>OpenAI · Anthropic · 百炼 · vLLM · MCP<br/>实时阻断 · 动态脱敏与 SSE 流式还原"]
    I1 --> I2
  end
  subgraph DET["02 · 多引擎智能检测大脑（并行解析，硬上限防 OOM）"]
    direction LR
    D1["特征与语法引擎<br/>AC 预筛 · RE2 · libinjection<br/>261 国产 OA 签名 · OWASP API"]
    D2["深度关联与行为<br/>全品类 Sigma AST<br/>EQL-Lite 时序链 · UEBA 基线"]
    D3["03 · 证据复核与自学习降噪<br/>响应/会话证据 · DNAT<br/>自学习校准与低危自动归档"]
    D4["统一风险裁决<br/>分类底线 · 成功升级<br/>事件聚合与八阶段攻击链"]
    D1 --> D2 --> D3 --> D4
  end
  subgraph ST["分层存储与多租户状态"]
    direction LR
    S1["内存实时态势 + 压缩快照<br/>多租户工作空间隔离"]
    S2["防篡改审计链 + 原始日志<br/>AI 会话滚动落盘"]
    S3["按需 Profile 海量归档<br/>PostgreSQL 18 / ClickHouse"]
    S1 ~~~ S2 ~~~ S3
  end
  subgraph OUT["04 · 指挥舱、主动防御闭环与开放生态"]
    direction LR
    O1["未来全景指挥舱 · 自动驾驶<br/>全链路光流 · ROI 矩阵 · Agentic SOC<br/>NL2Hunt · AI 规则工坊 · 重保战报"]
    O2["IPS / SOAR 主动反制闭环<br/>云 WAF · 身份 · K8s · Linux/Win Guard<br/>OpenResty 虚拟补丁 · Suricata"]
    O3["开放生态与多框架合规<br/>NETSA MCP Server · OCSF v1.1<br/>等保 2.0 / 生成式 AI / 数据安全法"]
    O1 ~~~ O2 ~~~ O3
  end
  IN --> DET --> ST --> OUT
```

---

## 支持的日志与接入通道

| 类型 | 支持格式与平台 |
| :--- | :--- |
| **Web 与 API 网关** | nginx / Tengine / OpenResty / Apache（combined / main / vhost / 任意自定义 `log_format`）、nginx JSON、APISIX、Kong、Nginx Proxy Manager、HAProxy（HTTP/TCP）、Envoy / Istio、Caddy、Traefik、Elastic ECS、IIS W3C |
| **WAF 与抗 D** | ModSecurity（文本/JSON）、naxsi、`netsa-shield` 虚拟补丁拦截日志、OpenResty Lua WAF、Cloudflare Logpush、雷池 / 阿里云 / 腾讯云 WAF JSON、云抗 D 攻击事件 |
| **防火墙 / IDS / IPS** | iptables、UFW、firewalld、nftables、pfSense / OPNsense、Windows 防火墙、Cisco ASA/FTD、Palo Alto、FortiGate、华为 USG、H3C、深信服、山石、Suricata EVE JSON、Snort、**CEF（0/1）与 LEEF（1.0/2.0）** |
| **服务器、数据库与认证** | Linux `auth.log`/`secure`（含 `sudo`/`su` 提权）、`systemd-journald` JSON（恶意 CRON / 停服 / 混杂模式）、Windows 安全事件（含 AD Kerberos 4768/4769）、VPN、MySQL / PostgreSQL / SQL Server / Redis / MongoDB、Postfix / Dovecot / Exchange |
| **主机进程与云原生** | Sysmon、Windows 4688、Elastic Defend、Linux auditd、Wazuh、**Kubernetes API 审计（`audit.k8s.io/v1`）**、**Falco**、AWS CloudTrail / 阿里云 ActionTrail / 腾讯云 CloudAudit / 华为云 CTS、JumpServer 堡垒机 |
| **DNS 与网络流量** | BIND、dnsmasq、CoreDNS、Windows DNS、Zeek（conn / http / ssl / files / dns）、Suricata DNS、NetFlow v5/v9、IPFIX、sFlow v5 |
| **AI 推理与 MCP 协议** | **内联透明代理（内置 / `--profile aigw`）** + 阿里云百炼/DashScope、腾讯云混元、华为 ModelArts/盘古、AWS Bedrock、Azure OpenAI、One-API/New-API、LiteLLM、Higress/APISIX/Kong AI Proxy、vLLM、Ollama、MCP JSON-RPC 2.0 |
| **集中式日志与队列** | Apache Kafka / Redpanda、**阿里云 SLS**、**腾讯云 CLS / CKafka**、**华为云 LTS（DMS Kafka）**、**Redis（List / Stream / PubSub）**、Docker/Fluent Bit/Filebeat/Logstash/Vector/containerd 自动拆包、**HTTP Webhook GZIP（`POST /api/ingest/webhook`）** |

---

## 常见问题

**日志和提示词会离开我的内网吗？**
不会。全部解析、检测、规则引擎、UEBA 基线与 L2 本地语义护栏均在本地运行；在线 IP 归属地、外部大模型研判与安全小模型 Sidecar 均为可选项，关闭即可 100% 离线运行。启用内联 AI 防火墙 `redact` 模式时，敏感凭证与 PII 在出内网前自动替换为占位符并在返回时实时还原。

**NETSA 和现有 WAF / 防火墙是什么关系？**
互补与增强。对业务日志采用旁路零侵入分析，验证 WAF/防火墙哪些攻击真正打通了后端并联动追溯内网回连与横向移动；同时可通过 `netsa guard 2.0`（Linux/Windows/OpenResty/Suricata）与动态 SOAR 连接器把高置信攻击者反推给云 WAF、防火墙、K8s 与身份系统形成闭环。

**如何把 NETSA 接入企业现有的 AI Agent 或 IDE（Claude / Cursor 等）？**
NETSA 内置标准 **MCP Server（`POST /api/mcp`）**。在「系统管理 → API 令牌」创建运营分析员或管理员令牌，按「系统管理 → 企业多租户空间与 NETSA MCP Server」中的 JSON 片段配置即可直接调用 7 项受控 SOC 工具（全程受 RBAC 鉴权与审计链记录）。

---

## 文档导航

| 文档 | 内容 |
| :--- | :--- |
| [部署指南](docs/deployment.md) | 生产部署、`.env` 详解、多 Profile 组合、升级回滚、内网离线镜像包、温备高可用与源码构建 |
| [使用与配置指南](docs/configuration.md) | 完整 YAML 配置参考、八大工作区速查、多云队列对接与 AI 防火墙配置 |
| [日志接入](docs/log-sources.md) | 75+ 格式接入、面板自动发现、Syslog 发送端白名单、时区与 DNAT 会话证据 |
| [检测与研判](docs/detection.md) | 等级裁决、证据复核、Sigma AST、EQL 时序链、UEBA、API 安全与资产攻击链路 |
| [攻击源溯源](docs/traceability.md) | 多源定位、内网网段、热更新、同源团伙关联与双向飞线地图 |
| [自学习与 AI 研判](docs/self-learning.md) | 自动校准、自我纠错闭环、Agentic SOC 调查与外部模型适配 |
| [AI 使用与防火墙](docs/ai-usage.md) | 全网 AI 治理、内联 AI 防火墙、动态脱敏还原、MCP 护栏与会话归档 |
| [安全运营](docs/operations.md) | 事件 SLA、误报抑制、告警推送、原始日志、三框架合规与防篡改审计链 |
| [对接外部系统](docs/integrations.md) | LDAP / OIDC、SIEM / OCSF 转发、SOAR 连接器、联动封禁、`netsa guard 2.0`、规则包 |
| [界面规范](docs/ui-guidelines.md) · [API 参考](docs/api.md) · [开发与发布](docs/development.md) · [更新记录](docs/CHANGELOG.md) | 设计规范、REST / MCP 接口一览、本地测试发布流程与版本历史 |

---

## 本地开发与验证

需要 Go 1.26+（发布镜像采用 Go 1.27 构建），纯 Go 无 CGO：

```bash
go build -o bin/netsa ./cmd/netsa
gofmt -l internal cmd
go vet ./...
go test ./...
```

---

## 版本对比与商业授权

| 能力维度 | 开源社区版（免费） | Pro 订阅版（¥69.9/月 · ¥699/年） | 企业版（Enterprise） | MSSP / 集团联邦版 |
| :--- | :--- | :--- | :--- | :--- |
| 日志数据源与多云队列接入 | 最多 **3 个** | **不限**（75+ 格式与 Kafka/Redis 队列） | 不限 | 不限（按租户配额） |
| 全景指挥舱、光流拓扑、Sigma AST、UEBA、API、Micro-BAS | 完整支持 | 完整支持 | 完整支持 | 完整支持 |
| AI 深度调查、NL2Hunt、规则工坊与批量研判 | 基础离线能力 | **全量解锁** | 全量解锁 | 全量解锁 |
| 内联 AI 防火墙 + MCP 护栏 + IPS/SOAR + OIDC/SSO | 基础体验 | **全量解锁** | 全量解锁 + 合规交付 | 全量解锁 |
| ClickHouse 亿级分层归档、OCSF、多框架合规与多租户 | 社区基础能力 | 含多框架合规 | **全量解锁 + 商业支持** | **集团联邦 + MSSP 多租户托管** |

> **10 秒在线激活**：前往 [思锐云软件商店（支持微信 / 支付宝）](https://store.sreyun.com/products/netsa#plans) 获取激活码后，在已部署实例打开 **`/upgrade`** 页面一键在线激活或导入离线 `.lic`（Ed25519 正版验签，到期不丢数据、平滑回退社区版）。

## 许可证与致谢

本项目采用 [Apache License 2.0](LICENSE) 开源发布，允许自由用于商业部署、二次开发与分发，请保留版权声明与 [NOTICE](NOTICE)。部分检测规则改编自 [OWASP Core Rule Set](https://coreruleset.org)（Apache-2.0），国产 OA / 中间件漏洞签名参考自 [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)（MIT）。

[![Star History Chart](https://api.star-history.com/svg?repos=sreyun/netsa&type=Date)](https://star-history.com/#sreyun/netsa&Date)

<!-- SREYUN_WECHAT_QR:START -->
---

## 关注思锐云公众号

扫码关注 **思锐云 SREYUN** 微信公众号，获取版本发布通知、私有化部署实践与商业支持咨询：

<p align="center">
  <img src="https://www.sreyun.com/static/site/img/wechat-qr.jpg" alt="思锐云微信公众号" width="160" />
</p>
<!-- SREYUN_WECHAT_QR:END -->
