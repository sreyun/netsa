<div align="center">

# NETSA

### 开源的企业级智能安全运营（XDR）、主动防御（IPS / SOAR）与 AI 运行时安全防火墙平台

**单二进制开箱即用，将 Web / API、WAF、防火墙 / IDS、服务器 / K8s、多云日志总线（Kafka / Redis / 阿里 SLS / 腾讯 CLS / 华为 LTS）与大模型 / MCP 调用，统一收口为集“全品类多引擎检测 · 证据复核自学习 · 内联 AI 防火墙与 MCP 护栏 · Agentic SOC 副驾驶 · 动态 SOAR / IPS 主动防御”于一体的企业级安全平台。**<br>
默认零外部依赖 5 分钟上线；按需平滑扩展 PostgreSQL / ClickHouse 亿级列式归档、OCSF v1.1 安全数据湖与标准 MCP Server，全程支持内网完全离线运行。

[![CI](https://github.com/sreyun/netsa/actions/workflows/ci.yml/badge.svg)](https://github.com/sreyun/netsa/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/tag/sreyun/netsa?label=release&color=36cfc9)](https://github.com/sreyun/netsa/tags)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)
![Docker](https://img.shields.io/badge/docker-amd64%20%7C%20arm64-2496ED?logo=docker&logoColor=white)
[![Stars](https://img.shields.io/github/stars/sreyun/netsa?style=flat&logo=github&color=yellow)](https://github.com/sreyun/netsa/stargazers)
[![Last commit](https://img.shields.io/github/last-commit/sreyun/netsa)](https://github.com/sreyun/netsa/commits/master)

**简体中文** · [English](docs/i18n/README.en.md) · [繁體中文](docs/i18n/README.zh-TW.md) · [日本語](docs/i18n/README.ja.md) · [한국어](docs/i18n/README.ko.md) · [Español](docs/i18n/README.es.md) · [Français](docs/i18n/README.fr.md) · [Deutsch](docs/i18n/README.de.md) · [Русский](docs/i18n/README.ru.md)

[快速开始与安装](#快速开始与生产部署) · [配置与启动](#生产配置详解) · [验收验证](#上线验证清单6-步闭环) · [排障手册](#常见故障排障手册) · [四大核心支柱](#四大核心能力支柱) · [界面预览](#界面预览v20-八大工作区实拍) · [支持格式](#支持的日志与接入通道) · [版本对比](#版本对比与商业授权) · [文档导航](#文档导航)

[在线演示](https://netsa.demo.sreyun.com) · [产品主页](https://www.sreyun.com/product/netsa.html) · 由 [思锐云 SREYUN](https://www.sreyun.com) 出品

</div>

![态势总览：内外双向攻击地图、实时告警与威胁指数](docs/images/overview.png)

<div align="center">

| 75+ | Sigma AST + UEBA + EQL | AI 防火墙 + MCP 护栏 | 261 + 18 项 BAS | ~46 万条/秒 |
|:---:|:---:|:---:|:---:|:---:|
| 自动识别日志与多云平台格式 | 全品类多字段 + 时序 + 行为基线 | 实时注入阻断 + 动态脱敏还原 | 国产 OA/中间件签名 + 攻防自测 | 单机零外部依赖端到端吞吐 |

</div>

---

## 在线演示与版本亮点（v2.1.0）

- **在线体验**：https://netsa.demo.sreyun.com （只读体验账号：`demo` / 密码：`sreyun.com@2026`，内置 6 小时入侵剧本与每 2 秒实时攻击模拟器）
- **思锐云官网**：https://www.sreyun.com · **全产品演示中心**：https://index.demo.sreyun.com
- **NETSA v2.1 未来全景指挥舱与零干预自动驾驶升级**：
  - **高仿真全链路实时光流拓扑（`GET /api/executive`）**：面向信息中心与管理层全新重构 **Cyber Obsidian HUD（深色战术舱）+ Swiss Aero Glass（浅色航空玻璃）** 双主题视觉体系；以动态 SVG 光纤粒子实时可视化呈现「全域接入 → 多引擎检测大脑 → 证据复核与自学习降噪 → 主动防御闭环与受护资产盾」全链路，支持一键切换「降噪与效能漏斗」视图并点击任意节点下钻。
  - **可量化 ROI 收益与效率增长矩阵**：基于在线运行数据透明核算「自动化处置与告警压缩比」「累计节省运维工时与等效全职人力（FTE）」「传统人工 45 分钟 vs NETSA 秒级/分钟级响应提速倍数」及「高危阻断与 AI 护航次数」，支持一键复制 3 句话高管运营简报与一键进入沉浸式 **高管汇报模式（`Esc` 退出）**。
  - **零干预安全自动驾驶三档联动（`POST /api/autopilot`）**：将分散在多页的策略合并为「领航观察 / 智能托管（推荐）/ 全自动防御」三档一键切换，原子联动自学习降噪、低危自动归档、主动 IPS 封禁、高危虚拟补丁与内联 AI 脱敏护栏；同步提供「今日决策焦点（最多 3 项）」与侧边栏实时守护脉搏，显著降低配置门槛并提升日常查看粘性。
- **NETSA v2.0 四大核心技术底座**：
  - **内联 AI 安全防火墙 & Agentic SOC**：内置/独立 `netsa ai-gateway` 透明反向代理（L1 抗绕过 + L2 混合语义护栏、凭证/PII 动态脱敏与 SSE 流式还原、多轮渐进越狱追踪、**MCP 运行时工具与投毒护栏**）；5 步 ReAct **Agentic SOC 自主调查副驾驶**、**NL2Hunt 自然语言狩猎**、**AI 规则工坊 + 历史日志影子回放**及 **护网重保战情模式（一键导出每日战报）**。
  - **硬核多引擎检测矩阵**：**全品类多字段布尔 Sigma AST**（Linux/Windows/K8s/Web/DNS/Auth/AI 含 `and not filter*`）、**EQL-Lite 跨事件时序因果链**、**零依赖 UEBA 实体基线**（异地切换 + AI Token Z-Score 突增）、**OWASP API Top 10**（BOLA/JWT/GraphQL/Mass Assignment/Swagger）。
  - **主动防御 IPS / SOAR 与 Micro-BAS**：可视化动态 **SOAR 编排与多云连接器**（阿里云 WAF / 腾讯云 EdgeOne / 华为云 WAF / Cloudflare / AD·OIDC 身份熔断 / K8s `NetworkPolicy` 隔离 / IPS / IM 审批）、跨平台 **`netsa guard 2.0`**（Linux `nftables`/`ipset`/`shield` + **原生 Windows Server 防火墙 `winfw`** + YARA-Lite FIM）与零侵入 **Micro-BAS 18 项防护有效性自验证**。
  - **企业级多租户、海量归档与开放生态**：**NETSA 标准 MCP Server**（`POST /api/mcp`，JSON-RPC 2.0 暴露 7 大 SOC 工具）、**ClickHouse 亿级列式归档** + **PostgreSQL 归档**、**OCSF v1.1** 安全数据湖导出、**企业多租户与 MSSP 联邦隔离**、以及 **等保 2.0 三级 + 生成式 AI 合规 + 数据安全法/PIPL** 三框架自动合规检查。

---

## 快速开始与生产部署

### 环境要求

| 部署规模 | CPU / 内存 | 磁盘预留 | 运行环境 |
| :--- | :--- | :--- | :--- |
| 体验 / 演示 | 2 核 / 2 GB | 5 GB | Docker 20.10+ & Docker Compose v2 |
| 中小生产（单机零依赖） | 4 核 / 4 GB（默认上限） | 50 GB+（视原始日志留存） | Linux `amd64` / `arm64`（Docker 或纯二进制） |
| 中大型 / 集团（含 PG / ClickHouse） | 8 核 / 8~16 GB | 200 GB+ SSD | Docker Compose `--profile archive` / `--profile clickhouse` |

### 方式一：3 分钟体验演示（自带实时攻击模拟器）

无需准备任何日志，自带 6 小时历史入侵剧本与每 2 秒滚动流量：

```bash
git clone https://github.com/sreyun/netsa.git && cd netsa
docker compose -f docker-compose.demo.yml up -d
```

打开浏览器访问 <http://localhost:8080>：
- 管理员：`admin` / `Netsa@demo2026`（完整配置与演练权限）
- 演示只读：`demo` / `Netsa@demo2026`（登录页展示）
- 体验结束彻底清除：`docker compose -f docker-compose.demo.yml down -v`

### 方式二：生产环境 Docker Compose 部署（推荐）

**第 1 步：下载编排与配置模板（服务器上无需源码与 Go 环境）**

```bash
mkdir -p /opt/netsa/configs && cd /opt/netsa
base=https://raw.githubusercontent.com/sreyun/netsa/master
curl -fsSLO $base/docker-compose.yml
curl -fsSL  $base/.env.example -o .env
curl -fsSL  $base/configs/docker.yaml -o configs/docker.yaml
```

> **安全提醒**：`configs/docker.yaml` 必须在启动前存在；如果缺失，Docker 会创建同名空目录导致挂载报错。

**第 2 步：按需调整 `.env` 与 `configs/docker.yaml`**

- 编辑 `.env`（部署层参数）：
  - 生产建议固定镜像版本：`NETSA_IMAGE=swr.cn-east-3.myhuaweicloud.com/sreyun/netsa:2.0.1`
  - 置于 HTTPS 反向代理（Nginx / 1Panel / 宝塔 / Caddy）之后时，限定回环监听：`NETSA_HTTP_PORT=127.0.0.1:8080`
  - 如仅采集本机 Syslog：`NETSA_SYSLOG_PORT=127.0.0.1:5514`（对外接收时务必在控制台开启发送端白名单）
  - 调大容器内存上限时，同步将 `NETSA_GOMEMLIMIT` 设为内存上限的 **85%** 左右（例如 `8g` → `6800MiB`）
- 编辑 `configs/docker.yaml`（检测与数据源默认项）：确认日志路径、内网网段（`geo.intranet`）、CDN 可信代理（`real_ip.trusted_proxies`）、离线网络请将 `geo.online.enabled: false` 与 `intel.feeds: []`。

**第 3 步：按需选择模式启动**

```bash
# A. 标准零外部依赖模式（单容器即包含全部态势、检测、IPS、SOAR、AI 治理与原始日志留存）
docker compose pull && docker compose up -d

# B. 启用 PostgreSQL 18 长期归档（先在 .env 中设置强密码 POSTGRES_PASSWORD 与 NETSA_ARCHIVE_DSN）
docker compose --profile archive pull && docker compose --profile archive up -d

# C. 启用 ClickHouse 亿级列式冷热归档（先在 .env 设置 CLICKHOUSE_PASSWORD 与 NETSA_CLICKHOUSE_URL）
docker compose --profile clickhouse pull && docker compose --profile clickhouse up -d

# D. 同时启用 PostgreSQL + ClickHouse 双归档
docker compose --profile archive --profile clickhouse up -d
```

### 方式三：独立运行扩展组件（AI 防火墙 / 执行代理 / 离线分析）

```bash
# 1. 从源码编译单二进制（Go 1.26+，纯 Go 无 CGO）
go build -o bin/netsa ./cmd/netsa

# 2. 独立部署「内联 AI 安全防火墙与 MCP 运行时护栏」（旁挂在应用与大模型/MCP Server 之间）
./bin/netsa ai-gateway \
  -listen 127.0.0.1:18090 \
  -upstream https://dashscope.aliyuncs.com/compatible-mode \
  -mode redact \
  -netsa https://soc.example.com \
  -token-file /etc/netsa/ingest.token

# 3. 跨平台执行代理 netsa guard 2.0（每 30 秒热同步封禁名单 + 虚拟补丁 + FIM 文件监控）
#    Linux 主机（nftables + OpenResty 虚拟补丁）：
./bin/netsa guard -server https://soc.example.com -token-file /etc/netsa/guard.token -group prod-web -backend nft,shield -shield-dir /etc/nginx/netsa
#    Windows Server 主机（原生 Windows 高级防火墙 + 网站目录 WebShell FIM）：
netsa.exe guard -server https://soc.example.com -token-file C:\netsa\guard.token -group dmz-win -backend winfw -watch C:\inetpub\wwwroot
#    Suricata 网络探针（自动同步 IDS/IPS .rules）：
./bin/netsa guard -server https://soc.example.com -token-file /etc/netsa/guard.token -group ids-probe -backend suricata -suricata-rules /etc/suricata/rules/netsa.rules

# 4. 零部署离线分析历史日志（支持通配符与 .gz，可选直接拉起大屏）
./bin/netsa analyze /var/log/nginx/access.log* /var/log/ufw.log -o report.json
./bin/netsa analyze -listen :8080 access.log
```

---

## 生产配置详解

NETSA 遵循 **「基础设施放 `.env`、初始化放 `docker.yaml`、日常运营全在页面热生效」** 的三层配置原则：

| 配置层 | 存放位置 | 适用内容 | 生效方式 |
| :--- | :--- | :--- | :--- |
| **部署层** | `.env` & `docker-compose.yml` | 镜像版本、宿主机端口、内存与 `GOMEMLIMIT`、归档库连接串、目录挂载、授权变量 | `docker compose up -d` |
| **基线层** | `configs/docker.yaml` | 初始文件数据源与面板自动发现（1Panel / 宝塔 / Nginx UI）、Syslog 监听、可信代理与 CDN 回源网段、自定义内网地理段、威胁情报源、原始日志留存天数与上限、SIEM / OCSF 转发 | `docker compose restart netsa` |
| **热配置层（推荐）** | Web 控制台（`0600` 权限落盘于 `/app/state`） | 文件源试读添加、**Kafka / 阿里 SLS / 腾讯 CLS / 华为 LTS / Redis 队列在线连通与热启停**、内联 AI 防火墙策略、动态 SOAR 剧本与连接器、外部大模型研判、钉钉/企微/飞书推送、IPS 封禁与虚拟补丁、全局白名单、资产台账、账号/2FA/API 令牌、多租户空间、护网重保模式 | **保存即生效，无需重启，全量记入防篡改审计链** |

> 完整 YAML 字段清单、多云队列接入模板与 API 参考见 [使用与配置指南](docs/configuration.md) 与 [部署指南](docs/deployment.md)。

---

## 上线验证清单（6 步闭环）

启动后按以下 6 步验证平台完全健康就绪：

```bash
# 1. 检查容器状态（netsa 应为 Up (healthy)）
docker compose ps

# 2. 检查健康探针与实时吞吐指标
curl -fsS http://127.0.0.1:8080/healthz

# 3. 获取首次随机生成的管理员初始密码（首次登录强制修改）
docker compose logs netsa | grep 初始密码
```

4. **上线交付自检**：登录控制台进入 **「系统管理 → 上线检查」**，逐项确认初始密码修改、双因素认证（2FA）、HTTPS 反向代理、Syslog 白名单与状态备份。
5. **数据质量与解析率检查**：进入 **「接入与策略 → 数据接入」** 查看各日志源与队列的解析成功率、字段覆盖度与反向代理真实 IP 识别状态。
6. **防护有效性一键自测（Micro-BAS）**：进入 **「风险与资产 → 安全评估」** 点击 **「一键运行 18 项自测」**，在纯内存中零侵入验证 Web / OWASP API / 主机容器 / AI 与 MCP 全线检测与护栏状态，并查看量化评分报告。

**升级、回滚与热备份**：
- **升级**：修改 `.env` 中 `NETSA_IMAGE` 为新版本标签，执行 `docker compose pull && docker compose up -d`（退出时自动排空队列并保存断点，不丢日志）。
- **回滚**：将 `NETSA_IMAGE` 改回旧标签后执行 `docker compose up -d`。
- **在线热备份**：`docker compose exec netsa /app/netsa backup -c /app/configs/docker.yaml -o /app/state/backup.tar.gz`。

---

## 常见故障排障手册

| 故障现象 | 根因排查与处理命令 |
| :--- | :--- |
| 容器反复重启或 `unhealthy` | 执行 `docker compose logs --tail 80 netsa` 查看精确报错；最常见是 `configs/docker.yaml` 缩进或字段值错误（日志会指明具体配置项）。 |
| 启动报 `not a directory` / 挂载目录冲突 | 未提前下载 `configs/docker.yaml` 时启动容器，Docker 自动建了同名空目录：`rm -rf configs/docker.yaml` 后重新下载配置再 `docker compose up -d`。 |
| `address already in use` / 端口被占用 | 修改 `.env` 中的 `NETSA_HTTP_PORT`（如 `127.0.0.1:8081`）或 `NETSA_SYSLOG_PORT`，再重新 `docker compose up -d`。 |
| 启用 `--profile archive` / `clickhouse` 报变量缺失 | 生产编排强制要求强密码：先在 `.env` 填写 `POSTGRES_PASSWORD`（与 `NETSA_ARCHIVE_DSN`）或 `CLICKHOUSE_PASSWORD`（与 `NETSA_CLICKHOUSE_URL`）。 |
| 控制台大屏无数据或行数为 0 | 打开 **「接入与策略 → 数据接入」** 查看状态与失败样例：确认宿主机日志目录以只读方式挂载（非单文件）、权限允许 uid `10001` / `adm` 组读取；文件源默认只读新写入日志。 |
| 告警时间比实际慢/快 8 小时 | 日志源以 UTC 写入：`configs/docker.yaml` 默认 `time_correction: auto` 会自动校正并标注；最佳做法是将日志产生端时区与 `timezone: Asia/Shanghai` 保持一致。 |
| 攻击源 IP 全是 CDN / 反代内网地址 | 在 `configs/docker.yaml` 的 `real_ip.trusted_proxies` 加入反代网段（Cloudflare 可直接配 `trusted_presets: [cloudflare]`），在「数据接入」页核对反向代理识别提示。 |
| 收不到防火墙 / 设备 Syslog | 排查云安全组与宿主机防火墙是否放行 `5514/udp` 与 `5514/tcp`；检查 **「接入与策略 → 数据接入 → Syslog 发送端」** 是否开启了发送端白名单导致未登记设备被拒。 |
| 告警机器人收不到推送或链接打不开 | 进入 **「系统管理 → 告警推送」** 点「发送测试消息」查看返回错误；核对钉钉/飞书加签密钥与白名单；在「推送与报告设置」填写公网/内网 `平台访问地址` 后消息才会附带溯源直达链接。 |
| 联动封禁或执行代理不可用 | 进入 **「主动防护 IPS → IPS 联动封禁设置」** 勾选「启用联动封禁」并保存（热生效）；执行代理需使用「系统管理 → API 令牌」创建的运营分析员/管理员令牌。 |
| AI 规则工坊或深度调查提示未配置模型 | 离线模式仍可使用规则工坊离线 PoC 提取与 NL2Hunt 本地编译；如需大模型增强，请在 **「接入与策略 → 自学习与模型 → 外部大模型研判」** 配置 OpenAI 兼容或 Anthropic 接口。 |
| 内联 AI 防火墙启用后外部连不上 18090 | 默认出于安全仅监听 `127.0.0.1:18090`；容器场景需在配置中将监听地址设为 `:18090` 并取消 `docker-compose.yml` 中 `18090` 端口注释（强烈建议仅向业务内网开放）。 |
| 容器内存增长或被 OOM 重启 | 检查 `docker inspect netsa --format '{{.RestartCount}}'`；在 `.env` 调大 `NETSA_MEM_LIMIT`（如 `8g`）并同步设 `NETSA_GOMEMLIMIT=6800MiB`，或在 `configs/docker.yaml` 调小 `storage.max_ips`。 |
| 忘记管理员 `admin` 密码 | 执行重置命令：`docker compose exec netsa /app/netsa passwd -c /app/configs/docker.yaml -u admin`。 |
| 升级后前端界面无变化或离线无法拉镜像 | 前端刷新请按 `Ctrl+F5` 清理浏览器缓存；离线环境导出导入镜像与安装步骤详见 [部署指南](docs/deployment.md)。 |

---

## 四大核心能力支柱

| 能力支柱 | 关键模块与企业级特性 |
| :--- | :--- |
| **1. 全域 XDR 多引擎检测与溯源** | **75+ 格式自动识别**（Web/WAF/防火墙/IDS/服务器/数据库/邮件/DNS/Zeek/NetFlow/K8s/Falco/多云审计/AI 网关）+ **Kafka / 阿里 SLS / 腾讯 CLS / 华为 LTS / Redis / Webhook GZIP** 集中式接入；**特征规则 + libinjection + 261 条国产 OA/中间件签名 + 全品类多字段布尔 Sigma AST + EQL-Lite 时序因果链 + 零依赖 UEBA 实体基线 + OWASP API Top 10**；证据复核排除“表面成功”，8 阶段资产攻击链路与同源团伙归并，内置 ip2region 离线定位 + 内外双向态势地图。 |
| **2. 主动防御 IPS / SOAR 与攻防自测** | **IPS 自动封禁**（8 项触发条件 + 滑动窗口高频拦截 + 先观察再执行 + 保护名单/内网永不误封）；**OpenResty Web 虚拟补丁**热加载与拦截回流验证 + **Suricata IDS/IPS 规则导出**；**可视化动态 SOAR 编排**（阿里云 WAF / 腾讯云 EdgeOne / 华为云 WAF / Cloudflare / AD·OIDC 身份熔断 / K8s `NetworkPolicy` 隔离 / IM 战情群）；跨平台 **`netsa guard 2.0`**（Linux `nftables`/`ipset`/`shield` + **Windows Server `winfw`** + YARA-Lite FIM）；零侵入 **Micro-BAS 18 项自验证**。 |
| **3. 内联 AI 防火墙、MCP 护栏与 Agentic SOC** | **内联 AI 安全防火墙（`netsa ai-gateway` / 控制台热启停）**：透明代理 OpenAI / Anthropic / 阿里云百炼 / 腾讯云混元 / 华为 ModelArts / DeepSeek / vLLM / Ollama / MCP Server；L1 抗绕过 + L2 本地混合语义分类器（可选 Sidecar 小模型）；多轮渐进越狱追踪；**凭证/AK/身份证/手机号/邮箱/内网 IP 动态脱敏占位与非流式/SSE 流式跨帧无缝还原**；**MCP 运行时护栏**（高危工具拦截、路径/命令/SSRF 校验、`tools/list` 投毒与间接注入检测）；**Agentic SOC 5 步 ReAct 自主调查**、**NL2Hunt 自然语言狩猎**、**AI 规则工坊 + 历史日志影子回放**、全网 70+ 影子 AI 治理与持久化会话归档。 |
| **4. 运营闭环、多租户与开放生态** | **3 分组 8 大工作区**（深海暗色指挥舱 / 清爽浅色办公模式一键切换）；全链路**处置消减联动**（疑似攻击成功、风险发现、疑似失陷资产核销即时更新大屏）；**护网重保战情模式**与一键打印/Word 每日战报；**防篡改 SHA-256 审计链** + 原始日志压缩留存；**等保 2.0 三级 / 生成式 AI 合规 / 数据安全法与 PIPL** 三套自动技术证据合规包；**NETSA 标准 MCP Server**（7 大 SOC 工具）、**OCSF v1.1** 转发、**PostgreSQL + ClickHouse 亿级分层归档**与 **企业多租户 / MSSP 联邦空间**。 |

---

## 界面预览（v2.0 八大工作区实拍）

| 安全评估与处置建议（含 Micro-BAS 自测） | 攻击面分析与风险消减 |
|---|---|
| ![安全评估](docs/images/assess.png) | ![攻击面分析](docs/images/surface.png) |
| **事件处置与 Agentic SOC 深度调查** | **告警分析、NL2Hunt 狩猎与证据复核** |
| ![事件处置](docs/images/incidents.png) | ![告警分析](docs/images/alerts.png) |
| **攻击源画像与团伙关联** | **资产攻击链路（八阶段杀伤链）** |
| ![攻击源画像](docs/images/campaigns.png) | ![资产攻击链路](docs/images/chains.png) |
| **自学习、UEBA 基线与规则校准** | **数据接入、多云队列与质量诊断** |
| ![自学习与UEBA](docs/images/learn.png) | ![数据接入](docs/images/sources.png) |

> 以上截图均来自内置模拟器的实时渲染（零真实生产数据），可直接访问 [在线演示](https://netsa.demo.sreyun.com) 交互体验。

## 为什么选择 NETSA

| 对比维度 | 自建日志平台 + 规则（如 ELK） | 传统重型商业 SOC / 主机套件 | **NETSA v2.0** |
| :--- | :--- | :--- | :--- |
| **部署架构** | 搜索集群 + 采集 + 看板，多组件重运维 | 管理端 + 索引 + 探针 + 每台装重型代理 | **单二进制 / 单容器零依赖开箱**，按需扩展 PG / ClickHouse |
| **日志与云接入** | 逐类手写解析 Grok / Pipeline | 偏单一视角，跨源联动弱 | **75+ 格式自动识别** + 多云队列（SLS/CLS/LTS/Kafka/Redis） |
| **告警可信度** | 规则命中即刷屏，误报高 | 依赖人工长期维护白名单 | **证据复核 + 自学习自我纠错闭环** + 响应/参数基线 |
| **AI 与 API 防护** | 几乎空白 | 需另购昂贵 AI 网关与 API 安全产品 | **原生内置内联 AI 防火墙、MCP 护栏与 OWASP API Top 10** |
| **主动响应与验证** | 纯告警无阻断 | 封禁闭环复杂 | **IPS + 虚拟补丁 + 动态 SOAR + Linux/Windows Guard + Micro-BAS** |
| **离线与隐私** | 视组件依赖而定 | 常绑定云端授权与云端分析 | **100% 内网离线可用**，敏感数据永不出内网 |

---

## 工作原理

```mermaid
flowchart TB
  subgraph IN["多通道与内联接入"]
    direction LR
    I1["全域日志与流量<br/>Web · API · WAF · 防火墙 / IDS<br/>服务器 · 数据库 · DNS · K8s · 多云"]
    I2["高吞吐总线<br/>文件跟踪 · Syslog · NetFlow/sFlow<br/>Kafka · SLS · CLS · LTS · Redis · Webhook"]
    I3["内联 AI 防火墙<br/>OpenAI · Anthropic · 百炼 · vLLM · MCP<br/>实时阻断 · 动态脱敏与流式还原"]
    I1 --> I2
  end
  subgraph DET["多引擎检测与研判（并行解析，硬上限防 OOM）"]
    direction LR
    D1["特征与语法引擎<br/>AC 预筛 · RE2 · libinjection<br/>261 国产 OA 签名 · OWASP API"]
    D2["深度关联与行为<br/>全品类 Sigma AST<br/>EQL-Lite 时序链 · UEBA 基线"]
    D3["证据复核与校准<br/>响应/会话证据 · DNAT<br/>自学习校准与自我纠错"]
    D4["统一风险裁决<br/>分类底线 · 成功升级<br/>事件聚合与攻击链路"]
    D1 --> D2 --> D3 --> D4
  end
  subgraph ST["分层存储与多租户状态"]
    direction LR
    S1["内存实时态势 + 压缩快照<br/>多租户工作空间隔离"]
    S2["防篡改审计链 + 原始日志<br/>AI 会话滚动落盘"]
    S3["可选海量归档<br/>PostgreSQL 18 / ClickHouse"]
    S1 ~~~ S2 ~~~ S3
  end
  subgraph OUT["自主运营、主动防御与开放生态"]
    direction LR
    O1["Web 控制台 · Agentic SOC<br/>NL2Hunt · AI 规则工坊 · 重保战报"]
    O2["IPS / SOAR 主动闭环<br/>云 WAF · 身份 · K8s · Linux/Win Guard<br/>OpenResty 虚拟补丁 · Suricata"]
    O3["开放生态与合规<br/>NETSA MCP Server · OCSF v1.1<br/>等保 2.0 / 生成式 AI / 数据安全法"]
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
| **AI 推理与 MCP 协议** | **内联透明代理** + 阿里云百炼/DashScope、腾讯云混元、华为 ModelArts/盘古、AWS Bedrock、Azure OpenAI、One-API/New-API、LiteLLM、Higress/APISIX/Kong AI Proxy、vLLM、Ollama、MCP JSON-RPC 2.0 |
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
| [部署指南](docs/deployment.md) | 生产部署、`.env` 详解、升级回滚、内网离线镜像包、温备高可用、从源码运行 |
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
| 态势大屏、Sigma AST、UEBA、API 检测、Micro-BAS | 完整支持 | 完整支持 | 完整支持 | 完整支持 |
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
