<div align="center">

# netsa

### 开源的企业级网络安全态势感知、内联 AI 安全防火墙、Agentic SOC 与主动 SOAR/IPS 防护平台

**一个二进制，把 Web / API、WAF、防火墙 / IDS、服务器 / K8s、多云日志平台（Kafka / Redis / 阿里 SLS / 腾讯 CLS / 华为 LTS）与大模型 / MCP 推理调用，升级为集“内联 AI 防火墙 + 全品类 Sigma AST / UEBA / EQL 时序检测 + Agentic SOC 副驾驶 + 动态 SOAR 闭环”于一体的企业级安全平台。**<br>
单机零外部依赖开箱即用，也支持高吞吐 Kafka / Redis 集中式日志总线、PostgreSQL / ClickHouse 亿级分层归档、OCSF v1.1 与标准 MCP Server 生态对接，内网离线可用，5 分钟跑起来。

[![CI](https://github.com/sreyun/netsa/actions/workflows/ci.yml/badge.svg)](https://github.com/sreyun/netsa/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/tag/sreyun/netsa?label=release&color=36cfc9)](https://github.com/sreyun/netsa/tags)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)
![Docker](https://img.shields.io/badge/docker-amd64%20%7C%20arm64-2496ED?logo=docker&logoColor=white)
[![Stars](https://img.shields.io/github/stars/sreyun/netsa?style=flat&logo=github&color=yellow)](https://github.com/sreyun/netsa/stargazers)
[![Last commit](https://img.shields.io/github/last-commit/sreyun/netsa)](https://github.com/sreyun/netsa/commits/master)

**简体中文** · [English](docs/i18n/README.en.md) · [繁體中文](docs/i18n/README.zh-TW.md) · [日本語](docs/i18n/README.ja.md) · [한국어](docs/i18n/README.ko.md) · [Español](docs/i18n/README.es.md) · [Français](docs/i18n/README.fr.md) · [Deutsch](docs/i18n/README.de.md) · [Русский](docs/i18n/README.ru.md)

[快速开始](#快速开始) · [排障](#排障) · [界面预览](#界面预览) · [界面与交互](#界面与交互) · [为什么选择-netsa](#为什么选择-netsa) · [核心能力](#核心能力) · [工作原理](#工作原理) · [支持的日志](#支持的日志) · [常见问题](#常见问题) · [文档](#文档)

[在线演示](https://netsa.demo.sreyun.com) · [产品主页](https://www.sreyun.com/product/netsa.html) · 由 [思锐云 SREYUN](https://www.sreyun.com) 出品

</div>

![态势总览：内外双向攻击地图、实时告警与威胁指数](docs/images/overview.png)

<div align="center">

| 75+ | 87 + libinjection + LLM | 261 | ~46 万条/秒 | 单二进制 |
|:---:|:---:|:---:|:---:|:---:|
| 自动识别日志与云平台格式 | 特征 + 语法 + OWASP LLM 检测 | 国产 OA / 中间件漏洞签名 | 单机端到端吞吐 | 零外部依赖开箱即用 |

</div>


## 在线演示与最新版本（v2.0.0）

- **在线体验**：https://netsa.demo.sreyun.com （只读演示账号：`demo` / 密码：`sreyun.com@2026`（内置 6 小时入侵剧本与每 2 秒实时攻击日志模拟器））
- **思锐云官网**：https://www.sreyun.com · **全部产品演示中心**：https://index.demo.sreyun.com
- **v2.0.0 企业级 + AI 防护四大阶段全量里程碑**：
  - `v2.0.0` **企业级多租户与开放生态**：标准 **NETSA MCP Server**（`POST /api/mcp`，JSON-RPC 2.0 暴露 7 大 SOC 工具）、**ClickHouse 亿级 HTTP 分层归档**、**OCSF v1.1** 安全数据湖导出、**企业多租户与 MSSP 联邦空间**、4 级商业授权体系及 **生成式 AI / 数据安全法（PIPL）+ 等保 2.0** 多框架合规检查包
  - `v1.29.0` **主动云/身份/主机 SOAR 与 Micro-BAS**：可视化动态 **SOAR 编排引擎**（阿里云 WAF / 腾讯云 EdgeOne / 华为云 WAF / Cloudflare / 身份熔断 / K8s NetworkPolicy 隔离 / IPS / IM 审批）、跨平台 **`netsa guard 2.0`**（原生 **Windows 防火墙 `winfw`** + 机队遥测 + YARA-Lite FIM）与一键 **Micro-BAS 18 项安全攻防自验证**
  - `v1.28.0` **硬核检测引擎全面升级**：**全品类多字段布尔 Sigma AST**（Linux/Windows/K8s/DNS/Auth/AI/Web 含 `and not filter*`）、**EQL-Lite 跨事件时序因果关联**、**零外部依赖 UEBA 实体基线**（异地切换 + AI Token Z-Score 突增）、**OWASP API Top 10**（BOLA/JWT/GraphQL/Mass Assignment/Swagger）与 **AI 防火墙 L2 混合语义分类器**
  - `v1.27.0` **内联 AI 安全防火墙与 Agentic SOC**：内置/独立 `netsa ai-gateway` 实时代理（动态 PII/凭证脱敏与 SSE 流式还原、多轮越狱追踪、**MCP 运行时护栏**与工具投毒检测）、AI 会话持久化归档、**Agentic SOC 5 步 ReAct 自主调查**、**NL2Hunt 自然语言狩猎**、**AI 规则工坊 + 历史日志影子回放**及 **护网重保战情模式**


## 快速开始

### 一、体验演示（约 3 分钟）

自带攻击日志模拟器，大屏实时滚动，不需要准备任何日志：

```bash
git clone https://github.com/sreyun/netsa.git && cd netsa
docker compose -f docker-compose.demo.yml up -d
```

打开 <http://localhost:8080>：管理员 `admin` / `Netsa@demo2026`；登录页显示的 `demo` 是只读演示账号。不再使用时执行 `docker compose -f docker-compose.demo.yml down -v` 清除。也可以先看[在线演示](https://netsa.demo.sreyun.com)。

### 二、生产部署

**环境要求**：Linux（amd64 / arm64），Docker 20.10+ 与 Docker Compose v2；内存 2 GB 起（默认上限 4 GB，见下表），磁盘按原始日志留存量预留（默认最多 50 GB）。

**1. 安装**：服务器上只需要三个文件，不需要源码：

```bash
mkdir -p /opt/netsa/configs && cd /opt/netsa
base=https://raw.githubusercontent.com/sreyun/netsa/master
curl -fsSLO $base/docker-compose.yml
curl -fsSL  $base/.env.example -o .env
curl -fsSL  $base/configs/docker.yaml -o configs/docker.yaml
```

**2. 配置**：

| 在哪里改 | 改什么 |
|---|---|
| `.env` | 只放页面管不了的：镜像版本（`NETSA_IMAGE`，生产建议固定版本）、宿主机端口（`NETSA_HTTP_PORT` / `NETSA_SYSLOG_PORT`；在 HTTPS 反向代理之后建议 `127.0.0.1:8080`）、内存上限、告警归档数据库、队列认证环境变量（如 `ALIYUN_SLS_AK` / `NETSA_REDIS_PASSWORD`） |
| `configs/docker.yaml` | 第一次启动的默认值：日志数据源（默认读取宿主机 `/var/log/nginx` 与 `/var/log`，1Panel / 宝塔可自动接入全部网站日志）、集中式队列消费（`queues.kafka` / `queues.redis`）、内网网段、威胁情报、原始日志留存 |
| 页面（启动后，推荐） | 能在页面上设置的都在页面上，保存后立即生效、不需要重启、记入审计：添加文件数据源（先试读再添加）、**在线接入 Kafka / 阿里云 SLS / 腾讯云 CLS / 华为云 LTS / Redis 队列（一键测试连通并热启动）**、告警机器人与推送设置、联动封禁开关与保护名单、白名单、资产台账、账号与双因素认证、API 令牌（供执行代理与外部集成使用）、外部大模型 |

**3. 启动**：

```bash
docker compose pull && docker compose up -d
```

**4. 验证**：

```bash
docker compose ps                              # netsa 显示 healthy
curl -s http://127.0.0.1:8080/healthz          # {"status":"ok",...}，processed 为已处理的日志条数
docker compose logs netsa | grep 初始密码       # 管理员 admin 的初始密码，首次登录后须修改
```

登录后打开“平台管理 → 上线检查”，逐项处理初始密码、双因素认证、HTTPS、数据接入、告警推送与备份；“数据接入 → 数据质量”会指出解析失败与缺少的日志字段。

**5. 升级与回滚**：修改 `.env` 中 `NETSA_IMAGE` 的版本号后 `docker compose pull && docker compose up -d`；回滚改回原版本号即可。升级前备份、内网离线安装、从源码构建见[部署指南](docs/deployment.md)。

### 三、不部署，直接分析已有日志

```bash
go build -o bin/netsa ./cmd/netsa
./bin/netsa analyze /var/log/nginx/access.log* /var/log/ufw.log -o report.json
./bin/netsa analyze -listen :8080 access.log    # 分析后打开大屏
```

### 排障

| 现象 | 原因与处理 |
|---|---|
| 容器反复重启、`docker compose ps` 显示 unhealthy | `docker compose logs --tail 50 netsa` 查看原因，最常见的是 `configs/docker.yaml` 写法有误（日志会指出具体的配置项） |
| 启动时报挂载错误（`not a directory` / `Are you trying to mount a directory onto a file`） | 启动前没有下载 `configs/docker.yaml`，Docker 创建了同名空目录：删掉该目录，按上面的“安装”下载后重新启动 |
| `port is already allocated` | 端口被占用：在 `.env` 中设置 `NETSA_HTTP_PORT=8081`（或 `NETSA_SYSLOG_PORT`），重新 `docker compose up -d` |
| 大屏没有数据 | 打开“数据源”页面看各数据源的状态与失败样例：路径是否挂载进了容器、文件是否可读（容器以 uid 10001 运行并加入 adm 组）；默认只读新写入的日志 |
| 时间差 8 小时 | 日志按 UTC 记录：`time_correction: auto` 会自动校正并在数据源页面注明，也可把日志产生方的时区改为与 `timezone` 一致 |
| 攻击来源都是 CDN / 代理的地址 | 把代理网段加入 `real_ip.trusted_proxies`（Cloudflare 可用 `trusted_presets: [cloudflare]`），“数据源 → 反向代理识别”会提示疑似未配置的节点 |
| 收不到 syslog | 检查云安全组、宿主机防火墙是否放行 5514，发送端是否被白名单拒绝（数据源页面“Syslog 发送端”） |
| 告警机器人收不到消息 | 在“平台配置 → 告警推送”页面点“测试”看返回的错误；钉钉 / 飞书的“加签”密钥、关键词、IP 白名单需与机器人设置一致 |
| 告警消息里没有“查看溯源详情”链接 | 在“告警推送 → 推送与报告设置”中填写平台访问地址（如 `https://soc.example.com`） |
| 看不到联动封禁、执行代理 | 在“事件响应 → 联动防护”中打开“启用联动封禁”，立即生效 |
| 升级后页面没有变化 | 浏览器缓存了旧页面，强制刷新一次（Ctrl+F5） |
| 忘记管理员密码 | `docker compose exec netsa /app/netsa passwd -c /app/configs/docker.yaml -u admin` |
| 内存不足被 OOM（`docker inspect netsa` 的 RestartCount 持续增加） | 接入的网站日志多、状态大时启动峰值较高：在 `.env` 中保持或调大 `NETSA_MEM_LIMIT`（默认 4g），同时把 `NETSA_GOMEMLIMIT` 设为它的 85% 左右，或调小 `storage.max_ips` |
| 拉取镜像失败 | 服务器无法访问华为云 SWR 时，按[部署指南](docs/deployment.md)的内网离线步骤导入镜像 |

更多问题见[部署指南](docs/deployment.md)与[安全运营](docs/operations.md)。

## 界面预览（v1.25.0 八大工作区实拍）

| 安全评估与处置建议 | 攻击面分析 |
|---|---|
| ![安全评估](docs/images/assess.png) | ![攻击面分析](docs/images/surface.png) |
| **事件处置与处置时限（SLA）** | **告警分析：研判结果与证据** |
| ![事件处置](docs/images/incidents.png) | ![告警分析](docs/images/alerts.png) |
| **攻击源画像：同源攻击者归并** | **资产攻击链路（八阶段杀伤链）** |
| ![攻击源画像](docs/images/campaigns.png) | ![资产攻击链路](docs/images/chains.png) |
| **检测调优、误报抑制与蜜罐诱饵** | **数据接入、多云队列与数据质量** |
| ![检测调优](docs/images/learn.png) | ![数据接入](docs/images/sources.png) |

以上全部截图均为最新八大工作区版本内置模拟器的实时界面实拍（零真实数据），可直接访问 [在线演示](https://netsa.demo.sreyun.com) 体验。

## 界面与交互

界面按 [界面规范](docs/ui-guidelines.md) 统一设计，面向值守大屏与长时间盯屏：

- **精简清晰的 3 分组 8 大工作区 + 统一分段子页签**：将原 20 个零散页面彻底重构收敛为 **安全态势（安全驾驶舱、风险与资产）、威胁运营（事件处置、日志与溯源、主动防护 IPS、AI 安全治理）、配置与管理（接入与策略、系统管理）**——实现“日志与异常大统一”“配置与策略大统一”，相关视图通过顶部上下文分段条一步切换，保持所有历史链接完全兼容。同时去除大段平铺说明文字，改为按需展开的 `? 说明` 浮层与直观状态指标卡，并支持 **深海暗色指挥舱 / 清爽浅色办公模式** 一键切换。
- **协调有序的执行驾驶舱**：总览顶部采用 **单行执行态势研判条（核心结论 + 安全评分 / 疑似失陷 / 近 1h 胶囊指标）** 与 **严格对称的 6 卡核心 KPI 网格**（桌面 6 列 / 平板 3 列 / 手机 2 列，带顶部语义色条与右上微标签），彻底消除多行错位与孤岛卡片，一眼看清“当前怎么样、先做什么”。
- **危险操作可预期**：删除、吊销、解除封禁等操作在应用内对话框里写明对象与影响，用红色按钮写明动作；封禁、解除、关闭事件的原因必填并写入审计。对话框可完全用键盘操作。
- **长列表不卡顿**：告警、虚拟补丁等列表分页显示，长页面顶部有吸顶的区块导航；表格单元格里的标签过多时折叠。
- **能在页面上设置的都在页面上**：数据源、推送、联动封禁、白名单、账号、外部模型等保存后立即生效，不需要改配置文件或重启。
- **安全默认**：所有来自日志的内容按纯文本显示（攻击载荷不会在页面或群聊里执行或变成链接）；内容安全策略禁止内联脚本；只读账号看不到也调用不了管理操作。

## 为什么选择 netsa

### 和常见的自建方案相比

| | 日志平台 + 自写规则（如 ELK） | 主机安全平台（多组件） | **netsa** |
|---|---|---|---|
| 部署 | 搜索集群 + 采集 + 看板，多组件运维 | 管理端 + 索引 + 看板 + 每台主机装代理 | **单个二进制 / 一个容器**，地图与定位库内置 |
| 接入日志 | 每种格式写解析规则 | 以主机日志为主 | **65+ 格式自动识别**（含 CEF/LEEF、K8s/Falco、多云审计、数据库与邮件），支持文件 / Syslog / HTTP Webhook |
| 告警质量 | 规则命中即告警 | 规则命中即告警 | **证据复核**：响应基线、会话证据、兜底页面识别，排除“表面成功” |
| 国产生态 | 需要自己写 | 需要自己写 | **261 条国产 OA / 中间件漏洞接口签名**，注明产品与 CVE / CNVD |
| 越用越准 | 靠人维护白名单 | 靠人维护白名单 | **自学习 + 自我纠错闭环**，没有人工结论也能发现自己学错了 |
| 内网离线 | 视组件而定 | 视组件而定 | **完全离线可用**，关闭在线溯源即可 |

### 你会喜欢的细节

- **告警可信、看得懂**：已拦截的攻击不会被标成“严重”，真正利用成功的不会被漏掉；等级由统一裁决决定，防火墙“放行”、响应 200、多次失败后登录成功都要再用证据复核。扫描器发往 Web 端口的 TLS、RDP、DNS 等二进制探测按协议显示（如“非 HTTP 请求：RDP”），日志里的控制字符统一转义，页面上不出现乱码。
- **认得国产 OA 和中间件**：致远、泛微、用友、通达、蓝凌、万户、帆软、亿赛通、若依、Nacos、APISIX，以及深信服、锐捷、海康、大华等 42 个产品；正常业务在用的漏洞接口自动学习，不会一直刷告警。
- **防火墙与 Web 日志联动**：Web 攻击之后内网主机连接攻击者、或连接攻击载荷里写着的回连地址，直接判为失陷迹象。
- **内外双向都看得见**：攻击地图同时画出外部对内的攻击，和内网主机对外的攻击与异常连接（外连威胁情报地址、木马回连、数据外传、对外扫描；正常的出站访问不画线）；飞线按“重点 / 全部 / 关闭”调节密度，地图可全屏投到大屏上。
- **能溯源到城市，能关联到团伙**：还原 CDN 与代理背后的真实 IP，识别 XFF 伪造；同一工具指纹、同一 OAST 关联标识、TLS 指纹、诱饵线索把轮换出口的同一攻击者归并到一起；资产攻击链路把一台服务器从被扫描到被控制、横向移动的过程按时间串起来。
- **会自我纠错的自学习**：从分析员的结论中学习；没有人工结论时，用成功证据、攻击后回连、诱饵命中、授权扫描登记等客观结论核实自己与 AI 的判断。学错了自动撤销、回溯修正已经产生的事件，停用的误报规则也不再抬高攻击源的评分与排行；纠错本身错了也能自动恢复。从防火墙日志学习内网网段时要求多个地址作证，不会把防火墙自己的公网接口所在网段学成内网。已经结束的低风险事件自动归档，待处置列表只留真正需要处理的。
- **AI 研判可选、可评估**：支持 OpenAI 兼容接口与 Anthropic Messages 接口，内网 vLLM、云端模型都能接入；按人工结论与客观结论统计模型一致率，模型误判多了自动收紧它的权限。
- **全链路处置消减联动**：大屏「疑似成功攻击 / 近 1 小时疑似成功」、攻击面「风险发现」、安全评估「疑似失陷资产」全部打通处置闭环——核查消减或关闭事件后，大屏数字、失陷资产红字与安全评估得分即时更新且持久化（支持历史核销记录查看与一键撤销，已修复项出现新攻击证据时自动重开）。
- **专业级 IDS / IPS 联动防护闭环**：从被动检测（IDS）到主动阻断（IPS）一站打通——支持 8 项自动封禁触发条件（含滑动窗口高频攻击自动拦截）、观察记录一键转为正式封禁、管理员一步手动封禁、`netsa guard` 执行代理同步 nftables / ipset / nginx、OpenResty Web 虚拟补丁批量切换（推荐规则 / 严重级 / 全部切回观察）及 `netsa-shield` 拦截日志闭环回流验证、Suricata IDS（`alert`）/ IPS（`drop`）规则在线预览与导出。
- **安全运营闭环**：事件聚合与处置时限、误报抑制、授权扫描登记、钉钉 / 企业微信 / 飞书推送、联动封禁与虚拟补丁、原始日志留存与一键取证包、周报月报、等保 2.0 自查、防篡改审计链。日常设置都在页面上完成，保存即生效。
- **一个搜索框直达一切**：`Ctrl+K` 输入 IP、事件编号、资产、站点、规则或攻击类型，按类别分组、键盘直达攻击源画像、事件、攻击链路与攻击活动，搜不到时一键转到告警与原始日志检索。
- **单机就够快**：开发机（i7-10700，16 线程）端到端约 46 万条/秒；Aho-Corasick 预筛让正常请求基本不必执行正则，检测约 3µs/条；数量最多的防火墙会话日志剥离报文头约 1µs/条。查询接口大多在毫秒级，攻击源、攻击面等列表只取页面需要的部分；页面脚本按内容缓存，再次打开只需确认是否更新。画像数与检测窗口都有硬上限，扫描洪峰下内存可控。

### 适合谁

- **中小企业与政企单位**：没有专职 SOC，需要一个装上就能看懂的态势大屏与处置清单；
- **等保与合规场景**：原始日志留存、哈希链防篡改、审计、周报月报与等保 2.0 自查；
- **IDC、云上业务与对外网站**：大量背景扫描中找出真正打到服务、真正成功的攻击；
- **安全团队与蓝队**：攻击链路、ATT&CK 映射、同源关联与诱饵，快速研判与溯源。

## 核心能力

| 模块 | 能力 |
|---|---|
| [日志采集与多云队列](docs/log-sources.md) | 实时跟踪文件（通配符、logrotate 轮转）、[自动接入 nginx / Nginx UI / 1Panel / 宝塔的全部网站日志](docs/configuration.md#自动接入网站日志)、批量分析（含 `.gz`）、Syslog UDP / TCP / TLS（可双向认证）、**Kafka 与三大云日志平台直连消费**（标准 Kafka / **阿里云 SLS** / **腾讯云 CLS** / **华为云 LTS**）、**纯 Go Redis 队列消费**（List / Stream / PubSub）、**HTTP Webhook GZIP 批量推送**（`POST /api/ingest/webhook`）、[NetFlow / sFlow / IPFIX 采集](docs/log-sources.md#流量日志zeeknetflow--sflow-与云抗-d-服务)；发送端识别、白名单、限速与断流告警 |
| [攻击检测](docs/detection.md) | SQL 注入、XSS、命令执行、Log4Shell、SSRF、XXE、反序列化、WebShell、已知漏洞利用等特征规则，部分规则改编自 OWASP CRS；[libinjection 语法分析](docs/detection.md#语法分析libinjection)；[国产 OA、中间件漏洞接口签名](docs/detection.md#国产-oa中间件漏洞接口签名)；CC、暴力破解、撞库、接口遍历、端口扫描、WebShell 行为画像、数据外传、横向移动、带宽型 DDoS 等行为检测；多轮解码对抗常见绕过 |
| [结果研判与消减联动](docs/detection.md#研判复核用证据排除表面成功) | 按响应与会话证据区分已拦截、失败、未拦截、疑似成功；排除单页应用兜底页、统一错误页、未到达服务的“放行”、长连接重连、页面资源加载等表面现象；支持明细核查消减、批量/全部消减、撤销恢复与事件联动关闭，实时更新大屏指标 |
| [主机、服务器、云原生与 DNS 检测](docs/log-sources.md#主机认证日志与-dns-日志) | SSH / RDP / VPN / 数据库（MySQL / PostgreSQL / Redis / MongoDB）/ 邮件网关（SMTP / IMAP / POP3）爆破与成功、Linux `sudo`/`su` 提权、**服务器系统日志深度审计（`systemd-journald` JSON、恶意 `CRON` 持久化、防火墙/安全代理停服、临时目录服务执行、网卡混杂模式嗅探）**、AD Kerberos 票据攻击（Kerberoasting / AS-REP Roasting）、密码喷洒、日志清除、新建账号与提权、[账号盗用](docs/detection.md#账号盗用)；[主机进程与云原生审计检测](docs/detection.md#主机进程检测)（Sysmon / auditd / Wazuh / K8s API 审计 / Falco / AWS·阿里云·腾讯云·华为云审计 / JumpServer）；DNSLog 带外回连、DNS 隧道、DGA、矿池域名 |
| [攻击源溯源](docs/traceability.md) | 融合 ip2region、MaxMind、ip-api、rDNS、RDAP / WHOIS，支持内网自定义网段；同源关联按网段、工具指纹、攻击手法找出疑似同一团伙；内网主机对外攻击与异常连接的外部目标同样定位上图 |
| [资产攻击链路](docs/detection.md#资产攻击链路) | 以站点 / 主机为中心串起侦察、利用、突破、植入、控制、横向、窃取、影响，每一步注明证据、来源与 ATT&CK 技术，研判是否失陷并给出处置建议 |
| [态势大屏](docs/deployment.md#演示环境) | 世界 / 中国双视图攻击地图，可全屏、可下钻到省和地市；外部对内与内部对外的实时飞线，密度可调；全局搜索（`Ctrl+K`）；顶部实时展示 IDS / IPS 防护模式与拦截态势；KPI、趋势、分布图均可点击下钻；大屏模式隐藏导航 |
| [攻击面分析](docs/log-sources.md#未做-dnat-映射的端口探测) | 梳理对外服务，发现源码、密钥、备份泄露与管理接口暴露；结合 DNAT 映射与防火墙会话证据，过滤打不到任何服务的背景扫描；**支持风险发现单条/批量处置消减**（已修复 / 误报 / 风险接受 / 恢复）并同步联动评分，已修复项复现自动重开 |
| [安全评估与失陷研判](docs/detection.md#安全评估与失陷研判) | 七个维度打分并给出 A~E 总评与 P0~P3 处置建议；C2 心跳、恶意 TLS 指纹、攻击载荷落地、[被攻击后回连](docs/detection.md#防火墙与-web-日志联动被攻击后回连)；**失陷研判支持一键处置消减与联动封禁**；MITRE ATT&CK 矩阵 |
| [自学习与 AI 研判](docs/self-learning.md) | 规则级、目标级与情报源准确率自动校准；从日志学习内网网段、攻击源、攻击活动、[参数正常取值与站点产品](docs/self-learning.md#参数的正常取值与站点产品)；[自我纠错闭环](docs/self-learning.md#自我纠错闭环)：客观核实、纠错回溯（停用规则不再计入评分与排行）、撤销纠错、自动归档；AI 研判支持 OpenAI 兼容与 Anthropic 接口 |
| [AI 使用与推理会话审计](docs/ai-usage.md) | **两层 AI 安全治理**：① 按 DNS、TLS（SNI）与会话日志统计全网 70+ 境内外 AI 工具使用、部门归属、上传量与疑似影子 AI；② **AI 推理调用会话深度审计（OWASP LLM 安全）**——自动解析阿里云百炼/DashScope、腾讯云混元、华为云 ModelArts/盘古、AWS Bedrock、Azure OpenAI、One-API/New-API、LiteLLM、Higress/APISIX/Kong、vLLM、Ollama 及 Nginx `request_body`，统计模型与 Token 消耗，实时检测 **提示词注入 / 越狱、API 密钥与敏感凭证外泄、PII 外泄、模型管理接口公网暴露、未授权推理与海量 Token 滥用**（自动脱敏存储，支持 CSV 导出） |
| [IDS / IPS 联动防护](docs/integrations.md#联动封禁) | **IPS 自动封禁**（8 项触发条件含滑动窗口高频攻击拦截、先观察再执行、每小时上限、观察记录一键转正式封禁、一键解除全部自动封禁）；管理员免审批一步手动封禁；执行代理 `netsa guard` 同步名单到 nftables / ipset / nginx；**Web 虚拟补丁** `netsa shield`（OpenResty / nginx 热更新，支持推荐规则 / 严重级 / 全部切回观察一键切换，`netsa-shield` 拦截日志闭环回流验证）；**Suricata IDS / IPS 规则**在线预览与按模式（混合 / 纯 IDS `alert` / 全量 IPS `drop`）导出；[网站目录文件监控](docs/integrations.md#网站目录文件监控)发现 WebShell 落地；封禁效果自动核验 |
| [事件处置与推送](docs/operations.md#事件处置与误报抑制) | 告警自动聚合为事件，指派、处置时限与超时提醒；误报抑制、[授权扫描登记](docs/detection.md#授权扫描登记)与诱饵集中在“检测调优”页；[钉钉 / 企业微信 / 飞书推送](docs/operations.md#告警推送钉钉--企业微信--飞书)；导出 nginx、iptables、ipset 等封禁列表 |
| [留存、合规与审计](docs/operations.md#原始日志留存与检索) | 原始日志按小时压缩留存，哈希链防篡改；[PostgreSQL 长期归档](docs/operations.md#告警归档可选postgresql)（可选）；周报月报、等保 2.0 自查；[三种角色、双因素认证与防篡改审计链](docs/operations.md#登录账号与审计)；Prometheus 指标 |

## 工作原理

```mermaid
flowchart TB
  subgraph IN["多通道接入"]
    direction LR
    I1["日志与流量来源<br/>Web · WAF · 防火墙 / IDS<br/>服务器 · 数据库 · 邮件 · DNS<br/>K8s · Falco · 多云 · AI 推理网关"]
    I2["高吞吐采集<br/>文件跟踪 · Syslog UDP/TCP/TLS<br/>Kafka · 阿里 SLS · 腾讯 CLS · 华为 LTS<br/>Redis · Webhook GZIP · NetFlow/sFlow"]
    I3["拆包与还原<br/>多云信封与容器自动拆包<br/>按发送端识别格式与时区<br/>真实 IP 与 AI 会话还原"]
    I1 --> I2 --> I3
  end
  subgraph DET["检测与研判（并行解析，按批入库）"]
    direction LR
    D1["威胁与 LLM 检测<br/>AC 预筛 + 正则 + libinjection<br/>漏洞签名 · 服务器审计<br/>OWASP LLM 风险检测"]
    D2["情报、诱饵与关联<br/>IP / 域名 / TLS / 哈希<br/>攻击后回连<br/>横向移动"]
    D3["证据复核与学习校准<br/>会话证据 · DNAT<br/>响应基线 · 参数基线"]
    D4["等级统一裁决<br/>分类底线 · 成功升级<br/>结果封顶"]
    D1 --> D2 --> D3 --> D4
  end
  subgraph ST["状态库（内存 + 快照）"]
    direction LR
    S1["攻击源画像<br/>告警 · 事件"]
    S2["攻击活动<br/>资产攻击链路"]
    S3["攻击面 · AI 推理审计<br/>内部对外目标"]
    S1 ~~~ S2 ~~~ S3
  end
  subgraph OUT["实时呈现与主动处置"]
    direction LR
    O1["Web 态势大屏<br/>REST API · SSE 实时流<br/>全局搜索 · 内外双向飞线"]
    O2["钉钉 / 企业微信 / 飞书<br/>IPS 封禁 · 虚拟补丁 · Suricata<br/>SIEM 转发 · 工单与剧本"]
    O3["原始日志留存 · 审计链<br/>PostgreSQL 归档 · AI 研判"]
    O1 ~~~ O2 ~~~ O3
  end
  LEARN["自学习与自我纠错<br/>从客观结论与<br/>分析员结论中学习<br/>校准 · 自动确认<br/>回溯修正 · 撤销纠错"]
  IN --> DET --> ST --> OUT
  LEARN -. 校准 .-> DET
  LEARN -. 回溯修正 .-> ST
```

几个关键设计：

- **等级只在一处裁决**：规则声明的等级只是建议值，避免各环节各自加减造成同类事件等级不一致。详见[威胁等级判定](docs/detection.md#威胁等级判定)。
- **证据优先于表象**：防火墙“放行”、响应 200、多次失败后登录成功，都要再用会话、响应基线和账号线索复核。
- **学习有边界，也会认错**：降低等级的校准只从人的结论学习，每次最多一级，利用成功仍判严重；会隐藏告警的误报抑制必须人工采纳。学到的东西被客观结论推翻时自动撤销，并回溯修正已经产生的事件。
- **压力下不失控**：解析与检测并行、按批入库，画像数和检测窗口都有硬上限，单条畸形日志不影响服务；队列积压和丢弃都有监控指标。

## 支持的日志

| 类型 | 格式 |
|---|---|
| **Web 与代理** | nginx / Tengine / OpenResty / Apache（combined、main、vhost）、任意自定义 `log_format`、nginx JSON、APISIX、Kong、Nginx Proxy Manager、**HAProxy（HTTP / TCP）**、**Envoy / Istio**、Caddy、Traefik、Elastic ECS、IIS W3C |
| **WAF** | nginx / Tengine / OpenResty 错误日志中的 ModSecurity、naxsi、**`netsa-shield` 虚拟补丁拦截与限流**，ModSecurity JSON 审计日志，OpenResty Lua WAF，**Cloudflare Logpush**，**雷池 / 阿里云 / 腾讯云 WAF JSON** |
| **防火墙** | iptables、UFW、firewalld、nftables、pfSense / OPNsense、Windows 防火墙、Cisco ASA / FTD、Palo Alto、FortiGate、华为 USG、H3C、深信服、山石，以及华为、H3C、深信服的攻击防范日志 |
| **IDS / IPS 与安全标准格式** | Suricata EVE JSON、Snort fast alert、FortiGate IPS / UTM，**CEF（0 / 1）与 LEEF（1.0 / 2.0）** 标准安全设备日志（兼容国内外主流 WAF / IPS / NGFW / SIEM 转发） |
| **服务器系统与主机认证** | Linux `auth.log` / `secure`（含 **`sudo` / `su` 提权审计**）、**Linux `systemd-journald` JSON 与服务器系统日志（恶意 `CRON` 定时任务、停用防火墙/安全代理、`systemd` 临时目录执行、网卡混杂模式嗅探）**、Windows 安全事件（NXLog、Winlogbeat、Snare，含 **AD Kerberos 4768 / 4769**）、FortiGate / Cisco / OpenVPN、SQL Server / **MySQL / PostgreSQL / Redis / MongoDB** 登录认证、**Postfix / Dovecot / Exchange** 邮件认证 |
| **DNS** | BIND、dnsmasq、CoreDNS、Windows DNS、Zeek、Suricata DNS |
| **流量** | Zeek（conn / http / ssl / files，TSV 或 JSON）、NetFlow v5 / v9、IPFIX、sFlow v5（UDP 采集）、云抗 D 服务的攻击事件 |
| **主机进程（EDR / HIDS）** | Sysmon（Winlogbeat / NXLog / Elastic Agent）、Windows 4688、Elastic Defend（ECS）、Linux auditd、Wazuh 告警 |
| **云原生、多云与堡垒机审计** | **Kubernetes API Server 审计（`audit.k8s.io/v1`）**、**Falco 容器运行时 IDS 告警**、**AWS CloudTrail / 阿里云 ActionTrail / 腾讯云 CloudAudit / 华为云 CTS** 控制面安全审计、**JumpServer 等堡垒机高危命令审计** |
| **应用登录与蜜罐** | 业务系统、统一身份认证 / SSO 的 JSON 登录日志，OpenCanary 蜜罐日志 |
| **AI 推理调用与网关审计** | **阿里云百炼 / DashScope**、**腾讯云混元**、**华为云 ModelArts / 盘古**、**AWS Bedrock (`ModelInvocationLog`)**、**Azure OpenAI**、**One-API / New-API**、**LiteLLM**、**Higress / APISIX / Kong AI Proxy**、**vLLM**、**Ollama**，以及 **Nginx / Web 日志开启 `request_body` 时的自动 LLM 推理还原** |
| **集中式队列与云日志平台** | **Apache Kafka / Redpanda**、**阿里云 SLS（Kafka 消费协议）**、**腾讯云 CLS（Kafka 消费协议 / CKafka）**、**华为云 LTS（转储 DMS Kafka）**、**Redis（List / Stream / PubSub）**；自动拆包 Docker json-file、Fluent Bit / Fluentd、Filebeat / Logstash / Vector、containerd / CRI-O、SLS / CLS / LTS / CloudTrail 批量封装；支持 **`POST /api/ingest/webhook`（含 GZIP）** |

接入方法见[日志接入](docs/log-sources.md)；接入后在大屏“数据源”页查看识别结果和解析失败样例。

## 常见问题

**日志会离开我的网络吗？** 不会。所有分析都在本机完成；在线溯源（ip-api、RDAP）与 AI 研判都是可选项，关闭后完全离线运行。接入外部模型时可开启发送前脱敏（内网地址、口令 / 令牌、手机号、证件号、邮箱）。

**和 WAF 是什么关系？** 互补。netsa 不串在业务链路上，读取 WAF、nginx、防火墙的日志做研判：哪些攻击被拦了、哪些打到了后端、哪些真的成功了，以及攻击者之后又做了什么。

**需要多少资源？** 单机即可。检测窗口与画像数都有上限，扫描洪峰下内存可控；吞吐见上面的性能数据，更大的规模可按数据源拆分部署。

**地图上的飞线代表什么？** 实线是外部来源对受保护资产的攻击，颜色表示等级、粗细表示攻击次数；紫色虚线是内网主机对外的攻击或异常连接。攻击源很多时默认只画重点（高危、严重与攻击最多的地点），可在地图右上角切换为全部或关闭，所有地点始终以点标注。见[攻击源溯源](docs/traceability.md)。

**误报多怎么办？** 先看告警里的证据与“需核实”说明；把事件处置为误报后，自学习会生成抑制建议、自动校准反复误报的规则与目标；内部漏洞扫描可一键登记为授权扫描。

**支持哪些部署方式？** Docker / Docker Compose（amd64、arm64）、直接运行二进制、内网离线镜像包，详见[部署指南](docs/deployment.md)。

## 文档

| 文档 | 内容 |
|---|---|
| [部署指南](docs/deployment.md) | 生产部署、`.env` 变量、升级回滚、内网离线、演示环境、从源码运行 |
| [日志接入](docs/log-sources.md) | Web、防火墙、认证、DNS、流量（Zeek、NetFlow / sFlow、云抗 D）、主机进程、应用登录接入，syslog 发送端管理，时区，DNAT 与会话证据 |
| [检测与研判](docs/detection.md) | 威胁等级判定、研判复核、攻击活动与资产攻击链路、数据窃取与横向移动、诱饵、主机进程检测、账号盗用、威胁评分、安全评估与失陷研判 |
| [攻击源溯源](docs/traceability.md) | 多源定位、内网网段、定位库热更新、同源关联分析、攻击地图飞线与密度 |
| [自学习与 AI 研判](docs/self-learning.md) | 自动生效的范围与边界、自我纠错闭环与撤销纠错、行为基线、合规自检、外部模型配置与模型适配 |
| [AI 使用统计](docs/ai-usage.md) | 数据来源与上传量的归属方法、服务目录与策略、疑似 AI 服务与 AI 接口发现、使用者与部门、权限与报表、能力边界 |
| [安全运营](docs/operations.md) | 事件处置、告警推送、原始日志、资产漏洞、报表合规、账号审计、监控指标、告警归档 |
| [使用与配置指南](docs/configuration.md) | 完整配置参考、控制台导航速查、Kafka / Redis / 阿里 SLS / 腾讯 CLS / 华为 LTS 对接模板与 AI 推理审计配置 |
| [界面规范](docs/ui-guidelines.md) | 信息架构、设计令牌、组件与交互规则，新增或修改页面时遵循 |
| [API](docs/api.md) | REST 接口一览 |
| [对接外部系统](docs/integrations.md) | LDAP / OIDC 单点登录、SIEM 转发、联动封禁、工单与处置剧本、STIX / TAXII / MISP 与文本情报、Sigma 与签名规则包 |
| [开发与发布](docs/development.md) | 本地测试、代码结构、镜像构建与发布 |
| [能力评估与路线图](docs/roadmap.md) | 按攻击链路评估识别、定位、溯源能力，缺口与分步计划 |
| [更新记录](docs/CHANGELOG.md) | 影响使用的变化 |

## 开发

需要 Go 1.26 及以上（发布版本使用 Go 1.27 构建），纯 Go 实现，无 CGO。

```bash
go build -o bin/netsa ./cmd/netsa
gofmt -l internal cmd     # 必须没有输出
go vet ./...
go test ./...
```

竞态测试依赖 C 编译器，本机没有 gcc 时可以在容器里运行：

```bash
docker run --rm -v "$PWD":/src -w /src golang:1.27-alpine sh -c 'apk add --no-cache gcc musl-dev && CGO_ENABLED=1 go test -race -short ./...'
```

代码结构和发布流程见[开发与发布](docs/development.md)。

## 参与贡献

欢迎提交 Issue 和 Pull Request，尤其欢迎：

- 新的日志格式样例（请先脱敏），以及识别失败或解析错误的反馈；
- 新的检测规则，以及带样例的误报、漏报报告；
- 文档改进和实际部署经验。

提交代码前请先通过上面的检查，CI 还会运行竞态测试和 `govulncheck`。

## Star 趋势

如果 netsa 帮你发现了一次真实的攻击，或者省下了一套日志平台的运维，请点一个 **Star**，让更多需要它的人看到。

[![Star History Chart](https://api.star-history.com/svg?repos=sreyun/netsa&type=Date)](https://star-history.com/#sreyun/netsa&Date)

## 许可证

本项目采用 [Apache License 2.0](LICENSE) 发布：可以自由地用于商业目的、修改与再分发，只需保留版权声明、许可文本与 [NOTICE](NOTICE) 文件。

- 软件按「现状」提供，不附带任何明示或暗示的担保；
- 许可不授予商标使用权，`netsa` 名称与标识不包含在授权范围内；
- 第三方依赖遵循各自许可，完整列表见 `go.mod` 与 `go.sum`；部分检测规则改编自 [OWASP Core Rule Set](https://coreruleset.org)（Apache-2.0），国产 OA、中间件漏洞接口签名提取自 [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)（MIT），见 [NOTICE](NOTICE)。

规则与情报订阅、部署交付、等保测评支撑等商业服务由维护方另行提供，不影响开源版依据 Apache-2.0 的使用权利。


## 版本对比与 Pro 月度订阅（微信 / 支付宝自助开通）

| 能力 | 开源社区版（免费） | Pro 订阅版（¥69.9/月 · ¥699/年） | 企业版 / 规则订阅 |
| :--- | :--- | :--- | :--- |
| 日志源接入数量 | 最多 **3 个** | **不限**（75+ 格式与 Kafka/Redis 队列） | 不限 + 持续规则情报 |
| 态势大屏、攻击链与人工处置 | 完整支持 | 完整支持 | 完整支持 |
| AI 智能威胁研判与批量分析 | 不包含 | **全量解锁** | 全量解锁 |
| IDS/IPS 自动封禁联动与企业级 OIDC/SSO | 不包含 | **全量解锁** | 全量解锁 + 合规交付 |

> **10 秒开通**：前往 [思锐云软件商店（支持微信 / 支付宝）](https://store.sreyun.com/products/netsa#plans) 购买激活码后，直接在已部署实例打开 **`/upgrade`** 页面一键在线激活（或离线粘贴 License），到期不丢数据、平滑回退社区版。


<!-- SREYUN_WECHAT_QR:START -->
---

## 关注思锐云公众号

扫码关注 **思锐云 SREYUN** 微信公众号，获取版本发布通知、私有化部署实践与商业支持咨询：

<p align="center">
  <img src="https://www.sreyun.com/static/site/img/wechat-qr.jpg" alt="思锐云微信公众号" width="160" />
</p>
<!-- SREYUN_WECHAT_QR:END -->
