# 日志接入

[← 返回 README](../README.md)

各类日志的接入方式、自动识别规则、syslog 发送端管理与时区处理。

## nginx

默认 `main` / `combined` 格式即可直接识别。本机有多个站点（nginx、Nginx UI、1Panel、宝塔）时，数据源写 `discover: auto` 即可自动找到每个站点的日志并带上站点名，见[自动接入网站日志](configuration.md#自动接入网站日志)。站点位于 CDN/负载均衡之后时，务必记录 `$http_x_forwarded_for`，并把 CDN 回源网段加入 `real_ip.trusted_proxies`；多站点建议记录 `$host`：

```nginx
log_format netsa '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent '
                 '"$http_referer" "$http_user_agent" "$http_x_forwarded_for" $request_time $host';
access_log /var/log/nginx/access.log netsa;
```

**增强字段（推荐）**：在格式末尾再加上 `rl=$request_length us=$upstream_status urt=$upstream_response_time ssl=$ssl_protocol cipher=$ssl_cipher`（JSON 格式用同名字段），可以：

- 用后端响应码复核“疑似成功”：`$upstream_status` 为 `-` 表示请求没有转发到后端（静态文件、`return`、缓存、`try_files` 兜底），载荷没有被应用处理，不判为成功；后端返回 5xx 而 nginx 改写成 200 的判为后端异常；
- 用请求长度识别 WebShell 交互（每次执行的命令不同，请求大小随之变化）与上传（请求体较大的 POST）；
- 记录客户端 TLS 指纹（协议与加密套件；网关记录了 JA3 / JA4 时用 `ja3=`、`ja4=`），同源关联据此比对轮换出口的同一工具。
- 可选：JSON 格式加上 `"request_body":"$request_body"`，POST 请求体（截断到前 4 KB）与查询参数一样参与规则匹配，补上访问日志看不到载荷的缺口。请求体可能含有口令等敏感信息，开启前确认原始日志留存的访问控制与保留期限。

自定义格式时把上面的 `log_format` 原样（可多行）粘贴到数据源的 `log_format` 字段；JSON 格式自动识别。远程 nginx 也可直接发送 syslog：`access_log syslog:server=netsa服务器IP:5514,tag=nginx netsa;`

**JSON 格式**：字段名不限顺序、不区分大小写，嵌套对象自动展开，常见写法均可识别（来源 `remote_addr` / `client_ip`，请求 `request` 整行或 `request_method` + `request_uri` + `args`，状态码字符串或数字，时间 `time_iso8601` / `time_local` / `@timestamp` / `msec`）。推荐加上 `escape=json`：

```nginx
log_format netsa_json escape=json '{"time_iso8601":"$time_iso8601","remote_addr":"$remote_addr","request":"$request",'
  '"status":"$status","body_bytes_sent":"$body_bytes_sent","http_referer":"$http_referer","http_user_agent":"$http_user_agent",'
  '"http_x_forwarded_for":"$http_x_forwarded_for","request_time":"$request_time","host":"$host"}';
access_log /var/log/nginx/access.json netsa_json;
```

- 未加 `escape=json` 时，nginx 会把值中的引号、反斜杠、中文写成 `\x22`、`\x5C`、`\xE4…`，整行不是合法 JSON。netsa 会先还原再解析，带引号、尖括号、中文的请求（往往正是 XSS、注入）不会被当成解析失败丢弃。
- **Elastic ECS 字段**（`source.ip`、`url.original`、`user_agent.original`、`http.response.status_code` 等）按完整路径取值。`url.original` 与 `user_agent.original` 这类末级同名的字段不会互相覆盖。

**容器与采集器转发**：日志被容器运行时或采集器再包一层时自动拆开，按里面的原始日志识别格式（文本与 JSON 均可）。原始日志留存保存的是包装内的原文，数据源 / 发送端列表中显示为“nginx（log 字段包装）”等：

| 包装 | 示例 |
|---|---|
| Docker json-file、Fluent Bit、Fluentd | `{"log":"<原始日志>\n","stream":"stdout","time":"…"}` |
| Filebeat、Logstash、Vector 等 | `{"message":"<原始日志>", "host":{…}, …}`（最多拆两层，如采集器转发的 Docker 日志） |
| containerd / CRI-O（Kubernetes） | `2026-10-26T10:00:00.123456789+08:00 stdout F <原始日志>` |

**反向代理自动识别（默认开启）**：站点放在负载均衡 / 反向代理之后、但没有配置 `real_ip.trusted_proxies` 时，所有攻击都会记到负载均衡上。netsa 会统计直连地址：

- **内网或本机地址**：持续携带 `X-Forwarded-For`，且其中出现 8 个以上不同的公网客户端时，自动按可信代理还原真实攻击源。
- **公网地址**：只提示“疑似未配置的 CDN / 代理节点”，确认后再加入 `trusted_proxies`。公网来源可以任意伪造请求头，不会自动信任。

识别结果显示在 **数据源 → 溯源与检测能力**。关闭：`real_ip.auto_learn: false`。平台自身登录接口的来源判断不受影响，仍只信任配置的可信代理。

使用 Cloudflare 等 CDN 时，可额外记录 CDN 提供的客户端地址头（如 `"$http_cf_connecting_ip"`，JSON 格式字段名为 `http_cf_connecting_ip`），并配置：

```yaml
real_ip:
  trusted_presets: [cloudflare]                 # 内置 Cloudflare 回源网段
  headers: [cf_connecting_ip, x_forwarded_for]  # 按优先级尝试
  cdn_only: true                                # 源站只应经 CDN 访问：公网直连会告警“绕过 CDN 直连源站”
```

只有请求确实来自可信代理时才采信这些请求头，攻击者直连源站时伪造的 X-Forwarded-For 不会改变攻击源，且会被标记为“伪造 X-Forwarded-For”。

## Tengine、OpenResty 与 nginx 系网关

| 产品 | 访问日志 | 说明 |
|---|---|---|
| **Tengine**、**OpenResty** | 与 nginx 相同 | 自定义 `log_format` 中 Tengine 的 `$request_time_msec`、`$request_time_usec`（换算为秒）与 `$unix_time` 均可识别 |
| **Kong** | 默认格式（combined 之后的 `kong_request_id: "…"`）直接识别 | file-log / http-log 插件的 JSON（`request.uri`、`response.status`、`client_ip`、`started_at`、`latencies.request`）直接识别 |
| **Apache APISIX** | 默认格式（`$http_host` 在请求行之前）自动识别，格式显示为 `apisix` | file-logger / http-logger / kafka-logger 插件的 JSON（`request`、`response`、`client_ip`、`start_time`、`latency`）直接识别 |
| **Nginx Proxy Manager** | 代理站点的 proxy 格式与默认站点的 standard 格式（`[Client 1.2.3.4] [Length …]`）自动识别 | 日志在容器的 `/data/logs/proxy-host-*_access.log`，挂载该目录后加入 `paths` |
| **Nginx UI** | 管理的是 nginx 本身，接入 nginx 的访问日志即可 | Nginx UI 自身的已知漏洞接口（未授权下载备份、MCP 接口、安装接口）由检测规则识别 |

APISIX、Nginx Proxy Manager 格式的日志还会把站点识别为经由该网关提供服务（“自学习”页面的站点产品）。

### 错误日志与 WAF 判定

nginx、Tengine、OpenResty 的错误日志格式相同。把它加入数据源后，其中安全相关的记录会作为 WAF 的判定接入：

- **ModSecurity**（nginx 连接器）的拦截（`Access denied with code 403`）与告警（`Warning`），按 CRS 的 `attack-sqli`、`attack-rce` 等标签归类；只记录异常评分汇总、没有拦截的行不产生事件。
- **naxsi** 的 `NAXSI_FMT` 记录，按 `$SQL`、`$XSS`、`$TRAVERSAL` 等评分类型归类，`block=1` 或 `config=block` 为已拦截。
- **limit_req / limit_conn** 拒绝的请求（`limiting requests` / `limiting connections`）记为 CC 攻击；`dry run` 只记录不拒绝。
- 其余错误（文件不存在、上游超时等）计为“跳过”，不算解析失败，不会触发“日志格式可能已变更”的提醒。

```yaml
sources:
  - name: nginx-error
    type: nginx
    paths: ["/var/log/nginx/*error*.log"]
    silence: "off"   # 错误日志可能长时间没有新内容，关闭断流告警
```

**ModSecurity JSON 审计日志**（`SecAuditLogFormat JSON`，v2 与 v3 均可）每个请求一行，包含全部命中的规则，比错误日志更完整：取其中说明攻击类型的规则作为 WAF 判定；只因响应码被记录、没有规则命中的请求按普通访问处理。OWASP 的 `modsecurity-crs` 镜像默认输出到标准输出，经 Docker 日志接入即可（包装自动拆开）。

**OpenResty Lua WAF**（如 unixhot/waf）的 JSON 拦截日志（`attack_method`、`req_url`、`rule_tag`）直接识别，按已拦截处理。

WAF 判定在告警中显示为“设备告警: <WAF 给出的名称>”，结果为已拦截或未拦截（只告警模式下按响应码判断）。同一请求在访问日志中另有一条记录，照常按规则检测；WAF 判定只采信 WAF 自己的结论，不再对同一请求重复匹配规则。

封禁列表可直接下发到这些产品：**数据源 → 导出** 中的 nginx deny 格式适用于 nginx、Tengine、OpenResty 与 Nginx UI（`include` 到 `http` 或 `server` 块）；APISIX 格式是 `ip-restriction` 全局规则（`PUT /apisix/admin/global_rules/netsa-blocklist`），Kong 格式是 `ip-restriction` 全局插件（`POST /plugins`）。

## 其他 Web 服务器

- **Apache**：默认 combined 格式直接识别。
- **HAProxy**：HTTP 与 TCP 模式标准访问日志直接识别（自动提取真实客户端 IP、Host/Header、状态码与终止标记，TCP 拒绝类终止标记记为防火墙拦截）。
- **Envoy / Istio**：默认访问日志格式直接识别（自动解析方法、URI、状态码、XFF、User-Agent 与上游 Host）。
- **Cloudflare Logpush 与云 WAF JSON**：Cloudflare HTTP / WAF 事件 JSON、雷池（SafeLine）/ 阿里云 / 腾讯云 WAF JSON 拦截日志自动识别；OpenResty `netsa-shield` 错误日志中的 `block` / `observe` 记录同样自动回流识别，用于校验 IPS 虚拟补丁拦截效果。
- **IIS**：W3C 扩展日志（`u_ex*.log`），按文件中的 `#Fields:` 指令自动映射字段，建议勾选 `X-Forwarded-For` 自定义字段。
- **Caddy / Traefik**：JSON 访问日志直接识别（Caddy `request.remote_ip`、`request.headers`；Traefik `ClientHost`、`RequestPath` 等）。

## 防火墙与 IDS

- **UFW**：`ufw logging medium`，日志 `/var/log/ufw.log`
- **firewalld**：`firewall-cmd --set-log-denied=all`，日志位于 `kern.log`（Debian/Ubuntu）或 `messages`（RHEL）
- **iptables**：在 DROP 前加 `iptables -A INPUT -j LOG --log-prefix "[IPTABLES DROP] "`（前缀含 DROP/REJECT/ACCEPT 等关键字用于判断动作）
- **网络设备**（FortiGate、华为、H3C、Cisco ASA、Palo Alto、pfSense 等）：syslog 发送到 `netsa服务器:5514`（UDP/TCP），并开启策略允许/拒绝日志；FortiGate/Palo Alto 的 IPS/威胁日志会直接按攻击名称归类
- **防火墙攻击防范与入侵防御**：华为 USG 的攻击防范（`ANTIATTACK`）与 IPS 日志、H3C SecPath 的 `ATK` 与 IPS 日志、深信服 AF 的 DOS / IPS / WAF 日志（中文键名，`日志类型:DOS攻击日志, 源IP:…`）按设备判定的攻击类型归类（洪泛、畸形报文 → 洪水攻击，端口扫描、地址扫描、IP 欺骗、TCP 标志位异常等）。H3C 的多源洪泛日志只记录被攻击的目的地址，按目的地址告警（不建立来源画像），并与按会话日志判断的多源 DDoS 相互印证。建议在设备上开启攻击防范的日志输出；字段以厂商公开的日志说明为依据，接入后请在 **数据源** 页核对识别情况
- **Windows**：`netsh advfirewall set allprofiles logging droppedconnections enable`，日志 `%windir%\system32\LogFiles\Firewall\pfirewall.log`
- **Suricata**：跟踪 `eve.json`，`alert` 事件按签名映射为攻击；建议在 `suricata.yaml` 中为 netsa 单独输出一个只含 `alert` 类型的 eve 文件，减少无关事件
- **Snort**：跟踪 fast 格式的 `alert` 文件，或通过 syslog 发送
- **CEF（0 / 1）与 LEEF（1.0 / 2.0）**：标准 SIEM / 商业安全设备格式自动识别，依据请求方法/URI 自动区分 Web WAF 事件与网络防火墙/IPS 事件，并保留设备判定的攻击名、严重度与动作（拦截/放行）

接入后在大屏 **数据源** 页查看自动识别的格式、解析成功/失败数与失败样例。注意 `timezone` 需与日志产生方一致（syslog 等日志不含时区）。

## 流量日志：Zeek、NetFlow / sFlow 与云抗 D 服务

访问日志与防火墙日志看不到请求体、TLS 指纹与被挡在边界之外的攻击流量，流量级数据源可以补上：

| 数据源 | 接入方式 | 用途 |
| --- | --- | --- |
| **Zeek** `conn.log` | 跟踪文件（制表符格式带 `#fields` 表头，或 `LogAscii::use_json=T` 的 JSON），`type: zeek` 或自动识别 | 会话事件：双向字节数、包数与连接状态（`S0` 无应答、`REJ` 被拒绝、`SF` 正常结束），用于扫描、数据外传、带宽型 DDoS、外连情报 |
| **Zeek** `http.log` | 同上 | Web 事件：请求体与响应体长度；装了 `http-post-body` 类脚本时 `post_body` 字段与查询参数一样参与规则匹配 |
| **Zeek** `ssl.log` | 同上 | TLS 版本、加密套件、SNI；装了 `ja3` / `ja4` 包时还有客户端指纹，按[指纹情报](detection.md#tls-指纹与文件情报)判断木马与攻击工具 |
| **Zeek** `files.log` | 同上 | 传输的文件（类型、文件名、大小、MD5 / SHA1 / SHA256）：哈希情报、遭受攻击后从攻击者地址下载的可执行文件 |
| **NetFlow v5 / v9、IPFIX** | `flow.netflow: ":2055"`，设备的流量导出指向 netsa | 会话事件（按采样率还原字节数与包数），带宽型 DDoS、东西向与出站流量统计；Cisco ASA 的 NSEL 拒绝事件记为拒绝 |
| **sFlow v5** | `flow.sflow: ":6343"` | 同上，按样本的原始报文头解析地址、端口与协议 |
| **云抗 D 服务** | 阿里云 DDoS 防护、腾讯云大禹、华为云 AAD 等的攻击事件（JSON，经日志服务投递、Webhook 落盘或 syslog 转发） | 按被攻击的地址告警（攻击类型、峰值带宽与包速率、清洗 / 黑洞状态），与按流量判断的带宽型 DDoS 相互印证 |

- Zeek 的 `ssl.log` 与 `files.log` 描述的是 `conn.log` 中已经记录过的连接，作为辅助记录只用于情报匹配、指纹、文件证据与关联，不重复计入事件量与连接统计。`dns.log` 由 DNS 解析器处理（见下节）。
- 流量记录按（源、目的、目的端口、协议）在 `flow.window`（默认 10 秒）内合并为一个事件；核心设备每秒数万条流也不会把检测压垮。流量记录是单向的：服务端发回客户端的方向（源端口为服务端口、目的端口为更大的临时端口）不是新的连接，只计入入向带宽（反射放大的流量就是应答），不参与扫描、回连、外连情报与外传检测。设备没有在选项模板中报告采样率时，用 `flow.exporters` 按设备登记采样率（`sampling: 1000` 表示 1:1000），否则字节数会少算。
- 数据源页面中，`netflow` / `sflow` 两个监听分别显示识别出的格式、设备数、收到的数据包数与解析失败的样例。UDP 的源地址可以伪造：建议开启 `flow.allowlist`，只接收 `flow.exporters` 中登记的设备，其余来源的数据包直接丢弃（计为跳过）；每台设备最多保存 256 个模板，伪造的大量模板挤不掉正常设备的模板。会话与流记录了持续时间时（Zeek `duration`、流的起止时间、FortiGate `duration`、Palo Alto 会话时长），结束时一次性报告的字节数按时长折算到统计窗口，长时间的备份、同步不会被当成外传或 DDoS 的突发。
- 云抗 D 服务的字段按公开文档整理（被攻击的地址 `ip` / `vip` / `attacked_ip`、攻击类型、`max_bps` / `mbps` / `gbps`、`max_pps` / `kpps`、状态），各厂商、各版本写法不同，接入后请在数据源页核对识别情况；攻击结束的事件只计为跳过。

推荐的 Zeek 配置：

```zeek
@load policy/tuning/json-logs      # 输出 JSON（也可保持 TSV，表头会被识别）
@load ja3                          # zkg install ja3（或 ja4）：ssl.log 增加客户端指纹
@load http-post-body               # 可选：http.log 增加 post_body（截断到前 4 KB 参与匹配）
```

## 主机进程日志（EDR / HIDS）

| 数据源 | 格式 | 说明 |
| --- | --- | --- |
| **Sysmon** | Winlogbeat、NXLog、Elastic Agent 输出的 JSON | 1 进程创建、3 网络连接、10 进程访问（lsass）、11 文件创建、12 / 13 / 14 注册表 |
| **Windows 4688** | 同上（Security 日志） | 进程创建；需在组策略中开启“在进程创建事件中包含命令行” |
| **Elastic Defend / ECS** | `event.category: process` 的 JSON | 进程启动 |
| **Linux auditd** | `audit.log` 或经 syslog 转发；建议 `log_format = ENRICHED` | `EXECVE` 记录（与同一事件的 `SYSCALL` 记录合并出进程路径与账号）；建议规则 `-a always,exit -F arch=b64 -S execve -k exec` |
| **Wazuh / OSSEC** | `alerts.json` | 按告警等级（12 以上严重、10 高危、7 中危、4 低危）与 MITRE 编号归类；网络来源的告警（SSH 暴力破解等）以来源地址为攻击者 |
| **Kubernetes API 审计** | `audit.k8s.io/v1` JSON（文件、Syslog 或 Webhook） | 聚焦 Pod `exec`/`attach`/`portforward`、特权容器与宿主机挂载、RBAC 提权变更、Secrets 敏感读取、匿名访问与 401/403 拒绝；常规只读请求自动跳过不计解析失败 |
| **Falco 容器运行时** | `json_output: true` JSON 告警 | 按优先级与 MITRE 标签纳入主机/容器失陷研判 |
| **多云控制面审计** | AWS CloudTrail、阿里云 ActionTrail、腾讯云 CloudAudit、华为云 CTS JSON | 检测审计日志停用/删除、MFA 停用、安全组 `0.0.0.0/0` 全网放通、IAM/RAM 创建密钥与高权策略变更、控制台登录失败与 API 越权；常规 Describe/List 自动跳过 |
| **堡垒机审计** | JumpServer 等 JSON 命令审计日志 | 检测高风险/拦截运维命令，常规低危命令自动跳过 |

`type` 可写 `edr`（或 `sysmon`、`hids`），也可以自动识别。事件的主体是上报日志的主机：Winlogbeat 的 `host.ip`、Wazuh 的 `agent.ip`；日志里没有本机地址时，经 syslog 接收的取发送端地址。检测内容见[主机进程检测](detection.md#主机进程检测)。

## 应用登录日志

业务系统、统一身份认证、SSO 网关输出的 JSON 登录日志按常见键名识别：事件类型（`event` / `action` / `type` / `operation` 中含 login、logon、signin、authenticate、登录）、账号（`username` / `user` / `account` / `user.name` …）、来源地址（`client_ip` / `remote_addr` / `source.ip` …，X-Forwarded-For 取第一个）、结果（`result` / `outcome` / `status`：success、failed …）与系统名称（`app` / `service` …）。缺少其中任何一类的日志不会被识别为登录。

```json
{"time":"2026-11-01T09:00:00+08:00","event":"user_login","username":"zhangsan","client_ip":"203.0.113.10","result":"success","app":"OA"}
```

登录日志与 SSH、VPN、RDP 认证日志一样参与暴力破解、撞库检测，成功登录参与[账号盗用](detection.md#账号盗用)检测（不可能的旅行、首次从新的国家登录、多地并发登录）。

## 蜜罐日志

**OpenCanary** 的 JSON 日志（`logtype` 2000 以上的交互记录）每一条都按蜜罐命中处理，与 `deception.hosts` 中登记的蜜罐地址一样，见[诱饵](detection.md#诱饵)。

## 主机认证日志与 DNS 日志

| 类型 | 支持的格式 | 检测 |
| --- | --- | --- |
| 主机 / VPN / 数据库 / 邮件认证（`type: auth`） | Linux `auth.log` / `secure`（sshd、PAM、**`sudo` / `su` 提权**、useradd、usermod）、Windows 安全事件（NXLog / Winlogbeat JSON、Snare 及中英文事件文本，含 **AD Kerberos 4768 / 4769** 与 4624 / 4625 / 4740 / 4720 / 4728 / 4732 / 4756 / 1102 / 4697 / 7045 / 4698 / 4771 / 4776）、FortiGate SSL VPN 与管理登录、Cisco ASA AAA / AnyConnect、OpenVPN、**SQL Server / MySQL / PostgreSQL / Redis / MongoDB** 登录认证、**Postfix / Dovecot / Exchange（SMTP / IMAP / POP3）** 邮件认证、[应用登录日志](#应用登录日志) | 暴力破解（`auth_failures`）、密码喷洒 / 账号枚举（`auth_users` 个不同账号）、**多次失败后登录成功（账号疑似失陷）**、**Linux `sudo` 越权与高危提权**、**AD Kerberoasting（RC4 票据）与 AS-REP Roasting（免预认证）**、公网 IP 直接登录特权账号、安全日志被清除、新建账号、加入管理员组、新安装服务 / 计划任务、**账号盗用**（不可能的旅行、首次从新的国家登录、多地并发登录） |
| DNS（`type: dns`） | BIND querylog、dnsmasq、CoreDNS、Windows DNS 调试日志、Zeek `dns.log`、Suricata eve.json（`event_type: dns`）及 JSON DNS 日志 | **DNSLog 带外回连**（内网主机解析 dnslog.cn、ceye.io、oast.* 等，说明盲打的 RCE / SSRF / Log4j 已被触发）、矿池域名（挖矿木马）、DNS 隧道（超长高熵子域名、同一主域名下大量不同子域名）、DGA 随机域名与 NXDOMAIN 风暴、动态域名 / 内网穿透服务；配置了域名情报时，解析情报标记的远控、恶意软件、钓鱼、矿池域名（见[在线情报](integrations.md#在线情报)） |

DNS 与主机事件的主体是**内网主机本身**（判断其是否失陷），不受 `detect.whitelist` 影响；命中后计入“失陷研判”与 ATT&CK 矩阵（T1071.004、T1568.002、T1496、T1070.001、T1136、T1098 等）。认证日志也可经 syslog 接收，没有远程来源的主机事件（如日志被清除）以发送日志的设备为主体。

## HTTP Webhook 推送接入

对于不支持 Syslog 的云服务与采集器（如 Cloudflare Logpush、Fluent Bit HTTP Output、Vector、云 WAF 推送、Falco Webhook、Kubernetes Audit Webhook），可使用运营分析员及以上权限的 API 令牌直接推送到：

```bash
curl -X POST "https://soc.example.com/api/ingest/webhook?source=cloudflare&type=auto" \
  -H "Authorization: Bearer <API令牌>" \
  -H "Content-Type: application/x-ndjson" \
  --data-binary @events.ndjson
```

- 请求体支持单条 JSON 对象、JSON 数组、NDJSON（每行一条 JSON）或纯文本日志行；单次上限 4 MB / 2000 条。
- `source` 标识接入来源（平台内记录为 `webhook:<source>`），`type` 可留空或写 `auto` / `web` / `waf` / `firewall` / `auth` / `cloud` / `k8s` / `dns` 等，各来源独立缓存格式识别器。

## Syslog 发送端管理与数据源健康

在 **数据源 → Syslog 发送端** 中查看每个发送 syslog 的设备（源 IP）：

- **发送端画像**：设备自报的主机名（经中继转发时区分设备）、TLS 客户端证书、协议（UDP / TCP / TLS）、识别出的日志格式、日志量与近 5 分钟速率、解析失败数与失败样例、时区校正、最近接收时间；每个发送端独立识别格式与时区，互不干扰。
- **登记与分组**：按 IP 或网段登记设备名称、分组（防火墙 / WAF / 服务器 / VPN …）与断流阈值；告警的“数据来源”显示为设备名称。分组汇总在线、断流、被拒绝的设备数与日志速率。
- **白名单与阻止**：开启 **发送端白名单** 后只接收已登记（允许）的发送端，其余来源的 UDP 数据报直接丢弃、TCP / TLS 连接在读取前立即断开，被拒绝的来源按 IP 计数并推送“未授权的 syslog 发送端”通知（同一来源 6 小时一次，伪造源地址的洪泛不会刷屏）。开启时可一键把近 24 小时活跃的发送端登记为允许，避免误断；白名单为空时不允许开启。“阻止”规则在任何模式下都拒绝该来源。也可在配置文件 `syslog.senders` 中登记（只读）、`syslog.allowlist: true` 强制开启。
- **防伪造与防洪泛**：UDP 源地址可被伪造，对完整性要求高的设备建议使用 **TLS（RFC 5425）**，配置 `syslog.tls_client_ca` 后要求客户端证书（双向认证）；`syslog.rate_limit` 限制单个发送端的日志速率，异常设备不会挤占处理能力；发送端画像数有上限，伪造的大量来源不会挤掉已登记的设备。
- **断流告警**：跟踪中的日志文件、syslog 监听与登记的发送端超过阈值（`alert.source_silence`，默认 30 分钟；可按数据源 / 发送端单独设置）没有新日志时推送“数据源断流”告警，恢复后再推送一次；一分钟内解析失败率超过一半（日志格式被修改）、告警归档连续写入失败或队列溢出时同样推送。断流状态显示在数据源页面。

## 时间与时区

- 不带时区信息的日志时间（传统 syslog、FortiGate、Cisco ASA、华为、Palo Alto、Snort、Windows 防火墙等）按 `timezone` 解析；IIS W3C 日志按标准以 UTC 解析；nginx、Suricata、RFC 5424 等带时区的时间按其自身时区。
- **自动校正**（`time_correction: auto`，默认开启）：对实时日志（已追上文件末尾后新写入的行、syslog 各发送端分别统计）比较日志时间与接收时间，若持续相差某个整时区（例如服务器或设备按 UTC 记录，而 `timezone` 为 Asia/Shanghai，时间慢 8 小时），自动校正并在“数据源”页面显示“时区已自动校正 +8 小时”。历史日志回放、设备断网后集中补发的日志不会触发校正；日志产生方改为正确时区后校正自动撤销。建议仍将日志产生方的时区设置一致。
- 页面、告警推送消息与导出文件中的时间统一按 `timezone`（未配置时按服务进程的 `TZ`）展示，与查看页面的电脑所在时区无关。

## 未做 DNAT 映射的端口探测

互联网背景扫描会持续探测 1433、6379、3389 等端口，防火墙通常只是按默认策略**记录并放行**。如果这些端口并没有做 DNAT 映射，探测不可能到达任何服务，但每一条日志都会被记成一次“高危服务端口探测”，把真正的风险信号淹没。

开启 `exposure` 后，目标为**公网地址**、端口未列入清单的端口探测与端口级暴力破解会降级为**仅打标签**：不生成告警、不计入威胁评分与攻击统计，但仍保留在画像标签和攻击面的“被探测端口”统计中，可事后回溯。

```yaml
exposure:
  enabled: true
  allowed_ports: [80, 443]        # 兜底：拿不到精确 NAT 表时（云负载均衡 / 上级防火墙转发）
  services:                       # 精确映射：公网 IP:端口 → 内网 IP:端口
    - { public_ip: 43.242.97.40, public_port: 1433, private_ip: 10.0.0.21, private_port: 1433, proto: tcp, name: 业务库 }
    - { public_ip: 43.242.97.40, public_port: 443,  private_ip: 10.0.0.10, private_port: 443,  proto: tcp, name: 官网 }
```

- 目标为**内网地址**时不做判断（说明已过 DNAT 或属东西向流量），按真实暴露处理。
- **攻击面评估同源**：未映射端口上被放行的探测只计入「被探测端口」，不会登记为「对公网开放的服务」，也不参与暴露面扣分；填写了 `private_ip` 的映射会用于把公网目标还原为内网资产，从而正常关联资产台账与漏洞。
- IPS/IDS/WAF 已明确判定的威胁、端口扫描、主机探测与洪水告警**不受影响**——它们反映的是攻击者行为，与端口是否开放无关。
- 大屏 **数据源 → 溯源与检测能力** 显示开关状态、映射条数与已过滤次数，`GET /api/exposure` 返回清单；启动日志同样会打印。

**候选映射（免手工维护）**：清单靠手填，新上线服务或更换公网 IP 后容易漏登，过滤于是「该拦的没拦、该放的被降级」。程序会从防火墙日志反推候选——只统计**外部来源访问公网地址端口且被放行**的连接（内网来源是东西向流量、出站连接的目标是外部服务，都不算），按两条信号判定：累计放行次数与不同来源数（真实服务持续收到连接且来源分散，关闭端口只有零星探测）。

```yaml
exposure:
  suggest:
    enabled: true      # 默认开启，只生成建议
    min_allows: 20
    min_sources: 3
```

- 候选只作提示，**不会自动生效**：误判为已发布会让真实攻击不再告警，必须人工确认。
- `GET /api/exposure` 的 `candidates` 字段给出放行次数、来源数，以及可直接粘贴到 `exposure.services` 的 YAML（内网地址留作注释，按实际 DNAT 填写）。
- 新发现候选时启动日志之外的维护周期会打印一条摘要（仅数量增加时打印，不重复刷屏）；大屏能力面板显示「发现 N 个疑似对外映射」。

**会话证据研判（默认开启，无需维护清单）**：防火墙“放行”不等于探测到达了服务。netsa 读取防火墙日志自身记录的会话证据，判断一次放行的外部访问是否真正建立了通信。即使 `exposure.enabled: false` 也生效：

| 日志中的证据 | 判断 | 处理 |
|---|---|---|
| 源 / 目的安全域相同或目的为外网域（华为 `source-zone=untrust, destination-zone=untrust`） | 报文没有转发到任何内部安全域 | 端口探测只打标签，不告警 |
| 会话结束时目标无应答（华为会话日志 `RcvPkts=0`、FortiGate `rcvdpkt=0`、Palo Alto end 日志收包数为 0） | 没有建立通信 | 只打标签，不告警 |
| DNAT 后为内网地址（FortiGate `trandisp=dnat tranip`、华为 `DestinationNatIP`、Palo Alto NAT 目的地址等），或转发到内部安全域（`destination-zone=dmz`） | 确实到达了内部服务 | 保持告警并注明证据，不再按手工清单过滤；DNAT 后地址直接用于关联资产台账 |
| 目的安全域为 `local`，端口不是设备服务（如 37215、2323、5432） | 打到防火墙自身未提供服务的端口 | 只打标签，不告警；按策略汇总为“可疑放行策略”（local 安全域策略过宽）。ICMP 等无端口协议（ping 防火墙）由设备自身应答，不按此判断 |
| 目的安全域为 `local`，端口是设备的管理 / VPN 服务（SSH、Telnet、HTTP(S)、SNMP、NETCONF、IKE、L2TP、SSL VPN；可用 `exposure.device_ports` 追加） | 打到防火墙自身的服务 | 单次探测只打标签；有证据表明端口上有服务在应答（会话有应答，或同一来源连接 10 次以上）时记为攻击面风险“防火墙管理服务对公网放行”（Telnet / HTTP / SNMP 为高危，SSH / HTTPS / NETCONF 为中危，VPN 不计）；只有策略匹配日志（如华为 `POLICYPERMIT`，扫描器各探测一次）时按策略合并记一条“防火墙策略放行公网访问设备自身”（默认策略 `default` 为高危，其余中危），不按端口逐个报；针对该端口的暴力破解照常告警 |
| 日志没有上述字段 | 无法判断 | 按 `exposure.enabled` / `services` 判断 |

- **可疑放行策略**：被放行却没到达任何服务的外部流量会按“策略 + 安全域”汇总，显示在 **数据源 → 溯源与检测能力** 和 `GET /api/exposure` 的 `policies` 中。例如外部探测命中出站策略「允许本地上外网」（untrust → untrust），通常是该策略的源安全域或源地址配得过宽，建议限定为内网安全域。
- 这类放行不计入候选映射，避免把打到防火墙上的背景扫描误报成“疑似对外映射”。
- 为什么不主动连接探测端口：netsa 位于内网，探测自己的公网地址依赖回流 NAT；而且很多端口只对特定来源开放，内部测得的结果和攻击者看到的不一致。一旦误判为“不通”，真实攻击就不会再告警。用防火墙自身记录的会话证据更可靠，也不会对生产网络产生额外流量。
- 华为建议同时开启会话日志（会话结束时输出收发包计数）。策略匹配日志（`POLICYPERMIT`）只有安全域，没有应答计数。
- 关闭：`exposure.reach_check: false`。指标 `netsa_exposure_unreached_total`。

## 高吞吐队列与多云日志平台（Kafka / Redis / 阿里云 SLS / 腾讯云 CLS / 华为云 LTS）

除本地文件、Syslog 与 HTTP Webhook 外，`netsa` 原生支持从集中式消息队列与主流公有云日志平台高吞吐消费日志，支持在 **「数据接入 → 队列与云日志平台」** 页面热启停或在 `configs/config.yaml` 的 `queues` 段声明：

| 平台 / 通道 | `provider` / `mode` | 自动拆包与元数据保留 |
|---|---|---|
| **阿里云 SLS** | `provider: aliyun_sls` | 自动拼装 SLS Kafka 协议端点（`:10012` + TLS + SASL-PLAIN），解包 `{"logs":[...]}` 与 `__source__` / `__topic__` / `__tag__:__hostname__` 外层字段 |
| **腾讯云 CLS** | `provider: tencent_cls` | 自动拼装 CLS Kafka 消费协议与 `SecretId#SecretKey` 认证，解包 `{"LogGroupList":[...]}` 与 `__CONTENT__` / `__SOURCE__` / `__HOSTNAME__` |
| **华为云 LTS** | `provider: huawei_lts` | 直连 LTS 转储目标 DMS Kafka，解包 `{"events":[...]}` 与 `log_group_id` / `host_ip` / `host_name` 外层字段 |
| **标准 Kafka / CKafka / DMS** | `kafka` / `aliyun_kafka` / `tencent_ckafka` / `huawei_dms` | 支持 SASL `PLAIN` / `SCRAM-SHA-256` / `SCRAM-SHA-512` 与 TLS，自动拆包 JSON 数组、NDJSON、CloudTrail `Records` |
| **Redis 队列** | `mode: list` / `stream` / `pubsub` | 纯 Go RESP2 实现，兼容 Filebeat / Logstash / Fluent Bit Redis 输出，支持 ACL 认证、TLS、`XREADGROUP` 消费组确认与断线重连 |
| **HTTP Webhook（含 GZIP）** | `POST /api/ingest/webhook` | 支持 `Content-Encoding: gzip`（16 MB 防炸弹上限）、`?provider=` 与上述全部云日志批量信封格式 |

完整 YAML 配置模板见[使用与配置指南 → 高吞吐队列与多云日志平台接入](configuration.md#高吞吐队列与多云日志平台接入kafka--redis--阿里-sls--腾讯-cls--华为-lts)。

## 服务器系统日志深度审计（journald / cron / systemd / 混杂模式）

当服务器通过 `rsyslog`、`systemd-journald`（JSON 导出）、阿里云 Logtail、腾讯云 LogListener 或华为云 ICAgent 将主机系统日志汇入 `netsa` 后，`ServerAudit` 与外层拆包器自动处理以下高价值服务器安全信号（常规系统运行日志自动跳过，不计入解析失败）：

- **`systemd-journald` JSON 自动拆包**：还原 `MESSAGE`、`_HOSTNAME`、`SYSLOG_IDENTIFIER`、`_PID`、`_UID` 与微秒级 `__REALTIME_TIMESTAMP`，内层自动交由 SSH / `sudo` / `ServerAudit` / `firewall` 解析器处理。
- **恶意计划任务持久化（ATT&CK `T1053.003`）**：检测 `CRON` / `CROND` 执行 `curl|sh`、`wget|bash`、`/dev/tcp` 反弹 Shell、`base64 -d` 解码执行、`python -c`、`nc -e` 等高危载荷，以及异常 `crontab` 编辑行为。
- **停用安全与防火墙服务（ATT&CK `T1562.001`）**：检测 `systemd` 停止或关闭 `firewalld`、`ufw`、`iptables`、`nftables`、`auditd`、`wazuh-agent`、`falco`、`ossec`、`aegis`（阿里云安骑士）、`yunjing`（腾讯云主机安全）、`hss`（华为云主机安全）等安全守护进程。
- **临时目录持久化服务（ATT&CK `T1543.002`）**：检测 `systemd` 启动位于 `/tmp/`、`/var/tmp/`、`/dev/shm/` 下的可疑二进制或脚本。
- **网卡混杂模式嗅探（ATT&CK `T1040`）**：检测内核 `device eth0 entered promiscuous mode` 或 `auditd` `ANOM_PROMISCUOUS` 异常流量监听事件。

## AI 推理调用会话审计日志

为企业大模型调用提供完整可视化与 OWASP LLM 风险监测，支持以下日志源自动识别（`type: auto` 或显式 `type: ai`）：

- **云厂商大模型平台**：阿里云百炼 / DashScope、腾讯云混元、华为云 ModelArts / 盘古、AWS Bedrock `ModelInvocationLog`、Azure OpenAI；
- **AI 网关与代理层**：One-API / New-API、LiteLLM、Higress / APISIX / Kong AI Proxy；
- **自建推理引擎**：vLLM、Ollama（含 GIN 访问日志与 `/api/pull`、`/api/delete` 模型管理操作检测）；
- **Nginx 反向代理透传**：当 Nginx JSON 访问日志开启 `"request_body":"$request_body"` 且命中 `/v1/chat/completions`、`/v1/messages`、`/api/chat` 等 LLM 路径时，自动提取 `model` 与脱敏 Prompt 摘要写入 AI 推理会话审计。

安全告警覆盖 **提示词注入 / 越狱**、**敏感凭证/私钥外泄**、**PII 个人敏感信息外泄**、**公网模型管理接口篡改暴露**、**未授权推理调用** 与 **单次海量 Token 滥用**，详情见[AI 使用与推理会话审计](ai-usage.md)。
