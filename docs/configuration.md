# 配置参考

[← 返回 README](../README.md)

常用配置项与运行注意事项，完整说明见 [configs/config.yaml](../configs/config.yaml)。

## 常用配置项

配置采用严格解析，拼写错误的配置项会在启动时报错。

| 配置项 | 说明 |
| --- | --- |
| `timezone` | 不带时区的日志时间所用时区，例如 `Asia/Shanghai`；也是页面与告警消息的展示时区 |
| `time_correction` | `auto`（默认）自动校正实时日志的整时区偏差，`off` 关闭 |
| `server.auth` | 登录认证，默认开启 |
| `server.username/password` | 配置文件中的管理员账号（可选，只读）；`password` 可用 `netsa hash-password` 生成的哈希 |
| `server.users_file` / `session_ttl` | 账号文件位置 / 登录有效期（默认 12h，自动续期） |
| `server.tls_cert` / `tls_key` | 直接提供 HTTPS |
| `server.allow_networks` | 只允许这些来源网段访问大屏与 API（本机与 `/healthz` 不受限）；反向代理之后需配合 `real_ip.trusted_proxies` |
| `server.require_2fa` | 强制所有界面账号绑定身份验证器（双因素认证） |
| `server.demo_login` | 公开演示环境：登录页显示演示账号与密码（密码须为明文），可一键填入。只用于对外演示，生产环境不要开启 |
| `server.demo_user` / `demo_password` | 只读演示账号（配置文件账号，只能查看，不能修改任何配置）。设置后 `demo_login` 显示的是它而不是管理员；不设置时显示 `server.username`（管理员，访客能修改配置，不建议公开） |
| `syslog.tls` / `tls_cert` / `tls_key` / `tls_client_ca` | syslog over TLS 监听与证书；配置客户端 CA 时要求双向认证 |
| `syslog.allowlist` / `senders` / `rate_limit` | 发送端白名单（`true` 时界面不能关闭）/ 配置文件登记的发送端（名称、分组、`allow` / `block`、断流阈值）/ 单发送端每秒日志上限 |
| `sources[].discover` / `discover_root` | 自动接入网站日志：`auto` 或 `nginx`、`nginxui`、`1panel`、`bt`（宝塔）的列表，按 nginx 配置与面板目录找到每个站点的日志与站点名，每分钟重新查找，新建的站点自动接入，可以不写 `paths`；宿主机根目录的挂载位置（见[自动接入网站日志](#自动接入网站日志)） |
| `sources[].paths` / `host` | 日志路径，支持通配符（每 10 秒重新匹配，新出现的文件从头读取）；可含一处 `{host}`，匹配到的部分作为站点名 / 日志中没有 `$host` 时的固定站点名 |
| `source_roots` | “数据源”页面添加数据源时允许读取的目录；默认 `/logs`、`/var/log` 与配置文件中各数据源所在的目录。状态目录（账号、密钥、快照、审计、原始日志留存）始终不允许。页面添加的数据源保存在状态目录的 `sources-ui.json`，增删立即生效、不需要重启；Docker 部署时目录需先挂载进容器 |
| `alert.source_silence` / `sources[].silence` | 数据源断流告警的默认阈值（默认 30m，`off` 关闭）/ 单个数据源的阈值；通配符、`{host}` 与自动接入匹配到的所有文件合并判断 |
| `flow.netflow` / `sflow` / `sampling` / `exporters` / `allowlist` / `window` | 流量采集：NetFlow v5 / v9 与 IPFIX、sFlow v5 的 UDP 监听地址（为空不启用）/ 设备没有报告采样率时使用的采样率 / 按设备（地址或网段）登记名称与采样率 / 只接收登记的设备（UDP 源地址可伪造，建议开启）/ 合并窗口（默认 10s） |
| `deception.paths` / `tokens` / `accounts` / `hosts` / `file` | 诱饵：诱饵路径（`*` 结尾为前缀）/ 写在诱饵内容中的线索 / 诱饵账号 / 蜜罐地址（IP、网段或 `地址:端口`）/ 页面登记的诱饵与命中记录文件（默认 `deception.json`）；与“事件响应 → 检测调优 → 诱饵”中登记的合并生效 |
| `ai_usage.enabled` / `policies` / `services` / `disable` / `retention_days` / `max_records` / `file` | [AI 使用统计](ai-usage.md)：开关（默认开启）/ 服务的使用策略（服务编号 → `allow` / `restrict` / `deny`）/ 新增服务或按 `id` 覆盖内置服务 / 停用的内置服务 / 按天统计的保留天数（默认 62）/ 记录数上限（默认 300000，约 40 MB）/ 状态文件（默认 `aiuse.json.gz`）；与“风险管理 → AI 使用 → 服务目录”中的设定合并生效，页面设定的策略优先 |
| `rawlog.*` | 原始日志留存：`enabled`、`dir`、`retention_days`（默认 180）、`max_size_gb`、`attacks_only` |
| `audit.dir` / `retention_days` | 防篡改审计链的目录与留存天数（默认 180） |
| `report.recipients` / `weekly` / `monthly` / `smtp.*` | 周报 / 月报的收件人、发送时间（如 `mon 09:00`、`1 09:00`）与发信服务器 |
| `intel.blocklists` / `tor_exit_url` | 威胁情报：命中的来源告警，内网主机外连其中地址判为疑似失陷；也可写 JA3 / JA4 指纹与文件哈希 |
| `alert.base_url` / `dedup_window` | 告警消息中的大屏链接 / 推送去重窗口 |
| `alert.report_time` | 每日安全日报推送时间（HH:MM，按 `timezone`，默认 09:00，`off` 关闭）；机器人需勾选“接收每日安全日报” |
| `detect.thresholds` | 行为检测阈值：CC、目录扫描、暴力破解、端口扫描、主机探测、洪泛，以及分布式暴力破解（`dist_window`、`dist_brute_*`）、分布式 CC（`dist_cc_*`）、多源 DDoS（`ddos_events`、`ddos_sources`）、数据外传（`exfil_window`、`exfil_bytes`）、单来源下载量突增（`download_window`、`download_bytes`）、带宽型 DDoS（`ddos_bps`、`ddos_pps`）、接口遍历（`enum_*`）、周期性外连（`beacon_conns`）、主机认证（`auth_failures`、`auth_users`）、DNS（`dns_nxdomain`、`dns_subdomains`） |
| `alert.webhooks` | 配置文件方式的告警机器人：`type`、`url`、`secret`（加签）、`levels`（多选 medium / high / critical）、`mode`（`incident` 按事件，钉钉 / 企业微信 / 飞书的默认值；`alert` 每条告警，通用 Webhook 的默认值） |
| `server.web_dir` / `serve -web` | 从磁盘目录加载前端页面，用于定制界面 |
| `detect.whitelist` | 全局白名单：IP、网段、地址范围或 IPv4 通配，IPv4 / IPv6、内网与公网均可；名单内的来源只统计流量、不检测、不能封禁。与“平台配置 → 白名单”中登记的合并生效（见[全局白名单](#全局白名单)） |
| `detect.rules_file` | 自定义规则；与内置规则 ID 相同时覆盖内置规则，`disable` 可禁用内置规则，`methods` 可限定 HTTP 方法 |
| `real_ip.trusted_proxies` / `trusted_presets` | 可信代理网段；`trusted_presets: [cloudflare]` 使用内置的 Cloudflare 回源网段 |
| `real_ip.auto_learn` | 反向代理自动识别（默认开启）：内网 / 本机地址持续携带 X-Forwarded-For 且客户端分散时自动按可信代理还原；公网节点只提示 |
| `real_ip.headers` | 按优先级尝试的客户端地址头：`cf_connecting_ip`、`true_client_ip`、`ali_cdn_real_ip`、`x_client_ip`、`x_real_ip`、`x_forwarded_for`、`forwarded` |
| `real_ip.cdn_only` | 源站只应经 CDN 访问时开启，公网直连标记为“绕过 CDN 直连源站” |
| `geo.online.enabled` | 在线溯源开关（会把攻击 IP 发送到 ip-api.com） |
| `geo.enrich_level` | 达到该等级的攻击 IP 才做在线查询与反向 DNS |
| `geo.custom` | 自定义网段位置（内网办公区、分支机构、VPN 地址池等） |
| `geo.intranet` | 内网网段：RFC1918 之外、但实际用在内网的公网地址段（如 `172.168.100.0/24`）；命中后不查询定位库、不参与境外着色 |
| `geo.detect_local_networks` | 启动时自动把本机网卡网段并入内网（默认 `true`）；主机本身位于公网段时建议关闭 |
| `exposure.enabled` | 开启“未做 DNAT 映射的端口探测”过滤（默认关闭）；开启后未发布端口上的探测与端口级暴力破解只打标签 |
| `exposure.services` / `allowed_ports` | DNAT 精确映射（公网 IP:端口 → 内网 IP:端口）/ 兜底端口白名单 |
| `exposure.reach_check` | 会话证据研判（默认开启）：防火墙放行但日志表明未到达服务（目的安全域仍为外网、会话结束时目标无应答）的端口探测只打标签 |
| `exposure.suggest` | 候选映射统计（`min_allows` / `min_sources`）：从放行连接反推可能漏登记的映射，只提示不生效 |
| `geo.reload_interval` | 定位库与自定义网段的热更新检查周期，`0` 关闭 |
| `storage.snapshot` | 状态快照路径（`.gz` 结尾自动压缩） |
| `archive.dsn` / `NETSA_ARCHIVE_DSN` | 可选的 PostgreSQL 告警归档连接串，不配置则不启用 |
| `archive.retention_years` | 归档保留周期（年）：`0` 永久保留（默认）；`N` 至少保留最近 N 年，更早的月分区整表删除 |
| `archive.batch_size` / `flush_interval` / `queue_size` | 每批写入条数（1000）/ 最长等待（2s）/ 内存队列容量（10 万） |

## 自动接入网站日志

一个数据源接入本机所有网站的访问日志与错误日志，不用逐个填写路径，站点名自动带上（默认的 `main` 日志格式里没有 `$host`）：

```yaml
sources:
  - name: sites
    type: nginx
    discover: auto        # 或只写需要的：[1panel]、[bt]、[nginx, nginxui]
```

| 类型 | 查找方式 | 站点名 |
| --- | --- | --- |
| `1panel` | OpenResty 网站目录 `sites/<网站代号>/log/access.log`、`error.log`（v1 在 `<安装目录>/apps/openresty/openresty/www/sites`，v2 在 `<安装目录>/www/sites`；安装目录为 `/usr/local/bin/1pctl` 中 `BASE_DIR` 下的 `1panel`，另外查找 `/opt/1panel`、`/opt/1panel/1panel` 与根目录下各目录中的 `1panel`（如 `/data/1panel`），容器中没有挂载 `1pctl` 时也能找到） | 网站代号（默认是主域名） |
| `bt`（宝塔） | `/www/server/nginx/conf/nginx.conf` 及其 include 的站点配置（`/www/server/panel/vhost/nginx/*.conf`）、`/www/server/panel/vhost/apache/*.conf` 的 `CustomLog`；都找不到时按 `/www/wwwlogs` 下的文件名 | `server_name` / `ServerName`；按文件名时取 `a.com.log`、`a.com.error.log`、`a.com-access_log` 中的域名 |
| `nginx` | `/etc/nginx/nginx.conf`、`/usr/local/nginx/conf/nginx.conf`、`/usr/local/openresty/nginx/conf/nginx.conf` 及其 include 的配置；找不到配置时按 `/var/log/nginx` 下的文件名 | 每个 `server` 的 `server_name`；日志路径中的 `$host` 按路径取 |
| `nginxui` | Nginx UI 的 `app.ini`（`/usr/local/etc/nginx-ui/` 或 `/etc/nginx-ui/`）中 `[nginx]` 的 `ConfigDir` / `ConfigPath` 与 `AccessLogPath` / `ErrorLogPath`；没有 `app.ini` 时同 `nginx` | 同 `nginx` |

- nginx 配置按 nginx 的规则读取：跟随 `include`（相对路径以 `nginx.conf` 所在目录为准），`server` 中（含其中的 `location`）的 `access_log` / `error_log` 归该站点，`http` 级别的日志与全局错误日志不带站点名；`off`、`syslog:`、`/dev/stdout`、`stream` 中的日志与含其他变量的路径跳过。多个站点共用的日志不带站点名，并提示需要在日志格式中记录 `$host`。
- 每分钟重新查找一次：面板中新建的站点最迟约 1 分钟后接入，新文件从头读取；删除的站点在日志文件消失 10 分钟后停止跟踪。读取断点、轮转处理与普通数据源相同；同一个文件已由明确配置的数据源读取时（例如原来的 `nginx` 数据源），自动接入跳过它，不会重复统计。
- 状态页与事件中的数据源名称为 `sites:a.com.log`、`sites:a.com/access.log`（文件名不含站点名时加上站点名）；断流告警按整个数据源判断，访问量很小的站点长时间没有日志不会逐个告警。
- 先预览能找到什么：`netsa discover`（Docker 中为 `docker compose exec netsa /app/netsa discover -c /app/configs/docker.yaml`），列出每个日志文件、站点名与依据，以及提示（日志目录没有挂载、共用日志等）。启动日志中也会列出自动接入的结果。
- `discover` 只能在一个数据源中使用（需要的类型写在同一个列表里），可以与 `paths` 同时写。

**Docker 部署**：程序在容器中运行，需要把宿主机上的配置与日志目录挂载进容器。推荐按原路径只读挂载，路径不用换算，只挂载用到的面板：

```yaml
    volumes:
      # 1Panel
      - /opt/1panel/apps/openresty/openresty/www/sites:/opt/1panel/apps/openresty/openresty/www/sites:ro
      # 宝塔
      - /www/server/nginx/conf:/www/server/nginx/conf:ro
      - /www/server/panel/vhost:/www/server/panel/vhost:ro
      - /www/wwwlogs:/www/wwwlogs:ro
      # nginx / Nginx UI
      - /etc/nginx:/etc/nginx:ro
      - /var/log/nginx:/var/log/nginx:ro
      - /usr/local/etc/nginx-ui:/usr/local/etc/nginx-ui:ro
```

容器以 uid 10001 运行，文件需要对它可读；读不到站点配置时（如宝塔的 `panel/vhost` 权限收紧）自动按日志文件名推断站点名。也可以把宿主机根目录只读挂载到 `/host`（`- /:/host:ro`）：`discover_root` 为空时原路径找不到会再到 `/host` 下找，也可以明确写 `discover_root: /host`。这种方式容器能读到宿主机的全部文件，按需选择。

**按路径取站点名**：日志路径固定、只是不想逐个写站点时，也可以在 `paths` 中用 `{host}` 代替路径里的站点名，例如 1Panel 的 `/opt/1panel/apps/openresty/openresty/www/sites/{host}/log/access.log`、宝塔的 `["/www/wwwlogs/{host}.log", "/www/wwwlogs/{host}.error.log"]`。`{host}` 按通配符 `*` 匹配一级目录名或文件名中的一段，每条路径最多一处，所在这一级不能再有其他通配符，不能与 `host` 同时设置；同一个文件被多条路径匹配时取更具体（固定字符更多）的一条，上例中 `a.com.error.log` 的站点名是 `a.com`。

## 全局白名单

名单内的来源只统计流量、不做攻击检测：不告警、不计入攻击统计与威胁评分、不参与自学习，也不能被联动封禁。

- **写法**：单个 IP（`203.0.113.10`、`2001:db8::1`）、网段（`10.0.0.0/8`、`2001:db8::/32`）、地址范围（`192.168.1.10-192.168.1.50`，IPv4 可简写为 `192.168.1.10-50`）、IPv4 通配（`172.16.*.*`）。内网与公网地址均可；IPv4 映射的 IPv6 地址（`::ffff:1.2.3.4`）按 IPv4 匹配。范围最大 IPv4 `/8`、IPv6 `/7`，避免误把大量来源排除在检测之外。
- **两个来源**：配置文件 `detect.whitelist`（启动时校验写法，修改后重启生效，页面上只读）；“平台配置 → 白名单”中由管理员登记（必须填写说明，立即生效，不需要重启，保存在状态目录的 `whitelist.json`，登记与删除写入操作审计）。页面上可以查询某个 IP 是否在名单中、命中的是哪一条，每条显示放行的日志数与最近命中时间；管理员也可以在攻击源的溯源详情中点击“加入白名单”，预填地址后填写说明提交。
- **范围**：判断的是日志的来源地址（反向代理之后按还原的真实地址）；内网主机出站连接的公网目的地址在名单中时（信任的外部服务，如被情报误标的 CDN、合作方接口）同样不检测。攻击白名单中服务器的流量照常检测（白名单信任的是来源，不是被访问的目标），内网主机的 DNS 查询与主机失陷迹象也照常检测。
- 加入白名单后，名单内地址生效中的联动封禁自动解除、待审批的申请驳回；已有的告警与攻击源记录保留。

## 运行注意事项

- 开启在线溯源时，攻击 IP（不含正常访客）会被发送至 ip-api.com；内网隔离或合规要求不允许外发时请关闭 `geo.online.enabled`，此时由 ip2region + 区划地名库提供城市级离线定位。ip-api 免费接口为 HTTP、限速 15 批/分钟，程序已自动限速。
- 对于所有路径都返回 200 的单页应用（SPA），平台学到首页的响应大小后会自动识别兜底页面，不再判为“疑似成功”；学到之前最高判为高危，可将结果作为线索复核；扫描器的随机路径不会被登记为 Web 资产。
- 页面启用了 CSP、X-Frame-Options、Permissions-Policy、跨源隔离（COOP/CORP）等安全响应头，HTTPS 下启用 HSTS；日志中的攻击载荷仅作为文本展示；所有写操作校验同源（防 CSRF），请求体限制大小；导出的 CSV 对以 = + - @ 开头的单元格做转义，防止在 Excel 中触发公式注入；快照、账号、机器人配置文件权限均为 0600。
- 健壮性：单条畸形日志触发的解析 / 检测异常只跳过该条，不影响服务；画像数与行为检测窗口均有硬上限（大量伪造源地址的扫描不会耗尽内存）；未来时间的异常日志不会污染统计窗口；syslog TCP 支持 octet-counting 帧并限制并发连接与空闲时长，按 C 字符串发送、末尾带 NUL 的消息（华为防火墙）去掉 NUL 后再解析；文件轮转后会继续读取旧文件中延迟写入的日志。
- 快照：每个 `storage.interval` 保存一次，上次保存之后没有变化时不重写。完整快照每 15 分钟一次（改动与淘汰的攻击源画像超过三成时提前），其余时候只写增量快照 `<快照>.delta`：攻击源画像只写上次完整保存之后改动过的，其余部分照常完整写入。20 万个攻击源时完整保存约 11~16 秒，1% 的画像有改动时增量保存约 1 秒（约 2MB）。画像分批编码，压缩与写盘在锁外进行；重启后先读完整快照、再叠加标识匹配的增量快照，并按当前评分规则重新计算等级。
- 快照带版本号（当前 `v2`，对应事件「命中 / 告警」双计数）：读取旧版本会自动迁移；读到**更新版本**或损坏的文件时拒绝加载，并把原文件改名为 `<快照>.v<N>.bak` / `<快照>.corrupt.bak` 保留，绝不被空状态覆盖。损坏的增量快照改名为 `<快照>.delta.corrupt.bak` 保留并忽略，完整快照照常恢复。升级后如需回滚，请一并回滚快照或手工保留备份。
- 连接超时：读取请求（含请求体）限时 30 秒、写出响应限时 2 分钟，防止慢速连接长期占用资源；实时告警流与历史告警导出单独放宽。
- 性能：解析与检测由多个 worker 并行、按批（256 条）传递，聚合入库一次加锁处理一批。开发机（i7-10700，16 线程）端到端约 46 万条/秒，正常请求检测约 3µs/条（`go test -bench . ./internal/pipeline`）；正常访客只保存轻量画像，行为检测窗口有容量上限。
- 聚合接口不扫描全量画像：总览（国家/省份/城市/运营商/网络类型/目标/近 1 小时）与安全评估（情报命中、暴力破解/扫描/CC/端口来源数、ATT&CK 矩阵的攻击源数与最高等级）都在画像新增、攻击类型增加、等级变化、归属地更新与淘汰时增量维护，读取只做小规模拷贝。5 万攻击源下 `Overview` 约 6µs、`Assess` 约 0.1ms，避免长事务持锁阻塞日志入库；一致性由 `store/aggregate_test.go` 与全量扫描逐项对账。
