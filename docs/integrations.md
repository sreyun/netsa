# 对接外部系统

[← 返回 README](../README.md)

单点登录、SIEM 转发、联动封禁、工单与处置剧本、在线情报、规则运营。这些都是可选的，默认关闭；配置写在 `config.yaml`，修改后重启生效。“系统管理 → 对接状态”可以确认配置是否生效，每一项的运行情况也有对应的监控指标。

密钥和令牌都只从环境变量读取，不写进配置文件。

## 单点登录

### LDAP / Active Directory

配置后，登录页的账号密码会先按本地账号校验，本地账号不存在时再查目录服务。

```yaml
server:
  ldap:
    url: ldaps://ldap.example.com:636     # 也可以用 ldap:// 加 start_tls: true
    ca_file: /app/configs/ldap-ca.pem     # 内部 CA 证书（可选）
    bind_dn: cn=netsa,ou=services,dc=example,dc=com
    bind_password_env: NETSA_LDAP_PASSWORD
    base_dn: dc=example,dc=com
    user_filter: "(|(uid=%s)(sAMAccountName=%s))"  # 默认值，%s 是转义后的用户名
    group_attr: memberOf                  # 默认值
    admin_groups: ["soc-admins"]          # 可以写组的 CN，也可以写完整 DN
    analyst_groups: ["soc"]
    viewer_groups: ["staff"]
    default_role: ""                      # 匹配不到组时的角色；留空表示拒绝登录
```

### OpenID Connect

登录页会显示单点登录按钮。支持 Keycloak、Authing、Okta、Azure AD 等符合标准的身份提供方（授权码流程 + PKCE，ID Token 使用 RS256 或 ES256）。

```yaml
server:
  oidc:
    issuer: https://idp.example.com/realms/soc
    client_id: netsa
    client_secret_env: NETSA_OIDC_SECRET
    redirect_url: https://soc.example.com/api/auth/oidc/callback  # 在身份提供方中登记同样的地址
    display_name: 企业单点登录             # 登录页按钮上的文字
    role_claim: groups                    # 默认值
    admin_groups: ["soc-admins"]
    analyst_groups: ["soc"]
    default_role: viewer
```

### 组映射

组可以写短名（`soc-admins`），也可以写完整的 DN 或路径（`/部门/soc-admins`）。写短名时，任何位置的同名组都算匹配；目录或身份提供方里有多个同名组时，请写完整的 DN 或路径。

- **Keycloak**：默认不发组，需要在客户端的 Client scopes 中添加 `Group Membership` 映射，令牌声明名填 `groups`，并打开“添加到 ID 令牌”。“完整组路径”开或关都能识别。
- **OpenLDAP**：需要启用 `memberOf` 模块，否则用户条目上没有组属性。
- **Active Directory**：`memberOf` 只包含直接所属的组，嵌套组里的成员不会被识别。

账号通过认证但映射不到角色时，日志会记录收到的组。`收到的组: []` 表示身份提供方或目录没有发组，要检查上面的配置，而不是平台的 `admin_groups`。

### 边界

- **账号创建**：外部账号首次登录时自动创建，每次登录按组更新角色；角色降低时立即吊销已签发的会话。
- **账号名不区分大小写**：外部账号名统一为小写，`Alice` 和 `alice` 是同一个账号。
- **本地账号优先**：外部身份不能接管同名的本地账号（只差大小写的也一样），避免目录服务里的同名账号变成本地管理员。保留一个本地管理员，身份提供方故障时仍能登录。
- **默认角色**：不能设为管理员。
- **离职处理**：会话在 `server.session_ttl`（默认 12 小时）内继续有效。需要立即阻止时，在“系统管理”中删除该账号。
- **双因素认证**：外部账号的双因素认证由身份提供方负责，`server.require_2fa` 只约束本地账号。

## SIEM 转发

把告警转发到 Splunk、QRadar、ArcSight、Elastic、奇安信、安恒等平台。

```yaml
forward:
  - name: splunk
    address: siem.example.com:6514
    protocol: tls       # tls（默认）/ tcp / udp
    format: cef         # cef（默认）/ json / rfc5424
    min_level: medium   # 最低转发等级，默认 low
    ca_file: /app/configs/siem-ca.pem
```

- 转发不影响检测：每个目标有独立的队列（1 万条），目标不可用时自动重连，队列满时丢弃并计入 `netsa_forward_dropped_total`。
- 消息一行一条。日志内容由攻击者控制，所有格式都做了转义，换行和分隔符不能伪造出额外的日志。
- TCP 重连时可能重复发送一条消息，CEF 的消息编号和 JSON 的 `id` 可用于去重。
- CEF 字段：`src`、`request`、`requestMethod`、`requestClientApplication`、`cat`、`outcome`、`msg`，`cn1` 响应码、`cn2` 事件编号、`cs1` 攻击阶段、`cs2` 是否有证据证明成功、`cs3` 资产、`cs4` 漏洞。

## 联动封禁

分析员或剧本提交申请，管理员审批后生效，到期自动解除；高置信度的攻击可以[自动封禁](#自动封禁)。名单由[执行代理](#执行代理-netsa-guard)同步到被保护服务器的 nftables / ipset / nginx，或由防火墙[拉取](#接入防火墙)，封禁后平台继续看日志[确认是否拦住](#封禁效果确认)。

**在页面上启用**：管理员在“系统配置 → 联动防护”中打开“启用联动封禁”，并设置保护名单、默认时长、时长上限与是否允许自己审批，保存后立即生效，不需要重启（记入审计）。停用后名单立即清空，记录保留，再次启用时没到期的封禁恢复生效。页面保存过的设置保存在状态目录的 `block-settings.json`，优先于配置文件；配置文件中的下列内容只作为第一次启动的默认值，Webhook 地址与令牌仍在配置文件中设置：

```yaml
block:
  enabled: true
  default_ttl: 24h
  max_ttl: 720h
  protect:              # 永不封禁的地址或网段：业务出口、合作方、监控
    - 203.0.113.0/24
  allow_self_approve: false   # 只有一位管理员时才打开
  webhook_url: ""             # 可选：生效和解除时推送
  webhook_token_env: NETSA_BLOCK_TOKEN
```

### 自动封禁

不用等审批的封禁，只针对高置信度的攻击：

| 触发条件 | 说明 |
|---|---|
| `proven_success` 有证据的攻击成功 | 高危及以上、除响应码外还有第二份成功证据的攻击 |
| `decoy` 命中诱饵 | 访问诱饵路径、使用诱饵线索或诱饵账号 |
| `bruteforce_success` 暴力破解成功 | 多次失败后登录成功（疑似账号失陷） |
| `confirmed_repeat` 已确认的攻击者再次攻击 | 来源已被确认为攻击者，再次发起高危攻击 |

```yaml
block:
  enabled: true
  auto:
    mode: observe         # off（默认）/ observe（观察：只记录本来会封禁的地址，不下发）/ enforce（执行）
    ttl: 24h              # 自动封禁的时长，不超过 max_ttl
    max_per_hour: 30      # 每小时最多自动封禁的地址数，超过的只记录不执行
    triggers: []          # 为空表示全部
```

- **先观察再执行**：开启时先用 `observe` 运行几天，在“系统配置 → 联动防护”中看“仅记录”的地址有没有误封，再切换为 `enforce`。页面中的设置优先于配置文件，修改记入审计；
- **安全边界**：内网地址、`protect` 与全局白名单永不封禁；每条都有有效期；每小时的数量有上限（大规模扫描或检测异常时不会把大量地址封掉）；人工解除过的自动封禁，在一个封禁时长内不会再被自动封禁；
- **一键解除**：误封或检测异常时，页面上的“解除全部自动封禁”立即解除全部生效中的自动封禁（`POST /api/block/release-auto`），再把模式切回观察或关闭。

### 执行代理 netsa guard

运行在被保护的服务器上，每 30 秒从平台拉取生效中的名单，同步到本机。代理主动连接平台，平台不需要登录或管理这台服务器；网络中断时保持最后一次的名单，只移除其中已到期的地址；重启后平台不可达时先按保存的名单下发。

| 执行方式 | 做法 | 适用 |
|---|---|---|
| `nft` | 独立的 `inet netsa` 表，`input` 与 `forward` 链（优先级 -10，先于 Docker 与 ufw）丢弃来源在名单中的包；每次同步原子替换集合 | 新版 Linux（Debian 11+、Ubuntu 22.04+、RHEL 9） |
| `ipset` | 集合 `netsa4` / `netsa6`（临时集合 + swap 原子替换），并在 `INPUT` 与 `DOCKER-USER` 链最前面插入丢弃规则 | 还在使用 iptables 的系统 |
| `nginx` | 写 deny 文件（每行 `deny 地址;`），内容变化时重载；重载失败时恢复原文件 | 只想在 Web 层拦截，或没有主机防火墙的权限 |
| `file` | 写纯文本名单，每行一个地址 | 交给其他程序或脚本使用 |

1. 在平台“系统管理 → API 令牌”中创建一个**只读**令牌，保存到服务器的 `/etc/netsa-guard/token`（权限 600）；
2. 把 netsa 程序放到服务器上（从镜像中复制：`docker create --name t swr.cn-east-3.myhuaweicloud.com/sreyun/netsa:latest && docker cp t:/app/netsa /usr/local/bin/netsa && docker rm t`），先检查一次：

```bash
netsa guard -server https://soc.example.com -token-file /etc/netsa-guard/token -backend nft -once
```

3. 用 systemd 常驻（需要 root：修改防火墙规则、重载 nginx）：

```ini
# /etc/systemd/system/netsa-guard.service
[Unit]
Description=netsa guard（联动封禁执行代理）
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/netsa guard -server https://soc.example.com -token-file /etc/netsa-guard/token -backend nft
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

```bash
systemctl daemon-reload && systemctl enable --now netsa-guard
```

**nginx / OpenResty（含 1Panel、宝塔）**：`-backend nginx -nginx-file <deny 文件>`，再在 nginx.conf 的 `http` 段加一行 `include <deny 文件>;`。1Panel 的 OpenResty 运行在容器里：deny 文件写到它挂载的目录（如 `/opt/1panel/apps/openresty/openresty/conf/conf.d/netsa-deny.conf`，conf.d 下的文件会被自动 include），重载命令用 `-nginx-reload "docker exec openresty nginx -s reload"`。宝塔：写到 `/www/server/nginx/conf/netsa-deny.conf` 并在 nginx.conf 的 http 段 include。

停用代理：`systemctl disable --now netsa-guard`，再执行 `netsa guard -remove` 删除 nftables 中的 netsa 表（ipset 执行方式需手动删除插入的规则与集合）。

各代理的同步状态在“系统配置 → 联动防护 → 执行代理”中查看：已同步、名单未更新、同步出错（附错误）、失联（超过 5 分钟没有同步）。

### 虚拟补丁 netsa shield（OpenResty / nginx）

在 Web 服务器上、请求到达业务之前拦截**已知漏洞接口**（国产 OA、中间件等 261 个签名）与**高危攻击特征**（SQL 注入、命令执行、目录穿越、反序列化等内置的高危 / 严重规则），同时按封禁名单拒绝来源。需要 OpenResty，或编译了 lua-nginx-module 的 nginx（1Panel、宝塔的 OpenResty 都可以）。

- **先观察再拦截**：默认模式是观察：命中只写入 Web 服务器的错误日志（`netsa-shield observe rule=…`），请求照常到达业务，netsa 仍按访问日志检测。“系统配置 → 联动防护”列出每条规则近 7 天的告警、疑似成功与误报，多个来源命中且没有误报的会提示“可以考虑拦截”；逐条切换为拦截（返回 403），或把默认模式改为拦截；
- **不会拖垮业务**：任何内部错误都放行请求并记录日志；规则与名单从文件读取，每 5 秒检查一次新版本，不需要重载 nginx；
- **口径**：匹配前把 URI 解码两次并转为小写，路径合并重复的 `/`、去掉 `;参数`，与 netsa 的检测一致。只看请求本身（拦截发生在响应之前），所以只下发不依赖响应结果的规则。

接入步骤（以 1Panel 为例，OpenResty 容器内的 `/usr/local/openresty/nginx/conf` 对应宿主机 `/opt/1panel/apps/openresty/openresty/conf`）：

1. 执行代理加上 shield 执行方式：`-backend nft,shield -shield-dir /opt/1panel/apps/openresty/openresty/conf/netsa`；
2. 在 OpenResty 的 nginx.conf 的 http 段加入（路径写容器内的路径）：

```nginx
lua_package_path "/usr/local/openresty/nginx/conf/netsa/?.lua;;";
init_worker_by_lua_block { require("netsa_shield").init("/usr/local/openresty/nginx/conf/netsa/netsa-shield.json") }
access_by_lua_block { require("netsa_shield").access() }
```

3. 重载一次 OpenResty（`docker exec openresty nginx -s reload`）。之后规则与名单的变化自动生效。

`access_by_lua_block` 在 access 阶段执行：反向代理（`proxy_pass`）、静态文件、PHP（`fastcgi_pass`）都会经过它；直接用 `return` 返回的 location 在更早的 rewrite 阶段就结束了，不经过虚拟补丁。

目录与其中的文件必须对 nginx 的工作进程（通常是 nobody 或 www-data）可读，否则错误日志中会出现 `module 'netsa_shield' not found`，规则不会生效（请求照常放行）。

离线环境（没有平台连接）可以直接导出：`netsa guard -export-shield /etc/nginx/netsa -shield-mode observe`。

接口：`GET /api/shield`（规则与模式）、`PUT /api/shield`（默认模式，管理员）、`PUT /api/shield/rules/{id}`（单条规则的模式，空值表示跟随默认，管理员）。

### 网络入侵检测（Suricata 规则）

执行代理的 `suricata` 执行方式把同一套虚拟补丁与封禁名单转换为 Suricata 规则（SID 从 9100000 起），写入规则文件并让 Suricata 重新加载：

```bash
netsa guard -server https://soc.example.com -token-file /etc/netsa-guard/token -backend suricata \
  -suricata-rules /etc/suricata/rules/netsa.rules -suricata-reload "suricatasc -c reload-rules"
```

在 suricata.yaml 的 `rule-files` 中加入 `netsa.rules`，探针的 `eve.json` 照常接入 netsa（数据源类型 auto）。观察模式的规则为 `alert`，拦截模式为 `drop`（只在 Suricata 以 IPS 模式运行时生效）。适合放在核心交换机的镜像口，补上只靠防火墙会话日志看不到载荷、看不清横向移动的缺口。离线导出：`netsa guard -export-suricata netsa.rules`。

### 网站目录文件监控

执行代理加上 `-watch /var/www,/opt/site` 后，每分钟扫描网站目录中的脚本文件（`.php`、`.jsp`、`.aspx` 等，`-watch-ext` 可改），新出现或被修改的上报平台：

| 情况 | 告警 |
|---|---|
| 新脚本带有常见 WebShell 特征（执行请求参数、eval 解码内容、冰蝎 / 哥斯拉类加密 Shell、Java / .NET 执行系统命令等） | 严重：网站目录出现带 WebShell 特征的脚本 |
| 新脚本没有已知特征 | 高危：网站目录出现新的脚本文件（请核对是否为正常发布） |
| 已有脚本被修改 | 中危：网站目录中的脚本被修改 |

第一次扫描只建立基线；基线保存在本机，代理重启后与之比较，不会漏掉停机期间的变化。只读取文件，不修改、不隔离。上报需要**运营分析员**以上权限的令牌（只拉取名单的代理用只读令牌即可）。告警的来源是被保护的服务器本身，不会触发自动封禁。

### 封禁效果确认

封禁生效两分钟后（留给执行端拉取名单的时间），平台继续看这个来源的日志：Web 请求被拒绝（403 / 444 / 429）、防火墙丢弃计为“已拦截”，请求仍然到达业务（正常响应、防火墙放行、登录尝试）计为“仍有访问”。封禁列表的“效果”一列显示这两个数；仍有访问通常是执行代理没有运行、防火墙没有拉取名单，或者流量绕过了执行端（另一个入口、CDN 回源），需要检查。

### 接入防火墙

**外部动态列表（推荐）**：防火墙定时拉取生效名单，FortiGate 的 External Block List、Palo Alto 的 External Dynamic List 等都支持。创建一个只读 API 令牌，地址填：

```
https://soc.example.com/api/block/edl
```

请求头 `Authorization: Bearer <令牌>`，响应是每行一个 IP 的纯文本。平台不需要防火墙的管理权限，封禁范围也完全由防火墙的策略决定。

**Webhook**：配置 `webhook_url` 后，生效和解除时推送 `{"action":"block|unblock","id":1,"ip":"…","reason":"…","expires":"…"}`，失败重试 3 次。适合接自动化平台，再由它调用防火墙接口。平台没有内置某个厂商防火墙的管理接口。

### 边界

- 内网和保留地址、`protect` 和全局白名单（`detect.whitelist` 与页面登记）中的地址都不能封禁，审批时会重新检查；地址加入白名单时，生效中的封禁自动解除、待审批的申请驳回。
- 只能封禁单个 IP，不能封禁网段。
- 申请人不能批准自己的申请，除非打开 `allow_self_approve`。
- 每条封禁都有有效期，到期后立刻从名单中移除。
- 申请、审批、解除、到期都写入审计链。

## 工单与处置剧本

事件满足条件时自动执行一次。剧本只做可逆、需要人继续跟进的动作：不会关闭事件，封禁也只是提交申请。

```yaml
tickets:
  - name: jira
    url: https://jira.example.com/rest/api/2/issue
    token_env: NETSA_JIRA_TOKEN      # 以 Authorization: Bearer 发送
    id_field: key                    # 响应中工单编号的字段，支持 a.b 路径
    body: |
      {"fields":{"project":{"key":"SEC"},"issuetype":{"name":"Task"},
       "summary":{{json .Title}},
       "description":{{json (printf "来源 %s，等级 %s，目标 %v" .Source .Severity .Targets)}}}}

playbooks:
  - name: WebShell 应急
    when:
      min_level: critical
      categories: ["WebShell后门"]
      proven: true                   # 只匹配有证据证明成功的事件
    assign: oncall                   # 指派负责人（已有负责人时不覆盖）
    status: investigating            # 只能是 investigating
    note: |
      1. 隔离目标主机
      2. 排查上传目录和近期新增的脚本
      3. 核对访问日志中的同源请求
    ticket: jira
    request_block: true              # 提交封禁申请（需要启用 block）
```

- 请求体模板是 Go text/template，可用字段：`ID`、`Title`、`Source`、`Location`、`Severity`、`Status`、`Categories`、`Targets`、`Assets`、`Created`、`Proven`。这些内容来自日志，字符串请用 `{{json .Title}}` 转义。
- 不填 `body` 时发送包含上述字段的 JSON。
- `when` 中未填写的条件不限制。事件等级后来升高时会重新判断，同一剧本对同一事件只执行一次，执行记录写在处置记录里，重启后不会重复执行。
- 工单创建失败时，原因写入处置记录，其他动作照常执行，不会反复重试。

## 在线情报

```yaml
intel:
  domain_allowlist: ["example.com"]   # 本单位的域名：域名情报中等于或位于其下的条目不生效
  feeds:
    - name: 行业情报
      type: taxii      # stix / taxii / misp / text
      kind: c2         # 情报类别，见下表；留空为通用黑名单
      url: https://taxii.example.com/api/collections/abc/objects/
      token_env: NETSA_TAXII_TOKEN
      interval: 1h
      min_confidence: 70
    - name: MISP
      type: misp
      url: https://misp.example.com
      token_env: NETSA_MISP_KEY
    - name: 恶意域名
      type: text
      kind: malware
      url: https://feeds.example.com/domains.txt
      token_env: NETSA_FEED_KEY
      token_header: Auth-Key   # 密钥放在哪个请求头；不填为 Authorization: Bearer
```

`configs/docker.yaml` 默认启用两份免费、无需注册、持续更新的名单：Feodo Tracker 远控地址（`kind: c2`）与 Spamhaus DROP 被犯罪团伙控制的网段（`kind: attacker`），另有 blocklist.de 的示例。隔离网络把 `feeds` 改为 `[]`。abuse.ch 的 URLhaus、ThreatFox 已停止匿名下载，需要申请密钥，并设置 `token_header: Auth-Key`；AbuseIPDB 为 `token_header: Key`。

- **支持的内容**：
  - STIX 2.x：指标模式中的 IP、域名、URL，以及 `ipv4-addr`、`ipv6-addr`、`domain-name`、`url` 对象；
  - MISP：`to_ids` 的 `ip-src`、`ip-dst`、`domain`、`hostname`、`domain|ip`、`url`；
  - `text` 与本地的 `blocklists` 文件：每行一个 IP、网段、域名或 URL，也支持 hosts 文件格式（`0.0.0.0 evil.example`），`#` 与 `;` 之后为注释。
  - `text` 与本地 `blocklists` 中的 **TLS 客户端指纹**（JA3 的 32 位十六进制 MD5、JA4，可带 `ja3:` / `ja4:` 前缀）与**文件哈希**（MD5 / SHA1 / SHA256）按指纹与哈希情报使用，CSV（如 abuse.ch SSLBL 的 `ja3_fingerprints.csv`、MalwareBazaar 的哈希列表）取每行第一列。指纹与 Zeek `ssl.log`、网关日志中的客户端指纹匹配，哈希与 Zeek `files.log` 中传输的文件匹配，见 [TLS 指纹与文件情报](detection.md#tls-指纹与文件情报)；STIX 与 MISP 中的文件哈希指标暂不导入。
- **情报类别**（`kind`）决定命中的等级。同时命中多个情报时，按最严重的类别：

  | 类别 | 外部来源访问 | 内网主机连接该地址 | 内网主机解析该域名 |
  |---|---|---|---|
  | `c2` 远控 / 僵尸网络控制端 | 高危 | 失陷迹象，连接已建立为严重 | 失陷迹象，高危 |
  | 留空（通用黑名单） | 高危 | 同上 | 中危 |
  | `malware` 恶意软件投递 | 高危 | 高危（被拦截中危） | 中危 |
  | `mining` 矿池 | 低危 | 挖矿，高危 | 挖矿，高危 |
  | `phishing` 钓鱼 | 低危 | 中危（被拦截低危） | 中危 |
  | `attacker` 扫描、暴力破解来源 | 中危（被拦截、未到达服务为低危） | 中危（被拦截低危） | 低危 |

  TLS 握手中的服务器名称（SNI）与域名情报的匹配同“内网主机解析该域名”一列。TLS 客户端指纹命中：内网主机作为客户端时按疑似木马 / 远控处理（高危，`attacker`、`phishing` 类别中危）；外部来源按攻击工具的指纹处理（中危，`attacker` 类别低危）。文件哈希命中为高危，内网主机从公网下载的为严重。

  外部来源访问被防火墙拦截、或会话证据表明没有到达服务时降一级；域名没有解析成功（NXDOMAIN）时降一级。只命中 Tor 出口节点时最高中危。
- **域名情报**：与 DNS 日志中内网主机的查询比对，情报标记了 `evil.example` 时 `a.evil.example` 同样命中。情报源常把被滥用的公共平台本身列进来，这类条目一律丢弃，页面显示丢弃数量：
  - 平台本身与其基础设施子域名（`raw.githubusercontent.com`、网盘、CDN）；平台上属于个人的子域名（`xxx.github.io`、`xxx.workers.dev`）照常生效；
  - 只有一级的名称、内网后缀（`.local`、`.lan`、`.internal`）、公共后缀本身（`com.cn`）；
  - `domain_allowlist` 中本单位的域名。
- **防投毒**：在线情报中的内网和保留地址、短于 /8（IPv6 /32）的网段都丢弃，页面显示丢弃数量。一条错误的 `0.0.0.0/0` 不会把所有流量都标记为恶意。本地 `blocklists` 文件由管理员维护，IP 按原样生效。
- **准确率**：每个情报源的准确率按分析员的处置结论自动统计，长期误报的情报源自动下调，见[自学习](self-learning.md)。
- **可用性**：拉取失败时继续使用旧数据；结果缓存在状态目录，重启后立即可用。STIX 中已撤销、已过期的指标不生效。

## 规则运营

“系统管理 → 规则运营”可以添加、修改规则，保存前可以用样本试运行。保存后立即生效，不需要重启。

- 表达式是 RE2 正则，不支持回溯和环视，也因此不会出现正则回溯导致的性能问题。匹配的是解码、转小写后的文本。
- 托管规则不能使用内置规则的 ID。要覆盖内置规则，请在 `detect.rules_file` 的规则文件中设置，它是可以审查的配置。
- 规则保存时先构建新引擎，成功才切换，一条错误的规则不影响正在运行的检测。
- **影子运行**：新建规则时默认询问是否先影子运行。影子运行的规则照常匹配，但命中不产生告警、不计入攻击统计，只在“状态”一列显示命中次数、最近时间与最近 5 次命中的请求（鼠标悬停查看）。确认效果后点“转为正式”；也可以把正式规则改回影子运行。修改匹配条件（表达式、范围、方法）后命中统计清零，统计在规则变更与重启之间保留在内存中，重启后从零开始。规则文件中的规则同样可以写 `shadow: true`。

### 导入 Sigma

上传 Sigma 规则文件（可以包含多条），先预览，确认后导入。只转换能准确表达的部分：

- **支持**：`logsource.category` 为 `webserver` 或 `proxy`；URI、路径、UA、Referer 字段；`contains`、`startswith`、`endswith`、`re` 修饰符，通配符；单个选择条件、`1 of selection*`、关键字列表；`cs-method`。
- **跳过并说明原因**：多个字段同时满足、`not` 排除条件、`contains|all`、环视正则、其他日志类型。悄悄去掉条件会让一条精确的规则变成误报来源，所以不做近似转换。
- `sc-status` 条件被忽略，响应结果由平台统一研判。
- 导入时可以选择让这批规则先影子运行，确认效果后再逐条转为正式。

### 签名规则包

用于向多个部署统一分发规则。规则包用 ed25519 签名，只接受 `detect.rule_pack_keys` 中的公钥；序号必须递增，防止回滚；任何一条规则无效时整包都不生效。

```bash
netsa rulepack keygen -o pack.key           # 输出公钥，写入 detect.rule_pack_keys
```

```bash
netsa rulepack sign -key pack.key -in rules.yaml -name acme -serial 1 -o acme-1.json
```

在“规则运营 → 安装规则包”中上传 `acme-1.json`。规则包中的规则只能通过更新规则包修改。

## 尚未支持

高可用（双活或主备）、多租户、Kafka 输出、STIX / MISP 中的文件哈希指标、面向具体厂商防火墙与云厂商安全组的管理接口（可用执行代理的 file 执行方式或 Webhook 对接）、授权管理。界面目前只有中文。
