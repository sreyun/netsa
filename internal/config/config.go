// Package config 负责加载 YAML 配置并填充默认值。
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"netsa/internal/whitelist"
)

type Config struct {
	// Timezone 是不带时区信息的日志时间所采用的时区，例如 Asia/Shanghai；为空使用系统时区（容器内通常为 UTC）。
	Timezone string `yaml:"timezone"`
	// TimeCorrection 为 auto（默认）时，自动识别实时日志与实际时间之间的整时区偏差并校正（例如日志按 UTC 记录、
	// 却按 timezone 解析导致时间慢 8 小时）；off 关闭。
	TimeCorrection string         `yaml:"time_correction"`
	Server         ServerConfig   `yaml:"server"`
	Home           HomeConfig     `yaml:"home"`
	Sources        []SourceConfig `yaml:"sources"`
	// SourceRoots 是“数据源”页面添加数据源时允许读取的目录；为空时为 /logs、/var/log 与配置文件中各数据源所在的目录。
	// 状态目录（账号、密钥、快照）始终不允许
	SourceRoots []string        `yaml:"source_roots"`
	Syslog      SyslogConfig    `yaml:"syslog"`
	Flow        FlowConfig      `yaml:"flow"`
	Queues      QueuesConfig    `yaml:"queues"`
	Deception   DeceptionConfig `yaml:"deception"`
	RealIP      RealIPConfig    `yaml:"real_ip"`
	Geo         GeoConfig       `yaml:"geo"`
	Intel       IntelConfig     `yaml:"intel"`
	Detect      DetectConfig    `yaml:"detect"`
	Exposure    ExposureConfig  `yaml:"exposure"`
	Alert       AlertConfig     `yaml:"alert"`
	Archive     ArchiveConfig   `yaml:"archive"`
	RawLog      RawLogConfig    `yaml:"rawlog"`
	Audit       AuditConfig     `yaml:"audit"`
	Report      ReportConfig    `yaml:"report"`
	Learn       LearnConfig     `yaml:"learn"`
	AI          AIConfig        `yaml:"ai"`
	AIUse       AIUseConfig     `yaml:"ai_usage"`
	AIGateway   AIGatewayConfig `yaml:"ai_gateway"`
	Storage     StorageConfig   `yaml:"storage"`
	// 对接外部系统（说明见 docs/integrations.md）
	Forward   []ForwardConfig  `yaml:"forward"`
	Block     BlockConfig      `yaml:"block"`
	Tickets   []TicketConfig   `yaml:"tickets"`
	Playbooks []PlaybookConfig `yaml:"playbooks"`
}

type ServerConfig struct {
	Listen string `yaml:"listen"`
	// Auth 登录认证，默认开启。仅在可信内网、或由前置统一认证网关负责认证时设为 false。
	Auth *bool `yaml:"auth"`
	// Username / Password 配置文件中的管理员账号（可选，只读）。password 可以是明文，
	// 也可以是 `netsa hash-password` 生成的哈希（推荐）。未配置时首次启动自动创建 admin 并在日志中输出初始密码。
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	// UsersFile 账号文件（密码哈希、会话签名密钥、登录审计），为空时放在 storage.snapshot 所在目录（users.json）
	UsersFile string `yaml:"users_file"`
	// SessionTTL 登录有效期，期间有访问会自动续期（默认 12h）；自登录起最长 30 天
	SessionTTL time.Duration `yaml:"session_ttl"`
	// TLSCert / TLSKey 设置后直接以 HTTPS 提供服务（公网部署建议开启，或置于 HTTPS 反向代理之后）
	TLSCert string `yaml:"tls_cert"`
	TLSKey  string `yaml:"tls_key"`
	// WebDir 非空时从该目录加载前端页面（便于定制界面），否则使用内嵌资源
	WebDir string `yaml:"web_dir"`
	// AllowNetworks 允许访问大屏与 API 的来源网段（IP 或 CIDR）；为空表示不限制。本机回环地址始终允许，
	// /healthz 不受限制。部署在反向代理之后时需同时配置 real_ip.trusted_proxies，按真实客户端地址判断。
	AllowNetworks []string `yaml:"allow_networks"`
	// Require2FA 要求所有本地账号启用双因素认证（TOTP）：未启用的账号登录后须先绑定身份验证器
	Require2FA bool `yaml:"require_2fa"`
	// Pprof 开启 /debug/pprof 性能剖析接口（仅管理员，默认关闭）。用于排查 CPU / 内存 / 协程问题，
	// 剖析期间会带来额外开销，排障结束后建议关闭。
	Pprof bool `yaml:"pprof"`
	// DemoLogin 公开演示环境：登录页显示配置文件中的账号与密码（server.username / password）并可一键填入。
	// 只用于对外演示，生产环境不要开启；password 须为明文。
	DemoLogin bool `yaml:"demo_login"`
	// DemoUser / DemoPassword 只读演示账号（配置文件账号，不能修改任何配置）。设置后登录页显示的是这个账号而不是管理员：
	// 公开演示时访客只能查看，管理员密码不公开（不配置 username 时首次启动随机生成并输出到日志）。
	DemoUser     string `yaml:"demo_user"`
	DemoPassword string `yaml:"demo_password"`
	// LDAP / OIDC 外部账号登录（说明见 docs/integrations.md）
	LDAP LDAPConfig `yaml:"ldap"`
	OIDC OIDCConfig `yaml:"oidc"`
}

// AuthEnabled 返回是否需要登录（默认开启）。
func (s ServerConfig) AuthEnabled() bool { return s.Auth == nil || *s.Auth }

// HomeConfig 是被保护资产所在位置，用于在地图上绘制攻击连线。
type HomeConfig struct {
	Name string  `yaml:"name" json:"name"`
	Lat  float64 `yaml:"lat" json:"lat"`
	Lon  float64 `yaml:"lon" json:"lon"`
}

type SourceConfig struct {
	Name string `yaml:"name"`
	Type string `yaml:"type"` // auto | nginx | firewall | 具体解析器名
	// Paths 支持通配符，每 10 秒重新匹配一次（新文件从头读取）；可含一处 {host}（HostPlaceholder），匹配到的内容作为该文件的站点名
	Paths         []string `yaml:"paths"`
	FromBeginning bool     `yaml:"from_beginning"`
	LogFormat     string   `yaml:"log_format"` // 自定义 nginx log_format
	Host          string   `yaml:"host"`       // 日志中没有 $host 时使用的站点名（paths 含 {host} 时不能再设置）
	// Discover 自动寻找网站日志：nginx、nginxui、1panel、bt（宝塔），auto 为全部。按 nginx 配置与面板的目录找到每个站点的
	// 访问日志与错误日志，站点名取自 server_name 或站点目录；每分钟重新查找一次，新建的站点自动接入。可以不写 paths
	Discover StringList `yaml:"discover"`
	// DiscoverRoot 是宿主机根目录在本机的挂载位置（Docker 中把宿主机 / 只读挂载到 /host 时填 /host）；
	// 为空时先按原路径查找，找不到再到 /host 下查找
	DiscoverRoot string `yaml:"discover_root"`
	// Silence 为断流告警阈值：实时日志超过该时间没有新内容时推送告警，例如 10m；off 关闭；为空使用 alert.source_silence
	Silence string `yaml:"silence"`
}

// FlowConfig 是流量采集（NetFlow v5 / v9、IPFIX、sFlow v5，UDP）。监听地址为空时不启用。
type FlowConfig struct {
	NetFlow string `yaml:"netflow" json:"netflow"` // NetFlow v5 / v9 与 IPFIX 的监听地址，如 :2055
	SFlow   string `yaml:"sflow" json:"sflow"`     // sFlow v5 的监听地址，如 :6343
	// Sampling 是设备没有报告采样率时使用的采样率（默认 1，即不采样）；sFlow 样本自带采样率
	Sampling int `yaml:"sampling" json:"sampling"`
	// Exporters 按设备（地址或网段）指定名称与采样率
	Exporters []FlowExporter `yaml:"exporters" json:"-"`
	// Allowlist 只接收 exporters 中登记的设备发来的数据包：UDP 源地址可以伪造，开启后伪造的流量记录不会进入检测
	Allowlist bool `yaml:"allowlist" json:"allowlist"`
	// Window 是合并窗口：同一（源、目的、目的端口、协议）的流在窗口内合并为一个事件，默认 10s
	Window time.Duration `yaml:"window" json:"window"`
}

// FlowExporter 是一台流量设备。
type FlowExporter struct {
	CIDR     string `yaml:"cidr"`
	Name     string `yaml:"name"`
	Sampling int    `yaml:"sampling"`
}

// DeceptionConfig 是诱饵（P3-2）：诱饵路径、诱饵账号与蜜罐地址。诱饵不承载业务，访问即说明在搜集信息或使用窃取的凭证。
// 页面中维护的诱饵与配置文件合并生效。
type DeceptionConfig struct {
	// Paths 是诱饵路径：放在站点上、不被任何页面引用的文件或接口（如 /backup_2026.zip、/.env.bak）。以 * 结尾表示前缀
	Paths []string `yaml:"paths"`
	// Tokens 是放在诱饵文件内容中的线索（URL 路径、域名、接口密钥片段）：只有读过诱饵的人才知道，
	// 之后任何地址使用它都与读取诱饵的地址关联为同一攻击者
	Tokens []string `yaml:"tokens"`
	// Accounts 是诱饵账号：不分配给任何人，写在诱饵文件或内存凭证中；任何登录尝试都说明凭证已被窃取
	Accounts []string `yaml:"accounts"`
	// Hosts 是蜜罐地址（IP、网段，可写 地址:端口）：没有业务，任何连接都是扫描或横向移动
	Hosts []string `yaml:"hosts"`
	// File 保存页面维护的诱饵与命中记录，默认与状态快照放在同一目录（deception.json）
	File string `yaml:"file"`
}

type SyslogConfig struct {
	Enabled bool   `yaml:"enabled" json:"enabled"`
	UDP     string `yaml:"udp" json:"udp"`
	TCP     string `yaml:"tcp" json:"tcp"`
	// TLS 为 syslog over TLS（RFC 5425，通常 :6514）监听地址；需同时配置 tls_cert / tls_key。
	// 配置 tls_client_ca 时要求发送端出示该 CA 签发的客户端证书（双向认证），防止伪造发送端。
	TLS         string `yaml:"tls" json:"tls"`
	TLSCert     string `yaml:"tls_cert" json:"-"`
	TLSKey      string `yaml:"tls_key" json:"-"`
	TLSClientCA string `yaml:"tls_client_ca" json:"-"`
	// Allowlist 开启发送端白名单：只接收已登记（允许）的发送端的日志。也可在界面中开启；配置为 true 时界面中不能关闭。
	Allowlist bool `yaml:"allowlist" json:"allowlist"`
	// Senders 是配置文件中登记的发送端（界面中只读展示），可按 IP 或网段登记名称、分组与断流告警阈值。
	Senders []SyslogSender `yaml:"senders" json:"-"`
	// RateLimit 为单个发送端每秒最多接收的日志条数（0 不限制），防止异常设备或伪造流量挤占处理能力。
	RateLimit int `yaml:"rate_limit" json:"rate_limit"`
	// SendersFile 保存界面登记的发送端与发送端统计，默认与状态快照放在同一目录（syslog-senders.json）。
	SendersFile string `yaml:"senders_file" json:"-"`
}

// SyslogSender 是一个登记的 syslog 发送端（设备）。
type SyslogSender struct {
	CIDR    string `yaml:"cidr"`    // IP 或网段
	Name    string `yaml:"name"`    // 设备名称，例如“核心防火墙”
	Group   string `yaml:"group"`   // 分组，例如“防火墙”“WAF”“服务器”
	Action  string `yaml:"action"`  // allow（默认）/ block
	Silence string `yaml:"silence"` // 断流告警阈值，例如 10m；off 关闭；为空使用 alert.source_silence
	Note    string `yaml:"note"`
}

type RealIPConfig struct {
	// Header: x_forwarded_for | x_real_ip | none（兼容旧配置；设置 Headers 时以 Headers 为准）
	Header string `yaml:"header"`
	// Headers 按优先级依次尝试的客户端地址头：cf_connecting_ip / true_client_ip / ali_cdn_real_ip /
	// x_client_ip / x_real_ip / x_forwarded_for / forwarded（RFC 7239）
	Headers        []string `yaml:"headers"`
	TrustedProxies []string `yaml:"trusted_proxies"`
	// TrustedPresets 内置的可信代理网段，例如 cloudflare
	TrustedPresets []string `yaml:"trusted_presets"`
	// CDNOnly 表示站点只应通过 CDN/负载均衡访问：来自非可信代理的公网直连会被标记为“绕过 CDN 直连源站”
	CDNOnly bool `yaml:"cdn_only"`
	// AutoLearn 自动识别反向代理（默认开启）：内网 / 本机地址持续携带 X-Forwarded-For 且其中出现大量不同的公网客户端时，
	// 按可信代理还原真实客户端；公网地址只提示（可能是未配置的 CDN 节点），不自动信任。
	AutoLearn *bool `yaml:"auto_learn"`
}

// AutoOn 返回是否自动识别反向代理（未配置时默认开启）。
func (c RealIPConfig) AutoOn() bool { return c.AutoLearn == nil || *c.AutoLearn }

type GeoConfig struct {
	IP2RegionV4 string       `yaml:"ip2region_v4"`
	IP2RegionV6 string       `yaml:"ip2region_v6"`
	MaxMindCity string       `yaml:"maxmind_city"`
	MaxMindASN  string       `yaml:"maxmind_asn"`
	Online      OnlineConfig `yaml:"online"`
	ReverseDNS  bool         `yaml:"reverse_dns"`
	CacheSize   int          `yaml:"cache_size"`
	EnrichLevel string       `yaml:"enrich_level"` // 达到该威胁等级的 IP 才做在线/rDNS 深度溯源
	// ReloadInterval 定期检查离线定位库文件是否更新（替换 xdb / mmdb 后无需重启），0 表示关闭
	ReloadInterval time.Duration `yaml:"reload_interval"`
	// Custom 自定义网段位置：内网办公区、分支机构、合作方出口等，优先级高于所有定位库
	Custom []CustomLocation `yaml:"custom"`
	// Intranet 内网网段：RFC1918 之外的内部地址段。典型场景是企业把 172.168.100.0/24、172.168.200.0/24
	// 这类**已被分配为公网**的地址段用在内网（RFC1918 只覆盖 172.16 ~ 172.31），定位库会把它们解析成
	// 美国等境外归属地。列入此处后按内网呈现，不查询任何定位库，也不会出现在境外攻击地图上。
	// 支持 IP 或 CIDR，例如 "172.168.0.0/16"、"172.168.100.0/24"。
	Intranet []string `yaml:"intranet"`
	// DetectLocalNetworks 启动时自动把本机网卡所在网段加入内网网段（默认开启）。部署在内网主机上时
	// 可自动覆盖本机所在网段；服务器网卡位于公网段时建议关闭，避免把该段真实攻击者误判为内网。
	DetectLocalNetworks *bool `yaml:"detect_local_networks"`
}

// AutoDetectIntranet 返回是否自动探测本机网卡网段（默认开启）。
func (g GeoConfig) AutoDetectIntranet() bool {
	return g.DetectLocalNetworks == nil || *g.DetectLocalNetworks
}

// ExposureConfig 是对外发布服务（DNAT 端口映射）清单：用于判断防火墙日志里的端口探测
// 是否真的打到了对外开放的服务。
//
// 互联网背景扫描会持续探测 1433、6379、3389 等端口，防火墙通常只是按默认策略记录并放行；
// 若该端口并没有做 DNAT 映射，探测必然无法到达任何服务，把这些日志逐条记成高危告警
// 只会淹没有效信号。开启本项后，目标为公网、端口未列入清单的探测类命中只打标签、不产生告警。
type ExposureConfig struct {
	Enabled bool `yaml:"enabled"`
	// AllowedPorts 兜底白名单：拿不到精确 NAT 表时（例如由云负载均衡 / 上级防火墙转发），
	// 这些端口在所有公网地址上均视为已发布。0 表示不启用。
	AllowedPorts []int `yaml:"allowed_ports"`
	// Services 精确映射：公网 IP:端口 → 内网 IP:端口。public_ip 留空表示任意公网地址，
	// public_port 留空表示该地址的全部端口。
	Services []ExposureService `yaml:"services"`
	// Suggest 候选映射建议：从防火墙日志中「外部来源访问公网地址端口且被放行」的连接反推
	// 可能已发布的服务。只生成建议，不改变任何检测行为；确认后手工写入 services 才生效。
	Suggest ExposureSuggest `yaml:"suggest"`
	// ReachCheck 按防火墙日志自身记录的会话证据（安全域、DNAT 后地址、应答包数）判断放行的探测是否真的到达了服务：
	// 证据表明没有到达（例如 untrust → untrust 被出站策略放行、会话结束时目标无应答）的端口探测只打标签。
	// 不依赖手工清单，默认开启；设为 false 恢复为只按 enabled / services 判断。
	ReachCheck *bool `yaml:"reach_check"`
	// DevicePorts 是防火墙自身对外提供服务的端口，在内置的管理 / VPN 端口（SSH、Telnet、HTTP(S)、SNMP、IKE、L2TP、SSL VPN 等）之外追加，
	// 例如改过端口的 SSL VPN。打到防火墙自身（local 安全域）其他端口的探测视为未到达任何服务。
	DevicePorts []int `yaml:"device_ports"`
}

// ReachOn 返回是否按会话证据判断探测是否到达服务（未配置时默认开启）。
func (c ExposureConfig) ReachOn() bool { return c.ReachCheck == nil || *c.ReachCheck }

// ExposureSuggest 是候选映射的统计口径。
type ExposureSuggest struct {
	// Enabled 默认开启；设为 false 可关闭统计（不记录任何候选）。
	Enabled *bool `yaml:"enabled"`
	// MinAllows 为同一「公网 IP:端口」累计放行次数阈值。
	MinAllows int `yaml:"min_allows"`
	// MinSources 为不同外部来源数阈值：真实对外服务的客户端来源多，随机探测的来源少。
	MinSources int `yaml:"min_sources"`
}

// On 返回是否启用候选建议（未配置时默认开启）。
func (s ExposureSuggest) On() bool { return s.Enabled == nil || *s.Enabled }

// ExposureService 是一条 DNAT 端口映射。
type ExposureService struct {
	PublicIP    string `yaml:"public_ip" json:"public_ip"`
	PublicPort  int    `yaml:"public_port" json:"public_port"`
	PrivateIP   string `yaml:"private_ip" json:"private_ip,omitempty"`
	PrivatePort int    `yaml:"private_port" json:"private_port,omitempty"`
	Proto       string `yaml:"proto" json:"proto,omitempty"` // tcp / udp / any（默认 any）
	Name        string `yaml:"name" json:"name,omitempty"`
}

// CustomLocation 是一个自定义网段的位置信息；未填写经纬度时按省市名称换算区划中心。
type CustomLocation struct {
	CIDR        string  `yaml:"cidr"`
	Name        string  `yaml:"name"` // 网段名称，如“北京总部办公网”
	Country     string  `yaml:"country"`
	CountryCode string  `yaml:"country_code"`
	Province    string  `yaml:"province"`
	City        string  `yaml:"city"`
	ISP         string  `yaml:"isp"`
	Lat         float64 `yaml:"lat"`
	Lon         float64 `yaml:"lon"`
}

type OnlineConfig struct {
	Enabled bool   `yaml:"enabled"`
	URL     string `yaml:"url"` // ip-api 兼容的批量接口
	Lang    string `yaml:"lang"`
	RDAP    bool   `yaml:"rdap"` // 允许在 IP 详情中按需查询 RDAP/WHOIS
}

type IntelConfig struct {
	Blocklists []BlocklistConfig `yaml:"blocklists"`
	TorExitURL string            `yaml:"tor_exit_url"` // 为空则不拉取
	// Feeds 在线情报源：STIX / TAXII 2.1 / MISP / 文本列表
	Feeds []IntelFeedConfig `yaml:"feeds"`
	// DomainAllowlist 本单位的域名：域名情报中等于或位于其下的条目不生效（情报源误把自家域名列进来时不会误报）
	DomainAllowlist []string `yaml:"domain_allowlist"`
}

type BlocklistConfig struct {
	Name string `yaml:"name"`
	Path string `yaml:"path"`
	// Kind 情报类别：c2 / malware / phishing / mining / attacker，为空表示通用黑名单
	Kind string `yaml:"kind"`
}

type DetectConfig struct {
	RulesFile string `yaml:"rules_file"`
	// RulePackKeys 信任的规则包公钥（base64），为空时不能安装规则包
	RulePackKeys []string `yaml:"rule_pack_keys"`
	// Whitelist 全局白名单：IP、网段、地址范围（a-b）或 IPv4 通配（10.1.*.*），IPv4 / IPv6、内网与公网均可；与页面登记的合并生效
	Whitelist       []string   `yaml:"whitelist"`
	SuccessMinBytes int64      `yaml:"success_min_bytes"`
	AlertsPerRule   int        `yaml:"alerts_per_rule"` // 同一 IP 同一规则在节流窗口内最多生成的告警数
	Thresholds      Thresholds `yaml:"thresholds"`
}

type Thresholds struct {
	WebWindow     time.Duration `yaml:"web_window"`
	CCRequests    int           `yaml:"cc_requests"`
	Scan404       int           `yaml:"scan_404"`
	ScanPaths     int           `yaml:"scan_paths"`
	BruteLogin    int           `yaml:"brute_login"`
	Server5xx     int           `yaml:"server_5xx"`
	FwWindow      time.Duration `yaml:"fw_window"`
	PortScanPorts int           `yaml:"port_scan_ports"`
	HostSweep     int           `yaml:"host_sweep"`
	BruteConns    int           `yaml:"brute_conns"`
	FloodEvents   int           `yaml:"flood_events"`
	// 分布式暴力破解（撞库）：窗口内同一登录接口的失败登录次数与来源数同时达到阈值
	DistWindow      time.Duration `yaml:"dist_window"`
	DistBruteLogins int           `yaml:"dist_brute_logins"`
	DistBruteIPs    int           `yaml:"dist_brute_ips"`
	// 接口遍历 / 批量爬取：窗口内同一来源对同一接口请求的不同 ID 数达到阈值
	EnumWindow time.Duration `yaml:"enum_window"`
	EnumIDs    int           `yaml:"enum_ids"`
	// 周期性外连（疑似 C2 心跳）：内网主机按固定间隔连接同一外部地址的次数达到阈值
	BeaconConns int `yaml:"beacon_conns"`
	// 主机认证日志（SSH / RDP / VPN …）：窗口（fw_window）内同一来源登录失败次数、尝试的不同账号数达到阈值
	AuthFailures int `yaml:"auth_failures"`
	AuthUsers    int `yaml:"auth_users"`
	// DNS：窗口（fw_window）内同一主机的 NXDOMAIN 查询数、向同一主域名查询的不同子域名数达到阈值
	DNSNXDomain   int `yaml:"dns_nxdomain"`
	DNSSubdomains int `yaml:"dns_subdomains"`
	// 慢请求 / 超时攻击：窗口内同一来源收到网关超时（504 / 408）或耗时超过 slow_request 的响应达到该次数，
	// 且明显多于同一站点的其他访客。慢速攻击每个请求都要占用后端很久，频率低，按 web_window 统计发现不了
	TimeoutWindow   time.Duration `yaml:"timeout_window"`
	TimeoutRequests int           `yaml:"timeout_requests"`
	SlowRequest     time.Duration `yaml:"slow_request"` // 日志记录了请求耗时（nginx $request_time）时生效
	// 分布式 CC：web_window 内站点请求量达到 dist_cc_requests 且为平时的 5 倍以上，一半以上集中在同一路径，
	// 且至少 dist_cc_ips 个来源各请求该路径 dist_cc_ip_requests 次以上（占其请求的大部分）
	DistCCRequests   int `yaml:"dist_cc_requests"`
	DistCCIPs        int `yaml:"dist_cc_ips"`
	DistCCIPRequests int `yaml:"dist_cc_ip_requests"`
	// 多源 DDoS：fw_window 内同一目的地址与端口的防火墙事件达到 ddos_events 且为平时的 5 倍以上，来自 ddos_sources 个以上来源
	DDoSEvents  int `yaml:"ddos_events"`
	DDoSSources int `yaml:"ddos_sources"`
	// 数据外传：exfil_window 内内网主机外发的字节数达到 exfil_bytes 且为平时的 10 倍以上（平时没有足够记录时只看 exfil_bytes 的 4 倍）
	ExfilWindow time.Duration `yaml:"exfil_window"`
	ExfilBytes  int64         `yaml:"exfil_bytes"`
	// 单来源下载量突增：download_window 内同一外部来源从动态接口、文件下载的响应字节数达到 download_bytes
	DownloadWindow time.Duration `yaml:"download_window"`
	DownloadBytes  int64         `yaml:"download_bytes"`
	// 带宽型 DDoS：同一目的地址 1 分钟内的入向流量达到 ddos_bps（比特每秒）或 ddos_pps（包每秒），且为平时的 10 倍以上
	// （流量日志、带字节数的会话日志；平时没有足够记录时只看阈值）
	DDoSBps int64 `yaml:"ddos_bps"`
	DDoSPps int64 `yaml:"ddos_pps"`
}

type AlertConfig struct {
	// BaseURL 为大屏的访问地址（如 http://10.0.0.5:8080），设置后告警消息附带“查看溯源详情”链接
	BaseURL string `yaml:"base_url"`
	// DedupWindow 同一 IP、同一规则、同一研判结果的告警在该时间内只推送一次
	DedupWindow time.Duration `yaml:"dedup_window"`
	// RobotsFile 保存在界面中添加的机器人；为空时放在 storage.snapshot 所在目录（alert-robots.json）
	RobotsFile string          `yaml:"robots_file"`
	Webhooks   []WebhookConfig `yaml:"webhooks"`
	// ReportTime 每日安全日报的推送时间（HH:MM，按 timezone），推送给勾选了“接收日报”的机器人；off 表示关闭
	ReportTime string `yaml:"report_time"`
	// SourceSilence 为数据源断流告警的默认阈值（文件数据源、syslog 监听与登记的发送端）：超过该时间没有收到日志即推送告警，
	// 恢复后再推送一次；off 关闭。单个数据源 / 发送端可单独设置 silence。
	SourceSilence string `yaml:"source_silence"`
}

// WebhookConfig 是配置文件中的告警推送机器人。
type WebhookConfig struct {
	Name   string `yaml:"name"`
	URL    string `yaml:"url"`
	Type   string `yaml:"type"`   // dingtalk | wecom | feishu | generic
	Secret string `yaml:"secret"` // 钉钉 / 飞书机器人安全设置为“加签”时的密钥
	// Levels 推送的告警等级，可多选：medium（中危）/ high（高危）/ critical（严重）
	Levels []string `yaml:"levels"`
	// MinSeverity 兼容旧配置：推送不低于该等级的告警（设置了 levels 时忽略）
	MinSeverity string `yaml:"min_severity"`
	Disabled    bool   `yaml:"disabled"`
	// Report 接收每日安全日报（推送时间见 alert.report_time）
	Report bool `yaml:"report"`
	// Mode 推送方式：incident（按事件，默认）/ alert（每条告警，通用 Webhook 的默认值）
	Mode string `yaml:"mode"`
}

// AuditConfig 是防篡改审计链：登录与操作记录按月写入哈希链文件。
type AuditConfig struct {
	Dir           string `yaml:"dir"`            // 为空时放在 storage.snapshot 所在目录下的 audit（未配置快照时为 data/audit）
	RetentionDays int    `yaml:"retention_days"` // 留存天数，默认 180；0 表示永久保留
}

// RawLogConfig 是原始日志留存：解析后的日志按小时压缩存放在本地，支持按时间、IP、关键字检索与取证导出，
// 并以哈希链清单防篡改。《网络安全法》要求网络日志留存不少于六个月，默认留存 180 天。
type RawLogConfig struct {
	Enabled bool `yaml:"enabled"`
	// Dir 为留存目录；为空时放在 storage.snapshot 所在目录下的 rawlog
	Dir           string  `yaml:"dir"`
	RetentionDays int     `yaml:"retention_days"` // 留存天数，默认 180；0 表示不按时间清理
	MaxSizeGB     float64 `yaml:"max_size_gb"`    // 总容量上限（GB），超过时从最早的日期开始清理；0 表示不限制
	AttacksOnly   bool    `yaml:"attacks_only"`   // 只留存命中攻击规则的事件（节省空间，但无法回溯正常访问）
}

// ArchiveConfig 是可选的告警归档：配置 PostgreSQL 后，告警异步批量写入按月分区的表，长期留存并可按时间 / IP / 规则查询。
// 不配置时不启用，部署仍无任何外部依赖。
type ArchiveConfig struct {
	// DSN 例如 postgres://netsa:密码@127.0.0.1:5432/netsa?sslmode=disable；为空表示不启用。
	// 建议通过环境变量 NETSA_ARCHIVE_DSN 提供，避免密码写入配置文件。
	DSN string `yaml:"dsn"`
	// RetentionYears 按年设置的保留周期：0（默认）表示永久保留；N 表示至少保留最近 N 年，更早的月分区整表删除
	// （按月分区，实际保留 N 年加不足一个月，满足《网络安全法》日志留存不少于六个月的要求）
	RetentionYears int           `yaml:"retention_years"`
	BatchSize      int           `yaml:"batch_size"`     // 每批写入条数（默认 1000）
	FlushInterval  time.Duration `yaml:"flush_interval"` // 未满一批时的最长等待时间（默认 2s）
	QueueSize      int           `yaml:"queue_size"`     // 待写入队列容量（默认 100000），数据库不可用时在此缓冲
	// 可选 ClickHouse 亿级列式冷热分层归档（原生 HTTP JSONEachRow 零重型驱动依赖）
	ClickHouseURL           string `yaml:"clickhouse_url"`
	ClickHouseDB            string `yaml:"clickhouse_db"`
	ClickHouseUser          string `yaml:"clickhouse_user"`
	ClickHousePasswordEnv   string `yaml:"clickhouse_password_env"`
	ClickHouseRetentionDays int    `yaml:"clickhouse_retention_days"`
}

// AIGatewayConfig 配置内联 AI 安全防火墙与 MCP 运行时护栏代理（可随 serve 内置运行，也可用 `netsa ai-gateway` 独立运行）。
type AIGatewayConfig struct {
	Enabled           bool                `yaml:"enabled" json:"enabled"`
	Listen            string              `yaml:"listen" json:"listen"`
	Mode              string              `yaml:"mode" json:"mode"` // observe | redact | block
	DefaultUpstream   string              `yaml:"default_upstream" json:"default_upstream"`
	DefaultProvider   string              `yaml:"default_provider" json:"default_provider"`
	Upstreams         []AIGatewayUpstream `yaml:"upstreams" json:"upstreams"`
	AllowedModels     []string            `yaml:"allowed_models" json:"allowed_models"`
	BlockedModels     []string            `yaml:"blocked_models" json:"blocked_models"`
	BlockPromptInject *bool               `yaml:"block_prompt_inject" json:"block_prompt_inject,omitempty"`
	BlockSecretLeak   *bool               `yaml:"block_secret_leak" json:"block_secret_leak,omitempty"`
	RedactPII         *bool               `yaml:"redact_pii" json:"redact_pii,omitempty"`
	BlockMCPDangerous *bool               `yaml:"block_mcp_dangerous" json:"block_mcp_dangerous,omitempty"`
	MCPBlockedTools   []string            `yaml:"mcp_blocked_tools" json:"mcp_blocked_tools"`
	InspectOutput     *bool               `yaml:"inspect_output" json:"inspect_output,omitempty"`
	SemanticEnabled   *bool               `yaml:"semantic_enabled" json:"semantic_enabled,omitempty"`
	SemanticGuardURL  string              `yaml:"semantic_guard_url" json:"semantic_guard_url,omitempty"`
	MaxRPM            int                 `yaml:"max_rpm" json:"max_rpm"`
	MaxTokensPerHour  int64               `yaml:"max_tokens_per_hour" json:"max_tokens_per_hour"`
	MaxSessionTurns   int                 `yaml:"max_session_turns" json:"max_session_turns"`
	StateFile         string              `yaml:"state_file" json:"-"`
}

// AIGatewayUpstream 定义一条内联 AI 网关上游路由（支持多云大模型与 MCP Server）。
type AIGatewayUpstream struct {
	Name      string `yaml:"name" json:"name"`
	Prefix    string `yaml:"prefix" json:"prefix"`         // 如 /openai、/dashscope、/ollama、/mcp
	Target    string `yaml:"target" json:"target"`         // 如 https://dashscope.aliyuncs.com/compatible-mode
	Provider  string `yaml:"provider" json:"provider"`     // 如 openai / anthropic / aliyun-bailian / vllm / ollama / mcp
	APIKeyEnv string `yaml:"api_key_env" json:"-"`         // 仅允许配置文件从环境变量注入，绝不经 HTTP 传入
	StripPath bool   `yaml:"strip_path" json:"strip_path"` // 转发前剥离 Prefix
}

type StorageConfig struct {
	// BackupDir 定时备份的目录，为空表示不启用（也可以用 netsa backup 手动备份）
	BackupDir string `yaml:"backup_dir"`
	// BackupInterval 定时备份的间隔（默认 24h）
	BackupInterval time.Duration `yaml:"backup_interval"`
	// BackupKeep 保留最近几个定时备份（默认 7）
	BackupKeep int           `yaml:"backup_keep"`
	Snapshot   string        `yaml:"snapshot"`
	Interval   time.Duration `yaml:"interval"`
	MaxIPs     int           `yaml:"max_ips"`
	MaxAlerts  int           `yaml:"max_alerts"`
	Retention  time.Duration `yaml:"retention"` // 时间序列保留时长
}

// Default 返回带默认值的配置。
func Default() *Config {
	return &Config{
		Server: ServerConfig{Listen: ":8080"},
		Home:   HomeConfig{Name: "数据中心", Lat: 31.23, Lon: 121.47},
		Syslog: SyslogConfig{UDP: ":5514", TCP: ":5514"},
		RealIP: RealIPConfig{
			Header: "x_forwarded_for",
			TrustedProxies: []string{
				"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
			},
		},
		Geo: GeoConfig{
			IP2RegionV4:    "data/ip2region_v4.xdb",
			IP2RegionV6:    "data/ip2region_v6.xdb",
			MaxMindCity:    "data/GeoLite2-City.mmdb",
			MaxMindASN:     "data/GeoLite2-ASN.mmdb",
			CacheSize:      200000,
			ReloadInterval: 10 * time.Minute,
			EnrichLevel:    "low",
			ReverseDNS:     true,
			Online: OnlineConfig{
				URL:  "http://ip-api.com/batch",
				Lang: "zh-CN",
				RDAP: true,
			},
		},
		Detect: DetectConfig{
			SuccessMinBytes: 1,
			AlertsPerRule:   5,
			Thresholds: Thresholds{
				WebWindow:       time.Minute,
				CCRequests:      600,
				Scan404:         40,
				ScanPaths:       30,
				BruteLogin:      15,
				Server5xx:       30,
				FwWindow:        5 * time.Minute,
				PortScanPorts:   20,
				HostSweep:       20,
				BruteConns:      30,
				FloodEvents:     5000,
				DistWindow:      10 * time.Minute,
				DistBruteLogins: 100,
				DistBruteIPs:    20,
				EnumWindow:      10 * time.Minute,
				EnumIDs:         300,
				BeaconConns:     8,
				AuthFailures:    10,
				AuthUsers:       5,
				DNSNXDomain:     60,
				DNSSubdomains:   150,
				TimeoutWindow:   10 * time.Minute,
				TimeoutRequests: 20,
				SlowRequest:     10 * time.Second,
				// 分布式 CC 与多源 DDoS
				DistCCRequests:   3000,
				DistCCIPs:        20,
				DistCCIPRequests: 30,
				DDoSEvents:       20000,
				DDoSSources:      200,
				// 数据窃取
				ExfilWindow:    10 * time.Minute,
				ExfilBytes:     1 << 30,
				DownloadWindow: 10 * time.Minute,
				DownloadBytes:  512 << 20,
				// 带宽型 DDoS
				DDoSBps: 1_000_000_000,
				DDoSPps: 300_000,
			},
		},
		RawLog: RawLogConfig{RetentionDays: 180},
		Audit:  AuditConfig{RetentionDays: 180},
		Report: ReportConfig{Weekly: "mon 09:00", Monthly: "1 09:00"},
		Alert:  AlertConfig{DedupWindow: 10 * time.Minute, ReportTime: "09:00", SourceSilence: "30m"},
		Storage: StorageConfig{
			Interval:  time.Minute,
			MaxIPs:    200000,
			MaxAlerts: 20000,
			Retention: 7 * 24 * time.Hour,
		},
	}
}

// Load 读取配置文件；path 为空时返回默认配置。
func Load(path string) (*Config, error) {
	cfg := Default()
	if path == "" {
		return cfg, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取配置失败: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true) // 拼写错误的配置项直接报错，避免静默失效
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("解析配置 %s 失败: %w", path, err)
	}
	cfg.fill()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("配置 %s 无效: %w", path, err)
	}
	return cfg, nil
}

// Location 返回日志时区。
func (c *Config) Location() (*time.Location, error) {
	if c.Timezone == "" {
		return time.Local, nil
	}
	return time.LoadLocation(c.Timezone)
}

// Validate 检查配置的合法性。
func (c *Config) Validate() error {
	if _, err := c.Location(); err != nil {
		return fmt.Errorf("timezone %q 无效: %w", c.Timezone, err)
	}
	switch c.TimeCorrection {
	case "", "auto", "off":
	default:
		return fmt.Errorf("time_correction 只能为 auto 或 off: %q", c.TimeCorrection)
	}
	if err := c.Learn.validate(); err != nil {
		return err
	}
	if err := c.validateIntegrations(); err != nil {
		return err
	}
	if err := c.AI.validate(); err != nil {
		return err
	}
	if err := c.AIUse.validate(); err != nil {
		return err
	}
	for i, cl := range c.Geo.Custom {
		if _, err := netip.ParsePrefix(strings.TrimSpace(cl.CIDR)); err != nil {
			if _, err2 := netip.ParseAddr(strings.TrimSpace(cl.CIDR)); err2 != nil {
				return fmt.Errorf("geo.custom[%d] 的 cidr %q 无效", i, cl.CIDR)
			}
		}
		if cl.Name == "" {
			return fmt.Errorf("geo.custom[%d] 缺少 name", i)
		}
	}
	if c.Home.Lat < -90 || c.Home.Lat > 90 || c.Home.Lon < -180 || c.Home.Lon > 180 {
		return fmt.Errorf("home 经纬度超出范围")
	}
	for i, n := range c.Geo.Intranet {
		if _, err := ParseNetwork(n); err != nil {
			return fmt.Errorf("geo.intranet[%d]: %w", i, err)
		}
	}
	if err := c.validateExposure(); err != nil {
		return err
	}
	for i, w := range c.Detect.Whitelist {
		if _, err := whitelist.Parse(w); err != nil {
			return fmt.Errorf("detect.whitelist[%d]: %w", i, err)
		}
	}
	if (c.Server.Username == "") != (c.Server.Password == "") {
		return fmt.Errorf("server.username 与 server.password 需同时设置")
	}
	if (c.Server.DemoUser == "") != (c.Server.DemoPassword == "") {
		return fmt.Errorf("server.demo_user 与 server.demo_password 需同时设置")
	}
	if c.Server.DemoUser != "" && c.Server.DemoUser == c.Server.Username {
		return fmt.Errorf("server.demo_user 不能与 server.username 相同：演示账号是只读的")
	}
	if c.Server.DemoLogin {
		user, pass, key := c.Server.Username, c.Server.Password, "server.password"
		if c.Server.DemoUser != "" {
			user, pass, key = c.Server.DemoUser, c.Server.DemoPassword, "server.demo_password"
		}
		if user == "" {
			return fmt.Errorf("server.demo_login 需要设置 server.demo_user 与 server.demo_password（推荐，只读），或 server.username 与 server.password（登录页显示的就是这个账号）")
		}
		if strings.HasPrefix(pass, "pbkdf2-sha256$") {
			return fmt.Errorf("server.demo_login 需要明文的 %s：哈希无法在登录页显示", key)
		}
	}
	if t := strings.TrimSpace(c.Alert.ReportTime); t != "" && t != "off" {
		tt, err := time.Parse("15:04", t)
		if err != nil {
			return fmt.Errorf("alert.report_time 格式应为 HH:MM（如 09:00），或 off 关闭日报: %q", t)
		}
		c.Alert.ReportTime = tt.Format("15:04") // 规范为两位小时：9:00 → 09:00，调度按 HH:MM 比较
	}
	for _, n := range c.Server.AllowNetworks {
		if _, err := ParseNetwork(n); err != nil {
			return fmt.Errorf("server.allow_networks: %w", err)
		}
	}
	if a := c.Archive; a.BatchSize > 10000 || a.QueueSize > 5000000 || a.RetentionYears < 0 || a.RetentionYears > 100 {
		return fmt.Errorf("archive 配置超出范围：batch_size ≤ 10000、queue_size ≤ 5000000、retention_years 为 0（永久保留）~ 100")
	}
	if d := c.Archive.DSN; d != "" && !strings.HasPrefix(d, "postgres://") && !strings.HasPrefix(d, "postgresql://") && !strings.Contains(d, "=") {
		return fmt.Errorf("archive.dsn 格式无效，应形如 postgres://用户:密码@主机:5432/库名?sslmode=disable")
	}
	if err := c.validateReport(); err != nil {
		return err
	}
	if c.Audit.RetentionDays < 0 || c.Audit.RetentionDays > 3650 {
		return fmt.Errorf("audit.retention_days 应为 0（永久）至 3650")
	}
	if r := c.RawLog; r.RetentionDays < 0 || r.RetentionDays > 3650 || r.MaxSizeGB < 0 {
		return fmt.Errorf("rawlog 配置超出范围：retention_days 为 0 至 3650，max_size_gb 不能为负数")
	}
	if err := c.validateSyslog(); err != nil {
		return err
	}
	if err := c.validateQueues(); err != nil {
		return err
	}
	if _, err := ParseSilence(c.Alert.SourceSilence, 0); err != nil {
		return fmt.Errorf("alert.source_silence: %w", err)
	}
	if (c.Server.TLSCert == "") != (c.Server.TLSKey == "") {
		return fmt.Errorf("server.tls_cert 与 server.tls_key 需同时设置")
	}
	if c.Server.SessionTTL < 0 || (c.Server.SessionTTL > 0 && c.Server.SessionTTL < 5*time.Minute) {
		return fmt.Errorf("server.session_ttl 不能小于 5 分钟")
	}
	names := map[string]bool{}
	discover := ""
	for i, s := range c.Sources {
		if len(s.Paths) == 0 && len(s.Discover) == 0 {
			return fmt.Errorf("sources[%d] 未配置 paths（或用 discover 自动寻找网站日志）", i)
		}
		if len(s.Discover) > 0 {
			if discover != "" {
				return fmt.Errorf("sources[%d]: discover 只能在一个数据源中使用（已在 %s 中使用），需要的面板写在同一个列表里", i, discover)
			}
			discover = s.Name
			if _, err := DiscoverKinds(s.Discover); err != nil {
				return fmt.Errorf("sources[%d].discover: %w", i, err)
			}
		} else if s.DiscoverRoot != "" {
			return fmt.Errorf("sources[%d]: discover_root 需要与 discover 一起使用", i)
		}
		if names[s.Name] {
			return fmt.Errorf("数据源名称重复: %s", s.Name)
		}
		names[s.Name] = true
		if _, err := ParseSilence(s.Silence, 0); err != nil {
			return fmt.Errorf("sources[%d].silence: %w", i, err)
		}
		if err := validateSourcePaths(i, s); err != nil {
			return err
		}
	}
	switch c.RealIP.Header {
	case "", "x_forwarded_for", "x_real_ip", "none":
	default:
		return fmt.Errorf("real_ip.header 只能是 x_forwarded_for / x_real_ip / none")
	}
	for _, h := range c.RealIP.Headers {
		switch strings.ToLower(strings.ReplaceAll(h, "-", "_")) {
		case "cf_connecting_ip", "true_client_ip", "ali_cdn_real_ip", "x_client_ip", "x_real_ip", "x_forwarded_for", "forwarded":
		default:
			return fmt.Errorf("real_ip.headers 不支持 %q", h)
		}
	}
	for _, p := range c.RealIP.TrustedPresets {
		if strings.ToLower(p) != "cloudflare" {
			return fmt.Errorf("real_ip.trusted_presets 不支持 %q（可选: cloudflare）", p)
		}
	}
	if b := c.Alert.BaseURL; b != "" {
		if u, err := url.Parse(b); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("alert.base_url 必须是 http(s) 地址: %q", b)
		}
	}
	for i, w := range c.Alert.Webhooks {
		name := w.Name
		if name == "" {
			name = fmt.Sprintf("#%d", i+1)
		}
		switch strings.ToLower(w.Type) {
		case "", "generic", "dingtalk", "wecom", "wechat", "feishu", "lark":
		default:
			return fmt.Errorf("alert.webhooks %s 的 type 不支持: %s（可选 dingtalk / wecom / feishu / generic）", name, w.Type)
		}
		if u, err := url.Parse(w.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("alert.webhooks %s 的 url 无效", name)
		}
		for _, l := range w.Levels {
			switch strings.ToLower(l) {
			case "medium", "high", "critical":
			default:
				return fmt.Errorf("alert.webhooks %s 的 levels 不支持 %q（可选 medium / high / critical）", name, l)
			}
		}
		if w.MinSeverity != "" {
			switch strings.ToLower(w.MinSeverity) {
			case "low", "medium", "high", "critical":
			default:
				return fmt.Errorf("alert.webhooks %s 的 min_severity 不支持 %q", name, w.MinSeverity)
			}
		}
	}
	return nil
}

// fill 为 YAML 中显式置零的关键字段补默认值，避免出现 0 阈值。
func (c *Config) fill() {
	d := Default()
	t, dt := &c.Detect.Thresholds, d.Detect.Thresholds
	if t.WebWindow <= 0 {
		t.WebWindow = dt.WebWindow
	}
	if t.FwWindow <= 0 {
		t.FwWindow = dt.FwWindow
	}
	if t.DistWindow <= 0 {
		t.DistWindow = dt.DistWindow
	}
	if t.EnumWindow <= 0 {
		t.EnumWindow = dt.EnumWindow
	}
	if t.TimeoutWindow <= 0 {
		t.TimeoutWindow = dt.TimeoutWindow
	}
	if t.SlowRequest <= 0 {
		t.SlowRequest = dt.SlowRequest
	}
	if t.ExfilWindow <= 0 {
		t.ExfilWindow = dt.ExfilWindow
	}
	if t.ExfilBytes <= 0 {
		t.ExfilBytes = dt.ExfilBytes
	}
	if t.DownloadWindow <= 0 {
		t.DownloadWindow = dt.DownloadWindow
	}
	if t.DownloadBytes <= 0 {
		t.DownloadBytes = dt.DownloadBytes
	}
	if t.DDoSBps <= 0 {
		t.DDoSBps = dt.DDoSBps
	}
	if t.DDoSPps <= 0 {
		t.DDoSPps = dt.DDoSPps
	}
	for _, p := range []struct {
		v   *int
		def int
	}{
		{&t.CCRequests, dt.CCRequests}, {&t.Scan404, dt.Scan404}, {&t.ScanPaths, dt.ScanPaths},
		{&t.BruteLogin, dt.BruteLogin}, {&t.Server5xx, dt.Server5xx}, {&t.PortScanPorts, dt.PortScanPorts},
		{&t.HostSweep, dt.HostSweep}, {&t.BruteConns, dt.BruteConns}, {&t.FloodEvents, dt.FloodEvents},
		{&t.DistBruteLogins, dt.DistBruteLogins}, {&t.DistBruteIPs, dt.DistBruteIPs}, {&t.EnumIDs, dt.EnumIDs}, {&t.BeaconConns, dt.BeaconConns},
		{&t.AuthFailures, dt.AuthFailures}, {&t.AuthUsers, dt.AuthUsers}, {&t.DNSNXDomain, dt.DNSNXDomain}, {&t.DNSSubdomains, dt.DNSSubdomains},
		{&t.TimeoutRequests, dt.TimeoutRequests},
		{&t.DistCCRequests, dt.DistCCRequests}, {&t.DistCCIPs, dt.DistCCIPs}, {&t.DistCCIPRequests, dt.DistCCIPRequests},
		{&t.DDoSEvents, dt.DDoSEvents}, {&t.DDoSSources, dt.DDoSSources},
		{&c.Detect.AlertsPerRule, d.Detect.AlertsPerRule},
		{&c.Storage.MaxIPs, d.Storage.MaxIPs}, {&c.Storage.MaxAlerts, d.Storage.MaxAlerts},
		{&c.Geo.CacheSize, d.Geo.CacheSize},
	} {
		if *p.v <= 0 {
			*p.v = p.def
		}
	}
	if c.Archive.BatchSize <= 0 {
		c.Archive.BatchSize = 1000
	}
	if c.Archive.FlushInterval <= 0 {
		c.Archive.FlushInterval = 2 * time.Second
	}
	if c.Archive.QueueSize <= 0 {
		c.Archive.QueueSize = 100000
	}
	if c.Alert.DedupWindow <= 0 {
		c.Alert.DedupWindow = d.Alert.DedupWindow
	}
	if c.Storage.Interval <= 0 {
		c.Storage.Interval = d.Storage.Interval
	}
	if c.Storage.Retention <= 0 {
		c.Storage.Retention = d.Storage.Retention
	}
	if c.Geo.Online.URL == "" {
		c.Geo.Online.URL = d.Geo.Online.URL
	}
	if c.Geo.Online.Lang == "" {
		c.Geo.Online.Lang = d.Geo.Online.Lang
	}
	if c.Server.Listen == "" {
		c.Server.Listen = d.Server.Listen
	}
	for i := range c.Sources {
		if c.Sources[i].Type == "" {
			c.Sources[i].Type = "auto"
		}
		if c.Sources[i].Name == "" && len(c.Sources[i].Paths) > 0 {
			c.Sources[i].Name = c.Sources[i].Paths[0]
		}
		if c.Sources[i].Name == "" && len(c.Sources[i].Discover) > 0 {
			c.Sources[i].Name = "sites"
		}
	}
}

// ParseNetwork 解析 IP 或 CIDR 网段。
func ParseNetwork(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	return netip.Prefix{}, fmt.Errorf("无效的 IP 或网段 %q", s)
}

// ParseSilence 解析断流告警阈值：为空返回 def，off / 0 返回 0（关闭），其余为不小于 1 分钟、不超过 30 天的时长。
func ParseSilence(s string, def time.Duration) (time.Duration, error) {
	switch s = strings.TrimSpace(s); s {
	case "":
		return def, nil
	case "off", "0":
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < time.Minute || d > 30*24*time.Hour {
		return 0, fmt.Errorf("断流告警阈值应为 1m ~ 720h 的时长（如 30m、2h）或 off: %q", s)
	}
	return d, nil
}

// ParseSenderCIDR 解析发送端 IP 或网段；IPv4 前缀至少 /8、IPv6 至少 /16，避免一条规则放行整个地址空间。
func ParseSenderCIDR(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, err2 := netip.ParseAddr(s)
		if err2 != nil {
			return netip.Prefix{}, fmt.Errorf("IP 或网段无效: %q", s)
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	if p.Addr().Is4In6() {
		p = netip.PrefixFrom(p.Addr().Unmap(), max(p.Bits()-96, 0))
	}
	if p.Addr().Is4() && p.Bits() < 8 || !p.Addr().Is4() && p.Bits() < 16 {
		return netip.Prefix{}, fmt.Errorf("网段范围过大（IPv4 至少 /8，IPv6 至少 /16）: %q", s)
	}
	return p.Masked(), nil
}

// validateExposure 校验对外发布服务清单。
func (c *Config) validateExposure() error {
	e := c.Exposure
	if e.Suggest.MinAllows <= 0 {
		e.Suggest.MinAllows = 20
	}
	if e.Suggest.MinSources <= 0 {
		e.Suggest.MinSources = 3
	}
	c.Exposure = e
	for i, p := range e.AllowedPorts {
		if p <= 0 || p > 65535 {
			return fmt.Errorf("exposure.allowed_ports[%d] 应为 1 ~ 65535: %d", i, p)
		}
	}
	for i, s := range e.Services {
		n := s.Name
		if n == "" {
			n = fmt.Sprintf("#%d", i+1)
		}
		switch strings.ToLower(strings.TrimSpace(s.Proto)) {
		case "", "any", "tcp", "udp":
		default:
			return fmt.Errorf("exposure.services %s 的 proto 只能为 tcp / udp / any", n)
		}
		for field, port := range map[string]int{"public_port": s.PublicPort, "private_port": s.PrivatePort} {
			if port < 0 || port > 65535 {
				return fmt.Errorf("exposure.services %s 的 %s 应为 0（全部端口）或 1 ~ 65535: %d", n, field, port)
			}
		}
		if v := strings.TrimSpace(s.PublicIP); v != "" && !strings.EqualFold(v, "any") {
			if _, err := ParseNetwork(v); err != nil {
				return fmt.Errorf("exposure.services %s 的 public_ip 无效: %w", n, err)
			}
		}
		if v := strings.TrimSpace(s.PrivateIP); v != "" {
			if _, err := ParseNetwork(v); err != nil {
				return fmt.Errorf("exposure.services %s 的 private_ip 无效: %w", n, err)
			}
		}
	}
	return nil
}

func (c *Config) validateSyslog() error {
	sc := c.Syslog
	if (sc.TLSCert == "") != (sc.TLSKey == "") || sc.TLS != "" && sc.TLSCert == "" {
		return fmt.Errorf("syslog.tls 需同时配置 syslog.tls_cert 与 syslog.tls_key")
	}
	if sc.RateLimit < 0 || sc.RateLimit > 1000000 {
		return fmt.Errorf("syslog.rate_limit 应为 0（不限制）~ 1000000")
	}
	for i, s := range sc.Senders {
		if _, err := ParseSenderCIDR(s.CIDR); err != nil {
			return fmt.Errorf("syslog.senders[%d]: %w", i, err)
		}
		switch s.Action {
		case "", "allow", "block":
		default:
			return fmt.Errorf("syslog.senders[%d].action 只能为 allow 或 block", i)
		}
		if _, err := ParseSilence(s.Silence, 0); err != nil {
			return fmt.Errorf("syslog.senders[%d].silence: %w", i, err)
		}
	}
	return nil
}
