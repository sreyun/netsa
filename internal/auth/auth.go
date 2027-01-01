package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// 角色。
const (
	RoleAdmin   = "admin"   // 管理员：可管理账号、令牌、告警推送等全部配置
	RoleAnalyst = "analyst" // 运营分析员：可处置事件、标记误报与维护抑制规则，不能修改账号与系统配置
	RoleViewer  = "viewer"  // 只读：查看态势与告警
)

// ValidRole 判断是否为可分配给账号的角色。
func ValidRole(r string) bool { return r == RoleAdmin || r == RoleAnalyst || r == RoleViewer }

// User 是一个登录账号。
type User struct {
	Name       string    `json:"name"`
	Identity   string    `json:"identity,omitempty"` // 新建账号的稳定标识，同名重建不继承原会话。旧账号保持空值兼容已签发会话。
	Hash       string    `json:"hash"`
	Role       string    `json:"role"`
	Created    time.Time `json:"created"`
	Changed    time.Time `json:"changed"`     // 最近修改密码的时间
	MustChange bool      `json:"must_change"` // 使用初始 / 重置的密码，登录后必须先修改
	Gen        int       `json:"gen"`         // 令牌代数：修改密码、删除账号后递增，使已签发的登录令牌失效
	LastLogin  time.Time `json:"last_login"`
	External   string    `json:"external,omitempty"` // 外部账号的来源：ldap / oidc（不能用本地密码登录）
	Source     string    `json:"-"`                  // config：来自配置文件（只读）；local：账号文件
	// 双因素认证（TOTP）
	TOTPSecret  string   `json:"totp_secret,omitempty"`
	TOTPPending string   `json:"totp_pending,omitempty"` // 绑定中、尚未验证的密钥
	TOTPLast    int64    `json:"totp_last,omitempty"`    // 最近一次成功使用的时间片（防重放）
	Recovery    []string `json:"recovery,omitempty"`     // 恢复码哈希（一次性）
}

// UserView 是账号在界面上的展示信息（不含密码哈希）。
type UserView struct {
	Name       string    `json:"name"`
	Role       string    `json:"role"`
	Created    time.Time `json:"created"`
	Changed    time.Time `json:"changed"`
	MustChange bool      `json:"must_change"`
	LastLogin  time.Time `json:"last_login"`
	Source     string    `json:"source"`
	TwoFactor  bool      `json:"two_factor"`
	Recovery   int       `json:"recovery_left,omitempty"` // 剩余恢复码数量
	External   string    `json:"external,omitempty"`      // 外部账号的来源
}

// Session 是一个已登录的会话。
type Session struct {
	User       string
	Role       string
	MustChange bool
	MustEnroll bool      // 策略要求启用双因素认证而该账号尚未启用：登录后必须先绑定
	TwoFactor  bool      // 已启用双因素认证
	ID         string    // 会话标识（用于退出登录时吊销）
	AuthTime   time.Time // 登录时间
	Expires    time.Time
	Via        string // session（浏览器会话）/ basic / token
}

// Record 是一条审计记录：登录尝试，以及账号、告警推送等配置变更与数据导出操作。
type Record struct {
	Time   time.Time `json:"time"`
	User   string    `json:"user"`
	IP     string    `json:"ip"`
	Action string    `json:"action,omitempty"` // 为空表示登录
	Detail string    `json:"detail,omitempty"`
	OK     bool      `json:"ok"`
	Reason string    `json:"reason,omitempty"`
	Agent  string    `json:"agent,omitempty"`
}

// AuditSink 接收审计记录（防篡改审计链）。
type AuditSink interface{ AppendAudit(Record) }

// Options 是账号管理参数。
type Options struct {
	Audit          AuditSink     // 审计链（可为空）：登录与操作记录同时写入
	ConfigUser     string        // 配置文件中的管理员账号
	ConfigPassword string        // 明文或哈希
	DemoUser       string        // 配置文件中的只读演示账号（公开演示环境给访客使用，不能修改任何配置）
	DemoPassword   string        // 演示账号的密码（明文或哈希）
	File           string        // 账号文件；为空时只保存在内存中（重启后需重新登录，初始密码会重新生成）
	TTL            time.Duration // 登录有效期，期间有访问会自动续期
	MaxAge         time.Duration // 登录的最长有效期（自登录起），到期后必须重新登录
	InitialAdmin   string        // 首次启动时管理员 admin 的初始密码（为空则随机生成）
	Require2FA     bool          // 要求所有本地账号启用双因素认证（未启用的账号登录后须先绑定）
}

// 登录失败锁定策略。
const (
	pairMaxFail = 5                // 同一账号 + 同一来源 IP 的失败次数：只锁定该组合，攻击者无法借此把管理员锁在门外
	ipMaxFail   = 20               // 同一来源 IP 尝试多个账号（撞库）的失败次数
	userMaxFail = 50               // 同一账号来自所有 IP 的失败次数（分布式暴力破解）
	lockTime    = 15 * time.Minute // 锁定时间
	failWindow  = 15 * time.Minute // 失败次数的统计窗口
	auditCap    = 500
)

type failure struct {
	n     int
	first time.Time
	until time.Time // 锁定截止时间
}

// Manager 管理账号、会话令牌、登录失败锁定与审计。
type Manager struct {
	mu          sync.Mutex
	ext         ExternalAuth // 外部账号的密码认证（LDAP），可为空
	extRevision uint64       // 外部认证配置变化后，不采信先前启动的目录查询
	opt         Options
	users       map[string]*User
	key         []byte               // 会话令牌签名密钥
	revoked     map[string]time.Time // 已退出登录的会话 ID → 令牌过期时间
	revokeSweep time.Time            // 最近一次回收过期吊销记录的时间
	fails       map[string]*failure  // "u:用户名" / "ip:地址"
	audit       []Record
	fileMod     time.Time            // 账号文件的修改时间（命令行修改密码后自动重新加载）
	statAt      time.Time            // 最近一次检查账号文件的时间（每个请求都要校验会话，检查频率限制为每秒一次）
	basicOK     sync.Map             // Basic 认证成功结果缓存：摘要 → basicHit，避免脚本每次请求都做一次耗时的哈希
	tokens      map[string]*APIToken // 令牌哈希 → 令牌
	nowFunc     func() time.Time
}

type fileData struct {
	Key     string               `json:"key"`
	Users   []*User              `json:"users"`
	Revoked map[string]time.Time `json:"revoked,omitempty"`
	Audit   []Record             `json:"audit,omitempty"`
	Tokens  []*APIToken          `json:"tokens,omitempty"`
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{1,31}$`)

// New 创建账号管理器。返回值 initial 不为空时表示刚生成了管理员初始密码，调用方应将其输出到日志。
func New(opt Options) (m *Manager, initial string, err error) {
	if opt.TTL <= 0 {
		opt.TTL = 12 * time.Hour
	}
	if opt.MaxAge <= 0 {
		opt.MaxAge = 30 * 24 * time.Hour
	}
	m = &Manager{opt: opt, users: map[string]*User{}, revoked: map[string]time.Time{}, fails: map[string]*failure{}, tokens: map[string]*APIToken{}, nowFunc: time.Now}
	if err := m.load(); err != nil {
		return nil, "", err
	}
	if opt.ConfigUser != "" {
		if !nameRe.MatchString(opt.ConfigUser) {
			return nil, "", fmt.Errorf("server.username %q 只能包含字母、数字与 _ . @ -，长度 2~32", opt.ConfigUser)
		}
		u := m.users[opt.ConfigUser]
		if u == nil {
			u = &User{Name: opt.ConfigUser, Created: m.now()}
			m.users[u.Name] = u
		}
		u.Hash, u.Role, u.Source, u.MustChange = opt.ConfigPassword, RoleAdmin, "config", false
	}
	if opt.DemoUser != "" {
		if !nameRe.MatchString(opt.DemoUser) {
			return nil, "", fmt.Errorf("server.demo_user %q 只能包含字母、数字与 _ . @ -，长度 2~32", opt.DemoUser)
		}
		if opt.DemoUser == opt.ConfigUser {
			return nil, "", fmt.Errorf("server.demo_user 不能与 server.username 相同")
		}
		u := m.users[opt.DemoUser]
		if u == nil {
			u = &User{Name: opt.DemoUser, Created: m.now()}
			m.users[u.Name] = u
		}
		u.Hash, u.Role, u.Source, u.MustChange = opt.DemoPassword, RoleViewer, "config", false
	}
	if len(m.key) == 0 {
		m.key = make([]byte, 32)
		rand.Read(m.key)
	}
	if !m.hasAdmin() {
		initial = opt.InitialAdmin
		must := initial == ""
		if must {
			initial = RandomPassword()
		}
		m.users["admin"] = &User{Name: "admin", Identity: randomID(), Hash: HashPassword(initial), Role: RoleAdmin, Created: m.now(), Changed: m.now(), MustChange: must, Source: "local"}
		if !must {
			initial = "" // 通过环境变量指定的密码不回显到日志
		}
	}
	if err := m.saveLocked(); err != nil {
		return nil, "", err
	}
	return m, initial, nil
}

func (m *Manager) now() time.Time { return m.nowFunc() }

func (m *Manager) hasAdmin() bool {
	for _, u := range m.users {
		if u.Role == RoleAdmin {
			return true
		}
	}
	return false
}

// load 读取账号文件（调用方持锁或处于初始化阶段）。
func (m *Manager) load() error {
	if m.opt.File == "" {
		return nil
	}
	fi, err := os.Stat(m.opt.File)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(m.opt.File)
	if err != nil {
		return err
	}
	var d fileData
	if err := json.Unmarshal(raw, &d); err != nil {
		return fmt.Errorf("解析账号文件 %s 失败: %w", m.opt.File, err)
	}
	if k, err := hex.DecodeString(d.Key); err == nil && len(k) >= 32 {
		m.key = k
	}
	users := map[string]*User{}
	for _, u := range d.Users {
		if u != nil && nameRe.MatchString(u.Name) && ValidRole(u.Role) && IsHash(u.Hash) {
			u.Source = "local"
			users[u.Name] = u
		}
	}
	// 保留配置文件中的账号（不写入账号文件）
	for name, u := range m.users {
		if u.Source == "config" {
			users[name] = u
		}
	}
	m.users = users
	m.basicOK.Clear()
	if d.Revoked != nil {
		m.revoked = d.Revoked
	}
	m.audit = d.Audit
	m.tokens = map[string]*APIToken{}
	for _, t := range d.Tokens {
		if t != nil && t.Hash != "" && t.ID != "" && (ValidRole(t.Role) || t.Role == RoleMetrics) {
			t.persistedUse = t.LastUsed
			m.tokens[t.Hash] = t
		}
	}
	m.fileMod = fi.ModTime()
	return nil
}

// reloadIfChanged 账号文件被命令行（netsa passwd）修改后重新加载（调用方持锁）。
func (m *Manager) reloadIfChanged() {
	if m.opt.File == "" {
		return
	}
	m.statAt = time.Now()
	if fi, err := os.Stat(m.opt.File); err == nil && !fi.ModTime().Equal(m.fileMod) {
		if err := m.load(); err != nil {
			log.Printf("[auth] 重新加载账号文件失败: %v", err)
		}
	}
}

// saveLocked 保存账号文件（权限 0600，包含密码哈希与令牌签名密钥）。
func (m *Manager) saveLocked() error {
	now := m.now()
	// 纯内存运行也须回收已过期的退出记录和一次性挑战，避免每次保存都扫描全部记录。
	if m.revokeSweep.IsZero() || now.Sub(m.revokeSweep) >= time.Minute {
		for id, exp := range m.revoked {
			if !now.Before(exp) {
				delete(m.revoked, id)
			}
		}
		m.revokeSweep = now
	}
	if m.opt.File == "" {
		return nil
	}
	d := fileData{Key: hex.EncodeToString(m.key), Revoked: m.revoked, Audit: m.audit}
	for _, u := range m.users {
		if u.Source != "config" {
			d.Users = append(d.Users, u)
		}
	}
	sort.Slice(d.Users, func(i, j int) bool { return d.Users[i].Name < d.Users[j].Name })
	for _, t := range m.tokens {
		d.Tokens = append(d.Tokens, t)
	}
	sort.Slice(d.Tokens, func(i, j int) bool { return d.Tokens[i].Created.Before(d.Tokens[j].Created) })
	raw, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.opt.File), 0o755); err != nil {
		return fmt.Errorf("保存账号文件失败: %w", err)
	}
	tmp := m.opt.File + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("保存账号文件失败: %w", err)
	}
	if err := os.Rename(tmp, m.opt.File); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("保存账号文件失败: %w", err)
	}
	for _, t := range m.tokens {
		t.persistedUse = t.LastUsed
	}
	if fi, err := os.Stat(m.opt.File); err == nil {
		m.fileMod = fi.ModTime()
	}
	return nil
}

// ---------------- 登录 ----------------

// 登录错误。
var (
	ErrBadCredentials = errors.New("用户名或密码错误")
	ErrLocked         = errors.New("登录失败次数过多，请稍后再试")
)

// TwoFactorRequired 表示口令正确、还需输入双因素验证码；Challenge 是 5 分钟内有效的一次性登录凭据。
type TwoFactorRequired struct{ Challenge string }

func (e *TwoFactorRequired) Error() string { return "需要输入双因素验证码" }

// ErrBasic2FA 表示启用了双因素认证的账号不能使用 HTTP Basic 认证。
var ErrBasic2FA = errors.New("该账号已启用双因素认证，脚本访问请使用 API 令牌（Authorization: Bearer）")

// LockedError 携带剩余锁定时间。
type LockedError struct{ Wait time.Duration }

func (e *LockedError) Error() string {
	m := int(e.Wait.Minutes()) + 1
	return fmt.Sprintf("登录失败次数过多，已临时锁定，请 %d 分钟后再试", m)
}

func (e *LockedError) Unwrap() error { return ErrLocked }

// credentialState 保存锁外认证所依据的不可变字段。账号文件重载后同一账号会分配新对象，
// 因此按账号实例和授权状态复核；登录时间、已使用验证码时间片等活动记录由当前对象提供。
type credentialState struct {
	name, identity, source, external, role string
	hash, totpSecret                       string
	gen                                    int
	mustChange                             bool
	created, changed                       time.Time
}

func credentialsOf(u *User) credentialState {
	if u == nil {
		return credentialState{}
	}
	return credentialState{
		name: u.Name, identity: u.Identity, source: u.Source, external: u.External, role: u.Role,
		hash: u.Hash, totpSecret: u.TOTPSecret, gen: u.Gen, mustChange: u.MustChange,
		// JSON 往返后时区表示和单调时钟分量可能变化，统一为 UTC 的墙钟时间。
		created: u.Created.UTC(), changed: u.Changed.UTC(),
	}
}

func (c credentialState) matches(u *User) bool {
	return u != nil && c == credentialsOf(u)
}

// Login 校验用户名与密码，成功时返回会话与签名令牌。失败计入锁定统计并记录审计日志。
func (m *Manager) Login(user, password, ip, agent string) (*Session, string, error) {
	now := m.now()
	m.mu.Lock()
	m.reloadIfChanged()
	typed := user
	if local := m.users[user]; m.ext != nil && (local == nil || local.External != "") {
		user = canonicalExternalName(user)
	}
	for _, k := range []struct{ key, reason string }{
		{"ip:" + ip, "来源 IP 已锁定"}, {"p:" + user + "|" + ip, "账号在该来源已锁定"}, {"u:" + user, "账号已锁定"},
	} {
		if wait := m.lockedLocked(k.key, now); wait > 0 {
			m.recordLocked(user, ip, agent, false, k.reason)
			m.mu.Unlock()
			return nil, "", &LockedError{wait}
		}
	}
	u := m.users[user]
	state := credentialsOf(u)
	ext, revision := m.ext, m.extRevision
	conflict := u == nil && m.foldConflictLocked(user, extSourceLDAP)
	m.mu.Unlock()

	// 哈希计算耗时较长，在锁外进行；账号不存在时同样计算一次，避免通过响应时间探测账号
	ok := false
	extRole := ""
	switch {
	case u != nil && state.external == "":
		ok = VerifyPassword(state.hash, password)
	case ext != nil && !conflict && (u == nil || state.external == extSourceLDAP) && validExternalName(user):
		// 本地账号优先，避免目录服务里的同名账号接管本地管理员。目录服务收到的是用户输入的原样，
		// 个别目录的属性区分大小写
		role, err := ext(typed, password)
		if err != nil {
			if !errors.Is(err, ErrBadCredentials) {
				log.Printf("[auth] 外部认证失败（%s）: %v", user, err)
			}
		} else if ValidRole(role) {
			ok, extRole = true, role
		}
	default:
		VerifyPassword(dummyHash(), password)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	// 口令计算与目录查询在锁外，结果仅适用于发起认证时的账号和凭据。
	m.reloadIfChanged()
	if ok {
		current := m.users[user]
		if extRole != "" {
			ok = revision == m.extRevision && !m.foldConflictLocked(user, extSourceLDAP) &&
				(u == nil && current == nil || state.matches(current))
		} else {
			ok = state.matches(current)
		}
	}
	if !ok {
		m.failLocked("ip:"+ip, now, ipMaxFail, failWindow, lockTime)
		m.failLocked("p:"+user+"|"+ip, now, pairMaxFail, failWindow, lockTime)
		m.failLocked("u:"+user, now, userMaxFail, failWindow, lockTime)
		m.recordLocked(user, ip, agent, false, "用户名或密码错误")
		m.saveLocked()
		return nil, "", ErrBadCredentials
	}
	delete(m.fails, "p:"+user+"|"+ip)
	if extRole != "" {
		u = m.upsertExternalLocked(user, extRole, extSourceLDAP, now)
		return m.finishLoginLocked(u, ip, agent, now, "LDAP")
	}
	u = m.users[user]
	if u == nil { // 校验期间账号被删除
		return nil, "", ErrBadCredentials
	}
	if u.TOTPSecret != "" {
		// 口令正确，签发只能用于第二步验证的挑战凭据（不是会话令牌）
		c := claims{U: u.Name, A: u.Identity, G: u.Gen, SID: randomID(), IAT: now.Unix(), EXP: now.Add(5 * time.Minute).Unix(), T: "2fa"}
		return nil, "", &TwoFactorRequired{Challenge: m.signClaims(c)}
	}
	return m.finishLoginLocked(u, ip, agent, now, "")
}

// finishLoginLocked 完成登录：记录审计并签发会话（调用方持锁）。
func (m *Manager) finishLoginLocked(u *User, ip, agent string, now time.Time, reason string) (*Session, string, error) {
	u.LastLogin = now
	m.recordLocked(u.Name, ip, agent, true, reason)
	m.saveLocked()
	s := m.sessionLocked(u, randomID(), now, now.Add(m.opt.TTL))
	return s, m.sign(s, u.Gen), nil
}

// sessionLocked 构造账号的会话信息（调用方持锁）。
func (m *Manager) sessionLocked(u *User, id string, auth, exp time.Time) *Session {
	if limit := auth.Add(m.opt.MaxAge); exp.After(limit) {
		exp = limit
	}
	return &Session{User: u.Name, Role: u.Role, MustChange: u.MustChange, TwoFactor: u.TOTPSecret != "",
		MustEnroll: m.opt.Require2FA && u.TOTPSecret == "" && u.Source != "config" && u.External == "", ID: id, AuthTime: auth, Expires: exp, Via: "session"}
}

// Login2FA 用口令验证后得到的挑战凭据与双因素验证码（或恢复码）完成登录。验证码错误同样计入登录失败锁定。
func (m *Manager) Login2FA(challenge, code, ip, agent string) (*Session, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloadIfChanged()
	c, ok := parseClaims(challenge, m.key)
	now := m.now()
	if !ok || c.T != "2fa" || !now.Before(time.Unix(c.EXP, 0)) {
		return nil, "", errors.New("登录已超时，请重新输入用户名和密码")
	}
	user := c.U
	for _, k := range []string{"ip:" + ip, "p:" + user + "|" + ip, "u:" + user} {
		if wait := m.lockedLocked(k, now); wait > 0 {
			m.recordLocked(user, ip, agent, false, "双因素验证已锁定")
			return nil, "", &LockedError{wait}
		}
	}
	u := m.users[user]
	if !c.belongsTo(u) || u.TOTPSecret == "" {
		return nil, "", errors.New("登录已失效，请重新输入用户名和密码")
	}
	if _, used := m.revoked[c.SID]; used {
		return nil, "", errors.New("登录已失效，请重新输入用户名和密码")
	}
	via := ""
	if step, ok := verifyTOTP(u.TOTPSecret, code, now, u.TOTPLast); ok {
		u.TOTPLast = step
	} else if i := indexOf(u.Recovery, hashRecovery(code)); len(strings.TrimSpace(code)) >= 8 && i >= 0 {
		u.Recovery = append(u.Recovery[:i:i], u.Recovery[i+1:]...) // 恢复码一次性使用
		via = "（使用恢复码，剩余 " + fmt.Sprint(len(u.Recovery)) + " 个）"
	} else {
		m.failLocked("ip:"+ip, now, ipMaxFail, failWindow, lockTime)
		m.failLocked("p:"+user+"|"+ip, now, pairMaxFail, failWindow, lockTime)
		m.failLocked("u:"+user, now, userMaxFail, failWindow, lockTime)
		m.recordLocked(user, ip, agent, false, "双因素验证码错误")
		m.saveLocked()
		return nil, "", errors.New("验证码错误")
	}
	m.revoked[c.SID] = time.Unix(c.EXP, 0) // 挑战凭据只能使用一次
	delete(m.fails, "p:"+user+"|"+ip)
	reason := "双因素认证"
	if via != "" {
		reason = "已登录" + via
	}
	return m.finishLoginLocked(u, ip, agent, now, reason) // 审计记录写入后不再修改（审计链按内容计算哈希）
}

func indexOf(list []string, v string) int {
	for i, x := range list {
		if x == v {
			return i
		}
	}
	return -1
}

func (m *Manager) lockedLocked(key string, now time.Time) time.Duration {
	if f := m.fails[key]; f != nil && now.Before(f.until) {
		return f.until.Sub(now)
	}
	return 0
}

// failLocked 记录一次失败；窗口内失败次数达到 max 时锁定 lock 时长。
func (m *Manager) failLocked(key string, now time.Time, max int, window, lock time.Duration) {
	f := m.fails[key]
	if f == nil || now.Sub(f.first) > window {
		f = &failure{first: now}
		m.fails[key] = f
	}
	f.n++
	if f.n >= max {
		f.until = now.Add(lock)
		f.n, f.first = 0, now
	}
	if len(m.fails) > 100000 { // 防止大量伪造来源撑爆内存
		for k, v := range m.fails {
			if now.After(v.until) && now.Sub(v.first) > window {
				delete(m.fails, k)
			}
		}
	}
}

func (m *Manager) recordLocked(user, ip, agent string, ok bool, reason string) {
	if len(user) > 64 {
		user = clipUTF8(user, 64)
	}
	if len(agent) > 200 {
		agent = clipUTF8(agent, 200)
	}
	rec := Record{Time: m.now(), User: user, IP: ip, OK: ok, Reason: reason, Agent: agent}
	m.audit = append(m.audit, rec)
	if m.opt.Audit != nil {
		m.opt.Audit.AppendAudit(rec)
	}
	if len(m.audit) > auditCap {
		m.audit = append([]Record(nil), m.audit[len(m.audit)-auditCap:]...)
	}
	if !ok {
		log.Printf("[auth] 登录失败: 用户 %q 来源 %s（%s）", user, ip, reason)
	}
}

// LogAction 记录一次操作（账号与配置变更、数据导出等），持久化到账号文件。
func (m *Manager) LogAction(user, ip, action, detail string, ok bool, reason string) {
	if len(detail) > 200 {
		detail = clipUTF8(detail, 200)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec := Record{Time: m.now(), User: user, IP: ip, Action: action, Detail: detail, OK: ok, Reason: reason}
	m.audit = append(m.audit, rec)
	if m.opt.Audit != nil {
		m.opt.Audit.AppendAudit(rec)
	}
	if len(m.audit) > auditCap {
		m.audit = append([]Record(nil), m.audit[len(m.audit)-auditCap:]...)
	}
	m.saveLocked()
}

// ---------------- 会话令牌 ----------------

// 令牌格式：base64url(载荷 JSON) + "." + base64url(HMAC-SHA256(密钥, 载荷))。
// 令牌由服务端签名，重启后仍有效；修改密码（代数递增）或退出登录（吊销会话 ID）后失效。
type claims struct {
	U   string `json:"u"`
	A   string `json:"a,omitempty"`
	G   int    `json:"g"`
	SID string `json:"sid"`
	IAT int64  `json:"iat"` // 登录时间
	EXP int64  `json:"exp"`
	T   string `json:"t,omitempty"` // 为空表示会话令牌；2fa 表示双因素验证的挑战凭据
}

func (c claims) belongsTo(u *User) bool {
	return u != nil && u.Name == c.U && u.Gen == c.G && u.Identity == c.A
}

func (m *Manager) sign(s *Session, gen int) string {
	return m.signClaims(claims{U: s.User, A: m.users[s.User].Identity, G: gen, SID: s.ID, IAT: s.AuthTime.Unix(), EXP: s.Expires.Unix()})
}

func (m *Manager) signClaims(c claims) string {
	payload, _ := json.Marshal(c)
	p := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, m.key)
	mac.Write([]byte(p))
	return p + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// parseClaims 校验签名并解析载荷（不检查有效期与类型）。
func parseClaims(token string, key []byte) (claims, bool) {
	var c claims
	p, sig, found := strings.Cut(token, ".")
	if !found || len(token) > 1024 {
		return c, false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(p))
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(got, mac.Sum(nil)) {
		return c, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(p)
	if err != nil || json.Unmarshal(raw, &c) != nil {
		return c, false
	}
	return c, true
}

// Verify 校验令牌并返回会话；refresh 不为空时表示应下发续期后的新令牌（剩余有效期不足一半时）。
func (m *Manager) Verify(token string) (s *Session, refresh string, ok bool) {
	// 账号文件热重载可以替换签名密钥。在锁外按不可变快照校验，进入授权阶段再核对一次。
	m.mu.Lock()
	key := m.key
	m.mu.Unlock()
	c, ok := parseClaims(token, key)
	if !ok || c.T != "" { // 双因素挑战凭据不能当作会话令牌使用
		return nil, "", false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if time.Since(m.statAt) >= time.Second { // 会话校验是每个请求的热路径，不必每次都读取文件状态
		m.reloadIfChanged()
	}
	now := m.now()
	exp, iat := time.Unix(c.EXP, 0), time.Unix(c.IAT, 0)
	u := m.users[c.U]
	if !now.Before(exp) || !now.Before(iat.Add(m.opt.MaxAge)) || !hmac.Equal(key, m.key) || !c.belongsTo(u) {
		return nil, "", false
	}
	if _, gone := m.revoked[c.SID]; gone {
		return nil, "", false
	}
	s = m.sessionLocked(u, c.SID, iat, exp)
	// 滑动续期：剩余有效期不足一半时签发新令牌（不超过最长有效期）
	if exp.Sub(now) < m.opt.TTL/2 {
		s.Expires = now.Add(m.opt.TTL)
		if limit := iat.Add(m.opt.MaxAge); s.Expires.After(limit) {
			s.Expires = limit
		}
		if s.Expires.Unix() > c.EXP {
			refresh = m.sign(s, u.Gen)
		}
	}
	return s, refresh, true
}

// Logout 吊销会话。
func (m *Manager) Logout(s *Session) {
	if s == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revoked[s.ID] = s.Expires.Add(m.opt.TTL)
	m.saveLocked()
}

// HasUser 判断账号是否存在。
func (m *Manager) HasUser(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.users[name] != nil
}

// CheckBasic 校验 HTTP Basic 认证（供脚本调用 API）。成功结果缓存 5 分钟，失败计入锁定统计。
func (m *Manager) CheckBasic(user, password, ip string) (*Session, error) {
	sum := sha256.Sum256([]byte(user + "\x00" + password))
	key := hex.EncodeToString(sum[:])
	now := m.now()
	if v, ok := m.basicOK.Load(key); ok && now.Before(v.(basicHit).exp) {
		m.mu.Lock()
		if time.Since(m.statAt) >= time.Second {
			m.reloadIfChanged()
		}
		current, cached := m.basicOK.Load(key)
		u := m.users[user]
		var s *Session
		// 账号代数变了（改过密码、重置过）就不再采信缓存；会话由 sessionLocked 统一构造，
		// 改密、绑定双因素等要求与登录时一致（手工拼会话会漏掉 MustEnroll，第二次请求起绕过 require_2fa）
		if cached && current == v && u != nil && u.TOTPSecret == "" && u.Gen == v.(basicHit).gen {
			s = m.sessionLocked(u, "basic", now, now.Add(time.Minute))
			s.Via = "basic"
		}
		m.mu.Unlock()
		if s != nil {
			return s, nil
		}
	}
	s, signed, err := m.Login(user, password, ip, "HTTP Basic")
	var tfr *TwoFactorRequired
	if errors.As(err, &tfr) {
		return nil, ErrBasic2FA
	}
	if err != nil {
		return nil, err
	}
	s.Via = "basic"
	m.mu.Lock()
	// 不能将旧口令的认证结果按并发重置后的新代数缓存。
	c, valid := parseClaims(signed, m.key)
	if !valid || !c.belongsTo(m.users[s.User]) {
		m.mu.Unlock()
		return nil, ErrBadCredentials
	}
	if user == s.User {
		m.basicOK.Store(key, basicHit{exp: now.Add(5 * time.Minute), gen: c.G})
	}
	m.mu.Unlock()
	return s, nil
}

// basicHit 是 Basic 认证成功结果的缓存项：到期时间与当时的账号代数。
type basicHit struct {
	exp time.Time
	gen int
}

// ---------------- 账号管理 ----------------

// 账号管理错误。
var (
	ErrNoUser       = errors.New("账号不存在")
	ErrReadOnly     = errors.New("该账号来自配置文件 server.username，请在配置文件中修改")
	ErrLastAdmin    = errors.New("至少需要保留一个管理员账号")
	ErrUserExists   = errors.New("账号已存在")
	ErrBadName      = errors.New("用户名只能包含字母、数字与 _ . @ -，长度 2~32")
	ErrBadRole      = errors.New("角色只能为 admin（管理员）、analyst（运营分析员）或 viewer（只读）")
	ErrWrongCurrent = errors.New("当前密码不正确")
)

// bump 使该账号已签发的登录令牌与 Basic 认证缓存全部失效（调用方持锁）。
func (m *Manager) bump(u *User) {
	u.Gen++
	m.basicOK.Clear()
}

// PasswordNote 说明账号的密码不能在页面修改的原因（配置文件账号、外部账号），可以修改时返回空串。
// 页面打开“修改密码”时直接提示，不必填完三个密码框提交后才知道。
func (m *Manager) PasswordNote(user string) string {
	if m == nil {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.users[user]
	switch {
	case u == nil:
		if m.ext != nil {
			return ErrExternalAccount.Error() // 外部账号首次登录前本地没有记录
		}
		return ""
	case u.External != "":
		return ErrExternalAccount.Error()
	case u.Source == "config":
		return ErrReadOnly.Error()
	}
	return ""
}

// ChangePassword 修改自己的密码（需校验当前密码），其他已登录会话随之失效。
func (m *Manager) ChangePassword(user, current, next string) (string, error) {
	m.mu.Lock()
	m.reloadIfChanged()
	u := m.users[user]
	if u == nil {
		m.mu.Unlock()
		return "", ErrNoUser
	}
	if u.External != "" {
		m.mu.Unlock()
		return "", ErrExternalAccount
	}
	if u.Source == "config" {
		m.mu.Unlock()
		return "", ErrReadOnly
	}
	state := credentialsOf(u)
	m.mu.Unlock()
	if !VerifyPassword(state.hash, current) {
		return "", ErrWrongCurrent
	}
	if current == next {
		return "", errors.New("新密码不能与当前密码相同")
	}
	if err := CheckStrength(user, next); err != nil {
		return "", err
	}
	newHash := HashPassword(next)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloadIfChanged()
	u = m.users[user]
	if u == nil {
		return "", ErrNoUser
	}
	if !state.matches(u) {
		return "", ErrWrongCurrent
	}
	u.Hash, u.MustChange, u.Changed = newHash, false, m.now()
	m.bump(u)
	if err := m.saveLocked(); err != nil {
		return "", err
	}
	now := m.now()
	s := m.sessionLocked(u, randomID(), now, now.Add(m.opt.TTL))
	return m.sign(s, u.Gen), nil
}

// Users 返回全部账号。
func (m *Manager) Users() []UserView {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloadIfChanged()
	out := make([]UserView, 0, len(m.users))
	for _, u := range m.users {
		out = append(out, UserView{Name: u.Name, Role: u.Role, Created: u.Created, Changed: u.Changed, MustChange: u.MustChange, LastLogin: u.LastLogin, Source: u.Source,
			TwoFactor: u.TOTPSecret != "", Recovery: len(u.Recovery), External: u.External})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// CreateUser 新增账号（初始密码需在首次登录后修改）。
func (m *Manager) CreateUser(name, role, password string) error {
	if !nameRe.MatchString(name) {
		return ErrBadName
	}
	if !ValidRole(role) {
		return ErrBadRole
	}
	if err := CheckStrength(name, password); err != nil {
		return err
	}
	hash := HashPassword(password)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.users[name] != nil {
		return ErrUserExists
	}
	if len(m.users) >= 200 {
		return errors.New("账号数量已达上限（200 个）")
	}
	now := m.now()
	m.users[name] = &User{Name: name, Identity: randomID(), Hash: hash, Role: role, Created: now, Changed: now, MustChange: true, Source: "local"}
	return m.saveLocked()
}

// UpdateUser 修改角色或重置密码（password 非空时重置，用户下次登录须修改）。
func (m *Manager) UpdateUser(name, role, password string) error {
	if role != "" && !ValidRole(role) {
		return ErrBadRole
	}
	var hash string
	if password != "" {
		if err := CheckStrength(name, password); err != nil {
			return err
		}
		hash = HashPassword(password)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.users[name]
	if u == nil {
		return ErrNoUser
	}
	if u.Source == "config" {
		return ErrReadOnly
	}
	if role != "" && role != u.Role {
		if u.Role == RoleAdmin && m.adminCount() <= 1 {
			return ErrLastAdmin
		}
		u.Role = role
		m.bump(u) // 角色变化后重新登录以获得新权限
	}
	if hash != "" {
		u.Hash, u.MustChange, u.Changed = hash, true, m.now()
		m.bump(u)
	}
	return m.saveLocked()
}

// DeleteUser 删除账号，其已登录会话立即失效。
func (m *Manager) DeleteUser(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.users[name]
	if u == nil {
		return ErrNoUser
	}
	if u.Source == "config" {
		return ErrReadOnly
	}
	if u.Role == RoleAdmin && m.adminCount() <= 1 {
		return ErrLastAdmin
	}
	delete(m.users, name)
	for h, t := range m.tokens { // 账号的 API 令牌一并删除
		if t.User == name {
			delete(m.tokens, h)
		}
	}
	m.basicOK.Clear()
	return m.saveLocked()
}

// ---------------- 双因素认证 ----------------

// 双因素认证错误。
var (
	ErrTOTPConfig  = errors.New("配置文件中的账号（server.username）不能启用双因素认证，请使用界面创建的账号")
	ErrTOTPEnabled = errors.New("已启用双因素认证")
	ErrTOTPCode    = errors.New("验证码错误，请确认手机时间准确后重试")
	ErrTOTPNone    = errors.New("尚未启用双因素认证")
)

// BeginTOTP 开始绑定：生成新密钥（验证通过前不生效），返回密钥与 otpauth 地址。
func (m *Manager) BeginTOTP(user string) (secret, uri string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.users[user]
	switch {
	case u == nil:
		return "", "", ErrNoUser
	case u.Source == "config":
		return "", "", ErrTOTPConfig
	case u.TOTPSecret != "":
		return "", "", ErrTOTPEnabled
	}
	u.TOTPPending = NewTOTPSecret()
	return u.TOTPPending, OTPAuthURL("netsa", u.Name, u.TOTPPending), m.saveLocked()
}

// EnableTOTP 用身份验证器显示的验证码确认绑定，返回一次性恢复码与当前会话的新令牌（其他会话随之失效）。
func (m *Manager) EnableTOTP(user, code string) (recovery []string, token string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.users[user]
	switch {
	case u == nil:
		return nil, "", ErrNoUser
	case u.TOTPSecret != "":
		return nil, "", ErrTOTPEnabled
	case u.TOTPPending == "":
		return nil, "", errors.New("请先生成绑定密钥")
	}
	step, ok := verifyTOTP(u.TOTPPending, code, m.now(), 0)
	if !ok {
		return nil, "", ErrTOTPCode
	}
	plain, hashes := newRecoveryCodes()
	u.TOTPSecret, u.TOTPPending, u.TOTPLast, u.Recovery = u.TOTPPending, "", step, hashes
	m.bump(u)
	if err := m.saveLocked(); err != nil {
		return nil, "", err
	}
	now := m.now()
	return plain, m.sign(m.sessionLocked(u, randomID(), now, now.Add(m.opt.TTL)), u.Gen), nil
}

// DisableTOTP 关闭自己的双因素认证（需同时验证口令与验证码），返回当前会话的新令牌。
func (m *Manager) DisableTOTP(user, password, code string) (string, error) {
	m.mu.Lock()
	m.reloadIfChanged()
	u := m.users[user]
	if u == nil {
		m.mu.Unlock()
		return "", ErrNoUser
	}
	if u.TOTPSecret == "" {
		m.mu.Unlock()
		return "", ErrTOTPNone
	}
	state := credentialsOf(u)
	m.mu.Unlock()
	if !VerifyPassword(state.hash, password) {
		return "", ErrWrongCurrent
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloadIfChanged()
	u = m.users[user]
	if !state.matches(u) {
		return "", ErrWrongCurrent
	}
	if u.TOTPSecret == "" {
		return "", ErrTOTPNone
	}
	if _, ok := verifyTOTP(u.TOTPSecret, code, m.now(), u.TOTPLast); !ok {
		return "", ErrTOTPCode
	}
	u.TOTPSecret, u.TOTPPending, u.TOTPLast, u.Recovery = "", "", 0, nil
	m.bump(u)
	if err := m.saveLocked(); err != nil {
		return "", err
	}
	now := m.now()
	return m.sign(m.sessionLocked(u, randomID(), now, now.Add(m.opt.TTL)), u.Gen), nil
}

// ResetTOTP 由管理员清除账号的双因素认证（手机丢失且恢复码用完时），其已登录会话随之失效。
func (m *Manager) ResetTOTP(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.users[name]
	if u == nil {
		return ErrNoUser
	}
	if u.TOTPSecret == "" && u.TOTPPending == "" {
		return ErrTOTPNone
	}
	u.TOTPSecret, u.TOTPPending, u.TOTPLast, u.Recovery = "", "", 0, nil
	m.bump(u)
	return m.saveLocked()
}

func (m *Manager) adminCount() int {
	n := 0
	for _, u := range m.users {
		if u.Role == RoleAdmin {
			n++
		}
	}
	return n
}

// Audit 返回最近的登录记录（新的在前）。
func (m *Manager) Audit(limit int) []Record {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Record{}
	for i := len(m.audit) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, m.audit[i])
	}
	return out
}

// SetPassword 供命令行（netsa passwd）重置密码：账号不存在时以管理员身份创建。
func SetPassword(file, name, password string) error {
	if !nameRe.MatchString(name) {
		return ErrBadName
	}
	if err := CheckStrength(name, password); err != nil {
		return err
	}
	m := &Manager{opt: Options{File: file}, users: map[string]*User{}, revoked: map[string]time.Time{}, fails: map[string]*failure{}, tokens: map[string]*APIToken{}, nowFunc: time.Now}
	if err := m.load(); err != nil {
		return err
	}
	if len(m.key) == 0 {
		m.key = make([]byte, 32)
		rand.Read(m.key)
	}
	now := m.now()
	u := m.users[name]
	if u == nil {
		u = &User{Name: name, Identity: randomID(), Role: RoleAdmin, Created: now, Source: "local"}
		m.users[name] = u
	}
	u.Hash, u.MustChange, u.Changed = HashPassword(password), false, now
	u.Gen++
	return m.saveLocked()
}

func randomID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// clipUTF8 把 s 截断到不超过 n 字节，不截断多字节字符。
func clipUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xc0 == 0x80 {
		n--
	}
	return s[:n]
}

// SetAuditSink 设置审计链：之后的登录与操作记录同时写入。
func (m *Manager) SetAuditSink(sink AuditSink) {
	m.mu.Lock()
	m.opt.Audit = sink
	m.mu.Unlock()
}

// 外部账号。账号在首次登录时自动创建，角色每次登录时按组映射更新；本地密码是随机值，无法用于登录。
const (
	extSourceLDAP = "ldap"
	extSourceOIDC = "oidc"
)

// ErrExternalAccount 表示操作只适用于本地账号。
var ErrExternalAccount = errors.New("这是外部账号，请在身份提供方修改密码")

// ExternalAuth 校验外部账号的用户名和密码，返回平台角色。
type ExternalAuth func(user, password string) (role string, err error)

// SetExternalAuth 设置密码登录的外部认证（LDAP）：本地账号不存在时才使用。
func (m *Manager) SetExternalAuth(f ExternalAuth) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ext = f
	m.extRevision++
	m.basicOK.Clear()
}

func validExternalName(name string) bool { return nameRe.MatchString(name) }

// canonicalExternalName 统一外部账号名的大小写。目录服务和身份提供方的用户名不区分大小写，不统一的话
// Alice 和 alice 会变成两个账号：删除或降级其中一个后另一个仍然有效，失败锁定也能靠换大小写绕过。
func canonicalExternalName(name string) string { return strings.ToLower(name) }

// foldConflictLocked 判断是否已有只是大小写不同、来源也不同的账号（调用方持锁）。
// 外部账号不能建成与本地账号看起来相同的名字，否则审计记录里无法区分。
func (m *Manager) foldConflictLocked(name, source string) bool {
	for n, u := range m.users {
		if u.External != source && strings.EqualFold(n, name) {
			return true
		}
	}
	return false
}

// upsertExternalLocked 创建或更新外部账号（调用方持锁）。任何角色变化都要求旧会话重新认证。
func (m *Manager) upsertExternalLocked(name, role, source string, now time.Time) *User {
	u := m.users[name]
	if u == nil {
		u = &User{Name: name, Identity: randomID(), Hash: HashPassword(randomID() + randomID()), Role: role, Created: now, Changed: now, Source: "local", External: source}
		m.users[name] = u
		return u
	}
	if u.Role != role {
		m.bump(u)
		u.Role = role
	}
	return u
}

// ExternalLogin 为已通过身份提供方校验的账号签发会话（OIDC）。同名的本地账号不能被外部身份接管。
func (m *Manager) ExternalLogin(name, role, ip, agent string) (*Session, string, error) {
	if !validExternalName(name) || !ValidRole(role) {
		return nil, "", fmt.Errorf("外部账号名 %q 或角色不符合要求", clipUTF8(name, 64))
	}
	name = canonicalExternalName(name)
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloadIfChanged()
	if m.foldConflictLocked(name, extSourceOIDC) {
		m.recordLocked(name, ip, agent, false, "外部身份与同名的本地账号冲突")
		return nil, "", fmt.Errorf("账号 %s 已存在，不能用单点登录接管", name)
	}
	u := m.upsertExternalLocked(name, role, extSourceOIDC, now)
	return m.finishLoginLocked(u, ip, agent, now, "单点登录")
}
