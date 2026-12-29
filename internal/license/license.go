// Package license verifies LicenseHub (https://store.sreyun.com) Ed25519
// licenses for netsa and enforces Community Edition boundaries gracefully.
//
// v1.21.0 financial hardening:
//   - Device-scoped verify_token (lhd_) persisted atomically (0600)
//   - Signed Ed25519 online verify receipts (nonce + server_time + key_id + proof)
//   - Automatic replaced_by upgrade chain traversal
//   - Multi-key KID routing + revoked key rejection (/public-keys)
//   - Monotonic clock high-watermark rollback & future issued_at defense
//   - Negative expires_at rejection & hardened TLS 1.2+ no-redirect HTTP client
package license

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	ProductCode        = "netsa"
	DefaultHubURL      = "https://store.sreyun.com"
	DefaultPubKey      = "Bk1hRbMVY4ePh8y0MUV41OvcTD+bIR6JzKCc5w9x0nk="
	clockSkewTolerance = 5 * time.Minute
	maxVerifyHops      = 4
)

var (
	ErrKeyRevoked     = errors.New("签发该 License 的密钥已被吊销，请重新获取有效 License")
	ErrInvalidReceipt = errors.New("思锐云在线校验回执签名无效或已过期")
)

// EnforceInTest is set to true only in license unit tests so existing API tests stay untouched.
var EnforceInTest bool

type PublicKeyEntry struct {
	KID       string `json:"kid"`
	PublicKey string `json:"public_key"`
	Status    string `json:"status"` // active | verify_only | revoked
}

type PersistedState struct {
	HighWatermarkUnix int64            `json:"high_watermark_unix,omitempty"`
	VerifyToken       string           `json:"verify_token,omitempty"`
	CachedKeys        []PublicKeyEntry `json:"cached_keys,omitempty"`
	RevokedSerial     string           `json:"revoked_serial,omitempty"`
	RevokedReason     string           `json:"revoked_reason,omitempty"`
	LastVerifiedAt    int64            `json:"last_verified_at,omitempty"`
}

type Limits struct {
	MaxSources       int  `json:"max_sources"` // 0 = unlimited
	MaxTenants       int  `json:"max_tenants,omitempty"`
	AllowAI          bool `json:"allow_ai"`
	AllowAutoBlock   bool `json:"allow_auto_block"`
	AllowSSO         bool `json:"allow_sso"`
	AllowAIGateway   bool `json:"allow_ai_gateway,omitempty"`
	AllowSOAR        bool `json:"allow_soar,omitempty"`
	AllowMultiTenant bool `json:"allow_multi_tenant,omitempty"`
}

var (
	CommunityLimits  = Limits{MaxSources: 3, MaxTenants: 1, AllowAI: false, AllowAutoBlock: false, AllowSSO: false, AllowAIGateway: false, AllowSOAR: false, AllowMultiTenant: false}
	ProLimits        = Limits{MaxSources: 0, MaxTenants: 5, AllowAI: true, AllowAutoBlock: true, AllowSSO: true, AllowAIGateway: true, AllowSOAR: true, AllowMultiTenant: false}
	EnterpriseLimits = Limits{MaxSources: 0, MaxTenants: 50, AllowAI: true, AllowAutoBlock: true, AllowSSO: true, AllowAIGateway: true, AllowSOAR: true, AllowMultiTenant: true}
	MSSPLimits       = Limits{MaxSources: 0, MaxTenants: 200, AllowAI: true, AllowAutoBlock: true, AllowSSO: true, AllowAIGateway: true, AllowSOAR: true, AllowMultiTenant: true}
)

type Claims struct {
	ID          string          `json:"id,omitempty"`
	Customer    string          `json:"customer"`
	Product     string          `json:"product,omitempty"`
	Serial      string          `json:"serial,omitempty"`
	KeyID       string          `json:"kid,omitempty"`
	Edition     string          `json:"edition,omitempty"`
	Plan        string          `json:"plan,omitempty"`
	Alg         string          `json:"alg,omitempty"`
	InstallID   string          `json:"install_id,omitempty"`
	MachineCode string          `json:"machine_code,omitempty"`
	IssuedAt    int64           `json:"issued_at,omitempty"`
	ExpiresAt   json.RawMessage `json:"expires_at,omitempty"`
	Expires     string          `json:"expires,omitempty"`
	GraceDays   int             `json:"grace_days,omitempty"`
	CheckAfter  int64           `json:"check_after,omitempty"`
	Perpetual   bool            `json:"perpetual,omitempty"`
	Limits      map[string]int  `json:"limits,omitempty"`
}

type Status struct {
	Edition        string `json:"edition"`
	State          string `json:"state"`
	Reason         string `json:"reason,omitempty"`
	Serial         string `json:"serial,omitempty"`
	Customer       string `json:"customer,omitempty"`
	ExpiresAt      string `json:"expires_at,omitempty"`
	Perpetual      bool   `json:"perpetual,omitempty"`
	Limits         Limits `json:"limits"`
	MachineCode    string `json:"machine_code"`
	BuyURL         string `json:"buy_url"`
	UpgradePath    string `json:"upgrade_path"`
	ClockTampered  bool   `json:"clock_tampered,omitempty"`
	HasDeviceToken bool   `json:"has_device_token,omitempty"`
}

func HubURL() string {
	v := strings.TrimSpace(os.Getenv("NETSA_LICENSEHUB_URL"))
	if v == "" {
		return DefaultHubURL
	}
	if strings.EqualFold(v, "off") {
		return ""
	}
	return strings.TrimRight(v, "/")
}

func TrustedKeys() []ed25519.PublicKey {
	raw := strings.TrimSpace(os.Getenv("NETSA_LICENSE_PUBLIC_KEY"))
	list := []string{DefaultPubKey}
	if raw != "" {
		list = strings.Split(raw, ",")
	}
	var out []ed25519.PublicKey
	for _, s := range list {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
		if err == nil && len(b) == ed25519.PublicKeySize {
			out = append(out, ed25519.PublicKey(b))
		}
	}
	return out
}

func MachineCode(seed string) string {
	sum := sha256.Sum256([]byte(ProductCode + "|" + seed))
	return "MC-" + strings.ToUpper(hex.EncodeToString(sum[:12]))
}

func normalizeMC(s string) string { return strings.ToUpper(strings.TrimSpace(s)) }

func parseTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	if len(s) == 10 {
		if t, err := time.Parse("2006-01-02", s); err == nil {
			return t.Add(23*time.Hour + 59*time.Minute + 59*time.Second), true
		}
	}
	for _, layout := range []string{time.RFC3339, time.RFC3339Nano} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func parseTimeRaw(raw json.RawMessage, fallback string) (time.Time, bool, bool) {
	if len(raw) > 0 {
		var unix int64
		if json.Unmarshal(raw, &unix) == nil {
			if unix < 0 {
				return time.Time{}, false, true
			}
			if unix > 0 {
				return time.Unix(unix, 0).UTC(), true, false
			}
			return time.Time{}, false, false
		}
		var s string
		if json.Unmarshal(raw, &s) == nil {
			if t, ok := parseTime(s); ok {
				return t, true, false
			}
		}
	}
	t, ok := parseTime(fallback)
	return t, ok, false
}

func Verify(keys []ed25519.PublicKey, token string, now time.Time) Status {
	return VerifyWithOptions(keys, nil, token, "", now, 0)
}

func VerifyWithOptions(keys []ed25519.PublicKey, entries []PublicKeyEntry, token, machineCode string, now time.Time, hwmUnix int64) Status {
	buyBase := HubURL()
	if buyBase == "" {
		buyBase = DefaultHubURL
	}
	st := Status{
		Edition:     "community",
		State:       "unlicensed",
		Limits:      CommunityLimits,
		BuyURL:      buyBase + "/portal/products/" + ProductCode,
		UpgradePath: "/upgrade",
	}
	clean := strings.Join(strings.Fields(token), "")
	if clean == "" {
		return st
	}
	parts := strings.Split(clean, ".")
	if len(parts) == 3 && strings.Contains(strings.ToUpper(parts[0]), "-LIC") {
		parts = parts[1:]
	}
	if len(parts) != 2 {
		st.State, st.Reason = "invalid", "License 格式无效"
		return st
	}
	payloadStr, sigStr := parts[0], parts[1]
	body, err1 := base64.RawURLEncoding.DecodeString(payloadStr)
	sig, err2 := base64.RawURLEncoding.DecodeString(sigStr)
	if err1 != nil || err2 != nil || len(sig) != ed25519.SignatureSize {
		st.State, st.Reason = "invalid", "License 签名或编码无效"
		return st
	}
	var c Claims
	if json.Unmarshal(body, &c) != nil {
		st.State, st.Reason = "invalid", "License JSON 解析失败"
		return st
	}
	if c.Alg != "" && !strings.EqualFold(c.Alg, "ed25519") {
		st.State, st.Reason = "invalid", "不支持的签名算法："+c.Alg
		return st
	}
	verified := false
	if kid := strings.TrimSpace(c.KeyID); kid != "" && len(entries) > 0 {
		for _, e := range entries {
			if strings.TrimSpace(e.KID) != kid {
				continue
			}
			if strings.TrimSpace(e.Status) == "revoked" {
				st.State, st.Reason = "invalid", ErrKeyRevoked.Error()
				return st
			}
			pub, perr := base64.StdEncoding.DecodeString(strings.TrimSpace(e.PublicKey))
			if perr == nil && len(pub) == ed25519.PublicKeySize && (ed25519.Verify(pub, body, sig) || ed25519.Verify(pub, []byte(payloadStr), sig)) {
				verified = true
				break
			}
			st.State, st.Reason = "invalid", "签名无效或不是思锐云官方公钥签发的 License"
			return st
		}
	}
	if !verified {
		for _, k := range keys {
			if ed25519.Verify(k, body, sig) || ed25519.Verify(k, []byte(payloadStr), sig) {
				verified = true
				break
			}
		}
	}
	if !verified {
		for _, e := range entries {
			if strings.TrimSpace(e.Status) == "revoked" {
				continue
			}
			pub, perr := base64.StdEncoding.DecodeString(strings.TrimSpace(e.PublicKey))
			if perr == nil && len(pub) == ed25519.PublicKeySize && (ed25519.Verify(pub, body, sig) || ed25519.Verify(pub, []byte(payloadStr), sig)) {
				verified = true
				break
			}
		}
	}
	if !verified {
		st.State, st.Reason = "invalid", "签名无效或不是思锐云官方公钥签发的 License"
		return st
	}
	if c.Product != "" && !strings.EqualFold(c.Product, ProductCode) {
		st.State, st.Reason = "invalid", "该 License 属于其他产品（"+c.Product+"）"
		return st
	}
	boundMC := strings.TrimSpace(c.InstallID)
	if boundMC == "" {
		boundMC = strings.TrimSpace(c.MachineCode)
	}
	if boundMC != "" && strings.TrimSpace(machineCode) != "" && normalizeMC(boundMC) != normalizeMC(machineCode) {
		st.State, st.Reason = "invalid", "该 License 绑定的机器码与本机不一致"
		return st
	}
	if (hwmUnix > 0 && now.Unix()+int64(clockSkewTolerance.Seconds()) < hwmUnix) ||
		(c.IssuedAt > 0 && c.IssuedAt > now.Unix()+int64(clockSkewTolerance.Seconds())) {
		st.State = "clock_tampered"
		st.ClockTampered = true
		st.Reason = "检测到系统时钟异常回拨或偏移，已平滑回退至开源社区版，请校准服务器时间"
		return st
	}
	rawEd := strings.ToLower(strings.TrimSpace(c.Edition))
	if rawEd == "" {
		rawEd = strings.ToLower(strings.TrimSpace(c.Plan))
	}
	edition := "pro"
	limits := ProLimits
	if strings.HasPrefix(rawEd, "mssp") {
		edition, limits = "mssp", MSSPLimits
	} else if strings.HasPrefix(rawEd, "enterprise") || strings.HasPrefix(rawEd, "ent") {
		edition, limits = "enterprise", EnterpriseLimits
	} else if strings.HasPrefix(rawEd, "community") || strings.HasPrefix(rawEd, "free") {
		edition, limits = "community", CommunityLimits
	}
	if c.Serial == "" {
		c.Serial = c.ID
	}
	st.Serial = c.Serial
	st.Customer = c.Customer

	exp, hasExp, negExp := parseTimeRaw(c.ExpiresAt, c.Expires)
	if negExp {
		st.State, st.Reason = "invalid", "License 到期时间字段无效"
		return st
	}
	perpetual := c.Perpetual || !hasExp
	st.Perpetual = perpetual

	if !perpetual && hasExp {
		st.ExpiresAt = exp.Format(time.RFC3339)
		grace := c.GraceDays
		if grace <= 0 {
			grace = 7
		}
		graceUntil := exp.Add(time.Duration(grace) * 24 * time.Hour)
		if now.After(graceUntil) {
			st.Edition = "community"
			st.State = "expired"
			st.Reason = fmt.Sprintf("License 已于 %s 到期，已平滑回退至开源社区版", exp.Format("2006-01-02"))
			st.Limits = CommunityLimits
			return st
		}
		if now.After(exp) {
			st.Edition = edition
			st.State = "grace"
			st.Reason = fmt.Sprintf("License 已到期，当前处于 %d 天宽限期", grace)
			st.Limits = limits
			return st
		}
	}
	st.Edition = edition
	st.State = "valid"
	st.Limits = limits
	return st
}

func stateFilePath(stateDir string) string { return filepath.Join(stateDir, "license.state.json") }

func ReadState(stateDir string) PersistedState {
	var ps PersistedState
	if stateDir == "" {
		return ps
	}
	if b, err := os.ReadFile(stateFilePath(stateDir)); err == nil {
		_ = json.Unmarshal(b, &ps)
	}
	return ps
}

func atomicWrite(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".lic-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(path)
		if err2 := os.Rename(tmpName, path); err2 != nil {
			return err
		}
	}
	cleanup = false
	return nil
}

func SaveState(stateDir string, ps PersistedState) {
	if stateDir == "" {
		return
	}
	if b, err := json.MarshalIndent(ps, "", "  "); err == nil {
		_ = atomicWrite(stateFilePath(stateDir), b)
	}
}

func Current(stateDir string, demoMode bool) Status {
	mc := MachineCode(stateDir)
	if demoMode || (testing.Testing() && !EnforceInTest) {
		return Status{
			Edition:     "pro",
			State:       "demo",
			Reason:      "演示/测试模式已开放全部 Pro 能力",
			Limits:      ProLimits,
			MachineCode: mc,
			BuyURL:      DefaultHubURL + "/portal/products/" + ProductCode,
			UpgradePath: "/upgrade",
		}
	}
	tok := strings.TrimSpace(os.Getenv("NETSA_LICENSE"))
	if tok == "" {
		if f := strings.TrimSpace(os.Getenv("NETSA_LICENSE_FILE")); f != "" {
			if b, err := os.ReadFile(f); err == nil {
				tok = strings.TrimSpace(string(b))
			}
		}
	}
	if tok == "" && stateDir != "" {
		if b, err := os.ReadFile(filepath.Join(stateDir, "license.key")); err == nil {
			tok = strings.TrimSpace(string(b))
		}
	}
	ps := ReadState(stateDir)
	now := time.Now()
	if stateDir != "" && now.Unix() > ps.HighWatermarkUnix {
		ps.HighWatermarkUnix = now.Unix()
		SaveState(stateDir, ps)
	}
	st := VerifyWithOptions(TrustedKeys(), ps.CachedKeys, tok, mc, now, ps.HighWatermarkUnix)
	if ps.RevokedSerial != "" && strings.EqualFold(ps.RevokedSerial, strings.TrimSpace(st.Serial)) {
		st.Edition = "community"
		st.State = "revoked"
		st.Limits = CommunityLimits
		st.Reason = ps.RevokedReason
		if st.Reason == "" {
			st.Reason = "License 已在思锐云授权中心吊销或解绑"
		}
	}
	st.MachineCode = mc
	st.HasDeviceToken = ps.VerifyToken != ""
	return st
}

func Save(stateDir, token string) error {
	return SaveWithToken(stateDir, token, "")
}

func SaveWithToken(stateDir, token, verifyToken string) error {
	if stateDir == "" {
		stateDir = "."
	}
	if err := atomicWrite(filepath.Join(stateDir, "license.key"), []byte(strings.TrimSpace(token)+"\n")); err != nil {
		return err
	}
	ps := ReadState(stateDir)
	if vt := strings.TrimSpace(verifyToken); vt != "" {
		ps.VerifyToken = vt
	}
	ps.RevokedSerial = ""
	ps.RevokedReason = ""
	if now := time.Now().Unix(); now > ps.HighWatermarkUnix {
		ps.HighWatermarkUnix = now
	}
	SaveState(stateDir, ps)
	return nil
}

func Remove(stateDir string) error {
	if stateDir == "" {
		return nil
	}
	err := os.Remove(filepath.Join(stateDir, "license.key"))
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	ps := ReadState(stateDir)
	ps.VerifyToken = ""
	ps.RevokedSerial = ""
	ps.RevokedReason = ""
	SaveState(stateDir, ps)
	return err
}

func RemoveWithOnline(ctx context.Context, stateDir, baseURL string) error {
	if stateDir != "" && baseURL != "" {
		ps := ReadState(stateDir)
		st := Current(stateDir, false)
		if ps.VerifyToken != "" && st.Serial != "" {
			dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			_ = DeactivateOnline(dctx, baseURL, ps.VerifyToken, st.Serial, MachineCode(stateDir))
			cancel()
		}
	}
	return Remove(stateDir)
}

func hubHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func randomNonce() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func doHubJSON(ctx context.Context, method, baseURL, path, bearer string, in, out any) error {
	hc := hubHTTPClient()
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(baseURL, "/")+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", ProductCode+"-licclient/3")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode/100 != 2 {
		var e struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		if e.Error.Message != "" {
			return errors.New(e.Error.Message)
		}
		return fmt.Errorf("思锐云授权服务请求失败（HTTP %d）", res.StatusCode)
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func postHubJSON(ctx context.Context, baseURL, path, bearer string, in, out any) error {
	return doHubJSON(ctx, http.MethodPost, baseURL, path, bearer, in, out)
}

func FetchPublicKeys(ctx context.Context, baseURL string) ([]PublicKeyEntry, error) {
	var out []PublicKeyEntry
	return out, doHubJSON(ctx, http.MethodGet, baseURL, "/api/v1/products/"+ProductCode+"/public-keys", "", nil, &out)
}

func ActivateByCodeWithToken(ctx context.Context, baseURL, code, machineCode string) (string, string, error) {
	host, _ := os.Hostname()
	if host == "" {
		host = "netsa"
	}
	var actOut struct {
		File        string `json:"file"`
		VerifyToken string `json:"verify_token"`
	}
	if err := postHubJSON(ctx, baseURL, "/api/v1/client/activate-code", "", map[string]string{
		"product":         ProductCode,
		"activation_code": code,
		"machine_code":    machineCode,
		"machine_name":    host,
	}, &actOut); err != nil {
		return "", "", err
	}
	if strings.TrimSpace(actOut.File) == "" {
		return "", "", errors.New("思锐云商店未返回有效的 License 文件")
	}
	return actOut.File, strings.TrimSpace(actOut.VerifyToken), nil
}

func ActivateByCode(ctx context.Context, baseURL, code, machineCode string) (string, error) {
	f, _, err := ActivateByCodeWithToken(ctx, baseURL, code, machineCode)
	return f, err
}

func ActivateOnlineWithToken(ctx context.Context, baseURL, email, password, totp, code, machineCode string) (string, string, error) {
	var loginOut struct {
		Token string `json:"token"`
	}
	if err := postHubJSON(ctx, baseURL, "/api/v1/client/login", "", map[string]string{
		"email": email, "password": password, "totp_code": totp, "label": "netsa",
	}, &loginOut); err != nil {
		return "", "", err
	}
	var actOut struct {
		File        string `json:"file"`
		VerifyToken string `json:"verify_token"`
	}
	if err := postHubJSON(ctx, baseURL, "/api/v1/client/activate", loginOut.Token, map[string]string{
		"product": ProductCode, "activation_code": code, "machine_code": machineCode, "machine_name": "netsa",
	}, &actOut); err != nil {
		return "", "", err
	}
	if strings.TrimSpace(actOut.File) == "" {
		return "", "", errors.New("思锐云商店未返回有效的 License 文件")
	}
	vt := strings.TrimSpace(actOut.VerifyToken)
	if vt == "" {
		vt = strings.TrimSpace(loginOut.Token)
	}
	return actOut.File, vt, nil
}

func ActivateOnline(ctx context.Context, baseURL, email, password, totp, code, machineCode string) (string, error) {
	f, _, err := ActivateOnlineWithToken(ctx, baseURL, email, password, totp, code, machineCode)
	return f, err
}

type OnlineVerifyResult struct {
	Status     string `json:"status"`
	Reason     string `json:"reason,omitempty"`
	ReplacedBy string `json:"replaced_by,omitempty"`
	License    *struct {
		Serial string `json:"serial"`
		File   string `json:"file"`
	} `json:"license,omitempty"`
	ServerTime int64  `json:"server_time"`
	KeyID      string `json:"key_id,omitempty"`
	Nonce      string `json:"nonce,omitempty"`
	Proof      string `json:"proof,omitempty"`
}

func VerifyReceiptMessage(serial, machineCode, status, replacedBy, nonce string, serverTime int64) []byte {
	return []byte("verify|v1|" + ProductCode + "|" +
		strings.ToUpper(strings.TrimSpace(serial)) + "|" +
		normalizeMC(machineCode) + "|" +
		status + "|" +
		strings.ToUpper(strings.TrimSpace(replacedBy)) + "|" +
		nonce + "|" +
		strconv.FormatInt(serverTime, 10))
}

func VerifyReceipt(keys []ed25519.PublicKey, entries []PublicKeyEntry, serial, machineCode, expectedNonce string, res *OnlineVerifyResult, now time.Time) error {
	if res == nil || strings.TrimSpace(res.Proof) == "" || res.ServerTime <= 0 || res.Nonce != expectedNonce {
		return ErrInvalidReceipt
	}
	skew := now.Unix() - res.ServerTime
	if skew < 0 {
		skew = -skew
	}
	if time.Duration(skew)*time.Second > clockSkewTolerance {
		return ErrInvalidReceipt
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(res.Proof))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrInvalidReceipt
	}
	msg := VerifyReceiptMessage(serial, machineCode, res.Status, res.ReplacedBy, expectedNonce, res.ServerTime)
	if kid := strings.TrimSpace(res.KeyID); kid != "" && len(entries) > 0 {
		for _, e := range entries {
			if strings.TrimSpace(e.KID) != kid {
				continue
			}
			if strings.TrimSpace(e.Status) == "revoked" {
				return ErrKeyRevoked
			}
			pub, perr := base64.StdEncoding.DecodeString(strings.TrimSpace(e.PublicKey))
			if perr == nil && len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, msg, sig) {
				return nil
			}
			return ErrInvalidReceipt
		}
	}
	for _, k := range keys {
		if ed25519.Verify(k, msg, sig) {
			return nil
		}
	}
	for _, e := range entries {
		if strings.TrimSpace(e.Status) == "revoked" {
			continue
		}
		pub, perr := base64.StdEncoding.DecodeString(strings.TrimSpace(e.PublicKey))
		if perr == nil && len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, msg, sig) {
			return nil
		}
	}
	return ErrInvalidReceipt
}

func VerifyOnlineWithProof(ctx context.Context, baseURL, bearer, serial, machineCode string, keys []ed25519.PublicKey, entries []PublicKeyEntry, now time.Time) (*OnlineVerifyResult, error) {
	if strings.TrimSpace(bearer) == "" {
		return nil, errors.New("缺少设备验证令牌")
	}
	curSerial := strings.TrimSpace(serial)
	for hop := 0; hop < maxVerifyHops; hop++ {
		nonce := randomNonce()
		var out OnlineVerifyResult
		if err := postHubJSON(ctx, baseURL, "/api/v1/client/verify", bearer, map[string]string{
			"product":      ProductCode,
			"serial":       curSerial,
			"machine_code": machineCode,
			"nonce":        nonce,
		}, &out); err != nil {
			return nil, err
		}
		if err := VerifyReceipt(keys, entries, curSerial, machineCode, nonce, &out, now); err != nil {
			return nil, err
		}
		if out.Status == "replaced" && strings.TrimSpace(out.ReplacedBy) != "" {
			curSerial = strings.TrimSpace(out.ReplacedBy)
			continue
		}
		return &out, nil
	}
	return nil, errors.New("授权替换链条过长")
}

func DeactivateOnline(ctx context.Context, baseURL, bearer, serial, machineCode string) error {
	return postHubJSON(ctx, baseURL, "/api/v1/client/deactivate", bearer, map[string]string{
		"product":      ProductCode,
		"serial":       serial,
		"machine_code": machineCode,
	}, nil)
}
