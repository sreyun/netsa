// Package license verifies LicenseHub (https://store.sreyun.com) Ed25519
// licenses for netsa and enforces Community Edition boundaries gracefully.
package license

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	ProductCode   = "netsa"
	DefaultHubURL = "https://store.sreyun.com"
	DefaultPubKey = "Bk1hRbMVY4ePh8y0MUV41OvcTD+bIR6JzKCc5w9x0nk="
)

// EnforceInTest is set to true only in license unit tests so existing API tests stay untouched.
var EnforceInTest bool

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
	ID        string          `json:"id,omitempty"`
	Customer  string          `json:"customer"`
	Product   string          `json:"product,omitempty"`
	Serial    string          `json:"serial,omitempty"`
	Edition   string          `json:"edition,omitempty"`
	Plan      string          `json:"plan,omitempty"`
	Alg       string          `json:"alg,omitempty"`
	ExpiresAt json.RawMessage `json:"expires_at,omitempty"`
	Expires   string          `json:"expires,omitempty"`
	GraceDays int             `json:"grace_days,omitempty"`
	Perpetual bool            `json:"perpetual,omitempty"`
	Limits    map[string]int  `json:"limits,omitempty"`
}

type Status struct {
	Edition     string `json:"edition"`
	State       string `json:"state"`
	Reason      string `json:"reason,omitempty"`
	Serial      string `json:"serial,omitempty"`
	Customer    string `json:"customer,omitempty"`
	ExpiresAt   string `json:"expires_at,omitempty"`
	Perpetual   bool   `json:"perpetual,omitempty"`
	Limits      Limits `json:"limits"`
	MachineCode string `json:"machine_code"`
	BuyURL      string `json:"buy_url"`
	UpgradePath string `json:"upgrade_path"`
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

func parseTimeRaw(raw json.RawMessage, fallback string) (time.Time, bool) {
	if len(raw) > 0 {
		var unix int64
		if json.Unmarshal(raw, &unix) == nil && unix > 0 {
			return time.Unix(unix, 0).UTC(), true
		}
		var s string
		if json.Unmarshal(raw, &s) == nil {
			if t, ok := parseTime(s); ok {
				return t, true
			}
		}
	}
	return parseTime(fallback)
}

func Verify(keys []ed25519.PublicKey, token string, now time.Time) Status {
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
	for _, k := range keys {
		if ed25519.Verify(k, body, sig) || ed25519.Verify(k, []byte(payloadStr), sig) {
			verified = true
			break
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

	exp, hasExp := parseTimeRaw(c.ExpiresAt, c.Expires)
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
	st := Verify(TrustedKeys(), tok, time.Now())
	st.MachineCode = mc
	return st
}

func Save(stateDir, token string) error {
	if stateDir == "" {
		stateDir = "."
	}
	_ = os.MkdirAll(stateDir, 0o700)
	return os.WriteFile(filepath.Join(stateDir, "license.key"), []byte(strings.TrimSpace(token)+"\n"), 0o600)
}

func Remove(stateDir string) error {
	if stateDir == "" {
		return nil
	}
	err := os.Remove(filepath.Join(stateDir, "license.key"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func postHubJSON(ctx context.Context, baseURL, path, bearer string, in, out any) error {
	hc := &http.Client{Timeout: 15 * time.Second}
	b, _ := json.Marshal(in)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", ProductCode+"-licclient/2")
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
	return json.Unmarshal(raw, out)
}

func ActivateByCode(ctx context.Context, baseURL, code, machineCode string) (string, error) {
	host, _ := os.Hostname()
	if host == "" {
		host = "netsa"
	}
	var actOut struct {
		File string `json:"file"`
	}
	if err := postHubJSON(ctx, baseURL, "/api/v1/client/activate-code", "", map[string]string{
		"product":         ProductCode,
		"activation_code": code,
		"machine_code":    machineCode,
		"machine_name":    host,
	}, &actOut); err != nil {
		return "", err
	}
	if strings.TrimSpace(actOut.File) == "" {
		return "", errors.New("思锐云商店未返回有效的 License 文件")
	}
	return actOut.File, nil
}

func ActivateOnline(ctx context.Context, baseURL, email, password, totp, code, machineCode string) (string, error) {
	var loginOut struct {
		Token string `json:"token"`
	}
	if err := postHubJSON(ctx, baseURL, "/api/v1/client/login", "", map[string]string{
		"email": email, "password": password, "totp_code": totp, "label": "netsa",
	}, &loginOut); err != nil {
		return "", err
	}
	var actOut struct {
		File string `json:"file"`
	}
	if err := postHubJSON(ctx, baseURL, "/api/v1/client/activate", loginOut.Token, map[string]string{
		"product": ProductCode, "activation_code": code, "machine_code": machineCode, "machine_name": "netsa",
	}, &actOut); err != nil {
		return "", err
	}
	if strings.TrimSpace(actOut.File) == "" {
		return "", errors.New("思锐云商店未返回有效的 License 文件")
	}
	return actOut.File, nil
}
