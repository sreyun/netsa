package alert

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// ActionPayload 是附带在钉钉 / 企微 / 飞书快捷处置链接中的防伪造短期签名载荷。
type ActionPayload struct {
	Action string `json:"a"`   // block_ip | mark_fp | resolve
	Target string `json:"t"`   // IP 或事件 ID
	IncID  uint64 `json:"i"`   // 事件编号
	Exp    int64  `json:"exp"` // Unix 过期秒数
}

// SignActionToken 使用 HMAC-SHA256 生成短期一次性 IM 快捷审批令牌。
func SignActionToken(secret []byte, p ActionPayload, ttl time.Duration) string {
	if len(secret) == 0 {
		return ""
	}
	if ttl <= 0 {
		ttl = 2 * time.Hour
	}
	p.Exp = time.Now().Add(ttl).Unix()
	raw, err := json.Marshal(p)
	if err != nil {
		return ""
	}
	body := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(body))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return body + "." + sig
}

// VerifyActionToken 校验 IM 快捷审批令牌的签名与有效期。
func VerifyActionToken(secret []byte, tok string, now time.Time) (ActionPayload, error) {
	if len(secret) == 0 {
		return ActionPayload{}, errors.New("未配置动作签名密钥")
	}
	body, sig, ok := strings.Cut(strings.TrimSpace(tok), ".")
	if !ok || body == "" || sig == "" {
		return ActionPayload{}, errors.New("令牌格式无效")
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(body))
	wantSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(wantSig)) {
		return ActionPayload{}, errors.New("令牌签名校验失败")
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return ActionPayload{}, errors.New("令牌解码失败")
	}
	var p ActionPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return ActionPayload{}, errors.New("令牌载荷无效")
	}
	if p.Exp <= now.Unix() {
		return ActionPayload{}, errors.New("快捷审批令牌已过期，请在控制台内操作")
	}
	return p, nil
}
