package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func sign(t *testing.T, priv ed25519.PrivateKey, c Claims) string {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, b)
	return base64.RawURLEncoding.EncodeToString(b) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestNetsaLicenseHub(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 6, 10, 0, 0, 0, 0, time.UTC)

	st := Verify([]ed25519.PublicKey{pub}, "", now)
	if st.Edition != "community" || st.Limits.MaxSources != 3 || st.Limits.AllowAI || st.Limits.AllowAutoBlock || st.Limits.AllowSSO {
		t.Fatalf("unexpected community status: %+v", st)
	}

	tok := sign(t, priv, Claims{
		ID:        "NETSA-2026-001",
		Product:   "netsa",
		Edition:   "pro",
		Plan:      "pro-month",
		Customer:  "SecOps Team",
		ExpiresAt: json.RawMessage(`1783641600`),
		GraceDays: 7,
	})
	st2 := Verify([]ed25519.PublicKey{pub}, "NETSA-LIC1."+tok, now)
	if st2.State != "valid" || st2.Edition != "pro" || st2.Limits.MaxSources != 0 || !st2.Limits.AllowAI || !st2.Limits.AllowAutoBlock || !st2.Limits.AllowSSO {
		t.Fatalf("unexpected pro status: %+v", st2)
	}

	expired := sign(t, priv, Claims{
		Product:   "netsa",
		Edition:   "pro",
		ExpiresAt: json.RawMessage(`"` + now.Add(-15*24*time.Hour).Format(time.RFC3339) + `"`),
		GraceDays: 7,
	})
	st3 := Verify([]ed25519.PublicKey{pub}, expired, now)
	if st3.State != "expired" || st3.Edition != "community" || st3.Limits.MaxSources != 3 {
		t.Fatalf("expected expired downgrade: %+v", st3)
	}
}
