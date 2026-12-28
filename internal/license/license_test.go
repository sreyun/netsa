package license

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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
	if st2.State != "valid" || st2.Edition != "pro" || st2.Limits.MaxSources != 0 || !st2.Limits.AllowAI || !st2.Limits.AllowAutoBlock || !st2.Limits.AllowSSO || st2.Perpetual {
		t.Fatalf("unexpected pro status: %+v", st2)
	}

	perp := sign(t, priv, Claims{
		ID:        "NETSA-2026-PERP",
		Product:   "netsa",
		Edition:   "pro",
		ExpiresAt: json.RawMessage(`0`),
	})
	stPerp := Verify([]ed25519.PublicKey{pub}, "NETSA-LIC1."+perp, now)
	if stPerp.State != "valid" || !stPerp.Perpetual {
		t.Fatalf("expected perpetual valid: %+v", stPerp)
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

	var gotPath string
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"file": "NETSA-LIC1." + perp})
	}))
	defer hub.Close()
	gotFile, err := ActivateByCode(context.Background(), hub.URL, "AAAAA-BBBBB-CCCCC-DDDDD", "MC-TEST12345678")
	if err != nil || gotPath != "/api/v1/client/activate-code" || !strings.HasPrefix(gotFile, "NETSA-LIC1.") {
		t.Fatalf("ActivateByCode failed: path=%q file=%q err=%v", gotPath, gotFile, err)
	}
}
