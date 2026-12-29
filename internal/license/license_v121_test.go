package license

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func signNetsaTestToken(t *testing.T, priv ed25519.PrivateKey, c Claims) string {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, b)
	return "NETSA-LIC1." + base64.RawURLEncoding.EncodeToString(b) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestNetsaLicenseV121Hardening(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	mc := "MC-NETSA-TEST001"

	// 1. Negative expires_at rejected
	negTok := signNetsaTestToken(t, priv, Claims{
		ID: "NETSA-NEG-1", Product: ProductCode, Edition: "pro", ExpiresAt: json.RawMessage(`-50`),
	})
	if st := Verify([]ed25519.PublicKey{pub}, negTok, now); st.State != "invalid" || st.Edition != "community" {
		t.Fatalf("negative expires_at accepted: %+v", st)
	}

	// 2. Revoked KID rejected
	revTok := signNetsaTestToken(t, priv, Claims{
		ID: "NETSA-REV-1", KeyID: "2026-revoked", Product: ProductCode, Edition: "pro", IssuedAt: now.Add(-time.Hour).Unix(), ExpiresAt: json.RawMessage(`0`),
	})
	entries := []PublicKeyEntry{{KID: "2026-revoked", PublicKey: pubB64, Status: "revoked"}}
	if st := VerifyWithOptions([]ed25519.PublicKey{pub}, entries, revTok, mc, now, 0); st.State != "invalid" {
		t.Fatalf("revoked key accepted: %+v", st)
	}

	// 3. Machine mismatch & clock rollback rejected
	okTok := signNetsaTestToken(t, priv, Claims{
		ID: "NETSA-OK-1", KeyID: "2026-live", Product: ProductCode, Edition: "pro", InstallID: mc, IssuedAt: now.Add(-time.Hour).Unix(), ExpiresAt: json.RawMessage(`0`),
	})
	if st := VerifyWithOptions([]ed25519.PublicKey{pub}, nil, okTok, "MC-OTHER", now, 0); st.State != "invalid" {
		t.Fatalf("wrong machine accepted: %+v", st)
	}
	if st := VerifyWithOptions([]ed25519.PublicKey{pub}, nil, okTok, mc, now, now.Add(2*time.Hour).Unix()); st.State != "clock_tampered" || !st.ClockTampered {
		t.Fatalf("expected clock_tampered, got %+v", st)
	}

	// 4. Device token + signed verify receipt + replaced_by traversal
	mode := "forged"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/client/activate-code":
			_ = json.NewEncoder(w).Encode(map[string]string{"file": okTok, "verify_token": "lhd_netsa_tok"})
		case "/api/v1/client/verify":
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			if mode == "forged" {
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid", "server_time": now.Unix(), "nonce": in["nonce"], "proof": "bad"})
				return
			}
			st, rep := "valid", ""
			if in["serial"] == "NETSA-OK-1" {
				st, rep = "replaced", "NETSA-OK-2"
			}
			msg := VerifyReceiptMessage(in["serial"], in["machine_code"], st, rep, in["nonce"], now.Unix())
			sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, msg))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": st, "replaced_by": rep, "server_time": now.Unix(),
				"key_id": "2026-live", "nonce": in["nonce"], "proof": sig,
			})
		}
	}))
	defer srv.Close()

	_, vtok, err := ActivateByCodeWithToken(context.Background(), srv.URL, "AAAAA-BBBBB-CCCCC-DDDDD", mc)
	if err != nil || vtok != "lhd_netsa_tok" {
		t.Fatalf("ActivateByCodeWithToken failed: vtok=%q err=%v", vtok, err)
	}
	if _, err := VerifyOnlineWithProof(context.Background(), srv.URL, vtok, "NETSA-OK-1", mc, []ed25519.PublicKey{pub}, nil, now); !errors.Is(err, ErrInvalidReceipt) {
		t.Fatalf("expected ErrInvalidReceipt on forged proof, got %v", err)
	}
	mode = "replace"
	res, err := VerifyOnlineWithProof(context.Background(), srv.URL, vtok, "NETSA-OK-1", mc, []ed25519.PublicKey{pub}, nil, now)
	if err != nil || res.Status != "valid" {
		t.Fatalf("VerifyOnlineWithProof replaced->valid failed: %+v %v", res, err)
	}
}
