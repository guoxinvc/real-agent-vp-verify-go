package vpsdk_test

import (
	"context"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/sm3"
	vpsdk "realagent/vp-sdk"
)

func TestVerifyVPWithCredentialStatus(t *testing.T) {
	statusSrv := newStatusServer(t)

	issuer, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate issuer key: %v", err)
	}
	holder, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate holder key: %v", err)
	}
	issuerPub := publicHex(issuer)
	holderPub := publicHex(holder)

	tests := []struct {
		name       string
		status     string // 空表示 VC 不带 credentialStatus
		wantErr    bool
		wantReason vpsdk.Reason
	}{
		{"normal", "0", false, 0},
		{"expiringSoon", "2", false, 0},
		{"expiredHandledLocally", "3", false, 0},
		{"revoked", "1", true, vpsdk.ReasonCredentialRevoked},
		{"missingStatus", "", true, vpsdk.ReasonCredentialStatusInvalid},
		{"statusServiceFailure", "500", true, vpsdk.ReasonCredentialStatusUnavailable},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var statusURL string
			if tc.status != "" {
				statusURL = statusSrv.URL + "/status?s=" + tc.status
			}
			vc := makeVC(t, issuer, holderPub, statusURL)
			vp := makeVP(t, holderPub, holder, vc)

			res, err := vpsdk.VerifyVP(context.Background(), vp, issuerPub,
				vpsdk.WithNonce("n1"), vpsdk.WithAud("verifier"))
			if tc.wantErr {
				requireReason(t, err, tc.wantReason)
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.Holder != holderPub {
				t.Fatalf("holder = %q, want %q", res.Holder, holderPub)
			}
			if res.InnerVC == nil || res.InnerVC.CredentialSubject["id"] != holderPub {
				t.Fatalf("inner VC subject mismatch: %#v", res.InnerVC)
			}
		})
	}
}

func newStatusServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/status" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("s") == "500" {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, `{"code":0,"data":{"status":0}}`)
			return
		}
		fmt.Fprintf(w, `{"code":0,"data":{"status":%s}}`, r.URL.Query().Get("s"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func makeVC(t *testing.T, issuer *sm2.PrivateKey, holderPub, statusURL string) string {
	t.Helper()
	payload := map[string]any{
		"issuer":  "did:gxdid:test-issuer",
		"iat":     1700000000,
		"_sd_alg": "SM3",
		"credentialSubject": map[string]any{
			"id":        holderPub,
			"agentName": "test001",
		},
	}
	if statusURL != "" {
		payload["credentialStatus"] = statusURL
	}
	return signJWT(t, map[string]any{
		"alg": "SM2",
		"typ": "vc+sd-jwt",
		"kid": "did:gxdid:test-issuer",
	}, payload, issuer)
}

func makeVP(t *testing.T, holderPub string, holder *sm2.PrivateKey, vcJWT string) string {
	t.Helper()

	disclosureRaw, err := json.Marshal([]any{
		"salt-vp",
		"id",
		"data:application/vc+sd-jwt," + vcJWT,
	})
	if err != nil {
		t.Fatalf("marshal disclosure: %v", err)
	}
	disclosure := base64.RawURLEncoding.EncodeToString(disclosureRaw)
	digestBytes := sm3.Sum([]byte(disclosure))
	digest := base64.RawURLEncoding.EncodeToString(digestBytes[:])

	payload := map[string]any{
		"type":    "VerifiablePresentation",
		"holder":  holderPub,
		"_sd_alg": "SM3",
		"verifiableCredential": []any{
			map[string]any{"_sd": []string{digest}},
		},
		"nonce": "n1",
		"aud":   "verifier",
		"iat":   1767225600,
		"exp":   1798761600,
	}
	jwt := signJWT(t, map[string]any{
		"alg": "SM2",
		"typ": "vp+sd-jwt",
		"kid": holderPub,
	}, payload, holder)
	return jwt + "~" + disclosure
}

func signJWT(t *testing.T, header, payload map[string]any, key *sm2.PrivateKey) string {
	t.Helper()

	headerRaw, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	payloadRaw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	headerB64 := base64.RawURLEncoding.EncodeToString(headerRaw)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadRaw)
	signingInput := headerB64 + "." + payloadB64

	sig, err := sm2.SignASN1(rand.Reader, key, []byte(signingInput),
		sm2.NewSM2SignerOption(true, nil))
	if err != nil {
		t.Fatalf("sign JWT: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func publicHex(key *sm2.PrivateKey) string {
	return hex.EncodeToString(elliptic.Marshal(key.PublicKey.Curve,
		key.PublicKey.X, key.PublicKey.Y))
}

func requireReason(t *testing.T, err error, want vpsdk.Reason) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error with reason %s, got nil", want)
	}
	var ve *vpsdk.VerifyError
	if !errors.As(err, &ve) {
		t.Fatalf("expected *VerifyError, got %T: %v", err, err)
	}
	if ve.Reason != want {
		t.Fatalf("got reason %s, want %s (%v)", ve.Reason, want, err)
	}
	if ve.Stage != "vc.status" || ve.Field != "credentialStatus" {
		t.Fatalf("unexpected stage/field: %s/%s", ve.Stage, ve.Field)
	}
}
