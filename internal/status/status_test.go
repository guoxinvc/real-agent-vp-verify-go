package status

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"realagent/vp-sdk/internal/api"
)

func TestExtractURL(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{"string", `"https://relay.example/status/1"`, "https://relay.example/status/1", false},
		{"object", `{"id":"https://relay.example/status/1","type":"X"}`, "https://relay.example/status/1", false},
		{"missing", ``, "", true},
		{"null", `null`, "", true},
		{"empty", `""`, "", true},
		{"number", `123`, "", true},
		{"objectWithoutID", `{"type":"X"}`, "", true},
		{"objectIDNumber", `{"id":123}`, "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := extractURL(json.RawMessage(tc.raw))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestValidateURL(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		wantErr bool
	}{
		{"https", "https://relay.example/status/1", false},
		{"loopbackV4", "http://127.0.0.1:8080/status", false},
		{"loopbackV6", "http://[::1]:8080/status", false},
		{"httpNonLoopback", "http://example.com/status", true},
		{"relative", "/status", true},
		{"ftp", "ftp://relay.example/status", true},
		{"userinfo", "https://user:pass@relay.example/status", true},
		{"fragment", "https://relay.example/status#x", true},
		{"tooLong", "https://relay.example/" + strings.Repeat("a", 2048), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := validateURL(tc.raw)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %q", tc.raw)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestVerifyMapsStatusesAndFailures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status":
			fmt.Fprintf(w, `{"code":0,"data":{"status":%s}}`, r.URL.Query().Get("s"))
		case "/code1":
			fmt.Fprint(w, `{"code":1,"message":"vc not found","data":null}`)
		case "/http500":
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, `{"code":0,"data":{"status":0}}`)
		case "/badjson":
			fmt.Fprint(w, "not json")
		case "/datanull":
			fmt.Fprint(w, `{"code":0,"data":null}`)
		case "/nostatus":
			fmt.Fprint(w, `{"code":0,"data":{}}`)
		case "/statusstring":
			fmt.Fprint(w, `{"code":0,"data":{"status":"0"}}`)
		case "/redirect":
			http.Redirect(w, r, "/status?s=0", http.StatusFound)
		case "/large":
			fmt.Fprintf(w, `{"code":0,"data":{"status":0},"pad":%q}`, strings.Repeat("a", 70_000))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tests := []struct {
		name       string
		path       string
		wantReason api.Reason
		wantErr    bool
	}{
		{"normal", "/status?s=0", 0, false},
		{"expiringSoon", "/status?s=2", 0, false},
		{"expiredHandledLocally", "/status?s=3", 0, false},
		{"revoked", "/status?s=1", api.ReasonCredentialRevoked, true},
		{"unknownStatus", "/status?s=4", api.ReasonCredentialStatusUnavailable, true},
		{"codeNonZero", "/code1", api.ReasonCredentialStatusUnavailable, true},
		{"http500", "/http500", api.ReasonCredentialStatusUnavailable, true},
		{"badJSON", "/badjson", api.ReasonCredentialStatusUnavailable, true},
		{"dataNull", "/datanull", api.ReasonCredentialStatusUnavailable, true},
		{"statusMissing", "/nostatus", api.ReasonCredentialStatusUnavailable, true},
		{"statusString", "/statusstring", api.ReasonCredentialStatusUnavailable, true},
		{"redirect", "/redirect", api.ReasonCredentialStatusUnavailable, true},
		{"largeBody", "/large", api.ReasonCredentialStatusUnavailable, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := json.RawMessage(strconv.Quote(srv.URL + tc.path))
			err := Verify(context.Background(), raw)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			requireReason(t, err, tc.wantReason)
		})
	}
}

func TestVerifyMissingAndInvalidURL(t *testing.T) {
	requireReason(t, Verify(context.Background(), nil), api.ReasonCredentialStatusInvalid)

	raw := json.RawMessage(`"http://example.com/status"`)
	requireReason(t, Verify(context.Background(), raw), api.ReasonCredentialStatusInvalid)
}

func TestVerifyContextCanceled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		fmt.Fprint(w, `{"code":0,"data":{"status":0}}`)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	raw := json.RawMessage(strconv.Quote(srv.URL + "/status"))
	requireReason(t, Verify(ctx, raw), api.ReasonCredentialStatusUnavailable)
}

func requireReason(t *testing.T, err error, want api.Reason) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error with reason %s, got nil", want)
	}
	var ve *api.VerifyError
	if !errors.As(err, &ve) {
		t.Fatalf("expected *api.VerifyError, got %T: %v", err, err)
	}
	if ve.Reason != want {
		t.Fatalf("got reason %s, want %s (%v)", ve.Reason, want, err)
	}
	if ve.Stage != stage || ve.Field != field {
		t.Fatalf("unexpected stage/field: %s/%s", ve.Stage, ve.Field)
	}
}
