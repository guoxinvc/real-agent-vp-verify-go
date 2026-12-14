// Package status 强制校验内层 VC payload 的 credentialStatus 状态接口。
//
// 状态语义: 0=正常, 1=已吊销, 3=已过期, 2=即将过期。状态接口只负责吊销:
// 0/2/3 均视为通过(过期由本地 validFrom/validUntil 校验负责); 1 以及任何查询失败均 fail-closed。
package status

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"realagent/vp-sdk/internal/api"
)

const (
	stage        = "vc.status"
	field        = "credentialStatus"
	maxURLLength = 2048
	maxBodyBytes = 64 << 10
)

var httpClient = newHTTPClient()

func newHTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = (&net.Dialer{
		Timeout:   2 * time.Second,
		KeepAlive: 30 * time.Second,
	}).DialContext
	transport.TLSHandshakeTimeout = 2 * time.Second
	transport.ResponseHeaderTimeout = 3 * time.Second

	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Verify 校验 VC payload 顶层 credentialStatus。正常(0/2)返回 nil,
// 其余情况返回 *api.VerifyError。
func Verify(ctx context.Context, raw json.RawMessage) error {
	if ctx == nil {
		ctx = context.Background()
	}

	rawURL, err := extractURL(raw)
	if err != nil {
		return err
	}
	u, err := validateURL(rawURL)
	if err != nil {
		return err
	}
	code, err := fetch(ctx, u)
	if err != nil {
		return err
	}

	switch code {
	case 0, 2:
		return nil
	case 3: // 过期由本地 validFrom/validUntil 校验负责,状态接口只拦截吊销
		return nil
	case 1:
		return verr(api.ReasonCredentialRevoked,
			fmt.Sprintf("credential revoked (status=1): %s", rawURL), nil)
	default:
		return unavailable(
			fmt.Sprintf("unknown credential status code %d: %s", code, rawURL), nil)
	}
}

// extractURL 支持字符串 URL,或 W3C 对象形式的 id。
func extractURL(raw json.RawMessage) (string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", invalid("credentialStatus missing", nil)
	}

	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		s = strings.TrimSpace(s)
		if s == "" {
			return "", invalid("credentialStatus URL is empty", nil)
		}
		return s, nil
	}

	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err == nil {
		idRaw, ok := obj["id"]
		if !ok {
			return "", invalid("credentialStatus.id must be a non-empty string", nil)
		}
		var id string
		if err := json.Unmarshal(idRaw, &id); err != nil {
			return "", invalid("credentialStatus.id must be a string", nil)
		}
		id = strings.TrimSpace(id)
		if id == "" {
			return "", invalid("credentialStatus.id must be a non-empty string", nil)
		}
		return id, nil
	}

	return "", invalid("credentialStatus must be a string URL or object with id", nil)
}

// validateURL 仅允许 https;http 仅允许字面量回环地址(本地测试用)。
func validateURL(raw string) (*url.URL, error) {
	if len(raw) > maxURLLength {
		return nil, invalid("credentialStatus URL too long", nil)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, invalid("invalid credentialStatus URL: "+err.Error(), err)
	}
	if !u.IsAbs() || u.Host == "" {
		return nil, invalid("credentialStatus URL must be absolute with host", nil)
	}
	if u.User != nil {
		return nil, invalid("credentialStatus URL must not contain userinfo", nil)
	}
	if u.Fragment != "" {
		return nil, invalid("credentialStatus URL must not contain fragment", nil)
	}

	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !isLiteralLoopback(u.Hostname()) {
			return nil, invalid("http credentialStatus URL only allowed for loopback", nil)
		}
	default:
		return nil, invalid("credentialStatus URL must use https", nil)
	}
	return u, nil
}

func isLiteralLoopback(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type statusResponse struct {
	Code *int `json:"code"`
	Data *struct {
		Status *int `json:"status"`
	} `json:"data"`
}

func fetch(ctx context.Context, u *url.URL) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, unavailable("invalid credential status request: "+err.Error(), err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, unavailable("credential status request failed: "+err.Error(), err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, unavailable(
			fmt.Sprintf("credential status endpoint returned HTTP %d", resp.StatusCode), nil)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return 0, unavailable("failed to read credential status response: "+err.Error(), err)
	}
	if len(body) > maxBodyBytes {
		return 0, unavailable("credential status response exceeds 64 KB", nil)
	}

	var parsed statusResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return 0, unavailable("invalid credential status response JSON: "+err.Error(), err)
	}
	if parsed.Code == nil {
		return 0, unavailable("credential status endpoint code missing", nil)
	}
	if *parsed.Code != 0 {
		return 0, unavailable(
			fmt.Sprintf("credential status endpoint code=%d", *parsed.Code), nil)
	}
	if parsed.Data == nil || parsed.Data.Status == nil {
		return 0, unavailable("credential status data.status missing", nil)
	}
	return *parsed.Data.Status, nil
}

func verr(reason api.Reason, msg string, cause error) *api.VerifyError {
	return &api.VerifyError{
		Reason:  reason,
		Stage:   stage,
		Field:   field,
		Message: msg,
		Cause:   cause,
	}
}

func invalid(msg string, cause error) error {
	return verr(api.ReasonCredentialStatusInvalid, msg, cause)
}

func unavailable(msg string, cause error) error {
	return verr(api.ReasonCredentialStatusUnavailable, msg, cause)
}
