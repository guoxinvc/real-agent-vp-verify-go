package codec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"realagent/vp-sdk/internal/api"
	"realagent/vp-sdk/internal/sdjwt"
	"realagent/vp-sdk/internal/sm2"
	"realagent/vp-sdk/internal/sm3"
	"realagent/vp-sdk/internal/status"
	"realagent/vp-sdk/internal/validity"
)

// verifyVC 验证一条 VC SD-JWT,使用调用方传入的 issuer 公钥。spec §7。
// 不对外暴露:仅由 VerifyVP 递归调用。
func verifyVC(ctx context.Context, vcSdJwt, issuerPublicKey string, opts []api.Option) (*api.VCVerifyResult, error) {
	if vcSdJwt == "" {
		return nil, ve(api.ReasonInvalidArgument, "vc.verify", "", "empty vcSdJwt", nil)
	}
	if issuerPublicKey == "" {
		return nil, ve(api.ReasonInvalidArgument, "vc.verify", "issuerPublicKey", "empty issuerPublicKey", nil)
	}

	cfg := api.NewConfig(opts)

	jwtStr, disclosures, err := sdjwt.Split(vcSdJwt)
	if err != nil {
		return nil, ve(api.ReasonMalformedJWT, "vc.split", "", err.Error(), err)
	}
	hB64, pB64, sigB64, err := sdjwt.ParseJWT(jwtStr)
	if err != nil {
		return nil, ve(api.ReasonMalformedJWT, "vc.jwt", "", err.Error(), err)
	}

	header, err := decodeHeader(hB64)
	if err != nil {
		return nil, ve(api.ReasonHeaderInvalid, "vc.header", "", err.Error(), err)
	}
	if err := header.check("vc+sd-jwt"); err != nil {
		return nil, ve(api.ReasonHeaderInvalid, "vc.header", "", err.Error(), err)
	}

	payload, err := decodePayload(pB64)
	if err != nil {
		return nil, ve(api.ReasonPayloadInvalid, "vc.payload", "", err.Error(), err)
	}
	if payload.Issuer == "" {
		return nil, ve(api.ReasonPayloadInvalid, "vc.payload", "issuer", "issuer missing", nil)
	}
	if payload.SDAlg != "SM3" {
		return nil, ve(api.ReasonPayloadInvalid, "vc.payload", "_sd_alg", "expected SM3", nil)
	}

	// VC 签发方公钥由调用方传入(header.KID 不参与派发,仅做存在性校验)
	pubHex := issuerPublicKey

	sigDER, err := sdjwt.Base64URLDecode(sigB64)
	if err != nil {
		return nil, ve(api.ReasonMalformedJWT, "vc.signature", "", "bad base64url sig: "+err.Error(), err)
	}
	signingInput := hB64 + "." + pB64
	if err := sm2.Verify(pubHex, []byte(signingInput), sigDER); err != nil {
		return nil, ve(api.ReasonSigInvalid, "vc.signature", "", "SM2 verify failed", err)
	}

	// 校验 disclosure 摘要 + 解码合并
	subjectMap, decoded, err := processDisclosures(payload.SD, disclosures, payload.CredentialSubject)
	if err != nil {
		return nil, err
	}

	// 有效期(opt-in)
	if cfg.VerifyValidityAt != nil {
		if err := checkVCValidity(payload, *cfg.VerifyValidityAt); err != nil {
			return nil, err
		}
	}

	// 解析 validFrom/validUntil(空字符串→nil;格式错误→失败)
	vf, err := parseOptionalRFC3339(payload.ValidFrom, "validFrom")
	if err != nil {
		return nil, err
	}
	vu, err := parseOptionalRFC3339(payload.ValidUntil, "validUntil")
	if err != nil {
		return nil, err
	}

	// 强制状态校验:0/2 通过,1 吊销,3 过期,其他/查询失败 fail-closed
	if err := status.Verify(ctx, payload.CredentialStatus); err != nil {
		return nil, err
	}

	return &api.VCVerifyResult{
		Issuer:            payload.Issuer,
		IssuedAt:          optionalTime(payload.IssuedAt),
		ValidFrom:         vf,
		ValidUntil:        vu,
		Disclosures:       decoded,
		CredentialSubject: subjectMap,
	}, nil
}

// checkVCValidity 校验 VC 时间窗(validFrom/validUntil 是 RFC 3339 字符串)。
func checkVCValidity(p *vcPayload, now time.Time) error {
	from, err := parseOptionalRFC3339(p.ValidFrom, "validFrom")
	if err != nil {
		return err
	}
	until, err := parseOptionalRFC3339(p.ValidUntil, "validUntil")
	if err != nil {
		return err
	}
	// parseOptionalRFC3339 返回的是 *time.Time,这里解引用为 time.Time(零值表示无界)
	var fromT, untilT time.Time
	if from != nil {
		fromT = *from
	}
	if until != nil {
		untilT = *until
	}
	if err := validity.CheckWindow(now, fromT, untilT); err != nil {
		if errors.Is(err, validity.ErrExpired) {
			return ve(api.ReasonValidityOutOfRange, "vc.validity", "validUntil", "VC expired", err)
		}
		return ve(api.ReasonValidityOutOfRange, "vc.validity", "validFrom", "VC not yet valid", err)
	}
	return nil
}

// parseOptionalRFC3339 解析 RFC 3339 时间字符串。
// 空字符串返回 nil;格式非法返回 *VerifyError(field 用提供的 name)。
func parseOptionalRFC3339(s, field string) (*time.Time, error) {
	if s == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil, ve(api.ReasonPayloadInvalid, "vc.validity", field, "bad RFC3339: "+err.Error(), err)
	}
	return &t, nil
}

// vcPayload 是 VC SD-JWT 的 JWT 载荷结构。
// 注意:
//   - issuer / validFrom / validUntil 是 W3C VC 数据模型字段
//   - iat 是 JWT 标准 NumericDate(int64,UNIX 秒)
type vcPayload struct {
	Issuer            string          `json:"issuer"`
	Subject           string          `json:"sub"`
	SDAlg             string          `json:"_sd_alg"`
	SD                []string        `json:"_sd"`
	CredentialSubject map[string]any  `json:"credentialSubject"`
	IssuedAt          int64           `json:"iat,omitempty"`
	ValidFrom         string          `json:"validFrom,omitempty"`
	ValidUntil        string          `json:"validUntil,omitempty"`
	CredentialStatus  json.RawMessage `json:"credentialStatus"`
}

func decodePayload(pB64 string) (*vcPayload, error) {
	raw, err := sdjwt.Base64URLDecode(pB64)
	if err != nil {
		return nil, fmt.Errorf("bad base64url payload: %w", err)
	}
	var p vcPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("bad payload JSON: %w", err)
	}
	return &p, nil
}

// processDisclosures 校验每个 disclosure 的摘要 ∈ _sd[],并解码后合并到 subject。
func processDisclosures(sdList []string, disclosures []string, rawSubject map[string]any) (map[string]any, []api.Disclosure, error) {
	sdSet := make(map[string]struct{}, len(sdList))
	for _, d := range sdList {
		sdSet[d] = struct{}{}
	}

	subject := make(map[string]any, len(rawSubject))
	for k, v := range rawSubject {
		subject[k] = v
	}

	decoded := make([]api.Disclosure, 0, len(disclosures))
	for _, d := range disclosures {
		digest := b64URL(sm3.Digest([]byte(d))) // 摘要原文是 disclosure 段的未解码字符串
		if _, ok := sdSet[digest]; !ok {
			return nil, nil, ve(api.ReasonDigestMissing, "vc.disclosure", "", "disclosure digest not in _sd[]", nil)
		}
		raw, err := sdjwt.Base64URLDecode(d)
		if err != nil {
			return nil, nil, ve(api.ReasonDisclosureInvalid, "vc.disclosure", "", "bad disclosure base64url: "+err.Error(), err)
		}
		var arr []any
		if err := json.Unmarshal(raw, &arr); err != nil {
			return nil, nil, ve(api.ReasonDisclosureInvalid, "vc.disclosure", "", "bad disclosure JSON: "+err.Error(), err)
		}
		if len(arr) < 3 {
			return nil, nil, ve(api.ReasonDisclosureInvalid, "vc.disclosure", "", "disclosure must have >=3 elements", nil)
		}
		salt, _ := arr[0].(string)
		name, _ := arr[1].(string)
		value := arr[2]
		decoded = append(decoded, api.Disclosure{Salt: salt, ClaimName: name, Value: value, Digest: digest})
		// 合并到 subject(覆盖占位 {"...":digest})
		subject[name] = value
	}
	return subject, decoded, nil
}
