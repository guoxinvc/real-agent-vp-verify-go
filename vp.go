// Package vpsdk 提供 VP (Verifiable Presentation) 与 VC (Verifiable Credential)
// 的端到端 SD-JWT 验证能力,基于国密 SM2/SM3 算法。
//
// 本包是面向用户的薄外壳:公共类型定义在 internal/api,验证逻辑实现位于
// internal/codec。最终用户只需 import 本包,无需直接引用 internal/* 子包。
//
// 签名验证策略(无 resolver):
//   - VP 签名:JWT header.kid 就是 holder 的未压缩 SM2 公钥 hex
//   - VP 内嵌 VC 签名:使用调用方传入的 issuer 公钥(VerifyVP 必填参数)
package vpsdk

import (
	"context"
	"time"

	"realagent/vp-sdk/internal/api"
	"realagent/vp-sdk/internal/codec"
)

// ===== 类型别名(透明再导出,用户可见) =====

type (
	// VerifyError 是验证失败时返回的结构化错误,可用 errors.As 提取 Reason。
	VerifyError = api.VerifyError
	// Reason 是验证失败的语义化原因枚举。
	Reason = api.Reason
	// VPVerifyResult 是 VerifyVP 成功后的结构化结果。
	VPVerifyResult = api.VPVerifyResult
	// VCVerifyResult 是内嵌 VC 验证成功后的结构化结果(通过 VPVerifyResult.InnerVC 暴露)。
	VCVerifyResult = api.VCVerifyResult
	// Disclosure 表示一个已解码的 SD-JWT selective disclosure。
	Disclosure = api.Disclosure
	// Option 用于向 VerifyVP 传递可选参数。
	Option = api.Option
)

// ===== Reason 常量再导出 =====
const (
	ReasonInvalidArgument             = api.ReasonInvalidArgument
	ReasonMalformedJWT                = api.ReasonMalformedJWT
	ReasonHeaderInvalid               = api.ReasonHeaderInvalid
	ReasonPayloadInvalid              = api.ReasonPayloadInvalid
	ReasonKeyNotFound                 = api.ReasonKeyNotFound
	ReasonSigInvalid                  = api.ReasonSigInvalid
	ReasonDigestMissing               = api.ReasonDigestMissing
	ReasonDisclosureInvalid           = api.ReasonDisclosureInvalid
	ReasonNonceMismatch               = api.ReasonNonceMismatch
	ReasonAudMismatch                 = api.ReasonAudMismatch
	ReasonValidityOutOfRange          = api.ReasonValidityOutOfRange
	ReasonValidityWindowConflict      = api.ReasonValidityWindowConflict
	ReasonHolderMismatch              = api.ReasonHolderMismatch
	ReasonCredentialRevoked           = api.ReasonCredentialRevoked
	ReasonCredentialStatusInvalid     = api.ReasonCredentialStatusInvalid
	ReasonCredentialStatusUnavailable = api.ReasonCredentialStatusUnavailable
)

// ===== Option 构造器再导出 =====

// WithNonce 期望的 nonce 值,空字符串(默认)表示跳过校验。
func WithNonce(nonce string) Option { return api.WithNonce(nonce) }

// WithAud 期望的 aud 值,空字符串(默认)表示跳过校验。
func WithAud(aud string) Option { return api.WithAud(aud) }

// WithValidityAt 指定校验有效期的时间点;不调用表示跳过所有时间校验。
func WithValidityAt(t time.Time) Option { return api.WithValidityAt(t) }

// ===== 入口函数 =====

// VerifyVP 端到端验证 VP(包含递归验证内层 VC + 所有交叉校验)。
//
// 签名验证策略:
//   - VP 签名使用 JWT header.kid 作为 holder 公钥(kid 本身就是未压缩 SM2 公钥 hex)
//   - 内嵌 VC 签名使用 issuerPublicKey 参数传入的公钥
//
// issuerPublicKey 必填,须与签发方当前配置的公钥一致
// (未压缩 SM2 公钥 hex,130 字符 04 前缀;也接受 128 字符裸 X||Y)。
// 传空返回 ReasonInvalidArgument。
//
// 失败返回 *VerifyError,可用 errors.As 提取 Reason 做分支。
func VerifyVP(ctx context.Context, vpSdJwt, issuerPublicKey string, opts ...Option) (*VPVerifyResult, error) {
	return codec.VerifyVP(ctx, vpSdJwt, issuerPublicKey, opts)
}
