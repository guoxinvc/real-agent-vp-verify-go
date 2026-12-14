// Package api 定义 VP/VC 验证 SDK 的公共类型:错误原因、VerifyError、结果与配置。
// 这些类型同时被根包 vpsdk(通过 type alias 暴露给最终用户)和
// internal/codec(实现端)引用,因而全部导出。
package api

import "fmt"

// Reason 是 VP/VC 验证失败的语义化原因。
type Reason int

const (
	ReasonInvalidArgument Reason = iota + 1
	ReasonMalformedJWT
	ReasonHeaderInvalid
	ReasonPayloadInvalid
	ReasonKeyNotFound
	ReasonSigInvalid
	ReasonDigestMissing
	ReasonDisclosureInvalid
	ReasonNonceMismatch
	ReasonAudMismatch
	ReasonValidityOutOfRange
	ReasonValidityWindowConflict
	ReasonHolderMismatch
	ReasonCredentialRevoked
	ReasonCredentialStatusInvalid
	ReasonCredentialStatusUnavailable
)

// reasonMax 上限值用于测试和文档。
var reasonMax = ReasonCredentialStatusUnavailable

var reasonNames = [...]string{
	0:                                 "Unknown",
	ReasonInvalidArgument:             "InvalidArgument",
	ReasonMalformedJWT:                "MalformedJWT",
	ReasonHeaderInvalid:               "HeaderInvalid",
	ReasonPayloadInvalid:              "PayloadInvalid",
	ReasonKeyNotFound:                 "KeyNotFound",
	ReasonSigInvalid:                  "SigInvalid",
	ReasonDigestMissing:               "DigestMissing",
	ReasonDisclosureInvalid:           "DisclosureInvalid",
	ReasonNonceMismatch:               "NonceMismatch",
	ReasonAudMismatch:                 "AudMismatch",
	ReasonValidityOutOfRange:          "ValidityOutOfRange",
	ReasonValidityWindowConflict:      "ValidityWindowConflict",
	ReasonHolderMismatch:              "HolderMismatch",
	ReasonCredentialRevoked:           "CredentialRevoked",
	ReasonCredentialStatusInvalid:     "CredentialStatusInvalid",
	ReasonCredentialStatusUnavailable: "CredentialStatusUnavailable",
}

// String 返回 Reason 的可读名。
func (r Reason) String() string {
	if r < 0 || int(r) >= len(reasonNames) {
		return fmt.Sprintf("Reason(%d)", int(r))
	}
	return reasonNames[r]
}

// VerifyError 携带丰富上下文,使调用方可程序化分支(errors.As + switch Reason)。
type VerifyError struct {
	Reason  Reason
	Stage   string // 例如 "vp.header" / "vc.signature" / "vp.cross-check"
	Field   string // 具体字段,可空
	Message string
	Cause   error // 底层错误
}

func (e *VerifyError) Error() string {
	if e.Field != "" {
		return fmt.Sprintf("[%s] %s: field=%s: %s", e.Reason, e.Stage, e.Field, e.Message)
	}
	return fmt.Sprintf("[%s] %s: %s", e.Reason, e.Stage, e.Message)
}

func (e *VerifyError) Unwrap() error {
	return e.Cause
}
