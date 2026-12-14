# Real-Agent VP 验证 SDK（Go）

业务系统收到用户智能体出示的实名声明后，需要先判断这份声明是否可信。本 SDK 面向验证方，一次调用即可完成 Real-Agent VP 的五项核心校验：出示方签名有效、内层实名凭证确由国信签发、凭证仍在有效期内、凭证未被吊销、凭证归属于出示方本人；同时支持 nonce 防重放与 aud 受众比对。验证方无需自行实现国密 SM2 与 SD-JWT 的细节，接入后可直接将「该智能体已完成实名关联」作为业务判断依据。

## 安装

把本目录源码放到使用方项目的 `third_party/real-agent-vp-verify-go/`，在使用方 `go.mod` 里加：

```
require realagent/vp-sdk v1.0.0

replace realagent/vp-sdk => ./third_party/real-agent-vp-verify-go
```

## 环境要求

- Go 1.26.3+（`go.mod` 声明 `go 1.26.3`）
- 验签时需能访问内层 VC 的 `credentialStatus` 状态接口（默认超时 5 秒）

## 签名验证模型

- **VP 签名**：用 VP JWT header 的 `kid` 验签；该 `kid` 必须本身就是 holder 的未压缩 SM2 公钥 hex。
- **VC 签名**：用调用方传入的 `issuerPublicKey` 验签，必须与国信发证方当前配置一致；VC 的 `header.kid` 只做非空校验，不参与取公钥。

国信发证方 issuer 公钥（未压缩 SM2，130 字符 hex，`04` 前缀；也接受 128 字符裸 X||Y）：

```
04898ffef8ac755f351b1d923a83dd910cf4f54b913e56e6dcf39c320c11adc936c097d7bcac66e79c565718823d43fd9db7ffcababf02d17d75aab2ac30465ab6
```

## 验证 VP

```go
import (
    "context"
    "time"

    vpsdk "realagent/vp-sdk"
)

res, err := vpsdk.VerifyVP(ctx,
    vpSdJwt,                          // 待验证的VP原文
    issuerPublicKeyHex,               // 必填:国信发证方当前配置的 issuer 公钥 hex(见上)
    vpsdk.WithNonce(expectedNonce),   // 期望 nonce;"" 则跳过,非空时校验 VP.payload.nonce 一致
    vpsdk.WithAud(expectedAud),       // 期望 audience;"" 则跳过,非空时校验 VP.payload.aud 一致
    vpsdk.WithValidityAt(time.Now()), // 时间校验参考点;不调用则跳过所有时间校验(VP iat/exp、VC validFrom/validUntil、VP 时间窗落在 VC 窗内)
)
if err != nil {
    // 处理验证失败
}
```

成功时返回 `*VPVerifyResult`，包含 holder、nonce、aud、iat/exp、所有 disclosures，以及递归验证后的 `InnerVC`（`*VCVerifyResult`，含 issuer、validFrom/validUntil、subject 等）。

## 错误处理

失败统一返回 `*VerifyError`，用 `errors.As` 解包后按 `Reason` 分支：

```go
import "errors"

var ve *vpsdk.VerifyError
if errors.As(err, &ve) {
    switch ve.Reason {
    case vpsdk.ReasonSigInvalid:
        // 签名失败:可能是公钥不匹配或被篡改
    case vpsdk.ReasonValidityOutOfRange:
        // VC/VP 过期或未生效
    case vpsdk.ReasonHolderMismatch:
        // VP.holder 与内层 VC.subject.id 不一致
    case vpsdk.ReasonNonceMismatch:
        // nonce 不匹配(重放防护)
    case vpsdk.ReasonAudMismatch:
        // aud 不匹配(受众校验)
    case vpsdk.ReasonValidityWindowConflict:
        // VP 的 iat/exp 越过 VC 的 validFrom/validUntil 窗口
    case vpsdk.ReasonCredentialRevoked:
        // 凭证已吊销
    case vpsdk.ReasonCredentialStatusInvalid:
        // 凭证缺少合法的 credentialStatus
    case vpsdk.ReasonCredentialStatusUnavailable:
        // 凭证状态查询失败
    }
    log.Printf("stage=%s field=%s: %s", ve.Stage, ve.Field, ve.Message)
}
```

完整 Reason 枚举见 `internal/api/error.go`。
