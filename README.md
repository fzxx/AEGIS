# AEGIS 加密算法库

**简体中文** | [English](README.en.md)

**[AEGIS](https://github.com/fzxx/AEGIS) 是 RFC 10032《The AEGIS Authenticated Encryption Algorithms》的纯 Go 实现，提供 AEAD 认证加密与消息认证码（AEGISMAC），七个变体共用同一套包级函数。**

---

### 概述

AEGIS 是基于 AES 轮函数设计的认证加密算法族，RFC 10032 定义了六个变体，**本库另加一个 SIV 变体**，共七个；全部为纯 Go 实现，不支持硬件加速时回退纯 Go 标量实现，零第三方依赖。七个变体共享同一套包级函数接口。

### 特性

- **七个变体**：AEGIS-128L、AEGIS-128X2、AEGIS-128X4、AEGIS-256、AEGIS-256X2、AEGIS-256X4、AEGIS-256-SIV
- **X 系列多缓冲**：X2/X4 一次状态更新并行处理 2/4 份消息块
- **标签长度可选**：16 或 32 字节（RFC 10032 新增的 256 位标签），标签与密文分离
- **一次性与流式统一**：内存源+内存目标且长度不超过 1MB 时整段解密到目标区再验签，失败清零；超过阈值或流式时分 4MB 边解边写
- **AEGISMAC**：一次性与流式共用同一个函数（`msg` 为流即流式）
- **加速路径**：amd64 用 AES-NI（需 AES + SSE4.1），有 AVX2 + VAES 时 AEGIS-128L 的连续块改走 256 位 VAES（一条指令做两路 128 位 AES 轮），X2 / X4 把相邻两 lane 并进 256 位寄存器；有 AVX-512F + AVX-512BW + VAES 时 X4 的四个 lane 并进 512 位寄存器；附加认证数据吸收与 AEGISMAC 也走 VAES；arm64 用 AESE/AESMC + NEON（有 SHA-3 扩展时再用 VEOR3），内存输出直写零复制
- **后端可观测**：`aegis.Backend()` 返回当前实际生效的实现，`AEGIS_PUREGO=1` 可在运行期强制走标量路径做对拍
- **AEGIS-256-SIV**：AEGISMAC-256 算出的合成标签 + AEGIS-256 密钥流，确定性加密，64 字节密钥、32 字节标签、Nonce 必须为空

### 硬件加速覆盖

| 平台 | 一次性（内存源 + 内存目标） | 流式（Read/Write 回调） | 32 字节标签 | X2 / X4 四个变体 | MAC / 附加认证数据 |
|---|---|---|---|---|---|
| amd64 + AES-NI | 整段数据一次汇编调用 | 整段数据一次汇编调用 | 走流式核心，每段一次汇编调用 | 每个并行支路各一次汇编调用 | 整段吸收 + 批量轮收尾各一次汇编调用 |
| arm64 + AES 扩展 | 整段数据一次汇编调用 | 整段数据一次汇编调用 | 走流式核心，每段一次汇编调用 | 每个并行支路各一次汇编调用 | 单块状态更新走汇编，初始化与收尾逐轮调用 |
| 其他平台  | 纯 Go 标量 | 纯 Go 标量 | 纯 Go 标量 | 纯 Go 标量 | 纯 Go 标量 |

128 族已贴在 AESENC 吞吐上限（8 条 AESENC / 32 字节 ≈ 每字节 0.25 个时钟周期），256 族是 6 条 / 16 字节 ≈ 每字节 0.375 个时钟周期。有 AVX2 + VAES 时 AEGIS-128L 的连续块改用 256 位 VAES，两路轮函数并进一条指令；X2 / X4 把相邻两 lane 并进一个 256 位寄存器，AVX-512 VAES 机器上 X4 的四个 lane 并进一个 512 位寄存器；附加认证数据吸收与 AEGISMAC 也共用这些 VAES 入口。没有并 lane 条件时 X 系列的整段数据按 16 KiB 分块逐 lane 处理，同一缓存行里的各 lane 数据在相邻的 lane 轮次中复用。纯 Go 标量路径的实测基线是 0.41~0.65 GB/s。SIV 的吞吐约为 AEGIS-256 的 1/3。

| 消息长度 | AEGIS-128L | AEGIS-256 | AEGIS-128X4 |
|---|---|---|---|
| 16 字节 | 55 ns | 55 ns | 491 ns |
| 1 KB | 105 ns | 150 ns | 507 ns |
| 16 KB | 981 ns | 1.6 μs | 1.7 μs |
| 1 MB | 59 μs | 99 μs | 84 μs |

X 系列的固定开销来自每条并行支路各 10 / 16 轮初始化与 7 轮收尾，小消息上必然高于单实例变体；X2 / X4 的收益在大消息。

### 变体一览

| 变体 | 枚举 | 密钥 | 标签 | Nonce | MAC | 流式 |
|---|---|---|---|---|---|---|
| AEGIS-128L | `V128L` | 16 | 16 / 32 | 16 | 有 | 有 |
| AEGIS-128X2 | `V128X2` | 16 | 16 / 32 | 16 | 有 | 有 |
| AEGIS-128X4 | `V128X4` | 16 | 16 / 32 | 16 | 有 | 有 |
| AEGIS-256 | `V256` | 32 | 16 / 32 | 32 | 有 | 有 |
| AEGIS-256X2 | `V256X2` | 32 | 16 / 32 | 32 | 有 | 有 |
| AEGIS-256X4 | `V256X4` | 32 | 16 / 32 | 32 | 有 | 有 |
| AEGIS-256-SIV | `V256SIV` | 64 | 32 | **必须为空** | 无 | 无 |

`AEGIS-256-SIV` 的构造与 AES-SIV（RFC 5297）同构：S2V 换成 AEGISMAC-256，CTR 换成 AEGIS-256 密钥流。64 字节密钥对半切分，两半内容相同也接受。

- 确定性会泄露消息相等关系。需要随机化时，每次加密重新生成随机盐，作为一段附加认证数据传入，同一盐不得跨消息复用

- **SIV 不是 RFC 10032 的一部分：仅本项目实现**

### 算法规范

[RFC 10032 - The AEGIS Authenticated Encryption Algorithms](https://datatracker.ietf.org/doc/html/rfc10032)

---

## 使用示例

安装：

```
go get github.com/fzxx/AEGIS
```

库（module `github.com/fzxx/AEGIS`，包 `aegis`）：

```go
package main

import (
    "bytes"
    "crypto/rand"
    "fmt"

    "github.com/fzxx/AEGIS"
)

// 示例里随机数取不到就直接 panic，正式代码按自己的错误处理走
func mustRand(b []byte) []byte {
    if _, err := rand.Read(b); err != nil {
        panic(err)
    }
    return b
}

func main() {
    // 密钥和 nonce 的长度由变体决定，都从变体查，别写死
    v := aegis.V128L  // 可换成 V128X2、V128X4、V256、V256X2、V256X4，SIV 的用法在后面单独给
    key := mustRand(make([]byte, aegis.KeySize(v)))
    nonce := mustRand(make([]byte, aegis.NonceSize(v)))
    plaintext := []byte("Secret message")
    additionalData := []byte("context info")

    // AEAD 加密：密文进 Sink，标签单独写 tag，不和密文拼在一起。
    // tag 缓冲按最大标签长度开，实际只用前 tagSize 字节
    ciphertext := make([]byte, len(plaintext))
    var tag [aegis.MaxTagSize]byte
    if st := aegis.AEADEncrypt(v, key, nonce,
        &aegis.Source{Data: additionalData},
        &aegis.Source{Data: plaintext},
        &aegis.Sink{Data: ciphertext}, &tag, aegis.TagSize); st != aegis.OK {
        panic(st)
    }

    // 解密要传同一份 AD 和同一个标签，返回 OK 才算验证通过
    aeadDecrypted := make([]byte, len(ciphertext))
    st := aegis.AEADDecrypt(v, key, nonce,
        &aegis.Source{Data: additionalData},
        &aegis.Source{Data: ciphertext},
        &aegis.Sink{Data: aeadDecrypted}, &tag, aegis.TagSize)
    fmt.Printf("AEAD status: %v, Decrypted: %s\n", st == aegis.OK, aeadDecrypted)

    // 流式走 Read/Write 回调，结果和内存路径完全一致。Read 只在输入真的结束时返回 io.EOF，
    // (0, nil) 表示暂时没数据、库会重试；TotalLen 必须等于实际长度，未知传 aegis.LenUnknown。
    // 这里用 bytes.Reader 演示，换成 *os.File、net.Conn 时直接接它的 Read 方法
    src := bytes.NewReader(plaintext)
    in := &aegis.Source{
        Read:     src.Read,
        TotalLen: uint64(src.Len()),
    }
    streamCT := make([]byte, len(plaintext))
    var streamTag [aegis.MaxTagSize]byte
    if st := aegis.AEADEncrypt(v, key, nonce,
        &aegis.Source{Data: additionalData}, in,
        &aegis.Sink{Data: streamCT}, &streamTag, aegis.TagSize); st != aegis.OK {
        panic(st)
    }

    // 输出回调按块收字节，buf 只在回调期间有效，别留到回调返回之后用
    var collected bytes.Buffer
    out := &aegis.Sink{
        Write: func(buf []byte) (int, error) {
            return collected.Write(buf)
        },
    }
    st = aegis.AEADDecrypt(v, key, nonce,
        &aegis.Source{Data: additionalData},
        &aegis.Source{Data: streamCT}, out, &streamTag, aegis.TagSize)
    // 流式解密边解边写，验签失败返回 ErrAuth，此时已写出的明文收不回来，由调用方丢弃
    fmt.Printf("stream status: %v, same as memory path: %v\n",
        st == aegis.OK,
        bytes.Equal(streamCT, ciphertext) && bytes.Equal(collected.Bytes(), plaintext))

    // AEGISMAC：nonce 单独传，不掺进消息里
    macOut := make([]byte, aegis.TagSize)
    if st := aegis.MAC(v, key, nonce, &aegis.Source{Data: plaintext},
        &aegis.Sink{Data: macOut}, aegis.TagSize); st != aegis.OK {
        panic(st)
    }

    // msg 给流源就是流式 MAC，和一次性算出来的是同一个值
    src2 := bytes.NewReader(plaintext)
    macOut2 := make([]byte, aegis.TagSize)
    if st := aegis.MAC(v, key, nonce,
        &aegis.Source{Read: src2.Read, TotalLen: uint64(src2.Len())},
        &aegis.Sink{Data: macOut2}, aegis.TagSize); st != aegis.OK {
        panic(st)
    }
    fmt.Printf("MAC same: %v\n", bytes.Equal(macOut, macOut2))

    // AEGIS-256-SIV：64 字节密钥，标签固定 32 字节，nonce 由合成标签内部给出，调用方不用传
    sivKey := mustRand(make([]byte, aegis.KeySize(aegis.V256SIV)))
    // 盐当一段独立的 AD 传进去，每次加密重新生成，跨消息复用就退化成确定性加密。
    // 各段 AD 之间有长度前缀编码，("AB","C") 和 ("A","BC") 不会被认成同一个输入
    salt := mustRand(make([]byte, 16))
    // 密文长度等于明文，合成标签单独写在 tag 里
    sivCT := make([]byte, len(plaintext))
    var sivTag [aegis.MaxTagSize]byte
    if st := aegis.AEADEncryptSIV(sivKey,
        [][]byte{salt, additionalData},
        &aegis.Source{Data: plaintext},
        &aegis.Sink{Data: sivCT}, &sivTag); st != aegis.OK {
        panic(st)
    }

    // 解密要传一模一样的 AD 分量，顺序和内容都得对上，标签由 sivTag 带入比对
    sivPT := make([]byte, len(sivCT))
    if st := aegis.AEADDecryptSIV(sivKey,
        [][]byte{salt, additionalData},
        &aegis.Source{Data: sivCT},
        &aegis.Sink{Data: sivPT}, &sivTag); st != aegis.OK {
        panic(st)
    }
    fmt.Printf("SIV decrypted: %s\n", sivPT)

    fmt.Println(aegis.KeySize(v), aegis.NonceSize(v), aegis.BlockSize(v))
}
```

---

## 命令行

```
AEGIS -rfc                 RFC 10032 官方向量校验（AEAD 正负向量、AEGISMAC、AESRound，仅六个标准变体）
AEGIS -selftest            随机数据往返、篡改、流式一致性与 SIV 专项自测
AEGIS -vectors -count 1    生成 test_vectors.json（七个变体，全部含密文）
AEGIS -verify [文件]       验证测试向量（默认 test_vectors.json，有密文字段则比对）
AEGIS -bench               七变体 AEAD 加密/解密与 MAC 测速
go test ./...              包内单元测试
```

## 安全说明

- 同一密钥下不得复用 nonce；建议每条消息使用唯一 nonce。AEGIS-128L / AEGIS-128X 是 16 字节密钥，随机 nonce 的安全上限约 2^48 条消息 / 密钥（RFC 10032 第 9.1.1 节）；AEGIS-256 系列没有实际限制

- AEGIS-256-SIV 是确定性加密，相同密钥、明文产生相同密文；需要随机化时，每次加密重新生成随机盐，作为一段附加认证数据传入，同一盐不得跨消息复用

- **AEGIS-256-SIV 不是 RFC 10032 的一部分；密钥必须是 64 字节均匀随机值，库不检测弱密钥。**

## 更新日志

[CHANGELOG](CHANGELOG.md)


## 许可证

[MIT](LICENSE) © 2026 fzxx
