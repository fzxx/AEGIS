# AEGIS Encryption Library

[简体中文](README.md) | **English**

**[AEGIS](https://github.com/fzxx/AEGIS) is a pure Go implementation of RFC 10032, "The AEGIS Authenticated Encryption Algorithms". It provides AEAD authenticated encryption and message authentication codes (AEGISMAC), with all seven variants sharing the same package-level functions.**

---

### Overview

AEGIS is a family of authenticated encryption algorithms built on the AES round function. RFC 10032 defines six variants, and **this library adds one more, a SIV variant**, for a total of seven. All of them are pure Go; when hardware acceleration is unavailable they fall back to a pure Go scalar implementation. There are no third-party dependencies. All seven variants share the same set of package-level functions.

### Features

- **Seven variants**: AEGIS-128L, AEGIS-128X2, AEGIS-128X4, AEGIS-256, AEGIS-256X2, AEGIS-256X4, AEGIS-256-SIV
- **X-series multi-buffering**: X2/X4 process 2/4 message blocks in parallel per state update
- **Selectable tag length**: 16 or 32 bytes (the 256-bit tag added by RFC 10032), with the tag kept separate from the ciphertext
- **Unified one-shot and streaming**: with an in-memory source and an in-memory destination up to 1 MB, the whole message is decrypted into the destination and then verified, and the destination is zeroed on failure; above that threshold, or when streaming, data is processed in 4 MB chunks as it is decrypted and written
- **AEGISMAC**: one-shot and streaming share a single function (pass a stream as `msg` to get streaming)
- **Acceleration paths**: AES-NI on amd64 (requires AES + SSE4.1); with AVX2 + VAES, contiguous AEGIS-128L blocks use 256-bit VAES (one instruction does two 128-bit AES rounds) and X2 / X4 pack two adjacent lanes into one 256-bit register; with AVX-512F + AVX-512BW + VAES, X4 packs its four lanes into one 512-bit register; AD absorption and AEGISMAC share the VAES entries; AESE/AESMC + NEON on arm64 (plus VEOR3 when the SHA-3 extension is present), and in-memory output is written directly with no copy
- **Observable backend**: `aegis.Backend()` reports the implementation actually in use, and `AEGIS_PUREGO=1` forces the scalar path at run time for differential testing
- **AEGIS-256-SIV**: a synthetic tag computed by AEGISMAC-256 plus the AEGIS-256 keystream; deterministic encryption, 64-byte key, 32-byte tag, nonce must be empty

### Hardware acceleration coverage

| Platform | One-shot (in-memory source + in-memory destination) | Streaming (Read/Write callbacks) | 32-byte tag | X2 / X4 variants | MAC / associated data |
|---|---|---|---|---|---|
| amd64 + AES-NI | whole message in one assembly call | whole message in one assembly call | goes through the streaming core, one assembly call per chunk | one assembly call per parallel lane | whole-message absorb plus batched finalization rounds |
| arm64 + AES extension | whole message in one assembly call | whole message in one assembly call | goes through the streaming core, one assembly call per chunk | one assembly call per parallel lane | single-block state update goes through assembly, initialization and finalization run round by round |
| Other platforms | pure Go scalar | pure Go scalar | pure Go scalar | pure Go scalar | pure Go scalar |

The 128 family already sits at the AESENC throughput ceiling (8 AESENC per 32 bytes ≈ 0.25 cycles per byte), and the 256 family uses 6 AESENC per 16 bytes ≈ 0.375 cycles per byte. With AVX2 + VAES, contiguous AEGIS-128L blocks use 256-bit VAES to pack two AES rounds into one instruction, and X2 / X4 pack two adjacent lanes into one 256-bit register; on AVX-512 VAES machines X4 packs its four lanes into one 512-bit register; AD absorption and AEGISMAC share the same VAES entries. When no lane packing is available, X-series bulk data is processed lane by lane in 16 KiB tiles, so the interleaved lane data in the same cache line is reused by the following lane passes. The measured baseline of the pure Go scalar path is 0.41–0.65 GB/s. SIV throughput is about 1/3 of AEGIS-256.

| Message length | AEGIS-128L | AEGIS-256 | AEGIS-128X4 |
|---|---|---|---|
| 16 bytes | 55 ns | 55 ns | 491 ns |
| 1 KB | 105 ns | 150 ns | 507 ns |
| 16 KB | 981 ns | 1.6 μs | 1.7 μs |
| 1 MB | 59 μs | 99 μs | 84 μs |

The fixed cost of the X series comes from 10 / 16 initialization rounds and 7 finalization rounds per parallel lane, so it is necessarily higher than the single-instance variants on small messages; X2 / X4 pay off on large messages.

### Variant overview

| Variant | Enum | Key | Tag | Nonce | MAC | Streaming |
|---|---|---|---|---|---|---|
| AEGIS-128L | `V128L` | 16 | 16 / 32 | 16 | yes | yes |
| AEGIS-128X2 | `V128X2` | 16 | 16 / 32 | 16 | yes | yes |
| AEGIS-128X4 | `V128X4` | 16 | 16 / 32 | 16 | yes | yes |
| AEGIS-256 | `V256` | 32 | 16 / 32 | 32 | yes | yes |
| AEGIS-256X2 | `V256X2` | 32 | 16 / 32 | 32 | yes | yes |
| AEGIS-256X4 | `V256X4` | 32 | 16 / 32 | 32 | yes | yes |
| AEGIS-256-SIV | `V256SIV` | 64 | 32 | **must be empty** | no | no |

`AEGIS-256-SIV` is structurally identical to AES-SIV (RFC 5297): S2V is replaced by AEGISMAC-256 and CTR is replaced by the AEGIS-256 keystream. The 64-byte key is split in half, and identical halves are accepted.

- Determinism leaks message equality. When randomization is needed, generate a fresh random salt for every encryption and pass it as a separate piece of associated data; the same salt must never be reused across messages

- **SIV is not part of RFC 10032: it is implemented only by this project**

### Algorithm specification

[RFC 10032 - The AEGIS Authenticated Encryption Algorithms](https://datatracker.ietf.org/doc/html/rfc10032)

---

## Usage example

Install:

```
go get github.com/fzxx/AEGIS
```

The library (module `github.com/fzxx/AEGIS`, package `aegis`):

```go
package main

import (
    "bytes"
    "crypto/rand"
    "fmt"

    "github.com/fzxx/AEGIS"
)

// The example panics when the random source fails; real code handles the error its own way
func mustRand(b []byte) []byte {
    if _, err := rand.Read(b); err != nil {
        panic(err)
    }
    return b
}

func main() {
    // Key and nonce lengths come from the variant, query them instead of hardcoding
    v := aegis.V128L  // V128X2, V128X4, V256, V256X2, V256X4 work the same way; SIV is covered further down
    key := mustRand(make([]byte, aegis.KeySize(v)))
    nonce := mustRand(make([]byte, aegis.NonceSize(v)))
    plaintext := []byte("Secret message")
    additionalData := []byte("context info")

    // AEAD encryption: ciphertext goes to the Sink, the tag is written separately and never appended to it.
    // The tag buffer is sized for the largest tag, only the first tagSize bytes are used
    ciphertext := make([]byte, len(plaintext))
    var tag [aegis.MaxTagSize]byte
    if st := aegis.AEADEncrypt(v, key, nonce,
        &aegis.Source{Data: additionalData},
        &aegis.Source{Data: plaintext},
        &aegis.Sink{Data: ciphertext}, &tag, aegis.TagSize); st != aegis.OK {
        panic(st)
    }

    // Decryption takes the same associated data and the same tag, only OK means verification passed
    aeadDecrypted := make([]byte, len(ciphertext))
    st := aegis.AEADDecrypt(v, key, nonce,
        &aegis.Source{Data: additionalData},
        &aegis.Source{Data: ciphertext},
        &aegis.Sink{Data: aeadDecrypted}, &tag, aegis.TagSize)
    fmt.Printf("AEAD status: %v, Decrypted: %s\n", st == aegis.OK, aeadDecrypted)

    // Streaming goes through the Read/Write callbacks and matches the in-memory path byte for byte.
    // Read returns io.EOF only when the input really ends, (0, nil) means no data yet and the library retries;
    // TotalLen must equal the real length, aegis.LenUnknown when unknown. bytes.Reader stands in for a file or socket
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

    // The write callback receives data block by block, buf is only valid during the call, do not keep it
    var collected bytes.Buffer
    out := &aegis.Sink{
        Write: func(buf []byte) (int, error) {
            return collected.Write(buf)
        },
    }
    st = aegis.AEADDecrypt(v, key, nonce,
        &aegis.Source{Data: additionalData},
        &aegis.Source{Data: streamCT}, out, &streamTag, aegis.TagSize)
    // Streaming decryption writes as it decrypts, so on ErrAuth the plaintext already handed out cannot be
    // taken back and the caller has to discard it
    fmt.Printf("stream status: %v, same as memory path: %v\n",
        st == aegis.OK,
        bytes.Equal(streamCT, ciphertext) && bytes.Equal(collected.Bytes(), plaintext))

    // AEGISMAC: the nonce is passed on its own and never mixed into the message
    macOut := make([]byte, aegis.TagSize)
    if st := aegis.MAC(v, key, nonce, &aegis.Source{Data: plaintext},
        &aegis.Sink{Data: macOut}, aegis.TagSize); st != aegis.OK {
        panic(st)
    }

    // A stream source for msg gives a streaming MAC, and the result equals the one-shot value
    src2 := bytes.NewReader(plaintext)
    macOut2 := make([]byte, aegis.TagSize)
    if st := aegis.MAC(v, key, nonce,
        &aegis.Source{Read: src2.Read, TotalLen: uint64(src2.Len())},
        &aegis.Sink{Data: macOut2}, aegis.TagSize); st != aegis.OK {
        panic(st)
    }
    fmt.Printf("MAC same: %v\n", bytes.Equal(macOut, macOut2))

    // AEGIS-256-SIV: 64-byte key, tag fixed at 32 bytes, the nonce comes from the synthetic tag so the caller passes none
    sivKey := mustRand(make([]byte, aegis.KeySize(aegis.V256SIV)))
    // The salt goes in as its own piece of associated data and is regenerated for every encryption;
    // reusing it across messages degrades to deterministic encryption. Pieces are length-prefix encoded,
    // so ("AB","C") and ("A","BC") are never treated as the same input
    salt := mustRand(make([]byte, 16))
    // The ciphertext is as long as the plaintext, the synthetic tag goes into the separate tag
    sivCT := make([]byte, len(plaintext))
    var sivTag [aegis.MaxTagSize]byte
    if st := aegis.AEADEncryptSIV(sivKey,
        [][]byte{salt, additionalData},
        &aegis.Source{Data: plaintext},
        &aegis.Sink{Data: sivCT}, &sivTag); st != aegis.OK {
        panic(st)
    }

    // Decryption needs the very same associated-data pieces, order and contents included, and compares sivTag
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

## Command line

```
AEGIS -rfc                 verify official RFC 10032 vectors (AEAD positive and negative vectors, AEGISMAC, AESRound; the six standard variants only)
AEGIS -selftest            random-data round trip, tampering, streaming consistency and SIV-specific self-tests
AEGIS -vectors -count 1    generate test_vectors.json (all seven variants, all with ciphertext)
AEGIS -verify [file]       verify test vectors (test_vectors.json by default; compare when a ciphertext field is present)
AEGIS -bench               benchmark AEAD encrypt/decrypt and MAC for all seven variants
go test ./...              in-package unit tests
```

## Security notes

- Never reuse a nonce under the same key; use a unique nonce for every message. AEGIS-128L / AEGIS-128X use a 16-byte key, so the safe limit for random nonces is about 2^48 messages per key (RFC 10032 section 9.1.1); the AEGIS-256 family has no practical limit

- AEGIS-256-SIV is deterministic encryption: the same key and plaintext produce the same ciphertext. When randomization is needed, generate a fresh random salt for every encryption and pass it as a piece of associated data; the same salt must never be reused across messages

- **AEGIS-256-SIV is not part of RFC 10032; the key must be 64 uniformly random bytes, and the library does not detect weak keys.**

## Changelog

[CHANGELOG](CHANGELOG.md)


## License

[MIT](LICENSE) © 2026 fzxx
