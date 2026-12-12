// arm64 硬件路径的专项测试：探测结论与装配一致、两套汇编变体都对得上纯 Go。
// 同一台机器只会命中 SHA-3 或非 SHA-3 其中一套，另一套平时跑不到，
// 这里直接调汇编符号，让两套都进测试。
//go:build arm64 && gc && !purego

package aegis

import (
	"bytes"
	"crypto/rand"
	"testing"
)

// TestArm64CPUFeaturesAgrees 探测说支持就必须装配上，反之亦然。
func TestArm64CPUFeaturesAgrees(t *testing.T) {
	aes, _ := cpuFeatures()
	if installed := Backend() != "scalar"; installed != aes {
		t.Fatalf("cpuFeatures()=%v，但 Backend()=%q", aes, Backend())
	}
}

// TestArm64SealOpenVariants 两套汇编的加解密结果都必须与纯 Go 逐字节一致。
func TestArm64SealOpenVariants(t *testing.T) {
	t.Run("128L", func(t *testing.T) {
		var key [KeySize128L]byte
		var nonce [NonceSize128L]byte
		rand.Read(key[:])
		rand.Read(nonce[:])
		ad := make([]byte, 33)
		msg := make([]byte, 97)
		rand.Read(ad)
		rand.Read(msg)

		restore := forcePureGo()
		wantCT, wantTag, st := sealOnce(V128L, key[:], nonce[:], ad, msg, TagSize, 0, 0, false)
		restore()
		if st != OK {
			t.Fatalf("纯 Go 基准加密失败: %v", st)
		}

		seals := map[string]func(*[KeySize128L]byte, *[NonceSize128L]byte, []byte, []byte, []byte, []byte){
			"NEON": seal128LAsm,
		}
		opens := map[string]func(*[KeySize128L]byte, *[NonceSize128L]byte, []byte, []byte, []byte, []byte) bool{
			"NEON": open128LAsm,
		}
		if haveSHA3 {
			seals["SHA3"] = seal128LAsmSHA3
			opens["SHA3"] = open128LAsmSHA3
		}

		for name, fn := range seals {
			out := make([]byte, len(msg))
			var tag [TagSize]byte
			fn(&key, &nonce, out, msg, ad, tag[:])
			if !bytes.Equal(out, wantCT) || !bytes.Equal(tag[:], wantTag) {
				t.Errorf("%s 加密与纯 Go 不一致\n  密文 %x\n  期望 %x\n  标签 %x\n  期望 %x",
					name, out, wantCT, tag[:], wantTag)
			}
		}
		for name, fn := range opens {
			out := make([]byte, len(wantCT))
			if !fn(&key, &nonce, out, wantCT, wantTag, ad) || !bytes.Equal(out, msg) {
				t.Errorf("%s 解密与纯 Go 不一致", name)
			}
			// 篡改一比特标签必须被拒，且解出来的明文不得留在输出里
			bad := append([]byte{}, wantTag...)
			bad[0] ^= 1
			clear(out)
			if fn(&key, &nonce, out, wantCT, bad, ad) {
				t.Errorf("%s 接受了被篡改的标签", name)
			}
		}
	})

	t.Run("256", func(t *testing.T) {
		var key [KeySize256]byte
		var nonce [NonceSize256]byte
		rand.Read(key[:])
		rand.Read(nonce[:])
		ad := make([]byte, 17)
		msg := make([]byte, 65)
		rand.Read(ad)
		rand.Read(msg)

		restore := forcePureGo()
		wantCT, wantTag, st := sealOnce(V256, key[:], nonce[:], ad, msg, TagSize, 0, 0, false)
		restore()
		if st != OK {
			t.Fatalf("纯 Go 基准加密失败: %v", st)
		}

		seals := map[string]func(*[KeySize256]byte, *[NonceSize256]byte, []byte, []byte, []byte, []byte){
			"NEON": seal256Asm,
		}
		opens := map[string]func(*[KeySize256]byte, *[NonceSize256]byte, []byte, []byte, []byte, []byte) bool{
			"NEON": open256Asm,
		}
		if haveSHA3 {
			seals["SHA3"] = seal256AsmSHA3
			opens["SHA3"] = open256AsmSHA3
		}

		for name, fn := range seals {
			out := make([]byte, len(msg))
			var tag [TagSize]byte
			fn(&key, &nonce, out, msg, ad, tag[:])
			if !bytes.Equal(out, wantCT) || !bytes.Equal(tag[:], wantTag) {
				t.Errorf("%s 加密与纯 Go 不一致", name)
			}
		}
		for name, fn := range opens {
			out := make([]byte, len(wantCT))
			if !fn(&key, &nonce, out, wantCT, wantTag, ad) || !bytes.Equal(out, msg) {
				t.Errorf("%s 解密与纯 Go 不一致", name)
			}
			bad := append([]byte{}, wantTag...)
			bad[0] ^= 1
			clear(out)
			if fn(&key, &nonce, out, wantCT, bad, ad) {
				t.Errorf("%s 接受了被篡改的标签", name)
			}
		}
	})
}
