// 基准测试：固定附加认证数据与消息长度，用于对比优化前后的吞吐。
package aegis

import (
	"fmt"
	"testing"
)

// benchSealAD 测 AEAD 加密：AD 占大头，X 系列的 AD 吸收是热点。
func benchSealAD(b *testing.B, v Variant, adLen, msgLen int) {
	key := make([]byte, KeySize(v))
	nonce := make([]byte, NonceSize(v))
	ad := make([]byte, adLen)
	msg := make([]byte, msgLen)
	out := make([]byte, msgLen)
	var tag [MaxTagSize]byte
	b.SetBytes(int64(adLen + msgLen))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if st := AEADEncrypt(v, key, nonce, &Source{Data: ad}, &Source{Data: msg}, &Sink{Data: out}, &tag, TagSize); st != OK {
			b.Fatal(st)
		}
	}
}

// benchMac 测 AEGISMAC 一次性吞吐。
func benchMac(b *testing.B, v Variant, msgLen int) {
	key := make([]byte, KeySize(v))
	nonce := make([]byte, NonceSize(v))
	msg := make([]byte, msgLen)
	out := make([]byte, TagSize)
	b.SetBytes(int64(msgLen))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if st := MAC(v, key, nonce, &Source{Data: msg}, &Sink{Data: out}, TagSize); st != OK {
			b.Fatal(st)
		}
	}
}

func BenchmarkSealAD128L1M(b *testing.B)    { benchSealAD(b, V128L, 1<<20, 1024) }
func BenchmarkSealAD128X2_1M(b *testing.B)  { benchSealAD(b, V128X2, 1<<20, 1024) }
func BenchmarkSealAD128X4_1M(b *testing.B)  { benchSealAD(b, V128X4, 1<<20, 1024) }
func BenchmarkSealAD256_1M(b *testing.B)    { benchSealAD(b, V256, 1<<20, 1024) }
func BenchmarkSealAD256X2_1M(b *testing.B)  { benchSealAD(b, V256X2, 1<<20, 1024) }
func BenchmarkSealAD256X4_1M(b *testing.B)  { benchSealAD(b, V256X4, 1<<20, 1024) }
func BenchmarkSealAD128X4_64K(b *testing.B) { benchSealAD(b, V128X4, 64<<10, 64) }
func BenchmarkSealAD256X4_64K(b *testing.B) { benchSealAD(b, V256X4, 64<<10, 64) }

func BenchmarkMac128L_1K(b *testing.B)  { benchMac(b, V128L, 1024) }
func BenchmarkMac256_1K(b *testing.B)   { benchMac(b, V256, 1024) }
func BenchmarkMac128X4_1M(b *testing.B) { benchMac(b, V128X4, 1<<20) }
func BenchmarkMac256X4_1M(b *testing.B) { benchMac(b, V256X4, 1<<20) }

// benchSizes 是尺寸扫描用的消息长度。
var benchSizes = []int{16, 64, 1024, 16384, 1 << 20}

// benchSealSize 测指定长度的一次性加密。
func benchSealSize(b *testing.B, v Variant, tagSize, msgLen int) {
	key := make([]byte, KeySize(v))
	nonce := make([]byte, NonceSize(v))
	msg := make([]byte, msgLen)
	out := make([]byte, msgLen)
	var tag [MaxTagSize]byte
	b.SetBytes(int64(msgLen))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if st := AEADEncrypt(v, key, nonce, nil, &Source{Data: msg}, &Sink{Data: out}, &tag, tagSize); st != OK {
			b.Fatal(st)
		}
	}
}

// benchOpenSize 测指定长度的一次性解密。
func benchOpenSize(b *testing.B, v Variant, tagSize, msgLen int) {
	key := make([]byte, KeySize(v))
	nonce := make([]byte, NonceSize(v))
	msg := make([]byte, msgLen)
	ct := make([]byte, msgLen)
	pt := make([]byte, msgLen)
	var tag [MaxTagSize]byte
	if st := AEADEncrypt(v, key, nonce, nil, &Source{Data: msg}, &Sink{Data: ct}, &tag, tagSize); st != OK {
		b.Fatal(st)
	}
	b.SetBytes(int64(msgLen))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if st := AEADDecrypt(v, key, nonce, nil, &Source{Data: ct}, &Sink{Data: pt}, &tag, tagSize); st != OK {
			b.Fatal(st)
		}
	}
}

// benchMacSize 测指定长度的一次性 MAC。
func benchMacSize(b *testing.B, v Variant, tagSize, msgLen int) {
	key := make([]byte, KeySize(v))
	nonce := make([]byte, NonceSize(v))
	msg := make([]byte, msgLen)
	out := make([]byte, tagSize)
	b.SetBytes(int64(msgLen))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if st := MAC(v, key, nonce, &Source{Data: msg}, &Sink{Data: out}, tagSize); st != OK {
			b.Fatal(st)
		}
	}
}

// BenchmarkSealSize 按尺寸扫 AEAD 加密。
func BenchmarkSealSize(b *testing.B) {
	for _, v := range []Variant{V128L, V256, V128X4, V256X4} {
		for _, ts := range []int{TagSize, MaxTagSize} {
			for _, n := range benchSizes {
				b.Run(fmt.Sprintf("v%d/t%d/%d", v, ts, n), func(b *testing.B) { benchSealSize(b, v, ts, n) })
			}
		}
	}
}

// BenchmarkOpenSize 按尺寸扫 AEAD 解密。
func BenchmarkOpenSize(b *testing.B) {
	for _, v := range []Variant{V128L, V256, V128X4, V256X4} {
		for _, ts := range []int{TagSize, MaxTagSize} {
			for _, n := range benchSizes {
				b.Run(fmt.Sprintf("v%d/t%d/%d", v, ts, n), func(b *testing.B) { benchOpenSize(b, v, ts, n) })
			}
		}
	}
}

// BenchmarkMacSize 按尺寸扫 AEGISMAC。
func BenchmarkMacSize(b *testing.B) {
	for _, v := range []Variant{V128L, V256, V128X4, V256X4} {
		for _, ts := range []int{TagSize, MaxTagSize} {
			for _, n := range benchSizes {
				b.Run(fmt.Sprintf("v%d/t%d/%d", v, ts, n), func(b *testing.B) { benchMacSize(b, v, ts, n) })
			}
		}
	}
}
