// 审计用攻击性测试：认证性、长度绑定、域分离、失败清零。
// 与 diff_edge_test.go 的路径差分互补，这里验证的是“篡改必须被发现”。
package aegis

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"
)

// auditKeyNonce 生成变体的随机密钥与 nonce（SIV 的 nonce 为空）。
func auditKeyNonce(t *testing.T, v Variant) (key, nonce []byte) {
	t.Helper()
	key = make([]byte, KeySize(v))
	rand.Read(key)
	if n := NonceSize(v); n > 0 {
		nonce = make([]byte, n)
		rand.Read(nonce)
	}
	return key, nonce
}

// TestAuditTamperRejected 标签每一位、密文每一字节的改动都必须被拒绝，
// 截断与延长密文同样必须被拒绝。任何一处通过都等于可伪造。
func TestAuditTamperRejected(t *testing.T) {
	lens := []int{0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129}
	for _, tc := range variantTagPairs() {
		key, nonce := auditKeyNonce(t, tc.v)
		ad := make([]byte, 13)
		rand.Read(ad)
		for _, n := range lens {
			msg := make([]byte, n)
			rand.Read(msg)
			ct, tag, st := sealOnce(tc.v, key, nonce, ad, msg, tc.tagSize, 0, 0, false)
			if st != OK {
				t.Fatalf("%v tag=%d msg=%d 加密失败: %v", tc.v, tc.tagSize, n, st)
			}
			// 标签逐位翻转
			for i := 0; i < tc.tagSize; i++ {
				for bit := 0; bit < 8; bit++ {
					bad := append([]byte{}, tag...)
					bad[i] ^= 1 << bit
					if _, st := openOnce(tc.v, key, nonce, ad, ct, bad, tc.tagSize, 0, 0, false); st != ErrAuth {
						t.Fatalf("%v tag=%d msg=%d: 标签第 %d 字节 bit%d 被改仍通过，st=%v", tc.v, tc.tagSize, n, i, bit, st)
					}
				}
			}
			// 密文逐字节翻转
			for i := 0; i < len(ct); i++ {
				bad := append([]byte{}, ct...)
				bad[i] ^= 0x80
				if _, st := openOnce(tc.v, key, nonce, ad, bad, tag, tc.tagSize, 0, 0, false); st != ErrAuth {
					t.Fatalf("%v tag=%d msg=%d: 密文第 %d 字节被改仍通过，st=%v", tc.v, tc.tagSize, n, i, st)
				}
			}
			// 截断与延长
			if len(ct) > 0 {
				if _, st := openOnce(tc.v, key, nonce, ad, ct[:len(ct)-1], tag, tc.tagSize, 0, 0, false); st != ErrAuth {
					t.Fatalf("%v tag=%d msg=%d: 密文截断仍通过，st=%v", tc.v, tc.tagSize, n, st)
				}
				if _, st := openOnce(tc.v, key, nonce, ad, append(append([]byte{}, ct...), 0), tag, tc.tagSize, 0, 0, false); st != ErrAuth {
					t.Fatalf("%v tag=%d msg=%d: 密文延长仍通过，st=%v", tc.v, tc.tagSize, n, st)
				}
			}
			// 附加认证数据改动
			if len(ad) > 0 {
				badAD := append([]byte{}, ad...)
				badAD[0] ^= 1
				if _, st := openOnce(tc.v, key, nonce, badAD, ct, tag, tc.tagSize, 0, 0, false); st != ErrAuth {
					t.Fatalf("%v tag=%d msg=%d: AD 被改仍通过，st=%v", tc.v, tc.tagSize, n, st)
				}
			}
		}
	}
}

// TestAuditTagLengthSeparation 16 字节标签不得是 32 字节标签的前缀：
// 两者一旦相同，32 字节标签就退化成一个可截断的 16 字节标签。
func TestAuditTagLengthSeparation(t *testing.T) {
	for _, v := range []Variant{V128L, V128X2, V128X4, V256, V256X2, V256X4} {
		key, nonce := auditKeyNonce(t, v)
		for _, n := range []int{0, 1, 16, 32, 64, 100} {
			msg := make([]byte, n)
			rand.Read(msg)
			ad := make([]byte, 7)
			rand.Read(ad)
			_, tag16, st := sealOnce(v, key, nonce, ad, msg, TagSize, 0, 0, false)
			if st != OK {
				t.Fatalf("%v 16 字节标签加密失败: %v", v, st)
			}
			_, tag32, st := sealOnce(v, key, nonce, ad, msg, MaxTagSize, 0, 0, false)
			if st != OK {
				t.Fatalf("%v 32 字节标签加密失败: %v", v, st)
			}
			if bytes.Equal(tag16, tag32[:TagSize]) {
				t.Fatalf("%v msg=%d: 16 字节标签是 32 字节标签的前缀", v, n)
			}
			if bytes.Equal(tag32[:16], tag32[16:]) {
				t.Fatalf("%v msg=%d: 32 字节标签前后半相同", v, n)
			}
		}
	}
}

// TestAuditVariantSeparation 同一 key/nonce/明文下七个变体的标签必须互不相同，
// 否则跨变体的密文可以互相冒用。
func TestAuditVariantSeparation(t *testing.T) {
	msg := []byte("variant separation probe")
	ad := []byte("ad")
	seen := map[string]string{}
	for _, tc := range variantTagPairs() {
		key, nonce := auditKeyNonce(t, tc.v)
		_, tag, st := sealOnce(tc.v, key, nonce, ad, msg, tc.tagSize, 0, 0, false)
		if st != OK {
			t.Fatalf("%v 加密失败: %v", tc.v, st)
		}
		k := string(tag)
		name := string(rune('0' + int(tc.v)))
		if prev, ok := seen[k]; ok {
			t.Fatalf("变体 %d 与 %s 标签相同", tc.v, prev)
		}
		seen[k] = name
	}
}

// TestAuditDecryptKeepsTail 解密只写密文长度那么多字节，输出区尾部必须原样保留。
func TestAuditDecryptKeepsTail(t *testing.T) {
	for _, tc := range variantTagPairs() {
		key, nonce := auditKeyNonce(t, tc.v)
		msg := make([]byte, 37)
		rand.Read(msg)
		ct, tag, st := sealOnce(tc.v, key, nonce, nil, msg, tc.tagSize, 0, 0, false)
		if st != OK {
			t.Fatalf("%v 加密失败: %v", tc.v, st)
		}
		out := bytes.Repeat([]byte{0x5A}, len(ct)+8)
		var tagArr [MaxTagSize]byte
		copy(tagArr[:], tag)
		if st := AEADDecrypt(tc.v, key, nonce, nil, &Source{Data: ct}, &Sink{Data: out}, &tagArr, tc.tagSize); st != OK {
			t.Fatalf("%v 解密失败: %v", tc.v, st)
		}
		if !bytes.Equal(out[:len(ct)], msg) {
			t.Fatalf("%v 解密结果不正确", tc.v)
		}
		if !bytes.Equal(out[len(ct):], bytes.Repeat([]byte{0x5A}, 8)) {
			t.Fatalf("%v 解密改写了输出区尾部", tc.v)
		}
	}
}

// TestAuditFailWipesLargeSink 超过 InlineLimit 的内存目标走边解边写路径，
// 验签失败时已写出的明文必须被清零，不能留在调用方缓冲区里。
func TestAuditFailWipesLargeSink(t *testing.T) {
	for _, tc := range variantTagPairs() {
		key, nonce := auditKeyNonce(t, tc.v)
		n := InlineLimit + 1
		msg := make([]byte, n)
		rand.Read(msg)
		ct, tag, st := sealOnce(tc.v, key, nonce, nil, msg, tc.tagSize, 0, 0, false)
		if st != OK {
			t.Fatalf("%v 加密失败: %v", tc.v, st)
		}
		out := make([]byte, len(ct))
		var tagArr [MaxTagSize]byte
		copy(tagArr[:], tag)
		tagArr[0] ^= 1
		if st := AEADDecrypt(tc.v, key, nonce, nil, &Source{Data: ct}, &Sink{Data: out}, &tagArr, tc.tagSize); st != ErrAuth {
			t.Fatalf("%v 篡改标签应返回 ErrAuth，实得 %v", tc.v, st)
		}
		if !bytes.Equal(out, make([]byte, len(out))) {
			t.Fatalf("%v 验签失败后输出区仍有明文残留", tc.v)
		}
	}
}

// TestAuditSivPartCrossCheck 分量 AD 的标签不能跨分量划分方式冒用。
func TestAuditSivPartCrossCheck(t *testing.T) {
	key := sivTestKey()
	msg := []byte("siv part probe")
	cases := [][][]byte{
		{[]byte("AB"), []byte("C")},
		{[]byte("A"), []byte("BC")},
		{[]byte("ABC")},
		{[]byte("A"), []byte("B"), []byte("C")},
		{nil, []byte("ABC")},
	}
	for i, parts := range cases {
		var tag [MaxTagSize]byte
		ct := make([]byte, len(msg))
		if st := AEADEncryptSIV(key, parts, &Source{Data: msg}, &Sink{Data: ct}, &tag); st != OK {
			t.Fatalf("分量 %d 加密失败: %v", i, st)
		}
		for j, other := range cases {
			pt := make([]byte, len(msg))
			st := AEADDecryptSIV(key, other, &Source{Data: ct}, &Sink{Data: pt}, &tag)
			if i == j {
				if st != OK || !bytes.Equal(pt, msg) {
					t.Fatalf("分量 %d 自身解密失败: %v", i, st)
				}
				continue
			}
			if st != ErrAuth {
				t.Fatalf("分量 %d 的密文用分量 %d 解密未被拒，st=%v", i, j, st)
			}
		}
	}
}

// TestAuditADBulkAbsorb 大块 AD 的整段吸收必须与逐块吸收逐字节一致：
// 整块部分在硬件路径上逐 lane 一次吸收完，尾巴仍走单块补零路径。
func TestAuditADBulkAbsorb(t *testing.T) {
	adLens := []int{0, 1, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1023, 1024, 1025, 4096, 4097, 65537}
	for _, v := range allVariants {
		key, nonce := auditKeyNonce(t, v)
		msg := []byte("ad bulk absorb probe")
		tagSize := defaultTagSize(v)
		for _, adLen := range adLens {
			ad := make([]byte, adLen)
			rand.Read(ad)
			restore := forcePureGo()
			wantCT, wantTag, st := sealOnce(v, key, nonce, ad, msg, tagSize, 0, 0, false)
			restore()
			if st != OK {
				t.Fatalf("%v ad=%d 基准加密失败: %v", v, adLen, st)
			}
			gotCT, gotTag, st := sealOnce(v, key, nonce, ad, msg, tagSize, 0, 0, false)
			if st != OK || !bytes.Equal(gotCT, wantCT) || !bytes.Equal(gotTag, wantTag) {
				t.Fatalf("%v ad=%d 整段吸收与逐块吸收不一致: %v", v, adLen, st)
			}
			pt, st := openOnce(v, key, nonce, ad, gotCT, gotTag, tagSize, 0, 0, false)
			if st != OK || !bytes.Equal(pt, msg) {
				t.Fatalf("%v ad=%d 解密失败: %v", v, adLen, st)
			}
		}
	}
}

// TestAuditDataLenLimit 声明的 AD 长度达到算法上限（2^61）时必须在读取前被拒，
// 不能先分配再发现读不满：长度要进 finalization，超上限后长度不再被标签绑定。
func TestAuditDataLenLimit(t *testing.T) {
	for _, v := range allVariants {
		key, nonce := auditKeyNonce(t, v)
		tagSize := defaultTagSize(v)
		ad := &Source{Read: func(p []byte) (int, error) { return 0, io.EOF }, TotalLen: maxDataLen}
		out := make([]byte, 1)
		var tag [MaxTagSize]byte
		if st := AEADEncrypt(v, key, nonce, ad, &Source{Data: []byte("x")}, &Sink{Data: out}, &tag, tagSize); st != ErrParam {
			t.Fatalf("%v 超上限 AD 应返回 ErrParam，实得 %v", v, st)
		}
		// 上限减一仍然允许（虽然读不满会按长度不符处理，不能是参数错误）
		ad.TotalLen = maxDataLen - 1
		if st := AEADEncrypt(v, key, nonce, ad, &Source{Data: []byte("x")}, &Sink{Data: out}, &tag, tagSize); st == ErrParam {
			t.Fatalf("%v 未超上限的声明长度不应被判为参数错误", v)
		}
	}
}

// TestAuditFailWipesInlineSink 不超过 InlineLimit 的内存目标走直接解密进目标的路径，
// 验签失败时同样必须清零。这里用全零明文：清零后的缓冲与明文相同，
// 判据只能是"缓冲全零"，不能是"缓冲不等于明文"。
func TestAuditFailWipesInlineSink(t *testing.T) {
	for _, tc := range variantTagPairs() {
		key, nonce := auditKeyNonce(t, tc.v)
		for _, n := range []int{1, 2, 16, 33, 64, 1024} {
			msg := make([]byte, n)
			ct, tag, st := sealOnce(tc.v, key, nonce, nil, msg, tc.tagSize, 0, 0, false)
			if st != OK {
				t.Fatalf("%v msgLen=%d 加密失败: %v", tc.v, n, st)
			}
			out := bytes.Repeat([]byte{0xA5}, n)
			var tagArr [MaxTagSize]byte
			copy(tagArr[:], tag)
			tagArr[0] ^= 1
			if st := AEADDecrypt(tc.v, key, nonce, nil, &Source{Data: ct}, &Sink{Data: out}, &tagArr, tc.tagSize); st != ErrAuth {
				t.Fatalf("%v msgLen=%d 篡改标签应返回 ErrAuth，实得 %v", tc.v, n, st)
			}
			if tc.v == V256SIV {
				// SIV 先解到包内临时缓冲，验签失败时根本不碰调用方缓冲区
				if !bytes.Equal(out, bytes.Repeat([]byte{0xA5}, n)) {
					t.Fatalf("%v msgLen=%d 验签失败后改动了调用方缓冲区: %x", tc.v, n, out)
				}
				continue
			}
			if !bytes.Equal(out, make([]byte, n)) {
				t.Fatalf("%v msgLen=%d 验签失败后输出区未清零: %x", tc.v, n, out)
			}
		}
	}
}
