// 差分与边界测试：把硬件汇编路径与纯 Go 标量路径逐字节对比，
// 并覆盖块边界长度、原地别名、流式分块、输出余量等容易漏掉的组合。
package aegis

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"testing"
)

// TestHardwareVsPureGo 对七个变体做全量差分：硬件路径与纯 Go 路径必须逐字节一致。
func TestHardwareVsPureGo(t *testing.T) {
	lengths := []int{0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64, 65, 95, 96, 97, 127, 128, 129, 255, 256, 257, 511, 512, 513, 1023, 1024, 1025, 4096, 4097, 65536, 65537}
	adLens := []int{0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129}
	spares := []int{0, 16}
	variants := allVariants

	for _, v := range variants {
		kl, nl := KeySize(v), NonceSize(v)
		key := make([]byte, kl)
		nonce := make([]byte, nl)
		rand.Read(key)
		rand.Read(nonce)
		tagSizes := []int{TagSize, MaxTagSize}
		if v == V256SIV {
			tagSizes = []int{MaxTagSize}
		}
		for _, tagSize := range tagSizes {
			for _, adLen := range adLens {
				ad := make([]byte, adLen)
				rand.Read(ad)
				for _, msgLen := range lengths {
					msg := make([]byte, msgLen)
					rand.Read(msg)

					// 纯 Go 基准
					restore := forcePureGo()
					wantCT, wantTag, st := sealOnce(v, key, nonce, ad, msg, tagSize, 0, 0, false)
					restore()
					if st != OK {
						t.Fatalf("%v tag=%d ad=%d msg=%d 纯 Go 加密失败: %v", v, tagSize, adLen, msgLen, st)
					}

					for _, spare := range spares {
						// 小消息穷举分块长度，大消息只取几档：逐字节喂 64KB 会让
						// 回调次数本身成为测试耗时的大头。
						chunks := []int{0, 17, 4096}
						if msgLen <= 300 {
							chunks = []int{0, 1, 7, 17, 64, 4096}
						}
						for _, chunk := range chunks {
							if chunk != 0 && v == V256SIV {
								continue // SIV 需要两遍读明文，不支持流源
							}
							gotCT, gotTag, st := sealOnce(v, key, nonce, ad, msg, tagSize, spare, chunk, false)
							if st != OK {
								t.Fatalf("%v tag=%d ad=%d msg=%d spare=%d chunk=%d 加密失败: %v",
									v, tagSize, adLen, msgLen, spare, chunk, st)
							}
							if !bytes.Equal(gotCT, wantCT) || !bytes.Equal(gotTag, wantTag) {
								t.Fatalf("%v tag=%d ad=%d msg=%d spare=%d chunk=%d 密文或标签与纯 Go 不一致\n  ct=%x\n 期望 %x\n  tag=%x\n 期望 %x",
									v, tagSize, adLen, msgLen, spare, chunk, gotCT, wantCT, gotTag, wantTag)
							}
							// 解密回环
							gotPT, st := openOnce(v, key, nonce, ad, gotCT, gotTag, tagSize, spare, chunk, false)
							if st != OK || !bytes.Equal(gotPT, msg) {
								t.Fatalf("%v tag=%d ad=%d msg=%d spare=%d chunk=%d 解密失败: %v",
									v, tagSize, adLen, msgLen, spare, chunk, st)
							}
						}
					}

					// 原地别名：dst 与 src 同一块内存
					if msgLen > 0 {
						gotCT, gotTag, st := sealOnce(v, key, nonce, ad, msg, tagSize, 0, 0, true)
						if st != OK || !bytes.Equal(gotCT, wantCT) || !bytes.Equal(gotTag, wantTag) {
							t.Fatalf("%v tag=%d ad=%d msg=%d 原地加密与常规不一致: %v", v, tagSize, adLen, msgLen, st)
						}
						gotPT, st := openOnce(v, key, nonce, ad, gotCT, gotTag, tagSize, 0, 0, true)
						if st != OK || !bytes.Equal(gotPT, msg) {
							t.Fatalf("%v tag=%d ad=%d msg=%d 原地解密失败: %v", v, tagSize, adLen, msgLen, st)
						}
					}
				}
			}
		}
	}
}

// TestMacHardwareVsPureGo MAC 的硬件整段吸收与纯 Go 逐块吸收必须一致。
func TestMacHardwareVsPureGo(t *testing.T) {
	lengths := []int{0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 1000, 4096, 4097, 65536}
	variants := []Variant{V128L, V128X2, V128X4, V256, V256X2, V256X4}
	for _, v := range variants {
		kl, nl := KeySize(v), NonceSize(v)
		key := make([]byte, kl)
		nonce := make([]byte, nl)
		rand.Read(key)
		rand.Read(nonce)
		for _, tagSize := range []int{TagSize, MaxTagSize} {
			for _, msgLen := range lengths {
				msg := make([]byte, msgLen)
				rand.Read(msg)
				restore := forcePureGo()
				want := make([]byte, tagSize)
				st := MAC(v, key, nonce, &Source{Data: msg}, &Sink{Data: want}, tagSize)
				restore()
				if st != OK {
					t.Fatalf("%v MAC 纯 Go 失败: %v", v, st)
				}
				for _, chunk := range []int{0, 1, 7, 17, 64, 4096} {
					got := make([]byte, tagSize)
					if st := MAC(v, key, nonce, srcOf(msg, chunk), &Sink{Data: got}, tagSize); st != OK {
						t.Fatalf("%v MAC msg=%d chunk=%d 失败: %v", v, msgLen, chunk, st)
					}
					if !bytes.Equal(got, want) {
						t.Fatalf("%v tag=%d msg=%d chunk=%d MAC 不一致\n  %x\n 期望 %x", v, tagSize, msgLen, chunk, got, want)
					}
				}
			}
		}
	}
}

// TestADSourceLenMismatch 校验 AD 流源的声明长度与实际不符时被拒绝，
// 不做静默截断：AD 少读一个字节就会让两条不同的 AD 映射到同一个认证输入。
func TestADSourceLenMismatch(t *testing.T) {
	key := make([]byte, KeySize256)
	nonce := make([]byte, NonceSize256)
	rand.Read(key)
	rand.Read(nonce)
	msg := []byte("payload")
	ad := []byte("0123456789")

	seal := func(declared uint64, actual []byte) Status {
		var tag [MaxTagSize]byte
		out := make([]byte, len(msg))
		src := &Source{Read: (&chunkReader{data: actual, step: 3}).Read, TotalLen: declared}
		return AEADEncrypt(V256, key, nonce, src, &Source{Data: msg}, &Sink{Data: out}, &tag, MaxTagSize)
	}
	if st := seal(uint64(len(ad))+5, ad); st != ErrIO {
		t.Fatalf("声明长度大于实际数据应返回 ErrIO，实得 %v", st)
	}
	if st := seal(uint64(len(ad)), ad); st != OK {
		t.Fatalf("声明长度与实际一致应成功，实得 %v", st)
	}
	// 声明长度小于实际数据：按声明长度取，多出的字节不属于 AD。
	if st := seal(3, ad); st != OK {
		t.Fatalf("声明长度小于实际数据应按声明长度读取，实得 %v", st)
	}
	// 虚报的超长声明不得引发巨额内存申请，必须在读到 EOF 后按不符处理。
	if st := seal(1<<40, ad); st != ErrIO {
		t.Fatalf("虚报超长声明应返回 ErrIO，实得 %v", st)
	}
}

// TestStreamSinkWrite 校验回调目标与内存目标结果一致。
func TestStreamSinkWrite(t *testing.T) {
	for _, v := range allVariants {
		kl, nl := KeySize(v), NonceSize(v)
		key := make([]byte, kl)
		nonce := make([]byte, nl)
		rand.Read(key)
		rand.Read(nonce)
		tagSizes := []int{TagSize, MaxTagSize}
		if v == V256SIV {
			tagSizes = []int{MaxTagSize}
		}
		for _, tagSize := range tagSizes {
			msg := make([]byte, 1000)
			rand.Read(msg)
			ad := []byte("ad")
			wantCT, wantTag, st := sealOnce(v, key, nonce, ad, msg, tagSize, 0, 0, false)
			if st != OK {
				t.Fatalf("%v 加密失败: %v", v, st)
			}
			var got []byte
			var tag [MaxTagSize]byte
			w := func(p []byte) (int, error) {
				got = append(got, p...)
				return len(p), nil
			}
			in := srcOf(msg, 37)
			if v == V256SIV {
				in = &Source{Data: msg} // SIV 需要两遍读明文，不接受流源
			}
			if st := AEADEncrypt(v, key, nonce, &Source{Data: ad}, in, &Sink{Write: w}, &tag, tagSize); st != OK {
				t.Fatalf("%v 回调加密失败: %v", v, st)
			}
			if !bytes.Equal(got, wantCT) || !bytes.Equal(tag[:tagSize], wantTag) {
				t.Fatalf("%v 回调目标与内存目标不一致", v)
			}
		}
	}
}

// TestTotalLenHint 校验流式输入的长度提示只影响缓冲大小，不影响结果。
func TestTotalLenHint(t *testing.T) {
	key := make([]byte, KeySize128L)
	nonce := make([]byte, NonceSize128L)
	rand.Read(key)
	rand.Read(nonce)
	msg := make([]byte, 100)
	rand.Read(msg)
	var want [MaxTagSize]byte
	out := make([]byte, len(msg))
	if st := AEADEncrypt(V128L, key, nonce, nil, &Source{Data: msg}, &Sink{Data: out}, &want, MaxTagSize); st != OK {
		t.Fatalf("加密失败: %v", st)
	}
	for _, hint := range []uint64{0, 1, 99, 100, 101, 1 << 40, LenUnknown} {
		var tag [MaxTagSize]byte
		got := make([]byte, len(msg))
		src := &Source{Read: (&chunkReader{data: msg, step: 9}).Read, TotalLen: hint}
		if st := AEADEncrypt(V128L, key, nonce, nil, src, &Sink{Data: got}, &tag, MaxTagSize); st != OK {
			t.Fatalf("长度提示 %d 加密失败: %v", hint, st)
		}
		if !bytes.Equal(got, out) || !bytes.Equal(tag[:], want[:]) {
			t.Fatalf("长度提示 %d 改变了结果", hint)
		}
	}
}

// TestSivPartsBoundary 校验 SIV 分量 AD 的边界无歧义：
// 分量个数与每个分量的长度都必须唯一确定 MAC 输入。
func TestSivPartsBoundary(t *testing.T) {
	key := sivTestKey()
	msg := []byte("message")
	cases := []struct {
		name  string
		parts [][]byte
	}{
		{"零分量", [][]byte{}},
		{"一个空分量", [][]byte{{}}},
		{"两个空分量", [][]byte{{}, {}}},
		{"A", [][]byte{[]byte("A")}},
		{"A+B", [][]byte{[]byte("A"), []byte("B")}},
		{"AB", [][]byte{[]byte("AB")}},
		{"空+AB", [][]byte{{}, []byte("AB")}},
		{"A+B+C", [][]byte{[]byte("A"), []byte("B"), []byte("C")}},
	}
	seen := map[string]string{}
	for _, c := range cases {
		var tag [MaxTagSize]byte
		out := make([]byte, len(msg))
		if st := AEADEncryptSIV(key, c.parts, &Source{Data: msg}, &Sink{Data: out}, &tag); st != OK {
			t.Fatalf("分量 AD %s 加密失败: %v", c.name, st)
		}
		k := string(tag[:]) + string(out)
		if prev, ok := seen[k]; ok {
			t.Fatalf("分量 %s 与 %s 得到相同标签，边界有歧义", c.name, prev)
		}
		seen[k] = c.name
		// 分量顺序与个数必须原样参与验证
		pt := make([]byte, len(msg))
		if st := AEADDecryptSIV(key, c.parts, &Source{Data: out}, &Sink{Data: pt}, &tag); st != OK || !bytes.Equal(pt, msg) {
			t.Fatalf("分量 AD %s 解密失败: %v", c.name, st)
		}
	}
}

// TestEmptySourceEquivalence 空输入的各种表达方式必须等价。
func TestEmptySourceEquivalence(t *testing.T) {
	key := make([]byte, KeySize128L)
	nonce := make([]byte, NonceSize128L)
	rand.Read(key)
	rand.Read(nonce)
	var base [MaxTagSize]byte
	if st := AEADEncrypt(V128L, key, nonce, nil, nil, nil, &base, MaxTagSize); st != OK {
		t.Fatalf("nil 源加密失败: %v", st)
	}
	for _, src := range []*Source{nil, {}, {Data: []byte{}}, {Data: nil, Read: nil}} {
		var tag [MaxTagSize]byte
		if st := AEADEncrypt(V128L, key, nonce, src, src, nil, &tag, MaxTagSize); st != OK {
			t.Fatalf("空源加密失败: %v", st)
		}
		if !bytes.Equal(tag[:], base[:]) {
			t.Fatalf("空源标签不一致")
		}
	}
}

// TestDecryptOutTooShort 输出空间不足时必须返回 ErrShortOut 且不改动输出区。
func TestDecryptOutTooShort(t *testing.T) {
	key := make([]byte, KeySize128L)
	nonce := make([]byte, NonceSize128L)
	rand.Read(key)
	rand.Read(nonce)
	msg := make([]byte, 100)
	rand.Read(msg)
	var tag [MaxTagSize]byte
	ct := make([]byte, len(msg))
	if st := AEADEncrypt(V128L, key, nonce, nil, &Source{Data: msg}, &Sink{Data: ct}, &tag, MaxTagSize); st != OK {
		t.Fatalf("加密失败: %v", st)
	}
	out := make([]byte, 99)
	fill := bytes.Repeat([]byte{0xAA}, 99)
	copy(out, fill)
	if st := AEADDecrypt(V128L, key, nonce, nil, &Source{Data: ct}, &Sink{Data: out}, &tag, MaxTagSize); st != ErrShortOut {
		t.Fatalf("输出不足应返回 ErrShortOut，实得 %v", st)
	}
	if !bytes.Equal(out, fill) {
		t.Fatalf("输出不足时改动了输出区")
	}
}

// TestTagLenBoundary tagSize 非 16/32 时必须拒绝。
func TestTagLenBoundary(t *testing.T) {
	for _, v := range allVariants {
		kl, nl := KeySize(v), NonceSize(v)
		key := make([]byte, kl)
		nonce := make([]byte, nl)
		msg := []byte("x")
		for _, ts := range []int{-1, 0, 1, 8, 15, 17, 24, 31, 33, 64} {
			var tag [MaxTagSize]byte
			out := make([]byte, len(msg))
			if st := AEADEncrypt(v, key, nonce, nil, &Source{Data: msg}, &Sink{Data: out}, &tag, ts); st != ErrParam {
				t.Fatalf("%v tagSize=%d 应返回 ErrParam，实得 %v", v, ts, st)
			}
			if st := AEADDecrypt(v, key, nonce, nil, &Source{Data: msg}, &Sink{Data: out}, &tag, ts); st != ErrParam {
				t.Fatalf("%v 解密 tagSize=%d 应返回 ErrParam，实得 %v", v, ts, st)
			}
		}
	}
}

// TestIntOverflowGuard 长度上限与 64 位边界不得 panic。
func TestIntOverflowGuard(t *testing.T) {
	key := sivTestKey()
	var tag [MaxTagSize]byte
	// 声明的 AD 长度接近 1<<63，必须在读取前被拒。
	src := &Source{Read: func(p []byte) (int, error) { return 0, nil }, TotalLen: 1 << 62}
	if st := AEADEncrypt(V256SIV, key, nil, src, &Source{Data: []byte("x")}, &Sink{Data: make([]byte, 1)}, &tag, MaxTagSize); st != ErrParam && st != ErrUnsupported {
		t.Fatalf("超长 AD 应被拒，实得 %v", st)
	}
	_ = binary.LittleEndian
}

// TestSpareRegionUntouched 输出余量属于调用方：硬件与标量路径都不得改写它。
// 两个平台的标签写入方式不同（独立切片 / 追加到输出），这里把差异钉死。
func TestSpareRegionUntouched(t *testing.T) {
	const spare = 32
	sentinel := bytes.Repeat([]byte{0xA5}, spare)
	key := make([]byte, KeySize(V256X4))
	nonce := make([]byte, NonceSize(V256X4))
	rand.Read(key)
	rand.Read(nonce)
	msg := bytes.Repeat([]byte{0x5C}, 100)

	for _, p := range variantTagPairs() {
		if p.v == V256SIV {
			continue // SIV 要读两遍明文，走单独的入口
		}
		out := make([]byte, len(msg)+spare)
		copy(out[len(msg):], sentinel)
		var tag [MaxTagSize]byte
		if st := AEADEncrypt(p.v, key[:KeySize(p.v)], nonce[:NonceSize(p.v)], nil,
			&Source{Data: msg}, &Sink{Data: out}, &tag, p.tagSize); st != OK {
			t.Fatalf("%v tagSize=%d 加密失败: %v", p.v, p.tagSize, st)
		}
		if !bytes.Equal(out[len(msg):], sentinel) {
			t.Fatalf("%v tagSize=%d 改写了输出余量区: %x", p.v, p.tagSize, out[len(msg):])
		}
	}
}

// TestInPlaceWithSpare 原地别名同时留出输出余量：
// 源与目标共用底层数组时，标签写入不得踩到消息区，也不得踩到余量区。
func TestInPlaceWithSpare(t *testing.T) {
	const spare = 32
	sentinel := bytes.Repeat([]byte{0x3C}, spare)
	key := make([]byte, KeySize(V256X4))
	nonce := make([]byte, NonceSize(V256X4))
	rand.Read(key)
	rand.Read(nonce)

	for _, p := range variantTagPairs() {
		if p.v == V256SIV {
			continue
		}
		for _, msgLen := range []int{0, 1, 16, 32, 33, 100, 1024} {
			msg := bytes.Repeat([]byte{0x71}, msgLen)
			restore := forcePureGo()
			wantCT, wantTag, st := sealOnce(p.v, key[:KeySize(p.v)], nonce[:NonceSize(p.v)], nil, msg, p.tagSize, 0, 0, false)
			restore()
			if st != OK {
				t.Fatalf("%v 纯 Go 基准失败: %v", p.v, st)
			}

			buf := make([]byte, len(msg)+spare)
			copy(buf, msg)
			copy(buf[len(msg):], sentinel)
			var tag [MaxTagSize]byte
			if st := AEADEncrypt(p.v, key[:KeySize(p.v)], nonce[:NonceSize(p.v)], nil,
				&Source{Data: buf[:len(msg)]}, &Sink{Data: buf}, &tag, p.tagSize); st != OK {
				t.Fatalf("%v msgLen=%d 原地加密失败: %v", p.v, msgLen, st)
			}
			if !bytes.Equal(buf[:len(msg)], wantCT) || !bytes.Equal(tag[:p.tagSize], wantTag) {
				t.Fatalf("%v msgLen=%d 原地加密结果与纯 Go 不一致", p.v, msgLen)
			}
			if !bytes.Equal(buf[len(msg):], sentinel) {
				t.Fatalf("%v msgLen=%d 原地加密改写了输出余量区", p.v, msgLen)
			}
		}
	}
}
