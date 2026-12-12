// 模糊测试：随机长度、随机分块、随机余量、原地别名，
// 用纯 Go 标量路径作基准对比硬件路径与流式路径，并验证篡改必须被拒。
package aegis

import (
	"bytes"
	"io"
	"testing"
)

// FuzzSealOpen 随机化所有输入形态，结果必须与纯 Go 一次性路径逐字节一致。
func FuzzSealOpen(f *testing.F) {
	f.Add(uint8(0), uint8(0), []byte("abc"), []byte("ad"), uint8(0), uint8(0))
	f.Add(uint8(3), uint8(1), []byte{}, []byte{}, uint8(1), uint8(2))
	f.Add(uint8(2), uint8(0), bytes.Repeat([]byte{7}, 129), []byte("x"), uint8(2), uint8(1))
	f.Fuzz(func(t *testing.T, vsel, tagSel uint8, msg, ad []byte, chunkSel, spareSel uint8) {
		v := allVariants[int(vsel)%len(allVariants)]
		tagSize := TagSize
		if tagSel%2 == 1 {
			tagSize = MaxTagSize
		}
		if v == V256SIV {
			tagSize = MaxTagSize
		}
		chunks := []int{0, 1, 3, 7, 16, 17, 64, 4096}
		chunk := chunks[int(chunkSel)%len(chunks)]
		spares := []int{0, 16, 100}
		spare := spares[int(spareSel)%len(spares)]
		if v == V256SIV && chunk != 0 {
			chunk = 0 // SIV 需要两遍读明文，不支持流源
		}

		key := make([]byte, KeySize(v))
		nonce := make([]byte, NonceSize(v))
		for i := range key {
			key[i] = byte(i*7 + 1)
		}
		for i := range nonce {
			nonce[i] = byte(i*13 + 3)
		}

		restore := forcePureGo()
		wantCT, wantTag, st := sealOnce(v, key, nonce, ad, msg, tagSize, 0, 0, false)
		restore()
		if st != OK {
			t.Fatalf("%v 基准加密失败: %v", v, st)
		}

		gotCT, gotTag, st := sealOnce(v, key, nonce, ad, msg, tagSize, spare, chunk, false)
		if st != OK {
			t.Fatalf("%v spare=%d chunk=%d 加密失败: %v", v, spare, chunk, st)
		}
		if !bytes.Equal(gotCT, wantCT) || !bytes.Equal(gotTag, wantTag) {
			t.Fatalf("%v msg=%d ad=%d spare=%d chunk=%d 密文或标签与基准不一致", v, len(msg), len(ad), spare, chunk)
		}

		pt, st := openOnce(v, key, nonce, ad, gotCT, gotTag, tagSize, spare, chunk, false)
		if st != OK || !bytes.Equal(pt, msg) {
			t.Fatalf("%v 解密失败: %v", v, st)
		}

		// 原地别名
		if len(msg) > 0 && chunk == 0 {
			ipCT, ipTag, st := sealOnce(v, key, nonce, ad, msg, tagSize, 0, 0, true)
			if st != OK || !bytes.Equal(ipCT, wantCT) || !bytes.Equal(ipTag, wantTag) {
				t.Fatalf("%v 原地加密与基准不一致: %v", v, st)
			}
			if pt, st := openOnce(v, key, nonce, ad, ipCT, ipTag, tagSize, 0, 0, true); st != OK || !bytes.Equal(pt, msg) {
				t.Fatalf("%v 原地解密失败: %v", v, st)
			}
		}

		// 篡改必须被拒：改标签、改密文、截断
		bad := append([]byte{}, wantTag...)
		bad[int(vsel)%len(bad)] ^= 1 << (vsel % 8)
		if _, st := openOnce(v, key, nonce, ad, wantCT, bad, tagSize, 0, 0, false); st != ErrAuth {
			t.Fatalf("%v 篡改标签未被拒: %v", v, st)
		}
		if len(wantCT) > 0 {
			badCT := append([]byte{}, wantCT...)
			badCT[int(tagSel)%len(badCT)] ^= 0x01
			if _, st := openOnce(v, key, nonce, ad, badCT, wantTag, tagSize, 0, 0, false); st != ErrAuth {
				t.Fatalf("%v 篡改密文未被拒: %v", v, st)
			}
			if _, st := openOnce(v, key, nonce, ad, wantCT[:len(wantCT)-1], wantTag, tagSize, 0, 0, false); st != ErrAuth {
				t.Fatalf("%v 截断密文未被拒: %v", v, st)
			}
		}
	})
}

// FuzzMacSplit MAC 的流式分块必须与一次性结果一致。
func FuzzMacSplit(f *testing.F) {
	f.Add(uint8(0), uint8(0), []byte("data"), uint8(0))
	f.Add(uint8(5), uint8(1), bytes.Repeat([]byte{9}, 200), uint8(3))
	f.Fuzz(func(t *testing.T, vsel, tagSel uint8, msg []byte, chunkSel uint8) {
		v := allVariants[int(vsel)%len(allVariants)]
		if v == V256SIV {
			return
		}
		tagSize := TagSize
		if tagSel%2 == 1 {
			tagSize = MaxTagSize
		}
		chunks := []int{0, 1, 5, 16, 17, 64, 4096}
		chunk := chunks[int(chunkSel)%len(chunks)]
		key := make([]byte, KeySize(v))
		nonce := make([]byte, NonceSize(v))
		for i := range key {
			key[i] = byte(i + 1)
		}
		for i := range nonce {
			nonce[i] = byte(i*3 + 5)
		}
		want := make([]byte, tagSize)
		if st := MAC(v, key, nonce, &Source{Data: msg}, &Sink{Data: want}, tagSize); st != OK {
			t.Fatalf("%v MAC 失败: %v", v, st)
		}
		got := make([]byte, tagSize)
		src := &Source{Read: (&chunkReader{data: msg, step: chunk}).Read, TotalLen: LenUnknown}
		if chunk == 0 {
			src = &Source{Data: msg}
		}
		if st := MAC(v, key, nonce, src, &Sink{Data: got}, tagSize); st != OK {
			t.Fatalf("%v 流式 MAC 失败: %v", v, st)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%v msg=%d chunk=%d MAC 不一致", v, len(msg), chunk)
		}
	})
}

// FuzzDecryptNoPanic 任意密文与标签都不得触发 panic，且必须返回非 OK。
func FuzzDecryptNoPanic(f *testing.F) {
	f.Add(uint8(0), []byte("ct"), []byte("0123456789abcdef"), []byte("ad"))
	f.Add(uint8(6), []byte{}, make([]byte, 32), []byte{})
	f.Fuzz(func(t *testing.T, vsel uint8, ct, tag, ad []byte) {
		v := allVariants[int(vsel)%len(allVariants)]
		tagSize := MaxTagSize
		if v != V256SIV && len(tag) >= TagSize && vsel%2 == 0 {
			tagSize = TagSize
		}
		key := make([]byte, KeySize(v))
		nonce := make([]byte, NonceSize(v))
		out := make([]byte, len(ct))
		var tagArr [MaxTagSize]byte
		copy(tagArr[:], tag)
		st := AEADDecrypt(v, key, nonce, &Source{Data: ad}, &Source{Data: ct}, &Sink{Data: out}, &tagArr, tagSize)
		if st == OK {
			t.Fatalf("%v 随机输入通过了认证", v)
		}
		// 流目标同样不得 panic
		st = AEADDecrypt(v, key, nonce, &Source{Data: ad},
			&Source{Read: func(p []byte) (int, error) {
				if len(ct) == 0 {
					return 0, io.EOF
				}
				n := copy(p, ct)
				ct = ct[n:]
				return n, nil
			}, TotalLen: LenUnknown},
			&Sink{Write: func(p []byte) (int, error) { return len(p), nil }}, &tagArr, tagSize)
		if st == OK {
			t.Fatalf("%v 随机输入在流目标上通过了认证", v)
		}
	})
}
