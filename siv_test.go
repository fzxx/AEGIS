// AEGIS-256-SIV 的包内测试：只覆盖必须看到包内符号或属于本变体专有的行为。
// 七个变体共有的回环、篡改、原地别名、只验签等由 cli 的 -selftest 统一覆盖。
package aegis

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"io"
	"testing"
)

// sivTestKey 返回固定的 64 字节密钥，两半内容不同，用于钉住切分位置与固定答案。
func sivTestKey() []byte {
	key := make([]byte, SIVKeySize)
	for i := range key {
		key[i] = byte(i*11 + 1)
	}
	return key
}

// sivTestSeal 用固定密钥加密，返回密文与标签。
func sivTestSeal(t *testing.T, key, ad, msg []byte) ([]byte, []byte) {
	t.Helper()
	ct := make([]byte, len(msg))
	var tag [MaxTagSize]byte
	if st := AEADEncrypt(V256SIV, key, nil, &Source{Data: ad}, &Source{Data: msg}, &Sink{Data: ct}, &tag, MaxTagSize); st != OK {
		t.Fatalf("加密失败: %v", st)
	}
	return ct, tag[:]
}

// sivTestOpen 用固定密钥解密，返回明文与状态。
func sivTestOpen(key, ad, ct, tag []byte, out *Sink) Status {
	var tb [MaxTagSize]byte
	copy(tb[:], tag)
	return AEADDecrypt(V256SIV, key, nil, &Source{Data: ad}, &Source{Data: ct}, out, &tb, MaxTagSize)
}

// TestSIVTagNonce 钉住域分隔串的字节与长度。
func TestSIVTagNonce(t *testing.T) {
	if len(sivTagNonce) != MaxTagSize {
		t.Fatalf("sivTagNonce 长度 = %d，期望 %d", len(sivTagNonce), MaxTagSize)
	}
	want := []byte("AEGIS-256-SIV-TAG")
	if !bytes.Equal(sivTagNonce[:len(want)], want) {
		t.Fatalf("sivTagNonce 前缀 = %x，期望 %x", sivTagNonce[:len(want)], want)
	}
	if !bytes.Equal(sivTagNonce[len(want):], make([]byte, MaxTagSize-len(want))) {
		t.Fatalf("sivTagNonce 尾部应为零，实得 %x", sivTagNonce[len(want):])
	}
}

// TestSIVFixedAnswer 钉住固定密钥下的密文与标签：
// 切分位置、长度尾块或域分隔串任一处漂移都会改变这两串。
func TestSIVFixedAnswer(t *testing.T) {
	const wantCT = "55e27e99500bcb5bd37595d9da7a3075"
	const wantTag = "38f695052ce54ed7612673e8ed7c362478bf8527fb0fe5c34b3a415cd5245c1b"
	ct, tag := sivTestSeal(t, sivTestKey(), []byte("AEGIS"), []byte("SIV fixed answer"))
	if got := hex.EncodeToString(ct); got != wantCT {
		t.Fatalf("密文 = %s，期望 %s", got, wantCT)
	}
	if got := hex.EncodeToString(tag); got != wantTag {
		t.Fatalf("标签 = %s，期望 %s", got, wantTag)
	}
	// 带非空 AD 的回环同时验证加密端与解密端的 reset 都传 nil：
	// 任一端把 AD 吸进加密状态，两端状态就不一致，解密必然失败。
	pt := make([]byte, len(ct))
	if st := sivTestOpen(sivTestKey(), []byte("AEGIS"), ct, tag, &Sink{Data: pt}); st != OK {
		t.Fatalf("解密失败: %v", st)
	}
	if !bytes.Equal(pt, []byte("SIV fixed answer")) {
		t.Fatalf("明文 = %q", pt)
	}
}

// TestSIVKeySeparation 校验两半子密钥各管一件事：
// 前 32 字节只影响 MAC（标签与密文都变），后 32 字节只影响密钥流（密文变、标签不变）。
func TestSIVKeySeparation(t *testing.T) {
	key := sivTestKey()
	ad := []byte("AEGIS")
	msg := []byte("SIV fixed answer")
	ct, tag := sivTestSeal(t, key, ad, msg)

	kMacFlip := append([]byte{}, key...)
	kMacFlip[0] ^= 0x80
	ctMac, tagMac := sivTestSeal(t, kMacFlip, ad, msg)
	if bytes.Equal(tagMac, tag) || bytes.Equal(ctMac, ct) {
		t.Fatalf("翻转 K_mac 后标签或密文未改变")
	}

	kEncFlip := append([]byte{}, key...)
	kEncFlip[KeySize256] ^= 0x80
	ctEnc, tagEnc := sivTestSeal(t, kEncFlip, ad, msg)
	if !bytes.Equal(tagEnc, tag) {
		t.Fatalf("翻转 K_enc 后标签不应改变")
	}
	if bytes.Equal(ctEnc, ct) {
		t.Fatalf("翻转 K_enc 后密文未改变")
	}

	swap := append(append([]byte{}, key[KeySize256:]...), key[:KeySize256]...)
	ctSwap, tagSwap := sivTestSeal(t, swap, ad, msg)
	if bytes.Equal(ctSwap, ct) || bytes.Equal(tagSwap, tag) {
		t.Fatalf("交换两半密钥后结果未改变")
	}
}

// TestSplitSIVKey 校验密钥切分：长度与视图关系。
func TestSplitSIVKey(t *testing.T) {
	for _, n := range []int{0, 16, 32, 63, 65} {
		if _, _, st := splitSIVKey(make([]byte, n)); st != ErrParam {
			t.Fatalf("密钥长度 %d 应返回 ErrParam，实得 %v", n, st)
		}
	}
	key := sivTestKey()
	kMac, kEnc, st := splitSIVKey(key)
	if st != OK {
		t.Fatalf("64 字节密钥应通过，实得 %v", st)
	}
	if len(kMac) != KeySize256 || len(kEnc) != KeySize256 {
		t.Fatalf("切分长度 = %d/%d，期望各 %d", len(kMac), len(kEnc), KeySize256)
	}
	// 两半必须是调用方密钥的视图，不复制：改子密钥要能反映到原缓冲区。
	kMac[0] ^= 0xff
	if key[0] != byte(0x01^0xff) {
		t.Fatalf("K_mac 不是密钥视图")
	}
	kMac[0] ^= 0xff
	kEnc[0] ^= 0xff
	if key[KeySize256] != byte((KeySize256*11+1)&0xff)^0xff {
		t.Fatalf("K_enc 不是密钥视图")
	}
	kEnc[0] ^= 0xff
	// 两半逐字节相同是合法 SIV 密钥：域分离由 nonce 承担，与 AES-SIV 一致。
	dup := bytes.Repeat([]byte{0x5a}, SIVKeySize)
	dMac, dEnc, st := splitSIVKey(dup)
	if st != OK {
		t.Fatalf("两半相同的密钥应通过，实得 %v", st)
	}
	if !bytes.Equal(dMac, dEnc) {
		t.Fatalf("两半相同的密钥切分后内容不一致")
	}
}

// TestSIVParams 校验参数契约：密钥长度、nonce、标签长度、标签指针、长度上限、
// 输出空间与三条不支持路径。
func TestSIVParams(t *testing.T) {
	key := sivTestKey()
	ad := []byte("AEGIS")
	msg := []byte("SIV fixed answer")
	ct, tag := sivTestSeal(t, key, ad, msg)
	var tb [MaxTagSize]byte
	copy(tb[:], tag)

	// 两半相同与全零密钥都是合法 SIV 密钥，必须能正常加解密。
	for _, dupKey := range [][]byte{bytes.Repeat([]byte{0x5a}, SIVKeySize), make([]byte, SIVKeySize)} {
		dupCT := make([]byte, len(msg))
		var dupTag [MaxTagSize]byte
		if st := AEADEncrypt(V256SIV, dupKey, nil, &Source{Data: ad}, &Source{Data: msg}, &Sink{Data: dupCT}, &dupTag, MaxTagSize); st != OK {
			t.Fatalf("两半相同的密钥应能加密，实得 %v", st)
		}
		dupPT := make([]byte, len(msg))
		if st := AEADDecrypt(V256SIV, dupKey, nil, &Source{Data: ad}, &Source{Data: dupCT}, &Sink{Data: dupPT}, &dupTag, MaxTagSize); st != OK || !bytes.Equal(dupPT, msg) {
			t.Fatalf("两半相同的密钥回环失败: %v", st)
		}
	}
	// 密钥长度不是 64。
	for _, n := range []int{0, 32, 63, 65} {
		if st := AEADEncrypt(V256SIV, make([]byte, n), nil, &Source{Data: ad}, &Source{Data: msg}, &Sink{Data: make([]byte, len(msg))}, &tb, MaxTagSize); st != ErrParam {
			t.Fatalf("密钥长度 %d 应返回 ErrParam，实得 %v", n, st)
		}
	}
	// nonce 必须为空：非空直接拒绝且不产生输出。
	for _, n := range []int{1, 16, 32} {
		badNonce := make([]byte, n)
		out := make([]byte, len(msg))
		if st := AEADEncrypt(V256SIV, key, badNonce, &Source{Data: ad}, &Source{Data: msg}, &Sink{Data: out}, &tb, MaxTagSize); st != ErrParam {
			t.Fatalf("nonce 长度 %d 应返回 ErrParam，实得 %v", n, st)
		}
		if !bytes.Equal(out, make([]byte, len(out))) {
			t.Fatalf("nonce 长度 %d 被拒时仍写出了密文", n)
		}
		if st := AEADDecrypt(V256SIV, key, badNonce, &Source{Data: ad}, &Source{Data: ct}, &Sink{Data: out}, &tb, MaxTagSize); st != ErrParam {
			t.Fatalf("解密 nonce 长度 %d 应返回 ErrParam，实得 %v", n, st)
		}
	}
	// 标签长度必须正好 32；16 字节标签不能走到 Init256 里越界 panic。
	for _, ts := range []int{TagSize, 24, 0, MaxTagSize + 1} {
		if st := AEADEncrypt(V256SIV, key, nil, &Source{Data: ad}, &Source{Data: msg}, &Sink{Data: make([]byte, len(msg))}, &tb, ts); st != ErrParam {
			t.Fatalf("tagSize=%d 应返回 ErrParam，实得 %v", ts, st)
		}
		if st := AEADDecrypt(V256SIV, key, nil, &Source{Data: ad}, &Source{Data: ct}, &Sink{Data: make([]byte, len(ct))}, &tb, ts); st != ErrParam {
			t.Fatalf("解密 tagSize=%d 应返回 ErrParam，实得 %v", ts, st)
		}
	}
	// 标签指针为空。
	if st := AEADEncrypt(V256SIV, key, nil, &Source{Data: ad}, &Source{Data: msg}, &Sink{Data: make([]byte, len(msg))}, nil, MaxTagSize); st != ErrParam {
		t.Fatalf("标签指针为空应返回 ErrParam，实得 %v", st)
	}
	// 长度上限：声明 2^61 字节的 AD 流源必须在读取前被拒，不分配临时缓冲。
	huge := &Source{Read: func([]byte) (int, error) { return 0, nil }, TotalLen: 1 << 61}
	if st := AEADEncrypt(V256SIV, key, nil, huge, &Source{Data: msg}, &Sink{Data: make([]byte, len(msg))}, &tb, MaxTagSize); st != ErrParam {
		t.Fatalf("超限 AD 应返回 ErrParam，实得 %v", st)
	}
	if st := AEADDecrypt(V256SIV, key, nil, huge, &Source{Data: ct}, &Sink{Data: make([]byte, len(ct))}, &tb, MaxTagSize); st != ErrParam {
		t.Fatalf("解密超限 AD 应返回 ErrParam，实得 %v", st)
	}
	// 输出空间不足。
	if st := AEADDecrypt(V256SIV, key, nil, &Source{Data: ad}, &Source{Data: ct}, &Sink{Data: make([]byte, len(ct)-1)}, &tb, MaxTagSize); st != ErrShortOut {
		t.Fatalf("输出空间不足应返回 ErrShortOut，实得 %v", st)
	}
	// 不支持路径：加密流源、解密流源、解密流式输出。
	streamSrc := func() *Source {
		return &Source{Read: func(p []byte) (int, error) { return copy(p, msg), nil }, TotalLen: uint64(len(msg))}
	}
	if st := AEADEncrypt(V256SIV, key, nil, &Source{Data: ad}, streamSrc(), &Sink{Data: make([]byte, len(msg))}, &tb, MaxTagSize); st != ErrUnsupported {
		t.Fatalf("加密流源应返回 ErrUnsupported，实得 %v", st)
	}
	if st := AEADDecrypt(V256SIV, key, nil, &Source{Data: ad}, streamSrc(), &Sink{Data: make([]byte, len(msg))}, &tb, MaxTagSize); st != ErrUnsupported {
		t.Fatalf("解密流源应返回 ErrUnsupported，实得 %v", st)
	}
	streamOut := &Sink{Write: func(p []byte) (int, error) { return len(p), nil }}
	if st := AEADDecrypt(V256SIV, key, nil, &Source{Data: ad}, &Source{Data: ct}, streamOut, &tb, MaxTagSize); st != ErrUnsupported {
		t.Fatalf("解密流式输出应返回 ErrUnsupported，实得 %v", st)
	}
	// SIV 不是 MAC 原语。
	if st := MAC(V256SIV, key, nil, &Source{Data: msg}, &Sink{Data: make([]byte, MaxTagSize)}, MaxTagSize); st != ErrParam {
		t.Fatalf("MAC 入口应返回 ErrParam，实得 %v", st)
	}
}

// TestSIVRoundTrip 覆盖各长度组合、确定性、AD 参与认证与原地别名。
func TestSIVRoundTrip(t *testing.T) {
	key := sivTestKey()
	for _, ml := range []int{0, 1, 15, 16, 17, 129, 1 << 20, 1<<20 + 1} {
		msg := make([]byte, ml)
		rand.Read(msg)
		for _, al := range []int{0, 1, 15, 16, 17, 32, 33} {
			ad := make([]byte, al)
			rand.Read(ad)
			ct, tag := sivTestSeal(t, key, ad, msg)
			if len(ct) != ml || len(tag) != MaxTagSize {
				t.Fatalf("msgLen=%d adLen=%d: 密文长度 %d、标签长度 %d", ml, al, len(ct), len(tag))
			}
			pt := make([]byte, ml)
			if st := sivTestOpen(key, ad, ct, tag, &Sink{Data: pt}); st != OK {
				t.Fatalf("msgLen=%d adLen=%d 解密失败: %v", ml, al, st)
			}
			if !bytes.Equal(pt, msg) {
				t.Fatalf("msgLen=%d adLen=%d 明文不一致", ml, al)
			}
			// 相同输入两次加密结果必须一致。
			ct2, tag2 := sivTestSeal(t, key, ad, msg)
			if !bytes.Equal(ct, ct2) || !bytes.Equal(tag, tag2) {
				t.Fatalf("msgLen=%d adLen=%d 相同输入两次加密结果不一致", ml, al)
			}
			// 原地别名：加密与解密都在同一块缓冲区上完成。
			alias := append([]byte{}, msg...)
			var aliasTag [MaxTagSize]byte
			if st := AEADEncrypt(V256SIV, key, nil, &Source{Data: ad}, &Source{Data: alias}, &Sink{Data: alias}, &aliasTag, MaxTagSize); st != OK {
				t.Fatalf("msgLen=%d 原地加密失败: %v", ml, st)
			}
			if !bytes.Equal(alias, ct) || !bytes.Equal(aliasTag[:], tag) {
				t.Fatalf("msgLen=%d 原地加密结果不一致", ml)
			}
			if st := AEADDecrypt(V256SIV, key, nil, &Source{Data: ad}, &Source{Data: alias}, &Sink{Data: alias}, &aliasTag, MaxTagSize); st != OK || !bytes.Equal(alias, msg) {
				t.Fatalf("msgLen=%d 原地解密失败: %v", ml, st)
			}
		}
	}
	// AD 只参与 MAC：不同 AD 得到不同标签，密文因 nonce 变化而不同，错误 AD 验签失败。
	msg := []byte("SIV fixed answer")
	ctA, tagA := sivTestSeal(t, key, []byte("ad-a"), msg)
	ctB, tagB := sivTestSeal(t, key, []byte("ad-b"), msg)
	if bytes.Equal(tagA, tagB) || bytes.Equal(ctA, ctB) {
		t.Fatalf("不同 AD 的标签或密文相同")
	}
	if st := sivTestOpen(key, []byte("ad-b"), ctA, tagA, &Sink{Data: make([]byte, len(msg))}); st != ErrAuth {
		t.Fatalf("用错误 AD 解密竟然成功: %v", st)
	}
}

// TestSIVAuthKeepsOutput 校验验签失败时输出缓冲区逐字节保持原样，
// 成功时超出明文的余量不被写入。
func TestSIVAuthKeepsOutput(t *testing.T) {
	key := sivTestKey()
	msg := []byte("SIV fixed answer")
	ct, tag := sivTestSeal(t, key, []byte("AEGIS"), msg)
	badTag := append([]byte{}, tag...)
	badTag[0] ^= 1

	sentinel := make([]byte, len(ct))
	for i := range sentinel {
		sentinel[i] = 0xa5
	}
	if st := sivTestOpen(key, []byte("AEGIS"), ct, badTag, &Sink{Data: sentinel}); st != ErrAuth {
		t.Fatalf("验签失败应返回 ErrAuth，实得 %v", st)
	}
	for i, b := range sentinel {
		if b != 0xa5 {
			t.Fatalf("验签失败后输出缓冲第 %d 字节被改写为 %#x", i, b)
		}
	}

	tail := make([]byte, len(ct)+8)
	for i := range tail {
		tail[i] = 0x5a
	}
	if st := sivTestOpen(key, []byte("AEGIS"), ct, tag, &Sink{Data: tail}); st != OK {
		t.Fatalf("带余量输出解密失败: %v", st)
	}
	if !bytes.Equal(tail[:len(ct)], msg) {
		t.Fatalf("带余量输出的明文不正确")
	}
	for i := len(ct); i < len(tail); i++ {
		if tail[i] != 0x5a {
			t.Fatalf("解密写入了超出明文的第 %d 字节", i)
		}
	}
}

// TestSIVKeyBufferUntouched 校验加密与解密都不修改调用方密钥缓冲区。
func TestSIVKeyBufferUntouched(t *testing.T) {
	key := sivTestKey()
	orig := append([]byte(nil), key...)
	msg := []byte("siv key buffer check")
	ad := []byte("ad")
	ct, tag := sivTestSeal(t, key, ad, msg)
	if !bytes.Equal(key, orig) {
		t.Fatalf("加密改动了调用方密钥")
	}
	badTag := append([]byte{}, tag...)
	badTag[0] ^= 1
	if st := sivTestOpen(key, ad, ct, badTag, &Sink{Data: make([]byte, len(ct))}); st != ErrAuth {
		t.Fatalf("错误标签应返回 ErrAuth，实得 %v", st)
	}
	if !bytes.Equal(key, orig) {
		t.Fatalf("解密改动了调用方密钥")
	}
}

// TestMacCoreWipe 校验 macCore 的缓冲与计数在 wipe 后被清零。
func TestMacCoreWipe(t *testing.T) {
	key := make([]byte, KeySize256)
	nonce := make([]byte, NonceSize256)
	for i := range key {
		key[i] = byte(i)
	}
	m, st := newMac256(key, nonce, MaxTagSize)
	if st != OK {
		t.Fatalf("newMac256 失败: %v", st)
	}
	if _, err := m.Write([]byte("partial block data")); err != nil {
		t.Fatalf("Write 失败: %v", err)
	}
	if m.pos == 0 || m.dataLen == 0 {
		t.Fatalf("wipe 前缓冲状态应非空: pos=%d dataLen=%d", m.pos, m.dataLen)
	}
	m.wipe()
	if m.pos != 0 || m.dataLen != 0 {
		t.Fatalf("wipe 后计数未清零: pos=%d dataLen=%d", m.pos, m.dataLen)
	}
	for i, b := range m.buf {
		if b != 0 {
			t.Fatalf("wipe 后缓冲第 %d 字节 = %#x，应为 0", i, b)
		}
	}
}

// TestStream256Wipe 校验 stream256 的状态与密钥流缓冲在 wipe 后被清零。
func TestStream256Wipe(t *testing.T) {
	key := make([]byte, KeySize256)
	nonce := make([]byte, NonceSize256)
	for i := range key {
		key[i] = byte(i * 3)
	}
	var d stream256
	if st := d.reset(key, nonce, nil, MaxTagSize, true); st != OK {
		t.Fatalf("reset 失败: %v", st)
	}
	ct := make([]byte, 21)
	if _, err := rand.Read(ct); err != nil {
		t.Fatalf("随机数失败: %v", err)
	}
	d.decryptChunk(make([]byte, len(ct)), ct)
	if d.pos == 0 || d.msgLen == 0 {
		t.Fatalf("wipe 前状态应非空: pos=%d msgLen=%d", d.pos, d.msgLen)
	}
	d.wipe()
	if d != (stream256{}) {
		t.Fatalf("wipe 后 stream256 未回到零值")
	}
}

// TestSIVSizes 校验 SIV 的三个尺寸查询结果。
func TestSIVSizes(t *testing.T) {
	if SIVKeySize != 64 {
		t.Fatalf("SIVKeySize = %d，期望 64", SIVKeySize)
	}
	if got := KeySize(V256SIV); got != 64 {
		t.Fatalf("KeySize = %d，期望 64", got)
	}
	if got := NonceSize(V256SIV); got != 0 {
		t.Fatalf("NonceSize = %d，期望 0", got)
	}
	if got := BlockSize(V256SIV); got != BlockSize256 {
		t.Fatalf("BlockSize = %d，期望 %d", got, BlockSize256)
	}
}

// TestSIVADParts 校验分量 AD：与统一入口等价、拼接边界无歧义、分量不匹配验签失败。
func TestSIVADParts(t *testing.T) {
	key := sivTestKey()
	msg := []byte("SIV fixed answer")
	// seal 返回密文与独立标签。
	seal := func(parts [][]byte) ([]byte, [MaxTagSize]byte) {
		ct := make([]byte, len(msg))
		var tag [MaxTagSize]byte
		if st := AEADEncryptSIV(key, parts, &Source{Data: msg}, &Sink{Data: ct}, &tag); st != OK {
			t.Fatalf("分量 AD 加密失败: %v", st)
		}
		return ct, tag
	}
	open := func(parts [][]byte, ct []byte, tag *[MaxTagSize]byte) Status {
		return AEADDecryptSIV(key, parts, &Source{Data: ct}, &Sink{Data: make([]byte, len(ct))}, tag)
	}

	// 单分量与统一入口的 ad 源必须等价：标签与密文逐字节相同。
	var uniTag [MaxTagSize]byte
	uniCT := make([]byte, len(msg))
	if st := AEADEncrypt(V256SIV, key, nil, &Source{Data: []byte("AEGIS")}, &Source{Data: msg}, &Sink{Data: uniCT}, &uniTag, MaxTagSize); st != OK {
		t.Fatalf("统一入口加密失败: %v", st)
	}
	ct1, tag1 := seal([][]byte{[]byte("AEGIS")})
	if !bytes.Equal(ct1, uniCT) || !bytes.Equal(tag1[:], uniTag[:]) {
		t.Fatalf("单分量 AD 与统一入口结果不一致")
	}

	// 拼接歧义：("AB","C") 与 ("A","BC") 拼成同一串 "ABC"，分量编码必须区分开。
	ctAB, tagAB := seal([][]byte{[]byte("AB"), []byte("C")})
	_, tagA := seal([][]byte{[]byte("A"), []byte("BC")})
	if bytes.Equal(tagAB[:], tagA[:]) {
		t.Fatalf("不同分量切分得到相同标签")
	}
	// 两分量与把同样字节拼成单分量也必须区分。
	_, tagOne := seal([][]byte{[]byte("ABC")})
	if bytes.Equal(tagAB[:], tagOne[:]) {
		t.Fatalf("两分量与单分量得到相同标签")
	}

	// 分量数或分量内容任一变化都必须验签失败。
	if st := open([][]byte{[]byte("A"), []byte("BC")}, ctAB, &tagAB); st != ErrAuth {
		t.Fatalf("换分量切分解密应返回 ErrAuth，实得 %v", st)
	}
	if st := open([][]byte{[]byte("AB")}, ctAB, &tagAB); st != ErrAuth {
		t.Fatalf("少一个分量解密应返回 ErrAuth，实得 %v", st)
	}
	if st := open([][]byte{[]byte("AB"), []byte("C")}, ctAB, &tagAB); st != OK {
		t.Fatalf("分量一致时解密应成功，实得 %v", st)
	}

	// 零分量等价于统一入口的 ad = nil；一个空分量必须与零分量区分。
	ctNil, tagNil := seal(nil)
	var nilTag [MaxTagSize]byte
	nilCT := make([]byte, len(msg))
	if st := AEADEncrypt(V256SIV, key, nil, nil, &Source{Data: msg}, &Sink{Data: nilCT}, &nilTag, MaxTagSize); st != OK {
		t.Fatalf("统一入口空 AD 加密失败: %v", st)
	}
	if !bytes.Equal(ctNil, nilCT) || !bytes.Equal(tagNil[:], nilTag[:]) {
		t.Fatalf("零分量 AD 与统一入口 ad=nil 结果不一致")
	}
	_, tagEmpty := seal([][]byte{{}})
	if bytes.Equal(tagEmpty[:], tagNil[:]) {
		t.Fatalf("一个空分量与零分量得到相同标签")
	}

	// 多分量回环，分量长度跨越块边界。
	for _, n := range []int{0, 1, 8, 9, 16, 17, 64} {
		parts := make([][]byte, 3)
		for i := range parts {
			parts[i] = make([]byte, n+i)
			rand.Read(parts[i])
		}
		ct, tag := seal(parts)
		pt := make([]byte, len(msg))
		if st := AEADDecryptSIV(key, parts, &Source{Data: ct}, &Sink{Data: pt}, &tag); st != OK || !bytes.Equal(pt, msg) {
			t.Fatalf("分量长度 %d 回环失败: %v", n, st)
		}
	}
}

// TestSIVPartsLayout 校验分量入口的输出布局：密文长度等于明文，标签独立且 32 字节，
// 与统一入口逐字节一致；输出空间不足、篡改、丢弃输出、密钥长度与流源契约都按分离封装处理。
func TestSIVPartsLayout(t *testing.T) {
	key := sivTestKey()
	ad := [][]byte{[]byte("ad")}
	for _, ml := range []int{0, 1, 15, 16, 17, 129} {
		msg := make([]byte, ml)
		rand.Read(msg)
		ct := make([]byte, ml)
		var tag [MaxTagSize]byte
		if st := AEADEncryptSIV(key, ad, &Source{Data: msg}, &Sink{Data: ct}, &tag); st != OK {
			t.Fatalf("ml=%d 加密失败: %v", ml, st)
		}
		// 与统一入口逐字节对齐：密文等长，标签独立。
		var uniTag [MaxTagSize]byte
		uniCT := make([]byte, ml)
		if st := AEADEncrypt(V256SIV, key, nil, &Source{Data: ad[0]}, &Source{Data: msg}, &Sink{Data: uniCT}, &uniTag, MaxTagSize); st != OK {
			t.Fatalf("ml=%d 统一入口加密失败: %v", ml, st)
		}
		if !bytes.Equal(ct, uniCT) || !bytes.Equal(tag[:], uniTag[:]) {
			t.Fatalf("ml=%d 分量入口与统一入口不一致", ml)
		}
		// 回环与只验签。
		pt := make([]byte, ml)
		if st := AEADDecryptSIV(key, ad, &Source{Data: ct}, &Sink{Data: pt}, &tag); st != OK || !bytes.Equal(pt, msg) {
			t.Fatalf("ml=%d 回环失败: %v", ml, st)
		}
		if st := AEADDecryptSIV(key, ad, &Source{Data: ct}, nil, &tag); st != OK {
			t.Fatalf("ml=%d 只验签失败: %v", ml, st)
		}
		// 输出空间少一个字节就必须拒绝；空明文不需要输出空间。
		if ml > 0 {
			if st := AEADEncryptSIV(key, ad, &Source{Data: msg}, &Sink{Data: make([]byte, ml-1)}, &tag); st != ErrShortOut {
				t.Fatalf("ml=%d 输出不足应返回 ErrShortOut，实得 %v", ml, st)
			}
		}
		// 标签或密文任一字节被改都必须失败，且输出缓冲区不被写。
		badTag := tag
		badTag[0] ^= 1
		sentinel := bytes.Repeat([]byte{0xa5}, ml)
		if st := AEADDecryptSIV(key, ad, &Source{Data: ct}, &Sink{Data: sentinel}, &badTag); st != ErrAuth {
			t.Fatalf("ml=%d 篡改标签应返回 ErrAuth，实得 %v", ml, st)
		}
		if !bytes.Equal(sentinel, bytes.Repeat([]byte{0xa5}, ml)) {
			t.Fatalf("ml=%d 篡改标签后输出缓冲区被写", ml)
		}
		if ml > 0 {
			badCT := append([]byte{}, ct...)
			badCT[ml-1] ^= 1
			if st := AEADDecryptSIV(key, ad, &Source{Data: badCT}, &Sink{Data: sentinel}, &tag); st != ErrAuth {
				t.Fatalf("ml=%d 篡改密文应返回 ErrAuth，实得 %v", ml, st)
			}
			if !bytes.Equal(sentinel, bytes.Repeat([]byte{0xa5}, ml)) {
				t.Fatalf("ml=%d 篡改密文后输出缓冲区被写", ml)
			}
		}
	}
	// 丢弃输出也能算完。
	var dropTag [MaxTagSize]byte
	if st := AEADEncryptSIV(key, nil, &Source{Data: []byte("x")}, nil, &dropTag); st != OK {
		t.Fatalf("丢弃输出加密失败: %v", st)
	}
	// 标签指针为空无处交付标签。
	if st := AEADEncryptSIV(key, nil, &Source{Data: []byte("x")}, nil, nil); st != ErrParam {
		t.Fatalf("加密标签指针为空应返回 ErrParam，实得 %v", st)
	}
	if st := AEADDecryptSIV(key, nil, nil, nil, nil); st != ErrParam {
		t.Fatalf("解密标签指针为空应返回 ErrParam，实得 %v", st)
	}
	// 密钥长度与流源契约。
	if st := AEADEncryptSIV(make([]byte, 32), nil, nil, nil, &dropTag); st != ErrParam {
		t.Fatalf("密钥长度 32 应返回 ErrParam，实得 %v", st)
	}
	if st := AEADDecryptSIV(key, nil, &Source{Read: func([]byte) (int, error) { return 0, io.EOF }, TotalLen: 0}, nil, &dropTag); st != ErrUnsupported {
		t.Fatalf("解密流源应返回 ErrUnsupported，实得 %v", st)
	}
}
