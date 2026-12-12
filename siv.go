// AEGIS-256-SIV：SIV 构造，不在 RFC 10032 里。
//
// 64 字节密钥对半切，前 32 字节给 AEGISMAC-256、后 32 字节给 AEGIS-256 密钥流。
// 加密两遍：先算合成标签，再把标签当 nonce 挤密钥流；解密先解到包内临时缓冲，
// 验签通过才拷给调用方，未认证明文不进调用方可见内存。
// 没有官方向量，行为由 siv_test.go 的固定答案钉住
package aegis

import (
	"crypto/subtle"
	"encoding/binary"
)

// SIVKeySize 是两个 32 字节子密钥拼起来的密钥长度
const SIVKeySize = 2 * KeySize256

// sivTooLong 判断长度是否超出编码上限，跟明文、AD 的上限是同一个
func sivTooLong(n uint64) bool {
	return n >= maxDataLen
}

// sivTagNonce 是 MAC 侧唯一的固定 nonce：17 字节域分隔串加 15 个零
var sivTagNonce = [MaxTagSize]byte{
	'A', 'E', 'G', 'I', 'S', '-', '2', '5', '6', '-',
	'S', 'I', 'V', '-', 'T', 'A', 'G',
}

// splitSIVKey 校验并切分密钥，两半都是调用方密钥的视图，不复制。
// 两半内容相同也接受：域分离靠 nonce（MAC 侧是常量、加密侧是合成标签），不靠密钥不同
func splitSIVKey(key []byte) (kMac, kEnc []byte, st Status) {
	if len(key) != SIVKeySize {
		return nil, nil, ErrParam
	}
	return key[:KeySize256], key[KeySize256:], OK
}

// sivPartsLen 校验各分量与明文长度，返回分量串总字节数。
// 单段长度进前缀、总长进 finalization，两头都受同一个上限约束
func sivPartsLen(adParts [][]byte, ptLen int) (uint64, Status) {
	var total uint64
	for _, part := range adParts {
		n := uint64(len(part))
		if sivTooLong(n) {
			return 0, ErrParam
		}
		total += n + 8
	}
	n := uint64(ptLen)
	if sivTooLong(n) {
		return 0, ErrParam
	}
	total += n + 8
	if sivTooLong(total) {
		return 0, ErrParam
	}
	return total, OK
}

// writeSIVPart 按 LE64(len*8) ‖ 数据 写一个分量
func writeSIVPart(m *macCore, p []byte) Status {
	var head [8]byte
	binary.LittleEndian.PutUint64(head[:], uint64(len(p))*8)
	if _, err := m.Write(head[:]); err != nil {
		return ErrParam
	}
	if _, err := m.Write(p); err != nil {
		return ErrParam
	}
	return OK
}

// sivTag 算合成标签，MAC 输入是各分量的 LE64(|c|·8) ‖ c 依次拼接，明文放最后。
// 读前缀就能还原分量边界，所以 (adParts, pt) 到分量串是单射，边界挪一位字节串就变
func sivTag(kMac []byte, adParts [][]byte, pt []byte) (siv [MaxTagSize]byte, st Status) {
	m, st := newMac256(kMac, sivTagNonce[:], MaxTagSize)
	if st != OK {
		return siv, st
	}
	defer m.wipe()
	for _, part := range adParts {
		if st := writeSIVPart(m, part); st != OK {
			return siv, st
		}
	}
	if st := writeSIVPart(m, pt); st != OK {
		return siv, st
	}
	m.Sum(siv[:])
	return siv, OK
}

// sivADParts 把统一入口的单个 AD 源包成一个分量，空 AD 就是零个分量。
// 声明长度超上限的流源在读取前就拒掉，不给超长输入分配缓冲
func sivADParts(ad *Source) ([][]byte, Status) {
	if ad != nil && ad.Data == nil && ad.Read != nil && ad.TotalLen != LenUnknown && sivTooLong(ad.TotalLen) {
		return nil, ErrParam
	}
	b, st := sourceAll(ad)
	if st != OK {
		return nil, st
	}
	if len(b) == 0 {
		return nil, OK
	}
	return [][]byte{b}, OK
}

// sealSIV 是统一入口的加密，nonce 必须为空、标签必须 32 字节
func sealSIV(key, nonce []byte, ad, in *Source, out *Sink, tag *[32]byte, tagSize int) Status {
	if len(key) != SIVKeySize || len(nonce) != 0 || tagSize != MaxTagSize {
		return ErrParam
	}
	adParts, st := sivADParts(ad)
	if st != OK {
		return st
	}
	return sealSIVParts(key, adParts, in, out, tag)
}

// sealSIVParts 先算合成标签，再以标签为 nonce 挤密钥流。
// 校验全部放在切分密钥与取 nonce 之前：密钥长度不对时切出的空子密钥
// 会在 Init256 里报错，跟真正的参数错误混在一起，不好定位
func sealSIVParts(key []byte, adParts [][]byte, in *Source, out *Sink, tag *[32]byte) Status {
	if len(key) != SIVKeySize || tag == nil {
		return ErrParam
	}
	// 合成 nonce 要先读完整条明文，流源没法读两遍
	if in != nil && in.Data == nil && in.Read != nil {
		return ErrUnsupported
	}
	var pt []byte
	if in != nil {
		pt = in.Data
	}
	if _, st := sivPartsLen(adParts, len(pt)); st != OK {
		return st
	}
	// 空间不足先挡，不白算一遍 MAC
	if out != nil && out.Data != nil && len(out.Data) < len(pt) {
		return ErrShortOut
	}
	kMac, kEnc, st := splitSIVKey(key)
	if st != OK {
		return st
	}
	siv, st := sivTag(kMac, adParts, pt)
	if st != OK {
		return st
	}
	w := sinkW{sink: out}
	if st := sivStream(kEnc, siv[:], in, &w); st != OK {
		return st
	}
	// 密文写完才交付标签，失败时 tag 内容未定义
	copy(tag[:], siv[:])
	return OK
}

// sivStream 以 siv 为 nonce 加密明文写到 w 当前位置之后。
// 只调 encryptChunk 不调 finishEnc：密文已经写全（尾巴由 transform 写出），
// 完整性全压在合成标签上，不需要 AEGIS-256 的 AEAD 标签
func sivStream(kEnc, siv []byte, in *Source, w *sinkW) Status {
	var e stream256
	if st := e.reset(kEnc, siv, nil, MaxTagSize, false); st != OK {
		return st
	}
	defer e.wipe()
	return srcChunks(in, w.sink, func(chunk []byte) Status {
		dst, direct, st := outBuf(w, w.sink, len(chunk))
		if st != OK {
			return st
		}
		e.encryptChunk(dst, chunk)
		return w.emit(dst, direct)
	})
}

// openSIV 是统一入口的解密，参数契约同 sealSIV
func openSIV(key, nonce []byte, ad, in *Source, out *Sink, tag *[32]byte, tagSize int) Status {
	if len(key) != SIVKeySize || len(nonce) != 0 || tagSize != MaxTagSize || tag == nil {
		return ErrParam
	}
	adParts, st := sivADParts(ad)
	if st != OK {
		return st
	}
	return openSIVParts(key, adParts, in, out, tag)
}

// openSIVParts 是解密核心，纯密文走 in、标签走 tag
func openSIVParts(key []byte, adParts [][]byte, in *Source, out *Sink, tag *[32]byte) Status {
	if len(key) != SIVKeySize {
		return ErrParam
	}
	if in != nil && in.Data == nil && in.Read != nil {
		return ErrUnsupported
	}
	var ct []byte
	if in != nil {
		ct = in.Data
	}
	return openSIVCore(key, adParts, ct, out, tag)
}

// openSIVCore 以标签为 nonce 解出明文，重算合成标签做常量时间比较。
// 明文只落在包内临时缓冲，验签通过才拷给调用方，失败时 out.Data 一个字节都不写
func openSIVCore(key []byte, adParts [][]byte, ct []byte, out *Sink, tag *[32]byte) Status {
	if len(key) != SIVKeySize {
		return ErrParam
	}
	// 验签前不能释放明文，流目标没有回退手段
	if out != nil && out.Write != nil {
		return ErrUnsupported
	}
	if out != nil && out.Data != nil && len(out.Data) < len(ct) {
		return ErrShortOut
	}
	if _, st := sivPartsLen(adParts, len(ct)); st != OK {
		return st
	}
	kMac, kEnc, st := splitSIVKey(key)
	if st != OK {
		return st
	}
	// 临时缓冲不封顶：封了就成了加密能任意大、解密卡在阈值的不对称
	pt := make([]byte, len(ct))
	defer clear(pt)
	var d stream256
	if st := d.reset(kEnc, tag[:], nil, MaxTagSize, true); st != OK {
		return st
	}
	defer d.wipe()
	d.decryptChunk(pt, ct)
	siv, st := sivTag(kMac, adParts, pt)
	if st != OK {
		return st
	}
	if subtle.ConstantTimeCompare(siv[:], tag[:]) != 1 {
		return ErrAuth
	}
	// 超出明文的余量不写
	if out != nil && out.Data != nil {
		copy(out.Data, pt)
	}
	return OK
}

// AEADEncryptSIV 用分量向量作 AD，每个分量各自带比特长度前缀参与 MAC，
// 调用方不用自己拼接。密文写 out、32 字节合成标签写 tag。
// 确定性加密，相同输入必得相同输出
func AEADEncryptSIV(key []byte, adParts [][]byte, in *Source, out *Sink, tag *[32]byte) Status {
	return sealSIVParts(key, adParts, in, out, tag)
}

// AEADDecryptSIV 与 AEADEncryptSIV 对应，adParts 必须逐分量一致，
// out 为 nil 时只验签
func AEADDecryptSIV(key []byte, adParts [][]byte, in *Source, out *Sink, tag *[32]byte) Status {
	if len(key) != SIVKeySize || tag == nil {
		return ErrParam
	}
	if in != nil && in.Data == nil && in.Read != nil {
		return ErrUnsupported
	}
	var ct []byte
	if in != nil {
		ct = in.Data
	}
	return openSIVCore(key, adParts, ct, out, tag)
}
