// 测试基础设施：硬件路径开关、流式源构造、一次性加解密封装，以及变体覆盖表。
// 这里只放与具体变体无关的公共件；SIV 专用的固定密钥留在 siv_test.go。
package aegis

import (
	"io"
)

// hwSnapshot 保存全部硬件入口，返回恢复函数。
func hwSnapshot() func() {
	s1, s2 := hwSeal128LTag, hwSeal256Tag
	o1, o2 := hwOpen128L, hwOpen256
	u1, u2 := hwUpdate128L, hwUpdate256
	c1, c2 := hwCrypt128L, hwCrypt256
	a1, a2 := hwAbsorb128L, hwAbsorb256
	n1, n2 := hwAbsorbN128L, hwAbsorbN256
	x1, x2 := hwInitLane128, hwInitLane256
	v1 := hwCrypt128LVaes
	v3, v4 := hwCrypt128XPairVaes, hwCrypt256XPairVaes
	v5, v6 := hwCrypt128X4Vaes512, hwCrypt256X4Vaes512
	v7 := hwAbsorb128LVaes
	v8, v9 := hwAbsorb128XPairVaes, hwAbsorb256XPairVaes
	v10, v11 := hwAbsorb128X4Vaes512, hwAbsorb256X4Vaes512
	backend := hwBackend
	return func() {
		hwSeal128LTag, hwSeal256Tag = s1, s2
		hwOpen128L, hwOpen256 = o1, o2
		hwUpdate128L, hwUpdate256 = u1, u2
		hwCrypt128L, hwCrypt256 = c1, c2
		hwAbsorb128L, hwAbsorb256 = a1, a2
		hwAbsorbN128L, hwAbsorbN256 = n1, n2
		hwInitLane128, hwInitLane256 = x1, x2
		hwCrypt128LVaes = v1
		hwCrypt128XPairVaes, hwCrypt256XPairVaes = v3, v4
		hwCrypt128X4Vaes512, hwCrypt256X4Vaes512 = v5, v6
		hwAbsorb128LVaes = v7
		hwAbsorb128XPairVaes, hwAbsorb256XPairVaes = v8, v9
		hwAbsorb128X4Vaes512, hwAbsorb256X4Vaes512 = v10, v11
		hwBackend = backend
	}
}

// forcePureGo 临时把硬件入口置空，返回恢复函数。
func forcePureGo() func() {
	restore := hwSnapshot()
	hwSeal128LTag, hwSeal256Tag = nil, nil
	hwOpen128L, hwOpen256 = nil, nil
	hwUpdate128L, hwUpdate256 = nil, nil
	hwCrypt128L, hwCrypt256 = nil, nil
	hwAbsorb128L, hwAbsorb256 = nil, nil
	hwAbsorbN128L, hwAbsorbN256 = nil, nil
	hwInitLane128, hwInitLane256 = nil, nil
	hwCrypt128LVaes = nil
	hwCrypt128XPairVaes, hwCrypt256XPairVaes = nil, nil
	hwCrypt128X4Vaes512, hwCrypt256X4Vaes512 = nil, nil
	hwAbsorb128LVaes = nil
	hwAbsorb128XPairVaes, hwAbsorb256XPairVaes = nil, nil
	hwAbsorb128X4Vaes512, hwAbsorb256X4Vaes512 = nil, nil
	hwBackend = "scalar"
	return restore
}

// chunkReader 按固定块大小把内存数据喂成流源，末块可能不足。
type chunkReader struct {
	data []byte
	pos  int
	step int
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	n := r.step
	if n > len(p) {
		n = len(p)
	}
	if n > len(r.data)-r.pos {
		n = len(r.data) - r.pos
	}
	copy(p, r.data[r.pos:r.pos+n])
	r.pos += n
	return n, nil
}

// srcOf 构造输入源：chunk 为 0 表示内存源，否则按该块长构造流源。
func srcOf(data []byte, chunk int) *Source {
	if chunk == 0 {
		return &Source{Data: data}
	}
	return &Source{Read: (&chunkReader{data: data, step: chunk}).Read, TotalLen: LenUnknown}
}

// adSrcOf 构造 AD 源：AD 会被读全量后一次吸收，流源必须声明长度。
func adSrcOf(data []byte, chunk int) *Source {
	if chunk == 0 {
		return &Source{Data: data}
	}
	return &Source{Read: (&chunkReader{data: data, step: chunk}).Read, TotalLen: uint64(len(data))}
}

// sealOnce 用指定输入/输出形态加密，返回密文与标签。
func sealOnce(v Variant, key, nonce, ad, msg []byte, tagSize, spare, chunk int, inPlace bool) ([]byte, []byte, Status) {
	var tagArr [MaxTagSize]byte
	if inPlace {
		buf := append([]byte{}, msg...)
		st := AEADEncrypt(v, key, nonce, adSrcOf(ad, chunk), &Source{Data: buf}, &Sink{Data: buf}, &tagArr, tagSize)
		return buf, tagArr[:tagSize], st
	}
	out := make([]byte, len(msg)+spare)
	st := AEADEncrypt(v, key, nonce, adSrcOf(ad, chunk), srcOf(msg, chunk), &Sink{Data: out}, &tagArr, tagSize)
	return out[:len(msg)], tagArr[:tagSize], st
}

// openOnce 解密，返回明文与状态。
func openOnce(v Variant, key, nonce, ad, ct, tag []byte, tagSize, spare, chunk int, inPlace bool) ([]byte, Status) {
	var tagArr [MaxTagSize]byte
	copy(tagArr[:], tag)
	if inPlace {
		buf := append([]byte{}, ct...)
		st := AEADDecrypt(v, key, nonce, adSrcOf(ad, chunk), &Source{Data: buf}, &Sink{Data: buf}, &tagArr, tagSize)
		return buf, st
	}
	out := make([]byte, len(ct)+spare)
	st := AEADDecrypt(v, key, nonce, adSrcOf(ad, chunk), srcOf(ct, chunk), &Sink{Data: out}, &tagArr, tagSize)
	return out[:len(ct)], st
}

// allVariants 是全部七个变体。
var allVariants = []Variant{V128L, V128X2, V128X4, V256, V256X2, V256X4, V256SIV}

// variantTagPair 是变体与标签长度的组合。
type variantTagPair struct {
	v       Variant
	tagSize int
}

// defaultTagSize 返回变体的默认标签长度：SIV 的标签同时充当 nonce，只有 32 字节一种。
func defaultTagSize(v Variant) int {
	if v == V256SIV {
		return MaxTagSize
	}
	return TagSize
}

// variantTagPairs 返回需要覆盖的变体与标签长度组合：
// SIV 只有 32 字节一档，其余六个变体各覆盖 16 与 32 两档，共 13 组。
func variantTagPairs() []variantTagPair {
	out := make([]variantTagPair, 0, len(allVariants)*2)
	for _, v := range allVariants {
		if v == V256SIV {
			out = append(out, variantTagPair{v, defaultTagSize(v)})
			continue
		}
		for _, ts := range []int{TagSize, MaxTagSize} {
			out = append(out, variantTagPair{v, ts})
		}
	}
	return out
}
