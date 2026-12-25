// 六个变体的统一对外接口：包级函数，没有构造函数也没有实例对象，
// 输入用 Source（内存切片或 Read 回调）、输出用 Sink（内存切片或 Write 回调），
// 返回值统一是 Status，标签单独进出，不拼在密文尾部。
// 内存源配内存目标且不超过 InlineLimit 时整段一次处理，其余按 StreamBlock 分块。
package aegis

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
)

// 硬件加速入口：aegis_simd_*.go 在指令集可用时填充，其余平台留 nil 走标量路径。
// 密钥、nonce 与消息块都按值传入：函数变量是间接调用，编译器判定不了参数会不会外泄，
// 传指针会把调用方的局部数组挤到堆上
var (
	// hwSeal128LTag / hwSeal256Tag：标签写到独立切片，out 只要等于明文长度。
	// 两个平台实现同一套签名，通用层不需要知道标签落在哪里
	hwSeal128LTag func(key [KeySize128L]byte, nonce [NonceSize128L]byte, out, plaintext, additionalData, tag []byte)
	hwSeal256Tag  func(key [KeySize256]byte, nonce [NonceSize256]byte, out, plaintext, additionalData, tag []byte)

	hwOpen128L func(key [KeySize128L]byte, nonce [NonceSize128L]byte, out, ct, tag, additionalData []byte) bool
	hwOpen256  func(key [KeySize256]byte, nonce [NonceSize256]byte, out, ct, tag, additionalData []byte) bool

	// hwUpdate128L / hwUpdate256 是单块状态更新，流式、32 字节标签和 X 系列 lane 都靠它
	hwUpdate128L func(s *State128L, m0, m1 Uint128)
	hwUpdate256  func(s *State256, m Uint128)

	// hwCrypt128L / hwCrypt256 按步长连续处理整段，状态全程留在寄存器里。
	// laneOff 是 lane 在块内的起点，step 是相邻块的间隔，count 是块数，
	// 128 族的 m1 在 m0 之后 step/2 处。step 取单实例块长就是 128L/256 自身，
	// 取 32*n / 16*n 就是 X 系列单个 lane 的布局。只处理完整块，尾巴由调用方补零
	hwCrypt128L func(s *State128L, dst, src []byte, laneOff, step, count, dec int)
	hwCrypt256  func(s *State256, dst, src []byte, laneOff, step, count, dec int)

	// hwCrypt128LVaes 是 256 位 VAES 的连续块入口：只处理 step 等于块长的情形，
	// 一次做两路 128 位 AES 轮；不支持时留 nil
	hwCrypt128LVaes func(s *State128L, dst, src []byte, count, dec int)

	// hwCrypt128XPairVaes / hwCrypt256XPairVaes 是 X 系列两 lane 并进一个 256 位
	// 寄存器的 VAES 连续块入口：s 指向同一对相邻 lane，count 为块数
	hwCrypt128XPairVaes func(s *State128L, dst, src []byte, laneOff, step, count, dec int)
	hwCrypt256XPairVaes func(s *State256, dst, src []byte, laneOff, step, count, dec int)

	// hwCrypt128X4Vaes512 / hwCrypt256X4Vaes512 是 AVX-512 四 lane 并进 512 位
	// 寄存器的 VAES 入口：s 指向 4 个 lane 的起始，count 为块数
	hwCrypt128X4Vaes512 func(s *State128L, dst, src []byte, count, dec int)
	hwCrypt256X4Vaes512 func(s *State256, dst, src []byte, count, dec int)

	// hwAbsorb128L / hwAbsorb256 是只更新状态、不产生输出的整段吸收，参数同 hwCrypt*
	hwAbsorb128L func(s *State128L, src []byte, laneOff, step, count int)
	hwAbsorb256  func(s *State256, src []byte, laneOff, step, count int)

	// VAES 吸收入口：128L 单实例只处理连续 32 字节块；X 系列按两 lane / 四 lane 宽度
	hwAbsorb128LVaes     func(s *State128L, src []byte, count int)
	hwAbsorb128XPairVaes func(s *State128L, src []byte, laneOff, step, count int)
	hwAbsorb256XPairVaes func(s *State256, src []byte, laneOff, step, count int)
	hwAbsorb128X4Vaes512 func(s *State128L, src []byte, count int)
	hwAbsorb256X4Vaes512 func(s *State256, src []byte, count int)

	// hwAbsorbN128L / hwAbsorbN256 用同一消息块连续更新 count 轮，
	// 初始化和收尾都是固定轮数的重复更新，一次调用做完整批
	hwAbsorbN128L func(s *State128L, m0, m1 Uint128, count int)
	hwAbsorbN256  func(s *State256, m Uint128, count int)

	// hwInitLane128 / hwInitLane256 一次做完 X 系列单个 lane 的初始化：
	// 每轮先把 lane 上下文块异或进状态再更新。256 族的 16 个消息块怎么铺，
	// 是各平台自己的事，通用层只给四个消息字
	hwInitLane128 func(s *State128L, m0, m1, ctx Uint128, rounds int)
	hwInitLane256 func(s *State256, msgs [4]Uint128, ctx Uint128)

	// hwBackend 是当前生效的后端名称，平台文件装配入口时改写
	hwBackend = "scalar"
)

// Backend 返回实际使用的实现：硬件加速时给出指令集组合，否则是 scalar
func Backend() string { return hwBackend }

// pureGoForced 报告是否由环境变量强制关闭硬件加速。
// 编译期可以用 -tags purego，运行期用它就能在同一台机器上做硬件与标量的对拍
var (
	pureGoOnce sync.Once
	pureGoFlag bool
)

func pureGoForced() bool {
	pureGoOnce.Do(func() {
		switch strings.ToLower(strings.TrimSpace(os.Getenv("AEGIS_PUREGO"))) {
		case "1", "true", "yes", "on":
			pureGoFlag = true
		}
	})
	return pureGoFlag
}

func decFlag(dec bool) int {
	if dec {
		return 1
	}
	return 0
}

// laneCount128 数出某个 lane 在 length 字节里能处理几个完整块。
// m0 在 laneOff、m1 在 laneOff+step/2，最后一块要留满 step/2+16 字节
func laneCount128(length, laneOff, step int) int {
	last := length - step/2 - 16
	if last < laneOff {
		return 0
	}
	return (last-laneOff)/step + 1
}

// laneCount256 同上，每块 16 字节
func laneCount256(length, laneOff, step int) int {
	last := length - 16
	if last < laneOff {
		return 0
	}
	return (last-laneOff)/step + 1
}

// xTile 是 X 系列逐 lane 处理的缓存分块大小。块的各 lane 数据按 16 字节交错在同一
// 缓存行里，逐 lane 走完整段时每条缓存行都要重读 n 遍；按 tile 切成小段后，
// 一整个 tile 留在 L1 里，后续 lane 直接命中。必须同时是各 step 的整数倍。
const xTile = 16384

// InlineLimit 是整段解密的上限，超过就边解边写
const InlineLimit = 1 << 20

// vaesInlineMin 是 128L 从校验过的 XMM 整条消息汇编切到 VAES 流式核心的最小长度：
// 短消息整条汇编没有接口与分配的固定开销；实测 8 KiB 仍略慢，到 16 KiB 才稳定反超
const vaesInlineMin = 16 << 10

// StreamBlock 是流式路径单次读写的块大小
const StreamBlock = 4 << 20

// LenUnknown 是 Source.TotalLen 的长度未知取值
const LenUnknown = ^uint64(0)

// maxEmptyReads 是流源连续返回 (0, nil) 的次数上限。
// io.Reader 允许瞬时返回 0 字节，超过就按读取失败处理，
// 不然会把“暂时没数据”当成输入结束，静默截断消息
const maxEmptyReads = 100

// maxInt 用于把 uint64 长度收敛到 int 能寻址的范围
const maxInt = int(^uint(0) >> 1)

// maxDataLen 是明文与 AD 的长度上限 2^61-1 字节（RFC 10032 的 P_MAX / A_MAX）。
// 长度按比特进 finalization，len*8 得落在 64 位内，超了不同长度会撞到同一个长度块
const maxDataLen = 1 << 61

// Variant 标识七个变体
type Variant int

const (
	V128L   Variant = iota // AEGIS-128L
	V128X2                 // AEGIS-128X2
	V128X4                 // AEGIS-128X4
	V256                   // AEGIS-256
	V256X2                 // AEGIS-256X2
	V256X4                 // AEGIS-256X4
	V256SIV                // AEGIS-256-SIV
)

// Status 是统一返回值
type Status int

const (
	OK             Status = 0 // 成功
	ErrParam       Status = 1 // 参数不正确：密钥/nonce/标签长度、变体、读写回调配置或数据长度超出算法上限
	ErrAuth        Status = 2 // 标签验证失败
	ErrShortOut    Status = 3 // 内存输出空间不足
	ErrIO          Status = 4 // 读写回调失败
	ErrUnsupported Status = 5 // 不支持的用法（如流源长度未知却需读全量）
)

func (s Status) Error() string {
	switch s {
	case OK:
		return "aegis: 成功"
	case ErrParam:
		return "aegis: 参数不正确"
	case ErrAuth:
		return "aegis: 标签验证失败"
	case ErrShortOut:
		return "aegis: 输出空间不足"
	case ErrIO:
		return "aegis: 读写回调失败"
	case ErrUnsupported:
		return "aegis: 不支持的用法"
	}
	return "aegis: 未知状态"
}

// Source 描述输入。Data 非空按内存源用，否则看 Read，两者都空表示空输入。
// Read 只在结束时返回 io.EOF，(0, nil) 当作暂时没数据重试。
// 作 AD 时流源要读全量，TotalLen 必须和实际长度一致，短了返回 ErrIO——
// 少读一个字节就会让两条不同的 AD 落到同一个认证输入
type Source struct {
	Data     []byte                        // 内存源数据
	Read     func(buf []byte) (int, error) // 流源读取回调
	TotalLen uint64                        // 流源总长度，LenUnknown 表示未知
}

// Sink 描述输出。Data 非空按内存目标用（长度即可用容量），否则看 Write，
// 都空或 Sink 为 nil 表示丢弃输出
type Sink struct {
	Data  []byte                        // 内存目标缓冲区
	Write func(buf []byte) (int, error) // 流目标写入回调
}

// KeySize 返回变体的密钥长度，未知变体返回 0
func KeySize(v Variant) int {
	switch v {
	case V128L, V128X2, V128X4:
		return KeySize128L
	case V256, V256X2, V256X4:
		return KeySize256
	case V256SIV:
		return SIVKeySize
	}
	return 0
}

// NonceSize 返回变体的 nonce 长度。SIV 的 nonce 由合成标签内部给出，
// 对外要求空 nonce，所以返回 0
func NonceSize(v Variant) int {
	switch v {
	case V128L, V128X2, V128X4:
		return NonceSize128L
	case V256, V256X2, V256X4:
		return NonceSize256
	case V256SIV:
		return 0
	}
	return 0
}

// BlockSize 返回变体单次状态更新消耗的消息长度，未知变体返回 0
func BlockSize(v Variant) int {
	switch v {
	case V128L:
		return BlockSize128L
	case V128X2:
		return BlockSize128X2
	case V128X4:
		return BlockSize128X4
	case V256:
		return BlockSize256
	case V256X2:
		return BlockSize256X2
	case V256X4:
		return BlockSize256X4
	case V256SIV:
		return BlockSize256
	}
	return 0
}

func badTag(tagSize int) bool {
	return tagSize != TagSize && tagSize != MaxTagSize
}

// srcReader 把 Source 适配成顺序读取器，记住回调返回的错误
type srcReader struct {
	src *Source
	pos int
	err error
}

// Read 读至多 len(p) 字节，内存源读尽返回 io.EOF，流源透传回调行为
func (r *srcReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	if r.src.Data != nil {
		if r.pos >= len(r.src.Data) {
			return 0, io.EOF
		}
		n := copy(p, r.src.Data[r.pos:])
		r.pos += n
		return n, nil
	}
	if r.src.Read != nil {
		n, err := r.src.Read(p)
		if err != nil {
			r.err = err
		}
		return n, err
	}
	return 0, io.EOF
}

// streamBufStart 是流源长度未知时的初始缓冲。直接按 StreamBlock 建缓冲会让
// 每条小消息都占 4MB，从小的起步、读满再放大，小消息只付自己的长度
const streamBufStart = 4 << 10

// srcEach 按至多 StreamBlock 的块读源并逐块交给 fn，内存源一次给全部
func srcEach(src *Source, fn func(chunk []byte) Status) Status {
	if src == nil {
		return OK
	}
	if src.Data != nil {
		if len(src.Data) == 0 {
			return OK
		}
		return fn(src.Data)
	}
	if src.Read == nil {
		return OK
	}
	r := &srcReader{src: src}
	// 长度已知就按实际长度建缓冲，别为小消息占一块大的
	size := streamBufStart
	if src.TotalLen != LenUnknown && src.TotalLen > 0 {
		if src.TotalLen < uint64(StreamBlock) {
			size = int(src.TotalLen)
		} else {
			size = StreamBlock
		}
	}
	buf := make([]byte, size)
	empty := 0
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if st := fn(buf[:n]); st != OK {
				return st
			}
		}
		if err != nil {
			if err == io.EOF {
				return OK
			}
			return ErrIO
		}
		if n == 0 {
			// 瞬时没数据，重试有限次
			empty++
			if empty >= maxEmptyReads {
				return ErrIO
			}
			continue
		}
		empty = 0
		// 整块读满说明后面还有，放大缓冲减少回调次数
		if src.TotalLen == LenUnknown && n == len(buf) && len(buf) < StreamBlock {
			buf = make([]byte, min(len(buf)*2, StreamBlock))
		}
	}
}

// srcChunks 按 StreamBlock 切分内存源，流源交给 srcEach。
// 配流目标或丢弃输出时切块，中转缓冲不随消息长度增长；
// 内存目标整段一次处理，输出空间不足时一个字节都不写
func srcChunks(in *Source, out *Sink, fn func(chunk []byte) Status) Status {
	if in == nil || in.Data == nil || (out != nil && out.Data != nil) {
		return srcEach(in, fn)
	}
	for off := 0; off < len(in.Data); off += StreamBlock {
		end := min(off+StreamBlock, len(in.Data))
		if st := fn(in.Data[off:end]); st != OK {
			return st
		}
	}
	return OK
}

// sourceAllChunk 是读全量时单次增长的块大小。
// 声明长度只当上限用，按它一次性分配等于让虚报的长度变成巨额内存申请
const sourceAllChunk = 1 << 20

// sourceAll 取出源的完整字节。内存源直接返回，流源按 TotalLen 读全量，
// 长度未知没法安全读全量，返回 ErrUnsupported；实际比声明短返回 ErrIO，
// 不静默截断——AD 少一个字节就换了认证输入
func sourceAll(src *Source) ([]byte, Status) {
	if src == nil {
		return nil, OK
	}
	if src.Data != nil {
		// 长度上限先挡，超了会让 Sizes 的 len*8 溢出
		if uint64(len(src.Data)) >= maxDataLen {
			return nil, ErrParam
		}
		return src.Data, OK
	}
	if src.Read == nil {
		return nil, OK
	}
	if src.TotalLen == LenUnknown || src.TotalLen > uint64(maxInt) {
		return nil, ErrUnsupported
	}
	if src.TotalLen >= maxDataLen {
		return nil, ErrParam
	}
	if src.TotalLen == 0 {
		return nil, OK
	}
	// 单块以内按声明长度一次分配，读满就是结果；
	// 超过单块按倍增扩容，虚报的长度不会变成巨额申请
	buf := make([]byte, 0, min(int(src.TotalLen), sourceAllChunk))
	r := &srcReader{src: src}
	empty := 0
	for uint64(len(buf)) < src.TotalLen {
		if len(buf) == cap(buf) {
			grow := cap(buf)
			if grow < sourceAllChunk {
				grow = sourceAllChunk
			}
			if rem := int(src.TotalLen) - len(buf); grow > rem {
				grow = rem
			}
			nb := make([]byte, len(buf), len(buf)+grow)
			copy(nb, buf)
			buf = nb
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, ErrIO
		}
		if n == 0 {
			// 瞬时没数据，重试有限次
			empty++
			if empty >= maxEmptyReads {
				return nil, ErrIO
			}
			continue
		}
		empty = 0
	}
	if uint64(len(buf)) != src.TotalLen {
		return nil, ErrIO
	}
	return buf, OK
}

// sinkW 把 Sink 适配成顺序写出器，顺便累计写出的状态
type sinkW struct {
	sink *Sink
	pos  int
	st   Status
	// 非内存目标的中转缓冲，多块共用一块；数据交给回调后回调不得留用
	buf []byte
}

// write 写完 p 的全部字节，nil Sink 或空配置按丢弃处理
func (w *sinkW) write(p []byte) Status {
	if w.st != OK {
		return w.st
	}
	if len(p) == 0 {
		return OK
	}
	switch {
	case w.sink == nil:
		return OK
	case w.sink.Data != nil:
		if len(w.sink.Data)-w.pos < len(p) {
			w.st = ErrShortOut
			return w.st
		}
		copy(w.sink.Data[w.pos:], p)
		w.pos += len(p)
		return OK
	case w.sink.Write != nil:
		n, err := w.sink.Write(p)
		if err != nil || n != len(p) {
			w.st = ErrIO
			return w.st
		}
		w.pos += n
		return OK
	default:
		return OK
	}
}

// outBuf 准备一段输出缓冲。内存目标直接切出目标区就地写（direct 为 true，
// 由 emit 推进位置，省掉一次拷贝），回调目标复用 sinkW 的临时缓冲
func outBuf(w *sinkW, out *Sink, n int) (buf []byte, direct bool, st Status) {
	if out != nil && out.Data != nil {
		if len(out.Data)-w.pos < n {
			return nil, false, ErrShortOut
		}
		return out.Data[w.pos : w.pos+n], true, OK
	}
	if cap(w.buf) < n {
		w.buf = make([]byte, n)
	}
	return w.buf[:n], false, OK
}

// emit 提交已在 buf 中就位的输出，就地写入的只推进位置
func (w *sinkW) emit(buf []byte, direct bool) Status {
	if direct {
		w.pos += len(buf)
		return OK
	}
	return w.write(buf)
}

// macBufMax 是 MAC 块缓冲的固定上限，取最宽的 AEGIS-128X4 块长
const macBufMax = BlockSize128X4

// macState 是各变体的 MAC 状态。
// 用接口而不是函数字段：函数字面量每次 MAC 都要分配 4 个函数值，
// itab 是静态的，只有状态对象本身要分配
type macState interface {
	absorb(block []byte)
	absorbBulk(data []byte, blocks int)
	finalize(tag []byte, dataLen uint64)
	wipe()
}

type mac128L struct{ s State128L }

func (m *mac128L) absorb(block []byte) { m.s.AbsorbBlock((*[BlockSize128L]byte)(block)) }

func (m *mac128L) absorbBulk(data []byte, blocks int) {
	if hwAbsorb128LVaes != nil {
		hwAbsorb128LVaes(&m.s, data, blocks)
		return
	}
	if hwAbsorb128L != nil {
		hwAbsorb128L(&m.s, data, 0, BlockSize128L, blocks)
		return
	}
	for i := 0; i < blocks; i++ {
		m.s.AbsorbBlock((*[BlockSize128L]byte)(data[i*BlockSize128L:]))
	}
}

func (m *mac128L) finalize(tag []byte, dataLen uint64) { m.s.MacFinalize(tag, dataLen) }
func (m *mac128L) wipe()                               { m.s.wipe() }

type mac256 struct{ s State256 }

func (m *mac256) absorb(block []byte) { m.s.AbsorbBlock((*[BlockSize256]byte)(block)) }

func (m *mac256) absorbBulk(data []byte, blocks int) {
	if hwAbsorb256 != nil {
		hwAbsorb256(&m.s, data, 0, BlockSize256, blocks)
		return
	}
	for i := 0; i < blocks; i++ {
		m.s.AbsorbBlock((*[BlockSize256]byte)(data[i*BlockSize256:]))
	}
}

func (m *mac256) finalize(tag []byte, dataLen uint64) { m.s.MacFinalize(tag, dataLen) }
func (m *mac256) wipe()                               { m.s.wipe() }

type mac128X struct{ x aegis128X }

func (m *mac128X) absorb(block []byte) { absorb128X(m.x.lanes[:m.x.n], block) }

func (m *mac128X) absorbBulk(data []byte, blocks int) {
	absorb128XBulk(m.x.lanes[:m.x.n], data, blocks)
}

func (m *mac128X) finalize(tag []byte, dataLen uint64) { m.x.macFinalize128(tag, dataLen) }
func (m *mac128X) wipe()                               { m.x.wipe() }

type mac256X struct{ x aegis256X }

func (m *mac256X) absorb(block []byte) { absorb256X(m.x.lanes[:m.x.n], block) }

func (m *mac256X) absorbBulk(data []byte, blocks int) {
	absorb256XBulk(m.x.lanes[:m.x.n], data, blocks)
}

func (m *mac256X) finalize(tag []byte, dataLen uint64) { m.x.macFinalize256X(tag, dataLen) }
func (m *mac256X) wipe()                               { m.x.wipe() }

// macCore 是通用流式 MAC 核心：数据按块缓冲后交给状态吸收，
// Sum 时把剩余部分零填充补齐
type macCore struct {
	st        macState
	blockSize int
	tagSize   int
	// 定长缓冲，实际只用 buf[:blockSize]，省掉每次 MAC 一次堆分配
	buf       [macBufMax]byte
	pos       int // buf 中已缓冲的字节数
	dataLen   uint64
	finalized bool
}

func newMacCore(st macState, blockSize, tagSize int) *macCore {
	return &macCore{st: st, blockSize: blockSize, tagSize: tagSize}
}

func (m *macCore) wipe() {
	clear(m.buf[:])
	m.pos = 0
	m.dataLen = 0
	m.finalized = true
	m.st.wipe()
}

// Write 追加数据，凑满整块就吸收，尾部留到下次
func (m *macCore) Write(p []byte) (int, error) {
	if m.finalized {
		return 0, errors.New("aegis: Sum 之后不得继续 Write")
	}
	n := len(p)
	off := 0
	if m.pos != 0 {
		k := min(n, m.blockSize-m.pos)
		copy(m.buf[m.pos:m.blockSize], p[:k])
		m.pos += k
		off = k
		if m.pos < m.blockSize {
			m.dataLen += uint64(n)
			return n, nil
		}
		m.st.absorb(m.buf[:m.blockSize])
		m.pos = 0
	}
	// 整块直接从切片吸收，不复制进缓冲
	if blocks := (n - off) / m.blockSize; blocks > 0 {
		m.st.absorbBulk(p[off:off+blocks*m.blockSize], blocks)
		off += blocks * m.blockSize
	}
	if off < n {
		m.pos = copy(m.buf[:m.blockSize], p[off:])
	}
	m.dataLen += uint64(n)
	return n, nil
}

// Sum 补齐剩余缓冲、算标签，只能调一次，标签写到 dst 的前 tagSize 字节
func (m *macCore) Sum(dst []byte) []byte {
	if m.finalized {
		panic("aegis: Sum 重复调用")
	}
	m.finalized = true
	if m.pos != 0 {
		clear(m.buf[m.pos:m.blockSize])
		m.st.absorb(m.buf[:m.blockSize])
	}
	tag := dst[:m.tagSize]
	m.st.finalize(tag, m.dataLen)
	return tag
}

// encCore/decCore 是四个流式核心的公共形状，wipe 在流程结束时清掉状态
type encCore interface {
	encryptChunk(dst, src []byte)
	finishEnc(tag []byte)
	wipe()
}

type decCore interface {
	decryptChunk(dst, src []byte)
	verifyTag(tag []byte) Status
	wipe()
}

// clearMemSink 把内存目标里已写出的明文清零。
// 流目标的数据已经交给回调，收不回来，只能管内存目标
func clearMemSink(out *Sink, n int) {
	if out != nil && out.Data != nil && n > 0 {
		clear(out.Data[:n])
	}
}

// sealCore 是统一的加密流程：读源、加密写出、收尾出标签
func sealCore(e encCore, in *Source, out *Sink, tag []byte) Status {
	defer e.wipe()
	w := sinkW{sink: out}
	// 累计长度，超上限就停手：长度要进 finalization，超了会撞到同一个长度块
	var total uint64
	st := srcChunks(in, out, func(chunk []byte) Status {
		if total += uint64(len(chunk)); total >= maxDataLen {
			return ErrParam
		}
		dst, direct, st := outBuf(&w, out, len(chunk))
		if st != OK {
			return st
		}
		e.encryptChunk(dst, chunk)
		return w.emit(dst, direct)
	})
	if st != OK {
		return st
	}
	e.finishEnc(tag)
	return OK
}

// openInline 直接解密进调用方缓冲区，验签通过才算成功，失败时把解出来的清零。
// 只由 openTail 在 out 是内存目标时调用，空间不足在解密前就返回，不白跑一遍
func openInline(d decCore, ct []byte, out *Sink, tag []byte) Status {
	defer d.wipe()
	if out == nil || out.Data == nil || len(out.Data) < len(ct) {
		return ErrShortOut
	}
	dst := out.Data[:len(ct)]
	d.decryptChunk(dst, ct)
	if st := d.verifyTag(tag); st != OK {
		clear(dst)
		return st
	}
	return OK
}

// openCore 边解边写，验签失败返回 ErrAuth。内存目标失败时把已写出的清零，
// 流目标交出去的字节收不回来
func openCore(d decCore, in *Source, out *Sink, tag []byte) Status {
	defer d.wipe()
	w := sinkW{sink: out}
	// 累计长度，超上限就停手
	var total uint64
	st := srcChunks(in, out, func(chunk []byte) Status {
		if total += uint64(len(chunk)); total >= maxDataLen {
			return ErrParam
		}
		dst, direct, st := outBuf(&w, out, len(chunk))
		if st != OK {
			return st
		}
		d.decryptChunk(dst, chunk)
		return w.emit(dst, direct)
	})
	if st != OK {
		clearMemSink(out, w.pos)
		return st
	}
	if st := d.verifyTag(tag); st != OK {
		clearMemSink(out, w.pos)
		return st
	}
	return OK
}

// openTail 按输入输出形态选解密路径：内存源配内存目标且不超 InlineLimit 时
// 整段解进目标再验签，其余边解边写
func openTail(d decCore, in *Source, out *Sink, tag []byte) Status {
	if in != nil && in.Data != nil && out != nil && out.Data != nil && len(in.Data) <= InlineLimit {
		return openInline(d, in.Data, out, tag)
	}
	return openCore(d, in, out, tag)
}

// stream128L 是 128L 的流式核心，加解密共用一套缓冲：
// buf 已填的部分存明文、没填的部分存密钥流，凑满一块就用整块明文更新状态。
// dst 与 src 允许是同一块内存
type stream128L struct {
	s       State128L
	buf     [BlockSize128L]byte
	pos     int
	tagSize int
	adLen   uint64
	msgLen  uint64
	dec     bool // 解密方向
}

func (t *stream128L) wipe() {
	*t = stream128L{}
}

func (t *stream128L) reset(key, nonce, ad []byte, tagSize int, dec bool) Status {
	if len(key) != KeySize128L || len(nonce) != NonceSize128L || badTag(tagSize) {
		return ErrParam
	}
	t.tagSize = tagSize
	t.adLen = uint64(len(ad))
	t.pos = 0
	t.msgLen = 0
	t.dec = dec
	t.s.init(key, nonce)
	t.s.AbsorbAD(ad)
	return OK
}

func (t *stream128L) encryptChunk(dst, src []byte) {
	t.msgLen += uint64(len(src))
	t.transform(dst, src)
}

func (t *stream128L) finishEnc(tag []byte) {
	if t.pos != 0 {
		clear(t.buf[t.pos:])
		t.s.AbsorbBlock(&t.buf)
		t.pos = 0
	}
	t.s.Finalize(tag, t.adLen, t.msgLen)
}

func (t *stream128L) decryptChunk(dst, src []byte) {
	t.msgLen += uint64(len(src))
	t.transform(dst, src)
}

func (t *stream128L) verifyTag(tag []byte) Status {
	if t.pos != 0 {
		clear(t.buf[t.pos:])
		t.s.AbsorbBlock(&t.buf)
		t.pos = 0
	}
	var expected [MaxTagSize]byte
	buf := expected[:t.tagSize]
	t.s.Finalize(buf, t.adLen, t.msgLen)
	if subtle.ConstantTimeCompare(buf, tag) != 1 {
		clear(expected[:])
		return ErrAuth
	}
	return OK
}

// transform 先消耗 buf 里剩下的密钥流并把明文回填，凑满一块就吸收；
// 新的尾巴重新挤一整块密钥流。dst 与 src 同址也安全，先取源字节再写目标
func (t *stream128L) transform(dst, src []byte) {
	off := 0
	if t.pos != 0 {
		n := min(len(src), BlockSize128L-t.pos)
		for i := 0; i < n; i++ {
			v := src[off+i]
			if t.dec {
				v ^= t.buf[t.pos+i]
				dst[off+i] = v
			} else {
				dst[off+i] = v ^ t.buf[t.pos+i]
			}
			t.buf[t.pos+i] = v // 两种方向都回填明文，供整块吸收
		}
		t.pos += n
		off += n
		if t.pos < BlockSize128L {
			return
		}
		t.s.AbsorbBlock(&t.buf)
		t.pos = 0
	}
	// 整块一次交给汇编，状态留在寄存器里
	full := (len(src) - off) / BlockSize128L * BlockSize128L
	cnt := laneCount128(full, 0, BlockSize128L)
	switch {
	case hwCrypt128LVaes != nil && cnt > 0:
		hwCrypt128LVaes(&t.s, dst[off:off+full], src[off:off+full], cnt, decFlag(t.dec))
		off += full
	case hwCrypt128L != nil && cnt > 0:
		hwCrypt128L(&t.s, dst[off:off+full], src[off:off+full], 0, BlockSize128L, cnt, decFlag(t.dec))
		off += full
	default:
		for off+BlockSize128L <= len(src) {
			if t.dec {
				t.s.Dec(dst[off:off+BlockSize128L], src[off:off+BlockSize128L])
			} else {
				t.s.Enc(dst[off:off+BlockSize128L], src[off:off+BlockSize128L])
			}
			off += BlockSize128L
		}
	}
	left := len(src) - off
	if left != 0 {
		t.s.SqueezeKeystream(&t.buf)
		for j := 0; j < left; j++ {
			v := src[off+j]
			if t.dec {
				v ^= t.buf[j]
				dst[off+j] = v
			} else {
				dst[off+j] = v ^ t.buf[j]
			}
			t.buf[j] = v // 两种方向都回填明文，供整块吸收
		}
		t.pos = left
	}
}

func seal128L(key, nonce []byte, ad, in *Source, out *Sink, tag *[32]byte, tagSize int) Status {
	// 硬件入口按定长数组取密钥，短输入不能被静默填充，参数和标签长度先挡掉
	if len(key) != KeySize128L || len(nonce) != NonceSize128L || badTag(tagSize) {
		return ErrParam
	}
	adBytes, st := sourceAll(ad)
	if st != OK {
		return st
	}
	// 内存明文 + 16 字节标签走整条消息汇编，初始化、吸收 AD、加密、收尾一次做完。
	// 输出余量按 len 判断，按 cap 写会落到调用方声明的切片之外，破坏共享底层数组的其他切片。
	// 有 VAES 且消息够大时这条 XMM 汇编拼不过流式核心的 256 位连续块入口，改走后者
	if in != nil && in.Data != nil && tagSize == TagSize && out != nil && out.Data != nil &&
		hwSeal128LTag != nil && len(out.Data) >= len(in.Data) &&
		(hwCrypt128LVaes == nil || len(in.Data) < vaesInlineMin) {
		var kb [KeySize128L]byte
		copy(kb[:], key)
		var nb [NonceSize128L]byte
		copy(nb[:], nonce)
		hwSeal128LTag(kb, nb, out.Data[:len(in.Data)], in.Data, adBytes, tag[:TagSize])
		clear(kb[:])
		clear(nb[:])
		return OK
	}
	var e stream128L
	if st := e.reset(key, nonce, adBytes, tagSize, false); st != OK {
		return st
	}
	return sealCore(&e, in, out, tag[:tagSize])
}

func open128L(key, nonce []byte, ad, in *Source, out *Sink, tag *[32]byte, tagSize int) Status {
	if len(key) != KeySize128L || len(nonce) != NonceSize128L || badTag(tagSize) {
		return ErrParam
	}
	adBytes, st := sourceAll(ad)
	if st != OK {
		return st
	}
	// 内存密文配内存目标直接解进目标，省掉中转缓冲，验证失败再清零。
	// 有 VAES 且消息够大时同 seal128L，改走流式核心的 256 位连续块入口
	if in != nil && in.Data != nil && hwOpen128L != nil && tagSize == TagSize &&
		out != nil && out.Data != nil && len(out.Data) >= len(in.Data) &&
		(hwCrypt128LVaes == nil || len(in.Data) < vaesInlineMin) {
		var kb [KeySize128L]byte
		copy(kb[:], key)
		var nb [NonceSize128L]byte
		copy(nb[:], nonce)
		buf := out.Data[:len(in.Data)]
		ok := hwOpen128L(kb, nb, buf, in.Data, tag[:TagSize], adBytes)
		clear(kb[:])
		clear(nb[:])
		if !ok {
			clear(buf)
			return ErrAuth
		}
		return OK
	}
	var d stream128L
	if st := d.reset(key, nonce, adBytes, tagSize, true); st != OK {
		return st
	}
	return openTail(&d, in, out, tag[:tagSize])
}

func newMac128L(key, nonce []byte, tagSize int) (*macCore, Status) {
	if len(key) != KeySize128L || len(nonce) != NonceSize128L || badTag(tagSize) {
		return nil, ErrParam
	}
	m := &mac128L{}
	m.s.init(key, nonce)
	return newMacCore(m, BlockSize128L, tagSize), OK
}

// stream256 结构同 stream128L，块长 16 字节
type stream256 struct {
	s       State256
	buf     [BlockSize256]byte
	pos     int
	tagSize int
	adLen   uint64
	msgLen  uint64
	dec     bool
}

func (t *stream256) wipe() {
	*t = stream256{}
}

func (t *stream256) reset(key, nonce, ad []byte, tagSize int, dec bool) Status {
	if len(key) != KeySize256 || len(nonce) != NonceSize256 || badTag(tagSize) {
		return ErrParam
	}
	t.tagSize = tagSize
	t.adLen = uint64(len(ad))
	t.pos = 0
	t.msgLen = 0
	t.dec = dec
	t.s.init(key, nonce)
	t.s.AbsorbAD(ad)
	return OK
}

func (t *stream256) encryptChunk(dst, src []byte) {
	t.msgLen += uint64(len(src))
	t.transform(dst, src)
}

func (t *stream256) finishEnc(tag []byte) {
	if t.pos != 0 {
		clear(t.buf[t.pos:])
		t.s.AbsorbBlock(&t.buf)
		t.pos = 0
	}
	t.s.Finalize(tag, t.adLen, t.msgLen)
}

func (t *stream256) decryptChunk(dst, src []byte) {
	t.msgLen += uint64(len(src))
	t.transform(dst, src)
}

func (t *stream256) verifyTag(tag []byte) Status {
	if t.pos != 0 {
		clear(t.buf[t.pos:])
		t.s.AbsorbBlock(&t.buf)
		t.pos = 0
	}
	var expected [MaxTagSize]byte
	buf := expected[:t.tagSize]
	t.s.Finalize(buf, t.adLen, t.msgLen)
	if subtle.ConstantTimeCompare(buf, tag) != 1 {
		clear(expected[:])
		return ErrAuth
	}
	return OK
}

func (t *stream256) transform(dst, src []byte) {
	off := 0
	if t.pos != 0 {
		n := min(len(src), BlockSize256-t.pos)
		for i := 0; i < n; i++ {
			v := src[off+i]
			if t.dec {
				v ^= t.buf[t.pos+i]
				dst[off+i] = v
			} else {
				dst[off+i] = v ^ t.buf[t.pos+i]
			}
			t.buf[t.pos+i] = v // 两种方向都回填明文，供整块吸收
		}
		t.pos += n
		off += n
		if t.pos < BlockSize256 {
			return
		}
		t.s.AbsorbBlock(&t.buf)
		t.pos = 0
	}
	full := (len(src) - off) / BlockSize256 * BlockSize256
	if cnt := laneCount256(full, 0, BlockSize256); hwCrypt256 != nil && cnt > 0 {
		hwCrypt256(&t.s, dst[off:off+full], src[off:off+full], 0, BlockSize256, cnt, decFlag(t.dec))
		off += full
	} else {
		for off+BlockSize256 <= len(src) {
			if t.dec {
				t.s.Dec(dst[off:off+BlockSize256], src[off:off+BlockSize256])
			} else {
				t.s.Enc(dst[off:off+BlockSize256], src[off:off+BlockSize256])
			}
			off += BlockSize256
		}
	}
	left := len(src) - off
	if left != 0 {
		t.s.SqueezeKeystream(&t.buf)
		for j := 0; j < left; j++ {
			v := src[off+j]
			if t.dec {
				v ^= t.buf[j]
				dst[off+j] = v
			} else {
				dst[off+j] = v ^ t.buf[j]
			}
			t.buf[j] = v // 两种方向都回填明文，供整块吸收
		}
		t.pos = left
	}
}

func seal256(key, nonce []byte, ad, in *Source, out *Sink, tag *[32]byte, tagSize int) Status {
	if len(key) != KeySize256 || len(nonce) != NonceSize256 || badTag(tagSize) {
		return ErrParam
	}
	adBytes, st := sourceAll(ad)
	if st != OK {
		return st
	}
	// 同 128L，整条消息汇编，余量按 len 判断
	if in != nil && in.Data != nil && tagSize == TagSize && out != nil && out.Data != nil &&
		hwSeal256Tag != nil && len(out.Data) >= len(in.Data) {
		var kb [KeySize256]byte
		copy(kb[:], key)
		var nb [NonceSize256]byte
		copy(nb[:], nonce)
		hwSeal256Tag(kb, nb, out.Data[:len(in.Data)], in.Data, adBytes, tag[:TagSize])
		clear(kb[:])
		clear(nb[:])
		return OK
	}
	var e stream256
	if st := e.reset(key, nonce, adBytes, tagSize, false); st != OK {
		return st
	}
	return sealCore(&e, in, out, tag[:tagSize])
}

func open256(key, nonce []byte, ad, in *Source, out *Sink, tag *[32]byte, tagSize int) Status {
	if len(key) != KeySize256 || len(nonce) != NonceSize256 || badTag(tagSize) {
		return ErrParam
	}
	adBytes, st := sourceAll(ad)
	if st != OK {
		return st
	}
	// 同 128L
	if in != nil && in.Data != nil && hwOpen256 != nil && tagSize == TagSize &&
		out != nil && out.Data != nil && len(out.Data) >= len(in.Data) {
		var kb [KeySize256]byte
		copy(kb[:], key)
		var nb [NonceSize256]byte
		copy(nb[:], nonce)
		buf := out.Data[:len(in.Data)]
		ok := hwOpen256(kb, nb, buf, in.Data, tag[:TagSize], adBytes)
		clear(kb[:])
		clear(nb[:])
		if !ok {
			clear(buf)
			return ErrAuth
		}
		return OK
	}
	var d stream256
	if st := d.reset(key, nonce, adBytes, tagSize, true); st != OK {
		return st
	}
	return openTail(&d, in, out, tag[:tagSize])
}

func newMac256(key, nonce []byte, tagSize int) (*macCore, Status) {
	if len(key) != KeySize256 || len(nonce) != NonceSize256 || badTag(tagSize) {
		return nil, ErrParam
	}
	m := &mac256{}
	m.s.init(key, nonce)
	return newMacCore(m, BlockSize256, tagSize), OK
}

func half128(block []byte, j, half, n int) Uint128 {
	off := half*n*16 + j*16
	return ReadUint128(block[off : off+16])
}

func putHalf128(block []byte, j, half, n int, v Uint128) {
	off := half*n*16 + j*16
	PutUint128(block[off:off+16], v)
}

// absorb128X 逐 lane 吸收一个 32*n 字节块
func absorb128X(lanes []State128L, block []byte) {
	n := len(lanes)
	for j := 0; j < n; j++ {
		lanes[j].update(half128(block, j, 0, n), half128(block, j, 1, n))
	}
}

// absorb128XBulk 按最宽的可用入口吸收 128X 系列的整块附加认证数据。
// lanes 的个数就是并行度：X4 有 AVX-512 时四个 lane 并进 512 位寄存器，
// 否则把相邻两 lane 并进 256 位寄存器，最后才退回逐 lane 的 AES-NI 入口。
func absorb128XBulk(lanes []State128L, data []byte, blocks int) {
	if blocks <= 0 {
		return
	}
	n := len(lanes)
	step := 32 * n
	switch {
	case n == 4 && hwAbsorb128X4Vaes512 != nil:
		hwAbsorb128X4Vaes512(&lanes[0], data, blocks)
	case n == 2 && hwAbsorb128XPairVaes != nil:
		hwAbsorb128XPairVaes(&lanes[0], data, 0, step, blocks)
	case hwAbsorb128XPairVaes != nil:
		for ti := 0; ti < blocks; ti += xTile / step {
			b := min(xTile/step, blocks-ti)
			chunk := data[ti*step : (ti+b)*step]
			for j := 0; j < n; j += 2 {
				hwAbsorb128XPairVaes(&lanes[j], chunk, j*16, step, b)
			}
		}
	case hwAbsorb128L != nil:
		for ti := 0; ti < blocks; ti += xTile / step {
			b := min(xTile/step, blocks-ti)
			chunk := data[ti*step : (ti+b)*step]
			for j := 0; j < n; j++ {
				hwAbsorb128L(&lanes[j], chunk, j*16, step, b)
			}
		}
	default:
		for i := 0; i < blocks; i++ {
			absorb128X(lanes, data[i*step:])
		}
	}
}

// enc128X 就地加密一个 32*n 字节块，用明文更新状态
func enc128X(lanes []State128L, block []byte) {
	n := len(lanes)
	for j := 0; j < n; j++ {
		s := &lanes[j]
		z0, z1 := s.Keystream()
		m0 := ReadUint128(block[j*16 : j*16+16])
		m1 := ReadUint128(block[n*16+j*16 : n*16+j*16+16])
		PutUint128(block[j*16:j*16+16], Xor(m0, z0))
		PutUint128(block[n*16+j*16:n*16+j*16+16], Xor(m1, z1))
		s.update(m0, m1)
	}
}

// dec128X 就地解密一个 32*n 字节块，用明文更新状态
func dec128X(lanes []State128L, block []byte) {
	n := len(lanes)
	for j := 0; j < n; j++ {
		s := &lanes[j]
		z0, z1 := s.Keystream()
		m0 := Xor(ReadUint128(block[j*16:j*16+16]), z0)
		m1 := Xor(ReadUint128(block[n*16+j*16:n*16+j*16+16]), z1)
		PutUint128(block[j*16:j*16+16], m0)
		PutUint128(block[n*16+j*16:n*16+j*16+16], m1)
		s.update(m0, m1)
	}
}

// squeeze128X 挤出 32*n 字节密钥流，不动状态
func squeeze128X(lanes []State128L, buf []byte) {
	n := len(lanes)
	for j := 0; j < n; j++ {
		z0, z1 := lanes[j].Keystream()
		putHalf128(buf, j, 0, n, z0)
		putHalf128(buf, j, 1, n, z1)
	}
}

// aegis128X 是 128X2 / 128X4 的共享核心，n 是并行 lane 数
type aegis128X struct {
	key   [16]byte
	lanes [4]State128L
	n     int
}

func (x *aegis128X) initLanes(nonce []byte) {
	k := ReadUint128(x.key[:])
	nv := ReadUint128(nonce)
	for j := 0; j < x.n; j++ {
		x.lanes[j].initXInto(nv, k, byte(j), byte(x.n))
	}
}

func (x *aegis128X) wipe() {
	clear(x.key[:])
	for i := range x.lanes {
		x.lanes[i].wipe()
	}
	x.n = 0
}

// finalize128 算 128X 系列的 AEAD 标签。各 lane 没有数据依赖，
// 逐 lane 各跑 7 轮重复更新
func finalize128(lanes []State128L, tag []byte, adLen, msgLen uint64) {
	u := Sizes(adLen, msgLen)
	var t [4]Uint128
	for j := range lanes {
		t[j] = Xor(lanes[j].s2, u)
	}
	for j := range lanes {
		lanes[j].updateN(t[j], t[j], 7)
	}
	tag128(lanes, tag)
}

// tag128 把各 lane 的状态汇成标签
func tag128(lanes []State128L, tag []byte) {
	var lo, mid, hi Uint128
	for j := range lanes {
		s := &lanes[j]
		lo = Xor(lo, Xor(Xor(Xor(s.s0, s.s1), s.s2), s.s3))
		hi = Xor(hi, Xor(Xor(Xor(s.s4, s.s5), s.s6), s.s7))
		mid = Xor(mid, Xor(Xor(s.s4, s.s5), s.s6))
	}
	if len(tag) == 16 {
		PutUint128(tag, Xor(lo, mid))
	} else {
		PutUint128(tag[0:16], lo)
		PutUint128(tag[16:32], hi)
	}
}

// inject128 用 (m0, m1) 更新 lane0，其余 lane 喂零消息
func (x *aegis128X) inject128(m0, m1 Uint128) {
	for k := 0; k < x.n; k++ {
		l := &x.lanes[k]
		if k == 0 {
			l.update(m0, m1)
		} else {
			l.update(Uint128{}, Uint128{})
		}
	}
}

func lePutUint64(p []byte, v uint64) {
	binary.LittleEndian.PutUint64(p, v)
}

// macFinalize128 是 AEGISMAC-128X 的收尾：各 lane 用自身 s2⊕u 跑 7 轮，
// 把各 lane 的求和注入 lane0，再用 lane0 的 s2⊕(LE64(lanes)‖LE64(tag*8))
// 跑 7 轮，最后从 lane0 汇出标签
func (x *aegis128X) macFinalize128(tag []byte, dataLen uint64) {
	u := Sizes(dataLen, uint64(len(tag)))
	// lane 最多 4 个，用定长数组，省掉收尾时为几个中间值分配
	var t [4]Uint128
	for j := 0; j < x.n; j++ {
		t[j] = Xor(x.lanes[j].s2, u)
	}
	for j := 0; j < x.n; j++ {
		x.lanes[j].updateN(t[j], t[j], 7)
	}
	// 注入会更新全部 lane，各 lane 的汇总值必须在第一次注入前取完
	if len(tag) == 16 {
		// 各 lane 的 Σ(S0..S6)，成对注入 lane0，含 lane0 自身
		var tags [4]Uint128
		for j := 0; j < x.n; j++ {
			s := &x.lanes[j]
			tags[j] = Xor(Xor(Xor(Xor(Xor(Xor(s.s0, s.s1), s.s2), s.s3), s.s4), s.s5), s.s6)
		}
		for j := 0; j < x.n; j += 2 {
			x.inject128(tags[j], tags[j+1])
		}
	} else {
		// lane1..n-1 的 (Σ(S0..S3), Σ(S4..S7)) 逐个注入 lane0
		var lo, hi [4]Uint128
		for j := 0; j < x.n; j++ {
			s := &x.lanes[j]
			lo[j] = Xor(Xor(Xor(s.s0, s.s1), s.s2), s.s3)
			hi[j] = Xor(Xor(Xor(s.s4, s.s5), s.s6), s.s7)
		}
		for j := 1; j < x.n; j++ {
			x.inject128(lo[j], hi[j])
		}
	}
	// 收尾的最后 7 轮，长度块换成 LE64(lanes)‖LE64(tag*8)
	var eb [16]byte
	lePutUint64(eb[0:8], uint64(x.n))
	lePutUint64(eb[8:16], uint64(len(tag)*8))
	extra := Xor(x.lanes[0].s2, ReadUint128(eb[:]))
	for i := 0; i < 7; i++ {
		x.inject128(extra, extra)
	}
	s := &x.lanes[0]
	if len(tag) == 16 {
		t := Xor(Xor(Xor(Xor(Xor(Xor(s.s0, s.s1), s.s2), s.s3), s.s4), s.s5), s.s6)
		PutUint128(tag, t)
	} else {
		lo := Xor(Xor(Xor(s.s0, s.s1), s.s2), s.s3)
		hi := Xor(Xor(Xor(s.s4, s.s5), s.s6), s.s7)
		PutUint128(tag[0:16], lo)
		PutUint128(tag[16:32], hi)
	}
}

// stream128X 是 128X 系列的流式核心，块长 32*n 字节，dst 与 src 允许同址
type stream128X struct {
	lanes   [4]State128L
	n       int
	buf     [128]byte
	pos     int
	tagSize int
	adLen   uint64
	msgLen  uint64
	dec     bool
}

func (t *stream128X) wipe() {
	*t = stream128X{}
}

func (t *stream128X) reset(key, nonce, ad []byte, tagSize, lanes int, dec bool) Status {
	if len(key) != KeySize128L || len(nonce) != NonceSize128L || badTag(tagSize) || (lanes != 2 && lanes != 4) {
		return ErrParam
	}
	t.n = lanes
	t.tagSize = tagSize
	t.adLen = uint64(len(ad))
	t.pos = 0
	t.msgLen = 0
	t.dec = dec
	t.init(key, nonce, ad)
	return OK
}

func (t *stream128X) init(key, nonce, ad []byte) {
	// 逐 lane 就地初始化，状态直接写进 lane
	k := ReadUint128(key)
	nv := ReadUint128(nonce)
	for j := 0; j < t.n; j++ {
		t.lanes[j].initXInto(nv, k, byte(j), byte(t.n))
	}
	step := 32 * t.n
	// 整块部分按最宽的硬件入口吸收，布局同 absorb128X
	if full := len(ad) / step * step; full > 0 {
		absorb128XBulk(t.lanes[:t.n], ad[:full], full/step)
		ad = ad[full:]
	}
	var block [128]byte
	for i := 0; i < len(ad); i += step {
		n := min(step, len(ad)-i)
		clear(block[:step])
		copy(block[:], ad[i:i+n])
		absorb128X(t.lanes[:t.n], block[:step])
	}
}

func (t *stream128X) encryptChunk(dst, src []byte) {
	t.msgLen += uint64(len(src))
	t.transform(dst, src)
}

func (t *stream128X) finishEnc(tag []byte) {
	step := 32 * t.n
	if t.pos != 0 {
		clear(t.buf[t.pos:step])
		absorb128X(t.lanes[:t.n], t.buf[:step])
		t.pos = 0
	}
	finalize128(t.lanes[:t.n], tag, t.adLen, t.msgLen)
}

func (t *stream128X) decryptChunk(dst, src []byte) {
	t.msgLen += uint64(len(src))
	t.transform(dst, src)
}

func (t *stream128X) verifyTag(tag []byte) Status {
	step := 32 * t.n
	if t.pos != 0 {
		clear(t.buf[t.pos:step])
		absorb128X(t.lanes[:t.n], t.buf[:step])
		t.pos = 0
	}
	var expected [MaxTagSize]byte
	buf := expected[:t.tagSize]
	finalize128(t.lanes[:t.n], buf, t.adLen, t.msgLen)
	if subtle.ConstantTimeCompare(buf, tag) != 1 {
		clear(expected[:])
		return ErrAuth
	}
	return OK
}

func (t *stream128X) transform(dst, src []byte) {
	step := 32 * t.n
	off := 0
	if t.pos != 0 {
		n := min(len(src), step-t.pos)
		for i := 0; i < n; i++ {
			v := src[off+i]
			if t.dec {
				v ^= t.buf[t.pos+i]
				dst[off+i] = v
			} else {
				dst[off+i] = v ^ t.buf[t.pos+i]
			}
			t.buf[t.pos+i] = v // 两种方向都回填明文，供整块吸收
		}
		t.pos += n
		off += n
		if t.pos < step {
			return
		}
		absorb128X(t.lanes[:t.n], t.buf[:step])
		t.pos = 0
	}
	// 整块按当前最宽的硬件入口处理：
	//   X4 有 AVX-512 时四个 lane 并进 512 位寄存器，一条 VAESENC 做四路 128 位 AES 轮；
	//   其余有 VAES 的情况把两个 lane 并进 256 位寄存器，按 tile 换对；
	//   都没有就退回逐 lane 的 AES-NI 入口
	full := (len(src) - off) / step * step
	switch {
	case full == 0:
	case t.n == 4 && hwCrypt128X4Vaes512 != nil:
		hwCrypt128X4Vaes512(&t.lanes[0], dst[off:off+full], src[off:off+full], full/step, decFlag(t.dec))
		off += full
	case t.n == 2 && hwCrypt128XPairVaes != nil:
		hwCrypt128XPairVaes(&t.lanes[0], dst[off:off+full], src[off:off+full], 0, step, full/step, decFlag(t.dec))
		off += full
	case hwCrypt128XPairVaes != nil:
		for ti := off; ti < off+full; ti += xTile {
			end := min(ti+xTile, off+full)
			for j := 0; j < t.n; j += 2 {
				hwCrypt128XPairVaes(&t.lanes[j], dst[ti:end], src[ti:end], j*16, step, (end-ti)/step, decFlag(t.dec))
			}
		}
		off += full
	case hwCrypt128L != nil:
		for ti := off; ti < off+full; ti += xTile {
			end := min(ti+xTile, off+full)
			for j := 0; j < t.n; j++ {
				hwCrypt128L(&t.lanes[j], dst[ti:end], src[ti:end], j*16, step, (end-ti)/step, decFlag(t.dec))
			}
		}
		off += full
	default:
		// 先拷进目标再就地变换，省掉临时块的中转拷贝
		for off+step <= len(src) {
			copy(dst[off:off+step], src[off:off+step])
			if t.dec {
				dec128X(t.lanes[:t.n], dst[off:off+step])
			} else {
				enc128X(t.lanes[:t.n], dst[off:off+step])
			}
			off += step
		}
	}
	left := len(src) - off
	if left != 0 {
		clear(t.buf[:step])
		squeeze128X(t.lanes[:t.n], t.buf[:step])
		for j := 0; j < left; j++ {
			v := src[off+j]
			if t.dec {
				v ^= t.buf[j]
				dst[off+j] = v
			} else {
				dst[off+j] = v ^ t.buf[j]
			}
			t.buf[j] = v // 两种方向都回填明文，供整块吸收
		}
		t.pos = left
	}
}

func seal128X(key, nonce []byte, ad, in *Source, out *Sink, tag *[32]byte, tagSize, lanes int) Status {
	if len(key) != KeySize128L || len(nonce) != NonceSize128L || badTag(tagSize) || (lanes != 2 && lanes != 4) {
		return ErrParam
	}
	adBytes, st := sourceAll(ad)
	if st != OK {
		return st
	}
	var e stream128X
	if st := e.reset(key, nonce, adBytes, tagSize, lanes, false); st != OK {
		return st
	}
	return sealCore(&e, in, out, tag[:tagSize])
}

func open128X(key, nonce []byte, ad, in *Source, out *Sink, tag *[32]byte, tagSize, lanes int) Status {
	if len(key) != KeySize128L || len(nonce) != NonceSize128L || badTag(tagSize) || (lanes != 2 && lanes != 4) {
		return ErrParam
	}
	adBytes, st := sourceAll(ad)
	if st != OK {
		return st
	}
	var d stream128X
	if st := d.reset(key, nonce, adBytes, tagSize, lanes, true); st != OK {
		return st
	}
	return openTail(&d, in, out, tag[:tagSize])
}

func newMac128X(key, nonce []byte, tagSize, lanes int) (*macCore, Status) {
	if len(key) != KeySize128L || len(nonce) != NonceSize128L || badTag(tagSize) || (lanes != 2 && lanes != 4) {
		return nil, ErrParam
	}
	m := &mac128X{x: aegis128X{n: lanes}}
	copy(m.x.key[:], key)
	m.x.initLanes(nonce)
	return newMacCore(m, 32*lanes, tagSize), OK
}

// absorb256X 逐 lane 吸收一个 16*n 字节块
func absorb256X(lanes []State256, block []byte) {
	for j := 0; j < len(lanes); j++ {
		lanes[j].update(ReadUint128(block[j*16 : j*16+16]))
	}
}

// absorb256XBulk 按最宽的可用入口吸收 256X 系列的整块附加认证数据，选择顺序同 absorb128XBulk。
func absorb256XBulk(lanes []State256, data []byte, blocks int) {
	if blocks <= 0 {
		return
	}
	n := len(lanes)
	step := 16 * n
	switch {
	case n == 4 && hwAbsorb256X4Vaes512 != nil:
		hwAbsorb256X4Vaes512(&lanes[0], data, blocks)
	case n == 2 && hwAbsorb256XPairVaes != nil:
		hwAbsorb256XPairVaes(&lanes[0], data, 0, step, blocks)
	case hwAbsorb256XPairVaes != nil:
		for ti := 0; ti < blocks; ti += xTile / step {
			b := min(xTile/step, blocks-ti)
			chunk := data[ti*step : (ti+b)*step]
			for j := 0; j < n; j += 2 {
				hwAbsorb256XPairVaes(&lanes[j], chunk, j*16, step, b)
			}
		}
	case hwAbsorb256 != nil:
		for ti := 0; ti < blocks; ti += xTile / step {
			b := min(xTile/step, blocks-ti)
			chunk := data[ti*step : (ti+b)*step]
			for j := 0; j < n; j++ {
				hwAbsorb256(&lanes[j], chunk, j*16, step, b)
			}
		}
	default:
		for i := 0; i < blocks; i++ {
			absorb256X(lanes, data[i*step:])
		}
	}
}

// enc256X 就地加密一个 16*n 字节块，用明文更新状态
func enc256X(lanes []State256, block []byte) {
	for j := 0; j < len(lanes); j++ {
		s := &lanes[j]
		z := s.Keystream()
		m := ReadUint128(block[j*16 : j*16+16])
		PutUint128(block[j*16:j*16+16], Xor(m, z))
		s.update(m)
	}
}

// dec256X 就地解密一个 16*n 字节块，用明文更新状态
func dec256X(lanes []State256, block []byte) {
	for j := 0; j < len(lanes); j++ {
		s := &lanes[j]
		z := s.Keystream()
		m := Xor(ReadUint128(block[j*16:j*16+16]), z)
		PutUint128(block[j*16:j*16+16], m)
		s.update(m)
	}
}

// squeeze256X 挤出 16*n 字节密钥流，不动状态
func squeeze256X(lanes []State256, buf []byte) {
	for j := 0; j < len(lanes); j++ {
		PutUint128(buf[j*16:j*16+16], lanes[j].Keystream())
	}
}

// aegis256X 是 256X2 / 256X4 的共享核心，n 是并行 lane 数
type aegis256X struct {
	key   [KeySize256]byte
	lanes [4]State256
	n     int
}

func (x *aegis256X) initLanes(nonce []byte) {
	for j := 0; j < x.n; j++ {
		x.lanes[j].initXInto(x.key[:], nonce, byte(j), byte(x.n))
	}
}

func (x *aegis256X) wipe() {
	clear(x.key[:])
	for i := range x.lanes {
		x.lanes[i].wipe()
	}
	x.n = 0
}

// finalize256X 算 256X 系列的 AEAD 标签，各 lane 各跑 7 轮重复更新
func finalize256X(lanes []State256, tag []byte, adLen, msgLen uint64) {
	u := Sizes(adLen, msgLen)
	var t [4]Uint128
	for j := range lanes {
		t[j] = Xor(lanes[j].s3, u)
	}
	for j := range lanes {
		lanes[j].updateN(t[j], 7)
	}
	tag256X(lanes, tag)
}

// tag256X 把各 lane 的状态汇成标签
func tag256X(lanes []State256, tag []byte) {
	if len(tag) == 16 {
		var t Uint128
		for j := range lanes {
			s := &lanes[j]
			t = Xor(t, Xor(Xor(Xor(Xor(Xor(s.s0, s.s1), s.s2), s.s3), s.s4), s.s5))
		}
		PutUint128(tag, t)
	} else {
		var lo, hi Uint128
		for j := range lanes {
			s := &lanes[j]
			lo = Xor(lo, Xor(Xor(s.s0, s.s1), s.s2))
			hi = Xor(hi, Xor(Xor(s.s3, s.s4), s.s5))
		}
		PutUint128(tag[0:16], lo)
		PutUint128(tag[16:32], hi)
	}
}

// inject256 用 m 更新 lane0，其余 lane 喂零消息
func (x *aegis256X) inject256(m Uint128) {
	for k := 0; k < x.n; k++ {
		l := &x.lanes[k]
		if k == 0 {
			l.update(m)
		} else {
			l.update(Uint128{})
		}
	}
}

// macFinalize256X 是 AEGISMAC-256X 的收尾：各 lane 用自身 s3⊕u 跑 7 轮，
// 把 lane1..n-1 的求和逐个注入 lane0，再用 lane0 的 s3⊕(LE64(lanes)‖LE64(tag*8))
// 跑 7 轮，最后从 lane0 汇出标签
func (x *aegis256X) macFinalize256X(tag []byte, dataLen uint64) {
	u := Sizes(dataLen, uint64(len(tag)))
	// lane 最多 4 个，用定长数组，省掉收尾时为几个中间值分配
	var t [4]Uint128
	for j := 0; j < x.n; j++ {
		t[j] = Xor(x.lanes[j].s3, u)
	}
	for j := 0; j < x.n; j++ {
		x.lanes[j].updateN(t[j], 7)
	}
	// 注入会更新全部 lane，汇总值必须在第一次注入前取完。
	// sums[2*j] = Σ(S0..S2)，sums[2*j+1] = Σ(S3..S5)
	var sums [8]Uint128
	for j := 0; j < x.n; j++ {
		s := &x.lanes[j]
		sums[2*j] = Xor(Xor(s.s0, s.s1), s.s2)
		sums[2*j+1] = Xor(Xor(s.s3, s.s4), s.s5)
	}
	for j := 1; j < x.n; j++ {
		if len(tag) == 16 {
			// 各 lane 的 Σ(S0..S5)，逐个注入 lane0
			x.inject256(Xor(sums[2*j], sums[2*j+1]))
		} else {
			// 各 lane 的 (Σ(S0..S2), Σ(S3..S5))，分两次注入 lane0
			x.inject256(sums[2*j])
			x.inject256(sums[2*j+1])
		}
	}
	// 收尾的最后 7 轮，长度块换成 LE64(lanes)‖LE64(tag*8)
	var eb [16]byte
	lePutUint64(eb[0:8], uint64(x.n))
	lePutUint64(eb[8:16], uint64(len(tag)*8))
	extra := Xor(x.lanes[0].s3, ReadUint128(eb[:]))
	for i := 0; i < 7; i++ {
		x.inject256(extra)
	}
	s := &x.lanes[0]
	if len(tag) == 16 {
		t := Xor(Xor(Xor(Xor(Xor(s.s0, s.s1), s.s2), s.s3), s.s4), s.s5)
		PutUint128(tag, t)
	} else {
		lo := Xor(Xor(s.s0, s.s1), s.s2)
		hi := Xor(Xor(s.s3, s.s4), s.s5)
		PutUint128(tag[0:16], lo)
		PutUint128(tag[16:32], hi)
	}
}

// stream256X 是 256X 系列的流式核心，块长 16*n 字节
type stream256X struct {
	lanes   [4]State256
	n       int
	buf     [64]byte
	pos     int
	tagSize int
	adLen   uint64
	msgLen  uint64
	dec     bool
}

func (t *stream256X) wipe() {
	*t = stream256X{}
}

func (t *stream256X) reset(key, nonce, ad []byte, tagSize, lanes int, dec bool) Status {
	if len(key) != KeySize256 || len(nonce) != NonceSize256 || badTag(tagSize) || (lanes != 2 && lanes != 4) {
		return ErrParam
	}
	t.n = lanes
	t.tagSize = tagSize
	t.adLen = uint64(len(ad))
	t.pos = 0
	t.msgLen = 0
	t.dec = dec
	t.init(key, nonce, ad)
	return OK
}

func (t *stream256X) init(key, nonce, ad []byte) {
	// 16 轮消息块各 lane 相同，有整段入口时铺一次复用，纯 Go 路径不铺
	for j := 0; j < t.n; j++ {
		t.lanes[j].initXInto(key, nonce, byte(j), byte(t.n))
	}
	step := 16 * t.n
	// 整块部分按最宽的硬件入口吸收，布局同 absorb256X
	if full := len(ad) / step * step; full > 0 {
		absorb256XBulk(t.lanes[:t.n], ad[:full], full/step)
		ad = ad[full:]
	}
	var block [64]byte
	for i := 0; i < len(ad); i += step {
		n := min(step, len(ad)-i)
		clear(block[:step])
		copy(block[:], ad[i:i+n])
		absorb256X(t.lanes[:t.n], block[:step])
	}
}

func (t *stream256X) encryptChunk(dst, src []byte) {
	t.msgLen += uint64(len(src))
	t.transform(dst, src)
}

func (t *stream256X) finishEnc(tag []byte) {
	step := 16 * t.n
	if t.pos != 0 {
		clear(t.buf[t.pos:step])
		absorb256X(t.lanes[:t.n], t.buf[:step])
		t.pos = 0
	}
	finalize256X(t.lanes[:t.n], tag, t.adLen, t.msgLen)
}

func (t *stream256X) decryptChunk(dst, src []byte) {
	t.msgLen += uint64(len(src))
	t.transform(dst, src)
}

func (t *stream256X) verifyTag(tag []byte) Status {
	step := 16 * t.n
	if t.pos != 0 {
		clear(t.buf[t.pos:step])
		absorb256X(t.lanes[:t.n], t.buf[:step])
		t.pos = 0
	}
	var expected [MaxTagSize]byte
	buf := expected[:t.tagSize]
	finalize256X(t.lanes[:t.n], buf, t.adLen, t.msgLen)
	if subtle.ConstantTimeCompare(buf, tag) != 1 {
		clear(expected[:])
		return ErrAuth
	}
	return OK
}

func (t *stream256X) transform(dst, src []byte) {
	step := 16 * t.n
	off := 0
	if t.pos != 0 {
		n := min(len(src), step-t.pos)
		for i := 0; i < n; i++ {
			v := src[off+i]
			if t.dec {
				v ^= t.buf[t.pos+i]
				dst[off+i] = v
			} else {
				dst[off+i] = v ^ t.buf[t.pos+i]
			}
			t.buf[t.pos+i] = v // 两种方向都回填明文，供整块吸收
		}
		t.pos += n
		off += n
		if t.pos < step {
			return
		}
		absorb256X(t.lanes[:t.n], t.buf[:step])
		t.pos = 0
	}
	// 整块按当前最宽的硬件入口处理，同 stream128X：X4 先看 AVX-512，再退两 lane 的 VAES
	full := (len(src) - off) / step * step
	switch {
	case full == 0:
	case t.n == 4 && hwCrypt256X4Vaes512 != nil:
		hwCrypt256X4Vaes512(&t.lanes[0], dst[off:off+full], src[off:off+full], full/step, decFlag(t.dec))
		off += full
	case t.n == 2 && hwCrypt256XPairVaes != nil:
		hwCrypt256XPairVaes(&t.lanes[0], dst[off:off+full], src[off:off+full], 0, step, full/step, decFlag(t.dec))
		off += full
	case hwCrypt256XPairVaes != nil:
		for ti := off; ti < off+full; ti += xTile {
			end := min(ti+xTile, off+full)
			for j := 0; j < t.n; j += 2 {
				hwCrypt256XPairVaes(&t.lanes[j], dst[ti:end], src[ti:end], j*16, step, (end-ti)/step, decFlag(t.dec))
			}
		}
		off += full
	case hwCrypt256 != nil:
		for ti := off; ti < off+full; ti += xTile {
			end := min(ti+xTile, off+full)
			for j := 0; j < t.n; j++ {
				hwCrypt256(&t.lanes[j], dst[ti:end], src[ti:end], j*16, step, (end-ti)/step, decFlag(t.dec))
			}
		}
		off += full
	default:
		// 先拷进目标再就地变换，省掉临时块的中转拷贝
		for off+step <= len(src) {
			copy(dst[off:off+step], src[off:off+step])
			if t.dec {
				dec256X(t.lanes[:t.n], dst[off:off+step])
			} else {
				enc256X(t.lanes[:t.n], dst[off:off+step])
			}
			off += step
		}
	}
	left := len(src) - off
	if left != 0 {
		clear(t.buf[:step])
		squeeze256X(t.lanes[:t.n], t.buf[:step])
		for j := 0; j < left; j++ {
			v := src[off+j]
			if t.dec {
				v ^= t.buf[j]
				dst[off+j] = v
			} else {
				dst[off+j] = v ^ t.buf[j]
			}
			t.buf[j] = v // 两种方向都回填明文，供整块吸收
		}
		t.pos = left
	}
}

func seal256X(key, nonce []byte, ad, in *Source, out *Sink, tag *[32]byte, tagSize, lanes int) Status {
	if len(key) != KeySize256 || len(nonce) != NonceSize256 || badTag(tagSize) || (lanes != 2 && lanes != 4) {
		return ErrParam
	}
	adBytes, st := sourceAll(ad)
	if st != OK {
		return st
	}
	var e stream256X
	if st := e.reset(key, nonce, adBytes, tagSize, lanes, false); st != OK {
		return st
	}
	return sealCore(&e, in, out, tag[:tagSize])
}

func open256X(key, nonce []byte, ad, in *Source, out *Sink, tag *[32]byte, tagSize, lanes int) Status {
	if len(key) != KeySize256 || len(nonce) != NonceSize256 || badTag(tagSize) || (lanes != 2 && lanes != 4) {
		return ErrParam
	}
	adBytes, st := sourceAll(ad)
	if st != OK {
		return st
	}
	var d stream256X
	if st := d.reset(key, nonce, adBytes, tagSize, lanes, true); st != OK {
		return st
	}
	return openTail(&d, in, out, tag[:tagSize])
}

func newMac256X(key, nonce []byte, tagSize, lanes int) (*macCore, Status) {
	if len(key) != KeySize256 || len(nonce) != NonceSize256 || badTag(tagSize) || (lanes != 2 && lanes != 4) {
		return nil, ErrParam
	}
	m := &mac256X{x: aegis256X{n: lanes}}
	copy(m.x.key[:], key)
	m.x.initLanes(nonce)
	return newMacCore(m, 16*lanes, tagSize), OK
}

// AEADEncrypt 加密：密文写 out，标签写 tag 的前 tagSize 字节。
// ad 是附加认证数据，要先整体参与初始化，流源会被读全量后一次吸收；
// in 是明文源，内存源走一次性路径，流源按 StreamBlock 分块
func AEADEncrypt(v Variant, key, nonce []byte, ad, in *Source, out *Sink, tag *[32]byte, tagSize int) Status {
	if tag == nil {
		return ErrParam
	}
	switch v {
	case V128L:
		return seal128L(key, nonce, ad, in, out, tag, tagSize)
	case V128X2:
		return seal128X(key, nonce, ad, in, out, tag, tagSize, 2)
	case V128X4:
		return seal128X(key, nonce, ad, in, out, tag, tagSize, 4)
	case V256:
		return seal256(key, nonce, ad, in, out, tag, tagSize)
	case V256X2:
		return seal256X(key, nonce, ad, in, out, tag, tagSize, 2)
	case V256X4:
		return seal256X(key, nonce, ad, in, out, tag, tagSize, 4)
	case V256SIV:
		return sealSIV(key, nonce, ad, in, out, tag, tagSize)
	default:
		return ErrParam
	}
}

// AEADDecrypt 解密：in 是纯密文，标签单独传。
// 内存源配内存目标且不超过 InlineLimit 时整段解进输出区再验签，失败清零；
// 其余边解边写，验签失败返回 ErrAuth。回调目标已交出去的字节收不回来，由调用方丢弃
func AEADDecrypt(v Variant, key, nonce []byte, ad, in *Source, out *Sink, tag *[32]byte, tagSize int) Status {
	if tag == nil {
		return ErrParam
	}
	switch v {
	case V128L:
		return open128L(key, nonce, ad, in, out, tag, tagSize)
	case V128X2:
		return open128X(key, nonce, ad, in, out, tag, tagSize, 2)
	case V128X4:
		return open128X(key, nonce, ad, in, out, tag, tagSize, 4)
	case V256:
		return open256(key, nonce, ad, in, out, tag, tagSize)
	case V256X2:
		return open256X(key, nonce, ad, in, out, tag, tagSize, 2)
	case V256X4:
		return open256X(key, nonce, ad, in, out, tag, tagSize, 4)
	case V256SIV:
		return openSIV(key, nonce, ad, in, out, tag, tagSize)
	default:
		return ErrParam
	}
}

// MAC 算 AEGISMAC，nonce 单独传，msg 是消息源，给流源就是流式 MAC
func MAC(v Variant, key, nonce []byte, msg *Source, out *Sink, tagSize int) Status {
	var m *macCore
	var st Status
	switch v {
	case V128L:
		m, st = newMac128L(key, nonce, tagSize)
	case V128X2:
		m, st = newMac128X(key, nonce, tagSize, 2)
	case V128X4:
		m, st = newMac128X(key, nonce, tagSize, 4)
	case V256:
		m, st = newMac256(key, nonce, tagSize)
	case V256X2:
		m, st = newMac256X(key, nonce, tagSize, 2)
	case V256X4:
		m, st = newMac256X(key, nonce, tagSize, 4)
	default:
		st = ErrParam
	}
	if st != OK {
		return st
	}
	defer m.wipe()
	// 累计长度，超上限就停手
	var total uint64
	if st := srcEach(msg, func(chunk []byte) Status {
		if total += uint64(len(chunk)); total >= maxDataLen {
			return ErrParam
		}
		if _, err := m.Write(chunk); err != nil {
			return ErrParam
		}
		return OK
	}); st != OK {
		return st
	}
	var tag [MaxTagSize]byte
	w := sinkW{sink: out}
	return w.write(m.Sum(tag[:]))
}

// 编译期确认四个核心满足公共形状
var (
	_ encCore = (*stream128L)(nil)
	_ encCore = (*stream256)(nil)
	_ encCore = (*stream128X)(nil)
	_ encCore = (*stream256X)(nil)
	_ decCore = (*stream128L)(nil)
	_ decCore = (*stream256)(nil)
	_ decCore = (*stream128X)(nil)
	_ decCore = (*stream256X)(nil)
)
