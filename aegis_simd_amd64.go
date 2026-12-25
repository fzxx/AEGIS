// 硬件加速入口（amd64），汇编实现在 aegis_simd_amd64.s（AES-NI）、
// aegis_simd_amd64_vaes.s（VAES）与 aegis_simd_amd64_avx512.s（AVX-512 VAES）。
//go:build amd64 && gc && !purego

package aegis

//go:noescape
func cpuSupportsAES() bool

//go:noescape
func cpuSupportsVAES() bool

//go:noescape
func cpuSupportsAVX512VAES() bool

// VAES 256 位路径的 AEGIS-128L 连续块入口，语义同 crypt128LAsm 的 step=块长情形
//
//go:noescape
func crypt128LVaesAsm(s *State128L, dst, src []byte, count, dec int)

// AVX-512 四路拼轮的 128L 单实例入口。实测比 256 位 VAES 入口慢，
// 默认派发不装配它；保留实现与测试，供后续改进后再接上。
//
//go:noescape
func crypt128LVaes512Asm(s *State128L, dst, src []byte, count, dec int)

// X 系列两 lane 并进 256 位的 VAES 入口：s 指向同一对相邻 lane
//
//go:noescape
func crypt128XPairVaesAsm(s *State128L, dst, src []byte, laneOff, step, count, dec int)

//go:noescape
func crypt256XPairVaesAsm(s *State256, dst, src []byte, laneOff, step, count, dec int)

// AVX-512 四 lane 并进 512 位的 VAES 入口：s 指向 4 个 lane 的起始
//
//go:noescape
func crypt128X4Vaes512Asm(s *State128L, dst, src []byte, count, dec int)

//go:noescape
func crypt256X4Vaes512Asm(s *State256, dst, src []byte, count, dec int)

// VAES 吸收入口：128L 单实例连续 32 字节块；X 系列按两 lane / 四 lane 宽度
//
//go:noescape
func absorb128LVaesAsm(s *State128L, src []byte, count int)

//go:noescape
func absorb128XPairVaesAsm(s *State128L, src []byte, laneOff, step, count int)

//go:noescape
func absorb256XPairVaesAsm(s *State256, src []byte, laneOff, step, count int)

//go:noescape
func absorb128X4Vaes512Asm(s *State128L, src []byte, count int)

//go:noescape
func absorb256X4Vaes512Asm(s *State256, src []byte, count int)

//go:noescape
func seal128LAsm(key *[KeySize128L]byte, nonce *[NonceSize128L]byte, out, plaintext, additionalData, tag []byte)

//go:noescape
func open128LAsm(key *[KeySize128L]byte, nonce *[NonceSize128L]byte, out, ciphertext, tag, additionalData []byte) (ok bool)

//go:noescape
func seal256Asm(key *[KeySize256]byte, nonce *[NonceSize256]byte, out, plaintext, additionalData, tag []byte)

//go:noescape
func open256Asm(key *[KeySize256]byte, nonce *[NonceSize256]byte, out, ciphertext, tag, additionalData []byte) (ok bool)

// 单块状态更新，流式、32 字节标签和 X 系列 lane 都用它
//
//go:noescape
func update128LAsm(s *State128L, m *[BlockSize128L]byte)

//go:noescape
func update256Asm(s *State256, m *[BlockSize256]byte)

// 按步长连续处理整段
//
//go:noescape
func crypt128LAsm(s *State128L, dst, src []byte, laneOff, step, count, dec int)

//go:noescape
func crypt256Asm(s *State256, dst, src []byte, laneOff, step, count, dec int)

// 整段吸收，只更新状态不产生输出
//
//go:noescape
func absorb128LAsm(s *State128L, src []byte, laneOff, step, count int)

//go:noescape
func absorb256Asm(s *State256, src []byte, laneOff, step, count int)

// 每轮更新前先异或 lane 上下文块，供 X 系列的 lane 初始化
//
//go:noescape
func absorbCtx128LAsm(s *State128L, m0, m1, ctx Uint128, count int)

//go:noescape
func absorbCtx256Asm(s *State256, src []byte, laneOff, step, count int, ctxHi, ctxLo uint64)

// init 检测 CPU 特性并装配入口，不支持时全部保持 nil
func init() {
	if pureGoForced() {
		return
	}
	if !cpuSupportsAES() {
		return
	}
	// Uint128 得先拼成汇编要的 32/16 字节块。
	// 汇编入口是 noescape 的直接调用，栈上缓冲不会外泄
	hwUpdate128L = func(s *State128L, m0, m1 Uint128) {
		var block [BlockSize128L]byte
		PutUint128(block[0:16], m0)
		PutUint128(block[16:32], m1)
		update128LAsm(s, &block)
	}
	hwUpdate256 = func(s *State256, m Uint128) {
		var block [BlockSize256]byte
		PutUint128(block[:], m)
		update256Asm(s, &block)
	}
	hwCrypt128L = crypt128LAsm
	hwCrypt256 = crypt256Asm
	hwAbsorb128L = absorb128LAsm
	hwAbsorb256 = absorb256Asm
	hwInitLane128 = absorbCtx128LAsm
	hwInitLane256 = initLane256Asm

	// 只铺一个消息块，步长传 0 让汇编循环复用同一块
	hwAbsorbN128L = func(s *State128L, m0, m1 Uint128, count int) {
		var block [BlockSize128L]byte
		PutUint128(block[0:16], m0)
		PutUint128(block[16:32], m1)
		absorb128LAsm(s, block[:], 0, 0, count)
	}
	hwAbsorbN256 = func(s *State256, m Uint128, count int) {
		var block [BlockSize256]byte
		PutUint128(block[:], m)
		absorb256Asm(s, block[:], 0, 0, count)
	}

	// 密文写 out（长度等于明文），16 字节标签写 tag，输出区不用留余量
	hwSeal128LTag = func(key [KeySize128L]byte, nonce [NonceSize128L]byte, out, plaintext, additionalData, tag []byte) {
		seal128LAsm(&key, &nonce, out, plaintext, additionalData, tag)
	}

	// 验证并解密 ct（不含标签），tag 是 16 字节标签，失败返回 false
	hwOpen128L = func(key [KeySize128L]byte, nonce [NonceSize128L]byte, out, ct, tag, additionalData []byte) bool {
		return open128LAsm(&key, &nonce, out, ct, tag, additionalData)
	}

	// AEGIS-256 的两个入口
	hwSeal256Tag = func(key [KeySize256]byte, nonce [NonceSize256]byte, out, plaintext, additionalData, tag []byte) {
		seal256Asm(&key, &nonce, out, plaintext, additionalData, tag)
	}

	hwOpen256 = func(key [KeySize256]byte, nonce [NonceSize256]byte, out, ct, tag, additionalData []byte) bool {
		return open256Asm(&key, &nonce, out, ct, tag, additionalData)
	}

	hwBackend = "amd64/aes-ni"
	if cpuSupportsVAES() {
		hwCrypt128LVaes = crypt128LVaesAsm
		hwCrypt128XPairVaes = crypt128XPairVaesAsm
		hwCrypt256XPairVaes = crypt256XPairVaesAsm
		hwAbsorb128LVaes = absorb128LVaesAsm
		hwAbsorb128XPairVaes = absorb128XPairVaesAsm
		hwAbsorb256XPairVaes = absorb256XPairVaesAsm
		hwBackend = "amd64/aes-ni+vaes"
		if cpuSupportsAVX512VAES() {
			hwCrypt128X4Vaes512 = crypt128X4Vaes512Asm
			hwCrypt256X4Vaes512 = crypt256X4Vaes512Asm
			hwAbsorb128X4Vaes512 = absorb128X4Vaes512Asm
			hwAbsorb256X4Vaes512 = absorb256X4Vaes512Asm
			hwBackend = "amd64/aes-ni+vaes+avx512"
		}
	}
}

// initLane256Asm 一次做完 256X 单个 lane 的 16 轮初始化。
// 汇编要的 16 个消息块按 k0、k1、k0^n0、k1^n1 循环铺开，
// 这份布局只在这里出现，通用层看不到
func initLane256Asm(s *State256, msgs [4]Uint128, ctx Uint128) {
	var blocks [16 * BlockSize256]byte
	for i := 0; i < 16; i++ {
		PutUint128(blocks[i*BlockSize256:], msgs[i&3])
	}
	absorbCtx256Asm(s, blocks[:], 0, BlockSize256, 16, ctx.Hi, ctx.Lo)
}
