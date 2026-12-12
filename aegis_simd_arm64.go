// 硬件加速入口（arm64）：AES 轮用 AESE/AESMC，其余用 NEON，
// 有 SHA-3 扩展时更新路径再走 VEOR3。
//go:build arm64 && gc && !purego

package aegis

// 一次性加解密：密文写 out（长度等于明文），16 字节标签写 tag，
// 与 amd64 版签名一致，通用层不需要为平台准备不同的输出余量
//
//go:noescape
func seal128LAsm(key *[KeySize128L]byte, nonce *[NonceSize128L]byte, out, plaintext, additionalData, tag []byte)

//go:noescape
func seal128LAsmSHA3(key *[KeySize128L]byte, nonce *[NonceSize128L]byte, out, plaintext, additionalData, tag []byte)

//go:noescape
func open128LAsm(key *[KeySize128L]byte, nonce *[NonceSize128L]byte, out, ciphertext, tag, additionalData []byte) (ok bool)

//go:noescape
func open128LAsmSHA3(key *[KeySize128L]byte, nonce *[NonceSize128L]byte, out, ciphertext, tag, additionalData []byte) (ok bool)

//go:noescape
func seal256Asm(key *[KeySize256]byte, nonce *[NonceSize256]byte, out, plaintext, additionalData, tag []byte)

//go:noescape
func seal256AsmSHA3(key *[KeySize256]byte, nonce *[NonceSize256]byte, out, plaintext, additionalData, tag []byte)

//go:noescape
func open256Asm(key *[KeySize256]byte, nonce *[NonceSize256]byte, out, ciphertext, tag, additionalData []byte) (ok bool)

//go:noescape
func open256AsmSHA3(key *[KeySize256]byte, nonce *[NonceSize256]byte, out, ciphertext, tag, additionalData []byte) (ok bool)

// 按步长连续处理整段
//
//go:noescape
func crypt128LAsm(s *State128L, dst, src []byte, laneOff, step, count, dec int)

//go:noescape
func crypt256Asm(s *State256, dst, src []byte, laneOff, step, count, dec int)

// 单块状态更新
//
//go:noescape
func update128LAsm(s *State128L, m *[BlockSize128L]byte)

//go:noescape
func update256Asm(s *State256, m *[BlockSize256]byte)

// haveSHA3 表示 CPU 有 ARMv8.2 SHA-3 扩展，汇编里直接读这个变量选 VEOR3 版本
var haveSHA3 bool

// init 检测 CPU 特性并装配入口，不支持时全部保持 nil
func init() {
	if pureGoForced() {
		return
	}
	aes, sha3 := cpuFeatures()
	if !aes {
		return
	}
	haveSHA3 = sha3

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

	// 有 SHA-3 扩展就用 VEOR3 合并三路异或，否则走纯 NEON
	seal128L, open128L := seal128LAsm, open128LAsm
	seal256, open256 := seal256Asm, open256Asm
	if sha3 {
		seal128L, open128L = seal128LAsmSHA3, open128LAsmSHA3
		seal256, open256 = seal256AsmSHA3, open256AsmSHA3
	}
	hwSeal128LTag = func(key [KeySize128L]byte, nonce [NonceSize128L]byte, out, plaintext, additionalData, tag []byte) {
		seal128L(&key, &nonce, out, plaintext, additionalData, tag)
	}
	hwOpen128L = func(key [KeySize128L]byte, nonce [NonceSize128L]byte, out, ct, tag, additionalData []byte) bool {
		return open128L(&key, &nonce, out, ct, tag, additionalData)
	}
	hwSeal256Tag = func(key [KeySize256]byte, nonce [NonceSize256]byte, out, plaintext, additionalData, tag []byte) {
		seal256(&key, &nonce, out, plaintext, additionalData, tag)
	}
	hwOpen256 = func(key [KeySize256]byte, nonce [NonceSize256]byte, out, ct, tag, additionalData []byte) bool {
		return open256(&key, &nonce, out, ct, tag, additionalData)
	}

	if sha3 {
		hwBackend = "arm64/aes-neon+sha3"
	} else {
		hwBackend = "arm64/aes-neon"
	}
}
