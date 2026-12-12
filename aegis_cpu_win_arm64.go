// arm64 的 CPU 特性探测（windows），不依赖第三方包
//go:build arm64 && gc && !purego && windows

package aegis

import "syscall"

// pfARMv8CryptoInstructionsAvailable 是 IsProcessorFeaturePresent 的
// PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE 编号，覆盖 AES、SHA-1、SHA-256
const pfARMv8CryptoInstructionsAvailable = 30

var (
	kernel32                      = syscall.NewLazyDLL("kernel32.dll")
	procIsProcessorFeaturePresent = kernel32.NewProc("IsProcessorFeaturePresent")
)

// cpuFeatures 探测 AES 与 SHA-3 扩展。
// Win32 没有 SHA-3 的 PF 编号，SHA-3 一律按不支持处理，
// 只是放弃 VEOR3 合并优化，功能不受影响
func cpuFeatures() (aes, sha3 bool) {
	r, _, _ := procIsProcessorFeaturePresent.Call(pfARMv8CryptoInstructionsAvailable)
	return r != 0, false
}
