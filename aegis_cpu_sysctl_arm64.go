// arm64 的 CPU 特性探测（darwin / ios），不依赖第三方包
//go:build arm64 && gc && !purego && (darwin || ios)

package aegis

import (
	"strings"
	"syscall"
)

// sysctlFeature 读 hw.optional.arm.FEAT_* 开关，返回 "1" 表示 CPU 实现了该扩展。
// 键不存在或读取失败都按不支持处理：宁可退回 NEON 版本，也不执行不存在的指令
func sysctlFeature(name string) bool {
	v, err := syscall.Sysctl(name)
	if err != nil {
		return false
	}
	return strings.TrimSpace(v) == "1"
}

// cpuFeatures 探测 AES 与 SHA-3 扩展
func cpuFeatures() (aes, sha3 bool) {
	return sysctlFeature("hw.optional.arm.FEAT_AES"),
		sysctlFeature("hw.optional.arm.FEAT_SHA3")
}
