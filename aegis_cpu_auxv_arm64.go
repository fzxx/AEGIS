// arm64 的 CPU 特性探测（linux / android），不依赖第三方包
//go:build arm64 && gc && !purego && (linux || android)

package aegis

import (
	"encoding/binary"
	"os"
	"strings"
)

// auxvHWCAP 是 auxv 里 AT_HWCAP 的类型编号
const auxvHWCAP = 16

// HWCAP 位：bit3 是 AES 扩展，bit17 是 SHA-3 扩展
const (
	hwcapAES  = 1 << 3
	hwcapSHA3 = 1 << 17
)

// cpuFeatures 先读 auxv 的 HWCAP；读不到时退回 /proc/cpuinfo，
// 两级都失败才按不支持处理
func cpuFeatures() (aes, sha3 bool) {
	if aes, sha3, ok := hwcapFeatures(); ok {
		return aes, sha3
	}
	return cpuinfoFeatures()
}

// hwcapFeatures 读 /proc/self/auxv 的 AT_HWCAP 解析 AES、SHA-3 位
func hwcapFeatures() (aes, sha3, ok bool) {
	data, err := os.ReadFile("/proc/self/auxv")
	if err != nil {
		return false, false, false
	}
	// auxv 是「类型, 值」的机器字对，arm64 上都是 8 字节小端
	for i := 0; i+16 <= len(data); i += 16 {
		if binary.LittleEndian.Uint64(data[i:]) != auxvHWCAP {
			continue
		}
		hw := binary.LittleEndian.Uint64(data[i+8:])
		return hw&hwcapAES != 0, hw&hwcapSHA3 != 0, true
	}
	return false, false, false
}

// cpuinfoFeatures 是 auxv 不可用时的备用来源：
// /proc/cpuinfo 的 Features 行里出现 aes / sha3 关键字即视为支持
func cpuinfoFeatures() (aes, sha3 bool) {
	data, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return false, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "Features") {
			continue
		}
		for _, f := range strings.Fields(line) {
			switch f {
			case "aes":
				aes = true
			case "sha3":
				sha3 = true
			}
		}
		break
	}
	return aes, sha3
}
