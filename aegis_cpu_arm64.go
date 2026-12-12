// arm64 上没有可靠探测手段的系统：一律按不支持处理，走标量路径。
// darwin/ios 见 aegis_cpu_sysctl_arm64.go，linux/android 见 aegis_cpu_auxv_arm64.go，
// windows 见 aegis_cpu_win_arm64.go
//go:build arm64 && gc && !purego && !linux && !android && !darwin && !ios && !windows

package aegis

// cpuFeatures 在无法安全探测的系统上返回不支持
func cpuFeatures() (aes, sha3 bool) {
	return false, false
}
