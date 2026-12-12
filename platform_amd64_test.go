// amd64 硬件路径的专项测试：CPUID 结论与实际装配一致。
//go:build amd64 && gc && !purego

package aegis

import "testing"

// TestAmd64CPUFeaturesAgrees CPUID 说支持就必须装配上，反之亦然。
func TestAmd64CPUFeaturesAgrees(t *testing.T) {
	if installed := Backend() != "scalar"; installed != cpuSupportsAES() {
		t.Fatalf("cpuSupportsAES()=%v，但 Backend()=%q", cpuSupportsAES(), Backend())
	}
}
