// amd64 硬件路径的专项测试：CPUID 结论与实际装配一致。
//go:build amd64 && gc && !purego

package aegis

import (
	"math/rand"
	"testing"
)

// TestAmd64CPUFeaturesAgrees CPUID 说支持就必须装配上，反之亦然。
func TestAmd64CPUFeaturesAgrees(t *testing.T) {
	if installed := Backend() != "scalar"; installed != cpuSupportsAES() {
		t.Fatalf("cpuSupportsAES()=%v，但 Backend()=%q", cpuSupportsAES(), Backend())
	}
}

// TestAmd64VAESHookAgrees VAES 入口只在 cpuSupportsVAES() 为真时装配。
func TestAmd64VAESHookAgrees(t *testing.T) {
	if got := hwCrypt128LVaes != nil; got != cpuSupportsVAES() {
		t.Fatalf("cpuSupportsVAES()=%v，但 hwCrypt128LVaes 装配=%v", cpuSupportsVAES(), got)
	}
}

// TestAmd64VAESMatchesAESNI VAES 连续块入口与 XMM 实现逐字节一致（密文与结束状态）。
func TestAmd64VAESMatchesAESNI(t *testing.T) {
	if !cpuSupportsVAES() {
		t.Skip("CPU 不支持 VAES")
	}
	r := rand.New(rand.NewSource(1))
	for _, n := range []int{0, 1, 2, 7, 17, 33} {
		key := make([]byte, KeySize128L)
		nonce := make([]byte, NonceSize128L)
		r.Read(key)
		r.Read(nonce)
		src := make([]byte, 32*n)
		r.Read(src)
		for _, dec := range []int{0, 1} {
			a := Init128L(key, nonce)
			b := Init128L(key, nonce)
			da := make([]byte, len(src))
			db := make([]byte, len(src))
			crypt128LAsm(&a, da, src, 0, 32, n, dec)
			crypt128LVaesAsm(&b, db, src, n, dec)
			if string(da) != string(db) {
				t.Fatalf("n=%d dec=%d 输出不一致", n, dec)
			}
			if a != b {
				t.Fatalf("n=%d dec=%d 状态不一致", n, dec)
			}
		}
	}
}

// TestAmd64VAESAbsorbMatchesAESNI VAES 吸收入口与 AES-NI 逐 lane 吸收一致。
func TestAmd64VAESAbsorbMatchesAESNI(t *testing.T) {
	if !cpuSupportsVAES() {
		t.Skip("CPU 不支持 VAES")
	}
	r := rand.New(rand.NewSource(2))
	const blocks = 7

	key := make([]byte, KeySize128L)
	nonce := make([]byte, NonceSize128L)
	r.Read(key)
	r.Read(nonce)
	src := make([]byte, BlockSize128L*blocks)
	r.Read(src)
	a := Init128L(key, nonce)
	b := a
	absorb128LAsm(&a, src, 0, BlockSize128L, blocks)
	absorb128LVaesAsm(&b, src, blocks)
	if a != b {
		t.Fatal("128L VAES 吸收状态不一致")
	}

	for _, lanes := range []int{2, 4} {
		step := 32 * lanes
		data := make([]byte, step*blocks)
		r.Read(data)
		k := make([]byte, KeySize128L)
		n := make([]byte, NonceSize128L)
		r.Read(k)
		r.Read(n)
		var base, got [4]State128L
		for j := 0; j < lanes; j++ {
			base[j] = Init128LX(k, n, byte(j), byte(lanes))
			got[j] = base[j]
		}
		for j := 0; j < lanes; j++ {
			absorb128LAsm(&base[j], data, j*16, step, blocks)
		}
		for j := 0; j < lanes; j += 2 {
			absorb128XPairVaesAsm(&got[j], data, j*16, step, blocks)
		}
		if base != got {
			t.Fatalf("128X%d VAES 吸收状态不一致", lanes)
		}
	}
	for _, lanes := range []int{2, 4} {
		step := 16 * lanes
		data := make([]byte, step*blocks)
		r.Read(data)
		k := make([]byte, KeySize256)
		n := make([]byte, NonceSize256)
		r.Read(k)
		r.Read(n)
		var base, got [4]State256
		for j := 0; j < lanes; j++ {
			base[j] = Init256X(k, n, byte(j), byte(lanes))
			got[j] = base[j]
		}
		for j := 0; j < lanes; j++ {
			absorb256Asm(&base[j], data, j*16, step, blocks)
		}
		for j := 0; j < lanes; j += 2 {
			absorb256XPairVaesAsm(&got[j], data, j*16, step, blocks)
		}
		if base != got {
			t.Fatalf("256X%d VAES 吸收状态不一致", lanes)
		}
	}
}

// TestAmd64VAESXHookAgrees X 系列的两 lane VAES 入口随 VAES 装配，AVX-512 入口随 AVX-512 装配。
func TestAmd64VAESXHookAgrees(t *testing.T) {
	if got := hwCrypt128XPairVaes != nil; got != cpuSupportsVAES() {
		t.Fatalf("cpuSupportsVAES()=%v，但 hwCrypt128XPairVaes 装配=%v", cpuSupportsVAES(), got)
	}
	if got := hwCrypt256XPairVaes != nil; got != cpuSupportsVAES() {
		t.Fatalf("cpuSupportsVAES()=%v，但 hwCrypt256XPairVaes 装配=%v", cpuSupportsVAES(), got)
	}
	if got := hwCrypt128X4Vaes512 != nil; got != cpuSupportsAVX512VAES() {
		t.Fatalf("cpuSupportsAVX512VAES()=%v，但 hwCrypt128X4Vaes512 装配=%v", cpuSupportsAVX512VAES(), got)
	}
	if got := hwCrypt256X4Vaes512 != nil; got != cpuSupportsAVX512VAES() {
		t.Fatalf("cpuSupportsAVX512VAES()=%v，但 hwCrypt256X4Vaes512 装配=%v", cpuSupportsAVX512VAES(), got)
	}
	if got := hwAbsorb128LVaes != nil; got != cpuSupportsVAES() {
		t.Fatalf("cpuSupportsVAES()=%v，但 hwAbsorb128LVaes 装配=%v", cpuSupportsVAES(), got)
	}
	if got := hwAbsorb128XPairVaes != nil; got != cpuSupportsVAES() {
		t.Fatalf("cpuSupportsVAES()=%v，但 hwAbsorb128XPairVaes 装配=%v", cpuSupportsVAES(), got)
	}
	if got := hwAbsorb256XPairVaes != nil; got != cpuSupportsVAES() {
		t.Fatalf("cpuSupportsVAES()=%v，但 hwAbsorb256XPairVaes 装配=%v", cpuSupportsVAES(), got)
	}
	if got := hwAbsorb128X4Vaes512 != nil; got != cpuSupportsAVX512VAES() {
		t.Fatalf("cpuSupportsAVX512VAES()=%v，但 hwAbsorb128X4Vaes512 装配=%v", cpuSupportsAVX512VAES(), got)
	}
	if got := hwAbsorb256X4Vaes512 != nil; got != cpuSupportsAVX512VAES() {
		t.Fatalf("cpuSupportsAVX512VAES()=%v，但 hwAbsorb256X4Vaes512 装配=%v", cpuSupportsAVX512VAES(), got)
	}
}

// TestAmd64VAESXPairMatchesAESNI 两 lane 打包的 VAES 入口与逐 lane 的 XMM 实现一致。
func TestAmd64VAESXPairMatchesAESNI(t *testing.T) {
	if !cpuSupportsVAES() {
		t.Skip("CPU 不支持 VAES")
	}
	r := rand.New(rand.NewSource(3))
	const blocks = 9
	for _, lanes := range []int{2, 4} {
		key := make([]byte, KeySize128L)
		nonce := make([]byte, NonceSize128L)
		r.Read(key)
		r.Read(nonce)
		step := 32 * lanes
		src := make([]byte, step*blocks)
		r.Read(src)
		for _, dec := range []int{0, 1} {
			var base, got [4]State128L
			for j := 0; j < lanes; j++ {
				base[j] = Init128LX(key, nonce, byte(j), byte(lanes))
				got[j] = base[j]
			}
			da := make([]byte, len(src))
			dg := make([]byte, len(src))
			for j := 0; j < lanes; j++ {
				crypt128LAsm(&base[j], da, src, j*16, step, blocks, dec)
			}
			for j := 0; j < lanes; j += 2 {
				crypt128XPairVaesAsm(&got[j], dg, src, j*16, step, blocks, dec)
			}
			if string(da) != string(dg) {
				t.Fatalf("128X%d dec=%d 输出不一致", lanes, dec)
			}
			if base != got {
				t.Fatalf("128X%d dec=%d 状态不一致", lanes, dec)
			}
		}
	}
	for _, lanes := range []int{2, 4} {
		key := make([]byte, KeySize256)
		nonce := make([]byte, NonceSize256)
		r.Read(key)
		r.Read(nonce)
		step := 16 * lanes
		src := make([]byte, step*blocks)
		r.Read(src)
		for _, dec := range []int{0, 1} {
			var base, got [4]State256
			for j := 0; j < lanes; j++ {
				base[j] = Init256X(key, nonce, byte(j), byte(lanes))
				got[j] = base[j]
			}
			da := make([]byte, len(src))
			dg := make([]byte, len(src))
			for j := 0; j < lanes; j++ {
				crypt256Asm(&base[j], da, src, j*16, step, blocks, dec)
			}
			for j := 0; j < lanes; j += 2 {
				crypt256XPairVaesAsm(&got[j], dg, src, j*16, step, blocks, dec)
			}
			if string(da) != string(dg) {
				t.Fatalf("256X%d dec=%d 输出不一致", lanes, dec)
			}
			if base != got {
				t.Fatalf("256X%d dec=%d 状态不一致", lanes, dec)
			}
		}
	}
}

// TestAmd64AVX512MatchesAESNI AVX-512 四 lane 入口与逐 lane 的 XMM 实现一致；没有 AVX-512 时跳过。
func TestAmd64AVX512MatchesAESNI(t *testing.T) {
	if !cpuSupportsAVX512VAES() {
		t.Skip("CPU 不支持 AVX-512 VAES")
	}
	r := rand.New(rand.NewSource(4))
	const blocks = 5

	// 单实例 128L 的 512 位四路拼轮
	skey := make([]byte, KeySize128L)
	snonce := make([]byte, NonceSize128L)
	r.Read(skey)
	r.Read(snonce)
	ssrc := make([]byte, 32*blocks)
	r.Read(ssrc)
	for _, dec := range []int{0, 1} {
		a := Init128L(skey, snonce)
		b := Init128L(skey, snonce)
		da := make([]byte, len(ssrc))
		db := make([]byte, len(ssrc))
		crypt128LAsm(&a, da, ssrc, 0, 32, blocks, dec)
		crypt128LVaes512Asm(&b, db, ssrc, blocks, dec)
		if string(da) != string(db) || a != b {
			t.Fatalf("128L AVX-512 dec=%d 不一致", dec)
		}
	}

	key := make([]byte, KeySize128L)
	nonce := make([]byte, NonceSize128L)
	r.Read(key)
	r.Read(nonce)
	src := make([]byte, 128*blocks)
	r.Read(src)
	for _, dec := range []int{0, 1} {
		var base, got [4]State128L
		for j := 0; j < 4; j++ {
			base[j] = Init128LX(key, nonce, byte(j), 4)
			got[j] = base[j]
		}
		da := make([]byte, len(src))
		dg := make([]byte, len(src))
		for j := 0; j < 4; j++ {
			crypt128LAsm(&base[j], da, src, j*16, 128, blocks, dec)
		}
		crypt128X4Vaes512Asm(&got[0], dg, src, blocks, dec)
		if string(da) != string(dg) || base != got {
			t.Fatalf("128X4 AVX-512 dec=%d 不一致", dec)
		}
	}
	key = make([]byte, KeySize256)
	nonce = make([]byte, NonceSize256)
	r.Read(key)
	r.Read(nonce)
	src = make([]byte, 64*blocks)
	r.Read(src)
	for _, dec := range []int{0, 1} {
		var base, got [4]State256
		for j := 0; j < 4; j++ {
			base[j] = Init256X(key, nonce, byte(j), 4)
			got[j] = base[j]
		}
		da := make([]byte, len(src))
		dg := make([]byte, len(src))
		for j := 0; j < 4; j++ {
			crypt256Asm(&base[j], da, src, j*16, 64, blocks, dec)
		}
		crypt256X4Vaes512Asm(&got[0], dg, src, blocks, dec)
		if string(da) != string(dg) || base != got {
			t.Fatalf("256X4 AVX-512 dec=%d 不一致", dec)
		}
	}
}

// TestAmd64AVX512AbsorbMatchesAESNI AVX-512 四 lane 吸收入口与逐 lane 的 XMM 实现一致。
func TestAmd64AVX512AbsorbMatchesAESNI(t *testing.T) {
	if !cpuSupportsAVX512VAES() {
		t.Skip("CPU 不支持 AVX-512 VAES")
	}
	r := rand.New(rand.NewSource(5))
	const blocks = 5

	key := make([]byte, KeySize128L)
	nonce := make([]byte, NonceSize128L)
	r.Read(key)
	r.Read(nonce)
	src := make([]byte, 128*blocks)
	r.Read(src)
	var base128, got128 [4]State128L
	for j := 0; j < 4; j++ {
		base128[j] = Init128LX(key, nonce, byte(j), 4)
		got128[j] = base128[j]
	}
	for j := 0; j < 4; j++ {
		absorb128LAsm(&base128[j], src, j*16, 128, blocks)
	}
	absorb128X4Vaes512Asm(&got128[0], src, blocks)
	if base128 != got128 {
		t.Fatal("128X4 AVX-512 吸收状态不一致")
	}

	key = make([]byte, KeySize256)
	nonce = make([]byte, NonceSize256)
	r.Read(key)
	r.Read(nonce)
	src = make([]byte, 64*blocks)
	r.Read(src)
	var base256, got256 [4]State256
	for j := 0; j < 4; j++ {
		base256[j] = Init256X(key, nonce, byte(j), 4)
		got256[j] = base256[j]
	}
	for j := 0; j < 4; j++ {
		absorb256Asm(&base256[j], src, j*16, 64, blocks)
	}
	absorb256X4Vaes512Asm(&got256[0], src, blocks)
	if base256 != got256 {
		t.Fatal("256X4 AVX-512 吸收状态不一致")
	}
}
