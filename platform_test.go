// 平台能力自检：后端名称与实际装配的硬件入口必须一致。
// 这层检查专门盯探测/装配脱节——比如探测说支持、init 却没装上，
// 或者反过来装了入口但后端名仍是 scalar。
package aegis

import "testing"

// hookState 汇总全部硬件入口的装配情况。
// 用 bool 而不是 any：nil 函数装进接口后不是 nil，判不出来
func hookState() map[string]bool {
	return map[string]bool{
		"hwSeal128LTag":        hwSeal128LTag != nil,
		"hwSeal256Tag":         hwSeal256Tag != nil,
		"hwOpen128L":           hwOpen128L != nil,
		"hwOpen256":            hwOpen256 != nil,
		"hwUpdate128L":         hwUpdate128L != nil,
		"hwUpdate256":          hwUpdate256 != nil,
		"hwCrypt128L":          hwCrypt128L != nil,
		"hwCrypt256":           hwCrypt256 != nil,
		"hwCrypt128LVaes":      hwCrypt128LVaes != nil,
		"hwCrypt128XPairVaes":  hwCrypt128XPairVaes != nil,
		"hwCrypt256XPairVaes":  hwCrypt256XPairVaes != nil,
		"hwCrypt128X4Vaes512":  hwCrypt128X4Vaes512 != nil,
		"hwCrypt256X4Vaes512":  hwCrypt256X4Vaes512 != nil,
		"hwAbsorb128L":         hwAbsorb128L != nil,
		"hwAbsorb256":          hwAbsorb256 != nil,
		"hwAbsorb128LVaes":     hwAbsorb128LVaes != nil,
		"hwAbsorb128XPairVaes": hwAbsorb128XPairVaes != nil,
		"hwAbsorb256XPairVaes": hwAbsorb256XPairVaes != nil,
		"hwAbsorb128X4Vaes512": hwAbsorb128X4Vaes512 != nil,
		"hwAbsorb256X4Vaes512": hwAbsorb256X4Vaes512 != nil,
		"hwAbsorbN128L":        hwAbsorbN128L != nil,
		"hwAbsorbN256":         hwAbsorbN256 != nil,
		"hwInitLane128":        hwInitLane128 != nil,
		"hwInitLane256":        hwInitLane256 != nil,
	}
}

// TestBackendMatchesHooks 校验后端名与钩子状态互相对应。
func TestBackendMatchesHooks(t *testing.T) {
	hooks := hookState()

	if Backend() == "scalar" {
		for name, installed := range hooks {
			if installed {
				t.Errorf("后端是 scalar，但 %s 已装配", name)
			}
		}
		return
	}

	// 非 scalar 时，这些是每条消息都要用到的入口，缺一个就跑不起来
	required := []string{
		"hwSeal128LTag", "hwSeal256Tag", "hwOpen128L", "hwOpen256",
		"hwUpdate128L", "hwUpdate256", "hwCrypt128L", "hwCrypt256",
	}
	for _, name := range required {
		if !hooks[name] {
			t.Errorf("后端 %q 缺少入口 %s", Backend(), name)
		}
	}
}

// TestBackendNameStable 保证后端名只在装配成功时被改写，
// 空串会让 CLI 的诊断输出失去意义。
func TestBackendNameStable(t *testing.T) {
	if Backend() == "" {
		t.Fatal("Backend() 返回空串")
	}
}
