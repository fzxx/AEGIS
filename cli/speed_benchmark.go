// AEGIS 各变体加解密与 MAC 测速：固定时长循环统计吞吐量。
package main

import (
	"flag"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/fzxx/AEGIS"
)

// benchSizes 默认测速的明文长度集合：100K、1MB、10MB、100MB。
var benchSizes = []int{100 * 1024, 1024 * 1024, 10 * 1024 * 1024, 100 * 1024 * 1024}

// benchMemLimit 是单档测速允许的解密峰值内存上限。
const benchMemLimit = 128 * 1024 * 1024

// benchPrint 输出一行结果，label 左侧对齐（中文按 2 列宽计）。
func benchPrint(label, result string) {
	w := 0
	for _, r := range label {
		if r >= 0x80 {
			w += 2
		} else {
			w++
		}
	}
	fmt.Print(label)
	for w < 30 {
		fmt.Print(" ")
		w++
	}
	fmt.Printf(": %s\n", result)
}

// benchRun 对单变体执行加密、解密与 MAC 测速，返回是否全部成功。
// 标签长度与 MAC 段按变体能力表取；解密峰值内存超过 benchMemLimit 的档位放弃，
// 免得测速自身把内存吃满。
func benchRun(v variantInfo, sizes []int, duration time.Duration) bool {
	keyLen := aegis.KeySize(v.V)
	nonceLen := aegis.NonceSize(v.V)
	key := randBytes(keyLen)
	nonce := randBytes(nonceLen)
	tagSize := v.Tags[0]
	trimmed := make([]int, 0, len(sizes))
	for _, s := range sizes {
		if s*v.Peak <= benchMemLimit {
			trimmed = append(trimmed, s)
		}
	}
	sizes = trimmed

	fmt.Println(v.Name + " 测速")
	fmt.Println("=====================================================")

	// 加密测速：预分配缓冲原地复用，避免循环内反复分配大块内存。
	for _, size := range sizes {
		msg := randBytes(size)
		ct := make([]byte, size)
		var tag [aegis.MaxTagSize]byte
		start := time.Now()
		var ops int64
		for time.Since(start) < duration {
			if st := aegis.AEADEncrypt(v.V, key, nonce, nil, vs(msg), &aegis.Sink{Data: ct}, &tag, tagSize); st != aegis.OK {
				fmt.Printf("%s 加密失败: st=%v\n", v.Name, st)
				return false
			}
			ops++
		}
		secs := time.Since(start).Seconds()
		benchPrint(fmt.Sprintf("%d 字节 AEAD加密", size),
			fmt.Sprintf("%d 次, %.2f MB/s", ops, float64(ops*int64(size))/(1024*1024)/secs))
	}

	// 解密测速：先加密得到合法密文，循环内解密并校验。
	for _, size := range sizes {
		msg := randBytes(size)
		ct := make([]byte, size)
		var tag [aegis.MaxTagSize]byte
		if st := aegis.AEADEncrypt(v.V, key, nonce, nil, vs(msg), &aegis.Sink{Data: ct}, &tag, tagSize); st != aegis.OK {
			fmt.Printf("%s 预加密失败: st=%v\n", v.Name, st)
			return false
		}
		pt := make([]byte, size)
		start := time.Now()
		var ops int64
		for time.Since(start) < duration {
			if st := aegis.AEADDecrypt(v.V, key, nonce, nil, vs(ct), &aegis.Sink{Data: pt}, &tag, tagSize); st != aegis.OK {
				fmt.Printf("%s 解密失败: st=%v\n", v.Name, st)
				return false
			}
			ops++
		}
		secs := time.Since(start).Seconds()
		benchPrint(fmt.Sprintf("%d 字节 AEAD解密", size),
			fmt.Sprintf("%d 次, %.2f MB/s", ops, float64(ops*int64(size))/(1024*1024)/secs))
	}

	// MAC 测速：对同一消息反复计算标签，不提供 MAC 原语的变体跳过。
	if v.MAC {
		for _, size := range sizes {
			msg := randBytes(size)
			macTag := make([]byte, tagSize)
			start := time.Now()
			var ops int64
			for time.Since(start) < duration {
				if st := aegis.MAC(v.V, key, nonce, vs(msg), &aegis.Sink{Data: macTag}, tagSize); st != aegis.OK {
					fmt.Printf("%s MAC 失败: st=%v\n", v.Name, st)
					return false
				}
				ops++
			}
			secs := time.Since(start).Seconds()
			benchPrint(fmt.Sprintf("%d 字节 MAC", size),
				fmt.Sprintf("%d 次, %.2f MB/s", ops, float64(ops*int64(size))/(1024*1024)/secs))
		}
	}

	fmt.Println()
	return true
}

// cmdBench 对七个变体逐一测速，sizes 为逗号分隔的字节数（空串用默认值）。
func cmdBench(sizesArg string, duration time.Duration) error {
	// 时长为 0 或负数时循环一次都不跑，吞吐量会除出 NaN，先挡掉。
	if duration <= 0 {
		return fmt.Errorf("测速时长必须大于 0: %v", duration)
	}
	sizes := benchSizes
	if strings.TrimSpace(sizesArg) != "" {
		sizes = nil
		for _, s := range strings.Split(sizesArg, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(s))
			if err != nil || n < 0 {
				return fmt.Errorf("非法的测速长度: %s", s)
			}
			sizes = append(sizes, n)
		}
	}
	fmt.Printf("AEGIS 七变体测速（每项 %v）\n", duration)
	fmt.Println()
	for _, v := range variants {
		if !benchRun(v, sizes, duration) {
			return fmt.Errorf("%s 测速失败", v.Name)
		}
	}
	return nil
}

// benchFlags 注册测速命令行参数。
func benchFlags() (*bool, *string, *time.Duration) {
	bench := flag.Bool("bench", false, "七变体加解密与 MAC 测速")
	sizes := flag.String("bench-sizes", "", "测速明文长度集合，逗号分隔字节数（默认 100K,1M,10M,100M）")
	duration := flag.Duration("bench-time", 2*time.Second, "每项测速时长")
	return bench, sizes, duration
}
