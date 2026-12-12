// AEGIS 命令行工具：生成/验证测试向量、运行自测。
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/fzxx/AEGIS"
)

// 标签长度集合：SIV 的标签同时充当加密 nonce，只能 32 字节。
var (
	tagsBoth = []int{aegis.TagSize, aegis.MaxTagSize}
	tags32   = []int{aegis.MaxTagSize}
)

// variantInfo 描述一个算法变体的参数与能力。
type variantInfo struct {
	V      aegis.Variant
	Name   string
	Block  int
	Tags   []int // 允许的标签长度
	MAC    bool  // 是否提供 AEGISMAC 入口
	Stream bool  // 是否支持流式输入输出
	Peak   int   // 解密峰值内存相对明文的倍数
	Parts  bool  // 是否提供分量 AD 入口
}

// variants 按变体能力声明，命令行的各处循环只读这张表，不按变体名分支。
var variants = []variantInfo{
	{aegis.V128L, "AEGIS-128L", aegis.BlockSize128L, tagsBoth, true, true, 1, false},
	{aegis.V256, "AEGIS-256", aegis.BlockSize256, tagsBoth, true, true, 1, false},
	{aegis.V128X2, "AEGIS-128X2", aegis.BlockSize128X2, tagsBoth, true, true, 1, false},
	{aegis.V128X4, "AEGIS-128X4", aegis.BlockSize128X4, tagsBoth, true, true, 1, false},
	{aegis.V256X2, "AEGIS-256X2", aegis.BlockSize256X2, tagsBoth, true, true, 1, false},
	{aegis.V256X4, "AEGIS-256X4", aegis.BlockSize256X4, tagsBoth, true, true, 1, false},
	// SIV 解密先把明文解进包内临时缓冲区，峰值是明文的 2 倍。
	{aegis.V256SIV, "AEGIS-256-SIV", aegis.BlockSize256, tags32, false, false, 2, true},
}

// 向量 JSON 结构
type Vector struct {
	Algorithm  string `json:"algorithm"`
	TagSize    int    `json:"tagSize"`
	Key        string `json:"key"`
	Nonce      string `json:"nonce"`
	AD         string `json:"ad"`
	Plaintext  string `json:"plaintext"`
	Ciphertext string `json:"ciphertext"`
	Tag        string `json:"tag"`
}

type VectorFile struct {
	Vectors []Vector `json:"vectors"`
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// lengths 覆盖空消息与块边界附近的关键长度。
func lengths(block int) []int {
	lens := []int{0, 1}
	for _, l := range []int{block - 1, block, block + 1, 2 * block, 2*block + 7} {
		if l > 1 {
			lens = append(lens, l)
		}
	}
	return append(lens, 129)
}

// vs 把内存切片包装成内存源。
func vs(data []byte) *aegis.Source {
	return &aegis.Source{Data: data}
}

// cmdVectors 生成测试向量文件，同时完成回环自检。
func cmdVectors(path string, perCase int) error {
	var file VectorFile
	for _, v := range variants {
		keyLen := aegis.KeySize(v.V)
		nonceLen := aegis.NonceSize(v.V)
		for _, tagSize := range v.Tags {
			for _, msgLen := range lengths(v.Block) {
				adLen := (msgLen*7 + 13) % (2*v.Block + 1)
				for i := 0; i < perCase; i++ {
					key := randBytes(keyLen)
					nonce := randBytes(nonceLen)
					msg := randBytes(msgLen)
					ad := randBytes(adLen)
					ct := make([]byte, msgLen)
					var tag [aegis.MaxTagSize]byte
					if st := aegis.AEADEncrypt(v.V, key, nonce, vs(ad), vs(msg), &aegis.Sink{Data: ct}, &tag, tagSize); st != aegis.OK {
						return st
					}
					pt := make([]byte, msgLen)
					if st := aegis.AEADDecrypt(v.V, key, nonce, vs(ad), vs(ct), &aegis.Sink{Data: pt}, &tag, tagSize); st != aegis.OK || string(pt) != string(msg) {
						return fmt.Errorf("%s 回环失败: msgLen=%d tagSize=%d st=%v", v.Name, msgLen, tagSize, st)
					}
					file.Vectors = append(file.Vectors, Vector{
						Algorithm: v.Name, TagSize: tagSize,
						Key: hex.EncodeToString(key), Nonce: hex.EncodeToString(nonce),
						AD: hex.EncodeToString(ad), Plaintext: hex.EncodeToString(msg),
						Ciphertext: hex.EncodeToString(ct),
						Tag:        hex.EncodeToString(tag[:tagSize]),
					})
				}
			}
		}
	}
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		return err
	}
	fmt.Printf("已生成 %d 条测试向量到 %s\n", len(file.Vectors), path)
	return nil
}

// cmdVerify 读取向量文件并重新验证。
func cmdVerify(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("读取文件失败: %v", err)
	}
	var file VectorFile
	if err := json.Unmarshal(data, &file); err != nil {
		return fmt.Errorf("解析 JSON 失败: %v", err)
	}
	byName := map[string]aegis.Variant{}
	for _, v := range variants {
		byName[v.Name] = v.V
	}
	passed, failed := 0, 0
	for i, vec := range file.Vectors {
		v, ok := byName[vec.Algorithm]
		if !ok {
			failed++
			fmt.Printf("向量 #%d: 未知算法 %s\n", i+1, vec.Algorithm)
			continue
		}
		key, _ := hex.DecodeString(vec.Key)
		nonce, _ := hex.DecodeString(vec.Nonce)
		ad, _ := hex.DecodeString(vec.AD)
		msg, _ := hex.DecodeString(vec.Plaintext)
		tagBytes, _ := hex.DecodeString(vec.Tag)
		var tag [aegis.MaxTagSize]byte
		copy(tag[:], tagBytes)
		ct := make([]byte, len(msg))
		if st := aegis.AEADEncrypt(v, key, nonce, vs(ad), vs(msg), &aegis.Sink{Data: ct}, &tag, vec.TagSize); st != aegis.OK {
			failed++
			fmt.Printf("向量 #%d (%s): 加密失败 %v\n", i+1, vec.Algorithm, st)
			continue
		}
		// 向量记录标签与密文：重新加密后逐项比对，并做解密回环。
		if string(tag[:vec.TagSize]) != string(tagBytes) {
			failed++
			fmt.Printf("向量 #%d (%s): 标签不匹配\n", i+1, vec.Algorithm)
			continue
		}
		// 密文字段为空时只比标签，不当作失败
		if vec.Ciphertext != "" {
			wantCT, err := hex.DecodeString(vec.Ciphertext)
			if err != nil {
				failed++
				fmt.Printf("向量 #%d (%s): 密文字段解码失败 %v\n", i+1, vec.Algorithm, err)
				continue
			}
			if !bytes.Equal(ct, wantCT) {
				failed++
				fmt.Printf("向量 #%d (%s): 密文不匹配\n", i+1, vec.Algorithm)
				continue
			}
		}
		pt := make([]byte, len(msg))
		if st := aegis.AEADDecrypt(v, key, nonce, vs(ad), vs(ct), &aegis.Sink{Data: pt}, &tag, vec.TagSize); st != aegis.OK {
			failed++
			fmt.Printf("向量 #%d (%s): 解密失败 %v\n", i+1, vec.Algorithm, st)
			continue
		}
		passed++
	}
	fmt.Printf("验证完成: 通过 %d / 失败 %d / 总计 %d\n", passed, failed, len(file.Vectors))
	if failed != 0 {
		return fmt.Errorf("%d 条向量验证失败", failed)
	}
	return nil
}

// chunkSource 把数据切成小块的流源读取回调，读尽后返回 io.EOF。
func chunkSource(data []byte, size int) func([]byte) (int, error) {
	pos := 0
	return func(buf []byte) (int, error) {
		if pos >= len(data) {
			return 0, io.EOF
		}
		n := size
		if n > len(data)-pos {
			n = len(data) - pos
		}
		n = copy(buf[:n], data[pos:pos+n])
		pos += n
		return n, nil
	}
}

// macStreamingOK 验证流式 MAC（小块回调源）与一次性 MAC 结果一致。
func macStreamingOK(v aegis.Variant, key, nonce, msg []byte, tagSize int) bool {
	memTag := make([]byte, tagSize)
	if st := aegis.MAC(v, key, nonce, vs(msg), &aegis.Sink{Data: memTag}, tagSize); st != aegis.OK {
		return false
	}
	streamTag := make([]byte, tagSize)
	src := &aegis.Source{Read: chunkSource(msg, 7), TotalLen: uint64(len(msg))}
	if st := aegis.MAC(v, key, nonce, src, &aegis.Sink{Data: streamTag}, tagSize); st != aegis.OK {
		return false
	}
	return bytes.Equal(memTag, streamTag)
}

// sivPartsOK 验证分量 AD：边界无歧义，分量不匹配验签失败，标签独立于密文。
func sivPartsOK(key, msg []byte) bool {
	seal := func(parts [][]byte) ([]byte, [aegis.MaxTagSize]byte, bool) {
		ct := make([]byte, len(msg))
		var tag [aegis.MaxTagSize]byte
		if st := aegis.AEADEncryptSIV(key, parts, vs(msg), &aegis.Sink{Data: ct}, &tag); st != aegis.OK {
			return nil, tag, false
		}
		return ct, tag, true
	}
	ctAB, tagAB, ok := seal([][]byte{[]byte("AB"), []byte("C")})
	if !ok {
		return false
	}
	_, tagA, ok := seal([][]byte{[]byte("A"), []byte("BC")})
	if !ok {
		return false
	}
	// ("AB","C") 与 ("A","BC") 拼成同一串 "ABC"，分量编码必须把它们区分开。
	if bytes.Equal(tagAB[:], tagA[:]) {
		return false
	}
	pt := make([]byte, len(msg))
	if st := aegis.AEADDecryptSIV(key, [][]byte{[]byte("AB"), []byte("C")}, vs(ctAB), &aegis.Sink{Data: pt}, &tagAB); st != aegis.OK || !bytes.Equal(pt, msg) {
		return false
	}
	return aegis.AEADDecryptSIV(key, [][]byte{[]byte("A"), []byte("BC")}, vs(ctAB), &aegis.Sink{Data: pt}, &tagAB) == aegis.ErrAuth
}

// cmdSelftest 随机回环、确定性、篡改检测、原地别名、只验签与流式一致性检查。
// 每项检查按变体能力表决定是否执行，不按变体名分支。
func cmdSelftest() error {
	for _, v := range variants {
		keyLen := aegis.KeySize(v.V)
		nonceLen := aegis.NonceSize(v.V)
		var zeroTag [aegis.MaxTagSize]byte
		// 参数契约：密钥长度与标签长度不合法时必须拒绝，不能靠内部越界暴露。
		if st := aegis.AEADEncrypt(v.V, make([]byte, keyLen+1), make([]byte, nonceLen), nil, nil, nil, &zeroTag, v.Tags[0]); st != aegis.ErrParam {
			return fmt.Errorf("%s 密钥长度 %d 应返回 ErrParam，实得 %v", v.Name, keyLen+1, st)
		}
		for _, badTagSize := range []int{0, 24, aegis.MaxTagSize + 1} {
			if st := aegis.AEADEncrypt(v.V, make([]byte, keyLen), make([]byte, nonceLen), nil, nil, nil, &zeroTag, badTagSize); st != aegis.ErrParam {
				return fmt.Errorf("%s tagSize=%d 应返回 ErrParam，实得 %v", v.Name, badTagSize, st)
			}
		}
		// MAC 入口：不提供 MAC 原语的变体一律返回 ErrParam。
		if !v.MAC {
			if st := aegis.MAC(v.V, make([]byte, keyLen), make([]byte, nonceLen), nil, nil, aegis.MaxTagSize); st != aegis.ErrParam {
				return fmt.Errorf("%s 不提供 MAC 原语，MAC 入口应返回 ErrParam，实得 %v", v.Name, st)
			}
		}
		for _, tagSize := range v.Tags {
			for _, msgLen := range lengths(v.Block) {
				key := randBytes(keyLen)
				nonce := randBytes(nonceLen)
				msg := randBytes(msgLen)
				ad := randBytes(msgLen % (v.Block + 1))
				var tag [aegis.MaxTagSize]byte
				ct := make([]byte, msgLen)
				if st := aegis.AEADEncrypt(v.V, key, nonce, vs(ad), vs(msg), &aegis.Sink{Data: ct}, &tag, tagSize); st != aegis.OK {
					return fmt.Errorf("%s 加密失败: msgLen=%d tagSize=%d st=%v", v.Name, msgLen, tagSize, st)
				}
				// 相同 (key, nonce, ad, 明文) 两次加密必须得到相同密文与标签。
				ct2 := make([]byte, msgLen)
				var tag2 [aegis.MaxTagSize]byte
				if st := aegis.AEADEncrypt(v.V, key, nonce, vs(ad), vs(msg), &aegis.Sink{Data: ct2}, &tag2, tagSize); st != aegis.OK {
					return fmt.Errorf("%s 二次加密失败: msgLen=%d tagSize=%d st=%v", v.Name, msgLen, tagSize, st)
				}
				if !bytes.Equal(ct, ct2) || !bytes.Equal(tag[:tagSize], tag2[:tagSize]) {
					return fmt.Errorf("%s 相同输入两次加密结果不一致: msgLen=%d tagSize=%d", v.Name, msgLen, tagSize)
				}
				// 流式加密（小块回调源）必须与一次性结果一致。
				if v.Stream {
					streamCT := make([]byte, msgLen)
					var streamTag [aegis.MaxTagSize]byte
					src := &aegis.Source{Read: chunkSource(msg, 7), TotalLen: uint64(msgLen)}
					if st := aegis.AEADEncrypt(v.V, key, nonce, vs(ad), src, &aegis.Sink{Data: streamCT}, &streamTag, tagSize); st != aegis.OK {
						return fmt.Errorf("%s 流式加密失败: msgLen=%d tagSize=%d st=%v", v.Name, msgLen, tagSize, st)
					}
					if !bytes.Equal(ct, streamCT) || !bytes.Equal(tag[:tagSize], streamTag[:tagSize]) {
						return fmt.Errorf("%s 流式加密与一次性结果不一致: msgLen=%d tagSize=%d", v.Name, msgLen, tagSize)
					}
				}
				// 解密回环。
				pt := make([]byte, msgLen)
				if st := aegis.AEADDecrypt(v.V, key, nonce, vs(ad), vs(ct), &aegis.Sink{Data: pt}, &tag, tagSize); st != aegis.OK || string(pt) != string(msg) {
					return fmt.Errorf("%s 回环失败: msgLen=%d tagSize=%d", v.Name, msgLen, tagSize)
				}
				// 只验签：目标为空时正确标签必须成功。
				if st := aegis.AEADDecrypt(v.V, key, nonce, vs(ad), vs(ct), nil, &tag, tagSize); st != aegis.OK {
					return fmt.Errorf("%s 只验签失败: msgLen=%d tagSize=%d st=%v", v.Name, msgLen, tagSize, st)
				}
				// 篡改标签、密文、AD 任一字节都必须解密失败。
				var badTag [aegis.MaxTagSize]byte
				copy(badTag[:], tag[:])
				badTag[0] ^= 1
				if st := aegis.AEADDecrypt(v.V, key, nonce, vs(ad), vs(ct), &aegis.Sink{Data: pt}, &badTag, tagSize); st != aegis.ErrAuth {
					return fmt.Errorf("%s 篡改标签后解密竟然成功: msgLen=%d st=%v", v.Name, msgLen, st)
				}
				if st := aegis.AEADDecrypt(v.V, key, nonce, vs(ad), vs(ct), nil, &badTag, tagSize); st != aegis.ErrAuth {
					return fmt.Errorf("%s 篡改标签后只验签竟然成功: msgLen=%d st=%v", v.Name, msgLen, st)
				}
				if msgLen > 0 {
					badCT := append([]byte{}, ct...)
					badCT[len(badCT)-1] ^= 1
					if st := aegis.AEADDecrypt(v.V, key, nonce, vs(ad), vs(badCT), &aegis.Sink{Data: pt}, &tag, tagSize); st != aegis.ErrAuth {
						return fmt.Errorf("%s 篡改密文后解密竟然成功: msgLen=%d st=%v", v.Name, msgLen, st)
					}
				}
				// AD 末尾追加一个字节即改变认证输入，验签必须失败。
				badAD := append(append([]byte{}, ad...), 1)
				if st := aegis.AEADDecrypt(v.V, key, nonce, vs(badAD), vs(ct), &aegis.Sink{Data: pt}, &tag, tagSize); st != aegis.ErrAuth {
					return fmt.Errorf("%s 篡改 AD 后解密竟然成功: msgLen=%d st=%v", v.Name, msgLen, st)
				}
				// 验签失败时输出缓冲区不能残留明文。
				// 走直接解密进目标的变体要求把缓冲区清零；SIV 先解到包内临时缓冲，
				// 失败时根本不碰调用方缓冲区，保持原样即可。
				// 判据不能是"缓冲不等于明文"：明文恰好全零时清零后的缓冲与明文相同，会误判
				if msgLen > 0 {
					junk := make([]byte, msgLen)
					for i := range junk {
						junk[i] = 0xa5
					}
					if st := aegis.AEADDecrypt(v.V, key, nonce, vs(ad), vs(ct), &aegis.Sink{Data: junk}, &badTag, tagSize); st != aegis.ErrAuth {
						return fmt.Errorf("%s 验签失败应返回 ErrAuth，实得 %v: msgLen=%d", v.Name, st, msgLen)
					}
					want := make([]byte, msgLen)
					if v.Parts {
						for i := range want {
							want[i] = 0xa5
						}
					}
					if !bytes.Equal(junk, want) {
						return fmt.Errorf("%s 验签失败后输出缓冲区被改动: msgLen=%d 实得 %x", v.Name, msgLen, junk)
					}
				}
				// 原地别名：加密与解密都在同一块缓冲区上完成，结果必须与一次性路径一致。
				alias := append([]byte{}, msg...)
				var tagAlias [aegis.MaxTagSize]byte
				if st := aegis.AEADEncrypt(v.V, key, nonce, vs(ad), vs(alias), &aegis.Sink{Data: alias}, &tagAlias, tagSize); st != aegis.OK {
					return fmt.Errorf("%s 原地加密失败: msgLen=%d st=%v", v.Name, msgLen, st)
				}
				if !bytes.Equal(alias, ct) || !bytes.Equal(tagAlias[:tagSize], tag[:tagSize]) {
					return fmt.Errorf("%s 原地加密结果与一次性路径不一致: msgLen=%d", v.Name, msgLen)
				}
				if st := aegis.AEADDecrypt(v.V, key, nonce, vs(ad), vs(alias), &aegis.Sink{Data: alias}, &tagAlias, tagSize); st != aegis.OK || !bytes.Equal(alias, msg) {
					return fmt.Errorf("%s 原地解密失败: msgLen=%d st=%v", v.Name, msgLen, st)
				}
				// 空明文的 nil 源与空内存源必须得到相同标签。
				if msgLen == 0 {
					var tagNil [aegis.MaxTagSize]byte
					if st := aegis.AEADEncrypt(v.V, key, nonce, vs(ad), nil, nil, &tagNil, tagSize); st != aegis.OK {
						return fmt.Errorf("%s 空明文（nil 源）加密失败: tagSize=%d st=%v", v.Name, tagSize, st)
					}
					if !bytes.Equal(tagNil[:tagSize], tag[:tagSize]) {
						return fmt.Errorf("%s 空明文的 nil 源与内存源标签不一致: tagSize=%d", v.Name, tagSize)
					}
				}
				// 流式 MAC 与一次性 MAC 必须一致。
				if v.MAC && !macStreamingOK(v.V, key, nonce, msg, tagSize) {
					return fmt.Errorf("%s 流式 MAC 与一次性结果不一致: msgLen=%d tagSize=%d", v.Name, msgLen, tagSize)
				}
			}
		}
		// 分量 AD 入口：边界无歧义、分量不匹配验签失败。
		if v.Parts && !sivPartsOK(randBytes(keyLen), randBytes(2*v.Block+3)) {
			return fmt.Errorf("%s 分量 AD 检查失败", v.Name)
		}
		fmt.Printf("%s 自测通过\n", v.Name)
	}
	return nil
}

// rfcVector 描述一条 RFC 10032 AEAD 测试向量，字段为十六进制字符串。
// Neg 为 true 时表示负向向量：给定的密文与标签解密必须失败。
type rfcVector struct {
	Key    string
	Nonce  string
	AD     string // 附加认证数据，可为空
	Msg    string // 明文，可为空
	CT     string // 密文
	Tag128 string // 16 字节标签
	Tag256 string // 32 字节标签
	Neg    bool
}

// tvAEGIS128L 是 RFC 10032 附录 A.2 的 AEGIS-128L 测试向量。
var tvAEGIS128L = []rfcVector{
	{
		Key: "10010000000000000000000000000000", Nonce: "10000200000000000000000000000000",
		Msg:    "00000000000000000000000000000000",
		CT:     "c1c0e58bd913006feba00f4b3cc3594e",
		Tag128: "abe0ece80c24868a226a35d16bdae37a",
		Tag256: "25835bfbb21632176cf03840687cb968" +
			"cace4617af1bd0f7d064c639a5c79ee4",
	},
	{
		Key: "10010000000000000000000000000000", Nonce: "10000200000000000000000000000000",
		Tag128: "c2b879a67def9d74e6c14f708bbcc9b4",
		Tag256: "1360dc9db8ae42455f6e5b6a9d488ea4" +
			"f2184c4e12120249335c4ee84bafe25d",
	},
	{
		Key: "10010000000000000000000000000000", Nonce: "10000200000000000000000000000000",
		AD: "0001020304050607",
		Msg: "000102030405060708090a0b0c0d0e0f" +
			"101112131415161718191a1b1c1d1e1f",
		CT: "79d94593d8c2119d7e8fd9b8fc77845c" +
			"5c077a05b2528b6ac54b563aed8efe84",
		Tag128: "cc6f3372f6aa1bb82388d695c3962d9a",
		Tag256: "022cb796fe7e0ae1197525ff67e30948" +
			"4cfbab6528ddef89f17d74ef8ecd82b3",
	},
	{
		Key: "10010000000000000000000000000000", Nonce: "10000200000000000000000000000000",
		AD:     "0001020304050607",
		Msg:    "000102030405060708090a0b0c0d",
		CT:     "79d94593d8c2119d7e8fd9b8fc77",
		Tag128: "5c04b3dba849b2701effbe32c7f0fab7",
		Tag256: "86f1b80bfb463aba711d15405d094baf" +
			"4a55a15dbfec81a76f35ed0b9c8b04ac",
	},
	{
		Key: "10010000000000000000000000000000", Nonce: "10000200000000000000000000000000",
		AD: "000102030405060708090a0b0c0d0e0f" +
			"101112131415161718191a1b1c1d1e1f" +
			"20212223242526272829",
		Msg: "101112131415161718191a1b1c1d1e1f" +
			"202122232425262728292a2b2c2d2e2f" +
			"3031323334353637",
		CT: "b31052ad1cca4e291abcf2df3502e6bd" +
			"b1bfd6db36798be3607b1f94d34478aa" +
			"7ede7f7a990fec10",
		Tag128: "7542a745733014f9474417b337399507",
		Tag256: "b91e2947a33da8bee89b6794e647baf0" +
			"fc835ff574aca3fc27c33be0db2aff98",
	},
	// 负向向量：密钥与 nonce 互换
	{
		Key: "10000200000000000000000000000000", Nonce: "10010000000000000000000000000000",
		AD: "0001020304050607",
		CT: "79d94593d8c2119d7e8fd9b8fc77845c" +
			"5c077a05b2528b6ac54b563aed8efe84",
		Tag128: "5c04b3dba849b2701effbe32c7f0fab7",
		Tag256: "86f1b80bfb463aba711d15405d094baf" +
			"4a55a15dbfec81a76f35ed0b9c8b04ac",
		Neg: true,
	},
	// 负向向量：密文末字节被篡改
	{
		Key: "10010000000000000000000000000000", Nonce: "10000200000000000000000000000000",
		AD:     "0001020304050607",
		CT:     "79d94593d8c2119d7e8fd9b8fc78",
		Tag128: "5c04b3dba849b2701effbe32c7f0fab7",
		Tag256: "86f1b80bfb463aba711d15405d094baf" +
			"4a55a15dbfec81a76f35ed0b9c8b04ac",
		Neg: true,
	},
	// 负向向量：AD 末字节被篡改
	{
		Key: "10010000000000000000000000000000", Nonce: "10000200000000000000000000000000",
		AD:     "0001020304050608",
		CT:     "79d94593d8c2119d7e8fd9b8fc77",
		Tag128: "5c04b3dba849b2701effbe32c7f0fab7",
		Tag256: "86f1b80bfb463aba711d15405d094baf" +
			"4a55a15dbfec81a76f35ed0b9c8b04ac",
		Neg: true,
	},
	// 负向向量：标签首尾字节被篡改
	{
		Key: "10010000000000000000000000000000", Nonce: "10000200000000000000000000000000",
		AD:     "0001020304050607",
		CT:     "79d94593d8c2119d7e8fd9b8fc77",
		Tag128: "6c04b3dba849b2701effbe32c7f0fab8",
		Tag256: "86f1b80bfb463aba711d15405d094baf" +
			"4a55a15dbfec81a76f35ed0b9c8b04ad",
		Neg: true,
	},
}

// tvAEGIS256 是 RFC 10032 附录 A.3 的 AEGIS-256 测试向量。
var tvAEGIS256 = []rfcVector{
	{
		Key: "10010000000000000000000000000000" +
			"00000000000000000000000000000000",
		Nonce: "10000200000000000000000000000000" +
			"00000000000000000000000000000000",
		Msg:    "00000000000000000000000000000000",
		CT:     "754fc3d8c973246dcc6d741412a4b236",
		Tag128: "3fe91994768b332ed7f570a19ec5896e",
		Tag256: "1181a1d18091082bf0266f66297d167d" +
			"2e68b845f61a3b0527d31fc7b7b89f13",
	},
	{
		Key: "10010000000000000000000000000000" +
			"00000000000000000000000000000000",
		Nonce: "10000200000000000000000000000000" +
			"00000000000000000000000000000000",
		Tag128: "e3def978a0f054afd1e761d7553afba3",
		Tag256: "6a348c930adbd654896e1666aad67de9" +
			"89ea75ebaa2b82fb588977b1ffec864a",
	},
	{
		Key: "10010000000000000000000000000000" +
			"00000000000000000000000000000000",
		Nonce: "10000200000000000000000000000000" +
			"00000000000000000000000000000000",
		AD: "0001020304050607",
		Msg: "000102030405060708090a0b0c0d0e0f" +
			"101112131415161718191a1b1c1d1e1f",
		CT: "f373079ed84b2709faee373584585d60" +
			"accd191db310ef5d8b11833df9dec711",
		Tag128: "8d86f91ee606e9ff26a01b64ccbdd91d",
		Tag256: "b7d28d0c3c0ebd409fd22b4416050307" +
			"3a547412da0854bfb9723020dab8da1a",
	},
	{
		Key: "10010000000000000000000000000000" +
			"00000000000000000000000000000000",
		Nonce: "10000200000000000000000000000000" +
			"00000000000000000000000000000000",
		AD:     "0001020304050607",
		Msg:    "000102030405060708090a0b0c0d",
		CT:     "f373079ed84b2709faee37358458",
		Tag128: "c60b9c2d33ceb058f96e6dd03c215652",
		Tag256: "8c1cc703c81281bee3f6d9966e14948b" +
			"4a175b2efbdc31e61a98b4465235c2d9",
	},
	{
		Key: "10010000000000000000000000000000" +
			"00000000000000000000000000000000",
		Nonce: "10000200000000000000000000000000" +
			"00000000000000000000000000000000",
		AD: "000102030405060708090a0b0c0d0e0f" +
			"101112131415161718191a1b1c1d1e1f" +
			"20212223242526272829",
		Msg: "101112131415161718191a1b1c1d1e1f" +
			"202122232425262728292a2b2c2d2e2f" +
			"3031323334353637",
		CT: "57754a7d09963e7c787583a2e7b859bb" +
			"24fa1e04d49fd550b2511a358e3bca25" +
			"2a9b1b8b30cc4a67",
		Tag128: "ab8a7d53fd0e98d727accca94925e128",
		Tag256: "a3aca270c006094d71c20e6910b5161c" +
			"0826df233d08919a566ec2c05990f734",
	},
	// 负向向量：密钥与 nonce 互换
	{
		Key: "10000200000000000000000000000000" +
			"00000000000000000000000000000000",
		Nonce: "10010000000000000000000000000000" +
			"00000000000000000000000000000000",
		AD:     "0001020304050607",
		CT:     "f373079ed84b2709faee37358458",
		Tag128: "c60b9c2d33ceb058f96e6dd03c215652",
		Tag256: "8c1cc703c81281bee3f6d9966e14948b" +
			"4a175b2efbdc31e61a98b4465235c2d9",
		Neg: true,
	},
	// 负向向量：密文末字节被篡改
	{
		Key: "10010000000000000000000000000000" +
			"00000000000000000000000000000000",
		Nonce: "10000200000000000000000000000000" +
			"00000000000000000000000000000000",
		AD:     "0001020304050607",
		CT:     "f373079ed84b2709faee37358459",
		Tag128: "c60b9c2d33ceb058f96e6dd03c215652",
		Tag256: "8c1cc703c81281bee3f6d9966e14948b" +
			"4a175b2efbdc31e61a98b4465235c2d9",
		Neg: true,
	},
	// 负向向量：AD 末字节被篡改
	{
		Key: "10010000000000000000000000000000" +
			"00000000000000000000000000000000",
		Nonce: "10000200000000000000000000000000" +
			"00000000000000000000000000000000",
		AD:     "0001020304050608",
		CT:     "f373079ed84b2709faee37358458",
		Tag128: "c60b9c2d33ceb058f96e6dd03c215652",
		Tag256: "8c1cc703c81281bee3f6d9966e14948b" +
			"4a175b2efbdc31e61a98b4465235c2d9",
		Neg: true,
	},
	// 负向向量：标签首尾字节被篡改
	{
		Key: "10010000000000000000000000000000" +
			"00000000000000000000000000000000",
		Nonce: "10000200000000000000000000000000" +
			"00000000000000000000000000000000",
		AD: "0001020304050607",
		CT: "f373079ed84b2709faee373584585d60" +
			"accd191db310ef5d8b11833df9dec711",
		Tag128: "c60b9c2d33ceb058f96e6dd03c215653",
		Tag256: "8c1cc703c81281bee3f6d9966e14948b" +
			"4a175b2efbdc31e61a98b4465235c2da",
		Neg: true,
	},
}

// tvAEGIS128X2 是 AEGIS-128X2 的 AEAD 测试向量（来自 rust-aegis 官方向量）。
var tvAEGIS128X2 = []rfcVector{
	{
		Key:    "000102030405060708090a0b0c0d0e0f",
		Nonce:  "101112131415161718191a1b1c1d1e1f",
		Tag128: "63117dc57756e402819a82e13eca8379",
		Tag256: "b92c71fdbd358b8a4de70b27631ace90cffd9b9cfba82028412bac41b4f53759",
	},
	{
		Key:    "000102030405060708090a0b0c0d0e0f",
		Nonce:  "101112131415161718191a1b1c1d1e1f",
		AD:     "0102030401020304",
		Msg:    "040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607",
		CT:     "5795544301997f93621b278809d6331b3bfa6f18e90db12c4aa35965b5e98c5fc6fb4e54bcb6111842c20637252eff747cb3a8f85b37de80919a589fe0f24872bc926360696739e05520647e390989e1eb5fd42f99678a0276a498f8c454761c9d6aacb647ad56be62b29c22cd4b5761b38f43d5a5ee062f",
		Tag128: "1aebc200804f405cab637f2adebb6d77",
		Tag256: "c471876f9b4978c44f2ae1ce770cdb11a094ee3feca64e7afcd48bfe52c60eca",
	},
}

// tvAEGIS128X4 是 AEGIS-128X4 的 AEAD 测试向量（来自 rust-aegis 官方向量）。
var tvAEGIS128X4 = []rfcVector{
	{
		Key:    "000102030405060708090a0b0c0d0e0f",
		Nonce:  "101112131415161718191a1b1c1d1e1f",
		Tag128: "5bef762d0947c00455b97bb3af30dfa3",
		Tag256: "a4b25437f4be93cfa856a2f27e4416b42cac79fd4698f2cdbe6af25673e10a68",
	},
	{
		Key:    "000102030405060708090a0b0c0d0e0f",
		Nonce:  "101112131415161718191a1b1c1d1e1f",
		AD:     "0102030401020304",
		Msg:    "040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607",
		CT:     "e836118562f4479c9d35c17356a833114c21f9aa39e4dda5e5c87f4152a00fce9a7c38f832eafe8b1c12f8a7cf12a81a1ad8a9c24ba9dedfbdaa586ffea67ddc801ea97d9ab4a872f42d0e352e2713dacd609f9442c17517c5a29daf3e2a3fac4ff6b1380c4e46df7b086af6ce6bc1ed594b8dd64aed2a7e",
		Tag128: "0e56ab94e2e85db80f9d54010caabfb4",
		Tag256: "69abf0f64a137dd6e122478d777e98bc422823006cf57f5ee822dd78397230b2",
	},
}

// tvAEGIS256X2 是 AEGIS-256X2 的 AEAD 测试向量（来自 rust-aegis 官方向量）。
var tvAEGIS256X2 = []rfcVector{
	{
		Key:    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		Nonce:  "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
		Tag128: "62cdbab084c83dacdb945bb446f049c8",
		Tag256: "25d7e799b49a80354c3f881ac2f1027f471a5d293052bd9997abd3ae84014bb7",
	},
	{
		Key:    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		Nonce:  "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
		AD:     "0102030401020304",
		Msg:    "040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607",
		CT:     "72120c2ea8236180d67859001f4729077b7064c414384fe3a7b52f1571f4f8a7d0f01e18db4f3bc0adb150702e5d147a8d36522132761b994c1bd395589e2ccf0790dfe2a3d12d61cd666b2859827739db4037dd3124c78424459376f6cac08e1a7223a2a43e398ce6385cd654a19f481cba3b8f25910b42",
		Tag128: "635d391828520bf1512763f0c8f5cdbd",
		Tag256: "b5668d3317159e9cc5d46e4803c3a76ad63bb42b3f47956d94f30db8cb366ad7",
	},
}

// tvAEGIS256X4 是 AEGIS-256X4 的 AEAD 测试向量（来自 rust-aegis 官方向量）。
var tvAEGIS256X4 = []rfcVector{
	{
		Key:    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		Nonce:  "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
		Tag128: "3b7fee6cee7bf17888ad11ed2397beb4",
		Tag256: "6093a1a8aab20ec635dc1ca71745b01b5bec4fc444c9ffbebd710d4a34d20eaf",
	},
	{
		Key:    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		Nonce:  "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
		AD:     "0102030401020304",
		Msg:    "040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607",
		CT:     "bfc2085b7e8017da99b0b6d646ae4d01f4ba8f2e7dfca1d759ae48a135139b9aaac6b4f5db810d426be1fdaff4e1454153a34b11da78ed7e418ee2ee9853042e95536aecbb694cea1b16a478eb0d4d1bf6509b1ce652a45af58e0e46ffccfa2d0426e702391d2ff5813808b81748a490dd656465fed61f09",
		Tag128: "b63b611b13975e2f3dc3cb6c2397bfcd",
		Tag256: "7847eace74409ee56c8f4cf63a9c2841ce7c8bd567d7c0ca514c879a190b978c",
	},
}

// rfcMACVector 描述一条 AEGISMAC 测试向量（来自 rust-aegis 官方向量）。
// Variant 取 128L、128X2、128X4、256、256X2、256X4 之一。
type rfcMACVector struct {
	Variant string
	Key     string
	Nonce   string
	Data    string
	Tag128  string // 16 字节标签
	Tag256  string // 32 字节标签
}

// tvAEGISMAC 是六个变体的 AEGISMAC 官方测试向量。
var tvAEGISMAC = []rfcMACVector{
	{
		Variant: "128L",
		Key:     "10010000000000000000000000000000",
		Nonce:   "10000200000000000000000000000000",
		Data:    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122",
		Tag128:  "d3f09b2842ad301687d6902c921d7818",
		Tag256:  "9490e7c89d420c9f37417fa625eb38e8cad53c5cbec55285e8499ea48377f2a3",
	},
	{
		Variant: "128X2",
		Key:     "10010000000000000000000000000000",
		Nonce:   "10000200000000000000000000000000",
		Data:    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122",
		Tag128:  "6873ee34e6b5c59143b6d35c5e4f2c6e",
		Tag256:  "afcba3fc2d63c8d6c7f2d63f3ec8fbbbaf022e15ac120e78ffa7755abccd959c",
	},
	{
		Variant: "128X4",
		Key:     "10010000000000000000000000000000",
		Nonce:   "10000200000000000000000000000000",
		Data:    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122",
		Tag128:  "c45a98fd9ab8956ce616eb008cfe4e53",
		Tag256:  "26fdc76f41b1da7aec7779f6e964beae8904e662f05aca8345ae3befb357412a",
	},
	{
		Variant: "256",
		Key:     "1001000000000000000000000000000000000000000000000000000000000000",
		Nonce:   "1000020000000000000000000000000000000000000000000000000000000000",
		Data:    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122",
		Tag128:  "c08e20cfc56f27195a46c9cef5c162d4",
		Tag256:  "a5c906ede3d69545c11e20afa360b221f936e946ed2dba3d7c75ad6dc2784126",
	},
	{
		Variant: "256X2",
		Key:     "1001000000000000000000000000000000000000000000000000000000000000",
		Nonce:   "1000020000000000000000000000000000000000000000000000000000000000",
		Data:    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122",
		Tag128:  "fb319cb6dd728a764606fb14d37f2a5e",
		Tag256:  "0844b20ed5147ceae89c7a160263afd4b1382d6b154ecf560ce8a342cb6a8fd1",
	},
	{
		Variant: "256X4",
		Key:     "1001000000000000000000000000000000000000000000000000000000000000",
		Nonce:   "1000020000000000000000000000000000000000000000000000000000000000",
		Data:    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122",
		Tag128:  "a51f9bc5beae60cce77f0dbc60761edd",
		Tag256:  "b36a16ef07c36d75a91f437502f24f545b8dfa88648ed116943c29fead3bf10c",
	},
}

// tvAESRoundIn / tvAESRoundRK / tvAESRoundOut 为 RFC 10032 附录 A.1 的
// AESRound 单元测试向量：out = AESRound(in, rk)。
var (
	tvAESRoundIn  = "000102030405060708090a0b0c0d0e0f"
	tvAESRoundRK  = "101112131415161718191a1b1c1d1e1f"
	tvAESRoundOut = "7a7b4e5638782546a8c0477a3b813f43"
)

// rfcCheck 累计 RFC 向量校验的通过项与失败项。
type rfcCheck struct {
	passed int
	failed int
}

// ok 记一条通过项。
func (c *rfcCheck) ok() {
	c.passed++
}

// fail 记一条失败项并打印原因。
func (c *rfcCheck) fail(format string, args ...any) {
	c.failed++
	fmt.Println("  [失败]", fmt.Sprintf(format, args...))
}

// dec 解码十六进制字符串，失败时记一条失败项并返回 nil。
func (c *rfcCheck) dec(name, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		c.fail("%s: 十六进制解码失败: %v", name, err)
		return nil
	}
	return b
}

// memSeal 内存路径加密，返回密文与标签。
func memSeal(v aegis.Variant, key, nonce, ad, msg []byte, tagSize int) ([]byte, []byte, aegis.Status) {
	ct := make([]byte, len(msg))
	var tag [aegis.MaxTagSize]byte
	if st := aegis.AEADEncrypt(v, key, nonce, vs(ad), vs(msg), &aegis.Sink{Data: ct}, &tag, tagSize); st != aegis.OK {
		return nil, nil, st
	}
	return ct, tag[:tagSize], aegis.OK
}

// memOpen 内存路径解密，返回明文或错误状态。
func memOpen(v aegis.Variant, key, nonce, ad, ct, tag []byte, tagSize int) ([]byte, aegis.Status) {
	pt := make([]byte, len(ct))
	var tb [aegis.MaxTagSize]byte
	copy(tb[:], tag)
	if st := aegis.AEADDecrypt(v, key, nonce, vs(ad), vs(ct), &aegis.Sink{Data: pt}, &tb, tagSize); st != aegis.OK {
		return nil, st
	}
	return pt, aegis.OK
}

// variantOf 把向量里的变体名转成 Variant，未知名称返回 Variant(255)。
func variantOf(name string) aegis.Variant {
	switch name {
	case "128L":
		return aegis.V128L
	case "128X2":
		return aegis.V128X2
	case "128X4":
		return aegis.V128X4
	case "256":
		return aegis.V256
	case "256X2":
		return aegis.V256X2
	case "256X4":
		return aegis.V256X4
	}
	return aegis.Variant(255)
}

// checkAESRound 校验 RFC 10032 附录 A.1 的 AESRound 向量。
func checkAESRound(c *rfcCheck) {
	in := c.dec("AESRound in", tvAESRoundIn)
	rk := c.dec("AESRound rk", tvAESRoundRK)
	want := c.dec("AESRound out", tvAESRoundOut)
	if in == nil || rk == nil || want == nil {
		return
	}
	var out [16]byte
	aegis.PutUint128(out[:], aegis.AESRound(aegis.ReadUint128(in), aegis.ReadUint128(rk)))
	if !bytes.Equal(out[:], want) {
		c.fail("AESRound 不匹配: got %x want %x", out, want)
		return
	}
	c.ok()
}

// checkAEAD 逐条比对 AEAD 官方向量：
// 正向比对密文与标签并做解密回环，负向要求给定的密文与标签验证失败。
func checkAEAD(c *rfcCheck, name string, v aegis.Variant, vecs []rfcVector) {
	for i, vec := range vecs {
		label := fmt.Sprintf("%s 向量 %d", name, i)
		before := c.failed
		key := c.dec(label+" key", vec.Key)
		nonce := c.dec(label+" nonce", vec.Nonce)
		ad := c.dec(label+" ad", vec.AD)
		msg := c.dec(label+" msg", vec.Msg)
		wantCT := c.dec(label+" ct", vec.CT)
		wantTag128 := c.dec(label+" tag128", vec.Tag128)
		wantTag256 := c.dec(label+" tag256", vec.Tag256)
		if c.failed != before {
			continue
		}
		for _, tagSize := range []int{aegis.TagSize, aegis.MaxTagSize} {
			wantTag := wantTag128
			if tagSize == aegis.MaxTagSize {
				wantTag = wantTag256
			}
			sub := fmt.Sprintf("%s tag%d", label, tagSize)
			// 负向向量：给定的密文与标签验证必须失败。
			if vec.Neg {
				if _, st := memOpen(v, key, nonce, ad, wantCT, wantTag, tagSize); st != aegis.ErrAuth {
					c.fail("%s: 负向向量竟然解密成功 st=%v", sub, st)
				} else {
					c.ok()
				}
				continue
			}
			ct, tag, st := memSeal(v, key, nonce, ad, msg, tagSize)
			if st != aegis.OK {
				c.fail("%s: 加密失败 %v", sub, st)
				continue
			}
			if !bytes.Equal(ct, wantCT) || !bytes.Equal(tag, wantTag) {
				c.fail("%s: 密文或标签不匹配\n    得到 %x / %x\n    期望 %x / %x", sub, ct, tag, wantCT, wantTag)
				continue
			}
			pt, st := memOpen(v, key, nonce, ad, ct, tag, tagSize)
			if st != aegis.OK || !bytes.Equal(pt, msg) {
				c.fail("%s: 解密回环失败 st=%v", sub, st)
				continue
			}
			c.ok()
		}
	}
}

// checkMAC 比对 AEGISMAC 官方向量，同时校验流式 MAC 与一次性结果一致。
func checkMAC(c *rfcCheck) {
	for _, vec := range tvAEGISMAC {
		label := "AEGISMAC-" + vec.Variant
		before := c.failed
		key := c.dec(label+" key", vec.Key)
		nonce := c.dec(label+" nonce", vec.Nonce)
		data := c.dec(label+" data", vec.Data)
		want128 := c.dec(label+" tag128", vec.Tag128)
		want256 := c.dec(label+" tag256", vec.Tag256)
		if c.failed != before {
			continue
		}
		v := variantOf(vec.Variant)
		for _, tagSize := range []int{aegis.TagSize, aegis.MaxTagSize} {
			want := want128
			if tagSize == aegis.MaxTagSize {
				want = want256
			}
			sub := fmt.Sprintf("%s tag%d", label, tagSize)
			tag := make([]byte, tagSize)
			if st := aegis.MAC(v, key, nonce, vs(data), &aegis.Sink{Data: tag}, tagSize); st != aegis.OK {
				c.fail("%s: MAC 失败 %v", sub, st)
				continue
			}
			if !bytes.Equal(tag, want) {
				c.fail("%s: MAC 不匹配\n    得到 %x\n    期望 %x", sub, tag, want)
				continue
			}
			// 流式 MAC（小块回调源）必须与一次性结果一致。
			tag2 := make([]byte, tagSize)
			src := &aegis.Source{Read: chunkSource(data, 7), TotalLen: uint64(len(data))}
			if st := aegis.MAC(v, key, nonce, src, &aegis.Sink{Data: tag2}, tagSize); st != aegis.OK {
				c.fail("%s: 流式 MAC 失败 %v", sub, st)
				continue
			}
			if !bytes.Equal(tag2, want) {
				c.fail("%s: 流式 MAC 不匹配\n    得到 %x\n    期望 %x", sub, tag2, want)
				continue
			}
			c.ok()
		}
	}
}

// checkDispatch 校验尺寸查询、未知变体与非法标签长度的拒绝，以及六变体回环。
func checkDispatch(c *rfcCheck) {
	var tag [aegis.MaxTagSize]byte
	if st := aegis.AEADEncrypt(aegis.Variant(99), make([]byte, 16), make([]byte, 16), nil, nil, nil, &tag, aegis.TagSize); st != aegis.ErrParam {
		c.fail("未知变体应被拒绝 st=%v", st)
	} else {
		c.ok()
	}
	if st := aegis.MAC(aegis.Variant(99), make([]byte, 16), make([]byte, 16), nil, nil, aegis.TagSize); st != aegis.ErrParam {
		c.fail("未知变体 MAC 应被拒绝 st=%v", st)
	} else {
		c.ok()
	}
	if aegis.KeySize(aegis.Variant(99)) != 0 || aegis.NonceSize(aegis.Variant(99)) != 0 || aegis.BlockSize(aegis.Variant(99)) != 0 {
		c.fail("未知变体尺寸应返回 0")
	} else {
		c.ok()
	}
	for _, v := range []aegis.Variant{aegis.V128L, aegis.V128X2, aegis.V128X4, aegis.V256, aegis.V256X2, aegis.V256X4} {
		keyLen := aegis.KeySize(v)
		nonceLen := aegis.NonceSize(v)
		if keyLen == 0 || nonceLen == 0 || aegis.BlockSize(v) <= 0 {
			c.fail("变体 %d: 尺寸查询不正确", v)
			continue
		}
		key := make([]byte, keyLen)
		nonce := make([]byte, nonceLen)
		msg := []byte("unified api message")
		ad := []byte("ad")
		// 非法标签长度必须被拒绝。
		if st := aegis.MAC(v, key, nonce, nil, nil, 24); st != aegis.ErrParam {
			c.fail("变体 %d: tagSize=24 应被拒绝 st=%v", v, st)
		} else {
			c.ok()
		}
		for _, tagSize := range []int{aegis.TagSize, aegis.MaxTagSize} {
			ct, tg, st := memSeal(v, key, nonce, ad, msg, tagSize)
			if st != aegis.OK || len(ct) != len(msg) || len(tg) != tagSize {
				c.fail("变体 %d tag%d: 加密失败 %v", v, tagSize, st)
				continue
			}
			pt, st := memOpen(v, key, nonce, ad, ct, tg, tagSize)
			if st != aegis.OK || !bytes.Equal(pt, msg) {
				c.fail("变体 %d tag%d: 回环失败 %v", v, tagSize, st)
				continue
			}
			c.ok()
		}
	}
}

// checkConcurrent 用多个 goroutine 并发调用包级函数，结果必须与单线程一致。
func checkConcurrent(c *rfcCheck) {
	for _, tc := range []struct {
		v   aegis.Variant
		msg string
	}{
		{aegis.V128X2, "concurrent aegis128x2 message"},
		{aegis.V256X2, "concurrent aegis256x2 message"},
	} {
		key := make([]byte, aegis.KeySize(tc.v))
		nonce := make([]byte, aegis.NonceSize(tc.v))
		msg := []byte(tc.msg)
		ad := []byte("ad")
		wantCT, wantTag, st := memSeal(tc.v, key, nonce, ad, msg, aegis.TagSize)
		if st != aegis.OK {
			c.fail("变体 %d: 并发基线加密失败 %v", tc.v, st)
			continue
		}
		var wantMac [aegis.TagSize]byte
		if st := aegis.MAC(tc.v, key, nonce, vs(msg), &aegis.Sink{Data: wantMac[:]}, aegis.TagSize); st != aegis.OK {
			c.fail("变体 %d: 并发基线 MAC 失败 %v", tc.v, st)
			continue
		}
		var mu sync.Mutex
		bad := 0
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < 50; j++ {
					gotCT, gotTag, stSeal := memSeal(tc.v, key, nonce, ad, msg, aegis.TagSize)
					var mac [aegis.TagSize]byte
					stMac := aegis.MAC(tc.v, key, nonce, vs(msg), &aegis.Sink{Data: mac[:]}, aegis.TagSize)
					pt, stOpen := memOpen(tc.v, key, nonce, ad, wantCT, wantTag, aegis.TagSize)
					if stSeal != aegis.OK || !bytes.Equal(gotCT, wantCT) || !bytes.Equal(gotTag, wantTag) ||
						stMac != aegis.OK || !bytes.Equal(mac[:], wantMac[:]) ||
						stOpen != aegis.OK || !bytes.Equal(pt, msg) {
						mu.Lock()
						bad++
						mu.Unlock()
						return
					}
				}
			}()
		}
		wg.Wait()
		if bad != 0 {
			c.fail("变体 %d: 并发调用结果不一致", tc.v)
			continue
		}
		c.ok()
	}
}

// checkSealPaths 校验 16 字节标签与 32 字节标签两条加密路径输出一致：
// 密钥流与标签长度无关，密文必须逐字节相同；两条标签都要能解密回环。
// 另外校验目标缓冲显式留出 16 字节时的整条消息汇编路径。
func checkSealPaths(c *rfcCheck) {
	// 覆盖空消息、块边界附近与超过 InlineLimit 的长度。
	lens := []int{0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65,
		96, 127, 128, 129, 255, 256, 257, 1000, 4096, aegis.InlineLimit + 17}
	for _, tc := range []struct {
		name string
		v    aegis.Variant
	}{
		{"AEGIS-128L", aegis.V128L},
		{"AEGIS-128X2", aegis.V128X2},
		{"AEGIS-128X4", aegis.V128X4},
		{"AEGIS-256", aegis.V256},
		{"AEGIS-256X2", aegis.V256X2},
		{"AEGIS-256X4", aegis.V256X4},
	} {
		before := c.failed
		for _, n := range lens {
			key := randBytes(aegis.KeySize(tc.v))
			nonce := randBytes(aegis.NonceSize(tc.v))
			msg := randBytes(n)
			ad := randBytes(n % 301)

			ct16, tag16, st := memSeal(tc.v, key, nonce, ad, msg, aegis.TagSize)
			if st != aegis.OK {
				c.fail("%s: 长度 %d 时 16 字节标签加密失败 %v", tc.name, n, st)
				continue
			}
			ct32, tag32, st := memSeal(tc.v, key, nonce, ad, msg, aegis.MaxTagSize)
			if st != aegis.OK {
				c.fail("%s: 长度 %d 时 32 字节标签加密失败 %v", tc.name, n, st)
				continue
			}
			if !bytes.Equal(ct16, ct32) {
				c.fail("%s: 长度 %d 时两条加密路径的密文不一致", tc.name, n)
				continue
			}
			if pt, st := memOpen(tc.v, key, nonce, ad, ct16, tag16, aegis.TagSize); st != aegis.OK || !bytes.Equal(pt, msg) {
				c.fail("%s: 长度 %d 时 16 字节标签解密失败 %v", tc.name, n, st)
				continue
			}
			if pt, st := memOpen(tc.v, key, nonce, ad, ct32, tag32, aegis.MaxTagSize); st != aegis.OK || !bytes.Equal(pt, msg) {
				c.fail("%s: 长度 %d 时 32 字节标签解密失败 %v", tc.name, n, st)
			}
		}
		if c.failed == before {
			c.ok()
		}
	}
	// 目标缓冲显式留出 16 字节时走整条消息汇编：密文与标签必须与一次性路径一致，
	// 尾部 16 字节是汇编写标签用的，返回前清掉，不留在输出里。
	for _, tc := range []struct {
		name string
		v    aegis.Variant
	}{
		{"AEGIS-128L", aegis.V128L},
		{"AEGIS-256", aegis.V256},
	} {
		before := c.failed
		for _, n := range lens {
			key := randBytes(aegis.KeySize(tc.v))
			nonce := randBytes(aegis.NonceSize(tc.v))
			msg := randBytes(n)
			ad := randBytes(n % 97)
			wantCT, wantTag, st := memSeal(tc.v, key, nonce, ad, msg, aegis.TagSize)
			if st != aegis.OK {
				c.fail("%s: 长度 %d 时基准加密失败 %v", tc.name, n, st)
				continue
			}
			buf := make([]byte, n+aegis.TagSize)
			var tag [aegis.MaxTagSize]byte
			if st := aegis.AEADEncrypt(tc.v, key, nonce, vs(ad), vs(msg), &aegis.Sink{Data: buf}, &tag, aegis.TagSize); st != aegis.OK {
				c.fail("%s: 长度 %d 时整条消息路径加密失败 %v", tc.name, n, st)
				continue
			}
			if !bytes.Equal(buf[:n], wantCT) || !bytes.Equal(tag[:aegis.TagSize], wantTag) {
				c.fail("%s: 长度 %d 时整条消息路径输出与一次性路径不一致", tc.name, n)
				continue
			}
			if !bytes.Equal(buf[n:], make([]byte, aegis.TagSize)) {
				c.fail("%s: 长度 %d 时标签残留在输出缓冲尾部", tc.name, n)
			}
		}
		if c.failed == before {
			c.ok()
		}
	}
}

// cmdRFC 用 RFC 10032 官方向量校验六个变体、AEGISMAC 与 AESRound，
// 并检查尺寸查询、参数拒绝、并发调用与两条加密路径的一致性。
func cmdRFC() error {
	c := &rfcCheck{}
	checkAESRound(c)
	checkAEAD(c, "AEGIS-128L", aegis.V128L, tvAEGIS128L)
	checkAEAD(c, "AEGIS-128X2", aegis.V128X2, tvAEGIS128X2)
	checkAEAD(c, "AEGIS-128X4", aegis.V128X4, tvAEGIS128X4)
	checkAEAD(c, "AEGIS-256", aegis.V256, tvAEGIS256)
	checkAEAD(c, "AEGIS-256X2", aegis.V256X2, tvAEGIS256X2)
	checkAEAD(c, "AEGIS-256X4", aegis.V256X4, tvAEGIS256X4)
	checkMAC(c)
	checkDispatch(c)
	checkConcurrent(c)
	checkSealPaths(c)
	fmt.Printf("RFC 10032 向量校验完成: 通过 %d / 失败 %d\n", c.passed, c.failed)
	if c.failed != 0 {
		return fmt.Errorf("%d 项 RFC 向量校验失败", c.failed)
	}
	return nil
}

func showHelp() {
	fmt.Println("AEGIS 算法库（七变体纯 Go 实现）")
	fmt.Println("用法: aegis [参数]")
	fmt.Println("  参数 -rfc: 用 RFC 10032 官方向量校验（AEAD 正负向量、AEGISMAC、AESRound）")
	fmt.Println("  参数 -selftest: 运行随机回环、确定性、篡改、原地别名与流式一致性自测")
	fmt.Println("  参数 -vectors [文件]: 生成测试向量（默认当前目录 test_vectors.json）")
	fmt.Println("  参数 -count N: 每种组合生成的向量数量，默认 1")
	fmt.Println("  参数 -verify [文件]: 验证测试向量（默认 test_vectors.json）")
	fmt.Println("  参数 -bench: 七变体 AEAD 加密/解密与 MAC 测速")
	fmt.Println("  参数 -bench-sizes: 测速明文长度集合，逗号分隔字节数")
	fmt.Println("  参数 -bench-time: 每项测速时长（默认 2s）")
	fmt.Println("\n按回车键退出...")
	waitEnter()
	os.Exit(1)
}

// waitEnter 等待用户按回车，双击运行时防止窗口一闪而过。
func waitEnter() {
	fmt.Scanln()
}

func main() {
	rfc := flag.Bool("rfc", false, "用 RFC 10032 官方向量校验")
	selftest := flag.Bool("selftest", false, "运行自测")
	vectors := flag.Bool("vectors", false, "生成测试向量")
	count := flag.Int("count", 1, "每种组合生成的向量数量")
	verify := flag.Bool("verify", false, "验证测试向量")
	bench, benchSizesArg, benchTime := benchFlags()
	flag.Parse()

	if !(*rfc || *selftest || *vectors || *verify || *bench) {
		showHelp()
	}
	// 先说明当前走的是哪条实现：同一台机器上 hardware 与 scalar 的结果必须一致，
	// 出问题时先看这一行就能定位是哪条路径
	fmt.Printf("加速后端: %s\n\n", aegis.Backend())
	var err error
	// 同时指定多个操作时逐个执行，只保留第一个错误，避免后面的成功把失败盖掉。
	keepErr := func(e error) {
		if err == nil && e != nil {
			err = e
		}
	}
	if *bench {
		keepErr(cmdBench(*benchSizesArg, *benchTime))
	}
	if *rfc {
		keepErr(cmdRFC())
	}
	if *selftest {
		keepErr(cmdSelftest())
	}
	// vectors 与 verify 语义一致：都接受可选的文件路径参数，默认 test_vectors.json。
	path := "test_vectors.json"
	if args := flag.Args(); len(args) > 0 {
		path = args[0]
	}
	if *vectors {
		keepErr(cmdVectors(path, *count))
	}
	if *verify {
		keepErr(cmdVerify(path))
	}
	if err != nil {
		fmt.Printf("%v\n", err)
		fmt.Println("\n按回车键退出...")
		waitEnter()
		os.Exit(1)
	}
	fmt.Println("\n按回车键退出...")
	waitEnter()
}
