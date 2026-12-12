//go:build gc && !purego

#include "textflag.h"
#include "go_asm.h"

// Registers V{0..10} are reserved.
// Register R1{2,3} are reserved.
//
// 栈布局：prologue 的 MOVD.W R30, -frame-16(RSP) 把返回地址放在 0(RSP)，
// 上一帧的 FP 放在 -8(RSP)，局部变量区从 8(RSP) 开始。
// 所以函数内的暂存缓冲一律用 ADD $8, RSP, ptr 定位，绝不能从 0(RSP) 起写，
// 否则会覆盖保存的 LR，返回时跳到野地址。

// DIT 是 ARMv8.4 的可选扩展，只在 Apple 平台上有把握：那里全系都实现了，
// 其他系统没有运行时探测手段，宏留空
#ifdef GOOS_darwin
#define AEGIS_DIT 1
#endif
#ifdef GOOS_ios
#define AEGIS_DIT 1
#endif

#ifdef AEGIS_DIT
#define PUSH_DIT() \
	MOVD DIT, R12 \
	MOVD $1, R13  \
	MOVD R13, DIT
#define POP_DIT() MOVD R12, DIT
#else
#define PUSH_DIT()
#define POP_DIT()
#endif

// State registers.
#define s0 V0
#define s1 V1
#define s2 V2
#define s3 V3
#define s4 V4
#define s5 V5
#define s6 V6
#define s7 V7
#define stmp0 V8
#define stmp1 V9

// Zero register.
#define zero V10

// copy32 copies R3 bytes for 0 < R3 < 32 from R1 to R8.
//
// copy32 does not modify the value in R3, R1, or R8.
//
// copy32 is borrowed from runtime.memmove.
TEXT copy32<>(SB), NOSPLIT|NOFRAME, $0-0
#define src_ptr R1
#define len R3
#define dst_ptr R8
#define srcend R15
#define dstend R26
// Data use R2{1..4}

	CBZ len, copy0

	// Small copies: 1..16 bytes
	CMP $16, len
	BLE copy16

	// Small copies: 17..32 bytes.
	LDP (src_ptr), (R21, R22)
	ADD src_ptr, len, srcend    // srcend points just past the last source byte
	LDP -16(srcend), (R23, R24)
	STP (R21, R22), (dst_ptr)
	ADD dst_ptr, len, dstend    // dstend points just past the last destination byte
	STP (R23, R24), -16(dstend)
	RET

// Small copies: 1..16 bytes.
copy16:
	ADD  src_ptr, len, srcend // srcend points just past the last source byte
	ADD  dst_ptr, len, dstend // dstend points just past the last destination byte
	CMP  $8, len
	BLT  copy7
	MOVD (src_ptr), R21
	MOVD -8(srcend), R22
	MOVD R21, (dst_ptr)
	MOVD R22, -8(dstend)
	RET

copy7:
	TBZ   $2, len, copy3
	MOVWU (src_ptr), R21
	MOVWU -4(srcend), R22
	MOVW  R21, (dst_ptr)
	MOVW  R22, -4(dstend)
	RET

copy3:
	TBZ   $1, len, copy1
	MOVHU (src_ptr), R21
	MOVHU -2(srcend), R22
	MOVH  R21, (dst_ptr)
	MOVH  R22, -2(dstend)
	RET

copy1:
	MOVBU (src_ptr), R21
	MOVBU R21, (dst_ptr)

copy0:
	RET

#undef len
#undef src_ptr
#undef dst_ptr
#undef srcend
#undef dstend

// clear32 clears R3 bytes for 0 < R3 < 32 starting at R8.
//
// clear32 does not modify the value in R3 or R8.
TEXT clear32<>(SB), NOSPLIT|NOFRAME, $0-0
#define dst_ptr R8
#define len R3
#define dstend R20

	CBZ len, clear0

	// Small clear: 1..16 bytes
	CMP $16, len
	BLE clear16

	// Small clear: 17..32 bytes.
	STP (ZR, ZR), (dst_ptr)
	ADD dst_ptr, len, dstend  // dstend points just past the last destination byte
	STP (ZR, ZR), -16(dstend)
	RET

// Small clear: 1..16 bytes.
clear16:
	ADD  dst_ptr, len, dstend // dstend points just past the last destination byte
	CMP  $8, len
	BLT  clear7
	MOVD ZR, (dst_ptr)
	MOVD ZR, -8(dstend)
	RET

clear7:
	TBZ  $2, len, clear3
	MOVW ZR, (dst_ptr)
	MOVW ZR, -4(dstend)
	RET

clear3:
	TBZ  $1, len, clear1
	MOVH ZR, (dst_ptr)
	MOVH ZR, -2(dstend)
	RET

clear1:
	MOVBU ZR, (dst_ptr)

clear0:
	RET

#undef dst_ptr
#undef len
#undef dstend

// INIT_ZERO initializes |zero| to $0x0.
//
// Every function must call this before (transitivelu) invoking
// AES_ROUND.
#define INIT_ZERO() VEOR zero.B16, zero.B16, zero.B16

// AES_ROUND performs one round of AES on |in|.
//
// Uses |zero|.
#define AES_ROUND(in, rk) \
	AESE  zero.B16, in.B16       \
	AESMC in.B16, in.B16         \
	VEOR  rk.B16, in.B16, in.B16

// CLEAR_STATE128L clears |s{0..7}|.
#define CLEAR_STATE128L() \
	VEOR s0.B16, s0.B16, s0.B16 \
	VEOR s1.B16, s1.B16, s1.B16 \
	VEOR s2.B16, s2.B16, s2.B16 \
	VEOR s3.B16, s3.B16, s3.B16 \
	VEOR s4.B16, s4.B16, s4.B16 \
	VEOR s5.B16, s5.B16, s5.B16 \
	VEOR s6.B16, s6.B16, s6.B16 \
	VEOR s7.B16, s7.B16, s7.B16

// UPDATE_STATE128L performs AEGIS-128L Update.
//
// Uses |s{0..7}|, |zero|, and |stmp{0,1}|.
#define UPDATE_STATE128L(m0, m1) \
	VMOV  s7.B16, stmp1.B16         \
	                                \
	VMOV  s6.B16, stmp0.B16         \
	AESE  zero.B16, stmp0.B16       \
	AESMC stmp0.B16, stmp0.B16      \
	VEOR  s7.B16, stmp0.B16, s7.B16 \
	                                \
	VMOV  s5.B16, stmp0.B16         \
	AESE  zero.B16, stmp0.B16       \
	AESMC stmp0.B16, stmp0.B16      \
	VEOR  s6.B16, stmp0.B16, s6.B16 \
	                                \
	VMOV  s4.B16, stmp0.B16         \
	AESE  zero.B16, stmp0.B16       \
	AESMC stmp0.B16, stmp0.B16      \
	VEOR  s5.B16, stmp0.B16, s5.B16 \
	                                \
	VMOV  s3.B16, stmp0.B16         \
	AESE  zero.B16, stmp0.B16       \
	AESMC stmp0.B16, stmp0.B16      \
	VEOR  s4.B16, m1.B16, s4.B16    \
	VEOR  s4.B16, stmp0.B16, s4.B16 \
	                                \
	VMOV  s2.B16, stmp0.B16         \
	AESE  zero.B16, stmp0.B16       \
	AESMC stmp0.B16, stmp0.B16      \
	VEOR  s3.B16, stmp0.B16, s3.B16 \
	                                \
	VMOV  s1.B16, stmp0.B16         \
	AESE  zero.B16, stmp0.B16       \
	AESMC stmp0.B16, stmp0.B16      \
	VEOR  s2.B16, stmp0.B16, s2.B16 \
	                                \
	VMOV  s0.B16, stmp0.B16         \
	AESE  zero.B16, stmp0.B16       \
	AESMC stmp0.B16, stmp0.B16      \
	VEOR  s1.B16, stmp0.B16, s1.B16 \
	                                \
	AESE  zero.B16, stmp1.B16       \
	AESMC stmp1.B16, stmp1.B16      \
	VEOR  s0.B16, m0.B16, s0.B16    \
	VEOR  s0.B16, stmp1.B16, s0.B16

// UPDATE_STATE128L_SHA3 performs AEGIS-128L Update with SHA-3
// instructions.
//
// Uses |s{0..7}|, |zero|, and |stmp{0,1}|.
#define UPDATE_STATE128L_SHA3(m0, m1) \
	VMOV  s7.B16, stmp1.B16                 \
	                                        \
	VMOV  s6.B16, stmp0.B16                 \
	AESE  zero.B16, stmp0.B16               \
	AESMC stmp0.B16, stmp0.B16              \
	VEOR  s7.B16, stmp0.B16, s7.B16         \
	                                        \
	VMOV  s5.B16, stmp0.B16                 \
	AESE  zero.B16, stmp0.B16               \
	AESMC stmp0.B16, stmp0.B16              \
	VEOR  s6.B16, stmp0.B16, s6.B16         \
	                                        \
	VMOV  s4.B16, stmp0.B16                 \
	AESE  zero.B16, stmp0.B16               \
	AESMC stmp0.B16, stmp0.B16              \
	VEOR  s5.B16, stmp0.B16, s5.B16         \
	                                        \
	VMOV  s3.B16, stmp0.B16                 \
	AESE  zero.B16, stmp0.B16               \
	AESMC stmp0.B16, stmp0.B16              \
	VEOR3 s4.B16, m1.B16, stmp0.B16, s4.B16 \
	                                        \
	VMOV  s2.B16, stmp0.B16                 \
	AESE  zero.B16, stmp0.B16               \
	AESMC stmp0.B16, stmp0.B16              \
	VEOR  s3.B16, stmp0.B16, s3.B16         \
	                                        \
	VMOV  s1.B16, stmp0.B16                 \
	AESE  zero.B16, stmp0.B16               \
	AESMC stmp0.B16, stmp0.B16              \
	VEOR  s2.B16, stmp0.B16, s2.B16         \
	                                        \
	VMOV  s0.B16, stmp0.B16                 \
	AESE  zero.B16, stmp0.B16               \
	AESMC stmp0.B16, stmp0.B16              \
	VEOR  s1.B16, stmp0.B16, s1.B16         \
	                                        \
	AESE  zero.B16, stmp1.B16               \
	AESMC stmp1.B16, stmp1.B16              \
	VEOR3 s0.B16, m0.B16, stmp1.B16, s0.B16

// func update128LAsm(s *state128L, m *[BlockSize128L]byte)
TEXT ·update128LAsm(SB), NOSPLIT, $0-16
#define s_ptr R0
#define m_ptr R1
#define have_sha3 R2
#define m0 V30
#define m1 V31

#define REVERSE_STATE() \
	VREV64 s0.B16, s0.B16 \
	VREV64 s1.B16, s1.B16 \
	VREV64 s2.B16, s2.B16 \
	VREV64 s3.B16, s3.B16 \
	VREV64 s4.B16, s4.B16 \
	VREV64 s5.B16, s5.B16 \
	VREV64 s6.B16, s6.B16 \
	VREV64 s7.B16, s7.B16 \

	INIT_ZERO()
	PUSH_DIT()
	LDP    s+0(FP), (s_ptr, m_ptr)
	VLD1.P 64(s_ptr), [s0.B16, s1.B16, s2.B16, s3.B16]
	VLD1.P 64(s_ptr), [s4.B16, s5.B16, s6.B16, s7.B16]
	REVERSE_STATE()
	VLD1   (m_ptr), [m0.B16, m1.B16]

	MOVBU ·haveSHA3(SB), have_sha3
	CBNZ  have_sha3, update_sha3

update:
	UPDATE_STATE128L(m0, m1)
	B reverse

update_sha3:
	UPDATE_STATE128L_SHA3(m0, m1)

reverse:
	REVERSE_STATE()

	SUB    $128, s_ptr
	VST1.P [s0.B16, s1.B16, s2.B16, s3.B16], 64(s_ptr)
	VST1.P [s4.B16, s5.B16, s6.B16, s7.B16], 64(s_ptr)
	POP_DIT()
	RET

#undef REVERSE_STATE
#undef s_ptr
#undef m_ptr
#undef have_sha3
#undef m0
#undef m1

// seal128LAsm 一次性加密：密文写 out（长度等于明文），16 字节标签写 tag。
// func seal128LAsm(key *[KeySize128L]byte, nonce *[NonceSize128L]byte, out, plaintext, additionalData, tag []byte)
TEXT ·seal128LAsm(SB), NOSPLIT, $32-112
#define src_ptr R1
#define dst_ptr R2
#define remain R3
#define key_ptr R4
#define nonce_ptr R5
#define ad_len R6
#define pt_len R7
#define stack_ptr R8
#define tag_ptr R9

#define vkey V11
#define vnonce V12
#define C0 V13
#define C1 V14
#define z0 V15
#define z1 V16
#define t0 V17
#define t1 V18
#define out0 V19
#define out1 V20
#define t V21
#define tag V22

	PUSH_DIT()
	INIT_ZERO()

	MOVD out_base+16(FP), dst_ptr

	// 0(RSP) 是保存的 LR，暂存缓冲从 8(RSP) 起的局部变量区开始
	ADD $8, RSP, stack_ptr

initState:
	VMOVQ $0x0d08050302010100, $0x6279e99059372215, C0
	VMOVQ $0xf12fc26d55183ddb, $0xdd28b57342311120, C1

	MOVD key+0(FP), key_ptr
	MOVD nonce+8(FP), nonce_ptr

	// S0 = key ^ nonce
	VLD1 (key_ptr), [vkey.B16]
	VLD1 (nonce_ptr), [vnonce.B16]
	VEOR vkey.B16, vnonce.B16, s0.B16

	// S1 = C1
	VMOV C1.B16, s1.B16

	// S2 = C0
	VMOV C0.B16, s2.B16

	// S3 = C1
	VMOV C1.B16, s3.B16

	// S4 = key ^ nonce
	VEOR vkey.B16, vnonce.B16, s4.B16

	// S5 = key ^ C0
	VEOR vkey.B16, C0.B16, s5.B16

	// S6 = key ^ C1
	VEOR vkey.B16, C1.B16, s6.B16

	// S7 = key ^ C0
	VEOR vkey.B16, C0.B16, s7.B16

	// Repeat(10, Update(nonce, key))
	UPDATE_STATE128L(vnonce, vkey)
	UPDATE_STATE128L(vnonce, vkey)
	UPDATE_STATE128L(vnonce, vkey)
	UPDATE_STATE128L(vnonce, vkey)
	UPDATE_STATE128L(vnonce, vkey)
	UPDATE_STATE128L(vnonce, vkey)
	UPDATE_STATE128L(vnonce, vkey)
	UPDATE_STATE128L(vnonce, vkey)
	UPDATE_STATE128L(vnonce, vkey)
	UPDATE_STATE128L(vnonce, vkey)

auth:
	MOVD additionalData_len+72(FP), remain
	CBZ  remain, encrypt

	MOVD additionalData_base+64(FP), src_ptr
	CMP  $32, remain
	BLT  authPartial

authFull:
	// t0, t1 = Split(xi, 128)
	VLD1.P 32(src_ptr), [t0.B16, t1.B16]

	// Update(t0, t1)
	UPDATE_STATE128L(t0, t1)

	SUB $32, remain, remain
	CMP $32, remain
	BGE authFull
	CBZ remain, encrypt

authPartial:
	STP  (ZR, ZR), (0*8)(stack_ptr)
	STP  (ZR, ZR), (2*8)(stack_ptr)
	CALL copy32<>(SB)

	// t0, t1 = Split(xi, 128)
	VLD1 (stack_ptr), [t0.B16, t1.B16]

	// Update(t0, t1)
	UPDATE_STATE128L(t0, t1)

encrypt:
	MOVD plaintext_len+48(FP), remain
	CBZ  remain, finalize

	MOVD plaintext_base+40(FP), src_ptr
	CMP  $32, remain
	BLT  encryptPartial

encryptFull:
	// z0 = S6 ^ S1 ^ (S2 & S3)
	VAND s2.B16, s3.B16, z0.B16
	VEOR z0.B16, s6.B16, z0.B16
	VEOR z0.B16, s1.B16, z0.B16

	// z1 = S2 ^ S5 ^ (S6 & S7)
	VAND s6.B16, s7.B16, z1.B16
	VEOR z1.B16, s2.B16, z1.B16
	VEOR z1.B16, s5.B16, z1.B16

	// t0, t1 = Split(xi, 128)
	VLD1.P 32(src_ptr), [t0.B16, t1.B16]

	// out0 = t0 ^ z0
	// out1 = t1 ^ z1
	VEOR t0.B16, z0.B16, out0.B16
	VEOR t1.B16, z1.B16, out1.B16

	// Update(t0, t1)
	UPDATE_STATE128L(t0, t1)

	// ci = out0 || out1
	VST1.P [out0.B16, out1.B16], 32(dst_ptr)

	SUB $32, remain, remain
	CMP $32, remain
	BGE encryptFull
	CBZ remain, finalize

encryptPartial:
	// z0 = S6 ^ S1 ^ (S2 & S3)
	VAND s2.B16, s3.B16, z0.B16
	VEOR z0.B16, s6.B16, z0.B16
	VEOR z0.B16, s1.B16, z0.B16

	// z1 = S2 ^ S5 ^ (S6 & S7)
	VAND s6.B16, s7.B16, z1.B16
	VEOR z1.B16, s2.B16, z1.B16
	VEOR z1.B16, s5.B16, z1.B16

	STP  (ZR, ZR), (0*8)(stack_ptr)
	STP  (ZR, ZR), (2*8)(stack_ptr)
	CALL copy32<>(SB)

	// t0, t1 = Split(xi, 128)
	VLD1 (stack_ptr), [t0.B16, t1.B16]

	// out0 = t0 ^ z0
	// out1 = t1 ^ z1
	VEOR t0.B16, z0.B16, out0.B16
	VEOR t1.B16, z1.B16, out1.B16

	// Update(t0, t1)
	UPDATE_STATE128L(t0, t1)

	// ci = out0 || out1
	VST1 [out0.B16, out1.B16], (stack_ptr)
	MOVD stack_ptr, src_ptr                // read from stack_ptr
	MOVD dst_ptr, stack_ptr                // write to dst_ptr
	CALL copy32<>(SB)

finalize:
	// t = S2 ^ (LE64(ad_len) || LE64(msg_len))
	MOVD additionalData_len+72(FP), ad_len
	MOVD plaintext_len+48(FP), pt_len
	LSL  $3, ad_len
	LSL  $3, pt_len
	VMOV ad_len, t.D[0]
	VMOV pt_len, t.D[1]
	VEOR s2.B16, t.B16, t.B16

	// Repeat(7, Update(t, t))
	UPDATE_STATE128L(t, t)
	UPDATE_STATE128L(t, t)
	UPDATE_STATE128L(t, t)
	UPDATE_STATE128L(t, t)
	UPDATE_STATE128L(t, t)
	UPDATE_STATE128L(t, t)
	UPDATE_STATE128L(t, t)

	// tag = S0 ^ S1 ^ S2 ^ S3 ^ S4 ^ S5 ^ S6
	VEOR s0.B16, s1.B16, tag.B16
	VEOR s2.B16, tag.B16, tag.B16
	VEOR s3.B16, tag.B16, tag.B16
	VEOR s4.B16, tag.B16, tag.B16
	VEOR s5.B16, tag.B16, tag.B16
	VEOR s6.B16, tag.B16, tag.B16

	MOVD tag_base+88(FP), tag_ptr
	VST1 [tag.B16], (tag_ptr)

done:
	CLEAR_STATE128L()
	POP_DIT()

	RET

#undef src_ptr
#undef dst_ptr
#undef remain
#undef key_ptr
#undef nonce_ptr
#undef ad_len
#undef pt_len
#undef stack_ptr
#undef tag_ptr

#undef vkey
#undef vnonce
#undef C0
#undef C1
#undef z0
#undef z1
#undef t0
#undef t1
#undef out0
#undef out1
#undef t
#undef tag

// seal128LAsmSHA3 同 seal128LAsm，只是状态更新走 VEOR3。
// func seal128LAsmSHA3(key *[KeySize128L]byte, nonce *[NonceSize128L]byte, out, plaintext, additionalData, tag []byte)
TEXT ·seal128LAsmSHA3(SB), NOSPLIT, $32-112
#define src_ptr R1
#define dst_ptr R2
#define remain R3
#define key_ptr R4
#define nonce_ptr R5
#define ad_len R6
#define pt_len R7
#define stack_ptr R8
#define tag_ptr R9

#define vkey V11
#define vnonce V12
#define C0 V13
#define C1 V14
#define z0 V15
#define z1 V16
#define t0 V17
#define t1 V18
#define out0 V19
#define out1 V20
#define t V21
#define tag V22

	PUSH_DIT()
	INIT_ZERO()

	MOVD out_base+16(FP), dst_ptr

	ADD $8, RSP, stack_ptr

initState:
	VMOVQ $0x0d08050302010100, $0x6279e99059372215, C0
	VMOVQ $0xf12fc26d55183ddb, $0xdd28b57342311120, C1

	MOVD key+0(FP), key_ptr
	MOVD nonce+8(FP), nonce_ptr

	// S0 = key ^ nonce
	VLD1 (key_ptr), [vkey.B16]
	VLD1 (nonce_ptr), [vnonce.B16]
	VEOR vkey.B16, vnonce.B16, s0.B16

	// S1 = C1
	VMOV C1.B16, s1.B16

	// S2 = C0
	VMOV C0.B16, s2.B16

	// S3 = C1
	VMOV C1.B16, s3.B16

	// S4 = key ^ nonce
	VEOR vkey.B16, vnonce.B16, s4.B16

	// S5 = key ^ C0
	VEOR vkey.B16, C0.B16, s5.B16

	// S6 = key ^ C1
	VEOR vkey.B16, C1.B16, s6.B16

	// S7 = key ^ C0
	VEOR vkey.B16, C0.B16, s7.B16

	// Repeat(10, Update(nonce, key))
	UPDATE_STATE128L_SHA3(vnonce, vkey)
	UPDATE_STATE128L_SHA3(vnonce, vkey)
	UPDATE_STATE128L_SHA3(vnonce, vkey)
	UPDATE_STATE128L_SHA3(vnonce, vkey)
	UPDATE_STATE128L_SHA3(vnonce, vkey)
	UPDATE_STATE128L_SHA3(vnonce, vkey)
	UPDATE_STATE128L_SHA3(vnonce, vkey)
	UPDATE_STATE128L_SHA3(vnonce, vkey)
	UPDATE_STATE128L_SHA3(vnonce, vkey)
	UPDATE_STATE128L_SHA3(vnonce, vkey)

auth:
	MOVD additionalData_len+72(FP), remain
	CBZ  remain, encrypt

	MOVD additionalData_base+64(FP), src_ptr
	CMP  $32, remain
	BLT  authPartial

authFull:
	// t0, t1 = Split(xi, 128)
	VLD1.P 32(src_ptr), [t0.B16, t1.B16]

	// Update(t0, t1)
	UPDATE_STATE128L_SHA3(t0, t1)

	SUB $32, remain, remain
	CMP $32, remain
	BGE authFull
	CBZ remain, encrypt

authPartial:
	STP  (ZR, ZR), (0*8)(stack_ptr)
	STP  (ZR, ZR), (2*8)(stack_ptr)
	CALL copy32<>(SB)

	// t0, t1 = Split(xi, 128)
	VLD1 (stack_ptr), [t0.B16, t1.B16]

	// Update(t0, t1)
	UPDATE_STATE128L_SHA3(t0, t1)

encrypt:
	MOVD plaintext_len+48(FP), remain
	CBZ  remain, finalize

	MOVD plaintext_base+40(FP), src_ptr
	CMP  $32, remain
	BLT  encryptPartial

encryptFull:
	// z0 = S6 ^ S1 ^ (S2 & S3)
	VAND  s2.B16, s3.B16, z0.B16
	VEOR3 s6.B16, s1.B16, z0.B16, z0.B16

	// z1 = S2 ^ S5 ^ (S6 & S7)
	VAND  s6.B16, s7.B16, z1.B16
	VEOR3 s2.B16, s5.B16, z1.B16, z1.B16

	// t0, t1 = Split(xi, 128)
	VLD1.P 32(src_ptr), [t0.B16, t1.B16]

	// out0 = t0 ^ z0
	// out1 = t1 ^ z1
	VEOR t0.B16, z0.B16, out0.B16
	VEOR t1.B16, z1.B16, out1.B16

	// Update(t0, t1)
	UPDATE_STATE128L_SHA3(t0, t1)

	// ci = out0 || out1
	VST1.P [out0.B16, out1.B16], 32(dst_ptr)

	SUB $32, remain, remain
	CMP $32, remain
	BGE encryptFull
	CBZ remain, finalize

encryptPartial:
	// z0 = S6 ^ S1 ^ (S2 & S3)
	VAND  s2.B16, s3.B16, z0.B16
	VEOR3 s6.B16, s1.B16, z0.B16, z0.B16

	// z1 = S2 ^ S5 ^ (S6 & S7)
	VAND  s6.B16, s7.B16, z1.B16
	VEOR3 s2.B16, s5.B16, z1.B16, z1.B16

	STP  (ZR, ZR), (0*8)(stack_ptr)
	STP  (ZR, ZR), (2*8)(stack_ptr)
	CALL copy32<>(SB)

	// t0, t1 = Split(xi, 128)
	VLD1 (stack_ptr), [t0.B16, t1.B16]

	// out0 = t0 ^ z0
	// out1 = t1 ^ z1
	VEOR t0.B16, z0.B16, out0.B16
	VEOR t1.B16, z1.B16, out1.B16

	// Update(t0, t1)
	UPDATE_STATE128L_SHA3(t0, t1)

	// ci = out0 || out1
	VST1 [out0.B16, out1.B16], (stack_ptr)
	MOVD stack_ptr, src_ptr                // read from stack_ptr
	MOVD dst_ptr, stack_ptr                // write to dst_ptr
	CALL copy32<>(SB)

finalize:
	// t = S2 ^ (LE64(ad_len) || LE64(msg_len))
	MOVD additionalData_len+72(FP), ad_len
	MOVD plaintext_len+48(FP), pt_len
	LSL  $3, ad_len
	LSL  $3, pt_len
	VMOV ad_len, t.D[0]
	VMOV pt_len, t.D[1]
	VEOR s2.B16, t.B16, t.B16

	// Repeat(7, Update(t, t))
	UPDATE_STATE128L_SHA3(t, t)
	UPDATE_STATE128L_SHA3(t, t)
	UPDATE_STATE128L_SHA3(t, t)
	UPDATE_STATE128L_SHA3(t, t)
	UPDATE_STATE128L_SHA3(t, t)
	UPDATE_STATE128L_SHA3(t, t)
	UPDATE_STATE128L_SHA3(t, t)

	// tag = S0 ^ S1 ^ S2 ^ S3 ^ S4 ^ S5 ^ S6
	VEOR3 s0.B16, s1.B16, s2.B16, tag.B16
	VEOR3 s3.B16, s4.B16, tag.B16, tag.B16
	VEOR3 s5.B16, s6.B16, tag.B16, tag.B16

	MOVD tag_base+88(FP), tag_ptr
	VST1 [tag.B16], (tag_ptr)

done:
	CLEAR_STATE128L()
	POP_DIT()

	RET

#undef src_ptr
#undef dst_ptr
#undef remain
#undef key_ptr
#undef nonce_ptr
#undef ad_len
#undef pt_len
#undef stack_ptr
#undef tag_ptr

#undef vkey
#undef vnonce
#undef C0
#undef C1
#undef z0
#undef z1
#undef t0
#undef t1
#undef out0
#undef out1
#undef t
#undef tag

// func open128LAsm(key *[KeySize128L]byte, nonce *[NonceSize128L]byte, out, ciphertext, tag, additionalData []byte) (ok bool)
TEXT ·open128LAsm(SB), NOSPLIT, $32-113
#define src_ptr R1
#define dst_ptr R2
#define remain R3
#define key_ptr R4
#define nonce_ptr R5
#define ad_len R6
#define ct_len R7
#define stack_ptr R8
#define tag_ptr R9
#define tag_lo R10
#define tag_hi R11

#define vkey V11
#define vnonce V12
#define C0 V13
#define C1 V14
#define z0 V15
#define z1 V16
#define t0 V17
#define t1 V18
#define out0 V19
#define out1 V20
#define v0 V21
#define v1 V22
#define t V23
#define expectedTag V24
#define gotTag V25
#define fix0 V26
#define fix1 V27

	PUSH_DIT()
	INIT_ZERO()

	MOVD out_base+16(FP), dst_ptr

	ADD $8, RSP, stack_ptr

initState:
	VMOVQ $0x0d08050302010100, $0x6279e99059372215, C0
	VMOVQ $0xf12fc26d55183ddb, $0xdd28b57342311120, C1

	MOVD key+0(FP), key_ptr
	MOVD nonce+8(FP), nonce_ptr

	// S0 = key ^ nonce
	VLD1 (key_ptr), [vkey.B16]
	VLD1 (nonce_ptr), [vnonce.B16]
	VEOR vkey.B16, vnonce.B16, s0.B16

	// S1 = C1
	VMOV C1.B16, s1.B16

	// S2 = C0
	VMOV C0.B16, s2.B16

	// S3 = C1
	VMOV C1.B16, s3.B16

	// S4 = key ^ nonce
	VEOR vkey.B16, vnonce.B16, s4.B16

	// S5 = key ^ C0
	VEOR vkey.B16, C0.B16, s5.B16

	// S6 = key ^ C1
	VEOR vkey.B16, C1.B16, s6.B16

	// S7 = key ^ C0
	VEOR vkey.B16, C0.B16, s7.B16

	// Repeat(10, Update(nonce, key))
	UPDATE_STATE128L(vnonce, vkey)
	UPDATE_STATE128L(vnonce, vkey)
	UPDATE_STATE128L(vnonce, vkey)
	UPDATE_STATE128L(vnonce, vkey)
	UPDATE_STATE128L(vnonce, vkey)
	UPDATE_STATE128L(vnonce, vkey)
	UPDATE_STATE128L(vnonce, vkey)
	UPDATE_STATE128L(vnonce, vkey)
	UPDATE_STATE128L(vnonce, vkey)
	UPDATE_STATE128L(vnonce, vkey)

auth:
	MOVD additionalData_len+96(FP), remain
	CBZ  remain, decrypt

	MOVD additionalData_base+88(FP), src_ptr
	CMP  $32, remain
	BLT  authPartial

authFull:
	// t0, t1 = Split(xi, 128)
	VLD1.P 32(src_ptr), [t0.B16, t1.B16]

	// Update(t0, t1)
	UPDATE_STATE128L(t0, t1)

	SUB $32, remain, remain
	CMP $32, remain
	BGE authFull
	CBZ remain, decrypt

authPartial:
	STP  (ZR, ZR), (0*8)(stack_ptr)
	STP  (ZR, ZR), (2*8)(stack_ptr)
	CALL copy32<>(SB)

	// t0, t1 = Split(xi, 128)
	VLD1 (stack_ptr), [t0.B16, t1.B16]

	// Update(t0, t1)
	UPDATE_STATE128L(t0, t1)

decrypt:
	MOVD ciphertext_len+48(FP), remain
	CBZ  remain, finalize

	MOVD ciphertext_base+40(FP), src_ptr
	CMP  $32, remain
	BLT  decryptPartial

decryptFull:
	// z0 = S6 ^ S1 ^ (S2 & S3)
	VAND s2.B16, s3.B16, z0.B16
	VEOR z0.B16, s6.B16, z0.B16
	VEOR z0.B16, s1.B16, z0.B16

	// z1 = S2 ^ S5 ^ (S6 & S7)
	VAND s6.B16, s7.B16, z1.B16
	VEOR z1.B16, s2.B16, z1.B16
	VEOR z1.B16, s5.B16, z1.B16

	// t0, t1 = Split(ci, 128)
	VLD1.P 32(src_ptr), [t0.B16, t1.B16]

	// out0 = t0 ^ z0
	// out1 = t1 ^ z1
	VEOR t0.B16, z0.B16, out0.B16
	VEOR t1.B16, z1.B16, out1.B16

	// Update(out0, out1)
	UPDATE_STATE128L(out0, out1)

	// xi = out0 || out1
	VST1.P [out0.B16, out1.B16], 32(dst_ptr)

	SUB $32, remain, remain
	CMP $32, remain
	BGE decryptFull
	CBZ remain, finalize

decryptPartial:
	// z0 = S6 ^ S1 ^ (S2 & S3)
	VAND s2.B16, s3.B16, z0.B16
	VEOR z0.B16, s6.B16, z0.B16
	VEOR z0.B16, s1.B16, z0.B16

	// z1 = S2 ^ S5 ^ (S6 & S7)
	VAND s6.B16, s7.B16, z1.B16
	VEOR z1.B16, s2.B16, z1.B16
	VEOR z1.B16, s5.B16, z1.B16

	// t0, t1 = Split(Pad(cn, 256), 128)
	STP  (ZR, ZR), (0*8)(stack_ptr)
	STP  (ZR, ZR), (2*8)(stack_ptr)
	CALL copy32<>(SB)
	VLD1 (stack_ptr), [t0.B16, t1.B16]

	// out0 = t0 ^ z0
	// out1 = t1 ^ z1
	VEOR t0.B16, z0.B16, out0.B16
	VEOR t1.B16, z1.B16, out1.B16

	// xn = Truncate(out0 || out1, |cn|)
	STP  (ZR, ZR), (0*8)(stack_ptr)
	STP  (ZR, ZR), (2*8)(stack_ptr)
	VST1 [out0.B16, out1.B16], (stack_ptr)
	MOVD stack_ptr, src_ptr                // read from stack_ptr
	MOVD dst_ptr, stack_ptr                // write to dst_ptr
	CALL copy32<>(SB)
	MOVD src_ptr, stack_ptr                // reset stack_ptr

	// v0, v1 = Split(Pad(xn, 256), 128)
	VLD1 (stack_ptr), [v0.B16, v1.B16]

	// Update(v0, v1)
	UPDATE_STATE128L(v0, v1)

	// Fix s0 and s4 which were incorrectly calculated because
	// bytes 32-|cn| in |stack_ptr| weren't cleared before
	// loading (v0, v1). Alternatively, we could clear those
	// bits, but this results in simpler code.
	CALL clear32<>(SB)
	VLD1 (stack_ptr), [fix0.B16, fix1.B16]
	VEOR fix0.B16, s0.B16, s0.B16
	VEOR fix1.B16, s4.B16, s4.B16

finalize:
	// t = S2 ^ (LE64(ad_len) || LE64(msg_len))
	MOVD additionalData_len+96(FP), ad_len
	MOVD ciphertext_len+48(FP), ct_len
	LSL  $3, ad_len
	LSL  $3, ct_len
	VMOV ad_len, t.D[0]
	VMOV ct_len, t.D[1]
	VEOR s2.B16, t.B16, t.B16

	// Repeat(7, Update(t, t))
	UPDATE_STATE128L(t, t)
	UPDATE_STATE128L(t, t)
	UPDATE_STATE128L(t, t)
	UPDATE_STATE128L(t, t)
	UPDATE_STATE128L(t, t)
	UPDATE_STATE128L(t, t)
	UPDATE_STATE128L(t, t)

	// tag = S0 ^ S1 ^ S2 ^ S3 ^ S4 ^ S5 ^ S6
	VEOR s0.B16, s1.B16, expectedTag.B16
	VEOR s2.B16, expectedTag.B16, expectedTag.B16
	VEOR s3.B16, expectedTag.B16, expectedTag.B16
	VEOR s4.B16, expectedTag.B16, expectedTag.B16
	VEOR s5.B16, expectedTag.B16, expectedTag.B16
	VEOR s6.B16, expectedTag.B16, expectedTag.B16

constantTimeCompare:
	MOVD tag_base+64(FP), tag_ptr
	VLD1 (tag_ptr), [gotTag.B16]
	VEOR expectedTag.B16, gotTag.B16, gotTag.B16
	VMOV gotTag.D[0], tag_lo
	VMOV gotTag.D[1], tag_hi

	// tag_lo = 0 iff tag == expectedTag
	EOR tag_hi, tag_lo, tag_lo
	CMP $0, tag_lo

	// tag_lo = 1 iff tag_lo == 0
	//          0 otherwise
	CSET  EQ, tag_lo
	MOVBU tag_lo, ok+112(FP)

done:
	STP (ZR, ZR), (stack_ptr)
	STP (ZR, ZR), 16(stack_ptr)
	CLEAR_STATE128L()
	POP_DIT()

	RET

#undef src_ptr
#undef dst_ptr
#undef remain
#undef key_ptr
#undef nonce_ptr
#undef ad_len
#undef ct_len
#undef stack_ptr
#undef tag_ptr
#undef tag_lo
#undef tag_hi

#undef vkey
#undef vnonce
#undef C0
#undef C1
#undef z0
#undef z1
#undef t0
#undef t1
#undef out0
#undef out1
#undef v0
#undef v1
#undef t
#undef expectedTag
#undef gotTag
#undef fix0
#undef fix1

// func open128LAsmSHA3(key *[KeySize128L]byte, nonce *[NonceSize128L]byte, out, ciphertext, tag, additionalData []byte) (ok bool)
TEXT ·open128LAsmSHA3(SB), NOSPLIT, $32-113
#define src_ptr R1
#define dst_ptr R2
#define remain R3
#define key_ptr R4
#define nonce_ptr R5
#define ad_len R6
#define ct_len R7
#define stack_ptr R8
#define tag_ptr R9
#define tag_lo R10
#define tag_hi R11

#define vkey V11
#define vnonce V12
#define C0 V13
#define C1 V14
#define z0 V15
#define z1 V16
#define t0 V17
#define t1 V18
#define out0 V19
#define out1 V20
#define v0 V21
#define v1 V22
#define t V23
#define expectedTag V24
#define gotTag V25
#define fix0 V26
#define fix1 V27

	PUSH_DIT()
	INIT_ZERO()

	MOVD out_base+16(FP), dst_ptr

	ADD $8, RSP, stack_ptr

initState:
	VMOVQ $0x0d08050302010100, $0x6279e99059372215, C0
	VMOVQ $0xf12fc26d55183ddb, $0xdd28b57342311120, C1

	MOVD key+0(FP), key_ptr
	MOVD nonce+8(FP), nonce_ptr

	// S0 = key ^ nonce
	VLD1 (key_ptr), [vkey.B16]
	VLD1 (nonce_ptr), [vnonce.B16]
	VEOR vkey.B16, vnonce.B16, s0.B16

	// S1 = C1
	VMOV C1.B16, s1.B16

	// S2 = C0
	VMOV C0.B16, s2.B16

	// S3 = C1
	VMOV C1.B16, s3.B16

	// S4 = key ^ nonce
	VEOR vkey.B16, vnonce.B16, s4.B16

	// S5 = key ^ C0
	VEOR vkey.B16, C0.B16, s5.B16

	// S6 = key ^ C1
	VEOR vkey.B16, C1.B16, s6.B16

	// S7 = key ^ C0
	VEOR vkey.B16, C0.B16, s7.B16

	// Repeat(10, Update(nonce, key))
	UPDATE_STATE128L_SHA3(vnonce, vkey)
	UPDATE_STATE128L_SHA3(vnonce, vkey)
	UPDATE_STATE128L_SHA3(vnonce, vkey)
	UPDATE_STATE128L_SHA3(vnonce, vkey)
	UPDATE_STATE128L_SHA3(vnonce, vkey)
	UPDATE_STATE128L_SHA3(vnonce, vkey)
	UPDATE_STATE128L_SHA3(vnonce, vkey)
	UPDATE_STATE128L_SHA3(vnonce, vkey)
	UPDATE_STATE128L_SHA3(vnonce, vkey)
	UPDATE_STATE128L_SHA3(vnonce, vkey)

auth:
	MOVD additionalData_len+96(FP), remain
	CBZ  remain, decrypt

	MOVD additionalData_base+88(FP), src_ptr
	CMP  $32, remain
	BLT  authPartial

authFull:
	// t0, t1 = Split(xi, 128)
	VLD1.P 32(src_ptr), [t0.B16, t1.B16]

	// Update(t0, t1)
	UPDATE_STATE128L(t0, t1)

	SUB $32, remain, remain
	CMP $32, remain
	BGE authFull
	CBZ remain, decrypt

authPartial:
	STP  (ZR, ZR), (0*8)(stack_ptr)
	STP  (ZR, ZR), (2*8)(stack_ptr)
	CALL copy32<>(SB)

	// t0, t1 = Split(xi, 128)
	VLD1 (stack_ptr), [t0.B16, t1.B16]

	// Update(t0, t1)
	UPDATE_STATE128L_SHA3(t0, t1)

decrypt:
	MOVD ciphertext_len+48(FP), remain
	CBZ  remain, finalize

	MOVD ciphertext_base+40(FP), src_ptr
	CMP  $32, remain
	BLT  decryptPartial

decryptFull:
	// z0 = S6 ^ S1 ^ (S2 & S3)
	VAND  s2.B16, s3.B16, z0.B16
	VEOR3 s6.B16, s1.B16, z0.B16, z0.B16

	// z1 = S2 ^ S5 ^ (S6 & S7)
	VAND  s6.B16, s7.B16, z1.B16
	VEOR3 s2.B16, s5.B16, z1.B16, z1.B16

	// t0, t1 = Split(ci, 128)
	VLD1.P 32(src_ptr), [t0.B16, t1.B16]

	// out0 = t0 ^ z0
	// out1 = t1 ^ z1
	VEOR t0.B16, z0.B16, out0.B16
	VEOR t1.B16, z1.B16, out1.B16

	// Update(out0, out1)
	UPDATE_STATE128L_SHA3(out0, out1)

	// xi = out0 || out1
	VST1.P [out0.B16, out1.B16], 32(dst_ptr)

	SUB $32, remain, remain
	CMP $32, remain
	BGE decryptFull
	CBZ remain, finalize

decryptPartial:
	// z0 = S6 ^ S1 ^ (S2 & S3)
	VAND  s2.B16, s3.B16, z0.B16
	VEOR3 s6.B16, s1.B16, z0.B16, z0.B16

	// z1 = S2 ^ S5 ^ (S6 & S7)
	VAND  s6.B16, s7.B16, z1.B16
	VEOR3 s2.B16, s5.B16, z1.B16, z1.B16

	// t0, t1 = Split(Pad(cn, 256), 128)
	STP  (ZR, ZR), (0*8)(stack_ptr)
	STP  (ZR, ZR), (2*8)(stack_ptr)
	CALL copy32<>(SB)
	VLD1 (stack_ptr), [t0.B16, t1.B16]

	// out0 = t0 ^ z0
	// out1 = t1 ^ z1
	VEOR t0.B16, z0.B16, out0.B16
	VEOR t1.B16, z1.B16, out1.B16

	// xn = Truncate(out0 || out1, |cn|)
	STP  (ZR, ZR), (0*8)(stack_ptr)
	STP  (ZR, ZR), (2*8)(stack_ptr)
	VST1 [out0.B16, out1.B16], (stack_ptr)
	MOVD stack_ptr, src_ptr                // read from stack_ptr
	MOVD dst_ptr, stack_ptr                // write to dst_ptr
	CALL copy32<>(SB)
	MOVD src_ptr, stack_ptr                // reset stack_ptr

	// v0, v1 = Split(Pad(xn, 256), 128)
	VLD1 (stack_ptr), [v0.B16, v1.B16]

	// Update(v0, v1)
	UPDATE_STATE128L_SHA3(v0, v1)

	// Fix s0 and s4 which were incorrectly calculated because
	// bytes 32-|cn| in |stack_ptr| weren't cleared before
	// loading (v0, v1). Alternatively, we could clear those
	// bits, but this results in simpler code.
	CALL clear32<>(SB)
	VLD1 (stack_ptr), [fix0.B16, fix1.B16]
	VEOR fix0.B16, s0.B16, s0.B16
	VEOR fix1.B16, s4.B16, s4.B16

finalize:
	// t = S2 ^ (LE64(ad_len) || LE64(msg_len))
	MOVD additionalData_len+96(FP), ad_len
	MOVD ciphertext_len+48(FP), ct_len
	LSL  $3, ad_len
	LSL  $3, ct_len
	VMOV ad_len, t.D[0]
	VMOV ct_len, t.D[1]
	VEOR s2.B16, t.B16, t.B16

	// Repeat(7, Update(t, t))
	UPDATE_STATE128L_SHA3(t, t)
	UPDATE_STATE128L_SHA3(t, t)
	UPDATE_STATE128L_SHA3(t, t)
	UPDATE_STATE128L_SHA3(t, t)
	UPDATE_STATE128L_SHA3(t, t)
	UPDATE_STATE128L_SHA3(t, t)
	UPDATE_STATE128L_SHA3(t, t)

	// tag = S0 ^ S1 ^ S2 ^ S3 ^ S4 ^ S5 ^ S6
	VEOR3 s0.B16, s1.B16, s2.B16, expectedTag.B16
	VEOR3 s3.B16, s4.B16, expectedTag.B16, expectedTag.B16
	VEOR3 s5.B16, s6.B16, expectedTag.B16, expectedTag.B16

constantTimeCompare:
	MOVD tag_base+64(FP), tag_ptr
	VLD1 (tag_ptr), [gotTag.B16]
	VEOR expectedTag.B16, gotTag.B16, gotTag.B16
	VMOV gotTag.D[0], tag_lo
	VMOV gotTag.D[1], tag_hi

	// tag_lo = 0 iff tag == expectedTag
	EOR tag_hi, tag_lo, tag_lo
	CMP $0, tag_lo

	// tag_lo = 1 iff tag_lo == 0
	//          0 otherwise
	CSET  EQ, tag_lo
	MOVBU tag_lo, ok+112(FP)

done:
	STP (ZR, ZR), (stack_ptr)
	STP (ZR, ZR), 16(stack_ptr)
	CLEAR_STATE128L()
	POP_DIT()

	RET

#undef src_ptr
#undef dst_ptr
#undef remain
#undef key_ptr
#undef nonce_ptr
#undef ad_len
#undef ct_len
#undef stack_ptr
#undef tag_ptr
#undef tag_lo
#undef tag_hi

#undef vkey
#undef vnonce
#undef C0
#undef C1
#undef z0
#undef z1
#undef t0
#undef t1
#undef out0
#undef out1
#undef v0
#undef v1
#undef t
#undef expectedTag
#undef gotTag
#undef fix0
#undef fix1

// CLEAR_STATE256 clears |s{0..7}|.
#define CLEAR_STATE256() \
	VEOR s0.B16, s0.B16, s0.B16 \
	VEOR s1.B16, s1.B16, s1.B16 \
	VEOR s2.B16, s2.B16, s2.B16 \
	VEOR s3.B16, s3.B16, s3.B16 \
	VEOR s4.B16, s4.B16, s4.B16 \
	VEOR s5.B16, s5.B16, s5.B16

// UPDATE_STATE256 performs AEGIS-256 Update.
//
// Uses |s{0..5}|, |zero|, and |stmp{0,1}|.
#define UPDATE_STATE256(m) \
	VMOV  s5.B16, stmp1.B16         \
	                                \
	VMOV  s4.B16, stmp0.B16         \
	AESE  zero.B16, stmp0.B16       \
	AESMC stmp0.B16, stmp0.B16      \
	VEOR  s5.B16, stmp0.B16, s5.B16 \
	                                \
	VMOV  s3.B16, stmp0.B16         \
	AESE  zero.B16, stmp0.B16       \
	AESMC stmp0.B16, stmp0.B16      \
	VEOR  s4.B16, stmp0.B16, s4.B16 \
	                                \
	VMOV  s2.B16, stmp0.B16         \
	AESE  zero.B16, stmp0.B16       \
	AESMC stmp0.B16, stmp0.B16      \
	VEOR  s3.B16, stmp0.B16, s3.B16 \
	                                \
	VMOV  s1.B16, stmp0.B16         \
	AESE  zero.B16, stmp0.B16       \
	AESMC stmp0.B16, stmp0.B16      \
	VEOR  s2.B16, stmp0.B16, s2.B16 \
	                                \
	VMOV  s0.B16, stmp0.B16         \
	AESE  zero.B16, stmp0.B16       \
	AESMC stmp0.B16, stmp0.B16      \
	VEOR  s1.B16, stmp0.B16, s1.B16 \
	                                \
	AESE  zero.B16, stmp1.B16       \
	AESMC stmp1.B16, stmp1.B16      \
	VEOR  s0.B16, m.B16, s0.B16     \
	VEOR  s0.B16, stmp1.B16, s0.B16

// UPDATE_STATE256_SHA3 performs AEGIS-256 Update with SHA-3
// instructions.
//
// Uses |s{0..5}|, |zero|, and |stmp{0,1}|.
#define UPDATE_STATE256_SHA3(m) \
	VMOV  s5.B16, stmp1.B16                \
	                                       \
	VMOV  s4.B16, stmp0.B16                \
	AESE  zero.B16, stmp0.B16              \
	AESMC stmp0.B16, stmp0.B16             \
	VEOR  s5.B16, stmp0.B16, s5.B16        \
	                                       \
	VMOV  s3.B16, stmp0.B16                \
	AESE  zero.B16, stmp0.B16              \
	AESMC stmp0.B16, stmp0.B16             \
	VEOR  s4.B16, stmp0.B16, s4.B16        \
	                                       \
	VMOV  s2.B16, stmp0.B16                \
	AESE  zero.B16, stmp0.B16              \
	AESMC stmp0.B16, stmp0.B16             \
	VEOR  s3.B16, stmp0.B16, s3.B16        \
	                                       \
	VMOV  s1.B16, stmp0.B16                \
	AESE  zero.B16, stmp0.B16              \
	AESMC stmp0.B16, stmp0.B16             \
	VEOR  s2.B16, stmp0.B16, s2.B16        \
	                                       \
	VMOV  s0.B16, stmp0.B16                \
	AESE  zero.B16, stmp0.B16              \
	AESMC stmp0.B16, stmp0.B16             \
	VEOR  s1.B16, stmp0.B16, s1.B16        \
	                                       \
	AESE  zero.B16, stmp1.B16              \
	AESMC stmp1.B16, stmp1.B16             \
	VEOR3 s0.B16, m.B16, stmp1.B16, s0.B16

// func update256Asm(s *state256, m *[BlockSize256]byte)
TEXT ·update256Asm(SB), NOSPLIT, $0-16
#define s_ptr R0
#define m_ptr R1
#define have_sha3 R2
#define m V30

#define REVERSE_STATE() \
	VREV64 s0.B16, s0.B16 \
	VREV64 s1.B16, s1.B16 \
	VREV64 s2.B16, s2.B16 \
	VREV64 s3.B16, s3.B16 \
	VREV64 s4.B16, s4.B16 \
	VREV64 s5.B16, s5.B16 \

	INIT_ZERO()
	PUSH_DIT()
	LDP    s+0(FP), (s_ptr, m_ptr)
	VLD1.P 64(s_ptr), [s0.B16, s1.B16, s2.B16, s3.B16]
	VLD1.P 32(s_ptr), [s4.B16, s5.B16]
	REVERSE_STATE()
	VLD1   (m_ptr), [m.B16]

	MOVBU ·haveSHA3(SB), have_sha3
	CBNZ  have_sha3, update_sha3

update:
	UPDATE_STATE256(m)
	B reverse

update_sha3:
	UPDATE_STATE256_SHA3(m)

reverse:
	REVERSE_STATE()

	SUB    $96, s_ptr
	VST1.P [s0.B16, s1.B16, s2.B16, s3.B16], 64(s_ptr)
	VST1.P [s4.B16, s5.B16], 32(s_ptr)
	POP_DIT()
	RET

#undef REVERSE_STATE
#undef s_ptr
#undef m_ptr
#undef have_sha3
#undef m

// seal256Asm 一次性加密：密文写 out（长度等于明文），16 字节标签写 tag。
// func seal256Asm(key *[KeySize256]byte, nonce *[NonceSize256]byte, out, plaintext, additionalData, tag []byte)
TEXT ·seal256Asm(SB), NOSPLIT, $16-112
#define src_ptr R1
#define dst_ptr R2
#define remain R3
#define key_ptr R4
#define nonce_ptr R5
#define ad_len R6
#define pt_len R7
#define stack_ptr R8
#define tag_ptr R9

#define k0 V11
#define k1 V12
#define n0 V13
#define n1 V14
#define kn0 V15
#define kn1 V16
#define C0 V17
#define C1 V18
#define z V19
#define xi V20
#define ci V21
#define t V22
#define tag V23

	PUSH_DIT()
	INIT_ZERO()

	MOVD out_base+16(FP), dst_ptr

	ADD $8, RSP, stack_ptr

initState:
	VMOVQ $0x0d08050302010100, $0x6279e99059372215, C0
	VMOVQ $0xf12fc26d55183ddb, $0xdd28b57342311120, C1

	MOVD key+0(FP), key_ptr
	MOVD nonce+8(FP), nonce_ptr
	VLD1 (key_ptr), [k0.B16, k1.B16]
	VLD1 (nonce_ptr), [n0.B16, n1.B16]

	// S0 = k0 ^ n0
	VEOR k0.B16, n0.B16, s0.B16

	// S1 = k1 ^ n1
	VEOR k1.B16, n1.B16, s1.B16

	// S2 = C1
	VMOV C1.B16, s2.B16

	// S3 = C0
	VMOV C0.B16, s3.B16

	// S4 = k0 ^ C0
	VEOR k0.B16, C0.B16, s4.B16

	// S5 = k1 ^ C1
	VEOR k1.B16, C1.B16, s5.B16

	// Repeat(4,
	//   Update(k0)
	//   Update(k1)
	//   Update(k0 ^ n0)
	//   Update(k1 ^ n1)
	// )
	VEOR k0.B16, n0.B16, kn0.B16
	VEOR k1.B16, n1.B16, kn1.B16

#define UPDATE() \
	UPDATE_STATE256(k0)  \
	UPDATE_STATE256(k1)  \
	UPDATE_STATE256(kn0) \
	UPDATE_STATE256(kn1)

	UPDATE()
	UPDATE()
	UPDATE()
	UPDATE()

#undef UPDATE

auth:
	MOVD additionalData_len+72(FP), remain
	CBZ  remain, encrypt

	MOVD additionalData_base+64(FP), src_ptr
	CMP  $16, remain
	BLT  authPartial

authFull:
	VLD1.P 16(src_ptr), [xi.B16]

	// Update(xi)
	UPDATE_STATE256(xi)

	SUB $16, remain, remain
	CMP $16, remain
	BGE authFull
	CBZ remain, encrypt

authPartial:
	STP  (ZR, ZR), (stack_ptr)
	CALL copy32<>(SB)
	VLD1 (stack_ptr), [xi.B16]

	// Update(xi)
	UPDATE_STATE256(xi)

encrypt:
	MOVD plaintext_len+48(FP), remain
	CBZ  remain, finalize

	MOVD plaintext_base+40(FP), src_ptr
	CMP  $16, remain
	BLT  encryptPartial

encryptFull:
	// z = S1 ^ S4 ^ S5 ^ (S2 & S3)
	VAND s2.B16, s3.B16, z.B16
	VEOR z.B16, s1.B16, z.B16
	VEOR z.B16, s4.B16, z.B16
	VEOR s5.B16, z.B16, z.B16

	VLD1.P 16(src_ptr), [xi.B16]

	// Update(xi)
	UPDATE_STATE256(xi)

	// ci = xi ^ z
	VEOR   xi.B16, z.B16, ci.B16
	VST1.P [ci.B16], 16(dst_ptr)

	SUB $16, remain, remain
	CMP $16, remain
	BGE encryptFull
	CBZ remain, finalize

encryptPartial:
	// z = S1 ^ S4 ^ S5 ^ (S2 & S3)
	VAND s2.B16, s3.B16, z.B16
	VEOR z.B16, s1.B16, z.B16
	VEOR z.B16, s4.B16, z.B16
	VEOR s5.B16, z.B16, z.B16

	STP  (ZR, ZR), (0*8)(stack_ptr)
	CALL copy32<>(SB)
	VLD1 (stack_ptr), [xi.B16]

	// Update(xi)
	UPDATE_STATE256(xi)

	// ci = xi ^ z
	VEOR xi.B16, z.B16, ci.B16
	VST1 [ci.B16], (stack_ptr)
	MOVD stack_ptr, src_ptr    // read from stack_ptr
	MOVD dst_ptr, stack_ptr    // write to dst_ptr
	CALL copy32<>(SB)

finalize:
	// t = S3 ^ (LE64(ad_len) || LE64(msg_len))
	MOVD additionalData_len+72(FP), ad_len
	MOVD plaintext_len+48(FP), pt_len
	LSL  $3, ad_len
	LSL  $3, pt_len
	VMOV ad_len, t.D[0]
	VMOV pt_len, t.D[1]
	VEOR s3.B16, t.B16, t.B16

	// Repeat(7, Update(t))
	UPDATE_STATE256(t)
	UPDATE_STATE256(t)
	UPDATE_STATE256(t)
	UPDATE_STATE256(t)
	UPDATE_STATE256(t)
	UPDATE_STATE256(t)
	UPDATE_STATE256(t)

	// tag = S0 ^ S1 ^ S2 ^ S3 ^ S4 ^ S5
	VEOR s0.B16, s1.B16, tag.B16
	VEOR s2.B16, tag.B16, tag.B16
	VEOR s3.B16, tag.B16, tag.B16
	VEOR s4.B16, tag.B16, tag.B16
	VEOR s5.B16, tag.B16, tag.B16

	MOVD tag_base+88(FP), tag_ptr
	VST1 [tag.B16], (tag_ptr)

done:
	CLEAR_STATE256()
	POP_DIT()

	RET

#undef src_ptr
#undef dst_ptr
#undef remain
#undef key_ptr
#undef nonce_ptr
#undef ad_len
#undef pt_len
#undef stack_ptr
#undef tag_ptr

#undef k0
#undef k1
#undef n0
#undef n1
#undef kn0
#undef kn1
#undef C0
#undef C1
#undef z
#undef xi
#undef ci
#undef t
#undef tag

// seal256AsmSHA3 同 seal256Asm，只是状态更新走 VEOR3。
// func seal256AsmSHA3(key *[KeySize256]byte, nonce *[NonceSize256]byte, out, plaintext, additionalData, tag []byte)
TEXT ·seal256AsmSHA3(SB), NOSPLIT, $16-112
#define src_ptr R1
#define dst_ptr R2
#define remain R3
#define key_ptr R4
#define nonce_ptr R5
#define ad_len R6
#define pt_len R7
#define stack_ptr R8
#define tag_ptr R9

#define k0 V11
#define k1 V12
#define n0 V13
#define n1 V14
#define kn0 V15
#define kn1 V16
#define C0 V17
#define C1 V18
#define z V19
#define xi V20
#define ci V21
#define t V22
#define tag V23

	PUSH_DIT()
	INIT_ZERO()

	MOVD out_base+16(FP), dst_ptr

	ADD $8, RSP, stack_ptr

initState:
	VMOVQ $0x0d08050302010100, $0x6279e99059372215, C0
	VMOVQ $0xf12fc26d55183ddb, $0xdd28b57342311120, C1

	MOVD key+0(FP), key_ptr
	MOVD nonce+8(FP), nonce_ptr
	VLD1 (key_ptr), [k0.B16, k1.B16]
	VLD1 (nonce_ptr), [n0.B16, n1.B16]

	// S0 = k0 ^ n0
	VEOR k0.B16, n0.B16, s0.B16

	// S1 = k1 ^ n1
	VEOR k1.B16, n1.B16, s1.B16

	// S2 = C1
	VMOV C1.B16, s2.B16

	// S3 = C0
	VMOV C0.B16, s3.B16

	// S4 = k0 ^ C0
	VEOR k0.B16, C0.B16, s4.B16

	// S5 = k1 ^ C1
	VEOR k1.B16, C1.B16, s5.B16

	// Repeat(4,
	//   Update(k0)
	//   Update(k1)
	//   Update(k0 ^ n0)
	//   Update(k1 ^ n1)
	// )
	VEOR k0.B16, n0.B16, kn0.B16
	VEOR k1.B16, n1.B16, kn1.B16

#define UPDATE() \
	UPDATE_STATE256_SHA3(k0)  \
	UPDATE_STATE256_SHA3(k1)  \
	UPDATE_STATE256_SHA3(kn0) \
	UPDATE_STATE256_SHA3(kn1)

	UPDATE()
	UPDATE()
	UPDATE()
	UPDATE()

#undef UPDATE

auth:
	MOVD additionalData_len+72(FP), remain
	CBZ  remain, encrypt

	MOVD additionalData_base+64(FP), src_ptr
	CMP  $16, remain
	BLT  authPartial

authFull:
	VLD1.P 16(src_ptr), [xi.B16]

	// Update(xi)
	UPDATE_STATE256_SHA3(xi)

	SUB $16, remain, remain
	CMP $16, remain
	BGE authFull
	CBZ remain, encrypt

authPartial:
	STP  (ZR, ZR), (stack_ptr)
	CALL copy32<>(SB)
	VLD1 (stack_ptr), [xi.B16]

	// Update(xi)
	UPDATE_STATE256_SHA3(xi)

encrypt:
	MOVD plaintext_len+48(FP), remain
	CBZ  remain, finalize

	MOVD plaintext_base+40(FP), src_ptr
	CMP  $16, remain
	BLT  encryptPartial

encryptFull:
	// z = S1 ^ S4 ^ S5 ^ (S2 & S3)
	VAND  s2.B16, s3.B16, z.B16
	VEOR3 s1.B16, s4.B16, z.B16, z.B16
	VEOR  s5.B16, z.B16, z.B16

	VLD1.P 16(src_ptr), [xi.B16]

	// Update(xi)
	UPDATE_STATE256_SHA3(xi)

	// ci = xi ^ z
	VEOR   xi.B16, z.B16, ci.B16
	VST1.P [ci.B16], 16(dst_ptr)

	SUB $16, remain, remain
	CMP $16, remain
	BGE encryptFull
	CBZ remain, finalize

encryptPartial:
	// z = S1 ^ S4 ^ S5 ^ (S2 & S3)
	VAND  s2.B16, s3.B16, z.B16
	VEOR3 s1.B16, s4.B16, z.B16, z.B16
	VEOR  s5.B16, z.B16, z.B16

	STP  (ZR, ZR), (0*8)(stack_ptr)
	CALL copy32<>(SB)
	VLD1 (stack_ptr), [xi.B16]

	// Update(xi)
	UPDATE_STATE256_SHA3(xi)

	// ci = xi ^ z
	VEOR xi.B16, z.B16, ci.B16
	VST1 [ci.B16], (stack_ptr)
	MOVD stack_ptr, src_ptr    // read from stack_ptr
	MOVD dst_ptr, stack_ptr    // write to dst_ptr
	CALL copy32<>(SB)

finalize:
	// t = S3 ^ (LE64(ad_len) || LE64(msg_len))
	MOVD additionalData_len+72(FP), ad_len
	MOVD plaintext_len+48(FP), pt_len
	LSL  $3, ad_len
	LSL  $3, pt_len
	VMOV ad_len, t.D[0]
	VMOV pt_len, t.D[1]
	VEOR s3.B16, t.B16, t.B16

	// Repeat(7, Update(t))
	UPDATE_STATE256_SHA3(t)
	UPDATE_STATE256_SHA3(t)
	UPDATE_STATE256_SHA3(t)
	UPDATE_STATE256_SHA3(t)
	UPDATE_STATE256_SHA3(t)
	UPDATE_STATE256_SHA3(t)
	UPDATE_STATE256_SHA3(t)

	// tag = S0 ^ S1 ^ S2 ^ S3 ^ S4 ^ S5
	VEOR3 s0.B16, s1.B16, s2.B16, tag.B16
	VEOR3 s3.B16, s4.B16, tag.B16, tag.B16
	VEOR  s5.B16, tag.B16, tag.B16

	MOVD tag_base+88(FP), tag_ptr
	VST1 [tag.B16], (tag_ptr)

done:
	CLEAR_STATE256()
	POP_DIT()

	RET

#undef src_ptr
#undef dst_ptr
#undef remain
#undef key_ptr
#undef nonce_ptr
#undef ad_len
#undef pt_len
#undef stack_ptr
#undef tag_ptr

#undef k0
#undef k1
#undef n0
#undef n1
#undef kn0
#undef kn1
#undef C0
#undef C1
#undef z
#undef xi
#undef ci
#undef t
#undef tag

// func open256Asm(key *[KeySize256]byte, nonce *[NonceSize256]byte, tag, out, ciphertext, additionalData []byte) (ok bool)
TEXT ·open256Asm(SB), NOSPLIT, $16-113
#define src_ptr R1
#define dst_ptr R2
#define remain R3
#define key_ptr R4
#define nonce_ptr R5
#define ad_len R6
#define ct_len R7
#define stack_ptr R8
#define tag_ptr R9
#define tag_lo R10
#define tag_hi R11

#define k0 V11
#define k1 V12
#define n0 V13
#define n1 V14
#define kn0 V15
#define kn1 V16
#define C0 V17
#define C1 V18
#define z V19
#define xi V20
#define ci V21
#define t V22
#define v V23
#define out V24
#define expectedTag V25
#define gotTag V26
#define fix V27

	PUSH_DIT()
	INIT_ZERO()

	MOVD out_base+16(FP), dst_ptr

	ADD $8, RSP, stack_ptr

initState:
	VMOVQ $0x0d08050302010100, $0x6279e99059372215, C0
	VMOVQ $0xf12fc26d55183ddb, $0xdd28b57342311120, C1

	MOVD key+0(FP), key_ptr
	MOVD nonce+8(FP), nonce_ptr
	VLD1 (key_ptr), [k0.B16, k1.B16]
	VLD1 (nonce_ptr), [n0.B16, n1.B16]

	// S0 = k0 ^ n0
	VEOR k0.B16, n0.B16, s0.B16

	// S1 = k1 ^ n1
	VEOR k1.B16, n1.B16, s1.B16

	// S2 = C1
	VMOV C1.B16, s2.B16

	// S3 = C0
	VMOV C0.B16, s3.B16

	// S4 = k0 ^ C0
	VEOR k0.B16, C0.B16, s4.B16

	// S5 = k1 ^ C1
	VEOR k1.B16, C1.B16, s5.B16

	// Repeat(4,
	//   Update(k0)
	//   Update(k1)
	//   Update(k0 ^ n0)
	//   Update(k1 ^ n1)
	// )
	VEOR k0.B16, n0.B16, kn0.B16
	VEOR k1.B16, n1.B16, kn1.B16

#define UPDATE() \
	UPDATE_STATE256(k0)  \
	UPDATE_STATE256(k1)  \
	UPDATE_STATE256(kn0) \
	UPDATE_STATE256(kn1)

	UPDATE()
	UPDATE()
	UPDATE()
	UPDATE()

#undef UPDATE

auth:
	MOVD additionalData_len+96(FP), remain
	CBZ  remain, decrypt

	MOVD additionalData_base+88(FP), src_ptr
	CMP  $16, remain
	BLT  authPartial

authFull:
	VLD1.P 16(src_ptr), [xi.B16]

	// Update(xi)
	UPDATE_STATE256(xi)

	SUB $16, remain, remain
	CMP $16, remain
	BGE authFull
	CBZ remain, decrypt

authPartial:
	STP  (ZR, ZR), (stack_ptr)
	CALL copy32<>(SB)
	VLD1 (stack_ptr), [xi.B16]

	// Update(xi)
	UPDATE_STATE256(xi)

decrypt:
	MOVD ciphertext_len+48(FP), remain
	CBZ  remain, finalize

	MOVD ciphertext_base+40(FP), src_ptr
	CMP  $16, remain
	BLT  decryptPartial

decryptFull:
	// z = S1 ^ S4 ^ S5 ^ (S2 & S3)
	VAND s2.B16, s3.B16, z.B16
	VEOR z.B16, s1.B16, z.B16
	VEOR z.B16, s4.B16, z.B16
	VEOR s5.B16, z.B16, z.B16

	// xi = ci ^ z
	VLD1.P 16(src_ptr), [ci.B16]
	VEOR   ci.B16, z.B16, xi.B16
	VST1.P [xi.B16], 16(dst_ptr)

	// Update(xi)
	UPDATE_STATE256(xi)

	SUB $16, remain, remain
	CMP $16, remain
	BGE decryptFull
	CBZ remain, finalize

decryptPartial:
	// z = S1 ^ S4 ^ S5 ^ (S2 & S3)
	VAND s2.B16, s3.B16, z.B16
	VEOR z.B16, s1.B16, z.B16
	VEOR z.B16, s4.B16, z.B16
	VEOR s5.B16, z.B16, z.B16

	// t = Pad(ci, 128)
	STP  (ZR, ZR), (0*8)(stack_ptr)
	CALL copy32<>(SB)
	VLD1 (stack_ptr), [t.B16]

	// out = t ^ z
	VEOR t.B16, z.B16, out.B16

	// xn = Truncate(out, |cn|)
	VST1 [out.B16], (stack_ptr)
	MOVD stack_ptr, src_ptr     // read from stack_ptr
	MOVD dst_ptr, stack_ptr     // write to dst_ptr
	CALL copy32<>(SB)
	MOVD src_ptr, stack_ptr     // reset stack_ptr

	// v = Pad(xn, 128)
	VLD1 (stack_ptr), [v.B16]

	// Update(v)
	UPDATE_STATE256(v)

	// Fix s0 which was incorrectly calculated because 16-|cn|
	// bytes in |stack_ptr| weren't cleared before loading v.
	// Alternatively, we could clear those bits, but this
	// results in simpler code.
	CALL clear32<>(SB)
	VLD1 (stack_ptr), [fix.B16]
	VEOR fix.B16, s0.B16, s0.B16

finalize:
	// t = S3 ^ (LE64(ad_len) || LE64(msg_len))
	MOVD additionalData_len+96(FP), ad_len
	MOVD ciphertext_len+48(FP), ct_len
	LSL  $3, ad_len
	LSL  $3, ct_len
	VMOV ad_len, t.D[0]
	VMOV ct_len, t.D[1]
	VEOR s3.B16, t.B16, t.B16

	// Repeat(7, Update(t, t))
	UPDATE_STATE256(t)
	UPDATE_STATE256(t)
	UPDATE_STATE256(t)
	UPDATE_STATE256(t)
	UPDATE_STATE256(t)
	UPDATE_STATE256(t)
	UPDATE_STATE256(t)

	// tag = S0 ^ S1 ^ S2 ^ S3 ^ S4 ^ S5
	VEOR s0.B16, s1.B16, expectedTag.B16
	VEOR s2.B16, expectedTag.B16, expectedTag.B16
	VEOR s3.B16, expectedTag.B16, expectedTag.B16
	VEOR s4.B16, expectedTag.B16, expectedTag.B16
	VEOR s5.B16, expectedTag.B16, expectedTag.B16

constantTimeCompare:
	MOVD tag_base+64(FP), tag_ptr
	VLD1 (tag_ptr), [gotTag.B16]
	VEOR expectedTag.B16, gotTag.B16, gotTag.B16
	VMOV gotTag.D[0], tag_lo
	VMOV gotTag.D[1], tag_hi

	// tag_lo = 0 iff tag == expectedTag
	EOR tag_hi, tag_lo, tag_lo
	CMP $0, tag_lo

	// tag_lo = 1 iff tag_lo == 0
	//          0 otherwise
	CSET  EQ, tag_lo
	MOVBU tag_lo, ok+112(FP)

done:
	STP (ZR, ZR), (stack_ptr)
	CLEAR_STATE256()
	POP_DIT()

	RET

#undef src_ptr
#undef dst_ptr
#undef remain
#undef key_ptr
#undef nonce_ptr
#undef ad_len
#undef ct_len
#undef stack_ptr
#undef tag_ptr
#undef tag_lo
#undef tag_hi

#undef k0
#undef k1
#undef n0
#undef n1
#undef kn0
#undef kn1
#undef C0
#undef C1
#undef z
#undef xi
#undef ci
#undef t
#undef v
#undef out
#undef expectedTag
#undef gotTag
#undef fix

// func open256AsmSHA3(key *[KeySize256]byte, nonce *[NonceSize256]byte, tag, out, ciphertext, additionalData []byte) (ok bool)
TEXT ·open256AsmSHA3(SB), NOSPLIT, $16-113
#define src_ptr R1
#define dst_ptr R2
#define remain R3
#define key_ptr R4
#define nonce_ptr R5
#define ad_len R6
#define ct_len R7
#define stack_ptr R8
#define tag_ptr R9
#define tag_lo R10
#define tag_hi R11

#define k0 V11
#define k1 V12
#define n0 V13
#define n1 V14
#define kn0 V15
#define kn1 V16
#define C0 V17
#define C1 V18
#define z V19
#define xi V20
#define ci V21
#define t V22
#define v V23
#define out V24
#define expectedTag V25
#define gotTag V26
#define fix V27

	PUSH_DIT()
	INIT_ZERO()

	MOVD out_base+16(FP), dst_ptr

	ADD $8, RSP, stack_ptr

initState:
	VMOVQ $0x0d08050302010100, $0x6279e99059372215, C0
	VMOVQ $0xf12fc26d55183ddb, $0xdd28b57342311120, C1

	MOVD key+0(FP), key_ptr
	MOVD nonce+8(FP), nonce_ptr
	VLD1 (key_ptr), [k0.B16, k1.B16]
	VLD1 (nonce_ptr), [n0.B16, n1.B16]

	// S0 = k0 ^ n0
	VEOR k0.B16, n0.B16, s0.B16

	// S1 = k1 ^ n1
	VEOR k1.B16, n1.B16, s1.B16

	// S2 = C1
	VMOV C1.B16, s2.B16

	// S3 = C0
	VMOV C0.B16, s3.B16

	// S4 = k0 ^ C0
	VEOR k0.B16, C0.B16, s4.B16

	// S5 = k1 ^ C1
	VEOR k1.B16, C1.B16, s5.B16

	// Repeat(4,
	//   Update(k0)
	//   Update(k1)
	//   Update(k0 ^ n0)
	//   Update(k1 ^ n1)
	// )
	VEOR k0.B16, n0.B16, kn0.B16
	VEOR k1.B16, n1.B16, kn1.B16

#define UPDATE() \
	UPDATE_STATE256_SHA3(k0)  \
	UPDATE_STATE256_SHA3(k1)  \
	UPDATE_STATE256_SHA3(kn0) \
	UPDATE_STATE256_SHA3(kn1)

	UPDATE()
	UPDATE()
	UPDATE()
	UPDATE()

#undef UPDATE

auth:
	MOVD additionalData_len+96(FP), remain
	CBZ  remain, decrypt

	MOVD additionalData_base+88(FP), src_ptr
	CMP  $16, remain
	BLT  authPartial

authFull:
	VLD1.P 16(src_ptr), [xi.B16]

	// Update(xi)
	UPDATE_STATE256_SHA3(xi)

	SUB $16, remain, remain
	CMP $16, remain
	BGE authFull
	CBZ remain, decrypt

authPartial:
	STP  (ZR, ZR), (stack_ptr)
	CALL copy32<>(SB)
	VLD1 (stack_ptr), [xi.B16]

	// Update(xi)
	UPDATE_STATE256_SHA3(xi)

decrypt:
	MOVD ciphertext_len+48(FP), remain
	CBZ  remain, finalize

	MOVD ciphertext_base+40(FP), src_ptr
	CMP  $16, remain
	BLT  decryptPartial

decryptFull:
	// z = S1 ^ S4 ^ S5 ^ (S2 & S3)
	VAND  s2.B16, s3.B16, z.B16
	VEOR3 s1.B16, s4.B16, z.B16, z.B16
	VEOR  s5.B16, z.B16, z.B16

	// xi = ci ^ z
	VLD1.P 16(src_ptr), [ci.B16]
	VEOR   ci.B16, z.B16, xi.B16
	VST1.P [xi.B16], 16(dst_ptr)

	// Update(xi)
	UPDATE_STATE256_SHA3(xi)

	SUB $16, remain, remain
	CMP $16, remain
	BGE decryptFull
	CBZ remain, finalize

decryptPartial:
	// z = S1 ^ S4 ^ S5 ^ (S2 & S3)
	VAND  s2.B16, s3.B16, z.B16
	VEOR3 s1.B16, s4.B16, z.B16, z.B16
	VEOR  s5.B16, z.B16, z.B16

	// t = Pad(ci, 128)
	STP  (ZR, ZR), (0*8)(stack_ptr)
	CALL copy32<>(SB)
	VLD1 (stack_ptr), [t.B16]

	// out = t ^ z
	VEOR t.B16, z.B16, out.B16

	// xn = Truncate(out, |cn|)
	VST1 [out.B16], (stack_ptr)
	MOVD stack_ptr, src_ptr     // read from stack_ptr
	MOVD dst_ptr, stack_ptr     // write to dst_ptr
	CALL copy32<>(SB)
	MOVD src_ptr, stack_ptr     // reset stack_ptr

	// v = Pad(xn, 128)
	VLD1 (stack_ptr), [v.B16]

	// Update(v)
	UPDATE_STATE256_SHA3(v)

	// Fix s0 which was incorrectly calculated because 16-|cn|
	// bytes in |stack_ptr| weren't cleared before loading v.
	// Alternatively, we could clear those bits, but this
	// results in simpler code.
	CALL clear32<>(SB)
	VLD1 (stack_ptr), [fix.B16]
	VEOR fix.B16, s0.B16, s0.B16

finalize:
	// t = S3 ^ (LE64(ad_len) || LE64(msg_len))
	MOVD additionalData_len+96(FP), ad_len
	MOVD ciphertext_len+48(FP), ct_len
	LSL  $3, ad_len
	LSL  $3, ct_len
	VMOV ad_len, t.D[0]
	VMOV ct_len, t.D[1]
	VEOR s3.B16, t.B16, t.B16

	// Repeat(7, Update(t, t))
	UPDATE_STATE256_SHA3(t)
	UPDATE_STATE256_SHA3(t)
	UPDATE_STATE256_SHA3(t)
	UPDATE_STATE256_SHA3(t)
	UPDATE_STATE256_SHA3(t)
	UPDATE_STATE256_SHA3(t)
	UPDATE_STATE256_SHA3(t)

	// tag = S0 ^ S1 ^ S2 ^ S3 ^ S4 ^ S5
	VEOR3 s0.B16, s1.B16, s2.B16, expectedTag.B16
	VEOR3 s3.B16, s4.B16, expectedTag.B16, expectedTag.B16
	VEOR  s5.B16, expectedTag.B16, expectedTag.B16

constantTimeCompare:
	MOVD tag_base+64(FP), tag_ptr
	VLD1 (tag_ptr), [gotTag.B16]
	VEOR expectedTag.B16, gotTag.B16, gotTag.B16
	VMOV gotTag.D[0], tag_lo
	VMOV gotTag.D[1], tag_hi

	// tag_lo = 0 iff tag == expectedTag
	EOR tag_hi, tag_lo, tag_lo
	CMP $0, tag_lo

	// tag_lo = 1 iff tag_lo == 0
	//          0 otherwise
	CSET  EQ, tag_lo
	MOVBU tag_lo, ok+112(FP)

done:
	STP (ZR, ZR), (stack_ptr)
	CLEAR_STATE256()
	POP_DIT()

	RET

#undef src_ptr
#undef dst_ptr
#undef remain
#undef key_ptr
#undef nonce_ptr
#undef ad_len
#undef ct_len
#undef stack_ptr
#undef tag_ptr
#undef tag_lo
#undef tag_hi

#undef k0
#undef k1
#undef n0
#undef n1
#undef kn0
#undef kn1
#undef C0
#undef C1
#undef z
#undef xi
#undef ci
#undef t
#undef v
#undef out
#undef expectedTag
#undef gotTag
#undef fix

// func crypt128LAsm(s *State128L, dst, src []byte, laneOff, step, count, dec int)
// 按 step 字节步长连续处理整块，状态全程留在 V0..V7 里：
// 第 k 块的 m0 在 src[laneOff+k*step]，m1 在 src[laneOff+k*step+step/2]，
// 明文/密文写回 dst 的同两个位置。只处理完整块，尾巴由调用方补零处理。
//
// step 取 32 是 AEGIS-128L 自身；取 64 / 128 时分别是 AEGIS-128X2 / 128X4
// 单个 lane 的数据布局。dec 非 0 表示解密方向。
// 需要 CPU 支持: NEON、AES 扩展
TEXT ·crypt128LAsm(SB), NOSPLIT, $0-88
#define cx_s R0
#define cx_dst0 R1
#define cx_dst1 R2
#define cx_src0 R3
#define cx_src1 R4
#define cx_count R5
#define cx_step R6
#define cx_half R7
#define cx_dec R8
#define cx_tmp R9
#define cx_z0 V11
#define cx_z1 V12
#define cx_m0 V13
#define cx_m1 V14
#define cx_t0 V15
#define cx_t1 V16

#define CX_REVERSE_STATE() \
	VREV64 s0.B16, s0.B16  \
	VREV64 s1.B16, s1.B16  \
	VREV64 s2.B16, s2.B16  \
	VREV64 s3.B16, s3.B16  \
	VREV64 s4.B16, s4.B16  \
	VREV64 s5.B16, s5.B16  \
	VREV64 s6.B16, s6.B16  \
	VREV64 s7.B16, s7.B16

	INIT_ZERO()
	MOVD  s+0(FP), cx_s
	MOVD  dst_base+8(FP), cx_dst0
	MOVD  src_base+32(FP), cx_src0
	MOVD  laneOff+56(FP), cx_tmp
	MOVD  step+64(FP), cx_step
	MOVD  count+72(FP), cx_count
	MOVD  dec+80(FP), cx_dec
	CBZ   cx_count, cxskip
	PUSH_DIT()

	ADD  cx_tmp, cx_dst0
	ADD  cx_tmp, cx_src0
	LSR  $1, cx_step, cx_half
	ADD  cx_half, cx_dst0, cx_dst1
	ADD  cx_half, cx_src0, cx_src1

	VLD1.P 64(cx_s), [s0.B16, s1.B16, s2.B16, s3.B16]
	VLD1.P 64(cx_s), [s4.B16, s5.B16, s6.B16, s7.B16]
	CX_REVERSE_STATE()

cxloop:
	// z0 = S6 ^ S1 ^ (S2 & S3)
	VAND s3.B16, s2.B16, cx_z0.B16
	VEOR s1.B16, cx_z0.B16, cx_z0.B16
	VEOR s6.B16, cx_z0.B16, cx_z0.B16

	// z1 = S2 ^ S5 ^ (S6 & S7)
	VAND s7.B16, s6.B16, cx_z1.B16
	VEOR s5.B16, cx_z1.B16, cx_z1.B16
	VEOR s2.B16, cx_z1.B16, cx_z1.B16

	VLD1 (cx_src0), [cx_m0.B16]
	VLD1 (cx_src1), [cx_m1.B16]
	CBNZ cx_dec, cxdec

	// 加密：明文 ^ 密钥流 得到密文并写出，状态用明文更新
	VEOR cx_m0.B16, cx_z0.B16, cx_t0.B16
	VEOR cx_m1.B16, cx_z1.B16, cx_t1.B16
	VST1 [cx_t0.B16], (cx_dst0)
	VST1 [cx_t1.B16], (cx_dst1)
	B    cxupd

cxdec:
	// 解密：密文 ^ 密钥流 得到明文并写出，状态用明文更新
	VEOR cx_z0.B16, cx_m0.B16, cx_m0.B16
	VEOR cx_z1.B16, cx_m1.B16, cx_m1.B16
	VST1 [cx_m0.B16], (cx_dst0)
	VST1 [cx_m1.B16], (cx_dst1)

cxupd:
	UPDATE_STATE128L(cx_m0, cx_m1)
	ADD  cx_step, cx_dst0
	ADD  cx_step, cx_dst1
	ADD  cx_step, cx_src0
	ADD  cx_step, cx_src1
	SUB  $1, cx_count
	CBNZ cx_count, cxloop

	CX_REVERSE_STATE()
	SUB  $128, cx_s
	VST1.P [s0.B16, s1.B16, s2.B16, s3.B16], 64(cx_s)
	VST1.P [s4.B16, s5.B16, s6.B16, s7.B16], 64(cx_s)
	CLEAR_STATE128L()
	POP_DIT()

cxskip:
	RET

#undef cx_s
#undef cx_dst0
#undef cx_dst1
#undef cx_src0
#undef cx_src1
#undef cx_count
#undef cx_step
#undef cx_half
#undef cx_dec
#undef cx_tmp
#undef cx_z0
#undef cx_z1
#undef cx_m0
#undef cx_m1
#undef cx_t0
#undef cx_t1
#undef CX_REVERSE_STATE

// func crypt256Asm(s *State256, dst, src []byte, laneOff, step, count, dec int)
// 按 step 字节步长连续处理整块，状态全程留在 V0..V5 里：
// 第 k 块的 m 在 src[laneOff+k*step]，明文/密文写回 dst 的同一位置。
//
// step 取 16 是 AEGIS-256 自身；取 32 / 64 时分别是 AEGIS-256X2 / 256X4
// 单个 lane 的数据布局。dec 非 0 表示解密方向。
// 需要 CPU 支持: NEON、AES 扩展
TEXT ·crypt256Asm(SB), NOSPLIT, $0-88
#define cy_s R0
#define cy_dst R1
#define cy_src R2
#define cy_count R3
#define cy_step R4
#define cy_dec R5
#define cy_tmp R6
#define cy_z V11
#define cy_m V12
#define cy_c V13

#define CY_REVERSE_STATE() \
	VREV64 s0.B16, s0.B16  \
	VREV64 s1.B16, s1.B16  \
	VREV64 s2.B16, s2.B16  \
	VREV64 s3.B16, s3.B16  \
	VREV64 s4.B16, s4.B16  \
	VREV64 s5.B16, s5.B16

	INIT_ZERO()
	MOVD  s+0(FP), cy_s
	MOVD  dst_base+8(FP), cy_dst
	MOVD  src_base+32(FP), cy_src
	MOVD  laneOff+56(FP), cy_tmp
	MOVD  step+64(FP), cy_step
	MOVD  count+72(FP), cy_count
	MOVD  dec+80(FP), cy_dec
	CBZ   cy_count, cyskip
	PUSH_DIT()

	ADD  cy_tmp, cy_dst
	ADD  cy_tmp, cy_src

	VLD1.P 64(cy_s), [s0.B16, s1.B16, s2.B16, s3.B16]
	VLD1.P 32(cy_s), [s4.B16, s5.B16]
	CY_REVERSE_STATE()

cyloop:
	// z = S5 ^ S4 ^ S1 ^ (S2 & S3)
	VAND s3.B16, s2.B16, cy_z.B16
	VEOR s1.B16, cy_z.B16, cy_z.B16
	VEOR s4.B16, cy_z.B16, cy_z.B16
	VEOR s5.B16, cy_z.B16, cy_z.B16

	VLD1 (cy_src), [cy_m.B16]
	CBNZ cy_dec, cydec

	// 加密：明文 ^ 密钥流 得到密文并写出，状态用明文更新
	VEOR cy_m.B16, cy_z.B16, cy_c.B16
	VST1 [cy_c.B16], (cy_dst)
	B    cyupd

cydec:
	// 解密：密文 ^ 密钥流 得到明文并写出，状态用明文更新
	VEOR cy_z.B16, cy_m.B16, cy_m.B16
	VST1 [cy_m.B16], (cy_dst)

cyupd:
	UPDATE_STATE256(cy_m)
	ADD  cy_step, cy_dst
	ADD  cy_step, cy_src
	SUB  $1, cy_count
	CBNZ cy_count, cyloop

	CY_REVERSE_STATE()
	SUB  $96, cy_s
	VST1.P [s0.B16, s1.B16, s2.B16, s3.B16], 64(cy_s)
	VST1.P [s4.B16, s5.B16], 32(cy_s)
	CLEAR_STATE256()
	POP_DIT()

cyskip:
	RET

#undef cy_s
#undef cy_dst
#undef cy_src
#undef cy_count
#undef cy_step
#undef cy_dec
#undef cy_tmp
#undef cy_z
#undef cy_m
#undef cy_c
#undef CY_REVERSE_STATE
