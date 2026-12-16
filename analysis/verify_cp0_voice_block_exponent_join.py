#!/usr/bin/env python3
"""Check the nominal voice exponent handoff across two local DSP consumers."""

from argparse import ArgumentParser
from fractions import Fraction as Q
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from verify_ram2_pcm_log_exp import bits_of, f32, fma, from_bits

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
CP0 = 0x00200000 - 0x01D128
RAM2 = 0x002B9B20 - 0x00B5A8
H = 240
CASES = (
    (11,0x7,(6144,-10240,6144,-10240),0,0x4083F07B,0x4083F07B,
     "9a41adb5030954e542c4cb960624dddf9893ed180035e4d5fd025f9e7d2328f6"),
    (-1,0x6D7F,(14000,-14000,4096,-4097),180,0x46A12A57,0x46A12A51,
     "6a8bf83adcf5e68b8e3b99bad7f9405760f6d5cc97357dc77811ee14e012f5e3"),
    (0,0x3FFF,(-8740,-8655,-8570,-8485),0,0x45AAACFB,0x45AAACFC,
     "4ca65b7dd63c3b64e31aa289b05a15f12b4c8265a77c5e989e0f6fb875e7c3f1"),
)

BLOCKS = (
    (0x0c107d3c, 0x0c107d4e),
    (0x0c107d76, 0x0c107dbc),
    (0x0c107dc2, 0x0c107dde),
    (0x0c10814c, 0x0c108158),
    (0x0c10818c, 0x0c1081ba),
    (0x0c108264, 0x0c108284),
    (0x0c1080a4, 0x0c108138),
    (0x0c107a0e, 0x0c107a44),
    (0x0c107af6, 0x0c107b10),
    (0x0c106874, 0x0c10691c),
    (0x0c10728c, 0x0c1072ac),
    (0x0c105944, 0x0c105966),
    (0x0c105bfc, 0x0c105c50),
    (0x00207fe4, 0x0020807c),
    (0x00208088, 0x002080b0),
    (0x002bc2d0, 0x002bc34c),
)
OPS = """
0c107d3c ldrh.w r1, [r4, #0xac]
0c107d40 strh.w r1, [r4, #0x9e]
0c107d44 movs r3, #0x20
0c107d46 strh.w r1, [r4, #0xa0]
0c107d4a str.w r3, [r4, #0x90]
0c107d76 ldr.w r1, [r4, #0xb0]
0c107d7a add.w r2, r3, r3, lsl #2
0c107d7e add.w sb, r1, r3, lsl #2
0c107d82 add.w r2, r0, r2, lsl #1
0c107d86 mov r3, r0
0c107d88 mov lr, r5
0c107d8a mov ip, r4
0c107d8c ldr r4, [r1], #4
0c107d90 adds r3, #0xa
0c107d92 ldr r0, [r4]
0c107d94 str r0, [r3, #-0x8]
0c107d98 ldrh r0, [r4, #4]
0c107d9a strh r0, [r3, #-0x4]
0c107d9e ldr r0, [r3, #-0x8]
0c107da2 strh lr, [r3, #-0x2]
0c107da6 str.w r0, [r2, #2]
0c107daa ldrh r0, [r3, #-0x4]
0c107dae strh r0, [r2, #6]
0c107db0 cmp sb, r1
0c107db2 strh.w lr, [r2, #8]
0c107db6 add.w r2, r2, #0xa
0c107dba bne #0xc107d8c
0c107dc2 str.w sl, [r4, #0x98]
0c107dc6 mov r0, r6
0c107dc8 bl #0xc106bf8
0c107dcc ldr.w r3, [r8]
0c107dd0 str.w r0, [r4, #0x88]
0c107dd4 mov sb, r0
0c107dd6 add.w r1, r4, #0x8c
0c107dda adds r0, r4, #4
0c107ddc blx r3
0c10814c ldrh.w r2, [sl, #0x12]
0c108150 ldrh.w r3, [sl, #0x14]
0c108154 cmp r2, r3
0c108156 bne #0xc108182
0c10818c ldrh.w r8, [sl, #0x12]
0c108190 mov r2, r0
0c108192 mov fp, r0
0c108194 mov r7, r8
0c108196 movs r1, #0xa
0c108198 cmp r2, r8
0c10819a blt #0xc108264
0c10819c add.w r3, r7, fp
0c1081a0 cmp r3, r8
0c1081a2 bne #0xc108182
0c1081a4 ldr.w r3, [sl, #0xc]
0c1081a8 ldrh r3, [r3, #6]
0c1081aa str r3, [sp, #8]
0c1081ac ldr r3, [pc, #0x134]
0c1081ae str.w fp, [r4, #0x1c]
0c1081b2 strd r3, r6, [r4]
0c1081b6 strd r8, r7, [r4, #0x14]
0c108264 ldr.w r3, [sl, #0xc]
0c108268 mla r3, r1, r2, r3
0c10826c adds r2, #1
0c10826e ldrh r3, [r3, #2]
0c108270 sub.w r3, r3, #0x200
0c108274 uxth r3, r3
0c108276 cmp r3, #2
0c108278 itt ls
0c10827a addls.w r7, r7, #-1
0c10827e addls.w fp, fp, #1
0c108282 b #0xc108198
0c1080a4 push.w {r4, r5, r6, r7, r8, sb, sl, lr}
0c1080a8 ldrd r5, sb, [r0, #0x14]
0c1080ac add.w r8, r1, r5, lsl #2
0c1080b0 mov r4, r0
0c1080b2 mov r6, r1
0c1080b4 mov sl, r8
0c1080b6 movs r7, #0
0c1080b8 cmp r7, r5
0c1080ba blt #0xc1080d6
0c1080bc movs r7, #0
0c1080be cmp r7, sb
0c1080c0 blt #0xc1080f6
0c1080c2 add r5, sb
0c1080c4 add.w r5, r6, r5, lsl #2
0c1080c8 movs r6, #0
0c1080ca ldr r3, [r4, #0x1c]
0c1080cc cmp r3, r6
0c1080ce bgt #0xc108118
0c1080d0 movs r0, #0
0c1080d2 pop.w {r4, r5, r6, r7, r8, sb, sl, pc}
0c1080d6 ldr.w r1, [r6, r7, lsl #2]
0c1080da ldr r2, [sl], #4
0c1080de ldr r3, [r4, #4]
0c1080e0 ldr r0, [r4, #0xc]
0c1080e2 ldrh.w r3, [r3, #0x48]
0c1080e6 ldr.w r0, [r0, r7, lsl #2]
0c1080ea ldr r2, [r2, #8]
0c1080ec ldr r1, [r1, #8]
0c1080ee bl #0xc105070
0c1080f2 adds r7, #1
0c1080f4 b #0xc1080b8
0c1080f6 ldr.w r3, [r8]
0c1080fa ldr r2, [r3, #8]
0c1080fc ldrd r3, r0, [r4, #4]
0c108100 mov r1, r2
0c108102 ldrh.w r3, [r3, #0x48]
0c108106 ldr.w r0, [r0, r7, lsl #2]
0c10810a bl #0xc1066ac
0c10810e ldr r3, [r8], #4
0c108112 adds r7, #1
0c108114 strh r0, [r3, #0x12]
0c108116 b #0xc1080be
0c108118 ldr r3, [r5]
0c10811a ldr r0, [r4, #0x10]
0c10811c ldr r2, [r3, #8]
0c10811e ldr r3, [r4, #4]
0c108120 ldr.w r0, [r0, r6, lsl #2]
0c108124 ldrh.w r3, [r3, #0x48]
0c108128 mov r1, r2
0c10812a bl #0xc1066ac
0c10812e ldr r3, [r5], #4
0c108132 adds r6, #1
0c108134 strh r0, [r3, #0x12]
0c108136 b #0xc1080ca
0c107a0e ldr r0, [r7, #4]!
0c107a12 mov r1, r5
0c107a14 movs r2, #0xc
0c107a16 adds r0, #8
0c107a18 bl #0xc1b6510
0c107a1c ldr.w r3, [sb, #0xb0]
0c107a20 ldr.w r3, [r3, r4, lsl #2]
0c107a24 str r3, [r6], #4
0c107a28 adds r4, #1
0c107a2a cmp r8, r4
0c107a2c add.w r5, r5, #0xc
0c107a30 bne #0xc107a0e
0c107a32 ldr.w r3, [sb, #0x88]
0c107a36 ldr r1, [r3, #8]
0c107a38 ldr r0, [r3, #4]
0c107a3a ldr r3, [r0]
0c107a3c pop.w {r4, r5, r6, r7, r8, sb, sl, lr}
0c107a40 ldr r3, [r3, #4]
0c107a42 bx r3
0c107af6 ldrh r4, [r2]
0c107af8 cmp r4, r0
0c107afa add.w r3, r3, #1
0c107afe bne #0xc107aee
0c107b00 ldrh.w ip, [r2, #2]
0c107b04 ldrh r4, [r7, #4]
0c107b06 cmp ip, r4
0c107b08 bne #0xc107aee
0c107b0a ldr.w ip, [sp, #4]
0c106874 vldmia r4!, {s15}
0c106878 vmul.f32 s15, s15, s16
0c10687c vcmpe.f32 s15, #0
0c106880 vmrs apsr_nzcv, fpscr
0c106884 ite gt
0c106886 vaddgt.f32 s15, s15, s14
0c10688a vsuble.f32 s15, s15, s14
0c10688e vcvt.s32.f32 s15, s15
0c106892 vmov r2, s15
0c106896 vstr s15, [r4, #-4]
0c10689a eor.w r2, r2, r2, asr #31
0c10689e adds r1, #1
0c1068a0 cmp r1, r3
0c1068a2 orr.w r0, r0, r2
0c1068a6 bne #0xc106874
0c1068a8 cbz r0, #0xc1068fc
0c1068aa adds r2, r0, #1
0c1068ac beq #0xc10691c
0c1068ae eor.w r0, r0, r0, asr #31
0c1068b2 cmp.w r0, #0x40000000
0c1068b6 bge #0xc1068f8
0c1068b8 movs r2, #0
0c1068ba lsls r0, r0, #1
0c1068bc cmp.w r0, #0x40000000
0c1068c0 mov r1, r2
0c1068c2 add.w r2, r2, #1
0c1068c6 blt #0xc1068ba
0c1068c8 sub.w r0, r1, #0x10
0c1068cc mvn r2, #9
0c1068d0 cmp r0, r2
0c1068d2 it lt
0c1068d4 movlt r0, r2
0c1068d6 cmp r1, #0x10
0c1068d8 ble #0xc1068fc
0c1068da subs r1, r6, #4
0c1068dc subs r5, #2
0c1068de movs r4, #0
0c1068e0 ldr r2, [r1, #4]!
0c1068e4 adds r4, #1
0c1068e6 cmp r3, r4
0c1068e8 lsl.w r2, r2, r0
0c1068ec ssat r2, #0x10, r2
0c1068f0 strh r2, [r5, #2]!
0c1068f4 bgt #0xc1068e0
0c1068f6 b #0xc10674a
0c1068f8 mvn r0, #9
0c1068fc subs r2, r6, #4
0c1068fe rsbs r4, r0, #0
0c106900 subs r5, #2
0c106902 add.w r3, r2, r3, lsl #2
0c106906 ldr r1, [r2, #4]!
0c10690a cmp r3, r2
0c10690c asr.w r1, r1, r4
0c106910 ssat r1, #0x10, r1
0c106914 strh r1, [r5, #2]!
0c106918 bne #0xc106906
0c10691a b #0xc10674a
0c10728c ldrh.w r2, [r3, #0x48]
0c107290 ldr r3, [r4, #0x18]
0c107292 str r3, [r4, #0x14]
0c107294 ldr r3, [r4, #0x1c]
0c107296 str r3, [r4, #0x18]
0c107298 ldrh r3, [r0, #0x10]
0c10729a cmp.w r3, #0x200
0c10729e bne.w #0xc107428
0c1072a2 ldrsh.w r1, [r0, #0x12]
0c1072a6 ldr r0, [r0, #8]
0c1072a8 bl #0xc1b6610
0c105944 ldr r3, [r5, #0xc]
0c105946 ldr.w r2, [r6, r4, lsl #2]
0c10594a ldr r1, [r8], #4
0c10594e ldr.w r3, [r3, r4, lsl #2]
0c105952 add.w r0, r2, #8
0c105956 adds r1, #8
0c105958 cbz r3, #0xc105966
0c10595a ldr r2, [r2, #0xc]
0c10595c vmov.f32 s0, s16
0c105960 blx r3
0c105962 adds r4, #1
0c105964 b #0xc105936
0c105bfc cbz r0, #0xc105c4e
0c105bfe cbz r1, #0xc105c4e
0c105c00 cbz r2, #0xc105c4e
0c105c02 ldr r3, [r0, #4]
0c105c04 cmp r3, r2
0c105c06 blo #0xc105c4e
0c105c08 ldrsh.w ip, [r0, #0xa]
0c105c0c movs r3, #1
0c105c0e add.w ip, ip, #0xf
0c105c12 lsl.w r3, r3, ip
0c105c16 vmov s15, r3
0c105c1a vcvt.f32.s32 s15, s15
0c105c1e vmov.f32 s13, #1.000000e+00
0c105c22 vdiv.f32 s14, s13, s15
0c105c26 ldr r3, [r0]
0c105c28 ldr r0, [r1]
0c105c2a add.w r2, r3, r2, lsl #1
0c105c2e subs r2, #2
0c105c30 subs r3, #2
0c105c32 ldrsh ip, [r3, #2]!
0c105c36 cmp r3, r2
0c105c38 vmov s15, ip
0c105c3c vcvt.f32.s32 s15, s15
0c105c40 vmul.f32 s15, s15, s14
0c105c44 vstmia r0!, {s15}
0c105c48 bne #0xc105c32
0c105c4a movs r3, #0
0c105c4c strh r3, [r1, #0xa]
0c105c4e bx lr
00207fe4 push.w {r4, r5, r6, r7, r8, lr}
00207fe8 mov r7, r2
00207fea cmp r7, #1
00207fec vpush {d8}
00207ff0 add.w r2, r2, r2, lsr #31
00207ff4 mov r8, r1
00207ff6 ble #0x20807c
00207ff8 sub.w lr, r0, #4
00207ffc asrs r2, r2, #1
00207ffe movs r0, #0
00208000 movs r1, #0
00208002 mov.w ip, #0
00208006 ldr r6, [lr, #4]!
0020800a mov r4, r0
0020800c mov r5, r1
0020800e smlalbb r4, r5, r6, r6
00208012 asrs r3, r6, #0x10
00208014 add.w ip, ip, #1
00208018 mov r6, r4
0020801a mov r4, r5
0020801c smlal r6, r4, r3, r3
00208020 cmp ip, r2
00208022 mov r1, r4
00208024 mov r0, r6
00208026 blt #0x208006
00208028 bl #0x2bc2d0
0020802c vmov s0, r0
00208030 cmp.w r8, #0
00208034 ble #0x208068
00208036 movs r3, #1
00208038 lsl.w r3, r3, r8
0020803c vmov s15, r3
00208040 vcvt.f32.s32 s15, s15
00208044 vmov.f32 s14, #1.000000e+00
00208048 vdiv.f32 s16, s14, s15
0020804c vmov s15, r7
00208050 vcvt.f32.s32 s15, s15
00208054 vdiv.f32 s0, s0, s15
00208058 bl #0x2081d8
0020805c vmul.f32 s0, s16, s0
00208060 vpop {d8}
00208064 pop.w {r4, r5, r6, r7, r8, pc}
00208068 rsb.w r8, r8, #0
0020806c movs r3, #1
0020806e lsl.w r3, r3, r8
00208072 vmov s15, r3
00208076 vcvt.f32.s32 s16, s15
0020807a b #0x20804c
00208088 cmp r1, #0
0020808a vldr s14, [pc, #0x24]
0020808e ble #0x2080a0
00208090 add.w r3, r0, r1, lsl #2
00208094 vldmia r0!, {s15}
00208098 cmp r3, r0
0020809a vfma.f32 s14, s15, s15
0020809e bne #0x208094
002080a0 vmov s15, r1
002080a4 vcvt.f32.s32 s0, s15
002080a8 vdiv.f32 s0, s14, s0
002080ac b.w #0x2081d8
002bc2d0 orrs.w r2, r0, r1
002bc2d4 it eq
002bc2d6 bxeq lr
002bc2d8 ands r3, r1, #0x80000000
002bc2dc bpl #0x2bc2e4
002bc2de rsbs r0, r0, #0
002bc2e0 sbc.w r1, r1, r1, lsl #1
002bc2e4 movs.w ip, r1
002bc2e8 ittt eq
002bc2ea moveq ip, r0
002bc2ec moveq r1, r0
002bc2ee moveq r0, #0
002bc2f0 orr r3, r3, #0x5b000000
002bc2f4 it eq
002bc2f6 subeq.w r3, r3, #0x10000000
002bc2fa sub.w r3, r3, #0x800000
002bc2fe clz r2, ip
002bc302 subs r2, #8
002bc304 sub.w r3, r3, r2, lsl #23
002bc308 blt #0x2bc32c
002bc30a lsl.w ip, r1, r2
002bc30e add r3, ip
002bc310 lsl.w ip, r0, r2
002bc314 rsb.w r2, r2, #0x20
002bc318 cmp.w ip, #-0x80000000
002bc31c lsr.w r2, r0, r2
002bc320 adc.w r0, r3, r2
002bc324 it eq
002bc326 biceq r0, r0, #1
002bc32a bx lr
002bc32c add.w r2, r2, #0x20
002bc330 lsl.w ip, r1, r2
002bc334 rsb.w r2, r2, #0x20
002bc338 orrs.w r0, r0, ip, lsl #1
002bc33c lsr.w r2, r1, r2
002bc340 adc.w r0, r3, r2
002bc344 it eq
002bc346 biceq.w r0, r0, ip, lsr #31
002bc34a bx lr
"""

def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest()==DIGEST,"unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    expected = OPS.strip().splitlines()
    actual = []
    for lo,hi in BLOCKS:
        b = XIP if lo >= XIP else RAM2 if lo >= RAM2 else CP0
        actual.extend(f"{i.address:08x} {i.mnemonic} {i.op_str}".rstrip()
                      for i in md.disasm(image[lo-b:hi-b],lo))
    need(actual == expected,"checked exponent stores, read paths, and integer/float RMS order")

    def get(off,count):
        return [unpack_from("<5H",image,off+10*j) for j in range(count)]

    boundary = get(0x2070C4,5)
    keys = [(row[1],row[2]) for row in boundary]
    need(keys==[(1,0),(2,0),(0,0),(0x0101,0),(0x0200,0)] and
         all(row[0]==0 and row[3]==0x0200 for row in boundary),"five stock signed16 graph lanes")
    scene = get(0x2070AC,1)[0]
    converter = get(0x207048,10)
    need(scene == converter[0] == boundary[2], "logical C in scene and converter is the same key")
    second = [j for j,(key,dom) in enumerate(keys) if 0x0200<=key<=0x0202]
    need(second==[4] and 2<len(keys)-len(second),"C goes through first HPF group, not reference group")
    need(converter[5]==(1,0x2300,0,0x0403,1) and get(0x206FE4,1)[0][1:4]==(0x2300,0,0x0403),
         "normalized C samples go to first time-to-frequency input")


def sqrt32(x):
    """Correct binary32 rounding through squared midpoints for finite RMS values."""
    lo, hi = 0, 0x47800000
    need(0 <= x <= 2**32,"positive ordinary square root")
    while lo < hi:
        mid = (lo+hi+1)//2
        if from_bits(mid)**2 <= x:
            lo = mid
        else:
            hi = mid-1
    low = from_bits(lo)
    if low**2 == x:
        return low
    high = from_bits(lo+1)
    midpoint = (low+high)/2
    return low if x < midpoint**2 or (x == midpoint**2 and lo%2==0) else high


def representation(block,gain):
    q = []
    mask = 0
    for v in block:
        z = f32(v*gain)
        i = int(f32(z+(Q(1,2) if z>0 else Q(-1,2))))
        q.append(i)
        mask |= i if i>=0 else ~i
    e = max(14-mask.bit_length(),-10) if mask else 0
    before_clip = [(i<<e) if e>=0 else (i>>-e) for i in q]
    need(all(-32768<=i<=32767 for i in before_clip),"no clipping in finite fixture")
    x16 = [max(-32768,min(32767,i)) for i in before_clip]
    scale = f32(Q(2)**(-e-15))
    normalized = [f32(i*scale) for i in x16]
    return e,mask,q,x16,normalized


def two_rms(x16,normalized,e):
    # CP0 scene halfword helper accumulates exact signed products in pairs.
    pairs = zip(x16[::2],x16[1::2],strict=True)
    total = sum(a*a+b*b for a,b in pairs)
    scene = f32(sqrt32(f32(f32(total)/H))*Q(2)**(-e))
    # A separate host comparison calls the float arithmetic on the widened words.
    acc = Q(0)
    for x in normalized:
        acc = fma(x,x,acc)
    return scene,f32(sqrt32(f32(acc/H))*32768)


def examples():
    fixtures = (([6,-10]*120,Q(1,2)),([28001,-28000,8193,-8193]*60,Q(1)),
                ([(97*k)%20111-9988 for k in range(H)],Q(7,8)))
    for k,((in_,gain),expected) in enumerate(zip(fixtures,CASES,strict=True)):
        e,mask,q,x16,normalized = representation(in_,gain)
        scene,comparison = two_rms(x16,normalized,e)
        changes = sum(v!=n*32768 for v,n in zip(q,normalized,strict=True))
        digest = sha256(b"".join(pack("<I",bits_of(x)) for x in normalized)).hexdigest()
        need((e,mask,tuple(x16[:4]),changes,bits_of(scene),bits_of(comparison),digest)==expected,
             f"fixture {k}: scaled storage, restored counts, RMS and complete normalized samples")
        if e < 0:
            need(all(v==up//(2**-e)*(2**-e) for up,v in zip(q,(n*32768 for n in normalized),strict=True)),
                 "arithmetic shift rounds negative odd words down as well")
        else:
            need(all(v==n*32768 for v,n in zip(q,normalized,strict=True)),
                 "exact left-shift reversal without saturation")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
        examples()
    except (OSError,ValueError) as err:
        parser.exit(1,f"{err}\n")
    print("Verified: shared voice block exponent, normalized PCM, and two distinct RMS arithmetic paths")


if __name__ == "__main__":
    main()
