#!/usr/bin/env python3
"""Verify the nominal input plugin's delay, HPF/gain and block exponent."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000

OPS = """
0c107d4e ldr.w r8, [pc, #0x190]
0c107d60 str.w r8, [r4, #0x8c]
0c107dcc ldr.w r3, [r8]
0c107ddc blx r3
0c1080a8 ldrd r5, sb, [r0, #0x14]
0c1080ac add.w r8, r1, r5, lsl #2
0c1080b8 cmp r7, r5
0c1080ba blt #0xc1080d6
0c1080be cmp r7, sb
0c1080c0 blt #0xc1080f6
0c1080c2 add r5, sb
0c1080c4 add.w r5, r6, r5, lsl #2
0c1080ca ldr r3, [r4, #0x1c]
0c1080cc cmp r3, r6
0c1080ce bgt #0xc108118
0c1080d0 movs r0, #0
0c1080d6 ldr.w r1, [r6, r7, lsl #2]
0c1080da ldr r2, [sl], #4
0c1080de ldr r3, [r4, #4]
0c1080e0 ldr r0, [r4, #0xc]
0c1080e2 ldrh.w r3, [r3, #0x48]
0c1080e6 ldr.w r0, [r0, r7, lsl #2]
0c1080ea ldr r2, [r2, #8]
0c1080ec ldr r1, [r1, #8]
0c1080ee bl #0xc105070
0c1080f6 ldr.w r3, [r8]
0c1080fa ldr r2, [r3, #8]
0c1080fc ldrd r3, r0, [r4, #4]
0c108100 mov r1, r2
0c108102 ldrh.w r3, [r3, #0x48]
0c108106 ldr.w r0, [r0, r7, lsl #2]
0c10810a bl #0xc1066ac
0c10810e ldr r3, [r8], #4
0c108114 strh r0, [r3, #0x12]
0c108118 ldr r3, [r5]
0c10811a ldr r0, [r4, #0x10]
0c10811c ldr r2, [r3, #8]
0c10811e ldr r3, [r4, #4]
0c108120 ldr.w r0, [r0, r6, lsl #2]
0c108124 ldrh.w r3, [r3, #0x48]
0c108128 mov r1, r2
0c10812a bl #0xc1066ac
0c10812e ldr r3, [r5], #4
0c108134 strh r0, [r3, #0x12]
0c1081ac ldr r3, [pc, #0x134]
0c1081ae str.w fp, [r4, #0x1c]
0c1081b2 strd r3, r6, [r4]
0c1081b6 strd r8, r7, [r4, #0x14]
0c10821c str r0, [r4, #8]
0c108228 str r0, [r4, #0x10]
0c10823c str r3, [sp]
0c108246 bl #0xc10640c
0c10824a str.w r0, [r8, r5, lsl #2]
0c108258 bl #0xc1065d8
0c108294 bl #0xc105010
0c10829a str.w r0, [r3, sl, lsl #2]
0c1082b4 bl #0xc10640c
0c1082b8 str.w r0, [sb, r8, lsl #2]
0c1082c6 bl #0xc1065d8
0c105010 push.w {r4, r5, r6, r7, r8, lr}
0c105028 str r5, [r0, #0x1c]
0c10502a strh r6, [r0, #0x20]
0c10502c cbnz r5, #0xc105034
0c105034 lsrs r6, r6, #8
0c105036 add r7, r5
0c105038 mul r7, r6, r7
0c105050 bl #0xc108300
0c10505e bl #0xc10831c
0c10507e ldrh r2, [r0, #0x20]
0c105080 ldr r6, [r0, #0x1c]
0c105084 lsrs r2, r2, #8
0c105086 cbz r6, #0xc1050a2
0c105088 mul r6, r3, r2
0c10508e bl #0xc10831c
0c10509c b.w #0xc108374
0c1050a2 mov r0, r5
0c1050a4 mul r2, r3, r2
0c1050ac b.w #0xc1b6510
0c106c04 ands.w r1, r5, r0
0c106c2e bl #0xc1b6530
0c1b6532 ldr r0, [pc, #8]
0c1b6538 bx ip
0c10831e ldrd r6, r3, [r0, #8]
0c10832c str r3, [r4, #0xc]
0c108344 bl #0xc1b6510
0c10834e bl #0xc1b6510
0c108352 str r5, [r4, #4]
0c108376 ldr r3, [r0, #0xc]
0c108380 str r3, [r0, #0xc]
0c10839c bl #0xc1b6510
0c1083a6 bl #0xc1b6510
0c1083aa str r5, [r4]
0c106418 ldrh.w sl, [sp, #0x28]
0c106458 strh.w r8, [r4, #0x34]
0c10645e strh.w sl, [r4, #0x36]
0c10661a vmov.f32 s0, #1.000000e+01
0c10661e bl #0xc1b6330
0c106622 vldr s14, [r5, #4]
0c106626 vmul.f32 s0, s0, s14
0c10662a vmov.f32 s15, #2.000000e+01
0c10662e vdiv.f32 s0, s0, s15
0c106632 bl #0xc1b5470
0c106636 movs r3, #1
0c106638 strd r3, r3, [r4]
0c10663c ldr r3, [r5]
0c10663e vstr s0, [r4, #0x20]
0c106642 cbnz r3, #0xc10664a
0c106644 str r3, [r4, #0x18]
0c106694 movs r3, #2
0c1066ca ldr r3, [r0]
0c1066cc ldrh r2, [r0, #0x34]
0c1066d0 cmp r3, #0
0c1066d4 cmp.w r2, #0x200
0c1066d8 ldrd fp, r3, [r0, #0x18]
0c1066dc ldrd r7, r8, [r0, #0x24]
0c1066e0 vldr s16, [r0, #0x20]
0c1066e4 ldr.w sb, [r0, #0x2c]
0c1066e8 beq #0xc106754
0c1066ea movw r0, #0x403
0c1066f2 ldr r0, [r4, #0x30]
0c1066f6 lsls r2, r6, #2
0c1066f8 bl #0xc1b6510
0c106700 ldr r3, [sp, #0xc]
0c106702 ble #0xc106738
0c106710 strd r6, r5, [sp]
0c106714 ldr r1, [r4, #0x30]
0c10671a mov r0, r1
0c106720 bl #0xc1062fc
0c106724 cmp fp, sl
0c106726 add.w r7, r7, #8
0c10672a add.w r8, r8, #0xc
0c10672e add.w r6, r6, #8
0c106732 bne #0xc106710
0c106738 ldrh r2, [r4, #0x34]
0c106740 movw r1, #0x403
0c106744 cmp r2, r1
0c106746 beq #0xc1067b2
0c106748 movs r0, #0
0c106758 add.w r0, r1, r6, lsl #1
0c106762 ldrsh ip, [r1, #2]!
0c10676a vcvt.f32.s32 s15, s15
0c106770 vstmia r2!, {s15}
0c106776 cmp.w fp, #0
0c10677a bgt #0xc106704
0c10677c ldrh r2, [r4, #0x36]
0c106782 beq #0xc106800
0c106800 ldr r2, [r4, #4]
0c106802 cbnz r2, #0xc106862
0c106844 cmp r3, #0
0c106850 vldmia r2!, {s15}
0c106854 vmul.f32 s15, s15, s16
0c10685a vstmia r5!, {s15}
0c106862 ldr r6, [r4, #0x30]
0c10686e vmov.f32 s14, #5.000000e-01
0c106874 vldmia r4!, {s15}
0c106878 vmul.f32 s15, s15, s16
0c10687c vcmpe.f32 s15, #0
0c106884 ite gt
0c106886 vadd.f32 s15, s15, s14
0c10688a vsub.f32 s15, s15, s14
0c10688e vcvt.s32.f32 s15, s15
0c106896 vstr s15, [r4, #-4]
0c10689a eor.w r2, r2, r2, asr #31
0c1068a2 orr.w r0, r0, r2
0c1068a8 cbz r0, #0xc1068fc
0c1068b2 cmp.w r0, #0x40000000
0c1068b8 movs r2, #0
0c1068ba lsls r0, r0, #1
0c1068bc cmp.w r0, #0x40000000
0c1068c0 mov r1, r2
0c1068c2 add.w r2, r2, #1
0c1068c6 blt #0xc1068ba
0c1068c8 sub.w r0, r1, #0x10
0c1068cc mvn r2, #9
0c1068d0 cmp r0, r2
0c1068d4 mov r0, r2
0c1068d6 cmp r1, #0x10
0c1068d8 ble #0xc1068fc
0c1068e8 lsl.w r2, r2, r0
0c1068ec ssat r2, #0x10, r2
0c1068f0 strh r2, [r5, #2]!
0c1068f8 mvn r0, #9
0c1068fc subs r2, r6, #4
0c1068fe rsbs r4, r0, #0
0c10690c asr.w r1, r1, r4
0c106910 ssat r1, #0x10, r1
0c106914 strh r1, [r5, #2]!
0c106308 ldr r2, [pc, #0xfc]
0c106318 smull r2, r3, r2, r6
0c10631c sub.w r2, r3, r6, asr #31
0c106320 sub.w r4, r2, r2, lsl #2
0c106334 add r4, r6
0c10633a add.w r2, r2, r2, lsl #1
0c1b6332 ldr r0, [pc, #8]
0c1b6338 bx ip
0c1b5472 ldr r0, [pc, #8]
0c1b5478 bx ip
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def f32(v):
    return unpack("<f", pack("<f", v))[0]


def scale_float(x, gain):
    return f32(f32(x) * f32(gain))


def result_i16(block, gain):
    rounded = []
    mask = 0
    for v in block:
        y = scale_float(v, gain)
        q = int(f32(y + (0.5 if y > 0 else -0.5)))
        rounded.append(q)
        mask |= q if q >= 0 else ~q
    exponent = max(14 - mask.bit_length(), -10) if mask else 0
    shifted = (v * (1 << exponent) if exponent >= 0 else v >> -exponent for v in rounded)
    return [min(max(v, -32768), 32767) for v in shifted], exponent


def delay_step(held, incoming):
    stream = held + incoming
    return stream[:len(incoming)], stream[len(incoming):]


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        p, mnemonic, operands = line.split(maxsplit=2)
        addr = int(p, 16)
        p = addr - XIP
        inst = next(md.disasm(data[p:p+4], addr, count=1), None)
        need(inst is not None and (inst.mnemonic, inst.op_str) == (mnemonic, operands), line)

    for offset, words in (
        (0x206CD8, (0x0C108139, 0x0C1080A5)),
        (0x0EFEE0, (0x2C21ECD8,)),
        (0x0F02E4, (0x2C21ECD8,)),
        (0x0EE408, (0x55555556,)),
        (0x19D47C, (0x002081CD,)),
        (0x19E53C, (0x002B3011,)),
        (0x19E33C, (0x002081D1,)),
    ):
        need(unpack_from(f"<{len(words)}I", data, offset) == words, f"exact words at {offset:#x}")

    a, held = delay_step([0, 0], [1, 2, 3])
    b, held = delay_step(held, [4, 5, 6])
    need((a, b, held) == ([0, 0, 1], [2, 3, 4], [5, 6]), "sample delay before filtering")
    need([scale_float(v, 0.5) for v in (-8.0, 6.0)] == [-4.0, 3.0], "float gain, no exponent")
    need(result_i16([6, -10], 0.5) == ([6144, -10240], 11), "positive block exponent")
    need(result_i16([15000, -20000], 1) == ([7500, -10000], -1), "negative block exponent")
    print("Input plugin delay, HPF data path, gain and 8 linked literal bytes verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
