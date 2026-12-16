#!/usr/bin/env python3
"""Verify local voice-scene history, two trackers, and state reporting."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
SPANS = ((0x0EF60C, 0x0EF610), (0x19E13C, 0x19E140),
         (0x19E61C, 0x19E620), (0x206E48, 0x206E50))
LITERALS = (
    (0x0C10720C, 0x0EF224, 0x2C21ECCC, "ldr"),
    (0x0C107348, 0x0EF5B4, 0x3DCCCCCD, "vldr"),
    (0x0C10739C, 0x0EF5C4, 0x358637BD, "vldr"),
    (0x0C107470, 0x0EF5B4, 0x3DCCCCCD, "vldr"),
    (0x0C107478, 0x0EF5B8, 0x3F666666, "vldr"),
    (0x0C107608, 0x0EF60C, 0x80000010, "ldr"),
    (0x0C1B6132, 0x19E13C, 0x00208089, "ldr"),
    (0x0C1B6612, 0x19E61C, 0x00207FE5, "ldr"),
)
OPS = """
0c107202 mov.w r1, #0x260
0c107208 bl #0xc106bf8
0c107210 strd r3, r5, [r0]
0c107216 movs r1, #0x14
0c10721a bl #0xc106bf8
0c10721e str r0, [r4, #8]
0c107222 pop {r4, r5, r6, pc}
0c10722c vldr s15, [r4, #0x44]
0c107234 vcvt.s32.f32 s15, s15
0c107240 sxth r2, r2
0c107246 ldrb.w r2, [r3, #0x5d]
0c10724a vcvt.f32.s32 s15, s15
0c107250 vstr s15, [r3, #0x6c]
0c107254 cbz r2, #0xc107278
0c107256 vldr s15, [r4, #0x4c]
0c107262 beq #0xc107278
0c107266 vstr s15, [r3, #0x68]
0c10726a strb.w r2, [r3, #0x5e]
0c107276 pop {r4, r5, r6, r7, pc}
0c10727c cbnz r2, #0xc10728c
0c10727e strb.w r2, [r3, #0x5e]
0c107284 str r2, [r3, #0x68]
0c107286 str r2, [r4, #0x44]
0c107288 str r2, [r4, #0x48]
0c10728a b #0xc10726e
0c10728c ldrh.w r2, [r3, #0x48]
0c107290 ldr r3, [r4, #0x18]
0c107292 str r3, [r4, #0x14]
0c107294 ldr r3, [r4, #0x1c]
0c107296 str r3, [r4, #0x18]
0c10729a cmp.w r3, #0x200
0c10729e bne.w #0xc107428
0c1072a2 ldrsh.w r1, [r0, #0x12]
0c1072a8 bl #0xc1b6610
0c1072ae vldr s16, [r4, #0x14]
0c1072b2 vldr s15, [r4, #0x18]
0c1072b8 vstr s0, [r4, #0x1c]
0c1072bc cmp r3, #0x3b
0c1072be itete hi
0c1072c4 ldrhi r2, [r3, #4]
0c1072c6 strls r3, [r4, #0xc]
0c1072c8 itte hi
0c1072ca ldrhi r3, [r3, #0xc]
0c1072ce movls r3, #0x19
0c1072d0 vadd.f32 s16, s16, s15
0c1072da ldrb.w r3, [r5, #0x5c]
0c1072de vmov.f32 s18, #5.000000e-01
0c1072e2 vmul.f32 s16, s16, s18
0c1072e6 cbnz r3, #0xc1072f4
0c1072ec str r3, [r4, #0x24]
0c1072f2 str r3, [r4, #0x28]
0c1072f6 add.w r3, r4, #0x20
0c107306 vldr s15, [r3, #0x1c]
0c10730e vcmpe.f32 s16, s15
0c107320 cmp r1, r6
0c107322 add.w r3, r3, #4
0c10732a bls.w #0xc10743c
0c107338 str r7, [r3]
0c10733a vstr s15, [r3, #0x10]
0c10733e vstr s16, [r3, #0x18]
0c107344 beq.w #0xc10748c
0c10734c vldr s13, [r4, #0x48]
0c107352 vmul.f32 s15, s15, s14
0c10735a vfma.f32 s15, s13, s14
0c10735e vstr s15, [r4, #0x48]
0c107362 cbz r3, #0xc10739a
0c107364 vldr s14, [r6, #0x10]
0c107368 vcmpe.f32 s15, s14
0c107370 ble #0xc10739a
0c107376 str r7, [r4, #0x10]
0c1073a0 vldr s15, [r2, #8]
0c1073a8 vadd.f32 s15, s15, s14
0c1073ac vldr s14, [r4, #0x44]
0c1073b0 vdiv.f32 s17, s14, s15
0c1073b4 add.w r3, r4, #0x54
0c1073b8 add.w r1, r4, #0x260
0c1073c0 vcmpe.f32 s17, s19
0c1073ce vcmpe.f32 s17, s15
0c1073dc vmov.f32 s15, s17
0c1073e0 vldr s14, [r3, #-4]
0c1073e4 ldr r0, [r3], #4
0c1073e8 str r0, [r3, #-0x8]
0c1073ec vcmpe.f32 s14, s15
0c1073fa cmp r1, r3
0c1073fc bne #0xc1073e0
0c107402 vstr s15, [r4, #0x4c]
0c107406 vmov.f32 s15, #4.000000e+00
0c10740a vfma.f32 s18, s14, s15
0c10740e vstr s17, [r4, #0x25c]
0c107412 vcmpe.f32 s18, s16
0c10741a ble #0xc107492
0c107420 str r3, [r4, #0x2c]
0c107424 str r3, [r4, #0x30]
0c107428 movw r1, #0x403
0c10742e bne.w #0xc1075ae
0c107434 mov r1, r2
0c107436 bl #0xc1b6130
0c10743a b #0xc1072ac
0c10743c vldr s14, [r3, #0x10]
0c107456 vstr s15, [r3, #0x18]
0c10745e vfma.f32 s15, s14, s13
0c107462 vstr s14, [r3, #0x10]
0c107466 vcmpe.f32 s15, s16
0c10746e ble #0xc107488
0c107474 vldr s11, [r3, #0x20]
0c10747c vmul.f32 s15, s16, s15
0c107480 vfma.f32 s15, s11, s14
0c107484 vstr s15, [r3, #0x20]
0c10748c adds r0, #4
0c107490 b #0xc107306
0c107492 ldr r3, [r4, #0x30]
0c107494 cmp r3, #2
0c107496 bls #0xc107584
0c107498 ldr r1, [r4, #0x2c]
0c10749a cmp r1, #0x19
0c10749c bls #0xc107584
0c10749e vldr s15, [r2, #0x10]
0c1074a2 vcmpe.f32 s14, s15
0c1074aa bpl #0xc107584
0c1074ae strd r3, r3, [r4, #0x28]
0c1074b2 ldr r3, [r4, #0x10]
0c1074b6 vstr s16, [r4, #0x40]
0c1074ba cbnz r3, #0xc1074e4
0c1074ca movs r2, #1
0c1074d0 str r2, [r4, #0x10]
0c1074ea cmp r2, #1
0c1074ee vstr s17, [r3, #0x68]
0c1074f6 strb.w r2, [r3, #0x5e]
0c107584 adds r3, #1
0c107586 b #0xc107424
0c107588 cmp r2, #3
0c10758c vstr s19, [r3, #0x68]
0c107590 b #0xc1074f2
0c107592 cmp r2, #2
0c10759a vstr s17, [r3, #0x68]
0c10759e b #0xc1074f4
0c1075a2 vstr s19, [r3, #0x68]
0c1075a6 strb.w r2, [r3, #0x5e]
0c1075d8 cmp r2, #0x14
0c1075de bne #0xc107608
0c1075e4 bl #0xc1b6510
0c1075e8 mov.w r2, #0x210
0c1075ee str r4, [r5, #0xc]
0c1075f0 add.w r0, r5, #0x50
0c1075f4 bl #0xc1b6530
0c1075f8 movs r2, #0x10
0c1075fc add.w r0, r5, #0x14
0c107600 bl #0xc1b6530
0c107606 pop {r3, r4, r5, pc}
0c10760a b #0xc107606
0c1b6138 bx ip
0c1b6618 bx ip
"""


def equal(got, expected, label):
    if got != expected:
        raise ValueError(f"{label}: {got!r} != {expected!r}")


def off(v):
    return v - 0x0C018000


def f32(value):
    return unpack("<f", pack("<f", value))[0]


def verify_arithmetic():
    # Small synthetic inputs only; no hardware or firmware is run.
    def history_update(old, alpha):
        chosen = alpha
        shifted = list(old)
        for i in range(len(old) - 1):
            chosen = min(chosen, shifted[i])
            shifted[i] = shifted[i + 1]
        shifted[-1] = alpha
        return chosen, shifted

    alpha, small, large = map(f32, (0.6, 0.05, 0.7))
    chosen, shifted = history_update([large] * 131 + [small], alpha)
    equal((chosen, shifted[-2:]), (alpha, [small, alpha]), "distinct minimum and history shift")
    equal(history_update([large] * 130 + [small, large], alpha)[0], small,
          "old index 130 still contributes")
    equal(f32(4 * f32(0.1) + f32(6 * f32(0.1))), 1.0, "second rollover weights")
    equal(f32(0.5 * f32(2.0 + 4.0)), 3.0, "comparison uses two prior RMS values")

    def enter(above, below, noise, threshold):
        return above > 2 and below > 25 and noise < threshold

    equal((enter(2, 26, 7, 8), enter(3, 25, 7, 8), enter(3, 26, 8, 8),
           enter(3, 26, 7, 8)), (False, False, False, True), "strict scene entrance")


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unrecognized unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def insn(v):
        p = off(v)
        result = next(md.disasm(image[p:p + 4], v, count=1), None)
        if result is None:
            raise ValueError(f"cannot decode {v:#x}")
        return result

    # Decode the entire IT group when checking its condition suffixes.
    conditional = {i.address: i for start, end in ((0x0C1072BE, 0x0C1072D0),)
                   for i in md.disasm(image[off(start):off(end)], start)}
    for line in OPS.strip().splitlines():
        address, mnemonic, operands = line.split(maxsplit=2)
        v = int(address, 16)
        i = conditional.get(v) or insn(v)
        equal((i.mnemonic, i.op_str), (mnemonic, operands), f"Thumb {address}")
    for v, p, value, mnemonic in LITERALS:
        i = insn(v)
        op = i.operands[-1]
        equal((i.mnemonic, op.type, op.mem.base), (mnemonic, ARM_OP_MEM, ARM_REG_PC),
              f"literal load {v:#x}")
        equal(off(((v + 4) & ~3) + op.mem.disp), p, f"literal displacement {v:#x}")
        equal(unpack_from("<I", image, p)[0], value, f"literal word {p:#x}")

    equal(unpack_from("<2I", image, 0x206E48), (0x2C21ECCC, 0x010C00), "scene descriptor")
    equal(unpack_from("<3I", image, 0x206CCC), (0x0C1071F9, 0x0C107229, 0x0C1075D9),
          "three method slots")
    equal(unpack_from("<IIfIf", image, 0x00A3B8), (1, 66, 800.0, 132, 8.0), "nominal parameters")
    equal(sum(hi - lo for lo, hi in SPANS), 20, "new data byte count")
    verify_arithmetic()


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("Voice scene: three methods, four new spans (20 bytes), history and state checks passed")


if __name__ == "__main__":
    main()
