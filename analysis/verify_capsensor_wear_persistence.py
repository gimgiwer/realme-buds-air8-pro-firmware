#!/usr/bin/env python3
"""Verify selected local capacitive wear candidate counters and equality edges."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
CONFIG = 0x2C21F4F0
CANDIDATE = 0x20102F58
LOW = 0x20102F74
RISE = 0x201029C1
FALL = 0x201029C0
LOCAL_FLAG = 0x201029C8
CAND_AUX = 0x201029C4
DROP_A = 0x20102DC8
DROP_B = 0x20102DD4
STAGE = 0x20102DCC
SETTLE = 0x20102DD0
WINDOW_GATE = 0x20102DD8
WINDOW = 0x20102DDC

LITERALS = (
    (0x0C10C50C, 0x0C10C770, FALL),
    (0x0C10C520, 0x0C10C774, LOCAL_FLAG),
    (0x0C10C540, 0x0C10C77C, DROP_A),
    (0x0C10C542, 0x0C10C780, 0x20102BCC),
    (0x0C10C55A, 0x0C10C784, STAGE),
    (0x0C10C562, 0x0C10C788, WINDOW_GATE),
    (0x0C10C568, 0x0C10C78C, WINDOW),
    (0x0C10C5BE, 0x0C10C790, DROP_B),
    (0x0C10C5C6, 0x0C10C794, SETTLE),
    (0x0C10C994, 0x0C10CAA4, STAGE),
    (0x0C10C99C, 0x0C10CAA8, DROP_B),
    (0x0C10C9AE, 0x0C10CAAC, WINDOW_GATE),
    (0x0C10C9B0, 0x0C10CAB0, WINDOW),
    (0x0C10C9DC, 0x0C10CAB4, LOW),
    (0x0C10C9F2, 0x0C10CAB8, CAND_AUX),
    (0x0C10CB22, 0x0C10CDC4, CAND_AUX),
    (0x0C10CB2A, 0x0C10CDC8, LOCAL_FLAG),
    (0x0C10CB32, 0x0C10CDCC, FALL),
    (0x0C10CBC4, 0x0C10CDDC, DROP_A),
    (0x0C10CBE4, 0x0C10CDE4, STAGE),
    (0x0C10CBE6, 0x0C10CDE8, SETTLE),
    (0x0C10CBF4, 0x0C10CDEC, WINDOW_GATE),
    (0x0C10CBF6, 0x0C10CDF0, DROP_B),
    (0x0C10CC40, 0x0C10CDF4, LOW),
    (0x0C10CCA0, 0x0C10CE0C, RISE),
    (0x0C10CE4E, 0x0C10CF44, DROP_A),
    (0x0C10CEB4, 0x0C10CF58, WINDOW_GATE),
    (0x0C10CEB6, 0x0C10CF5C, WINDOW),
    (0x0C10CED2, 0x0C10CF60, SETTLE),
    (0x0C10CE10, 0x0C10CF70, RISE),
    (0x0C10CE1E, 0x0C10CF74, DROP_B),
    (0x0C10C4E8, 0x0C10C76C, CANDIDATE),
    (0x0C10C52C, 0x0C10C778, RISE),
    (0x0C10C9F4, 0x0C10CABC, LOCAL_FLAG),
    (0x0C10C996, 0x0C10CA74, CONFIG),
    (0x0C10C9C8, 0x0C10CA74, CONFIG),
    (0x0C10CCA4, 0x0C10CDD0, CONFIG),
    (0x0C10CCEE, 0x0C10CDD0, CONFIG),
)
OPS = """
0c10c4ec ldrb r6, [r4, #4]
0c10c4f6 cmp r6, #0x17
0c10c4f8 beq.w #0xc10cd34
0c10c500 ldrb.w r3, [sl]
0c10c506 beq.w #0xc10cca0
0c10c50e strb r2, [r3]
0c10c522 cmp r6, #0x17
0c10c526 beq.w #0xc10ce10
0c10c52e strb r2, [r3]
0c10c532 ldr r3, [r5, #0x40]
0c10c534 subs r3, r3, r2
0c10c538 ldr r2, [r2, #0x20]
0c10c53a cmp r3, r2
0c10c53c bgt #0xc10c5a8
0c10c544 str r1, [r2]
0c10c548 ldr r3, [r3, #0x40]
0c10c54a ldr r2, [r2, #0x24]
0c10c54c sub.w r3, r3, fp
0c10c550 cmp r3, r2
0c10c552 ble #0xc10c5b8
0c10c554 cmp r6, #0x17
0c10c556 beq.w #0xc10c994
0c10c55c ldrb r1, [r3]
0c10c560 bne #0xc10c5c6
0c10c564 ldrb r0, [r2]
0c10c566 cbz r0, #0xc10c57a
0c10c56a ldr r1, [r5]
0c10c56c adds r1, #1
0c10c56e cmp r1, #9
0c10c570 str r1, [r5]
0c10c572 ble.w #0xc10cac8
0c10c576 movs r3, #0
0c10c578 strb r3, [r2]
0c10c57a cmp r6, #0x17
0c10c57c beq.w #0xc10c9c6
0c10c580 ldm.w r4, {r0, r1}
0c10c586 stm.w r3, {r0, r1}
0c10c5a2 cmp r6, #0x17
0c10c5a4 beq.w #0xc10cbc4
0c10c5ac ldr r3, [r3, #0x40]
0c10c5ae ldr r2, [r2, #0x24]
0c10c5b0 sub.w r3, r3, fp
0c10c5b4 cmp r2, r3
0c10c5b6 blt #0xc10c55a
0c10c5ba ldrb r1, [r3]
0c10c5bc movs r0, #0
0c10c5c0 str r0, [r2]
0c10c5c2 cmp r1, #0
0c10c5c4 beq #0xc10c562
0c10c5c8 ldr r1, [r0]
0c10c5cc adds r1, #1
0c10c5ce cmp r1, #0xa
0c10c5d0 str r1, [r0]
0c10c5d2 ldrb r0, [r2]
0c10c5d4 ble.w #0xc10cba6
0c10c5d8 movs r1, #0
0c10c5da strb r1, [r3]
0c10c5dc b #0xc10c566
0c10c998 ldrb r1, [r3]
0c10c99a ldrb r5, [r2, #0x1a]
0c10c99e ldr r2, [r0]
0c10c9a0 adds r2, #1
0c10c9a2 cmp r2, r5
0c10c9a4 str r2, [r0]
0c10c9a6 blt.w #0xc10ce18
0c10c9aa movs r0, #1
0c10c9ac movs r6, #0
0c10c9b2 strb r0, [r2]
0c10c9b4 str r6, [r5]
0c10c9b6 cmp r1, #0
0c10c9b8 bne.w #0xc10ced2
0c10c9bc ldrb r1, [r3]
0c10c9be str r0, [r5]
0c10c9c0 cmp r1, #0
0c10c9c2 bne.w #0xc10cad6
0c10c9c6 ldr r1, [r7, #0x2c]
0c10c9ca add r1, fp
0c10c9cc ldr r2, [r2, #0x14]
0c10c9ce eor.w r3, r1, r1, asr #31
0c10c9d2 sub.w r3, r3, r1, asr #31
0c10c9d6 cmp r2, r3
0c10c9d8 bls.w #0xc10cc3e
0c10c9de ldr r3, [r2]
0c10c9e0 adds r3, #1
0c10c9e4 str r3, [r2]
0c10c9e6 ldrb r1, [r1, #0x18]
0c10c9e8 cmp r1, r3
0c10c9ea bgt.w #0xc10c580
0c10c9ee movs r3, #0
0c10c9f0 movs r1, #0x18
0c10c9f6 str r3, [r2]
0c10c9f8 strb r3, [r5]
0c10c9fa str r3, [r0]
0c10c9fc strb r1, [r4, #4]
0c10cac8 ldrb r1, [r3]
0c10caca cmp r1, #0
0c10cacc beq.w #0xc10c57a
0c10cad0 cmp r6, #0x17
0c10cad2 bne.w #0xc10c580
0c10cade ldrb r7, [r4, #0xb]
0c10cae0 ldr r1, [r0]
0c10caea ldr r1, [r0, #4]
0c10caec vmov.f32 s13, #5.000000e-01
0c10cb00 vcvt.f32.s32 s12, s12
0c10cb04 vmul.f32 s14, s14, s13
0c10cb08 vmul.f32 s15, s15, s13
0c10cb0c strb r1, [r2]
0c10cb0e strb r1, [r3]
0c10cb10 vfma.f32 s14, s11, s13
0c10cb14 vfma.f32 s15, s12, s13
0c10cb18 movs r3, #0x18
0c10cb1a vcvt.s32.f32 s14, s14
0c10cb1e vcvt.s32.f32 s15, s15
0c10cb24 vstr s14, [r0]
0c10cb28 str r1, [r2]
0c10cb2c vstr s15, [r0, #4]
0c10cb30 strb r1, [r2]
0c10cb34 strb r3, [r4, #4]
0c10cb36 strb r1, [r2]
0c10cba6 cmp r0, #0
0c10cba8 beq.w #0xc10c57a
0c10cbac cmp r6, #0x17
0c10cbae bne.w #0xc10c568
0c10cbb2 b #0xc10cc02
0c10cbb4 ldr r2, [r7, #0x2c]
0c10cbb8 subs r3, r3, r2
0c10cbbc ldr r2, [r2, #0x20]
0c10cbbe cmp r2, r3
0c10cbc0 bge.w #0xc10ce4c
0c10cbc8 ldrb r5, [r3, #0x1a]
0c10cbca ldr r3, [r2]
0c10cbcc adds r3, #1
0c10cbce cmp r3, r5
0c10cbd0 str r3, [r2]
0c10cbd2 blt #0xc10cc78
0c10cbd6 movs r6, #1
0c10cbda movs r1, #0
0c10cbde sub.w ip, r3, fp
0c10cbe2 ldr r2, [r2, #0x24]
0c10cbe8 cmp ip, r2
0c10cbea strb r6, [r3]
0c10cbec str r1, [r0]
0c10cbee bgt.w #0xc10ce1e
0c10cbf2 str r6, [r0]
0c10cbf8 str r1, [r0]
0c10cbfa ldrb r1, [r2]
0c10cbfe beq.w #0xc10c9c6
0c10cc02 vldr s15, [r7, #0xc]
0c10cc0c ldr r1, [r0]
0c10cc16 ldr r1, [r0, #4]
0c10cc18 vmov.f32 s13, #5.000000e-01
0c10cc24 str r1, [r7, #0x2c]
0c10cc30 vmul.f32 s14, s14, s13
0c10cc34 vmul.f32 s15, s15, s13
0c10cc38 strb r1, [r3]
0c10cc3a strb r1, [r2]
0c10cc3c b #0xc10cb10
0c10cc3e movs r3, #0
0c10cc42 b #0xc10c9e2
0c10cc7c ldr r0, [r3, #0x40]
0c10cc7e ldr r2, [r2, #0x24]
0c10cc82 sub.w r0, r0, fp
0c10cc86 cmp r2, r0
0c10cc88 ldrb r1, [r3]
0c10cc8a blt.w #0xc10c99c
0c10cca6 ldrb r2, [r3, #0x19]
0c10cca8 ldrb.w r3, [sb]
0c10ccac adds r3, #1
0c10ccae uxtb r3, r3
0c10ccb0 cmp r2, r3
0c10ccb2 strb.w r3, [sb]
0c10ccb6 bhi.w #0xc10c50a
0c10ccba cmp.w r8, #0
0c10ccbe bne.w #0xc10ce7e
0c10ccc2 movs r3, #0x17
0c10ccc6 strb r3, [r4, #4]
0c10cccc str r2, [r3]
0c10ccd4 strb.w r8, [sb]
0c10ccd8 strb.w r8, [r3]
0c10ccec ldrb r2, [r3]
0c10ccf0 adds r2, #1
0c10ccf2 ldrb r1, [r0, #0x1a]
0c10ccf4 uxtb r2, r2
0c10ccf6 cmp r1, r2
0c10ccf8 strb r2, [r3]
0c10ccfa bhi.w #0xc10ce36
0c10cd02 movs r6, #0x18
0c10cd08 strb r2, [r3]
0c10cd0c strb.w r2, [sb]
0c10cd10 str r2, [r3]
0c10cd14 strb r6, [r4, #4]
0c10ce16 b #0xc10ccec
0c10ce18 movs r6, #0x17
0c10ce1a b.w #0xc10c55e
0c10ce22 ldr.w r2, [ip]
0c10ce26 adds r2, #1
0c10ce28 cmp r5, r2
0c10ce2a str.w r2, [ip]
0c10ce2e ble #0xc10ceb4
0c10ce30 movs r6, #0x17
0c10ce32 b.w #0xc10c5c8
0c10ce3e strb.w r2, [sb]
0c10ce44 ldr r2, [r2, #0x20]
0c10ce46 cmp r3, r2
0c10ce48 bgt.w #0xc10cbc4
0c10ce52 str r1, [r2]
0c10ce58 ldr r2, [r2, #0x24]
0c10ce5a sub.w r3, r3, fp
0c10ce5e cmp r3, r2
0c10ce60 bgt.w #0xc10c994
0c10ceb8 strb r6, [r2]
0c10ceba str r1, [r5]
0c10cebc ldr r1, [r0]
0c10cebe adds r1, #1
0c10cec0 cmp r1, #0xa
0c10cec2 str r1, [r0]
0c10cec4 ble.w #0xc10cc02
0c10ceca movs r6, #0x17
0c10cecc strb r1, [r3]
0c10cece b.w #0xc10c56a
0c10ced4 b #0xc10cebc
"""


def must(value, message):
    if not value:
        raise ValueError(message)


def rise_candidate(old, limit, selector):
    new = (old+1) & 255
    if new < limit:
        return new, "below"
    if selector:
        return new, "history-entry"
    return 0, "candidate23"  # Immediate path clears its count after writing the candidate.


def fall_candidate(old, limit):
    new = (old+1) & 255
    return (0, 24) if new >= limit else (new, 23)


def low_candidate(old, count_limit, magnitude_limit, a, b):
    if abs(a+b) >= magnitude_limit:
        return 0, 23
    new = old+1
    return (0, 24) if new >= count_limit else (new, 23)


def window_step(old, limit):
    new = old+1
    return new, new > limit


def drop_step(old, delta, delta_limit, count_limit):
    if delta <= delta_limit:
        return 0, False
    new = old+1
    return new, new >= count_limit


def fixture(magnitude, low, rise, fall, drop_a, drop_b):
    assert (magnitude, low, rise, fall, drop_a, drop_b) == (5500, 12, 11, 12, 200_000, 200_000)
    assert rise_candidate(9, rise, 0) == (10, "below")
    assert rise_candidate(10, rise, 0) == (0, "candidate23")
    assert rise_candidate(10, rise, 1) == (11, "history-entry")
    assert fall_candidate(10, fall) == (11, 23)
    assert fall_candidate(11, fall) == (0, 24)
    assert low_candidate(11, low, magnitude, 20_000, -14_501) == (0, 24)
    assert low_candidate(11, low, magnitude, 20_000, -14_500) == (0, 23)
    assert drop_step(11, 200_000, drop_a, fall) == (0, False)
    assert drop_step(11, 200_001, drop_b, fall) == (12, True)
    assert window_step(9, 10) == (10, False)
    assert window_step(10, 10) == (11, True)
    assert window_step(8, 9) == (9, False)
    assert window_step(9, 9) == (10, True)
    assert tuple(int((old+current)*0.5) for old, current in ((10, 30), (-7, 2))) == (20, -2)


def verify(image):
    must(sha256(image).hexdigest() == DIGEST, "unexpected unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True
    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        va = int(p, 16)
        ins = next(md.disasm(image[va-XIP:va-XIP+4], va, count=1))
        must(f"{ins.mnemonic} {ins.op_str}" == expected, line)
    for va, literal, expected in LITERALS:
        ins = next(md.disasm(image[va-XIP:va-XIP+4], va, count=1))
        op = ins.operands[1]
        must(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC-relative instruction {va:#x}")
        must(((va+4) & ~3)+op.mem.disp == literal, f"literal displacement at {va:#x}")
        must(unpack_from("<I", image, literal-XIP)[0] == expected, f"word at {literal:#x}")
    magnitude, low, rise, fall = unpack_from("<IBBB", image, 0x207504)
    fixture(magnitude, low, rise, fall, *unpack_from("<II", image, 0x207510))


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError, AssertionError, StopIteration) as error:
        parser.exit(1, f"capsensor wear persistence verification failed: {error}\n")
    print("ok: local wear thresholds, post-increment transitions and independent windows")


if __name__ == "__main__":
    main()
