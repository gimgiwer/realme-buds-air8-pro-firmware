#!/usr/bin/env python3
"""Verify the stored FIR stage record, local transitions and calibration inputs."""
from argparse import ArgumentParser
from hashlib import sha256
from itertools import pairwise
from math import isclose, log10
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST

DATA_NAMES = (
    (0x1E5AB8, 0x1E5ABD, b"IDLE"),
    (0x1E5AC0, 0x1E5AC5, b"SKIP"),
    (0x1E5AC8, 0x1E5ACC, b"PNC"),
    (0x1E5ACC, 0x1E5ADB, b"WAITING ANC ON"),
    (0x1E5ADC, 0x1E5AE0, b"ANC"),
    (0x1E5AE0, 0x1E5AF8, b"WAITING ADAPTIVE ANC ON"),
    (0x1E5AF8, 0x1E5B05, b"ADAPTIVE IIR"),
    (0x1E5B08, 0x1E5B15, b"ADAPTIVE ANC"),
    (0x1E5B18, 0x1E5B23, b"NORMAL ANC"),
    (0x1E5B24, 0x1E5B34, b"WAITING ANC OFF"),
)
DATA_INITIAL = (
    (0x1E7578, 0x1E757E),
    (0x1E7580, 0x1E7598),
    (0x1E759C, 0x1E759D),
    (0x1E75A0, 0x1E75B0),
    (0x1E75B4, 0x1E75BC),
)
TABLE = (0x1E5D44,0x1E5D6C)
LIMITS = (133,80,133,6,1)

# Entry calls, the counters and selection predicates, and direct calibration operands.
OPS = """
549fce movs r4, #0
54a098 movs r2, #0x85
54a09a movs r1, #0x50
54a0a0 strd r2, r1, [r3, #0xc]
54a0a4 str r0, [r3]
54a0a6 movs r1, #1
54a0a8 movs r0, #6
54a0aa str r2, [r3, #0x14]
54a0ac movs r2, #0x28
54a0ae add.w r6, r3, #0x2c
54a0b2 strd r1, r2, [r3, #0x1c]
54a0b6 str r0, [r3, #0x18]
54a0b8 ldm.w r5, {r0, r1, r2}
54a0bc stm.w r6, {r0, r1, r2}
54a0c2 strh r4, [r3, #4]
54a0c4 str r4, [r3, #8]
54a0c6 str r4, [r3, #0x28]
549e8e ldr r0, [r5]
549e94 vldr s14, [r5, #0x2c]
54a200 strb.w r3, [r4, #0x24]
54a272 add.w r3, r4, #0x2c
54a276 stm r3!, {r0, r1, r2}
54a27c orr r3, r3, #0x40
54a280 str r3, [r4, #0x28]
54a28a str r1, [r3, #0x3c]
54a28c orr r2, r2, #0x80
54a290 str r2, [r3, #0x28]
54a8ae rsb r0, r0, r0, lsl #3
54a8b2 add.w r0, r3, r0, lsl #2
54a8b6 ldr r0, [r0, #0x18]
4c07d4 bl #0x4c06e8
4c081e ldrb r3, [r4, #5]
4c0824 bl #0x4c4560
4c0828 ldr r3, [r4, #8]
4c082a ldrb r5, [r4, #5]
4c082c add r3, r7
4c082e mov r2, r0
4c0830 str r3, [r4, #8]
4c0832 cbnz r5, #0x4c0856
4c0834 str r5, [r4, #8]
4c0838 strb r7, [r4, #5]
4c086e ldrb r3, [r4, #4]
4c0870 cmp r3, r5
4c0872 beq #0x4c088e
4c0878 ldr.w r0, [r1, r5, lsl #2]
4c087c ldr.w r3, [r1, r3, lsl #2]
4c088a ldrb r5, [r4, #5]
4c088c strb r5, [r4, #4]
4c088e cmp r5, #8
4c0892 ldr r3, [r4, #0x40]
4c0894 cmp r3, #1
4c0896 bne #0x4c0840
4c0898 ldrb.w r0, [r4, #0x24]
4c089c bl #0x54a8ac
4c08a2 cmp r3, #0xf
4c08a4 bne #0x4c083a
4c08aa bl #0x54a8ac
4c08ae cmp r0, #2
4c08b0 beq #0x4c0986
4c08bc str r3, [r4, #8]
4c08ce strb r2, [r4, #5]
4c098a strb r0, [r4, #5]
4c098c str r3, [r4, #8]
4c08da ldr r2, [r4, #0xc]
4c08dc subs r1, r2, r3
4c08de cmp r1, #0x42
4c08e2 cmp r3, r2
4c08e4 beq #0x4c0924
4c0924 movs r3, #3
4c092a strb r3, [r4, #5]
4c092c str r2, [r4, #8]
4c0930 ldr r2, [r4, #0x10]
4c0932 cmp r3, r2
4c0934 bne #0x4c083a
4c093a movs r3, #4
4c0940 strb r3, [r4, #5]
4c0942 str r2, [r4, #8]
4c095e uxtb r5, r2
4c0960 bl #0x54a8ac
4c0964 cmp r0, #2
4c0966 beq #0x4c099a
4c0968 cmp r5, #2
4c096a beq #0x4c0990
4c096c ldr r3, [r4, #8]
4c096e ldr r2, [r4, #0x14]
4c0970 cmp r3, r2
4c0972 beq #0x4c0990
4c0990 movs r2, #8
4c0994 strb r2, [r4, #5]
4c0996 str r3, [r4, #8]
4c099a cmp r5, #2
4c099c beq #0x4c09bc
4c099e ldr r3, [r4, #8]
4c09a0 ldr r2, [r4, #0x14]
4c09a2 cmp r3, r2
4c09a4 bne #0x4c0974
4c09a6 movs r3, #5
4c09a8 strb r3, [r4, #5]
4c09aa bl #0x549e84
4c09b4 str r3, [r4, #8]
4c09bc movs r2, #5
4c09c0 strb r2, [r4, #5]
4c09c2 str r3, [r4, #8]
4c08ea ldr r2, [r4, #0x18]
4c08ec cmp r3, r2
4c08ee bne #0x4c083a
4c08f0 movs r3, #6
4c08f6 strb r3, [r4, #5]
4c08f8 str r2, [r4, #8]
4c0946 ldr r2, [r4, #0x1c]
4c0948 cmp r3, r2
4c094e movs r3, #7
4c0954 strb r3, [r4, #5]
4c0956 str r2, [r4, #8]
4c06fa ldr r3, [r0, #0x28]
4c0700 cmp r4, #0xb
4c0704 movs r5, #1
4c0706 lsls r5, r4
4c0708 tst r5, r3
4c0718 cmp r4, #7
4c071c tbb [pc, r4]
4c0734 ldr r3, [r6, #0x28]
4c0736 adds r4, #1
4c0738 bic.w r3, r3, r5
4c073e str r3, [r6, #0x28]
4c0740 bne #0x4c0704
4c0756 movs r3, #8
4c0758 strb r3, [r6, #5]
4c075a movs r3, #0
4c075c str r3, [r6, #8]
4c076a movs r3, #5
4c076c strb r3, [r6, #5]
4c076e movs r3, #0
4c0770 str r3, [r6, #8]
4c074a add.w r1, r6, #0x2c
4c0750 bl #0x4c66d4
4c072a vldr s0, [r6, #0x3c]
4c0730 bl #0x4c1dfc
4c66de ldrd r0, r1, [r1]
4c66e2 add.w r3, r4, #0x960
4c66e6 ldr r2, [r5, #8]
4c66e8 stm r3!, {r0, r1, r2}
4c66ea vldr s0, [r5, #4]
4c66f2 vmul.f32 s0, s0, s16
4c66f6 bl #0x54f12c
4c66fa vmov.f32 s18, #2.000000e+01
4c66fe ldr r0, [r4, #0x7c]
4c6700 vmul.f32 s0, s0, s18
4c6704 bl #0x4c6b6c
4c6708 vldr s0, [r5, #8]
4c670c vmul.f32 s0, s0, s16
4c6710 bl #0x54f12c
4c6714 ldr r0, [r4, #0x78]
4c6716 vmul.f32 s0, s0, s18
4c6722 b.w #0x4c6b6c
4c6b74 vmul.f32 s0, s0, s2
4c6b78 bl #0x54f0a4
4c6b86 vstr s2, [r0]
4c6b94 vstr s2, [r0, #4]
4c6ba2 vstr s0, [r0, #8]
4c1e02 bl #0x4c6bac
4c6bb2 vldr s2, [r0, #0xc]
4c6bb6 vmov.f32 s16, s0
4c6bba vsub.f32 s0, s0, s2
4c6bc4 vmul.f32 s0, s0, s2
4c6bc8 bl #0x54f0a4
4c6bd6 vstr s2, [r0]
4c6be4 vstr s2, [r0, #4]
4c6bf2 vstr s0, [r0, #8]
4c6bf6 vstr s16, [r4, #0xc]
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def visit(stage, count, pending, mode_class, worker_result):
    """Ordinary local example, modeling only pending bits 3 and 4."""
    if pending & 8:
        stage, count = 5,0
    if pending & 16:
        stage, count = 8,0
    worker_stage = stage
    count += 1
    mode_chooser = False
    if stage == 0:
        stage = 1
    elif stage == 1 and count == 15:
        stage = 2 if mode_class == 2 else 8
    elif stage == 2 and count == LIMITS[0]:
        stage = 3
    elif stage == 3 and count == LIMITS[1]:
        stage = 4
    elif stage == 4 and ((worker_result & 0xFF) == 2 or count == LIMITS[2]):
        mode_chooser = mode_class == 2 and (worker_result & 0xFF) != 2
        stage = 5 if mode_class == 2 else 8
    elif stage == 5 and count == LIMITS[3]:
        stage = 6
    elif stage == 6 and count == LIMITS[4]:
        stage = 7
    return worker_stage, stage, 0 if stage != worker_stage else count, mode_chooser


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def off(v):
        if 0x00540000 <= v < 0x00557DE0:
            return 0x1C8EA0 + v - 0x00540000
        if 0x004C0000 <= v < 0x004D2B60:
            return 0x1E780C + v - 0x004C0000
        if 0x20300140 <= v < 0x20306CAC:
            return 0x1E0CA0 + v - 0x20300140
        raise ValueError(f"unmapped witness {v:#x}")

    def decode(v):
        p = off(v)
        return next(md.disasm(image[p:p+4], v, count=1), None)

    def literal(v, p, x, mnemonic="ldr"):
        it = decode(v)
        need(it is not None and it.mnemonic.split(".")[0] == mnemonic, f"literal {v:#x}")
        o = it.operands[-1]
        need(o.type == ARM_OP_MEM and o.mem.base == ARM_REG_PC, f"PC literal {v:#x}")
        need(((v+4) & ~3)+o.mem.disp == p, f"literal address {v:#x}")
        need(unpack_from("<I", image, off(p))[0] == x, f"literal value {v:#x}")

    for line in OPS.strip().splitlines():
        p,m,o = line.split(maxsplit=2)
        it = decode(int(p,16))
        need(it is not None and (it.mnemonic,it.op_str) == (m,o), line)
    literal(0x54A09C,0x54A118,0x20306A18)
    literal(0x4C07D0,0x4C09D0,0x20306A18)
    literal(0x4C0810,0x4C09D0,0x20306A18)
    literal(0x549E8A,0x549F94,0x20306A18)
    literal(0x54A1F8,0x54A2A0,0x20306A18)
    literal(0x54A26A,0x54A2A0,0x20306A18)
    literal(0x54A284,0x54A2A0,0x20306A18)
    literal(0x54A8AC,0x54A8BC,0x203054C0)
    literal(0x4C0874,0x4C09D8,0x203051E4)
    literal(0x4C66EE,0x4C6728,0x3B000000,"vldr")
    literal(0x4C6B6E,0x4C6BA8,0x3D4CCCCD,"vldr")
    literal(0x4C6BBE,0x4C6C00,0x3D4CCCCD,"vldr")

    need(off(0x20306A18) == DATA_INITIAL[0][0], "initialized record")
    need(off(0x203051E4) == TABLE[0], "stage pointer table")
    pointers = unpack_from("<10I", image, TABLE[0])
    for ptr,(a,z,name) in zip(pointers,DATA_NAMES,strict=True):
        need(off(ptr) == a and image[a:z] == name+b"\0", f"stage name {ptr:#x}")
    for a,z in DATA_INITIAL:
        need(image[a:z] == bytes(z-a), f"selected initialized fields at {a:#x}")
    all_spans = [(a,z) for a,z,_ in DATA_NAMES]+[TABLE,*DATA_INITIAL]
    need(all(b<=c for (_,b),(c,_) in pairwise(all_spans)), "disjoint spans")
    need(len(all_spans)==16 and sum(z-a for a,z in all_spans)==205, "205 new bytes")

    tbb = image[off(0x4C0720):off(0x4C0720)+8]
    need(tuple(0x4C0720+2*x for x in tbb[3:]) ==
         (0x4C0760,0x4C0756,0x4C0794,0x4C0748,0x4C0728), "bounded local dispatch")
    need(visit(0,0,0,2,0) == (0,1,0,False), "initial stage")
    need(visit(1,14,0,2,0) == (1,2,0,False), "class-2 skip count")
    need(visit(1,14,0,0,0) == (1,8,0,False), "other-class skip count")
    need(visit(2,132,0,2,0) == (2,3,0,False), "PNC limit")
    need(visit(3,79,0,2,0) == (3,4,0,False), "ANC wait limit")
    need(visit(4,132,0,2,0) == (4,5,0,True), "class-2 timed chooser")
    need(visit(4,132,0,2,0x102) == (4,5,0,False), "result-byte priority")
    need(visit(4,0,0,1,2) == (4,8,0,False), "normal ANC result branch")
    need(visit(5,5,0,2,0) == (5,6,0,False), "adaptive wait")
    need(visit(6,0,0,2,0) == (6,7,0,False), "adaptive IIR")
    need(visit(5,5,24,2,0) == (8,8,1,False), "pending stage precedence")
    need(isclose(10**(.05*20*log10(1024/512)),2), "ideal amplitude reference")
    need(isclose(10**(.05*(12-6)),1.9952623149688797), "ideal target change reference")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as exc:
        parser.exit(1,f"{exc}\n")
    print("OK: FIR state order, ten names, two calibration updates; 16 spans / 205 bytes")


if __name__ == "__main__":
    main()
