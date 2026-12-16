#!/usr/bin/env python3
"""Verify the compiled B_GRU setup, two time directions, and local gate arithmetic."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, FLASH = 0x0C018000, 0x2C018000

OPS = """
0c109008 push {r4, r5, r6, lr}
0c10900a ldr r6, [r1, #0x20]
0c10900e ldrh r4, [r6, #2]
0c109012 str r3, [r1, #0x44]
0c109014 ldrh r3, [r6, #4]
0c10901c mul r4, r3, r4
0c109030 add.w r4, r4, r4, lsl #1
0c109034 lsls r4, r4, #2
0c10903a movs r2, #0x10
0c10903c mov r1, r4
0c109040 bl #0xc106ba0
0c109046 str r0, [r5, #0x24]
0c109048 mov r1, r4
0c10904c bl #0xc106ba0
0c109050 ldrh r1, [r6, #2]
0c109052 str r0, [r5, #0x28]
0c109056 lsls r1, r1, #2
0c10905a bl #0xc106ba0
0c10905e ldrh r3, [r5, #0x14]
0c109060 str r0, [r5, #0x2c]
0c109062 cmp r3, #8
0c109068 bne #0xc10906e
0c10906c pop {r4, r5, r6, pc}
0c109078 ldr r0, [pc, #0xc]
0c10907a b #0xc10906a
0c10908c ldrh r2, [r0, #0x12]
0c10908e ldr r3, [r0, #0x18]
0c109094 subs r2, #1
0c109096 add.w r2, r2, r2, lsl #2
0c10909a ldrd r6, r7, [r3]
0c10909e ldr.w r4, [r3, r2, lsl #2]
0c1090a2 ldr.w fp, [r0, #0x20]
0c1090b2 ldr r3, [r3, #8]
0c1090ba add r7, r3
0c1090d6 ldrsh.w r3, [r4, #0x10]
0c1090ea rsb.w r3, r3, #0xf
0c1090ee lsl.w r3, sb, r3
0c1090f2 vmov s13, r3
0c1090f6 ldrh.w r3, [fp, #2]
0c1090fc add.w r3, r3, r3, lsl #1
0c109100 str r3, [sp, #0x20]
0c109102 ldrd r3, r2, [r2, #4]
0c109108 add r3, r2
0c10911a ldrh.w r4, [fp]
0c10911e mla r6, r6, r7, lr
0c109124 mla r8, r2, r3, r1
0c10912e ldr.w r6, [sl, #0x28]
0c10913a ldrh.w r3, [fp, #4]
0c10914c ldr.w r4, [sl, #0x24]
0c10915e ldr.w r5, [sl, #0x2c]
0c109164 mov r7, r3
0c109168 str r3, [sp, #8]
0c109176 mov r3, r6
0c109178 str r5, [sp, #0x24]
0c10917e vcvt.f32.s32 s16, s13
0c109182 bl #0xc1b5890
0c10918a lsl.w r3, r4, sb
0c109192 mov r0, r8
0c109196 bl #0xc1b6530
0c10919a lsls r3, r4, #2
0c1091a0 mov r0, r5
0c1091a4 bl #0xc1b6530
0c1091a8 cmp r7, #0
0c1091aa beq.w #0xc1092e8
0c1091cc mov r0, r8
0c1091ce lsls r7, r4, #3
0c1091d0 lsls r5, r5, #2
0c1091d6 add.w r7, r3, r4, lsl #3
0c1091da bl #0xc1b5890
0c1091e6 bl #0xc1b5610
0c1091f0 bl #0xc1b5c30
0c1091fc bl #0xc1b6410
0c109200 lsls r3, r4, #3
0c109202 adds r1, r6, r3
0c10920a str r1, [sp, #0x5c]
0c10920c bl #0xc1b5610
0c109216 bl #0xc1b61e0
0c10921a ldr r2, [sp, #0x34]
0c10921c ldr r1, [sp, #0x5c]
0c10921e ldr r0, [sp, #0x24]
0c109220 mov r3, r4
0c109222 adds r2, r6, r2
0c109224 bl #0xc1b5500
0c10922a vmov.f32 s0, s16
0c109230 mov r1, r8
0c109232 bl #0xc1b6550
0c10923a add r6, r5
0c10923c beq #0xc1092e8
0c109262 mov r0, r8
0c109266 bl #0xc1b5890
0c10928c bl #0xc1b6410
0c10929e bl #0xc1b5610
0c1092a8 bl #0xc1b61e0
0c1092ba bl #0xc1b5500
0c1092c0 add r6, r3
0c1092c6 add.w r8, r8, r3, lsl #2
0c1092d4 bl #0xc1b6550
0c1092e0 bne #0xc109244
0c1092e8 ldr.w r7, [sl, #0x1c]
0c1092f2 ldr.w r6, [sl, #0x28]
0c10934e subs r7, r5, #1
0c109354 bl #0xc1b5890
0c109382 mul ip, r7, r3
0c109386 add.w r3, r3, ip, lsl #1
0c10938c lsls r3, r3, #1
0c10938e mla r3, r0, r2, r3
0c109392 add r8, r3
0c109396 mov r0, r8
0c109398 bl #0xc1b6530
0c10939e ldr r0, [sp, #0x24]
0c1093a0 movs r1, #0
0c1093a2 bl #0xc1b6530
0c1093a8 mul r7, r3, r7
0c1093ac add.w r6, r6, r7, lsl #2
0c1093ce rsbs r5, r3, #0
0c1093e2 mov r0, r8
0c1093e4 bl #0xc1b5890
0c1093f4 bl #0xc1b5610
0c109406 bl #0xc1b5c30
0c109414 bl #0xc1b6410
0c109420 bl #0xc1b5610
0c10942a bl #0xc1b61e0
0c10943c bl #0xc1b5500
0c10944e bl #0xc1b6550
0c109456 add r6, r5
0c109482 mov r0, r8
0c109486 bl #0xc1b5890
0c1094da bl #0xc1b5500
0c1094e0 add r6, r3
0c1094e6 sub.w r8, r8, r3, lsl #2
0c1094f4 bl #0xc1b6550
0c109502 movs r0, #0
0c10950a pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
00202634 vadd.f32 s15, s15, s14
002026d0 vmul.f32 s15, s15, s14
00202a44 vsub.f32 s15, s11, s14
00202a48 vmul.f32 s15, s15, s12
00202a4c vfma.f32 s15, s13, s14
00202a50 vstmia r0!, {s15}
00201c30 vmul.f32 s15, s0, s15
00201c48 vcvt.s32.f32 s15, s15
00201c50 ssat r3, #0x10, r3
00201c54 strh r3, [r1], #2
"""


def need(ok: bool, what: str) -> None:
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def verify(d: bytes) -> None:
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr: int) -> int:
        if XIP <= addr:
            return addr - XIP
        if 0x00200B80 <= addr < 0x00200B80 + 0x02B3B8 - 0x01DCA8:
            return 0x01DCA8 + addr - 0x00200B80
        raise ValueError(f"Unmapped instruction address {addr:#x}")

    def ins(pc: int):
        p = off(pc)
        i = next(md.disasm(d[p:p + 4], pc, count=1), None)
        need(i is not None, f"{pc:#x} instruction")
        return i

    for line in OPS.strip().splitlines():
        raw, expected = line.split(maxsplit=1)
        i = ins(int(raw, 16))
        need(f"{i.mnemonic} {i.op_str}" == expected, line)

    need(unpack_from("<I", d, 0x242DC4)[0] == FLASH + 0x20727C, "register-all pointer index 5")
    need(unpack_from("<3I", d, 0x20727C) == (0x000E, 0x0C109009, 0x2C1BA33C), "B_GRU descriptor")
    need(FLASH + 0x20727C not in unpack_from("<4I", d, 0x24252C), "separate four-descriptor list")

    for pc, register, p, word in (
        (0x0C10900C, "r3", 0x0F107C, 0x0C10908D),
        (0x0C109070, "r1", 0x0F1080, 0x2C21F26C),
        (0x0C109072, "r0", 0x0F1084, 0x2C1BA314),
        (0x0C109078, "r0", 0x0F1088, 0x80000010),
        (0x0C1B5892, "r0", 0x19D89C, 0x00200ECD),
        (0x0C1B5612, "r0", 0x19D61C, 0x00202601),
        (0x0C1B5C32, "r0", 0x19DC3C, 0x00202A61),
        (0x0C1B6412, "r0", 0x19E41C, 0x0020269D),
        (0x0C1B61E2, "r0", 0x19E1EC, 0x00202AAD),
        (0x0C1B5502, "r0", 0x19D50C, 0x00202979),
        (0x0C1B6552, "r0", 0x19E55C, 0x00201B45),
        (0x0C1B6532, "r0", 0x19E53C, 0x002B3011),
    ):
        i = ins(pc)
        dest, ptr = i.operands
        need(i.mnemonic == "ldr" and i.reg_name(dest.reg) == register
             and ptr.type == ARM_OP_MEM and ptr.mem.base == ARM_REG_PC
             and ((pc + 4) & ~3) + ptr.mem.disp - XIP == p
             and unpack_from("<I", d, p)[0] == word, f"literal at {pc:#x}")

    bias = tuple((m, args) for _, _, m, args in md.disasm_lite(
        d[off(0x00201C3E):off(0x00201C48)], 0x00201C3E))
    need(bias == (("ite", "gt"), ("vaddgt.f32", "s15, s15, s14"),
                  ("vsuble.f32", "s15, s15, s14")), "signed half-unit output bias")

    for a, end in ((0x0C109008, 0x0C10907C), (0x0C10908C, 0x0C10950E)):
        instructions = tuple(md.disasm_lite(d[off(a):off(end)], a))
        need(sum(n for _, n, _, _ in instructions) == end - a, f"Thumb code extent at {a:#x}")

    for p, label in ((0x20726C, b"op_gru2_init\0"), (0x1A233C, b"B_GRU\0")):
        need(d[p:p + len(label)] == label, f"exact string at {p:#x}")

    # Synthetic offsets and dyadic arithmetic, no projection parameters.
    hidden, steps = 2, 3
    forward = tuple(2 * hidden * t for t in range(steps))
    backward = tuple(2 * hidden * t + hidden for t in range(steps - 1, -1, -1))
    need(forward == (0, 4, 8) and backward == (10, 6, 2), "separate halfword row halves")

    def f32(x: float) -> float:
        return unpack("<f", pack("<f", x))[0]

    for old_state, expected in ((0.25, 1), (-0.25, -1)):
        reset, update = 0.5, 0.5
        candidate_argument = f32(f32(reset * 2.0) + (-1.0))
        need(candidate_argument == 0, "synthetic gate produces a zero tanh argument")
        candidate = 0.0
        state = f32(old_state * update + f32((1.0 - update) * candidate))
        scaled = f32(4.0 * state)
        biased = f32(scaled + (0.5 if scaled > 0 else -0.5))
        need(state == old_state / 2 and int(biased) == expected, "separate float recurrence and output tie")


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("OK: B_GRU constructor, ordered directional passes, gates, and signed output handoff")


if __name__ == "__main__":
    main()
