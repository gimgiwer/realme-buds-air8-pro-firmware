#!/usr/bin/env python3
"""Verify the slot-0 GRU constructor, batched preparation and row-state loop."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
TEXT = 0x00200B80

OPS = """
209248 push {r4, r5, r6, lr}
20924c ldr r6, [r1, #0x20]
209254 str r3, [r1, #0x44]
20925a bl #0x20e1c0
20925e ldrh r3, [r6, #4]
209260 ldrh r5, [r6, #2]
209262 mul r5, r3, r5
209266 add.w r6, r5, r5, lsl #1
20926a lsls r6, r6, #2
20926c movs r2, #0x10
20926e mov r1, r6
209272 bl #0x20e280
209278 str r0, [r4, #0x24]
20927a mov r1, r6
20927e bl #0x20e280
209284 str r0, [r4, #0x28]
209286 lsls r1, r5, #2
20928a bl #0x20e120
20928e ldrh r3, [r4, #0x14]
209290 str r0, [r4, #0x2c]
209292 cmp r3, #4
209298 bne #0x20929e
20929c pop {r4, r5, r6, pc}
2092a4 bl #0x2b2a70
2092aa b #0x20929a
2092c0 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
2092c4 ldr r1, [r0, #0x18]
2092c6 ldrh r3, [r0, #0x12]
2092ca ldrd ip, r7, [r4, #0x1c]
2092ce ldr r0, [r1]
2092d8 ldrh r6, [r7, #2]
2092e6 subs r3, #1
2092e8 add.w r3, r3, r3, lsl #2
2092ee ldr.w lr, [r1, r3, lsl #2]
2092f8 add.w r5, r6, r6, lsl #1
2092fc ldrsh.w fp, [lr, #0x10]
20930c rsb.w r2, fp, #0x1e
209320 ldrd r2, r1, [r1, #4]
209324 add r2, r1
209326 ldrh r1, [r0, #0xc]
209328 ldr r0, [r0, #4]
20932e ldr r6, [r4, #0x28]
209330 lsrs r1, r1, #8
209332 mla r0, r1, r2, r0
209336 ldrd r2, r3, [r3, #4]
20933a add r3, r2
20933c ldrh.w r2, [lr, #0xc]
209340 ldr.w r1, [lr, #4]
209348 lsrs r2, r2, #8
20934e mla sb, r2, r3, r1
209352 ldrh r3, [r7, #4]
20935c str r3, [sp, #0x20]
209362 str r6, [sp, #0x1c]
20936e str r3, [sp, #8]
209376 mov r6, r3
209378 ldr r3, [r4, #0x2c]
20937a str r3, [sp, #0x2c]
20937e ldr r4, [r4, #0x24]
209386 ldrh r3, [r7]
20938a vdiv.f32 s0, s14, s0
20938e ldr r3, [sp, #0x1c]
209390 bl #0x200ecc
20939a strd r0, r6, [sp, #4]
20939e ldrh r3, [r7, #2]
2093a6 vmov.f32 s0, s16
2093aa mov r3, r4
2093ac mov r0, sb
2093ae bl #0x200ecc
2093b2 ldrh.w sl, [r7, #2]
2093b6 cmp r6, #0
2093b8 beq #0x209454
2093ba rsb.w fp, fp, #0xf
2093be lsl.w r5, r5, fp
2093ca vcvt.f32.s32 s16, s15
2093ce ldr r5, [sp, #0x1c]
2093d0 ldr r6, [sp, #0x2c]
2093d4 mov fp, sb
2093d6 lsl.w r8, sl, #3
2093da lsl.w sb, sl, #2
2093e8 bl #0x202600
2093ec mov r1, r5
2093ee mov r0, r4
2093f0 ldr r2, [sp, #0x18]
2093f2 add r4, r8
2093f4 bl #0x202a60
2093f8 mov r2, r4
2093fa mov r1, r4
2093fc mov r0, r5
2093fe mov r3, sl
209400 add r5, r8
209402 bl #0x20269c
20940a mov r1, r5
20940e bl #0x202600
209412 mov r1, r5
209414 mov r0, r4
209418 bl #0x202aac
20941c sub.w r3, r5, sb
209422 mov r2, r1
209426 mov r0, r6
20942a mov r1, r5
20942c bl #0x202978
209430 mov r1, fp
209432 mov r0, r6
209434 vmov.f32 s0, s16
209438 mov r2, sl
20943a bl #0x201b44
209442 add fp, r3
209448 cmp r3, r7
20944a add r4, sb
20944c add.w r5, r1, r8
209450 add r6, sb
209452 bne #0x2093e0
209454 movs r0, #0
20945c pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
202634 vadd.f32 s15, s15, s14
2026d0 vmul.f32 s15, s15, s14
202a44 vsub.f32 s15, s11, s14
202a48 vmul.f32 s15, s15, s12
202a4c vfma.f32 s15, s13, s14
202a50 vstmia r0!, {s15}
201c30 vmul.f32 s15, s0, s15
201c48 vcvt.s32.f32 s15, s15
201c50 ssat r3, #0x10, r3
201c54 strh r3, [r1], #2
"""


def need(ok: bool, what: str) -> None:
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def verify(d: bytes) -> None:
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    directory = unpack_from("<52I", d, 0x1C1414)
    start, end = (directory[i] - 0x2C018000 for i in (26, 39))
    need((start, end) == (0x01DCA8, 0x02B3B8), "slot 0 text directory")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr: int) -> int:
        p = start + addr - TEXT
        need(start <= p < end, f"slot 0 address {addr:#x}")
        return p

    def ins(pc: int):
        p = off(pc)
        i = next(md.disasm(d[p:p + 4], pc, count=1), None)
        need(i is not None, f"{pc:#x} instruction")
        return i

    for line in OPS.strip().splitlines():
        raw, expected = line.split(maxsplit=1)
        i = ins(int(raw, 16))
        need(f"{i.mnemonic} {i.op_str}" == expected, line)

    need(unpack_from("<I", d, 0x242534)[0] == 0x2C21F37C, "short CP list pointer")
    need(unpack_from("<3I", d, 0x20737C) == (0x000D, 0x00209249, 0x2C1BA794), "GRU descriptor")
    for pc, register, p, word in (
        (0x0020924A, "r3", 0x0263D4, 0x002092C1),
        (0x0020924E, "r2", 0x0263D8, 0x2C1BA75C),
        (0x002092A0, "r1", 0x0263DC, 0x2C21F370),
        (0x002092A2, "r0", 0x0263E0, 0x2C1BA768),
        (0x002092A8, "r0", 0x0263E4, 0x80000010),
    ):
        i = ins(pc)
        dest, ptr = i.operands
        need(i.mnemonic == "ldr" and i.reg_name(dest.reg) == register
             and ptr.type == ARM_OP_MEM and ptr.mem.base == ARM_REG_PC
             and off(((pc + 4) & ~3) + ptr.mem.disp) == p
             and unpack_from("<I", d, p)[0] == word, f"literal at {pc:#x}")

    for p, label in ((0x207370, b"op_gru_init\0"), (0x1A275C, b"gru_layer\0"),
                     (0x1A2794, b"GRU\0")):
        need(d[p:p + len(label)] == label, f"exact string at {p:#x}")

    for a, end in ((0x00209248, 0x002092AC), (0x002092C0, 0x00209460)):
        instructions = tuple(md.disasm_lite(d[off(a):off(end)], a))
        need(sum(n for _, n, _, _ in instructions) == end - a, f"Thumb code extent at {a:#x}")

    stage = tuple((m, args) for _, _, m, args in md.disasm_lite(
        d[off(0x00201C3E):off(0x00201C48)], 0x00201C3E))
    need(stage == (("ite", "gt"), ("vaddgt.f32", "s15, s15, s14"),
                   ("vsuble.f32", "s15, s15, s14")), "signed output half-unit bias")

    # Synthetic dyadic rows distinguish separate saved states from chaining.
    def f32(x: float) -> float:
        return unpack("<f", pack("<f", x))[0]

    for old_state, expected in ((0.25, 1), (-0.25, -1)):
        reset, update = 0.5, 0.5
        candidate_argument = f32(f32(reset * 2.0) - 1.0)
        need(candidate_argument == 0, "synthetic gate produces a zero tanh argument")
        candidate = 0.0
        new_state = f32(old_state * update + f32((1.0 - update) * candidate))
        scaled = f32(4.0 * new_state)
        biased = f32(scaled + (0.5 if scaled > 0 else -0.5))
        need(new_state == old_state / 2 and int(biased) == expected, "separate row state and output tie")


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("OK: slot-0 GRU allocation, batched projections, row-state update, and signed output")


if __name__ == "__main__":
    main()
