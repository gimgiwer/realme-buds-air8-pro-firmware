#!/usr/bin/env python3
"""Verify the finite local auxiliary PCM fade completion path."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x0C018000
LITERALS = (
    (0x0C0E0CD0, 0x0C8D30, 0x200DE27C),
    (0x0C0E0D16, 0x0C8D34, 0x358637BD),
    (0x0C1A41B2, 0x18C268, 0x201364B4),
)
OPS = """
0c1a58fc ldr r3, [r2, #0x14]
0c1a58fe mov r0, sb
0c1a5900 lsrs r3, r3, #1
0c1a5902 mov r1, r3
0c1a5904 ldr.w r2, [r2, #0x9c]
0c1a5908 str r3, [sp]
0c1a590a blx r2
0c1a590c mov r2, sb
0c1a590e mov r1, r4
0c1a5910 mov r0, r5
0c1a5912 ldr r3, [sp]
0c1a5914 bl #0xc1a41a8
0c1a59aa strb r4, [r2]
0c1a59ac mov r0, sb
0c1a59ae lsrs r7, r7, #1
0c1a59b0 mov r1, r7
0c1a59b2 ldr.w r2, [sl, #0x9c]
0c1a59b6 blx r2
0c1a59ca mov r3, r7
0c1a59cc movs r1, #0
0c1a59ce mov r2, sb
0c1a59d0 mov r0, r5
0c1a59d2 bl #0xc1a41a8
0c1a41a8 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0c1a41ac add.w r4, r0, r0, lsl #1
0c1a41b0 mov r5, r1
0c1a41b2 ldr r7, [pc, #0xb4]
0c1a41b4 add.w r1, r1, r1, lsl #1
0c1a41b8 lsls r4, r4, #5
0c1a41ba add.w r4, r4, r1, lsl #4
0c1a41be mov r6, r0
0c1a41c0 adds r0, r7, r4
0c1a41c2 ldrb r1, [r0, #0x18]
0c1a41c4 sub sp, #0x34
0c1a41c6 cmp r1, #0
0c1a41c8 beq #0xc1a4244
0c1a41ca ldrb r1, [r0, #0x1a]
0c1a41cc cmp r1, #0
0c1a41ce beq #0xc1a4244
0c1a41d0 ldrb r1, [r0, #0x1b]
0c1a41d2 mov sl, r2
0c1a41d4 lsl.w sb, r5, #1
0c1a41d8 lsl.w r8, r6, #1
0c1a41dc cbz r1, #0xc1a424a
0c1a4218 ldr r0, [r2, #0x20]
0c1a421a add r2, sp, #8
0c1a421c mov r1, r2
0c1a421e bl #0xc0e0f2c
0c1a4222 add r6, r8
0c1a4224 add sb, r5
0c1a4226 lsls r5, r6, #5
0c1a4228 add.w r5, r5, sb, lsl #4
0c1a422c add r7, r5
0c1a422e ldr r3, [r7, #0x1c]
0c1a4230 cbz r3, #0xc1a4244
0c1a4232 ldr r0, [r7, #0x20]
0c1a4234 bl #0xc0e0cc4
0c1a4238 cbz r0, #0xc1a4244
0c1a423a ldr r3, [r7, #0x24]
0c1a423c adds r3, #1
0c1a423e cmp r3, #2
0c1a4240 str r3, [r7, #0x24]
0c1a4242 bhi #0xc1a4258
0c1a4244 add sp, #0x34
0c1a4246 pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
0c1a424a movs r4, #1
0c1a424c mov r1, r2
0c1a424e ldr r0, [r0, #0x20]
0c1a4250 str r4, [sp]
0c1a4252 bl #0xc0e0d38
0c1a4256 b #0xc1a4222
0c1a4258 mov.w r1, #0x8000
0c1a425c ldr r0, [r7, #0x1c]
0c1a425e add sp, #0x34
0c1a4260 pop.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0c1a4264 b.w #0xc1acc4c
0c0e0cc4 subs r0, #1
0c0e0cc6 cmp r0, #0x13
0c0e0cc8 bhi #0xc0e0cf2
0c0e0cca movs r3, #0x68
0c0e0ccc mul r3, r0, r3
0c0e0cd0 ldr r2, [pc, #0x5c]
0c0e0cd2 ldr r0, [r2, r3]
0c0e0cd4 add r3, r2
0c0e0cd6 cbz r0, #0xc0e0cf4
0c0e0cd8 vldr s15, [r3, #0x18]
0c0e0cdc vldr s14, [r3, #0x1c]
0c0e0ce0 vcmp.f32 s15, s14
0c0e0ce4 vmrs apsr_nzcv, fpscr
0c0e0ce8 bne #0xc0e0cf2
0c0e0cea ldrd r1, r2, [r3, #0x2c]
0c0e0cee cmp r1, r2
0c0e0cf0 beq #0xc0e0cf6
0c0e0cf2 movs r0, #0
0c0e0cf4 bx lr
0c0e0cf6 ldrb r2, [r3, #4]
0c0e0cf8 cmp r2, #2
0c0e0cfa bhi #0xc0e0d0e
0c0e0cfc ldrd r0, r3, [r3, #8]
0c0e0d00 cmp r3, r0
0c0e0d02 itte lt
0c0e0d04 clz r0, r0
0c0e0d08 lsrs r0, r0, #5
0c0e0d0a movs r0, #1
0c0e0d0c bx lr
0c0e0d0e vldr s14, [r3, #0x10]
0c0e0d12 vsub.f32 s15, s14, s15
0c0e0d16 vldr s13, [pc, #0x1c]
0c0e0d1a vabs.f32 s15, s15
0c0e0d1e vcmpe.f32 s15, s13
0c0e0d22 vmrs apsr_nzcv, fpscr
0c0e0d26 ite mi
0c0e0d28 movs r0, #1
0c0e0d2a movs r0, #0
0c0e0d2c bx lr
"""


def require(ok, label):
    if not ok:
        raise SystemExit(f"Mismatch: {label}")


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def from_word(u):
    return unpack("<f", pack("<I", u))[0]


def done(mode, gains, times, limit, step, threshold):
    active, requested, current = gains
    if active != requested or times[0] != times[1]:
        return False
    if mode <= 2:
        return limit == 0 or step >= limit
    return abs(f32(current - active)) < threshold


def check_synthetic(threshold):
    g = (0.0, 0.0, 0.75)
    t = (7, 7)
    count = 0
    counts, notify = [], []
    for i, step in enumerate([111, 112, 111, 112, 112]):
        if done(0, g, t, 112, step, threshold):
            count += 1
            if count > 2:
                notify.append(i)
        counts.append(count)
    require(counts == [0, 1, 1, 2, 3] and notify == [4], "retained count and actual notification")
    require(done(2, g, t, 0, 0, threshold), "zero step limit")
    require(not done(0, (0.0, 0.5, 0.0), t, 0, 0, threshold), "target mismatch")
    require(not done(0, g, (7, 50), 0, 0, threshold), "timing mismatch")
    neighbors = [0x358637BC, 0x358637BD, 0x358637BE]
    answers = [done(3, (0.0, 0.0, from_word(word)), t, 0, 0, threshold) for word in neighbors]
    require(answers == [True, False, False], "strict binary32 absolute difference")
    print(f"Aux counts: {counts}; notification at zero-based callback {notify[0]}; tolerance [below,equal,above] {answers}.")


def verify(d):
    require(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def inst(addr):
        off = addr - VIEW
        return next(md.disasm(d[off : off + 4], addr, count=1), None)

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        ins = inst(int(anchor, 16))
        require(ins and f"{ins.mnemonic} {ins.op_str}".rstrip() == expected, f"Thumb instruction {anchor}")
    for addr, off, expected in LITERALS:
        src = inst(addr).operands[-1]
        require(src.type == ARM_OP_MEM and src.mem.base == ARM_REG_PC, f"PC-relative load at {addr:#x}")
        require(((addr + 4) & ~3) + src.mem.disp - VIEW == off, f"literal offset at {addr:#x}")
        require(unpack_from("<I", d, off)[0] == expected, f"literal word at {off:#x}")
    check_synthetic(unpack_from("<f", d, 0x0C8D34)[0])


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    verify(parser.parse_args().image.read_bytes())
