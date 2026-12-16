#!/usr/bin/env python3
"""Read-only check of the playback gain callback, target and sample route."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
ANNOTATIONS = (
    (0x016094, 0x016098, "ram2-playback-software-gain-veneer-literal"),
    (0x085DC8, 0x085DCC, "xip-playback-software-gain-callback-slot-literal"),
    (0x18BF38, 0x18BF3C, "xip-playback-software-gain-target-state-base"),
    (0x18C10C, 0x18C110, "xip-playback-software-gain-buffer-state-base"),
    (0x18C758, 0x18C75C, "xip-playback-software-gain-role-scan-base"),
    (0x18CA90, 0x18CA94, "xip-playback-software-gain-installed-callback"),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(a):
        if 0x002B9B20 <= a < 0x002C8180:
            return 0x00B5A8 + a - 0x002B9B20
        return a - XIP

    def ins(a, exact):
        p = off(a)
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == exact, f"{a:#x}: {exact}")
        return i

    def literal(a, exact, file_p, raw):
        m = ins(a, exact).operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        p = off(((a + 4) & ~3) + m.mem.disp)
        need(p == file_p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: word at {file_p:#x}")

    instructions = """
c1a499a bl #0xc1a3c74
c1a49a0 bl #0xc09ddc0
c09ddc2 str r0, [r3]
c09ddc4 bx lr
c09c72c ldrb r3, [r3]
c09c730 cbz r3, #0xc09c740
c09c738 ldr r3, [r3]
c09c73a cbz r3, #0xc09c73e
c09c73c bx r3
c09c76a vmul.f32 s0, s0, s14
c09c770 vmul.f32 s0, s0, s15
c09c774 ldr r3, [r3]
c09c776 cbz r3, #0xc09c784
c09c77c bx r3
c1a4730 movs r0, #0
c1a4734 ldrb r2, [r3, #2]
c1a4736 adds r1, r0, #1
c1a4738 lsls r2, r2, #0x1e
c1a473a bpl #0xc1a4744
c1a473c ldrb.w r2, [r3, #0x26]
c1a4740 cmp r2, #2
c1a4742 beq #0xc1a4750
c1a4744 uxtb r0, r1
c1a4746 cmp r0, #5
c1a4748 add.w r3, r3, #0x140
c1a474c bne #0xc1a4734
c1a474e bx lr
c1a4750 movs r1, #0
c1a4752 b.w #0xc1a3e54
c1a3e58 cmp r1, #1
c1a3e64 beq #0xc1a3ee2
c1a3e66 add.w r3, r0, r0, lsl #1
c1a3e6a lsls r3, r3, #5
c1a3e6c add.w r4, r1, r1, lsl #1
c1a3e72 add.w r4, r3, r4, lsl #4
c1a3e76 add r4, r7
c1a3e88 ldrb r3, [r4, #0x18]
c1a3e8a vstr s16, [r4, #8]
c1a3e92 cbz r3, #0xc1a3ed4
c1a3e94 ldrb r3, [r4, #0x1a]
c1a3e96 cbnz r3, #0xc1a3ed4
c1a3e98 vldr s15, [r4, #0xc]
c1a3e9c vldr s0, [r4, #0x10]
c1a3ea0 vmul.f32 s16, s16, s15
c1a3ea4 vcmpe.f32 s16, s0
c1a3eac ldr r0, [r4, #0x14]
c1a3eae bgt #0xc1a3eb4
c1a3eb0 vmov.f32 s0, s16
c1a3ec2 bl #0xc0e0c4c
c0e0c78 vstr s0, [r0, #0x1c]
2c4394 ldrb r2, [r6]
2c4396 cmp r2, #0x10
2c4398 beq.w #0x2c44f6
2c439c cmp r2, #0x18
2c43a2 lsrs r4, r1, #2
2c43ae ldr r2, [ip, #4]!
2c43b2 asrs r2, r2, #2
2c43b6 str.w r2, [ip]
2c43bc mov r3, r1
2c43be movs r1, #0
2c43c6 mov r0, r1
2c43c8 mov r2, r5
2c43ca bl #0x2c4600
2c44f6 lsrs r4, r1, #1
2c4502 ldrsh r0, [r2, #2]!
2c4506 asrs r0, r0, #2
2c450a strh r0, [r2]
2c450e b #0x2c43bc
2c4604 mov ip, r0
2c4606 pop {r0}
2c4608 bx ip
c1a4110 b.w #0xc1a407c
c1a4080 add.w sl, r0, r0, lsl #1
c1a408a add.w r1, r1, r1, lsl #1
c1a408e lsl.w sl, sl, #5
c1a4092 add.w sl, sl, r1, lsl #4
c1a4098 add.w r0, r8, sl
c1a409c ldrb r1, [r0, #0x18]
c1a40a0 cbz r1, #0xc1a40f2
c1a40a2 ldrb r1, [r0, #0x1b]
c1a40a6 cbz r1, #0xc1a40f8
c1a40fa mov r1, r2
c1a40fc ldr r0, [r0, #0x14]
c1a4100 bl #0xc0e0d38
c0e0da2 ldr r3, [r7, #0x28]
c0e0da4 cmp r3, #0x10
c0e0da6 beq #0xc0e0e6e
c0e0daa beq #0xc0e0db6
c0e0dea vldr s14, [r4, #0x10]
c0e0df2 vcvt.f32.s32 s15, s15
c0e0df6 vmul.f32 s15, s15, s14
c0e0dfa vcvt.s32.f32 s15, s15
c0e0e02 str r1, [r6, r3]
c0e0e38 vldr s14, [r4, #0x10]
c0e0e40 vcvt.f32.s32 s15, s15
c0e0e44 vmul.f32 s15, s15, s14
c0e0e48 vcvt.s32.f32 s15, s15
c0e0e50 str.w r1, [r6, r3, lsl #2]
c0e0e9e vldr s14, [r7, #0x10]
c0e0ea6 vcvt.f32.s32 s15, s15
c0e0eaa vmul.f32 s15, s15, s14
c0e0eae vcvt.s32.f32 s15, s15
c0e0eb6 strh.w r1, [r6, r3, lsl #1]
c0e0eee vldr s14, [r7, #0x10]
c0e0ef6 vcvt.f32.s32 s15, s15
c0e0efa vmul.f32 s15, s15, s14
c0e0efe vcvt.s32.f32 s15, s15
c0e0f06 strh r2, [r6, r3]
c09ef16 bl #0xc09c654
c09c6f0 vcvt.s32.f32 s0, s0, #0xe
c09c6f8 ssat r5, #0x14, r3
"""
    for line in instructions.strip().splitlines():
        a, op = line.split(" ", 1)
        ins(int(a, 16), op)
    for a, op, p, raw in (
        (0x002C4602, "ldr r0, [pc, #8]", 0x016094, 0x0C1A4111),
        (0x0C09DDC0, "ldr r3, [pc, #4]", 0x085DC8, 0x200D8D2C),
        (0x0C09C732, "ldr r3, [pc, #0x60]", 0x084794, 0x200D8D2C),
        (0x0C09C734, "vldr s0, [pc, #0x60]", 0x084798, 0),
        (0x0C09C76E, "ldr r3, [pc, #0x24]", 0x084794, 0x200D8D2C),
        (0x0C1A3E70, "ldr r7, [pc, #0xc4]", 0x18BF38, 0x201364B4),
        (0x0C1A4086, "ldr.w r8, [pc, #0x84]", 0x18C10C, 0x201364B4),
        (0x0C1A4732, "ldr r3, [pc, #0x24]", 0x18C758, 0x201366D8),
        (0x0C1A499E, "ldr r0, [pc, #0xf0]", 0x18CA90, 0x0C1A4731),
    ):
        literal(a, op, p, raw)

    # Signed local arithmetic only: current gain is assumed, not obtained from a live ramp.
    shifted = tuple(x >> 2 for x in (-7, 7))
    scaled = tuple(f32(f32(x) * 0.75) for x in shifted)
    need((shifted, scaled, tuple(int(x) for x in scaled)) == ((-2, 1), (-1.5, 0.75), (-1, 0)),
         "ordinary signed shift followed by separately rounded multiply and signed truncation")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("Playback software gain: callback install, first eligible role, target and packed PCM paths verified")
