#!/usr/bin/env python3
"""Verify the ordinary local PCM peek, cursor arithmetic and data anchors."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, UPPER_RAM_BIAS = 0x0C018000, 0x0035E39C-0x01BF24


def verify(d):
    def check(ok, label):
        if not ok:
            raise ValueError(f"Evidence mismatch: {label}")

    check(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        return addr-(XIP if addr >= XIP else UPPER_RAM_BIAS)

    def inst(addr, mnemonic, operands):
        p = off(addr)
        ins = next(md.disasm(d[p:p+4], addr, count=1), None)
        check(ins is not None and ins.mnemonic.split(".")[0] == mnemonic
              and ins.op_str == operands, f"{addr:#x} {mnemonic} {operands}")
        return ins

    def lit(addr, operands, file, value):
        ins = inst(addr, "ldr", operands)
        op = ins.operands[1]
        check(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal at {addr:#x}")
        p = off(((addr+4)&~3)+op.mem.disp)
        check(p == file and unpack_from("<I", d, p)[0] == value, f"literal word at {p:#x}")

    def ops(base, table):
        for line in table.strip().splitlines():
            suffix, mnemonic, operands = line.split(maxsplit=2)
            inst(base+int(suffix, 16), mnemonic, operands)

    def veneer(start, file, odd_target):
        inst(start, "push", "{r0}")
        lit(start+2, "r0, [pc, #8]", file, odd_target)
        inst(start+4, "mov", "ip, r0")
        inst(start+6, "pop", "{r0}")
        inst(start+8, "bx", "ip")

    # The getter takes (byte_cursor, destination, count) and passes the same offset to the peek.
    lit(0x0C137AEC, "r6, [pc, #0x48]", 0x11FB38, 0x2010F184)
    lit(0x0C137AFE, "r3, [pc, #0x3c]", 0x11FB3C, 0x200CDAFC)
    lit(0x0C137B14, "r0, [pc, #0x28]", 0x11FB40, 0x2010F170)
    ops(0x0C130000, """
7aea cbz r1, #0xc137b2e
7aee mov r7, r0
7af0 mov r4, r1
7af2 ldr r0, [r6]
7af4 mov r1, #-1
7af8 mov r5, r2
7afa bl #0xc1acb04
7b00 ldrb r3, [r3]
7b02 cbz r3, #0xc137b1a
7b04 mov r0, r7
7b06 bl #0xc13792c
7b0a cmp r0, r5
7b0c blo #0xc137b24
7b0e mov r3, r7
7b10 mov r2, r5
7b12 mov r1, r4
7b16 bl #0xc1b59a0
7b1a ldr r0, [r6]
7b1c bl #0xc1acb28
7b20 movs r0, #1
7b22 pop {r3, r4, r5, r6, r7, pc}
7b24 ldr r0, [r6]
7b26 bl #0xc1acb28
7b2a movs r0, #0
7b2c pop {r3, r4, r5, r6, r7, pc}
""")
    lit(0x0C137936, "r5, [pc, #0x30]", 0x11F968, 0x2010F184)
    lit(0x0C137942, "r0, [pc, #0x28]", 0x11F96C, 0x2010F170)
    ops(0x0C130000, """
792c cmp r0, #0x7d00
7934 bhi #0xc13795e
793e bl #0xc1acb04
7944 bl #0xc1b5900
7948 cmp r4, r0
794a itet hi
794c rsb r4, r4, #0x7d00
7950 subs r4, r0, r4
7952 adds r4, r4, r0
7956 bl #0xc1acb28
795a mov r0, r4
""")
    veneer(0x0C1B5900, 0x19D90C, 0x0035E449)
    ops(0x00350000, """
e448 cbz r0, #0x35e44e
e44a ldr r0, [r0, #4]
e44c bx lr
""")
    # Capture producer passes the same descriptor to the upper-RAM append worker.
    lit(0x0C1379E6, "r0, [pc, #0xf4]", 0x11FADC, 0x2010F170)
    inst(0x0C1379E8, "bl", "#0xc1b5d60")
    veneer(0x0C1B5D60, 0x19DD6C, 0x0035E4D5)
    ops(0x00350000, """
e518 bl #0x35e3d8
e3e8 ldr r2, [r4, #4]
e3ea ldr r7, [r4, #8]
e3ec ldr r3, [r4, #0xc]
e3ee subs r7, r7, r2
e3f0 add r3, r5
e3f2 cmp r5, r7
e3f4 str r3, [r4, #0xc]
e408 add r2, r5
e40a str r2, [r4, #4]
e410 subs r5, r5, r7
e42a str r5, [r4, #4]
""")
    # The offset-copy backend reads only ring metadata and never advances a ring cursor.
    veneer(0x0C1B59A0, 0x19D9AC, 0x0035E5DD)
    ops(0x00350000, """
e5e6 ldr r1, [r0, #4]
e5ea cmp r1, r3
e5ec mov ip, r3
e5ee bhi #0x35e61e
e5f0 blo #0x35e638
e5f2 ldr r7, [r0, #0x10]
e5f4 ldr r3, [r0, #8]
e5f6 add r1, r7, ip
e5fa sub r6, r3, ip
e5fe cmp r6, lr
e600 blo #0x35e630
e602 movs r7, #0
e604 mov r6, lr
e606 mov r5, r7
e608 mov r2, r6
e60a mov r0, r4
e60c bl #0x2b0298
e610 mov r2, r5
e612 mov r1, r7
e614 adds r0, r4, r6
e616 bl #0x2b0298
e61a movs r0, #0
e61c pop {r3, r4, r5, r6, r7, pc}
e624 movs r5, #0
e626 ldr r1, [r0, #0x10]
e628 mov r6, r2
e62a mov r7, r5
e62c add r1, ip
e62e b #0x35e608
e630 add ip, lr
e632 sub r5, ip, r3
e636 b #0x35e608
e638 ldr r3, [r0, #8]
e648 ldr r7, [r0, #0x10]
e64a add r1, r7, ip
e64e b #0x35e5fa
""")
    # Stock data record, capture setup, and task-side local cursor accounting.
    check(unpack_from("<I", d, 0x243A7C)[0] == 1920, "default PCM request length")
    check(unpack_from("<2I", d, 0x243A88) == (0xFFFFFFFF, 32000), "cursor and modulus initializer")
    lit(0x0C138156, "r4, [pc, #0x154]", 0x1202AC, 0x200CDAFC)
    lit(0x0C1381BA, "r0, [pc, #0x100]", 0x1202BC, 0x2010F170)
    ops(0x0C130000, """
81b6 mov r1, #0x7d00
81bc bl #0xc1b6320
81ca movs r3, #0
81ce str r3, [r4, #8]
""")
    veneer(0x0C1B6320, 0x19E32C, 0x0035E39D)
    ops(0x00350000, """
e3a0 str r1, [r0, #8]
e3a2 strd r4, r2, [r0, #0xc]
e3aa strd r4, r4, [r3]
""")
    lit(0x0C137B52, "r6, [pc, #0xd4]", 0x11FC28, 0x200CDAFC)
    lit(0x0C137B62, "r7, [pc, #0xc8]", 0x11FC2C, 0x200CDAF8)
    ops(0x0C130000, """
7b50 movs r4, #0
7b58 ldr r0, [r6, #8]
7b5c bl #0xc13792c
7b60 mov r5, r0
7b64 movw r2, #0x77c
7b68 mov r1, r4
7b6a add r0, sp, #0x14
7b6c str r4, [sp, #0x10]
7b6e bl #0xc1b5ce0
7b72 ldr r2, [r7]
7b74 cmp r2, r5
7b76 bls #0xc137b84
7b84 ldr r0, [r6, #8]
7b86 add r1, sp, #0x10
7b88 bl #0xc137ae8
7b8e cmp r0, #0
7b90 beq #0xc137b78
""")
    ops(0x0C130000, """
7be0 ubfx r2, sl, #1, #0x1c
7be6 add r3, sp, #0xc
7be8 bl #0xc138df4
7bee cmp r0, #0
7bf0 beq #0xc137bac
7c04 ldr r3, [r6, #8]
7c06 ldr r4, [sp, #0xc]
7c0e add r4, r3
7c10 bl #0xc1acb04
7c14 ldr r3, [r6, #0xc]
7c18 udiv r2, r4, r3
7c1c mls r4, r3, r2, r4
7c20 str r4, [r6, #8]
7c22 bl #0xc1acb28
8df8 lsl r8, r2, #1
8e06 str r8, [r3]
""")
    print("Local PCM getter, upper-RAM split-copy, task cursor update, and 28 data bytes verified")


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("unpacked_image", type=Path)
    try:
        verify(p.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as e:
        p.error(str(e))
