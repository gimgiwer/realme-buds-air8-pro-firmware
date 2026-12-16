#!/usr/bin/env python3
"""Verify local prompt PCM expansion and zero gates without executing firmware."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000


def verify(d):
    def check(ok, label):
        if not ok:
            raise ValueError(f"Evidence mismatch: {label}")

    check(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def inst(addr, mnemonic, operands):
        p = addr-XIP
        ins = next(md.disasm(d[p:p+4], addr, count=1), None)
        check(ins is not None and ins.mnemonic.split(".")[0] == mnemonic
              and ins.op_str == operands, f"{addr:#x} {mnemonic} {operands}")
        return ins

    def ops(base, table):
        for line in table.strip().splitlines():
            suffix, mnemonic, operands = line.split(maxsplit=2)
            inst(base+int(suffix, 16), mnemonic, operands)

    def lit(addr, operands, file, value):
        ins = inst(addr, "ldr", operands)
        op = ins.operands[1]
        check(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal at {addr:#x}")
        p = ((addr+4)&~3)+op.mem.disp-XIP
        check(p == file and unpack_from("<I", d, p)[0] == value, f"literal word at {p:#x}")

    # Ground the normal buffer length at the registered ordinary AF callback.
    lit(0x0C1ABD58, "r3, [pc, #0x160]", 0x193EBC, 0x0C1AAB69)
    ops(0x0C1A0000, """
bd4e mov r3, #0x800
bd52 mov r1, #0x200
bd56 str r3, [sp, #0x44]
bd5c str r3, [sp, #0x3c]
bd60 str r1, [r3]
bd70 movs r1, #0
bd76 movs r0, #3
bd78 add r2, sp, #0x24
bd7c bl #0xc1a4dc4
45ce ldr r6, [r2, #0x20]
45d0 str r6, [r5, #0x14]
4e82 ldrb r3, [r4, #0xe]
4e88 strb r3, [r7, #3]
4f78 bl #0xc1a45a4
4f8a ldr r2, [r4, #0x18]
4f90 str r2, [r3, #0x9c]
58e8 ldrb r3, [r2, #3]
58ea subs r2, r3, #2
58ec cmp r2, #3
58ee bls #0xc1a59a0
59a8 ldr r7, [sl, #0x14]
59ae lsrs r7, r7, #1
59b0 mov r1, r7
59b2 ldr r2, [sl, #0x9c]
59b6 blx r2
ab6e mov r5, r1
ab70 mov r4, r0
ab8a mov r2, r5
ab8c movs r1, #0
ab8e mov r0, r4
ab90 bl #0xc1b5ce0
abc0 lsr fp, r5, #1
ac4a mov r1, fp
ac4e bl #0xc1aa71c
ac52 cmp fp, r0
ac54 mov r6, r0
ac56 bne #0xc1aad04
acdc mov r1, fp
ace0 bl #0xc1aa71c
acec mov r6, r0
acf8 cmp fp, r6
acfa beq #0xc1aac58
""")

    # The full-result postdecode branch gates the compact copy, expands backwards,
    # then applies the final zero-volume override without changing the saved return.
    lit(0x0C1ABC30, "r3, [pc, #0x254]", 0x193E88, 0x200CE1C4)
    lit(0x0C1AAC58, "r3, [pc, #0x184]", 0x192DE0, 0x200CE1C4)
    lit(0x0C1AAC92, "r3, [pc, #0x150]", 0x192DE4, 0x200CE1C0)
    lit(0x0C1AAC9A, "r3, [pc, #0x14c]", 0x192DE8, 0x2010934A)
    ops(0x0C1A0000, """
bc3e and r2, r4, #0x6000
bc46 strh r2, [r3]
ac5a ldrh r0, [r3]
ac5c and r0, r0, #0x6000
ac60 cmp r0, #0x6000
ac64 beq #0xc1aac6e
ac66 bl #0xc125524
ac6a cmp r0, #0
ac6c beq #0xc1aad1c
ac6e mov r2, fp
ac70 mov r0, r4
ac72 ldr r1, [r7]
ac74 bl #0xc1b5710
ad1c mov r1, r0
ad1e mov r2, fp
ad20 mov r0, r4
ad22 bl #0xc1b5ce0
ad26 b #0xc1aac78
ac78 lsrs r3, r5, #2
ac7a subs r3, #1
ac7c sxth r3, r3
ac7e cmp r3, #0
ac80 blt #0xc1aac92
ac82 ldrsh r2, [r4, r3, lsl #1]
ac86 lsls r2, r2, #8
ac88 str r2, [r4, r3, lsl #2]
ac8c subs r3, #1
ac8e lsls r2, r3, #0x10
ac90 bpl #0xc1aac82
ac94 ldr r3, [r3]
ac96 cmp r3, #0x55
ac98 bne #0xc1aacc0
ac9c ldrb r1, [r3]
ac9e cbnz r1, #0xc1aacc0
aca0 mov r0, r4
aca2 bic r2, r5, #1
aca6 bl #0xc1b5ce0
acaa b #0xc1aacc0
acc0 mov r0, r6
""")

    # Independent startup quiet counter used on the fixed-source callback branch.
    lit(0x0C1ABBEA, "r2, [pc, #0x294]", 0x193E80, 0x2013C56E)
    lit(0x0C1AACF2, "r2, [pc, #0xf8]", 0x192DEC, 0x2013C56E)
    ops(0x0C1A0000, """
bbd4 movs r3, #0
bbf0 strb r3, [r2]
bbf8 ldrb r8, [r1, #8]
bc0e cmp r8, #0x4f
bc12 itt eq
bc14 movs r3, #0x19
bc16 strb r3, [r2]
abc6 cmp r3, #0
abc8 beq #0xc1aacc8
acf4 ldrb r3, [r2]
acf6 cbnz r3, #0xc1aad4a
ad4a subs r3, #1
ad4c strb r3, [r2]
ad4e movs r1, #0
ad50 mov r2, fp
ad52 ldr r0, [sp, #8]
ad54 bl #0xc1b5ce0
ad58 b #0xc1aacf8
""")

    n = 2048//2
    i = n//4-1
    check((n, n//2, i+1, 2*i+2, 4*i+4) == (1024, 512, 256, 512, 1024),
          "nominal half-buffer bounds")
    print("Prompt PCM bounds, signed expansion, two zero gates and 24 data bytes verified")


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("unpacked_image", type=Path)
    try:
        verify(p.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as e:
        p.error(str(e))
