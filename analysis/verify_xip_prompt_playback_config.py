#!/usr/bin/env python3
"""Check prompt volume selection and local playback configuration offline."""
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

    # Normalized request, first-match bitmap and ordered fallback conditions.
    ops(0x0C1A0000, """
bc2c bic r6, r4, #0xff00
bd2c sub r3, r6, #0x47
bd30 cmp r3, #0x17
bd36 bhi #0xc1abef0
bd3c lsr r3, r2, r3
bd40 lsls r3, r3, #0x1f
bd42 bpl #0xc1abef0
bd48 ldrb r3, [r3]
bd4a strb r3, [sp, #0x3b]
bef0 sub r3, r6, #0x4c
bef4 cmp r3, #1
bef6 bls #0xc1abd46
befa sub r3, r6, #0x4f
befe cmp r3, #3
bf00 bls #0xc1abfd8
bf02 cmp r6, #0x57
bf04 beq #0xc1abfd8
bf06 cmp r6, #0x44
bf08 beq #0xc1abfec
bf0a cmp r6, #0x4a
bf0c beq #0xc1abd46
bf10 cmp r6, #0x54
bf12 beq #0xc1abff6
bf14 cmp r6, #0x56
bf16 beq #0xc1ac000
bf18 sub r3, r6, #0x42
bf1c cmp r3, #1
bf1e bls #0xc1ac000
bf20 sub r3, r6, #0x45
bf24 cmp r3, #1
bf26 bls #0xc1abff6
bf28 sub r3, r6, #0x59
bf2c cmp r3, #1
bf2e bls #0xc1ac00a
bf30 sub r3, r6, #0x5b
bf34 cmp r3, #1
bf36 bls #0xc1abd46
bf3a cmp r6, #0x55
bf3c beq #0xc1ac01a
bf3e cmp r6, #0x53
bf40 itee ne
bf42 movs r3, #8
bf46 ldrb r3, [r3]
bf48 strb r3, [sp, #0x3b]
bf4c b #0xc1abd4e
""")
    bits = 0x00800763
    lit(0x0C1ABD3A, "r2, [pc, #0x178]", 0x193EB4, bits)
    lit(0x0C1ABD46, "r3, [pc, #0x170]", 0x193EB8, 0x200CE1D5)
    lit(0x0C1ABF44, "r3, [pc, #0xdc]", 0x194024, 0x20107ABC)
    active_mask_ids = {0x47+i for i in range(24) if (bits>>i)&1}
    check(active_mask_ids == {0x47, 0x48, 0x4C, 0x4D, 0x4F, 0x50, 0x51, 0x5E}, "bitmap")
    check((set(range(0x4F, 0x53))|{0x57})-active_mask_ids == {0x52, 0x57},
          "actually reachable d6 group")
    for addr, op, file, vaddr in (
        (0x0C1ABFD8, "r3, [pc, #0x5c]", 0x194038, 0x200CE1D6),
        (0x0C1ABFEC, "r3, [pc, #0x4c]", 0x19403C, 0x200CE1D9),
        (0x0C1ABFF6, "r3, [pc, #0x48]", 0x194040, 0x200CE1D7),
        (0x0C1AC000, "r3, [pc, #0x40]", 0x194044, 0x200CE1D8),
        (0x0C1AC00A, "r3, [pc, #0x3c]", 0x194048, 0x200CE1D4),
        (0x0C1AC01A, "r3, [pc, #0x34]", 0x194050, 0x2010934A),
    ):
        lit(addr, op, file, vaddr)
        inst(addr+2, "ldrb", "r3, [r3]")
        inst(addr+4, "strb", "r3, [sp, #0x3b]")
        inst(addr+8, "b", "#0xc1abd4e")
    check(d[0x244158:0x24415E] == bytes((3, 5, 4, 6, 11, 8)), "stock volume-index bytes")

    # Stack config at sp+0x24 and the independent scratch and DMA allocations.
    ops(0x0C1A0000, """
bcf2 movs r1, #0
bd06 movs r2, #0x24
bd08 add r0, sp, r2
bd0c bl #0xc1b5ce0
bd10 movw r3, #0x1801
bd18 strh r3, [sp, #0x30]
bd24 movw r3, #0xc03
bd28 strh r3, [sp, #0x32]
bd32 str fp, [sp, #0x28]
bd4e mov r3, #0x800
bd52 mov r1, #0x200
bd56 str r3, [sp, #0x44]
bd5c str r3, [sp, #0x3c]
bd60 str r1, [r3]
bd62 bl #0xc0ff50c
bd66 ldr r1, [sp, #0x44]
bd68 add r0, sp, #0xc
bd6a bl #0xc0ff50c
bd6e ldr r3, [sp, #0xc]
bd70 movs r1, #0
bd72 bic r3, r3, #0x4000000
bd76 movs r0, #3
bd78 add r2, sp, #0x24
bd7a str r3, [sp, #0x40]
bd7c bl #0xc1a4dc4
ab94 ldr r0, [r7]
aba0 ldr r2, [r3]
aba8 bl #0xc1b5ce0
abb4 ldr r3, [r7]
abb6 str r3, [sp, #8]
ac4c ldr r0, [sp, #8]
ac4e bl #0xc1aa71c
""")
    lit(0x0C1ABD58, "r3, [pc, #0x160]", 0x193EBC, 0x0C1AAB69)
    lit(0x0C1ABD5A, "r0, [pc, #0x164]", 0x193EC0, 0x2013C520)
    lit(0x0C1ABD5E, "r3, [pc, #0x164]", 0x193EC4, 0x2013C5B8)
    lit(0x0C1AAB84, "r7, [pc, #0x244]", 0x192DCC, 0x2013C520)
    lit(0x0C1AAB9C, "r3, [pc, #0x230]", 0x192DD0, 0x2013C5B8)
    inst(0x0C0FF52C, "str", "r2, [r0]")

    # The stream setup consumes width and DMA fields; device 3 routes to the second DAC.
    ops(0x0C1A0000, """
4e82 ldrb r3, [r4, #0xe]
4e88 strb r3, [r7, #3]
4ec2 cbnz r5, #0xc1a4ef6
4edc bne #0xc1a50ce
50ce cmp r3, #3
50da bl #0xc0a59ac
4f78 bl #0xc1a45a4
45ca ldr r0, [r2, #0x1c]
45ce ldr r6, [r2, #0x20]
45d2 ldrb r3, [r2, #0xd]
45d4 cmp r3, #0x18
45d6 beq #0xc1a4688
4690 movs r3, #4
4f8a ldr r2, [r4, #0x18]
4f90 str r2, [r3, #0x9c]
4fb6 bl #0xc1a4ac0
4b1c ldrb sb, [r6, #3]
4b9c cmp sb, #3
4ba0 beq #0xc1a4ce6
4cea ldrb r3, [r5, #0x17]
4cf4 lsls r3, r3, #1
4cf8 orr r3, r3, #1
4d10 strb r3, [sp, #0x18]
4d1a bl #0xc0a57e8
""")
    ops(0x0C0A0000, """
584a ldrb r2, [r1, #0x10]
586a lsr lr, r2, #1
5872 cmp ip, r2, lsr #1
587a bfi r0, lr, #1, #7
587e strb r0, [r3, #0x54]
5886 orr r2, r2, #0x10
589e bl #0xc09ecd8
""")
    ops(0x0C090000, """
eef8 ldr r3, [r5, #0x14]
eefa lsls r3, r3, #0x1b
eefc bmi #0xc09ef0a
ef0a ldrb r0, [r5, #0x10]
ef0c lsrs r0, r0, #1
ef0e bl #0xc09755c
ef16 bl #0xc09c654
""")

    print("Prompt level selection, local stream config, second-DAC route and 54 data bytes verified")


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("unpacked_image", type=Path)
    try:
        verify(p.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as e:
        p.error(str(e))
