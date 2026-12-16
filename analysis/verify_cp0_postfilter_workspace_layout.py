#!/usr/bin/env python3
"""Verify normal local CP0 post-filter workspace requests and history clears."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
ANNOTATIONS = (
    (0x0239E0, 0x0239E4, "cp0-postfilter-workspace-diagnostic-pointer"),
    (0x023A5C, 0x023A60, "cp0-postfilter-workspace-config-return-word"),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, exact):
        p = a - CP0
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == exact, f"{a:#x}: {exact}")
        return i

    for a, operation, p, raw in (
        (0x002068A4, "ldr r0, [pc, #0x10]", 0x0239E0, 0x2001E25C),
        (0x0020692E, "ldr r0, [pc, #4]", 0x023A5C, 0x80000010),
        (0x0020E122, "ldr r0, [pc, #8]", 0x02B254, 0x0C106BF9),
        (0x0020E282, "ldr r0, [pc, #8]", 0x02B3B4, 0x0C106BA1),
    ):
        mem = ins(a, operation).operands[1]
        need(mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        off = ((a + 4) & ~3) + mem.mem.disp - CP0
        need(off == p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: stock literal word")
    need(0x2001E25C - 0x20010300 + 0x042180 == 0x0500DC, "existing CP0 diagnostic load view")

    instructions = """
207180 ldr r2, [r5, #0x44]
207182 mov r1, r6
207184 mov r0, sp
207186 bl #0x20679c
20718a str.w r0, [r4, #0xf0]
20679e mov r6, r2
2067a0 mov r5, r1
2067a2 movs r2, #8
2067a4 movs r1, #0x68
2067a6 mov r7, r0
2067a8 bl #0x20e120
2067b0 cmp.w r6, #0x1f40
2067b4 strd r5, r6, [r0]
2067b8 mov r4, r0
2067ba beq #0x2068b0
2067bc movw r3, #0x101
2067c0 movs r2, #0x28
2067c2 cmp r5, r3
2067c4 str r2, [r0, #8]
2067c8 movs r2, #8
2067ca movs r1, #0x6c
2067cc mov r0, r7
2067ce bl #0x20e120
2067d2 lsls r5, r5, #2
2067d4 mov r1, r5
2067d6 movs r2, #8
2067d8 str r0, [r4, #0x64]
2067da mov r0, r7
2067dc bl #0x20e280
2067e0 mov r1, r5
2067e2 movs r2, #8
2067e4 str r0, [r4, #0x28]
2067e6 mov r0, r7
2067e8 bl #0x20e120
2067ec ldr r1, [r4, #8]
2067ee str r0, [r4, #0x2c]
2067f0 movs r2, #8
2067f2 lsls r1, r1, #2
2067f4 mov r0, r7
2067f6 bl #0x20e120
2067fa movs r2, #8
2067fc str r0, [r4, #0x18]
2067fe movs r1, #0x10
206800 mov r0, r7
206802 bl #0x20e120
206806 movs r2, #8
206808 str r0, [r4, #0x30]
20680a movs r1, #0x10
20680c mov r0, r7
20680e bl #0x20e120
206812 movs r2, #8
206814 str r0, [r4, #0x34]
206816 movs r1, #0x10
206818 mov r0, r7
20681a bl #0x20e120
20681e ldr r1, [r4, #8]
206820 str r0, [r4, #0x38]
206822 movs r2, #8
206824 lsls r1, r1, #2
206826 mov r0, r7
206828 bl #0x20e280
20682c ldr r1, [r4, #8]
20682e str r0, [r4, #0xc]
206830 movs r2, #8
206832 lsls r1, r1, #2
206834 mov r0, r7
206836 bl #0x20e280
20683a ldr r1, [r4, #8]
20683c str r0, [r4, #0x10]
20683e movs r2, #8
206840 lsls r1, r1, #2
206842 mov r0, r7
206844 bl #0x20e280
206848 mov r1, r5
20684a movs r2, #8
20684c str r0, [r4, #0x14]
20684e mov r0, r7
206850 bl #0x20e280
206854 mov r1, r5
206856 movs r2, #8
206858 str r0, [r4, #0x1c]
20685a mov r0, r7
20685c bl #0x20e280
206860 mov r1, r5
206862 movs r2, #8
206864 str r0, [r4, #0x20]
206866 mov r0, r7
206868 bl #0x20e280
20686c mov r1, r5
20686e movs r2, #8
206870 str r0, [r4, #0x24]
206872 mov r0, r7
206874 bl #0x20e280
206878 mov r1, r5
20687a str r0, [r4, #0x3c]
20687c movs r2, #8
20687e mov r0, r7
206880 bl #0x20e280
206884 ldr r5, [r7, #0x18]
206886 str r0, [r4, #0x40]
206888 cbnz r5, #0x2068aa
20688a ldr r2, [r4, #8]
20688c ldr r0, [r4, #0x18]
20688e mov r1, r5
206890 lsls r2, r2, #2
206892 bl #0x2b3010
206896 ldr r0, [r4, #0x38]
206898 movs r2, #0x10
20689a mov r1, r5
20689c bl #0x2b3010
2068a0 mov r0, r4
2068a6 bl #0x2b2a70
2068b0 movs r3, #0x20
2068b2 str r3, [r0, #8]
2068b4 b #0x2067c8
206930 bx lr
"""
    for line in instructions.strip().splitlines():
        address, operation = line.split(" ", 1)
        ins(int(address, 16), operation)

    n, m = 257, 40
    requests = (104, 108) + (4*n,)*7 + (4*m,)*4 + (16,)*3
    need(len(requests) == 16 and sum(requests) == 260+28*n+16*m == 8096,
         "ordinary geometry gives requested bytes independent of start alignment")
    need(requests[1] % 8 == requests[2] % 8 == 4, "not all byte requests are multiples of eight")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("Verified CP0 post-filter 16 direct requests, geometry and two clears (8 bytes).")


if __name__ == "__main__":
    main()
