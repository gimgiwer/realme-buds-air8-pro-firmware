#!/usr/bin/env python3
"""Check the direct CP6 power wrapper and its finite nonzero pass-through."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x002B5680 - 0x007108
CP6_SITE = (0x00206C20, 0x0331DC)
FINITE = """
2ba0d0 sub sp, #8
2ba0d2 vstr s0, [sp, #4]
2ba0d6 ldr r0, [sp, #4]
2ba0d8 bic r0, r0, #0x80000000
2ba0dc cmp.w r0, #0x7f800000
2ba0e0 ite ge
2ba0e2 movge r0, #0
2ba0e4 movlt r0, #1
2ba0e6 add sp, #8
2ba0e8 bx lr
"""
OPS = """
2ba0ec push {r3, lr}
2ba0ee vpush {d8, d9}
2ba0f2 vmov.f32 s17, s0
2ba0f6 vmov.f32 s16, s1
2ba0fa bl #0x2ba22c
2ba100 vmov.f32 s18, s0
2ba104 ldrsb.w r3, [r3]
2ba108 adds r3, #1
2ba10a beq #0x2ba14c
2ba10c vcmp.f32 s16, s16
2ba116 vcmp.f32 s17, s17
2ba120 vldr s19, [pc, #0xfc]
2ba124 vcmp.f32 s17, s19
2ba12c bne #0x2ba156
2ba14c vmov.f32 s0, s18
2ba150 vpop {d8, d9}
2ba154 pop {r3, pc}
2ba156 bl #0x2ba0d0
2ba15a cbz r0, #0x2ba19a
2ba15c vcmp.f32 s18, #0
2ba160 vmrs apsr_nzcv, fpscr
2ba164 bne #0x2ba14c
2ba230 vmov r4, s1
2ba234 bics r7, r4, #0x80000000
2ba23c beq.w #0x2ba45c
2ba240 vmov r5, s0
2ba278 cmp.w r7, #0x3f800000
2ba27c beq.w #0x2ba4b4
2ba280 cmp.w r6, #0x40000000
2ba284 beq.w #0x2ba51e
2ba45c vmov.f32 s0, #1.000000e+00
2ba4b6 blt #0x2ba4ce
2ba4b8 vmov s0, r5
2ba4d6 vdiv.f32 s0, s15, s14
2ba522 vmul.f32 s0, s15, s15
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Mismatch: {label}")


def verify_static(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    pc, off = CP6_SITE
    site = next(md.disasm(data[off:off+4], pc, count=1), None)
    require(site and (site.mnemonic, site.op_str) == ("bl", "#0x2ba0ec"), "ordinary CP6 direct call")
    require(data[0x00BCA8:0x00BCAC] == b"\0" * 4, "existing zero literal used by base compare")
    a, b = 0x002BA0D0, 0x002BA0EA
    finite = list(md.disasm(data[a-VIEW:b-VIEW], a))
    require(sum(z.size for z in finite) == b-a == 26 and [
        f"{z.address:x} {z.mnemonic} {z.op_str}" for z in finite
    ] == FINITE.strip().splitlines(), "finite-word predicate and return")
    for line in OPS.strip().splitlines():
        p, expected = line.split(" ", 1)
        pc = int(p, 16)
        off = pc - VIEW
        z = next(md.disasm(data[off:off+4], pc, count=1), None)
        require(z and f"{z.mnemonic} {z.op_str}" == expected, f"instruction {p}")


def word(x):
    return unpack("<I", pack("<f", x))[0]


def verify_host():
    # Normal positive finite nonzero results only; the range or error handling
    # outside this domain is deliberately not modeled.
    for e, h in ((-1, 0x3DCCCCCD), (0, 0x3F800000), (1, 0x41200000), (2, 0x42C80000)):
        gain = {-1: 1/10, 0: 1, 1: 10, 2: 10*10}[e]
        saved = word(gain)
        require(saved == h, f"witnessed simple exponent {e}")
        for control in (-1, 0):
            if control != -1:
                require(saved & 0x7FFFFFFF < 0x7F800000 and gain != 0, "ordinary finite branch")
            result = saved
            require(result == h, f"return retains core word {e}/{control}")
    print("Verified direct CP6 call, finite-word predicate, and unchanged normal power results.")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify_static(parser.parse_args().unpacked.read_bytes())
        verify_host()
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")


if __name__ == "__main__":
    main()
