#!/usr/bin/env python3
"""Verify distinct CP0 ANF score histories and the local divergence reset."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
TEXT = 0x00200B80

OPS = """
002056a0 movs r1, #0x68
002056a4 bl #0x204a3c
002056a8 str r0, [r4, #0x10]
00204a3c push {r4, r5, r6, lr}
00204a40 mov r5, r1
00204a4e str r5, [r0]
00204a5a lsls r1, r5, #4
00204a62 bl #0x20e120
00204a66 lsls r5, r5, #3
00204a6a str r0, [r4, #0x58]
00204a6c mov r1, r5
00204a70 bl #0x20e120
00204a76 str r0, [r4, #0x5c]
00204a78 movs r1, #0x90
00204a7c bl #0x20e120
00204a82 str r0, [r4, #0x60]
00204a84 mov r1, r5
00204a88 bl #0x20e280
00204a8e str r0, [r4, #0x64]
00204a90 mov.w r1, #0x210
00204a96 bl #0x20e120
00204a9c str r0, [r4, #0x68]
00204a9e movs r1, #0x84
00204aa2 bl #0x20e280
00204aa8 str r0, [r4, #0x6c]
0020e124 mov ip, r0
0020e128 bx ip
0020e284 mov ip, r0
0020e288 bx ip
00204b3a mov r6, r1
00204b44 mov r5, r2
00204b4c mov r7, r3
00204b54 ldr r3, [r0, #0x50]
00204b56 ldr.w r8, [r0]
00204b5a vldr s17, [r3, #4]
00204b5e ldr r3, [r3]
00204b64 beq.w #0x205136
00204bb0 ldr r3, [r4, #0x64]
00204bb2 mov r2, r5
00204bb4 mov r0, r6
00204bf4 vstr s13, [r3, #4]
00204bf8 vstr s15, [r3]
00204c06 add.w r3, r4, #0x70
00204c0c str r3, [sp]
00204c0e mov r1, r8
00204c10 movs r3, #2
00204c12 mov r0, r6
00204c14 bl #0x2080b4
00204c18 add.w r1, r4, #0x78
00204c1c str r1, [sp]
00204c20 ldr r0, [r4, #0x64]
00204c22 movs r3, #2
00204c24 mov r1, r8
00204c26 bl #0x2080b4
00208104 vfma.f32 s15, s14, s14
00208118 vdiv.f32 s0, s13, s0
0020811c bl #0x2081d8
00208122 vmul.f32 s15, s16, s0
00204c2a vldr s15, [r4, #0x70]
00204c2e vldr s14, [r4, #0x78]
00204c32 vadd.f32 s15, s15, s15
00204c36 vcmpe.f32 s14, s15
00204c3a vmrs apsr_nzcv, fpscr
00204c3e ble.w #0x204e58
00204c42 ldr r3, [r4, #0x54]
00204c44 adds r3, #1
00204c46 cmp r3, #0x20
00204c48 str r3, [r4, #0x54]
00204c4a bhi.w #0x2050ce
00204e58 movs r3, #0
00204e5a str r3, [r4, #0x54]
00204e5c b #0x204c4e
002050d6 bl #0x2b2a70
002050da movs r2, #0x90
002050dc movs r1, #0
002050de ldr r0, [r4, #0x60]
002050e0 bl #0x2b3010
002050e4 ldr r2, [r4]
002050e6 ldr r0, [r4, #0x58]
002050e8 lsls r2, r2, #4
002050ea movs r1, #0
002050ec bl #0x2b3010
002050f4 ldr r3, [r4, #0x5c]
002050f6 movs r0, #0
002050f8 add.w r2, r3, r2, lsl #3
002050fc mov.w r1, #0x3f800000
00205100 str r1, [r3]
00205102 str r0, [r3, #4]
00205104 adds r3, #8
00205106 cmp r3, r2
00205108 bne #0x205100
0020510a movs r3, #0
0020510c str r3, [r4, #0x28]
0020510e str r3, [r4, #0x30]
00205110 str r3, [r4, #0x38]
00205112 str r3, [r4, #0x2c]
00205114 str r3, [r4, #0x34]
00205116 str r3, [r4, #0x3c]
0020511a strd r3, r3, [r4, #8]
0020511e strd r3, r3, [r4, #0x18]
00205122 strd r3, r3, [r4, #0x20]
00205126 str r3, [r4, #0x10]
00205128 str r3, [r4, #0x54]
0020512a mov.w r3, #0x3f800000
0020512e str r3, [r4, #0x48]
00205130 str r3, [r4, #0x4c]
00205132 b #0x204c4e
00204aca ldr r1, [pc, #0x54]
00204ad4 movs r2, #0x2c
00204ad6 movs r5, #0
00204ad8 ldr r0, [r4, #0x50]
00204ada bl #0x2b3014
00204ade movs r2, #0x90
00204ae2 ldr r0, [r4, #0x60]
00204ae4 str r5, [r4, #0x54]
00204ae6 str r5, [r4, #4]
00204ae8 bl #0x2b3010
00204af4 bl #0x2b3010
00204b04 mov.w r1, #0x3f800000
00204b08 str r1, [r3]
00204b0a str r0, [r3, #4]
00204c4e movs r3, #0x21
00204c50 vmov.f32 s0, #7.500000e-01
00204c54 ldr r2, [r4, #0x68]
00204c56 mov r1, r5
00204c58 mov r0, r6
00204c5a bl #0x203024
00204c5e ldrd r0, r1, [r4, #0x68]
00204c62 movs r2, #0x21
00204c64 bl #0x2030f4
00204c6a ldr r0, [r4, #0x6c]
00204c6e bl #0x20819c
00204d78 ldr r2, [r4, #0x58]
00204d7a vmov.f32 s0, s17
00204d7e mov r3, r8
00204d80 mov r1, r6
00204d82 mov r0, r5
00204d84 bl #0x203024
00204d88 ldrd r0, r1, [r4, #0x58]
00204d8e bl #0x2030b4
00204d92 ldr r1, [r4, #0x60]
00204d94 ldr r0, [r4, #0x58]
00204d96 movs r2, #0x24
00204d98 bl #0x2030f4
00203028 vmov.f32 s8, #1.000000e+00
0020302c vsub.f32 s8, s8, s0
00203034 vldr s9, [r0]
00203038 vldr s11, [r0, #4]
0020303c vldr s15, [r1, #4]
00203040 vldr s10, [r1]
00203054 vnmul.f32 s15, s9, s15
00203060 vfma.f32 s15, s10, s11
00203068 add.w r2, r2, #0x10
00203080 vmul.f32 s12, s12, s8
00203084 vmul.f32 s13, s13, s8
00203088 vmul.f32 s15, s15, s8
0020308c vmul.f32 s14, s14, s8
00203090 vfma.f32 s12, s7, s0
00203094 vfma.f32 s13, s9, s0
00203098 vfma.f32 s14, s0, s10
0020309c vfma.f32 s15, s0, s11
00203112 vfma.f32 s12, s13, s14
0020311c vdiv.f32 s14, s11, s12
00203122 vmul.f32 s15, s15, s15
00203126 vfma.f32 s15, s13, s13
0020312a vmul.f32 s15, s14, s15
0020312e vstmia r1!, {s15}
002057a2 bl #0x204b2c
002b3010 b.w #0x2b028c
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
        if TEXT <= addr < TEXT + end - start:
            return start + addr - TEXT
        if 0x002B0200 <= addr < 0x002B0200 + 0x00B5A8 - 0x0020B0:
            return 0x0020B0 + addr - 0x002B0200
        raise ValueError(f"Unmapped instruction address {addr:#x}")

    for line in OPS.strip().splitlines():
        address, opcode, operands = line.split(maxsplit=2)
        addr = int(address, 16)
        p = off(addr)
        ins = next(md.disasm(d[p:p + 4], addr, count=1), None)
        need(ins is not None and (ins.mnemonic, ins.op_str) == (opcode, operands), line)

    for load, mnemonic, reg, va, bits in (
        (0x00204C0A, "ldr", "r2", 0x00204E6C, 0x200CC5DC),
        (0x00204C1E, "ldr", "r2", 0x00204E6C, 0x200CC5DC),
        (0x002050D4, "ldr", "r0", 0x002052D4, 0x2001DFF4),
        (0x002080DA, "vldr", "s15", 0x00208194, 0x3FBAE148),
        (0x002080DE, "vldr", "s13", 0x00208198, 0),
        (0x0020813A, "vldr", "s13", 0x00208198, 0),
        (0x0020E122, "ldr", "r0", 0x0020E12C, 0x0C106BF9),
        (0x0020E282, "ldr", "r0", 0x0020E28C, 0x0C106BA1),
    ):
        p = off(load)
        i = next(md.disasm(d[p:p + 4], load, count=1), None)
        need(i is not None and i.mnemonic == mnemonic, f"literal load opcode {load:#x}")
        dest, ptr = i.operands
        need(i.reg_name(dest.reg) == reg and ptr.type == ARM_OP_MEM and
             ptr.mem.base == ARM_REG_PC and ((load + 4) & ~3) + ptr.mem.disp == va,
             f"{load:#x} literal load")
        need(unpack_from("<I", d, off(va))[0] == bits, f"{load:#x} literal value")

    need(unpack_from("<3I", d, 0x242560) == (4, 16, 32), "shared magnitude-band bounds")
    text = b"Time = %d:%03d s: ANF has diverged, and needs to be reset\n\0"
    need(d[0x4FE74:0x4FE74 + len(text)] == text, "divergence diagnostic")

    # Synthetic dyadic observations with both histories initially zero.
    target, reference = complex(2, 2), complex(2, 0)
    need((0.25 * (target * reference.conjugate())) == complex(1, 1), "state-row imaginary sign")
    need((0.25 * (reference * target.conjugate())) == complex(1, -1), "residual-row imaginary sign")

    def detect(count: int, residual: float, target_mag: float) -> tuple[int, bool]:
        if residual <= 2 * target_mag:
            return 0, False
        count += 1
        return (0, True) if count > 32 else (count, False)

    need(detect(13, 4.0, 2.0) == (0, False), "equality clears divergence streak")
    need(detect(31, 4.5, 2.0) == (32, False), "32nd qualifying frame")
    need(detect(32, 4.5, 2.0) == (0, True), "33rd qualifying frame resets")


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("OK: CP0 distinct spectral histories, divergence counter, and selective reset")


if __name__ == "__main__":
    main()
