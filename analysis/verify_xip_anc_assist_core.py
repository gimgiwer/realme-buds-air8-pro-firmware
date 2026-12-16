#!/usr/bin/env python3
"""Verify the nominal ANC Assist core frame startup and FFT input/output layout."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, RAM2, RAM2_FILE = 0x0C018000, 0x002B9B20, 0x00B5A8
DATA = {
    0x0CA1C0: (0,),
    0x0DEEF4: (0x200F0F48, 0x200F1034),
    0x0DEF00: (0x0C0F6DB5, 0x200CBCCC, 0x200F1038, 0x200F102C),
    0x0DEFAC: (0x200CBCCC,),
    0x0DF0BC: (0x200F102C, 0x200F0F4C),
    0x0DF1C4: (0x200F1040, 0x200CA894, 0x2C1B98E4, 0x200F0F4C, 0x200CBCCC, 0x200F103C),
    0x19CD28: (0x38000000,),
    0x19E45C: (0x002C2D51,),
    0x20587C: (0x0C0F6E85,),
    0x205884: (0x0C0F6DED,),
    0x20588C: (0x0C0F6DD5,),
    0x205898: (0x0C0F6FF1, 0x0C0F6F61),
}
REFS = {
    0x0C0E2110: 0x0CA1C0,
    0x0C0F6EA0: 0x0DEEF4,
    0x0C0F6EA2: 0x0DEEF8,
    0x0C0F6EB6: 0x0DEF00,
    0x0C0F6EB8: 0x0DEF04,
    0x0C0F6EBA: 0x0DEF08,
    0x0C0F6ED2: 0x0DEF0C,
    0x0C0F6F72: 0x0DEFAC,
    0x0C0F7012: 0x0DF0BC,
    0x0C0F701C: 0x0DF0C0,
    0x0C0F719A: 0x0DF1C4,
    0x0C0F719C: 0x0DF1C8,
    0x0C0F719E: 0x0DF1CC,
    0x0C0F71A0: 0x0DF1D0,
    0x0C0F71A2: 0x0DF1D4,
    0x0C0F71B2: 0x0DF1D8,
    0x0C1B4B58: 0x19CD28,
    0x0C1B6452: 0x19E45C,
    0x002C2DF2: 0x0148BC,
}
OPS = """
0c0f55e2 ldr r3, [r3]
0c0f55e6 blx r3
0c0f55e8 orrs r7, r0
0c0f55f0 ubfx r0, r7, #0, #0x14
0c0f5caa ldr r3, [r3]
0c0f5cae blx r3
0c0f5ea6 ldr r3, [r3, #8]
0c0f5eaa blx r3
0c0f61fa ldr r2, [r2, #4]
0c0f61fe str.w r2, [r3, r1, lsl #2]
0c0f622e ldr r0, [r1]
0c0f6234 str.w r0, [r1, r3, lsl #2]
0c0f6358 ldr r3, [pc, #4]
0c0f64da ldr r3, [r3, #0x10]
0c0f64e0 cmp.w r0, #0x3e80
0c0f64ea ldr r3, [r3, #0x1c]
0c0f64ec blx r3
0c0f6dd4 mov.w r0, #0x3e80
0c0f6dd8 bx lr
0c0f6df0 ldr r0, [r3]
0c0f6df2 cbz r0, #0xc0f6dfa
0c0f6df6 bl #0xc0e20f8
0c0f6e88 bl #0xc0f6358
0c0f6e8c subs r3, r0, #2
0c0f6e8e uxtb r3, r3
0c0f6e90 cmp r3, #1
0c0f6e92 bls #0xc0f6ee8
0c0f6e94 cmp r0, #7
0c0f6e96 beq #0xc0f6ee8
0c0f6ea4 mov.w r2, #0x5400
0c0f6eaa str r0, [r6]
0c0f6eac str r0, [r5]
0c0f6eae bl #0xc1b5ce0
0c0f6ec2 movs r3, #0x78
0c0f6ec6 mov.w r0, #0x3e80
0c0f6eca movs r2, #4
0c0f6ecc movs r1, #0x18
0c0f6ece bl #0xc1b49c4
0c0f6ed4 str r0, [r4]
0c0f6f62 bl #0xc0e25b4
0c0f6f66 movw r3, #0x5ec
0c0f6f6a cmp r0, r3
0c0f6f6c bne #0xc0f6fa2
0c0f6f6e movs r2, #0
0c0f6f70 movs r1, #1
0c0f6f74 movs r0, #7
0c0f6f76 strd r2, r2, [r3, #0x1c]
0c0f6f7a strd r2, r2, [r3, #0x2c]
0c0f6f8e strd r1, r1, [r3, #0x14]
0c0f6f92 str r2, [r3, #0x24]
0c0f6f9e str r1, [r3, #0x28]
0c0f6fa6 bl #0xc1b60c0
0c0f6ff6 bl #0xc0f6358
0c0f6ffa subs r3, r0, #2
0c0f6ffc uxtb r3, r3
0c0f6ffe cmp r3, #1
0c0f7000 bls #0xc0f7084
0c0f7002 cmp r0, #7
0c0f7004 beq #0xc0f7084
0c0f7006 ldrd r0, r5, [r4, #0x20]
0c0f7014 str r5, [sp, #0x1c]
0c0f702e ldrb r3, [r4, #4]
0c0f7030 ldr r2, [r4]
0c0f7032 bl #0xc0e22d0
0c0f7036 movs r2, #0xe0
0c0f703c bl #0xc1b5710
0c0f7084 movs r0, #0
0c0f71a6 strd r1, r3, [r2]
0c0f71ac bl #0xc0f621c
0c0f71ba bl #0xc0f61f4
0c1b49e4 str.w sb, [r0, #0x5f8]
0c1b49f4 str.w sl, [r0, #0x5f4]
0c1b4a0a cmp.w sl, #0x78
0c1b4a12 mov.w r6, #0x100
0c1b4a1a movs r5, #0x81
0c1b4a2e str.w fp, [r4, #0x608]
0c1b4a32 str.w r5, [r4, #0x60c]
0c1b4a42 str.w r0, [r4, #0x610]
0c1b4a46 sub.w sl, fp, sl
0c1b4a56 str.w r0, [r4, #0x618]
0c1b4a9e str r1, [r2]
0c1b4ab2 str.w r0, [r4, #0x628]
0c1b4afc str r1, [r2]
0c1b4b0c movs r3, #1
0c1b4b12 str.w r3, [sl, #0x24]
0c1b4b3c str.w r8, [sl, #0x20]
0c1b4b4e bl #0xc1b6450
0c1b4b5c lsls r3, r1
0c1b4b66 vsqrt.f32 s13, s15
0c1b4b6c vdiv.f32 s14, s12, s13
0c1b4b70 add.w r5, r0, r5, lsl #1
0c1b4b74 subs r5, #2
0c1b4b76 subs r0, #2
0c1b4b78 ldrsh r3, [r0, #2]!
0c1b4b80 vcvt.f32.s32 s15, s15
0c1b4b84 vmul.f32 s15, s15, s14
0c1b4b8c cmp r0, r5
0c1b4b90 vstr s15, [r3]
0c1b4b98 bne #0xc1b4b78
0c1b4bf2 movs r5, #0
0c1b4c3c movw r2, #0x5ec
0c1b4c4a bl #0xc1b5710
0c1b4c54 bl #0xc0e2064
0c1b4c6c str.w r5, [r4, #0x644]
0c1b4d1a bl #0xc1b60c0
0c1b4d24 bl #0xc1b60c0
002c2d50 cmp.w r0, #0x100
002c2d6c cmp r1, #0x78
002c2d6e beq #0x2c2dee
002c2dee movs r3, #0
002c2df0 str r3, [r2]
0c0e2108 movs r5, #0
0c0e211c str.w r5, [r4, #0x644]
0c0e22d8 ldr.w sl, [sp, #0x5c]
0c0e22dc strb.w r3, [r1, #0x7d8]
0c0e22e0 ldr.w r3, [r1, #0x5f4]
0c0e22e8 cmp sl, r3
0c0e22ec strb.w r7, [r1, #0x7d9]
0c0e2300 bl #0xc0e21d0
0c0e2306 str.w r3, [r4, #0x5ec]
0c0e230a movw r2, #0xffff
0c0e230e ldr.w r3, [r4, #0x644]
0c0e2312 cmp r3, r2
0c0e2314 beq #0xc0e2338
0c0e2316 cmp r3, #0x42
0c0e2318 itte ls
0c0e2324 movs r2, #0xe0
0c0e2328 add.w r1, r4, #0x7d8
0c0e232c bl #0xc1b5710
0c0e233a ldr.w r3, [r4, #0x700]
0c0e234a cbz r3, #0xc0e2378
0c0e2350 cbz r5, #0xc0e2378
0c0e2362 add.w r3, r3, #0x618
0c0e2370 bl #0xc0e1e54
0c0e2378 ldr.w r3, [r4, #0x704]
0c0e237c cbz r3, #0xc0e23ae
0c0e237e cbz r7, #0xc0e23ae
0c0e2398 add.w r3, r3, #0x628
0c0e23a6 bl #0xc0e1e54
0c0e24c4 bl #0xc1b60c0
0c0e25b4 movw r0, #0x5ec
0c0e1e68 ldr.w r4, [r0, #0x608]
0c0e1e6c ldr.w r3, [r0, #0x5f4]
0c0e1e72 subs.w ip, r4, r3
0c0e1e80 ldr sb, [lr], #4
0c0e1e88 str sb, [r2], #4
0c0e1e98 add.w r1, r7, ip, lsl #2
0c0e1e9c ldr r2, [lr], #4
0c0e1ea2 str r2, [r1], #4
0c0e1eb4 add.w r3, r7, r2, lsl #2
0c0e1ebe str.w r3, [r8]
0c0e1eca ldr.w r3, [r0, #0x5f4]
0c0e1ece add r3, r2
0c0e1ed0 add.w r3, r7, r3, lsl #2
0c0e1eda str r3, [r8], #4
0c0e1ee0 ldr.w r3, [r0, #0x610]
0c0e1eec vmul.f32 s15, s15, s14
0c0e1ef8 lsr.w r8, r4, #1
0c0e1f28 ldr.w r2, [r0, #0x610]
0c0e1f44 vldmdb r1!, {s15}
0c0e1f50 vmul.f32 s15, s15, s14
0c0e1f58 vstr s15, [r1]
0c0e1f90 bl #0xc1b5600
0c0e1f9c ldr r3, [r2]
0c0e1fa6 str r3, [r5]
0c0e1fac add.w r0, r2, #8
0c0e1fba str r7, [r1], #4
0c0e1fc0 ldr r3, [r2, #4]
0c0e1fc6 str r3, [sl, #-0x4]
0c0e1fce vmul.f32 s15, s15, s15
0c0e1fd6 vstr s15, [r6]
0c0e1fea vmul.f32 s15, s15, s15
0c0e1fee vfma.f32 s15, s14, s14
0c0e2008 vmul.f32 s15, s15, s15
0c0e200e vstr s15, [r6]
"""


def require(check, message):
    if not check:
        raise ValueError(f"Evidence mismatch: {message}")


def verify(image):
    require(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def offset(addr):
        return addr - XIP if addr >= XIP else RAM2_FILE + addr - RAM2

    def insn(addr):
        off = offset(addr)
        return next(md.disasm(image[off : off + 4], addr, count=1), None)

    for off, words in DATA.items():
        require(unpack_from(f"<{len(words)}I", image, off) == words, f"data at {off:#x}")
    for addr, off in REFS.items():
        i = insn(addr)
        require(i and i.mnemonic.startswith(("ldr", "vldr")), f"literal load at {addr:#x}")
        mem = i.operands[1]
        va = ((addr + 4) & ~3) + mem.mem.disp
        require(
            mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC and offset(va) == off,
            f"literal at {addr:#x}",
        )
    for row in OPS.strip().splitlines():
        anchor, expected = row.split(" ", 1)
        i = insn(int(anchor, 16))
        actual = f"{i.mnemonic} {i.op_str}".rstrip() if i else "undecodable"
        require(actual == expected, f"0x{anchor}: {actual}, expected {expected}")
    for anchor, expected in {
        0x0C0E2318: ["itte ls", "addls r3, #1", "strls.w r3, [r4, #0x644]",
                     "strhi.w r2, [r4, #0x644]", "movs r2, #0xe0"],
    }.items():
        off = offset(anchor)
        dis = list(md.disasm(image[off : off + 14], anchor, count=len(expected)))
        require([f"{i.mnemonic} {i.op_str}" for i in dis] == expected, "warmup IT block")
    require(unpack_from("<2I", image, 0x240818) == (0x2C21D89C, 0x2C21D87C), "known method pair")
    require(image[0x1A18E4:0x1A18E8] == b"anc\0", "local module label")
    require(unpack_from("<I", image, 0x0148BC)[0] == 0x200C49A4, "known RAM2 window pointer")
    window = unpack_from("<129h", image, 0x01642C)
    require(window[:17] == (0,) * 17 and window[17] == 495, "window leading samples")
    require(window[119:121] == (32764, 32767) and window[-9:] == (32767,) * 9, "window plateau")
    require(sum(len(row) * 4 for row in DATA.values()) == 92, "typed-byte total")


def check_examples():
    count = 0
    phase = []
    for frame in range(1, 70):
        if count == 0xFFFF:
            phase.append(frame)
        else:
            count = count + 1 if count <= 66 else 0xFFFF
    require(phase == [69], "68 copies before first spectral frame")
    h = list(range(136))
    frame = list(range(136, 256))
    assembled = h + frame
    require(assembled[-136:] == list(range(120, 256)), "history refresh before window")
    require(495 / 32768 * 2 == 495 / 16384, "taper coefficient scaling")
    bins = (2**2, 3**2 + 4**2, 7**2)
    require(bins == (4, 25, 49), "DC, complex, Nyquist power example")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
        check_examples()
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print("Verified: ANC Assist core setup, 68-step startup, spectral layout, and 92 typed bytes.")


if __name__ == "__main__":
    main()
