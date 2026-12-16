#!/usr/bin/env python3
"""Verify ordinary CP0 QCVT selection and signed16/binary32 conversions."""

from argparse import ArgumentParser
from hashlib import sha256
from math import trunc
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
ANNOTATIONS = ((0x026250, 0x026254, "cp0-qcvt-activation-leaf-pointer"),)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def check_host_arithmetic():
    def signed_output(value, q):
        gain = f32(1 << (15 - q))
        scaled = f32(gain * value)
        biased = f32(scaled + (0.5 if scaled > 0 else -0.5))
        return max(-32768, min(32767, trunc(biased)))

    def float_output(value, q):
        reciprocal = f32(1.0 / f32(1 << (15 - q)))
        return f32(f32(value) * reciprocal)

    vals = (-0.375, -0.125, 0.0, 0.125, 0.375)
    quantized = [signed_output(x, 13) for x in vals]
    need(quantized == [-2, -1, 0, 1, 2], "five signed outputs")
    need([float_output(x, 13) for x in quantized] == [-0.5, -0.25, 0, 0.25, 0.5],
         "five float outputs after reciprocal scaling")
    need([signed_output(x, 0) for x in (-1.0, 1.0)] == [-32768, 32767], "signed saturation")
    need(((0x0200 >> 8) * 5, (0x0403 >> 8) * 5) == (10, 20), "equal-tag example byte counts")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, exact):
        p = a - CP0
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == exact, f"{a:#x}: {exact}")
        return i

    table_pc = ins(0x002090CE, "tbb [pc, r0]")
    tbase = table_pc.address + table_pc.size
    need(tbase - CP0 == 0x0261FA and tbase + 2 * image[tbase - CP0 + 1] == 0x00209102,
         "selector 1 reaches QCVT leaf")
    load = ins(0x00209102, "ldr r0, [pc, #0x24]")
    mem = load.operands[1]
    need(mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC, "PC-relative method pointer")
    p = ((load.address + 4) & ~3) + mem.mem.disp - CP0
    need(p == 0x026250 and unpack_from("<I", image, p)[0] == 0x00208F0D, "odd QCVT pointer")

    instructions = """
2090ca cmp r0, #9
2090cc bhi #0x2090e0
209104 pop {r3, pc}
208f0c push {r3, lr}
208f0e ldrh r3, [r0, #8]
208f10 mov ip, r1
208f12 movw r1, #0x403
208f16 cmp r3, r1
208f18 ldrh.w r2, [ip, #8]
208f1c beq #0x208f6c
208f1e cmp.w r3, #0x200
208f22 beq #0x208f3e
208f24 cmp r3, r2
208f26 bne #0x208f94
208f28 ldr r2, [r0, #4]
208f2a ldr r1, [r0]
208f2c ldr.w r0, [ip]
208f30 lsrs r3, r3, #8
208f32 mul r2, r3, r2
208f36 bl #0x2b3014
208f3a movs r0, #0
208f3c pop {r3, pc}
208f3e cmp r2, r1
208f40 bne #0x208f24
208f42 ldrsh.w r2, [ip, #0xa]
208f46 ldr.w r1, [ip]
208f4a rsb.w r2, r2, #0xf
208f4e movs r3, #1
208f50 lsls r3, r2
208f52 vmov s15, r3
208f56 vcvt.f32.u32 s15, s15
208f5a vmov.f32 s0, #1.000000e+00
208f5e ldr r2, [r0, #4]
208f60 ldr r0, [r0]
208f62 vdiv.f32 s0, s0, s15
208f66 bl #0x201c60
208f6a b #0x208f3a
208f6c cmp.w r2, #0x200
208f70 bne #0x208f24
208f72 ldrsh.w r2, [ip, #0xa]
208f76 ldr.w r1, [ip]
208f7a rsb.w r2, r2, #0xf
208f7e movs r3, #1
208f80 lsls r3, r2
208f82 vmov s0, r3
208f86 ldr r2, [r0, #4]
208f88 ldr r0, [r0]
208f8a vcvt.f32.s32 s0, s0
208f8e bl #0x201b44
208f92 b #0x208f3a
201b44 asrs r3, r2, #2
201b48 and r4, r2, #3
201b4e beq #0x201c24
201b58 vmov.f32 s11, #5.000000e-01
201b60 vldr s14, [ip, #-0x10]
201b64 vldr s12, [ip, #-0xc]
201b68 vldr s15, [ip, #-8]
201b6c vldr s13, [ip, #-4]
201b70 vmul.f32 s14, s0, s14
201b74 vmul.f32 s12, s0, s12
201b78 vcmpe.f32 s14, #0
201b80 ite gt
201b82 vadd.f32 s14, s14, s11
201b86 vsub.f32 s14, s14, s11
201b8a vmul.f32 s15, s0, s15
201b92 vcvt.s32.f32 s14, s14
201ba2 ssat r3, #0x10, r3
201ba6 vmul.f32 s14, s0, s13
201bde strh r3, [r2, #-0x8]
201bea strh r3, [r2, #-0x6]
201bf8 strh r3, [r2, #-0x4]
201c04 adds r2, #8
201c0e ssat r3, #0x10, r3
201c12 add.w ip, ip, #0x10
201c16 strh r3, [r2, #-0xa]
201c1a bne #0x201b60
201c26 cbz r4, #0x201c5c
201c2c vldmia r0!, {s15}
201c30 vmul.f32 s15, s0, s15
201c36 vcmpe.f32 s15, #0
201c3a vmrs apsr_nzcv, fpscr
201c3e ite gt
201c40 vadd.f32 s15, s15, s14
201c44 vsub.f32 s15, s15, s14
201c48 vcvt.s32.f32 s15, s15
201c50 ssat r3, #0x10, r3
201c54 strh r3, [r1], #2
201c5a bne #0x201c2c
201c60 asrs r3, r2, #2
201c64 and r4, r2, #3
201c68 cbz r3, #0x201ce2
201c78 ldrsh r5, [r2, #-0x4]
201c80 ldrsh r5, [r2, #-0x2]
201c88 ldrsh r5, [r2, #-0x6]
201c90 ldrsh r5, [r2, #-0x8]
201c98 vcvt.f32.s32 s13, s13
201c9c vcvt.f32.s32 s12, s12
201ca0 vcvt.f32.s32 s14, s14
201ca4 vcvt.f32.s32 s15, s15
201ca8 vmul.f32 s13, s13, s0
201cac vmul.f32 s12, s12, s0
201cb0 vmul.f32 s14, s14, s0
201cb4 vmul.f32 s15, s15, s0
201cc0 vstr s12, [r3, #-0x10]
201cc4 vstr s13, [r3, #-0xc]
201cc8 vstr s14, [r3, #-8]
201ccc vstr s15, [r3, #-4]
201cd0 add.w r2, r2, #8
201cd4 add.w r3, r3, #0x10
201cd8 bne #0x201c78
201ce4 cbz r4, #0x201d00
201ce6 ldrsh r2, [r0], #2
201cea vmov s15, r2
201cee vcvt.f32.s32 s15, s15
201cf4 vmul.f32 s15, s15, s0
201cfa vstmia r1!, {s15}
201cfe bne #0x201ce6
"""
    for line in instructions.strip().splitlines():
        address, operation = line.split(" ", 1)
        ins(int(address, 16), operation)
    # The equal-tag copy calls the existing RAM1 byte-copy shim, not a local conversion.
    ram_p = 0x0020B0 + 0x002B3014 - 0x002B0200
    i = next(md.disasm(image[ram_p:ram_p + 4], 0x002B3014, count=1), None)
    need(i and (i.mnemonic, i.op_str) == ("b.w", "#0x2b0298"), "equal-tag RAM1 copy shim")
    check_host_arithmetic()


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("CP0 QCVT: selector, equal-tag byte copy and two signed/float scaling routes verified")
