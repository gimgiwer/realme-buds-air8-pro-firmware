#!/usr/bin/env python3
"""Verify the copied call playback EQ geometry and directly read prefix words."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC

XIP = 0x0C018000
UPPER = 0x0035C000 - 0x019B88
DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
COPY = 0x2060D4
COPY_SIZE = 0x3FC
ROW = 24
HEAD = 12
STORED_ROWS = 20
OPS = """
c1002f8 mov.w r1, #0x3fc
c1002fc movs r0, #1
c100302 bl #0xc1a33d0
c100306 ldr.w r8, [pc, #0x154]
c10030a str.w r0, [r8]
c10030e cbz r0, #0xc10031a
c100310 mov.w r2, #0x3fc
c100314 ldr r1, [pc, #0x118]
c100316 bl #0xc1b5710
c100370 ldr.w r2, [r8]
c100378 bl #0xc0e123c
c100392 cmp.w r5, #0x1f40
c100396 ldr.w r2, [r8]
c10039a beq #0xc1003ee
c10039e adds r2, #0x24
c1003a0 mov r0, r5
c1003a2 bl #0xc1b49a4
c1003ee ldr r3, [pc, #0x3c]
c1003f0 add.w r2, r2, #0x210
c1003f4 ldr r1, [r3]
c1003f6 mov r0, r5
c1003f8 bl #0xc1b49a4
c1b49a4 push {r4, lr}
c1b49a8 mov r4, r0
c1b49aa strd r2, r1, [sp]
c1b49ae bl #0xc1a358c
c1b49b2 ldrd r2, r1, [sp]
c1b49c0 b.w #0xc1b4938
c1b4940 mov r8, r2
c1b4978 mov r1, r8
c1b497c strd r7, r6, [r4, #8]
c1b4988 str r2, [r4, #0x10]
c1b498a bl #0xc0e1a20
c0e1a60 ldr.w r3, [sb, #8]
c0e1a66 str r3, [r4, #0x1c]
c0e1b3e ldr r2, [sp, #8]
c0e1b48 str r2, [r3]
c0e1b50 str r2, [r3, #4]
c0e1b52 vldr s15, [sp, #4]
c0e1b56 vneg.f32 s14, s14
c0e1b5a vneg.f32 s15, s15
c0e1b5e ldr r2, [sp, #0x10]
c0e1b60 vstr s14, [r3, #0xc]
c0e1b64 vstr s15, [r3, #0x10]
c0e1b68 str r2, [r3, #8]
c0e1b6a ldr r3, [r6, #0x1c]
c0e1b6c adds r5, #1
c0e1b6e cmp r3, r5
c0e1b70 add.w r4, r4, #0x18
c0e1b74 bls #0xc0e1bcc
c0e1b76 ldrb r3, [r4, #0xc]
c0e1b78 cmp r3, #1
c0e1b7a beq #0xc0e1bb0
c0e1b98 vcvt.s32.f32 s15, s15
c0e1b9c vldr s1, [r4, #0x18]
c0e1ba0 vldr s0, [r4, #0x14]
c0e1baa bl #0xc0e13c4
c0e1bb0 vldr s4, [r4, #0x14]
c0e1bb4 vldr s3, [r4, #0x10]
c0e1bb8 vldr s2, [r4, #0x20]
c0e1bbc vldr s1, [r4, #0x1c]
c0e1bc0 vldr s0, [r4, #0x18]
c0e1bc6 bl #0xc0e13a8
c0e1bca b #0xc0e1b26
c0e1246 mov r6, r2
c0e127e ldr r3, [r6]
c0e1282 str r3, [r4, #0xc]
c0e128a vldr s0, [r6, #4]
c0e128e vcmpe.f32 s0, #0
c0e1296 bmi #0xc0e12e8
c0e1298 vldr s15, [pc, #0x78]
c0e12a4 ble #0xc0e12be
c0e12be vldr s15, [pc, #0x64]
c0e12c2 vmul.f32 s0, s0, s15
c0e12c6 bl #0xc1b5f50
c0e12ca vldr s14, [pc, #0x5c]
c0e12ce vmov.f32 s15, #5.000000e-01
c0e12d2 vfma.f32 s15, s0, s14
c0e12d6 vcvt.s32.f32 s15, s15
c0e12e0 strh r3, [r4, #0x1c]
c0e13a8 movs r1, #1
c0e13aa vstr s0, [r0, #8]
c0e13ae vstr s1, [r0, #0xc]
c0e13b2 vstr s2, [r0, #0x10]
c0e13b6 vstr s3, [r0]
c0e13ba vstr s4, [r0, #4]
c0e13be b.w #0xc1b5840
c1b5710 push {r0}
c1b5712 ldr r0, [pc, #8]
c1b5718 bx ip
c1b5840 push {r0}
c1b5842 ldr r0, [pc, #8]
c1b5848 bx ip
c1b5f50 push {r0}
c1b5f52 ldr r0, [pc, #8]
c1b5f58 bx ip
35ed68 cmp r1, #0
35ed74 str r3, [r0, #0x14]
35ed76 str r3, [r0, #0x18]
35ed78 str r3, [r0, #0x1c]
35ed7a add.w r0, r0, #0x20
35ed7e bne #0x35ed70
35edf8 vldr s11, [pc, #0x64]
35edfc vldr s15, [pc, #0x64]
35ee00 vmul.f32 s0, s0, s11
35ee04 vldr s10, [pc, #0x60]
35ee08 vmaxnm.f32 s15, s0, s15
35ee20 vldr s14, [pc, #0x48]
35ee32 vldr s13, [pc, #0x3c]
35ee3a vldr s7, [pc, #0x38]
35ee46 vldr s8, [pc, #0x30]
35ee4e vldr s9, [pc, #0x2c]
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def f32(x):
    return unpack("<f",pack("<f",x))[0]


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def inst(addr):
        off = addr-(XIP if addr >= XIP else UPPER)
        i = next(cs.disasm(data[off:off+4], addr, 1),None)
        require(i is not None, f"decode {addr:#x}")
        return i

    def word(off):
        return unpack_from("<I",data,off)[0]

    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        item = inst(int(p,16))
        actual = f"{item.mnemonic} {item.op_str}".strip()
        require(actual == expected, f"{p}: expected {expected}, got {actual}")

    for site,off,value in (
        (0x0C100306,0x0E845C,0x200FF304), (0x0C100314,0x0E8430,0x2C21E0D4),
        (0x0C0E12BE,0x0C9324,0x3D4CCCCD), (0x0C0E12CA,0x0C9328,0x44800000),
        (0x0C1B5712,0x19D71C,0x002B0299), (0x0C1B5842,0x19D84C,0x0035ED69),
        (0x0C1B5F52,0x19DF5C,0x0035EDF9),
        (0x0035EDF8,0x01C9E8,0x40549A78), (0x0035EDFC,0x01C9EC,0xC2FC0000),
        (0x0035EE04,0x01C9F0,0), (0x0035EE20,0x01C9F4,0x42F28C51),
        (0x0035EE32,0x01C9F8,0x409AF5F8), (0x0035EE3A,0x01C9FC,0x41DDD2FE),
        (0x0035EE46,0x01CA00,0x3FBEBC8D), (0x0035EE4E,0x01CA04,0x4B000000),
    ):
        i = inst(site)
        op = i.operands[-1]
        base = XIP if site >= XIP else UPPER
        require(op.mem.base == ARM_REG_PC and (((site+4) & ~3)+op.mem.disp)-base == off
                and word(off) == value, f"literal {site:#x}")

    require(0x24+HEAD+ROW*STORED_ROWS == 0x210, "first row envelope")
    require(0x210+HEAD+ROW*STORED_ROWS == COPY_SIZE, "second row envelope")
    n_suffix = n_inactive = 0
    for start, (gain,types) in zip((COPY+0x24,COPY+0x210),(
        (-21.0,(3,8,8,8,8,8,8,8,8)), (-13.0,(3,8,2,8,8)),
    ),strict=True):
        bypass,db,n = unpack_from("<IfI",data,start)
        require((bypass,db,n) == (0,gain,len(types)), "stored selected header")
        first = start+HEAD
        for i,k in enumerate(types):
            p = first+ROW*i
            require(word(p) == k and k != 1, "stock active slot type")
            require(data[p+16:p+ROW] == bytes(8), "stock active zero suffix")
            n_suffix += 8
        lo,hi = first+ROW*n,first+ROW*STORED_ROWS
        require(data[lo:hi] == bytes(hi-lo), "whole inactive storage")
        n_inactive += hi-lo
    require((n_suffix,n_inactive) == (112,624) and 20+n_suffix+n_inactive == 756, "exact new data count")

    control,gain = unpack_from("<If",data,COPY)
    require(control == 0 and gain == 0., "two directly read prefix defaults")
    multiplier,qscale = unpack_from("<2f",data,0x0C9324)
    exp_gain,minimum,zero,bias,den,num,slope,scale = unpack_from("<8f",data,0x01C9E8)
    x = f32(f32(gain*multiplier)*exp_gain)
    clamped = max(x,minimum)
    frac = f32(f32(clamped-int(clamped)) + (1. if x < zero else zero))
    require(frac == 0., "finite zero fixture makes fused slope product zero")
    out = f32(f32(num/f32(den-frac))+f32(clamped+bias))
    expword = int(f32((out-frac*slope)*scale))
    exp = unpack("<f",pack("<I",expword))[0]
    require(expword == 0x3F800000 and int(f32(exp*qscale+0.5)) == 1024, "stock prefix Q10 word")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError,ValueError) as error:
        parser.exit(1,f"call playback EQ template verification failed: {error}\n")
    print("ok: 756 literal/storage bytes, 9/5 active sections and two fixed 20-slot arrays")


if __name__ == "__main__":
    main()
