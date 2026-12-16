#!/usr/bin/env python3
"""Verify the stock ADD layout, CP0 numeric leaves and finite arithmetic examples."""

import argparse
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import error, pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, FLASH = 0x0C018000, 0x2C018000
CP, CP_FILE = 0x00200B80, 0x01DCA8
DATA = (
    (0x0F1004, 0x0F1008),
    (0x19D61C, 0x19D620),
    (0x19DA4C, 0x19DA50),
    (0x19E55C, 0x19E560),
    (0x1A2310, 0x1A2314),
    (0x207260, 0x20726C),
)
BLOCKS = (
    (0x0C108EBC, 0x0C108FBA), (0x0C108FBC, 0x0C109004),
    (0x00201B44, 0x00201C5E), (0x00201C60, 0x00201D02),
    (0x00202600, 0x0020269C),
)
OPS = """
0c108ec0 ldrh r3, [r0, #0x12]
0c108ec2 ldr r2, [r0, #0x18]
0c108ec4 subs r3, #1
0c108ec6 add.w r3, r3, r3, lsl #2
0c108eca ldr r1, [r2]
0c108ecc ldr.w r5, [r2, r3, lsl #2]
0c108ed0 add.w ip, r2, r3, lsl #2
0c108ed4 ldr r3, [r0, #0x20]
0c108ed6 ldrh r7, [r3]
0c108ed8 ldrsh.w r3, [r1, #0x10]
0c108edc movs r6, #1
0c108ede rsb.w r3, r3, #0xf
0c108ee2 lsl.w r3, r6, r3
0c108ee6 vmov s0, r3
0c108eea ldrd r3, r2, [r2, #4]
0c108eee add r3, r2
0c108ef0 ldrh r2, [r1, #0xc]
0c108ef4 ldr r0, [r1, #4]
0c108ef6 ldr r1, [r5, #4]
0c108ef8 lsrs r2, r2, #8
0c108efa mla r0, r2, r3, r0
0c108efe ldrd r3, r2, [ip, #4]
0c108f02 add r3, r2
0c108f04 ldrh r2, [r5, #0xc]
0c108f06 vcvt.f32.s32 s0, s0
0c108f0e lsrs r2, r2, #8
0c108f10 vmov.f32 s16, #1.000000e+00
0c108f14 mla sb, r2, r3, r1
0c108f18 vdiv.f32 s0, s16, s0
0c108f1c ldr r1, [r4, #0x24]
0c108f1e mov r2, r7
0c108f20 bl #0xc1b5a40
0c108f24 ldrh r3, [r4, #0x12]
0c108f26 subs r3, #1
0c108f28 cmp r3, r6
0c108f2a bls #0xc108f88
0c108f2c movs r5, #0x14
0c108f30 ldr r1, [r4, #0x18]
0c108f32 ldr.w ip, [r1, r5]
0c108f36 ldrsh.w r3, [ip, #0x10]
0c108f3a rsb.w r3, r3, #0xf
0c108f3e add r1, r5
0c108f40 lsl.w r3, r8, r3
0c108f48 ldr r0, [r1, #4]
0c108f4a ldr.w lr, [r1, #8]
0c108f4e ldrh.w r1, [ip, #0xc]
0c108f52 ldr.w ip, [ip, #4]
0c108f56 vcvt.f32.s32 s0, s0
0c108f5a add lr, r0
0c108f5c lsrs r0, r1, #8
0c108f5e mla r0, r0, lr, ip
0c108f62 vdiv.f32 s0, s16, s0
0c108f66 ldr r1, [r4, #0x28]
0c108f68 mov r2, r7
0c108f6a bl #0xc1b5a40
0c108f6e ldr r2, [r4, #0x24]
0c108f70 ldr r1, [r4, #0x28]
0c108f72 mov r3, r7
0c108f74 mov r0, r2
0c108f76 bl #0xc1b5610
0c108f7a ldrh r3, [r4, #0x12]
0c108f7c adds r6, #1
0c108f7e subs r3, #1
0c108f80 cmp r3, r6
0c108f82 add.w r5, r5, #0x14
0c108f86 bhi #0xc108f30
0c108f88 ldr r2, [r4, #0x18]
0c108f8a ldr r0, [r4, #0x24]
0c108f8c add.w r3, r3, r3, lsl #2
0c108f90 ldr.w r2, [r2, r3, lsl #2]
0c108f94 ldrsh.w r1, [r2, #0x10]
0c108f98 movs r3, #1
0c108f9a rsb.w r1, r1, #0xf
0c108f9e lsls r3, r1
0c108fa0 vmov s0, r3
0c108fa4 mov r2, r7
0c108fa6 vcvt.f32.s32 s0, s0
0c108faa mov r1, sb
0c108fac bl #0xc1b6550
0c108fb6 pop.w {r3, r4, r5, r6, r7, r8, sb, pc}
0c108fbe ldr r2, [r1, #0x20]
0c108fc2 ldrh r5, [r2]
0c108fcc str r3, [r1, #0x44]
0c108fde lsls r5, r5, #2
0c108fe4 mov r1, r5
0c108fe6 movs r2, #0x10
0c108fea bl #0xc106ba0
0c108ff0 str r0, [r4, #0x24]
0c108ff2 mov r1, r5
0c108ff6 bl #0xc106ba0
0c108ffe str r3, [r4, #0x28]
0c109002 pop {r4, r5, pc}
00201b44 asrs r3, r2, #2
00201b48 and r4, r2, #3
00201b58 vmov.f32 s11, #5.000000e-01
00201b70 vmul.f32 s14, s0, s14
00201b78 vcmpe.f32 s14, #0
00201b7c vmrs apsr_nzcv, fpscr
00201b80 ite gt
00201b82 vaddgt.f32 s14, s14, s11
00201b86 vsuble.f32 s14, s14, s11
00201b92 vcvt.s32.f32 s14, s14
00201ba2 ssat r3, #0x10, r3
00201bde strh r3, [r2, #-0x8]
00201c1a bne #0x201b60
00201c24 subs r2, r4, #1
00201c28 vmov.f32 s14, #5.000000e-01
00201c2c vldmia r0!, {s15}
00201c30 vmul.f32 s15, s0, s15
00201c36 vcmpe.f32 s15, #0
00201c3a vmrs apsr_nzcv, fpscr
00201c3e ite gt
00201c40 vaddgt.f32 s15, s15, s14
00201c44 vsuble.f32 s15, s15, s14
00201c48 vcvt.s32.f32 s15, s15
00201c50 ssat r3, #0x10, r3
00201c54 strh r3, [r1], #2
00201c5a bne #0x201c2c
00201c5c pop {r4, r5, pc}
00201c60 asrs r3, r2, #2
00201c64 and r4, r2, #3
00201c78 ldrsh r5, [r2, #-0x4]
00201ca0 vcvt.f32.s32 s14, s14
00201cb0 vmul.f32 s14, s14, s0
00201cc8 vstr s14, [r3, #-8]
00201cd0 add.w r2, r2, #8
00201cd4 add.w r3, r3, #0x10
00201ce2 subs r3, r4, #1
00201ce6 ldrsh r2, [r0], #2
00201cee vcvt.f32.s32 s15, s15
00201cf4 vmul.f32 s15, s15, s0
00201cfa vstmia r1!, {s15}
00201cfe bne #0x201ce6
00201d00 pop {r4, r5, pc}
00202602 add.w r5, r2, r3, lsl #2
00202606 bic r3, r3, #3
0020260a add.w r4, r2, r3, lsl #2
0020262c vldr s15, [r3, #-0x10]
00202630 vldr s14, [ip, #-0x10]
00202634 vadd.f32 s15, s15, s14
0020263a vstr s15, [r0, #-0x10]
00202678 bne #0x20262c
00202686 vldmia r0!, {s15}
0020268a vldmia r1!, {s14}
0020268e vadd.f32 s15, s15, s14
00202692 vstmia r2!, {s15}
00202696 cmp r5, r2
00202698 bhi #0x202686
0020269a pop {r4, r5, r6, pc}
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def synthetic():
    def rn(q):
        y = float(q)
        require(Fraction(y) == q, "synthetic intermediate representable in binary64")
        return Fraction(unpack("<f", pack("<f", y))[0])

    def power(frac):
        return 1 << (15-frac)

    def convert(q, out_frac):
        y = rn(q * power(out_frac))
        biased = rn(y + (Fraction(1, 2) if y > 0 else Fraction(-1, 2)))
        return min(32767, max(-32768, int(biased)))

    def evaluate(inputs, fracs, out_frac):
        outputs = []
        for col in zip(*inputs, strict=True):
            terms = [rn(Fraction(v, power(f))) for v, f in zip(col, fracs, strict=True)]
            q = terms[0]
            for t in terms[1:]:
                q = rn(q+t)
            outputs.append(convert(q, out_frac))
        return outputs

    signed = ((1, -1, 32767, -32768), (0, 0, 32767, -32768))
    require(evaluate(signed, (14, 15), 15) == [1, -1, 32767, -32768],
            "signed half-bias ties and both saturations")
    require(evaluate(((32767,), (1,), (-32767,)), (15, -5, 15), -5) == [0],
            "left-to-right binary32 addition")
    require(evaluate(((32767,), (-32767,), (1,)), (15, 15, -5), -5) == [1],
            "different order preserves the small term")
    require(convert(Fraction(1, 2) - Fraction(1, 1 << 25), 15) == 1,
            "the bias itself is rounded to binary32")


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    directory = unpack_from("<52I", data, 0x1C1414)
    require((directory[26]-FLASH, directory[39]-FLASH) == (CP_FILE, 0x02B3B8),
            "slot-0 code mapping")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        if XIP <= addr < XIP+len(data):
            return addr-XIP
        if CP <= addr < CP + 0x02B3B8 - CP_FILE:
            return CP_FILE+addr-CP
        raise ValueError(f"Unmapped witness {addr:#x}")

    def ins(pc):
        p = off(pc)
        i = next(md.disasm(data[p:p+4], pc, count=1), None)
        require(i is not None, f"instruction {pc:#x}")
        return i

    # Decode contiguous blocks to retain the sign-dependent IT instructions.
    by_pc = {
        i.address: f"{i.mnemonic} {i.op_str}"
        for lo, hi in BLOCKS
        for i in md.disasm(data[off(lo):off(hi)], lo)
    }
    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        require(by_pc.get(int(p, 16)) == expected, line)

    require(unpack_from("<I", data, 0x242DD0)[0] == FLASH+0x207260, "register-all entry 8")
    require(unpack_from("<3I", data, 0x207260) == (0x000F, 0x0C108FBD, 0x2C1BA310),
            "ADD descriptor")
    require(FLASH+0x207260 not in unpack_from("<4I", data, 0x24252C), "distinct stock four-entry list")
    require(data[0x1A2310:0x1A2314] == b"ADD\0", "operator name")
    for pc, register, p, word in (
        (0x0C108FC0, "r3", 0x0F1004, 0x0C108EBD),
        (0x0C1B5A42, "r0", 0x19DA4C, 0x00201C61),
        (0x0C1B5612, "r0", 0x19D61C, 0x00202601),
        (0x0C1B6552, "r0", 0x19E55C, 0x00201B45),
    ):
        i = ins(pc)
        o = i.operands[1]
        require(i.mnemonic == "ldr" and i.reg_name(i.operands[0].reg) == register
                and o.type == ARM_OP_MEM and o.mem.base == ARM_REG_PC
                and off(((pc+4)&~3) + o.mem.disp) == p
                and unpack_from("<I", data, p)[0] == word, f"literal at {pc:#x}")
        if register == "r0":
            for shift, expected in ((-2, "push {r0}"), (2, "mov ip, r0"),
                                    (4, "pop {r0}"), (6, "bx ip")):
                v = ins(pc+shift)
                require(f"{v.mnemonic} {v.op_str}" == expected, f"veneer at {pc+shift:#x}")

    previous_end = 0
    for first, last in DATA:
        require(previous_end <= first < last, "disjoint spans")
        previous_end = last
    require(sum(last-first for first,last in DATA) == 32, "typed-byte count")
    synthetic()
    print("OK: ADD descriptor, ordered float sums and signed quantization; 6 spans / 32 bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        parser.error(str(exc))
