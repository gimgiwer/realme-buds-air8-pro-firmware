#!/usr/bin/env python3
"""Verify ordinary CP8 spectral Q20 conversion and signed word stores."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x00200B80 - 0x039888
RANGES = ((0x204646, 0x20464E), (0x204662, 0x20466A), (0x204672, 0x20475E),
          (0x20477E, 0x20478C))
OPS = """
00204646 vldr s13, [pc, #0x154]
0020464a vldr s14, [pc, #0x154]
00204662 cmp r3, #0
00204664 str r2, [sp]
00204666 blt.w #0x204772
00204672 vldr s15, [r3]
00204676 vcvt.f32.s32 s15, s15
0020467a vmul.f32 s15, s15, s14
0020467e mov r1, r7
00204680 ldr r3, [r7], #4
00204684 vmov.f32 s12, s15
00204688 cmp r3, sb
0020468a mov sl, r3
0020468c it ge
0020468e movge sl, sb
00204690 ldr r0, [sp, #4]
00204692 vcvt.s32.f32 s12, s12, #0x14
00204696 add.w lr, r0, r3, lsl #2
0020469a ldr r3, [r1, #4]
0020469c vmov r2, s12
002046a0 cmp sb, r3
002046a2 ite le
002046a4 rsble sl, sl, sb
002046a8 rsbgt sl, sl, r3
002046ac bic ip, sl, #3
002046b0 cmp.w ip, #0
002046b4 add.w r8, r8, #1
002046b8 and sl, sl, #3
002046bc ble #0x204712
002046be movs r6, #0
002046c0 add.w r3, lr, #0x10
002046c4 ldrd r5, r4, [r3, #-0x10]
002046c8 smull r5, fp, r2, r5
002046cc ldrd r0, r1, [r3, #-0x8]
002046d0 lsrs r5, r5, #0x14
002046d2 orr.w r5, r5, fp, lsl #12
002046d6 str r5, [r3, #-0x10]
002046da smull r4, r5, r2, r4
002046de lsrs r4, r4, #0x14
002046e0 orr.w r4, r4, r5, lsl #12
002046e4 str r4, [r3, #-0xc]
002046e8 smull r0, r4, r2, r0
002046ec lsrs r0, r0, #0x14
002046ee orr.w r0, r0, r4, lsl #12
002046f2 str r0, [r3, #-0x8]
002046f6 smull r1, r0, r2, r1
002046fa adds r6, #4
002046fc lsrs r1, r1, #0x14
002046fe orr.w r1, r1, r0, lsl #12
00204702 cmp ip, r6
00204704 str r1, [r3, #-0x4]
00204708 add.w r3, r3, #0x10
0020470c bgt #0x2046c4
0020470e add.w lr, lr, ip, lsl #2
00204712 cmp.w sl, #0
00204716 beq #0x20478c
00204718 ldr.w r3, [lr]
0020471c cmp.w sl, #1
00204720 smull r3, r1, r2, r3
00204724 lsr.w r3, r3, #0x14
00204728 orr.w r3, r3, r1, lsl #12
0020472c str.w r3, [lr]
00204730 beq #0x20475e
00204732 ldr.w r3, [lr, #4]
00204736 cmp.w sl, #3
0020473a smull r3, r1, r2, r3
0020473e lsr.w r3, r3, #0x14
00204742 orr.w r3, r3, r1, lsl #12
00204746 str.w r3, [lr, #4]
0020474a bne #0x20475e
0020474c ldr.w r3, [lr, #8]
00204750 smull r2, r3, r2, r3
00204754 lsrs r2, r2, #0x14
00204756 orr.w r2, r2, r3, lsl #12
0020475a str.w r2, [lr, #8]
0020477e vldr s15, [r3]
00204782 vcvt.f32.s32 s15, s15
00204786 vmul.f32 s15, s15, s13
0020478a b #0x20467e
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def rn(x):
    return unpack("<f", pack("<f", x))[0]


def s32(x):
    return ((x + (1 << 31)) & 0xFFFFFFFF) - (1 << 31)


def quantize(word, scale):
    gain = rn(rn(word) * scale)
    # VCVT.S32.F32 #20: a signed 20-fraction-bit integer, truncated.
    q20 = int(gain * (1 << 20))
    need(-(1 << 31) <= q20 < (1 << 31), "checked finite conversion")
    return q20


def product_word(x, q):
    product = x * q
    lo = product & 0xFFFFFFFF
    hi = (product >> 32) & 0xFFFFFFFF
    return s32((lo >> 20) | (hi << 12))


def interval(x, start, end, bound, q):
    # Only ordinary positive single-group geometry with a valid start is tested.
    stop = min(end, bound)
    need(0 <= start < stop <= len(x), "checked ordinary interval")
    count = stop - start
    whole, tail = count & ~3, count & 3
    addresses = []
    out = list(x)
    for position in range(start, start + whole, 4):
        for slot in range(position, position + 4):
            out[slot] = product_word(x[slot], q)
            addresses.append(slot)
    # The scalar path conditionally reaches only tail slots 1, 2 and 3.
    for slot in range(start + whole, start + whole + tail):
        out[slot] = product_word(x[slot], q)
        addresses.append(slot)
    return out, addresses, whole, tail


def checks(scale, small_scale):
    need(quantize(16777217, scale) == 16777216, "signed-word→binary32 loses the low bit")
    need(quantize(1048575, small_scale) == 1023
         and quantize(-1048575, small_scale) == -1023, "fixed conversion truncates both signs")
    need(product_word(-1, 1023) == -1, "negative product is extracted, not truncated toward zero")
    need(product_word(1 << 29, 5 << 20) == -1610612736
         and product_word(-(1 << 29), 5 << 20) == 1610612736,
         "word extraction wraps rather than clipping")
    need(product_word(1 << 20, quantize(16777217, scale)) == 16777216,
         "separate binary32 rounding reaches output")
    x = [77, -1, 1, -1048576, 1048576, 1048577, -1048577, 2048, 88]
    transformed = [-1, 0, -1023, 1023, 1023, -1024, 1]
    q = quantize(1048575, small_scale)
    for count in range(4,8):
        out, addr, whole, tail = interval(x, 1, 9, 1 + count, q)
        need((whole,tail) == (4,count-4) and addr == list(range(1,1+count)),
             "one vector quartet and 0, 1, 2, or 3 scalar stores")
        need(out == [77, *transformed[:count], *x[1+count:]], "exact writes, surrounding words intact")
        direct = [s32((x[i]*q)//2**20) for i in addr]
        need([out[i] for i in addr] == direct, "independent signed floor/low-word reference")
    print("CP8 Q20: quartet and all four tail counts verified; right-bound and signed controls match")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def inst(addr):
        off = addr - VIEW
        return next(cs.disasm(d[off:off+4], addr, count=1), None)

    def literal(addr):
        ins = inst(addr)
        op = ins.operands[-1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal {addr:#x}")
        return (((addr+4) & ~3) + op.mem.disp) - VIEW

    # Decode contiguous witnesses so Thumb IT conditions are preserved. No
    # table transformation/address calculation or upstream input is inspected.
    rows = []
    for lo, hi in RANGES:
        cursor = lo
        for ins in cs.disasm(d[lo-VIEW:hi-VIEW], lo):
            need(ins.address == cursor, f"instruction {cursor:#x}")
            rows.append(f"{ins.address:08x} {ins.mnemonic} {ins.op_str}".rstrip())
            cursor += ins.size
        need(cursor == hi, "complete witness span")
    need(rows == OPS.strip().splitlines(), "ordered quantizer, interval and multiply stores")
    call = inst(0x205858)
    need(call and f"{call.mnemonic} {call.op_str}" == "bl #0x204628", "ordinary local call")
    need((literal(0x204646), literal(0x20464A)) == (0x03D4A4, 0x03D4A8), "known scale xrefs")
    need(unpack_from("<2I", d, 0x03D4A4) == (0x30800000, 0x35800000), "known scale words")
    small, scale = unpack_from("<2f", d, 0x03D4A4)
    checks(scale, small)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")
