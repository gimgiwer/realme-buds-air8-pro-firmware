#!/usr/bin/env python3
"""Read-only evidence checks for the three-slot capacitive gesture baseline updater."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
RAM2 = 0x002B9B20
RAM2_FILE = 0xB5A8
SPANS = ((0x0F51B4, 0x0F51BC, "capsensor-baseline-rise-weight-literals"),)


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(d):
    require(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def offset(a):
        if 0x002B9B20 <= a < 0x002C8100:
            return RAM2_FILE + a - RAM2
        if XIP <= a < XIP+len(d):
            return a-XIP
        raise ValueError(f"Unexpected instruction address {a:#x}")

    def fields(p, fmt, value):
        require(unpack_from("<"+fmt, d, p) == value, f"{fmt} data at {p:#x}")

    def ins(a, mn, *, ops=None, imm=None, it=None):
        start = a if it is None else it
        seq = md.disasm(d[offset(start):offset(a)+4], start)
        i = next((x for x in seq if x.address >= a), None)
        require(i is not None and i.address == a and i.mnemonic in (mn,mn+".w"), f"{mn} at {a:#x}")
        if ops is not None:
            require(i.op_str == ops, f"{ops} at {a:#x} (found {i.op_str})")
        if imm is not None:
            op = i.operands[-1]
            require(op.type == ARM_OP_IMM and (op.imm & 0xFFFFFFFF) == (imm & 0xFFFFFFFF), f"immediate {imm:#x} at {a:#x}")
        return i

    def lit(a, dst, v, mn="ldr"):
        i = ins(a, mn)
        op = i.operands[1]
        require(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC literal at {a:#x}")
        require(i.reg_name(i.operands[0].reg) == dst, f"destination {dst} at {a:#x}")
        fields(offset(((a+4)&~3) + op.mem.disp), "I", (v,))

    # Stored fields versus live values. The one new range is the positive-branch float pair.
    fields(0x24393A, "H", (25,))
    fields(0x243940, "3B", (1,0,0))
    fields(0x243944, "2I", (0x3F7D70A4, 0x3C23D70A))
    fields(0x2074D4, "i3B", (-3500,6,3,2))
    fields(0x2074EC, "H", (20000,))
    fields(0x0F51B4, "2I", (0x3ECCCCCD, 0x3F19999A))
    ins(0x0C10B76E, "movs", ops="r0, #0x19")
    ins(0x0C10B770, "bl", imm=0x0C10D028)
    lit(0x0C10D028, "r3", 0x200CD9B6)
    ins(0x0C10D02A, "strh", ops="r0, [r3]")

    # Three visits per pass (three records, each touched once) and ordinary, negated input.
    lit(0x0C10DCBA, "r5", 0x20102DB0)
    ins(0x0C10DCBE, "add", imm=0x18)
    ins(0x0C10DCC8, "ldrd", ops="r3, r0, [r5]")
    ins(0x0C10DCCC, "adds", imm=1)
    ins(0x0C10DCCE, "str", ops="r3, [r5], #8")
    ins(0x0C10DCD2, "adc", imm=0)
    ins(0x0C10DCD6, "cmp", ops="r5, r6")
    ins(0x0C10DCD8, "str", ops="r0, [r5, #-0x4]")
    ins(0x0C10DCDC, "bne", imm=0x0C10DCC8)
    lit(0x0C10DD40, "sl", 0x20102F64)
    ins(0x0C10DD5A, "ldrb", ops="r2, [r4], #1")
    ins(0x0C10DD5E, "mov", ops="r1, fp")
    ins(0x0C10DD60, "ldr", ops="r5, [r7, r2, lsl #2]")
    ins(0x0C10DD68, "rsbs", ops="r5, r5, #0")
    ins(0x0C10DD6A, "mov", ops="r0, r5")
    ins(0x0C10DD6C, "bl", imm=0x0C10D034)
    ins(0x0C10DD74, "vcvt.f32.s32", ops="s15, s15")
    ins(0x0C10DD78, "vsub.f32", ops="s15, s15, s0")
    ins(0x0C10DD88, "cmp", imm=3)
    ins(0x0C10DD98, "bne", imm=0x0C10DD5A)

    # Seed and warm-up: fixed coefficients, no write to timestamp on these branches.
    lit(0x0C10D03C, "r3", 0x200CD9BC)
    ins(0x0C10D040, "ldrb", ops="r2, [r3, r1]")
    ins(0x0C10D042, "vmov", ops="s0, r0")
    ins(0x0C10D048, "cbz", imm=0x0C10D06E)
    ins(0x0C10D04A, "movs", imm=0)
    lit(0x0C10D04C, "r5", 0x20102980)
    ins(0x0C10D04E, "strb", ops="r2, [r3, r1]")
    ins(0x0C10D050, "vcvt.f32.s32", ops="s0, s0")
    lit(0x0C10D054, "r3", 0x201029B4)
    ins(0x0C10D056, "movs", imm=1)
    ins(0x0C10D05C, "vstr", ops="s0, [r3]")
    ins(0x0C10D060, "str", ops="r2, [r5, r4, lsl #2]")
    ins(0x0C10D06A, "pop", ops="{r4, r5, r6, r7, r8, sb, sl, fp, pc}")
    lit(0x0C10D06E, "r5", 0x20102980)
    ins(0x0C10D070, "ldr", ops="r3, [r5, r1, lsl #2]")
    ins(0x0C10D074, "cmp", imm=0)
    ins(0x0C10D076, "beq", imm=0x0C10D050)
    ins(0x0C10D078, "cmp", imm=7)
    ins(0x0C10D07A, "bgt", imm=0x0C10D0A6)
    lit(0x0C10D07C, "r2", 0x201029B4)
    ins(0x0C10D07E, "vmov.f32", ops="s15, #8.750000e-01")
    ins(0x0C10D086, "vldr", ops="s14, [r2]")
    ins(0x0C10D08A, "vcvt.f32.s32", ops="s0, s0, #3")
    ins(0x0C10D08E, "vfma.f32", ops="s0, s14, s15")
    ins(0x0C10D092, "adds", imm=1)
    ins(0x0C10D094, "vstr", ops="s0, [r2]")
    ins(0x0C10D098, "str", ops="r3, [r5, r1, lsl #2]")
    ins(0x0C10D0A2, "pop", ops="{r4, r5, r6, r7, r8, sb, sl, fp, pc}")

    # Mature decreasing path: finite nonnegative double magnitude comparison in mapped Main RAM2.
    lit(0x0C10D0A6, "r6", 0x201029B4)
    ins(0x0C10D0A8, "vcvt.f32.s32", ops="s16, s0")
    ins(0x0C10D0B0, "vldr", ops="s0, [r7]")
    ins(0x0C10D0B4, "vcmpe.f32", ops="s16, s0")
    ins(0x0C10D0B8, "vmrs", ops="apsr_nzcv, fpscr")
    ins(0x0C10D0C2, "bpl", imm=0x0C10D126)
    ins(0x0C10D0C4, "vsub.f32", ops="s15, s16, s0")
    ins(0x0C10D0C8, "vabs.f32", ops="s15, s15")
    ins(0x0C10D0CC, "vmov", ops="r0, s15")
    ins(0x0C10D0D4, "bl", imm=0x0C1B5690)
    lit(0x0C10D0D8, "r3", 0x2C21F4D0)
    ins(0x0C10D0DC, "ldr", ops="r0, [r3, #4]")
    ins(0x0C10D0E0, "bl", imm=0x0C1B54F0)
    ins(0x0C10D0EE, "bic", imm=0x80000000)
    ins(0x0C10D0F2, "bl", imm=0x0C1B5820)
    ins(0x0C10D0FA, "cbz", imm=0x0C10D126)
    for a,target in (
        (0x0C1B5692, 0x002BBA1D),
        (0x0C1B54F2, 0x002BB9F9),
        (0x0C1B5822, 0x002BBFB1),
    ):
        lit(a, "r0", target)
        ins(a+6, "bx", ops="ip")
    ins(0x002BBA1C, "lsls", ops="r2, r0, #1")
    ins(0x002BBA22, "rrx", ops="r1, r1")
    ins(0x002BBA26, "lsl", imm=28)
    ins(0x002BBA34, "eorne", imm=0x38000000, it=0x002BBA2A)
    ins(0x002BB9F8, "teq", imm=0)
    ins(0x002BBA0C, "ands", imm=0x80000000)
    ins(0x002BBA12, "rsbmi", ops="r0, r0, #0", it=0x002BBA10)
    ins(0x002BBA18, "b", imm=0x002BB898)
    ins(0x002BB8A2, "clz", ops="r3, r1")
    ins(0x002BB8E8, "addge", ops="r1, r1, r4, lsl #20", it=0x002BB8E6)
    ins(0x002BB8EC, "orrge", ops="r1, r5", it=0x002BB8E6)
    ins(0x002BBFB4, "bl", imm=0x002BBF8C)
    ins(0x002BBF8E, "bl", imm=0x002BBF00)
    ins(0x002BBF92, "cmp", imm=0)
    ins(0x002BBF96, "cmnmi", imm=0, it=0x002BBF94)
    ins(0x002BBF28, "teqne", ops="r1, r3", it=0x002BBF22)
    ins(0x002BBF2E, "teqeq", ops="r0, r2", it=0x002BBF2C)
    ins(0x002BBF32, "moveq", imm=0, it=0x002BBF2C)
    ins(0x002BBF40, "cmppl", ops="r1, r3", it=0x002BBF3E)
    ins(0x002BBF44, "cmpeq", ops="r0, r2", it=0x002BBF42)
    ins(0x002BBF48, "asrhs", ops="r0, r3, #0x1f", it=0x002BBF46)
    ins(0x002BBF4A, "mvnlo", ops="r0, r3, asr #31", it=0x002BBF46)
    ins(0x002BBF4E, "orr", imm=1)
    ins(0x002BBFBA, "movlo", imm=1, it=0x002BBFB8)
    ins(0x002BBFBC, "movhs", imm=0, it=0x002BBFB8)

    # Distinct signed motion branches; both update the baseline and low-word timestamp.
    lit(0x0C10D0FC, "r2", 0x200CD9C4)
    lit(0x0C10D0FE, "r3", 0x200CD9C0)
    ins(0x0C10D100, "vldr", ops="s14, [r2]")
    ins(0x0C10D104, "vldr", ops="s15, [r3]")
    ins(0x0C10D108, "vmul.f32", ops="s16, s16, s14")
    ins(0x0C10D10C, "vfma.f32", ops="s16, s0, s15")
    lit(0x0C10D110, "r2", 0x20102DB0)
    lit(0x0C10D112, "r3", 0x20102B18)
    ins(0x0C10D114, "ldr", ops="r2, [r2, r4, lsl #3]")
    ins(0x0C10D11C, "vstr", ops="s16, [r7]")
    ins(0x0C10D120, "str", ops="r2, [r3, r4, lsl #2]")
    ins(0x0C10D126, "vcmpe.f32", ops="s16, s0")
    ins(0x0C10D12A, "vmrs", ops="apsr_nzcv, fpscr")
    ins(0x0C10D12E, "ble", imm=0x0C10D15A)
    lit(0x0C10D130, "s14", 0x3ECCCCCD, "vldr")
    lit(0x0C10D134, "s15", 0x3F19999A, "vldr")
    ins(0x0C10D138, "vmul.f32", ops="s16, s16, s14")
    ins(0x0C10D13C, "vfma.f32", ops="s16, s0, s15")
    lit(0x0C10D140, "r2", 0x20102DB0)
    lit(0x0C10D142, "r3", 0x20102B18)
    ins(0x0C10D144, "ldr", ops="r2, [r2, r4, lsl #3]")
    ins(0x0C10D150, "vstr", ops="s16, [r6]")
    ins(0x0C10D154, "str", ops="r2, [r3, r4, lsl #2]")

    # Signed elapsed comparison: equality snaps, writes baseline/stamp and ends with count 8.
    lit(0x0C10D15A, "r3", 0x20102DB0)
    lit(0x0C10D15C, "r2", 0x20102B18)
    ins(0x0C10D15E, "ldr", ops="r1, [r3, r4, lsl #3]")
    lit(0x0C10D162, "r3", 0x200CD9B6)
    ins(0x0C10D164, "ldrh", ops="r0, [r3]")
    ins(0x0C10D166, "ldr", ops="r3, [r2, r4, lsl #2]")
    ins(0x0C10D16A, "subs", ops="r3, r1, r3")
    ins(0x0C10D16C, "mul", ops="r3, r0, r3")
    lit(0x0C10D170, "r0", 0x2C21F4D0)
    ins(0x0C10D172, "ldrh", ops="r0, [r0, #0x1c]")
    ins(0x0C10D174, "cmp", ops="r0, r3")
    ins(0x0C10D176, "bgt", imm=0x0C10D064)
    ins(0x0C10D17E, "movs", imm=8)
    ins(0x0C10D180, "vstr", ops="s16, [r6]")
    ins(0x0C10D188, "str", ops="r1, [r2, r4, lsl #2]")
    ins(0x0C10D18C, "str", ops="r3, [r5, r4, lsl #2]")
    ins(0x0C10D190, "b", imm=0x0C10D064)

    for a,b,n in SPANS:
        print(f"{a:#08x}\t{b:#08x}\t{n}")
    print("Three-slot baseline seed, warm-up, mature branches and 8 literal bytes verified")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("unpacked", type=Path)
    try:
        verify(p.parse_args().unpacked.read_bytes())
    except (OSError,ValueError,error) as exc:
        p.exit(2, f"{exc}\n")
