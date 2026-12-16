#!/usr/bin/env python3
"""Check relocated audio DSP and referenced FFT tables in unpacked 1.1.0.90."""
import argparse
from collections import deque
from hashlib import sha256
from math import cos, sin, tau
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_JUMP, CS_GRP_RET, CS_GRP_INT
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH, XIP = 0x2C018000, 0x0C018000
UP_ALIAS, UP_FILE = 0x0035C000, 0x019B88
ALIAS_DELTA = 0x1FE00000
# Entry alias, XIP veneer, direct caller. Three further roots use the local dispatch.
EXPORTED = (
    (0x0035C088, 0x0C1B5EB0, 0x0C0E45CA), (0x0035C0E0, 0x0C1B5480, 0x0C0E46DA),
    (0x0035C104, 0x0C1B56F0, 0x0C0E4864), (0x0035D05C, 0x0C1B5600, 0x0C09237E),
    (0x0035D134, 0x0C1B5EC0, 0x0C09299A), (0x0035D164, 0x0C1B5B00, 0x0C0E058A),
    (0x0035D1C8, 0x0C1B5980, 0x0C0E305C), (0x0035D27C, 0x0C1B61A0, 0x0C0E2F2A),
    (0x0035D2E0, 0x0C1B5530, 0x0C0DEA1C), (0x0035D460, 0x0C1B64E0, 0x0C0E1CC6),
    (0x0035D7A0, 0x0C1B5FA0, 0x0C0DE206), (0x0035DAD0, 0x0C1B6380, 0x0C0DE12A),
    (0x0035DB04, 0x0C1B6480, 0x0C0E082C), (0x0035DF14, 0x0C1B5AD0, 0x0C0E0734),
    (0x0035DF38, 0x0C1B6370, 0x0C0DE248), (0x0035E360, 0x0C1B5BD0, 0x0C0DE098),
    (0x0035ED68, 0x0C1B5840, 0x0C0E13BE), (0x0035ED84, 0x0C1B5E70, 0x0C0DE8C6),
    (0x0035EDF8, 0x0C1B5F50, 0x0C0DE39E),
)
DISPATCH = ((0x0035D14A,0x0035C19C,512), (0x0035D14E,0x0035C1D4,128), (0x0035D152,0x0035C164,256))
ROOTS = tuple(sorted(x[0] for x in EXPORTED)) + tuple(x[1] for x in DISPATCH)
WALK_ROOTS = tuple(sorted(x + ALIAS_DELTA for x in ROOTS))

DATA = (
    (0x019C64, 0x019C68, "upper-rfft-assert-string-literal"),
    (0x019D1C, 0x019D24, "upper-rfft256-table-pointers"),
    (0x019D54, 0x019D5C, "upper-rfft512-table-pointers"),
    (0x019D88, 0x019D90, "upper-rfft128-table-pointers"),
    (0x01A0B4, 0x01A0B8, "upper-rfft-radix-constant"),
    (0x01ACE0, 0x01ACEC, "upper-rfft-init-targets"),
    (0x01B654, 0x01B658, "upper-fir-down-zero"),
    (0x01BA98, 0x01BA9C, "upper-fir-direct-zero"),
    (0x01BE48, 0x01BE4C, "upper-fir-up-zero"),
    (0x01C9E8, 0x01CA08, "upper-fast-exp-constants"),
    (0x1FBFC0, 0x1FC160, "main-rfft256-mixed-radix-swaps"),
    (0x1FC160, 0x1FC4D0, "main-rfft512-mixed-radix-swaps"),
    (0x1FC4D0, 0x1FC540, "main-rfft128-mixed-radix-swaps"),
    (0x1FC540, 0x1FC570, "main-rfft-complex-descriptors"),
    (0x1FC570, 0x1FC970, "main-rfft256-complex-cos-sin"),
    (0x1FC970, 0x1FD170, "main-rfft512-complex-cos-sin"),
    (0x1FD170, 0x1FD370, "main-rfft128-complex-cos-sin"),
    (0x1FD370, 0x1FD570, "main-rfft128-real-sin-cos"),
    (0x1FD570, 0x1FD970, "main-rfft256-real-sin-cos"),
    (0x1FD970, 0x1FE170, "main-rfft512-real-sin-cos"),
)
# Real length, complex descriptor, complex twiddles, swap records, number of halfwords,
# real fold twiddles, and the complex transform's least-significant-first radices.
TABLES = (
    (128, 0x1FC560, 0x1FD170, 0x1FC4D0, 56, 0x1FD370, (8,8)),
    (256, 0x1FC540, 0x1FC570, 0x1FBFC0, 208, 0x1FD570, (2,8,8)),
    (512, 0x1FC550, 0x1FC970, 0x1FC160, 440, 0x1FD970, (4,8,8)),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def off(addr):
    if XIP <= addr < XIP+0x23E104:
        return addr-XIP
    if UP_ALIAS <= addr < UP_ALIAS+0x3540:
        return UP_FILE+addr-UP_ALIAS
    if 0x002B0200 <= addr < 0x002B96F8:
        return 0x20B0+addr-0x002B0200
    raise ValueError(f"Unmapped instruction address {addr:#x}")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def at(a):
        p = off(a)
        return next(md.disasm(d[p:p+4], a, count=1), None)

    def ins(a, op, args=None):
        i = at(a)
        need(i and i.mnemonic.split(".")[0] == op, f"{op} at {a:#x}")
        if isinstance(args, int):
            o = i.operands[-1]
            need(o.type == ARM_OP_IMM and o.imm == args, f"immediate {args:#x} at {a:#x}")
        elif args is not None:
            need(i.op_str == args, f"{a:#x}: {i.op_str} != {args}")
        return i

    def lit(a, expected, op="ldr"):
        o = ins(a, op).operands[-1]
        need(o.type == ARM_OP_MEM and o.mem.base == ARM_REG_PC, f"PC-relative load at {a:#x}")
        p = off(((a+4)&~3) + o.mem.disp)
        need(unpack_from("<I", d, p)[0] == expected, f"literal value at {a:#x}")

    for root, veneer, caller in EXPORTED:
        ins(caller, "b" if root == 0x0035ED68 else "bl", veneer)
        ins(veneer, "push", "{r0}")
        lit(veneer+2, root|1)
        ins(veneer+4, "mov", "ip, r0")
        ins(veneer+6, "pop", "{r0}")
        ins(veneer+8, "bx", "ip")
    for a, target, _ in DISPATCH:
        lit(a, target|1)
        ins(a+2, "bx", "r3")
    for a, op, args in (
        (0x0035C0C2,"bl",0x0035D134), (0x0035C0D8,"bl",0x002B4A48),
        (0x002B4A96,"bl",0x002B547C), (0x002B55C8,"b",0x002B55C8),
        (0x0035C11C,"bl",0x0035D164), (0x0035C120,"movs",0), (0x0035C12A,"bl",0x0035D05C),
        (0x0035C132,"ldr","r3, [r6]"), (0x0035C138,"str","r3, [r5]"),
        (0x0035C13E,"add",8), (0x0035C142,"adds",4), (0x0035C152,"ldr","r3, [r6, #4]"),
        (0x0035C154,"add","r5, r5, r7, lsl #2"), (0x0035C158,"str","r3, [r5, #-0x4]"),
        (0x0035D134,"cmp",256), (0x0035D13A,"cmp",512), (0x0035D140,"cmp",128),
        (0x0035D144,"mov",-1), (0x0035D0A6,"lsr",2), (0x0035D0AA,"lsrs",2),
        (0x0035D0E4,"b",0x0035CF04), (0x0035CF2E,"ldr","r3, [r0, #0x14]"),
        (0x0035CF90,"add",-1), (0x0035CF9C,"add",8), (0x0C092992,"mov",256),
        (0x0C0E45C4,"movs",1), (0x0C0E4864,"bl",0x0C1B56F0), (0x0C0E4F4A,"bl",0x0C1B56F0),
        (0x0C0E4870,"vmul",None), (0x0C0E4892,"vfma",None), (0x0C0E48B0,"vmul",None),
        (0x0C0E0734,"bl",0x0C1B5AD0), (0x0C0E082C,"bl",0x0C1B6480),
        (0x0035DF24,"strh","lr, [r0]"), (0x0035DF30,"bl",0x002B028C),
        (0x0035DB0E,"ldrh","r6, [r0]"), (0x0035DE52,"vfma",None),
        (0x0035DAD6,"udiv","r4, ip, r2"), (0x0035DADA,"mls","r4, r2, r4, ip"),
        (0x0035E0D6,"ldrb","r3, [r5]"),
        (0x0035E364,"udiv","r0, r2, r1"), (0x0035E368,"mls","r4, r1, r0, r2"),
        (0x0C0DE1FE,"cbnz",0x0C0DE242), (0x0C0DE248,"bl",0x0C1B6370),
        (0x0C0E13BE,"b",0x0C1B5840), (0x0035ED74,"str","r3, [r0, #0x14]"),
        (0x0035ED7A,"add",32), (0x0035EDB0,"vfma",None), (0x0035EDD6,"add",32),
        (0x0C0DED56,"bl",0x0C1B5530), (0x0035D424,"add",20),
        (0x0C0DE3AE,"bl",0x0C1B5F50), (0x0035EE08,"vmaxnm",None),
    ):
        ins(a,op,args)
    for a, value in ((0x0035C0D6,0x200C59E4), (0x0035C170,0x2C214540), (0x0035C184,0x2C215570),
                     (0x0035C1A8,0x2C214550), (0x0035C1BC,0x2C215970),
                     (0x0035C1DE,0x2C214560), (0x0035C1F2,0x2C215370)):
        lit(a,value)
    for a, value in (
        (0x0035C216,0x3F3504F3), (0x0035D80E,0), (0x0035DE42,0), (0x0035DFE2,0),
        (0x0035EDF8,0x40549A78), (0x0035EDFC,0xC2FC0000), (0x0035EE04,0),
        (0x0035EE20,0x42F28C51), (0x0035EE32,0x409AF5F8), (0x0035EE3A,0x41DDD2FE),
        (0x0035EE46,0x3FBEBC8D), (0x0035EE4E,0x4B000000),
    ):
        lit(a,value,"vldr")
    # The FFT tables sit after sensor_hub in the Main XIP flash-data view.
    for n, descriptor, ctw, table, count, rtw, radices in TABLES:
        m = n//2
        expect = (m,FLASH+ctw,FLASH+table,count)
        need(unpack_from("<H2xIIH2x", d, descriptor) == expect, f"complex FFT descriptor {n}")
        offsets = unpack_from(f"<{count}H",d,table)
        need(all(p%8 == 0 and p < m*8 for p in offsets),f"complex pair offsets {n}")
        ordered = list(range(m))
        for a,b in zip(offsets[::2], offsets[1::2]):
            a,b = a//8,b//8
            ordered[a],ordered[b] = ordered[b],ordered[a]
        def reverse(k):
            y = 0
            for radix in radices:
                y = y*radix + k%radix
                k //= radix
            return y
        need(ordered == [reverse(k) for k in range(m)],f"radix permutation {n}")
        for starts, denom, first, second in ((ctw,m,cos,sin),(rtw,n,sin,cos)):
            actual = unpack_from(f"<{n}f",d,starts)
            need(all(abs(actual[2*k]-first(tau*k/denom)) <= 3e-8 and
                     abs(actual[2*k+1]-second(tau*k/denom)) <= 3e-8 for k in range(m)),
                 f"twiddle values at {starts:#x}")

    ranges = ((0x0035C088,0x0035E394),(0x0035ED68,0x0035EE80))
    def within(a):
        return any(x <= a < y for x,y in ranges)
    q = deque((r,0) for r in ROOTS)
    states, starts, code, literals = set(),set(),set(),set()
    while q:
        a,it = q.popleft()
        if (a,it) in states or not within(a):
            continue
        states.add((a,it))
        i = at(a)
        need(i is not None,f"unreadable candidate instruction at {a:#x}")
        starts.add(a)
        code.update(range(off(a),off(a)+i.size))
        m = i.mnemonic.split(".")[0]
        follow, ni = a+i.size,max(0,it-1)
        if m.startswith(("ldr","vldr")) and i.operands[-1].type == ARM_OP_MEM and i.operands[-1].mem.base == ARM_REG_PC:
            p = off(((a+4)&~3)+i.operands[-1].mem.disp)
            literals.update(range(p,p+4))
        if a == 0x0035C0D8:
            need(not it,"unconditional diagnostic exit")
            continue
        if m.startswith("it"):
            q.append((follow,len(m)-1))
        elif m in ("bl","blx"):
            if m == "bl" and i.operands[-1].type == ARM_OP_IMM:
                q.append((i.operands[-1].imm,0))
            q.append((follow,ni))
        elif m in ("cbz","cbnz") or i.group(CS_GRP_JUMP):
            if m not in ("bx","bxns") and i.operands[-1].type == ARM_OP_IMM:
                q.append((i.operands[-1].imm,0))
            if it or m not in ("bx","bxns","b"):
                q.append((follow,ni))
        elif m in ("tbb","tbh","udf") or i.group(CS_GRP_RET) or i.group(CS_GRP_INT) or ARM_REG_PC in i.regs_access()[1]:
            if it:
                q.append((follow,ni))
        else:
            q.append((follow,ni))
    need((len(starts),len(code)) == (2811,9128),"bounded candidate code count")
    known = {p for a,b,_ in DATA if a < 0x1FBFC0 for p in range(a,b)}
    need(literals == known and not code & known and len(known) == 88,"literal/code separation")
    need(sum(b-a for a,b,_ in DATA) == 8712 and all(a[1] <= b[0] for a,b in zip(DATA,DATA[1:])),"data manifest")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--ranges", action="store_true", help="print the 20 verified data spans")
    args = parser.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError,ValueError) as e:
        parser.exit(2,f"{e}\n")
    if args.ranges:
        for a,b,name in DATA:
            print(f"0x{a:06x}\t0x{b:06x}\t{name}\tupper-ram-audio.md")
    else:
        print("OK: 22 roots, 9128 candidate bytes, 20 distinct data spans (8712 bytes), three regenerated FFT permutations")


if __name__ == "__main__":
    main()
