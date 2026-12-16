#!/usr/bin/env python3
"""Verify segment 2 trigonometric and exponential tables and ANC scalars in unpacked 1.1.0.90."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
from decimal import Decimal, localcontext
from math import log
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from capstone.arm_const import ARM_OP_IMM, ARM_REG_PC

sys.dont_write_bytecode = True
from map_firmware import DIGEST, inventory


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    views = []
    for a, b, name, addr in inventory(data):
        if name.startswith("Sensor segment "):
            views.append((a, b, addr))
            if name in ("Sensor segment 0", "Sensor segment 4"):
                views.append((a, b, addr - 0x1FE00000))

    def off(addr):
        for a, b, base in views:
            if base <= addr < base + b - a:
                return a + addr - base
        raise ValueError(f"Unmapped sensor address {addr:#x}")

    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def ins(addr, op, imm=None):
        p = off(addr)
        i = next(cs.disasm(data[p:p+4], addr, count=1), None)
        check(i is not None and i.mnemonic.split(".")[0] == op, f"{op} at {addr:#x}")
        if imm is not None:
            check(i.operands[-1].type == ARM_OP_IMM and i.operands[-1].imm == imm,
                  f"operand at {addr:#x}")
        return i

    def literal(addr, op="ldr"):
        m = ins(addr, op).operands[1].mem
        check(m.base == ARM_REG_PC, f"literal at {addr:#x}")
        return unpack_from("<I", data, off(((addr + 4) & ~3) + m.disp))[0]

    def mem(site, op, displacement):
        i = ins(site, op)
        check(i.operands[-1].mem.disp == displacement, f"displacement at {site:#x}")
        return i

    def calls(target, *sites):
        for site in sites:
            ins(site, "bl", target)

    def verify_ops(operations):
        for a, op, *arg in operations:
            ins(a, op, *arg)

    def verify_fields(fields):
        for a, op, disp in fields:
            mem(a, op, disp)

    def addr(lo, hi, want):
        a,b = ins(lo,"movw",want & 0xffff), ins(hi,"movt",want >> 16)
        check(a.operands[0].reg == b.operands[0].reg, f"paired address at {lo:#x}")

    def exact(site, name, args):
        check(ins(site,name).op_str == args, f"register operands at {site:#x}")

    bounds = (
        (0x1e5d38,0x1e5d44), (0x1e6eb4,0x1e6f30), (0x1e6f34,0x1e703c),
        (0x1e703c,0x1e7054), (0x1e73f8,0x1e7418), (0x1e7438,0x1e743c),
        (0x1e7474,0x1e7478), (0x1e7630,0x1e7634),
    )
    check(next(row for row in inventory(data) if row[2] == "Sensor segment 2")
          == (0x1e0ca0,0x1e780c,"Sensor segment 2",0x20300140), "segment 2 mapping")
    check(all(0x1e0ca0 <= a < b <= 0x1e780c for a,b in bounds)
          and all(x[1]<=y[0] for x,y in zip(bounds,bounds[1:]))
          and sum(b-a for a,b in bounds) == 468, "disjoint new data census")

    # FFT setup uses two binary64 trig veneers, both reaching the same reducer.
    calls(0x54f5b0,0x4ca458)
    calls(0x54f5ac,0x4ca470)
    ins(0x54f5b0,"b",0x552598)
    ins(0x54f5ac,"b",0x552748)
    calls(0x5529f8,0x5525c6,0x552776)
    ins(0x5525ca,"and",3)
    ins(0x55277a,"and",3)

    # Medium and large binary64 argument-reduction data.
    check(literal(0x552c0a) == 0x20306354 and off(0x20306354) == 0x1e6eb4,
          "binary64 high word table address")
    verify_ops(((0x552c02,"cmp",31),(0x552c08,"bgt",0x552c6c),(0x552c0c,"subs",1)))
    exact(0x552c0e,"ldr","r3, [r3, r2, lsl #2]")
    exact(0x552c12,"cmp","r3, r5")
    check(literal(0x552af8) == 0x203063d4 and off(0x203063d4) == 0x1e6f34,
          "2/pi base-2^24 table address")
    calls(0x553698,0x552b06)
    exact(0x553700,"ldr","r0, [r7, r4, lsl #2]")

    # Only the observed precision index and tail terms, not adjacent bytes.
    verify_ops(((0x552b00,"movs",2),(0x553268,"movs",2),(0x553b78,"bge",0x553b54)))
    verify_fields(((0x552b02,"str",0),(0x5536ac,"ldr",0x288),(0x5536b8,"str",0x14),
                   (0x55326a,"str",0),(0x554188,"ldr",0x1a0),(0x553b36,"ldr",0x14)))
    exact(0x5536b0,"ldr","r1, [r3, r1, lsl #2]")
    exact(0x55418c,"ldr","r5, [r3, r1, lsl #2]")
    calls(0x554170,0x55326e)
    for site,va,p,value in ((0x5536aa,0x203068d0,0x1e7438,4),
                            (0x554184,0x2030690c,0x1e7474,9)):
        check(literal(site) == va and off(va+8) == p
              and unpack_from("<I",data,p)[0] == value, f"precision 2 order at {p:#x}")
    check(literal(0x553b40) == 0x20306898 and off(0x20306898) == 0x1e73f8,
          "binary64 tail pointer")
    exact(0x553b4c,"adr","r3, #0x1b8")
    exact(0x553b4e,"ldrd","r2, r3, [r3]")
    exact(0x553b58,"ldrd","r2, r3, [r8], #8")
    exact(0x553b72,"cmp","sl, r6")

    with localcontext() as ctx:
        ctx.prec = 535
        # Chudnovsky series, well beyond the 1584 required bits.
        term,num,series,k = 1,1,Decimal(13591409),6
        for i in range(1,40):
            term = term*(k**3-16*k)//i**3
            num *= -262537412640768000
            series += Decimal(term*(13591409+545140134*i))/num
            k += 12
        pi = Decimal(426880)*Decimal(10005).sqrt()/series
        upper = tuple(unpack_from("<II",pack("<d",float(pi*i/2)))[1] for i in range(1,32))
        check(unpack_from("<31I",data,0x1e6eb4) == upper, "binary64 pi/2 high words 1..31")
        digits, remainder = [], Decimal(2)/pi
        for _ in range(66):
            remainder *= 2**24
            digit = int(remainder)
            digits.append(digit)
            remainder -= digit
        check(unpack_from("<66I",data,0x1e6f34) == tuple(digits), "66 base-2^24 digits of 2/pi")
        lead = unpack_from("<d",data,off(0x553d08))[0]
        tail = unpack_from("<4d",data,0x1e73f8)
        check(lead == 1.570796251296997 and all(a>b>0 for a,b in zip((lead,*tail),tail))
              and abs(sum(Decimal.from_float(x) for x in (lead,*tail))-pi/2)<Decimal("1e-35"),
              "local leading pi/2 term and four referenced tail terms")

    # Exponential sign tables and the secondary FIR constructor call path.
    calls(0x54f5a0,0x4c6e1e)
    ins(0x54f5a0,"b",0x552978)
    calls(0x552fc8,0x552982)
    for site,p,va in ((0x553128,0x1e703c,0x203064dc),
                      (0x553000,0x1e7044,0x203064e4),(0x553006,0x1e704c,0x203064ec)):
        check(literal(site) == va and off(va) == p, f"exp reduction pair at {p:#x}")
    check(unpack_from("<6I",data,0x1e703c)
          == (0x3f000000,0xbf000000,0x3f317180,0xbf317180,0x3717f7d1,0xb717f7d1),
          "exponential rounding and split log(2) words")
    hi,lo = (unpack_from("<f",data,p)[0] for p in (0x1e7044,0x1e704c))
    check(abs(hi+lo-log(2)) < 1e-11, "split log(2) value")

    # Three Tonly indexed reference points and one direct code literal.
    for site in (0x549eea,0x549f18):
        check(literal(site) == 0x203051d4, f"Tonly base at {site:#x}")
    check(literal(0x549eb8,"vldr") == 0xc154cccd, "separate mode 1 reference")
    verify_ops(((0x549eac,"movs",1),(0x549eec,"adds",1),(0x549eee,"cmp",5),
                (0x549ef4,"beq",0x549f28),(0x549f1a,"adds",1),(0x549f1c,"cmp",5),
                (0x549f26,"bne",0x549ef6)))
    exact(0x549ef0,"add","r3, r3, r0, lsl #2")
    exact(0x549ef6,"vldr","s16, [r3]")
    check(data[0x1e5d38:0x1e5d44] == pack("<3f",-12.1,-10.8,-9.9),
          "three indexed binary32 reference points")

    # The local clamp modifies one float, with an absolute-value guard.
    addr(0x4c80b4,0x4c80bc,0x20306ad0)
    check(off(0x20306ad0) == 0x1e7630 and unpack_from("<I",data,0x1e7630)[0] == 0x3b449ba6,
          "working-buffer clamp limit")
    for site,name,args in ((0x4c80b8,"vldr","s2, [sb]"),(0x4c80c0,"vldr","s0, [r0]"),
                           (0x4c80c4,"vabs","s4, s2"),(0x4c80c8,"vcmp","s4, s0"),
                           (0x4c80d2,"vmul","s2, s2, s0"),(0x4c80d6,"vdiv","s2, s2, s4"),
                           (0x4c80da,"vstr","s2, [sb]")):
        exact(site,name,args)
    ins(0x4c80d0,"ble",0x4c80de)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image",type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (ValueError,OSError) as exc:
        parser.exit(1,f"{exc}\n")
    print("Verified 8 sensor segment 2 numeric spans (468 bytes): trig/exp reduction and ANC scalars.")


if __name__ == "__main__":
    main()
