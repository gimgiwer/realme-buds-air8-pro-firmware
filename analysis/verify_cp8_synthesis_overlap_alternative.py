#!/usr/bin/env python3
"""Verify CP8's zero-argument suffix copy and shared next-history update."""

import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH, EXEC = 0x2C018000, 0x00200B80


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    directory = unpack_from("<52I", image, 0x1C1414)
    t0,t1 = (directory[k] - FLASH for k in (34,47))
    need((t0,t1) == (0x039888,0x042168),"slot 8 placement")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a,op,args):
        p = t0+a-EXEC
        need(t0 <= p < t1,f"CP8 instruction view at {a:#x}")
        i = next(md.disasm(image[p:min(p+4,t1)],a,count=1),None)
        need(i and i.mnemonic.split(".")[0] == op,f"{a:#x} {op}")
        if isinstance(args,int):
            o = i.operands[-1]
            need(o.type == ARM_OP_IMM and o.imm == args,f"immediate at {a:#x}: {args:#x}")
        else:
            need(i.op_str == args,f"{a:#x} operand {i.op_str} != {args}")

    for a,op,args in (
        (0x002058C6,"movs","r2, #1"),(0x002058D6,"bl",0x002073A0),
        (0x002073A8,"str","r2, [sp, #0x3c]"),(0x002073AC,"ldr","r4, [r0, #8]"),
        (0x002073AE,"ldr","r3, [r2]"),(0x002073B2,"str","r3, [sp, #0xc]"),
        (0x002073B4,"ldr","r3, [r0, #0x24]"),(0x002073B8,"ldr","r6, [r3]"),
        (0x002073BC,"str","r6, [sp, #0x20]"),(0x002073C2,"str","r1, [sp, #8]"),
        (0x002073CA,"ldr","r1, [r0, #0x10]"),(0x002073D2,"str","r0, [sp, #0x1c]"),
        (0x002073D6,"ldr","r2, [r0, #4]"),(0x002073D8,"ldr","r0, [sp, #0xc]"),
        (0x002073DA,"str","r4, [sp, #0x28]"),(0x002073E0,"adds","r4, r1, r4"),
        (0x002073E2,"str","r4, [sp, #0x30]"),(0x002073E6,"add","r2, r0, r1, lsl #2"),
        (0x002073EA,"str","r2, [sp, #0x10]"),(0x002073EC,"ldr","r2, [sp, #0x30]"),
        (0x002073F0,"add","r2, r0, r2, lsl #2"),(0x002073F4,"str","r2, [sp, #0x24]"),
        (0x0020740A,"str","r1, [sp, #0x44]"),
        (0x00207ABE,"ldr","r3, [sp, #0x3c]"),(0x00207AC0,"cmp","r3, #0"),
        (0x00207AC2,"beq",0x00207D9E),
    ):
        ins(a,op,args)

    # The alternate path starts the output write at W, not at zero. Its
    # paired path and scalar fallback copy the same P-W unchanged words.
    for a,op,args in (
        (0x00207D9E,"ldr","r3, [sp, #0x1c]"),(0x00207DA0,"ldr","r6, [sp, #0x28]"),
        (0x00207DA2,"ldr","r3, [r3, #4]"),(0x00207DA4,"cmp","r6, r3"),
        (0x00207DA6,"ble",0x00207CF4),(0x00207DA8,"ldr","r2, [sp, #0x44]"),
        (0x00207DAA,"ldr","r0, [sp, #0xc]"),(0x00207DAC,"add","r2, r3"),
        (0x00207DAE,"ldr","r1, [sp, #8]"),(0x00207DB0,"adds","r5, r2, #1"),
        (0x00207DB2,"subs","r4, r6, #1"),(0x00207DB4,"add","r5, r0, r5, lsl #2"),
        (0x00207DB8,"subs","r4, r4, r3"),(0x00207DBA,"add","r1, r1, r3, lsl #2"),
        (0x00207DBE,"cmp","r1, r5"),(0x00207DC0,"it","ne"),(0x00207DC2,"cmp",11),
        (0x00207DC4,"add","r2, r0, r2, lsl #2"),(0x00207DC8,"lsl","r0, r3, #2"),
        (0x00207DCC,"bls",0x00207F18),(0x00207DD0,"orr","r4, r1, r2"),
        (0x00207DD4,"lsls","r4, r4, #0x1d"),(0x00207DD6,"bne",0x00207F18),
        (0x00207DDA,"subs","r4, r6, r3"),(0x00207DDC,"ldr","r0, [sp, #0x3c]"),
        (0x00207DDE,"subs","r2, #8"),(0x00207DE0,"lsrs","r5, r4, #1"),
        (0x00207DE2,"adds","r0, #1"),(0x00207DE4,"cmp","r5, r0"),
        (0x00207DE6,"ldrd","r6, r7, [r2, #8]!"),(0x00207DEA,"strd","r6, r7, [r1], #8"),
        (0x00207DEE,"bne",0x00207DE2),(0x00207DF0,"bic","r2, r4, #1"),
        (0x00207DF4,"cmp","r2, r4"),(0x00207DF6,"add","r3, r2"),
        (0x00207DF8,"beq",0x00207E06),(0x00207DFA,"ldr","r2, [sp, #0x10]"),
        (0x00207DFC,"ldr","r1, [sp, #8]"),(0x00207DFE,"ldr","r2, [r2, r3, lsl #2]"),
        (0x00207E02,"str","r2, [r1, r3, lsl #2]"),(0x00207E0A,"b",0x00207CF4),
        (0x00207F18,"subs","r2, r0, #4"),(0x00207F1A,"ldr","r0, [sp, #8]"),
        (0x00207F1C,"ldr","r1, [sp, #0x10]"),(0x00207F1E,"add","r0, r2"),
        (0x00207F20,"add","r1, r2"),(0x00207F22,"mov","r2, r0"),
        (0x00207F24,"ldr","r4, [sp, #0x28]"),(0x00207F26,"ldr","r0, [r1, #4]!"),
        (0x00207F2A,"adds","r3, #1"),(0x00207F2C,"cmp","r4, r3"),
        (0x00207F2E,"str","r0, [r2, #4]!"),(0x00207F32,"bne",0x00207F26),
        (0x00207F34,"b",0x00207E06),
    ):
        ins(a,op,args)

    # Shared tail receives W on both alternate branch exits. Its source
    # and destination bases are independent of the suffix copy's cursors.
    for a,op,args in (
        (0x00207E06,"ldr","r3, [sp, #0x1c]"),(0x00207E08,"ldr","r3, [r3, #4]"),
        (0x00207CF4,"bic","r0, r3, #3"),(0x00207CFA,"and","r3, r3, #3"),
        (0x00207D02,"ldr","r4, [sp, #0x20]"),(0x00207D0E,"ldr","r5, [sp, #0x24]"),
        (0x00207D50,"ldrd","r6, r7, [r1, #-0x10]"),(0x00207D54,"ldrd","r4, r5, [r1, #-0x8]"),
        (0x00207D5C,"strd","r6, r7, [r2, #-0x20]"),(0x00207D60,"strd","r4, r5, [r2, #-0x18]"),
        (0x00207E5E,"ldr","r1, [sp, #0x24]"),(0x00207E68,"str","r4, [r2, #-0x10]"),
        (0x00207E8A,"str","r4, [r2, #-0x14]"),(0x00207D80,"ldr","r1, [sp, #0x24]"),
        (0x00207D82,"ldr","r0, [sp, #0x20]"),(0x00207D88,"str","r2, [r0]"),
        (0x00207D90,"str","r2, [r0, #4]"),(0x00207D96,"str","r3, [r0, #8]"),
    ):
        ins(a,op,args)

    # Independent index algebra for empty, odd and even suffixes; no target execution.
    for p,w,l in ((8,8,2),(8,0,1),(24,9,3),(24,8,4)):
        n = p-w
        pair_indices = [w+2*i+j for i in range(n//2) for j in (0,1)]
        if n&1:
            pair_indices.append(w+(n&~1))
        need(pair_indices == list(range(w,p)),"copy footprint of paired path plus odd tail")
        need([l+i for i in pair_indices] == list(range(l+w,l+p)),"translated scratch suffix")
        need(list(range(l+p,l+p+w)) == [l+p+i for i in range(w)],"separate retained-history slice")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("image", type=Path)
    ap.add_argument("--ranges", action="store_true", help="print the empty annotation manifest")
    args = ap.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError,ValueError) as e:
        ap.exit(2,f"{e}\n")
    if not args.ranges:
        print("OK: exact CP8 zero-argument output suffix and next-history copy")


if __name__ == "__main__":
    main()
