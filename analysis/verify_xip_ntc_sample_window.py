#!/usr/bin/env python3
"""Verify the NTC averaging window and distinct raw and converter histories."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC

XIP = 0x0C018000
DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FIVE = 0xCCCCCCCD
POOLS = (
    (0x065CF0, (0x200CEF7E,), (0x0C07DCE8,)),
    (0x065CFC, (0x200CEF82,), (0x0C07DCF4,)),
    (0x065D08, (0x200CEF86,), (0x0C07DD00,)),
    (0x065E14, (0x2C1D8260,0x200CEF84,0x200CEF9A,0x200CEF82,0x200CEF83,0x200CEF85),
     (0x0C07DD14,0x0C07DD3C,0x0C07DD42,0x0C07DD46,0x0C07DD90,0x0C07DDAC)),
    (0x065E34, (0x200C81C2,), (0x0C07DE2C,)),
    (0x065EBC, (0x200CEF7E,0x200CEF88,FIVE,0x200CEF86,0x200CEF90,0x200CEF7C,0x200CEF80,
                0x200C81C2,0x200CEF8C),
     (0x0C07DE38,0x0C07DE46,0x0C07DE48,0x0C07DE4C,0x0C07DE5A,0x0C07DE8E,0x0C07DE90,
      0x0C07DE94,0x0C07DE9E)),
    (0x069588, (0x0C080111,), (0x0C0814AA,)),
)
OPS = """
c07d12e bl #0xc07a454
c07d132 add.w r2, sp, #0x26
c07d136 movs r1, #0
c07d138 bl #0xc07dd0c
c07dce8 ldr r3, [pc, #4]
c07dcea strh r1, [r3]
c07dcec bx lr
c07dcf4 ldr r3, [pc, #4]
c07dcf6 ldrb r0, [r3]
c07dcf8 bx lr
c07dd00 ldr r3, [pc, #4]
c07dd02 ldrb r0, [r3]
c07dd04 bx lr
c07dd10 movw r4, #0x61f
c07dd14 ldr r5, [pc, #0xfc]
c07dd1c cmp r3, #0x5b
c07dd20 ldrh r4, [r5, #2]!
c07dd24 cmp r0, r4
c07dd26 blo #0xc07dd1a
c07dd28 subs r3, #0x14
c07dd2c cmp.w r0, #0x620
c07dd30 bhs #0xc07dd58
c07dd32 cmp.w r0, #0x538
c07dd36 blo #0xc07dd72
c07dd3c ldr r0, [pc, #0xd8]
c07dd3e strb r5, [r0]
c07dd40 movs r0, #0
c07dd42 ldr r5, [pc, #0xd8]
c07dd44 strb r0, [r5]
c07dd46 ldr r5, [pc, #0xd8]
c07dd48 strb r0, [r5]
c07dd4a cbz r1, #0xc07dd4e
c07dd4c strb r3, [r1]
c07dd4e cbz r2, #0xc07dd52
c07dd50 strh r4, [r2]
c07dd52 movs r0, #0
c07dd58 ldr r0, [pc, #0xc0]
c07dd5a ldrb r3, [r0]
c07dd5c adds r5, r3, #1
c07dd5e cmp r3, #3
c07dd60 strb r5, [r0]
c07dd62 bls #0xc07dd6e
c07dd64 movs r5, #1
c07dd66 ldr r0, [pc, #0xb8]
c07dd68 movs r3, #3
c07dd6a strb r5, [r0]
c07dd6c b #0xc07dd4a
c07dd6e movs r3, #3
c07dd70 b #0xc07dd4a
c07dd9a cmp.w r0, #0x22c
c07dd9e bls #0xc07de0a
c07ddba cmp.w r0, #0x134
c07ddbe bls #0xc07dd58
c07de2c ldr r3, [pc, #4]
c07de2e ldrb r0, [r3]
c07de30 bx lr
c07de38 ldr r3, [pc, #0x80]
c07de3a ldrh r0, [r3]
c07de3c cmp r0, #0x1d
c07de3e bls #0xc07de9e
c07de42 mov.w lr, #0
c07de46 ldr r1, [pc, #0x78]
c07de48 ldr r5, [pc, #0x78]
c07de4a ldr r3, [r1]
c07de4c ldr r6, [pc, #0x78]
c07de4e umull r4, ip, r5, r3
c07de52 adds r4, r3, #1
c07de54 str r4, [r1]
c07de56 bic r1, ip, #3
c07de5a ldr r2, [pc, #0x70]
c07de5c add.w r1, r1, ip, lsr #2
c07de60 subs r3, r3, r1
c07de62 cmp r4, #5
c07de64 strh.w r0, [r2, r3, lsl #1]
c07de68 strb.w lr, [r6]
c07de6c bls #0xc07de8e
c07de6e ldrh r1, [r2, #2]
c07de70 ldrh r0, [r2]
c07de72 ldrh r3, [r2, #4]
c07de74 add r0, r1
c07de76 ldrh r1, [r2, #6]
c07de78 uxtah r0, r3, r0
c07de7c ldrh r3, [r2, #8]
c07de7e uxtah r0, r1, r0
c07de82 uxtah r0, r3, r0
c07de86 uxth r0, r0
c07de88 umull r3, r0, r5, r0
c07de8c lsrs r0, r0, #2
c07de8e ldr r3, [pc, #0x40]
c07de90 ldr r2, [pc, #0x40]
c07de92 strh r0, [r3]
c07de94 ldr r1, [pc, #0x40]
c07de9a b.w #0xc07dd0c
c07de9e ldr r2, [pc, #0x3c]
c07dea0 ldrb r3, [r2]
c07dea2 cmp r3, #4
c07dea4 bhi #0xc07deac
c07dea6 adds r3, #1
c07dea8 strb r3, [r2]
c07deaa bx lr
c07deac movs r0, #0
c07deae movs r1, #1
c07deb0 ldr r3, [pc, #0x14]
c07deb2 strb r0, [r2]
c07deb4 strb r1, [r3]
c07deb6 b.w #0xc076930
c080110 push {r3, lr}
c080112 bl #0xc07de38
c080116 movs r0, #0
c080118 pop {r3, pc}
c0814aa ldr r1, [pc, #0xdc]
c0814ac movs r0, #0x1f
c0814ae bl #0xc07f8d4
c0e5860 bl #0xc07a454
c0e5864 add.w r2, sp, #6
c0e5868 movs r1, #0
c0e586a bl #0xc07dd0c
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def div_five(x):
    return (x*FIVE) >> 34


def slot(old):
    high = (old*FIVE) >> 32
    return old-((high & ~3)+(high >> 2))


def average(ring):
    return div_five(sum(ring) & 0xFFFF)


def accept(ring,n,rejected,quality,x):
    if x < 30:
        if rejected > 4:
            return ring,n,0,1,None
        return ring,n,rejected+1,quality,None
    updated = list(ring)
    updated[slot(n)] = x
    n = (n+1) & 0xFFFFFFFF
    return tuple(updated),n,rejected,0,x if n <= 5 else average(updated)


def converter_history(n,flag,x):
    if x <= 0x134 or x >= 0x620:
        return (n+1) & 255, 1 if n > 3 else flag
    return 0,0


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def inst(addr):
        off = addr-XIP
        out = next(cs.disasm(data[off:off+4], addr, 1), None)
        require(out is not None, f"decode {addr:#x}")
        return out

    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        item = inst(int(p,16))
        actual = f"{item.mnemonic} {item.op_str}".strip()
        require(actual == expected, f"{p}: expected {expected}, got {actual}")

    for start, words, loads in POOLS:
        require(len(words) == len(loads), "literal witness count")
        for i, (value, site) in enumerate(zip(words, loads, strict=True)):
            item = inst(site)
            operand = item.operands[-1]
            off = (((site+4) & ~3)+operand.mem.disp)-XIP
            require(item.mnemonic.startswith("ldr") and operand.mem.base == ARM_REG_PC
                    and off == start+4*i and unpack_from("<I",data,off)[0] == value, f"literal {site:#x}")
    require(sum(len(values)*4 for _, values, _ in POOLS) == 80, "exact span size")

    require(all(slot(i) == i%5 and div_five(i) == i//5 for i in range(65536)), "unsigned reciprocal")
    for n in (0xFFFFFFFB,0xFFFFFFFC,0xFFFFFFFD,0xFFFFFFFE,0xFFFFFFFF):
        require(slot(n) == n%5, "high count slot")
    require(average((600,605,610,615,620)) == 610, "mean")
    require(average((13108,)*5) == 0, "math-only low halfword before division")

    ring,n,rejects,flag = (0,)*5,0,0,0
    for i,x in enumerate((600,605,610,615,620),1):
        ring,n,rejects,flag,out = accept(ring,n,rejects,flag,29)
        require((n,rejects,flag,out) == (i-1,i,0,None), "interleaved rejection")
        ring,n,rejects,flag,out = accept(ring,n,rejects,flag,x)
        require((n,rejects,flag,out) == (i,i,0,x), "direct acceptance preserves rejects")
    ring,n,rejects,flag,out = accept(ring,n,rejects,flag,29)
    require((n,rejects,flag,out) == (5,0,1,None), "sixth cumulative rejection")
    ring,n,rejects,flag,out = accept(ring,n,rejects,flag,625)
    require((ring,n,rejects,flag,out) == ((625,605,610,615,620),6,0,0,615), "sixth acceptance")

    n,flag = 0,0
    for i,x in enumerate((0x134,0x620,0x134,0x620,0x134),1):
        n,flag = converter_history(n,flag,x)
        require((n,flag) == (i,int(i==5)), "shared two-sided extreme count")
    require(converter_history(n,flag,0x538) == (0,0), "interior clears despite class 3")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError,ValueError) as error:
        parser.exit(1,f"NTC sample window verification failed: {error}\n")
    print("ok: 80 literal bytes, raw sample window and independent quality histories")


if __name__ == "__main__":
    main()
