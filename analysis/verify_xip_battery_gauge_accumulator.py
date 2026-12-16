#!/usr/bin/env python3
"""Verify the battery gauge's ordinary accumulator, quotient and local assignments."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC

XIP = 0x0C018000
DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
MAGIC = 0x810E35C1
POOLS = (
    (0x05DCA4, (MAGIC, 0x200CE5DC, 0x200CE5C8, 0x200CE5A8, 0x200CE5AA, 0x200CE5B8),
     (0x0C075C4E, 0x0C075C50, 0x0C075C58, 0x0C075C5C, 0x0C075C70, 0x0C075C90)),
    (0x05E3D8, (0x200CE5DC, 0x200CE5A4, 0x200CE5A8, 0x200CE5A0, 0x200CE5AA),
     (0x0C07628E, 0x0C07629A, 0x0C07629C, 0x0C0762B2, 0x0C0762B4)),
    (0x05E400, (0x200CE5C8,), (0x0C076290,)),
    (0x05E848, (0x200CE5C4, 0x200C8195, 0x200CE5C0, 0x200CE5D4, 0x200CE5D2, 0x200CE5B0,
                0x200CE5CF, 0x200CE5C8, 0x200CE5A8, 0x200CE5BD, 0x200C8196, 0x200CE5A4,
                0x200CE5A0, 0x200CE5D0, 0x200CE5DC, 0x51EB851F),
     (0x0C0765B2, 0x0C0765B6, 0x0C07661C, 0x0C07661E, 0x0C076620, 0x0C07663C, 0x0C076656,
      0x0C076686, 0x0C07668E, 0x0C07669E, 0x0C0766A8, 0x0C0766B0, 0x0C0766B2, 0x0C0766D8,
      0x0C076756, 0x0C07683A)),
    (0x05E948, (0x2C1C57E0,), (0x0C076944,)),
    (0x05E950, (0x2C1C5A3C,), (0x0C07694C,)),
    (0x05E958, (0x2C1C58AC,), (0x0C076954,)),
    (0x069564, (0x0C080135,), (0x0C081462,)),
)
OPS = """
c075c3c movw ip, #0xfde8
c075c40 cmp r0, ip
c075c44 it hs
c075c48 movs r3, #0x64
c075c4a mul r3, r0, r3
c075c4e ldr r1, [pc, #0x54]
c075c50 ldr r2, [pc, #0x54]
c075c52 umull r1, r3, r1, r3
c075c56 ldr r2, [r2]
c075c58 ldr r7, [pc, #0x50]
c075c5a lsrs r1, r3, #0xf
c075c5c ldr r4, [pc, #0x50]
c075c5e str r0, [r7]
c075c60 add.w r0, r2, r1, lsl #1
c075c64 ldrb r5, [r4]
c075c66 ldrb.w r2, [r2, r1, lsl #1]
c075c6a ldrb r1, [r0, #1]
c075c6c ubfx r3, r3, #0xf, #8
c075c70 ldr r6, [pc, #0x40]
c075c72 orr.w r2, r2, r1, lsl #8
c075c76 cmp r3, r5
c075c78 strb r3, [r4]
c075c7a strh r2, [r6]
c075c7c bne #0xc075c80
c075c80 bl #0xc081288
c075c84 ldrb r0, [r4]
c075c86 bl #0xc07e450
c075c8a ldrb r0, [r4]
c075c8c cmp r0, r5
c075c8e bls #0xc075c7e
c075c90 ldr r3, [pc, #0x24]
c075c92 subs r0, r0, r5
c075c94 ldr r5, [r3]
c075c96 add r0, r5
c075c98 str r0, [r3]
c076120 bl #0xc075c3c
c076284 push.w {r4, r5, r6, r7, r8, lr}
c07628a bl #0xc076944
c07628e ldr r6, [pc, #0x148]
c076290 ldr.w r8, [pc, #0x16c]
c076294 str r0, [r6]
c076296 bl #0xc07694c
c07629a ldr r3, [pc, #0x140]
c07629c ldr r5, [pc, #0x140]
c07629e str r0, [r3]
c0762a0 bl #0xc076954
c0762a4 movw r3, #0xfde8
c0762a8 str.w r3, [r8]
c0762ac movs r3, #0x64
c0762ae ldr r2, [r6]
c0762b0 strb r3, [r5]
c0762b2 ldr r3, [pc, #0x130]
c0762b4 ldr r7, [pc, #0x130]
c0762b6 str r0, [r3]
c0762b8 ldrb.w r3, [r2, #0xc8]
c0762bc ldrb.w r2, [r2, #0xc9]
c0762c0 orr.w r3, r3, r2, lsl #8
c0762c4 strh r3, [r7]
c0765b2 ldr r4, [pc, #0x294]
c0765b6 ldr r3, [pc, #0x294]
c07661c ldr r0, [pc, #0x230]
c07661e ldr r1, [pc, #0x234]
c076620 ldr r5, [pc, #0x234]
c07663c ldr r2, [pc, #0x21c]
c076644 bl #0xc0fcb1c
c076648 cbz r0, #0xc07667c
c07664a ldr r3, [pc, #0x200]
c07664e cbz r3, #0xc07667c
c076650 bl #0xc075e0c
c076654 cbz r0, #0xc07667c
c076656 ldr r5, [pc, #0x208]
c076658 ldrb r3, [r5]
c07665a adds r3, #1
c07665c uxtb r3, r3
c07665e cmp r3, #3
c076660 strb r3, [r5]
c076662 bls #0xc076682
c076674 movw r0, #0xfde8
c076678 ldr r5, [pc, #0x1e8]
c07667a b #0xc0766dc
c076682 movw r3, #0xfde8
c076686 ldr r5, [pc, #0x1dc]
c076688 ldr r6, [r5]
c07668a cmp r6, r3
c07668c beq #0xc076602
c07668e ldr r4, [pc, #0x1d8]
c076690 ldrb r3, [r4]
c076692 cmp r3, #0
c076694 bne.w #0xc0767c4
c076698 movs r2, #1
c07669c strb r2, [r4]
c07669e ldr r2, [pc, #0x1cc]
c0766a0 ldrb r2, [r2]
c0766a2 cmp r2, #0
c0766a4 bne.w #0xc0767d2
c0766a8 ldr r2, [pc, #0x1c4]
c0766aa ldrb r2, [r2]
c0766ac cmp r2, #1
c0766ae ite ne
c0766b0 ldr r2, [pc, #0x1c0]
c0766b2 ldr r2, [pc, #0x1c4]
c0766b4 ldr r2, [r2]
c0766b6 ldrh.w r0, [r2, r3, lsl #2]
c0766ba add r6, r0
c0766bc bl #0xc07e89c
c0766c0 cmp r0, #1
c0766c2 beq.w #0xc0767f4
c0766c6 movw r0, #0xfb5e
c0766ca cmp r0, r6
c0766cc it hs
c0766ce mov r0, r6
c0766d0 ldrb r3, [r4]
c0766d8 ldr r3, [pc, #0x1a0]
c0766dc ldr r3, [r5]
c0766de cmp r3, r0
c0766e0 beq #0xc076602
c0766e2 bl #0xc075c3c
c0766e6 b #0xc076602
c076756 ldr r3, [pc, #0x128]
c0767c4 cmp r3, #0x64
c0767d2 movw r3, #0x1087
c0767d6 ldrh.w r2, [sp, #6]
c0767da cmp r2, r3
c0767dc bhi.w #0xc076602
c0767e0 movs r3, #0x45
c0767e2 strb r3, [r4]
c0767e4 b #0xc076602
c0767f4 movw r3, #0x1068
c0767f8 ldrh.w r2, [sp, #6]
c0767fc cmp r2, r3
c0767fe bls.w #0xc0766c6
c076802 ldrb r3, [r4]
c076804 cmp r3, #0x3b
c076806 bls #0xc076828
c076808 movw r0, #0xfb5e
c07680c cmp r0, r6
c076828 movw r0, #0x9858
c07682c b #0xc0766d2
c07682e bl #0xc07e444
c076832 movw r2, #0xfde8
c076836 mul r0, r2, r0
c07683a ldr r3, [pc, #0x48]
c07683e umull r3, r0, r3, r0
c076842 lsrs r0, r0, #5
c076844 b #0xc0766dc
c076944 ldr r0, [pc, #0]
c076946 bx lr
c07694c ldr r0, [pc, #0]
c07694e bx lr
c076954 ldr r0, [pc, #0]
c076956 bx lr
c080134 push {r3, lr}
c080136 bl #0xc0765a0
c08013a movs r0, #0
c08013c pop {r3, pc}
c081462 ldr r1, [pc, #0x100]
c081464 movs r0, #0x16
c081466 bl #0xc07f8d4
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def quotient(a):
    return (100*a*MAGIC) >> 47


def choose_candidate(a, g, increment, mode, sample):
    if a == 65000:
        return a
    if mode == 1 and sample > 4200 and g <= 59:
        return 39000
    return min(a+increment, 64350)


def commit(a, thresholds):
    a = min(a,65000)
    g = quotient(a)
    return a, g, thresholds[g]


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
    require(sum(len(values)*4 for _, values, _ in POOLS) == 128, "exact span size")

    thresholds = unpack_from("<101H",data,0x1AD7E0)
    first, second = [unpack_from("<100I",data,p) for p in (0x1AD8AC,0x1ADA3C)]
    require(thresholds[100] == 4440 and (first[20],second[20]) == (86,455), "map entries")
    require((first[98],second[98]) == (11,34), "near-cap entries")
    require(all(quotient(a) == a//650 for a in range(65001)), "full bounded quotient")
    for g in range(101):
        require((65000*g*0x51EB851F) >> 37 == 650*g, "stored gauge conversion")

    for table, steps, expected in (
        (first,1,(13086,20,3732)), (first,7,(13602,20,3732)), (first,8,(13688,21,3739)),
        (second,1,(13455,20,3732)), (second,2,(13910,21,3739)),
    ):
        a,g,v = 13000,20,3732
        for _ in range(steps):
            a,g,v = commit(choose_candidate(a,g,table[g],0,4000),thresholds)
        require((a,g,v) == expected, "sequential ordinary visit")
    for table in (first,second):
        a = choose_candidate(64340,98,table[98],0,4400)
        require(commit(a,thresholds) == (64350,99,4425), "ordinary cap")
    require(choose_candidate(65000,100,0,0,4400) == 65000, "full accumulator skip")
    require(choose_candidate(38350,59,86,1,4200) == 38436
            and choose_candidate(38350,59,86,1,4201) == 39000
            and choose_candidate(39000,60,86,1,4201) == 39086, "mode-one substitution")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError,ValueError) as error:
        parser.exit(1,f"battery gauge accumulator verification failed: {error}\n")
    print("ok: 128 literal bytes, bounded quotient, ordinary increments and separate gauge cases")


if __name__ == "__main__":
    main()
