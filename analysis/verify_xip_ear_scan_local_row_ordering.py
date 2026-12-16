#!/usr/bin/env python3
"""Check normal local ear-scan rank remapping and the selected six-row order."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
POINTERS = (
    (0x0C093BCE, 0x07BC6C, 0x200D7FFC), (0x0C093C86, 0x07BD14, 0x200D8204),
    (0x0C094490, 0x07C668, 0x200D6D78), (0x0C0944E4, 0x07C674, 0x200D6C74),
    (0x0C09449A, 0x07C688, 0x200D6F80), (0x0C0944B0, 0x07C68C, 0x200D7EF2),
    (0x0C0944CA, 0x07C690, 0x200D78A8), (0x0C0944D0, 0x07C694, 0x200D7EF4),
    (0x0C0944E6, 0x07C6B0, 0x200D76A0), (0x0C0944D4, 0x07C6B4, 0x200D7F00),
)
CODE = """
c093bd4 ldr r5, [r3], #4
c093bda str r5, [r4], #4
c093bde bne #0xc093bd4
c093bfc vldr s14, [r4, #4]
c093c00 vldr s15, [r5]
c093c04 vcmpe.f32 s15, s14
c093c08 vmrs apsr_nzcv, fpscr
c093c16 itt mi
c093c18 vstr s14, [r5]
c093c1c vstr s15, [r4]
c093c22 blt #0xc093bf6
c093c2c blt #0xc093bea
c093c38 vldmia r4!, {s15}
c093c3c vldr s14, [r0]
c093c40 vcmp.f32 s14, s15
c093c44 vmrs apsr_nzcv, fpscr
c093c4c it eq
c093c4e strh r1, [r5]
c093c50 sxth r1, r3
c093c52 cmp r2, r1
c093c54 bgt #0xc093c38
c093c5c add.w r5, r5, #2
c093c60 add.w r0, r0, #4
c093c64 bgt #0xc093c32
c093c8e ldrsh r4, [r3, #2]!
c093c94 strh r4, [r1], #2
c093c98 bne #0xc093c8e
c093cb6 ldrsh.w r4, [r0, r3, lsl #1]
c093cba ldrsh r5, [r0, r1]
c093cbe cmp r4, r5
c093cc0 it lt
c093cc2 strh.w r5, [r0, r3, lsl #1]
c093cc8 it lt
c093cca strh r4, [r0, r1]
c093cce blt #0xc093cb2
c093cdc blt #0xc093ca6
c093ce6 ldrsh r5, [r4], #2
c093cea ldrsh.w r6, [r0]
c093cf0 cmp r6, r5
c093cf2 it eq
c093cf4 strh.w r1, [lr]
c093cf8 sxth r1, r3
c093cfa cmp r2, r1
c093cfc bgt #0xc093ce6
c093d04 add.w lr, lr, #2
c093d08 add.w r0, r0, #2
c093d0c bgt #0xc093ce0
c094488 cmp r7, #6
c09448c ble.w #0xc0947c4
c0944a0 vldmia r3!, {s15}
c0944a4 vabs.f32 s15, s15
c0944aa vstmia r2!, {s15}
c0944ae bne #0xc0944a0
c0944b4 adds r3, r4, #2
c0944b8 mov r8, r3
c0944cc mov r2, r7
c0944d8 bl #0xc093bbc
c0944ea ldrsh r1, [r8], #2
c0944ee add.w sl, r6, r1, lsl #2
c0944f2 add.w sb, lr, r1, lsl #2
c0944fe ldrh.w r1, [r3, r1, lsl #1]
c094502 cmp fp, r8
c094504 str sl, [r0], #4
c094508 str sb, [r2], #4
c09450c strh r1, [ip], #2
c094510 bne #0xc0944ea
c094512 cmp r7, #6
c094514 it ge
c094516 movs r7, #6
c09451a uxth r6, r7
c09451c rsb.w r7, r6, #6
c09452a movs r2, #6
c094530 bl #0xc093c70
c09453c rsb r2, r7, r7, lsl #31
c094544 lsls r2, r2, #1
c094548 adds r2, #0xa
c094550 add r3, r2
c094552 add r5, r2
c09456c ldrsh.w r3, [r5]
c09457a ldrsh r3, [r2], #-2
c094594 ldrsh r3, [r5], #-2
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def verify_static(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a):
        p = a-XIP
        return next(md.disasm(data[p:p+4], a, count=1))

    for line in CODE.strip().splitlines():
        a, mnemonic, operands = line.split(" ", 2)
        z = ins(int(a, 16))
        need((z.mnemonic, z.op_str) == (mnemonic, operands), f"{a}: {z.mnemonic} {z.op_str}")
    for pc, offset, expected in POINTERS:
        m = ins(pc).operands[-1].mem
        p = ((pc+4)&~3)+m.disp-XIP
        need(m.base == ARM_REG_PC and p == offset and unpack_from("<I", data, p)[0] == expected, f"literal {pc:#x}")
    old_prefix, new_prefix, cap = (POINTERS[i][2] for i in (5, 7, 9))
    need(old_prefix+2 == new_prefix and cap-new_prefix == 6*2, "exactly six selected index words")


def rank(words):
    x = list(words)
    for end in range(len(x)-1, 0, -1):
        for k in range(end):
            if x[k] < x[k+1]:
                x[k], x[k+1] = x[k+1], x[k]
    pos = []
    for value in x:
        last = None
        for k, original in enumerate(words):
            if value == original:
                last = k
        need(last is not None, "every supplied finite sorted word has a match")
        pos.append(last)
    need(x == sorted(words, reverse=True), "descending values reference")
    return x, pos


def fixture():
    bins = (7, 8, 14, 17, 30, 40, 50)
    quality = (3, 5, 2, 4, 6, 3, 4)
    for tie in (True, False):
        gains = (0.5, -4, 4 if tie else 3.5, 0.25, 2, -1, 3)
        mag, m = rank(tuple(map(abs, gains)))
        first = [m[i] for i in range(6)]
        sel_bins = [bins[i] for i in first]
        ordered, slots = rank(sel_bins)
        emitted = [(k, gains[first[s]], quality[first[s]]) for k, s in zip(ordered[::-1], slots[::-1], strict=True)]
        if tie:
            need(mag == [4, 4, 3, 2, 1, 0.5, 0.25], "ties preserve both sorted magnitudes")
            need(m == [2, 2, 6, 4, 5, 0, 3], "last-match magnitude indices")
            need(ordered == [50, 40, 30, 14, 14, 7] and slots == [2, 4, 3, 1, 1, 5], "last-match signed bin indices")
            need(emitted == [(7, 0.5, 3), (14, 4, 2), (14, 4, 2), (30, 2, 6), (40, -1, 3), (50, 3, 4)],
                 "equal magnitudes can repeat the last matching signed row")
        else:
            need(m == [1, 2, 6, 4, 5, 0, 3] and slots == [2, 4, 3, 1, 0, 5], "distinct control without repeats")
            need(emitted == [(7, 0.5, 3), (8, -4, 5), (14, 3.5, 2), (30, 2, 6), (40, -1, 3), (50, 3, 4)],
                 "reverse of descending bins, ordinary distinct controls")
        digest = sha256(b"".join(pack("<hff", *triple) for triple in emitted)).hexdigest()
        need(digest == ("f1003b8b715d8cc473a71a20a0cba9147e2eecebb7268a6a040753396ffffd9f" if tie else "6d787e1bdd9a2f3480d799ee47411d0e4cd5ab17471578303aa531854bf1c316"), "all six synthetic selected rows")
    print("Verified ordinary finite absolute sorting, last-match remaps and emitted local row order.")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify_static(args.unpacked.read_bytes())
        fixture()
    except (OSError, ValueError, StopIteration, KeyError) as err:
        parser.exit(1, f"{err}\n")


if __name__ == "__main__":
    main()
