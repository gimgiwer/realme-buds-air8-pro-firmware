#!/usr/bin/env python3
"""Verify the ordinary local FIR controller projection, snapshot and diagnostics."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST

DATA = (
    (0x1FA768, 0x1FA7B2, "controller-keep"),
    (0x1FA7B2, 0x1FA7FD, "controller-change"),
    (0x1FA7FD, 0x1FA854, "controller-current"),
)
STRINGS = (
    b"Controller Update: keep || Pz = %d, Sz = %d, W = %d, fir_update_flag = %d\0",
    b"Controller Update: change || Pz = %d, Sz = %d, W = %d fir_update_flag = %d\0",
    b"[ff fir]curr_controller || Pz = %d, Sz = %d, W = %d, fir_flag = %d,fir_open_again = %d\0",
)
OPS = """
4c0816 str r6, [sp]
4c081c movs r2, #0xf0
4c081e ldrb r3, [r4, #5]
4c0824 bl #0x4c4560
4c3bba movs r5, #0
4c3bee add.w r0, r4, #0x194
4c3bf2 strb.w r5, [r4, #0x190]
4c3bf6 bl #0x4c87b8
4c3bfa add.w r0, r4, #0x1a8
4c3bfe bl #0x4c87b8
4c3c04 str.w r5, [r4, #0x1bc]
4c87b8 movs r1, #0
4c87ba strb r1, [r0, #8]
4c87bc strd r1, r1, [r0]
4c456c cmp r3, #2
4c4576 ldr r0, [r0, #0x3c]
4c4578 cmp r0, #0x45
4c457a bgt #0x4c45a4
4c45a6 ldr r3, [r4, #0x2c]
4c45aa cmp r3, r2
4c45b6 ldr r0, [sp, #0x60]
4c45bc add.w ip, r4, #0x1a8
4c45c8 ldm.w r0, {r1, r2, r3, r7}
4c45cc ldr r0, [r0, #0x10]
4c45ce stm.w ip, {r1, r2, r3}
4c45d2 ldrb.w r1, [r4, #0x1c2]
4c45d6 str.w r7, [r4, #0x1b4]
4c45da cmp r1, #0
4c45dc str.w r0, [r4, #0x1b8]
4c45e0 itt ne
4c45e4 strb.w r0, [r4, #0x1a9]
4c45e8 cmp.w sl, #2
4c45f2 strb.w r0, [r4, #0x1a9]
4c45f6 b #0x4c4624
4c45fe cmp.w sl, #4
4c4602 strb r0, [r1]
4c4604 beq #0x4c4624
4c4606 cmp.w sl, #7
4c460a strb.w r0, [r4, #0x1a9]
4c460e bne #0x4c4624
4c4610 ldrb.w r0, [r4, #0x1c1]
4c4614 addw r1, r4, #0x1ab
4c4618 cmp r0, #0
4c461a beq.w #0x4c4838
4c4622 b #0x4c462c
4c4624 addw r1, r4, #0x1ab
4c462c movs r0, #0
4c462e movs r6, #0
4c4630 strb r0, [r1]
4c4838 ldrb r0, [r1]
4c483e mov r6, r0
4c4840 cmp r0, #0
4c4842 it ne
4c4844 movs r6, #1
4c4846 ldr.w r1, [r4, #0x1bc]
4c484a cmp r1, #0
4c484c bne.w #0x4c4652
4c4850 b #0x4c4638
4c4632 ldr.w r1, [r4, #0x1bc]
4c4636 cbnz r1, #0x4c4652
4c4638 ldrb.w r2, [r4, #0x1a8]
4c463c ldrb.w r3, [r4, #0x1a9]
4c4640 movw r1, #0x53c
4c4644 str r0, [sp]
4c4646 movt r1, #0x202e
4c464c str r6, [sp, #4]
4c464e bl #0x543574
4c4652 ldrb.w r0, [r4, #0x194]
4c4656 ldrb.w r7, [r4, #0x1a8]
4c465a ldrb.w r3, [r4, #0x1a9]
4c465e cmp r7, r0
4c4660 bne #0x4c4684
4c4662 ldrb.w r0, [r4, #0x195]
4c4666 cmp r3, r0
4c4668 bne #0x4c4684
4c466a ldrb.w r0, [r4, #0x197]
4c466e ldrb.w r1, [r4, #0x1ab]
4c4672 cmp r1, r0
4c4674 bne #0x4c4684
4c4676 ldrb.w r0, [r4, #0x190]
4c467a cmp r0, r6
4c467c bne #0x4c4684
4c4680 b #0x4c46a4
4c4684 ldrb.w r0, [r4, #0x1ab]
4c4688 movw r1, #0x586
4c468e movt r1, #0x202e
4c4694 mov r2, r7
4c4696 str r6, [sp, #4]
4c4698 bl #0x543574
4c469c ldrb.w r7, [r4, #0x194]
4c46a0 ldrb.w r2, [r4, #0x1a8]
4c46a6 ldr.w r0, [r4, #0x1bc]
4c46ae adds r1, r0, #1
4c46b0 cmp.w r0, #0x190
4c46b4 it hi
4c46b6 movs r1, #0
4c46b8 ldrb.w r3, [r4, #0x1a9]
4c46bc cmp r2, r7
4c46be str.w r1, [r4, #0x1bc]
4c46c2 strb.w r6, [r4, #0x190]
4c46c6 bne #0x4c46ee
4c46c8 ldrb.w r0, [r4, #0x195]
4c46cc cmp r3, r0
4c46ce bne #0x4c46ee
4c46d0 ldrb.w r0, [r4, #0x197]
4c46d4 ldrb.w r1, [r4, #0x1ab]
4c46d8 cmp r1, r0
4c46da bne #0x4c46ee
4c46dc ldr.w r1, [r4, #0x198]
4c46e0 ldr.w r0, [r4, #0x1ac]
4c46e4 cmp r0, r1
4c46e6 bne #0x4c46ee
4c46e8 ldrb.w r1, [r4, #0x1b0]
4c46ec cbz r1, #0x4c472e
4c46ee ldrb.w r1, [r4, #0x1b0]
4c46f2 ldrb.w r0, [r4, #0x1ab]
4c46f6 ldr.w r7, [r4, #0x1ac]
4c46fa str r1, [sp, #8]
4c46fc movw r1, #0x5d1
4c4700 str r0, [sp]
4c4702 movt r1, #0x202e
4c4708 str r7, [sp, #4]
4c470a bl #0x543574
4c470e ldrh.w r0, [r4, #0x1a8]
4c4712 ldrb.w r1, [r4, #0x1ab]
4c4716 strh.w r0, [r4, #0x194]
4c471a strb.w r1, [r4, #0x197]
4c471e ldr.w r0, [r4, #0x1ac]
4c4722 ldrb.w r1, [r4, #0x1b0]
4c4726 str.w r0, [r4, #0x198]
4c472a strb.w r1, [r4, #0x19c]
"""


def project(ctrl0, stage, latch, held):
    pz = ctrl0 & 255
    sz = (ctrl0 >> 8) & 255
    w = (ctrl0 >> 24) & 255
    if held:
        sz = 0
    if stage == 2:
        sz = 0
    else:
        pz = 0
        if stage != 4:
            sz = 0
    f = int(w != 0) if stage == 7 and not latch else 0
    if stage != 7 or latch:
        w = 0
    return pz, sz, w, f


def snapshot(old, pz, sz, w, flag, word, again):
    op, os, ow, of, od, oa = old
    three_changed = (op, os, ow) != (pz, sz, w)
    change = three_changed or of != flag
    save = three_changed or od != word or again != 0
    kept = (pz, sz, w, flag, word, again) if save else (op, os, ow, flag, od, oa)
    return change, save, kept


def tick(old):
    return int(old == 0), 0 if old > 400 else old + 1


def fixture():
    ctrl0 = 0x09060504
    assert project(ctrl0, 2, 0, 0) == (4, 0, 0, 0)
    assert project(ctrl0, 4, 0, 0) == (0, 5, 0, 0)
    assert project(ctrl0, 4, 0, 1) == (0, 0, 0, 0)
    assert project(ctrl0, 7, 0, 0) == (0, 0, 9, 1)
    assert project(ctrl0, 7, 1, 0) == (0, 0, 0, 0)
    assert project(ctrl0 & 0x00FFFFFF, 7, 0, 0) == (0, 0, 0, 0)
    a = (0, 0, 9, 0, 0x1234, 0)
    assert snapshot(a, 0, 0, 9, 1, 0x1234, 0) == (True, False, (0, 0, 9, 1, 0x1234, 0))
    assert snapshot(a, 0, 0, 9, 0, 0x1334, 0) == (False, True, (0, 0, 9, 0, 0x1334, 0))
    _, _, b = snapshot(a, 0, 0, 9, 0, 0x1234, 1)
    assert snapshot(b, 0, 0, 9, 0, 0x1234, 1) == (False, True, b)
    assert snapshot(b, 0, 0, 9, 0, 0x1234, 0) == (False, False, b)
    assert tick(400) == (0, 401) and tick(401) == (0, 0)
    hits = []
    count = 0
    for j in range(1, 806):
        keep, count = tick(count)
        if keep:
            hits.append(j)
    assert hits == [1, 403, 805]


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unexpected SHA-256 for unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    m = {}
    for line in OPS.strip().splitlines():
        v, expected = line.split(maxsplit=1)
        va = int(v, 16)
        ofs = va - 0x004C0000 + 0x1E780C
        ins = next(md.disasm(image[ofs:ofs + 4], va, count=1))
        assert ins.mnemonic + " " + ins.op_str == expected, (v, ins.mnemonic, ins.op_str)
        m[va] = ins.op_str
    for (a, b, _), raw, (l, h) in zip(DATA, STRINGS,
                                     ((0x4C4640, 0x4C4646), (0x4C4688, 0x4C468E),
                                      (0x4C46FC, 0x4C4702)), strict=True):
        va = int(m[l].split("#")[1], 0) | (int(m[h].split("#")[1], 0) << 16)
        assert a == va - 0x202E0140 + 0x1FA36C
        assert image[a:b] == raw
    fixture()


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError, ValueError, AssertionError, StopIteration) as error:
        parser.exit(1, f"sensor FIR controller verification failed: {error}\n")
    print("ok: FIR local projection, separate diagnostics/cache update, 402-call counter and labels")


if __name__ == "__main__":
    main()
