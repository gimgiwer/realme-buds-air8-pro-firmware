#!/usr/bin/env python3
"""Verify local key timer arming, sample/edge decisions and click-group state."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC

XIP = 0x0C018000
DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"

# Pool offset, exact little-endian words, and one direct load site for each word.
POOLS = (
    (0x07E320, (0x200D8620, 0x200D85F8), (0x0C0962EE, 0x0C096304)),
    (0x07E5B8, (0x200D8620, 0x200D8614, 0x200D8600, 0x200D85FC, 0x200D85F4, 0x200D861C),
     (0x0C09632E, 0x0C096338, 0x0C096352, 0x0C096370, 0x0C096402, 0x0C09640E)),
    (0x07E678, (0x200D85FC,), (0x0C096632,)),
    (0x07E7C8, (0x200D8620, 0x200D8614, 0x200D8600, 0x200D85FC, 0x200D85F8, 0x0C096329),
     (0x0C096680, 0x0C096682, 0x0C096692, 0x0C096694, 0x0C0966A8, 0x0C0966AE)),
    (0x07E81C, (0x200D8614,), (0x0C096804,)),
    (0x07E8DC, (0x200D8600, 0x200D85FC, 0x200D8614, 0x0C0967E1, 0x0C09667D, 0x200D85F8,
                0x0C096329, 0x2C1BE714),
     (0x0C096824, 0x0C096826, 0x0C096858, 0x0C09685A, 0x0C096868, 0x0C09686E,
      0x0C0968A6, 0x0C0968D4)),
)
OPS = """
c0962e4 mrs r2, basepri
c0962ee ldr r3, [pc, #0x30]
c0962f2 cbz r1, #0xc0962fa
c0962f8 bx lr
c0962fa movs r1, #1
c0962fe strb r1, [r3]
c096304 ldr r4, [pc, #0x1c]
c096306 ldr r0, [r4]
c096308 bl #0xc094de8
c09630c movs r0, #0x28
c096310 bl #0xc1b5f70
c096314 mov r1, r0
c096316 mov r0, r4
c09631c b.w #0xc094d74
c09632e ldr r3, [pc, #0x288]
c096332 strb r5, [r3]
c096334 bl #0xc1b6290
c096338 ldr r6, [pc, #0x280]
c09633c ldr r3, [r6]
c09633e bics r3, r3, #0xff000000
c096344 bne.w #0xc096546
c096348 ldr.w sb, [sp, #4]
c09634c mov.w r3, #-1
c096352 ldr r5, [pc, #0x26c]
c096354 ldrsh.w r2, [r5]
c096358 ands r3, r2
c09635a uxth r6, r3
c09635c bic.w r2, r0, r2
c096364 cmp r6, #0
c096366 beq.w #0xc0965f0
c096374 asr.w r3, r6, r4
c096378 tst.w r3, #1
c09637c lsl.w r3, fp, r4
c096380 beq #0xc09641e
c096382 ldr.w r2, [sl]
c096386 uxth.w r8, r3
c09638a bic.w r6, r6, r3
c09638e cbz r2, #0xc09639e
c096390 movs r1, #4
c096392 mov r0, r8
c096394 blx r2
c096396 ldrb r3, [r5, #6]
c096398 subs r3, #6
c09639a cmp r3, #1
c09639c bls #0xc096422
c09639e str r7, [r5, #8]
c0963a0 adds r4, #1
c0963a4 bne #0xc096374
c0963ac bls #0xc096432
c0963b0 beq.w #0xc0964f8
c0963b6 beq.w #0xc0964fc
c0963bc strh.w sb, [r5]
c096432 ldrh r3, [r5, #2]
c096434 tst.w sb, r3
c096438 bne #0xc0963ba
c09643c strb r6, [r5, #6]
c09643e strh.w sb, [r5]
c096422 ldr.w r3, [sl]
c096428 beq #0xc09639e
c09642a mov r0, r8
c09642c movs r1, #5
c09642e blx r3
c0964f8 movs r3, #4
c0964fa strb r3, [r5, #6]
c0964fc ldrh r0, [r5, #4]
c0964fe ldrh r3, [r5, #2]
c096500 cbz r0, #0xc096516
c096502 cmp r0, r3
c096504 beq #0xc0965f4
c09650c ldrb r1, [r5, #0x11]
c09650e adds r1, #8
c096510 uxtb r1, r1
c096512 blx r2
c096514 ldrh r3, [r5, #2]
c096516 strh r3, [r5, #4]
c096518 movs r3, #0
c09651a mov r4, r3
c09651c str r7, [r5, #0xc]
c09651e strb r3, [r5, #0x11]
c096520 mov.w r0, #0x190
c096524 bl #0xc1b5f70
c096528 cmp r0, r4
c09652a ldrb r3, [r5, #0x11]
c09652c bhi #0xc096578
c096534 adds r3, #8
c096536 ldrh r0, [r5, #4]
c096538 uxtb r1, r3
c09653a blx r2
c09653c movs r3, #0
c09653e strh r3, [r5, #4]
c096540 strb r3, [r5, #0x11]
c096542 strb r3, [r5, #6]
c096546 bl #0xc0a0114
c09654a ldrb.w r8, [r6]
c096554 bne #0xc096580
c096556 ldrb r3, [r6, #1]
c09655a bne #0xc0965d0
c09655c ldrb r0, [r6, #2]
c096560 beq #0xc0965e0
c096562 movs r0, #1
c096564 cmp r4, #0
c096566 beq #0xc096646
c096568 ldr r2, [r6]
c09656a mvn r3, #1
c096572 mov sb, r0
c096576 b #0xc096352
c096578 cmp r3, #3
c09657a bls.w #0xc0963ba
c09657e b #0xc09652e
c096580 strb r0, [r6, #2]
c096582 cmp r0, #0
c096584 bne #0xc09660e
c096586 mov.w r2, #0x100
c09658a strh r2, [r6]
c096596 mov sb, r0
c096598 str r7, [r6, #4]
c09659c b #0xc096352
c0965d0 ldr r3, [r6, #4]
c0965d2 movs r0, #0x28
c0965d4 subs r4, r7, r3
c0965d6 bl #0xc1b5f70
c0965da cmp r4, r0
c0965dc bhs #0xc096650
c0965de mov r0, r8
c0965e0 ldr r2, [r6]
c0965e2 mov.w r3, #-1
c0965ea mov sb, r0
c0965f4 ldr r3, [sp, #0xc]
c0965f6 cbz r3, #0xc096626
c0965f8 ldrh r3, [r5]
c0965fa ldr r2, [sp, #0xc]
c0965fc orrs r2, r3
c0965fe cmp r0, r2
c096600 bne #0xc096626
c096602 ldrb r3, [r5, #0x11]
c096604 movs r4, #0
c096606 adds r3, #1
c096608 str r7, [r5, #0xc]
c09660a strb r3, [r5, #0x11]
c09660c b #0xc096520
c09660e ldr r3, [r6, #4]
c096610 movs r0, #0x28
c096612 subs r4, r7, r3
c096614 strb r5, [r6, #1]
c096616 bl #0xc1b5f70
c09661a cmp.w r4, r0, lsl #1
c09661e blo #0xc09662c
c096620 movs r0, #1
c096622 strh r5, [r6]
c096624 b #0xc096568
c096626 ldr r3, [r5, #0xc]
c096628 subs r4, r7, r3
c09662a b #0xc096520
c09662c mov r0, r5
c09662e b #0xc0965e0
c096646 strb r4, [r6, #2]
c09664c mov r0, r4
c096650 movs r0, #1
c096652 strb.w r8, [r6, #1]
c096656 strb.w r8, [r6, #2]
c09665e mov r0, r8
c096680 ldr r3, [pc, #0x144]
c096682 ldr r4, [pc, #0x148]
c096684 strb r6, [r3]
c096692 ldr r5, [pc, #0x13c]
c096694 ldr r6, [pc, #0x13c]
c09669c beq #0xc0966ce
c0966a2 movs r1, #0x14
c0966a4 movs r0, #1
c0966a6 blx r3
c0966a8 ldr r3, [pc, #0x12c]
c0966ac ldr r0, [r3]
c0966ae ldr r1, [pc, #0x12c]
c0966b0 bl #0xc094da0
c0966b4 movs r3, #0
c0966b6 strd r3, r3, [r5]
c0966ba strd r3, r3, [r5, #8]
c0966be strd r3, r3, [r4]
c0966c2 str r3, [r5, #0x10]
c0966d4 movs r1, #0x11
c0966d6 movs r0, #1
c0966d8 blx r3
c0966da b #0xc09669e
c096804 ldr r3, [pc, #0x14]
c096824 ldr r3, [pc, #0xb4]
c096826 ldr r5, [pc, #0xb8]
c096828 strd r2, r2, [r3, #4]
c09682c strd r2, r2, [r3, #0xc]
c096830 str r2, [r3]
c09683e cbz r0, #0xc096894
c096858 ldr r7, [pc, #0x88]
c09685a ldr r1, [pc, #0x8c]
c09685e strd r4, r4, [r7]
c096862 bl #0xc0a1984
c096868 ldr r0, [pc, #0x80]
c09686a bl #0xc094cdc
c09686e ldr r5, [pc, #0x80]
c096870 str r0, [r5]
c096896 ldr r3, [pc, #0x4c]
c096898 ldr r1, [pc, #0x4c]
c09689a strd r4, r4, [r3]
c0968a0 bl #0xc0a1984
c0968a6 ldr r0, [pc, #0x4c]
c0968a8 bl #0xc094cdc
c0968ae ldr r5, [pc, #0x40]
c0968b2 str r3, [r5]
c0968d4 ldr r0, [pc, #0x20]
c0968d6 bl #0xc1b60c0
c1b5f72 ldr r0, [pc, #8]
c1b5f78 bx ip
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def sample_window(q, sample, elapsed, t40):
    """Normal timer's selected bit and updated three Q bytes for a provided sample."""
    press, release, saved = q
    if press:
        if sample == 0:
            return 0, (0, 1, 0)
        if elapsed < 2*t40:
            return 0, (1, 0, sample)
        return 1, (0, 0, sample)
    if release:
        return (0, q) if elapsed < t40 else (0, (0, 0, 0))
    return (int(bool(saved and sample)), (0, 0, saved if sample else 0))


def click_group(pending, count, active, prior, released, age, t400):
    """One phase-4 visit with a callback present; age is supplied in integer ticks."""
    events = []
    if not pending or pending != active:
        if pending:
            events.append((pending, 8+count))
        pending, count, age = active, 0, 0
    elif released and (prior | released) == pending:
        count = (count+1) & 255
        age = 0
    if age >= t400 or count > 3:
        events.append((pending, 8+count))
        return 0, 0, 0, events
    return pending, count, 4, events


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def inst(addr):
        off = addr-XIP
        out = next(cs.disasm(data[off:off+4], addr, 1), None)
        require(out is not None, f"decode {addr:#x}")
        return out

    def word(off):
        return unpack_from("<I", data, off)[0]

    for line in OPS.strip().splitlines():
        addr_s, expected = line.split(maxsplit=1)
        item = inst(int(addr_s, 16))
        actual = f"{item.mnemonic} {item.op_str}".strip()
        require(actual == expected, f"{addr_s}: expected {expected}, got {actual}")

    for start, words, loads in POOLS:
        require(len(words) == len(loads), "literal witness count")
        for i, (value, site) in enumerate(zip(words, loads, strict=True)):
            item = inst(site)
            operand = item.operands[-1]
            off = (((site+4) & ~3)+operand.mem.disp)-XIP
            require(item.mnemonic.startswith("ldr") and operand.mem.base == ARM_REG_PC
                    and off == start+4*i and word(off) == value, f"literal {site:#x}")
    require(sum(len(values)*4 for _, values, _ in POOLS) == 96, "exact span size")
    require(word(0x19DF7C) == 0x002B7295, "T(n) veneer")
    require(data.startswith(b'Failed to alloc key debounce timer\x00', 0x1A6714), "known diagnostic")

    # Inject only nominal abstract values, not actual GPIO samples or firmware.
    t40, t400 = 640, 6400
    require(sample_window((1, 0, 1), 1, 2*t40-1, t40) == (0, (1, 0, 1))
            and sample_window((1, 0, 1), 1, 2*t40, t40) == (1, (0, 0, 1)), "press boundary")
    require(sample_window((1, 0, 1), 0, 1, t40) == (0, (0, 1, 0))
            and sample_window((0, 1, 1), 1, t40-1, t40) == (0, (0, 1, 1))
            and sample_window((0, 1, 1), 1, t40, t40) == (0, (0, 0, 0)), "release boundary")
    require(click_group(1, 2, 1, 0, 0, t400-1, t400) == (1, 2, 4, [])
            and click_group(1, 2, 1, 0, 0, t400, t400) == (0, 0, 0, [(1, 10)]), "age boundary")
    require(click_group(1, 3, 1, 1, 1, 70, t400) == (0, 0, 0, [(1, 12)])
            and click_group(1, 2, 2, 2, 2, 70, t400) == (2, 0, 4, [(1, 10)]), "repeat and replace")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as exc:
        parser.exit(1, f"key debounce state verification failed: {exc}\n")
    print("ok: generic key timer latch, edge windows, click-group rules and 96 literal bytes")


if __name__ == "__main__":
    main()
