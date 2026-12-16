#!/usr/bin/env python3
"""Verify local playback/call interval counters, not a report or firmware execution."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000

POOLS = (
    (0x06D9D8, (0x200C831C, 0x200D2F14, 0x200D2F10), (0x0C085992, 0x0C085994, 0x0C085996)),
    (0x06DA5C, (0x200D2F14, 0x200C831C, 0x200D2F10), (0x0C0859EE, 0x0C0859F0, 0x0C085A4C)),
    (0x06DB00, (0x200D2F10, 0x0001D4C0, 0x200D2F14, 0x200C831C),
     (0x0C085A7A, 0x0C085A80, 0x0C085A8C, 0x0C085AA2)),
    (0x06DB68, (0x200C8334, 0x200D398C, 0x200D3988), (0x0C085B36, 0x0C085B38, 0x0C085B3A)),
    (0x06DBD8, (0x200D398C, 0x200C8334, 0x200D3988), (0x0C085B7E, 0x0C085B80, 0x0C085BBC)),
    (0x06DC6C, (0x200D3988, 0x200D398C, 0x200C8334), (0x0C085BFE, 0x0C085C08, 0x0C085C0A)),
)
CALLS = (
    (0x0C1A88AE, 0x0C08598C), (0x0C102F7A, 0x0C085A68), (0x0C1A8C5A, 0x0C0859E4),
    (0x0C1A9790, 0x0C085B30), (0x0C100CFE, 0x0C085BE4), (0x0C100F0C, 0x0C085BE4), (0x0C1A938A, 0x0C085B74),
)


def need(ok, what):
    if not ok:
        raise ValueError(what)


def tier(delta, playback):
    upper = (15000, 30000, 60000, 120000) if playback else (15000, 30000)
    return sum(delta > edge for edge in upper)


def local_run(start, visits, end, playback):
    """Use only the checked bookkeeping at ordinary eligible observations."""
    work = bytearray(28)
    previous = 0
    last = 255

    def increment(off):
        n = (unpack_from("<H", work, off)[0] + 1) & 0xFFFF
        work[off:off+2] = n.to_bytes(2, "little")

    work[:4] = start.to_bytes(4, "little")
    sequence = []
    for now in visits:
        if previous:
            last = tier((now - previous) & 0xFFFFFFFF, playback)
            increment(12 + 2 * last)
        else:
            last = 255
        sequence.append(last)
        previous = now
    elapsed = (end - unpack_from("<I", work)[0]) & 0xFFFFFFFF
    work[:4] = elapsed.to_bytes(4, "little")
    if last != 255:
        increment(12 + 2 * last)
    elif previous:
        increment(20 if playback else 16)
    return sequence, unpack_from("<5H" if playback else "<3H", work, 12), elapsed


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def ops(pc, *expected):
        off = pc-XIP
        insns = list(cs.disasm(d[off:off+4*len(expected)], pc, count=len(expected)))
        need(len(insns) == len(expected), f"instruction count {pc:#x}")
        for i, exp in zip(insns, expected, strict=True):
            need(f"{i.mnemonic} {i.op_str}" == exp, f"{i.address:#x}: {exp}")

    for off, words, sites in POOLS:
        need(unpack_from(f"<{len(words)}I", d, off) == words, f"exact pool {off:#x}")
        for k, site in enumerate(sites):
            pc = site-XIP
            i = next(cs.disasm(d[pc:pc+4], site, count=1), None)
            need(i is not None and i.mnemonic == "ldr", f"word load {site:#x}")
            op = i.operands[1]
            need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC-relative load {site:#x}")
            need(((site+4) & ~3) + op.mem.disp - XIP == off+4*k, f"word offset {site:#x}")
    need(4*sum(len(w) for _, w, _ in POOLS) == 76, "new operand byte total")

    for site, dest in CALLS:
        ops(site, f"bl #{dest:#x}")
    ops(0x0C08598C, "movs r3, #0", "movs r1, #0xff", "push {r4, lr}")
    ops(0x0C085B30, "movs r3, #0", "movs r1, #0xff", "push {r4, lr}")
    for pc in (0x0C085998, 0x0C085B3C):
        ops(pc, "strd r3, r3, [r4]", "strd r3, r3, [r4, #8]", "strd r3, r3, [r4, #0x10]",
            "str r3, [r4, #0x18]", "str r3, [r0]", "strb r1, [r2]",
            "bl #0xc1b6290", "bl #0xc1b63b0", "str r0, [r4]")
    for pc, dest in ((0x0C1B6292, 0x002B6F95), (0x0C1B63B2, 0x002B7345)):
        ops(pc, "ldr r0, [pc, #8]", "mov ip, r0", "pop {r0}", "bx ip")
        need(unpack_from("<I", d, ((pc+4)&~3)+8-XIP)[0] == dest, "timer Thumb pointer")

    ops(0x0C085A6A, "bl #0xc077c70", "cbnz r0, #0xc085a72", "pop {r4, pc}")
    ops(0x0C085BE6, "bl #0xc077c70", "cbnz r0, #0xc085bee", "pop {r4, pc}")
    ops(0x0C085BEE, "bl #0xc077df4", "cmp r0, #0", "beq #0xc085bec")
    for pc in (0x0C085A72, 0x0C085BF6):
        ops(pc, "bl #0xc1b6290", "bl #0xc1b63b0")
    ops(0x0C085A7C, "ldr r3, [r1]", "cbz r3, #0xc085a9c", "ldr r2, [pc, #0x80]",
        "subs r3, r0, r3", "cmp r3, r2", "bls #0xc085ad0", "movs r3, #4", "mov ip, r3")
    ops(0x0C085A8E, "adds r3, #4", "add.w r3, r4, r3, lsl #1", "ldrh r2, [r3, #4]", "adds r2, #1",
        "strh r2, [r3, #4]", "b #0xc085aa2", "mov.w ip, #0xff", "ldr r4, [pc, #0x64]",
        "ldr r3, [pc, #0x68]", "str r0, [r1]", "strb.w ip, [r3]")
    ops(0x0C085AD0, "movw r2, #0x3a98", "cmp r3, r2", "bls #0xc085aee", "movw r2, #0xea60",
        "cmp r3, r2", "bhi #0xc085af4", "movw r2, #0x7530", "cmp r3, r2", "bls #0xc085afa",
        "movs r3, #2", "mov ip, r3", "b #0xc085a8c", "movs r3, #0", "mov ip, r3",
        "b #0xc085a8c", "movs r3, #3", "mov ip, r3", "b #0xc085a8c", "movs r3, #1", "mov ip, r3",
        "b #0xc085a8c")

    ops(0x0C085C00, "ldr r3, [r2]", "cbnz r3, #0xc085c24", "mov.w ip, #0xff", "ldr r4, [pc, #0x64]",
        "ldr r3, [pc, #0x68]", "str r0, [r2]", "strb.w ip, [r3]")
    ops(0x0C085C24, "movw r1, #0x3a98", "subs r3, r0, r3", "cmp r3, r1", "bls #0xc085c48",
        "movw r1, #0x7530", "cmp r3, r1", "bhi #0xc085c64", "movs r3, #1", "mov ip, r3", "b #0xc085c4c")
    ops(0x0C085C48, "movs r3, #0", "mov ip, r3", "ldr r4, [pc, #0x20]", "adds r3, #4",
        "add.w r3, r4, r3, lsl #1", "ldrh r1, [r3, #4]", "adds r1, #1", "strh r1, [r3, #4]", "b #0xc085c0a")
    ops(0x0C085C64, "movs r3, #2", "mov ip, r3", "b #0xc085c4c")

    for pc in (0x0C0859E6, 0x0C085B76):
        ops(pc, "bl #0xc1b6290", "bl #0xc1b63b0")
    ops(0x0C0859F2, "ldr r1, [r3]", "ldrb r2, [r2]", "subs r0, r0, r1", "cmp r2, #0xff",
        "str r0, [r3]", "beq #0xc085a4c", "adds r2, #4", "add.w r2, r3, r2, lsl #1", "ldrh r1, [r2, #4]",
        "adds r1, #1", "strh r1, [r2, #4]", "movw r2, #0xbb8", "cmp r0, r2", "bls #0xc085a4a")
    ops(0x0C085A4C, "ldr r2, [pc, #0x14]", "ldr r2, [r2]", "cmp r2, #0", "beq #0xc085a0a",
        "ldrh r2, [r3, #0x14]", "adds r2, #1", "strh r2, [r3, #0x14]", "b #0xc085a0a")
    ops(0x0C085B82, "ldr r1, [r2]", "ldrb r3, [r3]", "subs r0, r0, r1", "cmp r3, #0xff",
        "str r0, [r2]", "beq #0xc085bbc", "adds r3, #4", "add.w r3, r2, r3, lsl #1", "ldrh r1, [r3, #4]",
        "adds r1, #1", "strh r1, [r3, #4]", "movw r3, #0xbb8", "cmp r0, r3", "bls #0xc085bba")
    ops(0x0C085BBC, "ldr r3, [pc, #0x20]", "ldr r3, [r3]", "cmp r3, #0", "beq #0xc085b9a",
        "ldrh r3, [r2, #0x10]", "adds r3, #1", "strh r3, [r2, #0x10]", "b #0xc085b9a")

    for playback, boundaries in ((True, (15000, 30000, 60000, 120000)), (False, (15000, 30000))):
        for i, edge in enumerate(boundaries):
            need((tier(edge, playback), tier(edge+1, playback)) == (i, i+1), "inclusive upper tier edges")
        zeros = (0,) * (len(boundaries)+1)
        alias = (20 if playback else 16)
        need(alias == 12+2*len(boundaries), "teardown fallback aliases highest tier")
        need(local_run(1000, (2000,), 2500, playback) == ([255], (*zeros[:-1], 1), 1500),
             "unset visit increments highest tier even with short finish")
        need(local_run(1000, (), 2500, playback) == ([], zeros, 1500), "no visit before finish")
    need(local_run(1000, (2000, 17000, 47001), 50000, True) == ([255, 0, 2], (1, 0, 2, 0, 0), 49000),
         "playback increments last tier again on finish")
    need(local_run(1000, (2000, 17001, 47002), 50000, False) == ([255, 1, 2], (0, 1, 2), 49000),
         "call increments last tier again on finish")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print("local playback/call interval counters and closing updates, 76 operand bytes: OK")


if __name__ == "__main__":
    main()
