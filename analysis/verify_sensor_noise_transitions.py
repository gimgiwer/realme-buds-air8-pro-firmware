#!/usr/bin/env python3
"""Check sensor noise class choices, crossed counters and partial promotion."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST, inventory


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def examples():
    # Synthetic cuts in parameter order; not flash defaults.
    def choose(i, x):
        upper, zero = (38 if i == 4 else 42), (12 if i == 0 else 8)
        one, three = (22 if i == 1 else 18), (32 if i <= 2 else 28)
        return 4 if x > upper else 0 if x < zero else 1 if x < one else 3 if x >= three else 2

    for x, want in ((10, "01111"), (20, "21222"), (30, "22233"), (40, "33334")):
        check("".join(str(choose(i, x)) for i in range(5)) == want, f"score {x}")
    check([choose(1, x) for x in (8, 22, 32, 42, 43)] == [1, 2, 3, 3, 4], "equality")

    def step(i, t, row, limits):
        up = t > i
        lo, hi = (i+1, t+1) if up else (t, i + int(i == t))
        row = [n+1 if lo <= j < hi else 0 for j, n in enumerate(row)]
        if t != i:
            for j in (range(4, -1, -1) if up else range(5)):
                if row[j] >= limits[j] and j != i:
                    kept = [v if (k > j if up else k < j) else 0 for k, v in enumerate(row)]
                    return j, kept
        return i, row

    zeros, ones = [0]*5, [1]*5
    for i in range(5):
        for t in range(5):
            _, row = step(i, t, zeros, [2]*5)
            check([j for j, n in enumerate(row) if n] ==
                  [j for j in range(5) if i < j <= t or t <= j < i or i == t == j], "interval")
            check(step(i, t, zeros, ones)[0] == t, "outermost eligible destination")
    check(step(1, 4, zeros, [1, 1, 1, 2, 3]) == (2, [0, 0, 0, 1, 1]), "upward carry")
    check(step(3, 0, zeros, [3, 2, 1, 1, 1]) == (2, [1, 1, 0, 0, 0]), "downward carry")
    check(step(1, 4, ones, [2]*5) == (4, zeros), "priority on equality")
    check(step(1, 2, zeros, [2, 2, 2, 2, 0]) == (4, zeros), "zero limit outside interval")


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    regions = {name: (a, v) for a, _, name, v in inventory(data)}
    check(regions["Sensor segment 4"] == (0x1e780c, 0x202c0000), "sensor segment 4")
    check(regions["Sensor segment 0"] == (0x1c8ea0, 0x20340000), "sensor segment 0")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)

    def off(v):
        return 0x1e780c + v - 0x4c0000 if v < 0x540000 else 0x1c8ea0 + v - 0x540000

    def ops(site, seq):
        want = seq.split("; ")
        p = off(site)
        block = cs.disasm_lite(data[p:p+4*len(want)], site, count=len(want))
        got = [f"{m.removesuffix('.w')} {q}" for _, _, m, q in block]
        check(got == want, f"{site:#x} {got}")

    ops(0x4cb648, "movs r0, #3; strd r0, r0, [r4, #0xc]; add r0, r4, #0x90; movs r1, #0x64")
    ops(0x4cb876, "mov r3, #0; strb r3, [r4, #0x138]")
    ops(0x4cb9e4, "ldr r0, [r4, #0xc]; cmp r0, #4")
    ops(0x4cb9f0, "vldr s4, [r1, #0xa4]; vldr s6, [r1, #0xa8]; vmul.f32 s0, s4, s0; "
        "vmul.f32 s2, s6, s2; vadd.f32 s16, s2, s0; vstr s16, [r4, #0x114]; "
        "bhi #0x4cbf54; tbh [pc, r0, lsl #1]")
    base = 0x4cba10
    targets = [base+2*v for v in unpack_from("<5H", data, off(base))]
    check(targets == [0x4cba74, 0x4cbef8, 0x4cbf1c, 0x4cbf54, 0x4cbf7c], "dispatch")
    cmp = "; vcmp.f32 s16, s0; vmrs apsr_nzcv, fpscr; "
    for site in targets[:4]:
        ops(site, "vldr s0, [r1, #4]" + cmp + "bgt #0x4cbf8a")
    ops(targets[4], "vldr s0, [r1, #8]" + cmp + "ble #0x4cbf62; movs r2, #4")
    ops(0x4cba84, "vldr s0, [r1, #0x1c]" + cmp + "bge #0x4cbf38; b #0x4cbf72")
    for site in (0x4cbf06, 0x4cbf2a):
        ops(site, "vldr s0, [r1, #0x20]" + cmp + "blt #0x4cbf72")
    ops(0x4cbf14, "vldr s0, [r1, #0x14]; b #0x4cbf3c")
    ops(0x4cbf38, "vldr s0, [r1, #0x18]" + cmp + "blt #0x4cc3f6; vldr s0, [r1, #0x10]; b #0x4cc400")
    ops(0x4cbf62, "vldr s0, [r1, #0x20]" + cmp + "bge #0x4cc3e8; movs r2, #0; "
        "mov ip, r4; str r2, [ip, #0x10]!; b #0x4cbfbc")
    ops(0x4cc3e8, "vldr s0, [r1, #0x18]" + cmp + "bge #0x4cc3fc; movs r2, #1; b #0x4cbf8c")
    ops(0x4cc3fc, "vldr s0, [r1, #0xc]" + cmp + "ite ge; movge r2, #3; movlt r2, #2; b #0x4cbf8c")

    ops(0x4cbf8c, "cmp r2, r0; add ip, r4, #0x10; str r2, [r4, #0x10]; bls #0x4cbfbc; "
        "adds r1, r2, #1; adds r2, r0, #1; mov r0, r1; b #0x4cbfcc")
    ops(0x4cbfbc, "cmp r2, r0; blo #0x4cbfc8; cmp r2, r0; bne #0x4cc184; adds r0, r2, #1; "
        "cmp r2, #0; beq #0x4cc07c; subs r1, r2, #1; and r3, r2, #3")
    ops(0x4cbfee, "str r5, [r7, #0x90]")
    ops(0x4cc040, "mov r1, #0; str r1, [r7, #0x90]")
    ops(0x4cc07e, "cmp r0, r2; bls #0x4cc18e; subs r1, r0, r2")
    ops(0x4cc09c, "add r1, r1, r2, lsl #2; ldr r7, [r1, #0x90]; add r7, r7, #1; str r7, [r1, #0x90]")
    ops(0x4cc126, "ldr r7, [r1, #0x90]; adds r7, #1; str r7, [r1, #0x90]")
    ops(0x4cc174, "cmp r2, r6; add r7, r7, #1; str r7, [r1, #0x9c]; bne #0x4cc118")
    ops(0x4cc18e, "cmp r0, #5; bhs #0x4cc20c")
    ops(0x4cc1a0, "add r3, r1, r0, lsl #2; mov r1, #0; str r1, [r3, #0x90]")
    ops(0x4cc20c, "ldrd r0, r1, [r4, #0xc]; cmp r1, r0; bls #0x4cc2cc")
    ops(0x4cc2cc, "bhs #0x4cc38a")
    for site in (0x4cc214, 0x4cc2ce):
        ops(site, "add r1, r0, r0, lsl #2; ldr r3, [r4, #4]; add r2, r4, r1, lsl #2; add r3, r3, r1, lsl #2")
    for up, start in ((True, 0x4cc222), (False, 0x4cc2dc)):
        for n in range(5):
            j = 4-n if up else n
            site = start+20*n-(10 if not up and n else 0)
            reg = "r2" if n == 4 else "r7"
            seq = f"ldr r1, [r2, #{0x90+4*j:#x}]; ldr {reg}, [r3, #{0x30+4*j:#x}]; cmp r1, {reg}; "
            if not up and not n:
                ops(site, seq + "bge #0x4cc338")
                continue
            miss = site+20 if n < 4 else 0x4cc38a
            ops(site, seq + f"blt #{miss:#x}; movs r6, #{j}; cmp r0, #{j}; str r6, [ip]")
            hit = 0x4cc28a if up else 0x4cc33e
            branch = "beq #0x4cc38a" if up and n == 4 else f"bne #{hit:#x}"
            ops(site + (20 if up and n == 4 else 18), branch)
    ops(0x4cc338, "movs r6, #0; str r6, [ip]")
    ops(0x4cc28a, "add r0, r6, r6, lsl #2; adds r2, r6, #1; add r0, r4, r0, lsl #2; "
        "add r1, r0, #0x90; movs r0, #0; bl #0x541220")
    ops(0x4cc2ba, "adds r7, r2, #1; add r0, r0, r7, lsl #2; add r1, r1, r7, lsl #2; "
        "rsb r2, r2, #4; b #0x4cc372")
    ops(0x4cc33e, "add r0, r6, r6, lsl #2; rsb r2, r6, #5; add r0, r4, r0, lsl #2; "
        "add r0, r0, r6, lsl #2; add r1, r0, #0x90; movs r0, #0; bl #0x541220")
    ops(0x4cc358, "ldr r2, [r4, #0x10]; cbz r2, #0x4cc376")
    ops(0x4cc36a, "add r0, r1, r0, lsl #2; add r1, r1, r3, lsl #2; bl #0x541128")
    ops(0x54118e, "ldr r3, [r0]; subs r2, #1; str r3, [r1]")
    ops(0x54125c, "subs r2, #1; str r0, [r1]")
    ops(0x4cc380, "ldr r1, [r4, #0x10]; movs r0, #1; strb r0, [r4, #0x138]; str r1, [r4, #0xc]")

    for site, reg, address, bits in (
        (0x4cbb98, 4, 0x4cbf50, 0x34000000), (0x4cbbd8, 21, 0x4cbfa0, 0x3d62190f),
        (0x4cbbe0, 21, 0x4cbfa4, 0xbfbfbf75), (0x4cbbec, 21, 0x4cbfa8, 0xc2f87377),
        (0x4cbbf4, 21, 0x4cbfac, 0xbe7fe88d), (0x4cbc08, 19, 0x4cbfb0, 0x3f7fff79),
        (0x4cbc0c, 21, 0x4cbfb4, 0xbf317218), (0x4cbc1c, 19, 0x4cbfb8, 0xbf13c468),
        (0x4cc390, 0, 0x4cc434, 0x461c4000),
    ):
        ops(site, f"vldr s{reg}, [pc, #{address-((site+4) & ~3):#x}]")
        check(unpack_from("<I", data, off(address))[0] == bits, f"literal {address:#x}")
    for site, reg, address, text in (
        (0x4cc376, 1, 0x4cc410, b"[%s]...\0"),
        (0x4cc378, 2, 0x4cc418, b"assist_noise_status_change\0"),
        (0x4cc394, 1, 0x4cc438, b"sum_energy = %de-4\0"),
    ):
        ops(site, f"adr r{reg}, #{address-((site+4) & ~3):#x}")
        check(data[off(address):off(address)+len(text)] == text, f"diagnostic {address:#x}")
    ops(0x4cc38a, "ldr r0, [r4, #4]; ldr r0, [r0]; cbz r0, #0x4cc3d4")
    ops(0x4cc396, "vmul.f32 s0, s16, s0; movs r0, #0x42; vcvt.s32.f32 s0, s0; vmov r2, s0")
    examples()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("OK: five sensor noise rows, directional counters, carry and six local data spans")
