#!/usr/bin/env python3
"""Verify sensor event label tables, hybrid tone edges and environment transitions."""
import argparse
import sys
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

sys.dont_write_bytecode = True
from map_firmware import DIGEST, inventory


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def check_transitions():
    # Nominal synthetic thresholds, not the live parameter block.
    def candidate(old, score):
        high = 30 + (2 if old < 3 else -2)
        mid = 20 + (2 if old < 2 else -2)
        low = 10 + (2 if old < 1 else -2)
        return 3 if score > high else 2 if score > mid else int(score > low)

    check([candidate(0, v) for v in (12, 13, 22, 23, 32, 33)] == [0, 1, 1, 2, 2, 3], "strict edges")
    check([candidate(i, 30) for i in range(5)] == [2, 2, 2, 3, 3], "state-dependent thresholds")

    def trace(proposals):
        old = 4
        counts = {}
        result = []
        for new in proposals:
            if old == 4:
                old = new
            elif new != old:
                saved = counts.get((old, new), 0)
                counts = {(old, new): saved + 1}
                if saved + 1 >= 2:
                    old = new
            result.append(old)
        return result

    check(trace([0, 2, 0, 2]) == [0, 0, 0, 2], "match preserves pending count")
    check(trace([0, 2, 1, 2]) == [0, 0, 0, 0], "different transition clears pending count")


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    regions = {name: (a, v) for a, _, name, v in inventory(data)}
    for index, pair in ((0, (0x1c8ea0, 0x20340000)), (2, (0x1e0ca0, 0x20300140)),
                        (4, (0x1e780c, 0x202c0000))):
        check(regions[f"Sensor segment {index}"] == pair, f"sensor segment {index}")

    def offset(va):
        if 0x540000 <= va < 0x557de0:
            return 0x1c8ea0 + va - 0x540000
        if 0x4c0000 <= va < 0x4d2b60:
            return 0x1e780c + va - 0x4c0000
        if 0x20300140 <= va < 0x20306cac:
            return 0x1e0ca0 + va - 0x20300140
        raise ValueError(f"Outside checked sensor ranges: {va:#x}")

    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)

    def ops(site, sequence):
        wanted = sequence.split("; ")
        p = offset(site)
        block = cs.disasm_lite(data[p:p+4*len(wanted)], site, count=len(wanted))
        actual = [f"{op.split('.')[0]} {args}" for _, _, op, args in block]
        check(actual == wanted, f"instructions {site:#x}: {actual}")

    def string(va, name):
        raw = name.encode("ascii") + b"\0"
        p = offset(va)
        check(data[p:p+len(raw)] == raw, f"string {va:#x}")
        return len(raw)

    def labels(table, start, end, prefix, names):
        pos = start
        for n, suffix in enumerate(names.split()):
            va = unpack_from("<I", data, offset(table) + 4*n)[0]
            check(offset(va) == pos, f"{prefix} index {n}")
            pos += string(va, prefix + suffix)
        check(pos == end, f"{prefix} string extent")

    labels(0x20306a78, 0x1e61a8, 0x1e6204, "HOWLING_STATUS_", "INVALID NORMAL HOWLING DUALPEAK")
    labels(0x20306a88, 0x1e6204, 0x1e6294, "NOISE_STATUS_",
           "QUIET_EXTREMELY_ANC QUIET_ANC LOWER_ANC MIDDLE_ANC STRONG_ANC QTY")
    # These separate strings are not entries in the six-pointer noise table.
    separate = b"".join(b"NOISE_STATUS_" + x + b"\0" for x in
                        b"INVALID INDOOR_ANC OUTDOOR_ANC TRANSPORT_ANC PLANE_ANC".split())
    check(data[0x1e6294:0x1e630c] == separate, "separate noise labels")
    labels(0x20306aa0, 0x1e630c, 0x1e63bc, "WIND_STATUS_",
           "INVALID NONE SMALL_TO_NONE SMALL NORMAL_TO_SMALL NORMAL STRONG_TO_NORMAL STRONG")
    labels(0x20306ac0, 0x1e63bc, 0x1e6419, "ENV_NOISE_STATUS_", "SMALL QUIET MIDDLE LARGE")
    for site, reg, address, name in (
        (0x4c8660, "r1", 0x4c86d0, "[%s] noise_db = %d, st->noise_status = %s"),
        (0x4c8662, "r2", 0x4c86fc, "env_noise_detection_process"),
        (0x4c8ed4, "r8", 0x4c97ac, "CHANNEL %d FF TONE STATUS: keep %s"),
        (0x4c8edc, "sb", 0x4c97d0, "CHANNEL %d FB TONE STATUS: keep %s"),
        (0x4c8f2a, "sb", 0x4c97f4, "HYBRID HOWLING STATUS: switch from %s to %s"),
        (0x4c9106, "r1", 0x4c9820, "WIND STATUS: Keep %s"),
        (0x4cc498, "r1", 0x4cc500, "[%s] version: %s"),
        (0x4cc49a, "r2", 0x4cc514, "tone_detection_creat"),
        (0x4cc49c, "r3", 0x4cc52c, "20231115_1"),
    ):
        delta = address - ((site + 4) & ~3)
        kind = f"addw {reg}, pc" if delta > 1020 else f"adr {reg}"
        ops(site, f"{kind}, #{delta:#x}")
        string(address, name)

    ops(0x4c997a, "mov r0, sl; mov r2, r6; mov r3, sb; bl #0x4c8cac")
    ops(0x4c8cc6, "str r3, [sp, #0x28]; str r2, [sp, #0x20]")
    ops(0x4c8fd0, "ldr r8, [sp, #0x20]; ldr sl, [sp, #0x2c]")
    ops(0x4c9064, "ldr r8, [sp, #0x20]; ldr sl, [sp, #0x2c]")
    # Hybrid FF/FB state, edge marker, hold interval and the shared log argument.
    ops(0x4cc4aa, "movs r7, #1; blx r2")
    ops(0x4cc4da, "str r5, [r4, #0x14]; bl #0x543574; movw r0, #0x101; movs r1, #0; strh r0, [r4, #4]")
    ops(0x4cc4f0, "strb r7, [r4, #0x24]; str r1, [r4, #0x28]; mov r0, r4; strb r1, [r4, #0x2c]")
    ops(0x4cca10, "ldrb r2, [r0, #5]; movs r3, #0; cmp r2, #2; strb r3, [r0, #0x2c]; bne #0x4cca40")
    ops(0x4cca1c, "ldrb r2, [r1, #5]; cmp r2, #2; bne #0x4cca40; vldr s0, [r0, #0x10]; vldr s2, [r1, #0x10]")
    ops(0x4cca2a, "vcmp s0, s2; vmrs apsr_nzcv, fpscr; bne #0x4cca40")
    ops(0x4cca34, "ldrb r1, [r0, #0x24]; cmp r1, #1; bne #0x4cca40; ldr r1, [r0, #0x28]; cbz r1, #0x4cca80")
    ops(0x4cca40, "ldrb r1, [r0, #0x24]; cmp r1, #2; bne #0x4cca70")
    ops(0x4cca48, "ldr r2, [r0, #0x14]; ldr r1, [r0, #0x28]; ldr r2, [r2, #0xc]; cmp r1, r2; bhs #0x4cca5c")
    ops(0x4cca52, "adds r1, #1; str r1, [r0, #0x28]; movs r0, #2; bx lr")
    ops(0x4cca5c, "bne #0x4cca70; movs r1, #0; str r1, [r0, #0x28]; movs r1, #1")
    ops(0x4cca64, "strb r1, [r0, #0x24]; strb r1, [r0, #0x2c]; mov r0, r1; bx lr")
    ops(0x4cca70, "movs r1, #1; movs r2, #0; strb r1, [r0, #0x24]; str r2, [r0, #0x28]; mov r0, r1; bx lr")
    ops(0x4cca80, "movs r1, #2; movs r2, #1; strb r1, [r0, #0x24]; strb r2, [r0, #0x2c]; mov r0, r1; bx lr")
    ops(0x4c8ecc, "movw r4, #0x6a78")
    ops(0x4c8ed8, "movt r4, #0x2030")
    ops(0x4c8eec, "ldr r3, [r4, r0, lsl #2]")
    ops(0x4c8efe, "ldr r3, [r4, r0, lsl #2]")
    ops(0x4c8f1a, "movw sl, #0x6a78; add r4, r0, #0x1c; movs r5, #0; movs r6, #1; movt sl, #0x2030")
    ops(0x4c8f4a, "ldr r0, [r8, #0xc8]; ldr r1, [r8, #0xd0]; bl #0x4cca10")
    ops(0x4c8f56, "ldr r1, [r8, #0xc8]; str r0, [r8, #0xc0]; ldrb r1, [r1, #0x2c]; cmp r1, #1; bne #0x4c8f34")
    ops(0x4c8f66, "ldr r2, [sp, #0x28]; adds r1, r2, r7; strb r0, [r1, #0x29]")
    ops(0x4c8f82, "ldr r0, [r8, #0xc0]; mov r1, sb; ldr r2, [sl, r0, lsl #2]; movw r0, #0x1643; mov r3, r2; bl #0x543574")
    ops(0x4c8f96, "ldr r0, [r8, #0xc0]; cmp r0, #2; itt eq; streq r5, [r4, #-0x4]; streq r5, [r4]")
    ops(0x4c90fa, "movw r1, #0x6aa0; movt r1, #0x2030; ldr r2, [r1, r0, lsl #2]")

    # Five retained states, a distinct disabled value and a separate environment result.
    ops(0x4cb648, "movs r0, #3; strd r0, r0, [r4, #0xc]")
    ops(0x4cb9e4, "ldr r0, [r4, #0xc]; cmp r0, #4")
    ops(0x4cba08, "bhi #0x4cbf54; tbh [pc, r0, lsl #1]")
    ops(0x4cc380, "ldr r1, [r4, #0x10]; movs r0, #1; strb r0, [r4, #0x138]; str r1, [r4, #0xc]")
    ops(0x4c9130, "adds r0, #0x2a; mov sl, #0; mov sb, #0; str r0, [sp, #0x24]")
    ops(0x4c9164, "ldr r0, [r4, #0xd0]; ldrb r1, [r0, #4]; cmp r1, #1; bne #0x4c91f8")
    ops(0x4c91a2, "ldr r0, [r4, #0xb8]")
    ops(0x4c91a6, "ldrb r1, [r0, #0x138]; cmp r1, #1; bne #0x4c9200")
    ops(0x4c91ae, "ldr r0, [r0, #0xc]; ldr r1, [sp, #0x24]; movs r2, #1; strb r0, [r1, sb]")
    ops(0x4c91ba, "movw r3, #0x6a88; add r0, r1, sb, lsl #2; add r1, r1, sb, lsl #1; str r2, [r0, #8]")
    ops(0x4c91d4, "ldrb r0, [r0, #0xbc]; ldr r1, [r1, #0xc]; movt r3, #0x2030")
    ops(0x4c91de, "ldr r2, [r3, r0, lsl #2]; ldr r3, [r3, r1, lsl #2]")
    ops(0x4c91f8, "ldr r0, [sp, #0x24]; movs r1, #5; strb r1, [r0, sb]")
    ops(0x4c9238, "ldr r0, [r4, #0xb8]; bl #0x4cc44c")
    ops(0x4cc44c, "ldr r0, [r0, #0x120]; bx lr")
    ops(0x4c9240, "ldr r1, [r4, #0xd4]; ldr r2, [fp, #0x40]")
    ops(0x4c9248, "mov r3, r0; mov r0, r1; mov r1, r3; bl #0x4c84c8")
    ops(0x4c9256, "mov r7, r0; mov r0, r1; bl #0x4c8718")
    ops(0x4c9270, "movw r1, #0x6ac0; movt r1, #0x2030; ldr r3, [r1, r0, lsl #2]; ldr r6, [r1, r7, lsl #2]")
    ops(0x4c929c, "str r7, [r4, #0xd8]; b #0x4c9140")
    ops(0x4c912c, "add r8, r8, #0x10")
    ops(0x4c9140, "strb r7, [r8, sb]")

    # Constructor, 31 non-DC terms at N=256, log-like helper and signed hysteresis.
    ops(0x4c8a04, "ldr r0, [r4, #0x40]; vldr s0, [r4, #0x54]; ldr r2, [r4]; add r1, r8, #0x158; bl #0x4c845c")
    ops(0x4c8492, "vstr s16, [r4, #0x1c]; strd r0, r7, [r4, #0x14]; movs r0, #4; strb r0, [r4, #0xa4]")
    ops(0x4c84a8, "add r1, r4, #0x60; movs r0, #0; movs r2, #0x10; bl #0x541220")
    ops(0x4c84ce, "ldr r0, [r0, #0x18]; mov r2, #0x7d0; mul r2, r0, r2; cmp r2, #0x7d00; blo #0x4c850c")
    ops(0x4c84de, "movw r3, #0x4dd3; movt r3, #0x1062; umull r2, r3, r2, r3")
    ops(0x4c84ea, "mov r2, #-1; mvn r6, #1")
    ops(0x4c84f2, "add r6, r6, r3, lsr #10; add r3, r2, r3, lsr #10; cmp r6, #3; and r2, r3, #3")
    check((256 * 2000 * 0x10624dd3) >> 42 == 32, "exclusive bin limit")
    ops(0x4c8514, "vldr s0, [pc, #0x1b0]; vldr s2, [pc, #0x1b0]; bic r3, r3, #3; sub r6, r1, #0x10")
    check(unpack_from("<2I", data, offset(0x4c86c8)) == (0, 0x28800000), "zero and 2^-46")
    ops(0x4c8528, "vldr s4, [r6, #0x14]; vldr s6, [r6, #0x18]; vmul s4, s4, s2")
    ops(0x4c8534, "adds r5, #4; vadd s0, s4, s0; vmul s4, s6, s2; vldr s6, [r6, #0x1c]")
    ops(0x4c8542, "vadd s0, s4, s0; vmul s4, s6, s2; vldr s6, [r6, #0x20]; vadd s0, s4, s0; vmul s4, s6, s2")
    ops(0x4c8556, "cmp r3, r5; vadd s0, s4, s0; add r6, r6, #0x10; bne #0x4c8528")
    ops(0x4c8562, "adds r3, r5, #1; cbz r2, #0x4c859a; add r1, r1, r3, lsl #2; vldr s2, [pc, #0x160]")
    ops(0x4c856e, "vldr s4, [r1]; cmp r2, #1; vmul s4, s4, s2; vadd s0, s4, s0; beq #0x4c859a")
    ops(0x4c857e, "vldr s4, [r1, #4]; cmp r2, #2; vmul s4, s4, s2; vadd s0, s4, s0; beq #0x4c859a")
    ops(0x4c858e, "vldr s4, [r1, #8]; vmul s2, s4, s2; vadd s0, s2, s0")
    ops(0x4c859a, "vsqrt s0, s0; lsrs r0, r0, #1; vmov s4, r0; vldr s2, [r4, #0x1c]")
    ops(0x4c85a8, "vcvt s4, s4; vmul s2, s2, s4; vdiv s0, s0, s2; bl #0x54f12c")
    ops(0x4c85b8, "ldrd r1, r2, [r4, #8]; vmov s2, #2.000000e+01; ldrb r0, [r4, #0xa4]")
    ops(0x4c85c4, "vmul s0, s0, s2; ldr r3, [r4, #0x10]; vstr s0, [r4, #0xa0]")
    ops(0x4c85ce, "cbz r0, #0x4c85e4; cmp r0, #1; beq #0x4c85f0")
    ops(0x4c85d4, "ldr r6, [r4, #0x14]; cmp r0, #2; ite ne; subne r1, r1, r6; addeq r1, r6; subs r2, r2, r6")
    ops(0x4c85e0, "b #0x4c85f6")
    ops(0x4c85e4, "ldr r6, [r4, #0x14]; add r1, r6; add r2, r6; add r3, r6; b #0x4c85f8")
    ops(0x4c85f0, "ldr r6, [r4, #0x14]; add r1, r6; add r2, r6; subs r3, r3, r6")
    ops(0x4c85f8, "vmov s2, r1; vcvt s2, s2; vcmp s0, s2; vmrs apsr_nzcv, fpscr; ble #0x4c8610; movs r1, #3")
    ops(0x4c8610, "vmov s2, r2; vcvt s2, s2; vcmp s0, s2; vmrs apsr_nzcv, fpscr; ble #0x4c8628; movs r1, #2")
    ops(0x4c8628, "vmov s2, r3; movs r1, #0; vcvt s2, s2; vcmp s0, s2; vmrs apsr_nzcv, fpscr; it gt; movgt r1, #1")
    ops(0x4c8640, "movw r6, #0xbca0; movt r6, #0x2031; strb r1, [r6]")
    ops(0x4c8670, "ldrb r1, [r6]; cmp r0, #4; bne #0x4c8680; mov r0, r1; strb r1, [r4, #0xa4]; b #0x4c86c4")
    ops(0x4c8680, "cmp r1, r0; beq #0x4c86c4; add r5, r4, #0x60; add r0, r5, r0, lsl #4")
    ops(0x4c868c, "movs r2, #0x10; ldr r7, [r0, r1, lsl #2]; movs r0, #0; mov r1, r5; bl #0x541220")
    ops(0x541222, "lsrs lr, r2, #2; beq #0x541256")
    ops(0x541228, "add r3, lr, #-1; cmp r3, #4; add r3, r1, #0x10; bls #0x54126e")
    ops(0x54126e, "mov ip, lr; subs ip, ip, #1; strd r0, r0, [r3, #-0x10]; strd r0, r0, [r3, #-0x8]")
    ops(0x54127c, "add r3, r3, #0x10; bne #0x541270")
    ops(0x4c86a0, "add r0, r5, r0, lsl #4; adds r2, r7, #1; str r2, [r0, r1, lsl #2]")
    ops(0x4c86ae, "add r2, r4, r0, lsl #4; add r3, r5, r0, lsl #4; add r2, r2, r1, lsl #2")
    ops(0x4c86ba, "ldr r3, [r3, r1, lsl #2]; ldr r2, [r2, #0x20]; cmp r3, r2; bge #0x4c8676")
    check_transitions()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("Verified 22 sensor labels, five noise cases, hybrid tone hold and environment hysteresis.")
