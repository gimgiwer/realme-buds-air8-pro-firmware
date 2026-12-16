#!/usr/bin/env python3
"""Check sensor near-speech recurrence, decision, and literal witnesses."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST, inventory


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def examples(retain, fresh):
    def f(x):
        return unpack("<f", pack("<f", x))[0]

    def conjugate_product(a, b):
        ar, ai = a
        br, bi = b
        return f(f(br*ar)+f(bi*ai)), f(f(bi*ar)-f(br*ai))

    def ema(old, value):
        return f(f(old*retain)+f(value*fresh))

    check(conjugate_product((1, 2), (3, 4)) == (11, -2), "product operand order")
    check(ema(10, 0) == 7 and ema(0, 10) == 3, "weights")
    check(ema(7, 10) == f(7.900000095367432), "power persistence")

    def decide(on, env, coherence, score, old):
        p = {0x04: 50, 0x08: 40, 0x0c: 0.25, 0x10: 30, 0x14: 0.5, 0x18: 2, 0x24: 60}
        coh_cut = p[0x0c if env < 2 else 0x14]
        score_cut = p[0x04 if not on else 0x08 if env < 2 else 0x10]
        qualifying = (coherence < coh_cut and score > score_cut) or (on != 0 and score > p[0x24])
        count = old+1 if qualifying else 0
        return count, int(count >= p[0x18])

    for args, result in (
        ((0, 1, 0.1, 50, 1), (0, 0)),
        ((0, 1, 0.1, 51, 1), (2, 1)),
        ((1, 1, 0.25, 41, 1), (0, 0)),
        ((1, 1, 0.20, 41, 1), (2, 1)),
        ((1, 2, 0.25, 31, 1), (2, 1)),
        ((0, 2, 0.25, 31, 1), (0, 0)),
        ((1, 2, 0.5, 60, 1), (0, 0)),
        ((1, 2, 0.5, 61, 1), (2, 1)),
        ((2, 2, 0.5, 61, 2), (3, 1)),
        ((0, 2, 0.5, 61, 1), (0, 0)),
    ):
        check(decide(*args) == result, f"synthetic decision {args}")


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

    ops(0x4c8a2c, "add r0, r8, #0x1dc; str fp, [r4, #0xec]; bl #0x4cb2b4; "
        "ldr r1, [r4]; str r0, [r4, #0xe8]")
    ops(0x4cb2f8, "adds r0, r5, #1; movs r1, #4; blx r2; str r0, [r6, #0x20]; "
        "mov r0, r6; str r4, [r6, #0x28]")
    ops(0x4c930a, "ldr ip, [r5, #0xd4]; ldrd r1, r3, [r4, #0x64]; "
        "ldrd r2, r4, [r4, #0x70]; ldr r0, [r5, #0xe8]; ldrb lr, [fp, #0x4c]; "
        "ldrb ip, [ip, #0xa4]; strd r4, lr, [sp]; str ip, [sp, #8]; bl #0x4cb330")
    ops(0x4c9332, "mov r4, r0; cmp r3, r0; beq #0x4c92ec")
    ops(0x4c92ec, "str r4, [r5, #0xec]")
    ops(0x4cb33c, "mov sl, r0; ldrd fp, r8, [sl, #0x18]; ldr r0, [sp, #0x50]; "
        "ldr lr, [sl, #0x20]; ldr sb, [sl, #0x28]")
    ops(0x4cb368, "vldr s4, [r2, #4]; vldr s6, [r7, #4]; vmul.f32 s4, s4, s0; "
        "vmul.f32 s6, s6, s2; adds r3, #1; vadd.f32 s4, s6, s4; adds r4, r5, #4; vstr s4, [r2, #4]")
    ops(0x4cb386, "vldr s4, [r5, #4]; vldr s6, [r0, #4]; vmul.f32 s4, s4, s0; "
        "vmul.f32 s6, s6, s2; adds r7, #4; vadd.f32 s4, s6, s4; adds r0, #4; vstr s4, [r5, #4]")
    ops(0x4cb3a4, "ldr r6, [sl, #0x14]; cmp r3, r6, lsr #1; blo #0x4cb368")
    ops(0x4cb3b2, "lsrs r3, r6, #1; mov r0, ip; mov r2, lr; str lr, [sp, #4]; bl #0x54f190")
    ops(0x54f192, "vmov.f32 s2, #1.000000e+00; mov r4, #-1; vsub.f32 s2, s2, s0")
    ops(0x54f1d0, "vldr s4, [r5, #4]; vldr s6, [r5, #8]; vldr s8, [r6, #4]; vldr s10, [r6, #8]; "
        "vmul.f32 s4, s8, s4; vmul.f32 s6, s10, s6; adds r4, r2, r3; vldr s8, [r4, #4]; "
        "vadd.f32 s4, s6, s4; vmul.f32 s6, s8, s0; vmul.f32 s4, s4, s2")
    ops(0x54f20c, "vldr s4, [r5, #4]; vldr s6, [r5, #8]; vldr s8, [r6, #4]; vldr s10, [r6, #8]; "
        "vmul.f32 s6, s8, s6; vmul.f32 s4, s10, s4; vldr s8, [r4, #8]; vsub.f32 s4, s6, s4; "
        "vmul.f32 s6, s8, s0; vmul.f32 s4, s4, s2; vadd.f32 s4, s4, s6; vstr s4, [r4, #8]")
    ops(0x54f266, "vstr s0, [r2]")
    ops(0x4cb3c0, "ldrd r0, r1, [sb, #0x1c]")
    ops(0x4cb570, "vldr s4, [r7]; vldr s6, [r6]; vadd.f32 s0, s4, s0; vadd.f32 s2, s6, s2")
    ops(0x4cb5cc, "cmp r0, r1; add r3, r3, #0x10; bls #0x4cb56c; b #0x4cb3d6")
    ops(0x4cb3dc, "vadd.f32 s4, s0, s20; vldr s6, [pc, #0x218]; vdiv.f32 s2, s2, s4")
    ops(0x4cb3f8, "vmov r0, s2; vcvt.f32.u32 s2, s2; bfi r0, r1, #0x17, #9; vmov s4, r0")
    ops(0x4cb428, "vadd.f32 s18, s2, s6")
    ops(0x4cb430, "vmul.f32 s0, s0, s2; bl #0x54f12c; ldrd r0, r1, [sb, #0x1c]")
    ops(0x54f16e, "vadd.f32 s0, s0, s4; vmul.f32 s0, s0, s2; bx lr")
    ops(0x4cb460, "vldr s0, [r7, #8]; vldr s2, [r7, #0xc]; vldr s4, [r5, #4]; vldr s6, [r2, #4]; "
        "vmul.f32 s0, s0, s0; vmul.f32 s2, s2, s2; vmul.f32 s4, s6, s4; vadd.f32 s0, s2, s0; "
        "vadd.f32 s2, s4, s20; adds r3, #1; vdiv.f32 s0, s0, s2")
    ops(0x4cb490, "cmp r3, r1; vsqrt.f32 s0, s0; vadd.f32 s16, s0, s16; bls #0x4cb460")
    ops(0x4cb49c, "subs r0, r1, r0; adds r0, #1; vmov s0, r0; ldr r2, [sp, #0x58]; "
        "vcvt.f32.u32 s0, s0; movs r0, #0x14; vdiv.f32 s0, s16, s0; cmp r2, #2; it lo; "
        "movlo r0, #0xc; add r0, sb; ldr r1, [sp, #0x54]; vstr s0, [sl, #0x24]")
    ops(0x4cb4be, "vldr s2, [r0]; vcmp.f32 s0, s2; vmul.f32 s2, s18, s22; "
        "vmrs apsr_nzcv, fpscr; bge #0x4cb4ee")
    ops(0x4cb4d0, "movs r0, #0x10; cmp r2, #2; it lo; movlo r0, #8; cmp r1, #0; "
        "it eq; moveq r0, #4; add r0, sb; vldr s4, [r0]; vcmp.f32 s2, s4; vmrs apsr_nzcv, fpscr; bgt #0x4cb500")
    ops(0x4cb4ee, "vldr s4, [sb, #0x24]; vcmp.f32 s2, s4; vmrs apsr_nzcv, fpscr; "
        "ble #0x4cb5d8; cmp r1, #0; beq #0x4cb5d8")
    ops(0x4cb500, "ldr r0, [sl, #0x10]; adds r7, r0, #1; str r7, [sl, #0x10]")
    ops(0x4cb5d8, "movs r7, #0; str r7, [sl, #0x10]")
    ops(0x4cb544, "ldr r1, [sb, #0x18]; movs r0, #0; cmp r7, r1; it ge; movge r0, #1")
    ops(0x4cb518, "vmul.f32 s2, s18, s2; vmul.f32 s0, s0, s4; vcvt.s32.f32 s2, s2; vcvt.s32.f32 s0, s0")

    local = (
        (0x4cb34c, 0, 0x3f333333), (0x4cb350, 2, 0x3e99999a),
        (0x4cb3c4, 16, 0), (0x4cb3d6, 20, 0x33d6bf95),
        (0x4cb410, 8, 0x34000000), (0x4cb3e0, 6, 0x3eb444f9),
        (0x4cb418, 8, 0xbfbfbf75), (0x4cb3e8, 8, 0xbfdce9a3),
        (0x4cb3f0, 10, 0xc2f87377), (0x4cb3f4, 22, 0x4040a8c2),
        (0x4cb42c, 2, 0x34800000), (0x4cb510, 2, 0x439683d8),
        (0x4cb514, 4, 0x42c80000),
    )
    shared = (
        (0x54f14e, 6, 0x34000000), (0x54f13a, 4, 0x3eb444f9),
        (0x54f15a, 6, 0xbfbfbf75), (0x54f13e, 6, 0xbfdce9a3),
        (0x54f152, 8, 0xc2f87377), (0x54f16a, 2, 0x3e9a209b),
    )
    for base, witnesses in ((0x4cb5e8, local), (0x54f178, shared)):
        for i, (site, reg, bits) in enumerate(witnesses):
            addr = base+4*i
            ops(site, f"vldr s{reg}, [pc, #{addr-((site+4) & ~3):#x}]")
            check(unpack_from("<I", data, off(addr))[0] == bits, f"word at {addr:#x}")
    examples(*unpack_from("<2f", data, off(0x4cb5e8)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("OK: sensor near-speech accumulation, ANC/environment decision, and 76 bytes of literals")
