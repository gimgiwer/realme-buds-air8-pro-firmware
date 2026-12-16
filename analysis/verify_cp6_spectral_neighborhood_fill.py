#!/usr/bin/env python3
"""Check finite CP6 spectral-neighborhood detection and its second-pass writes."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x00200B80 - 0x02D13C
OPS = """
206b16 vmov s16, ip
206b1a ldrd r7, r6, [sp, #0x28]
206b1e mov r5, r1
206b20 mov r4, r2
206b22 movs r1, #0
206b24 mov.w r2, #0x3c0
206b28 mov r0, r6
206b2a mov r8, r3
206b2c bl #0x2b028c
206b30 cmp r7, #0x32
206b32 ite ne
206b34 movne.w lr, #6
206b38 moveq.w lr, #0xc
206b3c vldr s13, [pc, #0xc0]
206b40 vmov.f32 s14, #5.000000e-01
206b44 vcvt.f32.s32 s15, s16
206b48 ite ne
206b4a movne r7, #1
206b4c moveq r7, #2
206b4e cmp lr, r8
206b50 vfms.f32 s14, s15, s13
206b54 bge #0x206be2
206b56 movs r1, #0
206b58 sub.w lr, lr, r7
206b5c add.w sb, r8, #-1
206b60 add.w r2, r5, lr, lsl #2
206b64 sub.w r8, r8, r7
206b68 add.w ip, lr, r7, lsl #1
206b6c cmp ip, sb
206b6e it ge
206b70 movge ip, sb
206b72 cmp lr, ip
206b74 mov r3, lr
206b76 add.w sl, r7, lr
206b7a bgt #0x206bea
206b7c mov r0, r2
206b7e b #0x206b84
206b80 cmp ip, r3
206b82 blt #0x206bea
206b84 vldmia r0!, {s15}
206b88 vcmp.f32 s15, #0
206b8c vmrs apsr_nzcv, fpscr
206b90 add.w r3, r3, #1
206b94 beq #0x206b80
206b96 add.w lr, lr, #1
206b9a cmp r8, lr
206b9c add.w r2, r2, #4
206ba0 bne #0x206b68
206ba2 cbz r1, #0x206be2
206ba4 movs r0, #0
206ba6 vmov.f32 s12, #5.000000e-01
206baa vmov.f32 s13, #-5.000000e-01
206bae movw ip, #0x7c4d
206bb2 movw r7, #0x3619
206bb6 subs r6, #4
206bb8 add.w r2, r4, #0x8000
206bbc mla r2, ip, r2, r7
206bc0 uxth r2, r2
206bc2 subs.w r4, r2, #0x8000
206bc6 ite pl
206bc8 vmulpl.f32 s15, s14, s13
206bcc vmulmi.f32 s15, s14, s12
206bd0 ldr r3, [r6, #4]!
206bd4 adds r0, #1
206bd6 add.w r3, r5, r3, lsl #2
206bda cmp r1, r0
206bdc vstr s15, [r3]
206be0 bne #0x206bb8
206bea add.w lr, lr, #1
206bee cmp r8, lr
206bf0 str.w sl, [r6, r1, lsl #2]
206bf4 add.w r2, r2, #4
206bf8 add.w r1, r1, #1
206bfc bne #0x206b68
206bfe b #0x206ba2
"""
SPARSE = {
    220: ((5, 1.25), (14, -0.875), (215, 0.5)),
    240: ((11, 1.25), (22, -0.875), (234, 0.5)),
}
CASES = (
    (220, 49, 0, 1, 214, 107, 20826, "f2f08171238f255943156dbe16bbcc01fa63936565eb9dccee79b0524639401a"),
    (240, 50, 0, 1, 228, 76, 31372, "94f942c773b81d8b6a84ec22d733e5ddd32fa02886bdc7fa8ee92a656ad6cb23"),
    (220, 49, -123, 9, 207, 104, -8564, "c1695bb296d2b281eb43d924737ccb92c2b731465cf422d1c19e100c4cf44b3f"),
    (240, 50, -123, 9, 216, 72, -14483, "8e899ef1192b9eefab27aa1cb5d28552e637d0a2b240e03109c991b719cdd07f"),
)


def require(ok, label):
    if not ok:
        raise ValueError(f"Mismatch: {label}")


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def bits(x):
    return unpack("<I", pack("<f", x))[0]


def replay(samples, selector, state, q, *, eager=False):
    """Apply the direct finite operation to synthetic bins, not to any source formats."""
    first, radius = (12, 2) if selector == 50 else (6, 1)
    out = list(samples)
    centers = []
    m = f32(0.5 - f32(q) / 16)  # Exact dyadic intermediates here: rounds once after subtract.

    def write(center, s):
        t = ((s + 32768) * 31821 + 13849) % 65536 - 32768
        out[center] = f32(m * (0.5 if t < 0 else -0.5))
        return t

    for c in range(first, len(out)):
        if all(v == 0.0 for v in out[c-radius:c+radius+1]):
            centers.append(c)
            if eager:
                state = write(c, state)
    if not eager:
        for c in centers:
            state = write(c, state)
    return centers, out, state


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True
    a, b = 0x206B0C, 0x206C00
    main = {z.address: z for z in md.disasm(data[a - VIEW:b - VIEW], a)}
    require(sum(z.size for z in main.values()) == b-a == 244, "local worker extent")
    for line in OPS.strip().splitlines():
        p, op = line.split(" ", 1)
        z = main[int(p, 16)]
        require(f"{z.mnemonic} {z.op_str}" == op, f"instruction {p}")
    p = 0x200F42
    call = next(md.disasm(data[p - VIEW:p - VIEW + 4], p, count=1), None)
    require(call and (call.mnemonic, call.op_str) == ("bl", "#0x206b0c"), "ordinary direct call")
    z = main[0x206B3C]
    m = z.operands[1].mem
    require(m.base == ARM_REG_PC and (((z.address + 4) & ~3) + m.disp - VIEW) == 0x0331BC
            and unpack_from("<I", data, 0x0331BC)[0] == 0x3D800000, "existing 1/16 word")

    for n, selector, s, q, exact, single, final, digest in CASES:
        x = [-0.0 if i % 7 == 0 else 0.0 for i in range(n)]
        blockers = SPARSE[n] if q == 9 else ()
        for p, v in blockers:
            x[p] = v
        idx, y, state = replay(x, selector, s, q)
        eager, _, _ = replay(x, selector, s, q, eager=True)
        require((len(idx), len(eager), state) == (exact, single, final) and idx[-1] == n-1,
                f"batch/truncated endpoint and eager counterexample N{n} q{q}")
        require(sha256(pack(f"<{n}f", *y)).hexdigest() == digest, f"binary32 output N{n} q{q}")
        require(all(y[p] == x[p] for p, _ in blockers), f"nonzero neighbors N{n}")
    _, z, _ = replay([0.0] * 220, 49, 10499, 8)
    require([bits(v) for v in z[6:10]] == [0x80000000, 0x80000000, 0, 0x80000000],
            "zero state and signed-zero writes")
    print("Verified batch fill, both selector neighborhoods, and four full synthetic CP6 spectra.")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, KeyError) as err:
        parser.exit(2, f"{err}\n")


if __name__ == "__main__":
    main()
