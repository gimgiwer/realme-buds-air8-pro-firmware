#!/usr/bin/env python3
"""Verify ordinary packed AEC synthesis against a fixed stock image."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST
from verify_sensor_base10_approximations import rn, word

OPS = """
54d12c mov fp, r0
54d12e ldrd r5, r0, [r0, #0x10]
54d13c str r0, [sp, #0x1c]
54d13e ldr.w r0, [fp, #0x18]
54d144 str r0, [sp, #0x18]
54d14e ldrd r4, r0, [fp, #0x9c]
54d15e str r0, [sp, #0x14]
54d216 str r4, [sp, #0x3c]
54d514 ldr.w r8, [sp, #0x1c]
54d5c6 ldr.w sl, [sp, #0x18]
54dbe2 ldr r4, [sp, #0x14]
54dbf0 bl #0x54c620
54dbf4 cmp.w r8, #1
54dbf8 ble #0x54dcbc
54dcae ldrd sl, r8, [sp, #0x18]
54dcbc lsl.w r7, sl, #2
54dcc0 ldr.w r1, [fp, #0x34]
54dcc4 ldr.w r0, [fp, #0x3c]
54dcc8 mov r2, r7
54dcca bl #0x554ad2
54dcce mov r0, r4
54dcd0 mov r1, r7
54dcd2 bl #0x554acc
54dcd6 ldrd r2, r3, [fp, #0x3c]
54dcda mov r0, sl
54dcdc mov r1, r8
54dcde str r4, [sp]
54dce0 bl #0x54cb90
54dce4 mov r1, r4
54dce6 ldr r4, [sp, #0x3c]
54dce8 ldr.w r0, [fp, #0x98]
54dcec mov r2, r4
54dcee bl #0x54f4e0
554acc movs r2, #0
554ace b.w #0x554b10
54cb9c ldr.w lr, [sp, #0x44]
54cba0 mov sl, r0
54cba2 subs r0, #1
54cba4 add.w r7, lr, r0, lsl #2
54cbb4 sub.w r2, sl, #3
54cbb8 movs r0, #1
54cbba add.w r0, r0, r2, lsr #1
54cbc0 and r2, r0, #3
54cbc4 bic r0, r0, #3
54cbca lsl.w r0, sl, #2
54cbce mov.w ip, #0
54cbd2 mov r5, fp
54cbd4 mov r6, r3
54cbe8 add r0, r8
54cbea add.w r1, fp, r0, lsl #2
54cbee add.w r0, r3, r0, lsl #2
54cbfc vmul.f32 s0, s2, s0
54cc06 vadd.f32 s0, s2, s0
54cc0a add.w ip, ip, #1
54cc12 vstr s0, [r7]
54cc16 add r6, r0
54cc18 cmp ip, r1
54cc1a add r5, r0
54cc20 mul r8, ip, sl
54cc26 add.w r0, fp, r8, lsl #2
54cc2a add.w r1, r3, r8, lsl #2
54cc38 vmul.f32 s0, s2, s0
54cc42 vadd.f32 s0, s2, s0
54cc48 mov.w sb, #1
54cc4c vstr s0, [lr]
54cc5c add.w r1, r5, sl
54cc60 add.w r7, r6, sl
54cc64 vldr s0, [r1, #4]
54cc68 vldr s2, [r7, #4]
54cc70 vldr s4, [r1, #8]
54cc7c vldr s6, [r7, #8]
54cc88 add.w sb, sb, #8
54cc96 add.w sl, sl, #0x20
54cdb6 ldr r1, [sp, #0x1c]
54cdc2 add.w r0, sb, r8
54cdc6 add.w sl, fp, r0, lsl #2
54cdca add.w r2, r3, r0, lsl #2
54cdd0 vldr s0, [sl]
54cdd8 vldr s4, [r2]
54cde4 vldr s2, [r4]
54cdf0 vldr s6, [r7]
54ce32 add.w r1, sb, #2
54cea8 add.w r1, sb, #4
54cf16 b #0x54cbe4
"""

# The real subchain is multiply, old+product, multiply, subtract, store.
# The imaginary subchain forms both products, then their sum, then +old.
# All seven pairs are checked, including the three scalar slots.
ARITHMETIC = (
    (0x54CC74, 0x54CCC6, "+4", "+8"),
    (0x54CCD2, 0x54CD12, "+0xc", "+0x10"),
    (0x54CD1E, 0x54CD62, "+0x14", "+0x18"),
    (0x54CD6E, 0x54CDB2, "+0x1c", "+0x20"),
    (0x54CDE8, 0x54CE2E, "+0", "+4"),
    (0x54CE5C, 0x54CEA4, "+0", "+0xc"),
    (0x54CED2, 0x54CF16, "+0", "+0x14"),
)


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def term(a, b):
    return rn(Fraction(a) * Fraction(b))


def pair(old_r, old_i, ar, ai, br, bi):
    rr, ii, ri, ir = term(ar, br), term(ai, bi), term(ar, bi), term(ai, br)
    return rn(rn(old_r + rr) - ii), rn(rn(ri + ir) + old_i)


def synthesis(x, h, n, p):
    y = [Fraction(0)]*n
    for part in range(p):
        s = part*n
        for k in (0, n-1):
            y[k] = rn(y[k] + term(x[s+k], h[s+k]))
        for k in range(1, n-1, 2):
            y[k:k+2] = pair(*y[k:k+2], *x[s+k:s+k+2], *h[s+k:s+k+2])
    return y


def verify(image):
    require(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)

    def decode(lo, hi):
        p = lo - 0x00540000 + 0x1C8EA0
        return cs.disasm(image[p:p+hi-lo], lo)

    ops = {}
    for lo, hi in (
        (0x54CB90, 0x54CF18), (0x54D120, 0x54DCF2), (0x554ACC, 0x554AD2),
    ):
        ops.update((i.address, i) for i in decode(lo, hi))
    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        item = ops.get(int(p, 16))
        actual = f"{item.mnemonic} {item.op_str}".strip() if item is not None else "not at contiguous start"
        require(actual == expected, f"{p}: expected {expected}, got {actual}")

    order = ("vmul", "vadd", "vmul", "vsub", "vstr", "vmul", "vmul", "vadd", "vadd", "vstr")

    def dst(item):
        x = item.op_str
        return "+" + (x.split("#", 1)[1][:-1] if "#" in x else "0")

    for start, end, dr, di in ARITHMETIC:
        code = [i for p, i in ops.items() if start <= p < end and
                i.mnemonic.split(".")[0] in ("vmul", "vadd", "vsub", "vstr", "vfma", "vfms")]
        require(tuple(i.mnemonic.split(".")[0] for i in code) == order, f"separate arithmetic {start:#x}")
        require((dst(code[4]), dst(code[9])) == (dr, di), f"packed stores {start:#x}")
        require(code[1].op_str == "s0, s2, s0" or code[1].op_str == "s0, s4, s0", f"old-real add {start:#x}")
        require(code[3].op_str == "s0, s0, s2" and code[7].op_str == "s0, s0, s2",
                f"subtract versus imaginary product sum {start:#x}")

    n = 512
    m = 1 + ((n-3) >> 1)
    group, tail = m & ~3, m & 3
    require((m, group, tail) == (255, 252, 3) and [1+group*2+2*k for k in range(tail)] == [505, 507, 509],
            "four-pair groups, three scalar pairs")
    x, h = [0]*(2*n), [0]*(2*n)
    x[0], h[0], x[n-1], h[n-1] = 2, 3, -2, 5
    x[n], h[n], x[2*n-1], h[2*n-1] = -4, Fraction(1,2), 6, Fraction(1,4)
    x[1:3], h[1:3], x[n+1:n+3], h[n+1:n+3] = [1,0], [1,0], [4096,4096], [4096,4096]
    x[509:511], h[509:511] = [1,0], [1,-(1 << 24)]
    x[n+509:n+511], h[n+509:n+511] = [1,1], [1,1 << 24]
    probes = (0,1,2,509,510,511)
    for count, values in (
        (1, (0x40C00000,0x3F800000,0,0x3F800000,0xCB800000,0xC1200000)),
        (2, (0x40800000,0,0x4C000000,0xCB7FFFFE,0,0xC1080000)),
    ):
        y = synthesis(x,h,n,count)
        require(tuple(word(y[k]) for k in probes) == values, f"synthetic {count} partitions")
        require(all(v == 0 for k,v in enumerate(y) if k not in probes), f"other words {count}")
    big = Fraction(1 << 24)
    require(rn(1+rn(big-big)) == rn(rn(-big+big)+1) == 1, "two distinguishable reassociations")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Sensor AEC spectral synthesis verification failed: {error}\n")
    print("ok: packed AEC spectral accumulation and exact finite synthetic rounding")


if __name__ == "__main__":
    main()
