#!/usr/bin/env python3
"""Verify local Sensor AEC operation order on ordinary synthetic words."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST
from verify_sensor_base10_approximations import rational, rn, word

OPS = """
54d5be bl #0x54f410
54d5c2 ldrb.w r0, [fp, #4]
54d5ca cbz r0, #0x54d5e2
54d80c ldrb.w r0, [fp, #5]
54d812 beq.w #0x54d968
54d96c ldr.w r0, [fp, #0x38]
54d98c ldr.w ip, [fp, #0x44]
54d9c8 vadd.f32 s4, s4, s0
54d9ce vdiv.f32 s4, s2, s4
54d9d4 vstr s4, [r7, #0x10]
54da7e vldr s0, [r0]
54da82 vldr s2, [sb]
54da8a vmul.f32 s0, s2, s0
54da8e vstr s0, [r0]
54dabc vldr s0, [r2, #-0x1c]
54dac0 vldr s2, [r6, #0x14]
54dac6 vmul.f32 s0, s2, s0
54dacc vstr s0, [r2, #-0x1c]
54dad2 vldr s0, [r2, #-0x18]
54dad6 vldr s2, [r6, #0x14]
54dada vmul.f32 s0, s2, s0
54dae2 vstr s0, [r2, #-0x18]
54dbcc add.w r0, r0, r4, lsl #2
54dbde vmul.f32 s0, s2, s0
54dbe2 ldr r4, [sp, #0x14]
54dbe4 vstr s0, [r0]
54dbe8 mov r0, fp
54dbea mov r1, sl
54dbec mov r2, r8
54dbee mov r3, r4
54dbf0 bl #0x54c620
54dbf4 cmp.w r8, #1
54dbf8 ble #0x54dcbc
54dcc0 ldr.w r1, [fp, #0x34]
54dcc4 ldr.w r0, [fp, #0x3c]
54dcca bl #0x554ad2
54dce0 bl #0x54cb90
54df18 ldr.w r2, [fp, #0x38]
54df20 bl #0x54f410
54c632 ldrd ip, r6, [r0, #0x38]
54c636 ldr r2, [r0, #0x40]
54c638 ldr.w r0, [r0, #0x88]
54c63e str r0, [sp, #0x10]
54c640 add.w r0, ip, r1, lsl #2
54c644 subs r7, r5, #3
54c64a add.w r0, r0, r7, lsr #1
54c650 add.w r1, r3, r1, lsl #2
54c654 and fp, r5, #3
54c65a and r1, r0, #3
54c65e bic r0, r0, #3
54c664 lsls r0, r5, #2
54c666 bic sl, r5, #3
54c6b2 add.w sb, sb, #1
54c6c4 add lr, r1
54c6c6 add r4, r1
54c6cc mul r1, sb, r5
54c6d0 vldr s2, [ip]
54c6d4 add.w r0, r6, r1, lsl #2
54c6e0 vmul.f32 s0, s2, s0
54c6e6 vstr s0, [r3]
54c6fc add.w fp, lr, r7
54c700 add.w r5, ip, r7
54c704 vldr s0, [fp, #4]
54c708 vldr s2, [fp, #8]
54c70c vldr s4, [r5, #4]
54c710 vldr s6, [r5, #8]
54c714 vmul.f32 s0, s4, s0
54c718 vmul.f32 s2, s6, s2
54c720 vadd.f32 s0, s2, s0
54c726 vstr s0, [r8, #4]
54c72c vldr s0, [fp, #4]
54c730 vldr s2, [fp, #8]
54c734 vldr s4, [r5, #8]
54c738 vldr s6, [r5, #4]
54c73c vmul.f32 s0, s4, s0
54c740 vmul.f32 s2, s6, s2
54c744 add.w r7, r7, #0x20
54c748 vsub.f32 s0, s0, s2
54c74c vstr s0, [r8, #8]
54c82c add.w r1, ip, r6, lsl #2
54c836 vldr s0, [r0]
54c83a vldr s2, [r0, #4]
54c83e vldr s4, [r1]
54c842 vldr s6, [r5]
54c846 vmul.f32 s0, s4, s0
54c84a vmul.f32 s2, s6, s2
54c852 vadd.f32 s0, s2, s0
54c856 vstr s0, [r7]
54c862 vldr s4, [r5]
54c866 vldr s6, [r1]
54c86a vmul.f32 s0, s4, s0
54c86e vmul.f32 s2, s6, s2
54c874 vsub.f32 s0, s0, s2
54c880 vstr s0, [r0]
54c95e vldr s0, [r0]
54c964 vldr s2, [r0]
54c96a vmul.f32 s0, s2, s0
54c96e vstr s0, [r0]
54c976 ldr r0, [sp, #0x10]
54c97a add.w r0, r0, sb, lsl #2
54c998 vldr s0, [r0]
54c9a4 vmul.f32 s0, s2, s0
54c9ac vstr s0, [r7, #0x10]
54c9b8 vmul.f32 s0, s2, s0
54c9c0 vstr s0, [r7, #0x14]
54c9c8 vmul.f32 s0, s2, s0
54c9d0 vstr s0, [r7, #0x18]
54c9d8 vmul.f32 s0, s2, s0
54c9dc vstr s0, [r7, #0x1c]
54c9e2 bne #0x54c998
54ca2c ldr r0, [sp, #0x3c]
54ca3e vadd.f32 s0, s2, s0
54ca42 vstr s0, [r0]
54ca66 vadd.f32 s0, s2, s0
54ca6e vstr s0, [r6, #4]
54cadc vadd.f32 s0, s2, s0
54cae0 vstr s0, [r6, #0x20]
54cb06 vadd.f32 s0, s2, s0
54cb0e vstr s0, [r1]
54cb18 vadd.f32 s0, s2, s0
54cb1c vstr s0, [r1, #4]
54c69a vadd.f32 s0, s2, s0
54c69e vstr s0, [r0]
54c6b8 vadd.f32 s0, s2, s0
54c6c0 vstr s0, [r0]
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def gradient(er, ei, xr, xi):
    def mul(a, b):
        return rn(Fraction(a) * Fraction(b))

    return rn(mul(er,xr)+mul(ei,xi)), rn(mul(ei,xr)-mul(er,xi))


def update(residual, reference, old, scale):
    n = len(old)
    g = [Fraction(0)]*n
    for k in (0,n-1):
        g[k] = rn(Fraction(residual[k]) * Fraction(reference[k]))
    for k in range(1,n-1,2):
        g[k:k+2] = gradient(*residual[k:k+2], *reference[k:k+2])
    d = [rn(scale*v) for v in g]
    return g, d, [rn(Fraction(o)+v) for o,v in zip(old,d,strict=True)]


def verify(image):
    require(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)

    def decode(lo, hi):
        p = lo - 0x00540000 + 0x1C8EA0
        return cs.disasm(image[p:p+hi-lo], lo)

    ops = {}
    for lo, hi in ((0x54C620,0x54CB90), (0x54D120,0x54DF24)):
        ops.update((i.address,i) for i in decode(lo,hi))
    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        item = ops.get(int(p,16))
        actual = f"{item.mnemonic} {item.op_str}".strip() if item is not None else "not at contiguous start"
        require(actual == expected, f"{p}: expected {expected}, got {actual}")

    require(not any(i.mnemonic.startswith("vf") for p,i in ops.items() if 0x54C620 <= p < 0x54CB90),
            "no fused arithmetic in the ordinary update helper")
    n = 512
    count = 1+((n-3) >> 1)
    pairs = (*range(1,2*(count & ~3),2), *((count & ~3)*2+1+2*j for j in range(count & 3)))
    require(pairs == tuple(range(1,n-1,2)) and (n//4,n%4) == (128,0), "complete ordinary gradient and scale")
    scale = rational(0x3F4CCCCD)
    e,x,w = [0]*n,[0]*n,[0]*n
    e[0],x[0],w[0],e[-1],x[-1],w[-1] = 2,3,1,-2,5,-2
    e[1:3],x[1:3],w[1:3] = [1,1],[1 << 24,1],[1,0]
    e[509:511],x[509:511],w[509:511] = [2,3],[4,5],[1,-2]
    g,d,h = update(e,x,w,scale)
    ids = (0,1,2,509,510,511)
    for result, want in (
        (g, (0x40C00000,0x4B800000,0x4B7FFFFF,0x41B80000,0x40000000,0xC1200000)),
        (d, (0x4099999A,0x4B4CCCCD,0x4B4CCCCC,0x41933333,0x3FCCCCCD,0xC1000000)),
        (h, (0x40B9999A,0x4B4CCCCE,0x4B4CCCCC,0x419B3333,0xBECCCCCC,0xC1200000)),
    ):
        require(tuple(word(result[k]) for k in ids) == want and all(v == 0 for k,v in enumerate(result) if k not in ids),
                "ordinary gradient, increment and final store fixture")
    alt = rn(1+rn(rn(scale*(1 << 24))+rn(scale)))
    require(word(alt) == 0x4B4CCCCF, "one-ULP premature-scaled products")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Sensor AEC weight update verification failed: {error}\n")
    print("ok: prior residual, separate conjugate gradient, scalar scale, then accumulation")


if __name__ == "__main__":
    main()
