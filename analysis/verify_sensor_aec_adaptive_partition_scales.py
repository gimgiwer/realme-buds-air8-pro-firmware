#!/usr/bin/env python3
"""Verify the alternate AEC partition update and separate nominal bin normalizer."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST
from verify_sensor_biquad_peak_and_shelves import r_sqrt
from verify_sensor_complex_fft_radix8_butterfly import add, bits, from_bits, mul, rne

OPS = """
54d12c mov fp, r0
54d12e ldrd r5, r0, [r0, #0x10]
54d132 ldr.w r6, [fp, #0x20]
54d136 ldr.w sb, [fp, #0x48]
54d13a mov r8, r2
54d13c str r0, [sp, #0x1c]
54d13e ldr.w r0, [fp, #0x18]
54d142 mov lr, r1
54d144 str r0, [sp, #0x18]
54d5c2 ldrb.w r0, [fp, #4]
54d5c6 ldr.w sl, [sp, #0x18]
54d5ca cbz r0, #0x54d5e2
54d5cc ldr.w r0, [fp, #0x50]
54d5d0 cbz r0, #0x54d5e2
54d5d2 ldr.w r0, [fp, #0x40]
54d5d6 ldr.w r3, [fp, #0x88]
54d5da mov r1, sl
54d5dc mov r2, r8
54d5de bl #0x54c1c4
54c1c4 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
54c1c8 sub sp, #4
54c1ca cmp r2, #1
54c1cc blt.w #0x54c612
54c1d0 mov fp, r3
54c1d2 cmp r1, #2
54c1d4 ble.w #0x54c32c
54c1d8 sub.w ip, r1, #3
54c1dc vmov.f32 s2, #1.000000e+00
54c1e0 movs r7, #1
54c1e2 add.w r4, r7, ip, lsr #1
54c1e6 bic r3, ip, #1
54c1ea vmov.f32 s0, s2
54c1ee add.w lr, r3, #3
54c1f2 and sl, r4, #3
54c1f6 bic r3, r4, #3
54c1fa add.w r8, r0, #0x20
54c1fe lsl.w sb, r1, #2
54c202 movs r5, #0
54c204 str r3, [sp]
54c206 b #0x54c238
54c208 add.w r4, lr, fp
54c20c add.w r4, r0, r4, lsl #2
54c210 mov fp, r3
54c212 vldr s6, [r4]
54c216 add.w r4, r3, r5, lsl #2
54c21a vmul.f32 s6, s6, s6
54c21e adds r5, #1
54c220 vadd.f32 s4, s6, s4
54c224 cmp r5, r2
54c226 vsqrt.f32 s4, s4
54c22a add r8, sb
54c22c vmaxnm.f32 s0, s4, s0
54c230 vstr s4, [r4]
54c234 beq.w #0x54c4a4
54c238 mov r3, fp
54c23a mul fp, r5, r1
54c23e cmp.w ip, #6
54c242 add.w r4, r0, fp, lsl #2
54c246 vldr s4, [r4]
54c24a mov.w r4, #1
54c24e vmul.f32 s4, s4, s4
54c252 vadd.f32 s4, s4, s2
54c256 blo #0x54c2c6
54c258 ldr r7, [sp]
54c25a mov r6, r8
54c25c vldr s6, [r6, #-0x1c]
54c260 vldr s8, [r6, #-0x18]
54c264 vmul.f32 s6, s6, s6
54c268 vldr s10, [r6, #-0x14]
54c26c vmul.f32 s8, s8, s8
54c270 vadd.f32 s4, s6, s4
54c274 vldr s12, [r6, #-0x10]
54c278 vadd.f32 s4, s4, s8
54c27c vmul.f32 s8, s10, s10
54c280 vldr s14, [r6, #-0xc]
54c284 vmul.f32 s10, s12, s12
54c288 vadd.f32 s4, s8, s4
54c28c vldr s6, [r6, #-8]
54c290 vadd.f32 s4, s4, s10
54c294 vmul.f32 s10, s14, s14
54c298 vldr s8, [r6, #-4]
54c29c vmul.f32 s6, s6, s6
54c2a0 vadd.f32 s4, s10, s4
54c2a4 vldr s10, [r6]
54c2a8 vadd.f32 s4, s4, s6
54c2ac vmul.f32 s6, s8, s8
54c2b0 vmul.f32 s8, s10, s10
54c2b4 vadd.f32 s4, s6, s4
54c2b8 adds r4, #8
54c2ba vadd.f32 s4, s4, s8
54c2be subs r7, #4
54c2c0 add.w r6, r6, #0x20
54c2c4 bne #0x54c25c
54c2c6 cmp.w sl, #0
54c2ca beq #0x54c208
54c2cc add r4, fp
54c2ce add.w r4, r0, r4, lsl #2
54c2d2 cmp.w sl, #1
54c2d6 vldr s6, [r4]
54c2da vldr s8, [r4, #4]
54c2de vmul.f32 s6, s6, s6
54c2e2 vmul.f32 s8, s8, s8
54c2e6 vadd.f32 s4, s6, s4
54c2ea vadd.f32 s4, s4, s8
54c2ee beq #0x54c208
54c2f0 vldr s6, [r4, #8]
54c2f4 vldr s8, [r4, #0xc]
54c2f8 vmul.f32 s6, s6, s6
54c2fc vmul.f32 s8, s8, s8
54c300 vadd.f32 s4, s6, s4
54c304 cmp.w sl, #2
54c308 vadd.f32 s4, s4, s8
54c30c beq.w #0x54c208
54c310 vldr s6, [r4, #0x10]
54c314 vldr s8, [r4, #0x14]
54c318 vmul.f32 s6, s6, s6
54c31c vmul.f32 s8, s8, s8
54c320 vadd.f32 s4, s6, s4
54c324 vadd.f32 s4, s4, s8
54c328 b #0x54c208
54c4a4 cmp r2, #1
54c4a6 blt.w #0x54c612
54c4aa vldr s2, [pc, #0x16c]
54c4ae cmp r2, #4
54c4b0 vmul.f32 s2, s0, s2
54c4b4 and r0, r2, #3
54c4b8 bhs #0x54c4c4
54c4ba vmov.f32 s0, #1.000000e+00
54c4be movs r1, #0
54c4c0 b #0x54c520
54c4c2 nop
54c4c4 bic r3, r2, #3
54c4c8 vmov.f32 s0, #1.000000e+00
54c4cc sub.w r7, fp, #0x10
54c4d0 movs r1, #0
54c4d2 nop
54c4d4 vldr s4, [r7, #0x10]
54c4d8 vldr s6, [r7, #0x14]
54c4dc vadd.f32 s4, s4, s2
54c4e0 vadd.f32 s6, s6, s2
54c4e4 vadd.f32 s0, s4, s0
54c4e8 vldr s8, [r7, #0x18]
54c4ec vadd.f32 s0, s6, s0
54c4f0 vadd.f32 s8, s8, s2
54c4f4 vldr s10, [r7, #0x1c]
54c4f8 vadd.f32 s0, s8, s0
54c4fc vadd.f32 s10, s10, s2
54c500 add.w r6, r7, #0x10
54c504 vstr s4, [r7, #0x10]
54c508 vadd.f32 s0, s10, s0
54c50c adds r1, #4
54c50e vstr s6, [r7, #0x14]
54c512 vstr s8, [r7, #0x18]
54c516 cmp r3, r1
54c518 vstr s10, [r7, #0x1c]
54c51c mov r7, r6
54c51e bne #0x54c4d4
54c520 cbz r0, #0x54c55e
54c522 add.w r1, fp, r1, lsl #2
54c526 cmp r0, #1
54c528 vldr s4, [r1]
54c52c vadd.f32 s4, s4, s2
54c530 vadd.f32 s0, s4, s0
54c534 vstr s4, [r1]
54c538 beq #0x54c55e
54c53a vldr s4, [r1, #4]
54c53e cmp r0, #2
54c540 vadd.f32 s4, s4, s2
54c544 vadd.f32 s0, s4, s0
54c548 vstr s4, [r1, #4]
54c54c beq #0x54c55e
54c54e vldr s4, [r1, #8]
54c552 vadd.f32 s2, s4, s2
54c556 vadd.f32 s0, s2, s0
54c55a vstr s2, [r1, #8]
54c55e cmp r2, #1
54c560 blt #0x54c612
54c562 cmp r2, #4
54c564 bhs #0x54c56c
54c566 movs r1, #0
54c568 b #0x54c5d0
54c56a nop
54c56c vmov.f32 s2, #1.000000e+00
54c570 bic r2, r2, #3
54c574 vdiv.f32 s2, s2, s0
54c578 vldr s4, [pc, #0xa0]
54c57c sub.w r3, fp, #0x10
54c580 movs r1, #0
54c582 nop
54c584 vldr s6, [r3, #0x10]
54c588 vldr s8, [r3, #0x14]
54c58c vmul.f32 s6, s6, s4
54c590 vldr s10, [r3, #0x18]
54c594 vldr s12, [r3, #0x1c]
54c598 vmul.f32 s6, s6, s2
54c59c vmul.f32 s8, s8, s4
54c5a0 vstr s6, [r3, #0x10]
54c5a4 add.w r7, r3, #0x10
54c5a8 vmul.f32 s6, s8, s2
54c5ac vmul.f32 s8, s10, s4
54c5b0 vmul.f32 s10, s12, s4
54c5b4 vmul.f32 s8, s8, s2
54c5b8 vmul.f32 s10, s10, s2
54c5bc adds r1, #4
54c5be vstr s6, [r3, #0x14]
54c5c2 vstr s8, [r3, #0x18]
54c5c6 cmp r2, r1
54c5c8 vstr s10, [r3, #0x1c]
54c5cc mov r3, r7
54c5ce bne #0x54c584
54c5d0 cbz r0, #0x54c612
54c5d2 add.w r1, fp, r1, lsl #2
54c5d6 vldr s2, [pc, #0x44]
54c5da vldr s4, [r1]
54c5de cmp r0, #1
54c5e0 vmul.f32 s4, s4, s2
54c5e4 vdiv.f32 s4, s4, s0
54c5e8 vstr s4, [r1]
54c5ec beq #0x54c612
54c5ee vldr s4, [r1, #4]
54c5f2 cmp r0, #2
54c5f4 vmul.f32 s4, s4, s2
54c5f8 vdiv.f32 s4, s4, s0
54c5fc vstr s4, [r1, #4]
54c600 beq #0x54c612
54c602 vldr s4, [r1, #8]
54c606 vmul.f32 s2, s4, s2
54c60a vdiv.f32 s0, s2, s0
54c60e vstr s0, [r1, #8]
54d9a8 bic r6, r6, #3
54d9ac vmov.f32 s2, #2.500000e-01
54d9b0 vldr s0, [pc, #0x38c]
54d9b4 sub.w r2, ip, #0x10
54d9b8 sub.w r7, sb, #0x10
54d9bc rsbs r6, r6, #0
54d9be movs r5, #0
54d9c0 vldr s4, [r2, #0x10]
54d9c4 add.w r3, r7, #0x10
54d9c8 vadd.f32 s4, s4, s0
54d9cc subs r5, #4
54d9ce vdiv.f32 s4, s2, s4
54d9d2 cmp r6, r5
54d9d4 vstr s4, [r7, #0x10]
54d9d8 vldr s4, [r2, #0x14]
54d9dc vadd.f32 s4, s4, s0
54d9e0 vdiv.f32 s4, s2, s4
54d9e4 vstr s4, [r7, #0x14]
54d9e8 vldr s4, [r2, #0x18]
54d9ec vadd.f32 s4, s4, s0
54d9f0 vdiv.f32 s4, s2, s4
54d9f4 vstr s4, [r7, #0x18]
54d9f8 vldr s4, [r2, #0x1c]
54d9fc add.w r2, r2, #0x10
54da00 vadd.f32 s4, s4, s0
54da04 vdiv.f32 s4, s2, s4
54da08 vstr s4, [r7, #0x1c]
54da0c mov r7, r3
54da0e bne #0x54d9c0
"""


def div(a,b):
    return rne(Fraction(a)/Fraction(b))


def norm(row):
    x = 1.0
    for v in row:
        x = add(x,mul(v,v))
    return r_sqrt(x)


def adapt(rows,offset_factor,scale):
    totals = [norm(row) for row in rows]
    pmax = max(1.0,*totals)
    delta = mul(offset_factor,pmax)
    biased = [add(u,delta) for u in totals]
    denominator = 1.0
    for u in biased:
        denominator = add(denominator,u)
    recip = div(1.0,denominator)
    u = [mul(x,scale) for x in biased]
    grouped = len(rows) - len(rows)%4
    result = [mul(x,recip) if i<grouped else div(x,denominator) for i,x in enumerate(u)]
    return totals,biased,delta,denominator,recip,result


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unexpected SHA-256 for unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        p,expected = line.split(maxsplit=1)
        va = int(p,16)
        ofs = va-0x00540000+0x1C8EA0
        ins = next(md.disasm(image[ofs:ofs+4], va, count=1))
        assert (ins.mnemonic + " " + ins.op_str).strip() == expected, (p, ins.mnemonic,ins.op_str)
    offset_bits,scale_bits = unpack_from("<2I",image,0x1D54B8)
    epsilon_bits, = unpack_from("<I",image,0x1D6BE0)
    assert (offset_bits,scale_bits,epsilon_bits) == (0x3DCCCCCD,0x3F7D70A4,0x3A83126F)
    offset,scale,eps = map(from_bits,(offset_bits,scale_bits,epsilon_bits))
    assert bits(div(0.25,add(10.0,eps))) == 0x3CCCC78E

    # Fill just the DC, first complex bin and Nyquist words; the rest are zero.
    simple = (
        (0.,1.25,-0.25,-0.75), (-1.5,-0.5,0.,0.75), (1.5,-1.,-0.75,2.),
        (0.75,1.5,1.,0.5), (-1.75,1.,-1.,-0.75),
    )
    rows = [list(row[:3])+[0.0]*508+[row[3]] for row in simple]
    assert all(len(row)==512 for row in rows)
    # This fixture has exact dyadic squares and sums, unlike the normalization.
    assert [sum(Fraction(x)**2 for x in row)+1 for row in simple] == [
        Fraction(51,16),Fraction(65,16),Fraction(141,16),Fraction(81,16),Fraction(106,16),
    ]
    n,q,delta,d,r,g = adapt(rows,offset,scale)
    assert tuple(map(bits,n)) == (0x3FE48695,0x4000FF02,0x403DFD4E,0x40100000,0x4024BAE7)
    assert tuple(map(bits,(delta,d,r))) == (0x3E97FDD8,0x41613E4A,0x3D917A6E)
    assert tuple(map(bits,g)) == (0x3E15F1A8,0x3E268586,0x3E6B2678,0x3E376758,0x3E4EBA94)
    assert bits(div(mul(q[0],scale),d)) == 0x3E15F1A7
    assert bits(mul(mul(q[-1],scale),r)) == 0x3E4EBA95
    assert tuple(map(bits,adapt([[0.0]*512],offset,scale)[-1])) == (0x3F04C119,)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image",type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError,ValueError,AssertionError,StopIteration) as error:
        parser.exit(1,f"sensor adaptive partition scale verification failed: {error}\n")
    print("ok: gated partition norms, seeded denominator, grouped/tail rounding and nominal epsilon")


if __name__ == "__main__":
    main()
