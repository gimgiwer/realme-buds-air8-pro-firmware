#!/usr/bin/env python3
"""Verify the nominal 256-point sensor-event FFT plan and ordinary arithmetic."""
from argparse import ArgumentParser
from hashlib import sha256
from math import cos, isclose, pi, sin
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST

DATA = ((0x1F5754, 0x1F575C, "angle-and-phase-zero"),)
OPS = """
4c8814 movs r0, #0x78
4c881e bl #0x54f070
4c8822 lsls r1, r0, #1
4c882c stm r3!, {r1, r2, r5}
4c8a50 ldr r0, [r4, #0x40]
4c8a52 ldr r1, [r1]
4c8a54 bl #0x557818
55781c movs r0, #0xc
557822 mov r1, r5
557828 bl #0x4cdc84
4cdc92 add.w r0, r1, r1, lsl #1
4cdc98 lsls r0, r0, #2
4cdc9c str r1, [r6]
4cdca0 str r0, [r6, #4]
4cdca2 movs r0, #0x80
4cdcaa str r0, [r6, #8]
4cdcc6 add.w r0, fp, #0xc
4cdcca movw r5, #0xc2c
4cdcd4 mov.w r8, #0
4cdcd8 mov.w r7, #-1
4cdcde movt r5, #0x202e
4cdce2 mov.w ip, #0
4cdcfe add.w r3, r5, sb, lsl #2
4cdd02 ldr.w r8, [r3, #4]
4cdd70 add.w ip, ip, #4
4cdd74 cmp.w sl, #1
4cdd78 str.w r8, [r0, #0x14]
4cdd7c beq #0x4cde34
4cdd7e sdiv r3, sl, r8
4cdd82 mul r0, r3, r8
4cdd86 cmp sl, r0
4cdd8a add.w r0, fp, ip, lsl #2
4cdd90 str.w r8, [r0, #8]
4cdd96 sdiv sl, r3, r8
4cdda6 str.w r8, [r0, #0xc]
4cddac sdiv r3, sl, r8
4cddba str.w r8, [r0, #0x10]
4cddc0 sdiv sl, r3, r8
4cddca beq #0x4cdd70
4cde34 mov r0, ip
4cde36 sub.w ip, ip, #1
4cde40 str.w r1, [fp]
4cde44 str.w r0, [fp, #4]
4cde5a ldr r1, [sp, #0x18]
4cde60 add.w r0, r1, r0, lsl #2
4cde64 vcvt.f32.s32 s0, s0
4cde6c vdiv.f32 s20, s18, s0
4cde74 subs r0, #8
4cde76 movs r3, #1
4cde78 movs r2, #0
4cde7a movs r6, #0
4cde7e strd ip, fp, [sp, #8]
4cde84 mla r6, r4, r5, r6
4cde8a ldrd fp, r3, [sp, #0xc]
4cde8e ldr r0, [sp, #8]
4cde90 adds r2, #1
4cde92 cmp r2, r0
4cde94 beq.w #0x4cdcae
4cde98 add.w r0, fp, r2, lsl #2
4cde9c ldr r0, [r0, #8]
4cde9e mul r7, r0, r3
4cdeac subs r5, r0, #1
4cdeae sdiv r4, r1, r7
4cdeb2 cmp r4, #3
4cdebc add.w r7, r0, r6, lsl #2
4cdec0 lsls r0, r4, #2
4cdec2 mov.w sl, #0
4cdecc add sl, r3
4cded2 vmov.f32 s28, s24
4cded6 vcvt.f32.s32 s0, s0
4cdeda mov.w sb, #2
4cdede vmul.f32 s26, s0, s22
4cdee4 vadd.f32 s28, s28, s18
4cdee8 vmul.f32 s0, s26, s28
4cdeec vmul.f32 s0, s0, s20
4cdef4 bl #0x555974
4cdf04 bl #0x54f5b0
4cdf0c bl #0x555fd4
4cdf18 str r0, [r8, #8]!
4cdf1c bl #0x54f5ac
4cdf24 bl #0x555fd4
4cdf28 add.w sb, sb, #2
4cdf2c cmp sb, r4
4cdf2e str.w r0, [r8, #4]
4cdf32 blt #0x4cdee4
4cdf36 add.w fp, fp, #1
4cdf3c add r6, r4
4cdf3e cmp fp, r5
4cdf40 add r7, r0
4cdf42 bne #0x4cdecc
54f5ac b.w #0x552748
54f5b0 b.w #0x552598
5525ec b.w #0x553418
5527ac b.w #0x553ee0
54edde bl #0x4cda28
54ede8 vmov s0, fp
54edf0 vcvt.f32.u32 s0, s0
54ee14 vmul.f32 s2, s2, s0
54ee1c vstr s2, [r2, #0x10]
4cda2c ldr r2, [r0]
4cda46 vdiv.f32 s0, s2, s0
4cda58 vmul.f32 s2, s2, s0
4cda5e vstr s2, [r4]
4cdb14 b.w #0x4cdb18
4cdb1e ldr.w fp, [r0]
4cdb2e ldr r4, [r1, #4]!
4cdb3a ldr.w sl, [r0, #4]
4cdb40 add.w r0, sl, fp, lsl #2
4cdb46 sub.w r8, r0, #4
4cdb4a mov r7, fp
4cdb64 ldr.w r1, [r0, r4, lsl #2]
4cdb68 sdiv r0, fp, r6
4cdb6c subs r3, r1, #1
4cdb6e mls r7, r0, r3, r7
4cdb72 sdiv r6, r6, r1
4cdb76 add.w r5, r8, r7, lsl #2
4cdb7e cmp r1, #4
4cdb82 adds r1, r7, r0
4cdb84 adds r3, r1, r0
4cdb8e cmp r2, #1
4cdb96 mov r1, r6
4cdb98 mov r2, sb
4cdb9a mov r3, sl
4cdba0 bl #0x4cdf74
4cdba4 b #0x4cdb5a
4cdb5a movs r2, #0
4cdb5c movs r0, #1
4cdb5e subs r4, #1
4cdbe4 mov r1, r6
4cdbe6 mov r2, sl
4cdbe8 mov r3, sb
4cdbee bl #0x4cdf74
4cdbf2 b #0x4cdc08
4cdc08 movs r2, #1
4cdc0a movs r0, #0
4cdc0c subs r4, #1
4cdc0e bne #0x4cdb62
4cdc1a eor r0, r0, #1
4cdc20 bne #0x4cdc7e
4cdf7a mul r4, r1, r0
4cdf84 lsl.w r1, r4, #1
4cdfa0 str.w lr, [sp, #0x18]
4cdfbc ldr r0, [sp, #0x68]
4ce064 lsls r1, r5, #2
4ce086 str.w sb, [sp, #4]
4ce09e vldr s0, [lr]
4ce0a2 vldr s2, [r5]
4ce0a6 vldr s4, [sb]
4ce0aa vldr s6, [r7]
4ce0ae vadd.f32 s0, s2, s0
4ce0b2 vadd.f32 s2, s6, s4
4ce0b8 vadd.f32 s4, s2, s0
4ce0bc vsub.f32 s0, s2, s0
4ce0c4 vstr s4, [r8]
4ce0c8 vstr s0, [r1, #-4]
4ce0da vsub.f32 s0, s0, s2
4ce0e2 vstr s0, [r7, #-4]
4ce0f2 vsub.f32 s0, s0, s2
4ce0fa vstr s0, [r7]
4ce244 ldr r0, [sp, #0x68]
4ce3ee cmp r0, #2
4ce3f0 blt.w #0x4ce5f6
4ce468 vldr s0, [sb, #-4]
4ce46c vldr s2, [sb]
4ce470 vldr s4, [r0, #4]
4ce474 vldr s6, [r0, #8]
4ce478 vmul.f32 s8, s4, s0
4ce47c vmul.f32 s10, s6, s2
4ce480 vmul.f32 s0, s6, s0
4ce484 vmul.f32 s2, s2, s4
4ce48c vsub.f32 s0, s0, s2
4ce49c vadd.f32 s4, s10, s8
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def off(v):
        if 0x00540000 <= v < 0x00557DE0:
            return 0x1C8EA0 + v - 0x00540000
        if 0x004C0000 <= v < 0x004D2B60:
            return 0x1E780C + v - 0x004C0000
        raise ValueError(f"unmapped witness {v:#x}")

    def decode(v):
        p = off(v)
        return next(md.disasm(image[p:p+4], v, count=1), None)

    def literal(v, p, x):
        it = decode(v)
        need(it is not None and it.mnemonic == "vldr", f"literal {v:#x}")
        o = it.operands[-1]
        need(o.type == ARM_OP_MEM and o.mem.base == ARM_REG_PC, f"PC literal {v:#x}")
        need(((v+4) & ~3)+o.mem.disp == p, f"literal address {v:#x}")
        need(unpack_from("<I", image, off(p))[0] == x, f"literal value {v:#x}")

    for line in OPS.strip().splitlines():
        p,m,o = line.split(maxsplit=2)
        it = decode(int(p,16))
        need(it is not None and (it.mnemonic,it.op_str) == (m,o), line)
    literal(0x4CDE68,0x4CDF48,0x40C90FDB)
    literal(0x4CDE70,0x4CDF4C,0)
    need(DATA[0][:2] == (off(0x4CDF48),off(0x4CDF4C)+4), "exact new data range")

    # The scoped event length and already annotated candidate order.
    order = unpack_from("<4I",image,0x1FAE58)
    need(order == (4,2,3,5),"factor search order")
    n = 2 * (1 << (120-1).bit_length())
    need(n == 256,"event transform length")
    rem = n
    factors = []
    quotients = [rem]
    while rem > 1:
        need(rem % order[0] == 0,"scoped leading factor")
        factors.append(order[0])
        rem //= order[0]
        quotients.append(rem)
    need(factors == [4,4,4,4] and quotients == [256,64,16,4,1],"nominal factor record")

    rows, occupied = [], set()
    ind = 0
    stride = 1
    for radix in factors[:-1]:
        width = n // (stride * radix)
        rows.append((stride,width,ind,width//2-1))
        for j in range(1,radix):
            row = ind+(j-1)*width
            for k in range(1,width//2):
                occupied.update((row+2*(k-1),row+2*(k-1)+1))
            need(row+width-2 not in occupied and row+width-1 not in occupied,
                 "last two row words not written")
        ind += (radix-1)*width
        stride *= radix
    need(rows == [(1,64,0,31),(4,16,192,7),(16,4,240,1)],"twiddle row descriptors")
    need(ind==252 and len(occupied)==234 and max(occupied)==249,"117 pairs in nine rows")
    fixture = (2-1)*64+2*(16-1)
    need((fixture,fixture+1)==(94,95) and {fixture,fixture+1}<=occupied,"example pair addresses")
    tau = unpack_from("<f",image,0x1F5754)[0]
    theta = f32(f32(f32(2*tau)*16)*f32(1/n))
    need(isclose(theta,pi/4,abs_tol=3e-8),"example binary32 angle")
    need(all(isclose(f32(t),2**-.5,abs_tol=1e-7) for t in (cos(theta),sin(theta))),
         "ideal cosine/sine check")

    cursor, groups = n,n
    stages = []
    for radix in reversed(factors):
        width = n//groups
        groups //= radix
        cursor -= width*(radix-1)
        stages.append((width,groups,cursor-1))
    need(stages == [(1,64,252),(4,16,240),(16,4,192),(64,1,0)],"worker reads factors backwards")
    places = [i*stages[0][1] for i in range(factors[-1])]
    need(places == [0,64,128,192],"separated first butterfly input positions")
    src = [0]*n
    for p,sample in zip(places,(1,2,4,8),strict=True):
        src[p] = sample
    a,b,c,d = (src[p] for p in places)
    even,odd = f32(a+c),f32(b+d)
    need([f32(even+odd),f32(a-c),f32(d-b),f32(even-odd)] == [15,-3,6,-5],
         "first real butterfly")
    need(sum(z-a for a,z,_ in DATA)==8,"new typed bytes only")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError,ValueError) as exc:
        parser.exit(1,f"{exc}\n")
    print("OK: 256-point event FFT plan, real butterfly and 117 generated pairs; 1 span / 8 bytes")


if __name__ == "__main__":
    main()
