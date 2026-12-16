#!/usr/bin/env python3
"""Check CP6 overlap index geometry using synthetic effective coefficients only."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack

import verify_cp6_generated_rotation_replay as g
import verify_cp6_r120_joined_transform as core
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

OPS = """
002064ea cmp r4, #0xdc
002064ec beq.w #0x206760
002064f0 cmp r4, #0xf0
002064f2 beq #0x2064fa
002064fa mov r0, r6
002064fc mov r1, sb
002064fe mov ip, sl
00206500 mov r7, sl
00206502 mov r5, sb
00206504 mov r4, r6
00206508 add.w lr, r8, #0x680
00206510 add.w fp, r6, #0xf0
00206514 ldr.w r2, [lr, #0xc]
00206518 vldr s14, [r4, #0x2d0]
0020651e vldr s15, [r5]
00206526 vfma.f32 s15, s14, s13
0020652a vstr s15, [r7]
00206562 ldr r2, [lr], #-0x10
00206566 vldr s14, [r4, #0x2dc]
0020656c vldr s15, [r5, #0xc]
00206574 vfma.f32 s15, s14, s13
00206578 adds r4, #0x10
0020657a cmp fp, r4
0020657c add.w r7, r7, #0x10
00206580 add.w r5, r5, #0x10
00206584 vstr s15, [r7, #-4]
00206588 bne #0x206514
0020658a mov r7, sb
0020658c mov r4, r6
0020658e mov r5, sl
00206590 add.w lr, r8, #0x590
00206594 sub.w sl, r6, #0x1e0
00206598 ldr.w r2, [lr, #0xc]
0020659c vldr s14, [r4, #0x3bc]
002065a2 vldr s15, [r7, #0xf0]
002065aa vfms.f32 s15, s14, s13
002065ae vstr s15, [r5, #0xf0]
002065e6 ldr r2, [lr], #-0x10
002065ea vldr s14, [r4, #0x3b0]
002065f0 vldr s15, [r7, #0xfc]
002065f8 vfms.f32 s15, s14, s13
002065fc subs r4, #0x10
002065fe cmp sl, r4
00206600 add.w r5, r5, #0x10
00206604 add.w r7, r7, #0x10
00206608 vstr s15, [r5, #0xec]
0020660c bne #0x206598
0020660e mov r2, r8
00206610 mov r7, r8
00206612 mov r4, r6
00206614 sub.w lr, r6, #0xf0
00206618 ldr.w r5, [r7, #0x3bc]
0020661c vldr s14, [r4, #0x1dc]
00206626 vnmul.f32 s15, s14, s15
0020662a vstr s15, [ip, #0x2d0]
0020665a ldr.w r5, [r7, #0x3b0]
0020665e vldr s14, [r4, #0x1d0]
00206668 vnmul.f32 s15, s14, s15
0020666c subs r4, #0x10
0020666e cmp lr, r4
00206670 add.w ip, ip, #0x10
00206674 sub.w r7, r7, #0x10
00206678 vstr s15, [ip, #0x2cc]
0020667c bne #0x206618
0020667e mov r4, r8
00206680 sub.w r7, r8, #0xf0
00206684 ldr.w r5, [r4, #0x2cc]
00206688 vldr s14, [r6, #0xec]
00206692 vnmul.f32 s15, s14, s15
00206696 vstr s15, [sb]
002066c6 ldr.w r5, [r4, #0x2c0]
002066ca vldr s14, [r6, #0xe0]
002066d4 vnmul.f32 s15, s14, s15
002066d8 subs r4, #0x10
002066da cmp r7, r4
002066dc add.w sb, sb, #0x10
002066e0 sub.w r6, r6, #0x10
002066e4 vstr s15, [sb, #-4]
002066e8 bne #0x206684
002066ea sub.w r8, r8, #0x1e0
002066ee ldr.w r4, [r2, #0x1dc]
002066f2 vldr s14, [r0]
002066fc vnmul.f32 s15, s14, s15
00206700 vstr s15, [r1, #0xf0]
00206730 ldr.w r4, [r2, #0x1d0]
00206734 vldr s14, [r0, #0xc]
0020673e vnmul.f32 s15, s14, s15
00206742 subs r2, #0x10
00206744 cmp r8, r2
00206746 add.w r1, r1, #0x10
0020674a add.w r0, r0, #0x10
0020674e vstr s15, [r1, #0xec]
00206752 bne #0x2066ee
00206760 mov r0, r6
00206762 mov r1, sb
00206764 mov ip, sl
00206766 mov r7, sl
00206768 mov r5, sb
0020676a mov r4, r6
0020676e addw lr, r8, #0x5f4
00206776 add.w fp, r6, #0xd0
0020677a ldr.w r2, [lr, #0xc]
0020677e vldr s14, [r4, #0x294]
00206784 vldr s15, [r5]
0020678c vfma.f32 s15, s14, s13
00206790 vstr s15, [r7]
002067c8 ldr r2, [lr], #-0x10
002067cc vldr s14, [r4, #0x2a0]
002067d2 vldr s15, [r5, #0xc]
002067da vfma.f32 s15, s14, s13
002067de adds r4, #0x10
002067e0 cmp fp, r4
002067e2 add.w r7, r7, #0x10
002067e6 add.w r5, r5, #0x10
002067ea vstr s15, [r7, #-4]
002067ee bne #0x20677a
002067f0 ldr.w r2, [r8, #0x530]
002067f4 vldr s14, [r6, #0x364]
002067fa vldr s15, [sb, #0xd0]
00206802 vfma.f32 s15, s14, s13
00206806 vstr s15, [sl, #0xd0]
0020680a sub.w r7, r6, #0x1b0
00206810 ldr.w r7, [r8, #0x52c]
00206814 vldr s14, [r6, #0x368]
0020681c vldr s15, [sb, #0xd4]
00206824 vfma.f32 s15, s14, s13
00206828 vstr s15, [sl, #0xd4]
0020682c ldr.w r7, [r8, #0x528]
00206830 vldr s14, [r6, #0x36c]
00206838 vldr s15, [sb, #0xd8]
00206840 vfma.f32 s15, s14, s13
00206844 mov r5, sl
00206846 mov r4, sb
00206848 mov r2, r6
0020684a vstr s15, [sl, #0xd8]
0020684e add.w lr, r8, #0x518
00206852 ldr.w r7, [lr, #0xc]
00206856 vldr s14, [r2, #0x36c]
0020685e vldr s15, [r4, #0xdc]
00206866 vfms.f32 s15, s14, s13
0020686a vstr s15, [r5, #0xdc]
002068a6 ldr fp, [lr], #-0x10
002068aa vldr s14, [r2, #0x360]
002068b2 vldr s15, [r4, #0xe8]
002068ba vfms.f32 s15, s14, s13
002068be ldr r7, [sp, #4]
002068c0 subs r2, #0x10
002068c2 cmp r7, r2
002068c4 add.w r5, r5, #0x10
002068c8 add.w r4, r4, #0x10
002068cc vstr s15, [r5, #0xd8]
002068d0 bne #0x206852
002068d2 ldr.w r2, [r8, #0x374]
002068d6 vldr s14, [r6, #0x1bc]
002068dc vldr s15, [sb, #0x28c]
002068e4 vfms.f32 s15, s14, s13
002068e8 vstr s15, [sl, #0x28c]
002068ec ldr.w r5, [r8, #0x370]
002068f0 vldr s14, [r6, #0x1b8]
002068f6 vldr s15, [sb, #0x290]
002068fe vfms.f32 s15, s14, s13
00206902 mov r2, r8
00206904 mov lr, r8
00206906 mov r4, r6
00206908 vstr s15, [sl, #0x290]
0020690c sub.w r7, r6, #0xd0
00206910 ldr.w r5, [lr, #0x36c]
00206914 vldr s14, [r4, #0x1b4]
0020691e vnmul.f32 s15, s14, s15
00206922 vstr s15, [ip, #0x294]
00206952 ldr.w r5, [lr, #0x360]
00206956 vldr s14, [r4, #0x1a8]
00206960 vnmul.f32 s15, s14, s15
00206964 subs r4, #0x10
00206966 cmp r7, r4
00206968 add.w ip, ip, #0x10
0020696c sub.w lr, lr, #0x10
00206970 vstr s15, [ip, #0x290]
00206974 bne #0x206910
00206976 ldr.w r4, [r8, #0x29c]
0020697a vldr s14, [r6, #0xe4]
00206984 vnmul.f32 s15, s14, s15
00206988 vstr s15, [sl, #0x364]
0020698c ldr.w r7, [r8, #0x298]
00206990 vldr s14, [r6, #0xe0]
0020699a vnmul.f32 s15, s14, s15
0020699e vstr s15, [sl, #0x368]
002069a2 ldr.w r7, [r8, #0x294]
002069a6 vldr s14, [r6, #0xdc]
002069b0 vnmul.f32 s15, s14, s15
002069b4 mov r4, sb
002069b6 mov ip, r8
002069b8 mov lr, r6
002069ba vstr s15, [sl, #0x36c]
002069be sub.w r5, r8, #0xd0
002069c2 ldr.w r7, [ip, #0x290]
002069c6 vldr s14, [lr, #0xd8]
002069d0 vnmul.f32 s15, s14, s15
002069d4 vstr s15, [r4]
00206a04 ldr.w r7, [ip, #0x284]
00206a08 vldr s14, [lr, #0xcc]
00206a12 vnmul.f32 s15, s14, s15
00206a16 sub.w ip, ip, #0x10
00206a1a cmp r5, ip
00206a1c add.w r4, r4, #0x10
00206a20 sub.w lr, lr, #0x10
00206a24 vstr s15, [r4, #-4]
00206a28 bne #0x2069c2
00206a2a ldr.w r4, [r8, #0x1c0]
00206a2e vldr s14, [r6, #8]
00206a38 vnmul.f32 s15, s14, s15
00206a3c vstr s15, [sb, #0xd0]
00206a40 ldr.w r4, [r8, #0x1bc]
00206a44 vldr s14, [r6, #4]
00206a4e vnmul.f32 s15, s14, s15
00206a52 vstr s15, [sb, #0xd4]
00206a56 ldr.w r4, [r8, #0x1b8]
00206a5a vldr s14, [r6]
00206a64 vnmul.f32 s15, s14, s15
00206a68 vstr s15, [sb, #0xd8]
00206a6c sub.w r5, r8, #0x1b0
00206a70 ldr.w r4, [r2, #0x1b4]
00206a74 vldr s14, [r0]
00206a7e vnmul.f32 s15, s14, s15
00206a82 vstr s15, [r1, #0xdc]
00206ab2 ldr.w r4, [r2, #0x1a8]
00206ab6 vldr s14, [r0, #0xc]
00206ac0 vnmul.f32 s15, s14, s15
00206ac4 subs r2, #0x10
00206ac6 cmp r5, r2
00206ac8 add.w r1, r1, #0x10
00206acc add.w r0, r0, #0x10
00206ad0 vstr s15, [r1, #0xd8]
00206ad4 bne #0x206a70
00206ad6 ldr.w r2, [r8, #4]
00206ada vldr s14, [r6, #0x1b0]
00206ae4 vnmul.f32 s15, s14, s15
00206ae8 vstr s15, [sb, #0x28c]
00206aec ldr.w r2, [r8]
00206af0 vldr s15, [r6, #0x1b4]
00206afa vnmul.f32 s15, s15, s14
00206afe vstr s15, [sb, #0x290]
"""
NATIVE_CANDIDATES = ((0x2064FA, 0x20675A), (0x206760, 0x206B08))
# Input/sample direction and synthetic effective-weight index remain separate.
GROUPS = {220: (13, 27, 13, 13, 27), 240: (15, 30, 15, 15, 30)}
TAILS = {220: (3, 2, 3, 3, 2), 240: (0, 0, 0, 0, 0)}
EXPECTED = {
    220: (
        "a6b7ef97dc78f404e986b10c72bd4d44fb56c6e324ce6f7711c3802b91d0b6a0",
        "3fc081d9fa6d56390b5b7b2d0ab416d9718853bdbf7551e4791809413bcd2d9f",
        (9.201517978e-9, 7.596241212e-9, 1.415385217e-6, 1.073217666e-6),
        165, 0.048540592193603516,
    ),
    240: (
        "e34659796c566d52255063986f087be3154f22ae96b6506537a076793af53b35",
        "4361f45b5f457e6a98156f2b3d965020e57a787fe013b9d9fdd2cf0a92c4e101",
        (6.879265657e-9, 8.684779312e-9, 2.400282262e-6, 1.503448625e-6),
        180, 0.04663896560668945,
    ),
}


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def specs(n):
    q = n // 4
    return (
        (0, 3*q, +1, 7*q-1, q),
        (q, 4*q-1, -1, 6*q-1, 2*q),
        (3*q, 2*q-1, -1, 4*q-1, q),
        (0, q-1, -1, 3*q-1, q),
        (q, 0, +1, 2*q-1, 2*q),
    )


def overlap(x, weight, h):
    n = len(x)
    q = n // 4
    y, new = [None] * n, [None] * (3*q)
    need(n in GROUPS and len(weight) == 7*q and len(h) == 3*q, "nominal buffer lengths")
    for lane, (dst, src, step, coeff, count) in enumerate(specs(n)):
        groups, tail = GROUPS[n][lane], TAILS[n][lane]
        need(4*groups + tail == count, "four-word groups followed by exact scalar tail")
        for group_len in (4,) * groups + (1,) * tail:
            for j in range(group_len):
                t = x[src + j*step]
                w = weight[coeff - j]  # synthetic effective value; never read raw table
                k = dst + j
                if lane == 0:
                    y[k] = core.fused32(h[k], t, w)
                elif lane == 1:
                    y[k] = core.fused32(h[k], -t, w)
                elif lane == 2:
                    y[k] = -g.rn(t * w)
                else:
                    new[k] = -g.rn(t * w)
            src, dst, coeff = src + group_len*step, dst + group_len, coeff - group_len
    return y, new


def source_check(n):
    q = n // 4
    records = specs(n)
    x = list(range(n))
    indices = [tuple(p+i*s for i in range(k)) for _,p,s,_,k in records]
    need(indices == [
        tuple(x[3*q:]), tuple(reversed(x[2*q:])), tuple(reversed(x[q:2*q])),
        tuple(reversed(x[:q])), tuple(x[:2*q])
    ], "independent slice layout")
    need([c-i for _,_,_,c,k in records for i in range(k)] == list(reversed(range(7*q))),
         "one reverse coefficient-word walk across all five stages")
    need([dst+i for dst,_,_,_,k in records[:3] for i in range(k)] == list(range(n))
         and [dst+i for dst,_,_,_,k in records[3:] for i in range(k)] == list(range(3*q)),
         "all output and retained words written once")


def direct_overlap(x, weight, old):
    """Reference using only array slices and higher-precision products."""
    p = len(x) // 4
    eff = weight[::-1]
    src = x[3*p:] + x[2*p:][::-1] + x[p:2*p][::-1]
    next_src = x[:p][::-1] + x[:2*p]
    y = [((old[k] if k < 3*p else 0.0) + (-1 if k >= p else 1)*eff[k]*v)
         for k,v in enumerate(src)]
    return y, [-v*w for v,w in zip(next_src, eff[4*p:], strict=True)]


def dig(y, h):
    return sha256(pack(f"<{len(y)+len(h)}f", *y, *h)).hexdigest()


def host_examples(n, d):
    q = n // 4
    source_check(n)
    x = [0.0] * n
    h = [0.0] * (3*q)
    f = g.f(0x3F3504F3)
    x[3*q] = x[-1] = g.f(0x3F800001)
    h[0], h[q] = -f, f
    y, _ = overlap(x, [f] * (7*q), h)
    split = g.rn(g.rn(x[3*q]*f) - f)
    need((g.word(y[0]), g.word(y[q]), g.word(split)) == (0x33B504F3, 0xB3B504F3, 0x33800000),
         "fused addition and subtraction rather than split multiply")

    weight = [((29*i + 7) % 17 + 8)/32 for i in range(7*q)]
    pre, _, _ = g.coefficients(d, n, 0.25)
    post, _, _ = g.coefficients(d, n, 0.0)
    history, ideal_history = [0.0] * (3*q), [0.0] * (3*q)
    impulses = [1.0 if i == n-1 else 0.0 for i in range(n)]
    mixed = [g.rn(((63*i*i + 13*i + 9) % 137 - 68)/8) for i in range(n)]
    hashes, errors = [], []
    for block, samples in enumerate((impulses, mixed)):
        x = g.replay(samples, d, pre, post)
        out, next_history = overlap(x, weight, history)
        ideal_out, ideal_history = direct_overlap(g.direct_dct4(samples), weight, ideal_history)
        hashes.append(dig(out, next_history))
        errors.append((g.peak(out, ideal_out), g.peak(next_history, ideal_history)))
        if block:
            no, next_without_h = overlap(x, weight, [0.0] * (3*q))
            need(no[3*q:] == out[3*q:] and next_without_h == next_history, "suffix/history independence")
            changed = sum(g.word(a) != g.word(b) for a,b in zip(out,no,strict=True))
            delta = g.peak(out, no)
        history = next_history
    return hashes, errors, changed, delta


def verify(d):
    need(sha256(d).hexdigest() == g.setup.DIGEST, "unpacked image SHA-256")
    dis = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        pc = int(anchor, 16)
        p = pc - g.wrap.VIEW
        i = next(dis.disasm(d[p:p+4], pc, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}".rstrip() == expected, f"instruction {anchor}")
    need(tuple((a-g.wrap.VIEW,b-g.wrap.VIEW) for a,b in NATIVE_CANDIDATES)
         == ((0x032AB6,0x032D16),(0x032D1C,0x0330C4)), "two existing CP6 code spans")
    g.verify(d)
    for n in (220, 240):
        hashes, errors, changed, delta = host_examples(n, d)
        a, b, targets, count, peak = EXPECTED[n]
        need(hashes == [a, b], f"N={n}: exact two synthetic output+history fingerprints")
        need(all(abs(v-e) < 1e-10
                 for v,e in zip((z for pair in errors for z in pair), targets, strict=True)),
             f"N={n}: independent real DCT-IV + explicit overlap reference")
        need(changed == count and delta == peak, f"N={n}: no prior history control")
        print(f"N={n}: block1 Y/H peaks {errors[0][0]:.10g}/{errors[0][1]:.10g}, "
              f"block2 {errors[1][0]:.10g}/{errors[1][1]:.10g}; "
              f"no carrying history changes {changed} output words, peak {delta:.10g}")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")
