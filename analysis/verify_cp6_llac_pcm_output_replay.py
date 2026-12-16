#!/usr/bin/env python3
"""Replay ordinary CP6 synthetic-weight overlap, PCM conversion and interleave."""

from argparse import ArgumentParser
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
from pathlib import Path
from struct import pack, unpack_from

import verify_cp6_local_sample_staging as staging
import verify_cp6_synthesis_state as conversion
import verify_cp6_window_history_composition as overlap
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x00200B80 - 0x02D13C
OPS = """
00200b9a str r3, [sp, #0x50]
00200be0 add.w r8, r4, #0x2f0
00200bf0 add.w r3, r4, #0x7f0
00200bf4 str r3, [sp]
00200bf8 add.w r3, r4, #0xbb0
00200c00 bl #0x2064d0
00200c04 ldr r3, [sp, #0xd0]
00200c06 cmp r3, #0x10
00200c08 beq.w #0x200d10
00200c0c ldr r5, [r5, #0x20]
00200c12 ldr r3, [sp, #0x50]
00200c22 add.w r4, r4, #0x800
00200c38 vcvt.s32.f32 s12, s12, #8
00200c40 str r2, [r3, #-0x10]
00200d10 ldr r0, [r5, #0x20]
00200d16 ldr r3, [sp, #0x50]
00200d26 add.w r4, r4, #0x800
00200d36 vcvt.s32.f32 s15, s15
00200d3e str r2, [r3, #-0x10]
00200fe6 mov sb, r3
0020103a ldr.w r3, [sb]
00201048 bl #0x200b84
00201090 ldr.w r3, [sb, #4]
0020109e bl #0x200b84
00208728 ldr.w r0, [r0, r1, lsl #2]
00208aae mov r4, r1
00208ac8 movs r1, #6
00208ace bl #0x208728
00208ad2 mov r3, r0
00208ad8 ldr.w r8, [r3]
00208b98 lsl.w r8, r8, #2
00208b9c add r5, sp, #0x1c
00208b9e adds r1, #1
00208ba0 cmp r1, fp
00208ba2 str r4, [r5], #4
00208ba6 add r4, r8
00208ba8 bne #0x208b9e
00208bca add r3, sp, #0x1c
00208bcc bl #0x200fd8
00209a74 ldr r6, [pc, #0x2dc]
00209a78 ldr r4, [r6]
00209a8a mov r8, r0
00209d90 add.w sl, r4, #0x1440
00209d94 add.w sl, sl, #0xc
00209d98 add.w r7, r4, #0x1000
00209d9c mov.w r2, #0x780
00209da0 movs r1, #0
00209da2 mov r0, sl
00209da4 bl #0x2b028c
00209dae mov r1, sl
00209db0 bl #0x208aa4
00209e14 ldr r5, [r6]
00209e16 ldr r2, [r5, #8]
00209e18 ldr.w r1, [r7, #0x444]
00209e1c cmp r2, #0x10
00209e1e add.w r3, sl, r1, lsl #2
00209e22 lsl.w r5, r1, #2
00209e26 beq #0x209eb0
00209e3a ldr r0, [r4, #4]!
00209e3e str.w r0, [r8, r3, lsl #3]
00209e42 ldr r0, [r2, #4]!
00209e46 str.w r0, [r5, r3, lsl #3]
00209e4a adds r3, #1
00209e4c cmp r1, r3
00209e4e bne #0x209e3a
00209e50 lsls r5, r1, #3
00209ec2 ldr r0, [r4, #4]!
00209ec6 strh.w r0, [r8, r2, lsl #2]
00209eca ldr r0, [r3, #4]!
00209ece strh.w r0, [r6, r2, lsl #2]
00209ed2 adds r2, #1
00209ed4 cmp r1, r2
00209ed6 bne #0x209ec2
"""
DATA = (0x036310,0x036314,"cp6-llac-pcm-staging-state-pointer")
# Whole two-block byte streams and per-block first pair/peak vs the real model.
EXPECTED = {
    (220,16): (
        "88a38e58888667a7ea20766d61079354f140a55b023a0a5c1e08a9006ff88637",
        ((-1445,2714),(0,0),0), ((-2057,12635),(0,0),0),
    ),
    (220,24): (
        "373a698dbf520de9db59ebd383097952f0951e22310d9c6e78043b476bd653eb",
        ((-370013,695033),(1,1),439), ((-526739,3234621),(2,1),435),
    ),
    (240,16): (
        "a6ad1ba31babbbe448a8c257c9647838823bad87acb68703210cbf0efa856c3d",
        ((951,1797),(0,0),0), ((-2473,7093),(0,0),0),
    ),
    (240,24): (
        "a19388bae2186a08f74e533c5198de81b681ea3cf94dfa1fed69d7c8a70a4498",
        ((243524,460180),(1,1),479), ((-633113,1815975),(2,2),477),
    ),
}
CLIP_COUNTS = {
    220: (((0,0),(0,0)), ((3,2),(0,0))),
    240: (((0,0),(0,0)), ((0,1),(2,0))),
}


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def quantize(x, selector):
    if selector == 16:
        return -32768 if x < -32768 else 32767 if x > 32767 else int(x)
    return -8388608 if x < -32768 else 8388352 if x > 32767 else int(x * 256)


def original_quant_reference(x, selector):
    k = 1 if selector == 16 else 256
    v = int(x*k)
    return max(-32768*k,min(32767*k,v))


def pack_lanes(a,b,selector):
    need(len(a) == len(b), "matching nominal plane extents")
    return b"".join(pack("<hh" if selector == 16 else "<ii", u,v)
                    for u,v in zip(a,b,strict=True))


def byte_reference(a,b,selector):
    n = len(a)
    k = 2 if selector == 16 else 4
    mask = (1 << (8*k))-1
    out = bytearray(2*k*n)
    for lane, plane in enumerate((a,b)):
        for i,x in enumerate(plane):
            j = (2*i+lane)*k
            out[j:j+k] = (x & mask).to_bytes(k,"little")
    return out


def limits():
    x = (-65535,-32768,-1.5,1.5,32767,32767.5,65535)
    small = (-32768,-32768,-1,1,32767,32767,32767)
    wide = (-8388608,-8388608,-384,384,8388352,8388352,8388352)
    for selector, expected in ((16,small),(24,wide)):
        need(tuple(quantize(v,selector) for v in x) == expected, "separate scaled and unscaled clipping")
        need(tuple(original_quant_reference(v,selector) for v in x) == expected, "clipped integer reference")


def cases(d):
    g = overlap.g
    for n in (220,240):
        q = n//4
        weights = [((29*i+7)%17+8)/32 for i in range(7*q)]
        pre,_,_ = g.coefficients(d,n,0.25)
        post,_,_ = g.coefficients(d,n,0.0)
        inputs = (
            ([2**15 if i==n-1 else 0 for i in range(n)],[-2**16 if i==17 else 0 for i in range(n)]),
            ([512*((63*i*i+13*i+9)%137-68) for i in range(n)],
             [512*((47*i*i+29*i+74)%109-54) for i in range(n)]),
        )
        actual_history = [[0.0]*(3*q) for _ in range(2)]
        ideal_history = [[0.0]*(3*q) for _ in range(2)]
        streams = {16: bytearray(), 24: bytearray()}
        for k, block in enumerate(inputs):
            raw, reference = [], []
            for j,x in enumerate(block):
                a,actual_history[j] = overlap.overlap(g.replay(x,d,pre,post),weights,actual_history[j])
                b,ideal_history[j] = overlap.direct_overlap(g.direct_dct4(x),weights,ideal_history[j])
                raw.append(a)
                reference.append(b)
            clips = tuple((sum(x>32767 for x in y),sum(x<-32768 for x in y)) for y in raw)
            need(clips == CLIP_COUNTS[n][k], "synthetic positive and negative saturation counts")
            for width in (16,24):
                target = EXPECTED[n,width][k+1]
                lanes = [[quantize(x,width) for x in samples] for samples in raw]
                need(lanes == [[original_quant_reference(x,width) for x in samples] for samples in raw],
                     "independent quantized plane values")
                # This reference starts from an ideal DCT-IV instead of the staged transform.
                ideal = [[quantize(x,width) for x in samples] for samples in reference]
                peaks = tuple(max(abs(a-b) for a,b in zip(u,v,strict=True))
                              for u,v in zip(lanes,ideal,strict=True))
                wrong = 0 if width == 16 else sum(
                    v != quantize(x,16)*256 for src, dst in zip(raw,lanes,strict=True)
                    for x,v in zip(src,dst,strict=True)
                )
                need(((lanes[0][0],lanes[1][0]),peaks,wrong) == target,
                     f"synthetic N={n} width={width} block={k} exact outputs and wrong widening")
                out = pack_lanes(*lanes,width)
                need(out == byte_reference(*lanes,width), "independent indexed little-endian writes")
                need(len(out) == (4 if width == 16 else 8)*n, "returned pack size")
                need(out != pack_lanes(lanes[1],lanes[0],width), "swapped plane control")
                streams[width].extend(out)
        for width, stream in streams.items():
            need(sha256(stream).hexdigest() == EXPECTED[n,width][0], "pinned two-block PCM byte stream")
            print(f"CP6 N={n}, selector={width}: {len(stream)//2} output bytes per block; "
                  f"two-block hash {sha256(stream).hexdigest()[:16]}")


def verify(d):
    need(sha256(d).hexdigest()==DIGEST,"unpacked image SHA-256")
    cs=Cs(CS_ARCH_ARM,CS_MODE_MCLASS|CS_MODE_THUMB)
    cs.detail=True

    def inst(addr):
        off=addr-VIEW
        return next(cs.disasm(d[off:off+4],addr,count=1),None)

    for line in OPS.strip().splitlines():
        anchor,expected=line.split(" ",1)
        ins=inst(int(anchor,16))
        need(ins and f"{ins.mnemonic} {ins.op_str}".rstrip()==expected,f"instruction {anchor}")
    addr=0x209A74
    op=inst(addr).operands[-1]
    need(op.type==ARM_OP_MEM and op.mem.base==ARM_REG_PC,"PC-relative decoder-state literal")
    off=(((addr+4)&~3)+op.mem.disp)-VIEW
    need(off==DATA[0] and unpack_from("<I",d,off)[0]==0x2014B464,"exact staging-state pointer")
    conversion.verify(d)
    staging.verify(d)
    overlap.verify(d)
    limits()
    cases(d)


if __name__ == "__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("unpacked",type=Path)
    parser.add_argument("--ranges",action="store_true")
    args=parser.parse_args()
    try:
        d = args.unpacked.read_bytes()
        if args.ranges:
            with redirect_stdout(StringIO()):
                verify(d)
        else:
            verify(d)
    except (OSError,ValueError) as err:
        parser.exit(2,f"{err}\n")
    if args.ranges:
        a,b,tag=DATA
        print(f"0x{a:06x}\t0x{b:06x}\t{tag}\tcp6-llac-pcm-output-replay.md#checked-file-spans")
