#!/usr/bin/env python3
"""Check the nominal LEC call join and an independent two-frame finite host fixture."""

from argparse import ArgumentParser
from fractions import Fraction as Q
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from verify_cp0_cross_spectrum_cancellation import verify as check_cancellation
from verify_ram2_pcm_log_exp import bits_of, exp_model, f32, fma, from_bits
from verify_xip_lec_reference_update_gate import verify as check_gate

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
CP0 = 0x00200000 - 0x01D128
N, LANES = 257, 4
HISTORY_SIG = (
    "7159e1222e17f727e00d7fd3dc1f6637e2cf3155924750b7f7b32fd6cc701c2e",
    "58646ad1a1e58c631a35ef15fd62f1a60afefd19de2900885c9c0b2e1154dd38",
)
RENDER_SIG = (
    ("2431ffb75e9d964b92a2ddadfba6e11c4d905a8c35724d56f701574a005cc538",
     "f49d743296f90103ec02fde9af062c0b7c50bbe51dd81b0385435237bf205f13", (257,257,257,257)),
    ("548568bc2d6fe6f5ae4be6f7095e09519f7150f9502d06771fa65f3e5bc7d81e",
     "6e70821055810992f2d96b2cbc6ce463a35689c7c4ab723b64183dadb9d2f81e", (0,106,106,109)),
    ("15a72defd200fe7b2de6997a6ad70628378c67efe2df49c05d1c579ccbd19366",
     "398a45fb641a5f152b603836833de0f692382ede43e9daf146581acf61883eb4", (0,108,108,111)),
    ("08227b50062c68b7c483527600f777177ac694344ce2064196a69f5b18801946",
     "d5fe696dc1aa5c0a800bf800ce8fc6e26ab622c7dd7de4b9fd0c304fe4036256", (257,257,257,257)),
)

BLOCKS = (
    (0x0c107a80, 0x0c107a98),
    (0x0c107cfa, 0x0c107d18),
    (0x0c107e90, 0x0c107e94),
    (0x0c106a96, 0x0c106adc),
    (0x0c106994, 0x0c106a58),
    (0x00207fa0, 0x00207fde),
)
OPS = """
0c107a80 ldrd r1, r3, [fp]
0c107a84 lsrs r2, r3, #4
0c107a86 cmp r2, #0x10
0c107a88 mov r4, r0
0c107a8a str r3, [r0]
0c107a8c beq #0xc107b48
0c107a8e ldr r3, [r1]
0c107a90 add.w r0, sb, #4
0c107a94 mov r1, fp
0c107a96 blx r3
0c107cfa str r3, [r4, #0x48]
0c107cfc cmp.w r3, #0x3e80
0c107d00 str r0, [r4, #4]
0c107d02 beq.w #0xc107e90
0c107d06 cmp.w r3, #0x1f40
0c107d0a bne.w #0xc107e7e
0c107d0e ldr r3, [pc, #0x1b8]
0c107d10 str r3, [r4, #0x50]
0c107d12 mov r0, r6
0c107d14 bl #0xc1084c0
0c107e90 ldr r3, [pc, #0x3c]
0c107e92 b #0xc107d10
0c106a96 ldrh r5, [r7, #0x12]
0c106a98 ldrh r3, [r7, #0x14]
0c106a9a subs r5, #1
0c106a9c cmp r3, r5
0c106a9e mov r4, r0
0c106aa0 blt #0xc106b20
0c106aa2 subs r3, r3, r5
0c106aa4 ldrh r7, [r7, #8]
0c106aa6 str r3, [r0, #0x2c]
0c106aa8 ldrh.w r3, [r6, #0x4c]
0c106aac cmp r7, r3
0c106aae it hs
0c106ab0 movhs r7, r3
0c106ab2 movs r2, #8
0c106ab4 lsls r1, r7, #2
0c106ab6 add r0, sp, #4
0c106ab8 bl #0xc106bf8
0c106abc mov r8, r4
0c106abe lsl.w sl, r7, #3
0c106ac2 str r0, [r8, #0x30]!
0c106ac6 mov.w sb, #0
0c106aca cmp sb, r5
0c106acc blt #0xc106b0c
0c106ace movs r3, #1
0c106ad0 str r3, [r4, #8]
0c106ad2 ldr r3, [pc, #0x54]
0c106ad4 str r3, [r4, #0xc]
0c106ad6 str r3, [r4, #0x10]
0c106ad8 strd r5, r7, [r4, #0x24]
0c106994 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0c106998 ldrd r5, sb, [r0, #0x24]
0c10699c sub sp, #0x64
0c10699e add.w sl, sp, #0x48
0c1069a2 lsls r3, r5, #2
0c1069a4 ldr.w fp, [r1, r5, lsl #2]
0c1069a8 str r3, [sp, #0x14]
0c1069aa add.w r7, r1, r5, lsl #2
0c1069ae movs r2, #0x18
0c1069b0 mov r4, r0
0c1069b2 mov r8, r1
0c1069b4 mov r0, sl
0c1069b6 movs r1, #0
0c1069b8 bl #0xc1b5ce0
0c1069bc add r6, sp, #0x18
0c1069be add r2, sp, #0x30
0c1069c0 mov ip, r7
0c1069c2 mov lr, r2
0c1069c4 mov r0, r6
0c1069c6 movs r3, #0
0c1069c8 cmp r3, r5
0c1069ca blt #0xc106a32
0c1069cc ldr r3, [sp, #0x14]
0c1069ce ldr r0, [r4, #0x2c]
0c1069d0 add r7, r3
0c1069d2 add.w ip, sp, #0x48
0c1069d6 movs r3, #0
0c1069d8 cmp r0, r3
0c1069da bgt #0xc106a4a
0c1069dc ldr r7, [r4, #8]
0c1069de cmp r7, #0
0c1069e0 beq #0xc106a6a
0c1069e2 ldr.w r1, [fp, #8]
0c1069e6 mov r2, sb
0c1069e8 add.w r0, r4, #0x14
0c1069ec bl #0xc105c64
0c1069f0 ldr r3, [r4, #4]
0c1069f2 add.w r7, fp, #8
0c1069f6 strb.w r0, [r3, #0x5c]
0c1069fa add.w r8, r4, #0x34
0c1069fe cbz r0, #0xc106a18
0c106a00 strd sb, r5, [sp]
0c106a04 mov r3, r8
0c106a06 ldr r2, [r4, #0x30]
0c106a08 vldr s1, [r4, #0x10]
0c106a0c vldr s0, [r4, #0xc]
0c106a10 mov r1, r6
0c106a12 mov r0, r7
0c106a14 bl #0xc1b64c0
0c106a18 strd sb, r5, [sp, #8]
0c106a1c add r3, sp, #0x30
0c106a1e str r3, [sp]
0c106a20 str.w sl, [sp, #4]
0c106a24 ldr r2, [r4, #0x30]
0c106a26 mov r3, r8
0c106a28 mov r1, r7
0c106a2a mov r0, r6
0c106a2c bl #0xc1b6360
0c106a30 b #0xc106a6e
0c106a32 ldr.w r1, [r8, r3, lsl #2]
0c106a36 adds r1, #8
0c106a38 str r1, [r0], #4
0c106a3c ldr r1, [ip, #4]!
0c106a40 adds r1, #8
0c106a42 str r1, [lr], #4
0c106a46 adds r3, #1
0c106a48 b #0xc1069c8
0c106a4a ldr r1, [r7, #4]!
0c106a4e adds r1, #8
0c106a50 str r1, [ip], #4
0c106a54 adds r3, #1
0c106a56 b #0xc1069d8
00207fa0 subs r3, r2, r1
00207fa2 adds r3, #1
00207fa4 cmp r2, r1
00207fa6 vmov s0, r3
00207faa vldr s13, [pc, #0x34]
00207fae blo #0x207fd2
00207fb0 add.w r0, r0, r1, lsl #3
00207fb4 vldr s15, [r0, #4]
00207fb8 vldr s14, [r0]
00207fbc vmul.f32 s15, s15, s15
00207fc0 adds r1, #1
00207fc2 vfma.f32 s15, s14, s14
00207fc6 cmp r2, r1
00207fc8 add.w r0, r0, #8
00207fcc vadd.f32 s13, s13, s15
00207fd0 bhs #0x207fb4
00207fd2 vcvt.f32.u32 s0, s0
00207fd6 vdiv.f32 s0, s13, s0
00207fda b.w #0x2081d8
"""

def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest()==DIGEST,"unpacked SHA-256")
    check_cancellation(image)
    check_gate(image)
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True
    actual = []
    for lo,hi in BLOCKS:
        b = XIP if lo >= XIP else CP0
        actual.extend(f"{i.address:08x} {i.mnemonic} {i.op_str}".rstrip()
                      for i in md.disasm(image[lo-b:hi-b],lo))
    need(actual == OPS.strip().splitlines(), "geometry, callback join and exact control flow")

    sizes = {}
    for rate,address,file_off,expected in ((8000,0x0C107D0E,0x0EFEC8,0x01000081),
                                           (16000,0x0C107E90,0x0EFED0,0x02000101)):
        p = address-XIP
        i = next(md.disasm(image[p:p+4],address,count=1),None)
        need(i, "bin-count load")
        op = i.operands[-1]
        need(op.type==ARM_OP_MEM and op.mem.base==ARM_REG_PC and
             ((address+4)&~3)+op.mem.disp-XIP==file_off and
             unpack_from("<I",image,file_off)[0]==expected, "bin-count direct literal")
        sizes[rate] = expected & 0xFFFF
    maximum = unpack_from("<H",image,0x206E98)[0]
    need((sizes[8000],sizes[16000],maximum,min(sizes[16000],maximum))==
         (129,257,0xFFFF,N), "nominal min size")
    record,id_,_,rows,count,_ = unpack_from("<6I",image,0x206E90)
    need((record,id_,rows,count)==(0x2C21ECB4,0x020000,0x2C21EF80,10), "LEC route")
    routing = [unpack_from("<5H",image,0x206F80+10*k) for k in range(count)]
    in_ = [row for row in routing if row[0]==0]
    out = [row for row in routing if row[0]==1]
    need([row[1] for row in in_] == [2,0,0x0101,1,0x0200] and
         [row[1] for row in out] == [0x0403,0x0400,0x0406,0x0402,0x040F] and
         len(in_)-1==LANES and len(out)-LANES==1 and
         all(row[2:4]==(1,0x0804) for row in routing), "four lanes and one optional estimate")
    enable,a,b,db,t,G = unpack_from("<I5f",image,0x00A120)
    a,b,db,t,G = map(Q,(a,b,db,t,G))
    need(enable==1 and bits_of(a)==bits_of(b)==0x3F7C28F6 and db==-60 and
         bits_of(t)==0x3F733333 and G==2, "finite stock preset")
    log10 = from_bits(unpack_from("<I",image,0x0EE990)[0])
    init = exp_model(f32(f32(db/20)*log10))
    scale = from_bits(unpack_from("<I",image,0x0EDD20)[0])
    eps = from_bits(unpack_from("<I",image,0x020148)[0])
    need(bits_of(init)==0x3A83126E, "initial gate level")
    return a,b,t,G,init,scale,eps


def sqrt32(x):
    """Round the fixture's positive roots by comparing squared binary32 midpoints."""
    lo, hi = 0, 0x42000000
    need(0 <= x <= 512, "finite affine and power arithmetic in fixture")
    while lo < hi:
        mid = (lo+hi+1)//2
        if from_bits(mid)**2 <= x:
            lo = mid
        else:
            hi = mid-1
    low = from_bits(lo)
    if low**2 == x:
        return low
    high = from_bits(lo+1)
    midpoint = (low+high)/2
    return low if x < midpoint**2 or (x == midpoint**2 and lo%2==0) else high


def power(x):
    r,i = x
    return fma(r,r,f32(i*i))


def gate(reference, old, base, factor, alpha, scale):
    total = Q(0)
    for r in reference:
        total = f32(total+power(r))
    rms = sqrt32(f32(total/N))
    value = f32(rms*f32(scale/sqrt32(2*(N-1))))
    if value>=old and value>=f32(factor*old):
        return 1,old,value
    target = max(value,f32(base/factor)) if value<old else min(value,f32(base*factor))
    return 0,fma(alpha,old,f32(target*f32(1-alpha))),value


def frame(one):
    r = []
    xs = [[] for _ in range(LANES)]
    for k in range(N):
        edge = k in (0,N-1)
        r.append((Q(1,16 if one else 256),Q(0) if edge else (Q(1,32) if one else Q(-1,512))))
        for j in range(LANES):
            if one:
                x = Q((19*k+7*j)%29-14,32)
                y = Q(0) if edge else Q((11*k+3*j)%23-11,32)
            elif j==0:
                x = y = Q(0)
            else:
                x = Q((7*k+3*j)%17-8,128)
                y = Q(0) if edge else Q((5*k+j)%13-6,128)
            xs[j].append((x,y))
    return r,xs


def update(state, r, xs, a, b):
    old_power,cross = state
    pnew = [fma(old,a,f32(power(R)*f32(1-a))) for old,R in zip(old_power,r,strict=True)]
    cnew = [[] for _ in range(LANES)]
    for lane in range(LANES):
        for (s,t),(rr,ri),(xr,xi) in zip(cross[lane],r,xs[lane],strict=True):
            z = fma(rr,xr,f32(ri*xi))
            j = fma(-rr,xi,f32(ri*xr))
            cnew[lane].append((fma(s,b,f32(z*f32(1-b))),fma(t,b,f32(j*f32(1-b)))))
    return pnew,cnew


def render(state, r, xs, eps):
    powers,cross = state
    out = [[] for _ in range(LANES)]
    estimate = []
    accepted = []
    for lane in range(LANES):
        count = 0
        for p,(c0,c1),(rr,ri),cur in zip(powers,cross[lane],r,xs[lane],strict=True):
            den = f32(p+eps)
            hr,hi = f32(c0/den),f32(c1/den)
            f = fma(hr,rr,f32(hi*ri)),fma(hr,ri,-f32(hi*rr))
            y = tuple(f32(u-v) for u,v in zip(cur,f,strict=True))
            choose = power(y)<=power(cur)
            out[lane].append(y if choose else cur)
            count += choose
            if lane==0:
                estimate.append(f)
        accepted.append(count)
    return out,estimate,tuple(accepted)


def sig(values):
    return sha256(b"".join(pack("<I",bits_of(x)) for x in values)).hexdigest()


def pairs(xs):
    return [v for pair in xs for v in pair]


def lanes(xs):
    return [v for lane in xs for v in pairs(lane)]


def examples(a,b,alpha,G,init,scale,eps):
    zero = ([Q(0)]*N,[[(Q(0),Q(0))]*N for _ in range(LANES)])
    r1,x1 = frame(True)
    r2,x2 = frame(False)
    flag1,t1,s1 = gate(r1,init,init,G,alpha,scale)
    flag2,t2,s2 = gate(r2,t1,init,G,alpha,scale)
    need((flag1,flag2,bits_of(t1),bits_of(t2),bits_of(s1),bits_of(s2)) ==
         (1,0,0x3A83126E,0x3A7F9723,0x3B93A068,0x3993A068), "high then low gate")
    history = update(zero,r1,x1,a,b)
    need((sig(history[0]),sig(lanes(history[1])))==HISTORY_SIG, "one P array, four independent C arrays")
    current = update(history,r2,x2,a,b) if flag2 else history
    need(current == history, "skipped update cannot touch the reference/cross history")

    outputs = []
    for mode,(s,r,x) in enumerate(((history,r1,x1),(current,r2,x2),
                                   (update(history,r2,x2,a,b),r2,x2),(zero,r2,x2))):
        out,estimate,accepted = render(s,r,x,eps)
        words = lanes(out)
        need((sig(words),sig(pairs(estimate)),accepted)==RENDER_SIG[mode],
             "each lane's full residual and the one optional output")
        if mode==1:
            need(all(v==0 for v in pairs(out[0])) and any(v!=0 for v in pairs(estimate)),
                 "separate estimate remains when the first lane rejects every residual")
        outputs.append(list(map(bits_of,words)))
    need(tuple(sum(u!=v for u,v in zip(outputs[1],x,strict=True)) for x in outputs[2:])==
         (649,630),"forced-update and zero-history controls")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        examples(*verify(parser.parse_args().unpacked.read_bytes()))
    except (OSError,ValueError) as err:
        parser.exit(1,f"{err}\n")
    print("Verified: nominal four-lane LEC geometry and high/low reference replay with separate retained statistics")


if __name__ == "__main__":
    main()
