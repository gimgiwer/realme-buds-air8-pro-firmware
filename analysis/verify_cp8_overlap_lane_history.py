#!/usr/bin/env python3
"""Verify the nominal CP8 lane-history wiring and a two-block synthetic overlap."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, pack_into, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x00200B80 - 0x039888
BLOCKS = (
    (0x00201674, 0x0020167a),
    (0x0020488c, 0x0020489e),
    (0x00204942, 0x00204966),
    (0x00204986, 0x0020498c),
    (0x002049a0, 0x002049bc),
    (0x00204a02, 0x00204a14),
    (0x002058c6, 0x002058da),
    (0x00205f3a, 0x00205f52),
    (0x00205f74, 0x00205f80),
    (0x00205f8c, 0x00205fc6),
    (0x002060a2, 0x002060c2),
    (0x00207030, 0x0020703a),
    (0x002073aa, 0x002073be),
    (0x00207d00, 0x00207d10),
    (0x00207d4c, 0x00207d70),
    (0x002089c8, 0x00208a06),
    (0x00208a42, 0x00208a50),
    (0x00208a62, 0x00208a92),
    (0x00208a94, 0x00208aec),
    (0x00208b00, 0x00208b68),
    (0x00208b6e, 0x00208b84),
    (0x00208bc4, 0x00208bd8),
    (0x00208be0, 0x00208bf2),
    (0x00208c4a, 0x00208c64),
    (0x00208c70, 0x00208c76),
)

OPS = """
00201674 mov.w r0, #0x10c
00201678 bx lr
0020488c movs r1, #3
0020488e str r3, [r4, #8]
00204890 mov r0, r5
00204892 bl #0x208c70
00204896 mov r3, r0
00204898 ldr r3, [r3]
0020489a movs r1, #6
0020489c str r3, [r4, #0xc]
00204942 mul r3, r6, r1
00204946 ldr r2, [pc, #0x118]
00204948 smull r1, r2, r2, r3
0020494c asrs r3, r3, #0x1f
0020494e rsb r2, r3, r2, asr #12
00204952 mul r6, r8, r6
00204956 ldr r3, [pc, #0x108]
00204958 str r2, [r4, #0x28]
0020495a smull r2, r3, r3, r6
0020495e asrs r6, r6, #0x1f
00204960 rsb r3, r6, r3, asr #12
00204964 str r3, [r4, #0x24]
00204986 movs r2, #0x60
00204988 movs r1, #0x14
0020498a b #0x204906
002049a0 movs r1, #0xf
002049a2 mov r0, r5
002049a4 bl #0x208c70
002049a8 mov r6, r0
002049aa ldr r3, [r4, #0x24]
002049ac ldr r2, [r4, #0x28]
002049ae lsl.w r8, r3, #1
002049b2 ldr r3, [r4, #0x14]
002049b4 str.w r6, [r4, #0x180]
002049b8 rsb.w r3, r3, #0x1f
00204a02 movs r1, #0x10
00204a04 mov r0, r5
00204a06 ldr.w r6, [r4, #0x180]
00204a0a bl #0x208c70
00204a0e mov r3, r0
00204a10 movs r1, #0x14
00204a12 str r3, [r6, #0x24]
002058c6 movs r2, #1
002058c8 ldr r1, [sp, #0x34]
002058ca ldr.w r0, [fp, #0x180]
002058ce ldr.w r5, [fp, #0x9ac]
002058d2 ldr.w r4, [fp, #0x9b0]
002058d6 bl #0x2073a0
00205f3a movs r1, #5
00205f3c mov r0, r8
00205f3e bl #0x208c70
00205f42 mov r3, r0
00205f44 mov r5, r3
00205f46 str r3, [sp, #0x2c]
00205f48 ldr.w r3, [r3, #0x180]
00205f4c movs r1, #0x16
00205f4e mov r0, r8
00205f50 str r3, [sp, #0x24]
00205f74 ldr r7, [r5, #0xc]
00205f76 str r1, [sp, #0xc]
00205f78 ldr r5, [r5, #0x24]
00205f7a mov r4, r0
00205f7c it lt
00205f7e strlt r3, [r2, #0x48]
00205f8c cmp r3, #0
00205f8e ble.w #0x2060c2
00205f92 lsls r3, r7, #2
00205f94 mov sl, r8
00205f96 str r3, [sp, #0x18]
00205f98 mov.w fp, #0
00205f9c lsls r3, r5, #2
00205f9e mov r8, r6
00205fa0 movs r5, #1
00205fa2 str r3, [sp, #0x14]
00205fa4 ldr r3, [sp, #0x10]
00205fa6 subs r6, r5, #1
00205fa8 ldr r3, [r3]
00205faa cbz r3, #0x205fb2
00205fac cmp r3, r5
00205fae mov r2, r5
00205fb0 bne #0x2060b0
00205fb2 movs r1, #0x11
00205fb4 mov r0, sl
00205fb6 bl #0x208c70
00205fba mov r3, r0
00205fbc ldr r2, [sp, #0x24]
00205fbe add r3, fp
00205fc0 ldr r2, [r2, #0x24]
00205fc2 mov r0, r4
00205fc4 str r3, [r2]
002060a2 mov r3, r8
002060a4 str r6, [sp]
002060a6 bl #0x204a68
002060aa cmp r0, #0
002060ac blt #0x2060e8
002060ae mov r2, r5
002060b0 ldr r3, [sp, #0x18]
002060b2 adds r5, #1
002060b4 add fp, r3
002060b6 ldr r3, [sp, #0x14]
002060b8 add r8, r3
002060ba ldr r3, [sp, #0xc]
002060bc cmp r3, r2
002060be bgt.w #0x205fa4
00207030 push {r3, lr}
00207032 bl #0x201674
00207036 adds r0, #0x34
00207038 pop {r3, pc}
002073aa ldr r2, [r0, #0x28]
002073ac ldr r4, [r0, #8]
002073ae ldr r3, [r2]
002073b0 ldr r5, [r2, #4]
002073b2 str r3, [sp, #0xc]
002073b4 ldr r3, [r0, #0x24]
002073b6 str r5, [sp, #0x34]
002073b8 ldr r6, [r3]
002073ba mov sb, r5
002073bc str r6, [sp, #0x20]
00207d00 ldr r1, [sp, #0x30]
00207d02 ldr r4, [sp, #0x20]
00207d04 ldr r2, [sp, #0xc]
00207d06 adds r1, #4
00207d08 add.w r1, r2, r1, lsl #2
00207d0c mov r2, r4
00207d0e ldr r5, [sp, #0x24]
00207d4c adds r0, #1
00207d4e cmp lr, r0
00207d50 ldrd r6, r7, [r1, #-0x10]
00207d54 ldrd r4, r5, [r1, #-0x8]
00207d58 add.w r2, r2, #0x10
00207d5c strd r6, r7, [r2, #-0x20]
00207d60 strd r4, r5, [r2, #-0x18]
00207d64 add.w r1, r1, #0x10
00207d68 bhi #0x207d4c
00207d6a ldr r1, [sp, #0x24]
00207d6c add.w r2, ip, #1
002089c8 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
002089cc movw r4, #0xbb80
002089d0 movw r5, #0xac44
002089d4 cmp r1, r5
002089d6 it eq
002089d8 moveq r1, r4
002089da mov sb, r2
002089dc mul r6, r2, r1
002089e0 mov r4, r3
002089e2 ldr r3, [pc, #0x280]
002089e4 sub sp, #0x1c
002089e6 smull r2, r3, r3, r6
002089ea str r1, [sp, #8]
002089ec cmp.w sb, #0x64
002089f0 asr.w r1, r6, #0x1f
002089f4 rsb r3, r1, r3, asr #12
002089f8 beq.w #0x208c0c
002089fc cmp.w sb, #0x4b
00208a00 beq #0x208a50
00208a02 cmp.w sb, #0x32
00208a42 ldr r3, [sp, #4]
00208a44 adds r1, r1, r3
00208a46 it mi
00208a48 addmi r1, #7
00208a4a bic r1, r1, #7
00208a4e b #0x208b00
00208a62 mul r0, fp, r0
00208a66 lsls r0, r0, #2
00208a68 mov r5, r0
00208a6a cmp r0, #0
00208a6c it lt
00208a6e addlt r5, r0, #7
00208a70 bic r5, r5, #7
00208a74 and r2, r0, #7
00208a78 str r2, [sp, #0x14]
00208a7a lsl.w r2, fp, #2
00208a7e mov sl, r2
00208a80 cmp r2, #0
00208a82 it lt
00208a84 addlt.w sl, r2, #7
00208a88 cmp r3, #0x14
00208a8a bic sl, sl, #7
00208a8e and r2, r2, #7
00208a94 ldr r0, [pc, #0x1cc]
00208a96 smull r0, r6, r0, r6
00208a9a rsb r1, r1, r6, asr #13
00208a9e lsls r1, r1, #3
00208aa0 it mi
00208aa2 addmi r1, #7
00208aa4 asrs r0, r1, #3
00208aa6 lsls r0, r0, #4
00208aa8 bic r1, r1, #7
00208aac it mi
00208aae addmi r0, #7
00208ab0 str r1, [sp, #0xc]
00208ab2 bic r1, r0, #7
00208ab6 lsls r0, r3, #3
00208ab8 it mi
00208aba addmi r0, #7
00208abc bic r0, r0, #7
00208ac0 cmp r1, r0
00208ac2 it lt
00208ac4 movlt r1, r0
00208ac6 mov r0, r1
00208ac8 cmp r1, #0
00208aca it lt
00208acc addlt r0, r1, #7
00208ace lsls r3, r3, #2
00208ad0 bic r1, r0, #7
00208ad4 str r1, [sp, #4]
00208ad6 mov r1, r3
00208ad8 cmp r3, #0
00208ada it lt
00208adc addlt r1, r3, #7
00208ade and r3, r3, #7
00208ae2 bic r1, r1, #7
00208ae6 cmp r3, #0
00208ae8 beq.w #0x208c4a
00208b00 adds.w r3, r8, #0xa0
00208b04 it mi
00208b06 addmi.w r3, r8, #0xa7
00208b0a bic r3, r3, #7
00208b0e cmp r1, r3
00208b10 it lt
00208b12 movlt r1, r3
00208b14 cmp r1, #0
00208b16 it lt
00208b18 addlt r1, #7
00208b1a bic r3, r1, #7
00208b1e str r3, [sp]
00208b20 str r2, [sp, #0x10]
00208b22 bl #0x207030
00208b26 mov r6, r0
00208b28 cmp r0, #0
00208b2a it lt
00208b2c addlt r6, r0, #7
00208b2e lsls r3, r0, #0x1d
00208b30 ldr r3, [sp, #0x14]
00208b32 bic r6, r6, #7
00208b36 ldr r2, [sp, #0x10]
00208b38 it ne
00208b3a addne r6, #8
00208b3c cbz r3, #0x208b40
00208b3e adds r5, #8
00208b40 cbz r2, #0x208b46
00208b42 add.w sl, sl, #8
00208b46 ldr r3, [sp]
00208b48 adds r2, r3, r6
00208b4a add r2, r5
00208b4c add.w r2, r2, #0x10a0
00208b50 adds r2, #0x10
00208b52 add.w r2, r2, r7, lsl #1
00208b56 add r2, sl
00208b58 add r2, r7
00208b5a cmp r4, #0
00208b5c beq #0x208c04
00208b5e movs r1, #0
00208b60 mov r0, r4
00208b62 str r2, [sp, #0x10]
00208b64 bl #0x2b028c
00208b6e ldr r3, [sp]
00208b70 add.w r1, r4, #0xcf0
00208b74 add r3, r1
00208b76 mov r0, r3
00208b78 ldr r2, [sp, #8]
00208b7a add r6, r3
00208b7c str r6, [r4, #0x40]
00208b7e add.w r3, r1, r8
00208b82 adds r6, #8
00208bc4 add.w r3, r4, #0x88
00208bc8 strd r1, r3, [r4, #8]
00208bcc add.w r1, r4, #0x90
00208bd0 add.w r3, r4, #0xa0
00208bd4 strd r1, r3, [r4, #0x10]
00208be0 strd r6, r5, [r4, #0x44]
00208be4 str r2, [r4, #0x24]
00208be6 strd r0, r0, [r4, #0x38]
00208bea str.w sb, [r4, #0x78]
00208bee str.w fp, [r4, #0x88]
00208c4a mov r8, r1
00208c4c ldr r7, [sp, #0xc]
00208c4e b #0x208a42
00208c50 ldr r5, [sp, #8]
00208c52 ldr r2, [pc, #0x18]
00208c54 mov r7, r5
00208c56 smull r7, r2, r2, r7
00208c5a asr.w fp, r5, #0x1f
00208c5e rsb fp, fp, r2, asr #5
00208c62 b #0x208a62
00208c70 ldr.w r0, [r0, r1, lsl #2]
00208c74 bx lr
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    actual = [f"{va:08x} {m} {o}".rstrip()
              for lo, hi in BLOCKS
              for va, _, m, o in md.disasm_lite(image[lo-BASE:hi-BASE], lo)]
    need(actual == OPS.strip().splitlines(), "allocator, lane bind and synthesis witnesses")
    md.detail = True
    for va, off, expected in ((0x2089E2, 0x04196C, 0x68DB8BAD),
                              (0x208A94, 0x04196C, 0x68DB8BAD),
                              (0x208C52, 0x041974, 0x10624DD3),
                              (0x204946, 0x03D768, 0x68DB8BAD),
                              (0x204956, 0x03D768, 0x68DB8BAD)):
        i = next(md.disasm(image[va-BASE:va-BASE+4], va, count=1))
        op = i.operands[-1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC and
             ((va+4)&~3)+op.mem.disp-BASE == off and
             unpack_from("<I", image, off)[0] == expected, "direct divisor literal")
    return (unpack_from("<I", image, off)[0] for off in (0x04196C, 0x041974))


def align8(n):
    return (n+7)&~7


def geometry(m, m500):
    # The positive 48000 / selector 50 / two-lane non-small branch.
    f, s, lanes = 48000, 50, 2
    p, w = (m*f*s)>>44, (m*f*20)>>44
    pitch = 4*((m500*f)>>37)
    reserve = align8(lanes*pitch)
    j = ((m*f*s)>>45)*8
    block = align8(4*p)
    max_work = max(align8(16*(j//8)), align8(8*p))
    scratch = max(block+max_work, block+160)
    owner = align8(0x10c+0x34)
    record = 0xcf0+scratch+owner
    bank = record+8
    whole = scratch+owner+reserve+0x10a0+0x10+3*j+align8(pitch)
    result = p,w,(p-w)//2,pitch,reserve,record,bank,whole
    need(result == (240,96,72,384,768,0x1970,0x1978,11504), "nominal arena geometry")
    return result


OUT = (
    (487,110949,"751dea33aca11bc8a929e654abb0cd4b4cea24f8007ef6c12f626f1dcd498d4a"),
    (-1432,-329920,"efa29a9daaf304ec4fb06fcd0c422529d1dbe62f85945444df630a1e127822e4"),
    (-146379,103812,"d3e4eacc8ae4c56357ee49d3942264b0234b1581192f6b532d71536d984790c3"),
    (442092,-308479,"85aa0572856e928a0b5213ea732789f9d6b8f6c0df56f55eafeaf656dc1006bb"),
)
NEXT = (
    "ffe47e5da7f08c92be4ae12d8eec8a766dc13839e96f2ed104e0bcac5a556b7f",
    "a64e5800c921752878a0750b1dd4213b574d6c8dc87fa5d11006ed93a809843c",
)


def sha_words(words):
    return sha256(pack(f"<{len(words)}i", *words)).hexdigest()


def replay(spec, shared=False, restart=False):
    p,w,l,pitch,reserve,record,bank,whole = spec
    arena = bytearray(whole)
    need(bank+reserve <= whole and 4*w == pitch, "active and allocated extents agree for selector 50")
    weights = [(i+1)<<24 for i in range(w)]
    out = []
    for frame in range(2):
        if frame and restart:
            arena[bank:bank+reserve] = bytes(reserve)
        for lane in range(2):
            # One indirect slot is re-bound before each synthetic local call.
            pack_into("<I", arena, record, bank + (0 if shared else pitch*lane))
            a = unpack_from("<I", arena, record)[0]
            h = unpack_from(f"<{w}i", arena, a)
            t = [((i*i*211+i*1303+7103*frame+1301*lane)%500009-250004)
                 * (3 if lane else -1) for i in range(2*p)]
            y = t[l:l+p]
            for i in range(w):
                y[i] = (h[i]*weights[w-1-i] + t[l+i]*weights[i])>>31
            pack_into(f"<{w}i", arena, a, *t[l+p:l+p+w])
            out.append(y)
    return out, tuple(unpack_from(f"<{w}i", arena, bank+pitch*k) for k in range(2))


def examples(spec):
    out, histories = replay(spec)
    w = spec[1]
    need(tuple((y[0],y[w-1],sha_words(y)) for y in out) == OUT, "four complete outputs")
    need(tuple(map(sha_words, histories)) == NEXT, "two distinct retained histories")
    for mode, counts in (({"shared": True},(0,96,96,96)),({"restart": True},(0,0,96,96))):
        changed, _ = replay(spec, **mode)
        need(tuple(sum(a!=b for a,b in zip(x,y,strict=True))
                   for x,y in zip(out,changed,strict=True)) == counts, "lane alias/reset control")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        examples(geometry(*verify(parser.parse_args().unpacked.read_bytes())))
    except (OSError,ValueError) as err:
        parser.exit(2, f"{err}\n")
    print("Verified: CP8 nominal two-lane overlap history, 8 literal bytes and synthetic controls")


if __name__ == "__main__":
    main()
