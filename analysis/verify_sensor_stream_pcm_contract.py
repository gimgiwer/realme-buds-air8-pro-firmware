#!/usr/bin/env python3
"""Verify three local Sensor PCM contracts, direct labels, and ordinary profile inputs."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST
from verify_sensor_base10_approximations import rn, word

WORDS = (
    (0x1D1C58,(0x20313238,0x2030497C,0x20304700)),
    (0x1D1C68,(0x453B8000,0x2030486C,0x20304738)),
    (0x1D1D08,(0x20313258,0x203048F8,0x20304700,0x453B8000,0x20304874,0x20304738)),
    (0x1D1DD8,(0x2030486C,0x20313238)),
    (0x1D1E4C,(0x20304874,0x20313258)),
    (0x1D1F48,(0x20313278,0x20304A38,0x20304700,0x453B8000,0x203049C4,0x20304738)),
    (0x1D1FF0,(0x203049C4,0x20313278)),
)
LABELS = (
    (0x1E53CC,0x2030486C,b"CALL_TX\0"),
    (0x1E53D4,0x20304874,b"CALL_RX\0"),
    (0x1E5458,0x203048F8,b"algo_process_call_playback_open\0"),
    (0x1E54DC,0x2030497C,b"algo_process_call_capture_open\0"),
    (0x1E5524,0x203049C4,b"AUDIO_RX\0"),
    (0x1E5598,0x20304A38,b"algo_process_audio_playback_open\0"),
)
OPS = """
548d1c push {r4, r5, r6, r7, lr}
548d1e ldr r4, [pc, #0x98]
548d20 vpush {d8}
548d24 mov lr, r4
548d26 mov ip, r0
548d28 ldm.w ip!, {r0, r1, r2, r3}
548d2c stm.w lr!, {r0, r1, r2, r3}
548d30 sub sp, #0x1c
548d32 str r3, [sp, #4]
548d34 str r2, [sp]
548d36 ldm.w ip, {r0, r1, r2, r3}
548d3a stm.w lr, {r0, r1, r2, r3}
548d3e ldr r5, [pc, #0x7c]
548d40 ldr r0, [r4, #0x18]
548d42 mov r2, r5
548d44 ldr r3, [r4]
548d46 str r0, [sp, #8]
548d48 ldr r1, [pc, #0x74]
548d4a movs r0, #0x46
548d4c bl #0x543574
548d58 mov.w r2, #0x3e8
548d5c vldr s15, [r4]
548d60 ldr r3, [r4, #8]
548d62 vcvt.f32.u32 s14, s15
548d66 mul r3, r2, r3
548d6a vmov s15, r3
548d6e vcvt.f32.u32 s15, s15
548d72 vdiv.f32 s16, s15, s14
548d76 vldr s1, [pc, #0x50]
548d7a vmov.f32 s0, s16
548d7e movs r1, #0x60
548d80 ldr r0, [pc, #0x48]
548d82 bl #0x5492ec
548da4 ldr r1, [pc, #0x28]
548da6 movs r0, #0x45
548da8 bl #0x543574
548dac movs r0, #0
548dae add sp, #0x1c
548db0 vpop {d8}
548db4 pop {r4, r5, r6, r7, pc}
548db6 nop
548dd4 push {r4, r5, r6, r7, lr}
548dd6 ldr r4, [pc, #0x90]
548dd8 vpush {d8}
548ddc mov lr, r4
548dde mov ip, r0
548de0 ldm.w ip!, {r0, r1, r2, r3}
548de4 stm.w lr!, {r0, r1, r2, r3}
548de8 sub sp, #0x1c
548dea str r3, [sp, #4]
548dec str r2, [sp]
548dee ldm.w ip, {r0, r1, r2, r3}
548df2 stm.w lr, {r0, r1, r2, r3}
548df6 ldr r5, [pc, #0x74]
548df8 ldr r0, [r4, #0x18]
548dfa mov r2, r5
548dfc ldr r3, [r4]
548dfe str r0, [sp, #8]
548e00 ldr r1, [pc, #0x6c]
548e02 movs r0, #0x46
548e04 bl #0x543574
548e08 mov.w r2, #0x3e8
548e0c vldr s15, [r4]
548e10 ldr r3, [r4, #8]
548e12 vcvt.f32.u32 s14, s15
548e16 mul r3, r2, r3
548e1a vmov s15, r3
548e1e vcvt.f32.u32 s15, s15
548e22 vdiv.f32 s16, s15, s14
548e26 vldr s1, [pc, #0x4c]
548e2a vmov.f32 s0, s16
548e2e movs r1, #0x60
548e30 ldr r0, [pc, #0x44]
548e32 bl #0x5492ec
548e54 ldr r1, [pc, #0x24]
548e56 movs r0, #0x45
548e58 bl #0x543574
548e5c movs r0, #0
548e5e add sp, #0x1c
548e60 vpop {d8}
548e64 pop {r4, r5, r6, r7, pc}
548e66 nop
548ec8 push {r4, r5, r6, lr}
548eca mov r6, r0
548ecc ldr r0, [pc, #0x68]
548ece mov r4, r1
548ed0 mov r5, r2
548ed2 bl #0x549478
548ed6 ldr r3, [pc, #0x64]
548ed8 ldr r3, [r3, #4]
548eda cmp r3, #2
548edc beq #0x548f12
548ede cmp r3, #4
548ee0 beq #0x548eec
548ee2 ldr r0, [pc, #0x54]
548ee4 bl #0x5494e4
548ee8 movs r0, #0
548eea pop {r4, r5, r6, pc}
548eec cmp r5, #0
548eee beq #0x548ee2
548ef0 movs r3, #0
548ef2 sub.w ip, r4, #4
548ef6 ldr r2, [r6]
548ef8 ldr.w r1, [r2, r3, lsl #2]
548efc adds r3, #1
548efe asrs r1, r1, #1
548f00 cmp r5, r3
548f02 str r1, [ip, #4]!
548f06 bne #0x548ef6
548f08 ldr r0, [pc, #0x2c]
548f0a bl #0x5494e4
548f0e movs r0, #0
548f10 pop {r4, r5, r6, pc}
548f12 ldr r0, [r6]
548f14 cmp r5, #0
548f16 beq #0x548ee2
548f18 movs r3, #0
548f1a subs r0, #2
548f1c subs r1, r4, #2
548f1e ldrsh ip, [r0, #2]!
548f22 adds r3, #1
548f24 cmp r5, r3
548f26 strh ip, [r1, #2]!
548f2a bne #0x548f1e
548f2c ldr r0, [pc, #8]
548f2e bl #0x5494e4
548f32 movs r0, #0
548f34 pop {r4, r5, r6, pc}
548f40 mov r3, r0
548f42 push {r4, r5, r6, lr}
548f44 ldr r0, [pc, #0x64]
548f46 ldr r5, [r3]
548f48 mov r4, r1
548f4a mov r6, r2
548f4c bl #0x549478
548f50 ldr r3, [pc, #0x5c]
548f52 ldr r3, [r3, #4]
548f54 cmp r3, #2
548f56 beq #0x548f88
548f58 cmp r3, #4
548f5a beq #0x548f66
548f5c ldr r0, [pc, #0x4c]
548f5e bl #0x5494e4
548f62 movs r0, #0
548f64 pop {r4, r5, r6, pc}
548f66 cmp r6, #0
548f68 beq #0x548f5c
548f6a movs r3, #0
548f6c subs r0, r5, #4
548f6e subs r1, r4, #4
548f70 ldr r2, [r0, #4]!
548f74 adds r3, #1
548f76 cmp r6, r3
548f78 str r2, [r1, #4]!
548f7c bne #0x548f70
548f7e ldr r0, [pc, #0x2c]
548f80 bl #0x5494e4
548f84 movs r0, #0
548f86 pop {r4, r5, r6, pc}
548f88 cmp r6, #0
548f8a beq #0x548f5c
548f8c movs r3, #0
548f8e subs r0, r5, #2
548f90 subs r1, r4, #2
548f92 ldrsh ip, [r0, #2]!
548f96 adds r3, #1
548f98 cmp r6, r3
548f9a strh ip, [r1, #2]!
548f9e bne #0x548f92
548fa0 ldr r0, [pc, #8]
548fa2 bl #0x5494e4
548fa6 movs r0, #0
548fa8 pop {r4, r5, r6, pc}
549014 push {r4, r5, r6, r7, lr}
549016 ldr r4, [pc, #0x90]
549018 vpush {d8}
54901c mov lr, r4
54901e mov ip, r0
549020 ldm.w ip!, {r0, r1, r2, r3}
549024 stm.w lr!, {r0, r1, r2, r3}
549028 sub sp, #0x1c
54902a str r3, [sp, #4]
54902c str r2, [sp]
54902e ldm.w ip, {r0, r1, r2, r3}
549032 stm.w lr, {r0, r1, r2, r3}
549036 ldr r5, [pc, #0x74]
549038 ldr r0, [r4, #0x18]
54903a mov r2, r5
54903c ldr r3, [r4]
54903e str r0, [sp, #8]
549040 ldr r1, [pc, #0x6c]
549042 movs r0, #0x46
549044 bl #0x543574
549048 mov.w r2, #0x3e8
54904c vldr s15, [r4]
549050 ldr r3, [r4, #8]
549052 vcvt.f32.u32 s14, s15
549056 mul r3, r2, r3
54905a vmov s15, r3
54905e vcvt.f32.u32 s15, s15
549062 vdiv.f32 s16, s15, s14
549066 vldr s1, [pc, #0x4c]
54906a vmov.f32 s0, s16
54906e movs r1, #0x60
549070 ldr r0, [pc, #0x44]
549072 bl #0x5492ec
549094 ldr r1, [pc, #0x24]
549096 movs r0, #0x45
549098 bl #0x543574
54909c movs r0, #0
54909e add sp, #0x1c
5490a0 vpop {d8}
5490a4 pop {r4, r5, r6, r7, pc}
5490e4 mov r3, r0
5490e6 push {r4, r5, r6, lr}
5490e8 ldr r0, [pc, #0x64]
5490ea ldr r5, [r3]
5490ec mov r4, r1
5490ee mov r6, r2
5490f0 bl #0x549478
5490f4 ldr r3, [pc, #0x5c]
5490f6 ldr r3, [r3, #4]
5490f8 cmp r3, #2
5490fa beq #0x54912c
5490fc cmp r3, #4
5490fe beq #0x54910a
549100 ldr r0, [pc, #0x4c]
549102 bl #0x5494e4
549106 movs r0, #0
549108 pop {r4, r5, r6, pc}
54910a cmp r6, #0
54910c beq #0x549100
54910e movs r3, #0
549110 subs r0, r5, #4
549112 subs r1, r4, #4
549114 ldr r2, [r0, #4]!
549118 adds r3, #1
54911a cmp r6, r3
54911c str r2, [r1, #4]!
549120 bne #0x549114
549122 ldr r0, [pc, #0x2c]
549124 bl #0x5494e4
549128 movs r0, #0
54912a pop {r4, r5, r6, pc}
54912c cmp r6, #0
54912e beq #0x549100
549130 movs r3, #0
549132 subs r0, r5, #2
549134 subs r1, r4, #2
549136 ldrsh ip, [r0, #2]!
54913a adds r3, #1
54913c cmp r6, r3
54913e strh ip, [r1, #2]!
549142 bne #0x549136
549144 ldr r0, [pc, #8]
549146 bl #0x5494e4
54914a movs r0, #0
54914c pop {r4, r5, r6, pc}
5492fe mov r5, r0
549300 ldr.w r6, [r8]
549304 mov sb, r1
549306 vmov.f32 s16, s0
54930a vmov.f32 s17, s1
54930e cmp r6, #0
54937c vldr s0, [pc, #0x8c]
549380 vdiv.f32 s15, s17, s16
549384 vmul.f32 s16, s16, s0
549388 movs r2, #0
54938a vcvt.u32.f32 s15, s15
54938e vcvt.u32.f32 s16, s16
549392 mvn r1, #0x80000000
549396 add.w r4, r4, r4, lsl #2
54939a add.w r3, r8, r4, lsl #3
54939e mov r0, r2
5493a0 vstr s15, [r3, #0x18]
5493a4 vstr s16, [r3, #4]
5493a8 strd r1, r2, [r3, #8]
5493ac str.w sb, [r3, #0x20]
"""


def profile_args(rate,length):
    duration = rn(rn(Fraction(1000*length))/rn(Fraction(rate)))
    return word(duration),int(rn(Fraction(3000)/duration)),int(rn(duration*1000))


def output_words(which,width,n,lanes):
    if width not in (2,4) or not n:
        return []
    x = lanes[0][:n]
    if which == "CALL_TX" and width == 4:
        return [v >> 1 for v in x]
    return x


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
    for start,words in WORDS:
        assert unpack_from(f"<{len(words)}I",image,start) == words
    for start,va,label in LABELS:
        assert va == 0x20300140 + start - 0x1E0CA0
        assert image[start:start+len(label)] == label
    assert sum(4*len(words) for _,words in WORDS) == 96
    assert sum(len(label) for *_,label in LABELS) == 121
    assert profile_args(16000,240) == (0x41700000,200,15000)
    assert profile_args(32000,240) == (0x40F00000,400,7500)
    assert profile_args(48000,240) == (0x40A00000,600,5000)
    assert profile_args(44100,128) == (0x4039C278,1033,2902)
    d = [[-3,-1,3,5], [100,100,100,100]]
    assert output_words("CALL_TX",4,4,d) == [-2,-1,1,2]
    for which in ("CALL_TX","CALL_RX","AUDIO_RX"):
        assert output_words(which,2,4,d) == d[0]
        assert output_words(which,3,4,d) == output_words(which,4,0,d) == []
        if which != "CALL_TX":
            assert output_words(which,4,4,d) == d[0]


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image",type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError,ValueError,AssertionError,StopIteration) as error:
        parser.exit(1,f"sensor PCM contract verification failed: {error}\n")
    print("ok: three distinct saved stream states, scalar PCM counts and fixed profile inputs")


if __name__ == "__main__":
    main()
