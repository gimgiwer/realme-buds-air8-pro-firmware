#!/usr/bin/env python3
"""Verify selector-3 training FIR state order and rounded eight-tap accumulation."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC
from map_firmware import DIGEST
from verify_sensor_complex_fft_radix8_butterfly import add, bits, fma, from_bits, mul

OPS = """
4c3c1e ldrd r2, r1, [r4, #0x28]
4c3c2c bl #0x4c1618
4c3c30 str.w r0, [r4, #0x18c]
4c1652 cmp.w sb, #0x7d00
4c1656 it eq
4c1658 cmp r4, #0xf0
4c165a beq #0x4c1680
4c47f2 ldr.w r0, [r4, #0x18c]
4c47f8 movs r7, #3
4c47fe str r5, [sp]
4c4800 str r7, [sp, #4]
4c4802 bl #0x4c188c
4c1896 ldrd r7, sl, [sp, #0x28]
4c189a ldr r2, [r0, #0x14]
4c18aa bl #0x5410c4
4c18c2 ldr r1, [r4, #0x14]
4c18c8 bl #0x54b0ec
4c175e mov r0, r4
4c1766 str r0, [r5, #0x44]
4c1768 mov.w r0, #-1
4c176e add.w r0, r0, r4, lsl #1
4c1772 movs r1, #4
4c1778 uxth r1, r4
4c177c str r0, [r5, #0x48]
4c177e add.w r0, r5, #0x4c
4c1782 str r4, [sp]
4c1784 bl #0x541fa8
4c19ac ldr r0, [r4, #0x2c]
4c1a5c str r1, [r0, #8]
4c19ae ldr r1, [r4, #0x40]
4c19b0 bl #0x54e9e4
4c19c4 mvn r0, #0xf
4c19c8 add.w r3, r0, r7, lsl #2
4c19d4 ldrd r5, r1, [r4, #0x40]
4c19dc ldr r5, [r5, #0xc]
4c19e0 str r5, [r1, #-0xc]
4c19ec ldr r1, [r1, #8]
4c19f0 str r1, [r5, #-0x8]
4c19fa ldr r1, [r1, #4]
4c19fe str r1, [r5, #-0x4]
4c1a06 ldr r1, [r1, r3]
4c1a0c str r1, [r5, r6]
4c1a12 bne #0x4c19d4
4c1944 ldr r0, [r4, #0x5c]
4c194a add.w r8, r0, r7, lsl #2
4c1956 ldr r1, [r4, #0x14]
4c1958 add.w r0, r4, #0x4c
4c195c mov r2, r8
4c195e mov r3, r7
4c1960 bl #0x541b98
4c1964 ldr r0, [r4, #0x18]
4c1966 mov r1, r8
4c1968 mov r2, r0
4c196a mov r3, r7
4c196c bl #0x5422a4
541fa8 push {r4, lr}
541fac ldr r4, [sp, #8]
541fae str r2, [r0, #8]
541fb0 add.w ip, r4, #-1
541fb4 add ip, lr
541fb8 strh.w lr, [r0]
541fbc movs r1, #0
541fc0 lsl.w r2, ip, #2
541fc4 bl #0x554cd6
541fc8 str r0, [r4, #4]
541ba2 ldrh r6, [r0]
541ba6 ldr.w sl, [r0, #4]
541bac add.w r3, r6, #0x40000000
541bb0 subs r3, #1
541bb4 ldr r0, [r0, #8]
541bb6 add.w r5, sl, r3, lsl #2
541bba lsrs r3, r7, #3
541bce lsrs r3, r6, #3
541bd0 and sb, r6, #7
541c0c ldr r3, [r4, #-0x20]
541c12 str r3, [lr, #-0x20]
541c1a vldr s17, [pc, #0x388]
541c4a ldr r3, [r4, #-0x4]
541c4e str r3, [lr, #-0x4]
541c52 vldr s1, [fp, #-0x1c]
541c56 vldr s6, [fp, #-0x18]
541c6e cmp r6, #0
541c98 vldr s16, [r2, #-0x20]
541c9c vldr s15, [r3, #-0x1c]
541ca0 vmov.f32 s31, s1
541ca4 vldr s1, [r2, #-0x1c]
541ca8 vldr s30, [r3, #-0x20]
541cac vmul.f32 s8, s15, s6
541cb0 vmul.f32 s9, s15, s5
541cb4 vmul.f32 s10, s15, s4
541cb8 vmul.f32 s11, s15, s3
541cbc vmul.f32 s12, s15, s7
541cc0 vmul.f32 s13, s15, s2
541cc4 vmul.f32 s14, s16, s15
541cc8 vmul.f32 s15, s15, s1
541cce vldr s29, [r3, #-0x18]
541cd2 vfma.f32 s9, s30, s6
541cd6 vfma.f32 s10, s30, s5
541cde vfma.f32 s11, s30, s4
541ce2 vfma.f32 s12, s30, s3
541ce6 vfma.f32 s13, s30, s7
541cea vfma.f32 s14, s30, s2
541cee vfma.f32 s8, s30, s31
541cf2 vfma.f32 s15, s30, s16
541cfa vfma.f32 s8, s29, s5
541d1a vfma.f32 s15, s29, s6
541d1e vldr s27, [r3, #-0x10]
541d46 vldr s26, [r3, #-0xc]
541d6e vldr s25, [r3, #-8]
541d96 vldr s0, [r3, #-4]
541dbe vfma.f32 s8, s16, s0
541dda vfma.f32 s15, s0, s2
541dde adds r3, #0x20
541de0 cmp r5, r3
541de2 vadd.f32 s24, s24, s8
541de6 vadd.f32 s23, s23, s9
541dea vadd.f32 s22, s22, s10
541dee vadd.f32 s21, s21, s11
541df2 vadd.f32 s20, s20, s12
541df6 vadd.f32 s19, s19, s13
541dfa vadd.f32 s18, s18, s14
541dfe vadd.f32 s17, s17, s15
541e02 bne.w #0x541c98
541e0c cbz r0, #0x541e5a
541e5c vstr s24, [ip, #-0x20]
541e60 vstr s23, [ip, #-0x1c]
541e64 vstr s22, [ip, #-0x18]
541e68 vstr s21, [ip, #-0x14]
541e6c vstr s20, [ip, #-0x10]
541e70 vstr s19, [ip, #-0xc]
541e74 vstr s18, [ip, #-8]
541e78 vstr s17, [ip, #-4]
541e82 add.w lr, lr, #0x20
541e86 add.w ip, ip, #0x20
541e8a bne.w #0x541c0c
541ea2 add.w sl, sl, r3, lsl #5
541eae ands r7, r3, #7
541eb2 beq #0x541efa
541ec6 ldr r3, [r1], #4
541eca str r3, [ip], #4
541ed2 mov r3, r6
541ed4 mov r4, r8
541ed6 vldr s15, [pc, #0xcc]
541eda mov r0, r5
541edc vldmia r0!, {s13}
541ee0 vldmia r4!, {s14}
541ee4 subs r3, #1
541ee6 vfma.f32 s15, s13, s14
541eea bne #0x541edc
541eee vstmia r2!, {s15}
541ef2 add.w r5, r5, #4
541ef6 bne #0x541ec6
541ef8 add sl, lr
541efa ldr r3, [sp, #8]
541efc subs r6, #1
541efe lsrs r5, r6, #2
541f00 ldr r4, [r3, #4]
541f06 add.w r2, sl, #0x10
541f0a add.w r3, r4, #0x10
541f0e ldr r0, [r2, #-0x10]
541f14 str r0, [r3, #-0x10]
541f18 ldr r0, [r2, #-0x1c]
541f1e str r0, [r3, #-0xc]
541f22 ldr r0, [r2, #-0x18]
541f2a str r0, [r3, #-0x18]
541f2e ldr r0, [r2, #-0x14]
541f32 str r0, [r3, #-0x14]
541f36 bne #0x541f0e
541f38 add.w sl, sl, r5, lsl #4
541f3c add.w r4, r4, r5, lsl #4
541f40 ands r6, r6, #3
541f44 beq #0x541f60
541f46 ldr.w r3, [sl]
541f4c str r3, [r4]
541f50 ldr.w r3, [sl, #4]
541f56 str r3, [r4, #4]
541f58 itt ne
541f5a ldr.w r3, [sl, #8]
541f5e str r3, [r4, #8]
"""
TAPS = 240


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def grouped(h, state, sample):
    acc = 0.
    for j in range(0, TAPS, 8):
        s = mul(h[j+1], state[sample+j+1])
        for k in (0, 2, 3, 4, 5, 6, 7):
            s = fma(h[j+k], state[sample+j+k], s)
        acc = add(acc, s)
    return acc


def scalar(h, state, sample):
    acc = 0.
    for j in range(TAPS):
        acc = fma(h[j], state[sample+j], acc)
    return acc


def verify(image):
    require(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def offset(address):
        if address < 0x00540000:
            return address - 0x004C0000 + 0x1E780C
        return address - 0x00540000 + 0x1C8EA0

    def insn(address):
        i = offset(address)
        item = next(cs.disasm(image[i:i+4], address, 1), None)
        require(item is not None, f"decode {address:#x}")
        return item

    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        item = insn(int(p, 16))
        actual = f"{item.mnemonic} {item.op_str}".strip()
        require(actual == expected, f"{p}: expected {expected}, got {actual}")

    for site in (0x541C1A, 0x541ED6):
        op = insn(site).operands[-1]
        p = offset(((site+4) & ~3) + op.mem.disp)
        require(op.mem.base == ARM_REG_PC and p == 0x1CAE44
                and unpack_from("<I", image, p)[0] == 0, f"zero seed {site:#x}")

    n = 240
    require((n//8, TAPS//8, TAPS+n-1, (TAPS-1)*4) == (30, 30, 479, 956),
            "ordinary output/tap group geometry and retained history")

    # Fixture 1: the tap-1 product is rounded before fusing tap 0.
    h = [0.] * TAPS
    state = [0.] * (2*TAPS-1)
    h[0], h[1] = from_bits(0x3F7FFFFE), 1.
    state[0], state[1] = from_bits(0x3F800001), -1.
    require((bits(grouped(h, state, 0)), bits(scalar(h, state, 0)))
            == (0xA8800000, 0), "first two tap terms distinguish accumulation")

    # Fixture 2: adding rounded eight-tap blocks is not a continuous FMA chain.
    h[0], h[1], h[8], h[9] = 1., 0., 2.**-24, -1.
    state[:10] = [1.] * 10
    require((bits(grouped(h, state, 0)), bits(scalar(h, state, 0)))
            == (0x33800000, 0), "adding eight-tap partials preserves half-ulp term")

    # Fixture 3: a newest- and oldest-sample tap straddle the block boundary.
    impulse = [0.] * TAPS
    impulse[0], impulse[-1] = 1., 2.
    reversed_taps = impulse[::-1]
    incoming = [float(v) for v in range(1, n+1)]
    joined = [0.] * (TAPS-1) + incoming
    outputs = [grouped(reversed_taps, joined, i) for i in (0, 238, 239)]
    history = joined[n:n+TAPS-1]
    require(outputs == [1., 239., 242.] and history == incoming[1:],
            "first block ends on correct retained indices")
    joined_next = history + [float(v) for v in range(n+1, 2*n+1)]
    require(grouped(reversed_taps, joined_next, 0) == 245.,
            "next block reuses the original second input sample")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Sensor training FIR accumulation verification failed: {error}\n")
    print("ok: 240-tap eight-term blocks, scalar remainder order, and 239-sample FIR history")


if __name__ == "__main__":
    main()
