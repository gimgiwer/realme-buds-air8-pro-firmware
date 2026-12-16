#!/usr/bin/env python3
"""Verify finite FIR coefficient convolution and the selected prefix copy."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC
from map_firmware import DIGEST
from verify_sensor_complex_fft_radix8_butterfly import add, bits, fma, from_bits, mul

OPS = """
54a072 mov r2, sb
54a074 movs r1, #0xf0
54a078 mov.w r0, #0x7d00
54a07c bl #0x4c2f80
4c2f98 mov r6, r2
4c3038 addw fp, r6, #0x9ec
4c353c ldr.w r0, [fp, #0x7e0]
4c3540 cbz r0, #0x4c3574
4c3546 movw r0, #0x77c
4c354a blx r1
4c354c mov r5, r0
4c354e addw r0, r6, #0xe0c
4c3552 addw r1, r6, #0x68c
4c3556 movs r2, #0xf0
4c3558 movs r3, #0xf0
4c355a str r5, [sp]
4c355c bl #0x54ee98
4c3560 addw r1, r6, #0xa4c
4c3564 mov r0, r5
4c3566 movs r2, #0xf0
4c3568 bl #0x5410c4
4c356e ldr r1, [r0, #8]
4c3570 mov r0, r5
4c3572 blx r1
54ee98 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
54ee9c sub sp, #0x14
54ee9e str r1, [sp, #0xc]
54eea0 adds r1, r3, r2
54eea2 sub.w fp, r1, #1
54eeaa str r0, [sp, #8]
54eeb0 ldr.w sb, [sp, #0x38]
54eeba and r0, r2, #3
54eebe bic r1, r2, #3
54eec4 rsb.w sl, r1, #0
54eec8 ldr r0, [sp, #8]
54eeca ldr r1, [sp, #0xc]
54eecc vldr s0, [pc, #0x19c]
54eed0 adds r0, #8
54eed2 sub.w ip, r1, #4
54eed6 mvn r6, #1
54eeda mvn r4, #2
54eede movs r7, #0
54eee4 adds r7, #1
54eee6 adds r6, #1
54eee8 add.w ip, ip, #4
54eeec cmp r7, fp
54eeee add.w r4, r4, #1
54eef2 beq.w #0x54f054
54eef6 add.w r8, sb, r7, lsl #2
54eefa vmov.f32 s2, s0
54eefe movs r0, #0
54ef00 cmp r2, #4
54ef06 str.w r0, [sb, r7, lsl #2]
54ef0a blo #0x54efae
54ef0c ldr r1, [sp, #4]
54ef14 mov.w sb, #0
54ef18 mov fp, ip
54ef1c sub.w sb, sb, #4
54ef20 adds r1, #0x10
54ef22 cmp sl, sb
54ef24 sub.w fp, fp, #0x10
54ef28 beq #0x54efa4
54ef2a adds.w lr, r7, sb
54ef2e bmi #0x54ef48
54ef30 cmp lr, r3
54ef32 bge #0x54ef48
54ef34 vldr s4, [r1, #-8]
54ef38 vldr s6, [fp, #4]
54ef3c vmul.f32 s4, s6, s4
54ef40 vadd.f32 s2, s2, s4
54ef44 vstr s2, [r8]
54ef48 subs.w r5, lr, #1
54ef4c bmi #0x54ef66
54ef4e cmp r5, r3
54ef50 bge #0x54ef66
54ef52 vldr s4, [r1, #-4]
54ef56 vldr s6, [fp]
54ef5a vmul.f32 s4, s6, s4
54ef5e vadd.f32 s2, s2, s4
54ef62 vstr s2, [r8]
54ef66 adds.w r5, r6, sb
54ef6a bmi #0x54ef84
54ef6c cmp r5, r3
54ef6e bge #0x54ef84
54ef70 vldr s4, [r1]
54ef74 vldr s6, [fp, #-4]
54ef78 vmul.f32 s4, s6, s4
54ef7c vadd.f32 s2, s2, s4
54ef80 vstr s2, [r8]
54ef84 adds.w r5, r4, sb
54ef88 bmi #0x54ef1c
54ef8a cmp r5, r3
54ef8c bge #0x54ef1c
54ef8e vldr s4, [r1, #4]
54ef92 vldr s6, [fp, #-8]
54ef96 vmul.f32 s4, s6, s4
54ef9a vadd.f32 s2, s2, s4
54ef9e vstr s2, [r8]
54efa2 b #0x54ef1c
54efa4 rsb.w lr, sb, #0
54efa8 ldr.w sb, [sp, #0x38]
54efac mov fp, r0
54efae ldr r0, [sp, #0x10]
54efb0 cmp r0, #0
54efb2 beq #0x54eee4
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def terms(k, n, m):
    return range(max(0,k-m+1), min(n,k+1))


def output(k, a, b):
    y = 0.
    for j in terms(k,len(a),len(b)):
        y = add(y, mul(a[j], b[k-j]))
    return y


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

    site = 0x54EECC
    op = insn(site).operands[-1]
    p = offset(((site+4) & ~3) + op.mem.disp)
    require(op.mem.base == ARM_REG_PC and p == 0x1D7F0C
            and unpack_from("<I", image, p)[0] == 0, "positive zero accumulator seed")

    n = m = keep = 240
    length = n+m-1
    require(length*4 == 0x77C, "full temporary buffer")
    require((0x68C+4*m, 0xA4C+4*keep, 0xE0C+4*n) == (0xA4C,0xE0C,0x11CC),
            "independent adjacent ranges in the caller's record")
    require(0x9EC+0x7E0 == 0x11CC, "constructor predicate field")
    term_counts = [len(terms(k,n,m)) for k in range(length)]
    require(term_counts[:keep] == list(range(1,241))
            and term_counts[keep:] == list(range(239,0,-1)),
            "full valid term-count ramp")
    require(tuple(map(sum, (term_counts, term_counts[:keep], term_counts[keep:])))
            == (57600,28920,28680), "retained and discarded valid-product counts")
    require(list(terms(0,n,m)) == [0] and list(terms(length-1,n,m)) == [239],
            "first and last output term")
    a,b = [0.]*n,[0.]*m
    a[0],a[-1],b[0],b[-1] = 1.,2.,3.,4.
    require([output(k,a,b) for k in (0,1,238,239,240,477,478)] == [3.,0.,0.,10.,0.,0.,8.],
            "prefix and full-result synthetic endpoint geometry")
    a[0],a[1],b[0],b[1] = 0.0625,0.625,from_bits(0x3FC00001),1.
    require((bits(output(1,a,b)), bits(fma(a[1],b[0],mul(a[0],b[1]))))
            == (0x3F800000,0x3F800001), "separate product versus fused substitute")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Sensor FIR coefficient convolution verification failed: {error}\n")
    print("ok: 479-step coefficient convolution, ascending products and 240-word prefix copy")


if __name__ == "__main__":
    main()
