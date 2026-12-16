#!/usr/bin/env python3
"""Verify ordinary spatial delay-stage prefilter arithmetic and scratch history."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from verify_xip_f32_eq_trig_kernels import bits, fused, rn

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
UPPER = 0x0035C000 - 0x019B88
LITERALS = (
    (0x0C0E044C, 0x0C86D4, 0x3E8269F3),
    (0x0C0E0460, 0x0C86D8, 0x3E12EFF4),
    (0x0C0E0464, 0x0C86DC, 0x3E92EFF4),
    (0x0C0E0468, 0x0C86E0, 0xBF2E4506),
    (0x0C0E04BE, 0x0C86E4, 0x3E99999A),
    (0x0C1B5B02, 0x19DB0C, 0x0035D165),
)


def need(ok, what):
    if not ok:
        raise ValueError(what)


def replay(x, old_mix, state, coef):
    """Model the finite ordered recurrence and postfilter subtraction."""
    x1, x2, y1, y2 = tuple(map(rn, state))
    a2, b0, b1, a1, k = coef
    out, mix, no_fuse = [], [], []
    for value, old in zip(x, old_mix, strict=True):
        t = rn(-a2 * y2)
        t = fused(b0, x2, t)
        t = fused(b1, x1, t)
        t = fused(-a1, y1, t)
        y = fused(b0, value, t)
        x1, x2, y1, y2 = value, x1, y, y1
        out.append(y)
        mix.append(fused(-k, y, old))
        no_fuse.append(rn(old - rn(k * y)))
    return tuple(tuple(map(bits, v)) for v in (out, mix, (x1, x2, y1, y2), no_fuse))


def advance(buf, n, k):
    for i in range(k):
        buf[i] = buf[n+i]
    return buf[:k]


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def ops(pc, *expected, base=XIP):
        p = pc-base
        insns = list(cs.disasm(d[p:p+4*len(expected)], pc, count=len(expected)))
        need(len(insns) == len(expected), f"instruction count {pc:#x}")
        for i, exp in zip(insns, expected, strict=True):
            need(f"{i.mnemonic} {i.op_str}" == exp, f"{i.address:#x}: {exp}")

    for site, file, word in LITERALS:
        at = site-XIP
        i = next(cs.disasm(d[at:at+4], site, count=1), None)
        need(i is not None, f"literal load {site:#x}")
        op = i.operands[1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC-relative load {site:#x}")
        need(((site+4) & ~3) + op.mem.disp - XIP == file, f"literal offset {site:#x}")
        need(unpack_from("<I", d, file)[0] == word, f"exact operand {file:#x}")

    ops(0x0C0DF89C, "ldr.w r2, [r4, #0xb8]", "str r2, [sp]", "ldrd r1, r2, [r4, #0xa8]", "bl #0xc0e03e0")
    ops(0x0C0E03E0, "push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}", "sub sp, #0xc")
    ops(0x0C0E03E8, "ldr r3, [sp, #0x34]", "mov r4, r0")
    ops(0x0C0E0408, "ldrd r5, lr, [sp, #0x50]", "ldr r3, [r4, #4]", "ldr.w fp, [r0]", "add r3, r1",
        "add.w r3, r5, r3, lsl #2", "str.w fp, [r3]", "vldmia r0!, {s15}", "ldr r3, [r4, #8]",
        "mov fp, r1", "add r3, r1", "add.w r3, lr, r3, lsl #2", "vstr s15, [r3]", "vldmia r8!, {s15}",
        "ldr r3, [r4, #0xc]", "add r3, r1", "adds r1, #1", "add.w r3, sl, r3, lsl #2", "cmp r2, r1",
        "vstr s15, [r3]", "bne #0xc0e040c")

    ops(0x0C0E0448, "ldr.w sb, [sp, #0x30]", "vldr s6, [pc, #0x284]", "vldr s13, [sb]", "vldr s9, [sb, #4]",
        "vldr s14, [sb, #8]", "vldr s10, [sb, #0xc]", "vldr s11, [pc, #0x274]", "vldr s7, [pc, #0x274]",
        "vldr s8, [pc, #0x274]")
    ops(0x0C0E0472, "add.w r3, sl, r3, lsl #2", "b #0xc0e0480", "vmov.f32 s14, s15", "vmov.f32 s13, s12")
    ops(0x0C0E0480, "vnmul.f32 s15, s6, s10", "vfma.f32 s15, s9, s11", "vfma.f32 s15, s13, s7",
        "vldr s12, [r3]", "vfms.f32 s15, s14, s8", "vfma.f32 s15, s12, s11", "cmp fp, r1",
        "vmov.f32 s10, s14", "vmov.f32 s9, s13", "vstmia r3!, {s15}", "add.w r1, r1, #1",
        "bne #0xc0e0478", "ldr r0, [sp, #4]", "vstr s13, [sb, #4]", "vstr s12, [sb]",
        "vstr s15, [sb, #8]", "vstr s14, [sb, #0xc]", "vldr s13, [pc, #0x224]")
    ops(0x0C0E04C6, "ldr r3, [r4, #0xc]", "vldr s15, [r0]", "add r3, r2", "add.w r3, sl, r3, lsl #2",
        "vldr s14, [r3]", "vfms.f32 s15, s14, s13", "cmp r2, fp", "vstmia r0!, {s15}", "add.w r2, r2, #1",
        "bne #0xc0e04c6")

    ops(0x0C0E057A, "ldr r3, [sp, #0x34]", "ldr r2, [sp, #0x34]", "lsls r5, r3, #2", "ldr r3, [sp, #0x50]",
        "add.w r0, r3, r2, lsl #2", "mov r1, r3", "ldr r2, [r4, #4]", "bl #0xc1b5b00",
        "ldr r1, [sp, #0x54]", "ldr r2, [r4, #8]", "adds r0, r1, r5", "bl #0xc1b5b00",
        "mov r1, sl", "ldr r2, [r4, #0xc]", "adds r0, r1, r5", "bl #0xc1b5b00")
    ops(0x0C1B5B00, "push {r0}", "ldr r0, [pc, #8]", "mov ip, r0", "pop {r0}", "bx ip")
    ops(0x0035D164, "push {r4, lr}", "lsrs r4, r2, #2", "beq #0x35d1aa", "mov lr, r4",
        "add.w ip, r0, #0x10", "add.w r3, r1, #0x10", "vldr s15, [ip, #-0x10]", "vstr s15, [r3, #-0x10]",
        "vldr s15, [ip, #-0xc]", "vstr s15, [r3, #-0xc]", "vldr s15, [ip, #-8]", "vstr s15, [r3, #-8]",
        "vldr s15, [ip, #-4]", "subs.w lr, lr, #1", "add.w r3, r3, #0x10", "add.w ip, ip, #0x10",
        "vstr s15, [r3, #-0x14]", "bne #0x35d174", "add.w r0, r0, r4, lsl #4", "add.w r1, r1, r4, lsl #4",
        "ands r2, r2, #3", "beq #0x35d1c4", "ldr r3, [r0]", "subs r2, #1", "str r3, [r1]",
        "beq #0x35d1c4", "ldr r3, [r0, #4]", "cmp r2, #1", "str r3, [r1, #4]", "itt ne",
        "ldrne r3, [r0, #8]", "strne r3, [r1, #8]", "pop {r4, pc}", base=UPPER)

    sizes = unpack_from("<3I", d, 0x23DC34)
    need(sizes == (115, 215, 215), "stored scratch prefix lengths")
    need(advance(list("abcxy"), 2, 3) == list("cxy"), "forward overlapping copy example")
    for n in (1, 128, 256):
        for size in sizes:
            need(advance(list(range(n+size)), n, size) == list(range(n, n+size)), "word-wise suffix retention")
    coef = unpack_from("<5f", d, 0x0C86D4)
    out, mix, state, no_fuse = replay((.75, -.5, .125, -.25), (.25, -.25, .75, .125), (.1, -.2, .3, -.4), coef)
    need(out == (0x3ED3D42E, 0x3EB9E451, 0x3DFD9E65, 0xBDA3AFAA), "finite filter order")
    need(mix == (0x3E00E717, 0xBEB7C47F, 0x3F367D43, 0x3E188D8D), "finite fused mix")
    need(state == (0xBE800000, 0x3E000000, 0xBDA3AFAA, 0x3DFD9E65), "saved x1 x2 y1 y2 state")
    need(no_fuse == (0x3E00E718, *mix[1:]), "one-ULP separate multiply counterexample")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print("spatial delay-stage prefilter, fused subtraction and retained scratch suffixes: OK")


if __name__ == "__main__":
    main()
