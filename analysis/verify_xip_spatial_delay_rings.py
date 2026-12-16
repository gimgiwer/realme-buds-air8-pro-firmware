#!/usr/bin/env python3
"""Verify nominal spatial delay-ring allocation and the first finite feedback step."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from verify_xip_f32_eq_trig_kernels import bits, fused, rn

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
LITERALS = ((0x0C0DF01E, 0x0C724C, 0x3C23D70A), (0x0C1A3AB8, 0x18BB44, 0x2C255C30))

FIRST = (
    (0x0C0DF11A, 0x11C, 0x120, 0x0C0DF120),
    (0x0C0DF12C, 0x12C, 0x130, 0x0C0DF132),
    (0x0C0DF13E, 0x13C, 0x140, 0x0C0DF144),
    (0x0C0DF150, 0x14C, 0x150, 0x0C0DF156),
    (0x0C0DF162, 0x15C, 0x160, 0x0C0DF168),
    (0x0C0DF176, 0x16C, 0x170, 0x0C0DF17A),
)
SECOND = (
    (0x0C0DF1E4, 0x188, 0x18C, 0x0C0DF1E8),
    (0x0C0DF1F4, 0x198, 0x19C, 0x0C0DF1FA),
    (0x0C0DF206, 0x1A8, 0x1AC, 0x0C0DF20C),
    (0x0C0DF218, 0x1B8, 0x1BC, 0x0C0DF21E),
    (0x0C0DF22A, 0x1C8, 0x1CC, 0x0C0DF230),
    (0x0C0DF23E, 0x1D8, 0x1DC, 0x0C0DF242),
)
ALLOC_STORES = (
    0x0C0DF128, 0x0C0DF13A, 0x0C0DF14C, 0x0C0DF15E, 0x0C0DF170, 0x0C0DF180,
    0x0C0DF1F0, 0x0C0DF202, 0x0C0DF214, 0x0C0DF226, 0x0C0DF23A, 0x0C0DF246,
)


def need(ok, what):
    if not ok:
        raise ValueError(what)


def step(buf, base, cursor, a, b, y, scale):
    drive = fused(b, .5, a)
    k = (cursor - base) // 4
    old = buf[k]
    buf[k] = fused(old, .5, drive)
    cursor -= 4
    if cursor < base:
        cursor += 4 * len(buf)
    return cursor, fused(rn(old - drive), scale, y)


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def ops(pc, *expected):
        p = pc-XIP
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
        need(((site+4) & ~3) + op.mem.disp - XIP == file, f"literal position {site:#x}")
        need(unpack_from("<I", d, file)[0] == word, f"literal value {file:#x}")

    ops(0x0C1A8986, "movs r2, #1", "mov.w lr, #0", "lsr.w ip, ip, r2", "strd lr, lr, [sp, #4]",
        "str.w ip, [sp]", "ldr r0, [sp, #0x50]", "bl #0xc1a3a2c")
    ops(0x0C1A3A38, "mov r7, r2")
    ops(0x0C1A3AAE, "mov.w sb, #0")
    ops(0x0C1A3AB8, "ldr.w lr, [pc, #0x88]", "ldr.w ip, [pc, #0x88]", "str.w lr, [sp, #8]",
        "mov r2, r6", "mov r1, r8", "strd sb, r7, [sp]", "mov r0, r5", "str.w r3, [ip]", "bl #0xc0df258")
    ops(0x0C0DF25C, "ldrd sb, r5, [sp, #0x20]", "cmp.w sb, #1", "mov r7, r0", "mov r6, r1",
        "mov sl, r2", "mov r8, r3", "bne.w #0xc0df3d2")
    ops(0x0C0DF3D2, "mov.w r0, #0x218", "bl #0xc0ddf5c", "cmp r5, #1", "mov r4, r0", "beq.w #0xc0df280",
        "cmp r5, #2", "bne.w #0xc0df280", "movs r3, #1", "str r3, [r0, #0x70]", "b #0xc0df284")
    ops(0x0C0DF280, "movs r3, #0", "str r3, [r4, #0x70]")
    ops(0x0C0DF3C2, "ldr r1, [sp, #0x28]", "bl #0xc0defe4")
    ops(0x0C0DEFE4, "push {r3, r4, r5, lr}", "mov r4, r0", "movs r2, #0x60", "bl #0xc1b5710",
        "ldrd r1, r0, [r4, #0x10]", "ldrd r2, r3, [r4, #0x18]")
    for pc, reg in ((0x0C0DEFF6, "r1"), (0x0C0DF000, "r0"), (0x0C0DF00A, "r2"), (0x0C0DF014, "r3"),
                    (0x0C0DF054, "r2")):
        ops(pc, f"cmp.w {reg}, #0x258", "it ge", f"movge.w {reg}, #0x258")
    ops(0x0C0DF050, "ldrd r2, r3, [r4, #0x20]")
    ops(0x0C0DF05E, "cmp.w r3, #0x258")
    ops(0x0C0DF08A, "it ge", "movge.w r3, #0x258")
    ops(0x0C0DF098, "str r0, [r4, #0x1c]")
    ops(0x0C0DF0BA, "strd r1, r5, [r4, #0x10]", "strd r2, r3, [r4, #0x20]")
    ops(0x0C0DF04C, "str r2, [r4, #0x18]")
    ops(0x0C0DF072, "vmul.f32 s6, s6, s15", "vmul.f32 s7, s7, s15")
    ops(0x0C0DF09A, "vstr s5, [r4, #0x28]", "vstr s6, [r4, #0x2c]", "vstr s7, [r4, #0x30]")
    ops(0x0C0DF184, "cmp r3, #1", "beq #0xc0df1ae")
    ops(0x0C0DF17E, "ldr r3, [r4, #0x70]")
    for j, ((pc, size, ptr, call), ptr_store) in enumerate(zip(FIRST+SECOND, ALLOC_STORES, strict=True)):
        reg = "r0" if j % 6 == 5 else "r3"
        ops(pc, f"str.w r1, [r4, #{size:#x}]")
        ops(call, "bl #0xc0ddf10")
        ops(ptr_store, f"strd {reg}, {reg}, [r4, #{ptr:#x}]")
    ops(0x0C0DF120-2, "movs r0, #4", "bl #0xc0ddf10")
    ops(0x0C0DF1E2, "movs r0, #4", "str.w r1, [r4, #0x188]", "bl #0xc0ddf10")
    ops(0x0C0DDF14, "mul r4, r1, r4")
    ops(0x0C0DDF2A, "mov r2, r4", "movs r1, #0", "bl #0xc1b5ce0")

    ops(0x0C0DF7C6, "add.w r3, r4, #0x11c", "str r3, [sp, #0x30]")
    ops(0x0C0DF87E, "ldr r3, [sp, #0x30]", "strd sl, r3, [sp, #4]")
    ops(0x0C0DF8A6, "bl #0xc0e03e0")
    ops(0x0C0E03E0, "push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}", "sub sp, #0xc")
    ops(0x0C0E046E, "ldr.w lr, [sp, #0x38]")
    ops(0x0C0E04E6, "vmov.f32 s13, #5.000000e-01")
    ops(0x0C0E04F8, "ldr r3, [r4, #0xc]", "vldmia r2!, {s14}", "add r3, r0",
        "add.w r3, sl, r3, lsl #2", "vldr s12, [r3]", "vfma.f32 s14, s12, s13",
        "ldr.w r3, [lr, #8]", "vmov.f32 s12, s14", "vldr s15, [r3]", "vfma.f32 s12, s15, s13",
        "vldr s11, [r4, #0x30]", "vstr s12, [r3]", "ldr.w r3, [lr, #8]", "ldr.w r1, [lr, #4]",
        "subs r3, #4", "cmp r1, r3", "add.w r5, r0, #1", "str.w r3, [lr, #8]", "bls #0xc0e055e",
        "ldr.w r6, [lr]", "vsub.f32 s15, s15, s14", "add.w r3, r3, r6, lsl #2",
        "str.w r3, [lr, #8]", "vldr s14, [r8]", "vfma.f32 s14, s15, s11")
    ops(0x0C0E055E, "vldr s12, [r8]", "vsub.f32 s15, s15, s14", "vmov.f32 s14, s12",
        "vfma.f32 s14, s15, s11", "cmp fp, r0", "vstmia r8!, {s14}")

    lens = unpack_from("<6i", d, 0x23DC30+0x10)
    need(lens == (400, 353, 215, 400, 130, 400), "stock lengths")
    need(tuple(min(v, 600) for v in lens) == lens and 4*sum(lens) == 7592, "positive nominal sizes")
    need(8*sum(lens) == 15184, "conditional two-group nominal total")
    mix_scale = rn(unpack_from("<f", d, 0x23DC30+0x30)[0] * unpack_from("<f", d, 0x0C724C)[0])
    need(bits(mix_scale) == 0x3F000000, "first ring runtime mix scale")
    q = [0.0] * lens[0]
    base = 0x20000000
    cursor = base
    order, examples = [], []
    for k in range(len(q)+1):
        order.append((cursor-base)//4)
        cursor, mixed = step(q, base, cursor, 1.0, 1.0, 10.0, mix_scale)
        if k in (0, len(q)):
            examples.append((bits(q[0]), bits(mixed)))
    need(order == [0, *range(399, 0, -1), 0], "descending wrap visits each working index once")
    need(examples == [(0x3FC00000, 0x41140000), (0x40100000, 0x41200000)],
         "fresh and revisited ring values and mix using the old value")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print("spatial delay-ring allocation, descending cursor and finite feedback: OK")


if __name__ == "__main__":
    main()
