#!/usr/bin/env python3
"""Verify the finite spatial delay pairs and the bounded five-ring dataflow."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_OP_REG, ARM_REG_SP
from verify_xip_f32_eq_trig_kernels import bits, fused, rn

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000


def need(ok, what):
    if not ok:
        raise ValueError(what)


def pair(old_a, old_b, scratch, input_scale, mix_scale, mix):
    drive = rn(input_scale * scratch)
    next_a = fused(old_a, .5, drive)
    next_b = rn(fused(old_b, .5, old_a) - drive)
    d = rn(rn(old_a - old_b) - drive)
    return next_a, next_b, fused(mix_scale, d, mix)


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

    ops(0x0C0DF7C6, "add.w r3, r4, #0x11c", "str r3, [sp, #0x30]", "add.w r3, r4, #0x12c",
        "str r3, [sp, #0x34]", "add.w r3, r4, #0x13c", "str r3, [sp, #0x38]", "add.w r3, r4, #0x14c",
        "str r3, [sp, #0x3c]", "add.w r1, r4, #0x16c", "add.w r3, r4, #0x15c")
    ops(0x0C0DF808, "mov r8, r1", "mov r7, r3", "b #0xc0df8ca")
    ops(0x0C0DF8CA, "movw r3, #0xbb80", "cmp r2, r3", "ble #0xc0df80e")
    ops(0x0C0DF868, "ldr r3, [sp, #0x3c]", "strd r7, r8, [sp, #0x18]", "str r3, [sp, #0x14]",
        "ldr r3, [sp, #0x38]", "lsl.w fp, sb, #9", "str r3, [sp, #0x10]", "ldr r3, [sp, #0x34]",
        "mov r0, r4", "str r3, [sp, #0xc]", "ldr r3, [sp, #0x30]", "strd sl, r3, [sp, #4]")
    ops(0x0C0DF8A6, "bl #0xc0e03e0")
    ops(0x0C0E03E0, "push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}", "sub sp, #0xc",
        "str r3, [sp, #4]", "ldr r3, [sp, #0x34]", "mov r4, r0", "ldrd r5, r6, [sp, #0x3c]",
        "ldrd r7, ip, [sp, #0x44]", "cmp r3, #0", "ldr.w sl, [sp, #0x58]")
    ops(0x0C0E0406, "mov sb, r5", "ldrd r5, lr, [sp, #0x50]")
    ops(0x0C0E0444, "mov r5, sb")
    ops(0x0C0E046E, "ldr.w lr, [sp, #0x38]")
    ops(0x0C0E04EC, "mov sb, r6")
    ops(0x0C0E04F6, "str r1, [sp, #4]")
    ops(0x0C0E05AA, "mov r6, sb", "vmov.f32 s13, #5.000000e-01", "mov sb, sl", "movs r2, #0",
        "ldr r1, [sp, #4]", "ldr r5, [sp, #0x3c]", "ldr.w r8, [sp, #0x54]", "b #0xc0e05ec")
    ops(0x0C0E05EC, "vldr s12, [r4, #0x34]", "vldmia r8!, {s14}", "vmul.f32 s14, s14, s12", "ldr r3, [r5, #8]",
        "vmov.f32 s12, s14", "vldr s15, [r3]", "vfma.f32 s12, s15, s13", "vstr s12, [r3]")
    ops(0x0C0E061E, "ldr r3, [r6, #8]", "vmov.f32 s12, s15", "vldr s11, [r3]",
        "vfma.f32 s12, s11, s13", "vsub.f32 s12, s12, s14", "vldr s10, [r4, #0x38]", "vstr s12, [r3]")
    ops(0x0C0E064C, "vldr s12, [r1]", "vsub.f32 s15, s15, s11", "vsub.f32 s15, s15, s14",
        "vmov.f32 s14, s12", "vfma.f32 s14, s15, s10", "vstr s14, [r1]", "vldr s12, [r4, #0x3c]",
        "vldmia sb!, {s14}", "vmul.f32 s14, s14, s12", "ldr r3, [r7, #8]", "vmov.f32 s12, s14",
        "vldr s15, [r3]", "vfma.f32 s12, s15, s13", "vstr s12, [r3]")
    ops(0x0C0E0698, "ldr.w r3, [ip, #8]", "vmov.f32 s12, s15", "vldr s11, [r3]",
        "vfma.f32 s12, s11, s13", "vsub.f32 s12, s12, s14", "vldr s10, [r4, #0x40]", "vstr s12, [r3]")
    ops(0x0C0E05BE, "ldr.w r0, [ip]", "vsub.f32 s15, s15, s11", "add.w r3, r3, r0, lsl #2",
        "str.w r3, [ip, #8]", "vldr s12, [lr]", "vsub.f32 s15, s15, s14", "vmov.f32 s14, s12",
        "vfma.f32 s14, s15, s10", "cmp r2, fp", "vstmia r1!, {s14}")
    ops(0x0C0E06B4, "ldr.w r3, [ip, #8]", "ldr.w r0, [ip, #4]", "subs r3, #4", "cmp r0, r3",
        "str.w r3, [ip, #8]", "bhi.w #0xc0e05be", "vldr s12, [lr]", "vsub.f32 s15, s15, s11", "b #0xc0e05d2")
    for pc, reg, branch in ((0x0C0E060A, "r5", 0x0C0E061E), (0x0C0E0638, "r6", 0x0C0E064C)):
        ops(pc, f"ldr r3, [{reg}, #8]", f"ldr r0, [{reg}, #4]", "subs r3, #4", "cmp r0, r3",
            f"str r3, [{reg}, #8]", f"bls #{branch:#x}", f"ldr r0, [{reg}]", "add.w r3, r3, r0, lsl #2",
            f"str r3, [{reg}, #8]")
    ops(0x0C0E0682, "ldr r3, [r7, #8]", "ldr r0, [r7, #4]", "subs r3, #4", "cmp r0, r3", "mov lr, r1",
        "str r3, [r7, #8]", "bls #0xc0e0698", "ldr r0, [r7]", "add.w r3, r3, r0, lsl #2", "str r3, [r7, #8]")

    a, b = 0x0C0E03E0, 0x0C0E06D2
    body = list(cs.disasm(d[a-XIP:b-XIP], a))
    need(body and body[-1].address+body[-1].size == b, "complete bounded delay worker decode")
    used_stack = set()
    for ins in body:
        for op in ins.operands:
            if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_SP:
                used_stack.add(op.mem.disp)
                if ins.mnemonic in ("ldrd", "strd"):
                    used_stack.add(op.mem.disp+4)
            if op.type == ARM_OP_REG and op.reg == ARM_REG_SP:
                need(ins.mnemonic in ("add", "sub") and ins.op_str == "sp, #0xc",
                     f"no derived address of a stacked descriptor at {ins.address:#x}")
    need(used_stack == {4, 0x30, 0x34, 0x38, 0x3C, 0x40, 0x44, 0x48, 0x50, 0x54, 0x58},
         "bounded worker does not use caller SP+0x1c = local SP+0x4c")

    need(unpack_from("<2I", d, 0x23DC38) == (215, 215), "both pair prefix lengths")
    scale = unpack_from("<f", d, 0x0C724C)[0]
    w1, g1, w2, g2 = tuple(rn(scale * x) for x in unpack_from("<4f", d, 0x23DC64))
    need(tuple(map(bits, (w1, g1, w2, g2))) == (0x3ECCCCCC, 0x3F000000, 0x3F028F5C, 0x3E999999),
         "stored percentage-to-F32 conversion, distinct from prefilter subtract")
    need(unpack_from("<I", d, 0x0C86E4)[0] == 0x3E99999A, "existing prefilter scale word")
    first = pair(.25, -.125, .75, w1, g1, .0625)
    second = pair(.125, -.375, .625, w2, g2, first[2])
    swapped = pair(.25, -.125, .75, w1, g1, pair(.125, -.375, .625, w2, g2, .0625)[2])[2]
    need(tuple(map(bits, first)) == (0x3ED99999, 0xBDE66664, 0x3DCCCCCE), "first pair")
    need(tuple(map(bits, second)) == (0x3EC33333, 0xBEC33333, 0x3E1E147B), "second pair receives first mix")
    need(bits(swapped) == 0x3E1E147C, "one-ULP pair-order counterexample")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print("spatial delay-pair order and bounded descriptor use: OK")


if __name__ == "__main__":
    main()
