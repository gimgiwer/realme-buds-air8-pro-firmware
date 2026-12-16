#!/usr/bin/env python3
"""Verify the four local stereo-kernel tables and both word-pair loops."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, DATA_ALIAS = 0x0C018000, 0x2C018000
ROWS = (
    (0x203EE8, "e55082272f14ec42cf8c863b1cde28fa288dbdd0e392ddde54e9512d46d67501"),
    (0x204008, "2922dbd23cbb3a43b1c11a376195e1e2db85f5eb7b6490f35bc1c06be91bfb55"),
    (0x204128, "77ba16e37fb8a0f49198b8447a0c648313d253ee001c6e93bf71676f284405bf"),
    (0x204248, "bb4f99520507d467b0c93f5dbb556c079cf1c46ab2ab402f012edd6e5557b1df"),
)


def need(ok: bool, what: str) -> None:
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def verify(d: bytes) -> None:
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(addr: int, mnemonic: str, args: str | int | None):
        off = addr - XIP
        i = next(md.disasm(d[off:off + 4], addr, count=1), None)
        need(i is not None and i.mnemonic == mnemonic, f"{addr:#x} {mnemonic}")
        if isinstance(args, int):
            op = i.operands[-1]
            need(op.type == ARM_OP_IMM and op.imm == args, f"{addr:#x} target {args:#x}")
        elif args is not None:
            need(i.op_str == args, f"{addr:#x} operands {args}")
        return i

    for addr, mnemonic, args in (
        (0x0C0DF3BA, "movs", "r3, #0"),
        (0x0C0DF3BE, "strd", "r3, r3, [r4, #0x210]"),
        (0x0C0DF498, "b", 0x0C0DF3B4),
        (0x0C0DF6A0, "mov", "r7, r1"),
        (0x0C0DF6A4, "lsr.w", "r8, r2, #1"),
        (0x0C0DF6B6, "movw", "r3, #0xbb80"),
        (0x0C0DF6BA, "ldr", "r2, [r4, #0x60]"),
        (0x0C0DF6BC, "cmp", "r2, r3"),
        (0x0C0DF6BE, "ldr.w", "r3, [r4, #0xa0]"),
        (0x0C0DF6C2, "ble", 0x0C0DF766),
        (0x0C0DF6C4, "cmp", "r3, #1"),
        (0x0C0DF6C6, "beq.w", 0x0C0DFB4E),
        (0x0C0DF766, "cmp", "r3, #1"),
        (0x0C0DF768, "beq.w", 0x0C0DFC14),
        (0x0C0DFB4E, "ldr.w", "r0, [r4, #0x214]"),
        (0x0C0DFB52, "cmp", "r0, #0"),
        (0x0C0DFB54, "ble.w", 0x0C0DF6CA),
        (0x0C0DFB58, "cmp.w", "r8, #0"),
        (0x0C0DFB5C, "beq.w", 0x0C0DF7BC),
        (0x0C0DFB62, "movs", "r3, #0"),
        (0x0C0DFB64, "mov", "sb, r2"),
        (0x0C0DFB6E, "adds", "r1, r7, #4"),
        (0x0C0DFB70, "b", 0x0C0DFB9C),
        (0x0C0DFC14, "ldr.w", "r0, [r4, #0x214]"),
        (0x0C0DFC18, "cmp", "r0, #0"),
        (0x0C0DFC1A, "ble.w", 0x0C0DF76C),
        (0x0C0DFC1E, "cmp.w", "r8, #0"),
        (0x0C0DFC22, "beq.w", 0x0C0DF7BC),
        (0x0C0DFC28, "movs", "r3, #0"),
        (0x0C0DFC2A, "mov", "sb, r2"),
        (0x0C0DFC34, "adds", "r1, r7, #4"),
        (0x0C0DFC36, "b", 0x0C0DFC3C),
        (0x0C0DF730, "ssat", "r2, #0x18, r2"),
    ):
        ins(addr, mnemonic, args)

    # Each pool is ordered A/B/C/D, even though its LDR instructions are not.
    for pool, loads in (
        (0x0C7B88, (0x0C0DFB60, 0x0C0DFB6A, 0x0C0DFB6C, 0x0C0DFB66)),
        (0x0C7D70, (0x0C0DFC26, 0x0C0DFC30, 0x0C0DFC32, 0x0C0DFC2C)),
    ):
        for j, (load, reg, (row, _)) in enumerate(zip(loads, ("r2", "r6", "r5", "ip"), ROWS)):
            i = ins(load, "ldr.w" if reg == "ip" else "ldr", None)
            dest, ptr = i.operands
            need(i.reg_name(dest.reg) == reg and ptr.type == ARM_OP_MEM and
                 ptr.mem.base == ARM_REG_PC and ((load + 4) & ~3) + ptr.mem.disp == XIP + pool + j * 4,
                 f"{load:#x} pointer load")
            need(unpack_from("<I", d, pool + j * 4)[0] == DATA_ALIAS + row, f"{load:#x} row address")

    # The loops have matching instruction layouts despite separate successors.
    for loop in (0x0C0DFB98, 0x0C0DFC38):
        for rel, mnemonic, args in (
            (0x00, "ldr.w", "r0, [r4, #0x214]"),
            (0x04, "ldr.w", "r2, [r7, r3, lsl #3]"),
            (0x08, "add.w", "lr, r6, r0, lsl #2"),
            (0x0C, "vmov", "s15, r2"),
            (0x10, "ldr.w", "r2, [r1, r3, lsl #3]"),
            (0x14, "vcvt.f32.s32", "s12, s15"),
            (0x18, "vmov", "s15, r2"),
            (0x1C, "vcvt.f32.s32", "s13, s15"),
            (0x20, "vldr", "s15, [lr]"),
            (0x24, "add.w", "lr, ip, r0, lsl #2"),
            (0x28, "vldr", "s11, [lr]"),
            (0x2C, "vmul.f32", "s14, s15, s13"),
            (0x30, "add.w", "lr, r5, r0, lsl #2"),
            (0x34, "add.w", "r0, sb, r0, lsl #2"),
            (0x38, "vldr", "s9, [r0]"),
            (0x3C, "vmul.f32", "s15, s12, s15"),
            (0x40, "vfma.f32", "s14, s11, s12"),
            (0x44, "vldr", "s10, [lr]"),
            (0x48, "vfma.f32", "s15, s11, s13"),
            (0x4C, "vmul.f32", "s14, s14, s9"),
            (0x50, "vmul.f32", "s15, s15, s10"),
            (0x54, "vcvt.s32.f32", "s14, s14"),
            (0x58, "vcvt.s32.f32", "s15, s15"),
            (0x5C, "vmov", "r2, s14"),
            (0x60, "str.w", "r2, [r7, r3, lsl #3]"),
            (0x64, "vmov", "r2, s15"),
            (0x68, "str.w", "r2, [r1, r3, lsl #3]"),
            (0x6C, "adds", "r3, #1"),
            (0x6E, "cmp", "r3, r8"),
            (0x70, "bne", loop),
            (0x72, "ldr", "r3, [r4, #0x70]"),
        ):
            ins(loop + rel, mnemonic, args)

    for start, expected in ROWS:
        need(sha256(d[start:start + 288]).hexdigest() == expected, f"72 binary32 words at {start:#x}")
    a, b, c, other = (unpack_from("<72f", d, start) for start, _ in ROWS)
    need(b[0] == 0 and b[36] == 1 and 0 < other[36] < 4e-16, "cross peak and tiny nonzero direct gain")
    need(all(abs(x + y - 1) < 4e-7 for x, y in zip(b, other)), "near-complementary input weights")
    need(all(abs(a[i] - c[-i]) < 5e-16 for i in range(72)), "near-mirrored output scales")

    # These synthetic examples match the fused binary32 model for both pairs.
    # They do not execute the ARM loop.
    def f32(x: float) -> float:
        return unpack("<f", pack("<f", x))[0]

    for index, x0, x1, expected in ((18, 400, -100, (150, 0)), (36, 17, -11, (-6, 10))):
        y0 = int(f32(a[index] * f32(other[index] * x0 + f32(b[index] * x1))))
        y1 = int(f32(c[index] * f32(other[index] * x1 + f32(b[index] * x0))))
        need((y0, y1) == expected, f"example stored lane words at index {index}")


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("OK: four XIP PCM lane-mix rows, both rate-path references, and ordered stores")


if __name__ == "__main__":
    main()
