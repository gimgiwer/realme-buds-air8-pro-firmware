#!/usr/bin/env python3
"""Check the nominal CP-resident audio profiling callback and two literal pools."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
ROOT = 0x00200A4C  # Use 0x20000A4C in the existing CP-base walk.
POOLS = (
    (0x01DBEC, 0x01DC04, "cp-resident-elevoc-profile-state-and-cadence", (
        (0x00200A5E, 0x2001E578), (0x00200A60, 0x2001E570),
        (0x00200A64, 0x2001E594), (0x00200A6E, 0x2001E56C),
        (0x00200A84, 0xEAFEAFEB), (0x00200A90, 0x01501500),
    )),
    (0x01DC0C, 0x01DC1C, "cp-resident-elevoc-profile-report-literals", (
        (0x00200AE4, 0x2001E41C), (0x00200B0A, 0x2001E44C),
        (0x00200AB6, 0x200B8670), (0x00200AC8, 0x0A7C5AC5),
    )),
)
ANNOTATIONS = tuple((start, end, tag) for start, end, tag, _ in POOLS)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        if 0x00200000 <= addr < 0x00200B78:
            return 0x01D0C8 + addr - 0x00200000
        if 0x00200B80 <= addr < 0x0020E290:
            return 0x01DCA8 + addr - 0x00200B80
        if 0x002B0200 <= addr < 0x002B96F8:
            return 0x0020B0 + addr - 0x002B0200
        raise ValueError(f"Unmapped code address {addr:#x}")

    def ins(addr, mnemonic, args=None):
        f = off(addr)
        i = next(md.disasm(d[f:f + 4], addr, count=1), None)
        need(i and i.mnemonic.split(".")[0] == mnemonic, f"{addr:#x} {mnemonic}")
        if isinstance(args, int):
            op = i.operands[-1]
            need(op.type == ARM_OP_IMM and op.imm == args, f"{addr:#x} immediate {args:#x}")
        elif args is not None:
            need(i.op_str == args, f"{addr:#x} operands {args}")
        return i

    def literal(addr, value, f=None):
        m = ins(addr, "ldr").operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"PC literal at {addr:#x}")
        p = off(((addr + 4) & ~3) + m.mem.disp)
        need((f is None or f == p) and unpack_from("<I", d, p)[0] == value, f"{addr:#x} literal")

    # Ground the new root in the existing ordinary audio descriptor.
    ins(0x00207516, "movs", 1)
    literal(0x00207518, 0x2001E580)
    ins(0x00207520, "bl", 0x002B28A0)
    need(0x042180 + 0x2001E580 - 0x20010300 == 0x050400, "descriptor file mapping")
    need(unpack_from("<5I", d, 0x050400) == (0, ROOT | 1, 0, 0, 0), "resident work callback")
    ins(ROOT, "push")
    ins(0x00200A50, "bl", 0x002B6FBC)
    ins(0x00200A54, "mov", "r6, r0")
    ins(0x00200A56, "bl", 0x002B2FE0)
    ins(0x00200A5A, "bl", 0x002B6FBC)
    ins(0x00200A62, "subs", "r0, r0, r6")
    ins(0x002B2FE4, "ldrh", "r2, [r3, #6]")
    ins(0x002B2FE6, "cbz", 0x002B2FFA)
    ins(0x002B2FF0, "ldr", "r3, [r3, #0xc]")
    ins(0x002B2FF4, "blx", "r3")
    need(unpack_from("<I", d, 0x242D94)[0] == 0x00207695, "co_process vtable pointer")
    ins(0x00207694, "b", 0x00207E00)

    prev = 0x01D0C8
    for start, end, tag, refs in POOLS:
        need(prev <= start < end <= 0x01DC40 and end - start == 4 * len(refs), tag)
        for i, (src, value) in enumerate(refs):
            literal(src, value, start + 4 * i)
        prev = end
    for f, prefix in ((0x05029C, b"elevoc CP maximun"), (0x0502CC, b"elevoc minimun")):
        end = d.index(b"\0", f, f + 0x30)
        need(d[f:end].startswith(prefix) and d[f:end].endswith(b"cost ticks %d, cost us %d\n"),
             "existing max/min format evidence")

    ins(0x00200A86, "add", 1)
    ins(0x00200A8A, "str", "r3, [r6]")
    ins(0x00200A8C, "mul", "r3, r2, r3")
    ins(0x00200A92, "add", 0xA80000)
    ins(0x00200A96, "add", 0xA80)
    ins(0x00200A9E, "cmp", "r3, r2")
    ins(0x00200AA0, "bls", 0x00200AB6)
    ins(0x00200B20, "str", "r3, [r6]")
    ins(0x00200B16, "movs", 0)
    need(unpack_from("<I", d, 0x0503EC)[0] == 0, "initial profile count")
    mask = (1 << 32) - 1
    need((0xEAFEAFEB * 195) & mask == 1, "modular cadence inverse")
    should_report = lambda count: ((0xEAFEAFEB * count + 0xA80000 + 0xA80) & mask) <= 0x01501500
    need(not any(should_report(c) for c in range(1, 195)) and should_report(195),
         "first report after a zeroed count")

    ins(0x00200AC2, "bl", 0x002B6E88)
    ins(0x00200ACC, "lsr", 5)
    ins(0x00200AD0, "umull", "r3, ip, sb, ip")
    ins(0x00200AD4, "add", "r2, fp, fp, lsl #2")
    ins(0x00200AD8, "lsr", 7)
    ins(0x00200ADC, "lsls", 1)
    ins(0x00200ADE, "udiv", "r2, r2, ip")
    ins(0x00200AE6, "blx", "sl")
    ins(0x00200AF0, "bl", 0x002B6E88)
    ins(0x00200AF4, "mov", "r3, r0")
    ins(0x00200AF6, "lsrs", 5)
    ins(0x00200AF8, "umull", "ip, r3, sb, r3")
    ins(0x00200AFC, "add", "r2, sl, sl, lsl #2")
    ins(0x00200B00, "lsrs", 7)
    ins(0x00200B02, "lsls", 1)
    ins(0x00200B04, "udiv", "r2, r2, r3")
    ins(0x00200B0C, "blx", "r8")
    literal(0x002B6E88, 0x200B96E8)
    ins(0x002B6E8C, "lsrs", 2)
    hz, = unpack_from("<I", d, 0x00B598)
    need(hz == 24_000_000 and (((hz >> 2) >> 5) * 0x0A7C5AC5) >> 39 == 60,
         "initialized clock gives divisor 60")
    need(sum(end - start for start, end, _ in ANNOTATIONS) == 40, "typed byte total")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
    print("OK: 1 CP resident profiling root, 40 literal bytes, report at 195 and initial divisor 60")
