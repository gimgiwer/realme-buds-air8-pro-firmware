#!/usr/bin/env python3
"""Read-only evidence for the 1.1.0.90 ANC IIR bank and playback dynamic EQ."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH, XIP = 0x2C018000, 0x0C018000
ANC, STRIDE, GROUP = 0x2352C4, 0xAA0, 0x2A8
HALF, PAIR_PREFIX = 0x154, 0x20
ANC_END, DEQ, DEQ_END = 0x23B264, 0x23B270, 0x23B2D8
TABLES = ((0x24423C, 0x200CE2B8), (0x244260, 0x200CE2DC),
          (0x244284, 0x200CE300))
SECTIONS = ((1, 8, 6, 5), (2, 8, 8, 5), (1, 8, 8, 5), (1, 8, 8, 5),
            (1, 8, 8, 5), (1, 8, 8, 5), (1, 8, 8, 5), (1, 8, 8, 5), (1, 8, 7, 5))


def annotations():
    for i in range(9):
        for b in range(4):
            p = ANC + i * STRIDE + b * GROUP
            yield p, p + HALF + PAIR_PREFIX, f"anc-iir-default-row-{i}-mask-{1 << b}", "xip-audio-tail.md"
    yield DEQ, DEQ_END, "playback-dynamic-eq-default", "xip-audio-tail.md"


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    need(sha256(d[ANC:ANC_END]).hexdigest() ==
         "0cab64cf71691a01f7786dc754b2cb7adde6831801243952a51a71ac8205413d", "complete nine-row bank")
    need(sha256(d[DEQ:DEQ_END]).hexdigest() ==
         "28af94ae929ad67fed46de58e38b8ac8d7e95ede6505b4b3ecd86334bc312e81", "populated dynamic EQ")
    spans = tuple(annotations())
    need(sum(b-a for a, b, _, _ in spans) == 13496 and len(spans) == 37 and
         all(0x234954 <= a < b <= 0x23B32C for a, b, _, _ in spans) and
         all(x[1] <= y[0] for x, y in zip(spans, spans[1:])), "annotation bounds/count")
    word = lambda p: unpack_from("<I", d, p)[0]

    for i, (src, dst) in enumerate(TABLES):
        expect = (FLASH+ANC,) + (0,) * 8 if i < 2 else tuple(FLASH+ANC+j*STRIDE for j in range(9))
        need(unpack_from("<9I", d, src) == expect and
             0x200C8180 + src - 0x23E104 == dst, f"initialized pointer table {i}")
    need(ANC + 9 * STRIDE == ANC_END and 4 * GROUP == STRIDE and 2 * HALF == GROUP, "bank dimensions")
    paired_coefficients = (0x08000000, -266168037, 131987675, 0x08000000, -266168037, 131987675)
    groups = [[] for _ in range(4)]
    for i, counts in enumerate(SECTIONS):
        for b, count in enumerate(counts):
            p = ANC + i * STRIDE + b * GROUP
            left, right = d[p:p+HALF], d[p+HALF:p+GROUP]
            groups[b].append(left)
            observed, middle, stored = unpack_from("<IHH", left)
            expected_gain = 0 if (b == 0 and i != 1) or (b == 1 and i == 6) else 512
            need((observed, middle, stored) == (expected_gain, 0, count), f"first-half header {i}/{b}")
            need(all(word(p+8+24*j+12) == 1 << 27 for j in range(count)), f"normalized word {i}/{b}")
            need(not any(left[8+24*count:0x140]), f"zero region before final fields {i}/{b}")
            need(unpack_from("<IHH6i", right) == (0, 0, 1, *paired_coefficients), f"paired prefix {i}/{b}")
            # This characterizes repetition but does not claim that the second half is installed.
            q = ANC + b * GROUP + HALF
            need(right == d[q:q+HALF], f"second-half byte equality for mask {1 << b}")
    for b, (items, expected) in enumerate(zip(groups, ((0,1,2,2,2,2,2,2,2), (0,1,1,1,1,5,6,7,7),
                                                       tuple(range(9)), (0,)*9))):
        need(tuple(items.index(x) for x in items) == expected, f"first-half equality classes {1 << b}")

    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def file_offset(addr):
        return addr-XIP if addr >= XIP else 0xB5A8+addr-0x2B9B20

    def ins(a, op, args=None):
        p = file_offset(a)
        i = next(md.disasm(d[p:p+4], a, count=1), None)
        need(i and i.mnemonic.split(".")[0] == op, f"{op} at {a:#x}")
        if isinstance(args, int):
            need(i.operands[-1].type == ARM_OP_IMM and i.operands[-1].imm == args,
                 f"{op} immediate {args:#x} at {a:#x}")
        elif args is not None:
            need(i.op_str == args, f"{op} {args} at {a:#x} (found {i.op_str})")
        return i

    def literal(a, expected, op="ldr"):
        o = ins(a, op).operands[-1]
        need(o.type == ARM_OP_MEM and o.mem.base == ARM_REG_PC, f"PC-relative literal at {a:#x}")
        need(word(file_offset(((a+4)&~3) + o.mem.disp)) == expected, f"literal value at {a:#x}")

    for a, expected in (
        (0x0C0AD2B4, 0x200CE2B8), (0x0C0AD2DC, 0x200CE2DC),
        (0x0C0AD2D8, 0x200CE300), (0x0C0F7878, 0x200CE300), (0x0C0F7880, 0x200F6200),
        (0x0C0F9992, 0x2C21DAFC), (0x0C0DEEDE, 0x2C1BFA1C),
        (0x0C1A3ADA, FLASH+DEQ), (0x002C4852, 0x0C0DE815),
    ):
        literal(a, expected)
    for a, op, args in (
        (0x0C0F8560,"bl",0x0C0F8240), (0x0C0F824E,"bl",0x0C0F9988), (0x0C0F825E,"bl",0x0C0F9988),
        (0x0C0F82E0,"bl",0x0C0AD284), (0x0C0F82F0,"movs",10), (0x0C0F82FE,"b",0x0C0AD284),
        (0x0C0F8304,"movs",4), (0x0C0F830C,"bl",0x0C0AD284), (0x0C0F9988,"cmp",13),
        (0x0C0AD284,"cmp",8), (0x0C0AD286,"bhi",0x0C0AD2E0), (0x0C0AD2E0,"movs",1),
        (0x0C0AD28E,"movw",48000), (0x0C0AD29A,"beq",0x0C0AD2DC),
        (0x0C0AD29C,"movw",50781), (0x0C0AD2A2,"beq",0x0C0AD2D8),
        (0x0C0AD2A4,"movw",44100), (0x0C0AD2AA,"beq",0x0C0AD2B4),
        (0x0C0AD2B6,"ldr","r3, [r6, r4, lsl #2]"), (0x0C0AD2C0,"beq",0x0C0AD2AC),
        (0x0C0AD2C4,"bl",0x0C0B0EA8), (0x0C0AD2C8,"cbnz",0x0C0AD2E4),
        (0x0C0AD320,"bl",0x0C0B0BE4), (0x0C0AD346,"bl",0x0C0B0BE4),
        (0x0C0F787A,"mov",STRIDE), (0x0C0F787E,"ldr","r1, [r3]"), (0x0C0F7882,"bl",0x0C1B5710),
        (0x0C0B0BEE,"ands",1), (0x0C0B0C04,"ands",2), (0x0C0B0C14,"ands",4), (0x0C0B0C24,"ands",8),
        (0x0C0B0C7E,"mov","r1, r5"), (0x0C0B0DB4,"add",GROUP),
        (0x0C0B0CAE,"add",2*GROUP), (0x0C0B0CDE,"add",3*GROUP),
        (0x0C0AEEBE,"ldrh","r4, [r1, #6]"), (0x0C0AEECE,"movs",8), (0x0C0AEEEE,"add",24),
        (0x0C0AEEFC,"mov",1<<27),
        (0x0C1A3ADE,"str","r5, [sp]"), (0x0C1A3AF0,"bl",0x0C0DE610), (0x0C1A3AF4,"str","r0, [r4, #0x10]"),
        (0x0C0DE6EA,"bl",0x0C0DE378), (0x0C0DE388,"ldr","r3, [r1, #0x10]"), (0x0C0DE38E,"str","r3, [r0, #0x140]"),
        (0x0C0DE3DC,"adds",28), (0x0C0DE56C,"adds",28), (0x0C0DE5BE,"add",28),
        (0x0C0DE2F0,"vldr","s14, [r2, #0x14]"), (0x0C0DE30C,"vmov",None),
        (0x0C0DE31A,"vsub",None), (0x0C0DE322,"vfma",None),
        (0x002C4454,"bl",0x002C4850), (0x002C4858,"bx","ip"),
        (0x0C0DE828,"cmp","r1, r3"), (0x0C0DE832,"cmp",16), (0x0C0DE838,"cmp",24),
        (0x0C0DE83E,"ldr","r3, [r0, #0x2a0]"), (0x0C0DE844,"beq",0x0C0DEAE6),
        (0x0C0DEF0C,"cmp",1), (0x0C0DEF1C,"str","r1, [r0, #0x2a0]"),
        (0x0C0DE95C,"bl",0x0C0E13C4), (0x0C0E13E4,"tbh",None),
        (0x0C0E1800,"vdiv",None), (0x0C0E1844,"vdiv",None),
    ):
        ins(a, op, args)
    for src, dst in ((0x0C0B0C7A, 0x0C0B0C8A), (0x0C0B0DB0, 0x0C0B0DC4),
                     (0x0C0B0CA6, 0x0C0B0CBA), (0x0C0B0CE4, 0x0C0B0CF4)):
        ins(src,"mov",HALF)
        ins(dst,"bl",0x0C1B5710)

    need(unpack_from("<5I", d, DEQ) == (0, 0, 0x4079999A, 0, 3), "DEQ header")
    for b, (hz, q) in enumerate(((100, 0.5), (3000, 1.0), (6000, 1.0))):
        need(unpack_from("<I6f", d, DEQ+20+28*b) == (8, 10.0, hz, q, -50.0, 20.0, 200.0), f"DEQ row {b}")
    need(0x0C0E13E8+2*unpack_from("<H", d, file_offset(0x0C0E13F4))[0] == 0x0C0E17F0,
         "DEQ type 8 destination")
    name = b"dynamic_eq_process\0"
    need(d[0x1A7A1C:0x1A7A1C+len(name)] == name, "dynamic EQ consumer name")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("image", type=Path)
    ap.add_argument("--ranges", action="store_true", help="print the conservative annotation manifest")
    args = ap.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError, ValueError) as e:
        ap.exit(2, f"{e}\n")
    if args.ranges:
        for a, b, label, doc in annotations():
            print(f"0x{a:06x}\t0x{b:06x}\t{label}\t{doc}")
    else:
        print("OK: nine ANC IIR defaults, four mask groups, three DEQ bands, 37 bounded annotations")


if __name__ == "__main__":
    main()
