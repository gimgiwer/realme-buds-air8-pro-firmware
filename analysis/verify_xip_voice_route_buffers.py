#!/usr/bin/env python3
"""Check the eight XIP voice route arrays and ordinary buffer allocation."""

from argparse import ArgumentParser
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, FLASH = 0x0C018000, 0x2C018000
# descriptor, ID, route head, input keys, input domain/format,
# output keys, output domain/format, output groups
ROWS = (
    (0x206EF0, 0x010800, 0x206F08, (0x2000,), 0, 0x0403, (0x1400,), 0, 0x0403, (1,)),
    (0x206ED8, 0x010B00, 0x206F1C, (0x2309,), 0, 0x0403, (0x2000,), 0, 0x0403, (2,)),
    (0x206EC0, 0x010010, 0x206F30, (0x1101,), 1, 0x0804, (0x2309,), 0, 0x0403, (1,)),
    (0x206EA8, 0x000100, 0x206F44, (0x400, 0x402, 0x403, 0x406, 0x40F), 1, 0x0804,
     (0x1101,), 1, 0x0804, (0,)),
    (0x206E90, 0x020000, 0x206F80, (0x2, 0x0, 0x101, 0x1, 0x200), 1, 0x0804,
     (0x403, 0x400, 0x406, 0x402, 0x40F), 1, 0x0804, (3, 1, 4, 2, 6)),
    (0x206E78, 0x010000, 0x206FE4, (0x2300, 0x2302, 0x2304, 0x2306, 0x2308), 0, 0x0403,
     (0x0, 0x1, 0x2, 0x101, 0x200), 1, 0x0804, (1, 2, 3, 4, 5)),
    (0x206E60, 0x000300, 0x207048, (0x0, 0x1, 0x2, 0x101, 0x200), 0, 0x0200,
     (0x2300, 0x2302, 0x2304, 0x2306, 0x2308), 0, 0x0403, (1, 2, 3, 4, 5)),
    (0x206E48, 0x010C00, 0x2070AC, (0x0,), 0, 0x0200, (), 0, 0, ()),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def sizes(descriptors, samples, bins):
    unique = {}
    for tag, key, domain, fmt, group in descriptors:
        # Direction and later format/group changes do not replace the first entry.
        unique.setdefault((key, domain), (tag, fmt, group))
    private, grouped = {}, defaultdict(list)
    for key, (_, fmt, group) in unique.items():
        n = bins if key[1] == 1 else samples
        length = n * (fmt >> 8)
        if group:
            grouped[group].append(length)
        else:
            private[key] = length
    return private, {group: max(lengths) for group, lengths in grouped.items()}


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def ins(pc, expected):
        off = pc - XIP
        got = next(cs.disasm(data[off:off + 4], pc, count=1), None)
        need(got and f"{got.mnemonic} {got.op_str}" == expected, f"{pc:#x} {expected}")
        return got

    def literal(pc, expected, off, value):
        ref = ins(pc, expected).operands[1]
        need(ref.type == ARM_OP_MEM and ref.mem.base == ARM_REG_PC, f"PC-relative {pc:#x}")
        need(((pc + 4) & ~3) + ref.mem.disp - XIP == off, f"literal offset {off:#x}")
        need(unpack_from("<I", data, off)[0] == value, f"literal value {off:#x}")

    routes = []
    cursor = 0x206F08
    for desc, mid, start, ins_keys, din, fin, out_keys, dout, fout, groups in ROWS:
        n = len(ins_keys) + len(out_keys)
        need(start == cursor and len(groups) == len(out_keys), f"contiguous rows for {mid:#x}")
        need(unpack_from("<I", data, desc + 4)[0] == mid, f"module ID at {desc:#x}")
        need(unpack_from("<IH", data, desc + 12) == (FLASH + start, n), f"head/count for {mid:#x}")
        group_rows = [unpack_from("<5H", data, start + 10 * i) for i in range(n)]
        explicit = [(0, key, din, fin, 0) for key in ins_keys]
        explicit += [(1, key, dout, fout, group) for key, group in zip(out_keys, groups, strict=True)]
        need(group_rows == explicit, f"ten-byte rows for {mid:#x}")
        routes.extend(group_rows)
        cursor += n * 10
    need(cursor == 0x2070B6 and len(routes) == 43, "430-byte footprint")
    need(Counter(r[0] for r in routes) == {0: 24, 1: 19}, "input/output tag population")
    inputs = {(k, d) for t, k, d, _, _ in routes if t == 0}
    outputs = {(k, d) for t, k, d, _, _ in routes if t == 1}
    need(len(outputs) == 19 and len(inputs | outputs) == 24, "distinct stored keys")
    need(inputs - outputs == {(k, 0) for k in (0x0, 0x1, 0x2, 0x101, 0x200)}, "outside input keys")
    need(unpack_from("<I", data, 0x206EA8)[0] == 0, "placeholder table word")
    # Compare exactly one already independently owned CP route; never annotate it here.
    a = unpack_from("<5H", data, 0x206F76)
    b = unpack_from("<5H", data, 0x206E12)
    need(a[:4] == b[:4] == (1, 0x1101, 1, 0x0804) and (a[4], b[4]) == (0, 4), "shared CP endpoint")
    checked = """
c107702 ldr r3, [r1, #0xc]
c107708 ldrh r0, [r1, #0x10]
c10770e add.w r0, r0, r0, lsl #2
c107716 add.w r0, r3, r0, lsl #1
c10771e ldrh r2, [r1, #0x12]
c107722 strh r2, [r1, #0x12]
c107724 adds r3, #0xa
c10772a ldrb r2, [r3]
c10772c cmp r2, #0
c107730 cmp r2, #1
c10773c strh r6, [r1, #0x14]
c1077a8 bl #0xc107610
c1077cc add.w r3, r3, r2, lsl #1
c1077fe ldrh r3, [r7, #0x14]
c107800 ldrh.w r8, [r7, #0x12]
c107806 add r3, r8
c107810 lsl.w r8, r8, #1
c107814 lsl.w sb, r3, #1
c107822 ldr r3, [r7, #0xc]
c107824 add r3, r8
c107826 adds r3, #2
c107828 ldrh r2, [r3, #2]
c10782a ldrh.w ip, [r3, #6]
c10782e strh.w ip, [sp, #0x18]
c107832 cmp r2, #1
c107834 ite eq
c107848 bl #0xc107610
c1078b0 ldrh.w r0, [lr, #2]
c1078c8 ldrh r6, [r2]
c1078ca cmp r6, r0
c1078d2 ldrh.w r8, [r2, #2]
c1078d6 ldrh.w r6, [lr, #4]
c1078da cmp r8, r6
c1078e2 str r2, [sb, #4]!
c107616 ldr.w r8, [r2]
c107622 ldrh.w r2, [r8]
c107636 ldrh.w lr, [r4]
c10763a cmp lr, r2
c107642 ldrh.w sb, [r4, #2]
c107646 ldrh.w lr, [r8, #2]
c10764a cmp sb, lr
c10764e mov r0, r4
c10766c movs r2, #6
c10766e bl #0xc1b6510
c107672 ldrh r3, [r7, #8]
c107674 ldr r1, [r7, #0xc]
c107676 ldrh.w r2, [r8, #4]
c10767a strh r3, [r4, #0x14]
c10767e str r1, [r4, #0xc]
c107682 strh r2, [r4, #0x10]
c107686 str.w r4, [r1, r3, lsl #2]
c107902 movs r2, #0x90
c107906 bl #0xc1b6530
c107920 add.w r3, r3, r0, lsl #3
c107926 cmp r2, r1
c107928 it hi
c10793a ldrh r3, [r1, #4]
c10793c ldr.w lr, [r1, #0xc]
c107940 ldrh r0, [r1, #0x14]
c107942 lsrs r2, r3, #8
c107944 mul r2, lr, r2
c107948 cmp r0, #0
c10794a bne #0xc10791c
c10794c strd lr, r8, [sp]
c107950 adds r1, #8
c107956 bl #0xc106c80
c107966 adds r7, #8
c107968 cmp r7, #0x90
c107972 ldr r1, [r3, #4]
c107976 beq #0xc107966
c10797c bl #0xc106bf8
c107980 str r0, [r4, r7]
c10799c ldrh r1, [r2, #0x14]
c10799e cbz r1, #0xc1079aa
c1079a4 ldr.w r1, [r7, r1, lsl #3]
c1079a8 str r1, [r2, #8]
c106c8c lsr.w r3, r3, #8
c106cf6 mul r2, r6, r3
c106d34 strd r7, r6, [r4]
c106d38 strh r5, [r4, #8]
c107a80 ldrd r1, r3, [fp]
c107a84 lsrs r2, r3, #4
c107a86 cmp r2, #0x10
c107a8c beq #0xc107b48
c107a96 blx r3
c107aa4 ldrh.w r2, [fp, #0x14]
c107aa8 ldrh.w r6, [fp, #0x12]
c107ae0 ldrh r0, [r7, #2]
c107af6 ldrh r4, [r2]
c107af8 cmp r4, r0
c107b00 ldrh.w ip, [r2, #2]
c107b04 ldrh r4, [r7, #4]
c107b06 cmp ip, r4
c107b0e str r2, [ip, #4]!
c107b14 add.w r7, r7, #0xa
c107b48 movs r3, #0
c107b4a str r3, [r0, #4]
c107b4c b #0xc107aa4
c107ce2 strh.w r2, [r4, #0x4c]
c107d10 str r3, [r4, #0x50]
c107d30 bl #0xc1076dc
c107e58 bl #0xc107a44
"""
    for line in checked.strip().splitlines():
        pc, op = line.split(" ", 1)
        ins(int(pc, 16), op)
    for pc, expected in (
        (0x0C107834, ("ite eq", "ldrheq.w r5, [r4, #0x50]", "ldrhne.w r5, [r4, #0x4c]")),
        (0x0C107928, ("it hi", "strhi r2, [r3, #4]")),
    ):
        off = pc - XIP
        got = tuple(f"{op.mnemonic} {op.op_str}" for op in cs.disasm(data[off:off + 12], pc,
                                                                      count=len(expected)))
        need(got == expected, f"conditional operands {pc:#x}")
    literal(0x0C107D0E, "ldr r3, [pc, #0x1b8]", 0x0EFEC8, 0x01000081)
    literal(0x0C107E90, "ldr r3, [pc, #0x3c]", 0x0EFED0, 0x02000101)
    private, maxima = sizes((r for r in routes if r[0] == 1), 240, 257)
    need(private == {(0x1101, 1): 2056} and maxima == dict.fromkeys(range(1, 7), 2056),
         "19-output working storage example")
    private, maxima = sizes([(0, 0x1101, 1, 0x0804, 0), (1, 0x1101, 1, 0x0403, 4),
                             (1, 0x1101, 0, 0x0403, 1), (1, 0x1102, 1, 0x0804, 1)], 240, 257)
    need(private == {(0x1101, 1): 2056} and maxima == {1: 2056}, "first key and max-group model")


def main():
    ap = ArgumentParser(description=__doc__)
    ap.add_argument("image", type=Path)
    args = ap.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError, ValueError) as err:
        ap.exit(1, f"{err}\n")
    print("XIP voice routes: 43 rows (430 bytes), exact keys and group allocation checks passed")


if __name__ == "__main__":
    main()
