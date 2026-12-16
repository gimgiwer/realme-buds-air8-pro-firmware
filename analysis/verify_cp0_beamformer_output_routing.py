#!/usr/bin/env python3
"""Verify the ordinary CP0 beamformer callback's fixed prefixes and final copies."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
ANNOTATIONS = ()


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def check_host_routes():
    n = 257

    def pairs(tag, count=n):
        return b"".join(pack("<2I", tag, i) for i in range(count))

    x, y, z = (pairs(i) for i in (0x0400, 0x0402, 0x0403))
    filtered0, filtered1, alternative = pairs(1, 160), pairs(2, 104), pairs(3)
    total_bytes = n << 3
    anf_suffix = (n-104) << 3
    complex_suffix = anf_suffix - 0x1C0

    def route(enabled, control):
        if not enabled:
            return bytes(x), bytes(z), bytes(y)
        o0, o1, o2 = (bytearray(total_bytes) for _ in range(3))
        o1[:len(filtered1)] = filtered1
        o1[0x340:0x340+anf_suffix] = z[0x340:0x340+anf_suffix]
        o0[:len(filtered0)] = filtered0
        if control:
            o2[:] = alternative
            o0[:total_bytes] = o2[:total_bytes]
        else:
            o0[0x500:0x500+complex_suffix] = x[0x500:0x500+complex_suffix]
            o2[:total_bytes] = x[:total_bytes]
        return bytes(o0), bytes(o1), bytes(o2)

    want1 = filtered1 + z[104*8:]
    need((total_bytes, anf_suffix, complex_suffix) == (2056, 1224, 776),
         "nominal synthetic pair lengths and suffix arithmetic")
    need(route(False, 0) == (x, z, y), "disabled slots 0/2/1")
    zero = route(True, 0)
    need(zero == (filtered0+x[160*8:], want1, x), "zero control keeps both worker prefixes")
    one = route(True, 1)
    need(one == (alternative, want1, alternative), "nonzero control replaces the entire first output")
    for result in (zero, one):
        need(all([i for _, i in iter_unpack("<2I", arr)] == list(range(n)) for arr in result),
             "copy preserves each local bin index")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    cp_rows = tuple(iter_unpack("<BB4H", image[0x206D98:0x206DD4]))
    need(cp_rows == (
        (0, 0, 0x0400, 1, 0x0804, 0), (0, 0, 0x0402, 1, 0x0804, 0), (0, 0, 0x0403, 1, 0x0804, 0),
        (1, 0, 0x0800, 1, 0x0804, 1), (1, 0, 0x0802, 1, 0x0804, 2), (1, 0, 0x0805, 1, 0x0804, 3),
    ), "already mapped six beamformer binding rows")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)

    instructions = """
2056a0 movs r1, #0x68
2056a4 bl #0x204a3c
2056a8 str r0, [r4, #0x10]
2056ac movs r1, #0xa0
2056b0 bl #0x2053d0
2056b4 str r0, [r4, #0x14]
205734 ldr r3, [r1]
205736 ldr r5, [r3, #8]
205738 ldr r3, [r1, #4]
20573a ldr r7, [r3, #8]
20573c ldr r3, [r1, #8]
205740 ldr r3, [r3, #8]
205742 str r3, [sp, #0xc]
205744 ldr r3, [r1, #0xc]
205746 ldr.w r8, [r3, #8]
20574a ldr r3, [r1, #0x10]
20574c ldr r3, [r3, #8]
20574e str r3, [sp, #0x10]
205750 ldr r3, [r1, #0x14]
205752 ldr r1, [r0, #4]
205754 ldr.w sl, [r3, #8]
205758 ldr r3, [r0, #8]
20575a ldrh.w fp, [r1, #0x4c]
20575e ldr r3, [r3]
205762 lsl.w r6, fp, #3
205766 cbnz r3, #0x205784
205768 mov r2, r6
20576a mov r1, r5
20576c mov r0, r8
20576e bl #0x2b3014
205772 ldrd r1, r0, [sp, #0xc]
205776 mov r2, r6
205778 bl #0x2b3014
20577c mov r2, r6
20577e mov r1, r7
205780 mov r0, sl
205782 b #0x2057e6
205784 ldrb.w r1, [r1, #0x5c]
205788 ldr r0, [r0, #0xc]
20578a mov r3, r7
20578c mov r2, r5
20578e bl #0x2044f8
205792 ldr r3, [r4, #4]
205794 ldr r1, [sp, #0xc]
205796 strb.w r0, [r3, #0x5d]
20579a str r0, [sp, #0x14]
20579c ldr r3, [sp, #0x10]
20579e ldr r0, [r4, #0x10]
2057a0 mov r2, r7
2057a2 bl #0x204b2c
2057a6 ldr r3, [sp, #0xc]
2057a8 sub.w sb, fp, #0x68
2057ac add.w r1, r3, #0x340
2057b0 ldr r3, [sp, #0x10]
2057b2 lsl.w sb, sb, #3
2057b6 mov r2, sb
2057b8 add.w r0, r3, #0x340
2057bc bl #0x2b3014
2057c0 mov r3, r8
2057c2 ldr r0, [r4, #0x14]
2057c4 mov r2, r7
2057c6 mov r1, r5
2057c8 bl #0x205444
2057cc ldr r3, [sp, #0x14]
2057ce cbz r3, #0x2057f2
2057d0 str.w fp, [sp]
2057d4 mov r2, r7
2057d6 mov r1, r5
2057d8 ldr r0, [r4, #0xc]
2057da mov r3, sl
2057dc bl #0x2046bc
2057e0 mov r2, r6
2057e2 mov r1, sl
2057e4 mov r0, r8
2057e6 bl #0x2b3014
2057ea movs r0, #0
2057f2 sub.w r2, sb, #0x1c0
2057f6 add.w r1, r5, #0x500
2057fa add.w r0, r8, #0x500
2057fe bl #0x2b3014
205802 mov r2, r6
205804 mov r1, r5
205806 b #0x205780
2046bc push {r3, r4, r5, r6, r7, lr}
2046be vpush {d8}
2046c2 ldr r7, [sp, #0x20]
20496a movs r2, #0
2049a2 b #0x2049b8
2049a6 adds r2, #1
2049a8 cmp r7, r2
2049aa stm.w r6, {r0, r1}
2049b6 beq #0x204a0e
2049e0 add.w r6, r3, r2, lsl #3
2049f8 adds r2, #1
2049fa cmp r7, r2
2049fc strd r0, r1, [r6]
204a0c bne #0x2049b8
"""
    for line in instructions.strip().splitlines():
        address, operation = line.split(" ", 1)
        a = int(address, 16)
        p = a - CP0
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == operation, f"{a:#x}: {operation}")
    check_host_routes()


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("Verified CP0 beamformer slot binding, fixed prefixes, suffixes and full replacement.")


if __name__ == "__main__":
    main()
