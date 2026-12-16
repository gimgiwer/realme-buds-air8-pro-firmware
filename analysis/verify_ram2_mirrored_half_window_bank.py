#!/usr/bin/env python3
"""Verify paired Main RAM2 and Sensor half-window data in stock 1.1.0.90."""

from argparse import ArgumentParser
from decimal import ROUND_HALF_UP, Decimal, localcontext
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
MAIN_LOAD, MAIN_FILE = 0x200B9B20, 0x00B5A8
SENSOR_LOAD, SENSOR_FILE = 0x202E0140, 0x1FA36C
MAIN_VIEW = MAIN_LOAD - 0x1FE00000 - MAIN_FILE
SENSOR_VIEW = 0x004C0000 - 0x1E780C
ROWS = (
    (128, 60, 0x200C513C, 0x202E0FC2, 0x016BC4, 0x1FB1EE),
    (128, 64, 0x200C4AA8, 0x202E0C3C, 0x016530, 0x1FAE68),
    (256, 120, 0x200C49A4, 0x202E1044, 0x01642C, 0x1FB270),
    (256, 128, 0x200C4E34, 0x202E0CBE, 0x0168BC, 0x1FAEEA),
    (256, 160, 0x200C4B2C, 0x202E1146, 0x0165B4, 0x1FB372),
    (512, 240, 0x200C4C30, 0x202E1248, 0x0166B8, 0x1FB474),
    (512, 256, 0x200C4F38, 0x202E0DC0, 0x0169C0, 0x1FAFEC),
)
OPS = (
    (MAIN_VIEW, """
002c2d50 cmp.w r0, #0x100
002c2d56 beq #0x2c2d6c
002c2d6c cmp r1, #0x78
002c2d70 bgt #0x2c2d82
002c2d82 cmp r1, #0x80
002c2d84 beq #0x2c2dde
002c2d86 cmp r1, #0xa0
002c2d88 bne #0x2c2e00
002c2d8a movs r3, #0
002c2d8c str r3, [r2]
002c2d8e ldr r0, [pc, #0x90]
002c2d90 pop {r3, pc}
"""),
    (SENSOR_VIEW, """
004d1d32 mov ip, r1
004d1d38 cmp.w r0, #0x100
004d1d3c beq #0x4d1d80
004d1d80 cmp.w ip, #0x77
004d1d84 ble #0x4d1dd4
004d1d86 cmp.w ip, #0x78
004d1d8a beq #0x4d1e10
004d1d8c cmp.w ip, #0x80
004d1d90 beq #0x4d1e20
004d1d92 cmp.w ip, #0xa0
004d1d96 bne #0x4d1e80
004d1d98 movw r0, #0x1146
004d1d9c movt r0, #0x202e
004d1da0 movs r1, #0
004d1da2 str r1, [r2]
004d1da4 pop {r7, pc}
"""),
)


def require(ok, label):
    if not ok:
        raise SystemExit(f"Mismatch: {label}")


def shape():
    # Analytic half-tie at k=32; all other points use a high-precision
    # sine series with argument at most pi/2. Positive half-ties round up.
    with localcontext() as cx:
        cx.prec = 70
        pi = Decimal("3.1415926535897932384626433832795028841971693993751058209749445923078164")
        expected = []
        for i in range(129):
            k = min(i, 96)
            if k == 32:
                expected.append(16384)
                continue
            t = pi * k / 192
            term = total = t
            for n in range(1, 50):
                term *= -(t * t) / ((2 * n) * (2 * n + 1))
                total += term
            expected.append(int((32767 * total).to_integral_value(rounding=ROUND_HALF_UP)))
        return tuple(expected)


def verify(d):
    require(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def inst(addr, view):
        off = addr - view
        return next(md.disasm(d[off : off + 4], addr, count=1), None)

    for view, rows in OPS:
        for line in rows.strip().splitlines():
            anchor, expected = line.split(" ", 1)
            ins = inst(int(anchor, 16), view)
            require(ins and f"{ins.mnemonic} {ins.op_str}".rstrip() == expected, f"Thumb instruction {anchor}")
    src = inst(0x002C2D8E, MAIN_VIEW).operands[-1]
    require(src.type == ARM_OP_MEM and src.mem.base == ARM_REG_PC, "selector pointer literal form")
    off = ((0x002C2D8E + 4) & ~3) + src.mem.disp - MAIN_VIEW
    require(off == 0x0148A8 and unpack_from("<I", d, off)[0] == 0x200C4B2C, "Main selector destination")

    checked = 0
    for n, hop, main_addr, sensor_addr, main_off, sensor_off in ROWS:
        count = n // 2 + 1
        size = count * 2
        require(MAIN_FILE + main_addr - MAIN_LOAD == main_off, f"Main mapping {n}/{hop}")
        require(SENSOR_FILE + sensor_addr - SENSOR_LOAD == sensor_off, f"Sensor mapping {n}/{hop}")
        require(d[main_off : main_off + size] == d[sensor_off : sensor_off + size], f"paired words {n}/{hop}")
        require(len(d[main_off : main_off + size]) == size, f"full paired interval {n}/{hop}")
        checked += size
    require(checked == 2062, "seven pairwise array lengths")

    q = unpack_from("<129h", d, 0x0165B4)
    require(q == shape(), "all 129 signed words match the clipped quarter-sine shape")
    require(q[95] < 32767 and q[96:] == (32767,) * 33, "plateau begins at 96")
    full = q + q[-2:0:-1]
    require(len(full) == 256, "mirror leaves both endpoints single")
    energy = [sum(full[i] ** 2 for i in range(phase, 256, 160)) for phase in range(160)]
    require((min(energy), max(energy)) == (1073637058, 1073708521), "exact offline folded Q15 energy")
    require(energy[17] == min(energy) and energy[44] == max(energy), "example extremum phases")
    print("Seven byte-identical half-windows: 2062 Main bytes; 258 newly typed in the 256/160 row.")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    verify(parser.parse_args().image.read_bytes())
