#!/usr/bin/env python3
"""Check the nominal ANC-assist pending configuration copy and refresh order."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def check_synthetic_order():
    # Synthetic setup words, not firmware execution or a device configuration.
    def plan(live, pending):
        actions = []
        for key, start, size, refresh in (
            (0x14, 0x74, 0x10, None),
            (0x18, 0x84, 0x10, None),
            (0x20, 0xe4, 0xb4, "noise reset"),
            (0x1c, 0x94, 0x50, None),
            (0x28, 0x208, 0x48, None),
        ):
            if live.get(key, 0) != pending.get(key, 0):
                actions.append((start, size))
                if refresh:
                    actions.append(refresh)
        if live.get(0x54, 0) != pending.get(0x54, 0):
            actions.append((0x54, 4))
        if any(live.get(key, 0) != pending.get(key, 0) for key in (0x2c, 0x260, 0x2bc)):
            actions.extend(((0x250, 0xbc), "WD-side init"))
        return [*actions, (0, 0x5ec), "derived gates"]

    need(plan({}, {}) == [(0, 0x5ec), "derived gates"], "equal compared words still copy")
    need(plan({}, {0x400: 1}) == plan({}, {}), "tail example uses the full copy")
    need(
        plan({}, {0x20: 1, 0x1c: 1, 0x2bc: 1})
        == [(0xe4, 0xb4), "noise reset", (0x94, 0x50), (0x250, 0xbc),
            "WD-side init", (0, 0x5ec), "derived gates"],
        "asymmetric order with three changed comparison words",
    )


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, exact):
        p = a - XIP
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == exact, f"{a:#x}: {exact}")
        return i

    def literal(a, exact, file_p, raw):
        m = ins(a, exact).operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        p = ((a + 4) & ~3) + m.mem.disp - XIP
        need(p == file_p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: word at {file_p:#x}")

    literal(0x0C0F70D6, "ldr r1, [pc, #0xc]", 0x0DF0E4, 0x200CBCCC)
    literal(0x0C1B5712, "ldr r0, [pc, #8]", 0x19D71C, 0x002B0299)

    instructions = """
c0f70d8 b.w #0xc0e21c4
c0e21c4 mov r3, r0
c0e21c8 str.w r1, [r3, #0x5ec]
c1b4bf2 movs r5, #0
c1b4c3c movw r2, #0x5ec
c1b4c44 ldr r1, [sp, #0x28]
c1b4c48 mov r0, r4
c1b4c4a bl #0xc1b5710
c1b4c50 str.w r5, [r4, #0x5ec]
c1b4c54 bl #0xc0e2064
c0e22d8 ldr.w sl, [sp, #0x5c]
c0e22dc strb.w r3, [r1, #0x7d8]
c0e22e0 ldr.w r3, [r1, #0x5f4]
c0e22e8 cmp sl, r3
c0e22ea mov r4, r1
c0e22f0 bne.w #0xc0e24be
c0e22f4 ldr.w r1, [r1, #0x5ec]
c0e22fc cbz r1, #0xc0e230a
c0e22fe mov r0, r4
c0e2300 bl #0xc0e21d0
c0e2304 movs r3, #0
c0e2306 str.w r3, [r4, #0x5ec]
c0e230a movw r2, #0xffff
c0e230e ldr.w r3, [r4, #0x644]
c0e2312 cmp r3, r2
c0e2314 beq #0xc0e2338
c0e21d2 ldr r2, [r0, #0x14]
c0e21d4 ldr r3, [r1, #0x14]
c0e21d6 mov r4, r0
c0e21d8 cmp r2, r3
c0e21da mov r5, r1
c0e21dc beq #0xc0e21ec
c0e21de add.w ip, r0, #0x74
c0e21e2 add.w r3, r1, #0x74
c0e21e6 ldm r3, {r0, r1, r2, r3}
c0e21e8 stm.w ip, {r0, r1, r2, r3}
c0e21ec ldr r2, [r4, #0x18]
c0e21ee ldr r3, [r5, #0x18]
c0e21f0 cmp r2, r3
c0e21f2 beq #0xc0e2202
c0e21f4 add.w ip, r4, #0x84
c0e21f8 add.w r3, r5, #0x84
c0e21fc ldm r3, {r0, r1, r2, r3}
c0e21fe stm.w ip, {r0, r1, r2, r3}
c0e2202 ldr r2, [r4, #0x20]
c0e2204 ldr r3, [r5, #0x20]
c0e2206 cmp r2, r3
c0e2208 bne #0xc0e22a4
c0e22a4 add.w r3, r4, #0xe4
c0e22a8 add.w r1, r5, #0xe4
c0e22ac movs r2, #0xb4
c0e22ae mov r0, r3
c0e22b0 bl #0xc1b5710
c0e22b4 ldr.w r2, [r4, #0x608]
c0e22b8 mov r3, r0
c0e22ba ldr.w r1, [r4, #0x5f8]
c0e22be ldr.w r0, [r4, #0x6cc]
c0e22c2 bl #0xc0e25bc
c0e22c6 b #0xc0e220a
c0e220a ldr r2, [r4, #0x1c]
c0e220c ldr r3, [r5, #0x1c]
c0e220e cmp r2, r3
c0e2210 beq #0xc0e2220
c0e2212 movs r2, #0x50
c0e2214 add.w r1, r5, #0x94
c0e2218 add.w r0, r4, #0x94
c0e221c bl #0xc1b5710
c0e2220 ldr r2, [r4, #0x28]
c0e2222 ldr r3, [r5, #0x28]
c0e2224 cmp r2, r3
c0e2226 beq #0xc0e2236
c0e2228 movs r2, #0x48
c0e222a add.w r1, r5, #0x208
c0e222e add.w r0, r4, #0x208
c0e2232 bl #0xc1b5710
c0e2236 ldr r3, [r5, #0x54]
c0e2238 ldr r2, [r4, #0x54]
c0e223a cmp r2, r3
c0e223c it ne
c0e223e str r3, [r4, #0x54]
c0e2240 ldr r2, [r4, #0x2c]
c0e2242 ldr r3, [r5, #0x2c]
c0e2244 cmp r2, r3
c0e2246 bne #0xc0e2260
c0e2248 ldr.w r2, [r4, #0x260]
c0e224c ldr.w r3, [r5, #0x260]
c0e2250 cmp r2, r3
c0e2252 bne #0xc0e2260
c0e2254 ldr.w r2, [r4, #0x2bc]
c0e2258 ldr.w r3, [r5, #0x2bc]
c0e225c cmp r2, r3
c0e225e beq #0xc0e2280
c0e2260 movs r2, #0xbc
c0e2262 add.w r1, r5, #0x250
c0e2266 add.w r0, r4, #0x250
c0e226a bl #0xc1b5710
c0e226e mov r3, r4
c0e2270 ldr.w r2, [r4, #0x5f4]
c0e2274 ldr.w r1, [r4, #0x5f8]
c0e2278 ldr.w r0, [r4, #0x648]
c0e227c bl #0xc0e3404
c0e3408 movs r2, #0xbc
c0e340a add.w r1, r3, #0x250
c0e340e bl #0xc1b5710
c0e2280 movw r2, #0x5ec
c0e2284 mov r1, r5
c0e2286 mov r0, r4
c0e2288 bl #0xc1b5710
c0e228c mov r0, r4
c0e228e bl #0xc0e2064
c0e2292 ldr.w r3, [r4, #0x604]
c0e2296 cbz r3, #0xc0e22a0
c0e2298 movs r2, #0
c0e229a mov r1, r2
c0e229c mov r0, r2
c0e229e blx r3
c0e22a0 movs r0, #0
c0e22a2 pop {r3, r4, r5, pc}
"""
    for line in instructions.strip().splitlines():
        address, operation = line.split(" ", 1)
        ins(int(address, 16), operation)
    check_synthetic_order()


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("ANC assist update: pending pointer, conditional refreshes and definite whole copy verified")
