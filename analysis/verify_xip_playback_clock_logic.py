#!/usr/bin/env python3
"""Check the nominal local stream-recheck CFG without executing the image."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
WORKER_START, WORKER_END = 0x0C1A1360, 0x0C1A141E
# Each operation is listed in file order; branches below are checked with their exact targets.
WORKER = """
1360 push {r4, r5, r6, lr}
1362 ldr r5, [pc, #0xbc]
1364 mov r4, r0
1366 ldrb r6, [r5, #0x453]
136a mov r0, r6
136c bl #0xc14e750
1370 ldrb r3, [r5, #0x457]
1374 cbnz r3, #0xc1a1398
1376 ldrb r2, [r4, #0x9b]
137a cmp r2, #2
137c beq #0xc1a1384
137e cmp r2, #1
1380 beq #0xc1a13e0
1382 pop {r4, r5, r6, pc}
1384 cmp r6, #0xff
1386 strb r3, [r4, #0x9b]
138a bne #0xc1a1382
138c ldrb r3, [r4, #0x4d]
1390 cmp r3, #0
1392 beq #0xc1a1382
1394 ldrb r6, [r4, #0xa]
1396 b #0xc1a13ba
1398 movs r3, #0
139a movs r6, #0xff
139c mov r4, r3
139e strb r3, [r5, #0x457]
13a2 mov r0, r4
13a4 bl #0xc14e750
13a8 ldrb r3, [r0, #0x4d]
13ac cbz r3, #0xc1a13b4
13ae ldrb r3, [r0, #0x52]
13b2 cbz r3, #0xc1a13dc
13b4 adds r4, #1
13b6 cmp r4, #3
13b8 bne #0xc1a13a2
13ba cmp r6, #0xff
13bc beq #0xc1a1382
13be mov r0, r6
13c0 bl #0xc14e750
13c4 movs r3, #1
13c6 mov r2, r3
13c8 mov r1, r3
13ca bl #0xc19fc00
13ce cmp r0, #1
13d0 beq #0xc1a1382
13d2 mov r0, r6
13d4 pop {r4, r5, r6, lr}
13d8 b #0xc1a1310
13dc uxtb r6, r4
13de b #0xc1a13b4
13e0 cmp r6, #0xff
13e2 strb r3, [r4, #0x9b]
13e6 beq #0xc1a13f8
13e8 ldrb r3, [r0, #0x4d]
13ec cmp r3, #0
13ee bne #0xc1a1382
13f0 ldrb r0, [r5, #0x453]
13f4 cmp r0, r6
13f6 beq #0xc1a1418
13f8 movs r6, #0xff
13fa movs r4, #0
13fc mov r0, r4
13fe bl #0xc14e750
1402 ldrb r3, [r0, #0x4d]
1406 cbz r3, #0xc1a1410
1408 ldrb r3, [r0, #0x52]
140c cbnz r3, #0xc1a1410
140e uxtb r6, r4
1410 adds r4, #1
1412 cmp r4, #3
1414 bne #0xc1a13fc
1416 b #0xc1a13ba
1418 bl #0xc1a069c
141c b #0xc1a13f8
"""


def verify(d):
    def check(ok, label):
        if not ok:
            raise ValueError(f"Evidence mismatch: {label}")

    check(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def inst(addr, mnemonic, operands):
        p = addr-XIP
        ins = next(md.disasm(d[p:p+4], addr, count=1), None)
        check(ins is not None and ins.mnemonic.split(".")[0] == mnemonic
              and ins.op_str == operands, f"{addr:#x} {mnemonic} {operands}")
        return ins

    def lit(ins, file, value):
        op = ins.operands[1]
        check(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal at {ins.address:#x}")
        p = ((ins.address+4)&~3)+op.mem.disp-XIP
        check(p == file and unpack_from("<I", d, p)[0] == value, f"literal word at {p:#x}")

    pc = WORKER_START
    count = 0
    for line in WORKER.strip().splitlines():
        offset, mnemonic, operands = line.split(maxsplit=2)
        address = 0x0C1A0000+int(offset, 16)
        check(address == pc, "complete contiguous worker decode")
        ins = inst(address, mnemonic, operands)
        pc += ins.size
        count += 1
        if address == 0x0C1A1362:
            lit(ins, 0x189420, 0x2011E054)
    check(pc == WORKER_END, "worker ends before literal pool")

    # Real RTOS descriptor/expiry witnesses, without reopening the transport stack.
    for slot in range(3):
        file = 0x209BE4+20*slot
        check(unpack_from("<I", d, file)[0] == 0x0C1A0705, f"recheck timer callback, slot {slot}")
    inst(0x0C1A0704, "movs", "r1, #0")
    ins = inst(0x0C1A0706, "ldr", "r2, [pc, #4]")
    lit(ins, 0x18870C, WORKER_START | 1)
    inst(0x0C1A0708, "b", "#0xc152280")
    inst(0x0C152286, "mov", "r8, r0")
    inst(0x0C15228E, "mov", "r5, r2")
    inst(0x0C1522A2, "movs", "r2, #0xf")
    inst(0x0C1522AA, "str", "r5, [r4, #8]")
    inst(0x0C1522AC, "str", "r8, [r4, #0xc]")
    inst(0x0C1522B2, "str", "r2, [r4, #4]")
    inst(0x0C1522B6, "bl", "#0xc1ace5c")
    inst(0x0C152150, "cmp", "r3, #0xf")
    inst(0x0C152152, "beq", "#0xc152196")
    inst(0x0C152196, "ldr", "r5, [r4, #8]")
    inst(0x0C1521A0, "ldrd", "r0, r1, [r4, #0xc]")
    inst(0x0C1521A4, "blx", "r5")

    # Slot getter and the bounded field write in the state-1 cleanup helper.
    inst(0x0C14E750, "cmp", "r0, #2")
    inst(0x0C14E752, "bhi", "#0xc14e760")
    inst(0x0C14E754, "mov", "r2, #0x170")
    ins = inst(0x0C14E758, "ldr", "r3, [pc, #0x20]")
    lit(ins, 0x13677C, 0x2011E054)
    inst(0x0C14E75A, "mla", "r0, r2, r0, r3")
    inst(0x0C1A06A6, "movs", "r3, #0xff")
    ins = inst(0x0C1A06A8, "ldr", "r6, [pc, #0x50]")
    lit(ins, 0x1886FC, 0x2011E054)
    inst(0x0C1A06B2, "strb", "r3, [r6, #0x453]")

    print(f"{count} worker instructions over {WORKER_END-WORKER_START} bytes, all branches, "
          "local timer entry, slot lookup and 4-byte XIP literal verified")


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("unpacked_image", type=Path)
    try:
        verify(p.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as e:
        p.error(str(e))
