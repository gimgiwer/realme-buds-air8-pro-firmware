#!/usr/bin/env python3
"""Verify local spatial request counts, buffer-clear coverage and latch writes."""
from argparse import ArgumentParser
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
RAM2 = 0x002B9B20 - 0x00B5A8
LITERALS = (
    (0x002C45A2, RAM2, 0x016034, 0x0C0DF639),
    (0x0C0DF614, XIP, 0x0C7634, 0x200DE278),
    (0x0C0DF666, XIP, 0x0C768C, 0x200DE278),
    (0x0C0DFA2A, XIP, 0x0C7B84, 0x200DE278),
)


@dataclass
class Control:
    active: int = 0
    target: int = 0
    on_count: int = 0
    off_count: int = 0
    pending_on: bool = False
    pending_off: bool = False
    latch: int = 0

    def request(self, new):
        if new == self.active:
            return
        self.pending_on = new == 1
        self.pending_off = not self.pending_on
        self.off_count = self.on_count = 0
        self.target = int(self.pending_on)
        if self.pending_on and self.latch == 0:
            self.latch = 1

    def visit(self, m, second):
        if self.pending_on:
            self.on_count += 1
            if self.on_count > 9:
                self.active = self.target = 1
                self.pending_on = False
                self.on_count = 0
                buffers = {0xAC:512, 0xA8:512, 0xB8:24, 0xC0:24, 0x80:4*m}
                if second:
                    buffers.update({0xBC:24, 0xC4:24, 0x84:4*m})
                return buffers
        if self.pending_off:
            self.off_count += 1
            if self.off_count > 9:
                self.pending_off = False
                self.off_count = 0
                if self.latch == 1:
                    self.latch = 0
        return {}


def need(ok, what):
    if not ok:
        raise ValueError(what)


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def ops(pc, *expected, base=XIP):
        p = pc-base
        insns = list(cs.disasm(d[p:p+4*len(expected)], pc, count=len(expected)))
        need(len(insns) == len(expected), f"instruction count {pc:#x}")
        for i, exp in zip(insns, expected, strict=True):
            need(f"{i.mnemonic} {i.op_str}" == exp, f"{i.address:#x}: {exp}")

    for site, base, file, word in LITERALS:
        at = site-base
        i = next(cs.disasm(d[at:at+4], site, count=1), None)
        need(i is not None, f"literal load {site:#x}")
        op = i.operands[1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC-relative load {site:#x}")
        need(((site+4) & ~3) + op.mem.disp - base == file, f"literal position {site:#x}")
        need(unpack_from("<I", d, file)[0] == word, f"literal value {file:#x}")

    ops(0x002C43EA, "bl #0x2c45a0", base=RAM2)
    ops(0x002C45A0, "push {r0}", "ldr r0, [pc, #8]", "mov ip, r0", "pop {r0}", "bx ip", base=RAM2)
    ops(0x0C1A3B4E, "movs r4, #0")
    ops(0x0C1A3B6C, "mov r1, r4", "ldr r0, [r5]", "str r4, [r6, #0x10]", "bl #0xc0df614")
    ops(0x0C0DF614, "ldr r3, [pc, #0x1c]", "cmp r1, #1", "ldr r2, [r3]", "beq #0xc0df628",
        "cmp r2, #1", "itt eq", "moveq r2, #0", "streq r2, [r3]", "movs r0, #0", "bx lr",
        "cmp r2, #0", "bne #0xc0df624", "movs r0, #0", "str r1, [r3]", "bx lr")
    ops(0x0C0DF638, "push {r3, r4, r5, lr}", "ldr.w r3, [r0, #0xa0]", "cmp r3, r1", "beq #0xc0df65c",
        "cmp r1, #1", "mov r4, r0", "mov r5, r1", "beq #0xc0df660")
    ops(0x0C0DF64A, "movs r3, #0", "movs r2, #1", "movs r1, #0", "strd r3, r2, [r0, #0x98]",
        "strd r3, r3, [r0, #0x90]", "str.w r1, [r0, #0xe4]", "movs r0, #0", "pop {r3, r4, r5, pc}")
    ops(0x0C0DF666, "ldr r3, [pc, #0x24]", "ldr r2, [r3]", "cbnz r2, #0xc0df66e", "str r5, [r3]",
        "movs r3, #0", "movs r2, #1", "mov.w r1, #0x3f800000", "strd r3, r2, [r4, #0x94]",
        "str.w r3, [r4, #0x9c]", "str.w r1, [r4, #0xe4]", "str.w r3, [r4, #0x90]")
    ops(0x0C0DF698, "ldr.w r3, [r0, #0x98]", "mov r4, r0", "cmp r3, #1", "mov r7, r1",
        "sub sp, #0x4c", "lsr.w r8, r2, #1", "beq.w #0xc0dfa46",
        "ldr.w r3, [r4, #0x9c]", "cmp r3, #1", "beq.w #0xc0dfa18")
    ops(0x0C0DFA18, "ldr.w r3, [r4, #0x90]", "adds r3, #1", "cmp r3, #9", "str.w r3, [r4, #0x90]",
        "ble.w #0xc0df6b6", "movs r3, #0", "ldr r2, [pc, #0x158]", "str.w r3, [r4, #0x9c]",
        "ldr r1, [r2]", "str.w r3, [r4, #0x90]", "cmp r1, #1", "mov.w r0, #0", "it eq", "streq r3, [r2]",
        "bl #0xc1a3a0c", "b #0xc0df6b6")
    ops(0x0C0DFA46, "ldr.w r2, [r0, #0x94]", "adds r2, #1", "cmp r2, #9", "str.w r2, [r0, #0x94]",
        "ble.w #0xc0df6ac", "movs r5, #0", "mov.w r1, #0x3f800000", "str.w r3, [r0, #0xa0]",
        "mov.w r2, #0x200", "ldr.w r0, [r0, #0xac]", "str.w r1, [r4, #0xe4]", "str.w r5, [r4, #0x98]",
        "mov r1, r5", "str.w r5, [r4, #0x94]", "bl #0xc1b5ce0",
        "mov.w r2, #0x200", "mov r1, r5", "ldr.w r0, [r4, #0xa8]", "bl #0xc1b5ce0")
    six = ("str r5, [r3]", *(f"str r5, [r3, #{v}]" for v in (4, 8, "0xc", "0x10", "0x14")))
    ops(0x0C0DFA88, "ldr.w r3, [r4, #0xb8]", "mov r1, r5", *six,
        "ldr.w r3, [r4, #0xc0]", *six, "ldr r2, [r4, #0x64]", "ldr.w r0, [r4, #0x80]",
        "lsls r2, r2, #2", "bl #0xc1b5ce0", "ldr r3, [r4, #0x70]", "cmp r3, #0", "beq.w #0xc0df6ac")
    ops(0x0C0DFABE, "ldr.w r3, [r4, #0xbc]", "mov r1, r5", *six, "ldr.w r3, [r4, #0xc4]", *six,
        "ldr r2, [r4, #0x64]", "ldr.w r0, [r4, #0x84]", "lsls r2, r2, #2", "bl #0xc1b5ce0", "b #0xc0df6ac")

    for second, size in ((False, 1584), (True, 2144)):
        s = Control()
        s.request(1)
        need((s.pending_on, s.active, s.latch) == (True, 0, 1), "on pending, not immediately active")
        s.request(0)
        need(s.pending_on, "equal-to-active request does not touch pending state")
        for j in range(1, 10):
            need(not s.visit(128, second) and s.active == 0 and s.on_count == j, "pending-on before tenth visit")
        buffers = s.visit(128, second)
        need(sum(buffers.values()) == size and (s.active, s.target, s.on_count) == (1, 1, 0), "tenth on visit")
        need(not s.visit(128, second), "no repeated on clear after pending dropped")
        s.request(0)
        for j in range(1, 10):
            need(not s.visit(128, second) and s.off_count == j and s.latch == 1, "off before tenth visit")
        need(not s.visit(128, second) and (s.active, s.target, s.off_count, s.latch) == (1, 0, 0, 0),
             "tenth off visit clears latch but is not ramp's active clear")
    s = Control(active=1, latch=2)
    s.request(0)
    for _ in range(10):
        s.visit(128, False)
    need(s.latch == 2, "off expiry only clears exact latch one")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print("spatial request veneer, tenth visits and exact local clear budget: OK")


if __name__ == "__main__":
    main()
