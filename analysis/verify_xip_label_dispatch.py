#!/usr/bin/env python3
"""Verify prompt dispatch data and statically match resolver clips to the catalogue."""
import argparse
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

from verify_prompt_assets import CATALOG, CATALOG_COUNT, FREQUENCIES, SBC_RUNS, sbc_frame

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE, FLASH = 0x0C018000, 0x2C018000
SPANS = (
    (0x060170, 0x060178, "prompt-standalone-bank-literals"),
    (0x0E7932, 0x0E793E, "prompt-audio-module-op-tbb"),
    (0x192EAA, 0x192EC2, "prompt-request-type-tbh"),
    (0x193654, 0x193712, "prompt-sound-id-tbh"),
    (0x193984, 0x193A20, "prompt-resolver-first-literal-pool"),
    (0x193B38, 0x193B9C, "prompt-resolver-tail-literal-pool"),
    (0x1A58FC, 0x1A597F, "prompt-thread-and-timer-names"),
    (0x1AD45C, 0x1AD48B, "prompt-dispatch-and-map-diagnostics"),
    (0x234954, 0x234974, "prompt-request-pool-descriptor"),
    (0x234974, 0x23499C, "prompt-handler-thread-descriptor"),
    (0x23499C, 0x2349D8, "prompt-three-timer-descriptors"),
)
CASE_TABLE = 0x0C1AB654
JOIN = 0x0C1AB716


def verify(d):
    def check(value, label):
        if not value:
            raise ValueError(f"Evidence mismatch: {label}")

    check(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True
    literal_pcs = set()

    def asm(a, ops=None, imm=None, operand=None):
        p = a - BASE
        i = next(md.disasm(d[p:p+4], a, count=1), None)
        check(i is not None, f"instruction {a:#x}")
        if isinstance(ops, str):
            ops = (ops,)
        if ops is not None:
            check(i.mnemonic in ops, f"{ops} at {a:#x}")
        if imm is not None:
            op = i.operands[-1]
            check(op.type == ARM_OP_IMM and op.imm == imm, f"immediate at {a:#x}")
        if operand is not None:
            check(i.op_str == operand, f"operands at {a:#x}")
        return i

    def lit(a, reg=None):
        i = asm(a, ("ldr", "ldr.w"))
        op = i.operands[1]
        check(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal load {a:#x}")
        if reg is not None:
            check(i.reg_name(i.operands[0].reg) == reg, f"literal destination {a:#x}")
        loc = ((a+4)&~3) + op.mem.disp - BASE
        literal_pcs.add(loc)
        return unpack_from("<I", d, loc)[0]

    def words(addr, n):
        return unpack_from(f"<{n}I", d, (addr & 0x1FFFFFFF) - BASE)

    def verify_strings(start, end, rows):
        p = start
        for offset, text in rows:
            text += b"\0"
            check(p == offset and d[p:p+len(text)] == text, f"NUL-terminated string at {offset:#x}")
            p += len(text)
            if offset != rows[-1][0]:
                a = (p+3)&~3
                check(not any(d[p:a]), f"string alignment at {p:#x}")
                p = a
        check(p == end, f"string extent ends at {p:#x}")

    # The audio mailbox's module 1 is the caller of the nominal media setup.
    check(lit(0x0C0FFACE) == 0x0C0FF8FD, "module-1 Thumb callback")
    asm(0x0C0FFAD0, "movs", 1)
    asm(0x0C0FFAD2, "bl", 0x0C101068)
    asm(0x0C10106A, "cmp", 3)
    check(lit(0x0C10106E) == 0x200FF604, "audio module registry")
    asm(0x0C101072, "str.w", operand="r1, [r2, r3, lsl #2]")
    asm(0x0C0FF92A, "cmp", 11)
    asm(0x0C0FF92C, "bhi", 0x0C0FF972)
    asm(0x0C0FF92E, "tbb", operand="[pc, r3]")
    table = 0x0C0FF932
    check(tuple(table+2*i for i in d[table-BASE:table-BASE+12]) ==
          (0x0C0FF982, 0x0C0FF93E, 0x0C0FF9C0, 0x0C0FF9CC, 0x0C0FF9D6, 0x0C0FF972,
           0x0C0FF9EE, 0x0C0FF9FA, 0x0C0FFA0A, 0x0C0FFA32, 0x0C0FFA46, 0x0C0FF978),
          "module-1 operation table")
    asm(0x0C0FF9F0, "movs", 1)
    asm(0x0C0FF9F2, "bl", 0x0C1ABBD4)
    asm(0x0C0FF9FC, "movs", 0)
    asm(0x0C0FF9FE, "bl", 0x0C1ABBD4)
    asm(0x0C1AC212, "bl", 0x0C1AAE08)

    asm(0x0C1AAEA0, "cmp", 11)
    asm(0x0C1AAEA2, "bhi.w", 0x0C1AB0C4)
    asm(0x0C1AAEA6, "tbh", operand="[pc, r1, lsl #1]")
    type_base = 0x0C1AAEAA
    by_type = tuple(type_base+2*i for i in unpack_from("<12H", d, type_base-BASE))
    check(by_type == (0x0C1AAFC4, 0x0C1AAF56, 0x0C1AAF84, 0x0C1AAF1C, 0x0C1AAFA4,
                      0x0C1AB002, 0x0C1AB022, 0x0C1AB048, 0x0C1AB076, 0x0C1AB0C4,
                      0x0C1AAFDA, 0x0C1AAFEC), "request-type offsets")
    asm(0x0C1AAEEA, "cmp", 9)
    asm(0x0C1AAEEC, "bne", 0x0C1AAE76)
    asm(0x0C1AAF1A, "bx", operand="r3")
    check(lit(0x0C1AB0C4) == FLASH+0x1AD45C, "invalid-request diagnostic")

    # The outer setup separates ID 0x16 from the fixed sound resolver.
    asm(0x0C1ABC56, "cmp", 0x16)
    asm(0x0C1ABC58, "bne.w", 0x0C1ABE4A)
    check(lit(0x0C1ABC70) == FLASH+CATALOG, "catalogue pointer")
    asm(0x0C1ABE5A, "bl", 0x0C1AB640)
    asm(0x0C1ABE5E, "cmp", 0x2E)
    asm(0x0C1ABE60, "bne.w", 0x0C1ABCA0)
    asm(0x0C1ABE64, "bl", 0x0C0F7F70)
    check(lit(0x0C0F7F38) == FLASH+0x1A8710 == 0x2C1C0710, "custom leak registration name")
    asm(0x0C0F7F40, "bl", 0x0C0F621C)
    check(lit(0x0C0F7F46) == lit(0x0C0F7F78) == 0x200F6CCC, "shared custom leak handle")
    asm(0x0C0F7F4C, "str", operand="r3, [r0]")
    asm(0x0C0F7F7C, "bl", 0x0C0F6388)
    for a, slot in ((0x0C0F7F8A, 0x200F6D0C), (0x0C0F7F8C, 0x200F6CD0),
                    (0x0C0F7F8E, 0x200F6CD4), (0x0C0F7F90, 0x200F6D10)):
        check(lit(a) == slot, f"leak state reset {a:#x}")
    asm(0x0C0F7F72, "movs", 0)
    for a, arg in ((0x0C0F7F92, "r0"), (0x0C0F7F96, "r1"),
                   (0x0C0F7F98, "r2"), (0x0C0F7F9A, "r3")):
        asm(a, "str", operand=f"r4, [{arg}]")

    asm(0x0C1AB640, "movs", 0, "r3, #0")
    asm(0x0C1AB64C, "cmp", 94)
    asm(0x0C1AB64E, "bhi", 0x0C1AB712)
    asm(0x0C1AB650, "tbh", operand="[pc, r0, lsl #1]")
    by_id = tuple(CASE_TABLE+2*i for i in unpack_from("<95H", d, CASE_TABLE-BASE))
    asm(0x0C1AB712, "movs", 0, "r3, #0")
    asm(0x0C1AB714, "mov", operand="r1, r3")
    check(lit(JOIN) == lit(0x0C1ABE54) == 0x2013C514, "pointer destination")
    check(lit(0x0C1AB71A) == lit(0x0C1ABE58) == 0x2013C524, "length destination")
    asm(0x0C1AB71C, "str", operand="r1, [r4]")
    asm(0x0C1AB720, "str", operand="r3, [r2]")
    check(lit(0x0C1ABB32) == lit(0x0C1AC014) == FLASH+0x1AD478, "shared map diagnostic")

    asm(0x0C1AB7E0, "add", operand="r1, sp, #0xc")
    asm(0x0C1AB7E2, "add", operand="r0, sp, #8")
    asm(0x0C1AB7E6, "bl", 0x0C078164)
    asm(0x0C1AB7EA, "ldrd", operand="r1, r3, [sp, #8]")
    asm(0x0C1AB7F0, "b", JOIN)
    blob = lit(0x0C078164, "r2"), lit(0x0C078166, "r3")
    check(blob == (0x2C1C5BCC, 75164), "standalone accessor literals")
    asm(0x0C078168, "str", operand="r2, [r0]")
    asm(0x0C07816A, "str", operand="r3, [r1]")

    kinds = Counter()
    direct = {}
    for sound, a in enumerate(by_id):
        if a == 0x0C1AB712:
            kinds["null"] += 1
            continue
        if a == 0x0C1AB7E0:
            check(sound == 0x2E, "standalone accessor only at ID 0x2e")
            kinds["standalone"] += 1
            continue
        check(0x0C1AB726 <= a < 0x0C1ABB32, f"case {sound:#x} target")
        check(lit(a, "r3") == 0x2013C4D0, f"selector for {sound:#x}")
        a += 2
        asm(a, "ldr", operand="r3, [r3]")
        a += 2
        i = asm(a, ("cmp", "cbnz"))
        if i.mnemonic == "cmp":
            asm(a, "cmp", 0, "r3, #0")
            a += i.size
            i = asm(a, ("bne", "bne.w"), 0x0C1ABB32)
        else:
            asm(a, "cbnz", 0x0C1ABB32)
        a += i.size
        i = asm(a, ("mov.w", "movw", "ldr"))
        length = 0
        if i.mnemonic.startswith("mov"):
            check(i.operands[-1].type == ARM_OP_IMM and i.reg_name(i.operands[0].reg) == "r3",
                  f"length register for {sound:#x}")
            length = i.operands[-1].imm
            a += i.size
        ptr = lit(a, "r1")
        asm(a+2, "b", JOIN)
        if length == 0:
            kinds["pointer only"] += 1
        else:
            direct[sound] = ptr, length
            kinds["16 kHz"] += 1
    check(kinds == {"null": 31, "pointer only": 37, "standalone": 1, "16 kHz": 26}, "ID groups")
    check(by_id[0x16] == 0x0C1AB712, "catalogue ID defaults in the bypassed resolver")
    check(by_id[0x02] == 0x0C1AB930 and 0x02 not in direct, "language-label branch has zero bytes")
    check(direct[0x52] == direct[0x56] == direct[0x57] == (FLASH+0x2157EC, 440), "same clip for three IDs")
    check(all(p in literal_pcs for p in range(0x193984, 0x193A20, 4)), "first pool fully referenced")
    check(all(p in literal_pcs for p in range(0x193B38, 0x193B9C, 4)), "tail pool fully referenced")

    catalogue = {}
    for i in range(CATALOG_COUNT):
        pair = unpack_from("<II", d, CATALOG+8*i)
        if pair[1]:
            check(pair not in catalogue, f"distinct catalogue clip {i}")
            catalogue[pair] = i
    check(len(catalogue) == 24 and set(direct.values()) == catalogue.keys(), "shared 24-clip resource set")

    def clip_frames(pair, rate):
        p, size = pair[0]-FLASH, pair[1]
        end, frames = p+size, 0
        check(any(a <= p < end <= b for a,b,_ in SBC_RUNS), "clip falls in one verified contiguous SBC run")
        while p < end:
            item = sbc_frame(d, p, end)
            check(item is not None, f"SBC frame CRC/boundary at {p:#x}")
            length, header, _, _ = item
            check(FREQUENCIES[header >> 6] == rate, f"SBC frame rate at {p:#x}")
            frames += 1
            p += length
        return frames

    check(sum(n for _, n in catalogue) == 166404, "16 kHz total bytes")
    frames = {pair: clip_frames(pair, 16000) for pair in catalogue}
    check(sum(frames.values()) == 3012, "16 kHz total frames")
    check(clip_frames(blob, 32000) == 874, "standalone 32 kHz frames")

    # Static descriptors are separately typed by the documented wrappers.
    check(lit(0x0C1AC138) == FLASH+0x234954, "pool descriptor argument")
    asm(0x0C1AC13A, "bl", 0x0C1ACD2C)
    asm(0x0C1ACD30, "ldrd", operand="r0, r1, [r0]")
    asm(0x0C1ACD34, "adds", 8)
    check(words(FLASH+0x234954, 8) == (8, 12, 0, 0, 0, 0, 0, 0), "pool descriptor and adjacent attribute bytes")
    check(lit(0x0C1AC114) == FLASH+0x234974, "thread descriptor argument")
    asm(0x0C1AC116, "bl", 0x0C1ACC3C)
    asm(0x0C1ACC40, "ldr", operand="r0, [r2], #4")
    check(words(FLASH+0x234974, 10) ==
          (0x0C1AC1C1, FLASH+0x1A596C, 0, 0, 0, 0x2013C5C0, 0x600, 40, 1, 0), "thread descriptor")
    asm(0x0C1ACCDC, "ldr", operand="r0, [r3], #4")
    for a, addr, entry, name in (
        (0x0C1AB0BA, 0x23499C, 0x0C1AAB0D, 0x1A58FC),
        (0x0C1AAFF8, 0x2349B0, 0x0C1AA6AD, 0x1A5918),
        (0x0C1AB0CE, 0x2349C4, 0x0C1AA69D, 0x1A5940),
    ):
        check(lit(a) == FLASH+addr, f"timer argument {a:#x}")
        asm(a+2, "bl", 0x0C1ACCD8)
        check(words(FLASH+addr, 5) == (entry, FLASH+name, 0, 0, 0), f"timer descriptor {addr:#x}")

    verify_strings(0x1A58FC, 0x1A597F, (
        (0x1A58FC, b"app_prompt_protector_timer"),
        (0x1A5918, b"app_prompt_wait_slave_play_req_timer"),
        (0x1A5940, b"app_prompt_wait_master_sync_play_req_timer"),
        (0x1A596C, b"app_prompt_handler"),
    ))
    verify_strings(0x1AD45C, 0x1AD48B, (
        (0x1AD45C, b"Invalid prompt req type %d."),
        (0x1AD478, b"media map invalide"),
    ))
    for a, b, label in SPANS:
        print(f"{a:06x}..{b:06x} {b-a:3} {label}")
    print(f"{sum(b-a for a,b,_ in SPANS)} newly typed bytes in {len(SPANS)} spans")
    print("31 null, 37 length zero with a pointer, 26 16 kHz IDs, 1 standalone 32 kHz ID")
    print("ID  catalogue  file    bytes  frames")
    for sound, pair in sorted(direct.items()):
        print(f"{sound:02x}  {catalogue[pair]:9d}  {pair[0]-FLASH:06x}  {pair[1]:5d}  {frames[pair]:6d}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("unpacked", type=Path)
    try:
        verify(p.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as e:
        p.error(str(e))
