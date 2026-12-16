#!/usr/bin/env python3
"""Check ordinary local media-worker diagnostics, without running firmware."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE, FLASH = 0x0C018000, 0x2C018000
SPANS = (
    (0x1A9C10, 0x1A9C28, "mcpp-local-audio-client-diagnostic"),
    (0x1AB3B4, 0x1AB459, "voice-pcm-read-and-capture-cache-diagnostics"),
    (0x1AB478, 0x1AB491, "voice-callback-slot-diagnostic"),
    (0x1AB494, 0x1AB596, "voice-compression-and-recording-diagnostics"),
)

# Each exact stored string and its verified literal-load consumers.
TEXT = (
    (0x1A9C10, b"[%s]:The user:%d error!", ((0x0C110616, "r0"), (0x0C110712, "r0"))),
    (0x1AB3B4, b"Length(%d) exceeded the limit(%d)", ((0x0C1378A4, "r0"),)),
    (0x1AB3D8, b"invalid offset %d received.", ((0x0C137960, "r0"),)),
    (0x1AB3F4, b"app_ai_voice_get_pcm_data", ((0x0C137B2E, "r1"),)),
    (0x1AB410, b"%s null pointer received", ((0x0C137B30, "r0"),)),
    (0x1AB42C, b"Audio flinger PCM data cache buffer exceeded", ((0x0C1382A4, "r0"),)),
    (0x1AB478, b"invalid user %d received", ((0x0C138504, "r0"),)),
    (0x1AB494, b"_voice_compression_init", ((0x0C138CC0, "r1"),)),
    (0x1AB4AC, b"%s codec %d not supported", ((0x0C138CC2, "r0"),)),
    (0x1AB4C8, b"Compression working, pls check", ((0x0C138D50, "r0"),)),
    (0x1AB4E8, b"Illegal process length", ((0x0C138D56, "r0"),)),
    (0x1AB500, b"_voice_compression_deinit", ((0x0C138DCC, "r1"),)),
    (0x1AB51C, b"%s codec %d is not supported", ((0x0C138DCE, "r0"),)),
    (0x1AB53C, b"Encoded data len exceed buf limit %d|%d", ((0x0C138E88, "r0"),)),
    (0x1AB564, b"app_recording_connected", ((0x0C1392A8, "r1"),)),
    (0x1AB57C, b"%s null pointer received.", ((0x0C1392AA, "r0"),)),
)


def verify(d):
    def check(v, label):
        if not v:
            raise ValueError(f"Evidence mismatch: {label}")

    check(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def inst(a, mnemonic=None, imm=None, operand=None):
        p = a-BASE
        i = next(md.disasm(d[p:p+4], a, count=1), None)
        check(i is not None, f"decode at {a:#x}")
        if mnemonic is not None:
            check(i.mnemonic.split(".")[0] == mnemonic, f"{mnemonic} at {a:#x}")
        if imm is not None:
            op = i.operands[-1]
            check(op.type == ARM_OP_IMM and op.imm == imm, f"immediate at {a:#x}")
        if operand is not None:
            check(i.op_str == operand, f"operands at {a:#x}")
        return i

    def lit(a, register=None):
        i = inst(a, "ldr")
        op = i.operands[1]
        check(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal load at {a:#x}")
        if register is not None:
            check(i.reg_name(i.operands[0].reg) == register, f"literal destination at {a:#x}")
        return unpack_from("<I", d, ((a+4)&~3)+op.mem.disp-BASE)[0]

    previous = 0x1A9B0C
    for start, end, name in SPANS:
        check(previous <= start < end <= 0x1ABC64, f"disjoint extent for {name}")
        previous = end
        p = start
        rows = [(o, t, refs) for o, t, refs in TEXT if start <= o < end]
        check(rows, name)
        for i, (offset, text, refs) in enumerate(rows):
            text += b"\0"
            check(p == offset and d[p:p+len(text)] == text, f"exact text at {offset:#x}")
            p += len(text)
            if i+1 < len(rows):
                aligned = (p+3)&~3
                check(not any(d[p:aligned]), f"internal alignment at {p:#x}")
                p = aligned
            for addr, reg in refs:
                check(lit(addr, reg) == FLASH+offset, f"diagnostic load at {addr:#x}")
        check(p == end, f"exact NUL end of {name}")

    # The shared MCPP text is formatted with two distinct local function names.
    for a, end, tag, ptr, name in (
        (0x0C110494, 0x0C110612, 0x0C110614, 0x2C1B7260, b"app_mcpp_open\0"),
        (0x0C11064C, 0x0C11070E, 0x0C110710, 0x2C1B72A0, b"app_mcpp_close\0"),
    ):
        inst(a, "cmp", 4)
        inst(a+(6 if a == 0x0C110494 else 8), "bhi", end)
        check(lit(tag, "r1") == ptr, f"MCPP tag argument at {tag:#x}")
        offset = ptr-FLASH
        check(d[offset:offset+len(name)] == name, f"local MCPP tag {name!r}")

    # Three different PCM dimensions, not three names for one buffer.
    inst(0x0C137890, "cmp", 1920)
    inst(0x0C137896, "bhi", 0x0C13789E)
    check(lit(0x0C137898) == 0x200CDAF8, "PCM read length destination")
    inst(0x0C1381B6, "mov", 32000)
    check(lit(0x0C1381BA) == lit(0x0C137B14) == 0x2010F170, "capture PCM ring descriptor")
    inst(0x0C1381BC, "bl", 0x0C1B6320)
    inst(0x0C13792C, "cmp", 32000)
    inst(0x0C137934, "bhi", 0x0C13795E)
    inst(0x0C138200, "cmp", 4096)
    inst(0x0C138208, "bhi", 0x0C1382A4)
    inst(0x0C13821E, "bl", 0x0C1A4DC4)

    inst(0x0C137AEA, "cbz", 0x0C137B2E)
    check(lit(0x0C137AFE) == 0x200CDAFC, "PCM read gate")
    inst(0x0C137B02, "cbz", 0x0C137B1A)
    inst(0x0C137B06, "bl", 0x0C13792C)
    inst(0x0C137B0C, "blo", 0x0C137B24)
    inst(0x0C137B16, "bl", 0x0C1B59A0)
    inst(0x0C137B1C, "bl", 0x0C1ACB28)
    inst(0x0C137B20, "movs", 1)
    inst(0x0C137B2A, "movs", 0)

    # Voice callback slots are a distinct local table from MCPP startup.
    inst(0x0C1384C6, "subs", 1)
    inst(0x0C1384C8, "cmp", 8)
    inst(0x0C1384CC, "bhi", 0x0C138502)
    inst(0x0C1384E8, "stm", operand="ip!, {r0, r1, r2, r3}")
    inst(0x0C1384FC, "stm", operand="ip!, {r0, r1, r2, r3}")
    inst(0x0C139244, "cmp", 2)
    inst(0x0C13924E, "beq", 0x0C139262)
    inst(0x0C139264, "cbz", 0x0C1392A8)
    check(lit(0x0C139282) == 0x0C139375, "recording start callback")
    check(lit(0x0C139286) == 0x0C137C39, "recording process callback")
    inst(0x0C13928A, "movs", 7)
    inst(0x0C139292, "bl", 0x0C1384C4)

    # The compressed-byte diagnostic follows a single encoder call, before accumulation.
    inst(0x0C138D30, "bne", 0x0C138D50)
    inst(0x0C138D34, "bne", 0x0C138D50)
    inst(0x0C138D0A, "blo", 0x0C138D56)
    inst(0x0C138E46, "bl", 0x0C1B5930)
    inst(0x0C138E4A, "cmp", 1024)
    inst(0x0C138E4E, "bhi", 0x0C138E82)
    inst(0x0C138E5E, "add", operand="r5, r0")
    inst(0x0C138E62, "bhi", 0x0C138E3C)
    check(lit(0x0C138E6A) == 0x200CDD18, "local encoded FIFO")
    inst(0x0C138E6C, "bl", 0x0C1B5D60)

    for addr in (
        0x0C110618, 0x0C110714, 0x0C1378A6, 0x0C137962, 0x0C137B32, 0x0C1382A6,
        0x0C138506, 0x0C138CC4, 0x0C138D52, 0x0C138D58, 0x0C138DD0, 0x0C138E8A, 0x0C1392AC,
    ):
        inst(addr, "bl", 0x0C1B60C0)

    for start, end, name in SPANS:
        print(f"{start:06x}..{end:06x} {end-start:3} {name}")
    print(f"{sum(b-a for a,b,_ in SPANS)} bytes and {len(TEXT)} diagnostic strings verified")


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("unpacked_image", type=Path)
    try:
        verify(p.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as e:
        p.error(str(e))
