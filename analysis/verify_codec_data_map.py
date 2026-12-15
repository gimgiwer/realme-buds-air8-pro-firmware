#!/usr/bin/env python3
"""Check bounded static LLAC data annotations in CP overlay slot 6."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH = 0x2C018000
TEXT = 0x00200B80
RAM = 0x20010300

# Contiguous lookup storage, rate-dependent words, not inferred packet fields.
TABLES = (
    (0x051198, 0x052298, "6911ea276b9a2380b35a378c7d68a339bf8218c09758203250206706246a32bb"),
    (0x052810, 0x056810, "98605fce9b738234656d53980b729400da94e0b90f3027492470aa780136e288"),
    (0x056810, 0x057A10, "cd1c388556a6abaac21cd76ff0a19ec40cf473f9a44544871852d21da7dcaed8"),
    (0x059724, 0x05973C, "a868c36c7531721698fdde35b18d7be246898c879e5f944f4206266f31564438"),
    (0x05981C, 0x0598AC, "65f2caa8d203f8e5966433a5661cf7265814b92dca6e5ec02ecd216a87f329e6"),
)
# File offset, instruction that addresses the string, exact NUL-terminated bytes.
STRINGS = (
    (0x0522A8, 0x2064BE, b"../../thirdparty/audio_codec_lib/liblhdc-dec/dec_src/llac/llac_dec_alg_mdct.c\0"),
    (0x0522F8, 0x2064BC, b"alg_mdct_a36\0"),
    (0x05232C, 0x208176, b"../../thirdparty/audio_codec_lib/liblhdc-dec/dec_src/llac/llac_dec_alg_signal.c\0"),
    (0x052578, 0x208174, b"alg_signal_bb\0"),
    (0x0598BC, 0x208234, b"../../thirdparty/audio_codec_lib/liblhdc-dec/dec_src/llac/llac_dec_init.c\0"),
    (0x059990, 0x2087BA, b"llac_dec_mem_alloc\0"),
    (0x059A10, 0x208D88, b"a2dp_cp_lhdc_cp_decode\0"),
    (0x059BC4, 0x2096F6, b"a2dp_audio_lhdc_init\0"),
    (0x059C74, 0x2097E8, b"BES-LLAC-4.0.7_220722_124943\0"),
)


def need(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    directory = unpack_from("<52I", d, 0x1C1414)
    a, b = [directory[i] - FLASH for i in (32, 45)]
    p, q = [directory[i] - FLASH for i in (6, 19)]
    need((a, b, p, q) == (0x02D13C, 0x039884, 0x050F24, 0x05A4C8), "slot 6 directory")

    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        f = a + addr - TEXT
        need(a <= f <= b-4, f"slot 6 code address {addr:#x}")
        return f

    def ins(addr, op, args=None):
        f = off(addr)
        i = next(md.disasm(d[f:f+4], addr, count=1), None)
        need(i and i.mnemonic.split(".")[0] == op, f"{op} at {addr:#x}")
        if isinstance(args, int):
            operand = i.operands[-1]
            need(operand.type == ARM_OP_IMM and operand.imm == args,
                 f"{op} {args:#x} at {addr:#x}")
        elif args is not None:
            need(i.op_str == args, f"{op} {args} vs {i.op_str} at {addr:#x}")
        return i

    def lit(addr, expected):
        m = ins(addr, "ldr").operands[1].mem
        need(m.base == ARM_REG_PC, f"literal load at {addr:#x}")
        val, = unpack_from("<I", d, off(((addr+4) & ~3) + m.disp))
        need(val == expected, f"literal at {addr:#x}")

    def ref(addr, f):
        need(p <= f < q, f"slot 6 data offset {f:#x}")
        lit(addr, RAM + f - p)

    # Direct call chain from the registered CP worker to ordinary LLAC math.
    lit(0x00209622, 0x00208C6D)
    for site, dest in (
        (0x00208CE6, 0x00209A70), (0x00209DB0, 0x00208AA4),
        (0x00208BCC, 0x00200FD8), (0x00201048, 0x00200B84),
        (0x00200EBE, 0x00201AEC), (0x00200F9C, 0x00207EF0),
        (0x0020955E, 0x002097E8),
    ):
        ins(site, "bl", dest)

    # Parallel 68/72-byte row storage and four indexed slices.
    ref(0x00201C3E, 0x052810)
    ref(0x00201D3C, 0x052810)
    ref(0x002020CC, 0x052810)
    ref(0x00202358, 0x052810)
    ins(0x00201C42, "ldr", "r3, [r3, ip, lsl #2]")
    ins(0x00201D40, "add", "r3, ip, #0x400")
    ins(0x00201D44, "ldr", "r3, [r0, r3, lsl #2]")
    ins(0x002020D0, "add", "r3, ip, #0x800")
    ins(0x002020D4, "ldr", "r2, [r2, r3, lsl #2]")
    ins(0x0020234E, "add", "ip, ip, #0xc00")
    ins(0x0020235C, "ldr", "r3, [r3, ip, lsl #2]")
    ref(0x00201C46, 0x056810)
    ins(0x00201C4A, "add", "r2, r3, r3, lsl #3")
    ins(0x00201C4E, "add", "r2, r4, r2, lsl #3")
    ins(0x00201C52, "ldr", "r4, [r2, #0x40]")
    ref(0x00201CAA, 0x051198)
    ins(0x00201C54, "add", "r3, r3, r3, lsl #4")
    ins(0x00201C5C, "lsl", "r3, r3, #2")
    ins(0x00201CAE, "ldr", "r3, [r1, r3]")
    ref(0x00206E9C, 0x057A10)
    ref(0x002064BA, 0x052298)
    need(d[0x052298:0x0522A6] == b"inout != tmp1\0", "endpoint string")
    need((0x052298-0x051198, 0x056810-0x052810, 0x057A10-0x056810)
         == (64*68, 4*1024*4, 64*72), "adjacent extents")

    # Exact-sized copies and linear interpolation between fractional factors.
    for a0, n, f in ((0x0020804C, 0x194, 0x05237C), (0x00208058, 0x68, 0x052510)):
        ins(a0, "mov" if n > 255 else "movs", n)
        ref(a0+4, f)
        ins(a0+8 if n > 255 else a0+6, "bl", 0x002B0298)
    for op, site, args in (
        ("vmul", 0x002080BA, "s15, s15, s11"),
        ("vldr", 0x002080DA, "s9, [r1, #4]"),
        ("vldr", 0x002080E2, "s10, [r1]"),
        ("vfma", 0x002080EE, "s15, s10, s13"),
        ("vmul", 0x002080F2, "s15, s14, s15"),
        ("vdiv", 0x0020815A, "s15, s12, s14"),
    ):
        ins(site, op, args)
    for j in range(101):
        f = 0x05237C + 4*j
        need(d[f:f+4] == pack("<f", 2**(j/100)), f"fractional exponent {j}")
    for j in range(26):
        f = 0x052510 + 4*j
        need(d[f:f+4] == pack("<f", 2**j), f"integer exponent {j}")

    # Rate index assignment and tables used by the LLAC initializer.
    ins(0x00208590, "movw", 49999)
    ins(0x002085AE, "movs", 5)
    ins(0x002085B4, "ldr", "r0, [r0, #0x14]")
    ins(0x002085D2, "movs", 4)
    ins(0x002085DC, "ldr", "r3, [r3, #0x10]")
    ins(0x0020860C, "ldr", "r3, [r1, r3, lsl #2]")
    for site, f in (
        (0x002084A2, 0x059724), (0x00208480, 0x05981C),
        (0x002084F0, 0x059834), (0x0020846A, 0x05984C),
        (0x00208478, 0x059864), (0x00208488, 0x05987C),
        (0x002084F8, 0x059894),
    ):
        ref(site, f)
    for site, dst in ((0x00208486, 0xc), (0x002084F6, 0xc), (0x00208472, 0x58),
                      (0x0020847E, 0x5c), (0x0020848A, 0x10), (0x002084FA, 0x10)):
        ins(site, "str", f"r3, [r4, #{dst:#x}]")
    need(unpack_from("<12I", d, 0x05981C) == (0,)*4 + (0x20018B18,) + (0,)*7,
         "two six-word pointer-shaped arrays")
    for start, end, digest in TABLES:
        need(p <= start < end <= q and sha256(d[start:end]).hexdigest() == digest,
             f"table bytes at {start:#x}")
    for f, site, s in STRINGS:
        ref(site, f)
        need(d[f:f+len(s)] == s, f"string bytes at {f:#x}")
    ins(0x002097EA, "bx", "lr")
    spans = [(x,y) for x,y,_ in TABLES] + [(0x05237C,0x052510),(0x052510,0x052578)]
    spans += [(f, f+len(s)) for f, _, s in STRINGS]
    spans.sort()
    need(all(p <= x < y <= q for x,y in spans) and
         all(y <= nx for (_,y), (nx,_) in zip(spans, spans[1:])), "disjoint data annotation")
    print(f"OK: {len(spans)} disjoint LLAC spans, {sum(y-x for x,y in spans)} bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
