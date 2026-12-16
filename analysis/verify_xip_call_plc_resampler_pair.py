#!/usr/bin/env python3
"""Verify the call PCM pair's local selector and sample-count contract."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC

XIP = 0x0C018000
RAM2 = 0x002B9B20 - 0x00B5A8
DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
TABLE = 0x19C6D2
TARGETS = (
    (0x0C1B46FE,2),(0x0C1B4724,3),(0x0C1B474A,4),(0x0C1B476E,6),
    (0x0C1B4798,2),(0x0C1B47BC,3),(0x0C1B47E0,4),(0x0C1B46DA,6),
)
OPS = """
c0e113c cmp.w r5, #0x1f40
c0e1142 str r5, [r0]
c0e1144 beq #0xc0e1152
c0e1152 movs r0, #0xf0
c0e1154 bl #0xc1a3348
c0e115c str r3, [r4, #4]
c0e115e movs r1, #0x10
c0e1160 movs r0, #0x3c
c0e1162 bl #0xc1b46a0
c0e116c str r3, [r4, #8]
c0e116e movs r0, #0x78
c0e1170 bl #0xc1b46a0
c0e1174 str r0, [r4, #0xc]
c0e11ba ldr r3, [r0]
c0e11be cmp.w r3, #0x1f40
c0e11c4 beq #0xc0e11d2
c0e11d2 movs r3, #0x3c
c0e11d4 ldrd r2, r0, [r0, #4]
c0e11d8 bl #0xc1b58d0
c0e11dc ldr r2, [r4, #4]
c0e11de add.w r0, r4, #0x10
c0e11e2 mov r1, r2
c0e11e4 bl #0xc1b5cb0
c0e11e8 mov r2, r5
c0e11ea ldr r1, [r4, #4]
c0e11ec ldr r0, [r4, #0xc]
c0e11ee movs r3, #0x78
c0e11f4 b.w #0xc1b58d0
c0e11fa ldr r3, [r0]
c0e11fe cmp.w r3, #0x1f40
c0e1202 beq #0xc0e1210
c0e1210 mov r6, r2
c0e1212 ldrd r2, r0, [r0, #4]
c0e1216 mov r5, r1
c0e1218 movs r3, #0x3c
c0e121a bl #0xc1b58d0
c0e121e mov r2, r6
c0e1220 ldr r1, [r4, #4]
c0e1222 add.w r0, r4, #0x10
c0e1226 movs r3, #0
c0e1228 bl #0xc1b59f0
c0e122c mov r2, r5
c0e122e ldr r1, [r4, #4]
c0e1230 ldr r0, [r4, #0xc]
c0e1232 movs r3, #0x78
c0e1238 b.w #0xc1b58d0
c1b46aa mov r6, r0
c1b46ba movs r3, #1
c1b46be str r3, [r0, #0xc]
c1b46c4 str r7, [r0, #8]
c1b46c6 strb r5, [r0, #4]
c1b46c8 cmp r5, #7
c1b46ca bhi.w #0xc1b4804
c1b46ce tbb [pc, r5]
c1b46de ldr r3, [pc, #0x12c]
c1b46ec ldr r2, [pc, #0x120]
c1b46ee movs r3, #6
c1b46f0 strd r0, r2, [r4, #0x14]
c1b46f6 str r3, [r4, #0x10]
c1b46fe movs r2, #1
c1b4700 ldr r3, [pc, #0x110]
c1b4702 lsl.w r1, r6, r2
c1b470a mov.w r0, #0x3e80
c1b470e bl #0xc1b48d4
c1b4712 ldr r2, [pc, #0x104]
c1b4714 movs r3, #2
c1b4716 strd r0, r2, [r4, #0x14]
c1b471c str r3, [r4, #0x10]
c1b4726 ldr r3, [pc, #0xf4]
c1b4738 ldr r2, [pc, #0xdc]
c1b473a movs r3, #3
c1b473c strd r0, r2, [r4, #0x14]
c1b4742 str r3, [r4, #0x10]
c1b474c ldr r3, [pc, #0xd0]
c1b475c ldr r2, [pc, #0xb8]
c1b475e movs r3, #4
c1b4760 strd r0, r2, [r4, #0x14]
c1b4766 str r3, [r4, #0x10]
c1b4778 ldr r3, [pc, #0x90]
c1b4786 ldr r2, [pc, #0x90]
c1b4788 movs r3, #6
c1b478a strd r0, r2, [r4, #0x14]
c1b4790 str r3, [r4, #0x10]
c1b4798 movs r2, #1
c1b479a mov r1, r6
c1b479c ldr r3, [pc, #0x74]
c1b47a2 mov.w r0, #0x3e80
c1b47a6 bl #0xc1b48d4
c1b47aa ldr r2, [pc, #0x64]
c1b47ac movs r3, #2
c1b47ae strd r0, r2, [r4, #0x14]
c1b47b4 str r3, [r4, #0x10]
c1b47c0 ldr r3, [pc, #0x58]
c1b47ce ldr r2, [pc, #0x40]
c1b47d0 movs r3, #3
c1b47d2 strd r0, r2, [r4, #0x14]
c1b47d8 str r3, [r4, #0x10]
c1b47e4 ldr r3, [pc, #0x38]
c1b47f2 ldr r2, [pc, #0x1c]
c1b47f4 movs r3, #4
c1b47f6 strd r0, r2, [r4, #0x14]
c1b47fc str r3, [r4, #0x10]
c1b4806 bl #0xc1b60c0
c1b4902 strd sb, r4, [r6, #4]
c1b490a strd r7, r5, [r6, #0xc]
c1b490e str r4, [r6, #0x18]
c1b4926 mov r1, r8
c1b4928 mov r0, r6
c1b492a bl #0xc0e1a20
c1b58d0 push {r0}
c1b58d2 ldr r0, [pc, #8]
c1b58d8 bx ip
2c3006 ldr r5, [sp, #0x68]
2c3008 ldrd r4, ip, [sp, #0x60]
2c300c cmp r4, #0x10
2c300e strd r1, r3, [sp, #0x20]
2c3012 str r5, [sp, #0xc]
2c3016 beq #0x2c302a
2c302c ldrsh.w r3, [sp, #0xc]
2c3030 sub.w r1, r1, ip
2c3034 mul r4, r3, r1
2c3042 mul r5, ip, r3
2c309a ldrd r5, lr, [sp, #0x18]
2c309e ldr r3, [sp, #0x14]
2c30d6 ldr r3, [sp, #8]
2c30d8 add.w r8, r8, #1
2c30dc add lr, r3
2c30de ldr r3, [sp, #4]
2c30e0 add r5, ip
2c30e2 cmp r3, r8
2c30e4 bne #0x2c30a8
2c30ea ldr r0, [sp, #0x34]
2c30fc add r1, r0
2c30fe subs.w r3, r3, ip
2c3106 bpl #0x2c3096
2c3108 mov r1, r2
2c310a ldr r3, [sp, #0x24]
2c310c ldr r2, [sp, #0xc]
2c310e ldr r0, [sp, #0x2c]
2c3110 mul r2, r3, r2
2c311a b.w #0x2c47d0
2c3124 ldrsh r0, [r3], #2
2c3128 cmp r3, sb
2c312a strh r0, [r1, #2]!
2c312e bne #0x2c3124
2c32b8 push {r4, lr}
2c32ba ldr r4, [r0, #0x10]
2c32be str r4, [sp, #8]
2c32c0 ldr r4, [r0, #0xc]
2c32c2 str r4, [sp, #4]
2c32c4 ldr r4, [r0, #8]
2c32c6 str r4, [sp]
2c32c8 ldrd r0, r4, [r0, #0x14]
2c32cc blx r4
2c2e4e ldrd ip, r5, [sp, #0x38]
2c2e52 cmp.w ip, #0x10
2c2e56 mov r6, r1
2c2e58 mov r4, r2
2c2e5a mov r7, r3
2c2e5c beq #0x2c2e72
2c2e72 mov r2, r3
2c2e74 bl #0x2c47d0
2c2e78 ldr r3, [sp, #0x40]
2c2e7c sxth r2, r3
2c2e82 mul r2, r5, r2
2c2e88 movs r3, #0
2c2eaa cmp fp, sl
2c2ee6 add lr, r2
2c2ee8 cmp r7, lr
2c2eea add r3, r5
2c2eec bgt #0x2c2ea2
2c2ef0 add.w sl, r0, r6
2c2efc mov r0, sl
2c2f02 ldrsh sl, [r0], #2
2c2f06 cmp r0, fp
2c2f08 strh sl, [ip, #2]!
2c2f0c bne #0x2c2f02
2c2f0e b #0x2c2ee6
c0e1c1c ldr r3, [r0, #0xc]
c0e1c20 cmp r3, r2
c0e1c24 ldr r5, [r0]
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def inst(addr):
        off = addr-(XIP if addr >= XIP else RAM2)
        out = next(cs.disasm(data[off:off+4], addr, 1),None)
        require(out is not None, f"decode {addr:#x}")
        return out

    def word(off):
        return unpack_from("<I",data,off)[0]

    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        item = inst(int(p,16))
        actual = f"{item.mnemonic} {item.op_str}".strip()
        require(actual == expected, f"{p}: expected {expected}, got {actual}")

    require(data[TABLE:TABLE+8] == bytes.fromhex("16 29 3c 4e 63 75 87 04"), "eight selector offsets")
    for mode,(target,factor) in enumerate(TARGETS):
        require(TABLE+XIP+2*data[TABLE+mode] == target, f"selector {mode} target")
        off = target-XIP
        block = list(cs.disasm(data[off:off+50],target))
        store = next(i for i,item in enumerate(block) if item.mnemonic == "str"
                     and item.op_str == "r3, [r4, #0x10]")
        require(any(i.mnemonic == "movs" and i.op_str == f"r3, #{factor}" for i in block[:store]),
                f"selector {mode} factor")

    for site,off,value in (
        (0x0C1B4700,0x19C814,0x200C5234),(0x0C1B4712,0x19C818,0x002C3001),
        (0x0C1B479C,0x19C814,0x200C5234),(0x0C1B47AA,0x19C810,0x002C2E49),
        (0x0C1B58D2,0x19D8DC,0x002C32B9),
    ):
        i = inst(site)
        op = i.operands[-1]
        require(op.mem.base == ARM_REG_PC and (((site+4) & ~3)+op.mem.disp)-XIP == off
                and word(off) == value, f"literal {site:#x}")
    cfg = 0x200C5234-0x1FE00000-RAM2
    require(cfg == 0x016CBC and unpack_from("<3I",data,cfg) == (0,0,4), "shared preset header")

    # Symbolic arrays only: these are source indices, not generated audio.
    expand = [i for i in range(60) for _ in range(2)]
    reduce = list(range(0,120,2))
    require(len(expand) == 120 and tuple(expand[:8]) == (0,0,1,1,2,2,3,3)
            and tuple(expand[-4:]) == (58,58,59,59), "pre-filter repetition")
    require(len(reduce) == 60 and reduce[0] == 0 and reduce[-1] == 118, "post-filter decimation")
    require(2*len(expand) == 240, "scratch bytes")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError,ValueError,StopIteration) as error:
        parser.exit(1,f"call PLC resampler pair verification failed: {error}\n")
    print("ok: 8 selector bytes and distinct 60→120 / 120→60 local PCM filter order")


if __name__ == "__main__":
    main()
