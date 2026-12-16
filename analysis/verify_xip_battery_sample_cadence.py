#!/usr/bin/env python3
"""Verify local APP_BATTERY timer records, period arguments and policy state."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC

XIP = 0x0C018000
DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
HANDLE = 0x200F80A8
POOLS = (
    (0x0E460C, (HANDLE,), (0x0C0FC588,)),
    (0x0E49BC, (0x200F80AC, HANDLE), (0x0C0FC998, 0x0C0FC9A2)),
    (0x0E49D4, (HANDLE,), (0x0C0FC9C6,)),
    (0x0E4AF0, (HANDLE,), (0x0C0FCA1E,)),
    (0x0E4B10, (0x2C21DE78,), (0x0C0FCAD2,)),
)
OPS = """
c0fc580 ldrb r3, [r4, #0x14]
c0fc582 cmp r3, #1
c0fc584 beq #0xc0fc59c
c0fc586 movs r3, #1
c0fc588 ldr r5, [pc, #0x80]
c0fc58a strb r3, [r4, #0x14]
c0fc58c ldr r0, [r5]
c0fc58e bl #0xc1ad3bc
c0fc592 movw r1, #0x2710
c0fc596 ldr r0, [r5]
c0fc598 bl #0xc1ad398
c0fc59c movs r0, #0
c0fc8fe ldr r5, [pc, #0x34]
c0fc998 ldr r3, [pc, #0x20]
c0fc99a ldrb r2, [r3, #0x14]
c0fc99c cbz r2, #0xc0fc9b8
c0fc99e movs r2, #0
c0fc9a2 ldr r4, [pc, #0x1c]
c0fc9a4 strb r2, [r3, #0x14]
c0fc9a6 ldr r0, [r4]
c0fc9a8 bl #0xc1ad3bc
c0fc9ac movs r1, #0xc8
c0fc9ae ldr r0, [r4]
c0fc9b0 bl #0xc1ad398
c0fc9b4 movs r0, #0
c0fc9b6 pop {r4, pc}
c0fc9b8 movs r0, #0
c0fc9ba bx lr
c0fc9c6 ldr r3, [pc, #0xc]
c0fc9c8 ldr r0, [r3]
c0fc9ca bl #0xc1ad3bc
c0fc9ce movs r0, #0
c0fc9d0 pop {r3, pc}
c0fca1e ldr r4, [pc, #0xd0]
c0fca20 ldr r2, [r4]
c0fca22 cmp r2, #0
c0fca24 beq #0xc0fcad0
c0fca36 movs r2, #3
c0fca56 strb r2, [r4, #0x14]
c0fcad0 movs r1, #1
c0fcad2 ldr r0, [pc, #0x3c]
c0fcad4 bl #0xc1accd8
c0fcad8 str r0, [r4]
c1accd8 mov r3, r0
c1accda cbz r0, #0xc1acce4
c1accdc ldr r0, [r3], #4
c1acce0 b.w #0xc1ad36c
c1ad098 ldr r3, [r4, #0x10]
c1ad09c subs r3, #1
c1ad09e str r3, [r4, #0x10]
c1ad0b4 cbnz r3, #0xc1ad0ec
c1ad0d8 ldrb r3, [r4, #3]
c1ad0da cmp r3, #1
c1ad0dc bne #0xc1ad0a8
c1ad0de mov r0, r4
c1ad0e0 ldr r1, [r4, #0x14]
c1ad0e2 bl #0xc1ad028
c1ad0f6 cmp r1, #1
c1ad0fa mov r6, r1
c1ad12e strb r6, [r0, #3]
c1ad224 cbz r0, #0xc1ad26c
c1ad22c cbz r1, #0xc1ad26c
c1ad23e str r1, [r0, #0x14]
c1ad242 bl #0xc1ad028
c1ad388 ldr.w ip, [pc, #8]
c1ad38c svc #0
c1ad3aa ldr.w ip, [pc, #0xc]
c1ad3ae svc #0
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def request(policy, action):
    if action == "stop":
        return policy, ("stop",)
    wanted, period = (0,200) if action == "short" else (1,10000)
    if policy == wanted:
        return policy, ()
    return wanted, ("stop",period)


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def inst(addr):
        off = addr-XIP
        out = next(cs.disasm(data[off:off+4], addr, 1), None)
        require(out is not None, f"decode {addr:#x}")
        return out

    def word(off):
        return unpack_from("<I",data,off)[0]

    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        item = inst(int(p,16))
        actual = f"{item.mnemonic} {item.op_str}".strip()
        require(actual == expected, f"{p}: expected {expected}, got {actual}")

    for start, words, loads in POOLS:
        require(len(words) == len(loads), "literal witness count")
        for i, (value, site) in enumerate(zip(words, loads, strict=True)):
            item = inst(site)
            operand = item.operands[-1]
            off = (((site+4) & ~3)+operand.mem.disp)-XIP
            require(item.mnemonic.startswith("ldr") and operand.mem.base == ARM_REG_PC
                    and off == start+4*i and word(off) == value, f"literal {site:#x}")
    desc = 0x205E78
    require(unpack_from("<5I",data,desc) == (0x0C0FC525,0x2C1B99B4,0,0,0), "timer descriptor")
    name = data[0x1A19B4:0x1A19C0]
    require(name == b"APP_BATTERY\x00", "exact timer name")
    require(sum(len(values)*4 for _, values, _ in POOLS)+20+len(name) == 56, "exact span size")
    require(word(0x196E0C) == 0x2C24CA14 and word(0x234A18) == 1000, "configured RTX tick rate")
    require(word(0x195394) == 0x0C1AD0F5 and word(0x1953B8) == 0x0C1AD225, "timer service pointers")
    require(word(0x0E4934) == 0x200F80A4, "separate repeat handle")

    p = 3
    for action, expected in (
        ("short",(0,("stop",200))), ("short",(0,())), ("long",(1,("stop",10000))),
        ("long",(1,())), ("stop",(1,("stop",))), ("long",(1,())),
    ):
        p, actions = request(p,action)
        require((p,actions) == expected, "synthetic policy sequence")
    require(request(3,"long") == (1,("stop",10000)), "long branch accepts initialized policy")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError,ValueError) as error:
        parser.exit(1,f"battery sample cadence verification failed: {error}\n")
    print("ok: 56 literal bytes, shared APP_BATTERY timer and local tick-period policy")


if __name__ == "__main__":
    main()
