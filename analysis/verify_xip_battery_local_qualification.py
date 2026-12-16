#!/usr/bin/env python3
"""Verify distinct local battery qualification counters and their branch boundaries."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC

XIP = 0x0C018000
DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
POOLS = (
    (0x05DF08, (0x200CE5D1,0x200CE5CD,0x200CE5B0,0x200C8196,0x200CE5CC,0x200CE5BE,0x200C8195,
                0x200CE5BD,0x200CE5BC),
     (0x0C075E1C,0x0C075E28,0x0C075E36,0x0C075E66,0x0C075E6C,0x0C075EBC,0x0C075ECE,
      0x0C075ED8,0x0C075EDC)),
    (0x05E0EC, (0x200CE5BE,), (0x0C0760E4,)),
    (0x06644C, (0x200CEF9C,), (0x0C07E444,)),
    (0x0E4B2C, (0x200F80AC,), (0x0C0FCB1C,)),
)
OPS = """
c075e0c movs r2, #0
c075e12 mov r1, r2
c075e14 add.w r0, sp, #6
c075e18 bl #0xc0fc978
c075e1c ldr r3, [pc, #0xe8]
c075e1e ldrb r4, [r3]
c075e20 cmp r4, #1
c075e22 beq #0xc075e9c
c075e24 movs r3, #0
c075e26 mov r5, r3
c075e28 ldr r2, [pc, #0xe0]
c075e2a strb r3, [r2]
c075e2c bl #0xc07e89c
c075e30 cmp r0, #1
c075e34 beq #0xc075ec4
c075e36 ldr r3, [pc, #0xd8]
c075e52 cmp r0, #7
c075e54 mov.w r5, #1
c075e58 bne #0xc075e90
c075e5a movw r3, #0x1130
c075e5e ldrh.w r2, [sp, #6]
c075e62 cmp r2, r3
c075e64 bhi #0xc075eea
c075e66 ldr r3, [pc, #0xac]
c075e68 ldrb r2, [r3]
c075e6a cbnz r2, #0xc075e96
c075e6c ldr r1, [pc, #0xa8]
c075e6e ldrb r2, [r1]
c075e70 adds r0, r2, #1
c075e72 cmp r2, #9
c075e74 strb r0, [r1]
c075e76 bls #0xc075e96
c075e78 movs r2, #1
c075e7a strb r2, [r3]
c075e7c b #0xc075e96
c075e8c cmp r0, #7
c075e8e beq #0xc075e5a
c075e90 movs r2, #0
c075e92 ldr r3, [pc, #0x84]
c075e94 strb r2, [r3]
c075e96 mov r0, r5
c075e9c bl #0xc07e444
c075ea0 cmp r0, #0x4e
c075ea2 bls #0xc075e24
c075ea4 movw r3, #0x1068
c075ea8 ldrh.w r2, [sp, #6]
c075eac cmp r2, r3
c075eae bls #0xc075e24
c075eb0 ldr r2, [pc, #0x58]
c075eb2 ldrb r3, [r2]
c075eb4 adds r1, r3, #1
c075eb6 cmp r3, #2
c075eb8 strb r1, [r2]
c075eba bls #0xc075ef6
c075ebc ldr r3, [pc, #0x5c]
c075ebe mov r5, r4
c075ec0 strb r4, [r3]
c075ec2 b #0xc075e2c
c075ec4 bl #0xc07e444
c075ec8 cmp r0, #0x44
c075eca bls #0xc075e36
c075ece ldr r3, [pc, #0x50]
c075ed0 strb r5, [r3]
c075ed8 ldr r1, [pc, #0x48]
c075edc ldr r2, [pc, #0x48]
c075ee2 strb r4, [r1]
c075ee4 strb r5, [r2]
c075eea bl #0xc07e444
c075eee cmp r0, #0x62
c075ef0 bls #0xc075e66
c075ef2 movs r5, #1
c075ef4 b #0xc075e96
c075ef6 movs r5, #0
c075ef8 b #0xc075e2c
c0760e4 ldr r3, [pc, #4]
c0760e6 ldrb r0, [r3]
c0760e8 bx lr
c076644 bl #0xc0fcb1c
c076648 cbz r0, #0xc07667c
c07664a ldr r3, [pc, #0x200]
c07664c ldrb r3, [r3]
c07664e cbz r3, #0xc07667c
c076650 bl #0xc075e0c
c076654 cbz r0, #0xc07667c
c076656 ldr r5, [pc, #0x208]
c076658 ldrb r3, [r5]
c07665a adds r3, #1
c07665c uxtb r3, r3
c07665e cmp r3, #3
c076660 strb r3, [r5]
c076662 bls #0xc076682
c076668 strb r4, [r5]
c07666a bl #0xc07e89c
c07666e cmp r0, #1
c076670 beq.w #0xc07682e
c076674 movw r0, #0xfde8
c07667c movs r2, #0
c07667e ldr r3, [pc, #0x1e0]
c076680 strb r2, [r3]
c07e444 ldr r3, [pc, #4]
c07e446 ldrb r0, [r3, #0x18]
c07e448 bx lr
c0fcb1c ldr r3, [pc, #0xc]
c0fcb1e ldrb r0, [r3, #4]
c0fcb20 sub.w r0, r0, #1
c0fcb24 clz r0, r0
c0fcb28 lsrs r0, r0, #5
c0fcb2a bx lr
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def pair_prefix(old, latch, auxiliary, g, v):
    if auxiliary != 1 or g <= 78 or v <= 4200:
        return 0,latch
    return (old+1) & 255, 1 if old > 2 else latch


def profile_arm(old, profile, status, g, v):
    """Model the local writes only; the early return does not change profile/count."""
    if status != 7:
        return 0,profile,False
    if v > 4400 and g > 98:
        return old,profile,True
    if profile != 0:
        return old,profile,False
    return (old+1) & 255,int(old>9),False


def outer(old, driver, enabled, helper_result):
    if driver != 1 or not enabled or not helper_result:
        return 0,False
    new = (old+1) & 255
    return (0,True) if new > 3 else (new,False)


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
    require(sum(len(values)*4 for _, values, _ in POOLS) == 48, "exact span size")
    require(word(0x05E84C) == 0x200C8195 and word(0x05E860) == 0x200CE5CF, "outer state names")

    n,flag = 0,0
    for i in range(1,5):
        n,flag = pair_prefix(n,flag,1,79,4201)
        require((n,flag) == (i,int(i==4)), "prefix's fourth visit")
    require(pair_prefix(n,flag,0,79,4201) == pair_prefix(n,flag,1,78,4201)
            == pair_prefix(n,flag,1,79,4200) == (0,1), "failed prefix clears count only")

    require(profile_arm(8,0,7,99,4401) == (8,0,True), "early branch preserves profile counter")
    require(profile_arm(8,0,7,98,4401) == profile_arm(8,0,7,99,4400) == (9,0,False),
            "strict profile test pair")
    n,p = 0,0
    for i in range(1,12):
        n,p,early = profile_arm(n,p,7,98,4400)
        require((n,p,early) == (i,int(i==11),False), "profile's eleventh visit")
    require(profile_arm(n,p,7,98,4400) == (11,1,False)
            and profile_arm(n,p,6,98,4400) == (0,1,False), "profile unchanged or count reset")

    n = 0
    for i in range(1,5):
        n,selected = outer(n,1,1,1)
        require((n,selected) == ((i,False) if i<4 else (0,True)), "outer fourth success")
    require(outer(3,2,1,1) == outer(3,1,0,1) == outer(3,1,1,0) == (0,False), "outer resets")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError,ValueError) as error:
        parser.exit(1,f"battery local qualification verification failed: {error}\n")
    print("ok: 48 literal bytes and three distinct local qualification counters")


if __name__ == "__main__":
    main()
