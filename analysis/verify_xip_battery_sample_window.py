#!/usr/bin/env python3
"""Verify the battery sample ring and ordinary coarse-level boundaries."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC

XIP = 0x0C018000
DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FIVE = 0xCCCCCCCD
UNSIGNED = 0xF0F0F0F1
SIGNED = 0x78787879
POOLS = (
    (0x0E435C, (0x200F80AC, FIVE, UNSIGNED), (0x0C0FC2A8, 0x0C0FC2AA, 0x0C0FC2D4)),
    (0x0E4530, (0x0C0FC295,), (0x0C0FC52A,)),
    (0x0E4604, (SIGNED, 0x200F80AC), (0x0C0FC54E, 0x0C0FC566)),
    (0x0E4994, (0x200F80AC,), (0x0C0FC97A,)),
    (0x0E4AF8, (0x200F80AC,), (0x0C0FCA38,)),
    (0x0E4B00, (0x116C0900,), (0x0C0FCA46,)),
)
OPS = """
c0fc294 movw r3, #0xffff
c0fc298 cmp r1, r3
c0fc29a beq #0xc0fc324
c0fc29c add.w r0, r1, r1, lsl #2
c0fc2a0 cmp.w r0, #0xaf0
c0fc2a4 ble #0xc0fc324
c0fc2a8 ldr r2, [pc, #0xb0]
c0fc2aa ldr r4, [pc, #0xb4]
c0fc2ac ldrh r3, [r2, #0x20]
c0fc2ae umull r5, r1, r4, r3
c0fc2b2 lsrs r1, r1, #2
c0fc2b4 add.w r1, r1, r1, lsl #2
c0fc2b8 add.w ip, r3, #1
c0fc2bc subs r3, r3, r1
c0fc2be uxth.w ip, ip
c0fc2c2 uxth r3, r3
c0fc2c4 add.w r3, r2, r3, lsl #1
c0fc2c8 cmp.w ip, #5
c0fc2cc strh.w ip, [r2, #0x20]
c0fc2d0 strh r0, [r3, #0x16]
c0fc2d2 bhi #0xc0fc2f4
c0fc2d4 ldr r1, [pc, #0x8c]
c0fc2d6 subw r3, r0, #0xc1c
c0fc2da umull r1, r3, r1, r3
c0fc2de sbfx r3, r3, #7, #8
c0fc2e2 cmp r3, #9
c0fc2e4 it ge
c0fc2e6 movs r3, #9
c0fc2e8 bic.w r3, r3, r3, asr #31
c0fc2ec strh r0, [r2, #6]
c0fc2ee strb r3, [r2, #5]
c0fc2f2 bx lr
c0fc2f4 ldrh r1, [r2, #0x16]
c0fc2f6 ldrh r0, [r2, #0x18]
c0fc2f8 ldrh r3, [r2, #0x1a]
c0fc2fa add r0, r1
c0fc2fc add r0, r3
c0fc2fe ldrh r3, [r2, #0x1c]
c0fc300 ldrh r1, [r2, #0x1e]
c0fc302 ldr r5, [r2, #0x48]
c0fc304 add r3, r0
c0fc306 add r1, r3
c0fc308 cmp r5, #0
c0fc30a beq #0xc0fc2f0
c0fc30c umull r1, r3, r4, r1
c0fc310 ldrh r0, [r2, #0xa]
c0fc312 lsrs r1, r3, #2
c0fc314 cmp.w r0, r3, lsr #2
c0fc318 bhs #0xc0fc32c
c0fc31e movs r0, #2
c0fc320 uxth r1, r1
c0fc322 bx r3
c0fc324 ldr r3, [pc, #0x34]
c0fc326 movs r0, #6
c0fc328 ldr r3, [r3, #0x48]
c0fc32a bx r3
c0fc32c ldrh r3, [r2, #0xc]
c0fc32e cmp r3, r1
c0fc330 bhs #0xc0fc342
c0fc332 ldrh r2, [r2, #8]
c0fc334 cmp r2, r1
c0fc336 bls #0xc0fc342
c0fc33c movs r0, #3
c0fc33e uxth r1, r1
c0fc340 bx r3
c0fc342 cmp r3, r1
c0fc344 bls #0xc0fc350
c0fc34a movs r0, #4
c0fc34c uxth r1, r1
c0fc34e bx r3
c0fc354 movs r0, #0
c0fc356 uxth r1, r1
c0fc358 bx r3
c0fc524 mov.w r1, #-1
c0fc528 movs r0, #6
c0fc52a ldr r2, [pc, #4]
c0fc52c b.w #0xc099154
c0fc54e ldr r2, [pc, #0xb4]
c0fc550 subw r3, r5, #0xc1c
c0fc554 smull r1, r2, r2, r3
c0fc558 asrs r3, r3, #0x1f
c0fc55a rsb r3, r3, r2, asr #6
c0fc55e sxtb r3, r3
c0fc560 cmp r3, #9
c0fc562 it ge
c0fc564 movs r3, #9
c0fc566 ldr r4, [pc, #0xa0]
c0fc568 bic.w r3, r3, r3, asr #31
c0fc56c strh r5, [r4, #6]
c0fc56e strb r3, [r4, #5]
c0fc978 cbz r0, #0xc0fc980
c0fc97a ldr r3, [pc, #0x18]
c0fc97c ldrh r3, [r3, #6]
c0fc97e strh r3, [r0]
c0fc980 cbz r1, #0xc0fc988
c0fc982 ldr r3, [pc, #0x10]
c0fc984 ldrb r3, [r3, #5]
c0fc986 strb r3, [r1]
c0fc988 cbz r2, #0xc0fc990
c0fc98a ldr r3, [pc, #8]
c0fc98c ldrb r3, [r3, #4]
c0fc98e strb r3, [r2]
c0fc990 movs r0, #0
c0fc992 bx lr
c0fca2e movw r3, #0xc1c
c0fca38 ldr r4, [pc, #0xbc]
c0fca3c strh r3, [r4, #0xc]
c0fca46 ldr r3, [pc, #0xb8]
c0fca4a str r3, [r4, #4]
c0fca4c add.w r3, r3, #0x380
c0fca50 str r3, [r4, #8]
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def div_five(x):
    return (x*FIVE) >> 34


def signed_byte(x):
    return ((x+128) & 255) - 128


def coarse_direct(v):
    x = (v-3100) & 0xFFFFFFFF
    return max(0, min(9, signed_byte((x*UNSIGNED) >> 39)))


def coarse_later(v):
    x = v-3100
    q = ((x*SIGNED) >> 38) - (x >> 31)
    return max(0, min(9, signed_byte(q)))


def sample_step(ring, old_count, reading, receiver_present=True):
    """State and numeric result for a synthetic local sample, not a firmware run."""
    v = reading*5
    if reading == 0xFFFF or v <= 2800:
        return ring, old_count, "rejected", 6
    new_count = (old_count+1) & 0xFFFF
    slot = old_count-5*div_five(old_count)
    updated = list(ring)
    updated[slot] = v & 0xFFFF
    if new_count <= 5:
        return tuple(updated), new_count, (v,coarse_direct(v)), None
    if not receiver_present:
        return tuple(updated), new_count, "no receiver", None
    mean = div_five(sum(updated))
    event = 2 if mean > 4460 else 3 if 3100 < mean < 3200 else 4 if mean < 3100 else 0
    return tuple(updated), new_count, mean, event


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def inst(addr):
        off = addr-XIP
        out = next(cs.disasm(data[off:off+4], addr, 1), None)
        require(out is not None, f"decode {addr:#x}")
        return out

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
                    and off == start+4*i and unpack_from("<I",data,off)[0] == value, f"literal {site:#x}")
    require(sum(len(values)*4 for _, values, _ in POOLS) == 36, "exact span size")
    require(all(div_five(x) == x//5 for x in range(5*65535+1)), "full five-halfword sum quotient")
    for v in range(2805,4461,5):
        q = max(0, min(9, (v-3100)//136))
        require(coarse_direct(v) == coarse_later(v) == q, f"ordinary coarse quotient {v}")

    packed = POOLS[-1][1][0]
    require((packed & 255,(packed >> 8) & 255,packed >> 16) == (0,9,4460), "initial bytes")
    next_word = packed + 0x380
    require((next_word & 65535,next_word >> 16) == (3200,4460), "initialized thresholds")

    ring = (0,)*5
    for i,reading in enumerate((620,621,622,623,624),1):
        ring, count, got, event = sample_step(ring,i-1,reading)
        require(count == i and got == (reading*5,0) and event is None, "direct sample")
    require(sample_step(ring,5,625)[1:] == (6,3115,3), "first mean after replacing oldest")
    require(sample_step(ring,5,625,False)[1:] == (6,"no receiver",None), "receiver gate")
    require(sample_step(ring,5,560) == sample_step(ring,5,0xFFFF) == (ring,5,"rejected",6), "local reject")
    wrapped = sample_step(ring,65535,625)
    repeated = sample_step(wrapped[0],0,626)
    require(wrapped[:3] == ((3125,*ring[1:]),0,(3125,0))
            and repeated[:3] == ((3130,*ring[1:]),1,(3130,0)), "counter and slot wrap")
    for scaled,normal,expected in (
        (3095,3100,(3099,4)), (3100,3100,(3100,0)), (3105,3100,(3101,3)),
        (3195,3200,(3199,3)), (3200,3200,(3200,0)),
        (4460,4460,(4460,0)), (4465,4460,(4461,2)),
    ):
        require(sample_step((normal,)*5,5,scaled//5)[2:] == expected, "exact mean classification")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError,ValueError) as error:
        parser.exit(1,f"battery sample window verification failed: {error}\n")
    print("ok: 36 literal bytes, five-slot ring, halfword count and exact local boundaries")


if __name__ == "__main__":
    main()
