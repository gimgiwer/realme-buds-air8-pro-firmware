#!/usr/bin/env python3
"""Check boundary, pending state, and observation points for local wind votes."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from
from typing import NamedTuple

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST

OPS = """
4cd5ea ldr.w r0, [sl, #0x74]
4cd5ee ldrb.w r1, [sl, #0x68]
4cd5f2 adds r2, r0, #1
4cd5f4 subs r0, r1, #1
4cd5f6 cmp r0, #6
4cd5f8 str.w r2, [sl, #0x74]
4cd5fc bhi.w #0x4cd6f0
4cd600 tbb [pc, r0]
4cd60c ldr.w r0, [sl, #0xac]
4cd610 vldr s4, [pc, #0x328]
4cd614 vldr s2, [r0, #0x14]
4cd618 vldr s0, [sl, #0x70]
4cd61c vadd.f32 s2, s2, s4
4cd620 vcmp.f32 s0, s2
4cd624 vmrs apsr_nzcv, fpscr
4cd628 blt #0x4cd6a8
4cd62a vldr s2, [r0, #0x10]
4cd62e vcmp.f32 s0, s2
4cd632 vmrs apsr_nzcv, fpscr
4cd636 bgt #0x4cd670
4cd638 b #0x4cd6f0
4cd63c ldr.w r0, [sl, #0xac]
4cd640 vldr s4, [pc, #0x2f8]
4cd644 vldr s2, [r0, #0x1c]
4cd648 vldr s0, [sl, #0x70]
4cd64c vadd.f32 s2, s2, s4
4cd650 vcmp.f32 s0, s2
4cd654 vmrs apsr_nzcv, fpscr
4cd658 blt #0x4cd6ea
4cd65a vldr s2, [r0, #0x14]
4cd65e vldr s4, [pc, #0x388]
4cd662 vadd.f32 s2, s2, s4
4cd666 vcmp.f32 s0, s2
4cd66a vmrs apsr_nzcv, fpscr
4cd66e ble #0x4cd6f0
4cd670 movs r0, #1
4cd672 b #0x4cd6ec
4cd674 ldr.w r0, [sl, #0xac]
4cd678 vldr s4, [pc, #0x368]
4cd67c vldr s2, [r0, #0x18]
4cd680 vldr s0, [sl, #0x70]
4cd684 vadd.f32 s2, s2, s4
4cd688 vcmp.f32 s0, s2
4cd68c vmrs apsr_nzcv, fpscr
4cd690 blt #0x4cd6c6
4cd692 vldr s2, [r0, #0x1c]
4cd696 vldr s4, [pc, #0x350]
4cd69a vadd.f32 s2, s2, s4
4cd69e vcmp.f32 s0, s2
4cd6a2 vmrs apsr_nzcv, fpscr
4cd6a6 ble #0x4cd6f0
4cd6a8 movs r0, #3
4cd6aa b #0x4cd6ec
4cd6d8 vldr s4, [pc, #0x30c]
4cd6dc vadd.f32 s2, s2, s4
4cd6e0 vcmp.f32 s0, s2
4cd6e4 vmrs apsr_nzcv, fpscr
4cd6e8 ble #0x4cd6f0
4cd6ea movs r0, #5
4cd6ec strb.w r0, [sl, #0x69]
4cd85a ldrb.w r2, [sl, #0x6a]
4cd85e ldrb.w r3, [sl, #0x80]
4cd862 ldr r0, [sp, #0x5c]
4cd864 cmp r2, r3
4cd866 strb.w ip, [sl, #0x68]
4cd86a bhs #0x4cd880
4cd86c ldr.w r1, [sl, #0xac]
4cd870 ldr.w r7, [sl, #0x74]
4cd874 ldr r1, [r1, #0x3c]
4cd876 cmp r7, r1
4cd878 blo #0x4cd880
4cd87a ldrb.w r1, [sl, #0x78]
4cd87e cbz r1, #0x4cd8d8
4cd880 cmp r2, r3
4cd882 bls #0x4cd892
4cd884 ldr.w r1, [sl, #0xac]
4cd888 ldr.w r3, [sl, #0x74]
4cd88c ldr r1, [r1, #0x44]
4cd88e cmp r3, r1
4cd890 bhs #0x4cd898
4cd892 movs r5, #0
4cd894 b #0x4cd90a
4cd896 nop
4cd898 ldrb.w r1, [sl, #0x78]
4cd89c movs r5, #0
4cd89e cbnz r1, #0x4cd90a
4cd8a0 movs r1, #2
4cd8a2 cmp r2, #3
4cd8a4 str.w r5, [sl, #0x74]
4cd8a8 strb.w r1, [sl, #0x78]
4cd8ac beq #0x4cd8fa
4cd8ae cmp r2, #7
4cd8b0 beq #0x4cd8f4
4cd8b2 cmp r2, #5
4cd8b4 beq #0x4cd8f0
4cd8b6 b #0x4cd902
4cd8d8 movs r5, #0
4cd8da movs r1, #1
4cd8dc cmp r2, #1
4cd8de str.w r5, [sl, #0x74]
4cd8e2 strb.w r1, [sl, #0x78]
4cd8e6 beq #0x4cd8f8
4cd8e8 cmp r2, #5
4cd8ea beq #0x4cd8f4
4cd8ec cmp r2, #3
4cd8ee bne #0x4cd902
4cd8f0 movs r1, #4
4cd8f2 b #0x4cd8fa
4cd8f4 movs r1, #6
4cd8f6 b #0x4cd8fa
4cd8f8 movs r1, #2
4cd8fa movs r5, #1
4cd8fc strb r1, [r0]
4cd8fe strb.w r2, [sl, #0x6b]
4cd902 ldrb.w r1, [sl, #0x6a]
4cd906 strb.w r1, [sl, #0x80]
4cd90a ldrb.w r1, [sl, #0x78]
4cd90e cmp r1, #2
4cd910 beq #0x4cd940
4cd912 cmp r1, #1
4cd914 bne #0x4cd972
4cd916 ldr.w r1, [sl, #0xac]
4cd91a ldr.w r2, [sl, #0x74]
4cd91e ldr r1, [r1, #0x40]
4cd920 cmp r2, r1
4cd922 bne #0x4cd972
4cd924 ldrb.w r1, [sl, #0x6b]
4cd928 cmp r1, #5
4cd92a bhi #0x4cd972
4cd92c movs r2, #1
4cd92e lsls r2, r1
4cd930 tst.w r2, #0x2a
4cd934 bne #0x4cd960
4cd936 b #0x4cd972
4cd940 ldr.w r1, [sl, #0xac]
4cd944 ldr.w r2, [sl, #0x74]
4cd948 ldr r1, [r1, #0x48]
4cd94a cmp r2, r1
4cd94c bne #0x4cd972
4cd94e ldrb.w r1, [sl, #0x6b]
4cd952 cmp r1, #7
4cd954 bhi #0x4cd972
4cd956 movs r2, #1
4cd958 lsls r2, r1
4cd95a tst.w r2, #0xa8
4cd95e beq #0x4cd972
4cd960 strb r1, [r0]
4cd962 movs r1, #0
4cd964 movs r5, #1
4cd966 strb.w r1, [sl, #0x6b]
4cd96a strb.w r1, [sl, #0x78]
4cd96e str.w r1, [sl, #0x74]
4cd972 ldr.w r1, [sl, #0xac]
4cd976 ldr r1, [r1]
4cd978 cbz r1, #0x4cd99a
4cd97a vldr s0, [sl, #0x70]
4cd97e vldr s2, [pc, #0x6c]
4cd982 ldrb r3, [r0]
4cd984 vmul.f32 s0, s0, s2
4cd988 adr r1, #0x64
4cd98a vcvt.s32.f32 s0, s0
4cd98e movw r0, #0x1643
4cd992 vmov r2, s0
4cd996 bl #0x543574
4cd99a mov r0, r5
4cd99c add sp, #0x10
4cd99e vpop {d8, d9, d10, d11}
4cd9a2 add sp, #4
4cd9a4 pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
"""


class State(NamedTuple):
    elapsed: int
    direction: int
    target: int
    accepted: int
    output: int


def visit(state,vote,start_down,finish_down,start_up,finish_up):
    elapsed,direction,target,accepted,output = state
    elapsed = (elapsed+1) & 0xFFFFFFFF
    wrote = False
    if not direction:
        if vote < accepted and elapsed >= start_down:
            direction = 1
            output = vote+1
        elif vote > accepted and elapsed >= start_up:
            direction = 2
            output = vote-1
        if direction:
            target = accepted = vote
            elapsed = 0
            wrote = True
    lower_complete = direction == 1 and elapsed == finish_down and target <= 5 and (1 << target) & 0x2A
    higher_complete = direction == 2 and elapsed == finish_up and target <= 7 and (1 << target) & 0xA8
    if lower_complete or higher_complete:
        output = target
        elapsed = direction = target = 0
        wrote = True
    return State(elapsed,direction,target,accepted,output),wrote


def state_fixture():
    # Up start accepts the new vote. A different vote while pending doesn't
    # reset, move the accepted vote, or replace its saved odd target.
    times = (2,1,2,2)
    s = State(0,0,0,1,1)
    s,changed = visit(s,3,*times)
    assert (s,changed) == (State(1,0,0,1,1),False)
    s,changed = visit(s,3,*times)
    assert (s,changed) == (State(0,2,3,3,2),True)
    s,changed = visit(s,7,*times)
    assert (s,changed) == (State(1,2,3,3,2),False)
    s,changed = visit(s,7,*times)
    assert (s,changed) == (State(0,0,0,3,3),True)
    # Down and up with an equality target of zero complete on the starting visit.
    assert visit(State(5,0,0,3,3),1,6,0,6,0) == (State(0,0,0,1,1),True)
    assert visit(State(5,0,0,1,1),3,6,0,6,0) == (State(0,0,0,3,3),True)
    # Completion tests equality, not >=.
    assert visit(State(3,2,3,3,2),3,*times) == (State(4,2,3,3,2),False)
    for vote in (1,3,5):
        assert visit(State(4,0,0,7,7),vote,*times)[0].output == vote+1
    for vote in (3,5,7):
        assert visit(State(4,0,0,1,1),vote,*times)[0].output == vote-1


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unexpected SHA-256 for unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        p,expected = line.split(maxsplit=1)
        va = int(p,16)
        ofs = va-0x004C0000+0x1E780C
        ins = next(md.disasm(image[ofs:ofs+4], va, count=1))
        assert (ins.mnemonic + " " + ins.op_str).strip() == expected, (p, ins.mnemonic,ins.op_str)
    assert unpack_from("<I",image,0x1F5148) == (0xBD0F5C29,)
    assert unpack_from("<3I",image,0x1F51F0) == (0xBD0F5C29,0x3D0F5C29,0x447A0000)
    assert image[0x1F51FC:0x1F5220] == b"wind_indictor=%de-3, wind_status=%d\0"
    scale = unpack_from("<f",image,0x1F51F8)[0]
    for v,n in ((0.1239,123),(-0.1239,-123)):
        x = unpack("<f",pack("<f",v))[0]
        y = unpack("<f",pack("<f",x*scale))[0]
        assert int(y) == n
    state_fixture()


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image",type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError,ValueError,AssertionError,StopIteration) as error:
        parser.exit(1,f"wind pending transition verification failed: {error}\n")
    print("ok: wind vote acceptance, fixed pending target, equality completion and diagnostic operands")


if __name__ == "__main__":
    main()
