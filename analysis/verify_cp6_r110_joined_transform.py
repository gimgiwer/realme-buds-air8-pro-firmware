#!/usr/bin/env python3
"""Verify the exact CP6 110-pair output scatter and a finite joined host replay."""

from argparse import ArgumentParser
from cmath import exp
from hashlib import sha256
from math import fsum, tau
from pathlib import Path
from struct import unpack_from
from unittest.mock import patch

import verify_cp6_dsp_code as layout
import verify_cp6_r120_joined_transform as common
import verify_cp6_radix10_butterfly as ten
import verify_cp6_radix11_butterfly as eleven

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x00200B80 - 0x02D13C


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def check_scatter(data):
    from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
    from capstone.arm_const import ARM_OP_MEM, ARM_OP_REG, ARM_REG_R4, ARM_REG_R5

    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True
    lo, hi = 0x00204882, 0x00204EE6
    need(lo - VIEW == 0x030E3E and hi - VIEW == 0x0314A2, "exact CP6 file span")
    instructions = list(cs.disasm(data[lo-VIEW:hi-VIEW], lo))
    need(sum(i.size for i in instructions) == hi-lo, "contiguous instruction span")
    last = instructions[-1]
    need(last.address == 0x00204EE2 and last.mnemonic == "b.w" and last.op_str == "#0x203a96",
         "post-rotation rejoin")
    live, moved = {}, {}
    for ins in instructions[:-1]:
        name = ins.mnemonic.split(".")[0]
        need(len(ins.operands) == 2, f"two scatter operands at {ins.address:#x}")
        reg, slot = ins.operands
        need(reg.type == ARM_OP_REG and slot.type == ARM_OP_MEM and not slot.mem.index
             and not ins.writeback and slot.mem.disp in range(0, 880, 4), f"scatter operands {ins.address:#x}")
        if name == "ldr":
            need(slot.mem.base == ARM_REG_R5 and reg.reg not in live, "source load without clobber")
            live[reg.reg] = slot.mem.disp
        else:
            need(name == "str" and slot.mem.base == ARM_REG_R4 and reg.reg in live, "destination store")
            source = live.pop(reg.reg)
            need(source not in moved, "source used once")
            moved[source] = slot.mem.disp
    expected = {8*(10*n+m)+q: 8*((11*m+10*n) % 110)+q
                for n in range(11) for m in range(10) for q in (0, 4)}
    need(not live and len(instructions) == 441 and moved == expected, "all 220 matching word moves")
    need(sorted(moved.values()) == list(range(0, 880, 4)), "destination census")


def join(x,data,scatter=True):
    k11=unpack_from('<10f',data,0x02f86c)
    k10=unpack_from('<4f',data,0x02f414)
    with patch.object(eleven,'fused',common.fused32), patch.object(ten,'fused',common.fused32):
        groups=[eleven.butterfly([x[(11*i-10*j)%110] for j in range(11)],k11) for i in range(10)]
        output=[ten.butterfly([row[n] for row in groups],k10) for n in range(11)]
    if not scatter:
        return [pair for row in output for pair in row]
    out=[None]*110
    for n in range(11):
        for m in range(10):
            out[(11*m+10*n)%110]=output[n][m]
    return out


def direct(x):
    out=[]
    for k in range(110):
        terms=[complex(*p)*exp(-1j*tau*z*k/110) for z,p in enumerate(x)]
        out.append((fsum(t.real for t in terms),fsum(t.imag for t in terms)))
    return out


def peak(ys):
    return max(range(len(ys)),key=lambda k:abs(complex(*ys[k])))


def host_check(data):
    impulse = [(0, 0)]*110
    impulse[17] = (3,-2)
    raw_tone = [exp(1j*tau*17*n/110) for n in range(110)]
    tone = [(ten.f32(z.real),ten.f32(z.imag)) for z in raw_tone]
    run = (
        ("impulse", impulse, 4.9e-7),
        ("constant", [(2,-3)]*110, 4.8e-6),
        ("tone", tone, 3.5e-6),
        ("mixed", [((19*n*n+3*n+1) % 13-6, (7*n*n+11*n+3) % 17-8) for n in range(110)], 2.21e-5),
    )
    for name, vec, limit in run:
        result, ref = join(vec,data), direct(vec)
        error = max(abs(a-b) for p,q in zip(result,ref,strict=True) for a,b in zip(p,q,strict=True))
        need(error < limit,f"direct forward DFT difference for {name}")
        print(f"{name}: max component difference {error:.12g}")
        if name=="constant":
            need(result[0] == (220,-330), "unnormalized constant")
        if name=="tone":
            need(peak(result) == 17 and peak(join(vec,data,scatter=False)) == 57, "natural order tone")


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    check_scatter(data)
    for step in (layout, eleven, ten):
        step.verify(data)
    host_check(data)
    print("CP6 R110: exact 220-word scatter and all four finite host comparisons verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")
