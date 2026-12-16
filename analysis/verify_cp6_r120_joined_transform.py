#!/usr/bin/env python3
"""Verify the exact CP6 120-pair output scatter and a finite joined host replay."""

from argparse import ArgumentParser
from cmath import exp
from fractions import Fraction
from hashlib import sha256
from math import copysign, fsum, ldexp, tau
from pathlib import Path
from struct import unpack_from
from unittest.mock import patch

import verify_cp6_dsp_code as layout
import verify_cp6_radix8_butterfly as eight
import verify_cp6_radix15_fifth_harmonics as fifth
import verify_cp6_radix15_mixed_outputs as mixed
import verify_cp6_radix15_third_harmonics as third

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
    lo, hi = 0x00205D9E, 0x002064A2
    need(lo - VIEW == 0x03235A and hi - VIEW == 0x032A5E, "exact CP6 file span")
    instructions = list(cs.disasm(data[lo-VIEW:hi-VIEW], lo))
    need(sum(i.size for i in instructions) == hi-lo, "contiguous instruction span")
    last = instructions[-1]
    need(last.address == 0x0020649E and last.mnemonic == "b.w" and last.op_str == "#0x203a96",
         "post-rotation rejoin")
    live, moved = {}, {}
    for ins in instructions[:-1]:
        name = ins.mnemonic.split(".")[0]
        need(len(ins.operands) == 2, f"two scatter operands at {ins.address:#x}")
        reg, slot = ins.operands
        need(reg.type == ARM_OP_REG and slot.type == ARM_OP_MEM and not slot.mem.index
             and not ins.writeback and slot.mem.disp in range(0, 960, 4), f"scatter operands {ins.address:#x}")
        if name == "ldr":
            need(slot.mem.base == ARM_REG_R5 and reg.reg not in live, "source load without clobber")
            live[reg.reg] = slot.mem.disp
        else:
            need(name == "str" and slot.mem.base == ARM_REG_R4 and reg.reg in live, "destination store")
            source = live.pop(reg.reg)
            need(source not in moved, "source used once")
            moved[source] = slot.mem.disp
    expected = {8*(15*n+m)+q: 8*((8*m+15*n) % 120)+q
                for n in range(8) for m in range(15) for q in (0, 4)}
    need(not live and len(instructions) == 481 and moved == expected, "all 240 matching word moves")
    need(sorted(moved.values()) == list(range(0, 960, 4)), "destination census")


def fused32(c, x, g):
    z = Fraction(c)+Fraction(x)*Fraction(g)
    if not z:
        return 0.0
    q=abs(z)
    e=q.numerator.bit_length()-q.denominator.bit_length()
    if q < Fraction(2)**e:
        e-=1
    step=max(e-23,-149)
    return copysign(ldexp(round(q/Fraction(2)**step),step), -1.0 if z<0 else 1.0)


def join(x, data, scatter=True):
    twiddle8=unpack_from('<ff',data,0x02fa0c)
    third_m,third_g=unpack_from('<ff',data,0x02ff48)
    params=(*unpack_from('<6f',data,0x02ff08),*unpack_from('<f',data,0x02ff38))
    suffixes=(0x3964,0x3968,0x396c,0x3970,0x3974,0x3978,0x3980,0x3984,0x3988,0x3994,0x3998,0x399c,0x39a0,0x39a4)
    coeff={s:unpack_from('<f',data,0x02ff08+s-0x394c)[0] for s in suffixes}
    with patch.object(eight,'fused',fused32), patch.object(third,'fused',fused32), patch.object(fifth,'fused',fused32), patch.object(mixed,'fused',fused32):
        rows=[eight.butterfly([x[(16*i-15*j)%120] for j in range(8)],*twiddle8) for i in range(15)]
        columns=[mixed.joined([row[n] for row in rows],coeff,third_g,third_m,params)[0] for n in range(8)]
    if not scatter:
        return [pair for column in columns for pair in column]
    out=[None]*120
    for n in range(8):
        for m in range(15):
            out[(8*m+15*n)%120]=columns[n][m]
    return out



def direct(x):
    out = []
    for k in range(120):
        terms = [complex(*p)*exp(-1j*tau*z*k/120) for z, p in enumerate(x)]
        out.append((fsum(t.real for t in terms), fsum(t.imag for t in terms)))
    return out


def peak(ys):
    return max(range(len(ys)), key=lambda k: abs(complex(*ys[k])))


def host_check(data):
    # Check half-ULP ties on each side of an even significand.
    need(fused32(1.0, 2**-24, 1.0) == 1.0 and
         fused32(1.0 + 2**-23, 2**-24, 1.0) == 1.0 + 2**-22, "binary32 ties-to-even")
    impulse = [(0, 0)]*120
    impulse[17] = (3, -2)
    raw_tone = [exp(1j*tau*17*n/120) for n in range(120)]
    tone = [(eight.f32(z.real), eight.f32(z.imag)) for z in raw_tone]
    run = (
        ("impulse", impulse, 1.2e-6),
        ("constant", [(2, -3)]*120, 3e-12),
        ("tone", tone, 3.4e-6),
        ("mixed", [((19*n*n+3*n+1) % 13-6, (7*n*n+11*n+3) % 17-8) for n in range(120)], 1.8e-5),
    )
    for name, vec, limit in run:
        result, ref = join(vec, data), direct(vec)
        error = max(abs(a-b) for p, q in zip(result, ref, strict=True) for a, b in zip(p, q, strict=True))
        need(error < limit, f"direct forward DFT difference for {name}")
        print(f"{name}: max component difference {error:.12g}")
        if name == "constant":
            need(result[0] == (240, -360) and all(z == (0, 0) for z in result[1:]), "unnormalized constant")
        if name == "tone":
            need(peak(result) == 17 and peak(join(vec, data, scatter=False)) == 109, "natural order tone")


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    check_scatter(data)
    for step in (layout, eight, mixed):
        step.verify(data)
    # There is no firmware or emulation step. The imported finite host models
    # are used with a direct nearest-even binary32 FMA for these joined inputs.
    host_check(data)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")
