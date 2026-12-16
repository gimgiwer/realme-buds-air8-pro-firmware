#!/usr/bin/env python3
"""Check normal full-block Main upper-RAM FIR coefficients, math and carry."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from math import fsum
from pathlib import Path
from struct import pack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC
from verify_init_data_map import FILE_BASE, RAM_BASE
from verify_ram2_pcm_log_exp import bits_of, f32, fma, from_bits
from verify_upper_ram_audio import DIGEST, need, off

CODE = """
c0df850 movs r3, #0
c0df852 str r3, [sp]
c0df858 movs r3, #0x80
c0df864 bl #0xc0e0794
c0e06e8 movs r1, #0x80
c0e06f2 mov r5, r1
c0e0724 ldr.w r2, [r4, #0x108]
c0e0728 str r5, [sp]
c0e072a movs r1, #0x40
c0e072c ldr.w r0, [r4, #0x100]
c0e0730 str.w r3, [r4, #0x104]
c0e0734 bl #0xc1b5ad0
c0e079c mov ip, r3
c0e079e cbz r6, #0xc0e07fe
c0e080c vmul.f32 s15, s15, s14
c0e0824 ldrd r2, r0, [r4, #0xfc]
c0e0828 mov r3, ip
c0e082a mov r1, r2
c0e082c bl #0xc1b6480
c0e0834 vldr s14, [r4, #0x58]
c0e0840 vmul.f32 s15, s15, s14
c0df282 str r3, [r4, #0x70]
c0df3b6 bl #0xc0e06e8
c0df3ba movs r3, #0
c0df3be strd r3, r3, [r4, #0x210]
c0df188 ldr r5, [r4, #0x5c]
c0df18a ldr.w r3, [r4, #0x210]
c0df18e cmp r5, #2
c0df198 add r3, r5
c0df19e add.w r2, r2, r3, lsl #10
c0df1a2 add.w r1, r1, r3, lsl #10
c0df1a6 bl #0xc0e086c
c0e086e ldr r3, [r0, #0x70]
c0e0872 beq #0xc0e08b4
c0e0874 ldr r3, [r0, #0x74]
c0e0876 cbnz r3, #0xc0e0896
c0e0878 add.w r5, r1, #0x100
c0e087c mov r3, r5
c0e087e ldr.w r2, [r0, #0x108]
c0e0882 sub.w ip, r5, r3
c0e0886 ldr r4, [r3, #-0x4]!
c0e088a add r2, ip
c0e088c cmp r1, r3
c0e088e str r4, [r2]
c0e0890 bne #0xc0e087e
c0e0896 add.w ip, r2, #0x100
c0e089a mov r3, ip
c0e089c ldr.w r1, [r0, #0x108]
c0e08a0 sub.w r5, ip, r3
c0e08a4 ldr r4, [r3, #-0x4]!
c0e08a8 add r1, r5
c0e08aa cmp r3, r2
c0e08ac str r4, [r1]
c0e08ae bne #0xc0e089c
c0e08c6 ldr r3, [lr, #-0x4]!
c0e08cc str r3, [r1]
c0e08ce ldr r1, [ip, #-0x4]!
c0e08da str r1, [r3]
35df18 ldr r4, [sp, #8]
35df1a str r2, [r0, #8]
35df1c add.w ip, r4, #-1
35df20 add ip, lr
35df24 strh.w lr, [r0]
35df28 movs r1, #0
35df2a mov r0, r3
35df2c lsl.w r2, ip, #2
35df30 bl #0x2b028c
35df34 str r0, [r4, #4]
35db0e ldrh r6, [r0]
35db12 ldr.w sl, [r0, #4]
35db18 add.w r3, r6, #0x40000000
35db1c subs r3, #1
35db20 ldr r0, [r0, #8]
35db22 add.w r5, sl, r3, lsl #2
35db26 lsrs r3, r7, #3
35db32 add.w ip, r0, #0x20
35db3a lsrs r3, r6, #3
35db3c and sb, r6, #7
35db44 add.w lr, r5, #0x20
35db54 add.w fp, sl, #0x1c
35db6c ldr.w sl, [sp, #0x1c]
35db7e str r3, [lr, #-0x20]
35dbba str r3, [lr, #-0x4]
35dbe0 add.w r1, fp, #0x20
35dbe4 mov r3, sl
35dbe6 mov r2, r1
35dd78 cbz r0, #0x35ddc6
35ddc8 vstr s24, [ip, #-0x20]
35dde4 vstr s17, [ip, #-4]
35dde8 mov fp, r1
35ddee add.w lr, lr, #0x20
35ddf2 add.w ip, ip, #0x20
35ddf6 bne.w #0x35db78
35de0e add.w sl, sl, r3, lsl #5
35de1a ands r7, r3, #7
35de1e beq #0x35de66
35de42 vldr s15, [pc, #0xcc]
35de52 vfma.f32 s15, s13, s14
35de56 bne #0x35de48
35de68 subs r6, #1
35de6a lsrs r5, r6, #2
35de6c ldr r4, [r3, #4]
35de7a ldr r0, [r2, #-0x10]
35de80 str r0, [r3, #-0x10]
35de84 ldr r0, [r2, #-0x1c]
35de8a str r0, [r3, #-0xc]
35de8e ldr r0, [r2, #-0x18]
35de96 str r0, [r3, #-0x18]
35de9a ldr r0, [r2, #-0x14]
35de9e str r0, [r3, #-0x14]
35dea4 add.w sl, sl, r5, lsl #4
35dea8 add.w r4, r4, r5, lsl #4
35deac ands r6, r6, #3
35deb2 ldr.w r3, [sl]
35deb8 str r3, [r4]
35debc ldr.w r3, [sl, #4]
35dec2 str r3, [r4, #4]
35dec4 itt ne
35dec6 ldr.w r3, [sl, #8]
35deca str r3, [r4, #8]
"""
LITERALS = (
    (0x0C0DF194, 0x0C7250, 0x200C9B6C), (0x0C0DF196, 0x0C7254, 0x200C8F6C),
    (0x0C1B5AD2, 0x19DADC, 0x0035DF15), (0x0C1B6482, 0x19E48C, 0x0035DB05),
    (0x0035DB86, 0x01BA98, 0),
)
Y_SHA = (
    "9e8a82df3ca831fe28b72633838be966aeb3c31deb47b7307e59c66c3b4a731b",
    "e1470c61ef096f4650901960fff069f97179e7c4831e5fbecef159aa138f8742",
)
H_SHA = (
    "32c465ee349d94b5d630a6c00c8405f9bb573b0f4facaaf09693ae6328f6a8ca",
    "57b07e11f64d6efdf62cb4fa34a6093b6b9d73caca7ff71245d85d49a2db7d89",
)


def witnesses(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a):
        p = off(a)
        return next(md.disasm(data[p:p+4], a, count=1))

    for line in CODE.strip().splitlines():
        addr, mnemonic, operands = line.split(" ", 2)
        z = ins(int(addr, 16))
        need((z.mnemonic, z.op_str) == (mnemonic, operands), f"instruction {addr}:{z.mnemonic} {z.op_str}")
    for a, pos, wanted in LITERALS:
        m = ins(a).operands[-1].mem
        p = off(((a+4)&~3)+m.disp)
        need(m.base == ARM_REG_PC and p == pos and unpack_from("<I", data, p)[0] == wanted,
             f"literal and owner at {a:#x}")
    for v in (0x0C1B5AD0, 0x0C1B6480):
        need(ins(v+4).op_str == "ip, r0" and ins(v+8).op_str == "ip", f"veneer {v:#x}")
    for i, addr in enumerate((0x35DDC8, 0x35DDCC, 0x35DDD0, 0x35DDD4,
                              0x35DDD8, 0x35DDDC, 0x35DDE0, 0x35DDE4)):
        z = ins(addr)
        need(z.mnemonic == "vstr" and z.reg_name(z.operands[0].reg) == f"s{24-i}"
             and z.operands[1].mem.disp == (i-8)*4, f"natural store {i}")

    def block(a, b):
        z = tuple(md.disasm(data[off(a):off(b)], a))
        need(z and z[-1].address+z[-1].size == b, f"bounded block {a:#x}")
        return z

    copies = [(z.mnemonic, z.op_str) for z in block(0x35DB78, 0x35DBBE) if z.mnemonic in ("ldr", "str")]
    need(copies == [(op, f"r3, [{reg}, #-{off_bytes:#x}]")
                    for off_bytes in range(32, 0, -4) for op, reg in (("ldr", "r4"), ("str", "lr"))],
         "append all eight source words before output work")
    seeds = [(z.mnemonic, z.op_str) for z in block(0x35DBE8, 0x35DC04)]
    need(seeds == [("vmov.f32", f"s{i}, s17") for i in range(18, 25)], "eight positive-zero accumulators")
    now = {f"s{i}": ("add",) for i in range(17, 25)}
    for z in block(0x35DBBE, 0x35DBDA):
        need(z.mnemonic == "vldr" and z.reg_name(z.operands[-1].mem.base) == "fp", "leading seven words")
        now[z.reg_name(z.operands[0].reg)] = ("x", 7+z.operands[-1].mem.disp//4)
    r = {"r2": 15, "r3": 8}
    body = block(0x35DC04, 0x35DD72)

    def pair(lhs, rhs):
        xy = sorted((now[lhs], now[rhs]))
        need([t[0] for t in xy] == ["w", "x"], "multiply consumes coefficient and input")
        return xy[0][1], xy[1][1]

    # Dataflow, not execution: extend a pair list at every FMA and inspect it
    # before the eight separate additions into the output accumulators.
    for group in range(8):
        seen = set()
        for z in body:
            op = z.mnemonic
            def name(i, instruction=z):
                return instruction.reg_name(instruction.operands[i].reg)
            if op == "vldr":
                m = z.operands[-1].mem
                a = z.reg_name(m.base)
                now[name(0)] = ("x" if a == "r2" else "w", r[a]+m.disp//4)
            elif op == "vmov.f32":
                now[name(0)] = now[name(1)]
            elif op == "vmul.f32":
                now[name(0)] = [pair(name(1), name(2))]
            elif op == "vfma.f32":
                now[name(0)].append(pair(name(1), name(2)))
            elif op == "adds":
                r[name(0)] += z.operands[-1].imm // 4
            elif op == "vadd.f32":
                lane = 24-int(name(0)[1:])
                order = (1, 0, 2, 3, 4, 5, 6, 7)
                expected = [(8*group+j, lane+8*group+j) for j in order]
                need(name(0) == name(1) and now[name(2)] == expected, f"8×8 group {group}, output {lane}")
                seen.add(lane)
            else:
                need(op in ("cmp", "bne.w"), f"unexpected full group operation {op}")
        need(seen == set(range(8)), f"one separately rounded merge per output, group {group}")


def kernel(h, x, coeff, scalar=False):
    samples = h+x
    out = []
    for i in range(len(x)):
        s = Fraction(0)
        if scalar:
            for k, w in enumerate(coeff):
                s = fma(w, samples[i+k], s)
        else:
            for a in range(0, 64, 8):
                t = f32(coeff[a+1]*samples[i+a+1])
                t = fma(coeff[a], samples[i+a], t)
                for k in range(a+2, a+8):
                    t = fma(coeff[k], samples[i+k], t)
                s = f32(s+t)
        out.append(s)
    return out, samples[len(x):]


def fixture(data):
    preset_idx = unpack_from("<I", data, 0x23DC30+0x5C)[0]
    b, a = unpack_from("<II", data, 0x0C7250)
    stock_a = FILE_BASE + (a + 1024*min(preset_idx, 2)) - RAM_BASE
    need(preset_idx == 1 and stock_a == 0x23F2F0 and b-a == 3072, "stock index1 and bank A mapping")
    raw = tuple(map(from_bits, unpack_from("<64I", data, stock_a)))
    coeff = raw[::-1]
    need(bits_of(coeff[63]) == 0xBBD1C71D and bits_of(coeff[0]) == 0xBCB2A42D, "reversed endpoint words")
    zero = [Fraction(0)]*63
    hist = zero
    x = [Fraction((31*i+9)%73-36, 64) for i in range(256)]

    def sha(v):
        return sha256(pack(f"<{len(v)}f", *map(float, v))).hexdigest()

    for b in range(2):
        incoming = x[128*b:128*(b+1)]
        out, next_hist = kernel(hist, incoming, coeff)
        single, _ = kernel(hist, incoming, coeff, scalar=True)
        no_reverse, _ = kernel(hist, incoming, raw)
        reset, _ = kernel(zero, incoming, coeff)
        need(sha(out) == Y_SHA[b] and sha(next_hist) == H_SHA[b], f"exact full block and carry {b}")
        need(next_hist == incoming[65:128], f"last 63 unfiltered samples {b}")
        need(sum(a != c for a, c in zip(out, single, strict=True)) == (79, 96)[b],
             f"scalar schedule control {b}")
        need(all(a != c for a, c in zip(out, no_reverse, strict=True)), f"wrong coefficient direction {b}")
        need([i for i in range(128) if out[i] != reset[i]] == list(range(63*b)), f"reset carry control {b}")
        merged = hist+incoming
        e = max(abs(float(got)-fsum(float(coeff[k]*merged[i+k]) for k in range(64)))
                for i, got in enumerate(out))
        need(e < 1.1e-7, f"double precision direct convolution {b}")
        hist = next_hist
    print("Verified reversed stock FIR order, two full blocks, exact 8×8 rounding and 63-word carry.")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        data = args.unpacked.read_bytes()
        witnesses(data)
        fixture(data)
    except (OSError, ValueError, StopIteration, KeyError) as err:
        parser.exit(1, f"{err}\n")


if __name__ == "__main__":
    main()
