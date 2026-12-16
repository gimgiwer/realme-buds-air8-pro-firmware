#!/usr/bin/env python3
"""Check normal local spatial input decimation, state carry and S16 staging."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC
from verify_ram2_pcm_log_exp import bits_of, f32, fma, from_bits

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
POOLS = ((0x0C0DF7F0, 0x0C7B74, (19, 16, 18, 17)), (0x0C0E01B4, 0x0C83D0, (2, 8, 3, 4)))
WORDS = (0x3E2FB0CD, 0x3E95F61A, 0x3F15F61A, 0xA5800000)
# Load/store registers in persisted order: lane A newest x, old x, newest y, old y;
# then the same fields for lane B. State is not the quantized scratch output.
PATHS = (
    (0x0C0DF8D8, 0x0C0DF902, 0x0C0DF9B4, 0x0C0DF9D4, (6, 7, 13, 11, 8, 10, 15, 14), "fp", "r0"),
    (0x0C0E01C4, 0x0C0E01F0, 0x0C0E02A0, 0x0C0E02C0, (5, 6, 13, 11, 7, 10, 15, 14), "r2", "r5"),
)
CODE = """
c0df8ca movw r3, #0xbb80
c0df8ce cmp r2, r3
c0df8d0 ble #0xc0df80e
c0df8d2 ldr.w fp, [r4, #0xc8]
c0df8fa ldr.w ip, [r4, #0xdc]
c0df8fe add.w r3, r3, sb, lsl #11
c0df95c vmov r0, s15
c0df960 asr.w lr, r2, #1
c0df964 asrs r0, r0, #8
c0df966 strh.w r0, [ip, lr, lsl #1]
c0df99a vmov r0, s12
c0df99e bic r1, r2, #1
c0df9a2 adds r2, #4
c0df9a4 add r1, ip
c0df9a6 asrs r0, r0, #8
c0df9a8 cmp.w r2, #0x200
c0df9ac add.w r3, r3, #0x10
c0df9b0 strh r0, [r1, #2]
c0df9b2 bne #0xc0df902
c0df9d4 movs r3, #2
c0df9d6 movw r0, #0x202
c0df9e2 ldrsh r2, [r2, r3]
c0df9ec vcvt.f32.s32 s15, s15
c0df9f2 vstr s15, [r1]
c0df9fc ldrsh.w r2, [r1, ip]
c0dfa06 vcvt.f32.s32 s15, s15
c0dfa10 vstr s15, [r2]
c0dfa14 bne #0xc0df9da
c0dfd5a ldr.w r6, [r4, #0xd8]
c0dfd5e cmp r6, #0
c0dfd60 ble #0xc0dfe5e
c0dfd62 movw r1, #0xbb80
c0dfd66 cmp r2, r1
c0dfd68 bgt.w #0xc0e01b0
c0e01b0 ldr.w r2, [r4, #0xc8]
c0e01e6 ldr.w ip, [r4, #0xdc]
c0e01ea lsls r6, r6, #2
c0e01ec add.w r3, r7, r3, lsl #11
c0e024a vmov r5, s15
c0e024e asr.w lr, r1, #1
c0e0252 asrs r5, r5, #8
c0e0254 strh.w r5, [ip, lr, lsl #1]
c0e0288 vmov r5, s12
c0e028c bic r0, r1, #1
c0e0290 adds r1, #4
c0e0292 add r0, ip
c0e0294 asrs r5, r5, #8
c0e0296 cmp r6, r1
c0e0298 add.w r3, r3, #0x10
c0e029c strh r5, [r0, #2]
c0e029e bgt #0xc0e01f0
c0e02d2 ldrsh r3, [r3, r1]
c0e02da vcvt.f32.s32 s15, s15
c0e02e6 vstr s15, [r3]
c0e02ee ldrsh.w r3, [r3, r2, lsl #2]
c0e02f6 vcvt.f32.s32 s15, s15
c0e0302 vstr s15, [r3]
"""
HASHES = (
    "8724914d1707e133c5b67a15fb6315d2befff3dd650887fb90fb0a81abaefbfe",
    "890916df7fa362d830b0ef8b55f387b93fcd3301ac6953765ef45a7e23d5bd8e",
)
STATES = (
    (0xC8E4DB40, 0xC8E56520, 0xC8E53CBF, 0xC8E5C69F, 0x492E1310, 0x491FAF20, 0x4923E621, 0x49158231),
    (0xC8E1A000, 0xC8E229E0, 0xC8E2017F, 0xC8E28B5F, 0xC94DCE80, 0xC95C3270, 0xC91F6B78, 0x48C69826),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def static(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def block(a, b):
        seq = list(md.disasm(data[a-XIP:b-XIP], a))
        need(seq and seq[-1].address+seq[-1].size == b, f"continuous code at {a:#x}")
        return seq

    def ins(a):
        return next(md.disasm(data[a-XIP:a-XIP+4], a, count=1))

    for p in CODE.strip().splitlines():
        where, mnemonic, operands = p.split(" ", 2)
        z = ins(int(where, 16))
        need((z.mnemonic, z.op_str) == (mnemonic, operands), f"{where}: {z.mnemonic} {z.op_str}")
    need(unpack_from("<4I", data, 0x0C6FD4) == WORDS, "separate expansion bank match")
    for (loads, table, scalars), (init, a, b, end, regs, pointer, gp) in zip(POOLS, PATHS, strict=True):
        st = {}
        for k, z in enumerate(block(loads, loads+16)):
            rid, mem = z.operands
            off = ((z.address+4)&~3)+mem.mem.disp-XIP
            need(z.mnemonic == "vldr" and z.reg_name(rid.reg) == f"s{scalars[k]}"
                 and mem.mem.base == ARM_REG_PC and off == table+4*k
                 and unpack_from("<I", data, off)[0] == WORDS[k], f"literal {z.address:#x}")
            st[f"s{scalars[k]}"] = ("a", "b", "c", "d")[k]
        histories = ("ax1", "ax2", "ay1", "ay2", "bx1", "bx2", "by1", "by2")
        for k in range(8):
            z = ins(init+4*k)
            rid, mem = z.operands
            need(z.mnemonic == "vldr" and z.reg_name(rid.reg) == f"s{regs[k]}"
                 and z.reg_name(mem.mem.base) == pointer and mem.mem.disp == 4*k, f"old history {k}")
            st[f"s{regs[k]}"] = histories[k]
        out = []
        new = []
        for z in block(a, end):
            def reg(i, instruction=z):
                return instruction.reg_name(instruction.operands[i].reg)

            op = z.mnemonic
            if op in ("ldr", "vldr"):
                m = z.operands[-1].mem
                need(z.reg_name(m.base) == "r3" and m.disp in (0, 4, 8, 12), "one input pair per lane")
                st[reg(0)] = ("a0", "b0", "a1", "b1")[m.disp//4]
            elif op in ("vmov", "vmov.f32", "vcvt.f32.s32"):
                st[reg(0)] = st[reg(1)]
            elif op == "vnmul.f32":
                st[reg(0)] = (op, st[reg(1)], st[reg(2)])
            elif op in ("vfma.f32", "vfms.f32"):
                st[reg(0)] = (op, st[reg(1)], st[reg(2)], st[reg(0)])
            elif op == "vcvt.s32.f32":
                st[reg(0)] = ("trunc-s32", st[reg(1)])
            elif op == "asrs":
                need(z.op_str == f"{gp}, {gp}, #8", "signed extract")
                st[gp] = ("asr8", st[gp])
            elif op in ("strh", "strh.w"):
                need(z.address < b and reg(0) == gp, "halfword narrowing only")
                out.append(st[gp])
            elif op == "vstr":
                m = z.operands[-1].mem
                need(b <= z.address < end and z.reg_name(m.base) == pointer and m.disp == 4*len(new), "history store order")
                new.append(st[reg(0)])
            else:
                need(op in ("asr.w", "bic", "adds", "add", "add.w", "cmp.w", "cmp", "bne", "bgt"),
                     f"unexpected numeric path operation {op}")

        def expected(lane):
            def add(x, y, old):
                return "vfma.f32", x, y, old

            def sub(x, y, old):
                return "vfms.f32", x, y, old

            x0, x1, recent, prior, y1, y2 = (lane+s for s in ("0", "1", "x1", "x2", "y1", "y2"))
            even = add(x0, "b", sub(y1, "d", add(recent, "c", add(prior, "b", ("vnmul.f32", "a", y2)))))
            odd = sub(even, "d", add(x0, "c", add(x1, "b", add(recent, "b", ("vnmul.f32", "a", y1)))))
            return [x1, x0, odd, even], ("asr8", ("trunc-s32", odd))

        a_hist, a_emit = expected("a")
        b_hist, b_emit = expected("b")
        need(new == a_hist+b_hist and out == [a_emit, b_emit], "exact parity grouping, narrowing and float state")


def replay_lane(initial, seq, coeff, *, alternate=False, early=False):
    a, b, c, d = coeff
    x1, x2, y1, y2 = initial
    out = []
    fp = []
    for p, q in zip(seq[::2], seq[1::2], strict=True):
        p, q = map(f32, (p, q))
        e = fma(b, p, fma(-d, y1, fma(c, x1, fma(b, x2, f32(-a*y2)))))
        base = fma(b, x1, f32(-a*y1))
        if alternate:
            o = fma(b, q, fma(-d, e, fma(c, p, base)))
        else:
            o = fma(-d, e, fma(c, p, fma(b, q, base)))
        w = (int(e if early else o) >> 8) & 0xFFFF
        out.append(w-65536 if w & 32768 else w)
        fp.append((e, o))
        x1, x2, y1, y2 = q, p, o, e
    return (x1, x2, y1, y2), out, fp


def fixture(data):
    coeff = tuple(map(from_bits, unpack_from("<4I", data, 0x0C7B74)))
    samples = ([((1103*i+37)%2030871)-750000 for i in range(262)],
               [((58943*i+101)%1909651)-950000 for i in range(262)])
    zero = (Fraction(0),)*4
    state = [zero, zero]
    alt_state = state[:]
    for block, count in enumerate((128, 3)):
        seqs = [x[256*block:256*block+2*count] for x in samples]
        raw = []
        ordered = phase = cleared = 0
        for lane, seq in enumerate(seqs):
            s = state[lane]
            state[lane], out, pairs = replay_lane(s, seq, coeff)
            alt_state[lane], alt, alt_pairs = replay_lane(alt_state[lane], seq, coeff, alternate=True)
            _a, early, _b = replay_lane(s, seq, coeff, early=True)
            _c, reset, _d = replay_lane(zero, seq, coeff)
            need(out == alt, "rounding changes on this fixture need not survive narrowing")
            ordered += sum(p != q for p, q in zip(pairs, alt_pairs, strict=True))
            phase += sum(p != q for p, q in zip(out, early, strict=True))
            cleared += sum(p != q for p, q in zip(out, reset, strict=True))
            raw.append(out)
        pair_stream = [v for vals in zip(*raw, strict=True) for v in vals]
        need(sha256(pack(f"<{2*count}h", *pair_stream)).hexdigest() == HASHES[block], f"staged S16 block {block}")
        need(tuple(bits_of(v) for one in state for v in one) == STATES[block], f"eight exact history words {block}")
        need((ordered, phase, cleared) == ((92, 256, 0), (1, 6, 6))[block], f"FMA/phase/carry controls {block}")
        want = [-2573, -3193, -2981, -3260] if not block else [-1826, 3082, -1817, 3543, -1809, -2551]
        need(pair_stream[:len(want)] == want, f"documented separated lanes {block}")
    print("Verified ordinary spatial input decimation, exact two-phase math and two separate carried lanes.")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        data = args.unpacked.read_bytes()
        static(data)
        fixture(data)
    except (OSError, ValueError, StopIteration, KeyError) as err:
        parser.exit(1, f"{err}\n")


if __name__ == "__main__":
    main()
