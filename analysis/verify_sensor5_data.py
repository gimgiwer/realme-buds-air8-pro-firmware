#!/usr/bin/env python3
"""Verify segment 5 windows, filter initialization, and diagnostic references in unpacked 1.1.0.90."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from capstone.arm_const import ARM_OP_IMM, ARM_REG_PC

sys.dont_write_bytecode = True
from map_firmware import DIGEST, inventory


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    views = []
    for a, b, name, addr in inventory(data):
        if name.startswith("Sensor segment "):
            views.append((a, b, addr))
            if name in ("Sensor segment 0", "Sensor segment 4"):
                views.append((a, b, addr - 0x1FE00000))

    def off(addr):
        for a, b, base in views:
            if base <= addr < base + b - a:
                return a + addr - base
        raise ValueError(f"Unmapped sensor address {addr:#x}")

    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def ins(addr, op, imm=None):
        p = off(addr)
        i = next(cs.disasm(data[p:p+4], addr, count=1), None)
        check(i is not None and i.mnemonic.split(".")[0] == op, f"{op} at {addr:#x}")
        if imm is not None:
            check(i.operands[-1].type == ARM_OP_IMM and i.operands[-1].imm == imm,
                  f"operand at {addr:#x}")
        return i

    def literal(addr, op="ldr"):
        m = ins(addr, op).operands[1].mem
        check(m.base == ARM_REG_PC, f"literal at {addr:#x}")
        return unpack_from("<I", data, off(((addr + 4) & ~3) + m.disp))[0]

    def mem(site, op, displacement):
        i = ins(site, op)
        check(i.operands[-1].mem.disp == displacement, f"displacement at {site:#x}")
        return i

    def calls(target, *sites):
        for site in sites:
            ins(site, "bl", target)

    def verify_ops(operations):
        for a, op, *arg in operations:
            ins(a, op, *arg)

    def verify_fields(fields):
        for a, op, disp in fields:
            mem(a, op, disp)

    def addr(lo, hi, want):
        a,b = ins(lo,"movw",want & 0xffff), ins(hi,"movt",want >> 16)
        check(a.operands[0].reg == b.operands[0].reg and 0 < hi-lo <= 24,
              f"paired address at {lo:#x}/{hi:#x}")

    def span(p, size):
        check(0x1fa36c <= p < p+size <= 0x1fbef8, f"segment 5 range at {p:#x}")
        return data[p:p+size]

    check(next(row for row in inventory(data) if row[2] == "Sensor segment 5")
          == (0x1fa36c,0x1fbef8,"Sensor segment 5",0x202e0140), "segment 5 mapping")

    def runtime(p):
        return 0x202e0140 + p - 0x1fa36c

    windows, bounds = {}, []
    for p,n,hash_ in WINDOWS:
        values = span(p, 2*n)
        check(sha256(values).hexdigest() == hash_, f"Q15 half-window {p:#x}")
        words = unpack_from("<"+"h"*n, values)
        check(words[0] == 0 and words[-1] == 32767 and all(a<=b for a,b in zip(words,words[1:])),
              f"stored half-window order {p:#x}")
        windows[p] = n
        if p != 0x1fb270: # already annotated in sensor-wind-event.md
            bounds.append((p,p+2*n))
    from math import pi, sin
    check(tuple(round(32767*sin(pi*i/128)) for i in range(65))
          == unpack_from("<65h",data,0x1fae68), "128/64 sine values")

    for site,n,p,flag in WINDOW_RETURNS:
        check(windows[p] == n//2+1, f"coefficient count at {site:#x}")
        addr(site,site+4,runtime(p))
        ins(site+8,"movs",flag)
        mem(site+10,"str",0)
        ins(site+12,"pop")
    for site,rhs,branch,target in WINDOW_BRANCHES:
        cmp_ = ins(site,"cmp",rhs)
        ins(site+cmp_.size,branch,target)
    calls(0x4d1d2c,0x4c8916)
    verify_ops(((0x4c8936,"vsqrt"),(0x4c893c,"vdiv"),(0x4c896c,"add"),
                (0x4c8972,"bhs",0x4c8948),(0x4c8974,"ldrsh"),
                (0x4c8982,"vmul"),(0x4c8986,"vmul")))
    check(literal(0x4c8940,"vldr") == 0x38000000, "2**-15 conversion")
    check(ins(0x4c8974,"ldrsh").operands[1].shift.value == 1, "signed halfword indexing")

    p = 0x1fa4e4
    preset = span(p,492)
    addr(0x4c16b6,0x4c16bc,runtime(p))
    ins(0x4c16c2,"mov",492)
    calls(0x554ad2,0x4c16c6)
    calls(0x557500,0x4c16d2,0x4c16e2,0x4c16f2)
    calls(0x54aaac,0x557560)
    mem(0x54ab12,"ldr",8)
    ins(0x54ac12,"adds",24)
    mem(0x54ac3c,"ldrb",-4)
    check(unpack_from("<3I",preset) == (0,0,6), "filter count in initializer")
    for i,t,f in zip(range(6),(2,2,3,3,3,3),(4000.,4000.,200.,200.,100.,100.)):
        check(unpack_from("<If4I",preset,12+i*24) == (t,f,0,0x3f34fdf4,0,0),
              f"section initializer {i}")
    check(not any(preset[12+6*24:]), "14 zero records")
    bounds.append((p,p+492))

    p = 0x1fa970
    addr(0x4c3b6a,0x4c3b6e,runtime(p))
    verify_ops(((0x4c3b66,"movs",64),(0x4c3b88,"movs",64),(0x4c3b7c,"movs",4),
                (0x4c3b96,"movs",4),(0x54174e,"movs",0),(0x541750,"lsls",4)))
    calls(0x541744,0x4c3b80,0x4c3b9a)
    calls(0x554cd6,0x541758)
    mem(0x54174c,"str",8)
    check(unpack_from("<20I",span(p,80)) == FIR_WORDS, "4×5 coefficient words")
    bounds.append((p,p+80))

    p = 0x1fae58
    calls(0x557818,0x4c8a54)
    calls(0x4cdc84,0x557828)
    addr(0x4cdcca,0x4cdcde,runtime(p))
    addr(0x4cddd4,0x4cddda,runtime(p))
    verify_ops(((0x4cdcf4,"cmp",2),(0x4cddac,"sdiv"),(0x4cddb0,"mul"),
                (0x4cddb4,"cmp"),(0x4cddb6,"bne",0x4cdde8)))
    check(unpack_from("<4I",span(p,16)) == (4,2,3,5), "radix search list")
    bounds.append((p,p+16))

    for p,msg,refs in DIAGNOSTICS:
        check(span(p,len(msg)+1) == msg+b"\x00", f"NUL-terminated text at {p:#x}")
        for site,kind,base in refs:
            if kind == "movw":
                addr(base,site,runtime(p))
            else:
                m = ins(site,"ldr").operands[1].mem
                check(((site+4)&~3)+m.disp == base and m.base == ARM_REG_PC
                      and literal(site) == runtime(p), f"diagnostic reference at {site:#x}")
        bounds.append((p,p+len(msg)+1))

    bounds.sort()
    check(len(bounds) == 60 and sum(b-a for a,b in bounds) == 4310
          and all(x[1]<=y[0] for x,y in zip(bounds,bounds[1:])), "disjoint new data census")


WINDOWS = (
    (0x1fae68,65,"c96fd9a56797b0e0942bfcc5f7a17cea0ba4aa897fefaa0db940a2c606b0466f"),
    (0x1faeea,129,"d68850cb9d1fbbb7232bf075f069ef26c1dabb68ffd5644897d656527e2c1fbc"),
    (0x1fafec,257,"bfa8d833d023574e9338fe6eab61752e5fdb1850af37cf0e7c37ac8ae44b57f5"),
    (0x1fb1ee,65,"648ffb9e56454a27e98f64ed7855ebc94971fd7f8467c602242913063b93deaa"),
    (0x1fb270,129,"08a38af15506a998e661ffd2bede1ee468b6eac3055947a1bedbe6ecdbc19975"),
    (0x1fb372,129,"8b02992cc5f1ec6bb6deda2e75fed42ee2f5cee537019782905b7fdff40f4a3b"),
    (0x1fb474,257,"c3f40777661cf34d60afd4cc32dd430f8128d5ebb74273520d6a8c15483b3f46"),
)

WINDOW_RETURNS = (
    (0x4d1d52,128,0x1fae68,0), (0x4d1dc4,128,0x1fb1ee,0),
    (0x4d1de0,256,0x1faeea,1), (0x4d1e20,256,0x1faeea,0),
    (0x4d1e10,256,0x1fb270,0), (0x4d1e30,256,0x1fb270,1),
    (0x4d1d98,256,0x1fb372,0), (0x4d1d72,512,0x1fafec,1),
    (0x4d1db4,512,0x1fafec,0), (0x4d1df0,512,0x1fb474,1),
    (0x4d1e00,512,0x1fb474,0),
)

WINDOW_BRANCHES = (
    (0x4d1d38,256,"beq",0x4d1d80), (0x4d1d3e,128,"bne",0x4d1e40),
    (0x4d1d44,60,"beq",0x4d1dc4), (0x4d1d4a,64,"bne",0x4d1e50),
    (0x4d1d60,239,"bgt",0x4d1da8), (0x4d1d66,120,"beq",0x4d1df0),
    (0x4d1d6c,128,"bne",0x4d1e68), (0x4d1d80,119,"ble",0x4d1dd4),
    (0x4d1d86,120,"beq",0x4d1e10), (0x4d1d8c,128,"beq",0x4d1e20),
    (0x4d1d92,160,"bne",0x4d1e80), (0x4d1da8,240,"beq",0x4d1e00),
    (0x4d1dae,256,"bne",0x4d1e68), (0x4d1dd4,60,"beq",0x4d1e30),
    (0x4d1dda,64,"bne",0x4d1e80),
)

FIR_WORDS = (
    0x3803069f,0x3883069f,0x3803069f,0x3fe53bdd,0xbf4f3503,
    0x3f800000,0xc0000000,0x3f800000,0x3fef87b8,0xbf67e931,
    0x3f800000,0x40000000,0x3f800000,0x3ff5d827,0xbf6c6794,
    0x3f800000,0xc0000000,0x3f800000,0x3ffd207e,0xbf7aaaf6,
)

# (file offset, text before NUL, ((Thumb site, reference kind, materialization/pool), ...))
DIAGNOSTICS = (
    (0x1fa3dc, b'[%s]fir order %d less len %d', ((0x4c0e62, 'pool', 0x4c0e74),)),
    (0x1fa3fc, b'[%s] coeff set timeout!!', ((0x4c0e4e, 'pool', 0x4c0e70),)),
    (0x1fa418, b'[%s] ptr = %x', ((0x4c0e86, 'pool', 0x4c0f3c),)),
    (0x1fa428, b'[%s] please open anc first!!!', ((0x4c0f28, 'pool', 0x4c0f54),)),
    (0x1fa448, b'[%s] ch0: %d ch1: %d ch3: %d', ((0x4c0eda, 'pool', 0x4c0f50),)),
    (0x1fa468, b'[%s] please init fir', ((0x4c0fee, 'pool', 0x4c101c),)),
    (0x1fa480, b'anc_fir_set_coeff_ch_q23', ((0x4c0e4c, 'pool', 0x4c0e6c),)),
    (0x1fa49c, b'anc_fir_set_coeff_q23', ((0x4c0fec, 'pool', 0x4c1018),)),
    (0x1fa4b4, b'anc_fir_coeff_config_init', ((0x4c0e84, 'pool', 0x4c0f38),)),
    (0x1fa4ce, b'anc_optimal_tf_create', ((0x4c17be, 'movw', 0x4c17b8),)),
    (0x1fa6d0, b'anc_ff_fir_lms_create', ((0x4c2fba, 'movw', 0x4c2fb2),)),
    (0x1fa6e6, b'[%s] only support 16000/32000/48000 sample rate now', ((0x4c425a, 'movw', 0x4c4252),)),
    (0x1fa71a, b'[%s],calib_gain->fb_gain = %d calib_gain->mc_gain = %d', ((0x4c313e, 'movw', 0x4c312e),)),
    (0x1fa751, b'anc_ff_fir_lms_process', ((0x4c477c, 'movw', 0x4c4770),)),
    (0x1fa854, b'[fir lms] || channel_id %d backtracking fir coeff successfully.', ((0x4c496e, 'movw', 0x4c4968),)),
    (0x1fa894, b'[ff lms] || fir coefficient overstep the bound.', ((0x4c5b94, 'movw', 0x4c5b8c),)),
    (0x1fa8c4, b'CHANNLE %d FIR COEFF', ((0x4c5d92, 'movw', 0x4c5d8c),)),
    (0x1fa8d9, b'%de-5, %de-5, %de-5, %de-5, %de-5', ((0x4c2bc6, 'movw', 0x4c2bba),)),
    (0x1fa8fb, b'channel_id %d local_fir = %de-5, denoise = %d, delta_W = %de-7, stop_cnt = %d', ((0x4c5e58, 'movw', 0x4c5e48),)),
    (0x1fa949, b'get_sz_from_mc', ((0x4c42c8, 'movw', 0x4c42bc),)),
    (0x1fa958, b'backtracking_fir_coeff', ((0x4c6036, 'movw', 0x4c6026),)),
    (0x1fa9c0, b'center frequency(%d) should not above fs/2(%d), ignore this band', ((0x4c6a6a, 'movw', 0x4c6a62),)),
    (0x1faa01, b'CHANNEL %d HYBRID HOWLING STATUS: keep %s', ((0x4c8fb8, 'movw', 0x4c8fac),)),
    (0x1faa2b, b'WIND STATUS: switch from %s to %s', ((0x4c902c, 'movw', 0x4c9028),)),
    (0x1faa4d, b'wind identify || wind flag switch from %d to %d', ((0x4c934c, 'movw', 0x4c9348),)),
    (0x1faa7d, b'NOISE STATUS: switch from %s to %s', ((0x4c91ee, 'movw', 0x4c91e6),)),
    (0x1faaa0, b'CHANNEL %d NOISE STATUS: Keep %s', ((0x4c922e, 'movw', 0x4c9226),)),
    (0x1faac1, b'CHANNEL %d ENV NOISE STATUS: switch from %s to %s(%d)', ((0x4c9290, 'movw', 0x4c9284),)),
    (0x1faaf7, b'CHANNEL %d ENV NOISE STATUS: Keep %s(%d)', ((0x4c92c8, 'movw', 0x4c92bc),)),
    (0x1fab20, b'channel %d near speech detection || near speech flag switch from %d to %d', ((0x4c92e4, 'movw', 0x4c92da),)),
    (0x1fab6a, b'LEAK STATUS: switch from %d to %d', ((0x4c9378, 'movw', 0x4c9370),)),
    (0x1fab8c, b'event_detection_process', ((0x4c9950, 'movw', 0x4c9946),)),
    (0x1fabca, b'kiss fft usage error: improper alloc', ((0x4c9f1c, 'movw', 0x4c9f18), (0x4ca188, 'movw', 0x4ca184),)),
    (0x1fabef, b'In-place FFT not supported', ((0x4cb2ac, 'movw', 0x4cb2a8),)),
    (0x1fac0a, b'[speech_detection]energy_ratio = %de-2  msc = %de-2 speech_keep_cnt=%d', ((0x4cb534, 'movw', 0x4cb530),)),
    (0x1fac51, b'noise_level_detection_reset', ((0x4cb6d4, 'movw', 0x4cb6d0),)),
    (0x1fac6d, b'strong:%d, middle:%d, lower:%d, quiet:%d quiet extremely: %d st->g_noise_status :%d', ((0x4cc3c4, 'movw', 0x4cc3be),)),
    (0x1facc1, b'tone_detection_reset', ((0x4cc466, 'movw', 0x4cc45a),)),
    (0x1facd6, b'[tone detection] || indexF=%d, max_pwrF = %d, max_pwrF3=%d, max_pwrF2=%d', ((0x4cc948, 'movw', 0x4cc940),)),
    (0x1fad1f, b'[tone detection] || mean_powerF = %d, mean3_powerF = %d, mean2_powerF = %d', ((0x4cc96c, 'movw', 0x4cc968),)),
    (0x1fadb4, b'fir_anc_open_again_flag111------no_leak-----', ((0x4ccce6, 'movw', 0x4ccce2),)),
    (0x1fade1, b'fir_anc_open_again_flag111------leak_low-----', ((0x4ccd1e, 'movw', 0x4ccd16),)),
    (0x1fae0f, b'!!!!!! leak_detection = %d, %d, %d, %d, %d', ((0x4ccd9e, 'movw', 0x4ccd9a),)),
    (0x1fae3a, b'[%s] ...', ((0x4cc460, 'movw', 0x4cc456),)),
    (0x1fae43, b'wind_identify_reset', ((0x4cce60, 'movw', 0x4cce52),)),
    (0x1fb676, b'[%s] frame_size(%d) is not support', ((0x4d1e58, 'movw', 0x4d1e50),)),
    (0x1fb699, b'get_conj_win_half_128', ((0x4d1e5c, 'movw', 0x4d1e54),)),
    (0x1fb6af, b'get_conj_win_half_256', ((0x4d1e8c, 'movw', 0x4d1e84),)),
    (0x1fb6c5, b'get_conj_win_half_512', ((0x4d1e74, 'movw', 0x4d1e6c),)),
    (0x1fb6db, b'[%s] win_size(%d) is not support', ((0x4d1e44, 'movw', 0x4d1e40),)),
    (0x1fb6fc, b'currently samplerate convert not supported', ((0x55772c, 'movw', 0x557728),)),
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (ValueError,OSError) as exc:
        parser.exit(1,f"{exc}\n")
    print("Verified 60 sensor segment 5 data spans (4,310 bytes): six windows, filter setup, FFT factors and 51 diagnostics.")


if __name__ == "__main__":
    main()
