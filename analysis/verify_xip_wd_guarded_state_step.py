#!/usr/bin/env python3
"""Read-only checks of the local WD lifecycle step writer and its consumer."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
ANNOTATIONS = (
    (0x0CBC1C, 0x0CBC20, "xip-wd-step-initializer-denominator-pointer"),
    (0x0CBC34, 0x0CBC3C, "xip-wd-step-initializer-current-and-step-pointers"),
    (0x0CBC58, 0x0CBC60, "xip-wd-step-initializer-target-and-latch-pointers"),
    (0x0CC314, 0x0CC32C, "xip-wd-guarded-step-operands"),
    (0x0DF184, 0x0DF188, "xip-wd-lifecycle-state-pointer-literal"),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def bits(n):
    return unpack("<I", pack("<f", n))[0]


def synthetic_checks(epsilon):
    def one_update(x, target, step, active):
        if not active:
            return x, False
        residual = f32(target - x)
        if abs(residual) < epsilon:
            return x, False
        change = min(residual, step) if step > 0 else max(residual, step)
        return f32(x + change), True

    d = f32(16_000 << 3)
    need(d == 128_000.0, "ordinary synthetic divisor setup")
    for x, step_word, x_word in ((0.25, 0xB703126F, 0x3E7FFDF4), (-0.25, 0x3703126F, 0xBE7FFDF4)):
        need(abs(x) >= epsilon, "ordinary synthetic request reaches setter")
        step = f32((-1.0 if x > 0 else 1.0) / d)
        observed, still_active = one_update(x, 0.0, step, True)
        need(still_active and (bits(step), bits(observed)) == (step_word, x_word),
             "signed reciprocal and one reader update")
    x = f32(0.00005)
    need(one_update(x, 0.0, f32(-1 / d), True) == (x, False),
         "pre-update residual clears latch without snapping x")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, exact):
        p = a - XIP
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == exact, f"{a:#x}: {exact}")
        return i

    def literal(a, exact, file_p, raw):
        m = ins(a, exact).operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        p = ((a + 4) & ~3) + m.mem.disp - XIP
        need(p == file_p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: word at {file_p:#x}")

    need(unpack_from("<II", image, 0x24223C) == (0x2C21D92C, 0x2C21D938), "WD pair")
    need(unpack_from("<I", image, 0x20593C)[0] == 0x0C0F7BF9, "WD second table +4")
    instructions = """
c0f5aaa ldr.w r3, [r3, r6, lsl #2]
c0f5ab0 ldr r3, [r3, #4]
c0f5ab2 cbz r3, #0xc0f5ab6
c0f5ab4 blx r3
c0f7bfa bl #0xc0f7178
c0f7bfe movs r0, #0
c0f717a ldr r0, [r3]
c0f717c cbz r0, #0xc0f7182
c0f717e b.w #0xc0e2530
c0e2532 ldr r3, [r0, #0x2c]
c0e2534 cbnz r3, #0xc0e253a
c0e2536 movs r0, #0
c0e253a bl #0xc0e3578
c0e357a bl #0xc0e42c8
c0e351e ldr r2, [r4, #0xc]
c0e3520 bl #0xc0e3ba0
c0e3538 ldr r2, [r4, #0xc]
c0e353a bl #0xc0e3ba0
c0e3ba0 lsls r2, r2, #3
c0e3ba2 vmov s15, r2
c0e3ba6 vmov.f32 s14, #1.000000e+00
c0e3baa vcvt.f32.u32 s15, s15
c0e3bb2 movs r2, #0
c0e3bb8 vdiv.f32 s13, s14, s15
c0e3bbc mov.w ip, #1
c0e3bc2 vstr s15, [r4]
c0e3be0 str r2, [r4]
c0e3be4 vstr s13, [r4]
c0e3c08 vstr s14, [r1]
c0e3c0c strb.w ip, [r3]
c0e42ce vldr s15, [r3]
c0e42d2 vabs.f32 s13, s15
c0e42d6 vcmpe.f32 s13, s14
c0e42da vmrs apsr_nzcv, fpscr
c0e42de bmi #0xc0e4310
c0e42e0 vcmpe.f32 s15, #0
c0e42e4 movs r2, #0
c0e42e6 vmrs apsr_nzcv, fpscr
c0e42ec it ls
c0e42ee vmov.f32 s13, #1.000000e+00
c0e42f2 str r2, [r3]
c0e42f6 it hi
c0e42f8 vmov.f32 s13, #-1.000000e+00
c0e42fc vldr s14, [r3]
c0e4300 vdiv.f32 s15, s13, s14
c0e4304 movs r2, #1
c0e4308 vstr s15, [r3]
c0e430e strb r2, [r3]
c0e4310 movs r0, #0
c0e3c9a vldr s4, [r3]
c0e3cda vldr s2, [r3]
c0e3ce2 vldr s10, [r3]
c0e3d3e ldrb r1, [r6]
c0e3d40 cbz r1, #0xc0e3d6c
c0e3d42 vsub.f32 s15, s4, s10
c0e3d46 vabs.f32 s11, s15
c0e3d4a vcmpe.f32 s11, s3
c0e3d52 blt.w #0xc0e3f96
c0e3d56 vcmpe.f32 s2, #0
c0e3d5e ble.w #0xc0e41bc
c0e3d62 vminnm.f32 s15, s15, s2
c0e3d66 vadd.f32 s10, s10, s15
c0e3d6a str r1, [sp, #0xc]
c0e41bc vmaxnm.f32 s15, s15, s2
c0e41c0 b #0xc0e3d66
c0e3f02 cbz r2, #0xc0e3f0a
c0e3f06 vstr s10, [r2]
c0e3f96 movs r1, #0
c0e3f98 strb r1, [r6]
c0e3f9a b #0xc0e3d6c
c0e420e cbz r2, #0xc0e4216
c0e4212 vstr s10, [r2]
"""
    for line in instructions.strip().splitlines():
        a, op = line.split(" ", 1)
        ins(int(a, 16), op)
    for a, op, p, raw in (
        (0x0C0F5AA8, "ldr r3, [pc, #0x54]", 0x0DDB00, 0x200E70F4),
        (0x0C0F7178, "ldr r3, [pc, #8]", 0x0DF184, 0x200F102C),
        (0x0C0E3BC0, "ldr r4, [pc, #0x58]", 0x0CBC1C, 0x200CA77C),
        (0x0C0E3BDE, "ldr r4, [pc, #0x54]", 0x0CBC34, 0x200CA780),
        (0x0C0E3BE2, "ldr r4, [pc, #0x54]", 0x0CBC38, 0x200DEAB8),
        (0x0C0E3C04, "ldr r1, [pc, #0x50]", 0x0CBC58, 0x200CA784),
        (0x0C0E3C06, "ldr r3, [pc, #0x54]", 0x0CBC5C, 0x200DEABC),
        (0x0C0E42C8, "ldr r3, [pc, #0x48]", 0x0CC314, 0x200CA780),
        (0x0C0E42CA, "vldr s14, [pc, #0x4c]", 0x0CC318, 0x38D1B717),
        (0x0C0E42EA, "ldr r3, [pc, #0x30]", 0x0CC31C, 0x200CA784),
        (0x0C0E42F4, "ldr r3, [pc, #0x28]", 0x0CC320, 0x200CA77C),
        (0x0C0E4306, "ldr r3, [pc, #0x1c]", 0x0CC324, 0x200DEAB8),
        (0x0C0E430C, "ldr r3, [pc, #0x18]", 0x0CC328, 0x200DEABC),
        (0x0C0E3C94, "ldr r3, [pc, #0x308]", 0x0CBFA0, 0x200CA784),
        (0x0C0E3CB4, "vldr s3, [pc, #0x2f4]", 0x0CBFAC, 0x38D1B717),
        (0x0C0E3CD6, "ldr r3, [pc, #0x2ec]", 0x0CBFC4, 0x200DEAB8),
        (0x0C0E3CDE, "ldr r3, [pc, #0x2ec]", 0x0CBFCC, 0x200CA780),
        (0x0C0E3D2C, "ldr r6, [pc, #0x2cc]", 0x0CBFFC, 0x200DEABC),
        (0x0C0E3F04, "ldr r2, [pc, #0xc4]", 0x0CBFCC, 0x200CA780),
        (0x0C0E4210, "ldr r2, [pc, #0x80]", 0x0CC294, 0x200CA780),
    ):
        literal(a, op, p, raw)
    synthetic_checks(unpack_from("<f", image, 0x0CC318)[0])


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("WD guarded state: initializer, lifecycle, reciprocal and pre-update reader verified")
