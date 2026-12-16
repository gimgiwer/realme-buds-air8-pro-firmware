#!/usr/bin/env python3
"""Verify normal CP0 activation routes and the PReLU signed-output worker."""

from argparse import ArgumentParser
from hashlib import sha256
from math import trunc
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
ANNOTATIONS = (
    (0x02623C, 0x026244, "cp0-sigmoid-tanh-activation-leaf-pointers"),
    (0x026248, 0x02624C, "cp0-prelu-activation-leaf-pointer"),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def check_host_arithmetic():
    def model(xs, slopes, q):
        # Seed slope index at the start of each complete and incomplete group.
        n = len(slopes)
        scale = 1 << (15 - q)
        results = []
        for start in range(0, len(xs), n):
            for x, slope in zip(xs[start:start + n], slopes):
                z = x if x > 0 else f32(x * slope)
                y = f32(z * scale)
                bias = 0.5 if y > 0 else -0.5
                results.append(max(-32768, min(32767, trunc(f32(y + bias)))))
        return results

    need(
        model((2.0, -1.0, -1.5, -2.0, 1.125, -0.5, -0.5, -1.25), (0.25, 0.5, 0.75), 13)
        == [8, -2, -5, -2, 5, -2, -1, -3],
        "two complete three-lane groups and a two-value remainder",
    )
    need(model((-1.0, 0.0, 1.0), (1.0,), 0) == [-32768, 0, 32767], "signed output bounds")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, exact):
        p = a - CP0
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == exact, f"{a:#x}: {exact}")
        return i

    def literal(a, exact, file_p, raw):
        m = ins(a, exact).operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        p = ((a + 4) & ~3) + m.mem.disp - CP0
        need(p == file_p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: word at {file_p:#x}")

    tbb = ins(0x002090CE, "tbb [pc, r0]")
    tbase = tbb.address + tbb.size
    need(tbase - CP0 == 0x0261FA, "activation selector table start")
    for selector, leaf, literal_file, method in (
        (4, 0x002090EE, 0x02623C, 0x00209079),
        (5, 0x002090F2, 0x026240, 0x00209029),
        (7, 0x002090FA, 0x026248, 0x00208FDD),
    ):
        need(tbase + 2 * image[tbase - CP0 + selector] == leaf, f"selector {selector}: leaf")
        literal(leaf, "ldr r0, [pc, #0x24]", literal_file, method)
        ins(leaf + 2, "pop {r3, pc}")

    instructions = """
2090ca cmp r0, #9
2090cc bhi #0x2090e0
208fdc push {r4, lr}
208fde ldrh.w ip, [r0, #8]
208fe2 movw r3, #0x403
208fe6 cmp ip, r3
208fe8 sub sp, #8
208fea bne #0x209010
208fec ldrh r3, [r1, #8]
208fee cmp.w r3, #0x200
208ff2 bne #0x209010
208ff4 ldr r3, [r0, #4]
208ff6 ldrsh.w r4, [r1, #0xa]
208ffa ldr r0, [r0]
208ffc ldr r1, [r1]
208ffe strd r3, r4, [sp]
209002 ldrh r3, [r2]
209004 ldr r2, [r2, #8]
209006 bl #0x202738
20900a movs r0, #0
20900c add sp, #8
20900e pop {r4, pc}
202738 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
20273c sub sp, #0x24
20273e mov r5, r3
202740 ldr r3, [sp, #0x4c]
202742 mov sl, r2
202744 rsb.w r2, r3, #0xf
202748 movs r3, #1
20274a lsls r3, r2
20274c vmov s15, r3
202750 ldr r3, [sp, #0x48]
202752 sdiv sb, r3, r5
202756 mul sb, r5, sb
20275e vcvt.f32.s32 s13, s15
202764 sub.w lr, r3, sb
202768 ble.w #0x20289e
20276c sub.w r8, r5, #2
202770 cmp r5, #1
202772 bic r8, r8, #1
202776 add.w r8, r8, #2
20277a it le
20277c mov.w r8, #0
202786 strd lr, r0, [sp, #0x14]
20278a add.w r2, sl, r8, lsl #2
20278e lsls r3, r5, #1
202798 vmov.f32 s12, #5.000000e-01
20279e lsl.w fp, r5, #2
2027ac cmp r5, #1
2027b2 ble #0x202842
2027b4 mov ip, sl
2027b6 mov r0, r6
2027b8 movs r1, #0
2027ba vldr s14, [r0]
2027be vldr s15, [r0, #4]
2027c2 vcmpe.f32 s14, #0
2027ca it le
2027cc vldr s11, [ip]
2027d0 vcmpe.f32 s15, #0
2027d4 it le
2027d6 vmul.f32 s14, s14, s11
2027de itt le
2027e0 vldr s11, [ip, #4]
2027e4 vmul.f32 s15, s15, s11
2027e8 vmul.f32 s14, s13, s14
2027ec vmul.f32 s15, s13, s15
2027fc ite gt
2027fe vadd.f32 s14, s14, s12
202802 vsub.f32 s14, s14, s12
20280a ite gt
20280c vadd.f32 s15, s15, s12
202810 vsub.f32 s15, s15, s12
202814 vcvt.s32.f32 s14, s14
202818 vcvt.s32.f32 s15, s15
202820 ssat r2, #0x10, r2
202824 strh.w r2, [lr, r1, lsl #1]
20282c ssat r2, #0x10, r2
202830 strh.w r2, [r3, r1, lsl #1]
202834 adds r1, #2
202836 cmp r1, r4
202838 add.w r0, r0, #8
20283c add.w ip, ip, #8
202840 blt #0x2027ba
202842 cmp r5, r8
202844 ble #0x20288a
202846 ldr r2, [sp, #8]
202848 adds r2, r6, r2
20284a vldr s15, [r2]
20284e vcmpe.f32 s15, #0
202856 bgt #0x202862
202858 ldr r2, [sp, #0x10]
20285a vldr s14, [r2]
20285e vmul.f32 s15, s15, s14
202862 vmul.f32 s15, s13, s15
202868 vcmpe.f32 s15, #0
202870 ite gt
202872 vadd.f32 s15, s15, s12
202876 vsub.f32 s15, s15, s12
20287a vcvt.s32.f32 s15, s15
202882 ssat r2, #0x10, r2
202886 strh.w r2, [lr, r1]
20288a ldr r2, [sp, #4]
20288c add r7, r5
20288e cmp sb, r7
202890 add r6, fp
202892 add r3, r2
202894 bgt #0x2027ac
202896 ldrd lr, r0, [sp, #0x14]
20289a ldr.w ip, [sp, #0x1c]
20289e cmp.w lr, #0
2028a2 ble #0x20290e
2028a6 add.w r1, r0, r3, lsl #2
2028aa add.w r0, r0, sb, lsl #2
2028ae add.w sb, sb, #-0x80000000
2028b2 add.w sb, sb, #-1
2028b6 add.w ip, ip, sb, lsl #1
2028ba vmov.f32 s14, #5.000000e-01
2028be movs r2, #0
2028c0 vldmia r0!, {s15}
2028c4 vcmpe.f32 s15, #0
2028cc bgt #0x2028e2
2028ce sdiv r3, r2, r5
2028d2 mls r3, r5, r3, r2
2028d6 add.w r3, sl, r3, lsl #2
2028da vldr s12, [r3]
2028de vmul.f32 s15, s15, s12
2028e2 vmul.f32 s15, s13, s15
2028e6 adds r2, #1
2028e8 vcmpe.f32 s15, #0
2028f0 ite gt
2028f2 vadd.f32 s15, s15, s14
2028f6 vsub.f32 s15, s15, s14
2028fa cmp r1, r0
2028fc vcvt.s32.f32 s15, s15
202904 ssat r3, #0x10, r3
202908 strh r3, [ip, #2]!
20290c bne #0x2028c0
202910 pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
209028 push {r3, lr}
20902a ldrh r3, [r0, #8]
20902c movw r2, #0x403
209030 cmp r3, r2
209032 beq #0x209040
209040 ldrh r2, [r1, #8]
209042 cmp.w r2, #0x200
209046 beq #0x20905a
209048 cmp r2, r3
20904a bne #0x209034
20904c ldr r2, [r0, #4]
20904e ldr r1, [r1]
209050 ldr r0, [r0]
209052 bl #0x202aac
20905a ldrsh.w r3, [r1, #0xa]
20905e ldr r2, [r0, #4]
209060 ldr r1, [r1]
209062 ldr r0, [r0]
209064 bl #0x202acc
209078 push {r3, lr}
20907a ldrh r3, [r0, #8]
20907c movw r2, #0x403
209080 cmp r3, r2
209082 beq #0x209090
209090 ldrh r2, [r1, #8]
209092 cmp.w r2, #0x200
209096 beq #0x2090aa
209098 cmp r2, r3
20909a bne #0x209084
20909c ldr r2, [r0, #4]
20909e ldr r1, [r1]
2090a0 ldr r0, [r0]
2090a2 bl #0x202a60
2090aa ldrsh.w r3, [r1, #0xa]
2090ae ldr r2, [r0, #4]
2090b0 ldr r1, [r1]
2090b2 ldr r0, [r0]
2090b4 bl #0x202a7c
"""
    for line in instructions.strip().splitlines():
        address, operation = line.split(" ", 1)
        ins(int(address, 16), operation)
    check_host_arithmetic()


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("CP0 activation selectors: proven float/S16 routes, nominal PReLU groups and quantization")
