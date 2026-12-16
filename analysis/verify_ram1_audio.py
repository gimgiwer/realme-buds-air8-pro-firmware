#!/usr/bin/env python3
"""Verify ordinary voice lifecycle, timer entries and typed bytes in Main RAM1."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

sys.dont_write_bytecode = True
from map_firmware import DIGEST, inventory

XIP, LOAD, DELTA = 0x0C018000, 0x200B0200, 0x1FE00000
RAM1_FILE, LO, HI = 0x0020B0, 0x0048B8, 0x00B5A8
ISA = LOAD - DELTA
# (direct caller, XIP veneer, odd RAM1 instruction-side entry)
VENEERS = (
    (0x0C1003AC, 0x0C1B5B80, 0x002B2E61),
    (0x0C100246, 0x0C1B57A0, 0x002B2F71),
    (0x0C10049C, 0x0C1B5FB0, 0x002B2F95),
    (0x0C0986A6, 0x0C1B5B50, 0x002B6E7D),
    (0x0C0986BE, 0x0C1B5C20, 0x002B6E89),
    (0x0C100FD2, 0x0C1B6290, 0x002B6F95),
    (0x0C10193C, 0x0C1B6000, 0x002B6FBD),
    (0x0C07F320, 0x0C1B55A0, 0x002B6FE5),
    (0x0C076F6E, 0x0C1B5C50, 0x002B7035),
    (0x0C1AF262, 0x0C1B61B0, 0x002B7289),
    (0x0C07F31C, 0x0C1B5F70, 0x002B7295),
    (0x0C076A6C, 0x0C1B5740, 0x002B72DD),
    (0x0C07B68A, 0x0C1B63B0, 0x002B7345),
)
ROOTS = tuple((w&~1)+DELTA for _,_,w in VENEERS)
# (annotation id, tuple of one PC-relative reader and value per word).
POOLS = {
    0x004DE4: ("ram1-elevoc-init-literals", (
        (0x002B2E68, 0x200B8078), (0x002B2E80, 0x200B80AC),
        (0x002B2E8A, 0x200B8634), (0x002B2EA0, 0x200B80FC),
        (0x002B2EBE, 0x200B8120), (0x002B2EEC, 0x200B8144),
        (0x002B2EFC, 0x200B863C), (0x002B2EFE, 0x200B8184),
        (0x002B2F06, 0x200B81A0), (0x002B2F18, 0x200B80C8),
        (0x002B2E76, 0x200B8670), (0x002B2F26, 0x200B8090),
        (0x002B2F2C, 0x80000200), (0x002B2E98, 0x200B862C),
        (0x002B2EAE, 0x20101754),
    )),
    0x004E40: ("ram1-elevoc-process-literal", ((0x002B2F7A, 0x20101754),)),
    0x004E80: ("ram1-elevoc-release-literals", (
        (0x002B2F96, 0x20101754), (0x002B2FAC, 0x20101760),
        (0x002B2FC2, 0x200B8670), (0x002B2FC4, 0x200B81C0),
    )),
    0x008D34: ("ram1-timebase-hz-read-literal", ((0x002B6E7C, 0x200B96E8),)),
    0x008D40: ("ram1-timebase-quarter-hz-read-literal", ((0x002B6E88, 0x200B96E8),)),
    0x008E68: ("ram1-system-counter-base-literal", ((0x002B6F9E, 0x40084000),)),
    0x008E90: ("ram1-fast-counter-base-literal", ((0x002B6FC6, 0x40003000),)),
    0x008EE0: ("ram1-system-counter-wait-literal", ((0x002B6FF2, 0x40084000),)),
    0x008F54: ("ram1-fast-counter-wait-literals", (
        (0x002B7042, 0x40003000), (0x002B7060, 0x0A7C5AC5), (0x002B7072, 0xCCCCCCCD),
    )),
    0x009140: ("ram1-system-counter-rate-literal", ((0x002B7288, 0x200B96EC),)),
    0x009180: ("ram1-ms-to-system-ticks-literals", (
        (0x002B7296, 0x00020C49), (0x002B729C, 0x200B96EC), (0x002B729E, 0x10624DD3),
    )),
    0x0091E8: ("ram1-us-to-system-ticks-literals", (
        (0x002B72DE, 0x00020C49), (0x002B72E4, 0x200B96EC), (0x002B72E6, 0x10624DD3),
    )),
    0x009228: ("ram1-system-ticks-to-ms-literals", (
        (0x002B7346, 0x00418927), (0x002B7348, 0x200B96EC),
    )),
}
# Each NUL-terminated string is bounded by the referenced start and its NUL.
MESSAGES = (
    (0x009F28, b"eve_plugin_xtm_ecns_dc", "ram1-elevoc-module-name"),
    (0x009F40, b"elevoc ELE_NULLPTR_ERROR\n", "ram1-elevoc-module-missing"),
    (0x009F5C, b"elevoc sm_plugin_info=%p\n", "ram1-elevoc-module-diagnostic"),
    (0x009F78, b"elevoc_vocplus_clip_2p1_initial failed, ret = 0x%X", "ram1-elevoc-init-error"),
    (0x009FAC, b"elevoc elevoc_vocplus_initial ok\n", "ram1-elevoc-init-success"),
    (0x009FD0, b"elevoc elevoc_vocplus_set_param\n", "ram1-elevoc-param-diagnostic"),
    (0x009FF4, b"elevoc failed to set param for mod_id %d, param %p, sizie %d\n", "ram1-elevoc-param-error"),
    (0x00A034, b"%s elevoc load sm_ECNS \n", "ram1-elevoc-loaded-diagnostic"),
    (0x00A050, b"elevoc ECNS plugin initialized", "ram1-elevoc-final-initialized"),
    (0x00A070, b"elevoc vocplus release ok!\n", "ram1-elevoc-release-diagnostic"),
)
DATA = tuple((a, a+len(row)*4, name) for a,(name,row) in POOLS.items()) + tuple(
    (a, a+len(s)+1, name) for a,s,name in MESSAGES) + (
    (0x00B598, 0x00B5A0, "ram1-initial-clock-rate-pair"),
)


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("expected unpacked 1.1.0.90 image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def equal(got, expected, what):
        if got != expected:
            raise ValueError(f"{what}: {got!r} != {expected!r}")

    def off(v):
        return v-XIP if v >= XIP else v-ISA+RAM1_FILE

    def insn(va, name, args):
        p = off(va)
        i = next(md.disasm(image[p:p+4], va, count=1), None)
        if i is None:
            raise ValueError(f"cannot decode {va:#x}")
        equal((i.mnemonic.split(".")[0], i.op_str), (name, args), f"Thumb at {va:#x}")
        return i

    def bl(va, dest):
        insn(va, "bl", f"#{dest:#x}")

    def literal(va, p, expected):
        i = next(md.disasm(image[off(va):off(va)+4], va, count=1))
        o = i.operands[-1]
        equal((i.mnemonic.split(".")[0], o.type, o.mem.base),
              ("ldr", ARM_OP_MEM, ARM_REG_PC), "PC-relative word load")
        equal(off(((va+4)&~3)+o.mem.disp), p, f"literal location at {va:#x}")
        equal(unpack_from("<I", image, p)[0], expected, "literal value")

    equal(next(r for r in inventory(image) if r[2]=="Main RAM1"), (RAM1_FILE, HI,"Main RAM1",LOAD), "RAM1 mapping")
    equal(all(LO <= a < b <= HI for a,b,_ in DATA), True, "spans in scoped window")
    equal(all(a[1] <= b[0] for a,b in zip(DATA, DATA[1:])), True, "non-overlap")
    equal(len(DATA), 24, "data span count")
    equal(sum(b-a for a,b,_ in DATA), 495, "typed byte count")
    equal(len(set(ROOTS)), 13, "root count")
    for caller, veneer, raw in VENEERS:
        bl(caller, veneer)
        equal(image[off(veneer):off(veneer)+12], bytes.fromhex("01b4 0248 8446 01bc 6047 00bf"), "XIP-to-RAM veneer")
        literal(veneer+2, off(veneer)+12, raw)

    values=set()
    for p,(_,row) in POOLS.items():
        for i,(site,w) in enumerate(row):
            literal(site, p+4*i, w)
            values.add(w)
    for p,s,_ in MESSAGES:
        equal(p-RAM1_FILE+LOAD in values, True, "diagnostic address used")
        equal(image[p:p+len(s)+1], s+b"\0", f"exact string at {p:#x}")

    # The lifecycle entry installs parameters through the vtable; process
    # and release are different vtable consumers of the same handle.
    bl(0x002B2E8E, 0x002B2C58)
    insn(0x002B2ED4,"ldr","sl, [r2, #0x10]")
    insn(0x002B2EDE,"blx","sl")
    insn(0x002B2F7E,"ldr","r0, [r2, #0xc]")
    insn(0x002B2F88,"ldr","r4, [r4, #8]")
    insn(0x002B2F8A,"blx","r4")
    insn(0x002B2F98,"ldr","r0, [r6, #0xc]")
    insn(0x002B2F9A,"cbz","r0, #0x2b2fa4")
    insn(0x002B2F9E,"cbz","r3, #0x2b2fa4")
    insn(0x002B2FA0,"ldr","r3, [r3, #0x1c]")
    insn(0x002B2FA2,"blx","r3")
    insn(0x002B2FA4,"ldrh","r3, [r6, #0x20]")
    insn(0x002B2FAE,"ldr","r0, [r5, #4]!")
    bl(0x002B2FB6,0x002B3020)
    insn(0x002B2FBA,"str","r7, [r5]")
    insn(0x002B3020,"b","#0x2b78f0")
    literal(0x002B78F2,0x0097AC,0x0C1A33F5)

    equal(unpack_from("<II",image,0x00B598),(24000000,16000),"initial rate pair")
    insn(0x002B6E8C,"lsrs","r0, r0, #2")
    for a,b in ((0x002B6F9A,0x002B6FAE),(0x002B6FC2,0x002B6FD8)):
        insn(a,"msr","basepri, r3")
        insn(b,"msr","basepri, ip")
    for v,m,op in (
        (0x002B6FA0,"ldr","r3, [r2, #4]"),(0x002B6FA2,"ldr","r0, [r2, #4]"),
        (0x002B6FA6,"blo","#0x2b6fa0"),(0x002B6FA8,"adds","r1, r0, #1"),
        (0x002B6FAC,"bhi","#0x2b6fa0"),(0x002B6FB2,"rsbs","r0, r0, #0"),
        (0x002B6FC8,"ldr","r3, [r2, #4]"),(0x002B6FCA,"ldr","r0, [r2, #4]"),
        (0x002B6FCE,"blo","#0x2b6fc8"),(0x002B6FD0,"add","r1, r0, #0x14"),
        (0x002B6FD6,"bhi","#0x2b6fc8"),(0x002B6FDC,"rsbs","r0, r0, #0"),
        (0x002B7026,"subs","r3, r0, r3"),(0x002B702A,"bhi","#0x2b700a"),
        (0x002B7066,"umull","r2, ip, r2, ip"),(0x002B7076,"umull","r3, ip, r3, ip"),
        (0x002B72A6,"addw","r0, r0, #0x3e7"),(0x002B72AA,"umull","r3, r0, r3, r0"),
        (0x002B72AE,"lsrs","r0, r0, #6"),(0x002B72BC,"umlal","r3, r1, r0, r2"),
        (0x002B72EE,"umull","r2, r0, r3, r0"),(0x002B72F8,"umull","r3, r0, r3, r0"),
        (0x002B7302,"adds","r0, #1"),
        (0x002B7354,"lsrs","r3, r2, #1"),(0x002B7356,"mla","r0, r1, r0, r3"),
        (0x002B735A,"udiv","r0, r0, r2"),(0x002B736C,"umlal","lr, r1, r0, ip"),
    ):
        insn(v,m,op)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, StopIteration) as e:
        parser.error(str(e))
    print("OK: 13 ordinary RAM1 roots; 24 scoped literal/string/rate spans")


if __name__ == "__main__":
    main()
