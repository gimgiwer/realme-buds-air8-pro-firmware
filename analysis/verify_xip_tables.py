#!/usr/bin/env python3
"""Verify diagnostic/lookup ranges in the unpacked realme 1.1.0.90 image."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x0C018000
FLASH = 0x2C018000
# Start of C strings, one past last terminator, expected unique string count.
POOLS = (
    (0x1A1BC0, 0x1A1C49, 7, "eq-type", 0x206B58, 7),
    (0x1A4038, 0x1A40C1, 8, "ai-spec", 0x209170, 8),
    (0x1A4160, 0x1A43F8, 43, "prompt", 0x2092F8, 45),
    (0x1A4C38, 0x1A4D11, 10, "l2cap-state", 0x20AC38, 10),
    (0x1A4D14, 0x1A4E92, 24, "avrcp-event", 0x20AC64, 41),
    (0x1A4EB4, 0x1A4F17, 5, "avdtp-event", 0x20AE20, 5),
    (0x1A4F80, 0x1A5518, 63, "hfp-event", 0x20B01C, 63),
    (0x1AC420, 0x1AC522, 16, "l2cap-psm", 0x145A78, 16),
    (0x1AC730, 0x1AC770, 7, "hfp-indicator", 0x15CEEC, 7),
)
POINTER_HASHES = (
    "fde375f81c71387797e0dee6a6f9152ee9170806d2def6159a3ea847bf2d25be",
    "d306f4259b912d058d20601f214ae560f19ae0d37ae12bfcc0684a971b521a0f",
    "3db658d9de03ea67bab7f17cabbf850d974f8199a07c0e470c1179099b014071",
    "32dc986f7cbc6abc32a03ec87ded9208b2a5d78f71adb635530c62cc336b0eec",
    "0b0e536d736e3380aa3f6b98f3bc060c76ec50b8c66bdb8400ded0163c2f75c8",
    "aede038fad02155b62ca729a16afa1275e963ad2c19f06822f66c6cd21c61354",
    "a40a39e372e54af54df4bc79842afa0ede4479dbfd78b078ac3d94e5f4133f73",
    "547641b425c00991e8f486413eacc1693ce0c35d08d638ab7de64f4252b4f3f8",
    "be909cc54baf48179fdaf2300984a50f442fe40152d68912e37ccb190750126e",
)


def verify(d):
    def check(value, context):
        if not value:
            raise ValueError(f"Evidence mismatch: {context}")

    check(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(addr, name, value=None, index=None, scale=None):
        p = addr - BASE
        i = next(md.disasm(d[p:p+4], addr, count=1), None)
        check(i is not None, f"decode {addr:#x}")
        check(i.mnemonic.split(".")[0] == {"ldrls":"ldr", "ldrhi":"ldr"}.get(name, name),
              f"{name} at {addr:#x}")
        operand = i.operands[-1] if i.operands else None
        if value is not None:
            v = (operand.imm if operand.type == ARM_OP_IMM else
                 operand.mem.disp if operand.type == ARM_OP_MEM else None)
            check(v == value, f"operand at {addr:#x}")
        if scale is not None:
            check(operand.type == ARM_OP_MEM and operand.shift.value == scale and
                  i.reg_name(operand.mem.index) == index, f"indexed operation at {addr:#x}")
        return i

    def literal(addr, op="ldr"):
        m = ins(addr, op).operands[1]
        check(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"literal {addr:#x}")
        p = ((addr+4) & ~3) + m.mem.disp - BASE
        return unpack_from("<I", d, p)[0]

    def cstring(p):
        return d[p:d.index(0, p, p+80)].decode("ascii")

    for (b, e, unique, label, off, count), digest in zip(POOLS, POINTER_HASHES, strict=True):
        raw = d[off:off+4*count]
        check(sha256(raw).hexdigest() == digest, label+" pointer bytes")
        all_offsets = tuple(x-FLASH for x in unpack_from(f"<{count}I", raw))
        offsets = sorted(set(p for p in all_offsets if b <= p < e))
        check(len(offsets) == unique and offsets[0] == b, label+" count/start")
        for p in all_offsets:
            check(b <= p < e or (label == "prompt" and p == 0x1ABC64)
                  or (label == "avrcp-event" and p == 0x1A6328), label+" target")
        for i, p in enumerate(offsets):
            name = cstring(p)
            check(bool(name) and name.isprintable(), label+" printable")
            q = p+len(name)+1
            if i+1 == unique:
                check(q == e, label+" exact end")
            else:
                nxt = offsets[i+1]
                check(nxt == (q+3) & ~3 and not any(d[q:nxt]), label+" padding")
        if label == "prompt":
            check([i for i,p in enumerate(all_offsets) if p == 0x1ABC64] == [39, 44],
                  "prompt fallback rows")
        if label == "avrcp-event":
            check([i+1 for i,p in enumerate(all_offsets) if p == 0x1A6328] ==
                  [7, *range(15, 31)], "empty AVRCP event values")
        print(f"{b:06x}..{e:06x}  {label}  {unique} strings from {count} words")

    check(d[0x1ABC64:0x1ABC6E] == b"[UNKNOWN]\0" and d[0x1A6328] == 0 and
          d[0x1AC524:0x1AC527] == b"[]\0", "fallback strings")
    for start, bound, ldr, p, op, idx, arg, fallback in (
        (0x0C105DD4, 6, 0x0C105DD8, 0x206B58, "ldrls", 0x0C105DDA, "r0", 0x0C105DDE),
        (0x0C13EA48, 7, 0x0C13EA4C, 0x209170, "ldrls", 0x0C13EA4E, "r0", 0x0C13EA52),
        (0x0C143130, 44, 0x0C143134, 0x2092F8, "ldrls", 0x0C143136, "r0", 0x0C14313A),
        (0x0C16126C, 9, 0x0C161272, 0x20AC38, "ldrls", 0x0C161278, "r7", 0x0C16127C),
        (0x0C1662A4, 40, 0x0C1662A8, 0x20AC64, "ldrls", 0x0C1662AA, "r0", 0x0C1662AE),
        (0x0C171320, 4, 0x0C17135E, 0x20AE20, "ldr", 0x0C171362, "r2", 0x0C17133E),
        (0x0C173B64, 62, 0x0C173B68, 0x20B01C, "ldrls", 0x0C173B6A, "r0", 0x0C173B6E),
    ):
        ins(start, "cmp", bound)
        check(literal(ldr, op) == p+FLASH, "consumer pointer base")
        ins(idx, op, index=arg, scale=2)
        literal(fallback, "ldr" if op == "ldr" else "ldrhi")

    check(literal(0x0C14313A, "ldrhi") == 0x2C1C3C64, "prompt fallback literal")
    check(literal(0x0C1662AE, "ldrhi") == 0x2C1BE328, "AVRCP fallback literal")
    for a, op in ((0x0C16127C,"ldrhi"), (0x0C17133E,"ldr"), (0x0C173B6E,"ldrhi")):
        check(literal(a, op) == 0x2C1C4524, "shared brackets fallback literal")
    for at in (0x0C1662A0, 0x0C173B60):
        ins(at, "subs", 1)
        ins(at+2, "uxtb")
    for a in (0x0C105DD6,0x0C13EA4A,0x0C143132,0x0C1662A6,0x0C173B66):
        check(ins(a, "itte").op_str == "ls", "conditional lookup and fallback")
    check(ins(0x0C161270,"it").op_str == "ls" and ins(0x0C161276,"ite").op_str == "ls",
          "L2CAP conditional lookup and fallback")
    ins(0x0C171334, "bls", 0x0C171358)
    for at, target in ((0x0C106540,0x0C105DD4), (0x0C136622,0x0C13EA48),
                       (0x0C1ABC52,0x0C143130), (0x0C14AD1E,0x0C1662A0),
                       (0x0C16ACA6,0x0C173B60), (0x0C161282,0x0C15D9CC),
                       (0x0C17137A,0x0C1435A8), (0x0C16ACB4,0x0C1435A8)):
        ins(at, "bl", target)

    # PSM name switch: no dynamic handler behavior is inferred.
    ins(0x0C15D9CC, "cmp", 0x33)
    ins(0x0C15D9D8, "tbb")
    for at in (0x0C15DA20,0x0C15DA2E,0x0C15DA34,*range(0x0C15DA38,0x0C15DA6C,4)):
        check(0x2C1C4420 <= literal(at) <= 0x2C1C451C, "PSM name literal")
    psm_tab = 0x0C15D9DC
    dest = psm_tab + 2*d[psm_tab-BASE+0x19-1]
    check(dest == 0x0C15DA54 and cstring(literal(dest)-FLASH) ==
          "[PSM_AVDTP]", "example PSM destination")
    check(literal(0x0C15DA34)-FLASH == 0x1AC51C, "PSM unknown branch")

    # HFP indicator names are compared in order, not selected by numeric ID.
    fields = ("service","call","callsetup","callheld","signal","roam","battchg")
    for j, field in enumerate(fields):
        at = 0x0C174DF4 + j*0x10 + int(j > 0)*4
        if j == 6:
            at = 0x0C174E58
        check(cstring(literal(at)-FLASH) == field, "HFP indicator name")
        ins(at+4 if j < 6 else at+2, "bl", 0x0C1B5B60)
    check(literal(0x0C1B5B62) == 0x002BD935, "C-string compare veneer target")
    p = 0xB5A8 + (0x002BD934 - 0x002B9B20)
    check(d[p:p+20] == bytes.fromhex("10f8012b 11f8013b 012a 28bf 9a42 f7d0 d01a 7047"),
          "bytewise C-string compare body")
    ins(0x0C16128C, "str", 0xC)
    ins(0x0C171368, "str", 4)
    ins(0x0C16ACAC, "str", 0)
    ins(0x0C1751AA, "str", 0x38)
    ins(0x0C175192, "str", 0x5C)
    ins(0x0C174E72, "str", 0x80)

    print("3,404 bytes in assigned interval, including alignment and three shared fallbacks")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("unpacked", type=Path)
    try:
        verify(p.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as e:
        p.error(str(e))
