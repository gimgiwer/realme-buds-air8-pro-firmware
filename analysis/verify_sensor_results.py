#!/usr/bin/env python3
"""Verify the sensor result handoff and MCU consumers in unpacked 1.1.0.90."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from capstone.arm_const import ARM_OP_IMM, ARM_REG_PC

sys.dont_write_bytecode = True
from map_firmware import DIGEST, FLASH, inventory


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    views = []
    for a, b, name, addr in inventory(data):
        if name.startswith(("Main XIP", "Early main XIP", "Main initialized")):
            views.append((a, b, addr))
        if name.startswith("Sensor segment "):
            views.append((a, b, addr))
            if name in ("Sensor segment 0", "Sensor segment 4"):
                views.append((a, b, addr - 0x1FE00000))

    views.append((0, len(data), FLASH))

    def off(addr):
        for a, b, base in views:
            if base <= addr < base + b - a:
                return a + addr - base
        raise ValueError(f"Unmapped address {addr:#x}")

    def string(addr):
        start = off(addr)
        return data[start:data.index(b"\0", start, start + 80)].decode("ascii")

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

    # Sensor envelope, explicit tag-3/status and tag-0/suggestion lengths.
    for site, value in (
        (0x4C0696, 0x2031A36C), (0x4C0698, 0x2031B7A8),
        (0x4C06A2, 0x2031B758), (0x549E3E, 0x2031B7A8),
        (0x54A790, 0x2031BC88), (0x54A792, 0x2031BC8C),
        (0x54A796, 0x2031BC87), (0x54A71A, 0x2031BC8C),
        (0x54A71C, 0x2031BC88), (0x547B62, 0x2030BF74),
    ):
        check(literal(site) == value, f"sensor literal at {site:#x}")
    check(string(literal(0x54A7A4)) == "app_voice_assist_fir_lms_cp_send_stl_to_bth",
          "FIR-LMS result sender name")
    check(string(literal(0x547B54)) == "mcpp_capture_ctl_cmd_send_handler_done",
          "capture notification sender name")
    verify_ops((
        (0x4C069C, "movs", 3), (0x4C06A0, "movs", 52),
        (0x4C06A4, "add", 12), (0x4C06C2, "mov", 268),
        (0x549E2C, "subs", 1), (0x549E2E, "cmp", 12),
        (0x549E32, "bhi", 0x549E5E), (0x549E36, "movs", 0),
        (0x549E4A, "movs", 3), (0x549E4E, "mov", 268),
        (0x549E52, "stm"), (0x4C08BA, "movs", 2),
        (0x54A720, "movs", 2), (0x54A728, "movs", 0),
        (0x54A7F6, "movs", 2), (0x54A7F8, "b", 0x547B48),
        (0x547B5A, "mov", 0x154), (0x547B5E, "mul"),
        (0x547B6E, "movs", 0), (0x547B70, "movs", 8),
        (0x547B72, "movs", 13), (0x547B84, "add", 0x120),
        (0x547BB0, "movs", 12), (0x547BB6, "b", 0x547988),
    ))
    verify_fields((
        (0x4C06A8, "strd", 4), (0x4C06C6, "str", 0),
        (0x549E44, "strh", 12), (0x549E48, "strb", 14),
        (0x4C08CC, "str", 8), (0x54A794, "str", 0), (0x54A79A, "strh", 0),
        (0x54A7A8, "strb", 0), (0x54A72C, "strb", 0),
        (0x547B68, "ldrb", 0xEA), (0x547B74, "strb", 0x126),
        (0x547B78, "ldrb", 0x150), (0x547B7C, "strh", 0x138),
        (0x547B80, "strb", 0x131), (0x547B8A, "str", 0x134),
        (0x547B8E, "ldrb", 0x14C), (0x547B92, "ldr", 0x148),
        (0x547B9A, "strb", 0x130), (0x547B9E, "str", 0x120),
        (0x547BA2, "strh", 0x124), (0x547BA6, "strb", 0x132),
        (0x547BAA, "strb", 0x133),
    ))
    for pos in (0x4C06AE, 0x4C06B4, 0x4C06BA):
        check(ins(pos, "stm").op_str == "ip!, {r0, r1, r2, r3}", "16-byte copy group")
    calls(0x54A780, 0x4C06CA, 0x4C08D2, 0x549E56)
    calls(0x547B48, 0x54A724)
    print("Sensor producers: 268-byte envelope, 52-byte status or 3-byte suggestion; "
          "user 2 sends 12-byte type-13 notification referencing an 8-byte descriptor")

    # Bridge config, paired command definitions, header and the main RX queue.
    check(literal(0x548B10) == 0x2030BF54 and literal(0x548B12) == 0x203046B4,
          "sensor bridge route installation")
    check(unpack_from("<BxHH", data, off(0x203046B4)) == (3, 0x17, 0x18),
          "sensor bridge selector and command IDs")
    for record, label, tx, rx in (
        (0x20306C60, 0x20303DE4, 0x00547859, 0x0054779D),
        (0x2C256038, 0x2C1BA9BC, 0x0C110195, 0x0C1100A9),
    ):
        check(unpack_from("<8I", data, off(record)) == (0x18, label, tx, rx, 0, 0, 0, 0),
              f"bridge record at {record:#x}")
        check(string(label) == "BTH_SENS_TASK_CMD_MCPP_NO_RSP", "bridge command name")
    check(off(0x2C256038) == 0x23E038, "main flash record file offset")
    verify_ops((
        (0x5479B6, "b", 0x549768), (0x54977E, "b", 0x545E3C),
        (0x54788E, "b", 0x54972C), (0x545C22, "b", 0x545ADC),
        (0x545B12, "add", 4), (0x545B1C, "adds", 4),
        (0x546CFC, "movs", 0), (0x546D00, "b", 0x544324),
        (0xC0F470C, "subs", 4), (0xC0F4712, "blx"),
    ))
    verify_fields(((0x5479B2, "ldrh", 4), (0x54788A, "ldrh", 4),
                   (0x545B02, "strh", 0), (0x545AF6, "strh", 2),
                   (0xC0F4706, "ldr", 12)))
    calls(0x554C88, 0x545ED0, 0x545B14)
    calls(0x545BE8, 0x549744)
    calls(0x546CF8, 0x545B22)
    check(literal(0xC0F5010) == 0x0C0F4B69, "main bridge receive callback pointer")
    calls(0xC0B301C, 0xC0F5012)
    check(literal(0xC0F4BFA) == literal(0xC0F4C04) == 0x200E11CC, "main receive queue")
    calls(0xC1B56C0, 0xC0F4BFC, 0xC0F4C06)
    thread, label = unpack_from("<2I", data, off(0x2C21D740))
    check(thread == 0x0C0F45F9 and string(label) == "core_bridge_rx_thread", "RX thread record")
    print("Bridge 0x18 (no-response): channel 0, 4-byte header, 12-byte body")

    # Decode the notification and capture descriptor, then resolve user 2's slot.
    verify_ops((
        (0xC1100A8, "cmp", 12), (0xC1100AA, "beq", 0xC1100C8),
        (0xC1100C8, "b", 0xC10FF88), (0xC10FA78, "cmp", 13),
        (0xC10FA7A, "beq", 0xC10FA80), (0xC10FA8E, "blx"),
        (0xC1103F4, "cmp", 8), (0xC1103FC, "cbz", 0xC110418),
        (0xC11041A, "rsb"), (0xC11041E, "add"),
        (0xC11042A, "bx"), (0xC0F782E, "movs", 2),
    ))
    verify_fields((
        (0xC10FA88, "ldrh", 8), (0xC10FA8A, "ldr", 4),
        (0xC10FA8C, "ldrb", 1), (0xC1103F8, "ldrb", 6),
        (0xC110422, "ldr", 0x64), (0xC110424, "ldrsh", 4),
        (0xC110428, "ldr", 0), (0xC11094A, "str", 0x64),
    ))
    for site, value in (
        (0xC10FBA8, 0xC10FA75), (0xC110210, 0x201039D4),
        (0xC10FF9C, 0x201039D4), (0xC11051A, 0xC1103F5),
        (0xC10FAC8, 0x201039CC), (0xC10FA80, 0x201039CC),
        (0xC110418, 0x20103A20), (0xC110940, 0x20103A20),
        (0xC0F7830, 0xC0F729D),
    ):
        check(literal(site) == value, f"MCU callback or base at {site:#x}")
    check(ins(0xC11041A, "rsb").operands[2].shift.value == 3 and
          ins(0xC11041E, "add").operands[2].shift.value == 4, "capture slot stride 0x70")
    check(string(literal(0xC110430)) == "app_mcpp_result_process",
          "main result decoder diagnostic")
    calls(0xC110210, 0xC10FBAA)
    calls(0xC10FAC8, 0xC11051C)
    calls(0xC11092C, 0xC0F7832)
    print("Main MCU: notification type 13 -> result decoder -> capture user 2 -> 0x0c0f729c")

    # Main envelope tags and tag-3 wind/noise routes.
    tag_table = 0xC0F72AC
    verify_ops((
        (0xC0F72A4, "cmp", 4), (0xC0F72A6, "bhi", 0xC0F72CA),
        (0xC0F72A8, "tbb"), (0xC0F7322, "subs", 1),
        (0xC0F7324, "cmp", 12), (0xC0F7326, "bhi", 0xC0F72CA),
        (0xC0F72F8, "b", 0xC0B0BE4), (0xC0F731C, "b", 0xC0F8898),
        (0xC0F73FA, "b", 0xC0F88C0), (0xC0F72B4, "cmp", 1),
        (0xC0F72B6, "beq", 0xC0F733E), (0xC0F72BA, "cmp", 1),
        (0xC0F72BC, "beq", 0xC0F733E), (0xC0F72C0, "cmp", 0),
        (0xC0F72C2, "bne", 0xC0F7334), (0xC0F72C6, "cmp", 1),
        (0xC0F72C8, "beq", 0xC0F739A), (0xC075738, "movs", 52),
        (0xC075746, "add", 48), (0xC07575C, "add", 16),
        (0xC075762, "stm"), (0xC07576A, "bne", 0xC07574A),
        (0xC0757B0, "cmp", 1), (0xC0757B2, "bhi", 0xC0757C2),
        (0x4C9130, "adds", 0x2A), (0x4C91B2, "movs", 1),
        (0xC074EF8, "cmp", 4), (0xC074EFA, "bls", 0xC074F12),
        (0xC074EFC, "movs", 5), (0xC074EFE, "movs", 0),
    ))
    check([tag_table + 2 * b for b in data[off(tag_table):off(tag_table) + 5]] ==
          [0xC0F7320, 0xC0F72CA, 0xC0F72FC, 0xC0F72B2, 0xC0F72CE], "MCU tag targets")
    verify_fields((
        (0xC0F729E, "ldr", 8), (0xC0F732A, "ldrb", 14), (0xC0F732C, "ldrb", 13),
        (0xC0F72B2, "ldr", 12), (0xC0F72B8, "ldr", 16),
        (0xC0F72BE, "ldr", 24), (0xC0F72C4, "ldr", 20),
        (0xC0F7334, "ldr", 0x30), (0xC0F7336, "ldrh", 0x22),
        (0xC07573E, "str", 0), (0xC07576C, "ldr", 0), (0xC075770, "str", 0),
        (0x4C9038, "ldrb", 0xA8), (0x4C903C, "strb", 0x30),
        (0xC07579A, "ldrb", 0x30), (0x4C91B4, "strb", 0),
        (0x4C91C6, "str", 8), (0xC0F739A, "ldrb", 0x36),
    ))
    calls(0xC0757EC, 0xC0F7344)
    calls(0xC075728, 0xC0F734A)
    calls(0xC0F8118, 0xC0F7380, 0xC0757E0)
    calls(0xC0F8174, 0xC0F7338)
    calls(0xC0756E0, 0xC0F73A2)
    calls(0xC07569C, 0xC0F73BE)
    calls(0xC074EF0, 0xC0F73C2)
    for site, value in (
        (0xC0F7328, 0x200CE300), (0xC07572A, 0x200CE584),
        (0xC07578E, 0x200CE584), (0xC074F16, 0x200C8185), (0xC074F1C, 0x200CE561),
    ):
        check(literal(site) == value, f"consumer data reference at {site:#x}")
    for site, values in ((0xC074F12, [7, 7, 7, 5, 1]), (0xC074F14, [1, 1, 0, 0, 0])):
        pos = off(literal(site))
        check(data[pos:pos + 5] == bytes(values), "MCU environmental-noise mapping")
    print("MCU tag 3: 52-byte cache, wind at R+0x30, environmental noise at R+0x2a")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
