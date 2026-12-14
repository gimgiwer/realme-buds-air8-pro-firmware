#!/usr/bin/env python3
"""Check selected multipoint, audio-focus and trigger paths in unpacked 1.1.0.90."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_REG_PC

sys.dont_write_bytecode = True
from map_firmware import DIGEST, FLASH

XIP = 0x0C018000
FOCUS = [
    ("A2DP_PLAYING_DEVICE", 0x114824),
    ("APP_TWS_CMD_MOBILE_PLAYBACK_INFO", 0x1148A8),
    ("APP_TWS_CMD_SET_TRIGGER_TIME", 0x114894),
    ("APP_TWS_CMD_SET_ACTIVE_DEVICE", 0x114840),
    ("SYNC_FOCUS_INFO", 0x114810),
    ("SYNC_SWITCH_INFO", 0x1147F8),
    ("APP_TWS_CMD_SYNC_AUDIO_LIST_INFO", 0x1147F4),
]


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def insn(off):
        op = next(cs.disasm(data[off:off + 4], XIP + off, count=1), None)
        require(op is not None, f"decode {off:#x}")
        return op

    def code(off, raw):
        require(data.startswith(bytes.fromhex(raw), off), f"instructions {off:#x}")

    def literal(off, reg):
        op = insn(off)
        require(op.mnemonic.startswith("ldr") and op.reg_name(op.operands[0].reg) == reg
                and op.operands[1].mem.base == ARM_REG_PC, f"literal {off:#x}")
        address = ((off + 4) & ~3) + op.operands[1].mem.disp
        return unpack_from("<I", data, address)[0]

    def branch(off, dest, kind="bl"):
        op = insn(off)
        require(op.mnemonic == kind and op.operands[-1].type == ARM_OP_IMM
                and op.operands[-1].imm == XIP + dest, f"branch {off:#x}")

    def label(va, name):
        require(data.startswith(name.encode() + b"\0", va - FLASH), name)

    # Bluetooth startup installs the table, and the query reads the same slot.
    branch(0x13A548, 0x12B148)
    require(literal(0x12B14E, "r4") == literal(0x12B298, "r0") == 0x2011D11C, "callback table")
    require(literal(0x12B212, "r0") == XIP + 0x94D85, "support callback")
    code(0x12B220, "e061")  # str r0,[r4,#0x1c]
    branch(0x12B29A, 0x13F390, "b.w")
    require(literal(0x13F390, "r3") == literal(0x13FB00, "r3") == 0x2012C220, "table slot")
    code(0x13F392, "1860 7047")
    code(0x13FB00, "064b 1b68 13b1 db69 03b1 1847")
    code(0x13FB18, "0020 10bd")
    code(0x94D84, "0120 7047")
    label(literal(0x13FB10, "r2"), "bt_callback_is_support_multipoint_ibrt")
    print("support: callback returns 1; missing callback returns 0")

    # Three device records, two different stream counters and active-slot fields.
    base = literal(0x136758, "r3")
    require(base == literal(0x188284, "r3") == literal(0x18822C, "r3") == 0x2011E054, "device base")
    label(literal(0x136766, "r2"), "app_bt_get_device")
    code(0x136750, "0228 05d8 4ff4b872 084b 02fb0030 7047")
    code(0x188284, "014b 93f85204 7047")
    code(0x18822C, "014b 93f85304 7047")
    for pos in (0x1881E4, 0x188268, 0x18A92E):
        branch(pos, 0x136750)
    code(0x1881E8, "90f84d30 0134 6a1c 03b1 d5b2 032c f4d1 2846 38bd")
    code(0x18826C, "90f8ea30 0134 012b 04bf 0135 edb2 032c f3d1 2846 38bd")

    # Separate wrapper gates, both posting a type-15 job.
    for site in (0x1077C0, 0x107834, 0xDA1BE):
        branch(site, 0x188284)
    for site in (0x1077C6, 0x10783A, 0xDA1C4):
        branch(site, 0x188260)
    for site in (0x107840, 0xDA1CA):
        branch(site, 0x1881DC)
    label(literal(0x1077DA, "r2"), "app_ibrt_if_switch_streaming_sco")
    label(literal(0x10784C, "r2"), "app_ibrt_if_switch_streaming_a2dp")
    code(0x1077BC, "70b5 82b0")
    code(0x1077CA, "ff2c 0546 17d0")
    branch(0x107800, 0x18842C)
    branch(0x18842E, 0x187E2C, "b.w")
    branch(0x1077D2, 0x1882FC)
    branch(0x188300, 0x187E2C)
    branch(0x188310, 0x1882B0)
    code(0x1077E8, "012d 01d8 ff2e 14d0 0021 2046 0d4a")
    code(0x107856, "ff2c 01d0 02b0 70bd 002d fbd1 012e f9d9 2946 2846 064a")
    for load, post, entry in [(0x1077F4, 0x1077FC, 0x107678), (0x10786A, 0x107872, 0xDA1B4)]:
        require(literal(load, "r2") == XIP + entry + 1, f"job pointer {load:#x}")
        branch(post, 0x13A280, "b.w")
    require(literal(0x13A284, "r7") == literal(0x13A130, "r6") == 0x2011E768, "mail handle")
    require(unpack_from("<2I", data, literal(0x13A244, "r0") - FLASH) == (120, 28), "mail pool")
    require(literal(0x13A252, "r2") == XIP + 0x13A12D, "consumer pointer")
    code(0x13A2A2, "0f22 2146 c4e90533 a560 c4f80c80 2661 6260 3868")
    branch(0x13A2B6, 0x194E5C)
    code(0x13A14E, "6368 0f2b 20d0")
    code(0x13A196, "a568 002d ddd0 d4e90523 d4e90301 a847")
    branch(0xDA1B6, 0xDA068, "b.w")
    branch(0x107680, 0xDA5FC, "b.w")
    branch(0xDA096, 0x18A918)
    code(0x18A91C, "97f85364 ff2e 21d0 ff25 0024 a642 09d0")
    code(0x18A932, "90f84d30 1bb1 90f85230 03b9 e5b2 0134 032c f0d1 ff2d 0ed0")

    # Event 6 of the local key path reaches the separate voice-priority selector.
    branch(0xDB12A, 0xDA1FC, "b.w")
    code(0xDA208, "063b 0c46 042b 04d8 dfe803f0 0a13171b04")
    branch(0xDA228, 0x13746C)
    branch(0xDA236, 0xDA1BC, "b.w")
    code(0xDA1CE, "ff2c 0ad0 012d 04d8")
    branch(0xDA1E4, 0x1077BC, "b.w")
    code(0xDA1E8, "0db9 0128 00d8 38bd 2846")
    branch(0xDA1F6, 0xDA068, "b.w")
    print("device slots: 3 x 0x170; active SCO/A2DP bytes:", hex(base + 0x452), hex(base + 0x453))
    print("SCO and A2DP: type 15 queued callbacks; local key selector has a separate direct route")

    # Initializer value is 3, not the 2 required by the timer path.
    branch(0xDB098, 0x107658)
    branch(0x107658, 0xFC69C, "b.w")
    code(0xFC6C2, "0323 85f82027 8df80130")
    code(0xFC70A, "6846")
    branch(0xFC71C, 0x10818C)
    require(literal(0x10818E, "r3") == literal(0x107958, "r3") == 0x201047E8, "configuration")
    code(0x10818C, "4278 0f4b 032a 28bf 0322 83f86d20")
    code(0x10795A, "93f86d00 7047")
    branch(0x191326, 0x107958)
    code(0x19132A, "0228")
    branch(0x19132C, 0x191806, "beq.w")
    branch(0x191806, 0x151258)
    branch(0x151258, 0x1623A0, "b.w")
    code(0x1623B2, "0729 0bd0")
    code(0x1623C0, "93f83c10 a1f1020c bcf1020f f1d8 93f84410 1b68 0f29 1cbf 0130")
    code(0x19180A, "0128 7ff690ad 0b4d 2868 38b1")
    desc = literal(0x19182A, "r0")
    require(desc == 0x2C223D30, "timer descriptor")
    tick_fn, name = unpack_from("<2I", data, desc - FLASH)
    label(name, "APP_MULTIPOINT_TIMER")
    require(tick_fn == XIP + 0x18F85D, "timer callback")
    code(0x191826, "0246 0146 0748")
    branch(0x19182C, 0x194CD8)
    require(literal(0x191818, "r3") == literal(0x18F85E, "r3") ==
            literal(0x191D48, "r3") == 0x2013BF98, "timer flag")
    code(0x191816, "0122 0a4b 40f2dc51 1a70")
    branch(0x191820, 0x195398)
    code(0x18F85C, "0022 014b 1a70 7047")
    code(0x191D48, "014b 1878 7047")
    print("timer: configuration == 2 and filtered links > 1; request 1500 ticks; traced initializer writes 3")

    # A2DP trigger calculation. Read the actual binary32 constants.
    branch(0xECAA8, 0x12B784)
    branch(0xECAAE, 0x12B798)
    code(0x12B790, "90f85300")
    branch(0x12B7A2, 0x134408, "b.w")
    code(0x13440E, "90f84100")
    code(0xECAE2, "ff2c 30d0 022c 36d0")
    code(0xECAF0, "9fed268a")
    code(0xECB44, "ff2c ced1 1fb1 012f 17d0 022f 15d0 9fed118a cfe7")
    code(0xECB82, "9fed078a")
    branch(0xECB58, 0xEA39C)
    require(literal(0xEA39C, "r3") == 0x200CC398, "latency factor")
    code(0xECB5C, "45f6d811 01fb06f3 08ee103a dfed0c7a b8eec88a a0ee278a")
    for off in (0xECAF8, 0xECB14, 0xECB74):
        branch(off, 0x191D48)
    code(0xECAFC, "60b1 dfed247a 38ee278a dfed237a b4eee78a f1ee10fa 01dd")
    code(0xECB18, "fceec87a 17ee900a")
    branch(0xECB20, 0xEC840)
    constants = unpack_from("<6f", data, 0xECB8C)
    require(constants == (240000, 100000, 500000, 0, 115000, 220000), "trigger constants")
    require(literal(0x1904BC, "r0") == 1000000, "time scale")
    code(0xEC898, "a4eb5004 2019 47eb0701 40f27122 0023")
    print("trigger: binary32 literals", constants)

    # Focus table: seven 12-byte rows, including the first one before 0xe102.
    branch(0xE54CC, 0x114988)
    code(0x114988, "0721")
    table = literal(0x11498A, "r0") - FLASH
    require(table == 0x207CE8, "focus table")
    branch(0x11498C, 0x116010, "b.w")
    for i, (name, entry) in enumerate(FOCUS):
        pos = table + 12 * i
        ident, string, callback = unpack_from("<3I", data, pos)
        require(ident == 0xE101 + i and callback == XIP + entry + 1, name)
        label(string, name)
        print(f"{ident:#06x}", name, f"record={pos:#08x}", f"entry={entry:#08x}", sep="\t")
    for call, dest in [(0x11483C, 0x18888C), (0x1148B8, 0x114EAC), (0x1148A4, 0x10D6A4),
                       (0x114888, 0x186C28), (0x11481A, 0x18AE18), (0x114820, 0x18AF54),
                       (0x1147FE, 0x12B5A8)]:
        branch(call, dest, "b.w")
    for pos in (0x11482A, 0x11484E):
        branch(pos, 0x136560)
    branch(0x114854, 0x18822C)
    branch(0x11485A, 0x188284)
    code(0x11486A, "ff2d 05d0 ff2e 04d0 b542 04d0 bd42 02d0 f8bd ff2f fad1 2846 a17a")
    require(literal(0x186C28, "r3") == 0x20132EB4, "focus state")
    code(0x186C2A, "0129 5870 1970 00d0 7047")
    label(literal(0x1147F8, "r2"), "app_tws_ext_cmd_sync_switch_info_handler")
    code(0x1147F4, "7047")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
