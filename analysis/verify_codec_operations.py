#!/usr/bin/env python3
"""Read-only checks on selected A2DP operation bodies in unpacked 1.1.0.90."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_REG_PC, ARM_OP_MEM

from verify_cp_audio import DATA, DIGEST, TEXT, XIP, require

# Descriptor offset, operation 4 append call, diagnostic stem.
RECORDS = {
    1: (0x050C00, 0x20170E, "sbc"),
    4: (0x050EB0, 0x20185C, "aac_lc"),
    6: (0x059C04, 0x209392, "lhdc"),
    8: (0x05A64C, 0x2015C6, "lhdcv5"),
}
# MCU wrapper -> (call site, list helper, reference to the name).
HELPERS = {
    0x0C10136C: (0x0C101380, 0x0C0B3EA4, 0x0C0B3EAC, "list_begin"),
    0x0C101398: (0x0C1013AC, 0x0C0B3C4C, 0x0C0B3C54, "list_length"),
    0x0C101404: (0x0C101418, 0x0C0B3EEC, 0x0C0B3EF4, "list_node"),
    0x0C101430: (0x0C101448, 0x0C0B3DA8, 0x0C0B3E08, "list_remove"),
    0x0C101490: (0x0C1014A8, 0x0C0B3D50, 0x0C0B3D92, "list_append"),
}


def verify(image):
    require(sha256(image).hexdigest() == DIGEST, "unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True
    flash = 0x2C018000
    directory = [x - flash for x in unpack_from("<52I", image, 0x1C1414)]

    def decode(va, size, delta):
        f = va - delta
        return list(md.disasm(image[f:f+size], va))

    def literal(ins, delta):
        src = ins.operands[-1]
        if ins.mnemonic.startswith("ldr") and src.type == ARM_OP_MEM and src.mem.base == ARM_REG_PC:
            return unpack_from("<I", image, (ins.address & ~3) + 4 + src.mem.disp - delta)[0]

    for site, dest, ref, name in HELPERS.values():
        ins = decode(site, 4, XIP)[0]
        require(ins.mnemonic == "bl" and ins.operands[0].imm == dest, name)
        f = literal(decode(ref, 4, XIP)[0], XIP) - flash
        require(image.startswith(name.encode() + b"\0", f), name)

    for slot, (record, append, stem) in RECORDS.items():
        delta = TEXT - directory[26+slot]
        ops = [p - 1 for p in unpack_from("<14I", image, record + 0x28)]

        def calls(body):
            targets = set()
            for ins in body:
                if ins.mnemonic not in ("bl", "b.w"):
                    continue
                target = ins.operands[0].imm
                off = target - delta
                if image.startswith(bytes.fromhex("01 b4 02 48 84 46 01 bc 60 47 00 bf"), off):
                    target = unpack_from("<I", image, off + 12)[0] - 1
                targets.add(target)
            return targets

        def check(index, length, *expected):
            body = decode(ops[index], length, delta)
            require(set(expected) <= calls(body), f"{stem} op {index}")
            return body

        check(1, 16, 0x0C103904)
        check(3, {1: 0x58, 4: 0x24, 6: 0x24, 8: 0x2E}[slot]+4, 0x0C1021F8)
        require(0x0C101490 in calls(decode(append, 4, delta)), f"{stem} append")
        check(6, 0x78, 0x0C10136C, 0x0C101404, 0x0C101430)
        check(7, 0x30, 0x0C101398, 0x0C101430)
        count = check(8, 0x1C, 0x0C101398)
        discard = check(9, {1: 0x50, 4: 0x50, 6: 0x88, 8: 0x8C}[slot], 0x0C101430)
        label = f"a2dp_audio_{stem}_discards_samples".encode() + b"\0"
        refs = [literal(x, delta) for x in discard]
        require(any(r and DATA <= r < DATA + directory[slot+13] - directory[slot] and
                    image.startswith(label, directory[slot]+r-DATA) for r in refs), f"{stem} label")
        if slot in (1, 4):
            shift = 7 if slot == 1 else 10
            for body, op in [(count, "lsls"), (discard, "lsrs")]:
                require(any(x.mnemonic == op and x.operands[-1].imm == shift for x in body), stem)
            quantum = str(1 << shift)
        else:
            getter = 0x209F20 if slot == 6 else 0x206CC0
            require(getter in calls(count) & calls(discard), stem)
            quantum = f"dynamic ({getter:#010x})"
        check(10, 0x24, 0x0C101398, 0x0C10136C, 0x0C101404)
        require(image.startswith(bytes.fromhex("00 20 70 47"), ops[11]-delta), "zero stub")
        free = check(12, 20, 0x002C3D6C)
        payload = free[2].operands[-1].mem.disp
        require(payload == (8 if slot == 4 else 12), "payload field")
        if slot == 8:
            base = literal(decode(ops[13]+6, 2, delta)[0], delta)
            require(image.startswith(bytes([0, 0, 1, 2]), directory[slot]+base-DATA), "v5 modes")
        print(f"slot {slot} {stem}: sample quantum={quantum}, payload=+{payload}, anchors OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
