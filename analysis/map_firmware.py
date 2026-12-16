#!/usr/bin/env python3
"""Read-only section and Thumb control-flow census of the known 1.1.0.90 image."""
import argparse
from bisect import bisect_right
from collections import Counter, deque
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH = 0x2C018000
SENS = 0x1C8E10
# Three PC-relative LDR operands at 0x0c16b41c/1e/20 address this data.
MAIN_LITERAL_POOL = (0x153428, 0x153434)

def inventory(d):
    rows = []
    def add(name, start, end, va=None):
        rows.append((start, end, name, va))
    add("Main header", 0, 0x10)
    add("Early main XIP", 0x10, 0x20B0, 0x0C018010)
    add("Main RAM1", 0x20B0, 0xB5A8, 0x200B0200)
    add("Main RAM2", 0xB5A8, 0x19B88, 0x200B9B20)
    add("Main upper RAM", 0x19B88, 0x1D0C8, 0x2015C000)
    add("CP resident", 0x1D0C8, 0x1DC40, 0x20000000)
    add("CP initialized data", 0x1DC40, 0x1DCA8, 0x200101B8)
    table = unpack_from("<52I", d, 0x1C1414)
    for group, k, v in (("CP text", 26, 0x20000B80), ("CP data", 0, 0x20010300)):
        for i in range(13):
            a, b = table[k+i], table[k+13+i]
            if a != b:
                add(f"{group} {i}", a-FLASH, b-FLASH, v)
    add("CP alignment", table[50]-FLASH, table[0]-FLASH)
    add("Main XIP before sensor", 0x5BC6C, SENS, 0x0C073C6C)
    directory = unpack_from("<I", d, SENS+0x1C)[0]
    start = unpack_from("<I", d, SENS+0x18)[0]
    size = unpack_from("<I", d, SENS+0x14)[0]
    if (start-directory) % 12:
        raise ValueError("Unexpected sensor directory length")
    add("Sensor header and directory", SENS, SENS+start)
    for i, pos in enumerate(range(directory, start, 12)):
        va, off, count = unpack_from("<3I", d, SENS+pos)
        add(f"Sensor segment {i}", SENS+off, SENS+off+count, va)
    add("Sensor tail", SENS+0x33160, SENS+size)
    add("Main XIP after sensor", SENS+size, 0x23E104, 0x0C000000+0x18000+SENS+size)
    add("Main initialized data", 0x23E104, 0x2444C8, 0x200C8180)
    add("Main build and tail", 0x2444C8, len(d))
    rows.sort()
    prev = 0
    for a, b, name, _ in rows:
        if a != prev or not a < b <= len(d):
            raise ValueError(f"Gap, overlap or invalid size at {name}: {prev:#x} -> {a:#x}..{b:#x}")
        prev = b
    if prev != len(d):
        raise ValueError("Unmapped bytes at end of image")
    return rows

def walk_contexts(d, rows):
    """Yield context name, census counts and visited byte sets by region."""
    from capstone import (
        CS_ARCH_ARM,
        CS_GRP_INT,
        CS_GRP_JUMP,
        CS_GRP_RET,
        CS_MODE_MCLASS,
        CS_MODE_THUMB,
        Cs,
    )
    from capstone.arm_const import ARM_OP_IMM, ARM_REG_PC

    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True
    by_name = {r[2]:r for r in rows}
    ram2_jump_tables = {0x200BD35C: (0xEDE8, 22), 0x200BFFC6: (0x11A54, 33)}
    # Specific terminal paths reached through independently checked veneers.
    # Do not assume that arbitrary assertion-looking calls fail to return.
    in_context_terminal_calls = {
        # Individually checked diagnostic stops on the local ring-tone walk.
        **{("Main XIP before sensor", va): 0x0C1B60C0 for va in (
            0x0C0B3C3E, 0x0C0B3E96, 0x0C19F1B6, 0x0C19F1BC)},
        # Exact terminal calls in the dynamic EQ buffer helpers.
        ("Main XIP before sensor", 0x0C0DDF4A): 0x0C1B60C0,
        ("Main XIP before sensor", 0x0C0DDF76): 0x0C1B60C0,
        ("Main XIP before sensor", 0x0C1A3BAA): 0x0C1B60C0,
        # Exact terminal exits from client and per-user mutex setup.
        ("Main XIP before sensor", 0x0C10FAB2): 0x0C1B60C0,
        ("Main XIP before sensor", 0x0C11046C): 0x0C1B60C0,
        ("Main XIP before sensor", 0x0C1B467E): 0x0C1B60C0,
        # Specific diagnostic exits from the bud event helpers only.
        ("Main XIP before sensor", 0x0C1435EE): 0x0C1B60C0,
        **{("Main XIP before sensor", va): 0x0C1435C4 for va in (
            0x0C1109A6, 0x0C1109D2, 0x0C110B70, 0x0C110B7A,
            0x0C110BFC, 0x0C110C14)},
        ("Main XIP before sensor", 0x0C1B4806): 0x0C1B60C0,
        # Exact terminal calls reached after resolving app_anc's TBB.
        # Literal pools must not be reached by linear fall-through.
        **{("Main XIP before sensor", va): 0x0C1B60C0 for va in (
            0x0C0F504A, 0x0C0F86FE, 0x0C0F8708, 0x0C0F8712,
            0x0C10F9F0, 0x0C10FA0C, 0x0C10FA28, 0x0C10FC08,
            0x0C10FCB0, 0x0C10FCB8, 0x0C10FCC0, 0x0C110246,
            0x0C11025A, 0x0C110618)},
        # Exact terminal calls in the local ANC gain-bank routines.
        **{("Main XIP before sensor", va): 0x0C1B60C0 for va in (
            0x0C0F8D8E, 0x0C0F8E42, 0x0C0F8EF8, 0x0C0F8FAA, 0x0C0F9032)},
        # Both ANC startup calls use the same terminal veneer. The
        # adjacent pools contain thread descriptor literals, not code.
        **{("Main XIP before sensor", va): 0x0C1B60C0 for va in (
            0x0C0F612C, 0x0C0F6134, 0x0C0F613E, 0x0C0F8C96)},
        **{("Main XIP before sensor", va): 0x0C1B60C0 for va in (
            0x0C09EF9C, 0x0C09EFA4, 0x0C09EFAC, 0x0C09EFBA,
            0x0C09EFC4, 0x0C09EFCE, 0x0C09EFD6, 0x0C09EFDE)},
        ("Main XIP before sensor", 0x0C0968D6): 0x0C1B60C0,
        ("Main XIP before sensor", 0x0C0A50EE): 0x0C1B60C0,
        ("Main XIP before sensor", 0x0C0ADC3A): 0x0C1B60C0,
        **{("Main XIP before sensor", va): 0x0C1B60C0 for va in (
            0x0C0DEEE2, 0x0C0DEEEA, 0x0C0F9974, 0x0C0F99B6, 0x0C0F9A12)},
        ("Main XIP before sensor", 0x0C0DF49E): 0x0C1B60C0,
        ("Main XIP before sensor", 0x0C0E1DBA): 0x0C1B60C0,
        ("Main XIP before sensor", 0x0C0E1E4A): 0x0C1B60C0,
        **{("Main XIP before sensor", va): 0x0C1B60C0 for va in (
            0x0C0E24C4, 0x0C0E2674, 0x0C0E33AE, 0x0C0E3548,
            0x0C0F6FA6, 0x0C0F74C6, 0x0C0F7B04, 0x0C1B4D1A,
            0x0C1B4D24)},
        ("Main XIP before sensor", 0x0C0E4260): 0x0C1B60C0,
        ("Main XIP before sensor", 0x0C0E427A): 0x0C1B60C0,
        ("Main XIP before sensor", 0x0C102C08): 0x0C1B60C0,
        ("Main XIP before sensor", 0x0C0F5B82): 0x0C0F575C,
        ("Main XIP before sensor", 0x0C0F5C2A): 0x0C0F575C,
        **{("Main XIP before sensor", va): 0x0C1B60C0 for va in (
            0x0C0DE26C, 0x0C0F5762, 0x0C0F66E8, 0x0C0F6944,
            0x0C0F70FE, 0x0C0F7EF6, 0x0C0F97C8)},
        ("Main XIP before sensor", 0x0C1A57C6): 0x0C1B60C0,
        ("Main XIP before sensor", 0x0C1A57D0): 0x0C1B60C0,
        ("Main XIP before sensor", 0x0C1A8430): 0x0C1B60C0,
        ("Main XIP before sensor", 0x0C1ABB34): 0x0C1B60C0,
        ("Main XIP before sensor", 0x0C0F7B92): 0x0C1B60C0,
        ("Main XIP before sensor", 0x0C0F7C50): 0x0C1B60C0,
        # These two FIR exits target the checked sensor termination routine.
        ("Sensor segment 4", 0x004C5E94): 0x00543298,
        ("Sensor segment 4", 0x004C5EA6): 0x00543298,
        ("Sensor segment 4", 0x004D1E92): 0x00543298,
        ("Sensor segment 4", 0x004C8B64): 0x0054280C,
        # Exact terminal exits at the end of the sensor FIR stream loop.
        ("Sensor segment 0", 0x00548BE2): 0x00543298,
        ("Sensor segment 0", 0x00548BE6): 0x0054280C,
        ("Sensor segment 0", 0x0054A306): 0x0054280C,
        ("Sensor segment 0", 0x0054ACF2): 0x0054280C,
        **{("Sensor segment 0", va): 0x00543298 for va in (
            0x00542812, 0x005491B2, 0x005491BA, 0x005493F6, 0x00549638, 0x00549640,
            0x00557730, 0x005577CC, 0x0054AEEE, 0x0054B0E8, 0x0054B1FC)},
    }
    # Proven unconditional CP0 calls to the external terminal path; the
    # Slot-0 walker uses the RAM alias while the evidence uses exec addresses.
    ram1_terminal_calls = {
        0x200B0892, 0x200B0898, 0x200B090C, 0x200B0912, 0x200B098C, 0x200B0992,
    }
    cp0_terminal_calls = {
        0x002098D2, 0x002098DA, 0x0020994A, 0x00209A7C, 0x00209A82,
        0x0020BC90, 0x0020BC98, 0x0020C74A, 0x0020C752, 0x0020C75A,
        0x0020CC86, 0x0020CC8E, 0x0020CC96,
    }
    # Bounds are from the referenced reports/checkers, never guessed by a scan.
    relative_tables = {
        # Main resampler: eight checked ordinary mode selectors.
        ("Main XIP before sensor", 0x0C1B46CE): (0x19C6D2, 8, 1),
        # The local app_anc thread tests unsigned index <= 4.
        ("Main XIP before sensor", 0x0C0F876C): (0x0E0770, 5, 1),
        # Gesture state: unsigned index at most 42, then 43 halfword displacements.
        ("Main XIP before sensor", 0x0C10D3BE): (0x0F53C2, 43, 2),
        ("Main XIP before sensor", 0x0C0E09BA): (0x0C89BE, 5, 1),
        ("Main XIP before sensor", 0x0C0E13E4): (0x0C93E8, 9, 2),
        ("Sensor segment 4", 0x4C071C): (0x1E7F2C, 8, 1),
        ("Sensor segment 4", 0x4C18E6): (0x1E90F6, 5, 1),
        ("Sensor segment 4", 0x4C4744): (0x1EBF54, 8, 1),
        ("Sensor segment 4", 0x4C6C72): (0x1EE482, 31, 1),
        ("Sensor segment 4", 0x4C904A): (0x1F085A, 7, 1),
        ("Sensor segment 4", 0x4CA6AE): (0x1F1EBE, 4, 2),
        ("Sensor segment 4", 0x4CBA0C): (0x1F321C, 5, 2),
        ("Sensor segment 4", 0x4CD600): (0x1F4E10, 7, 1),
        ("Sensor segment 0", 0x54919C): (0x1D2040, 5, 1),
        ("Sensor segment 0", 0x54897E): (0x1D1822, 12, 1),
        ("Sensor segment 0", 0x54A1E8): (0x1D308C, 9, 1),
        ("Sensor segment 0", 0x54B3D2): (0x1D4276, 9, 2),
        ("Sensor segment 0", 0x5575E8): (0x1E048C, 8, 1),
        ("Main XIP before sensor", 0x0C0E6D70): (0x0CED74, 3, 1),
        ("Main XIP before sensor", 0x0C0E6D84): (0x0CED88, 4, 1),
        ("Main XIP before sensor", 0x0C0E705A): (0x0CF05E, 8, 1),
        ("Main XIP before sensor", 0x0C0E71DA): (0x0CF1DE, 4, 1),
        ("Main XIP before sensor", 0x0C0EAC78): (0x0D2C7C, 3, 1),
        ("Main XIP before sensor", 0x0C0EAC8C): (0x0D2C90, 4, 1),
        ("Main XIP before sensor", 0x0C0FF92E): (0x0E7932, 12, 1),
        ("Main XIP before sensor", 0x0C138338): (0x12033C, 5, 1),
        ("Main XIP before sensor", 0x0C1AAEA6): (0x192EAA, 12, 2),
        ("Main XIP before sensor", 0x0C1AB650): (0x193654, 95, 2),
        ("Main XIP before sensor", 0x0C196AA2): (0x17EAA6, 31, 2),
        ("Main XIP before sensor", 0x0C199F5A): (0x181F5E, 81, 2),
        ("Main XIP before sensor", 0x0C19B7C8): (0x1837CC, 7, 1),
        ("CP text 0", 0x2000844E): (0x02557A, 4, 2),
        ("CP text 0", 0x200090CE): (0x0261FA, 10, 1),
    }

    def walk(layout, roots):
        views = sorted((va, va+b-a, a, name) for name, va in layout.items()
                       for a,b,_,_ in [by_name[name]])
        starts = [r[0] for r in views]
        def find(va):
            idx = bisect_right(starts, va)-1
            if idx >= 0 and va < views[idx][1]:
                return views[idx]
        q = deque((r&~1,0) for r in roots)
        roots = {r&~1 for r in roots if find(r&~1)}
        visited, insns, byte_sets, called = set(), Counter(), {}, set(roots)
        while q:
            va, it = q.popleft()
            if (va,it) in visited or not (row := find(va)) or va & 1:
                continue
            visited.add((va,it))
            base,end,off,name = row
            p = off+va-base
            if MAIN_LITERAL_POOL[0] <= p < MAIN_LITERAL_POOL[1]:
                continue
            # CP8's adaptive and synthesis helpers use these exact literal pools;
            # only the understood operands receive semantic annotations.
            if name == "CP text 8" and (0x03D324 <= p < 0x03D330 or 0x040090 <= p < 0x0400A8):
                continue
            i = next(md.disasm(d[p:p+min(4,end-va)],va,count=1),None)
            if i is None:
                continue
            s = byte_sets.setdefault(name,set())
            if p not in s:
                insns[name] += 1
            s.update(range(p,p+i.size))
            m = i.mnemonic.split(".")[0]
            nxt = va+i.size
            n_it = max(0,it-1)
            if m in ("it","itt","ite","ittt","itte","itet","itee","itttt","ittte","ittet","ittee","itett","itete","iteet","iteee"):
                q.append((nxt,len(m)-1))
                continue
            # Absolute Thumb destinations in two typed formatter tables.
            # The stored 0x002b... pointers are instruction aliases of RAM2.
            if name == "Main RAM2" and va in ram2_jump_tables:
                table_off, count = ram2_jump_tables[va]
                if m != "ldr" or not i.operands or i.operands[0].reg != ARM_REG_PC:
                    raise ValueError(f"Unexpected RAM2 dispatch instruction at {va:#x}")
                pointers = unpack_from(f"<{count}I", d, table_off)
                dests = [(w & ~1) + 0x1FE00000 for w in pointers]
                if not all(w & 1 and (target := find(dst)) and target[3] == name
                           for w, dst in zip(pointers, dests)):
                    raise ValueError(f"RAM2 dispatch target outside RAM2 at {va:#x}")
                q.extend((target, 0) for target in dests)
                if it:
                    q.append((nxt,n_it))
                continue
            if ((name == "CP text 0" and va - 0x1FE00000 in cp0_terminal_calls)
                    or (name == "CP text 1" and va == 0x20001496)
                    or (name == "Main RAM1" and va in ram1_terminal_calls)
                    or (name == "Main RAM2" and va in (
                        0x200C2D68, 0x200C2DFC, 0x200C2E06, 0x200C2E10, 0x200C36D2, 0x200C36DC,
                        0x200C3D5A, 0x200C3DA0, 0x200C3DB2, 0x200C3DF8, 0x200C4526, 0x200C452E))
                    or (name == "Main upper RAM" and va in (
                        0x2015C0D8, 0x2015E452, 0x2015E654, 0x2015E65C, 0x2015E666))):
                if (m != "bl" or it or i.operands[0].type != ARM_OP_IMM
                        or i.operands[0].imm != 0x200B4A48):
                    raise ValueError(f"Unexpected terminal call at {va:#x}")
                continue
            if (target := in_context_terminal_calls.get((name, va))) is not None:
                if (m != "bl" or it or i.operands[0].type != ARM_OP_IMM
                        or i.operands[0].imm != target or not find(target)):
                    raise ValueError(f"Unexpected scoped terminal call at {va:#x}")
                called.add(target)
                q.append((target, 0))
                continue
            # CP6 overlay assertion calls reach RAM2's non-returning abort
            # path. Limit this exception to the verified call sites.
            if name == "CP text 6" and va in (0x200064C0, 0x20008178, 0x2000832C):
                if (m != "bl" or it or i.operands[0].type != ARM_OP_IMM
                        or i.operands[0].imm != 0x200BC7F0):
                    raise ValueError(f"Unexpected terminal CP6 DSP call at {va:#x}")
                continue
            if m in ("bl","blx"):
                if m == "bl" and i.operands and i.operands[-1].type == ARM_OP_IMM:
                    target = i.operands[-1].imm & ~1
                    if find(target):
                        called.add(target)
                        q.append((target,0))
                q.append((nxt,n_it))
                continue
            if (spec := relative_tables.get((name, va))) is not None:
                table_off, count, width = spec
                if m != ("tbb" if width == 1 else "tbh") or p + i.size != table_off:
                    raise ValueError(f"Unexpected relative table at {va:#x}")
                entries = unpack_from(f"<{count}{'B' if width == 1 else 'H'}", d, table_off)
                dests = [nxt+2*entry for entry in entries]
                if not all(find(dst) for dst in dests):
                    raise ValueError(f"Target outside context at {va:#x}")
                q.extend((target, 0) for target in dests)
                if it:
                    q.append((nxt,n_it))
                continue
            if m in ("cbz","cbnz") or i.group(CS_GRP_JUMP):
                if ((m in ("cbz", "cbnz") or m.startswith("b") and m not in ("bx", "bxns", "blxns"))
                        and i.operands and i.operands[-1].type == ARM_OP_IMM):
                    q.append((i.operands[-1].imm & ~1, 0))
                if it or m in ("cbz","cbnz") or (m.startswith("b") and m not in ("b","bx","bxns","blxns","bkpt")):
                    q.append((nxt,n_it))
                continue
            if m in ("tbb","tbh","udf") or i.group(CS_GRP_RET) or i.group(CS_GRP_INT) or ARM_REG_PC in i.regs_access()[1]:
                if it:
                    q.append((nxt,n_it))
                continue
            q.append((nxt,n_it))
        return len(roots),len(called),sum(insns.values()),sum(map(len,byte_sets.values())),byte_sets

    main_names = ["Early main XIP","Main RAM1","Main RAM2","Main upper RAM",
                  "Main XIP before sensor","Main XIP after sensor"]
    main = {name:by_name[name][3] for name in main_names}
    main_roots = [0x0C018010,0x0C018014,0x0C094920,0x0C098908,0x0C0B301C,
                  0x0C0B34F4,0x0C0F640C,0x0C14C2A0,0x0C09ECD8,
                  0x0C0DF258,0x0C0B3FB4,0x0C10B724,0x0C07DD0C,0x0C07F584,
                  0x0C1382E8,0x0C1A5AE5,0x200B2E60]
    # The source of the first 16 vector words is a boot literal.
    vec = (unpack_from("<I",d,0x1D84)[0]&~1)-0x0C018000
    main_roots.extend(x for x in unpack_from("<16I",d,vec) if x&1)
    # Dispatch entries below come from the verified per-slot audio callback lists.
    # Convert the CP instruction alias (0x00200000) to the existing RAM view.
    def cp_view(addr):
        return (addr & ~1) + 0x1FE00000

    # Verified thread entry points (see verify_rtos_threads.py).
    main_roots += [
        0x0C07F798, 0x0C0F45F8, 0x0C0F4784, 0x0C0F5E50, 0x0C0F8738,
        0x0C0FAF04, 0x0C0FF1DC, 0x0C100F74, 0x0C10B724, 0x0C130C7C,
        0x0C135C70, 0x0C136A28, 0x0C1382E8, 0x0C139428, 0x0C139AD4,
        0x0C13F424, 0x0C1524F0, 0x2015EEC8, 0x0C1A5AE4, 0x0C1A5B24,
        0x0C1AC1C0, 0x0C132108, 0x0C094920, 0x200C1338, 0x0C1AC5DC,
        0x0C1AD27C,
    ]
    main_roots += [0x0C1027CC,0x0C1038A8,0x0C1A362C,0x200C3E08,0x200C3EA8,
                   0x200C4044,0x200C40BC,0x0C078164,0x0C1AA71C,0x0C07DD0C,0x0C07F584,
                   0x0C1A38C0,0x0C0AD938,0x0C0AD830,0x0C105DD4,0x0C0FEC98,
                   0x0C10F450,0x0C10DCAC,0x0C10BEB4]
    # Callback registrations and deferred work tied to Main XIP references.
    main_roots += [0x0C19B788, 0x0C191940, 0x0C191970, 0x0C192274, 0x0C1929AC]
    # Nominal mic/case/key handlers with checked registration records.
    main_roots += [
        0x0C0E583C, 0x0C0E5990, 0x0C0E5A50, 0x0C0E5604, 0x0C0EAC14,
        0x0C0E6D0C, 0x0C0E6544, 0x0C0E71BC, 0x0C0E703C, 0x0C0EAE30,
    ]
    # Formatter and arithmetic entries grounded by XIP veneers and
    # callback registrations, not a bulk sweep of the RAM2 payload.
    main_roots += [
        0x200BD678, 0x200BD948, 0x200C056C, 0x200BD97C, 0x200BD808,
        0x200BD8EA, 0x200BD934, 0x200BD9B6, 0x200BD91A, 0x200C0A88,
        0x200C0574, 0x200BD9C6, 0x200BD56C, 0x200BD8FC, 0x200C0678,
        0x200C08F8, 0x200BD958, 0x200BCFBA, 0x200BD882, 0x200BFDFE,
        0x200BFE78,
    ]
    # Observed RAM1 veneers and nominal audio/geometry helpers.
    main_roots += [
        0x200B028C, 0x200B0298, 0x200B084C, 0x200B08A8, 0x200B095C,
        0x200B0E88, 0x200B28A0, 0x200B2960, 0x200B2A08,
    ]
    # Verified voice scene PCM buffer shims.
    main_roots += [0x200B3010, 0x200B3014]
    # Explicit RAM aliases for the resident voice callback, its separate
    # STFT move helper and the two finite-input PCM gain math cores.
    # See verify_ram1_voice_work_and_overlap_copy and verify_ram2_pcm_log_exp.
    if unpack_from("<I", d, 0x19D6BC)[0] != 0x002B3019:
        raise ValueError("Unexpected STFT move veneer")
    main_roots += [0x200B2FE0, 0x200B3018, 0x200B9C60, 0x200B9EDC]
    # Voice workspace callback and the one local arm shared by the first
    # two checked TBB entries. Other entries are not seeded by proximity.
    if unpack_from("<I", d, 0x004CC4)[0] != 0x002B2AE9 or d[0x0049B0:0x0049B2] != b"\x2f\x2f":
        raise ValueError("Unexpected voice workspace callback or table prefix")
    main_roots += [0x200B2AE8, 0x200B2B5E]
    # Direct local tail branch at 0x0C0F7144; the quarter-wave table
    # itself is data (verify_xip_pilot_quarter_wave).
    main_roots.append(0x0C0E24F0)
    pilot_callback = unpack_from("<I", d, 0x0DDB98)[0]
    if pilot_callback != 0x0C0F5725:
        raise ValueError("Unexpected ANC-assist pilot callback")
    main_roots.append(pilot_callback)
    # Upper-RAM audio DSP and wrapper roots from verified call/descriptor edges.
    main_roots += [
        0x2015C088, 0x2015C0E0, 0x2015C104, 0x2015C164, 0x2015C19C, 0x2015C1D4,
        0x2015D05C, 0x2015D134, 0x2015D164, 0x2015D1C8, 0x2015D27C, 0x2015D2E0,
        0x2015D460, 0x2015D7A0, 0x2015DAD0, 0x2015DB04, 0x2015DF14, 0x2015DF38,
        0x2015E360, 0x2015ED68, 0x2015ED84, 0x2015EDF8,
    ]
    # Window selection, audio callbacks and timebase utilities called from XIP.
    main_roots += [
        0x200C2D50, 0x200C2E48, 0x200C3000, 0x200C32B8, 0x200C367C,
        0x200C36EC, 0x200C37B4,
    ]
    # Tail audio allocator and processing entries with XIP / upper-RAM witnesses.
    main_roots += [0x200C3D08, 0x200C3D14, 0x200C3D6C, 0x200C438C]
    # Verified double-precision reduction target of the RAM2 veneer.
    main_roots += [0x0C1B32A8]
    # Normal upper-RAM mSBC and Opus roots from audio veneers.
    main_roots += [0x2015E7CC, 0x2015E7E4, 0x2015EB04, 0x2015EB6C, 0x2015EC0C,
                   0x2015ECEC, 0x2015ED30, 0x2015EBB4, 0x2015EBD8, 0x2015EBE8,
                   0x2015EBFC]
    # Normal local STFT constructors and audio transform adapters.
    main_roots += [0x0C1084C0, 0x0C108618, 0x0C108634, 0x0C10866C,
                   0x0C1086EC, 0x0C108770, 0x0C1089A8, 0x0C1089D0]
    # Verified normal call state readers and playback EQ.
    main_roots += [0x0C0EAB8C, 0x0C0EAB98, 0x0C0E1A20, 0x0C0E1CF4]
    # Dynamic EQ is reached through the RAM2 veneer at 0x002c4850.
    dynamic_eq = unpack_from("<I", d, 0x0162E4)[0]
    if dynamic_eq != 0x0C0DE815:
        raise ValueError("Unexpected dynamic EQ worker")
    # The neighboring veneer at 0x002c4650 points to the blend target setter.
    dynamic_eq_target = unpack_from("<I", d, 0x0160E4)[0]
    if dynamic_eq_target != 0x0C0DEF05:
        raise ValueError("Unexpected dynamic EQ target setter")
    main_roots += [dynamic_eq, dynamic_eq_target]
    # Application timer dispatcher, separate from the prompt protector.
    app_timer = unpack_from("<I", d, 0x1C021C)[0]
    if app_timer != 0x0C07B5D9:
        raise ValueError("Unexpected shared application timer entry")
    main_roots.append(app_timer)
    # The XIP angle reducer calls a RAM2 absolute-value leaf through a veneer.
    eq_abs = unpack_from("<I", d, 0x19E21C)[0]
    if eq_abs != 0x002BA0C1:
        raise ValueError("Unexpected binary32 absolute-value target")
    main_roots.append(cp_view(eq_abs))
    # Playback timer and prompt protector records; the getter is called at 0x0c104af8.
    local_timers = [unpack_from("<I", d, off)[0] for off in (0x20BD30, 0x23499C)]
    if local_timers != [0x0C1A785D, 0x0C1AAB0D]:
        raise ValueError("Unexpected local playback timer callbacks")
    main_roots += [*local_timers, 0x0C1A9D48]
    # Module-1 prompt callback installed by the ordinary audio service.
    main_roots += [0x0C0FF8FC]
    # Call-audio plugin callbacks and timing helpers reached via XIP veneers.
    main_roots += [
        0x200B2E60, 0x200B2F70, 0x200B2F94, 0x200B6E7C, 0x200B6E88,
        0x200B6F94, 0x200B6FBC, 0x200B6FE4, 0x200B7034, 0x200B7288,
        0x200B7294, 0x200B72DC, 0x200B7344,
    ]
    # RAM2 stereo and CP0 voice veneers; two ANC-assist slot callbacks.
    # See verify_spatial_audio, verify_xip_voice_buffer_reset and
    # verify_main_anc_event_consumers for the four Thumb pointers.
    main_roots += [0x0C0DF690, 0x0C108A14, 0x0C0F7B4C, 0x0C0F7C28]
    # ANC assist: registered input callback and the separate voice wrapper.
    # Use first-table +0, WD +4 in both, and second-table +0x10/+0x1C;
    # the WD processor was already included above. Registration by itself
    # does not mean a module is selected for any given block.
    assist = [unpack_from("<I", d, off)[0] for off in (
        0x0DDC44,
        0x20592C, 0x205930, 0x20593C, 0x205948, 0x205954,  # wd
        0x205978, 0x205968, 0x205974,  # kws
        0x2059A4, 0x205994, 0x2059A0,  # pnc_adapt_anc
        0x2059D0, 0x2059C0, 0x2059CC,  # custom_leak_detect
    )]
    if assist != [
        0x0C0F672D,
        0x0C0F7C05, 0x0C0F7BF5, 0x0C0F7BF9, 0x0C0F7BED, 0x0C0F7C29,
        0x0C0F7CF9, 0x0C0F7CF1, 0x0C0F7C95,
        0x0C0F7D71, 0x0C0F7D69, 0x0C0F7D65,
        0x0C0F7DBD, 0x0C0F7DB5, 0x0C0F7DE1,
    ]:
        raise ValueError("Unexpected ANC-assist input or module callback")
    main_roots += [addr for addr in assist if addr != 0x0C0F7C29]
    main_roots.append(0x0C0F6750)
    # Remaining four selected-method groups in verify_assist_registration.
    # Do not seed adjacent words as callbacks. The noise processing target
    # at 0x0C0F7B4C was already included in the original event study.
    linked = [unpack_from("<I", d, off)[0] for off in (
        0x20589C, 0x20587C, 0x205884, 0x20588C, 0x205898,  # anc
        0x2058C8, 0x2058B8, 0x2058C4,  # fir_lms
        0x2058F4, 0x2058E4, 0x2058F0,  # fir_anc_open_leak
        0x205920, 0x205910,  # noise_adapt_anc
    )]
    if linked != [
        0x0C0F6F61, 0x0C0F6E85, 0x0C0F6DED, 0x0C0F6DD5, 0x0C0F6FF1,
        0x0C0F727D, 0x0C0F7275, 0x0C0F744D,
        0x0C0F7AE1, 0x0C0F7AD9, 0x0C0F7AF1,
        0x0C0F7BAD, 0x0C0F7B45,
    ]:
        raise ValueError("Unexpected ANC-assist core or FIR entry")
    main_roots += linked + [0x0C0F7D38, 0x0C0E43D8]
    # Two MEAN_SQUARE entries and four constant-return local audio labels.
    # Only use the descriptor fields confirmed by the corresponding checks.
    audio_refs = [unpack_from("<I", d, off)[0] for off in (
        0x2073F0, 0x0F2BE4, 0x204EF4, 0x204F04, 0x204F14, 0x204F24,
    )]
    if audio_refs != [0x0C10AB89, 0x0C10AA59, 0x0C0EDC99, 0x0C0EDC9D, 0x0C0EDCA1, 0x0C0EDCA5]:
        raise ValueError("Unexpected mean-square or local audio entry")
    main_roots += audio_refs
    # Verified constructor and run entries for MEAN, ADD, CHUNK, CONCAT
    # (two layouts), and FEATNORM. Presence does not imply live selection.
    operators = [unpack_from("<I", d, off)[0] for off in (
        0x2073E4, 0x0F2A4C, 0x207264, 0x0F1004, 0x20728C, 0x0F1688,
        0x2072C8, 0x0F192C, 0x0F1930, 0x207368, 0x0F24F0,
    )]
    if operators != [
        0x0C10A9F1, 0x0C10A8CD, 0x0C108FBD, 0x0C108EBD, 0x0C109649, 0x0C109511,
        0x0C109909, 0x0C109769, 0x0C109699, 0x0C10A47D, 0x0C10A0C1,
    ]:
        raise ValueError("Unexpected compiled DSP operator entry")
    main_roots += operators
    # DEPTH_CONV1, LAYER_NORM2, FC, LSTM and B_GRU constructor/run pairs.
    extra_operators = [unpack_from("<I", d, off)[0] for off in (
        0x207324, 0x0F1A88, 0x2073A0, 0x0F2578, 0x20735C, 0x0F1EFC,
        0x2073BC, 0x0F2704, 0x207280, 0x0F107C,
    )]
    if extra_operators != [
        0x0C1099F5, 0x0C109AA1, 0x0C10A501, 0x0C10A585, 0x0C109E9D, 0x0C109F0D,
        0x0C10A695, 0x0C10A719, 0x0C109009, 0x0C10908D,
    ]:
        raise ValueError("Unexpected voice DSP constructor or run pointer")
    main_roots += extra_operators
    # Remaining TCN and DSTCN_DSCNN constructor/run pairs.
    temporal = [unpack_from("<I", d, off)[0] for off in (0x207424, 0x0F2C48, 0x207344, 0x0F1C54)]
    if temporal != [0x0C10ABF9, 0x0C10AC59, 0x0C109BDD, 0x0C109C69]:
        raise ValueError("Unexpected temporal operator callback")
    main_roots += temporal
    # RAM2 expansion dispatches the word/float filter via this veneer.
    rate_filter = unpack_from("<I", d, 0x016344)[0]
    if rate_filter != 0x0C0E1DC5:
        raise ValueError("Unexpected 32-bit expansion filter")
    main_roots.append(rate_filter)
    # Two local clock initializers and the incremental PID helper have
    # specific direct calls checked by verify_xip_playback_sync_records.
    main_roots += [0x0C125AE0, 0x0C1267A0, 0x0C10174C]
    # LEC registration and the installed method table. The process
    # callback uses two CP0 veneers checked by verify_cp0_cross_spectrum_cancellation.
    lec = unpack_from("<3I", d, 0x206CB4)
    if unpack_from("<2I", d, 0x206E90) != (0x2C21ECB4, 0x20000):
        raise ValueError("Unexpected LEC registration")
    if lec != (0x0C106A79, 0x0C106995, 0x0C106925):
        raise ValueError("Unexpected LEC method table")
    main_roots += lec
    # DRC, multi-EQ and scene each record three methods. Only two
    # input-plugin pointers are established; do not infer the following word.
    for descriptor, module, table, methods in (
        (0x206EF0, 0x10800, 0x206B40, (0x0C10524D, 0x0C105311, 0x0C105109)),
        (0x206ED8, 0x10B00, 0x206CC0, (0x0C106F19, 0x0C107005, 0x0C107155)),
        (0x206E48, 0x10C00, 0x206CCC, (0x0C1071F9, 0x0C107229, 0x0C1075D9)),
    ):
        if unpack_from("<2I", d, descriptor) != (FLASH + table, module):
            raise ValueError("Unexpected voice module registration")
        callbacks = unpack_from("<3I", d, table)
        if callbacks != methods:
            raise ValueError("Unexpected voice module methods")
        main_roots += callbacks
    input_plugin = unpack_from("<2I", d, 0x206CD8)
    if unpack_from("<I", d, 0x0EFEE0)[0] != FLASH + 0x206CD8 or input_plugin != (0x0C108139, 0x0C1080A5):
        raise ValueError("Unexpected input plugin methods")
    main_roots += input_plugin
    # Four direct CP0 calls reach the voice engine setup, row preparation,
    # construction and ID-based configuration through distinct veneers.
    voice_engine = [unpack_from("<I", d, off)[0] for off in (0x02B284, 0x02B314, 0x02B244, 0x02B1E4)]
    if voice_engine != [0x0C107B79, 0x0C1076DD, 0x0C107A45, 0x0C107FE5]:
        raise ValueError("Unexpected voice engine veneer")
    main_roots += voice_engine
    # The voice format converter installs one callback per port pair.
    # These are the six compiled choices, not six active stock conversions.
    format_methods = unpack_from("<3I", d, 0x206B4C)
    format_callbacks = unpack_from("<6I", d, 0x0EDA48)
    if unpack_from("<2I", d, 0x206E60) != (FLASH + 0x206B4C, 0x300):
        raise ValueError("Unexpected voice format registration")
    if format_methods != (0x0C105975, 0x0C105915, 0x0C105971):
        raise ValueError("Unexpected voice format methods")
    if format_callbacks != (0x0C105A61, 0x0C105B05, 0x0C105A6D, 0x0C105B45, 0x0C105BA9, 0x0C105BFD):
        raise ValueError("Unexpected voice format conversion callback")
    main_roots += format_methods + format_callbacks
    # The direct PCM adapter is called at 0x0C1004EC. Two distinct
    # CP0 veneers enter the XIP input and output frame adapters.
    frame_adapters = [unpack_from("<I", d, off)[0] for off in (0x02B344, 0x02B364)]
    if frame_adapters != [0x0C1079ED, 0x0C107EFD]:
        raise ValueError("Unexpected voice frame adapter")
    main_roots += [0x0C1001A0, *frame_adapters]
    # Stored playback callbacks: the hearing-test tone renderer and
    # the ordinary EQ update handler, not evidence of live activation.
    hearing = [unpack_from("<I", d, off)[0] for off in (0x07B2B4, 0x0695A4)]
    if hearing != [0x0C0930B1, 0x0C07FFE5]:
        raise ValueError("Unexpected hearing or EQ update callback")
    main_roots += hearing
    # The ear-scan callback calls this spectral reducer at 0x0C0924FC
    # and 0x0C092510, checked by verify_xip_ear_scan_spectrum.
    main_roots.append(0x0C093E3C)
    def require_bl(site, dest, off):
        call = next(md.disasm(d[off:off+4], site, count=1), None)
        if (call is None or call.mnemonic != "bl" or call.operands[0].type != ARM_OP_IMM
                or call.operands[0].imm != dest):
            raise ValueError(f"Unexpected audio call at {site:#x}")

    # History update, three holdoff helpers and the clock-difference pair.
    # See verify_xip_playback_difference_history and verify_xip_playback_clock_differences.
    for site, dest in ((0x0C126296, 0x0C126B58), (0x0C1037C8, 0x0C1276C8),
                       (0x0C1012DC, 0x0C1276F4), (0x0C1261EE, 0x0C127700),
                       (0x0C1263FE, 0x0C125F20)):
        require_bl(site, dest, site - 0x0C018000)
        main_roots.append(dest)
    # Five upper-RAM implementations behind the local PCM ring veneers.
    # See verify_upper_ram_voice_pcm_ring_append and verify_xip_voice_pcm_capture_admission.
    for site, veneer, dest in ((0x0C1381BC, 0x0C1B6320, 0x0035E39D),
                               (0x0C1379E8, 0x0C1B5D60, 0x0035E4D5),
                               (0x0C137FFA, 0x0C1B5950, 0x0035E67D),
                               (0x0C137944, 0x0C1B5900, 0x0035E449),
                               (0x0C137B16, 0x0C1B59A0, 0x0035E5DD)):
        require_bl(site, veneer, site - 0x0C018000)
        if unpack_from("<I", d, veneer - 0x0C018000 + 12)[0] != dest:
            raise ValueError(f"Unexpected voice ring veneer at {veneer:#x}")
        main_roots.append(cp_view(dest))
    # Only the two setup and two close callbacks verified by
    # verify_xip_call_codec_workspaces. Each row has two other methods.
    for ref, row, expected in ((0x0E80F8, 0x2060B0, (0x0C100871, 0x0C100951)),
                               (0x0E8100, 0x2060C4, (0x0C100E01, 0x0C100E35))):
        pair = unpack_from("<2I", d, row)
        if unpack_from("<I", d, ref)[0] != FLASH + row or pair != expected:
            raise ValueError(f"Unexpected call codec setup and close row at {row:#x}")
        main_roots.extend(pair)
    # Generic key timer callbacks, not capacitive gesture names.
    # Their assignment sites are checked by verify_xip_key_debounce_state.
    key_timers = [unpack_from("<I", d, off)[0] for off in (0x07E8EC, 0x07E8F4)]
    if key_timers != [0x0C09667D, 0x0C096329]:
        raise ValueError("Unexpected key timer callbacks")
    main_roots.extend(key_timers)
    # LDR r2 at 0x0C0FC52A passes this sample callback to the driver.
    # See verify_xip_battery_sample_window for the five-slot average.
    sample_callback = unpack_from("<I", d, 0x0E4530)[0]
    if sample_callback != 0x0C0FC295:
        raise ValueError("Unexpected battery sample callback")
    main_roots.append(sample_callback)
    # Two local call pairs pass a mode-presence result directly to
    # a gain ramp. See verify_xip_anc_gain_banks for the multiplier order.
    for site in (0x0C0F84F2, 0x0C0F8670):
        require_bl(site, 0x0C0F99C8, site - 0x0C018000)
        require_bl(site + 4, 0x0C0F9810, site + 4 - 0x0C018000)
    main_roots.append(0x0C0F9810)
    # ANC waits use this thread-delay service through the SVC wrapper.
    # The checked service entry is not a request for measured audio latency.
    delay_entry = unpack_from("<I", d, 0x195024)[0]
    if delay_entry != 0x0C1ACFF1:
        raise ValueError("Unexpected RTX delay service")
    main_roots.append(delay_entry)
    # RTX thread startup, deferred timer expiry and queue construction.
    # See verify_rtx_timer_callback_queue for the three exact references.
    require_bl(0x0C1ADC7A, 0x0C1AEDDC, 0x195C7A)
    jobs = [unpack_from("<I", d, off)[0] for off in (0x19535C, 0x195990)]
    if jobs != [0x0C1AD091, 0x0C1AD71D]:
        raise ValueError("Unexpected RTX timer or queue entry")
    main_roots += [0x0C1AEDDC, *jobs]
    # The prompt configuration reads the local saved rate metadata.
    require_bl(0x0C1ABCEA, 0x0C1B5C80, 0x193CEA)
    prompt_snapshot = unpack_from("<I", d, 0x19DC8C)[0]
    if prompt_snapshot != 0x0035E819:
        raise ValueError("Unexpected prompt metadata accessor")
    main_roots.append(cp_view(prompt_snapshot))
    # The voice capture callback directly calls this lane projection
    # wrapper at 0x0C1A796A, as checked by verify_xip_input_path_config.
    main_roots.append(0x0C0F627C)
    # CP0 and CP6 use a shared RAM2 numeric wrapper. Follow its checked
    # call into the power core, not arbitrary adjacent helper addresses.
    require_bl(0x00206C20, 0x002BA0EC, 0x0331DC)
    main_roots.append(cp_view(0x002BA0EC))
    require_bl(0x002BA0FA, 0x002BA22C, 0x00BB82)
    main_roots.append(cp_view(0x002BA22C))
    # CP8 pre-rotation: widen, narrow, then convert the scaled coefficient.
    # These direct calls target RAM2, not the current CP overlay.
    for site, dest in ((0x00207128, 0x002BBA1C), (0x0020713C, 0x002BC090),
                       (0x0020714C, 0x002BC41C)):
        require_bl(site, dest, 0x039888 + site - 0x00200B80)
        main_roots.append(cp_view(dest))
    # The local constructor is a direct BL target. Only its timer record
    # supplies the callback; the following data is not a vector table.
    bud_callback = unpack_from("<I", d, 0x207594)[0]
    if bud_callback != 0x0C110961:
        raise ValueError("Unexpected local case and wear timer callback")
    main_roots += [0x0C110BD8, bud_callback]
    # Battery plug debounce: one timer entry and the callback reinstalled
    # after a qualified reading. These aren't the periodic sample timer.
    plug_callbacks = [unpack_from("<I", d, off)[0] for off in (0x205E8C, 0x0E44F0)]
    if plug_callbacks != [0x0C0FC389, 0x0C0FC4F9]:
        raise ValueError("Unexpected battery plug callback pair")
    main_roots += plug_callbacks
    # All three local ring timers name the same callback. The other
    # entry is reached by a direct call at 0x0C1A2386.
    ring_targets = [unpack_from("<I", d, off)[0] for off in (0x209C5C, 0x209C70, 0x209C84)]
    if ring_targets != [0x0C1A0DD5] * 3:
        raise ValueError("Unexpected local ring timer targets")
    main_roots += [ring_targets[0], 0x0C1A0E68]
    # The A2DP holdoff and counter timers have different local callbacks.
    audio_timers = [unpack_from("<I", d, off)[0] for off in (0x206598, 0x2065AC)]
    if audio_timers != [0x0C10276D, 0x0C1010B1]:
        raise ValueError("Unexpected local A2DP timer callbacks")
    main_roots += audio_timers
    # Boot-clock timer: use the callback in its own 20-byte record.
    boot_clock = unpack_from("<I", d, 0x205F24)[0]
    if boot_clock != 0x0C0FD041:
        raise ValueError("Unexpected boot clock timer callback")
    main_roots.append(boot_clock)
    # Trigger expiry record and separately installed completion pointer.
    trigger_callbacks = [unpack_from("<I", d, off)[0] for off in (0x2065C0, 0x192614)]
    if trigger_callbacks != [0x0C103979, 0x0C1A8521]:
        raise ValueError("Unexpected audio trigger callbacks")
    main_roots += trigger_callbacks
    # The RAM2 spatial transition veneer loads this odd XIP entry.
    spatial_request = unpack_from("<I", d, 0x016034)[0]
    if spatial_request != 0x0C0DF639:
        raise ValueError("Unexpected spatial transition target")
    main_roots.append(spatial_request)
    # Audio analysis uses a separate timeout and the RTX timer creator.
    analysis_timer = [unpack_from("<I", d, off)[0] for off in (0x207BF0, 0x195394)]
    if analysis_timer != [0x0C125EE1, 0x0C1AD0F5]:
        raise ValueError("Unexpected audio analysis timer or RTX service")
    main_roots += analysis_timer
    # Wear media: one cooldown release and two deferred callbacks.
    wear_timers = [unpack_from("<I", d, off)[0] for off in (0x069D50, 0x069E3C, 0x069F38)]
    if wear_timers != [0x0C081A19, 0x0C081C39, 0x0C081C6D]:
        raise ValueError("Unexpected local media timer targets")
    main_roots += wear_timers
    # Four direct calls witness distinct per-slot marker and timestamp helpers.
    for site, dest in ((0x0C14B66C, 0x0C081E44), (0x0C14B750, 0x0C081D54),
                       (0x0C14B75E, 0x0C081D64), (0x0C080736, 0x0C081E7C)):
        require_bl(site, dest, site - 0x0C018000)
        main_roots.append(dest)
    # Four distinct case callbacks; the GPIO setup is called directly.
    case_entries = [unpack_from("<I", d, off)[0] for off in (0x067738, 0x1C0324, 0x068F3C, 0x069560)]
    if case_entries != [0x0C07F539, 0x0C07F585, 0x0C07FE41, 0x0C080141]:
        raise ValueError("Unexpected case input callbacks")
    require_bl(0x0C13F4EC, 0x0C07F6E4, 0x1274EC)
    main_roots += [*case_entries, 0x0C07F6E4]
    # The CP0 scene RMS calculation calls a RAM2 integer conversion.
    require_bl(0x00208028, 0x002BC2D0, 0x025150)
    main_roots.append(cp_view(0x002BC2D0))
    # Indirect targets verified by verify_sensor_callbacks.py.
    sensor_capture = unpack_from("<5I", d, 0x1E53AC)
    sensor_task8 = unpack_from("<I", d, 0x1E6010)[0]
    if (sensor_capture != (0x548C55, 0x548C2D, 0x548D05, 0x548C01, 0x548B29)
            or sensor_task8 != 0x4C09F5):
        raise ValueError("Unexpected sensor callback pointers")
    # Registered sensor audio/bridge callbacks and nominal clock/DSP roots.
    sensor_call_tx = unpack_from("<5I", d, 0x1E54FC)
    sensor_call_rx = unpack_from("<5I", d, 0x1E5510)
    sensor_audio_rx = unpack_from("<5I", d, 0x1E55BC)
    sensor_rx_thread = unpack_from("<I", d, 0x1E41B4)[0]
    sensor_tx_thread = unpack_from("<I", d, 0x1E41DC)[0]
    if (sensor_call_tx != (0x548D1D,0x548E81,0x548FB5,0x548FCD,0x548EC9)
            or sensor_call_rx != (0x548DD5,0x548EA5,0x548FE5,0x548FFD,0x548F41)
            or sensor_audio_rx != (0x549015,0x5490C1,0x549159,0x549171,0x5490E5)
            or (sensor_rx_thread, sensor_tx_thread) != (0x545791,0x545695)):
        raise ValueError("Unexpected audio/bridge sensor callback pointers")
    # The CP8 twiddle factory calls RAM2 cosine directly and reaches Main
    # XIP sine via its own veneer. Add the destinations to their owner's walk.
    cosine = next(md.disasm(d[0x03A420:0x03A424], 0x00201718, count=1), None)
    sine = unpack_from("<I", d, 0x042084)[0]
    if (not cosine or cosine.mnemonic != "bl" or cosine.operands[0].type != ARM_OP_IMM
            or cosine.operands[0].imm != 0x002C05D0 or sine != 0x0C1B2E81):
        raise ValueError("Unexpected CP8 trigonometric call")
    main_roots += [cosine.operands[0].imm + 0x1FE00000, sine]
    # The sensor constructor forms the expansion callback in r2 for all
    # four expansion selectors. Keep this explicit root after the terminal stop.
    for p in (0x1E04AC, 0x1E0542, 0x1E04D0, 0x1E04F8):
        if d[p:p+4] != bytes.fromhex("41f6ad62") or d[p+6:p+10] != bytes.fromhex("c0f24d02"):
            raise ValueError("Unexpected sensor expansion callback")
    sensor_expand = 0x004D1EAD
    # Real-transform initializers for 512, 128 and 256 points.
    # The 256-point entry is already reached by the existing walk.
    sensor_transforms = unpack_from("<3I", d, 0x1C9F58)
    if sensor_transforms != (0x005400FD, 0x00540135, 0x005400C5):
        raise ValueError("Unexpected sensor real-transform initializers")
    contexts = [("Main MCU",main,main_roots),
                ("Sensor hub",{"Sensor segment 0":0x00540000,"Sensor segment 4":0x004C0000},
                 [0x00540000,0x0054256C,0x004C0000,0x004C2F80,0x004C4560,
                  0x004C9838,0x004CCE98,0x004CCFE0,0x00549E84,0x0054A43C,
                  0x004C87CC,0x004CCE4C,0x004C8CAC,0x004C07B8,0x004C06E8,
                  0x004C656C,0x004C600C,0x004C662C,0x004C05D8,0x004C0E78,
                  0x004C0F84,0x004C0D7C,0x00549188,*sensor_capture,sensor_task8,
                  0x00548954,0x00556D50,*sensor_call_tx,*sensor_call_rx,*sensor_audio_rx,
                  sensor_rx_thread,sensor_tx_thread,0x0054F9DC,0x0054F5BC,0x00546E10,sensor_expand,
                  0x004D27F8,*sensor_transforms[:2]]),
                ("CP base",{"CP resident":0x20000000},
                 [0x20000000,0x20000850,0x200008C0,0x20000900,0x20000958,
                  0x20000994,0x200009A0,0x200009FC,
                  # Verified receive/completion/dispatch entries (exec alias 0x0020...).
                  0x200005F0,0x20000630,0x20000754,
                  # Audio profiling callback from the verified CP0 job record.
                  0x20000A4C])]

    tables = {1:(0x50C28,0x002011F8),4:(0x50ED8,0x00201284),
              6:(0x59C2C,0x00208C6C),8:(0x5A674,0x00200B88)}
    # Numeric kernels behind the two verified depth and row-normalization
    # veneers. The FC dot-product kernel was already reachable.
    numeric = [unpack_from("<I", d, off)[0] for off in (0x19D3AC, 0x19D5BC)]
    if numeric != [0x00201D05, 0x00202225]:
        raise ValueError("Unexpected slot-0 numeric veneer")
    # TCN dispatcher and two local kernels reached by DSTCN_DSCNN.
    temporal_kernels = [unpack_from("<I", d, off)[0] for off in (0x19D5CC, 0x19E17C, 0x19DCFC)]
    if temporal_kernels != [0x00201AED, 0x002020D1, 0x00202915]:
        raise ValueError("Unexpected temporal operator kernel")
    # The FFT factory calls the CP0 constructor through one veneer and
    # installs the other three pointers in the returned method table.
    fft_methods = [unpack_from("<I", d, off)[0] for off in (0x19E2AC, 0x0F0428, 0x0F042C, 0x0F0430)]
    if fft_methods != [0x00204119, 0x00204231, 0x002042CD, 0x0020438D]:
        raise ValueError("Unexpected real FFT method pointer")
    lec_kernels = [unpack_from("<I", d, off)[0] for off in (0x19E4CC, 0x19E36C)]
    if lec_kernels != [0x00202B01, 0x00202D65]:
        raise ValueError("Unexpected LEC kernel")
    # Verified CP0 selector 4/5/7 entries, not evidence that a specific
    # stored preset selects these functions (verify_cp0_prelu_quantization).
    activation = [unpack_from("<I", d, off)[0] for off in (0x02623C, 0x026240, 0x026248)]
    if activation != [0x00209079, 0x00209029, 0x00208FDD]:
        raise ValueError("Unexpected CP0 activation selector")
    # Selector 1 is the QCVT conversion leaf (verify_cp0_qcvt_conversion).
    qcvt = unpack_from("<I", d, 0x026250)[0]
    if qcvt != 0x00208F0D:
        raise ValueError("Unexpected CP0 QCVT selector")
    # Three other method pointers, including two short stubs. The
    # pointer count is not a count of transforms (verify_cp0_activation_dispatch).
    remaining = [unpack_from("<I", d, off)[0] for off in (0x026244, 0x02624C, 0x026230)]
    if remaining != [0x00208FAD, 0x00208EED, 0x00208EF1]:
        raise ValueError("Unexpected CP0 activation tail")
    cp0_roots = [
        qcvt, *activation, *remaining,
        # Signed-16 sigmoid and tanh table wrappers; their shared arithmetic
        # helper is reached by direct branches (verify_cp0_quantized_activation).
        0x00202A7C, 0x00202ACC,
        *lec_kernels,
        *fft_methods,
        *numeric, *temporal_kernels,
        # Nominal MCU veneers into CP0 sample headroom and RMS.
        0x00207F38, 0x00207FE4, 0x00208088,
        0x00200B84, 0x00205670, 0x00207698, 0x002056F0, 0x00205730,
        0x002070C4, 0x002071C4, 0x0020722C, 0x002075B8, 0x00207638,
        0x00207644, 0x0020771C, 0x00207668, 0x00207694, 0x00207690,
        0x0020766C, 0x0020768C, 0x00207674, 0x00208B6C, 0x00208D1C,
        0x0020912C, 0x00209138, 0x00209248, 0x002092C0, 0x00209684, 0x00209460,
        # Frame adapters and call-audio DSP linked through Main-XIP veneers.
        0x002096E8, 0x002097E0, 0x00209838, 0x002098F0, 0x00209A90,
        0x00209AAC, 0x00209AC8, 0x00209C40, 0x0020D49C, 0x0020DE44,
    ]
    for i,roots in {0:cp0_roots,
                    1:[],4:[0x00200BF0,0x00200C00],6:[],8:[0x002061A4,0x0020651C,0x00208F74]}.items():
        name = f"CP text {i}"
        if i in tables:
            off,callback = tables[i]
            raw = unpack_from("<14I",d,off)
            a,b,_,_ = by_name[name]
            if not all(word&1 and 0x20000B80<=cp_view(word)<0x20000B80+b-a for word in raw):
                raise ValueError(f"Outside the loaded text for {name}")
            roots.extend((callback,*raw))
        contexts.append((f"CP overlay {i}",{name:0x20000B80},[cp_view(r) for r in roots]))
    for label,layout,roots in contexts:
        yield label, walk(layout, roots)

def flow(d, rows):
    print("context\troots\troot_or_direct_call_targets\tinstructions\tdistinct_bytes")
    for label, result in walk_contexts(d, rows):
        print(label, *result[:4], sep="\t")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    parser.add_argument("--thumb", action="store_true", help="also print the conservative flow census (requires Capstone)")
    args = parser.parse_args()
    d = args.unpacked.read_bytes()
    if sha256(d).hexdigest() != DIGEST:
        parser.error("unrecognized unpacked image: expected firmware 1.1.0.90")
    rows = inventory(d)
    print("start\tend_exclusive\tbytes\tlabel\tload_or_view_va\tsha256")
    for a,b,name,va in rows:
        print(f"0x{a:06x}",f"0x{b:06x}",b-a,name,f"0x{va:08x}" if va is not None else "-",sha256(d[a:b]).hexdigest(),sep="\t")
    if args.thumb:
        print()
        flow(d,rows)

if __name__ == "__main__":
    main()
