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

def flow(d, rows):
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
    from capstone import CS_GRP_JUMP, CS_GRP_RET, CS_GRP_INT
    from capstone.arm_const import ARM_OP_IMM, ARM_REG_PC

    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True
    by_name = {r[2]:r for r in rows}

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
            if m in ("bl","blx"):
                if m == "bl" and i.operands and i.operands[-1].type == ARM_OP_IMM:
                    target = i.operands[-1].imm & ~1
                    if find(target):
                        called.add(target)
                        q.append((target,0))
                q.append((nxt,n_it))
                continue
            # Manually bounded sensor wind state table: index = state - 1,
            # BHI after CMP #6 sends all other values to the default block.
            # Do not infer sizes of untyped tables or decode entries as instructions.
            if name == "Sensor segment 4" and va == 0x4CD600 and m == "tbb":
                table_pc = va+i.size
                q.extend((table_pc+2*entry,0) for entry in d[p+i.size:p+i.size+7])
                continue
            if m in ("cbz","cbnz") or i.group(CS_GRP_JUMP):
                if m in ("cbz","cbnz") or m.startswith("b") and m not in ("bx","bxns","blxns"):
                    if i.operands and i.operands[-1].type == ARM_OP_IMM:
                        q.append((i.operands[-1].imm & ~1,0))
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
                  0x0C0B34F4,0x0C0F640C,0x0C14C2A0,0x0C09ED54,
                  0x0C0DF3C0,0x0C0B3FB4,0x0C10B724,0x0C07DD0C,0x0C07F584,
                  0x0C1382E8,0x0C1A5AE5,0x200B2E60]
    # The source of the first 16 vector words is a boot literal.
    vec = (unpack_from("<I",d,0x1D84)[0]&~1)-0x0C018000
    main_roots.extend(x for x in unpack_from("<16I",d,vec) if x&1)
    contexts = [("Main MCU",main,main_roots),
                ("Sensor hub",{"Sensor segment 0":0x00540000,"Sensor segment 4":0x004C0000},
                 [0x00540000,0x0054256C,0x004C0000,0x004C2F80,0x004C4560,
                  0x004C9838,0x004CCE98,0x004CCFE0,0x00549E84,0x0054A43C]),
                ("CP base",{"CP resident":0x20000000},[0x20000000])]
    for i, roots in {0:[0x00205678,0x00207698],1:[0x20000B8A],4:[0x20000B88],6:[],
                     8:[0x20001130,0x200061A4,0x2000651C,0x20008F74]}.items():
        name = f"CP text {i}"
        roots = [r+0x1FE00000 if r<0x00300000 else r for r in roots]
        contexts.append((f"CP overlay {i}",{name:0x20000B80},[0x20000B84]+roots))
    print("context\troots\troot_or_direct_call_targets\tinstructions\tdistinct_bytes")
    for label,layout,roots in contexts:
        print(label,*walk(layout,roots)[:4],sep="\t")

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
