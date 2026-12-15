#!/usr/bin/env python3
"""Read-only Thumb control-flow and field constraints for 1.1.0.90. Capstone 5."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

import capstone as cs

sys.dont_write_bytecode = True
from map_firmware import DIGEST

XIP, FLASH = 0x0C018000, 0x2C018000


def check(actual, expected, what):
    if actual != expected:
        raise ValueError(f"{what}: {actual!r} != {expected!r}")


def conditions(md, image):
    """Collect equality predicates along the non-default decision-tree paths.

    Number the bytes 0..11 in (setup, call, held, audio) order for A, B, C.
    Register names here stand for *sets of fields* in a comparison or OR.
    No device data, machine state, emulator, or example input is used.
    """
    graph = {}
    # Exclude the epilogue, alternate slot selection, missing-slot setup and literal.
    for start, end in [(0xC083896, 0xC0838AE), (0xC0838EA, 0xC0839B8),
                       (0xC0839D6, 0xC083ACA), (0xC083AD0, 0xC083F72)]:
        for i in md.disasm(image[start-XIP:end-XIP], start):
            graph[i.address] = i
    fields = {r: {j} for j, r in enumerate(('r8', 'sb', 'sl', 'r4', 'fp'))}
    fields.update(r5={7}, r6={11})
    stack = {4: 5, 8: 6, 12: 10, 16: 9, 20: 8}
    result = {}

    def record(label, tests, site):
        values = {}
        for indices, value, equal in tests:
            if equal:
                if len(indices) != 1:
                    check(value, 0, 'OR compared with zero')
                for j in indices:
                    check(values.setdefault(j, value), value, 'consistent field')
        check(set(values), set(range(12)), f'all fields constrained at {site:#x}')
        for indices, value, equal in tests:
            check(all(values[j] == value for j in indices), equal, 'branch predicate')
        if label is None:  # IT NE leaves r4 unchanged on the success edge.
            label = values[3] if site == 0xC083B22 else 0
        check(label in result, False, 'unique leaf')
        result[label] = tuple(''.join(str(values[j]) for j in range(k, k+4))
                              for k in (0, 4, 8))

    # Static def-use walk over the acyclic compare/OR blocks.
    work = [(0xC083896, fields, [])]
    while work:
        pc, origins, tests = work.pop()
        predicate = None
        while pc != 0xC0838AC:  # common return 44
            i = graph[pc]
            pc += i.size
            op = i.mnemonic.split('.')[0]
            args = i.op_str.split(', ')
            if op in ('ldr', 'ldrd'):
                offset = int(args[-1][1:-1], 0)
                for k, reg in enumerate(args[:-2]):
                    origins[reg] = {stack[offset + k*4]}
            elif op in ('mov', 'uxtb'):
                origins[args[0]] = origins[args[1]]
            elif op in ('orr', 'orrs'):
                merged = origins[args[-2]] | origins[args[-1]]
                origins[args[0]] = merged
                if op == 'orrs':
                    predicate = (merged, 0)
            elif op == 'ands':
                check(args, ['r4', 'r4', '#0xff'], 'mask of byte OR')
                predicate = (origins['r4'], 0)
            elif op == 'cmp':
                predicate = (origins[args[0]], int(args[1][1:], 0))
            elif op in ('bne', 'beq'):
                target = int(args[0][1:], 0)
                work.append((target, origins.copy(), tests + [(*predicate, op == 'beq')]))
                tests = tests + [(*predicate, op != 'beq')]
            elif op in ('ite', 'it'):
                check(args, ['ne'], 'failure condition')
                check(graph[pc].op_str, 'r4, #0x2c', 'default class')
                success = graph[pc + graph[pc].size]
                label = None
                if op == 'ite':
                    check(success.mnemonic, 'moveq', 'success class')
                    label = int(success.op_str.split('#')[1], 0)
                else:
                    check(i.address in (0xC083AC4, 0xC083B22), True, 'implicit 0/1')
                record(label, tests + [(*predicate, True)], i.address)
                break
            else:
                raise ValueError(f'unexpected decision at {i.address:#x}: {op}')
    check(set(result), set(range(44)) - {26}, 'explicit classes plus idle')
    check(len(set(result.values())), len(result), 'distinct tuples')
    return result


def verify(image):
    check(sha256(image).hexdigest(), DIGEST, 'unpacked 1.1.0.90 SHA-256')
    md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB | cs.CS_MODE_MCLASS)

    def at(va):
        return next(md.disasm(image[va-XIP:va-XIP+4], va, count=1))

    def code(va, expected):
        data = bytes.fromhex(expected)
        check(image[va-XIP:va-XIP+len(data)], data, f'bytes at {va:#x}')

    def branch(va, target, mnemonic='bl'):
        i = at(va)
        check((i.mnemonic, i.op_str), (mnemonic, f'#{target:#x}'), f'branch {va:#x}')

    def literal(va):
        i = at(va)
        check(i.mnemonic, 'ldr', f'literal load {va:#x}')
        displacement = int(i.op_str.split('[pc, #')[1][:-1], 0)
        return unpack_from('<I', image, ((va+4) & ~3) + displacement - XIP)[0]

    def label(va, name):
        start = literal(va) - FLASH
        check(image[start:start+len(name)+1], name.encode()+b'\0', f'label {va:#x}')

    def jump(va, index, width=1):
        check(at(va).mnemonic, 'tbb' if width == 1 else 'tbh', f'table {va:#x}')
        base = va + 4
        item = unpack_from('<B' if width == 1 else '<H', image, base-XIP+width*index)[0]
        return base + 2*item

    # Both .data initializers, coarse context mask and callback guards.
    for off in (0x23E154, 0x23E1D4):
        rows = [unpack_from('<BB2xI', image, off+8*n) for n in range(16)]
        check({e: fn for e, c, fn in rows if c == 2 and e in (6, 9, 10)},
              {6: 0xC0841A1, 9: 0xC0841FD, 10: 0xC084241}, 'call callbacks')
    branch(0xC08298E, 0xC0F9C98)
    check(literal(0xC0829D2), 0x04000041, 'context mask')
    check(literal(0xC078ACC), 0x200CE6DC, 'slot guard')
    for va in (0xC0841A4, 0xC084200, 0xC084244, 0xC0F9C9C, 0xC0838B6, 0xC0FA0B0):
        branch(va, 0xC1A0A60)
    for va in (0xC0841C6, 0xC084222, 0xC084266):
        branch(va, 0xC078ACC)
    code(0xC0841CA, '0028 eed0 75f0 63fd 0928 f1d1 002c efd0 6378 062b ecd1 2078')
    code(0xC084228, 'f5d1')
    code(0xC08426C, 'f5d1')
    branch(0xC0841E6, 0xC082538, 'b.w')
    for va in (0xC0841C2, 0xC08421E, 0xC084262):
        branch(va, 0xC083F74, 'b.w')
    for va in (0xC0841F6, 0xC084234, 0xC084278):
        branch(va, 0xC084090, 'b.w')
    for va in (0xC0841EE, 0xC08423C, 0xC084280):
        branch(va, 0xC084000, 'b.w')

    # Field names from the logger and field origins before the decision tree.
    label(0xC14EA7A, '(conn call setup held audio)=')
    code(0xC14EA9C, '94f8 eb00 94f8 eac0 94f8 e860 94f8 e930 94f8 0f21 cde9 010c')
    check(literal(0xC14E758), 0x2011E054, 'device slots')
    branch(0xC083800, 0xC1A0284)
    branch(0xC08381A, 0xC083644)
    code(0xC083824, '2f70 6a70 ab70')
    code(0xC083836, '90f8 e880 90f8 e990 90f8 eba0 90f8 ea40')
    code(0xC083852, '90f8 e930 90f8 e8b0 0193 90f8 eb30 90f8 ea50 0293')
    code(0xC083872, '90f8 e830 90f8 ea60 0593 90f8 e930 0493 90f8 eb30 0393')
    code(0xC0838AC, '2c24 2046')
    code(0xC0F9CAA, '93f8 e860 93f8 e950 93f8 eb70 93f8 ea80')
    code(0xC0F9CC6, '93f8 e990 93f8 e840 93f8 eba0 93f8 eab0')
    code(0xC1A0B24, 'b0fa 80f0 4009 7047')
    tuples = conditions(md, image)
    for n, a in [(1, '1001'), (2, '1000'), (3, '0101'), (7, '0100'), (5, '1101'),
                 (6, '0111'), (4, '3001'), (43, '3000')]:
        check(tuples[n], (a, '0000', '0000'), f'single-slot class {n}')
    for va, status in [(0xC0F9D02, 6), (0xC0F9D1C, 20), (0xC0F9D30, 7),
                       (0xC0F9D6C, 8), (0xC0F9DE6, 9), (0xC0F9DEA, 10), (0xC0F9E58, 11)]:
        code(va, f'{status:02x}20')

    # Semantic endpoints: G = general HFP action, P = explicit device slot.
    for va, name in [(0xC16A4E6, 'answer_call'), (0xC16A502, 'hang_up_call'),
                     (0xC16AAFC, 'call_hold'), (0xC16AA42, 'disc_audio_link'),
                     (0xC16AA7E, 'create_audio_link')]:
        label(va, 'btif_hf_' + name)
    branch(0xC16A9D0, 0xC16A4E4)
    branch(0xC16A9F4, 0xC16A500)
    for op, start, dest, offset in [
        (8, 0xC0FA10C, 0xC16A9B0, 6), (9, 0xC0FA116, 0xC16A9D4, 6),
        (15, 0xC0FA164, 0xC16AAD0, 10), (16, 0xC0FA172, 0xC16AAD0, 10),
        (17, 0xC0FA180, 0xC16AAD0, 10), (22, 0xC0FA1A4, 0xC16AA1C, 2)]:
        check(jump(0xC0FA0E0, op-8), start, f'G{op}')
        branch(start+offset, dest, 'bl' if op == 22 else 'b.w')
    code(0xC0FA16A, '0022 0221')
    code(0xC0FA178, '0022 0121')
    code(0xC0FA180, '0022 3046 bde8 7040 1146')
    code(0xC0FA1AA, '0123 85f8 7e34')
    code(0xC0FA0D4, 'a4f1 0803 d0f8 e400 132b 10d8')
    code(0xC0F2324, '731e 212b 30d8')
    code(0xC152312, '0f23 089a 2146 c4e9 0376 a260 c4f8 1490 a561 6360')
    branch(0xC0F266A, 0xC0F2300)
    for op, wrapper, case, dest, guard in [
        (7, 0xC11F730, 0xC0F2496, 0xC16AA58, '90f8 ea30 012b 3ff4 76af'),
        (8, 0xC11F74C, 0xC0F2480, 0xC16AA1C, '90f8 ea30 012b 81d1'),
        (10, 0xC11F768, 0xC0F2454, 0xC16A9B0, '90f8 0f31 002b 97d0'),
        (11, 0xC11F784, 0xC0F243E, 0xC16A9D4, '90f8 0f31 002b a2d0')]:
        check(literal(wrapper+4), 0xC0F25FD, 'queue callback')
        code(wrapper+10, f'{op:02x}21')
        branch(wrapper+14, 0xC1522EC)
        check(jump(0xC0F232A, op-1, 2), case, f'P{op}')
        code(case, guard)
        branch(case+len(bytes.fromhex(guard))+10, dest, 'b.w')

    # Actual gesture jump tables, including target aliases and default paths.
    for va in (0xC083F7C, 0xC084006, 0xC084096):
        branch(va, 0xC0837F8)
    code(0xC083F80, '431e 222b 1dd8')
    code(0xC08400A, '0538 1b28 16d8')
    code(0xC08409A, '0138 2a28 1ad8')
    for va, op in [(0xC083FAE, 17), (0xC083FB8, 9), (0xC084038, 15), (0xC08407C, 22),
                   (0xC084084, 16), (0xC0840D0, 9), (0xC0840F2, 8), (0xC0840FA, 16),
                   (0xC084126, 15), (0xC08412E, 8)]:
        code(va, f'{op:02x}20')
        branch(va+2, 0xC0FA0AC)
    branch(0xC084030, 0xC077FD0)
    branch(0xC08411E, 0xC077FD0)
    code(0xC084034, '0128 25d8')
    code(0xC084122, '0128 e9d9')
    code(0xC083FC2, '002c f6d0 6378 062b f3d1 2078')
    branch(0xC083FCE, 0xC082538)
    code(0xC08253A, '030a')
    code(0xC08254C, '0627')
    code(0xC08255C, '8df8 0540 8df8 0470 019a')
    branch(0xC082566, 0xC0831F8)
    code(0xC08256C, '38b1 0020 9847')
    check(literal(0xC084072), 0x200D2EDD, 'saved slot')
    code(0xC084074, '9df8 0520 1a70')
    code(0xC083FDE, '9df8 0440 9df8 0600 8442 e4d0')
    code(0xC0840DA, '9df8 0440 9df8 0500 8442 f7d0')
    code(0xC08413E, '9df8 0400 9df8 0540 a042 06d0')
    for va in (0xC083FB4, 0xC08403E, 0xC0840D6):
        code(va, '02b0 10bd')
    for slot, sites in [
        (4, [0xC08404E, 0xC084064, 0xC084102, 0xC084114, 0xC084160,
             0xC084170, 0xC084186, 0xC084194]),
        (5, [0xC083FD4, 0xC084042, 0xC08410A, 0xC084134, 0xC084168, 0xC08417A]),
        (6, [0xC083FF6])]:
        for va in sites:
            code(va, f'9df8 {slot:02x}00')  # ldrb.w r0, [sp, #slot]
    for va in [0xC08404A, 0xC084154, 0xC084182]:
        code(va, '9df8 0540')
    code(0xC084060, '9df8 0640')
    for va in [0xC083FEE, 0xC084056, 0xC08406C, 0xC0840EA, 0xC08414E, 0xC084158, 0xC08418E]:
        code(va, '2046')  # mov r0, r4
    for dest, sites in [
        (0xC11F730, [0xC084058, 0xC08406E, 0xC08415A, 0xC084174, 0xC084190]),
        (0xC11F74C, [0xC084052, 0xC084068, 0xC08418A]),
        (0xC11F768, [0xC083FEA, 0xC084046, 0xC0840E6, 0xC084106, 0xC084164, 0xC08417E]),
        (0xC11F784, [0xC083FD8, 0xC083FF0, 0xC083FFA, 0xC0840EC, 0xC08410E,
                     0xC084118, 0xC084138, 0xC08414A, 0xC08416C, 0xC084198]),
        (0xC11F70C, [0xC084150])]:
        for va in sites:
            branch(va, dest)
    # Keys are branch destinations, values are analyst shorthand, not firmware strings.
    routes = {
        0xC083FAE: 'G17', 0xC083FB8: 'G9', 0xC083FC2: 'F', 0xC083FD4: 'P11B',
        0xC083FDE: 'AC?', 0xC083FF6: 'P11C', 0xC084030: 'R15', 0xC084038: 'G15',
        0xC08403E: '-', 0xC084042: 'P10B+AB', 0xC08404A: 'AB', 0xC084060: 'AC*',
        0xC08407C: 'G22', 0xC0840D0: 'G9', 0xC0840D6: '-', 0xC0840DA: 'AB?',
        0xC0840F2: 'G8', 0xC0840FA: 'G16', 0xC084102: 'P10A+P11B',
        0xC084114: 'P11A', 0xC08411E: 'R16', 0xC08412E: 'G8+P11B',
        0xC08413E: 'B*', 0xC084160: 'P10A+P11B+P7A', 0xC08417A: 'P10B+AB+P11A'}
    tables = [(0xC0840A0, 1, 43, 0xC0840D6), (0xC083F86, 1, 35, 0xC083FC2),
              (0xC084010, 5, 32, 0xC08403E)]
    seen = set()
    print('class A B C double hold triple')
    for n in range(45):
        targets = [jump(va, n-lo) if lo <= n <= hi else default
                   for va, lo, hi, default in tables]
        seen.update(targets)
        actions = [routes[t] for t in targets]
        if n in (1, 2):
            check(actions, ['G8', 'G9', '-'], 'incoming')
        if n in (3, 7):
            check(actions, ['G9', 'F', '-'], 'established')
        print(n, *tuples.get(n, ('----',)*3), *actions)
    check(seen, set(routes), 'distinct gesture destinations')
    print('OK: 43 non-default tuples, 106 TBB entries, 25 destinations; no target execution.')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: verify_call_gestures.py unpacked.bin')
    verify(Path(sys.argv[1]).read_bytes())
