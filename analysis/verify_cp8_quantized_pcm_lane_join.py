#!/usr/bin/env python3
"""Check the nominal CP8 lane count and width handoff from quantization to packing."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from verify_cp8_pcm_output_layout import DIGEST, VIEW, pack_model, require
from verify_cp8_quantized_overlap_replay import pcm_word

OPS = """
2047b8 mov r7, r3
2047fa bic r3, r7, #8
2047fe cmp r3, #0x10
20480e movs r1, #5
204810 mov r0, r5
204812 bl #0x208c70
20481c mov r4, r0
20490e rsb.w lr, r7, #0x1e
204914 subs r3, r7, #1
204916 lsl.w r3, r0, r3
20491a lsl.w r0, r0, lr
204922 str.w r0, [r4, #0x9b0]
204926 rsb.w r7, r7, #0x1f
204938 str.w r7, [r4, #0x9ac]
20493c str r0, [r4, #0x1c]
20493e str r3, [r4, #0x20]
204964 str r3, [r4, #0x24]
204a86 str r3, [sp, #0x30]
204a7e movs r1, #5
204a88 bl #0x208c70
204a92 mov fp, r0
204aa2 ldr r3, [r0, #0x38]
204aa4 cmp r3, r6
204aa6 beq #0x204ab6
2058d6 bl #0x2073a0
2058da ldr.w r3, [fp, #0x24]
2058fc ldr r3, [sp, #0x30]
2058fe add.w r1, r3, #0x10
205904 str r2, [r1, #-0x10]
2059c0 ldr r3, [sp, #0x30]
2059c2 add.w r3, r3, r7, lsl #2
2059c6 str r3, [sp, #0x30]
2059e4 ldr r1, [sp, #0x30]
2059e6 str r3, [r1]
205e0e mov r8, r1
205e80 mov r3, r8
205e84 mov r0, r7
205e8c bl #0x2047a8
205ea4 push {r4, lr}
205ea6 mov r4, r0
205eaa mov r0, r1
205eae movs r1, #5
205eb0 bl #0x208c70
205eb6 ldr r3, [r3, #0x24]
205eba str r3, [r4]
205f18 mov r8, r3
205f24 mov r6, r1
205f3a movs r1, #5
205f3c mov r0, r8
205f3e bl #0x208c70
205f44 mov r5, r3
205f78 ldr r5, [r5, #0x24]
205f94 mov sl, r8
205f9c lsls r3, r5, #2
205f9e mov r8, r6
205fa2 str r3, [sp, #0x14]
206044 mov r0, sl
2060a2 mov r3, r8
2060a6 bl #0x204a68
2060b6 ldr r3, [sp, #0x14]
2060b8 add r8, r3
206272 add r7, sp, #8
206276 ldr r1, [r4, #8]
20627a cmp r1, #0x20
20627c it eq
20627e movs r1, #0x18
206284 bl #0x205df4
2062d8 mov r0, r7
2062da ldr r1, [r4, #0x28]
2062dc bl #0x205ea4
206302 ldr r3, [sp, #8]
206308 str r6, [r4, #0x38]
20630a str r3, [r4, #0x30]
2065bc ldr.w sl, [r4, #0x38]
20660c ldr r3, [r4, #0x28]
20660e mov r1, sl
206612 bl #0x205f08
2066aa ldr r2, [r4, #0x30]
2066ac ldr r3, [r4, #0x14]
2066b4 mov r0, sl
2066b8 add.w lr, sp, #0x44
2066bc lsl.w ip, r2, #2
2066c4 str r0, [lr], #4
2066c8 add r0, ip
2066cc ldr r0, [r4, #8]
2066d6 beq.w #0x206b1a
206b3c lsls r3, r3, #8
206b7a strh r1, [r5], #2
206c22 lsls r3, r3, #8
206c2c lsls r3, r3, #8
208c70 ldr.w r0, [r0, r1, lsl #2]
208c74 bx lr
"""
A0 = (-1500000000, -1073741888, -16384, -65, -64, 63, 64, 16384, 1073741695, 1073741760, 1500000000)
B0 = (1500000000, 1073741760, 16384, 64, 63, -64, -65, -16384, -1073741888, -1500000000, 0)
SIG = {
    (16, 1): "3e6082f78e910cc1849b5414d680bd5bfcacc3a2845e12e68e5582f8a184b220",
    (16, 2): "8b3eb92e8fde1b45321a53032b7550c517b2a563a8a6406afb54c475cf580f4b",
    (24, 1): "6592bda3e8f889f63a2bf5af4b57cf773147d67a9c943c7a9c46ddf7b15ade94",
    (24, 2): "fe7ea91140f919c76d3d0dae8518d17f60a08dd11d7a0b413bb21069535c10e6",
    (32, 1): "37c39214a9ea32dc140a578eec7a3d3d9e033e3a9aa3efa1d086b6325d2e614c",
    (32, 2): "8c9df9c4845cb532a38ed0a4a191701d1b3cdfacee198121b69ffa0c792e6acf",
}


def verify_static(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        p, expected = line.split(" ", 1)
        pc = int(p, 16)
        off = pc - VIEW
        z = next(md.disasm(data[off:off+4], pc, count=1), None)
        require(z and f"{z.mnemonic} {z.op_str}" == expected, f"instruction {p}")


def reference(s, width):
    k = 1 << (31-width)
    require(-2**31 <= s+k//2 < 2**31, "synthetic input does not wrap at bias")
    q, remainder = divmod(s, k)
    q += remainder >= k//2
    cap = 1 << (width-1)
    return max(-cap, min(cap-1, q))


def verify_host():
    require((pcm_word(64, 16), pcm_word(64, 24), pcm_word(-65, 16), pcm_word(-65, 24)) ==
            (0, 1, 0, -1), "different rounding grids")
    require(tuple((pcm_word(s, 24)*256) & 0xFFFFFFFF for s in (1500000000, -1500000000)) ==
            (0x7FFFFF00, 0x80000000), "signed Q24 endpoints in 32-selector words")
    for n, changed in ((240, 419), (480, 830), (960, 1657)):
        a = tuple(A0[i] if i < len(A0) else (11710007*i+1201) % 3000000001-1500000000 for i in range(n))
        b = tuple(B0[i] if i < len(B0) else (59304013*i+72041) % 2800000001-1400000000 for i in range(n))
        for w in (16, 24, 32):
            B = 16 if w == 16 else 24
            H = "h" if w == 16 else "i"
            A = [pcm_word(x, B) for x in a]
            C = [pcm_word(x, B) for x in b]
            aa = [reference(x, B) for x in a]
            bb = [reference(x, B) for x in b]
            require((A,C) == (aa,bb), f"independent integer arithmetic {n}/{w}")
            if w == 32:
                aaa, bbb = [x*256 for x in aa], [x*256 for x in bb]
                require(all(s >> 8 == original and s % 256 == 0
                            for s, original in zip(aaa+bbb, aa+bb, strict=True)), "left-aligned Q24")
                wrong = [reference(x, 16)*65536 for x in a+b]
                require(sum(x != y for x,y in zip(wrong, aaa+bbb, strict=True)) == changed,
                        f"pre-quantizing to 16 bits changes width32 words, P={n}")
                aa,bb = aaa,bbb
            for lanes in (1, 2):
                out = pack_model(A if lanes == 1 else A+C, n, lanes, w, 1)
                o = aa if lanes == 1 else [v for p in zip(aa,bb,strict=True) for v in p]
                require(out == pack(f"<{n*lanes}{H}", *o), f"complete signed bytes {n}/{w}/{lanes}")
                require(unpack(f"<{n*lanes}{H}", out) == tuple(o), "count, order and width")
                if n == 240:
                    require(sha256(out).hexdigest() == SIG[w,lanes], f"host byte fingerprint {w}/{lanes}")
            plane = pack_model(A+C, n, 2, w, 0)
            require(plane == pack(f"<{2*n}{H}", *aa, *bb), f"separate plane stride {n}/{w}")
    print("Verified same-slot5 count and per-lane PCM destinations, with all three encodings.")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify_static(parser.parse_args().unpacked.read_bytes())
        verify_host()
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")


if __name__ == "__main__":
    main()
