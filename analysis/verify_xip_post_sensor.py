#!/usr/bin/env python3
"""Check bounded Opus data after sensor_hub in the unpacked 1.1.0.90 image."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH = 0x2C018000
XIP = 0x0C018000

# These digests pin raw arrays matched against the official Opus 1.3.1
# release, plus bounded local pointer records identified by static consumers.
# Image-only checks do not download or compile the reference archive.
SPANS = (
    (0x1FE230, 0x1FE364, "opus-fec-bandwidth-rate", "d7a0573703459ebadd583ce68aeb6875cc7a15abea2de80b469b1b27602ce9db"),
    (0x1FE364, 0x1FE40C, "opus-celt-band-index-tables", "cb4454d101fa86fc87822bd27d277d67152a78bae920432108c73c2ca6c50a9a"),
    (0x1FE420, 0x1FE440, "opus-celt-tf-select", "48ee0d538085266decef8c9256148450ecfd69f9902e972bf95cd28173ddbe92"),
    (0x1FE468, 0x1FE492, "opus-celt-intensity-hysteresis", "307be4c1d01ed3b9b21dc1d6c8099eb7735b234d3d6a30ec0b3082c85b39a7d3"),
    (0x1FE494, 0x1FE4BE, "opus-celt-intensity-thresholds", "fe258e3e5b1540cf3c00784262af00d78dc2f3d908aabc94c50718a7c66a7a7d"),
    (0x1FE4C0, 0x1FE540, "opus-celt-inverse-table", "22853ae05777b5b1bdb8509643d8564c4c8be849272dc3a36f15380d11e44384"),
    (0x1FE540, 0x1FE57C, "opus-celt-pvq-row-pointers", "0650b41c63d146602ed2def03ad9c34f16f1e49cdbe65574c90a27d1af3569fa"),
    (0x1FE57C, 0x1FF95C, "opus-celt-pvq-counts", "a708167506ee9b9ddff5e6a5b7867aac3812331cf40433cc92787496f36ab53a"),
    (0x1FF97C, 0x1FFCF6, "opus-celt-cache-and-fft60", "fe0677989769f84446a0f3251b18c8a610f4ab8e36b2b3096203106d75ac05d3"),
    (0x1FFCF8, 0x20046F, "opus-celt-fft120-240-480-and-band-alloc", "0d8b63bb7fd9a3632f84e830b3353fe194c884b48b250242542b9417bc15d104"),
    (0x200470, 0x201280, "opus-celt-mdct-twiddles", "cae22e5054755a1edf59db7f23d403252b13f581a9f3cd53d4d73e284c9418b9"),
    (0x201280, 0x2012E4, "opus-celt-mode", "781f103838b33943f017b5beb278d2515a14d73ae41fb4c5652032deaab6cce1"),
    (0x2012E4, 0x2013D4, "opus-celt-four-fft-states", "c39242af5cb55701017b9c31538abe1cb9ab259dcaf2c27fdef26d9317ca0e7b"),
    (0x2013D4, 0x201B54, "opus-celt-fft-twiddles", "5344c43715572e57ef0f0cf092890b7e8468add8b5ac02864f7a02308d771cb0"),
    (0x201B54, 0x201B7E, "opus-celt-logn", "f3a66823d7cb4bc6dd763320971cb4f640b827db206d7ffd64c9058edc3d6861"),
    (0x201B80, 0x201C9C, "opus-celt-bands-and-window", "07dfb94762efd318435d10e8c721536e9f5d6efbc8e423b9295d636a17269dff"),
    (0x201C9C, 0x201E2C, "opus-celt-pitch-and-energy-model", "6e6a224235be4ba9aedf21d1d7f74cc7ec2406bd9c04b1757102d62b0db46389"),
    (0x201E30, 0x201E59, "opus-celt-energy-coefficients", "99b0ff552fd53c592081c0ebfa1cefc4542c4b9ab1e81524b8da38793888c012"),
    (0x201E5C, 0x201E74, "opus-celt-fractional-log2", "003f97bbc6d0fdbe9807a0380621418b2323dcabc7ca5410dbffdbe94d69e1b8"),
    (0x201E8C, 0x201E96, "opus-silk-ordering10", "bf761fff4d386d368c9ec29069bd296b0fae55ece5205c0a76601e5178110ac1"),
    (0x201E98, 0x201EA8, "opus-silk-ordering16", "e94764ab54e9d5c2337081083435a11e38b014af12a571102f4792c27190cf0f"),
    (0x201EB4, 0x201F5F, "opus-silk-vad-and-target-rates-a", "1024f65c8aef1df04f1b50a52b4688f040593b23aa904af42dff0620cfb92131"),
    (0x201F60, 0x201FCB, "opus-silk-target-rates-nb", "516aea63d8f24757e4a17934bf1ea7242f08c9fb9e335e49b2f30785361a6752"),
    (0x201FCC, 0x20208B, "opus-silk-target-rates-wb", "0b0d25ef112cef5020a7535a35743a71601da341fd906d450c35e9d28c7bde91"),
    (0x20208C, 0x2020B8, "opus-silk-lag-tables-stage2", "95422098ecec2216a4c5418bf57767da8cac73e3f428a043ddd569b9a7fcaea4"),
    (0x2020C0, 0x202178, "opus-silk-lag-tables-stage3", "7a1c1cf759cbbe587cd273ff02b4fa38195ef454f116cd2589e5c4ca651676a7"),
    (0x202180, 0x20218F, "opus-silk-resampler-delay-dec", "deab912f6f886cc279ee6c561b67d32d5d5f08925714cf01f1819d02189e6224"),
    (0x202190, 0x20219F, "opus-silk-resampler-delay-enc", "3e087ba67d24c704b625d06e8cb59a0b77243d8a44dddeaa02708ccd4ea517ee"),
    (0x2021A0, 0x2022A2, "opus-silk-resampler-coefficients", "ad876e9fc20a4d9080524bf2a1f357608be3384bba4c72529008e6a45a6f6481"),
    (0x2022A4, 0x20244E, "opus-silk-fir-sigmoid-lsf", "9af3b67c2ea4faa9dc8a782ab5335a94fb34cfb6eeddeb44475e1816c275398a"),
    (0x202450, 0x202610, "opus-silk-ltp-gain-tables", "2a1332d5a75dcda84f74e80e3378a979522e77d37e4ea9010d890c59ce0910a0"),
    (0x202648, 0x202A1A, "opus-silk-nlsf-nbmb-vectors", "d8841b442c30438c530918be3345920fece770ec16942d57750fe3ec0951d78e"),
    (0x202A1C, 0x202BA2, "opus-silk-nlsf-nbmb-code-tables", "0487f508c127f34cab3193a96351d0fac70422d941bf6b16c17eb962d825311e"),
    (0x202BA4, 0x202BCC, "opus-silk-nlsf-nbmb-descriptor", "5603d09efe1f6de299622e500b378e585f97394a726f6b28eac04629280505c9"),
    (0x202BCC, 0x202DEA, "opus-silk-nlsf-wb-vectors", "86c87a2c46f3511be5e4e222de6ea7979f731619c99e2e1edfbcf46580d7a776"),
    (0x202DEC, 0x2033DE, "opus-silk-nlsf-wb-code-tables", "71a7d7f1a683c3d48802a85549e47ef4da3095a7eb4450ad582c2b898ff64071"),
    (0x2033E0, 0x203408, "opus-silk-nlsf-wb-descriptor", "f8ac516eb7ba33fdde7c31b0c28a11bff94764f670a6c0a323a4b542c1c21950"),
    (0x203408, 0x203431, "opus-silk-delta-gain-icdf", "789adc8ae11180a028c643acb0c1574c2940ba3007ffd390634a5559bc45e2bc"),
    (0x203434, 0x20344C, "opus-silk-gain-icdf", "cba7899f8ef1873dca7df2dd5796b747a73733391eba279f3359c56cee9c1a00"),
    (0x203484, 0x2034E8, "opus-silk-transition-lp", "b0a7a355e8f80c4e6e62725ff250c453f31b1268ee714d37a1dd75319ca8f30d"),
    (0x2034F0, 0x203509, "opus-silk-stereo-pred-joint", "52a2fed71a9feff75e920111e6b4ff3062e2b0deaa1aa27196c339241be4dd72"),
    (0x20350C, 0x20352C, "opus-silk-stereo-quant", "b5b9a7e7c7211682c0a22c18fe81ea7b257ab8044811fe83eeed6a0435fab53a"),
    (0x20354C, 0x203554, "opus-silk-uniform8-icdf", "c694d0f3c1f2048a0c444fd194d05c25f171b93380915016c90ee4fb66e1694e"),
    (0x203558, 0x20356F, "opus-silk-pitch-contours-10ms-nb", "3b0829e9a644a81c16f9245c06aa2b67a43cde520c7e79239e3a6e97c353f72a"),
    (0x203570, 0x203592, "opus-silk-pitch-contours", "0a5164b2ef17d74636fde2d0e997f70443bad032d00d148ed5cde1785e2ed241"),
    (0x203594, 0x2035A9, "opus-silk-pitch-delta", "d3d6800ce52346eae1d036fe16236bf31753bb0019e1070270602908d29c43ec"),
    (0x2035AC, 0x2035CC, "opus-silk-pitch-lag", "925c19506e3d070f12313eed713adf34e4dcfa87239c35171ccee8e45c52eefe"),
    (0x2035D0, 0x203672, "opus-silk-pulse-bits", "3a8a6e1a0a84328f4ad4494da1fd91bdc9054e59189c4224defa264cb01b26ca"),
    (0x203674, 0x20373A, "opus-silk-pulse-icdf-rate-levels", "637722cc2f78c7f9c0b2ade6073cc9e7da0e89aaded2e37a1691d2e7e26e3711"),
    (0x20373C, 0x20374E, "opus-silk-rate-level-icdf", "f4ae77a522aa3f076438030279b0234fa6cee216d7eb3e102fb47413dde16229"),
    (0x203750, 0x2039C1, "opus-silk-shell-tables", "ae0791b09bc9284aa727c19ffade007d650f75660e0360ef61f47aa37a5826b7"),
    (0x2039C4, 0x2039EE, "opus-silk-sign-icdf", "6d31b9449d93b405878fa12dd59f3d58325d6c024c6201e657dd9024d5c961dc"),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    prev = 0x1FE210
    total = 0
    for a, b, label, digest in SPANS:
        need(prev <= a < b <= 0x2064E4, f"bounds: {label}")
        need(sha256(d[a:b]).hexdigest() == digest, label)
        prev = b
        total += b-a
    need((len(SPANS), total) == (52, 22102), "range/byte count")

    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def ins(a, op, args=None):
        p = a-XIP
        i = next(md.disasm(d[p:p+4], a, count=1), None)
        need(i and i.mnemonic.split(".")[0] == op, f"{op} at {a:#x}")
        if isinstance(args, int):
            operand = i.operands[-1]
            need(operand.type == ARM_OP_IMM and operand.imm == args,
                 f"{op} {args:#x} at {a:#x}")
        elif args is not None:
            need(i.op_str == args, f"{op} {args} vs {i.op_str} at {a:#x}")
        return i

    for a, f in (
        (0x0C0B6302, 0x1FE2D8), (0x0C0B7B4C, 0x1FE258),
        (0x0C0B7B4E, 0x1FE278), (0x0C0B7DF2, 0x1FE298),
        (0x0C0B7DFA, 0x1FE2B8), (0x0C0B8C74, 0x1FE230),
        (0x0C0B9B52, 0x1FE364), (0x0C0B9D00, 0x1FE3DC),
        (0x0C0BA9C4, 0x1FE3EC), (0x0C0BAAC8, 0x1FE3FC),
        (0x0C0BDCB8, 0x1FE420), (0x0C0C02E2, 0x1FE4C0),
        (0x0C0C1C9A, 0x1FE468), (0x0C0C1C9C, 0x1FE494),
        (0x0C0C4688, 0x1FE540), (0x0C0C4740, 0x1FE540),
        (0x0C0C704E, 0x201280), (0x0C0C7058, 0x201280),
        (0x0C0C7B78, 0x201C9C), (0x0C0C83B2, 0x201CDC),
        (0x0C0C7E20, 0x201E30), (0x0C0C7E28, 0x201E38),
        (0x0C0C8A3C, 0x201E40), (0x0C0C8F88, 0x201E5C),
        (0x0C0CA300, 0x20234C), (0x0C0D2544, 0x202BA4),
        (0x0C0D2552, 0x2033E0), (0x0C0D67DA, 0x202234),
        (0x0C0D67FE, 0x2021A0), (0x0C0D424E, 0x20208C),
        (0x0C0D5D14, 0x2035D0), (0x0C0D5D6C, 0x203674),
        (0x0C0D75E4, 0x203918), (0x0C0D75F6, 0x203880),
        (0x0C0D760E, 0x2037E8), (0x0C0D7628, 0x203750),
    ):
        m = ins(a, "ldr").operands[1].mem
        need(m.base == ARM_REG_PC, f"literal load {a:#x}")
        p = ((a+4) & ~3) + m.disp - XIP
        need(unpack_from("<I", d, p)[0] == FLASH+f, f"table reference {a:#x}")

    for a, op, args in (
        (0x0C0B3FCE, "bl", 0x0C0B8F30),
        (0x0C0BDA12, "bl", 0x0C0C7018),
        (0x0C0BF2EE, "bl", 0x0C0C7018),
        (0x0C0BF31E, "str", "r7, [r4]"),
        (0x0C0C7018, "movw", 48000),
        (0x0C0C702C, "cmp", 960),
        (0x0C0C7034, "cmp", 960),
        (0x0C0C703C, "cmp", 960),
        (0x0C0C7044, "cmp", 960),
        (0x0C0C46AE, "ldr", "r7, [sl, r3, lsl #2]"),
        (0x0C0D255A, "str", "r3, [r4, #0x254]"),
        (0x0C0D67DC, "str", "r1, [r4, #0x128]"),
    ):
        ins(a, op, args)

    # Firmware-local mode record and all four relocated FFT descriptors.
    mode = unpack_from("<25I", d, 0x201280)
    need(mode[:4] == (48000, 120, 21, 21), "CELT mode dimensions")
    need(mode[6:16] == (FLASH+0x201B80, 3, 8, 120, 11, FLASH+0x200388,
                        FLASH+0x201B54, FLASH+0x201BAC, 1920, 3),
         "CELT mode configuration and nested MDCT")
    need(mode[16:25] == (FLASH+0x2012E4, FLASH+0x201320, FLASH+0x20135C,
                         FLASH+0x201398, FLASH+0x200470, 392,
                         FLASH+0x1FFC24, FLASH+0x1FF97C, FLASH+0x1FFB04),
         "CELT mode FFT, twiddle and cache pointers")
    for j, (n, f, shift) in enumerate(((480, 0x1FFFC8, -1), (240, 0x1FFDE8, 1),
                                       (120, 0x1FFCF8, 2), (60, 0x1FFBAC, 3))):
        state = unpack_from("<15I", d, 0x2012E4+60*j)
        need(state[:4] == (n, 17476, 8-j, shift & 0xFFFFFFFF), f"FFT state {n}")
        need(state[12:] == (FLASH+f, FLASH+0x2013D4, 0), f"FFT pointers {n}")
        need(sorted(unpack_from(f"<{n}h", d, f)) == list(range(n)), f"FFT permutation {n}")

    # Independent mathematical reconstruction of the stored CELT PVQ counts.
    row_offsets = (0, 176, 351, 525, 698, 870, 1041, 1131, 1178, 1207, 1226, 1240, 1248, 1254, 1257)
    need(unpack_from("<15I", d, 0x1FE540) == tuple(FLASH+0x1FE57C+4*r for r in row_offsets),
         "PVQ row pointers")
    counts = unpack_from("<1272I", d, 0x1FE57C)
    u = [[0]*177 for _ in range(15)]
    u[0][0] = 1
    for n in range(1, 15):
        for k in range(1, 177):
            u[n][k] = u[n-1][k] + u[n][k-1] + u[n-1][k-1]
    regenerated = []
    for n, base in enumerate(row_offsets):
        end = row_offsets[n+1] + n + 1 if n < 14 else 1272
        regenerated.extend(u[n][n:end-base])
    need(counts == tuple(regenerated), "1,272 PVQ counts")

    # SILK records connect ordinary runtime bandwidth classes to codebook bytes.
    for a, order, pointers in (
        (0x202BA4, 10, (0x2028C8, 0x202648, 0x202A1C, 0x202A08,
                       0x202AA4, 0x202A5C, 0x202B44, 0x202B8C)),
        (0x2033E0, 16, (0x202BCC, 0x202F74, 0x202DEC, 0x202DCC,
                       0x202E74, 0x202E2C, 0x203374, 0x2033BC)),
    ):
        need(unpack_from("<2H", d, a) == (32, order), "NLSF vector count/order")
        need(unpack_from("<8I", d, a+8) == tuple(FLASH+x for x in pointers), "NLSF pointers")
    print(f"OK: {len(SPANS)} Opus spans, {total} bytes, 1,272 PVQ counts, four FFT permutations and two SILK records")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    parser.add_argument("--ranges", action="store_true", help="print half-open annotation ranges")
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
        if args.ranges:
            for a, b, label, _ in SPANS:
                print(f"{a:#08x}\t{b:#08x}\t{label}")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
