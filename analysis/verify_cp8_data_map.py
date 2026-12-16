#!/usr/bin/env python3
"""Verify bounded ordinary A2DP LHDC v5 data in the unpacked 1.1.0.90 image."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH, XIP = 0x2C018000, 0x0C018000
TEXT_EXEC, TEXT, TEXT_END = 0x00200B80, 0x039888, 0x042168
DATA_RAM, DATA, DATA_END = 0x20010300, 0x05A4CC, 0x05BC60
DOC = "cp8-data-map.md"

STRINGS = (
    (0x05A4D0, 0x00200C8C, "cp8-cp-decode-name", b"a2dp_cp_lhdcv5_cp_decode"),
    (0x05A5C4, 0x00201320, "cp8-a2dp-init-name", b"a2dp_audio_lhdcv5_init"),
    (0x05A600, 0x002013F0, "cp8-discard-name", b"a2dp_audio_lhdcv5_discards_samples"),
    (0x05A9AC, 0x0020619C, "cp8-lhdc5-build", b"BES-LHDC-5.2.0_231221_115112"),
    (0x05AB9C, 0x00206312, "cp8-init-format-log", b"[LHDC]%s: Init Type: LHDC V5, sample rate:%d, bits per sample:%d, block size:%d"),
    (0x05ABEC, 0x00206336, "cp8-init-length-log", b"[LHDC]%s: Init Type: LHDC V5, input data len:%d"),
    (0x05AE90, 0x00206E30, "cp8-channel-change-log", b"[LHDC]%s: Channel config changed(%d -> %d)"),
    (0x05AEE8, 0x00206F0C, "cp8-get-memory-name", b"lhdcv5_util_dec_get_mem_req"),
    (0x05AF04, 0x00206E2E, "cp8-channel-select-name", b"lhdcv5_util_dec_channel_selsect"),
    (0x05AF48, 0x00206CD4, "cp8-get-samples-name", b"lhdcv5_util_dec_get_sample_size"),
    (0x05AF68, 0x0020662E, "cp8-utility-process-name", b"lhdcv5_util_dec_process"),
    (0x05AF80, 0x0020631C, "cp8-utility-init-name", b"lhdcv5_util_init_decoder"),
)

TABLES = (
    (0x05A6BC, 0x05A6C0, "cp8-channel-selector-map", "6b0271f8cc97121c9e25e8c731f47c941b487c583f5fe15498a4c6f1994af299"),
    (0x05A6C0, 0x05A6D8, "cp8-transform-permutation120", "cad67ea7371365eb45f99c64ffe270abd1a00dd0e780e91212b4a38e992a0445"),
    (0x05A6D8, 0x05A708, "cp8-transform-permutation240", "edc0b3be36656509bf0f7807db7c3a971aaa5d590557668d9818e2961448e5f0"),
    (0x05A708, 0x05A768, "cp8-transform-permutation480", "59efb7f14bc530238068d8c1e35a9c46b0c7a6cd8c01a6d45606e1e96ae9bce5"),
    (0x05A768, 0x05A868, "cp8-adaptive-step64", "2a780f8ceaf6bd73ea1e1acf52c7603a5ec329d1210ba9ea5d420e6bf86423a1"),
    (0x05A868, 0x05A968, "cp8-byte-integer-log2", "07db995e8ed2cfb0ab71eba69f3a3ec07d5c6ac10c0c64f33e94ed2949b348aa"),
    (0x05A968, 0x05A978, "cp8-decoder-internal-order", "a48ccb2971025cd8ced2825e7c855781e2d700e705e4902136ee554935910327"),
    (0x05A978, 0x05A988, "cp8-workspace-record-order", "2b8bcea843e5f6b827fac931f2d34258055fcdd0878a55d294118919ae7259ba"),
    (0x05AFC4, 0x05B00C, "cp8-layout-pointer-triplets", "5b83ee59979850a322de82309d1711074514cfdb0aea2f5e369b062c8a60f392"),
    (0x05B00C, 0x05B024, "cp8-init-small-record-pair", "b952f8179ce8fb081b8fe5eae92f268ea41778a94747f1e607f9e27dcc8d7938"),
    (0x05B024, 0x05B0E4, "cp8-layout-32byte-records", "cfe360efe96a895aafd8f1bd5957bf24a6c89a55e1d37ea1cdb58cf83bf789a7"),
    (0x05B0E4, 0x05B414, "cp8-layout-136byte-records-a", "79c8f2419317e9559937f7430c151d1d7d7e19f762f3da4ff05753b003af53b0"),
    (0x05B414, 0x05B744, "cp8-layout-136byte-records-b", "68ab876b1f4e46b8958d0b12d77fb191c1d12eed4f750b30249bcdf3eab0ed99"),
    (0x05B744, 0x05B9C4, "cp8-decoder-scaling160", "46671e124643d761c35ef6f2ffc2b808abc922f3b141d7f5316fd0709c5b13ea"),
    (0x05B9C8, 0x05BA58, "cp8-normalized-size-thresholds", "5756dca31355be1fc06e1589d0bd8119fba37d1d7d12d369056f77996e91072f"),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def annotations():
    return sorted([(a,b,k,DOC) for a,b,k,_ in TABLES] +
                  [(p,p+len(s)+1,k,DOC) for p,_,k,s in STRINGS] +
                  [(0x05A636,0x05A638,"cp8-a2dp-queue-check-default",DOC)])


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    directory = unpack_from("<52I",d,0x1C1414)
    need(tuple(directory[i]-FLASH for i in (8,21,34,47)) == (DATA,DATA_END,TEXT,TEXT_END), "slot 8 placement")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        if TEXT_EXEC <= addr < TEXT_EXEC + TEXT_END-TEXT:
            return TEXT+addr-TEXT_EXEC
        if addr >= XIP:
            return addr-XIP
        raise ValueError(f"outside scoped instruction views: {addr:#x}")

    def ins(a, op, args=None):
        p = off(a)
        i = next(md.disasm(d[p:p+4],a,count=1),None)
        need(i and i.mnemonic.split(".")[0] == op,f"{op} at {a:#x}")
        if isinstance(args,int):
            o = i.operands[-1]
            need(o.type == ARM_OP_IMM and o.imm == args,f"immediate {args:#x} at {a:#x}")
        elif args is not None:
            need(i.op_str == args,f"{a:#x}: {i.op_str} != {args}")
        return i

    def lit(a, expected, op="ldr"):
        o = ins(a,op).operands[-1]
        need(o.type == ARM_OP_MEM and o.mem.base == ARM_REG_PC,f"PC-relative load at {a:#x}")
        p = off(((a+4)&~3)+o.mem.disp)
        need(unpack_from("<I",d,p)[0] == expected,f"literal at {a:#x}")

    for a,b,label,digest in TABLES:
        need(sha256(d[a:b]).hexdigest() == digest,label)
    for p,a,label,value in STRINGS:
        need(d.startswith(value+b"\0",p),label)
        lit(a,DATA_RAM+p-DATA)
    for a,p in ((0x00201258,0x05A636),(0x00201554,0x05A636),(0x002010CE,0x05A6BC),(0x002012EA,0x05A6BC),
                (0x002025B6,0x05A6BF),(0x002025F4,0x05A6D7),(0x00201964,0x05A6D7),(0x00201994,0x05A707),
                (0x00203084,0x05A707),(0x002030CC,0x05A767),(0x00204524,0x05A768),(0x00204972,0x05A868),
                (0x00204A32,0x05A868),(0x00204A44,0x05A868),(0x002050EA,0x05A868),
                (0x00205FDE,0x05A968),(0x00204020,0x05A978),(0x0020416E,0x05A978),
                (0x00207FAA,0x05AFC4),(0x00207FE2,0x05AFD0),(0x00207FCA,0x05AFDC),
                (0x00207FD6,0x05AFE8),(0x00207FEE,0x05AFF4),(0x00207FC2,0x05B000),
                (0x00207F66,0x05B00C),(0x00207F5A,0x05B018),
                (0x00207F74,0x05B744),(0x00207F7C,0x05B9C8)):
        lit(a,DATA_RAM+p-DATA)
    for a,op,args in (
        (0x00201148,"bl",0x0020619C),(0x0020619E,"bx","lr"),
        (0x0020125E,"movs",120),(0x00201260,"movs",200),(0x0020126C,"strh","r3, [r7]"),
        (0x00201550,"bl",0x00209330),(0x00201558,"ldrh","r3, [r3]"),(0x0020155A,"cmp","r0, r3"),
        (0x002010C8,"cmp",3),(0x002010D2,"ldrb","r1, [r2, r0]"),(0x002010D6,"bl",0x00206DE4),
        (0x002012E6,"cmp",3),(0x002012F0,"ldrb","r1, [r2, r3]"),(0x002012F2,"bl",0x00206DE4),
        (0x00201948,"cmp",240),(0x00201950,"cmp",480),(0x00201958,"cmp",120),
        (0x0020199E,"ldrb","r1, [r3, #1]!"),(0x002019AA,"add","r1, r2, r1, lsl #3"),
        (0x00202606,"ldrb","r1, [r2, #1]!"),(0x00202614,"add","r1, r2, r1, lsl #3"),
        (0x002030DE,"ldrb","r1, [r2, #1]!"),(0x002030EC,"add","r1, r2, r1, lsl #3"),
        (0x00207610,"bl",0x00203D50),(0x00203D52,"b",0x00201940),
        (0x002060A6,"bl",0x00204A68),(0x00204CE0,"bl",0x002044F8),
        (0x0020452E,"ldr","r7, [sl, r2, lsl #2]"),(0x0020453A,"add","r4, r7"),
        (0x0020455E,"ldr","r7, [sl, r2, lsl #2]"),(0x002045F8,"cmp",63),
        (0x00204A34,"ldrb","r3, [r2, r3]"),(0x00204974,"lsrs",8),(0x00204978,"adds",9),
        (0x00204A46,"lsrs",16),(0x00204A4A,"adds",17),
        (0x00205FE0,"and",1),(0x00205FE4,"add","r2, r1, r3, lsl #3"),(0x00204048,"eor",1),
        (0x00204192,"eor",1),(0x00203D86,"bl",0x00207F84),(0x00203FA4,"ldrb","r3, [r0, #0x1f]"),
        (0x00203FCC,"movs",1),(0x00203FD2,"bl",0x00207F84),(0x00204118,"movs",136),
        (0x00204124,"movs",2),(0x0020412A,"bl",0x00207F84),(0x00204260,"movs",136),
        (0x00204426,"bl",0x00203D58),(0x00204430,"bl",0x00207F58),(0x00204438,"bl",0x00207F58),
        (0x00204468,"ldr","r2, [r7, #8]"),(0x00204474,"ldr","r2, [r0, #8]"),
        (0x0020447E,"bl",0x00207F74),(0x00204484,"addw",0x9C8),(0x0020448A,"add",640),
        (0x0020448E,"ldr","r3, [r2, #4]!"),(0x00204498,"str","r3, [ip, #4]!"),
        (0x00205852,"addw",0x9CC),(0x00205858,"bl",0x00204628),(0x0020466C,"asrs",4),
        (0x00204672,"vldr","s15, [r3]"),(0x0020467A,"vmul",None),
        (0x00204996,"bl",0x00204294),(0x00204AAA,"bl",0x00204294),
        (0x002042C0,"bl",0x00207F7C),(0x002042C4,"movs",100),(0x002042CA,"sdiv","r3, r3, r6"),
        (0x0020436E,"ldr","r1, [r0, #0x80]"),(0x0020437A,"add",0x88),
        (0x0020437E,"ldr","r3, [r2, #4]"),(0x00204382,"mul","r3, r6, r3"),
    ):
        ins(a,op,args)
    lit(0x0020464A,0x35800000,"vldr")
    lit(0x00209332,0x0C101399)
    need(unpack_from("<H",d,0x05A636)[0] == 200 and d[0x05A6BC:0x05A6C0] == bytes((0,0,1,2)),"MCU defaults")
    for p,n,order in ((0x05A6C0,24,(0,4)),(0x05A6D8,48,(0,4,8,12)),(0x05A708,96,(0,16,4,20,8,24,12,28))):
        expected = bytes(i+j+k*(n//3) for i in range(4) for j in order for k in range(3))
        need(d[p:p+n] == expected and set(expected) == set(range(n)),f"DSP permutation of {n}")
    table = unpack_from("<64I",d,0x05A768)
    need(table[0] == 6 and table[-1] == 4096 and all(a<b for a,b in zip(table,table[1:])),"step range")
    need(d[0x05A868:0x05A968] == bytes(max(0,x.bit_length()-1) for x in range(256)),"integer-log2 formula")
    for p in (0x05A968,0x05A970,0x05A978,0x05A980):
        need(set(d[p:p+8]) == set(range(8)),f"eight-position row {p:#x}")
    # The getter row order is 240, 480, 481, 482, 960, 1920, not physical order.
    triples = ((0x05B044,0x05B49C,0x05B16C),(0x05B084,0x05B5AC,0x05B27C),
               (0x05B064,0x05B524,0x05B1F4),(0x05B0A4,0x05B634,0x05B304),
               (0x05B0C4,0x05B6BC,0x05B38C),(0x05B024,0x05B414,0x05B0E4))
    for j,triple in enumerate(triples):
        need(unpack_from("<3I",d,0x05AFC4+12*j) == tuple(DATA_RAM+x-DATA for x in triple),f"DSP pointer row {j}")
    for col,start,step,end in ((0,0x05B024,32,0x05B0E4),(2,0x05B0E4,136,0x05B414),(1,0x05B414,136,0x05B744)):
        need(sorted(row[col] for row in triples) == list(range(start,end,step)) and start+6*step==end,"record coverage")
    values = unpack_from("<36I",d,0x05B9C8)
    need(values[::2] == (50,60,68,72,76,80,84,88,92,96,100,120,140,160,180,200,220,1000),"threshold columns")
    need(values[1::2] == (120,120,120,140,160,400,400,400,480,480,480,480,480,600,840,840,960,1920),"cap columns")
    spans = annotations()
    known = ((0x05A64C,0x05A652),(0x05A674,0x05A6BC))
    need(len(spans)==28 and all(DATA <= a < b <= DATA_END for a,b,_,_ in spans) and
         all(x[1] <= y[0] for x,y in zip(spans,spans[1:])) and
         all(all(b<=x or a>=y for x,y in known) for a,b,_,_ in spans),"manifest and pre-existing ranges")
    return len(spans),sum(b-a for a,b,_,_ in spans)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("image",type=Path)
    ap.add_argument("--ranges",action="store_true",help="print verified half-open annotations")
    args = ap.parse_args()
    try:
        count,size = verify(args.image.read_bytes())
    except (OSError,ValueError) as e:
        ap.exit(2,f"{e}\n")
    if args.ranges:
        for a,b,label,doc in annotations():
            print(f"0x{a:06x}\t0x{b:06x}\t{label}\t{doc}")
    else:
        print(f"OK: {count} CP8 data spans, {size} bytes, nominal decoder consumers")


if __name__ == "__main__":
    main()
