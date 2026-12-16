#!/usr/bin/env python3
"""Verify normal voice PCM format and bounded ECNS presets in Main RAM1."""
import argparse
from hashlib import sha256
from itertools import pairwise
from pathlib import Path
from struct import unpack_from

from byte_index import ANNOTATIONS, OPAQUE_ANNOTATIONS
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST, inventory

XIP, FIRST, LAST, LOAD, ISA = 0x0C018000, 0x0020B0, 0x00B5A8, 0x200B0200, 0x002B0200
INIT, INIT_LOAD = 0x23E104, 0x200C8180
ROOTS = (0x200B3010, 0x200B3014)
FORMAT = b"elevoc audio format initial ok!\n<pcm_fmt =0x%2x, sample_rate = %d, frame_len_ms =%d, near_chan = %d, far_chan = %d, out_chan = %d>\n"
# Sized descriptors. Only the directly consumed CP parameter fields are typed.
ROWS = (
    (0x020000, 0x00A120, 0x018, 0x206E90, 0x2C21ECB4, 0x0C106925),
    (0x010C00, 0x00A3B8, 0x014, 0x206E48, 0x2C21ECCC, 0x0C1075D9),
    (0x031100, 0x00A08C, 0x064, 0x206D0C, 0x2001E0CC, 0x002056F1),
    (0x042200, 0x00A3CC, 0x0D0, 0x206D24, 0x2001E410, 0x002071C5),
    (0x010B00, 0x00A138, 0x238, 0x206ED8, 0x2C21ECC0, 0x0C107155),
    (0x010800, 0x00A0F0, 0x030, 0x206EF0, 0x2C21EB40, 0x0C105109),
)
PROFILES = (
    (0x00A140, ((0,-10,150,1.0),(0,-8,600,1.2),(1,-4,750,1.2),(0,-4,2400,2.5),
                (0,4,3000,2.5),(0,3,3800,3.0),(2,-8,5500,1.2))),
    (0x00A1CC, ((1,-8,650,1.2),(1,-8,850,1.2),(0,-6,1850,3.0),
                (0,-6,2400,3.0),(0,3,3500,2.5),(2,-8,5500,1.2))),
    (0x00A258, ((1,-8,500,1.2),(0,-8,150,1.0),(0,-8,250,1.2),(0,6,2200,1.5),
                (0,5,900,2.0),(0,-5,3800,3.0),(2,-8,5800,1.2))),
    (0x00A2E4, ((0,-8,150,1.0),(0,-5,600,1.2),(0,-3,2000,2.0),
                (0,3,4000,2.0),(0,-6,5500,4.0),(2,-8,5800,1.2))),
)
OPAQUE = {
    "ram1-voice-dsp-beamformer-param-residue-a",
    "ram1-voice-dsp-beamformer-param-residue-b",
    "ram1-voice-dsp-beamformer-param-residue-c",
    "ram1-voice-dsp-beamformer-param-residue-d",
    "ram1-voice-dsp-noise-suppression-param-residue-a",
    "ram1-voice-dsp-noise-suppression-param-residue-b",
    "ram1-voice-dsp-noise-suppression-param-residue-c",
}
DATA = tuple(sorted((
    (0x004CBC, 0x004CC4, "ram1-voice-dsp-frame-division-and-log-literals"),
    (0x00983C, 0x009840, "ram1-voice-dsp-plugin-resolver-veneer-literal"),
    (0x009B50, 0x009B50+len(FORMAT)+1, "ram1-voice-dsp-pcm-format-message"),
    (0x00A08C, 0x00A090, "ram1-beamformer-stock-enable-word"),
    (0x00A090, 0x00A09C, "ram1-voice-dsp-beamformer-param-residue-a"),
    (0x00A09C, 0x00A0A0, "ram1-beamformer-stock-threshold-level"),
    (0x00A0A0, 0x00A0B0, "ram1-voice-dsp-beamformer-param-residue-b"),
    (0x00A0B0, 0x00A0B4, "ram1-beamformer-stock-spectral-retention"),
    (0x00A0B4, 0x00A0E0, "ram1-voice-dsp-beamformer-param-residue-c"),
    (0x00A0E0, 0x00A0E8, "ram1-beamformer-stock-phase-scale-angle"),
    (0x00A0E8, 0x00A0F0, "ram1-voice-dsp-beamformer-param-residue-d"),
    (0x00A0F0, 0x00A120, "ram1-voice-dsp-drc-params"),
    (0x00A120, 0x00A138, "ram1-voice-dsp-lec-params"),
    (0x00A138, 0x00A140, "ram1-voice-dsp-multi-eq-enable-mix-pair"),
    *((p,p+12+16*len(rows),f"ram1-voice-dsp-multi-eq-profile-{i}")
      for i,(p,rows) in enumerate(PROFILES)),
    (0x00A370, 0x00A3B8, "ram1-voice-dsp-six-parameter-dispatch-rows"),
    (0x00A3B8, 0x00A3CC, "ram1-voice-dsp-scene-params"),
    (0x00A3CC, 0x00A430, "ram1-voice-dsp-noise-suppression-param-residue-a"),
    (0x00A430, 0x00A434, "ram1-cp0-postfilter-stock-local-gate"),
    (0x00A434, 0x00A444, "ram1-cp0-postfilter-stock-setup-gain-vector"),
    (0x00A444, 0x00A44C, "ram1-voice-dsp-noise-suppression-param-residue-b"),
    (0x00A44C, 0x00A45C, "ram1-cp0-postfilter-stock-cap-inputs"),
    (0x00A45C, 0x00A46C, "ram1-cp0-postfilter-stock-numerator-inputs"),
    (0x00A46C, 0x00A478, "ram1-cp0-postfilter-stock-band-centers"),
    (0x00A478, 0x00A484, "ram1-cp0-postfilter-stock-band-widths"),
    (0x00A484, 0x00A49C, "ram1-voice-dsp-noise-suppression-param-residue-c"),
    (0x00A4DC, 0x00A4E4, "ram1-voice-dsp-parameter-table-header"),
)))


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unrecognized unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def equal(got, expected, what):
        if got != expected:
            raise ValueError(f"{what}: {got!r} != {expected!r}")

    def phys(v):
        if v >= XIP:
            return v-XIP
        if ISA <= v < ISA+LAST-FIRST:
            return FIRST+v-ISA
        if 0x00200B80 <= v < 0x00200B80+(0x02B3B8-0x01DCA8):
            return 0x01DCA8+v-0x00200B80
        raise ValueError(f"unmapped witness {v:#x}")

    def at(v):
        p = phys(v)
        i = next(md.disasm(image[p:p+4], v, count=1), None)
        if i is None:
            raise ValueError(f"cannot decode {v:#x}")
        return i

    def instruction(v, mnemonic, operands):
        i = at(v)
        equal((i.mnemonic if "." in mnemonic else i.mnemonic.split(".")[0], i.op_str), (mnemonic, operands), f"Thumb {v:#x}")

    def const(p, fmt="I"):
        return unpack_from("<"+fmt, image, p)

    def literal(v, p, value):
        i = at(v)
        o = i.operands[-1]
        equal((i.mnemonic.split(".")[0], o.type, o.mem.base), ("ldr", ARM_OP_MEM, ARM_REG_PC), "PC literal")
        equal(phys(((v+4)&~3)+o.mem.disp), p, f"literal location at {v:#x}")
        equal(const(p)[0], value, f"literal value at {v:#x}")

    def bl(v, target):
        instruction(v, "bl", f"#{target:#x}")

    def veneer(v, target):
        literal(v+2, phys(v+12), target+1)
        instruction(v+4, "mov", "ip, r0")
        instruction(v+8, "bx", "ip")

    equal(next(row for row in inventory(image) if row[2] == "Main RAM1"),
          (FIRST, LAST, "Main RAM1", LOAD), "RAM1 mapping")
    equal(all(FIRST<=a<b<=LAST for a,b,_ in DATA), True, "RAM1 span bounds")
    equal(all(prev[1]<=nxt[0] for prev,nxt in pairwise(DATA)), True, "disjoint spans")

    # Both original CP preset intervals are still complete and counted once.
    for left, right, known in ((0x00A08C, 0x00A0F0, 20), (0x00A3CC, 0x00A49C, 76)):
        part = [(a,b,n) for a,b,n in DATA if left<=a<b<=right]
        equal((part[0][0],part[-1][1]), (left,right), "preset boundaries")
        equal(sum(b-a for a,b,_ in part), right-left, "no preset gaps")
        equal(sum(b-a for a,b,n in part if n not in OPAQUE), known, "typed fields")
        equal([(a,b,n) for a,b,n,_ in ANNOTATIONS if a<right and b>left],
              part, "byte-index partition")
        for _,_,name in part:
            equal(name in OPAQUE_ANNOTATIONS, name in OPAQUE, "preset evidence class")

    # PCM descriptor resolution and population, through named ordinary voice init.
    for a,b in ((0x0C1A97E4,0x0C0FFE88),(0x0C1A95F0,0x0C0FFE88),
                (0x0C0FFF6A,0x0C1002B8),(0x0C1003AC,0x0C1B5B80),
                (0x002B2E6A,0x002B7980),(0x002B2E8E,0x002B2C58)):
        bl(a,b)
    veneer(0x0C1B5B80, 0x002B2E60)
    veneer(0x002B7980, 0x0C104FE8)
    literal(0x0C104FFC, 0x0ED00C, 0x2C21E5D4)
    vtable, config = const(0x2065D4, "2I")
    equal((vtable,config),(0x200CCE04,0x200CC5B8),"plugin descriptor pair")
    equal(const(INIT+vtable-INIT_LOAD)[0],0x0020771D,"actual plugin initializer")
    p = INIT+config-INIT_LOAD
    equal(const(p+0x0C,"IHH4B"),(16000,0x100,0x200,4,1,1,16),"initial PCM config words")
    literal(0x0C0FFEA6, 0x0E80C8, 0x200FE308)
    literal(0x0C0FFEC4, 0x0E80CC, 0x200FE304)
    literal(0x002B2CD4, 0x004CBC, 0x10624DD3)
    literal(0x002B2CF6, 0x004CC0, 0x200B7CA0)
    equal(image[0x009B50:0x009B50+len(FORMAT)+1], FORMAT+b"\0", "format log including NUL")
    for v,m,o in (
        (0x0C1A97DA,"mov","r1, #0x3e80"),(0x0C1A95EA,"mov","r2, #0x3e80"),
        (0x0C1A95EE,"mov","r1, r2"),(0x0C0FFEAC,"str","r1, [r4]"),
        (0x0C0FFF64,"ldr","r1, [r5]"),(0x0C0FFF66,"ldr","r0, [r4]"),
        (0x0C1002BC,"mov","r4, r0"),(0x0C1003AA,"mov","r0, r4"),
        (0x002B2E74,"movs","r6, #4"),(0x002B2E84,"movs","r3, #0xf"),
        (0x002B2E86,"mov","r2, r5"),(0x002B2E8C,"str","r6, [sp]"),
        (0x002B2CA8,"ldrd","sl, r5, [r5]"),(0x002B2CCA,"strb","r7, [r5, #0x17]"),
        (0x002B2CCC,"strb","r3, [r5, #0x14]"),(0x002B2CD0,"mul","r1, r3, fp"),
        (0x002B2CD8,"umull","r7, r1, r7, r1"),(0x002B2CDE,"lsrs","r1, r1, #6"),
        (0x002B2CE0,"strh","r1, [r5, #0x10]"),(0x002B2CE2,"str","fp, [r5, #0xc]"),
        (0x002B2CE6,"ldrh","r1, [r5, #0x12]"),(0x002B2CDC,"ldrb","r7, [r5, #0x16]"),
        (0x002B2CEA,"ldrb","r7, [r5, #0x15]"),(0x002B2D28,"blx","r3"),
        (0x0020773A,"ldr","r5, [r4, #0xc]"),(0x0020773C,"cmp","r5, #0x3e80"),
        (0x00207742,"cmp","r5, #0x1f40"),(0x0020774A,"ldrh","r1, [r4, #0x12]"),
        (0x0020774C,"cmp","r1, #0x200"),(0x00207754,"ldrb","r1, [r4, #0x14]"),
        (0x00207756,"cmp","r1, #4"),
    ):
        instruction(v,m,o)
    equal((16000*15*0x10624DD3)>>38,240,"nominal samples per channel")

    literal(0x002B2E98, 0x004E18, 0x200B862C)
    equal(const(0x00A4DC,"2I"),(6,0x200B84C0),"normal preset table header")
    for v,m,o in (
        (0x002B2EA4,"ldr","r3, [r8]"),(0x002B2EB4,"ldr","r1, [r8, #4]"),
        (0x002B2EC0,"ldr","r7, [r1, r4]"),(0x002B2EC2,"ldrd","r3, r6, [r3, #4]"),
        (0x002B2ED4,"ldr","sl, [r2, #0x10]"),(0x002B2EDC,"adds","r4, #0xc"),
        (0x002B2EDE,"blx","sl"),(0x002B2EF4,"cmp","r3, r5"),
    ):
        instruction(v,m,o)
    for i,(mid,p,size,reg,entry,callback) in enumerate(ROWS):
        equal(const(0x00A370+12*i,"3I"),(LOAD+p-FIRST,size,mid),"actual descriptor tuple")
        equal(const(reg,"2I"),(entry,mid),"matching module descriptor")
        vp = entry-0x2C018000 if entry >= 0x2C018000 else (0x042180+entry-0x20010300)
        equal(const(vp+8)[0],callback,"ordinary parameter setter slot")

    # A LEC record, scene record, and known DRC record are all directly sized
    # by setters. The two CP parameter spans are partitioned above.
    instruction(0x0C106924,"cmp","r2, #0x18")
    instruction(0x0C106932,"vldr","s15, [r1, #0xc]")
    instruction(0x0C106976,"vldr","s2, [r4, #0x10]")
    instruction(0x0C10697A,"vldr","s0, [r4, #0x14]")
    instruction(0x0C1075D8,"cmp","r2, #0x14")
    instruction(0x0C1075E2,"ldr","r0, [r0, #8]")
    bl(0x0C1075E4,0x0C1B6510)
    bl(0x0C1075F4,0x0C1B6530)
    veneer(0x0C1B6510,0x002B3014)
    veneer(0x0C1B6530,0x002B3010)
    instruction(0x002B3014,"b","#0x2b0298")
    instruction(0x002B3010,"b","#0x2b028c")
    instruction(0x0C10510E,"cmp","r2, #0x30")
    bl(0x0C105120,0x0C10544C)
    equal(const(0x00A3B8,"IIfIf"),(1,66,800.0,132,8.0),"scene record, field roles unassigned")
    equal(tuple(round(x,3) for x in const(0x00A120,"I5f")),
          (1,0.985,0.985,-60.0,0.95,2.0),"LEC record")
    equal(const(0x00A0F0,"IffIIffIIffI"),(1,-13.0,12.0,2,100,-120.0,0.25,10,100,10.0,0.0,0),"DRC record")

    instruction(0x0C107164,"cmp","r6, #0x238")
    equal(const(0x00A138,"2I"),(1,1),"global multi-EQ enable and mix")
    for v,k in ((0x0C1071A2,8),(0x0C1071B4,0x94),(0x0C1071C6,0x120),(0x0C1071D8,0x1AC)):
        instruction(v,"add",f"r2, r5, #{k if k<10 else hex(k)}")
        bl(v+4,0x0C106484)
    for v,m,o in (
        (0x0C10649A,"ldr","r3, [r2]"),(0x0C1064A6,"ldr","r1, [r2, #8]"),
        (0x0C1064BE,"vldr","s15, [sb, #4]"),(0x0C1064C2,"vcvt.f32.s32","s15, s15"),
        (0x0C1064CE,"vdiv","s0, s0, s14"),(0x0C10653A,"adds","r4, #0x10"),
        (0x0C10655E,"cmp","r3, r6"),(0x0C106566,"vldr","s15, [r4, #0x14]"),
        (0x0C10656A,"ldr","r0, [r4, #0xc]"),(0x0C10656C,"vldr","s3, [r4, #0x18]"),
        (0x0C106570,"vcvt.f32.s32","s2, s15"),(0x0C10657C,"vcvt.f32.s32","s1, s15"),
        (0x0C106574,"vldr","s15, [r4, #0x10]"),
        (0x0C106DD8,"ldr","r1, [r1]"),(0x0C106DDA,"ldr","r0, [r0, #0x24]"),
        (0x0C106DEC,"ldr","r0, [r0, #0x20]"),(0x0C106DF6,"ldr","r0, [r0, #0x1c]"),
        (0x0C106E52,"ldr","r0, [r4, #0x18]"),(0x0C106E40,"vstr","s15, [r4, #0x38]"),
        (0x0C106EA0,"vsub","s12, s13, s16"),(0x0C106EAC,"vfma","s15, s14, s16"),
    ):
        instruction(v,m,o)
    bl(0x0C106582,0x0C105DEC)
    for i,label in enumerate((b"PEAK",b"LOWSHELF",b"HIGHSHELF")):
        (ptr,) = const(0x206B58+i*4)
        equal(image.startswith(b"ELE_IIR_EQ_"+label+b"\0",ptr-0x2C018000),True,"EQ type diagnostic")
    for p, rows in PROFILES:
        equal(const(p,"Iii"),(1,8,len(rows)),"profile enable, signed scale, section count")
        for j,wanted in enumerate(rows):
            t,g,f,q = const(p+12+16*j,"Iiif")
            equal((t,g,f,round(q,3)),wanted,f"section {j} at {p:#x}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, StopIteration) as error:
        parser.error(str(error))
    opaque = sum(b-a for a,b,n in DATA if n in OPAQUE)
    typed = sum(b-a for a,b,n in DATA if n not in OPAQUE)
    print(f"OK: {len(ROOTS)} veneer roots, {len(DATA)} spans, {typed} documented bytes, {opaque} bounded opaque bytes")


if __name__ == "__main__":
    main()
