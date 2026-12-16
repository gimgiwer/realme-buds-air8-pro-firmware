#!/usr/bin/env python3
"""Verify every local CP6 radix-11 output and its finite binary32 arithmetic."""

import re
from argparse import ArgumentParser
from cmath import exp
from fractions import Fraction
from hashlib import sha256
from math import tau
from pathlib import Path
from struct import pack, unpack, unpack_from

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x00200B80 - 0x02D13C


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def word(x):
    return unpack("<I", pack("<f", x))[0]


def f32(x):
    return unpack("<f", pack("<I", word(x)))[0]


def fused(c, x, g):
    exact = Fraction(c)+Fraction(x)*Fraction(g)
    bridge = float(exact)
    need(Fraction(bridge) == exact, "exact binary64 bridge for the finite host samples")
    return f32(bridge)


def padd(a,b):
    return tuple(f32(x+y) for x,y in zip(a,b,strict=True))


def psub(a,b):
    return tuple(f32(x-y) for x,y in zip(a,b,strict=True))


def add(a,b):
    return ("+",*sorted((a,b),key=repr))

def mul(v,c):
    if v[0]=="k":
        v,c=c,v
    assert c[0]=="k"
    return ("m",v,c)

def fma(s,v,c):
    if v[0]=="k":
        v,c=c,v
    assert c[0]=="k"
    return ("f",s,v,c)

def neg(x):
    k,*s=x
    if k=="k": return (k,s[0],-s[1])
    if k=="+": return add(*(neg(y) for y in s))
    if k=="m": return mul(s[0],neg(s[1]))
    if k=="f": return fma(neg(s[0]),s[1],neg(s[2]))
    if k=="neg": return s[0]
    return ("neg",x)

def sub(a,b):
    return add(a,neg(b))

def norm(t):
    if t[0]=="x": return t
    if t[0]=="k": return ("k",int(t[1],16),1)
    _, m, *rest=t
    s=list(map(norm,rest))
    if m=="add": return add(*s)
    if m=="sub": return sub(*s)
    if m=="mul": return mul(*s)
    if m=="nmul": return neg(mul(*s))
    if m=="fma": return fma(*s)
    if m=="fms": return fma(s[0],s[1],neg(s[2]))
    raise ValueError(m)

def symbolic_output():
    out={}
    ca=(0x2032C8,0x2032C4,0x2032CC,0x2032D0,0x2032D4)
    sa=(0x2032BC,0x2032B8,0x2032B0,0x2032B4,0x2032C0)
    def coef(k, j, sine):
        u=(k*j)%11
        n=min(u,11-u)
        sign=(1 if u<=5 else -1) if sine else (1 if n<3 else -1)
        return ("k",(sa if sine else ca)[n-1],sign)
    for c in ("re","im"):
        x=[("x",j,c) for j in range(11)]
        z=x[0]
        for j in range(1,6):
            z=add(z,add(x[j],x[11-j]))
        out[0,c]=z
    for k in range(1,6):
        def accum(c, sine, k):
            def term(j): return (sub if sine else add)(("x",j,c),("x",11-j,c))
            z=mul(term(2),coef(k,2,sine))
            for j in (1,3,4,5):
                z=fma(z,term(j),coef(k,j,sine))
            return z
        cr,ci=accum("re",False,k),accum("im",False,k)
        sr,si=accum("re",True,k),accum("im",True,k)
        out[k,"re"]=add(add(("x",0,"re"),cr),si)
        out[k,"im"]=add(sub(("x",0,"im"),sr),ci)
        out[11-k,"re"]=sub(add(("x",0,"re"),cr),si)
        out[11-k,"im"]=add(add(("x",0,"im"),sr),ci)
    return out

def trace(insns):
    regs, stack, stores = {}, {}, {}
    for ins in insns:
        op = ins.mnemonic
        args = ins.op_str
        if op in ("vldr", "vstr"):
            m = re.fullmatch(r"(s\d+), \[(r0|sp|pc)(?:, #(0x[0-9a-f]+|[0-9]+))?\]", args)
            need(m is not None, f"exact addressing {ins.address:#x}")
            reg, base, disp = m.groups()
            p = int(disp or "0",0)
            if op == "vldr":
                if base == "sp":
                    regs[reg] = stack[p]
                elif base == "r0":
                    need(p in range(0,88,4), "local input word")
                    coords = ("x",p//8,"im" if p%8 else "re")
                    regs[reg] = stores.get(p, coords)
                else:
                    addr = (ins.address & ~3)+4+p
                    need(addr in range(0x2032B0,0x2032D8,4), "local coefficient address")
                    regs[reg] = ("k", hex(addr))
            elif base == "sp":
                stack[p] = regs[reg]
            else:
                need(base == "r0" and p in range(0,88,4) and p not in stores, "unique local output word")
                stores[p] = regs[reg]
        elif op == "vmov.f32":
            dst,src = args.split(", ")
            regs[dst] = regs[src]
        elif op in ("vadd.f32","vsub.f32","vmul.f32","vnmul.f32","vfma.f32","vfms.f32"):
            dst,a,b = args.split(", ")
            kind = op.split(".")[0][1:]
            acc = (regs[dst],) if kind in ("fma","fms") else ()
            regs[dst] = (hex(ins.address),kind,*acc,regs[a],regs[b])
        else:
            controls = {"vpush":"{d8, d9, d10, d11, d12, d13, d14, d15}",
                        "vpop":"{d8, d9, d10, d11, d12, d13, d14, d15}",
                        "sub":"sp, #0x30", "add":"sp, #0x30", "bx":"lr"}
            need(op in controls and args == controls[op], f"bounded instruction {ins.address:#x}")
    need(set(stores) == set(range(0,88,4)), "all twenty-two natural word destinations")
    for (k,c), expected in symbolic_output().items():
        actual = norm(stores[8*k+4*int(c=="im")])
        need(actual == expected, f"exact rounded output tree {k}/{c}")


def coef(k,j,sine,coeff):
    u=(k*j)%11
    n=min(u,11-u)
    sign=(1 if u<=5 else -1) if sine else (1 if n<3 else -1)
    ca=(6,5,7,8,9)
    sa=(3,2,0,1,4)
    return sign*coeff[(sa if sine else ca)[n-1]]


def butterfly(x, coeff, index_order=(2,1,3,4,5)):
    a = [None,*[padd(x[j],x[11-j]) for j in range(1,6)]]
    b = [None,*[psub(x[j],x[11-j]) for j in range(1,6)]]
    dc=x[0]
    for j in range(1,6):
        dc=padd(dc,a[j])
    out=[None]*11
    out[0]=dc
    def accum(k,c,sine):
        bank=b if sine else a
        j,*rest=index_order
        z=f32(bank[j][c]*coef(k,j,sine,coeff))
        for j in rest:
            z=fused(z,bank[j][c],coef(k,j,sine,coeff))
        return z
    for k in range(1,6):
        cr,ci=accum(k,0,False),accum(k,1,False)
        sr,si=accum(k,0,True),accum(k,1,True)
        xr,xi=x[0]
        out[k]=(f32(f32(xr+cr)+si),f32(f32(xi-sr)+ci))
        out[11-k]=(f32(f32(xr+cr)-si),f32(f32(xi+sr)+ci))
    return out

def examples(coeff):
    x = [(0,0)]*11
    x[1],x[2] = (2,0),(3,0)
    y = butterfly(x,coeff)
    wrong = butterfly(x,coeff,(1,2,3,4,5))
    need(word(y[1][0]) == 0x403B70AC and word(wrong[1][0]) == 0x403B70AD,
         "separately rounded j=2 seed rather than j=1")
    x = [(0,0)]*11
    x[1] = (1,0)
    y = butterfly(x,coeff)
    need(y[1] == (coeff[6],-coeff[3]) and y[10] == (coeff[6],coeff[3]),
         "forward complementary signs")
    mixed = tuple(((19*j+3) % 13 - 6, (7*j+1) % 11 - 5) for j in range(11))
    y = butterfly(mixed,coeff)
    for k,(a,b) in enumerate(y):
        ref = sum(complex(*p)*exp(-1j*tau*z*k/11) for z,p in enumerate(mixed))
        need(max(abs(a-ref.real),abs(b-ref.imag)) < 1.1e-6,f"direct DFT output {k}")


def verify(data):
    from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    def block(lo,hi):
        p = lo-VIEW
        got = list(cs.disasm(data[p:p+hi-lo],lo))
        need(sum(i.size for i in got) == hi-lo, "whole instructions")
        return got

    calls = block(0x204180,0x2041CC)
    need([i.op_str for i in calls if i.mnemonic == "bl"] == ["#0x202e68"]*10,
         "ten first-stage calls")
    need([int(i.op_str.rsplit("#",1)[-1],0) for i in calls if i.mnemonic == "add.w"] ==
         [88*j for j in range(1,10)], "consecutive 88-byte groups")
    k = block(0x202E68,0x2032AE)
    need(k[-1].address == 0x2032AC and k[-1].mnemonic == "bx" and k[-1].op_str == "lr",
         "exact return")
    need(unpack_from("<10I",data,0x02F86C) ==
         (0x3F7D64F0,0x3F4178CE,0x3F68DDA4,0x3F0A6770,0x3E903F40,
          0x3ED4B147,0x3F575C64,0x3E11BAFB,0x3F27A4F4,0x3F75A155), "ten coefficient magnitudes")
    trace(k)
    examples(unpack_from("<10f",data,0x02F86C))
    print("CP6 radix-11: ten calls, twenty-two rounded output trees, coefficient signs and direct DFT verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, OSError) as exc:
        parser.exit(2, f"{exc}\n")
