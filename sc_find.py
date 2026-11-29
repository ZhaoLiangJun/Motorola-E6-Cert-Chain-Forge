# -*- coding: utf-8 -*-
"""在 libsc_client 中定位 fopen/fread 调用点，并反汇编策略加载函数"""
import struct, capstone

P = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\libsc_client.so.1.0.0"
b = open(P, "rb").read()
e_shoff, = struct.unpack_from("<I", b, 0x20)
she, sn, ss = struct.unpack_from("<HHH", b, 0x2E)
secs = []
for i in range(sn):
    o = e_shoff + i * she
    secs.append(struct.unpack_from("<IIIIIIIIII", b, o))
sh = secs[ss]
nmx = lambda x: b[sh[4] + x:sh[4] + x + 60].split(b"\x00")[0].decode()
S = {nmx(s[0]): s for s in secs}
txt, ro, plt, rel = S[".text"], S[".rodata"], S[".plt"], S[".rel.plt"]
dyn, dstr = S[".dynsym"], secs[S[".dynsym"][6]]

syms = {}
for i in range(dyn[5] // 16):
    o = dyn[4] + i * 16
    n, val, sz, info, oth, shndx = struct.unpack_from("<IIIBBH", b, o)
    s = b[dstr[4] + n:dstr[4] + n + 80].split(b"\x00")[0].decode("latin1")
    if s:
        syms[val] = (s, sz)
pltmap = {}
for i in range(rel[5] // 8):
    info, = (struct.unpack_from("<I", b, rel[4] + i * 8 + 4)[0],)
    o = dyn[4] + (info >> 8) * 16
    n = struct.unpack_from("<I", b, o)[0]
    pltmap[plt[3] + 20 + i * 12] = b[dstr[4] + n:dstr[4] + n + 60].split(b"\x00")[0].decode("latin1")

def rostr(a):
    if ro[3] <= a < ro[3] + ro[5]:
        o = ro[4] + a - ro[3]
        return b[o:o + 90].split(b"\x00")[0].decode("latin1")

def func_of(a):
    cand = [x for x in syms if x <= a]
    return max(cand) if cand else 0

md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
code = b[txt[4]:txt[4] + txt[5]]
# 只做 4 字节对齐的线性扫描，专找 bl 到 PLT
print("=== bl 调用目标统计（按所在函数归并） ===")
groups = {}
for off in range(0, len(code) - 3, 4):
    w, = struct.unpack_from("<I", code, off)
    if (w >> 24) & 0x0F != 0x0B:
        continue
    imm = w & 0x00FFFFFF
    if imm & 0x00800000:
        imm |= 0xFF000000
    tgt = txt[3] + off + 8 + (imm << 2)
    if tgt in pltmap:
        f = func_of(txt[3] + off)
        groups.setdefault(f, set()).add(pltmap[tgt])
for f, imps in sorted(groups.items()):
    print(f"  0x{f:05X} <{syms.get(f,('?',0))[0]}>: {', '.join(sorted(imps))}")

def dis(start, size):
    name, fsz = syms.get(start, ("?", 0))
    print(f"\n######## 0x{start:05X} <{name}> ({size}B) ########")
    c = b[txt[4] + start - txt[3]:][:size]
    for i in md.disasm(c, start):
        extra = ""
        if i.mnemonic in ("bl", "b", "blx"):
            try:
                t = int(i.op_str.replace("#", ""), 0)
                if t in pltmap:
                    extra = f"   <{pltmap[t]}>"
                elif t in syms:
                    extra = f"   <{syms[t][0]}>"
                else:
                    extra = f"   -> 0x{t:05X}"
            except Exception:
                pass
        if "ldr" in i.mnemonic and "pc," in i.op_str:
            try:
                imm = int(i.op_str.split("#")[-1].rstrip("]").strip(), 0)
                la = i.address + 8 + imm
                o = txt[4] + la - txt[3]
                v, = struct.unpack_from("<I", b, o)
                extra = f"   ; [0x{la:05X}]=0x{v:08X}"
                s = rostr(la + v)
                if s:
                    extra += f' "{s}"'
            except Exception:
                pass
        print(f"  0x{i.address:05X}: {i.mnemonic:<8} {i.op_str}{extra}")

import sys
for a in [int(x, 0) for x in sys.argv[1:]] or [0x1A48, 0x332C, 0x3C80, 0x424C]:
    dis(a, 0x130)

