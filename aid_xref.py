# -*- coding: utf-8 -*-
"""libezxaid.so：按字面池 xref 定位 mpkg 安装/验签相关函数"""
import struct, sys, capstone

P = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxaid.so.1.0.0"
b = open(P, "rb").read()
e_shoff, = struct.unpack_from("<I", b, 0x20)
she, sn, ss = struct.unpack_from("<HHH", b, 0x2E)
secs = [struct.unpack_from("<IIIIIIIIII", b, e_shoff + i * she) for i in range(sn)]
sh = secs[ss]
nm = lambda x: b[sh[4] + x:sh[4] + x + 60].split(b"\x00")[0].decode()
S = {nm(s[0]): s for s in secs}
dyn = S[".dynsym"]; dstr = secs[dyn[6]]
plt = S[".plt"]; rel = S[".rel.plt"]
txt = S[".text"]
ro = None
for k in (".rodata", ".data"):
    if k in S: ro = S[k]

syms = []
for i in range(dyn[5] // 16):
    o = dyn[4] + i * 16
    n, val, sz, info, oth, shndx = struct.unpack_from("<IIIBBH", b, o)
    s = b[dstr[4] + n:dstr[4] + n + 80].split(b"\x00")[0].decode("latin1")
    if s:
        syms.append((val, s, sz, info & 0xF))
FUNC = sorted([(a, n) for a, n, sz, t in syms if t == 2 and sz])

pltmap = {}
for i in range(rel[5] // 8):
    info = struct.unpack_from("<I", b, rel[4] + i * 8 + 4)[0]
    o = dyn[4] + (info >> 8) * 16
    n = struct.unpack_from("<I", b, o)[0]
    pltmap[plt[3] + 20 + i * 12] = b[dstr[4] + n:dstr[4] + n + 60].split(b"\x00")[0].decode("latin1")

def sec_of(a):
    for k, s in S.items():
        if s[3] <= a < s[3] + s[5]:
            return k, s
    return None, None

def cstr(a):
    k, s = sec_of(a)
    if not s: return None
    o = s[4] + a - s[3]
    t = b[o:o + 120].split(b"\x00")[0]
    if len(t) >= 4 and all(32 <= c < 127 for c in t):
        return t.decode("latin1")
    return None

targets = ["_devdomain.txt", "libezx-cmseccert.so", "CM_SEC_VerifyFileSignatureByPathGetAllow",
           "MpkgFile", "MotorolaJ2me", "Package invalid", "_certmgt_domain.txt", "securesetup",
           "AM_QtPackageManager.cpp", "INSTALLATION_FAILED_PACKAGE_INVALID"]
addr = {}
for t in targets:
    tb = t.encode()
    i = b.find(tb)
    while i >= 0:
        k, s = sec_of_offset = (None, None)
        for kk, s2 in S.items():
            if s2[4] <= i < s2[4] + s2[5]:
                v = s2[3] + (i - s2[4])
                addr.setdefault(t, []).append(v)
                break
        i = b.find(tb, i + 1)

print("=== 字符串位置 ===")
for t, v in addr.items():
    print(f"  {t:<38} " + " ".join(f"0x{x:06X}" for x in v[:5]))

# 字面池 xref：.text 中出现的 4 字节 = 字符串地址
hits = {}
for t, vals in addr.items():
    for v in vals:
        for off in range(txt[4], txt[4] + txt[5], 4):
            w, = struct.unpack_from("<I", b, off)
            if w == v:
                insn_addr = txt[3] + (off - txt[4])
                hits.setdefault(t, []).append(insn_addr)

print("\n=== 字面池 xref（insn 地址）===")
for t in hits:
    print(f"  {t:<38} " + " ".join(f"0x{x:06X}" for x in hits[t][:8]))

def func_of(a):
    lo = None
    for fa, fn in FUNC:
        if fa <= a: lo = (fa, fn)
        else: break
    return lo

print("\n=== 命中函数 ===")
seen = set()
for t in hits:
    for a in hits[t]:
        f = func_of(a)
        if f and f[0] not in seen:
            seen.add(f[0])
            print(f"  {t:<38} -> {f[1]}  0x{f[0]:06X}")
