# -*- coding: utf-8 -*-
"""libsc_client.so 结构 + 字符串 + 导出符号"""
import struct, sys, os

P = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\libsc_client.so.1.0.0"
b = open(P, "rb").read()
print("size", len(b))
e_shoff, = struct.unpack_from("<I", b, 0x20)
e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", b, 0x2E)
secs = []
for i in range(e_shnum):
    o = e_shoff + i * e_shentsize
    name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from("<IIIIIIIIII", b, o)
    secs.append(dict(name=name, typ=typ, addr=addr, off=off, size=size, link=link,
                     info=info, entsize=entsize))
shstr = secs[e_shstrndx]
def sname(off):
    s = b[shstr["off"] + off:shstr["off"] + off + 60].split(b"\x00")[0]
    return s.decode()

names = {}
for s in secs:
    nm = sname(s["name"])
    names[nm] = s
    print(f"  {nm:<18} type={s['typ']:<3} addr=0x{s['addr']:06X} off=0x{s['off']:06X} size={s['size']}")

# 导出符号
ds = names.get(".dynsym"); dstr = secs[ds["link"]]
print("\n=== 导出符号 ===")
for i in range(ds["size"] // 16):
    o = ds["off"] + i * 16
    nm, val, sz, info, other, shndx = struct.unpack_from("<IIIBBH", b, o)
    nmstr = b[dstr["off"] + nm:dstr["off"] + nm + 80].split(b"\x00")[0].decode("latin1")
    if nmstr:
        print(f"  {nmstr:<34} addr=0x{val:06X} size={sz:<5} bind={info>>4} type={info&0xF}")

# 字符串
print("\n=== 字符串 ===")
ro = names.get(".rodata") or names.get(".data")
for sn in (".rodata", ".data", ".text"):
    s = names.get(sn)
    if not s: continue
    cur = []
    for x in b[s["off"]:s["off"] + s["size"]]:
        if 32 <= x <= 126: cur.append(chr(x))
        else:
            if len(cur) >= 4: print(f"  [{sn}] {''.join(cur)}")
            cur = []
