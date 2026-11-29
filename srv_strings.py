# -*- coding: utf-8 -*-
"""sc_server 结构 + 字符串"""
import struct
P = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\SYSqtapp\security\\sc\\sc_server"
b = open(P, "rb").read()
print("size", len(b), "magic", b[:4])
e_shoff, = struct.unpack_from("<I", b, 0x20)
she, sn, ss = struct.unpack_from("<HHH", b, 0x2E)
secs = []
for i in range(sn):
    o = e_shoff + i * she
    secs.append(struct.unpack_from("<IIIIIIIIII", b, o))
sh = secs[ss]
nm = lambda x: b[sh[4] + x:sh[4] + x + 60].split(b"\x00")[0].decode()
d = {nm(s[0]): s for s in secs}
for k in d:
    print(f"   {k:<20} addr=0x{d[k][3]:05X} off=0x{d[k][4]:05X} size={d[k][5]}")

print("\n=== strings ===")
for sname in (".rodata", ".data", ".text"):
    s = d.get(sname)
    if not s:
        continue
    cur = []
    for x in b[s[4]:s[4] + s[5]]:
        if 32 <= x <= 126:
            cur.append(chr(x))
        else:
            if len(cur) >= 4:
                print(f"  [{sname}] {''.join(cur)}")
            cur = []

