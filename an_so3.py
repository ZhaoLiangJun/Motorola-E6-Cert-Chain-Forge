# -*- coding: utf-8 -*-
"""打印 .rodata 关键区段的全部字符串，并查每个字符串的交叉引用。"""
import re, struct

P = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezx-cmseccert.so"
data = open(P, "rb").read()

print("=== 0x17a00~0x17f00 区段字符串 ===")
for m in re.finditer(rb"[ -~]{2,}", data):
    if 0x17900 <= m.start() < 0x17f80:
        print("%08x  %s" % (m.start(), m.group().decode("latin-1")))

# 段表：找 .rodata 的 vaddr，用于把文件偏移换算成虚拟地址
def sections(d):
    e_shoff = struct.unpack("<I", d[0x20:0x24])[0]
    e_shentsize = struct.unpack("<H", d[0x2E:0x30])[0]
    e_shnum = struct.unpack("<H", d[0x30:0x32])[0]
    e_shstrndx = struct.unpack("<H", d[0x32:0x34])[0]
    shstr = e_shoff + e_shstrndx * e_shentsize
    shstr_off = struct.unpack("<I", d[shstr + 0x10:shstr + 0x14])[0]
    out = []
    for i in range(e_shnum):
        h = e_shoff + i * e_shentsize
        name_off = struct.unpack("<I", d[h:h + 4])[0]
        name = d[shstr_off + name_off:shstr_off + name_off + 32].split(b"\x00")[0].decode("latin-1")
        addr = struct.unpack("<I", d[h + 0x0C:h + 0x10])[0]
        off = struct.unpack("<I", d[h + 0x10:h + 0x14])[0]
        size = struct.unpack("<I", d[h + 0x14:h + 0x18])[0]
        out.append((name, addr, off, size))
    return out

secs = sections(data)
for s in secs:
    if s[3]:
        print("段 %-12s addr=%08x off=%08x size=%06x" % (s[0], s[1], s[2], s[3]))
print()

# 找 rodata 段，把关键字符串的 vaddr 算出来
rod = [s for s in secs if s[0] in (".rodata", ".data.rel.ro")]
key = [b"/_certmgt_domain.txt", b"/.policy", b"DOMAIN_POLICY_DIR", b"EZX_LOCAL_APP_WRITE_PATH",
       b"cmsec/", b"/usr/securesetup/", b"/ezxlocal/download/appwrite/", b"/._hmac.txt", b"/._policy.txt"]
for v in key:
    i = data.find(v)
    va = None
    for name, addr, off, size in secs:
        if off <= i < off + size and addr:
            va = addr + (i - off)
            print("%-26s 文件偏移=%08x  vaddr=%08x  段=%s" % (v.decode(), i, va, name))
            break
    if va is None:
        print("%-26s 文件偏移=%08x  (无段映射)" % (v.decode(), i))
