# -*- coding: utf-8 -*-
"""在整个文件里找指向 rodata 字符串的引用（绝对值 / 偏移 / GOT 重定位）。"""
import struct

P = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezx-cmseccert.so"
d = open(P, "rb").read()

VADDR = 0x41acfb90  # "/_certmgt_domain.txt"
FOFF = 0x17b90

# 1) 4 字节扫描
print("=== 文件里出现的 4 字节字面量 ===")
for pat, label in ((struct.pack("<I", VADDR), "vaddr 0x41acfb90"),
                   (struct.pack("<I", FOFF), "off 0x17b90"),
                   (struct.pack("<I", 0xfb90), "低 16 位 0xfb90"),
                   (struct.pack("<I", 0x41ac0000), "段基址 0x41ac0000")):
    idx = 0
    n = 0
    while True:
        i = d.find(pat, idx)
        if i < 0:
            break
        if n < 12:
            print("  %-22s @ 文件偏移 %08x" % (label, i))
        idx = i + 1
        n += 1
    print("  %-22s 共 %d 处" % (label, n))

# 2) .rel.dyn 重定位
def secs(d):
    shoff = struct.unpack("<I", d[0x20:0x24])[0]
    ents = struct.unpack("<H", d[0x2E:0x30])[0]
    num = struct.unpack("<H", d[0x30:0x32])[0]
    si = struct.unpack("<H", d[0x32:0x34])[0]
    so = struct.unpack("<I", d[shoff + si * ents + 0x10: shoff + si * ents + 0x14])[0]
    out = {}
    for i in range(num):
        h = shoff + i * ents
        no = struct.unpack("<I", d[h:h + 4])[0]
        nm = d[so + no: so + no + 32].split(b"\x00")[0].decode("latin-1")
        out[nm] = struct.unpack("<III", d[h + 0x0C: h + 0x18])
    return out

S = secs(d)
print("\n=== .rel.dyn 里指向 rodata 的重定位 ===")
ra, ro, rs = S[".rel.dyn"]
for k in range(0, rs, 8):
    off, info = struct.unpack("<II", d[ro + k: ro + k + 8])
    typ = info & 0xFF
    sym = info >> 8
    # addend 就在目标位置的值
    for nm, (addr, o, sz) in S.items():
        if addr and o and addr <= off < addr + sz:
            val_off = o + (off - addr)
            val = struct.unpack("<I", d[val_off:val_off + 4])[0]
            if 0x41acfa70 <= val < 0x41acfcb8 or 0x17a70 <= val < 0x17cb8:
                print("  重定位 @%08x 类型=%d sym=%d 值=%08x 段=%s" % (off, typ, sym, val, nm))
            break

# 3) 打印所有指向 rodata 的 4 字节绝对地址（在 .text 与 .data 中）
print("\n=== .text/.data 中指向 rodata 区的字面量 ===")
cnt = 0
for nm in (".text", ".data"):
    addr, o, sz = S[nm]
    for i in range(o, o + sz - 3, 4):
        v = struct.unpack("<I", d[i:i + 4])[0]
        if 0x41acfa70 <= v < 0x41acfcb8:
            print("  %s + %08x : %08x  → %s" % (nm, addr + (i - o), v,
                  d[o + (v - 0x41acfa70) + (0x17a70 - 0x17a70):][:24]))
            cnt += 1
print("  共 %d 处" % cnt)
