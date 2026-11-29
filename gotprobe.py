# -*- coding: utf-8 -*-
import struct
P = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezx-cmseccert.so"
b = open(P, "rb").read()
e_shoff = struct.unpack_from("<I", b, 0x20)[0]
e_shentsize = struct.unpack_from("<H", b, 0x2E)[0]
e_shnum = struct.unpack_from("<H", b, 0x30)[0]
secs = []
for i in range(e_shnum):
    o = e_shoff + i * e_shentsize
    name, typ, flags, addr, off, size = struct.unpack_from("<IIIIII", b, o)
    secs.append((name, typ, addr, off, size))

def v2o(va):
    for name, typ, addr, off, size in secs:
        if typ != 8 and size and addr <= va < addr + size:
            return off + (va - addr)
    return None

def cstr(va, lim=90):
    o = v2o(va)
    if o is None:
        return b"<no map>"
    end = b.find(b"\x00", o, o + lim)
    return b[o:end]

GOT = 0x41AD0394
print("== GOT 项 → 字符串（genPathname 用到的偏移 0x500-0x530）==")
for offs in range(0x4FC, 0x534, 4):
    va = GOT + offs
    o = v2o(va)
    if o is None:
        print("  %08X (+0x%03X)  不在节内" % (va, offs)); continue
    ptr = struct.unpack_from("<I", b, o)[0]
    print("  %08X (+0x%03X) → %08X  %r" % (va, offs, ptr, cstr(ptr)))
