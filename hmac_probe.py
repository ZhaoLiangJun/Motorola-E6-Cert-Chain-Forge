# -*- coding: utf-8 -*-
import struct, re
P = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezx-cmseccert.so"
b = open(P, "rb").read()
# ELF32 header
e_shoff = struct.unpack_from("<I", b, 0x20)[0]
e_shentsize = struct.unpack_from("<H", b, 0x2E)[0]
e_shnum = struct.unpack_from("<H", b, 0x30)[0]
secs = []
for i in range(e_shnum):
    o = e_shoff + i * e_shentsize
    name, typ, flags, addr, off, size = struct.unpack_from("<IIIIII", b, o)
    secs.append((name, typ, flags, addr, off, size))

def v2o(va):
    for name, typ, flags, addr, off, size in secs:
        if typ != 8 and addr <= va < addr + size and size:
            return off + (va - addr)
    return None

def cstr(va, limit=200):
    o = v2o(va)
    if o is None:
        return None
    end = b.find(b"\x00", o, o + limit)
    return b[o:end]

print("== 静态成员指针 ==")
for va, nm in ((0x41AD0040, "hmacKey"), (0x41AD0030, "domain"), (0x41AD0034, "type"),
               (0x41AD0038, "rootcert"), (0x41AD003C, "allowinstall")):
    o = v2o(va)
    if o is None:
        print("  %-14s @%08X 不在任何节" % (nm, va)); continue
    ptr = struct.unpack_from("<I", b, o)[0]
    s = cstr(ptr, 80) if ptr else None
    print("  %-14s @%08X → ptr %08X  %s" % (nm, va, ptr, repr(s) if s else ""))

print()
print("== .rodata 里与 policy/hmac 有关的字符串 ==")
for name, typ, flags, addr, off, size in secs:
    if typ == 8 or not size:
        continue
    data = b[off:off + size]
    for m in re.finditer(rb"[\x20-\x7e]{4,}", data):
        s = m.group()
        if any(k in s for k in (b"hmac", b"policy", b"domain", b".timestamp", b"securesetup", b"/usr")):
            print("  %08X  %r" % (addr + m.start(), s[:90]))
