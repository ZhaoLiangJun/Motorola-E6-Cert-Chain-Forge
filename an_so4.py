# -*- coding: utf-8 -*-
"""反汇编官方 libezx-cmseccert.so，定位各路径字符串被哪个函数引用。"""
import struct, re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB

P = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezx-cmseccert.so"
d = open(P, "rb").read()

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
        addr, off, size = struct.unpack("<III", d[h + 0x0C: h + 0x18])
        out[nm] = (addr, off, size)
    return out

S = secs(d)
taddr, toff, tsize = S[".text"]
codes = d[toff:toff + tsize]

TARGETS = {
    "/_certmgt_domain.txt": 0x41acfb90,
    "/._policy.txt": 0x41acfb70,
    "/._hmac.txt": 0x41acfb80,
    "/.timestamp": 0x41acfba8,
    ".policy": 0x41acfb68,
    "/usr/securesetup/": 0x41acfbb8,
    "EZX_LOCAL_APP_WRITE_PATH": 0x41acfbd0,
    "/ezxlocal/download/appwrite/": 0x41acfbf0,
    "cmsec/": 0x41acfc10,
    "DOMAIN_POLICY_DIR": 0x41acfb50,
    "allowinstall: ": 0x41acfb00,
    "rootcert: ": 0x41acfaf0,
    "getenv": None,
}

md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
md.detail = False

# 全量反汇编，记录每条指令地址 → 文本
insns = {}
for ins in md.disasm(codes, taddr):
    insns[ins.address] = "%s %s" % (ins.mnemonic, ins.op_str)
addrs = sorted(insns)

# 找函数起点（push 里带 lr）
prologues = [a for a in addrs if insns[a].startswith("push") and "lr" in insns[a]]

def func_start(a):
    cand = [p for p in prologues if p <= a]
    return cand[-1] if cand else taddr

print("=== 字面量池里出现的地址 → 所属函数 ===")
found = {}
for i in range(0, len(codes) - 4, 4):
    w = struct.unpack("<I", codes[i:i + 4])[0]
    for name, va in TARGETS.items():
        if va is not None and w == va:
            lit_addr = taddr + i
            f = func_start(lit_addr)
            found.setdefault(f, set()).add(name)
for f in sorted(found):
    print("函数 %08x（大小 %d 字节）：%s" % (f, 0, ", ".join(sorted(found[f]))))

print()
print("=== 关键函数的片段 ===")
for f in sorted(found):
    names = found[f]
    print("---- 函数 @%08x ---- 引用：%s" % (f, ", ".join(sorted(names)))
    )
    start_i = addrs.index(f)
    for a in addrs[start_i:start_i + 90]:
        print("  %08x  %s" % (a, insns[a]))
    print()
