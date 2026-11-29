# -*- coding: utf-8 -*-
"""追踪 GOT 槽位（0x41ad08xx）在 .text 中的字面量引用，定位到函数。"""
import struct, re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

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
        out[nm] = struct.unpack("<III", d[h + 0x0C: h + 0x18])
    return out

S = secs(d)
taddr, toff, tsize = S[".text"]
codes = d[toff:toff + tsize]

GOTS = {0x41ad0894: "DOMAIN_POLICY_DIR", 0x41ad0898: ".policy", 0x41ad089c: "/._policy.txt",
        0x41ad08a0: "/._hmac.txt", 0x41ad08a4: "/_certmgt_domain.txt", 0x41ad08a8: "/.timestamp",
        0x41ad08ac: "/usr/securesetup/", 0x41ad08b0: "EZX_LOCAL_APP_WRITE_PATH",
        0x41ad08b4: "/ezxlocal/download/appwrite/", 0x41ad08b8: "cmsec/"}

refs = []
for i in range(0, tsize - 4, 4):
    w = struct.unpack("<I", codes[i:i + 4])[0]
    if w in GOTS:
        refs.append((taddr + i, GOTS[w]))
print("字面量引用数：", len(refs))
for a, n in refs:
    print("  %08x → %s" % (a, n))

md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
md.skipdata = True
insns = list(md.disasm(codes, taddr))
prol = [ins.address for ins in insns if ins.mnemonic == "push" and "lr" in ins.op_str]

def fstart(a):
    c = [p for p in prol if p <= a]
    return c[-1] if c else None

print("\n=== 每个引用点所属函数与上下文 ===")
done = set()
for a, n in refs:
    f = fstart(a)
    if f is None or f in done:
        continue
    done.add(f)
    print("---- 函数 @%08x 引用 %s（字面量 @%08x） ----" % (f, n, a))
    idx = next(i for i, ins in enumerate(insns) if ins.address == f)
    limit = min(len(insns), idx + 200)
    for ins in insns[idx:limit]:
        line = "  %08x  %s %s" % (ins.address, ins.mnemonic, ins.op_str)
        if ins.address == a:
            line += "        <=== 引用 %s" % n
        print(line)
        if ins.mnemonic == "pop" and "pc" in ins.op_str:
            break
    print()
