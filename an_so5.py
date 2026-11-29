# -*- coding: utf-8 -*-
"""用 adr/add-pc/ldr-literal 三种方式追踪代码里对路径字符串的引用。"""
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
base = taddr  # 文件内 vaddr 与实际加载可能有偏差，这里先按文件 vaddr

TARGETS = [(b"/_certmgt_domain.txt", 0x41acfb90), (b"/._policy.txt", 0x41acfb70),
           (b"/._hmac.txt", 0x41acfb80), (b"/.timestamp", 0x41acfba8),
           (b".policy", 0x41acfb68), (b"/usr/securesetup/", 0x41acfbb8),
           (b"EZX_LOCAL_APP_WRITE_PATH", 0x41acfbd0),
           (b"/ezxlocal/download/appwrite/", 0x41acfbf0),
           (b"cmsec/", 0x41acfc10), (b"DOMAIN_POLICY_DIR", 0x41acfb50)]

md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
md.skipdata = True
insns = list(md.disasm(codes, taddr))
print("指令数：", len(insns))

# 只看命中目标地址的指令（±0x1000 范围容差来自 prelink 偏移不确定性）
hits = []
for ins in insns:
    txt = "%s %s" % (ins.mnemonic, ins.op_str)
    vals = []
    m = re.search(r"pc, #(0x[0-9a-fA-F]+|\d+)", txt)
    if m and ins.mnemonic in ("add", "sub", "adr"):
        imm = int(m.group(1), 0)
        v = ins.address + 8 + (imm if ins.mnemonic != "sub" else -imm)
        vals.append(v)
    m2 = re.search(r"(?:r\d+), \[pc, #(0x[0-9a-fA-F]+|\d+)\]", txt)
    if m2:
        off = int(m2.group(1), 0)
        la = ins.address + 8 + off
        if toff <= la - taddr + toff < toff + tsize or True:
            try:
                fo = toff + (la - taddr)
                if 0 <= fo - toff < tsize:
                    vals.append(struct.unpack("<I", d[fo:fo + 4])[0])
            except Exception:
                pass
    for v in vals:
        for name, tv in TARGETS:
            if abs(v - tv) <= 0x2000:
                hits.append((ins.address, txt, name.decode(), v))
                break

print("命中指令数：", len(hits))
for a, txt, name, v in hits:
    print("  %08x  %-46s -> %s (0x%08x)" % (a, txt, name, v))

print("\n=== 上下文（命中点前后 12 条） ===")
shown = set()
for a, txt, name, v in hits:
    if name in shown:
        continue
    shown.add(name)
    idx = next((i for i, ins in enumerate(insns) if ins.address == a), None)
    print("---- %s @ %08x ----" % (name, a))
    for ins in insns[max(0, idx - 12): idx + 26]:
        print("  %08x  %s %s" % (ins.address, ins.mnemonic, ins.op_str))
    print()
