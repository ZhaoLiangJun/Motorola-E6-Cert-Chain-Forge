# -*- coding: utf-8 -*-
"""反汇编 AM_QtPackageManager::install 与包校验相关调用"""
import struct, capstone, sys

P = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxaid.so.1.0.0"
b = open(P, "rb").read()
e_shoff, = struct.unpack_from("<I", b, 0x20)
she, sn, ss = struct.unpack_from("<HHH", b, 0x2E)
secs = [struct.unpack_from("<IIIIIIIIII", b, e_shoff + i * she) for i in range(sn)]
sh = secs[ss]
nm = lambda x: b[sh[4] + x:sh[4] + x + 60].split(b"\x00")[0].decode()
S = {nm(s[0]): s for s in secs}
dyn, dstr = S[".dynsym"], secs[S[".dynsym"][6]]
txt, ro, plt, rel = S[".text"], S[".rodata"], S[".plt"], S[".rel.plt"]

syms = {}
for i in range(dyn[5] // 16):
    o = dyn[4] + i * 16
    n, val, sz, info, oth, shndx = struct.unpack_from("<IIIBBH", b, o)
    s = b[dstr[4] + n:dstr[4] + n + 80].split(b"\x00")[0].decode("latin1")
    if s:
        syms[val] = (s, sz, info & 0xF)

pltmap = {}
for i in range(rel[5] // 8):
    info = struct.unpack_from("<I", b, rel[4] + i * 8 + 4)[0]
    o = dyn[4] + (info >> 8) * 16
    n = struct.unpack_from("<I", b, o)[0]
    pltmap[plt[3] + 20 + i * 12] = b[dstr[4] + n:dstr[4] + n + 60].split(b"\x00")[0].decode("latin1")

def rostr(a):
    if ro[3] <= a < ro[3] + ro[5]:
        o = ro[4] + a - ro[3]
        t = b[o:o + 90].split(b"\x00")[0]
        if all(32 <= c < 127 for c in t) and len(t) >= 2:
            return t.decode("latin1")

md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
md.skipdata = True

def dump(start, label):
    name, sz, t = syms.get(start, ("?", 0, 0))
    print(f"\n######## {label} <{name}> 0x{start:06X} ({sz}B) ########")
    regs = {}
    code = b[txt[4] + start - txt[3]:][:sz]
    for i in md.disasm(code, start):
        if i.id == 0:
            continue
        m, op = i.mnemonic, i.op_str
        ex = ""
        if m in ("bl", "blx", "b") and op.startswith("#"):
            try:
                t2 = int(op.lstrip("#"), 0)
                if t2 in pltmap: ex = f"   <{pltmap[t2]}>"
                elif t2 in syms: ex = f"   <{syms[t2][0]}>"
                else: ex = f"   -> 0x{t2:06X}"
            except Exception:
                pass
        if m == "ldr" and "[pc," in op:
            try:
                dst = op.split(",")[0].strip()
                imm = int(op.split("#")[1].rstrip("]").strip(), 0)
                la = i.address + 8 + imm
                v, = struct.unpack_from("<I", b, txt[4] + la - txt[3])
                regs[dst] = v
            except Exception:
                pass
        if m == "add" and ", pc," in op:
            try:
                dst = op.split(",")[0].strip()
                src = op.split(",")[2].strip()
                if src in regs:
                    tgt = i.address + 8 + regs[src]
                    s = rostr(tgt)
                    ex = f"   ; GOT-BASE 0x{tgt:06X}"
                    regs[dst] = ("got", tgt)
            except Exception:
                pass
        if m == "ldr" and "[" in op and "pc" not in op:
            try:
                dst = op.split(",")[0].strip()
                inner = op.split("[")[1].rstrip("]")
                parts = [x.strip() for x in inner.split(",")]
                base = parts[0]
                off = parts[1] if len(parts) > 1 else "#0"
                rb = regs.get(base)
                if isinstance(rb, tuple) and rb[0] == "got":
                    slot = rb[1] + int(off.lstrip("#"), 0) if off.startswith("#") else None
                    if slot:
                        w, = struct.unpack_from("<I", b, txt[4] + (slot - txt[3]) if txt[3] <= slot < txt[3] + txt[5] else ro[4] + (slot - ro[3]))
                        s2 = rostr(w)
                        if s2: ex = f'   ; "{s2}"'
            except Exception:
                pass
        print(f"  0x{i.address:06X}: {m:<8} {op}{ex}")

for a in (0x4231971C,):
    dump(a, "AM_QtPackageManager::install")
