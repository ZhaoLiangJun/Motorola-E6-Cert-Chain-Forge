# -*- coding: utf-8 -*-
"""按 ldr [pc] + add pc 的指令配对，定位 libsc_client 里的字符串引用"""
import struct, capstone

P = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\libsc_client.so.1.0.0"
b = open(P, "rb").read()
e_shoff, = struct.unpack_from("<I", b, 0x20)
e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", b, 0x2E)
secs = []
for i in range(e_shnum):
    o = e_shoff + i * e_shentsize
    f = struct.unpack_from("<IIIIIIIIII", b, o)
    secs.append(dict(name=f[0], typ=f[1], addr=f[3], off=f[4], size=f[5], link=f[6]))
sh = secs[e_shstrndx]
nmx = lambda x: b[sh["off"] + x:sh["off"] + x + 60].split(b"\x00")[0].decode()
S = {nmx(s["name"]): s for s in secs}
txt, ro = S[".text"], S[".rodata"]
dyn, dstr = S[".dynsym"], secs[S[".dynsym"]["link"]]
rel, plt = S[".rel.plt"], S[".plt"]

syms = {}
for i in range(dyn["size"] // 16):
    o = dyn["off"] + i * 16
    n, val, sz, info, oth, shndx = struct.unpack_from("<IIIBBH", b, o)
    s = b[dstr["off"] + n:dstr["off"] + n + 80].split(b"\x00")[0].decode("latin1")
    if s: syms.setdefault(val, s)
pltmap = {}
for i in range(rel["size"] // 8):
    off, info = struct.unpack_from("<II", b, rel["off"] + i * 8)
    o = dyn["off"] + (info >> 8) * 16
    n = struct.unpack_from("<I", b, o)[0]
    pltmap[plt["addr"] + 20 + i * 12] = b[dstr["off"] + n:dstr["off"] + n + 60].split(b"\x00")[0].decode("latin1")

def rostr(a):
    if not (ro["addr"] <= a < ro["addr"] + ro["size"]): return None
    o = ro["off"] + (a - ro["addr"])
    return b[o:o + 90].split(b"\x00")[0].decode("latin1")

md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
code = b[txt["off"]:txt["off"] + txt["size"]]
ins = list(md.disasm(code, txt["addr"]))
idx = {i.address: k for k, i in enumerate(ins)}

print("=== 字符串引用（ldr[pc] + add pc） ===")
refs = []
for k, i in enumerate(ins):
    if i.mnemonic != "ldr" or "pc," not in i.op_str: continue
    try:
        imm = int(i.op_str.split("#")[-1].rstrip("]").strip(), 0)
    except Exception:
        continue
    la = (i.address + 8 + imm)
    o = txt["off"] + (la - txt["addr"])
    if not (0 <= o < len(b) - 4): continue
    v, = struct.unpack_from("<I", b, o)
    # 后续 1~3 条里找 add rX, pc, rX
    for j in range(k + 1, min(k + 4, len(ins))):
        n = ins[j]
        if n.mnemonic == "add" and "pc," in n.op_str:
            P2 = n.address + 8
            t = P2 + v
            s = rostr(t)
            if s:
                refs.append((i.address, t, s))
                print(f"  @0x{i.address:05X} → 0x{t:05X}  {s!r}")
            break

def func_of(a):
    best = max([x for x in syms if x <= a] or [0])
    return best, syms.get(best, "?")

def dis(start, size):
    nxt = min([x for x in syms if x > start] or [start + size])
    size = min(size, nxt - start)
    print(f"\n--- 0x{start:05X} <{syms.get(start,'?')}> ({size} 字节) ---")
    for i in ins[idx[start]:] if start in idx else []:
        if i.address >= start + size: break
        extra = ""
        if i.mnemonic in ("bl", "b", "blx"):
            try:
                t = int(i.op_str.replace("#", ""), 0)
                if t in pltmap: extra = f"  <{pltmap[t]}>"
                elif t in syms: extra = f"  <{syms[t]}>"
            except Exception: pass
        print(f"  0x{i.address:05X}: {i.mnemonic:<8} {i.op_str}{extra}")

seen = []
for a, t, s in refs:
    f = func_of(a)[0]
    if f not in seen: seen.append(f)
print("\n引用所在函数:", ", ".join(f"0x{x:05X}<{syms.get(x,'?')}>" for x in seen))
for f in seen:
    dis(f, 0x300)
