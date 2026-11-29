# -*- coding: utf-8 -*-
"""在 libsc_client.so 中定位 sc.policy / imap 的读取与解析代码"""
import struct, capstone

P = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\libsc_client.so.1.0.0"
b = open(P, "rb").read()
e_shoff, = struct.unpack_from("<I", b, 0x20)
e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", b, 0x2E)
secs = []
for i in range(e_shnum):
    o = e_shoff + i * e_shentsize
    f = struct.unpack_from("<IIIIIIIIII", b, o)
    secs.append(dict(name=f[0], typ=f[1], addr=f[3], off=f[4], size=f[5], link=f[6], info=f[7], entsize=f[9]))
sh = secs[e_shstrndx]
nm = lambda x: b[sh["off"] + x:sh["off"] + x + 60].split(b"\x00")[0].decode()
S = {nm(s["name"]): s for s in secs}

txt, ro = S[".text"], S[".rodata"]
dyn, dstr = S[".dynsym"], secs[S[".dynsym"]["link"]]
syms = {}
for i in range(dyn["size"] // 16):
    o = dyn["off"] + i * 16
    n, val, sz, info, oth, shndx = struct.unpack_from("<IIIBBH", b, o)
    s = b[dstr["off"] + n:dstr["off"] + n + 80].split(b"\x00")[0].decode("latin1")
    if s: syms.setdefault(val, s)

# .rel.plt → PLT 桩映射
rel = S[".rel.plt"]
plt = S[".plt"]
pltmap = {}
for i in range(rel["size"] // 8):
    off, info = struct.unpack_from("<II", b, rel["off"] + i * 8)
    si = info >> 8
    o = dyn["off"] + si * 16
    n = struct.unpack_from("<I", b, o)[0]
    name = b[dstr["off"] + n:dstr["off"] + n + 60].split(b"\x00")[0].decode("latin1")
    stub = plt["addr"] + 20 + i * 12       # .plt 头 20 字节, 每桩 12
    pltmap[stub] = name

def rostr(addr):
    if not (ro["addr"] <= addr < ro["addr"] + ro["size"]): return None
    o = ro["off"] + (addr - ro["addr"])
    s = b[o:o + 80].split(b"\x00")[0]
    try: return s.decode("latin1")
    except Exception: return None

# 扫描字面池中的 rodata 引用
print("=== .text 中对 .rodata 的引用（字面池） ===")
hits = []
for o in range(txt["off"], txt["off"] + txt["size"] - 3, 4):
    A = txt["addr"] + (o - txt["off"])
    L, = struct.unpack_from("<I", b, o)
    t = A + L
    s = rostr(t)
    if s:
        hits.append((A, t, s))
        print(f"  池@0x{A:05X} → 0x{t:05X}  {s!r}")

def func_of(addr):
    best = 0
    for a, n in syms.items():
        if a <= addr and a > best:
            best = a
    return best, syms.get(best, "?")

md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
def dis(start, size):
    print(f"\n--- 0x{start:05X} ({func_of(start)[1]}) ---")
    code = b[txt["off"] + (start - txt["addr"]): txt["off"] + (start - txt["addr"]) + size]
    for i in md.disasm(code, start):
        extra = ""
        if "bl" in i.mnemonic or "b" == i.mnemonic:
            try:
                tgt = int(i.op_str.replace("#", ""), 0)
                if tgt in pltmap: extra = f"  <{pltmap[tgt]}>"
                elif tgt in syms: extra = f"  <{syms[tgt]}>"
            except Exception: pass
        if "ldr" in i.mnemonic and "pc," in i.op_str:
            try:
                imm = int(i.op_str.split("#")[-1].rstrip("]"), 0)
                la = i.address + 8 + imm
                o2 = txt["off"] + (la - txt["addr"])
                lit, = struct.unpack_from("<I", b, o2)
                extra = f"   ; [0x{la:05X}]=0x{lit:08X}"
                s = rostr(la + lit)
                if s: extra += f' "{s}"'
            except Exception: pass
        print(f"  0x{i.address:05X}: {i.mnemonic:<8} {i.op_str}{extra}")

# 打印所有引用点的所属函数
uniq = sorted({func_of(A)[0] for A, t, s in hits})
print("\n引用所在函数:", ", ".join(f"0x{a:05X}({syms.get(a,'?')})" for a in uniq))
for a in uniq:
    nxt = min([x for x in syms if x > a] or [a + 0x200])
    dis(a, min(nxt - a, 0x180))
