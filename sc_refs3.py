# -*- coding: utf-8 -*-
"""按函数逐个反汇编 libsc_client.so，定位字符串引用与解析逻辑"""
import struct, capstone

P = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\libsc_client.so.1.0.0"
b = open(P, "rb").read()
e_shoff, = struct.unpack_from("<I", b, 0x20)
she, sn, ss = struct.unpack_from("<HHH", b, 0x2E)
secs = []
for i in range(sn):
    o = e_shoff + i * she
    f = struct.unpack_from("<IIIIIIIIII", b, o)
    secs.append(dict(name=f[0], addr=f[3], off=f[4], size=f[5], link=f[6]))
nmx = (lambda x: b[secs[ss]["off"] + x: secs[ss]["off"] + x + 60].split(b"\x00")[0].decode())
S = {nmx(s["name"]): s for s in secs}
txt, ro = S[".text"], S[".rodata"]
dyn, dstr = S[".dynsym"], secs[S[".dynsym"]["link"]]
rel, plt = S[".rel.plt"], S[".plt"]

funcs, pltmap = {}, {}
for i in range(dyn["size"] // 16):
    o = dyn["off"] + i * 16
    n, val, sz, info, oth, shndx = struct.unpack_from("<IIIBBH", b, o)
    s = b[dstr["off"] + n:dstr["off"] + n + 80].split(b"\x00")[0].decode("latin1")
    if s and (info & 0xF) == 2 and val and sz:
        funcs[val] = (s, sz)
for i in range(rel["size"] // 8):
    info, = struct.unpack_from("<II", b, rel["off"] + i * 8)[1:2]
    o = dyn["off"] + (info >> 8) * 16
    n = struct.unpack_from("<I", b, o)[0]
    pltmap[plt["addr"] + 20 + i * 12] = b[dstr["off"] + n:dstr["off"] + n + 60].split(b"\x00")[0].decode("latin1")

def rostr(a):
    if not (ro["addr"] <= a < ro["addr"] + ro["size"]): return None
    o = ro["off"] + (a - ro["addr"])
    return b[o:o + 90].split(b"\x00")[0].decode("latin1")

md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
print("=== 函数内字符串引用 ===")
refs = {}
for start, (name, size) in sorted(funcs.items()):
    if not (txt["addr"] <= start < txt["addr"] + txt["size"]): continue
    code = b[txt["off"] + start - txt["addr"]:][:size]
    ins = list(md.disasm(code, start))
    for k, i in enumerate(ins):
        if i.mnemonic != "ldr" or "pc," not in i.op_str: continue
        try:
            imm = int(i.op_str.split("#")[-1].rstrip("]").strip(), 0)
        except Exception:
            continue
        la = i.address + 8 + imm
        o = txt["off"] + (la - txt["addr"])
        if not (0 <= o < len(b) - 4): continue
        v, = struct.unpack_from("<I", b, o)
        for j in range(k + 1, min(k + 5, len(ins))):
            n2 = ins[j]
            if n2.mnemonic == "add" and "pc," in n2.op_str:
                t = n2.address + 8 + v
                s = rostr(t)
                if s:
                    refs.setdefault(name, []).append((n2.address, s))
                    print(f"  {name:<28} @0x{i.address:05X} -> {s!r}")
                break
print("\n=== 关键函数反汇编 ===")
def dis(name, limit=None):
    st = [a for a, (n, z) in funcs.items() if n == name]
    if not st:
        print(f"  [{name}] 不在导出表"); return
    start = st[0]; size = funcs[start][1]
    print(f"\n######## {name} @0x{start:05X} ({size} 字节) ########")
    code = b[txt["off"] + start - txt["addr"]:][:size]
    for i in md.disasm(code, start):
        extra = ""
        if i.mnemonic in ("bl", "b", "blx"):
            try:
                t = int(i.op_str.replace("#", ""), 0)
                if t in pltmap: extra = f"   <{pltmap[t]}>"
                elif t in funcs: extra = f"   <{funcs[t][0]}>"
            except Exception: pass
        if i.mnemonic == "ldr" and "pc," in i.op_str:
            try:
                imm = int(i.op_str.split("#")[-1].rstrip("]").strip(), 0)
                la = i.address + 8 + imm
                o = txt["off"] + (la - txt["addr"])
                v, = struct.unpack_from("<I", b, o)
                extra = f"   ; [0x{la:05X}]=0x{v:08X}"
                sd = rostr(la + v) if la + v else None
                if sd: extra += f' "{sd}"'
            except Exception: pass
        print(f"  0x{i.address:05X}: {i.mnemonic:<8} {i.op_str}{extra}")

for f in ("sc_perm_init", "sc_perm_check", "security_get_domaintype", "security_set_domaintype"):
    dis(f)
