# -*- coding: utf-8 -*-
"""libsc_util.so：字符串 + 导出符号 + 权限文件解析函数反汇编"""
import struct, capstone

P = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\libsc_util.so.1.0.0"
b = open(P, "rb").read()
e_shoff, = struct.unpack_from("<I", b, 0x20)
she, sn, ss = struct.unpack_from("<HHH", b, 0x2E)
secs = []
for i in range(sn):
    o = e_shoff + i * she
    secs.append(struct.unpack_from("<IIIIIIIIII", b, o))
sh = secs[ss]
nmx = lambda x: b[sh[4] + x:sh[4] + x + 60].split(b"\x00")[0].decode()
S = {nmx(s[0]): s for s in secs}
print("section:", {k: (hex(v[3]), hex(v[4]), v[5]) for k, v in S.items() if k in (".text", ".rodata", ".data", ".dynsym", ".plt", ".rel.plt")})

dyn, dstr = S[".dynsym"], secs[S[".dynsym"][6]]
syms = {}
for i in range(dyn[5] // 16):
    o = dyn[4] + i * 16
    n, val, sz, info, oth, shndx = struct.unpack_from("<IIIBBH", b, o)
    s = b[dstr[4] + n:dstr[4] + n + 80].split(b"\x00")[0].decode("latin1")
    if s:
        syms[val] = (s, sz, info & 0xF)
print("\n=== 符号 ===")
for a, (s, sz, t) in sorted(syms.items()):
    if t == 2 and sz:
        print(f"  {s:<38} 0x{a:05X} {sz}")

print("\n=== 字符串 ===")
for k in (".rodata", ".data"):
    s = S.get(k)
    if not s: continue
    cur = []
    for x in b[s[4]:s[4] + s[5]]:
        if 32 <= x <= 126:
            cur.append(chr(x))
        else:
            if len(cur) >= 4:
                print(f"  [{k}] {''.join(cur)}")
            cur = []

plt, rel = S[".plt"], S[".rel.plt"]
pltmap = {}
for i in range(rel[5] // 8):
    info, = (struct.unpack_from("<I", b, rel[4] + i * 8 + 4)[0],)
    o = dyn[4] + (info >> 8) * 16
    n = struct.unpack_from("<I", b, o)[0]
    pltmap[plt[3] + 20 + i * 12] = b[dstr[4] + n:dstr[4] + n + 60].split(b"\x00")[0].decode("latin1")

txt, ro = S[".text"], S[".rodata"]
def rostr(a):
    if ro[3] <= a < ro[3] + ro[5]:
        o = ro[4] + a - ro[3]
        return b[o:o + 90].split(b"\x00")[0].decode("latin1")

md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
def dis(start, size):
    name, sz, t = syms.get(start, ("?", 0, 0))
    print(f"\n######## 0x{start:05X} <{name}> ({size}B) ########")
    code = b[txt[4] + start - txt[3]:][:size]
    for i in md.disasm(code, start):
        extra = ""
        if i.mnemonic in ("bl", "b", "blx"):
            try:
                t2 = int(i.op_str.replace("#", ""), 0)
                if t2 in pltmap: extra = f"   <{pltmap[t2]}>"
                elif t2 in syms: extra = f"   <{syms[t2][0]}>"
                else: extra = f"   -> 0x{t2:05X}"
            except Exception: pass
        if "ldr" in i.mnemonic and "pc," in i.op_str:
            try:
                imm = int(i.op_str.split("#")[-1].rstrip("]").strip(), 0)
                la = i.address + 8 + imm
                o = txt[4] + la - txt[3]
                v, = struct.unpack_from("<I", b, o)
                extra = f"   ; [0x{la:05X}]=0x{v:08X}"
                s = rostr(la + v)
                if s: extra += f' "{s}"'
            except Exception: pass
        print(f"  0x{i.address:05X}: {i.mnemonic:<8} {i.op_str}{extra}")

for a, (s, sz, t) in sorted(syms.items()):
    if t == 2 and sz and s.startswith("sc_util_get_perms"):
        dis(a, sz)
    if t == 2 and sz and s in ("sc_util_verify_permission_file", "sc_util_app_to_perm_fullpath"):
        dis(a, sz)
