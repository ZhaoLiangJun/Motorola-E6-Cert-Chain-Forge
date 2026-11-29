# -*- coding: utf-8 -*-
"""libezxaid.so：skipdata 全量扫描 + ldr pc 字面池 xref 解析"""
import struct, capstone, collections

P = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxaid.so.1.0.0"
b = open(P, "rb").read()
e_shoff, = struct.unpack_from("<I", b, 0x20)
she, sn, ss = struct.unpack_from("<HHH", b, 0x2E)
secs = [struct.unpack_from("<IIIIIIIIII", b, e_shoff + i * she) for i in range(sn)]
sh = secs[ss]
nm = lambda x: b[sh[4] + x:sh[4] + x + 60].split(b"\x00")[0].decode()
S = {nm(s[0]): s for s in secs}
dyn = S[".dynsym"]; dstr = secs[dyn[6]]
txt = S[".text"]; ro = S[".rodata"]

syms = []
for i in range(dyn[5] // 16):
    o = dyn[4] + i * 16
    n, val, sz, info, oth, shndx = struct.unpack_from("<IIIBBH", b, o)
    s = b[dstr[4] + n:dstr[4] + n + 80].split(b"\x00")[0].decode("latin1")
    if s and (info & 0xF) == 2 and sz:
        syms.append((val, sz, s))
FUNC = sorted([(a, n) for a, sz, n in syms])

def cstr(a):
    if ro[3] <= a < ro[3] + ro[5]:
        o = ro[4] + a - ro[3]
        t = b[o:o + 120].split(b"\x00")[0]
        if len(t) >= 3 and all(32 <= c < 127 for c in t):
            return t.decode("latin1")
    return None

def func_of(a):
    lo = None
    for fa, fn in FUNC:
        if fa <= a: lo = (fa, fn)
        else: break
    return lo

md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
md.skipdata = True
md.detail = False

print("=== 全量扫描 .text ===")
insns = list(md.disasm(b[txt[4]:txt[4] + txt[5]], txt[3]))
print(f"解出指令/数据块 {len(insns)} 个")

pool = {}   # 字面池地址 -> (指令地址, 值与目标)
xref = []
for ins in insns:
    if ins.id == 0:  # skiperdata
        continue
    if ins.mnemonic == "ldr" and "[pc," in ins.op_str:
        try:
            imm = int(ins.op_str.split("#")[1].rstrip("]").strip(), 0)
            la = ins.address + 8 + imm
            v, = struct.unpack_from("<I", b, txt[4] + la - txt[3])
            t = cstr(v)
            if t:
                xref.append((ins.address, t, v))
        except Exception:
            pass
    if ins.mnemonic == "add" and ", pc," in ins.op_str:
        try:
            src = ins.op_str.split(",")[2].strip()
            for ins0 in insns:
                pass
        except Exception:
            pass

print(f"\n=== 直接 ldr 字面串（绝对地址）: {len(xref)} 处 ===")
byfunc = collections.defaultdict(list)
for a, t, v in xref:
    f = func_of(a)
    byfunc[f[1] if f else "?"].append((a, t))

KEY = ("devdomain", "cmseccert", "Mpkg", "MotorolaJ2me", "Package invalid", "certmgt",
       "securesetup", "CM_SEC", "Verify", "untrusted", "Trusted", "policy", "timestamp",
       "MimeType", "Desktop")
for fn in sorted(byfunc):
    strs = sorted(set(t for a, t in byfunc[fn]))
    if any(k in s for s in strs for k in KEY):
        print(f"\n  --- {fn} ---")
        for s in strs:
            print(f"      {s}")
