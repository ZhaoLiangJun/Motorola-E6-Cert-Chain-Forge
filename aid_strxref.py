# -*- coding: utf-8 -*-
"""libezxaid.so：跟踪 ldr pc-rel + add pc 模式，找出字符串的真实引用函数"""
import struct, capstone

P = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxaid.so.1.0.0"
b = open(P, "rb").read()
e_shoff, = struct.unpack_from("<I", b, 0x20)
she, sn, ss = struct.unpack_from("<HHH", b, 0x2E)
secs = [struct.unpack_from("<IIIIIIIIII", b, e_shoff + i * she) for i in range(sn)]
sh = secs[ss]
nm = lambda x: b[sh[4] + x:sh[4] + x + 60].split(b"\x00")[0].decode()
S = {nm(s[0]): s for s in secs}
dyn = S[".dynsym"]; dstr = secs[dyn[6]]
txt = S[".text"]

syms = []
for i in range(dyn[5] // 16):
    o = dyn[4] + i * 16
    n, val, sz, info, oth, shndx = struct.unpack_from("<IIIBBH", b, o)
    s = b[dstr[4] + n:dstr[4] + n + 80].split(b"\x00")[0].decode("latin1")
    if s and (info & 0xF) == 2 and sz:
        syms.append((val, sz, s))
print(f"FUNC 符号数 = {len(syms)} ; .text = 0x{txt[3]:X} +{txt[5]}B")

def sec_of(a):
    for k, s in S.items():
        if s[3] <= a < s[3] + s[5]:
            return k, s
    return None, None

def cstr(a):
    k, s = sec_of(a)
    if not s: return None
    o = s[4] + a - s[3]
    if o < 0 or o >= s[5]: return None
    t = b[o:o + 120].split(b"\x00")[0]
    if len(t) >= 4 and all(32 <= c < 127 for c in t):
        return t.decode("latin1")
    return None

md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
md.detail = False

def walk(start, size, fname):
    code = b[txt[4] + start - txt[3]:][:size]
    regs = {}
    out = []
    for ins in md.disasm(code, start):
        m, op = ins.mnemonic, ins.op_str
        if m == "ldr" and "[pc," in op:
            try:
                r = op.split(",")[0].strip()
                imm = int(op.split("#")[1].rstrip("]").strip(), 0)
                la = ins.address + 8 + imm
                k, s = sec_of(la)
                if s:
                    v, = struct.unpack_from("<I", b, s[4] + la - s[3])
                    regs[r] = v
            except Exception:
                pass
            continue
        if m == "add" and "pc," in op and op.startswith("r"):
            try:
                dst = op.split(",")[0].strip()
                src = op.split(",")[2].strip()
                if src in regs:
                    target = ins.address + 8 + regs[src]
                    t = cstr(target)
                    if t:
                        out.append((ins.address, fname, t))
            except Exception:
                pass
            continue
        # 其他改写目的寄存器的指令：清掉该寄存器的已知值
        if m in ("mov", "adr", "add", "sub", "ldr", "pop", "mvns", "lsl", "lsr", "orr") and op.split(",")[0].strip() in regs and not (m == "add" and "pc," in op):
            regs.pop(op.split(",")[0].strip(), None)
    return out

results = []
for a, sz, n in syms:
    if txt[3] <= a < txt[3] + txt[5]:
        results += walk(a, sz, n)

print(f"\n=== 解析出的字符串引用（共 {len(results)} 处，仅列关键） ===")
KEY = ("devdomain", "cmseccert", "Mpkg", "MotorolaJ2me", "Package invalid", "certmgt",
       "securesetup", "CM_SEC", "Verify", "untrusted", "Trusted", "policy", "timestamp")
for ad, fn, t in results:
    if any(k in t for k in KEY):
        print(f"  0x{ad:06X}  {fn:<46} \"{t}\"")

print("\n=== 全部字符串引用去重（按函数） ===")
byname = {}
for ad, fn, t in results:
    byname.setdefault(fn, []).append(t)
for fn in byname:
    if any(k in x for x in byname[fn] for k in KEY):
        print(f"  {fn}:")
        for x in sorted(set(byname[fn])):
            print(f"      {x}")
