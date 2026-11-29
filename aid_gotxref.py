# -*- coding: utf-8 -*-
"""libezxaid.so：GOT-base 跟踪，解出字符串的真实引用函数（按 .dynsym 函数边界分帧）"""
import struct, capstone, collections

P = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxaid.so.1.0.0"
b = open(P, "rb").read()
e_shoff, = struct.unpack_from("<I", b, 0x20)
she, sn, ss = struct.unpack_from("<HHH", b, 0x2E)
secs = [struct.unpack_from("<IIIIIIIIII", b, e_shoff + i * she) for i in range(sn)]
sh = secs[ss]
nm = lambda x: b[sh[4] + x:sh[4] + x + 60].split(b"\x00")[0].decode()
S = {nm(s[0]): s for s in secs}
print("=== 全部 section ===")
for k in sorted(S, key=lambda x: S[x][3]):
    s = S[k]
    if s[5] > 0 and s[1] != 8:
        print(f"  {k:<22} addr=0x{s[3]:08X} off=0x{s[4]:07X} size=0x{s[5]:07X}")

dyn = S[".dynsym"]; dstr = secs[dyn[6]]
txt = S[".text"]; got = S[".got"]
ro = S[".rodata"]; da = S[".data"]
plt = S[".plt"]; rel = S[".rel.plt"]

syms = []
for i in range(dyn[5] // 16):
    o = dyn[4] + i * 16
    n, val, sz, info, oth, shndx = struct.unpack_from("<IIIBBH", b, o)
    s = b[dstr[4] + n:dstr[4] + n + 80].split(b"\x00")[0].decode("latin1")
    if s and (info & 0xF) == 2 and sz and txt[3] <= val < txt[3] + txt[5]:
        syms.append((val, sz, s))
FUNC = sorted(syms)

pltmap = {}
for i in range(rel[5] // 8):
    info = struct.unpack_from("<I", b, rel[4] + i * 8 + 4)[0]
    o = dyn[4] + (info >> 8) * 16
    n = struct.unpack_from("<I", b, o)[0]
    pltmap[plt[3] + 20 + i * 12] = b[dstr[4] + n:dstr[4] + n + 60].split(b"\x00")[0].decode("latin1")

def sec_of(a):
    for k, s in S.items():
        if s[1] != 8 and s[3] <= a < s[3] + s[5]:
            return k, s
    return None, None

def cstr(a):
    if ro[3] <= a < ro[3] + ro[5]:
        o = ro[4] + a - ro[3]
        t = b[o:o + 140].split(b"\x00")[0]
        if len(t) >= 3 and all(32 <= c < 127 for c in t):
            return t.decode("latin1")
    return None

md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
md.skipdata = True

hit = collections.defaultdict(list)   # func -> [string]
n_func = 0
for start, size, fname in FUNC:
    n_func += 1
    regs = {}
    code = b[txt[4] + start - txt[3]:][:size]
    for ins in md.disasm(code, start):
        if ins.id == 0:
            regs.clear()
            continue
        m, op = ins.mnemonic, ins.op_str
        try:
            if m == "ldr" and "[pc," in op and "]" in op:
                dst = op.split(",")[0].strip()
                imm = int(op.split("#")[1].rstrip("]").strip(), 0)
                la = ins.address + 8 + imm
                k, s = sec_of(la)
                if s:
                    regs[dst] = ("lit", struct.unpack_from("<I", b, s[4] + la - s[3])[0])
                else:
                    regs.pop(dst, None)
                continue
            if m == "add" and ", pc," in op:
                dst = op.split(",")[0].strip()
                src = op.split(",")[2].strip()
                if src in regs and regs[src][0] == "lit":
                    regs[dst] = ("base", ins.address + 8 + regs[src][1])
                else:
                    regs.pop(dst, None)
                continue
            if m == "ldr" and "[" in op and "#" in op and "pc" not in op:
                dst = op.split(",")[0].strip()
                base = op.split("[")[1].split(",")[0].strip()
                imm = int(op.split("#")[1].rstrip("]").strip(), 0)
                if base in regs and regs[base][0] == "base":
                    slot = regs[base][1] + imm
                    k, s = sec_of(slot)
                    if s and k in (".got", ".data"):
                        w = struct.unpack_from("<I", b, s[4] + slot - s[3])[0]
                        t = cstr(w)
                        if t:
                            hit[fname].append(t)
                    regs[dst] = ("unk",)
                elif base == "pc":
                    pass
                else:
                    regs.pop(dst, None)
                continue
            if m in ("mov", "add", "sub", "orr", "eor", "ldr", "ldrb", "ldrh", "pop", "adr", "movw", "movt", "lsl", "lsr", "asr", "and", "bic", "mvn"):
                regs.pop(op.split(",")[0].strip(), None)
        except Exception:
            continue

print(f"\n扫描函数 {n_func} 个；解析出字符串引用 {sum(len(v) for v in hit.values())} 处")
KEY = ("devdomain", "cmseccert", "Mpkg", "MotorolaJ2me", "Package invalid", "certmgt",
       "securesetup", "Verify", "policy", "timestamp", "untrusted", "Trusted", "Native")
print("\n=== 命中函数（按关键串） ===")
for fn in sorted(hit):
    strs = sorted(set(hit[fn]))
    if any(k in s for s in strs for k in KEY):
        print(f"\n  {fn}   (0x{ [a for a,s2,n in FUNC if n==fn][0]:06X} )" if fn in [n for a, s2, n in FUNC] else f"\n  {fn}")
        for s in strs:
            print(f"      {s}")
