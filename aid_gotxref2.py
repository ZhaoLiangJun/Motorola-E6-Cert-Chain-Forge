# -*- coding: utf-8 -*-
"""libezxaid.so：GOT 基址 + 寄存器偏移方式的字符串 xref 解析（最终版）"""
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
txt = S[".text"]; ro = S[".rodata"]; got = S[".got"]

syms = []
for i in range(dyn[5] // 16):
    o = dyn[4] + i * 16
    n, val, sz, info, oth, shndx = struct.unpack_from("<IIIBBH", b, o)
    s = b[dstr[4] + n:dstr[4] + n + 80].split(b"\x00")[0].decode("latin1")
    if s and (info & 0xF) == 2 and sz and txt[3] <= val < txt[3] + txt[5]:
        syms.append((val, sz, s))
FUNC = sorted(syms)
FADDR = {n: a for a, sz, n in FUNC}

def sec_of(a):
    for k, s in S.items():
        if s[1] != 8 and s[3] <= a < s[3] + s[5]:
            return k, s
    return None, None

def word(a):
    k, s = sec_of(a)
    if not s: return None
    o = s[4] + a - s[3]
    if o + 4 > len(b): return None
    return struct.unpack_from("<I", b, o)[0]

def cstr(a):
    if ro[3] <= a < ro[3] + ro[5]:
        o = ro[4] + a - ro[3]
        t = b[o:o + 140].split(b"\x00")[0]
        if len(t) >= 3 and all(32 <= c < 127 for c in t):
            return t.decode("latin1")
    return None

md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
md.skipdata = True

hit = collections.defaultdict(set)
stats = collections.Counter()

for start, size, fname in FUNC:
    regs = {}
    code = b[txt[4] + start - txt[3]:][:size]
    for ins in md.disasm(code, start):
        if ins.id == 0:
            continue                      # 字面池数据块：不清寄存器（池在使用后才出现）
        m, op = ins.mnemonic, ins.op_str
        try:
            # 1) ldr rX, [pc, #k]  → 字面值
            if m == "ldr" and "[pc," in op and "]" in op:
                dst = op.split(",")[0].strip()
                imm = int(op.split("#")[1].rstrip("]").strip(), 0)
                v = word(ins.address + 8 + imm)
                regs[dst] = ("lit", v) if v is not None else None
                continue
            # 2) add rX, pc, rY → GOT 基址
            if m == "add" and ", pc," in op:
                dst = op.split(",")[0].strip()
                src = op.split(",")[2].strip()
                r = regs.get(src)
                if r and r[0] == "lit":
                    regs[dst] = ("base", ins.address + 8 + r[1])
                    stats["gotbase"] += 1
                else:
                    regs[dst] = None
                continue
            # 3) add rX, rB, rO  (基址 + 偏移寄存器)
            if m in ("add", "sub") and op.count(",") == 2 and "pc" not in op:
                dst, r1, r2 = [x.strip() for x in op.split(",")]
                b1, b2 = regs.get(r1), regs.get(r2)
                if b1 and b1[0] == "base":
                    if b2 and b2[0] == "lit":
                        v = b1[1] + (b2[1] if m == "add" else -b2[1])
                        regs[dst] = ("addr", v)
                        t = cstr(v)
                        if t: hit[fname].add(t)
                    else:
                        regs[dst] = ("gotp", b1[1])
                else:
                    regs[dst] = None
                continue
            # 4) ldr rD, [rB, rO] / [rB, #imm]  → 从 GOT/数据区取值再解字符串
            if m == "ldr" and "[" in op:
                dst = op.split(",")[0].strip()
                inner = op.split("[")[1].rstrip("]")
                parts = [x.strip() for x in inner.split(",")]
                base = parts[0]
                off = parts[1] if len(parts) > 1 else "#0"
                rb = regs.get(base)
                if rb and rb[0] in ("base", "gotp"):
                    slot = None
                    if off.startswith("#"):
                        slot = rb[1] + int(off.lstrip("#"), 0)
                    else:
                        ro_ = regs.get(off)
                        if ro_ and ro_[0] == "lit":
                            slot = rb[1] + ro_[1]
                        else:
                            stats["unresolved_off"] += 1
                    if slot:
                        w = word(slot)
                        t = cstr(w) if w else None
                        if t:
                            hit[fname].add(t)
                            stats["resolved"] += 1
                    regs[dst] = None
                    continue
            # 其他写寄存器的指令
            if m in ("mov", "sub", "orr", "eor", "ldrb", "ldrh", "pop", "adr", "movw",
                     "movt", "lsl", "lsr", "asr", "and", "bic", "mvn", "mul"):
                regs[op.split(",")[0].strip()] = None
        except Exception:
            pass

print("统计:", dict(stats))
print(f"命中函数 {len(hit)} 个，字符串引用 {sum(len(v) for v in hit.values())} 条")
KEY = ("devdomain", "cmseccert", "Mpkg", "MotorolaJ2me", "Package invalid", "certmgt",
       "securesetup", "Verify", "policy", "timestamp", "untrusted", "Trusted", "Native", "173")
print("\n=== 关键命中 ===")
for fn in sorted(hit):
    strs = sorted(hit[fn])
    if any(k in s for s in strs for k in KEY):
        print(f"\n  {fn}  @0x{FADDR.get(fn,0):06X}")
        for s in strs:
            print(f"      {s}")
