# -*- coding: utf-8 -*-
"""反汇编 libsc_client.so 里的权限解析函数（ARM/Thumb 自动判定）"""
import struct, capstone

P = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\libsc_client.so.1.0.0"
b = bytearray(open(P, "rb").read())
e_shoff, = struct.unpack_from("<I", b, 0x20)
e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", b, 0x2E)
secs = []
for i in range(e_shnum):
    o = e_shoff + i * e_shentsize
    f = struct.unpack_from("<IIIIIIIIII", b, o)
    secs.append(dict(name=f[0], typ=f[1], addr=f[3], off=f[4], size=f[5], link=f[6]))
shstr = secs[e_shstrndx]
def sname(x):
    return b[shstr["off"] + x:shstr["off"] + x + 60].split(b"\x00")[0].decode()
S = {sname(s["name"]): s for s in secs}

# 内存映像
mem = {}
for s in secs:
    if s["typ"] != 8 and s["size"]:
        mem[s["addr"]] = (s["off"], s["size"])

def read(addr, n):
    for a, (off, sz) in mem.items():
        if a <= addr < a + sz:
            return bytes(b[off + (addr - a):off + (addr - a) + n])
    return b"\x00" * n

def cstr(addr):
    raw = b""
    for i in range(addr, addr + 200):
        for a, (off, sz) in mem.items():
            if a <= i < a + sz:
                ch = b[off + (i - a)]
                break
        else:
            return raw.decode("latin1")
        if ch == 0: break
        raw += bytes([ch])
    return raw.decode("latin1")

ro = S[".rodata"]
RO_END = ro["addr"] + ro["size"]

def syms():
    ds = S[".dynsym"]; dstr = secs[ds["link"]]
    out = {}
    for i in range(ds["size"] // 16):
        o = ds["off"] + i * 16
        nm, val, sz, info, other, shndx = struct.unpack_from("<IIIBBH", b, o)
        n = b[dstr["off"] + nm:dstr["off"] + nm + 80].split(b"\x00")[0].decode("latin1")
        if n: out[val] = n
    return out
SYM = syms()

def dis(start, size, thumb):
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB if thumb else capstone.CS_MODE_ARM)
    md.detail = False
    code = read(start, size)
    print(f"\n{'='*80}\n函数 @0x{start:05X}  {SYM.get(start,'?')}  ({size} 字节, {'Thumb' if thumb else 'ARM'})")
    for i in md.disasm(code, start):
        extra = ""
        # 解析 ldr pc/reg, [pc, #imm] 的字面池
        if "ldr" in i.mnemonic and "pc," in i.op_str:
            try:
                imm = int(i.op_str.split("#")[-1].rstrip("]"), 0)
                la = ((i.address + 8) & ~3) + imm if thumb else i.address + 8 + imm
                lit = struct.unpack("<I", read(la, 4))[0]
                extra = f"   ; [0x{la:05X}] = 0x{lit:08X}"
                if RO_END > lit >= ro["addr"]:
                    extra += f' "{cstr(lit)}"'
                elif lit in SYM:
                    extra += f" <{SYM[lit]}>"
            except Exception:
                pass
        print(f"  0x{i.address:05X}: {i.mnemonic:<8} {i.op_str}{extra}")

# 找 .text 里引用 rodata 的位置，判断 25 条表怎么被消费
for f in [0x3618, 0x3074, 0x40AC]:
    dis(f, 0x120 if f == 0x40AC else 0xE4, thumb=False)
