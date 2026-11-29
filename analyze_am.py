# -*- coding: utf-8 -*-
"""本地静态分析 /usr/SYSqtapp/am 下的三个可执行文件（只读，不改原文件）。"""
import io, os, re, struct, sys

BASE = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\SYSqtapp\am"
OUT = r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat\am_report.txt"

def elf_info(path):
    b = io.open(path, "rb").read()
    info = {}
    info["size"] = len(b)
    info["magic"] = b[:4]
    if b[:4] == b"\x7fELF":
        info["class"] = {1: "ELF32", 2: "ELF64"}.get(b[4])
        info["endian"] = {1: "little", 2: "big"}.get(b[5])
        info["type"] = {1: "REL", 2: "EXEC", 3: "DYN(PIE/.so)", 4: "CORE"}.get(struct.unpack("<H", b[16:18])[0])
        info["machine"] = {40: "ARM", 3: "x86", 183: "AArch64"}.get(struct.unpack("<H", b[18:20])[0])
    return b, info

def strings_of(b, minlen=4):
    pat = re.compile(rb"[ -~]{%d,}" % minlen)
    return [s.decode("ascii", "replace") for s in pat.findall(b)]

def dump(name):
    path = os.path.join(BASE, name)
    b, info = elf_info(path)
    ss = strings_of(b)
    lines = []
    lines.append("=" * 70)
    lines.append("%s  %d B  %s" % (name, info["size"], info))
    lines.append("strings: %d" % len(ss))
    keys = ["SysRegistry", "SysMenuTree", "SysMime", "SYSqtapp", "statmem", "memprog",
            "idlefetch", "fetchdb", "/proc", "meminfo", "usage", "Usage", "version",
            "libezx", ".so", "socket", "daemon", "appmgr", "AM_", "MENU", "MIME"]
    hit = []
    for s in ss:
        if any(k in s for k in keys):
            hit.append(s)
    lines.append("--- 关键字符串 %d 条 ---" % len(hit))
    for s in hit[:200]:
        lines.append("  " + s)
    lines.append("--- 前 60 条普通字符串 ---")
    for s in ss[:60]:
        lines.append("  " + s)
    return "\n".join(lines)

rep = []
for n in ("am", "idlefetchdb", "statmemprog"):
    rep.append(dump(n))
io.open(OUT, "w", encoding="utf-8").write("\n".join(rep))
print("written", OUT, os.path.getsize(OUT))
