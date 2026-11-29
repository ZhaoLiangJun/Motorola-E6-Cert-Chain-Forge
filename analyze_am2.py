# -*- coding: utf-8 -*-
"""第二轮：am 的注册表路径、SysRegistry 结构统计、SysMime 全量键。"""
import io, os, re, collections

BASE = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\SYSqtapp\am"
OUT = r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat\am_report2.txt"

b = io.open(os.path.join(BASE, "am"), "rb").read()
ss = re.findall(rb"[ -~]{4,}", b)
ss = [s.decode("ascii", "replace") for s in ss]
lines = []
lines.append("### am 中含 Sys/Registry/Mime/ezxlocal 的字符串")
for s in sorted(set(ss)):
    if re.search(r"(Sys\w*|Registry|Mime|ezxlocal|\.desktop|\.cfg|/mmc|/usr/local|preload)", s):
        lines.append("  " + s)

reg = io.open(os.path.join(BASE, "SysRegistry"), encoding="utf-8", errors="replace").read()
secs = re.findall(r"\[([0-9a-fA-F-]{36})\]", reg)
lines.append("\n### SysRegistry 共 %d 段" % len(secs))
types = collections.Counter(re.findall(r"Type\s*=\s*(\d+)", reg))
attrs = collections.Counter(re.findall(r"Attribute\s*=\s*(\d+)", reg))
names = re.findall(r"Name\s*=\s*(.*)", reg)
dirs = re.findall(r"Directory\s*=\s*(.*)", reg)
execs = re.findall(r"Exec\s*=\s*(.*)", reg)
lines.append("Type 分布: %s" % dict(types))
lines.append("Attribute 分布: %s" % dict(attrs))
lines.append("Name 清单(%d): %s" % (len(names), " | ".join(n.strip() for n in names)))
lines.append("Directory 清单(%d): %s" % (len(dirs), " | ".join(d.strip() for d in dirs)))
lines.append("Exec 清单(%d): %s" % (len(execs), " | ".join(e.strip() for e in execs)))

mime = io.open(os.path.join(BASE, "SysMime"), encoding="utf-8", errors="replace").read()
keys = re.findall(r"\[(.*?)\]", mime)
lines.append("\n### SysMime 共 %d 个 MIME 段" % len(keys))
lines.append("  " + " | ".join(keys))

tree = io.open(os.path.join(BASE, "SysMenuTree"), encoding="utf-8", errors="replace").read()
lines.append("\n### SysMenuTree 段头")
for m in re.finditer(r"\[([0-9a-fA-F-]{36})\]", tree):
    lines.append("  " + m.group(1))

io.open(OUT, "w", encoding="utf-8").write("\n".join(lines))
print("ok", os.path.getsize(OUT))
