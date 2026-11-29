# -*- coding: utf-8 -*-
"""从 libezx-cmseccert.so 里抽字符串，定位策略文件路径与环境变量名。"""
import re, os

ROOT = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R"
FILES = [
    r"CG43\usr\lib\ezx\lib\libezx-cmseccert.so",
    r"CG43\usr\lib\ezx\lib\libezxaid.so.1.0.0",
]
KW = ("cmsec", "appwrite", "certmgt", "policy", "POLICY", "securesetup", "ezx_user",
      "download", "cmsec_", "CERT", "cert")

lines = []
for rel in FILES:
    p = os.path.join(ROOT, rel)
    if not os.path.isfile(p):
        lines.append("缺文件：" + rel)
        continue
    blob = open(p, "rb").read()
    lines.append("=" * 78)
    lines.append("%s（%d B）" % (rel, len(blob)))
    strs = [(m.start(), m.group().decode("latin-1"))
            for m in re.finditer(rb"[\x20-\x7e]{4,}", blob)]
    keep = set()
    for i, (off, s) in enumerate(strs):
        if any(k in s for k in KW):
            for j in range(max(0, i - 2), min(len(strs), i + 3)):
                keep.add(j)
    for i in sorted(keep):
        off, s = strs[i]
        lines.append("  %06X  %s" % (off, s[:150]))

open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "cmsec_strings.txt"),
     "w", encoding="utf-8").write("\n".join(lines))
print("done")
