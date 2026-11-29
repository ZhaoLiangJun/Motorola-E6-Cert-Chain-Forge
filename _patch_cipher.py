# -*- coding: utf-8 -*-
"""把旧 _cipher_dialog 块替换成新的 _tab_cipher 实现（按行边界替换）。"""
p = "E6CertChainForge.py"
lines = open(p, encoding="utf-8").read().split("\n")
new = open("_cipher_tab.py", encoding="utf-8").read().rstrip("\n").split("\n")
s = next(i for i, l in enumerate(lines) if l.strip().startswith("def _cipher_dialog"))
e = next(i for i, l in enumerate(lines) if l.strip().startswith("def _cipher_fill"))
assert s < e, (s, e)
out = lines[:s] + new + [""] + lines[e:]
open(p, "w", encoding="utf-8", newline="\n").write("\n".join(out))
print("replaced lines", s + 1, "..", e, "with", len(new))
