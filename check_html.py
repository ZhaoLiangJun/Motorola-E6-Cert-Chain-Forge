# -*- coding: utf-8 -*-
import re
p = "E6CertChainForge_使用说明.html"
s = open(p, encoding="utf-8").read()
print("bytes", len(s.encode("utf-8")))
print("section open/close", s.count("<section>"), s.count("</section>"))
print("h2:", re.findall(r"<h2>(.*?)</h2>", s))
print("img refs:", re.findall(r'src="(assets/[^"]+)"', s))
print("MScreen 出现次数:", s.count("MScreen"))
