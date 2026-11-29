# -*- coding: utf-8 -*-
"""v2.8：PFX 创建/读取/导出 + 证书工具入口。"""
import os, sys, tempfile, shutil
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e6forge as fg

td = tempfile.mkdtemp(prefix="e6p28_")
fails = []
def chk(n, ok, extra=""):
    print(("[ OK ] " if ok else "[FAIL] ") + n + ("" if not extra else "  -> " + str(extra)[:150]))
    if not ok: fails.append(n)

c = fg.Chain("162").generate()
pfx = os.path.join(td, "leaf.pfx")
r = fg.make_pfx(c.leaf_der, c.leaf_key, pfx, "pass123", [c.root_der, c.hab_der])
chk("PFX 已创建", os.path.isfile(pfx) and r["size"] > 3000, r["size"])
chk("PFX 带密码", r["encrypted"])
chk("PFX 装入两张中间/根", r["chain_len"] == 2, r["chain_len"])

info = fg.read_pfx(pfx, "pass123")
chk("读回 3 张证书", len(info["certs"]) == 3, len(info["certs"]))
chk("读回私钥 2048 位", info["key"] is not None and info["key_bits"] == 2048)
chk("leaf 就是签名证书", info["leaf"].serial_number == 0x06A6, hex(info["leaf"].serial_number))

try:
    fg.read_pfx(pfx, "wrong")
    chk("错密码应报错", False)
except ValueError as e:
    chk("错密码提示明确", "密码不对" in str(e), e)

lines = fg.pfx_lines(pfx, "pass123")
chk("报告含 3 段证书", sum(1 for x in lines if x.startswith("[")) == 3)
chk("报告标注私钥位数", any("RSA 2048" in x for x in lines))

out = os.path.join(td, "pem")
x = fg.pfx_extract(pfx, "pass123", out)
chk("导出 cert/key/chain", x["key"] and x["count"] == 3 and len(x["files"]) == 5, x)
chk("key.pem 能再加载", hasattr(fg.load_key_any(os.path.join(out, "key.pem")), "private_numbers"))

pfx2 = os.path.join(td, "nopass.pfx")
r2 = fg.make_pfx(c.leaf_der, c.leaf_key, pfx2, None)
chk("无密码 pfx 也能建", os.path.isfile(pfx2) and not r2["encrypted"])
chk("无密码 pfx 可读回", fg.read_pfx(pfx2, None)["key"] is not None)

shutil.rmtree(td, ignore_errors=True)
print("\n共 13 项，失败 %d" % len(fails))
sys.exit(1 if fails else 0)
