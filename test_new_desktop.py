# -*- coding: utf-8 -*-
"""新建 .desktop（IDE 默认项）+ 签名注入的自检。"""
import base64
import os
import tempfile

import E6CertChainForge as g
import e6forge as fg

app = g.App()
app.update()
res = []

fields = app._nd_fields()
txt = app._nd_text()
res.append(("[OK] 表头 [Desktop Entry]" if txt.startswith("[Desktop Entry]\n") else "[FAIL] 无表头"))

want = {"Exec": "MCleaner", "Name": "信安易卫士", "Icon": "s.png", "BigIcon": "b.png",
        "Type": "2", "Daemon": "1", "OsVersion": "1", "Directory": "MCleaner"}
for k, v in want.items():
    got = [l.split("=", 1)[1] for l in txt.splitlines() if l.startswith(k + "=")]
    res.append("[OK] %s = %s" % (k, v) if got and got[0] == v else "[FAIL] %s 期望 %r 得到 %r" % (k, v, got))

keys = [l.split("=")[0] for l in txt.splitlines() if "=" in l and l.startswith(("BigIcon", "Icon", "Type"))]
res.append("[OK] 含 BigIcon/Icon" if "BigIcon" in keys and "Icon" in keys else "[FAIL] 图标键 %r" % keys[:3])

d = tempfile.mkdtemp(prefix="e6nd_")
p = os.path.join(d, "IDE.desktop")
open(p, "w", encoding="utf-8", newline="\n").write(txt)
res.append("[OK] 未签名落盘 %d B" % os.path.getsize(p) if os.path.getsize(p) > 100 else "[FAIL] 落盘")

chain = fg.Chain("162")
chain.generate()
exe = os.path.join(d, "IDE")
open(exe, "wb").write(b"\x7fELF" + bytes(range(256)))
rep = fg.write_desktop_file(txt, p, chain.leaf_key, chain.leaf_der, exe)
body = open(p, encoding="utf-8").read()
res.append("[OK] 注入 EzXApp 两键" if "EzXApp-Certificate-1-1=" in body and "EzXApp-Exec-RSA-SHA1=" in body
           else "[FAIL] 缺键")
res.append("[OK] 签名 256 B" if rep["sig_len"] == 256 else "[FAIL] 签名 %d B" % rep["sig_len"])

kd = fg.parse_desktop(body)
res.append("[OK] 证书段 = 链 leaf" if kd["EzXApp-Certificate-1-1"].strip() == base64.b64encode(chain.leaf_der).decode()
           else "[FAIL] 证书段不一致")

sig = base64.b64decode(kd["EzXApp-Exec-RSA-SHA1"].strip())
pub = chain.leaf_key.public_key()
data = open(exe, "rb").read()
ok = True
try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    pub.verify(sig, data, padding.PKCS1v15(), hashes.SHA1())
except Exception:
    ok = False
res.append("[OK] 公钥验签通过（SHA1+PKCS1v15）" if ok else "[FAIL] 验签失败")

tabs = [app.nb.tab(t, "text") for t in app.nb.tabs()]
res.append("[OK] 11 页签含设备探针" if len(tabs) == 11 and any("设备探针" in t for t in tabs)
           else "[FAIL] 页签 %r" % tabs)
res.append("[OK] DEV_CMDS %d 条" % len(g.DEV_CMDS) if len(g.DEV_CMDS) >= 8 else "[FAIL] DEV_CMDS 少")

for r in res:
    print(r)
bad = sum(1 for r in res if r.startswith("[FAIL]"))
print("总计 %d 项，失败 %d" % (len(res), bad))
app.destroy()
