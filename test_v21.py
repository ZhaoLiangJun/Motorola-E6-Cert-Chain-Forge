# -*- coding: utf-8 -*-
"""v2.1：证书/密钥/密文查看器。"""
import base64
import io
import os
import tarfile
import tempfile

import E6CertChainForge as g
import e6forge as fg

g.CFG_PATH = os.path.join(tempfile.mkdtemp(prefix="e6c21_"), "cfg.json")
fg.CHAIN_STORE = os.path.join(tempfile.mkdtemp(prefix="e6s21_"), "chains")
res = []


def chk(cond, ok, bad):
    res.append("[OK] " + ok if cond else "[FAIL] " + bad)


app = g.App()
app.update()

# 1) 生成一条链，查看器能展开三张证书与三把私钥
ch = fg.Chain("162")
ch.generate()
app.chain = ch
captured = {}
app._viewer_window = lambda title, entries, note="": captured.update(t=title, e=entries, n=note)
app._view_chain_files()
ents = captured.get("e") or []
chk(len(ents) >= 6, "查看器列出 3 证书 + 3 私钥", "只有 %d 项" % len(ents))
chk(any("HAB CA" in x["name"] for x in ents), "含 HAB CA", "缺 HAB CA")
chk(any("DOMAIN.162-1" in x["name"] for x in ents), "含域根", "缺域根")

t_cert = app._entry_text(ents[1])
chk("Subject" in t_cert and "Issuer" in t_cert and "扩展" in t_cert, "证书详情含主体/发行者/扩展", "证书详情不全")
chk("BEGIN" not in t_cert and base64.b64encode(ch.root_der).decode()[:40] in t_cert,
    "证书详情带可填策略的 Base64", "没有 Base64 段")

k_ent = [x for x in ents if x["kind"] == "key"][0]
t_key = app._entry_text(k_ent)
chk("P (素数" in t_key and "Q (素数" in t_key and "D (私有指数" in t_key, "私钥含 P/Q/D", "私钥参数不全")
chk("十进制" in t_key, "私钥同时给十进制", "没有十进制视图")

# 2) 从自制 mpkg 里取出证书 + 解剖密文
d = tempfile.mkdtemp(prefix="e6m21_")
src = os.path.join(d, "one.mpkg.tar.gz")
exe_bytes = b"#!/bin/sh\necho hi\n"
text = ("[Desktop Entry]\nExec=prog\nName=T\nType=2\n"
        "EzXApp-Certificate-1-1=%s\nEzXApp-Exec-RSA-SHA1=%s\n"
        % (base64.b64encode(ch.leaf_der).decode(), "A" * 344))
with tarfile.open(src, "w:gz") as tf:
    ti = tarfile.TarInfo("App/App.desktop")
    ti.size = len(text.encode())
    tf.addfile(ti, io.BytesIO(text.encode()))
    ti2 = tarfile.TarInfo("App/prog")
    ti2.size = len(exe_bytes)
    tf.addfile(ti2, io.BytesIO(exe_bytes))

if not hasattr(app, "var_vfile"):
    app.var_vfile = g.tk.StringVar()
app.var_vfile.set(src)
captured.clear()
app._view_embedded_cert()
ents2 = captured.get("e") or []
chk(len(ents2) >= 4, "查看器列出证书/签名/原文/键值", "只有 %d 项" % len(ents2))
sig_ent = [x for x in ents2 if x["kind"] == "sig"]
chk(sig_ent, "给出签名解剖项", "没有 sig 项")
if sig_ent:
    t_sig = app._entry_text(sig_ent[0])
    chk("PKCS#1 v1.5" in t_sig and "DigestInfo" in t_sig, "解剖说明含 PKCS#1 与 DigestInfo", "说明不全")
    chk("密文" in t_sig and "填充块" in t_sig and "签名内 SHA1" in t_sig, "给出密文、填充块与解出的 SHA1", "缺关键段")
    rep = sig_ent[0]["rep"]
    chk(len(rep["block"]) == 256, "解密块 256 B", "块长 %d" % len(rep["block"]))
    chk(rep["digest_info_at"] == 221 or rep["digest_info_at"] < 0, "DigestInfo 偏移位置正确", str(rep["digest_info_at"]))

# 3) 帮助里有密文解析章节
chk("六、密文解析" in g.HELP_TEXT and "6.3 解密" in g.HELP_TEXT, "帮助含密文解析细节", "帮助没写")
chk("EzXApp-Exec-RSA-SHA1" in g.HELP_TEXT, "帮助提到两条键", "没提")

# 4) 密文解析器对话框能建起来
try:
    app._cipher_dialog()
    app.update()
    chk(len(app.winfo_children()) >= 2, "密文解析器窗口已创建", "窗口没建起来")
except Exception as e:
    chk(False, "密文解析器窗口已创建", "建窗失败：%s" % e)

app.destroy()

for x in res:
    print(x)
print("总计 %d 项，失败 %d" % (len(res), sum(1 for x in res if x.startswith("[FAIL]"))))
