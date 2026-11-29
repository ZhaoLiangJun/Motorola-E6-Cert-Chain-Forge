# -*- coding: utf-8 -*-
"""v2.0：已知应用指纹、有效期自检、批量重签、回写与探测入口。"""
import base64
import hashlib
import io
import os
import tarfile
import tempfile

import E6CertChainForge as g
import e6forge as fg

g.CFG_PATH = os.path.join(tempfile.mkdtemp(prefix="e6c20_"), "cfg.json")
fg.CHAIN_STORE = os.path.join(tempfile.mkdtemp(prefix="e6s20_"), "chains")
res = []


def chk(cond, ok, bad):
    res.append("[OK] " + ok if cond else "[FAIL] " + bad)


# 1) 已知应用表
chk(len(fg.KNOWN_APPS) == 5, "内置五个官方样本", "只有 %d 条" % len(fg.KNOWN_APPS))
k = fg.known_app("34ed0ad4902ea07c33a3b88d221a0055dee95b2f")
chk(k and k["name"] == "信安易卫士", "SHA1 反查到信安易卫士", str(k))
chk(fg.known_app("0000") is None, "对不上的 SHA1 返回 None", "误命中")

# 2) 有效期自检
v = fg.cert_validity(fg.official_leaf_der())
chk(v["expired"] is True, "官方 leaf 判为已过期", str(v))
chain = fg.Chain("162")
chain.generate()
v2 = fg.cert_validity(chain.leaf_der)
chk(v2["expired"] is False and v2["not_yet"] is False, "新链 leaf 判为有效", str(v2))

# 3) 批量重签：两个 desktop 各签各自的程序
d = tempfile.mkdtemp(prefix="e6m20_")
src = os.path.join(d, "two.mpkg.tar.gz")
old = fg.LEAF_TEMPLATE_B64
sig_old = "A" * 344
with tarfile.open(src, "w:gz") as tf:
    for app, prog in (("AppA", "progA"), ("AppB", "progB")):
        body = ("[Desktop Entry]\nBigIcon=b.png\nExec=%s\nIcon=s.png\nName=%s\nType=2\n"
                "Daemon=1\nEzXApp-Certificate-1-1=%s\nEzXApp-Exec-RSA-SHA1=%s\n"
                % (prog, app, old, sig_old)).encode("utf-8")
        ti = tarfile.TarInfo("%s/%s.desktop" % (app, app))
        ti.size = len(body)
        tf.addfile(ti, io.BytesIO(body))
        exe = os.urandom(64)
        ti2 = tarfile.TarInfo("%s/%s" % (app, prog))
        ti2.size = len(exe)
        tf.addfile(ti2, io.BytesIO(exe))

out = os.path.join(d, "two_signed.mpkg.tar.gz")
r = fg.patch_mpkg_multi(src, out, chain.leaf_key, chain.leaf_der, only_signed=False)
chk(len(r["items"]) == 2, "批量处理两个桌面项", str(r["items"]))
chk(r["signed"] == 2, "两条都签成功", "只成功 %d" % r["signed"])
cert_b64 = base64.b64encode(chain.leaf_der).decode()
datas = fg._mpkg_members(out)
for app, prog in (("AppA", "progA"), ("AppB", "progB")):
    text = datas["%s/%s.desktop" % (app, app)].decode("utf-8")
    kd = fg.parse_desktop(text)
    chk(kd["EzXApp-Certificate-1-1"].strip() == cert_b64, "%s 证书换成本链 leaf" % app, "证书不符")
    ok = True
    try:
        chain.leaf_key.public_key().verify(base64.b64decode(kd["EzXApp-Exec-RSA-SHA1"]),
                                          datas["%s/%s" % (app, prog)],
                                          __import__("cryptography.hazmat.primitives.asymmetric.padding",
                                                     fromlist=["padding"]).PKCS1v15(),
                                          __import__("cryptography.hazmat.primitives.hashes",
                                                     fromlist=["hashes"]).SHA1())
    except Exception:
        ok = False
    chk(ok, "%s 的签名能验过" % app, "签名验不过")

lines = fg.verify_mpkg(out)
chk(any("证书有效期" in l for l in lines), "校验结论含有效期自检", "没有有效期行")

# 4) GUI 入口
app = g.App()
app.update()
chk(hasattr(app, "var_sign_all"), "④ 有批量重签勾选", "缺 var_sign_all")
chk(hasattr(app, "_nd_push_path"), "⑤ 有真机回写方法", "缺 _nd_push_path")
chk(hasattr(app, "_dev_cmsec"), "⑪ 有 cmsec 探测方法", "缺 _dev_cmsec")
chk(hasattr(app, "_export_log"), "⑨ 有导出日志方法", "缺 _export_log")
chk("查 cmsec 可写路径" in g.HELP_TEXT and "v2.0 新增" in g.HELP_TEXT, "帮助含 v2.0 六件事", "帮助没更新")
chk(g.APP_VER >= "v2.0", "版本不低于 v2.0", g.APP_VER)
app.destroy()

for x in res:
    print(x)
bad = sum(1 for x in res if x.startswith("[FAIL]"))
print("总计 %d 项，失败 %d" % (len(res), bad))
