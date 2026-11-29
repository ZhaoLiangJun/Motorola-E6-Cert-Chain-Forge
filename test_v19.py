# -*- coding: utf-8 -*-
"""v1.9：默认沿用官方 SKI、25 字段桌面项、两条目自动补齐、注册参数补全、日志着色。"""
import base64
import hashlib
import os
import tempfile
import uuid

import E6CertChainForge as g
import e6forge as fg

g.CFG_PATH = os.path.join(tempfile.mkdtemp(prefix="e6c19_"), "cfg.json")
fg.CHAIN_STORE = os.path.join(tempfile.mkdtemp(prefix="e6s19_"), "chains")
app = g.App()
app.update()
res = []


def chk(cond, ok, bad):
    res.append("[OK] " + ok if cond else "[FAIL] " + bad)


# 1) 默认沿用官方 SKI
chk(app.var_official_ski.get() is True, "默认勾选沿用官方字节值", "默认没勾上")

# 2) 25 字段表单
chk(len(app.ND_ORDER) == 25, "ND_ORDER 25 个键", "键数 %d" % len(app.ND_ORDER))
missing = [k for k in app.ND_ORDER if k not in app.nd_vars]
chk(not missing, "25 个键都有输入变量", "缺 %r" % missing)

# 3) 默认模板是信安易卫士完整块
chk(app.nd_vars["Name"].get() == "信安易卫士", "默认 Name=信安易卫士", app.nd_vars["Name"].get())
chk(app.nd_vars["Directory"].get() == "MCleaner", "Directory 用程序名", app.nd_vars["Directory"].get())
txt = app._nd_text()
for frag in ("Type=2", "Attribute=1", "MassStorageStatus=1", "LockEnabled=1",
             "UserID=ezx", "GroupID=ezx", "Exec=MCleaner", "Directory=MCleaner"):
    chk(frag in txt, "预览含 %s" % frag, "缺 %s" % frag)

# 4) FileMgr 模板带 AppID、9faafa35
app.var_nd_tpl.set("FileMgr（v1.1 模板·完整）")
app._nd_apply_tpl()
chk(app.nd_vars["AppID"].get() == "{9faafa35-0688-4529-8310-04f215cb2d0c}",
    "FileMgr 模板带 AppID", app.nd_vars["AppID"].get())
chk(app.nd_vars["AniIcon"].get() == "Home_FileManager_ani.gif", "FileMgr 带 AniIcon",
    app.nd_vars["AniIcon"].get())

# 5) 两条目缺失自动补齐
app.var_nd_tpl.set("MScreen（信安易卫士·完整）")
app._nd_apply_tpl()
d = tempfile.mkdtemp(prefix="e6n19_")
exe = os.path.join(d, "MCleaner")
open(exe, "wb").write(b"\x7fELF" + bytes(range(200)))
app.var_nd_prog.set(exe)
chain = fg.Chain("162")
chain.generate()
app.chain = chain
app.paths = None
plain = app._nd_text()
chk("EzXApp-Certificate-1-1" not in plain, "未签名文本没有 EzXApp 键", "已含")
new_text, note = app._nd_ensure_entries(plain)
kd = fg.parse_desktop(new_text)
chk(kd.get("EzXApp-Certificate-1-1") and kd.get("EzXApp-Exec-RSA-SHA1"),
    "缺两条时自动补齐", note or "没补")
der = base64.b64decode(kd["EzXApp-Certificate-1-1"])
chk(hashlib.sha1(der).digest() == hashlib.sha1(chain.leaf_der).digest(),
    "补齐的证书就是当前链 leaf", "证书不符")
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
ok = True
try:
    chain.leaf_key.public_key().verify(base64.b64decode(kd["EzXApp-Exec-RSA-SHA1"]),
                                       open(exe, "rb").read(), padding.PKCS1v15(), hashes.SHA1())
except Exception:
    ok = False
chk(ok, "补齐的签名能验过", "签名验不过")

# 6) 注册登记参数补全
uid = str(uuid.uuid4())
app.var_reg_id.set(uid)
app.var_reg_name.set("信安易卫士")
app.var_reg_exec.set("MCleaner")
app.var_reg_dir.set("MCleaner")
app.var_reg_icon.set("s.png")
app.var_reg_bigicon.set("b.png")
app.var_reg_ani.set("a.gif")
app.var_reg_args.set("-q")
app.var_reg_vendor.set("Beijing Mobile Security")
b = fg.registry_bundle(uid, "信安易卫士", "MCleaner", "MCleaner", category="Extra",
                       mimes=["text/x-e6-mscreen"], icon="s.png", bigicon="b.png",
                       **app._reg_args())
for frag in ("AniIcon = a.gif", "Args = -q", "Vendor = Beijing Mobile Security",
             "OsVersion = 1", "UserID = ezx", "GroupID = ezx"):
    chk(frag in b["SysRegistry"], "SysRegistry 含 %s" % frag, "缺 %s" % frag)
chk("text/x-e6-mscreen" in b["SysMime"], "SysMime 段生成", b["SysMime"][:40])

# 7) 完整性检查
app.nd_vars["AppID"].set("{%s}" % uid)
app.txt_desk.delete("1.0", "end")
app.txt_desk.insert("1.0", app._nd_text())
items = app._reg_check()
kinds = [t for t, _ in items]
chk(kinds.count("bad") == 0, "检查清单无硬问题", "有 %d 个问题" % kinds.count("bad"))
chk(any("AppID" in s for _, s in items), "检查项覆盖 AppID", "没查 AppID")

# 8) 着色
app.txt_sign.delete("1.0", "end")
app._text_colored(app.txt_sign, "验证通过：证书由域根签发\n签名不一致：FAIL\n注意：有效期已过")
tags = [app.txt_sign.tag_names("%d.0" % i) for i in range(1, 4)]
chk("ok" in tags[0], "通过行是绿色 tag", str(tags[0]))
chk("bad" in tags[1], "失败行是红色 tag", str(tags[1]))
chk("warn" in tags[2], "提示行是琥珀 tag", str(tags[2]))

# 9) 版本
chk(g.APP_VER >= "v1.9", "版本不低于 v1.9", g.APP_VER)

for r in res:
    print(r)
bad = sum(1 for r in res if r.startswith("[FAIL]"))
print("总计 %d 项，失败 %d" % (len(res), bad))
app.destroy()
