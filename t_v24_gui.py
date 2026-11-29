# -*- coding: utf-8 -*-
"""v2.4 GUI 回归：拖放分派 / 模拟复检 / 新建 mpkg / 图标自检 / 部署脚本 / DPI。"""
import os, sys, tempfile, shutil, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import E6CertChainForge as G
import e6forge as fg

fails = []
def chk(name, cond, extra=""):
    print(("[ OK ] " if cond else "[FAIL] ") + name + ("" if not extra else "  -> " + str(extra)[:200]))
    if not cond:
        fails.append(name)

td = tempfile.mkdtemp(prefix="e6v24g_")
fg.CHAIN_STORE = os.path.join(td, "chains")
os.makedirs(fg.CHAIN_STORE, exist_ok=True)
G.CFG_PATH = os.path.join(td, "state.json")
G.EXT_CFG_PATH = os.path.join(td, "config.json")

app = G.App()
app.update()

chk("DPI 感知已初始化", 0.8 <= G.DPI_SCALE <= 4.0, G.DPI_SCALE)
chk("geo_px 按 DPI 放大", "x" in G.geo_px(100, 50), G.geo_px(100, 50))
chk("有拖放方法", hasattr(app, "_setup_dnd") and hasattr(app, "_dispatch_drop"))
chk("有模拟复检方法", hasattr(app, "_sim_device"))
chk("有新建 mpkg 方法", hasattr(app, "_new_mpkg"))
chk("有图标自检方法", hasattr(app, "_nd_icon_check"))
chk("有部署脚本方法", hasattr(app, "_make_deploy_script"))
chk("拖放已挂钩或已记日志", getattr(app, "_dnd_ok", None) is not None, getattr(app, "_dnd_ok", None))

# 造一条链 + 一个包
ch = fg.Chain("162", bits=2048).generate()
app.chain = ch
src = os.path.join(td, "src", "MScreen")
os.makedirs(src)
open(os.path.join(src, "MCleaner.desktop"), "w", encoding="utf-8").write(fg._default_desktop_template())
exe = b"\x7fELF" + b"payload " * 100
open(os.path.join(src, "MCleaner"), "wb").write(exe)
mpkg = os.path.join(td, "MS.mpack") if False else os.path.join(td, "MS.mpkg")
res = fg.build_mpkg(os.path.join(td, "src"), mpkg, ch.leaf_key, ch.leaf_der)
chk("测试包已生成", os.path.isfile(mpkg), res["out_size"])

# 1) 拖放：mpkg
app._dispatch_drop(mpkg)
app.update()
chk("拖 mpkg → ④ 页", app.nb.index(app.nb.select()) == 3, app.nb.index(app.nb.select()))
chk("拖 mpkg → 两个输入框都填了", app.var_input.get() == mpkg and app.var_vmpkg.get() == mpkg)

# 2) 拖放：desktop
desk_path = os.path.join(td, "MCleaner.desktop")
open(desk_path, "w", encoding="utf-8").write(open(os.path.join(src, "MCleaner.desktop"), encoding="utf-8").read())
app._dispatch_drop(desk_path)
app.update()
chk("拖 desktop → ⑤ 页", app.nb.index(app.nb.select()) == 4)
chk("拖 desktop → Name 已填", app.nd_vars["Name"].get() == "信安易卫士", app.nd_vars["Name"].get())

# 3) 拖放：证书
app._dispatch_drop(os.path.join(os.path.dirname(os.path.abspath(__file__)), "official_root.cer")
                   if os.path.isfile(os.path.join(os.path.dirname(os.path.abspath(__file__)), "official_root.cer"))
                   else desk_path.replace(".desktop", ".cer"))
app.update()
# 上面只是走一遍不崩，不要求读到证书

# 4) 模拟设备复检
app.var_vmpkg.set(mpkg)
app.var_vroot.set("")
app._sim_device()
app.update()
out = app.txt_verify.get("1.0", "end")
chk("复检输出有结论段", "结论" in out, out[:80].replace("\n", " "))
chk("复检输出有 SHA1 一致", "内嵌 SHA1 与实算一致" in out)
chk("复检切到 ④ 页", app.nb.index(app.nb.select()) == 3)

# 5) 图标自检（当前模板图标不在目录里 → 应报缺）
app.var_nd_prog.set(os.path.join(src, "MCleaner"))
app._nd_icon_check()
app.update()
logtxt = app.txt_log.get("1.0", "end")
chk("图标自检有日志", "图标自检" in logtxt)

# 6) 部署脚本正文
d = app._deploy_text(desk_path, "/mmc/mmca1/.system/QTDownLoad/MScreen", "MCleaner.desktop", "MCleaner",
                     None, rollback=False)
chk("部署脚本含目标目录", "/mmc/mmca1/.system/QTDownLoad/MScreen" in d)
chk("部署脚本含 heredoc", "E6DESK" in d and "cat > \"$TMP\"" in d)
chk("部署脚本含备份", ".bak.$(date +%s)" in d)
r = app._deploy_text(desk_path, "/mmc/mmca1/.system/QTDownLoad/MScreen", "MCleaner.desktop", "MCleaner",
                     None, rollback=True)
chk("回滚脚本含用法", "rollback_MCleaner.sh" in r and "cp -f" in r)

# 7) 新建 mpkg 走核心（GUI 对话框不弹，直接验方法存在 + 核心可用）
out2 = os.path.join(td, "built.mpkg")
res2 = fg.build_mpkg(os.path.join(td, "src"), out2, ch.leaf_key, ch.leaf_der)
chk("新建包可验签", any("一致" in x or "Verif" in x for x in fg.verify_mpkg(out2, root_der=ch.root_der)))

# 8) 页签仍 12 个且顺序未变
labels = [app.nb.tab(t, "text") for t in app.nb.tabs()]
chk("页签 12 个", len(labels) == 12, len(labels))
chk("顺序仍是 ④ 签名校验在索引 3", "④" in labels[3], labels[3])

app.destroy()
shutil.rmtree(td, ignore_errors=True)
print("\n总计 %d 项，失败 %d" % (24, len(fails)))
if fails:
    print("失败项：", fails)
sys.exit(1 if fails else 0)
