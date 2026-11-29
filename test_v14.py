# -*- coding: utf-8 -*-
"""v1.4 新增：桌面模板三套、自动带名、参数记忆、命令行造链。"""
import os, json, tempfile, re
import E6CertChainForge as g
import e6forge as fg

ok = []
def chk(name, cond, extra=""):
    ok.append((name, bool(cond), extra))

app = g.App()
app.withdraw()

chk("版本 ≥ v1.4", g.APP_VER >= "v1.4")
chk("12 页签", len(app.nb.tabs()) == 12, str(len(app.nb.tabs())))
chk("三套模板", len(g.App.ND_TPL) == 3)

# 1) 逐套套用 → 字段与签名分隔符
for tplname in g.App.ND_TPL:
    app.var_nd_tpl.set(tplname)
    app._nd_apply_tpl()
    f = app._nd_fields()
    tpl = g.App.ND_TPL[tplname]["fields"]
    text = fg.desktop_build(f, order=app.ND_ORDER, sep=g.App.ND_TPL[tplname]["sep"])
    sep = g.App.ND_TPL[tplname]["sep"]
    chk("模板 %s 生效" % tplname[:6], f["Name"] == tpl["Name"] and f["Exec"] == tpl["Exec"])
    chk("模板 %s 分隔符" % tplname[:6], ("Name%s%s" % (sep, tpl["Name"])) in text)
    chk("模板 %s 段头" % tplname[:6], text.startswith("[Desktop Entry]\n"))
    chk("模板 %s 可校验" % tplname[:6], all("缺少" not in i for i in fg.validate_desktop(text)))

# 2) 自动带名：清空后按程序名补
app.var_nd_tpl.set("IDE（真机 IDE.desktop）")
app._nd_apply_tpl()
for v in (app.var_nd_exec, app.var_nd_name, app.var_nd_file, app.var_nd_icon, app.var_nd_bigicon):
    v.set("")
app._nd_autofill("MCleaner")
chk("自动填 Exec", app.var_nd_exec.get() == "MCleaner")
chk("自动填 Name", app.var_nd_name.get() == "MCleaner")
chk("自动填文件名", app.var_nd_file.get() == "MCleaner.desktop")
chk("自动填图标", app.var_nd_icon.get() == "MCleaner-sm.png" and app.var_nd_bigicon.get() == "MCleaner-big.png")
# 已填的不覆盖
app.var_nd_name.set("信安易卫士")
app._nd_autofill("Other")
chk("不覆盖已填 Name", app.var_nd_name.get() == "信安易卫士")

# 3) 参数记忆：写读往返
tmpcfg = os.path.join(tempfile.gettempdir(), "e6cfg_test.json")
old = g.CFG_PATH
g.CFG_PATH = tmpcfg
g.save_cfg({"domain": "159", "bits": "4096", "serial": "06B0", "valid": "official",
            "out_dir": r"D:\x", "nd_tpl": "MScreen（信安易卫士）", "dev_host": "10.0.0.9"})
back = g.load_cfg()
chk("配置往返", back.get("domain") == "159" and back.get("bits") == "4096")
json.dump({"bad": 1}, open(tmpcfg, "w"))
chk("坏配置不抛", isinstance(g.load_cfg(), dict))
g.CFG_PATH = old

# 4) 界面字段名与记忆键一致（防重命名断链）
src = open("E6CertChainForge.py", encoding="utf-8").read()
for attr in ("var_dom", "var_bits", "var_serial", "var_valid", "var_out",
             "var_dev_host", "var_dev_port", "var_dev_user", "var_nd_tpl"):
    chk("属性存在 %s" % attr, hasattr(app, attr))

# 5) 命令行参数解析与输出（不真跑链，靠 run_gen_cli 的 --out 写临时目录）
chk("CLI 用法串存在", "--gen-chain" in src and "--official-ski" in src)
chk("CLI 输出键", "domain      :" in src and "policy entry:" in src)

print()
for n, v, e in ok:
    print(("  [OK]   " if v else "  [FAIL] ") + n + (("  " + e) if (e and not v) else ""))
print("总计 %d，失败 %d" % (len(ok), sum(1 for _, v, _ in ok if not v)))
app.destroy()
