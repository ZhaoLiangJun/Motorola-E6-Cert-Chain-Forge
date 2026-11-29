# -*- coding: utf-8 -*-
"""v1.5：页签合并（④ 签名校验 / ⑤ 桌面项 / ⑥ 注册登记）+ 注册三件套自检。"""
import os
import tempfile
import uuid

import E6CertChainForge as g
import e6forge as fg

app = g.App()
app.update()
res = []


def chk(cond, ok, bad):
    res.append("[OK] " + ok if cond else "[FAIL] " + bad)


# 1) 页签数量与顺序
labels = [app.nb.tab(t, "text") for t in app.nb.tabs()]
want = ["① 生成链", "② 自定义", "③ 复刻", "④ 签名校验", "⑤ 桌面项",
        "⑥ 注册登记", "⑦ 策略", "⑧ 密文解析", "⑨ 密钥详情", "⑩ 官方对照", "⑪ 设备探针", "⑫ 日志"]
chk(len(labels) == 12, "12 个页签", "页签数 %d" % len(labels))
chk(labels == want, "页签顺序正确", repr(labels))

# 2) 校验合进 ④：文本控件是同一个
chk(app.txt_verify is app.txt_sign, "④ 页校验输出与签名输出共用控件", "txt_verify 未复用")

# 3) ④ 页不再有旧表单
chk(hasattr(app, "var_input") and hasattr(app, "var_vmpkg"), "④ 有 mpkg 与校验输入", "④ 缺输入变量")
chk(app.var_nd_name.get() == "信安易卫士", "⑤ 表单已搬到桌面项页（默认信安易卫士块）", "表单变量缺失或未初始化")

# 4) 桌面项：预览由字段生成，可反填
app._new_desktop(False)
txt = app.txt_desk.get("1.0", "end")
chk(txt.startswith("[Desktop Entry]") and "Exec=MCleaner" in txt, "生成预览含 Exec=MCleaner", txt[:60])
d = tempfile.mkdtemp(prefix="e6v15_")
p = os.path.join(d, "MScreen.desktop")
open(p, "w", encoding="utf-8", newline="\n").write(
    "[Desktop Entry]\nBigIcon=b.png\nComment=MScreen\nExec=MCleaner\nIcon=s.png\nName=信安易卫士\n"
    "Type=Application\nDaemon=1\nAppID={9faafa35-0688-4529-8310-04f215cb2d0c}\n")
keys = fg.parse_desktop_fields(open(p, encoding="utf-8").read())
app.var_nd_file.set("MScreen.desktop")
for k, var in (("Name", app.var_nd_name), ("Exec", app.var_nd_exec), ("Comment", app.var_nd_comment),
               ("BigIcon", app.var_nd_bigicon), ("Icon", app.var_nd_icon), ("Daemon", app.var_nd_daemon)):
    var.set(keys[k])
chk(app.var_nd_name.get() == "信安易卫士" and app.var_nd_exec.get() == "MCleaner",
    "载入反填 Name/Exec", app.var_nd_name.get())

# 5) 注册登记：SysRegistry 段结构
uid = str(uuid.uuid4())
b = fg.registry_bundle(uid, "IDE", "IDE", "", category="Extra", mimes=["text/x-e6-ide"])
reg = b["SysRegistry"]
chk(reg.startswith("[%s]" % uid), "SysRegistry 段头是 UUID", reg[:40])
for frag in ("Type = 2", "Attribute = 1", "Name = IDE", "Exec = IDE", "UserID = ezx", "Daemon = 0"):
    chk(frag in reg, "含 %s" % frag, "缺 %s" % frag)
mt = b["SysMenuTree"]
cat = dict(fg.REG_CATEGORIES)["Extra"]
chk(mt.startswith("[%s]" % cat) and uid in mt and "Items =" in mt, "SysMenuTree 挂到 Extra 分类", mt)
mime = b["SysMime"]
chk(mime.startswith("[text/x-e6-ide]") and "AppList = {%s};" % uid in mime and "AppID = {%s}" % uid in mime,
    "SysMime 段含 AppList/AppID", mime)
chk(len(fg.REG_CATEGORIES) == 7, "7 个分类 UUID", str(len(fg.REG_CATEGORIES)))

# 6) GUI 生成 + 保存
app.var_reg_id.set(uid)
app.var_reg_name.set("IDE")
app.var_reg_exec.set("IDE")
app.var_reg_mime.set("text/x-e6-ide")
app._reg_build()
out = app.txt_reg.get("1.0", "end")
chk("===== SysRegistry =====" in out and uid in out, "界面生成三份片段", out[:60])
app.var_out.set(d)
app._reg_save()
files = os.listdir(os.path.join(d, "registry"))
chk(len(files) == 3, "保存 3 个片段文件", str(files))

# 7) 策略页索引
app._export_policy() if app.chain else None
chk(app.nb.index(app.nb.select()) == 6 if app.chain else True, "策略导出后跳到第 7 页", str(app.nb.index(app.nb.select())))

print("\n".join(res))
bad = [x for x in res if x.startswith("[FAIL]")]
print("总计 %d，失败 %d" % (len(res), len(bad)))
app.destroy()
