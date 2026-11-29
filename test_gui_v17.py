# -*- coding: utf-8 -*-
"""v1.7 桌面项页：两条目状态、链回退、报错路径。"""
import os, tempfile, time
import E6CertChainForge as g
import e6forge as fg

ok = []
d = tempfile.mkdtemp(prefix="e6gui17_")
exe = os.path.join(d, "IDE")
open(exe, "wb").write(b"\x7fELF" + b"X" * 9000)

app = g.App()
app.update()

# 1) 状态标签存在且初始为「未检查」
ok.append(("两条目状态标签存在", hasattr(app, "lab_nd_state")
           and "未检查" in app.lab_nd_state.cget("text")))

# 2) 没选签名对象时，检查不抛异常、返回 None
app.txt_desk.delete("1.0", "end")
app.txt_desk.insert("1.0", "[Desktop Entry]\nName = IDE\nExec = IDE\n")
app.var_nd_prog.set("")
ok.append(("未选程序时检查安全返回", app._nd_check_entries(silent=True) is None))

# 3) 内存链回退：④ 页没填证书/私钥，也能拿到 leaf
app.chain = fg.Chain("162", extend_validity=True).generate()
app.var_leaf.set("")
app.var_key.set("")
der, key = app._nd_leaf_key()
ok.append(("无证书文件时回退到内存链", der == app.chain.leaf_der and key is app.chain.leaf_key))

# 4) 重制两条目 → 状态有效
app.var_nd_prog.set(exe)
app._nd_rebuild_entries(open(exe, "rb").read())
app.update()
text = app.txt_desk.get("1.0", "end")
st = fg.entries_status(text, open(exe, "rb").read())
ok.append(("重制后文本框两条目验通", not st["stale"] and st["sig_ok"] is True))
ok.append(("状态标签变有效", "有效" in app.lab_nd_state.cget("text")))
ok.append(("证书条目与当前链一致", st["cert_sha1"] == fg.cert_brief(der)["sha1"]))

# 5) 换文件内容后再检查 → 判失效，标签变红
open(exe, "ab").write(b"\x00")
st2 = app._nd_check_entries(silent=True)
app.update()
ok.append(("Exec 变更后判失效", st2["stale"] is True))
ok.append(("状态标签提示失效", "失效" in app.lab_nd_state.cget("text")))

# 6) 再重制一次 → 又有效
app._nd_rebuild_entries()
app.update()
st3 = fg.entries_status(app.txt_desk.get("1.0", "end"), open(exe, "rb").read())
ok.append(("再次重制后又验通", not st3["stale"]))
ok.append(("文本框里两条键各只出现一次",
           app.txt_desk.get("1.0", "end").count("EzXApp-Certificate-1-1") == 1
           and app.txt_desk.get("1.0", "end").count("EzXApp-Exec-RSA-SHA1") == 1))

# 7) 空文件拒绝签名（走库层，GUI 只是弹提示）
try:
    fg.write_desktop_file(text, os.path.join(d, "x.desktop"), key, der, os.devnull)
    ok.append(("空文件被拒绝", False))
except ValueError:
    ok.append(("空文件被拒绝", True))

app.destroy()
for name, cond in ok:
    print(("[OK] " if cond else "[FAIL] ") + name)
print("总计 %d，失败 %d" % (len(ok), sum(1 for _, c in ok if not c)))
