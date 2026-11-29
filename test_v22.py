# -*- coding: utf-8 -*-
"""v2.2 回归：⑫ 页签化密文解析 + 重签同步重算密文。"""
import os, sys, tempfile, base64, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["E6_SKIP_MAIN"] = "1"
import tkinter as tk
import E6CertChainForge as G
import e6forge as fg

out = []
def chk(name, cond, extra=""):
    out.append(("[OK]  " if cond else "[FAIL]") + " " + name + (("  " + str(extra)) if extra else ""))

tmpd = tempfile.mkdtemp()
G.CFG_PATH = os.path.join(tmpd, "cfg.json")
fg.CHAIN_STORE = os.path.join(tmpd, "chains")
app = G.App()

# 1. 页签数量与 ⑫
chk("12 个页签", len(app.nb.tabs()) == 12, len(app.nb.tabs()))
chk("⑧ 密文解析页签", "⑧" in app.nb.tab(app.nb.tabs()[7], "text"))
chk("页内有密文框", hasattr(app, "cipher_t_cipher") and hasattr(app, "txt_cipher"))

# 2. 密文解析走页签，不再新建 Toplevel
app.chain = fg.Chain("162", bits=2048)
app.chain.generate()
exe = os.path.join(os.path.dirname(os.path.abspath(__file__)), "e6forge.py")
data = open(exe, "rb").read()
e = fg.make_entries(app.chain.leaf_der, app.chain.leaf_key, data)
app.cipher_t_cipher.delete("1.0", "end")
app.cipher_t_cipher.insert("1.0", e["sig_b64"])
app._cipher_set_cert(app.cipher_t_cert, app.chain.leaf_der, "测试 leaf")
app.var_cipher_exe.set(exe)
before = len(app.winfo_children())
app._cipher_parse()
chk("解析后在页内出结果", "填充块" in app.txt_cipher.get("1.0", "end") or "Verified" in app.txt_cipher.get("1.0", "end"),
    app.txt_cipher.get("1.0", "end")[:40].replace("\n", " "))
chk("解析不弹新窗", len(app.winfo_children()) == before)
chk("解析结果含 SHA1 比对", e["file_sha1"][:16].upper() in app.txt_cipher.get("1.0", "end").upper())
app._cipher_dialog()
chk("旧入口切到 ⑧ 页", app.nb.index(app.nb.select()) == 7)
chk("解析结果含字节分段详解", "这 256 字节是什么" in app.txt_cipher.get("1.0", "end"))
chk("日志含字节分段详解", "这 256 字节是什么" in app.txt_log.get("1.0", "end") and
    "数字是怎么对应上的" in app.txt_log.get("1.0", "end"))

# 3. 证书换掉后，⑤ 的两条目要跟着重算
dt = ("[Desktop Entry]\nType = 2\nExec = demo\nName = 测试\n"
      "EzXApp-Certificate-1-1 = %s\nEzXApp-Exec-RSA-SHA1 = %s\n") % (e["cert_b64"], e["sig_b64"])
app.var_nd_prog.set(exe)
new_text, note = app._nd_ensure_entries(dt)
chk("同证书同 Exec 不重制", note is None)
other = fg.Chain("162", bits=2048)
other.generate()
app.chain = other
app.txt_desk.delete("1.0", "end")
app.txt_desk.insert("1.0", dt)
app._nd_sync_now()
st = fg.entries_status(app.txt_desk.get("1.0", "end"), data)
chk("换链后两条目同步重制", not st["stale"], st)
chk("新证书进 desktop", base64.b64encode(other.leaf_der).decode() in
    fg.parse_desktop(app.txt_desk.get("1.0", "end"))["EzXApp-Certificate-1-1"])

# 4. 包内成员选择器 / patch_mpkg 指定 desktop 与 exe
mpkg = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output_demo", "Signed_Mscreen_E6_1.2_repacked.mpk" "g")
if os.path.isfile(mpkg):
    datas = fg._mpkg_members(mpkg)
    desk = fg.find_desktop(datas)
    chk("_pick_member 存在", hasattr(app, "_pick_member"))
    chk("包内清单可取", desk is not None and len(datas) > 0, len(datas))
    dst = os.path.join(tmpd, "out.mpkg")
    r = fg.patch_mpkg(mpkg, dst, other.leaf_key, other.leaf_der, desktop_name=desk)
    again = fg._mpkg_members(dst)
    txt = again[desk].decode("utf-8", "replace")
    exe_b = datas[r["exe"]]
    st2 = fg.entries_status(txt, exe_b)
    chk("显式指定 desktop 重签后两条目有效", not st2["stale"], st2)
chk("_cipher_exe_from_mpkg 存在", hasattr(app, "_cipher_exe_from_mpkg"))
chk("版本 ≥ v2.2", G.APP_VER >= "v2.2", G.APP_VER)

app.destroy()
print("\n".join(out))
print("FAILED" if any(o.startswith("[FAIL]") for o in out) else "ALL PASS")
