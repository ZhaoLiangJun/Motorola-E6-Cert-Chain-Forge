# -*- coding: utf-8 -*-
"""v2.9：密文解析日志上色 + 从 .desktop 读取。"""
import os, sys, time, tempfile, shutil, tarfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e6forge as fg
import E6CertChainForge as G

td = tempfile.mkdtemp(prefix="e6c29_")
fails = []
def chk(n, ok, extra=""):
    print(("[ OK ] " if ok else "[FAIL] ") + n + ("" if not extra else "  -> " + str(extra)[:150]))
    if not ok: fails.append(n)

def pump(app, sec=0.25):
    end = time.time() + sec
    while time.time() < end:
        app.update(); time.sleep(0.02)

app = G.App(); pump(app, 0.6); app.withdraw()
G.messagebox.showinfo = lambda *a, **k: None
G.messagebox.showwarning = lambda *a, **k: None

# 造一个真实签过名的 desktop + Exec
ch = fg.Chain("162").generate()
exe_b = b"\x7fELF" + b"MCleaner" * 200
exe_p = os.path.join(td, "MCleaner")
open(exe_p, "wb").write(exe_b)
sig = fg.sign_sha1(ch.leaf_key, exe_b)
cert_b64 = fg.base64.b64encode(ch.leaf_der).decode()
sig_b64 = fg.base64.b64encode(sig).decode()
desk_p = os.path.join(td, "MCleaner.desktop")
open(desk_p, "w", encoding="utf-8").write(
    "[Desktop Entry]\nType = 2\nName = 信安易卫士\nExec = MCleaner\n"
    "EzXApp-Exec-RSA-SHA1=" + sig_b64 + "\n"
    "EzXApp-Certificate-1-1=" + cert_b64 + "\n")

# 1. 从 .desktop 一次读入密文 + 证书 + 自动带上 Exec
G.filedialog.askopenfilename = lambda **k: desk_p
app._cipher_read_any(); pump(app)
c = "".join(app.cipher_t_cipher.get("1.0", "end").split())
chk("密文已从 desktop 读入", c == sig_b64, len(c))
cert_box = app.cipher_t_cert.get("1.0", "end")
chk("证书已从 desktop 读入", "BEGIN CERTIFICATE" in cert_box)
chk("自动填好原程序", app.var_cipher_exe.get().strip() == exe_p, app.var_cipher_exe.get())

# 2. 解析：结果按颜色上色（文本控件里应有 tag：ok/bad/hd/key）
app._cipher_parse(); pump(app)
tags = set()
rng = app.txt_cipher.tag_ranges("ok")
chk("结果区有绿色通过段", bool(rng), len(rng))
chk("结果区有段头颜色", bool(app.txt_cipher.tag_ranges("hd")))
chk("结果区有参数紫色", bool(app.txt_cipher.tag_ranges("key")))

# 3. 详细校验日志进入 ⑫ 页日志，且分行上色
logtxt = app.txt_log.get("1.0", "end")
chk("日志含校验日志标题", "密文解析 · 校验日志" in logtxt)
chk("日志有按步骤分段", "第一步：公钥运算" in logtxt and "第二步" in logtxt)
chk("日志有 ✓ 通过行", "✓ Verified OK" in logtxt, [x for x in logtxt.splitlines() if "Verified" in x][-1:])
chk("日志有结论行", "结论" in logtxt and "✓ 两条目有效" in logtxt)
logtags = set()
for tag in ("ok", "bad", "warn", "hd", "key"):
    if app.txt_log.tag_ranges(tag):
        logtags.add(tag)
chk("日志至少四种颜色在用", len(logtags) >= 4, sorted(logtags))

# 4. 证书栏「从文件读…」也吃 desktop
app.cipher_t_cert.delete("1.0", "end")
G.filedialog.askopenfilename = lambda **k: desk_p
app._cipher_pick_cert(app.cipher_t_cert); pump(app)
chk("证书栏可从 desktop 取证书", "BEGIN CERTIFICATE" in app.cipher_t_cert.get("1.0", "end"))

# 5. 只给密文不给原程序：日志应提示“未给原程序”
app.var_cipher_exe.set("")
app._cipher_parse(); pump(app)
logtxt = app.txt_log.get("1.0", "end")
chk("无 Exec 时日志说明只解结构", "未给原程序" in logtxt and "结构判定" in logtxt)
chk("无 Exec 时结果仍给出签名内 SHA1",
    "签名内 SHA1" in app.txt_cipher.get("1.0", "end")
    and "块尾 20 B" in app.txt_log.get("1.0", "end"))

chk("版本 ≥ v2.9", G.APP_VER >= "v2.9", G.APP_VER)
app.destroy()
shutil.rmtree(td, ignore_errors=True)
print("\n共 13 项，失败 %d" % len(fails))
sys.exit(1 if fails else 0)
