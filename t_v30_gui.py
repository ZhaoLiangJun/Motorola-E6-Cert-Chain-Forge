# -*- coding: utf-8 -*-
"""v3.0：改名、⑦ 策略一键推送 / mount --bind、PFX 目录与列表。"""
import os, sys, time, tempfile, shutil
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e6forge as fg
import E6CertChainForge as G

fails = []
def chk(n, ok, extra=""):
    print(("[ OK ] " if ok else "[FAIL] ") + n + ("" if not extra else "  -> " + str(extra)[:160]))
    if not ok: fails.append(n)

def pump(app, sec=0.5):
    end = time.time() + sec
    while time.time() < end:
        app.update(); time.sleep(0.02)

captured = {}
class FakeT:
    def __init__(self, host, port=23, user="root", password="", timeout=6):
        captured["host"] = host
        captured["port"] = port
    def login(self): return True
    def run_script(self, script, wait=4.0):
        captured.setdefault("scripts", []).append(script)
        if "E6POLY_BEGIN" in script:
            return ("echo E6POLY_BEGIN\r\ncat /x/_certmgt_domain.txt\r\n"
                    "domain: E6TEST\r\nrootcert: AAAA\r\nallowinstall: 1\r\n\r\nE6POLY_END\r\n")
        return "设备模拟输出\nPUSH_OK\nBIND_OK\nUM_OK\nNEW_PID=12345\n"
    def run(self, line, wait=3.0): return "OK\n"
    def close(self): pass

G.DevTelnet = FakeT
G.messagebox.showinfo = lambda *a, **k: None
G.messagebox.showwarning = lambda *a, **k: None
G.messagebox.askyesno = lambda *a, **k: True

app = G.App(); pump(app, 0.6); app.withdraw()

chk("程序名", G.APP_TITLE == "摩托罗拉E6证书管理工具", G.APP_TITLE)
chk("版本 >= v3.1", G.APP_VER >= "v3.1", G.APP_VER)
chk("窗口标题带新名字", app.title().startswith("摩托罗拉E6证书管理工具"), app.title())

# ⑦ 页控件齐备
chk("策略页有目标路径", app.var_pol_dst.get().endswith("_certmgt_domain.txt"), app.var_pol_dst.get())
chk("策略页有只读目标", app.var_pol_ro.get().startswith("/usr/securesetup/.policy"), app.var_pol_ro.get())

# 推送：把正文写进脚本、走可写路径、先备份
app.txt_policy.delete("1.0", "end")
app.txt_policy.insert("1.0", "domain: E6TEST\nrootcert: AAAA\nallowinstall: 1\n")
app._policy_dev("push"); pump(app, 1.2)
s = "\n".join(captured.get("scripts", []))
chk("推送走了 ezxlocal 可写路径", "/ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt" in s)
chk("推送脚本包含策略正文", "domain: E6TEST" in s and "AAAA" in s)
chk("推送前先备份", ".bak." in s)
chk("日志记录推送完成", "推送策略" in app.txt_log.get("1.0", "end"))

# mount --bind / umount / 重启 am
captured["scripts"].clear()
app._policy_dev("bind"); pump(app, 1.0)
bs = captured["scripts"][-1]
chk("bind 脚本是 mount --bind 单文件", "mount --bind" in bs and app.var_pol_ro.get() in bs)
app._policy_dev("unbind"); pump(app, 1.0)
chk("umount 脚本指向只读目标", "umount" in captured["scripts"][-1])
app._policy_dev("am"); pump(app, 1.0)
ams = captured["scripts"][-1]
chk("重启 am 用 pidof + kill", "pidof am" in ams and "kill" in ams, ams[:60])

# 读回：设备内容灌回编辑框
app._policy_dev("pull"); pump(app, 1.0)
chk("pull 把内容读回编辑框", "domain: E6TEST" in app.txt_policy.get("1.0", "end")
    and "设备> " not in app.txt_policy.get("1.0", "end"))

# PFX：目录列表 + 指定文件名 + 覆盖备份
td = tempfile.mkdtemp(prefix="e6c30_")
p1 = os.path.join(td, "old.pfx"); open(p1, "wb").write(b"x" * 100)
items = app._pfx_list(td)
chk("能列出目录里已有的 pfx", len(items) == 1 and items[0][0] == p1, items)
chk("空目录返回空列表", app._pfx_list(os.path.join(td, "nope")) == [])
src = open("E6CertChainForge.py", encoding="utf-8").read()
for kw in ("保存目录", "文件名", "用系统默认打开选中项", "刷新列表", "覆盖它吗"):
    chk("PFX 对话框含「%s」" % kw, kw in src)
ch = fg.Chain("162").generate()
out = os.path.join(td, "new_one.pfx")
r = fg.make_pfx(ch.leaf_der, ch.leaf_key, out, "pw", [ch.root_der, ch.hab_der])
chk("pfx 可以落在指定路径", os.path.isfile(out) and r["size"] > 1000, r["size"])
chk("pfx 读回证书数 3", len(fg.read_pfx(out, "pw")["certs"]) == 3)

app.destroy()
shutil.rmtree(td, ignore_errors=True)
print("\n共 %d 项，失败 %d" % (14 + 11, len(fails)))
sys.exit(1 if fails else 0)
