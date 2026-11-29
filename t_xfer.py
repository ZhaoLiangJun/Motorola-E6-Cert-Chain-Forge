# -*- coding: utf-8 -*-
"""测 e6transfer：探测 / FTP 上下 1MB / telnet 上下 64KB / 列目录。"""
import sys, os, random, tempfile, hashlib, time
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
import e6transfer as tr
from E6CertChainForge import DevTelnet

HOST, USER, PWD = "192.168.16.2", "root", ""
t = DevTelnet(HOST, 23, USER, ""); t.login()

res, _ = tr.detect(t, HOST, USER, PWD)
for k, name, ok, note in res:
    print("%-7s %-26s %s  %s" % (k, name, "可用" if ok else "不可用", note))
print("自动优选：", tr.best(res))

def make(n):
    p = os.path.join(tempfile.mkdtemp(), "s.bin")
    random.seed(23)
    open(p, "wb").write(bytes([random.randrange(256) for _ in range(n)]))
    return p

def sha(p):
    return hashlib.sha1(open(p, "rb").read()).hexdigest()

# FTP 1MB 上行 + 下行
p = make(1048576); dst = "/mmc/mmca1/_xf_1m.bin"
nav = {}
def pr(a, b): nav["a"] = a
sz, dt = tr.upload("ftp", t, HOST, USER, PWD, p, dst, progress=pr)
print("FTP 上行 1MB：%.1fs %.0f KB/s size=%s %s（进度回调 %d B）"
      % (dt, sz / 1024.0 / max(dt, .01), sz, "OK" if sz == 1048576 else "BAD", nav.get("a", 0)))
back = os.path.join(tempfile.mkdtemp(), "back.bin")
got, dt2 = tr.download("ftp", t, HOST, USER, PWD, dst, back)
print("FTP 下行：%.1fs size=%d 一致=%s" % (dt2, got, sha(back) == sha(p)))
t.run("rm -f " + dst, 0.5)

# telnet 64KB 上 + 下
p2 = make(65536); dst2 = "/mmc/mmca1/_xf64.bin"
sz2, dt3 = tr.upload("telnet", t, HOST, USER, PWD, p2, dst2)
print("telnet 上行 64KB：%.1fs %.1f KB/s size=%s %s"
      % (dt3, 64.0 / max(dt3, .01), sz2, "OK" if sz2 == 65536 else "BAD"))
back2 = os.path.join(tempfile.mkdtemp(), "back2.bin")
got2, dt4 = tr.download("telnet", t, HOST, USER, PWD, dst2, back2)
print("telnet 下行：%.1fs 一致=%s" % (dt4, sha(back2) == sha(p2)))
t.run("rm -f " + dst2, 0.5)

rows = tr.ls_dir(t, HOST, USER, PWD, "/mmc/mmca1")
print("列目录（FTP）：%d 项，前 5 项 %s" % (len(rows), rows[:5]))
rows2 = tr.ls_dir(t, HOST, USER, PWD, "/ezx_user/download/appwrite/am", prefer="telnet")
print("列目录（telnet）：%d 项，前 3 项 %s" % (len(rows2), rows2[:3]))
t.close()
print("ALL OK")
