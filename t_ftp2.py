# -*- coding: utf-8 -*-
"""让 Pure-FTPd 能用：mount --bind 一份改过 root 家目录的 passwd，再测 STOR 速度。"""
import sys, time, ftplib, os, random, tempfile
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
from E6CertChainForge import DevTelnet

HOST = "192.168.16.2"
t = DevTelnet(HOST, 23, "root", ""); t.login()

pw = t.run("cat /etc/passwd", 2.5).replace("\r", "")
lines = [l for l in pw.split("\n") if ":" in l and not l.startswith("cat ")]
new = []
for l in lines:
    if l.startswith("root:"):
        l = "root::0:0:root:/mmc/mmca1:/bin/bash"
    new.append(l)
body = "\n".join(new) + "\n"
print("passwd 行数：", len(new))

# 用 here-doc 写（纯文本，LF 无碍）
cmd = "cat > /ezxlocal/ftp_passwd <<'E6EOF'\n" + body + "E6EOF"
t.run(cmd, 2.0)
print("写入：", t.run("wc -c /ezxlocal/ftp_passwd; sed -n '1p' /ezxlocal/ftp_passwd", 2).replace("\r", "").strip())
print("bind：", t.run("mount --bind /ezxlocal/ftp_passwd /etc/passwd; sed -n '1p' /etc/passwd", 2).replace("\r", "").strip())

try:
    f = ftplib.FTP(encoding="gbk", timeout=20)
    f.connect(HOST, 21)
    f.login("root", "")
    f.set_pasv(True)
    print("FTP 登录 OK，PWD =", f.pwd())
except Exception as e:
    print("FTP 仍失败：%r" % (e,))
    t.close(); raise SystemExit

def make(n):
    p = os.path.join(tempfile.mkdtemp(), "s.bin")
    random.seed(13)
    open(p, "wb").write(bytes([random.randrange(256) for _ in range(n)]))
    return p

for n in (65536, 223712, 1048576):
    p = make(n); dst = "/mmc/mmca1/_ftp_%d.bin" % n
    t0 = time.time()
    with open(p, "rb") as fh:
        f.storbinary("STOR " + dst, fh, blocksize=16384)
    dt = time.time() - t0
    sz = f.size(dst)
    buf = bytearray(); f.retrbinary("RETR " + dst, buf.extend, blocksize=16384)
    same = bytes(buf) == open(p, "rb").read()
    print("%8d B  %.1fs  %.1f KB/s  size=%s %s  回读=%s"
          % (n, dt, n / 1024.0 / max(dt, .01), sz, "OK" if sz == n else "BAD",
             "一致" if same else "不一致"))
    f.delete(dst)
f.quit(); t.close()
