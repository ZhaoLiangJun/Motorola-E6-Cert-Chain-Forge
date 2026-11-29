# -*- coding: utf-8 -*-
"""测 FTP 通道（STOR 上传），并与 telnet 推送比较速度。"""
import ftplib, os, random, tempfile, time, sys

HOST, USER, PWD = "192.168.16.2", "root", ""

def make(n):
    p = os.path.join(tempfile.mkdtemp(), "s.bin")
    random.seed(11)
    open(p, "wb").write(bytes([random.randrange(256) for _ in range(n)]))
    return p

try:
    f = ftplib.FTP(encoding="gbk")
    f.connect(HOST, 21, timeout=15)
    print("banner:", f.getwelcome())
    f.login(USER, PWD)
    f.set_pasv(True)
    print("登录 OK，PWD:", f.pwd())
except Exception as e:
    print("FTP 登录失败：%r" % (e,))
    raise SystemExit

try:
    names = []
    f.retrlines("LIST /mmc/mmca1", names.append)
    print("根目录条目数：", len(names))
except Exception as e:
    print("LIST 失败：%r" % (e,))

for n in (65536, 223712):
    p = make(n)
    dst = "/mmc/mmca1/_ftptest_%d.bin" % n
    t0 = time.time()
    with open(p, "rb") as fh:
        f.storbinary("STOR " + dst, fh, blocksize=8192)
    dt = time.time() - t0
    try:
        sz = f.size(dst)
    except Exception as e:
        sz = "size_err:%r" % (e,)
    print("%7d B  STOR 用时 %.1fs (%.1f KB/s)  设备大小=%s  %s"
          % (n, dt, n / 1024.0 / max(dt, .01), sz, "OK" if sz == n else "BAD"))
    # 回读比对
    buf = bytearray()
    f.retrbinary("RETR " + dst, buf.extend, blocksize=8192)
    same = bytes(buf) == open(p, "rb").read()
    print("        回读比对：", "一致" if same else "不一致(%d/%d)" % (len(buf), n))
    f.delete(dst)
f.quit()
