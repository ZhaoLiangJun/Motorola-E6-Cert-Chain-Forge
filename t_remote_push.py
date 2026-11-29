# -*- coding: utf-8 -*-
"""推送测试：小文件 → 64KB → 223KB，测速并回读核对。"""
import sys, os, time, hashlib, tempfile, random
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
import e6remote as er
from E6CertChainForge import DevTelnet

t = DevTelnet("192.168.16.2", 23, "root", ""); t.login()

def make(n):
    p = os.path.join(tempfile.mkdtemp(), "sample.bin")
    random.seed(7)
    open(p, "wb").write(bytes([random.randrange(256) for _ in range(n)]))
    return p

for n, ch in ((4096, 768), (65536, 900), (223712, 900)):
    p = make(n)
    dst = "/tmp/push_%d.bin" % n
    t0 = time.time()
    er.push(t, p, dst, chunk=ch)
    dt = time.time() - t0
    size = t.file_size(dst)
    ok = size == n
    print("%7d B  块=%d  用时=%.1fs  %5.1f KB/s  设备大小=%s  %s"
          % (n, ch, dt, n / 1024.0 / max(dt, 0.01), size, "OK" if ok else "SIZE-BAD"))
    if ok and n <= 65536:
        back, _ = er.pull(t, dst, n)
        same = back == open(p, "rb").read()
        print("           回读比对：", "一致" if same else "不一致")
    t.run("rm -f %s" % dst, 0.5)
t.close()
