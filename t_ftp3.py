# -*- coding: utf-8 -*-
"""定位 FTP 上下行不一致：分别比 md5、找第一个差异偏移。"""
import sys, os, random, tempfile, hashlib
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
import e6transfer as tr
import e6remote as er
from E6CertChainForge import DevTelnet

HOST, USER, PWD = "192.168.16.2", "root", ""
t = DevTelnet(HOST, 23, USER, ""); t.login()

def make(n, seed):
    p = os.path.join(tempfile.mkdtemp(), "s.bin")
    random.seed(seed)
    open(p, "wb").write(bytes([random.randrange(256) for _ in range(n)]))
    return p

for n, seed in ((65536, 31), (1048576, 23)):
    p = make(n, seed); data = open(p, "rb").read()
    src_sha = hashlib.sha1(data).hexdigest()
    dst = "/mmc/mmca1/_dbg_%d.bin" % n
    sz, _ = tr.upload("ftp", t, HOST, USER, PWD, p, dst)
    back = os.path.join(tempfile.mkdtemp(), "b.bin")
    tr.download("ftp", t, HOST, USER, PWD, dst, back)
    b = open(back, "rb").read()
    print("%d：上行 size=%s  下行=%d  源sha=%s  回sha=%s" % (n, sz, len(b), src_sha[:10], hashlib.sha1(b).hexdigest()[:10]))
    if b != data:
        first = next((i for i in range(min(len(b), len(data))) if b[i] != data[i]), None)
        print("   第一个差异偏移：", first, "源", data[first:first+8].hex() if first is not None else "", "回", b[first:first+8].hex() if first is not None else "")
    # 再用 telnet 通道取回同一文件做参照
    d2, _ = er.pull(t, dst, n)
    print("   telnet 取回 sha=", "None" if d2 is None else hashlib.sha1(d2).hexdigest()[:10], "一致=", d2 == data)
    t.run("rm -f " + dst, 0.5)
t.close()
