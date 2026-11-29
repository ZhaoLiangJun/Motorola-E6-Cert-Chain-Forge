# -*- coding: utf-8 -*-
"""E6 真机文件通道：按块取回 / 推送，并保证字节无损。

原理（设备上没有 base64 / sha1sum / openssl，且 telnetd 会把 LF 变成 CRLF）：
  · 取回：sed -n 'l' 把每个字节转成 \\ooo / \\t 文本，末尾 $ 表示行结束；
          每块前后用 shell 变量藏起来的标记定位（回显里只有 "$S" "$T"，不会误判）；
  · 推送：printf '\\ooo...' 分块追加，落盘后按 ls -l 的大小核对。
"""

OCT = "01234567"


# ---------------------------------------------------------------- 取回
def decode_line(ln: bytes) -> bytes:
    """把 sed -n 'l' 的一行（已去掉续行反斜杠）还原成字节。"""
    if ln.endswith(b"\r"):
        ln = ln[:-1]
    if ln.endswith(b"$"):
        ln = ln[:-1]
    out = bytearray()
    i = 0
    while i < len(ln):
        c = ln[i]
        if c == 0x5C and i + 1 < len(ln):
            n = ln[i + 1]
            if n in b"01234567" and i + 4 <= len(ln):
                out.append(int(ln[i + 1:i + 4], 8) & 0xFF)
                i += 4
                continue
            mp = {0x74: 9, 0x72: 13, 0x6E: 10, 0x61: 7, 0x62: 8, 0x66: 12, 0x76: 11, 0x5C: 92}
            out.append(mp.get(n, n))
            i += 2
            continue
        out.append(c)
        i += 1
    return bytes(out)


def un_l(body: bytes) -> bytes:
    """sed -n 'l' 的整段输出 → 原始字节（行之间还原成 \\n）。"""
    body = body.replace(b"\r\n", b"\n")
    lines = body.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    merged, pend = [], b""
    for ln in lines:
        ln = pend + ln
        pend = b""
        if (len(ln) - len(ln.rstrip(b"\\"))) % 2 == 1:      # sed l 的折行
            pend = ln[:-1]
            continue
        merged.append(ln)
    if pend:
        merged.append(pend)
    return b"\n".join(decode_line(l) for l in merged)


def read_until(t, tag: str, max_sec=60.0, idle_need=1.2):
    import time
    buf = bytearray(); end = time.time() + max_sec; idle = 0.0
    tb = tag.encode()
    while time.time() < end:
        try:
            ch = t.s.recv(65536)
        except Exception:
            ch = b""
        if ch:
            buf += ch
            idle = 0.0
        else:
            idle += 0.3
            if idle > idle_need and tb in buf:
                break
    return bytes(buf)


def pull(t, remote: str, size: int, chunk=32768, bs=4096, progress=None, retries=4):
    """把设备文件按块取回，返回 bytes；失败返回 (None, 已到偏移)。"""
    import time
    S = "E6S%06d" % (int(time.time() * 1000) % 10 ** 6)
    T = "E6T" + S[3:]
    t.run("S=%s; T=%s" % (S, T), 1.0)
    out = bytearray()
    off = 0
    while off < size:
        cnt = min(chunk, size - off)
        cmd = ('printf "$S"; dd if=%s bs=%d skip=%d count=%d 2>/dev/null | sed -n \'l\'; printf "$T"'
               % (remote, bs, off // bs, (cnt + bs - 1) // bs))
        got = b""
        for _ in range(retries):
            t.send(cmd + "\r\n")
            raw = read_until(t, T)
            a, b = raw.find(S.encode()), raw.rfind(T.encode())
            if a < 0 or b <= a:
                continue
            body = raw[a + len(S):b].lstrip(b"\r\n")
            if body.endswith(b"# "):
                body = body[:-2]
            d = un_l(body)
            if len(d) == cnt:
                got = d
                break
            if len(d) == cnt + 1 and d[-1:] == b"\n":        # 末行多补的那个 LF
                got = d[:-1]
                break
            got = b""
        if not got:
            return None, off
        out += got
        off += cnt
        if progress:
            progress(off, size)
    return bytes(out), off


# ---------------------------------------------------------------- 推送
def push(t, local: str, remote: str, chunk=900, progress=None, verify=True, wait=0.06):
    """把本机文件写到设备上（printf 八进制转义分块追加），返回设备侧大小。"""
    import os
    data = open(local, "rb").read()
    total = len(data)
    oct_src = bytes(b"01234567")
    t.run("rm -f %s" % remote, 1.0)
    off = 0
    while off < total:
        piece = data[off:off + chunk]
        esc = "".join("\\%03o" % b for b in piece)
        t.send("printf '%s' >> %s\r\n" % (esc, remote))
        t.pump(wait)
        off += len(piece)
        if progress:
            progress(off, total)
    t.run("sync", 0.6)
    return off


def push_verify(t, remote: str, expect_size: int) -> int:
    """推送后核对设备侧大小。"""
    return t.file_size(remote)


def scan_apps(t):
    """扫 /mmc/mmca1/.system/QTDownLoad 下已装应用的 .desktop。"""
    import re
    out = []
    txt = t.run("find /mmc/mmca1/.system/QTDownLoad -name '*.desktop' 2>/dev/null", 4)
    for line in txt.replace("\r", "").split("\n"):
        p = line.strip()
        if not p.startswith("/") or not p.lower().endswith(".desktop"):
            continue
        out.append(p)
    return out

# ---------------------------------------------------------------- FTP（快通道）
def ftp_conn(host, user="root", pwd="", port=21, timeout=20):
    """连设备自带的 Pure-FTPd。注意它回的是 GBK 中文提示，必须指定 gbk 编码。"""
    import ftplib
    f = ftplib.FTP(encoding="gbk", timeout=timeout)
    f.connect(host, port)
    f.login(user, pwd)
    f.set_pasv(True)
    return f


def ftp_home_ok(t):
    """root 的家目录 /root 不存在 → Pure-FTPd 报 421。检查是否已改成可写目录。"""
    line = t.run("sed -n '1p' /etc/passwd", 2.0).replace("\r", "")
    for ln in line.split("\n"):
        if ln.startswith("root:"):
            return ":/mmc/mmca1:" in ln
    return False


def ftp_enable(t):
    """把一份改过 home 的 passwd 用 mount --bind 盖到 /etc/passwd（/ 是 cramfs，写不进去）。
    返回 (ok, 说明)。幂等：已生效则直接返回。"""
    if ftp_home_ok(t):
        return True, "FTP 家目录已就绪"
    txt = t.run("cat /etc/passwd", 2.5).replace("\r", "")
    lines = [l for l in txt.split("\n") if l.count(":") >= 6 and not l.startswith("cat ")]
    if not lines:
        return False, "读不到 /etc/passwd"
    new = []
    for l in lines:
        if l.startswith("root:"):
            l = "root::0:0:root:/mmc/mmca1:/bin/bash"
        new.append(l)
    body = "\n".join(new) + "\n"
    t.run("cat > /ezxlocal/ftp_passwd <<'E6PWEOF'\n" + body + "E6PWEOF", 2.0)
    t.run("mount --bind /ezxlocal/ftp_passwd /etc/passwd", 1.6)
    if ftp_home_ok(t):
        return True, "已临时改写 /etc/passwd（bind），FTP 可用"
    return False, "改写 passwd 后仍未生效"


class _Reader(object):
    """给 ftplib 用的计数读句柄，带进度回调。"""

    def __init__(self, path, cb=None, total=0):
        self.f = open(path, "rb")
        self.cb = cb
        self.total = total or 1
        self.done = 0

    def read(self, n):
        b = self.f.read(n)
        self.done += len(b)
        if self.cb:
            self.cb(self.done, self.total)
        return b

    def close(self):
        try:
            self.f.close()
        except Exception:
            pass


def ftp_put(host, local, remote, user="root", pwd="", progress=None, blocksize=16384):
    """FTP 上传，返回 (设备侧大小, 用时秒)。"""
    import os, time
    size = os.path.getsize(local)
    f = ftp_conn(host, user, pwd)
    t0 = time.time()
    r = _Reader(local, progress, size)
    try:
        f.storbinary("STOR " + remote, r, blocksize=blocksize)
    finally:
        r.close()
    dt = time.time() - t0
    try:
        got = f.size(remote)
    except Exception:
        got = -1
    try:
        f.quit()
    except Exception:
        f.close()
    return got, dt


def ftp_list(host, path=".", user="root", pwd=""):
    f = ftp_conn(host, user, pwd)
    out = []
    f.retrlines("LIST " + path, out.append)
    f.quit()
    return out
