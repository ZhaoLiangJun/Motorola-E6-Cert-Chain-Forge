# -*- coding: utf-8 -*-
"""设备文件传输后端：FTP（最快）/ telnet 分块（兼容）/ HTTP-wget（设备支持时）/ USB 大容量。

按实测效率排序：
  FTP        1 MB ≈ 0.6 s（1.6 MB/s）   —— 设备自带 Pure-FTPd（GBK 提示，需 passwd 家目录补丁）
  SMB        端口 139 有 smbd，但只做老式 SMB1，Win10+ 默认禁用，一般不可用
  HTTP/wget  本机固件**没有** wget，仅在用户自行放入 wget 后才可用
  telnet 分块 1 MB ≈ 3.5 min（约 5 KB/s）—— 无任何依赖，兜底用
  USB 大容量  设备 /usr/bin/usbswitch storage on，把 TF 卡映射成 U 盘，人工拖拽最快
"""

import os
import time

# ---------------------------------------------------------------- 探测
def detect(t, host, user="root", pwd=""):
    """探测设备端可用通道。t 可为 None（只查 FTP/HTTP），返回按效率排序的列表。"""
    res = []
    notes = []

    # 1) FTP
    ftp_ok, ftp_note = False, ""
    try:
        import e6remote as er
        if t is not None:
            okh, msg = er.ftp_enable(t)
            ftp_note = msg
        else:
            okh, msg = True, ""
        ftp_ok, ftp_note = okh, ftp_note or msg
        if okh:
            try:
                f = er.ftp_conn(host, user, pwd, timeout=8)
                f.pwd()
                f.quit()
            except Exception as e:
                ftp_ok, ftp_note = False, "登录失败：%s" % e
    except Exception as e:
        ftp_ok, ftp_note = False, "FTP 探测失败：%s" % e
    res.append(("ftp", "FTP（设备自带 Pure-FTPd）", ftp_ok, ftp_note))

    # 2) HTTP / wget（PC 端起服务，设备端取）
    wget_path = ""
    if t is not None:
        try:
            out = t.run("find / -maxdepth 4 -name 'wget' 2>/dev/null", 3.0).replace("\r", "")
            for ln in out.split("\n"):
                p = ln.strip()
                if p.startswith("/") and p.endswith("wget"):
                    wget_path = p
                    break
        except Exception:
            pass
    res.append(("http", "HTTP（需设备端 wget）", bool(wget_path),
                ("设备有 %s" % wget_path) if wget_path else
                "设备固件里没有 wget/curl，本通道需先自备 wget 二进制"))

    # 3) telnet 分块
    res.append(("telnet", "telnet 分块（通用兜底）", t is not None,
                "无需任何依赖，约 5 KB/s；上传用 printf 八进制、下载用 sed -n 'l'"))

    # 4) SMB
    smb = ""
    if t is not None:
        try:
            smb = t.run("ls /usr/sbin/smbd 2>&1", 1.6).replace("\r", "")
            smb = "" if "No such" in smb else "yes"
        except Exception:
            pass
    res.append(("smb", "SMB（端口 139）", False,
                "设备有 smbd，但只有老式 SMB1，Win10/11 默认禁用，建议改用 FTP"))

    # 5) USB 大容量
    usb = False
    if t is not None:
        try:
            usb = "usbswitch" in t.run("ls /usr/bin/usb_mstorage_on.sh 2>&1", 1.6).replace("\r", "")
        except Exception:
            pass
    res.append(("usb", "USB 大容量（人工拖拽）", usb,
                "设备执行 usbswitch storage on 后，TF 卡在电脑上就是 U 盘，复制即写入"))

    return res, notes


def best(res):
    """按效率挑一个可用通道。"""
    order = ["ftp", "http", "telnet", "usb", "smb"]
    for k in order:
        for item in res:
            if item[0] == k and item[2]:
                return k
    return "telnet"


# ---------------------------------------------------------------- 上传
def upload(method, t, host, user, pwd, local, remote, progress=None):
    """统一上传入口，返回 (设备侧字节数, 用时)。"""
    import e6remote as er
    if method == "ftp":
        return er.ftp_put(host, local, remote, user, pwd, progress=progress)
    if method == "http":
        raise RuntimeError("HTTP 通道需要设备端有 wget，当前不可用")
    if method == "smb":
        raise RuntimeError("SMB 通道为老式 SMB1，建议改用 FTP")
    if method == "usb":
        raise RuntimeError("USB 大容量是人工操作：执行 usbswitch storage on 后在资源管理器里拖拽")
    # telnet 分块
    size = os.path.getsize(local)
    t0 = time.time()
    t.run("mkdir -p %s" % os.path.dirname(remote) if os.path.dirname(remote) else "true", 1.0)
    er.push(t, local, remote, progress=progress)
    return t.file_size(remote), time.time() - t0


# ---------------------------------------------------------------- 下载
def download(method, t, host, user, pwd, remote, local, progress=None):
    """统一下载入口，返回 (本机字节数, 用时)。"""
    import e6remote as er
    if method == "ftp":
        f = er.ftp_conn(host, user, pwd)
        t0 = time.time()
        total = f.size(remote)
        sh = [0]

        with open(local, "wb") as fh:
            def cb(block):
                fh.write(block)
                sh[0] += len(block)
                if progress:
                    progress(sh[0], total)

            f.retrbinary("RETR " + remote, cb, blocksize=16384)
        try:
            f.quit()
        except Exception:
            f.close()
        return sh[0], time.time() - t0
    if method in ("http", "smb", "usb"):
        raise RuntimeError("该通道当前不可用于下载，请改用 FTP 或 telnet 分块")
    size = t.file_size(remote)
    if size < 0:
        raise RuntimeError("读不到设备文件大小：%s" % remote)
    t0 = time.time()
    data, done = er.pull(t, remote, size, progress=progress)
    if data is None:
        raise RuntimeError("取回失败，已到 %d / %d 字节" % (done, size))
    with open(local, "wb") as fh:
        fh.write(data)
    return len(data), time.time() - t0


# ---------------------------------------------------------------- 列目录
def ls_dir(t, host, user, pwd, path, prefer="ftp"):
    """列出设备目录，返回 [(名字, 大小, 是否目录)]。"""
    rows = []
    if prefer == "ftp":
        try:
            import e6remote as er
            f = er.ftp_conn(host, user, pwd)
            cur = f.pwd()
            try:
                f.cwd(path)
            except Exception:
                pass
            raw = []
            f.retrlines("LIST", raw.append)
            try:
                f.quit()
            except Exception:
                f.close()
            for ln in raw:
                parts = ln.split(None, 8)
                if len(parts) < 9:
                    continue
                size = int(parts[4]) if parts[4].isdigit() else 0
                name = parts[8]
                if name in (".", ".."):
                    continue
                rows.append((name, size, parts[0].startswith("d")))
            return rows
        except Exception:
            rows = []
    if t is not None:
        raw = t.run("ls -l %s" % path, 2.5).replace("\r", "")
        for ln in raw.split("\n"):
            parts = ln.split()
            if len(parts) < 8 or not parts[0].startswith(("d", "-", "l")):
                continue
            try:
                size = int(parts[4])
            except Exception:
                size = 0
            rows.append((parts[-1], size, parts[0].startswith("d")))
    return rows
