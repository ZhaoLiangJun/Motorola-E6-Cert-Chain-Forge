# -*- coding: utf-8 -*-
"""
E6CertChainForge —— 摩托罗拉 E6 (EZX) mpkg 证书链锻造器（Windows GUI）

生成的证书链与官方 DOMAIN.162-1 / Signing Key 162-1-1 逐字段同构，
可直接用于替换 /usr/securesetup/.policy/_certmgt_domain.txt 中的域根，
并给 mpkg 内 .desktop 写入 EzXApp-Exec-RSA-SHA1 / EzXApp-Certificate-1-1。

界面：天蓝配色（clam 主题），七个页签 + 帮助/关于。
用法：python E6CertChainForge.py  （或直接运行打包后的 EXE）
自检：E6CertChainForge.exe --selftest
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import ftplib
import io as _io
import json
import math
import os
import queue
import re
import shutil
import socket
import sys
import tempfile
import threading
import time
import traceback
import webbrowser
from tkinter import filedialog, messagebox, ttk
import threading
import tkinter as tk

from cryptography import x509
from cryptography.hazmat.primitives import serialization

import e6forge as fg
import e6remote as er
import e6transfer as et

try:
    from icon_data import ICON_B64
except Exception:
    ICON_B64 = None

APP_TITLE = "摩托罗拉E6证书管理工具"
APP_SUB = "证书链 · mpkg 重签 · 策略部署"
APP_VER = "v4.9"
APP_AUTHOR = "赵良军"
APP_PHONE = "15193821978"
CFG_PATH = ""          # 运行目录下的 ui_state.json（在 exe_dir 定义后赋值）


# ---------------------------------------------------------------- 外部配置文件（热更新）
def exe_dir() -> str:
    """程序所在目录：打包后是 EXE 目录，源码运行时是本文件目录。"""
    base = sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__)
    return os.path.dirname(base)


EXT_CFG_PATH = os.path.join(exe_dir(), "config.json")
CFG_PATH = os.path.join(exe_dir(), "ui_state.json")

# 老版本把界面记忆放在 %USERPROFILE%\.e6certchain.json，一次性搬到运行目录
_legacy_cfg = os.path.join(os.path.expanduser("~"), ".e6certchain.json")
try:
    if os.path.isfile(_legacy_cfg) and not os.path.isfile(CFG_PATH):
        with open(_legacy_cfg, encoding="utf-8") as f:
            _old = json.load(f)
        if isinstance(_old, dict):
            with open(CFG_PATH, "w", encoding="utf-8") as f:
                json.dump(_old, f, ensure_ascii=False, indent=2)
except Exception:
    pass

DEFAULT_EXT_CFG = {
    "_说明": ("改完保存即可生效，程序每 2 秒检查一次修改时间，不用重启。"
             "空字符串或删掉某键 = 沿用程序默认/上次记忆。"),
    "hot_reload": True,
    "defaults": {
        "domain": 162,
        "bits": 2048,
        "serial": "06A5",
        "extend_validity": True,
        "official_ski": True,
        "out_dir": "",
        "desktop_template": "MScreen（信安易卫士·完整）",
        "desktop_file": "MCleaner.desktop",
    },
    "device": {"host": "192.168.16.2", "port": 23, "user": "root", "password": ""},
    "ui": {"geometry": "", "tab": 0},
}


def ext_cfg_load(write_if_missing=True) -> dict:
    """读 EXE 目录下的 config.json；不存在就写一份默认的。坏文件当默认处理。"""
    try:
        if write_if_missing and not os.path.isfile(EXT_CFG_PATH):
            with open(EXT_CFG_PATH, "w", encoding="utf-8") as f:
                json.dump(DEFAULT_EXT_CFG, f, ensure_ascii=False, indent=2)
        with open(EXT_CFG_PATH, encoding="utf-8-sig") as f:
            d = json.load(f)
        if not isinstance(d, dict):
            return json.loads(json.dumps(DEFAULT_EXT_CFG))
        out = json.loads(json.dumps(DEFAULT_EXT_CFG))
        for k, v in d.items():
            if isinstance(v, dict) and isinstance(out.get(k), dict):
                out[k].update(v)
            else:
                out[k] = v
        return out
    except Exception:
        return json.loads(json.dumps(DEFAULT_EXT_CFG))


def ext_cfg_mtime() -> float:
    try:
        return os.path.getmtime(EXT_CFG_PATH)
    except Exception:
        return 0.0


def load_cfg() -> dict:
    """读上次用过的参数（坏文件直接当空配置，绝不因此启动失败）。"""
    try:
        with open(CFG_PATH, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def save_cfg(d: dict) -> None:
    try:
        with open(CFG_PATH, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False, indent=2)
    except Exception:
        pass
DPI_SCALE = 1.0


def _init_dpi():
    """按系统 DPI 让窗口与字体一起放大，避免 125%/150% 缩放下字被裁或糊。"""
    global DPI_SCALE
    try:
        import ctypes
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)      # 系统级 DPI 感知
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass
        hdc = ctypes.windll.user32.GetDC(0)
        dpi = ctypes.windll.gdi32.GetDeviceCaps(hdc, 88)        # LOGPIXELSX
        ctypes.windll.user32.ReleaseDC(0, hdc)
        if 72 <= dpi <= 480:
            DPI_SCALE = round(dpi / 96.0, 3)
    except Exception:
        DPI_SCALE = 1.0


def geo_px(w, h):
    """对话框尺寸也跟着 DPI 放大（最多 1.6 倍，避免超出屏幕）。"""
    s = min(DPI_SCALE, 1.6)
    return "%dx%d" % (int(w * s), int(h * s))


def fit_geo(w, h, sw=None, sh=None):
    """按 DPI 放大，但不超出屏幕（宽留 80px、高留 140px 余量给任务栏）。"""
    s = min(DPI_SCALE, 1.6)
    w2, h2 = int(w * s), int(h * s)
    if sw:
        w2 = min(w2, int(sw) - 80)
    if sh:
        h2 = min(h2, int(sh) - 140)
    return "%dx%d" % (w2, h2)


def io_bytes(data):
    b = _io.BytesIO()
    b.write(data)
    b.seek(0)
    return b


def center_window(win, dy=0):
    """把窗口摆到屏幕正中（比屏幕大就贴左上，避免标题栏跑到屏幕外）。"""
    try:
        win.update_idletasks()
        w, h = win.winfo_width(), win.winfo_height()
        if w <= 1 or h <= 1:
            w, h = win.winfo_reqwidth(), win.winfo_reqheight()
        sw, sh = win.winfo_screenwidth(), win.winfo_screenheight()
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2 + dy)
        win.geometry("+%d+%d" % (x, y))
    except Exception:
        pass


class CenterToplevel(tk.Toplevel):
    """弹出窗默认居中：显示出来的第一次自动摆到屏幕正中，之后允许用户自己拖。"""

    def __init__(self, master=None, **kw):
        tk.Toplevel.__init__(self, master, **kw)
        self._centered_once = False
        self.bind("<Map>", self._do_center, add="+")

    def _do_center(self, _evt=None):
        if self._centered_once:
            return
        self._centered_once = True
        self.after(8, lambda: center_window(self))


_init_dpi()
FONT = ("Microsoft YaHei UI", 10)
FONT_SM = ("Microsoft YaHei UI", 9)
FONT_H1 = ("Microsoft YaHei UI", 16, "bold")
FONT_H2 = ("Microsoft YaHei UI", 11, "bold")
MONO = ("Consolas", 9)
MONO_S = ("Consolas", 9)

# ---- 天蓝配色
SKY_900 = "#0c4a6e"
SKY_700 = "#0369a1"
SKY_500 = "#0ea5e9"
SKY_300 = "#7dd3fc"
SKY_100 = "#e0f2fe"
SKY_50 = "#f0f9ff"
WHITE = "#ffffff"
INK = "#0f172a"
DIM = "#475569"
LINE = "#bae6fd"
BAD = "#dc2626"
OKC = "#047857"


def _dec_block(v, indent="    ", width=64):
    """大整数按十进制逐行折行输出。"""
    s = str(v)
    return "\n".join(indent + s[i:i + width] for i in range(0, len(s), width))


DEV_CMDS = [
    ("系统版本", "cat /proc/version"),
    ("运行参数", "cat /proc/cmdline"),
    ("安全分区挂载", "cat /proc/mounts | grep -E 'securesetup|mmca|ezxlib'"),
    ("域策略文件", "ls -la /usr/securesetup/.policy"),
    ("出厂域表", "cat /usr/securesetup/.policy/_certmgt_domain.txt"),
    ("本机域表域名", "grep domain: /usr/securesetup/.policy/_devdomain.txt"),
    ("FLEX 表", "cat /usr/securesetup/ezx_security.cfg"),
    ("证书库", "ls -la /usr/securesetup/cert/x509"),
    ("桌面项", "find / -name '*.desktop'"),
    ("空间", "df"),
]


class DevTelnet:
    """只读 telnet 采集：IAC 协商 + 登录 + 逐条执行。"""

    IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240

    def __init__(self, host, port=23, user="root", password="", timeout=6):
        self.s = socket.create_connection((host, port), timeout=timeout)
        self.s.settimeout(0.35)
        self.text = ""
        self.in_sb = False
        self.binmode = False
        self.user, self.password = user, password

    def send(self, data):
        if isinstance(data, str):
            data = data.encode("utf-8", "replace")
        self.s.sendall(data)

    def pump(self, seconds):
        end = time.time() + seconds
        while time.time() < end:
            try:
                chunk = self.s.recv(8192)
            except socket.timeout:
                continue
            except OSError:
                break
            if not chunk:
                break
            self._feed(chunk)
        return self.text

    def _feed(self, chunk):
        i, out = 0, []
        while i < len(chunk):
            b = chunk[i]
            if b == self.IAC and i + 1 < len(chunk):
                c = chunk[i + 1]
                if c == self.SB:
                    self.in_sb = True
                    i += 2
                    continue
                if c == self.SE:
                    self.in_sb = False
                    i += 2
                    continue
                if c in (self.DO, self.DONT, self.WILL, self.WONT) and i + 2 < len(chunk):
                    opt = chunk[i + 2]
                    if c == self.DO and opt == 0:          # BINARY：接受，字节原样走
                        self.send(bytes([self.IAC, self.WILL, 0]))
                        self.binmode = True
                    elif c == self.DONT and opt == 0:
                        self.send(bytes([self.IAC, self.WONT, 0]))
                        self.binmode = False
                    else:
                        self.send(bytes([self.IAC, self.WONT if c == self.DO else self.DONT, opt]))
                    i += 3
                    continue
                i += 2
                continue
            if self.in_sb:
                i += 1
                continue
            out.append(bytes([b]))
            i += 1
        s = b"".join(out).decode("utf-8", "replace")
        self.text += "".join(ch for ch in s if ch in "\r\n" or 32 <= ord(ch) < 127 or ord(ch) > 127)

    def _deescape(self, chunk):
        """去掉 telnet 命令字节，IAC IAC 还原成单个 0xFF。"""
        i, out = 0, []
        while i < len(chunk):
            b = chunk[i]
            if b == self.IAC:
                if i + 1 >= len(chunk):
                    break
                c = chunk[i + 1]
                if c == self.IAC:
                    out.append(self.IAC)
                    i += 2
                    continue
                if c == self.SB:
                    j = i + 2
                    while j + 1 < len(chunk) and not (chunk[j] == self.IAC and chunk[j + 1] == self.SE):
                        j += 1
                    i = j + 2
                    continue
                i += 2 if c not in (self.DO, self.DONT, self.WILL, self.WONT) else 3
                continue
            out.append(b)
            i += 1
        return bytes(out)

    def raw_pump(self, marker, max_sec=60.0):
        """读到 marker 字节为止，原样返回（不落 text 缓冲）。"""
        buf = bytearray()
        end = time.time() + max_sec
        m = marker if isinstance(marker, bytes) else marker.encode("ascii")
        while time.time() < end:
            try:
                chunk = self.s.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                break
            if not chunk:
                break
            buf += self._deescape(chunk)
            if m in buf:
                break
        return bytes(buf)

    def file_size(self, remote):
        """用 ls -l 取字节数（设备没有 stat）。"""
        out = self.run("ls -l %s" % remote, 1.5)
        for ln in out.replace("\r", "").split("\n"):
            p = ln.split()
            if len(p) >= 5 and p[0].startswith("-"):
                try:
                    return int(p[4])
                except Exception:
                    pass
        return -1

    def pull_file(self, remote, local, max_sec=45.0):
        """把设备上的文件原样取回本机（BINARY 协商 + 标记定位），返回字节数。"""
        size = self.file_size(remote)
        if size <= 0:
            raise ValueError("读不到文件大小：%s" % remote)
        tag = "E6P%s" % str(int(time.time() * 1000))[-8:]
        mark_b, mark_e = ("E6B" + tag).encode(), ("E6E" + tag).encode()
        self.send("printf " + mark_b.decode() + "\r\n")
        self.raw_pump(mark_b, 3)
        self.send("cat %s; printf %s\r\n" % (remote, mark_e.decode()))
        buf = self.raw_pump(mark_e, max_sec)
        idx = buf.rfind(mark_e)
        if idx < 0:
            raise ValueError("传输出错：没收到结束标记")
        data = buf[:idx][-size:]
        if len(data) != size:
            raise ValueError("传输长度不对：期望 %d，实际 %d" % (size, len(data)))
        with open(local, "wb") as f:
            f.write(data)
        self.run("echo SYNC_OK", 0.8)
        return len(data)

    def login(self):
        self.pump(2.5)
        low = self.text.lower()
        if "login" in low or "username" in low:
            self.send(self.user + "\r\n")
            self.pump(1.5)
        if "password" in self.text.lower():
            self.send(self.password + "\r\n")
            self.pump(2.0)
        return "#" in self.text[-120:] or ">" in self.text[-120:]

    def run(self, line, wait=3.0):
        self.send(line + "\r\n")
        mark = len(self.text)
        self.pump(wait)
        return self.text[mark:]

    def run_script(self, script, wait=4.0):
        """整段脚本（多行、含 heredoc）一次发出，返回本次输出。"""
        self.send(script.replace("\r\n", "\n").replace("\n", "\r\n"))
        mark = len(self.text)
        self.pump(wait)
        return self.text[mark:]

    def close(self):
        try:
            self.send("exit\r\n")
            self.pump(0.6)
        except Exception:
            pass
        try:
            self.s.close()
        except Exception:
            pass


def dev_open(host, port=23, user="root", password="", tries=3, gap=0.8):
    """连设备：E6 的 telnetd 偶尔迟滞，失败就退避重试几次。"""
    last = None
    for i in range(max(1, tries)):
        try:
            tt = DevTelnet(host, port, user, password)
            tt.login()
            return tt
        except Exception as e:
            last = e
            time.sleep(gap * (i + 1))
    raise last if last else RuntimeError("连不上设备")



def _hsize(n):
    try:
        n = float(n)
    except Exception:
        return "-"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0
    return "-"

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("%s · %s" % (APP_TITLE, APP_SUB))
        global DPI_SCALE
        env_s = (os.environ.get("E6_DPI_SCALE") or "").strip()
        if env_s:
            try:
                DPI_SCALE = max(0.8, min(4.0, float(env_s)))
            except Exception:
                pass
        try:
            # 1 点 = 1/72 英寸：按真实 DPI 设置，字号（point）才会跟系统缩放一起放大
            self.tk.call("tk", "scaling", max(1.0, DPI_SCALE * 96.0 / 72.0))
        except Exception:
            pass
        w0, h0 = int(1180 * DPI_SCALE), int(900 * DPI_SCALE)
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        self._geom_default = "%dx%d" % (min(w0, sw - 40), min(h0, sh - 70))
        self.geometry(self._geom_default)
        self.after(40, self._start_geometry)
        self.minsize(int(1040 * min(DPI_SCALE, 1.25)), int(720 * min(DPI_SCALE, 1.25)))
        self.configure(bg=SKY_50)
        self.q = queue.Queue()
        self.chain = None
        self.paths = None
        self.custom = None          # 自定义链
        self.clone_result = None    # 复刻结果
        self._cur_key = None        # ④ 页缓存 (der, key, title)
        self.cfg = load_cfg()
        self.ext_cfg = ext_cfg_load()
        self._ext_mtime = ext_cfg_mtime()
        self._ext_next = 0.0
        _od = self.cfg.get("out_dir") or ""
        if "e6gui" in _od.lower() or "\\Temp\\" in _od:
            _od = ""      # 测试残留的临时目录不沿用
        self.last_dir = _od or os.path.join(os.path.expanduser("~"), "E6CertChain")

        if ICON_B64:
            try:
                self._icon = tk.PhotoImage(data=ICON_B64)
                self.iconphoto(True, self._icon)
            except Exception:
                pass

        self._style()
        self._menu()
        self._build()
        self._restore_cfg()
        if self.ext_cfg.get("hot_reload", True):
            self._apply_ext_cfg(self.ext_cfg, announce=False)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.bind("<F11>", lambda e: self._toggle_max())
        self.after(120, self._poll)
        self.after(260, self._setup_dnd)
        self.log("就绪。内置官方样板：固件域根 DOMAIN.162-1（943 B）／应用签名证书 Signing Key 162-1-1（1029 B）。")
        self.log("提示：设备端只认 SHA1withRSA；证书由本工具自行编码 DER，绕开新版 OpenSSL 的 SHA1 禁令。")

    # ================================================================ 记忆
    def _apply_ext_cfg(self, c, announce=True, tab=False):
        """把 config.json 的值套到界面上；只改配置里明确给出的项。"""
        d = c.get("defaults") or {}
        dev = c.get("device") or {}
        ui = c.get("ui") or {}
        changed = []
        def put(var, val, label):
            if not var:
                return
            s = "" if val is None else str(val).strip()
            if not s:
                return
            try:
                if var.get() != s:
                    var.set(s)
                    changed.append(label)
            except Exception:
                pass
        put(getattr(self, "var_dom", None), d.get("domain"), "域号")
        put(getattr(self, "var_bits", None), d.get("bits"), "位数")
        put(getattr(self, "var_serial", None), d.get("serial"), "序列号")
        put(getattr(self, "var_out", None), d.get("out_dir"), "输出目录")
        put(getattr(self, "var_dev_host", None), dev.get("host"), "设备地址")
        put(getattr(self, "var_dev_port", None), dev.get("port"), "设备端口")
        put(getattr(self, "var_dev_user", None), dev.get("user"), "设备用户")
        pwd = dev.get("password")
        if pwd is not None and getattr(self, "var_dev_pwd", None) is not None:
            try:
                if self.var_dev_pwd.get() != str(pwd):
                    self.var_dev_pwd.set(str(pwd))
                    changed.append("设备密码")
            except Exception:
                pass
        for key, val, label in (("extend_validity", d.get("extend_validity"), "有效期策略"),
                                ("official_ski", d.get("official_ski"), "官方 SKI")):
            if isinstance(val, bool):
                if key == "extend_validity" and getattr(self, "var_valid", None):
                    want = "extend" if val else "official"
                    if self.var_valid.get() != want:
                        self.var_valid.set(want)
                        changed.append(label)
                elif key == "official_ski" and getattr(self, "var_official_ski", None):
                    if bool(self.var_official_ski.get()) != val:
                        self.var_official_ski.set(val)
                        changed.append(label)
        tpl = d.get("desktop_template")
        if tpl and getattr(self, "var_nd_tpl", None) and tpl in getattr(self, "ND_TPL", {}):
            if self.var_nd_tpl.get() != tpl:
                self.var_nd_tpl.set(tpl)
                changed.append("桌面模板")
        put(getattr(self, "var_nd_file", None), d.get("desktop_file"), "桌面文件名")
        geo = (ui.get("geometry") or "").strip()
        if geo and "x" in geo:
            try:
                self.geometry(geo)
                changed.append("窗口尺寸")
            except Exception:
                pass
        if tab and getattr(self, "nb", None):
            try:
                i = int(ui.get("tab") or 0)
                if 0 <= i < len(self.nb.tabs()):
                    self.nb.select(i)
            except Exception:
                pass
        if announce:
            if changed:
                self.log("配置热更新：%s" % "、".join(changed))
                self.status.set("配置文件已生效：%s" % "、".join(changed))
            else:
                self.log("配置热更新：文件已重新读取，没有需要变化的值。")
        return changed

    def _reload_ext_cfg(self, announce=True):
        self.ext_cfg = ext_cfg_load()
        self._ext_mtime = ext_cfg_mtime()
        return self._apply_ext_cfg(self.ext_cfg, announce=announce)

    def _open_ext_cfg(self):
        if not os.path.isfile(EXT_CFG_PATH):
            ext_cfg_load()
        try:
            os.startfile(EXT_CFG_PATH)        # noqa: 只在 Windows 提供
        except Exception:
            messagebox.showinfo("配置文件", "配置文件位置：\n%s" % EXT_CFG_PATH)

    def _start_geometry(self):
        """按「启动时最大化」开关决定：开就最大化，关就居中（默认开）。"""
        if bool((self.cfg or {}).get("max_start", True)):
            if self._zoom(True):
                return
        center_window(self)

    def _zoom(self, on):
        """最大化 / 还原；失败返回 False，交给调用方兜底。"""
        try:
            if os.name == "nt":
                self.state("zoomed" if on else "normal")
            else:
                self.attributes("-zoomed", bool(on))
            return True
        except Exception:
            return False

    def _toggle_max(self):
        try:
            cur = self.state()
        except Exception:
            cur = "normal"
        if cur == "zoomed":
            if not self._zoom(False):
                try:
                    self.geometry(self._geom_default)
                except Exception:
                    pass
        else:
            self._zoom(True)

    def _restore_cfg(self):
        """把上次用过的参数放回界面（缺项就保持默认，不弹窗）。"""
        c = self.cfg or {}
        pairs = (("domain", "var_dom"), ("bits", "var_bits"), ("serial", "var_serial"),
                 ("valid", "var_valid"), ("out_dir", "var_out"),
                 ("dev_host", "var_dev_host"), ("dev_port", "var_dev_port"),
                 ("dev_user", "var_dev_user"))
        for key, attr in pairs:
            v = c.get(key)
            if isinstance(v, str) and ("e6gui" in v.lower() or "\\Temp\\" in v):
                continue                       # 测试残留的临时路径不恢复
            var = getattr(self, attr, None)
            if v and var is not None:
                try:
                    var.set(str(v))
                except Exception:
                    pass
        # 模板只有和字段一起同步时才恢复，避免「下拉写着 IDE、字段却是信安易卫士」
        if c.get("nd_sync_tpl") and c.get("nd_tpl"):
            try:
                self.var_nd_tpl.set(str(c["nd_tpl"]))
            except Exception:
                pass
        oski = c.get("official_ski")
        if isinstance(oski, bool):
            self.var_official_ski.set(oski)
        vroot = c.get("vroot")
        if isinstance(vroot, str) and vroot and "\\Temp\\" not in vroot:
            try:
                self.var_vroot.set(vroot)
            except Exception:
                pass
        if c:
            self.log("已恢复上次参数：%s" % CFG_PATH)
        self._auto_load_chain()

    def _auto_load_chain(self):
        """启动时直接加载上次用过（或最近生成）的链，不为省事重算一遍。"""
        self.log("链备份目录：%s" % fg.CHAIN_STORE)
        try:
            n_fix = fg.fix_chain_store()
            if n_fix:
                self.log("链仓库已适配当前路径：%d 条（旧机器/旧盘的绝对路径不再生效）" % n_fix)
        except Exception:
            pass
        last = (self.cfg or {}).get("last_chain")
        try:
            if last and "e6gui" in str(last).lower():
                last = None
            if last and not os.path.isabs(str(last)):
                last = os.path.join(fg.CHAIN_STORE, str(last))
            if last and os.path.isfile(os.path.join(str(last), "meta.json")):
                self._load_chain_dir(last, quiet=True)
                return
            lst = fg.list_chains()
            if lst:
                self._load_chain_dir(lst[0]["dir"], quiet=True)
        except Exception as e:
            self.log("已存在的链加载失败：%s" % e)

    def _load_chain_dir(self, d, quiet=False):
        ch = fg.load_chain(d)
        paths = fg.chain_paths(ch)
        msgs = ch.verify_structure()
        self._after_chain((ch, msgs, paths), store_dir=d)
        self.var_dom.set(str(ch.dom))
        self.var_bits.set(str(ch.bits))
        self.var_serial.set("%X" % ch.root_serial)
        self.var_valid.set("extend" if ch.extend_validity else "official")
        self.var_official_ski.set(bool(getattr(ch, "use_official_ski", False)))
        self._save_last_chain(d)
        if not quiet:
            self.log("已从备份加载证书链：%s" % d)
        self.log("已加载已存在的链（不重新生成）：DOMAIN.%s-1，leaf SHA1 %s"
                 % (ch.dom, fg.cert_brief(ch.leaf_der)["sha1"][:16]))
        self._refresh_store_list()
        self._audit_chain_keys(d)

    def _audit_chain_keys(self, d):
        """扫 keys/：明文私钥给一条琥珀提示，别等导出才想起来。"""
        kdir = os.path.join(d, "keys")
        plain = []
        if os.path.isdir(kdir):
            for fn in os.listdir(kdir):
                if not fn.lower().endswith((".pem", ".key")):
                    continue
                try:
                    raw = open(os.path.join(kdir, fn), "rb").read()
                except Exception:
                    continue
                if b"PRIVATE KEY" in raw and b"ENCRYPTED" not in raw:
                    plain.append(fn)
        self._plain_keys = plain
        if plain:
            self.log("! 链里有明文私钥 %d 个（%s）—— 点「加密链内私钥…」可一次改成 PKCS#8 加密 PEM"
                     % (len(plain), "、".join(plain[:3]) + ("…" if len(plain) > 3 else "")))
            self.status.set("注意：链内私钥是明文，建议加密")
        elif os.path.isdir(kdir):
            self.log("链内私钥体检：%d 个密钥文件均为加密或非明文形态" % len(os.listdir(kdir)))

    def _encrypt_chain_keys(self):
        """把当前链 keys/ 下的明文 PEM 私钥改成口令加密的 PKCS#8。"""
        from tkinter import simpledialog
        from cryptography.hazmat.primitives import serialization as _ser
        plain = getattr(self, "_plain_keys", []) or []
        if not self.chain_dir or not plain:
            messagebox.showinfo("加密私钥", "当前链里没有明文私钥（或还没载入链）。")
            return
        pw = self._ask_pwd("加密私钥", "给这 %d 个私钥设一个口令：" % len(plain))
        if not pw:
            return
        kdir = os.path.join(self.chain_dir, "keys")
        done = 0
        for fn in plain:
            p = os.path.join(kdir, fn)
            try:
                key = fg.load_key_any(p)
                bak = p + ".bak." + time.strftime("%Y%m%d_%H%M%S")
                shutil.move(p, bak)
                with open(p, "wb") as fh:
                    fh.write(key.private_bytes(
                        encoding=_ser.Encoding.PEM, format=_ser.PrivateFormat.PKCS8,
                        encryption_algorithm=_ser.BestAvailableEncryption(pw.encode("utf-8"))))
                self.log("  已加密 %s（原文件备份为 %s）" % (fn, os.path.basename(bak)))
                done += 1
            except Exception as e:
                self.log("  ✗ 加密 %s 失败：%s" % (fn, e))
        self._plain_keys = []
        self.log("加密链内私钥：成功 %d 个。签名若提示需要口令，先用 openssl 解成明文 PEM 再签。" % done)
        self.status.set("链内私钥已加密")

    def _save_last_chain(self, d):
        # 只存仓库里的目录名：换机/换盘后仍能在 CHAIN_STORE 下找到
        try:
            if os.path.dirname(os.path.abspath(d)).rstrip("\\") == os.path.abspath(fg.CHAIN_STORE).rstrip("\\"):
                d = os.path.basename(d)
        except Exception:
            pass
        self.cfg["last_chain"] = d
        try:
            save_cfg(dict(self.cfg, out_dir=self.var_out.get().strip() or self.last_dir))
        except Exception:
            pass

    def _on_close(self):
        try:
            save_cfg({
                "domain": self.var_dom.get(), "bits": self.var_bits.get(),
                "serial": self.var_serial.get(), "valid": self.var_valid.get(),
                "out_dir": self.var_out.get().strip() or self.last_dir,
                "official_ski": bool(self.var_official_ski.get()),
                "vroot": self.var_vroot.get().strip(),
                "dev_host": self.var_dev_host.get(), "dev_port": self.var_dev_port.get(),
                "dev_user": self.var_dev_user.get(), "nd_tpl": self.var_nd_tpl.get(),
                "nd_sync_tpl": True,
                "last_chain": (self.cfg or {}).get("last_chain"),
                "max_start": bool(getattr(self, "var_max_start", None).get())
                if getattr(self, "var_max_start", None) is not None else True,
            })
        except Exception:
            pass
        try:
            self.destroy()
        except Exception:
            pass

    # ================================================================ 样式
    def _style(self):
        s = ttk.Style(self)
        try:
            s.theme_use("clam")
        except tk.TclError:
            pass
        s.configure(".", font=FONT, background=SKY_50, foreground=INK)
        s.configure("TFrame", background=SKY_50)
        s.configure("TLabel", background=SKY_50, foreground=INK)
        s.configure("TNotebook", background=SKY_50, borderwidth=0, tabmargins=(8, 6, 8, 0))
        s.configure("TNotebook.Tab", background=SKY_100, foreground=SKY_900,
                    padding=(12, 7), font=(FONT[0], 9, "bold"), borderwidth=0)
        s.map("TNotebook.Tab",
              background=[("selected", SKY_700), ("active", SKY_300)],
              foreground=[("selected", WHITE)])
        s.configure("TButton", background=SKY_100, foreground=SKY_900, bordercolor=SKY_300,
                    focuscolor=SKY_300, padding=(11, 5), relief="flat")
        s.map("TButton", background=[("active", SKY_300), ("pressed", SKY_700)],
              foreground=[("pressed", WHITE)])
        s.configure("Accent.TButton", background=SKY_700, foreground=WHITE,
                    bordercolor=SKY_900, font=(FONT[0], 10, "bold"), padding=(16, 7))
        s.map("Accent.TButton", background=[("active", SKY_900), ("pressed", SKY_900)],
              foreground=[("disabled", SKY_100)])
        s.configure("Ghost.TButton", background=SKY_100, foreground=SKY_700, padding=(10, 4))
        s.configure("TEntry", fieldbackground=WHITE, bordercolor=SKY_300,
                    lightcolor=SKY_300, darkcolor=SKY_300, padding=4)
        s.configure("TCombobox", fieldbackground=WHITE, background=SKY_100,
                    foreground=INK, arrowcolor=SKY_700,
                    selectbackground=WHITE, selectforeground=INK,
                    bordercolor=SKY_300, padding=3)
        s.map("TCombobox",
              fieldbackground=[("readonly", WHITE), ("disabled", SKY_100)],
              foreground=[("readonly", INK), ("disabled", DIM), ("active", INK)],
              selectforeground=[("readonly", INK), ("disabled", DIM)],
              selectbackground=[("readonly", WHITE)])
        s.configure("TRadiobutton", background=WHITE, foreground=INK)
        s.configure("TCheckbutton", background=WHITE, foreground=INK,
                    indicatorbackground=WHITE, indicatorforeground=SKY_700,
                    indicatorsize=int(11 * max(1.0, min(DPI_SCALE, 1.6))),
                    indicatormargin=(0, 0, 6, 0))
        s.configure("TProgressbar", background=SKY_500, troughcolor=SKY_100, borderwidth=0)
        s.configure("TSeparator", background=LINE)
        try:
            import tkinter.font as tkfont
            _ls = tkfont.Font(root=self, font=(FONT[0], 9)).metrics("linespace")
        except Exception:
            _ls = int(15 * max(1.0, DPI_SCALE))
        _row_h = int(_ls * 1.55) + 6          # 行高 = 字体行距 × 1.55 + 内边距
        s.configure("Treeview", background=WHITE, fieldbackground=WHITE, foreground=INK,
                    rowheight=_row_h,
                    bordercolor=LINE, borderwidth=0, font=(FONT[0], 9))
        s.configure("Treeview.Heading", background=SKY_100, foreground=SKY_900,
                    font=(FONT[0], 9, "bold"), relief="flat", padding=(6, 4))
        s.map("Treeview", background=[("selected", SKY_300)], foreground=[("selected", SKY_900)])
        s.configure("TScrollbar", background=SKY_100, troughcolor=WHITE, bordercolor=WHITE,
                    arrowcolor=SKY_700)

    def _menu(self):
        m = tk.Menu(self)
        fmi = tk.Menu(m, tearoff=0)
        fmi.add_command(label="一键全流程…", command=self._wizard_dialog)
        fmi.add_command(label="签名 / 部署历史…", command=self._history_dialog)
        fmi.add_command(label="整体备份（链+配置+日志）…", command=self._backup_all)
        fmi.add_command(label="从整体备份恢复…", command=self._restore_backup)
        fmi.add_command(label="导出当前日志…", command=self._export_log)
        fmi.add_separator()
        fmi.add_command(label="打开输出目录", command=self._open_out)
        self.var_max_start = tk.BooleanVar(value=bool((self.cfg or {}).get("max_start", True)))
        fmi.add_checkbutton(label="启动时最大化", variable=self.var_max_start,
                            command=lambda: save_cfg(dict(self.cfg, max_start=bool(self.var_max_start.get()))))
        fmi.add_command(label="最大化 / 还原（F11）", command=self._toggle_max)
        fmi.add_separator()
        fmi.add_command(label="打开配置文件 config.json", command=self._open_ext_cfg)
        fmi.add_command(label="重新加载配置（立即生效）",
                        command=lambda: self._reload_ext_cfg(True))
        fmi.add_separator()
        fmi.add_command(label="退出", command=self.destroy)
        self._m_recent = tk.Menu(fmi, tearoff=0)
        fmi.insert_cascade(0, label="最近文件", menu=self._m_recent)
        fmi.insert_separator(1)
        self._rebuild_recent_menu()
        m.add_cascade(label="文件", menu=fmi)
        hmi = tk.Menu(m, tearoff=0)
        hmi.add_command(label="使用帮助", command=self._help)
        hmi.add_command(label="打开使用说明（HTML）", command=self._open_manual)
        hmi.add_command(label="跑一遍自检", command=self._run_selftest_ui)
        hmi.add_command(label="关于", command=self._about)
        m.add_cascade(label="帮助", menu=hmi)
        try:
            for i in range(1, 10):
                self.bind_all("<Alt-KeyPress-%d>" % i,
                              lambda e, idx=i - 1: self.nb.select(idx) if idx < len(self.nb.tabs()) else None)
        except Exception:
            pass
        self.configure(menu=m)

    def _rebuild_recent_menu(self):
        m = self._m_recent
        m.delete(0, "end")
        items = (self.cfg or {}).get("recent") or []
        if not items:
            m.add_command(label="（还没有打开过文件）", state="disabled")
            return
        for p in items[:10]:
            m.add_command(label="%s  %s    ·    %s" % (self._recent_kind(p), os.path.basename(p), p),
                          command=lambda q=p: self._open_recent(q))
        m.add_separator()
        m.add_command(label="清空列表",
                      command=lambda: save_cfg(dict(self.cfg, recent=[])) or self._reload_cfg_quiet())

    def _reload_cfg_quiet(self):
        try:
            self.cfg = load_cfg()
            self._rebuild_recent_menu()
        except Exception:
            pass

    @staticmethod
    def _recent_kind(p):
        p = p.lower()
        if p.endswith((".mpkg", ".tar.gz", ".tgz")):
            return "包"
        if p.endswith(".desktop"):
            return "桌面项"
        if p.endswith((".pfx", ".p12")):
            return "PFX"
        if p.endswith((".pem", ".key")):
            return "私钥"
        if p.endswith((".cer", ".crt", ".der")):
            return "证书"
        if p.endswith((".html", ".htm")):
            return "报告"
        return "文件"

    def _remember(self, path):
        """把用过的文件记进最近列表（最多 10 条，重复的提前）。"""
        try:
            p = os.path.abspath(path)
            if not os.path.isfile(p):
                return
            lst = [x for x in ((self.cfg or {}).get("recent") or []) if x and x != p]
            lst.insert(0, p)
            lst = lst[:10]
            self.cfg = dict(self.cfg or {}, recent=lst)
            save_cfg(self.cfg)
            self._rebuild_recent_menu()
        except Exception:
            pass

    def _open_recent(self, path):
        if not os.path.isfile(path):
            messagebox.showinfo("文件不存在", "这个文件已经不在了：\n%s" % path)
            self._remember(path)
            return
        low = path.lower()
        if low.endswith((".cer", ".crt", ".der", ".pem")):
            self.var_leaf.set(path)
            self.log("从最近文件填证书：%s" % path)
            self.status.set("已填入签名证书")
            if low.endswith(".pem"):
                try:
                    txt = open(path, encoding="utf-8", errors="replace").read()
                    if "PRIVATE KEY" in txt:
                        self.var_key.set(path)
                        self.status.set("已填入私钥")
                except Exception:
                    pass
        elif low.endswith((".key",)):
            self.var_key.set(path)
            self.log("从最近文件填私钥：%s" % path)
            self.status.set("已填入签名私钥")
        elif low.endswith((".pfx", ".p12")):
            self._pfx_import(preset=path)
        elif low.endswith((".html", ".htm")):
            try:
                os.startfile(path)
            except Exception:
                pass
        else:
            self._load_input_path(path)

    def _load_input_path(self, path):
        """把某个 mpkg / desktop 载入 ② 页（最近文件、拖放共用）。"""
        if (getattr(self, "_input_path", "") or "") != os.path.abspath(path):
            if getattr(self, "_sign_sel", None):
                self._sign_sel = []
                self._refresh_sign_sel_label()
                self.log("换了输入文件，已清空上次勾选的桌面项")
        self._input_path = os.path.abspath(path)
        self.var_input.set(path)
        try:
            if path.lower().endswith(".desktop"):
                text = open(path, encoding="utf-8", errors="replace").read()
                out = "desktop Exec = %s\n现有键：%s" % (
                    fg.desktop_exec_name(text), ", ".join(fg.parse_desktop(text).keys()) or "无")
            else:
                info = fg.open_mpkg(path)
                desks = sorted(m for m in info["members"] if str(m).lower().endswith(".desktop")) or ([info.get("desktop")] if info.get("desktop") else [])
                out = "包内桌面项 %d 个：\n  %s\n默认 desktop = %s\nExec = %s\n成员数 = %d" % (
                    len(desks), "\n  ".join(d or "（无）" for d in desks),
                    info.get("desktop"), info.get("exec"), len(info["members"]))
            self._fill_text(self.txt_sign, out)
            self._sync_pkg_forms()
            self._remember(path)
            self.log("已载入：%s" % path)
        except Exception as e:
            self.log("解析失败：%s" % e)

    # ================================================================ 框架
    def _build(self):
        head = tk.Frame(self, bg=SKY_700, height=int(66 * max(1.0, min(DPI_SCALE, 2.6))))
        head.pack(fill="x")
        head.pack_propagate(False)
        left = tk.Frame(head, bg=SKY_700)
        left.pack(side="left", padx=(18, 0), pady=10)
        tk.Label(left, text=APP_TITLE, bg=SKY_700, fg=WHITE, font=FONT_H1).pack(anchor="w")
        tk.Label(left, text="%s · 字段同构 · SHA1withRSA · 可直接替换" % APP_SUB,
                 bg=SKY_700, fg=SKY_100, font=FONT_SM).pack(anchor="w")
        right = tk.Frame(head, bg=SKY_700)
        right.pack(side="right", padx=16)
        for txt, cmd in (("使用帮助", self._help), ("关于", self._about)):
            b = tk.Button(right, text=txt, command=cmd, bg=SKY_900, fg=WHITE, font=FONT_SM,
                          relief="flat", bd=0, padx=14, pady=5, cursor="hand2",
                          activebackground=WHITE, activeforeground=SKY_900)
            b.pack(side="right", padx=4)
        self.bar_active = tk.Frame(self, bg="#047857")
        self.bar_active.pack(fill="x")
        self.lbl_active = tk.Label(self.bar_active, text="当前证书链：未加载", bg="#047857",
                                   fg=WHITE, font=FONT_SM, anchor="w", padx=16, pady=3)
        self.lbl_active.pack(fill="x")
        tk.Frame(self, bg=SKY_500, height=3).pack(fill="x")

        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=14, pady=(10, 6))
        # 按功能分组排序：造链 → 签名 → 落地文件 → 解析/查看 → 对照与设备 → 日志
        self._tab_chain()          # ① 生成
        self._tab_sign()           # ② 签名 / 校验
        self._tab_desktop()        # ③ 桌面项（表单生成 + 文本编辑 + 注入签名）
        self._tab_registry()       # ④ 注册登记（SysRegistry / SysMenuTree / SysMime）
        self._tab_policy()         # ⑤ 设备策略
        self._tab_cipher()         # ⑥ 密文解析
        self._tab_keys()           # ⑦ 证书 / 密钥详情
        self._tab_official()       # ⑧ 官方样板对比
        self._tab_custom()         # ⑨ 创建证书
        self._tab_clone()          # ⑩ 复刻证书
        self._tab_device()         # ⑪ 设备探针
        self._tab_xfer()           # ⑫ 文件传输
        self._tab_log()            # ⑬ 日志
        self._tab_certtools()      # ⑭ 证书工具（系统证书库 / PFX / 导出）

        bar = tk.Frame(self, bg=WHITE, height=36, highlightbackground=LINE, highlightthickness=1)
        bar.pack(fill="x")
        bar.pack_propagate(False)
        self.status = tk.StringVar(value="待生成")
        tk.Label(bar, textvariable=self.status, bg=WHITE, fg=SKY_700,
                 font=FONT_SM, anchor="w").pack(side="left", padx=14)
        self.progress = ttk.Progressbar(bar, mode="indeterminate", length=150)
        tk.Button(bar, text="打开输出目录", command=self._open_out, bg=SKY_100, fg=SKY_700,
                  font=FONT_SM, relief="flat", bd=0, padx=10, pady=3, cursor="hand2",
                  activebackground=SKY_300).pack(side="right", padx=6)

    # ---------------------------------------------------------------- 小部件
    def _card(self, parent, title=None, pad=12):
        outer = tk.Frame(parent, bg=LINE)
        pad_f = tk.Frame(outer, bg=WHITE)
        pad_f.pack(fill="both", expand=True, padx=1, pady=1)
        if title:
            head = tk.Frame(pad_f, bg=WHITE)
            head.pack(fill="x", padx=14, pady=(pad, 0))
            tk.Label(head, text=title, bg=WHITE, fg=SKY_700, font=FONT_H2).pack(anchor="w")
        inner = tk.Frame(pad_f, bg=WHITE)
        inner.pack(fill="both", expand=True, padx=14, pady=(6 if title else pad, pad))
        return outer, inner

    def _wrap(self, n):
        """说明文字换行宽度随 DPI 放大，避免高缩放下被挤成一条条窄行。"""
        return int(n * max(1.0, min(DPI_SCALE, 2.4)))

    def _sw(self, w):
        """控件尺寸随 DPI 放大，封顶 1.6 倍。"""
        return int(w * max(1.0, min(DPI_SCALE, 1.6)))

    @staticmethod
    def _lab(parent, text, fg=INK, bg=WHITE, font=FONT, **kw):
        return tk.Label(parent, text=text, bg=bg, fg=fg, font=font, anchor="w", justify="left", **kw)

    @staticmethod
    def _text(parent, height=12, font=MONO, bg=WHITE, fg=INK):
        box = tk.Text(parent, height=height, font=font, bg=bg, fg=fg, relief="flat",
                      wrap="none", padx=8, pady=6, insertbackground=INK,
                      highlightthickness=1, highlightbackground=LINE)
        sy = ttk.Scrollbar(parent, orient="vertical", command=box.yview)
        sx = ttk.Scrollbar(parent, orient="horizontal", command=box.xview)
        box.configure(yscrollcommand=sy.set, xscrollcommand=sx.set)
        return box, sy, sx

    def _frame_text(self, parent, height=12, font=MONO):
        box, sy, sx = self._text(parent, height, font)
        box.grid(row=0, column=0, sticky="nsew")
        sy.grid(row=0, column=1, sticky="ns")
        sx.grid(row=1, column=0, sticky="ew")
        parent.rowconfigure(0, weight=1)
        parent.columnconfigure(0, weight=1)
        return box

    # ================================================================ Tab 1 生成
    def _tab_chain(self):
        f = tk.Frame(self.nb, bg=SKY_50, padx=14, pady=12)
        self.nb.add(f, text="① 创建证链")

        flow_out, flow = self._card(f, "全流程（一条链走到底）", pad=8)
        flow_out.pack(fill="x", pady=(0, 8))
        self._lab(flow,
                  "① 生成或载入链 → ⑨ 创建证书 / ⑩ 复刻证书（不用可跳过）→ ② 重签 mpkg·desktop\n"
                  "② 里可执行文件一变，EzXApp-Exec-RSA-SHA1 与 EzXApp-Certificate-1-1 必须成对重做\n"
                  "→ ③ 生成 .desktop / ④ 注册条目 → ⑤ 推送域根 → 重启 am → 一键效验 → ⑥⑦ 解析·查看·导出",
                  fg=SKY_900, bg=WHITE, font=FONT_SM).pack(anchor="w")
        self._lab(flow,
                  "整个程序同一时刻只用顶部绿色徽标里的那一条链；在下面「备份」里选另一条并载入，"
                  "全部页面立刻跟着切换。未被选中的链只作为备份留在仓库里，不会参与签名或部署。",
                  fg=BAD, bg=WHITE, font=FONT_SM).pack(anchor="w", pady=(4, 0))

        top = tk.Frame(f, bg=SKY_50)
        top.pack(fill="x")
        top.columnconfigure(0, weight=3)
        top.columnconfigure(1, weight=2)
        lf = tk.Frame(top, bg=SKY_50)
        lf.grid(row=0, column=0, sticky="nsew")
        outer, card = self._card(lf, "参数")
        outer.pack(fill="both", expand=True)

        r = 0
        self._lab(card, "域号").grid(row=r, column=0, sticky="w", pady=5)
        self.var_dom = tk.StringVar(value="162")
        cb = ttk.Combobox(card, textvariable=self.var_dom, width=8, values=["162", "159", "160", "161"])
        cb.grid(row=r, column=1, sticky="w", padx=(10, 26))
        self._lab(card, "决定名称：DOMAIN.<域号>-1 / Manufacturer Domain EzX Native <域号>-1 / HAB CA <域号>",
                  fg=DIM, font=FONT_SM).grid(row=r, column=2, columnspan=5, sticky="w")

        r += 1
        self._lab(card, "RSA 位数").grid(row=r, column=0, sticky="w", pady=5)
        self.var_bits = tk.StringVar(value="2048")
        ttk.Combobox(card, textvariable=self.var_bits, width=8, state="readonly",
                     values=["1024", "2048", "3072", "4096"]).grid(row=r, column=1, sticky="w", padx=(10, 26))
        self._lab(card, "官方为 2048（signature 256 B）", fg=DIM, font=FONT_SM).grid(row=r, column=2, sticky="w")

        r += 1
        self._lab(card, "域根序列号").grid(row=r, column=0, sticky="w", pady=5)
        self.var_serial = tk.StringVar(value="06A5")
        ttk.Entry(card, textvariable=self.var_serial, width=10).grid(row=r, column=1, sticky="w", padx=(10, 26))
        self._lab(card, "十六进制；官方 06A5，签名证书自动 +1 = 06A6", fg=DIM, font=FONT_SM).grid(row=r, column=2, sticky="w")

        r += 1
        self._lab(card, "有效期").grid(row=r, column=0, sticky="w", pady=5)
        box = tk.Frame(card, bg=WHITE)
        box.grid(row=r, column=1, columnspan=6, sticky="w", padx=(10, 0))
        self.var_valid = tk.StringVar(value="extend")
        ttk.Radiobutton(box, text="照官方（2005-12-14 → 2020-12-14，已过期）",
                        variable=self.var_valid, value="official").pack(side="left")
        ttk.Radiobutton(box, text="延长到 2049-12-31（推荐，UTCTime 上限）",
                        variable=self.var_valid, value="extend").pack(side="left", padx=(18, 0))

        r += 1
        self.var_official_ski = tk.BooleanVar(value=True)
        ttk.Checkbutton(card, text="SKI/AKI 沿用官方字节值（默认开：与官方字节级同构；取消则按新公钥派生）",
                        variable=self.var_official_ski).grid(row=r, column=0, columnspan=7, sticky="w", pady=(2, 4))

        r += 1
        self._lab(card, "输出目录").grid(row=r, column=0, sticky="w", pady=5)
        self.var_out = tk.StringVar(value=self.last_dir)
        ttk.Entry(card, textvariable=self.var_out, width=64).grid(row=r, column=1, columnspan=4, sticky="we", padx=(10, 6))
        ttk.Button(card, text="选择…", command=self._pick_out).grid(row=r, column=5, sticky="w")
        card.columnconfigure(3, weight=1)

        r += 1
        row_s = tk.Frame(card, bg=WHITE)
        row_s.grid(row=r, column=0, columnspan=7, sticky="w", pady=(4, 0))
        self.var_reuse = tk.BooleanVar(value=True)
        ttk.Checkbutton(row_s, text="已有同参数的链就直接加载（不重新生成）",
                        variable=self.var_reuse).pack(side="left")
        self._lab(row_s, "备份").pack(side="left", padx=(16, 4))
        self.var_store_pick = tk.StringVar()
        self.cb_store = ttk.Combobox(row_s, textvariable=self.var_store_pick, state="readonly", width=34)
        self.cb_store.pack(side="left")
        ttk.Button(row_s, text="载入", command=self._load_picked_chain).pack(side="left", padx=6)
        ttk.Button(row_s, text="备份当前链", command=self._backup_chain).pack(side="left")
        ttk.Button(row_s, text="加密链内私钥…", command=self._encrypt_chain_keys).pack(side="left", padx=(6, 0))

        r += 1
        row_m = tk.Frame(card, bg=WHITE)
        row_m.grid(row=r, column=0, columnspan=7, sticky="w", pady=(6, 0))
        ttk.Button(row_m, text="管理链（改名 / 备注 / 清理）…", command=self._manage_chains).pack(side="left")
        ttk.Button(row_m, text="导入现成证书链…", command=self._import_chain_dialog).pack(side="left", padx=10)
        ttk.Button(row_m, text="配置…", command=self._config_dialog).pack(side="left", padx=(0, 10))
        ttk.Button(row_m, text="打包 zip…", command=self._export_chain_zip).pack(side="left", padx=(0, 6))
        ttk.Button(row_m, text="从 zip 导入…", command=self._import_chain_zip).pack(side="left", padx=(0, 6))
        ttk.Button(row_m, text="打开备份目录", command=self._open_store).pack(side="left", padx=(0, 10))
        self._lab(row_m, "有 leaf + 私钥可直接导入成链",
                  fg=DIM, font=FONT_SM).pack(side="left")

        r += 1
        bar = tk.Frame(card, bg=WHITE)
        bar.grid(row=r, column=0, columnspan=7, sticky="w", pady=(12, 2))
        ttk.Button(bar, text="生成证书链", style="Accent.TButton", command=self._gen_chain).pack(side="left")
        ttk.Button(bar, text="查看生成的证书与私钥…", command=self._view_chain_files).pack(side="left", padx=10)

        mid = tk.Frame(f, bg=SKY_50)
        mid.pack(fill="both", expand=True, pady=(12, 0))
        cols = ("name", "subject", "serial", "valid", "ski", "size")
        self.tree = ttk.Treeview(mid, columns=cols, show="headings", height=5)
        for c, t, w in (("name", "证书", 170), ("subject", "Subject", 360), ("serial", "序列号", 80),
                        ("valid", "有效期", 200), ("ski", "SKI / AKI (SHA1)", 230), ("size", "DER", 70)):
            self.tree.heading(c, text=t)
            self.tree.column(c, width=self._sw(w), anchor="w", stretch=(c == "subject"))
        self.tree.pack(fill="both", expand=True)

        rf = tk.Frame(top, bg=SKY_50)
        rf.grid(row=0, column=1, sticky="nsew", padx=(10, 0))
        s_out, s_card = self._card(rf, "结构自检")
        s_out.pack(fill="both", expand=True)
        body = tk.Frame(s_card, bg=WHITE)
        body.pack(fill="both", expand=True)
        self.txt_chain = self._frame_text(body, height=12)
        try:
            self.txt_chain.configure(wrap="char")
        except Exception:
            pass

    # ================================================================ Tab 2 官方样板
    def _tab_official(self):
        f = tk.Frame(self.nb, bg=SKY_50, padx=14, pady=12)
        self.nb.add(f, text="⑧ 官方对照")

        outer, card = self._card(f, "内置官方证书（从固件与应用包中原样抽取，可逐字段对照）")
        outer.pack(fill="x")
        row = tk.Frame(card, bg=WHITE)
        row.pack(fill="x")
        self.var_off = tk.StringVar(value="root")
        ttk.Radiobutton(row, text="固件域根 DOMAIN.162-1（943 B）", variable=self.var_off,
                        value="root", command=self._show_official).pack(side="left")
        ttk.Radiobutton(row, text="应用签名证书 Signing Key 162-1-1（1029 B）", variable=self.var_off,
                        value="leaf", command=self._show_official).pack(side="left", padx=(18, 0))
        ttk.Button(row, text="重新比对当前生成", command=self._refresh_compare).pack(side="right")
        ttk.Button(row, text="拷出官方 DER", command=self._export_official).pack(side="right", padx=8)

        split = tk.PanedWindow(f, orient="vertical", bg=SKY_50, sashwidth=6, bd=0)
        split.pack(fill="both", expand=True, pady=(10, 0))

        top = tk.Frame(split, bg=SKY_50)
        self.txt_off = self._frame_text(top, height=10)
        split.add(top, minsize=200)

        bot = tk.Frame(split, bg=SKY_50)
        tk.Label(bot, text="官方 vs 本工具（逐字段；红色为差异）", bg=SKY_50, fg=SKY_700,
                 font=FONT_SM).pack(anchor="w", pady=(4, 4))
        cols = ("obj", "item", "official", "mine", "same")
        self.tree_cmp = ttk.Treeview(bot, columns=cols, show="headings", height=9)
        for c, t, w in (("obj", "对象", 80), ("item", "项目", 150), ("official", "官方", 330),
                        ("mine", "本工具", 330), ("same", "一致", 62)):
            self.tree_cmp.heading(c, text=t)
            self.tree_cmp.column(c, width=self._sw(w), anchor="w")
        self.tree_cmp.tag_configure("bad", foreground=BAD)
        self.tree_cmp.tag_configure("ok", foreground=DIM)
        self.tree_cmp.pack(fill="both", expand=True)

        kg = tk.Frame(bot, bg=WHITE, padx=10, pady=6)
        kg.pack(fill="x", pady=(6, 0))
        self._lab(kg, "官方样例应用指纹（rsa-src 实测，用于反查 Exec 是什么程序）",
                  fg=SKY_700, bg=WHITE, font=FONT_SM).grid(row=0, column=0, columnspan=6, sticky="w")
        for i, (name, exe, sha1) in enumerate(fg.KNOWN_APPS):
            col = (i % 2) * 3
            row = 1 + i // 2
            tk.Label(kg, text=name, bg=WHITE, fg=INK, font=FONT_SM, anchor="w",
                     width=10).grid(row=row, column=col, sticky="w", padx=(0, 2))
            tk.Label(kg, text=exe, bg=WHITE, fg=SKY_700, font=MONO, anchor="w",
                     width=9).grid(row=row, column=col + 1, sticky="w", padx=(0, 4))
            tk.Label(kg, text=sha1[:40], bg=WHITE, fg=DIM, font=MONO, anchor="w").grid(
                row=row, column=col + 2, sticky="w", padx=(0, 16))
        split.add(bot, minsize=260)
        self.after(300, self._show_official)

    # ================================================================ Tab 3 策略
    def _tab_policy(self):
        f = tk.Frame(self.nb, bg=SKY_50, padx=14, pady=10)
        self.nb.add(f, text="⑤ 设备策略")

        if not hasattr(self, "var_dev_host"):
            self.var_dev_host = tk.StringVar(value="192.168.16.2")
            self.var_dev_port = tk.StringVar(value="23")
            self.var_dev_user = tk.StringVar(value="root")
            self.var_dev_pwd = tk.StringVar(value="")
        if not hasattr(self, "var_pol_dst"):
            self.var_pol_dst = tk.StringVar(
                value="/ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt")
        if not hasattr(self, "var_pol_ro"):
            self.var_pol_ro = tk.StringVar(value="/usr/securesetup/.policy/_certmgt_domain.txt")

        # ① 策略正文来源
        outer, card = self._card(f, "① 策略正文：载入或由当前链生成", pad=8)
        outer.pack(fill="x")
        r = tk.Frame(card, bg=WHITE)
        r.pack(fill="x")
        self._lab(r, "原始文件").pack(side="left")
        self.var_policy_src = tk.StringVar()
        ttk.Entry(r, textvariable=self.var_policy_src, width=46).pack(side="left", padx=6)
        ttk.Button(r, text="载入…", command=self._load_policy).pack(side="left")
        ttk.Button(r, text="用固件默认", command=self._load_policy_default).pack(side="left", padx=6)
        ttk.Button(r, text="生成 / 替换本域条目", style="Accent.TButton",
                   command=self._make_policy).pack(side="left", padx=(10, 0))
        ttk.Button(r, text="另存为…", command=self._save_policy).pack(side="left", padx=6)
        ttk.Button(r, text="用当前链填充",
                   command=lambda: self._policy_autofill()).pack(side="left")
        self._lab(card, "把当前链的域根写进同名 DOMAIN.<域>-1 段，其余条目原样保留。",
                  fg=DIM, bg=WHITE, font=FONT_SM).pack(anchor="w", padx=2, pady=(4, 0))

        # ⑨ 连接与目标
        outer2, card2 = self._card(f, "⑨ 连接设备（telnet，默认 192.168.16.2 / root / 空密码）", pad=8)
        outer2.pack(fill="x", pady=(8, 0))
        r = tk.Frame(card2, bg=WHITE)
        r.pack(fill="x")
        for lab, var, w in (("地址", self.var_dev_host, 14), ("端口", self.var_dev_port, 5),
                            ("用户", self.var_dev_user, 8), ("密码", self.var_dev_pwd, 9)):
            self._lab(r, lab).pack(side="left")
            ttk.Entry(r, textvariable=var, width=w).pack(side="left", padx=(4, 10))
        ttk.Button(r, text="默认登录", command=self._dev_default_login).pack(side="left")
        ttk.Button(r, text="测试连接", command=lambda: self._policy_dev("test")).pack(side="left", padx=6)
        r = tk.Frame(card2, bg=WHITE)
        r.pack(fill="x", pady=(6, 0))
        self._lab(r, "配置档").pack(side="left")
        self.var_dev_profile = tk.StringVar()
        self.cb_dev_profile = ttk.Combobox(r, textvariable=self.var_dev_profile, state="readonly",
                                           width=18, values=self._dev_profile_names())
        self.cb_dev_profile.pack(side="left", padx=(4, 8))
        self.cb_dev_profile.bind("<<ComboboxSelected>>", self._dev_apply_profile)
        ttk.Button(r, text="保存为配置档", command=self._dev_save_profile).pack(side="left")
        ttk.Button(r, text="删除该档", command=self._dev_del_profile).pack(side="left", padx=6)
        self._lab(r, "选一个档会立刻填好地址/端口/用户/密码；存在 config.json 里，重启还在。",
                  fg=DIM, bg=WHITE, font=FONT_SM).pack(side="left", padx=6)
        r = tk.Frame(card2, bg=WHITE)
        r.pack(fill="x", pady=(6, 0))
        self._lab(r, "目标文件").pack(side="left")
        ttk.Entry(r, textvariable=self.var_pol_dst, width=56).pack(side="left", padx=6)
        self._lab(card2, "默认目标在 jffs2 上，掉电保留；目录不存在会自动建（0777）。",
                  fg=DIM, bg=WHITE, font=FONT_SM).pack(anchor="w", padx=2, pady=(4, 0))

        # ⑩ 按顺序部署
        outer3, card3 = self._card(f, "⑩ 部署与效验（按 1→4 顺序点，每步结果见下方日志）", pad=8)
        outer3.pack(fill="x", pady=(8, 0))
        r = tk.Frame(card3, bg=WHITE)
        r.pack(fill="x")
        ttk.Button(r, text="⓪ 一键部署（写入 + bind + 重启 am）", style="Accent.TButton",
                   command=lambda: self._policy_dev("deploy")).pack(side="left")
        ttk.Button(r, text="1  备份设备原文件",
                   command=lambda: self._policy_dev("backup")).pack(side="left", padx=8)
        ttk.Button(r, text="2  推送当前策略（一键）", style="Accent.TButton",
                   command=lambda: self._policy_dev("push")).pack(side="left", padx=8)
        ttk.Button(r, text="3  重启 am（立即生效）",
                   command=lambda: self._policy_dev("am")).pack(side="left")
        ttk.Button(r, text="4  一键效验（可写 + 只读）", style="Accent.TButton",
                   command=lambda: self._policy_dev("verify")).pack(side="left", padx=8)
        ttk.Button(r, text="只读回设备策略",
                   command=lambda: self._policy_dev("pull")).pack(side="left")
        ttk.Button(r, text="回滚上次策略",
                   command=lambda: self._policy_dev("rollback")).pack(side="left", padx=(8, 0))
        ttk.Button(r, text="建路径 + 文件（0777）",
                   command=lambda: self._policy_dev("ensure")).pack(side="left", padx=8)
        ttk.Button(r, text="推送到全部配置档…",
                   command=self._push_all_profiles).pack(side="left", padx=(8, 0))
        self._lab(card3, "推送 = 备份 → 写入 → 回读 → 与当前链比对，一步到底；效验结论看状态行和日志里的 ✓ / ✗。",
                  fg=DIM, bg=WHITE, font=FONT_SM).pack(anchor="w", padx=2, pady=(4, 0))

        # ② 只读分区（默认折叠）
        self._pol_adv_show = tk.BooleanVar(value=False)
        tg = tk.Frame(f, bg=SKY_50)
        tg.pack(fill="x", pady=(8, 0))
        ttk.Checkbutton(tg, text="② 显示只读分区（mount --bind，进阶）",
                        variable=self._pol_adv_show,
                        command=self._toggle_pol_adv).pack(side="left")
        outer5, card5 = self._card(f, "只读分区：mount --bind 把可写那份顶到 /usr/securesetup/.policy 上", pad=8)
        self._pol_adv_card = outer5
        r = tk.Frame(card5, bg=WHITE)
        r.pack(fill="x")
        self._lab(r, "只读目标").pack(side="left")
        ttk.Entry(r, textvariable=self.var_pol_ro, width=52).pack(side="left", padx=6)
        r = tk.Frame(card5, bg=WHITE)
        r.pack(fill="x", pady=(6, 0))
        ttk.Button(r, text="推送前预检", command=lambda: self._policy_dev("precheck")).pack(side="left")
        ttk.Button(r, text="mount --bind 挂上去", style="Accent.TButton",
                   command=lambda: self._policy_dev("bind")).pack(side="left")
        ttk.Button(r, text="解除挂载（umount）",
                   command=lambda: self._policy_dev("unbind")).pack(side="left", padx=8)
        ttk.Button(r, text="查看挂载状态",
                   command=lambda: self._policy_dev("status")).pack(side="left")
        ttk.Button(r, text="校准设备时间",
                   command=lambda: self._policy_dev("clock")).pack(side="left", padx=8)
        self._lab(card5, "/usr/securesetup 是 cramfs 只读；bind 后重启失效，需重挂。",
                  fg=DIM, bg=WHITE, font=FONT_SM).pack(anchor="w", padx=2, pady=(4, 0))

        # 策略正文（吃掉剩余高度）
        self._lab(f, "策略正文（推送的就是这段）", fg=INK, bg=SKY_50, font=FONT).pack(anchor="w", pady=(8, 0))
        wrap = tk.Frame(f, bg=SKY_50)
        wrap.pack(fill="both", expand=True, pady=(4, 0))
        self.txt_policy = self._frame_text(wrap, height=8)

        # 屏幕最底部：状态行 + 紧凑日志（固定 110px，不抢正文空间）
        state = tk.Frame(f, bg=SKY_50)
        state.pack(fill="x", pady=(8, 0))
        self._lab(state, "当前状态", fg=DIM, bg=SKY_50, font=FONT_SM).pack(side="left")
        self.var_pol_state = tk.StringVar(value="待操作")
        self.lbl_pol_state = tk.Label(state, textvariable=self.var_pol_state, bg=SKY_50, fg=DIM,
                                      font=FONT, anchor="w")
        self.lbl_pol_state.pack(side="left", padx=6)
        ttk.Button(state, text="清空日志", command=self._clear_log).pack(side="right")

        wrap0 = tk.Frame(f, bg=SKY_50, height=112)
        wrap0.pack(fill="x", pady=(4, 0))
        wrap0.pack_propagate(False)
        self.txt_plog = self._frame_text(wrap0, height=5)
        self.txt_plog.configure(bg="#0b3b57", fg="#e0f2fe", insertbackground=WHITE,
                                highlightbackground=SKY_700)

    def _toggle_pol_adv(self):
        if self._pol_adv_show.get():
            self._pol_adv_card.pack(fill="x", pady=(4, 0))
        else:
            self._pol_adv_card.pack_forget()

    # ================================================================ Tab 4 签名
    def _tab_sign(self):
        f = tk.Frame(self.nb, bg=SKY_50, padx=14, pady=12)
        self.nb.add(f, text="② 签名校验")

        outer, card = self._card(f, "一 · 重签 mpkg（desktop 的重签在 ③ 注册键值）")
        outer.pack(fill="x")

        push_bar = tk.Frame(f, bg=SKY_50)
        push_bar.pack(side="bottom", fill="x", pady=(8, 0))
        ttk.Button(push_bar, text="一键推送安装包到手机…", style="Accent.TButton",
                   command=self._push_mpkg_dialog).pack(side="left")
        self._lab(push_bar, "把签名好的 .mpkg 直接写进手机（telnet root，默认 /mmc/mmca1），推完可在手机上安装",
                  fg=DIM, font=FONT_SM).pack(side="left", padx=10)

        r = 0
        self._lab(card, "输入 mpkg").grid(row=r, column=0, sticky="w", pady=4)
        self.var_input = tk.StringVar()
        self.var_input.trace_add("write", lambda *a: self.after(60, self._sync_pkg_forms))
        ttk.Entry(card, textvariable=self.var_input, width=64).grid(row=r, column=1, sticky="we", padx=8)
        ttk.Button(card, text="选择…", command=lambda: self._pick_input("mpkg")).grid(row=r, column=2)
        card.columnconfigure(1, weight=1)

        r += 1
        self._lab(card, "签名证书").grid(row=r, column=0, sticky="w", pady=(8, 0))
        self.var_leaf = tk.StringVar()
        ttk.Entry(card, textvariable=self.var_leaf, width=64).grid(row=r, column=1, sticky="we", padx=8, pady=(8, 0))
        ttk.Button(card, text="选择…", command=self._pick_leaf).grid(row=r, column=2, pady=(8, 0))

        r += 1
        self._lab(card, "签名私钥").grid(row=r, column=0, sticky="w", pady=(8, 0))
        self.var_key = tk.StringVar()
        ttk.Entry(card, textvariable=self.var_key, width=64).grid(row=r, column=1, sticky="we", padx=8, pady=(8, 0))
        ttk.Button(card, text="选择…", command=self._pick_key).grid(row=r, column=2, pady=(8, 0))

        r += 1
        self._lab(card, "包内 desktop（可选）").grid(row=r, column=0, sticky="w", pady=(8, 0))
        self.var_sign_desk = tk.StringVar()
        ttk.Entry(card, textvariable=self.var_sign_desk, width=64).grid(
            row=r, column=1, sticky="we", padx=8, pady=(8, 0))
        cbd = tk.Frame(card, bg=WHITE)
        cbd.grid(row=r, column=2, sticky="w", pady=(8, 0))
        ttk.Button(cbd, text="选择…", command=lambda: self._pick_member(self.var_sign_desk, "desktop")).pack(side="left")
        ttk.Button(cbd, text="清空", command=lambda: self.var_sign_desk.set("")).pack(side="left", padx=6)

        r += 1
        self._lab(card, "包内 Exec（可选）").grid(row=r, column=0, sticky="w", pady=(8, 0))
        self.var_sign_exe = tk.StringVar()
        ttk.Entry(card, textvariable=self.var_sign_exe, width=64).grid(
            row=r, column=1, sticky="we", padx=8, pady=(8, 0))
        cbe = tk.Frame(card, bg=WHITE)
        cbe.grid(row=r, column=2, sticky="w", pady=(8, 0))
        ttk.Button(cbe, text="选择…", command=lambda: self._pick_member(self.var_sign_exe, "exe")).pack(side="left")
        ttk.Button(cbe, text="清空", command=lambda: self.var_sign_exe.set("")).pack(side="left", padx=6)

        r += 1
        b = tk.Frame(card, bg=WHITE)
        b.grid(row=r, column=0, columnspan=4, sticky="w", pady=(12, 0))
        ttk.Button(b, text="重签 mpkg（输出新包）", style="Accent.TButton", command=self._sign_mpkg).pack(side="left")
        self.pb_sign = ttk.Progressbar(b, mode="determinate", length=170, maximum=100)
        self.pb_sign.pack(side="left", padx=(14, 0))
        self.btn_sign_cancel = ttk.Button(b, text="取消", width=6, state="disabled",
                                          command=self._cancel_sign)
        self.btn_sign_cancel.pack(side="left", padx=(6, 0))
        ttk.Button(b, text="从目录新建 mpkg…", command=self._new_mpkg).pack(side="left", padx=(10, 0))
        ttk.Button(b, text="批量重签多个包…", command=self._sign_mpkg_batch).pack(side="left", padx=(8, 0))
        ttk.Button(b, text="重试失败项", command=self._retry_batch).pack(side="left", padx=(6, 0))
        ttk.Button(b, text="复制证书键值", command=self._copy_keys).pack(side="left", padx=10)
        if not hasattr(self, "var_sign_all"):
            self.var_sign_all = tk.BooleanVar(value=False)
        self._lab(b, "范围").pack(side="left", padx=(10, 4))
        self.var_sign_scope = tk.StringVar(value="默认项（包内那一个）")
        cb_scope = ttk.Combobox(b, textvariable=self.var_sign_scope, state="readonly", width=22,
                                values=["默认项（包内那一个）", "勾选项（自己挑）", "全部 .desktop"])
        cb_scope.pack(side="left")
        cb_scope.bind("<<ComboboxSelected>>", lambda e: self._on_sign_scope())
        ttk.Button(b, text="挑桌面项…", command=self._sign_pick_desktops).pack(side="left", padx=(6, 0))
        self.lbl_sign_sel = self._lab(b, "已勾选：无（按单选 / 全部走）", fg=DIM, bg=WHITE, font=FONT_SM)
        self.lbl_sign_sel.pack(side="left", padx=(8, 0))
        self._lab(card, "证书与私钥默认取 ① 刚生成的 leaf（DOMAIN.<域号>-1-1），也可手动换。"
                        "包内 desktop / Exec 留空就按包里默认（第一个含 EzXApp- 的 .desktop 与它 Exec 指向的文件）；"
                        "点「选择…」可从包内清单里挑。重签时一律用 Exec 的真实 SHA1 重算密文。",
                  fg=DIM, font=FONT_SM, wraplength=self._wrap(1060)).grid(
                      row=r + 1, column=0, columnspan=4, sticky="w", pady=(6, 0))

        # ---- 校验：mpkg 与 desktop 都验，原来单独一页，合并到这里
        outer2, card2 = self._card(f, "二 · 校验 mpkg / desktop")
        outer2.pack(fill="x", pady=(10, 0))

        vr = tk.Frame(card2, bg=WHITE)
        vr.pack(fill="x")
        self._lab(vr, "待验文件").pack(side="left")
        self.var_vmpkg = tk.StringVar()
        ttk.Entry(vr, textvariable=self.var_vmpkg, width=52).pack(side="left", padx=8)
        ttk.Button(vr, text="选择…", command=self._pick_verify).pack(side="left")
        ttk.Button(vr, text="开始校验", style="Accent.TButton", command=self._do_verify).pack(side="left", padx=8)
        ttk.Button(vr, text="查看包内证书与密文…", command=self._view_embedded_cert).pack(side="left")
        ttk.Button(vr, text="模拟设备判据复检", command=self._sim_device).pack(side="left", padx=(8, 0))
        ttk.Button(vr, text="独立验签（公钥解签）…", command=self._sig_verify_dialog).pack(side="left", padx=(8, 0))
        ttk.Button(vr, text="批量校验目录…", command=self._batch_verify_dir).pack(side="left", padx=(8, 0))
        vr1 = tk.Frame(card2, bg=WHITE)
        vr1.pack(fill="x", pady=(6, 0))
        self._lab(vr1, "desktop 的 Exec").pack(side="left")
        self.var_verify_exe = tk.StringVar()
        ttk.Entry(vr1, textvariable=self.var_verify_exe, width=46).pack(side="left", padx=6)
        ttk.Button(vr1, text="选择…", width=6,
                   command=lambda: self._pick_into(self.var_verify_exe)).pack(side="left")
        self._lab(vr1, "验单个 .desktop 时用它（留空则先找同目录同名文件）", fg=DIM,
                  bg=WHITE, font=FONT_SM).pack(side="left", padx=6)
        ttk.Button(vr, text="出签名报告（HTML）", command=self._make_report).pack(side="left", padx=(8, 0))
        ttk.Button(vr, text="导出校验结果…", command=self._export_verify).pack(side="left", padx=(8, 0))

        vr2 = tk.Frame(card2, bg=WHITE)
        vr2.pack(fill="x", pady=(6, 0))
        self._lab(vr2, "域根（可选）").pack(side="left")
        self.var_vroot = tk.StringVar()
        ttk.Entry(vr2, textvariable=self.var_vroot, width=52).pack(side="left", padx=8)
        ttk.Button(vr2, text="选择…", command=self._pick_vroot).pack(side="left")
        ttk.Button(vr2, text="用内置官方根", command=lambda: self.var_vroot.set("")).pack(side="left", padx=6)
        ttk.Button(vr2, text="用当前链域根", style="Accent.TButton",
                   command=self._use_chain_root).pack(side="left", padx=(10, 0))
        ttk.Button(vr2, text="从备份链选根…", command=self._use_store_root).pack(side="left", padx=6)

        self._lab(card2, "留空则只验自洽（包内证书 → 自身签名）；指定域根后额外验证“包内证书是否由该根签发”。",
                  fg=DIM, font=FONT_SM).pack(anchor="w", pady=(6, 0))

        wrap = tk.Frame(f, bg=SKY_50)
        wrap.pack(fill="both", expand=True, pady=(8, 0))
        self.txt_sign = self._frame_text(wrap, height=8)
        self.txt_verify = self.txt_sign


    ND_ORDER = ["Type", "Attribute", "Daemon", "MassStorageStatus", "BigIcon", "Icon", "AniIcon",
                "AppID", "LockEnabled", "FixedPosition", "FixedAllPosition", "Directory", "Exec",
                "Args", "UserID", "GroupID", "Name", "Comment", "Vendor", "Version", "OsVersion",
                "Domain", "Region", "Shared", "Group"]

    ND_LABELS = {
        "File": "文件名", "Name": "Name（显示名）", "Exec": "Exec（程序名）",
        "Directory": "Directory（目录名）", "Args": "Args（启动参数）", "Comment": "Comment",
        "Vendor": "Vendor", "Version": "Version", "Domain": "Domain",
        "Icon": "Icon（小图标）", "BigIcon": "BigIcon（大图标）", "AniIcon": "AniIcon（动画）",
        "Type": "Type（2=应用）", "Attribute": "Attribute", "MassStorageStatus": "MassStorageStatus",
        "Daemon": "Daemon（0/1）", "LockEnabled": "LockEnabled", "FixedPosition": "FixedPosition",
        "FixedAllPosition": "FixedAllPosition", "UserID": "UserID", "GroupID": "GroupID",
        "Shared": "Shared", "Group": "Group", "OsVersion": "OsVersion", "Region": "Region",
        "AppID": "AppID（与 6 页一致）",
    }

    ND_GROUP = {
        "一 · 名称与执行": ["File", "Name", "Exec", "Directory", "Args", "Comment",
                          "Vendor", "Version", "Domain"],
        "二 · 图标与类型": ["Icon", "BigIcon", "AniIcon", "Type", "Attribute", "MassStorageStatus"],
        "三 · 权限与位置": ["Daemon", "LockEnabled", "FixedPosition", "FixedAllPosition",
                          "UserID", "GroupID", "Shared", "Group", "OsVersion", "Region", "AppID"],
    }

    ND_DEFAULTS = dict(
        File="MCleaner.desktop", Name="信安易卫士", Exec="MCleaner", Directory="MCleaner", Args="",
        Comment="MScreen", Vendor="Beijing Mobile Security Technology Co., Ltd.", Version="",
        Domain="", Icon="s.png", BigIcon="b.png", AniIcon="", Type="2", Attribute="1",
        MassStorageStatus="1", Daemon="1", LockEnabled="1", FixedPosition="0",
        FixedAllPosition="0", UserID="root", GroupID="root", Shared="1", Group="1",
        OsVersion="1", Region="", AppID="",
    )

    ND_TPL = {
        "MScreen（信安易卫士·完整）": dict(
            sep="=", fields=dict(
                Name="信安易卫士", Exec="MCleaner", Comment="MScreen", Icon="s.png",
                BigIcon="b.png", AniIcon="", Type="2", Attribute="1", MassStorageStatus="1",
                Daemon="1", LockEnabled="1", FixedPosition="0", FixedAllPosition="0",
                Directory="MCleaner", Args="", UserID="ezx", GroupID="ezx", Shared="1",
                Group="1", Vendor="Beijing Mobile Security Technology Co., Ltd.",
                OsVersion="1", Region="", Version="", Domain="", AppID="")),
        "FileMgr（v1.1 模板·完整）": dict(
            sep="=", fields=dict(
                Name="FileMgr", Exec="mystuff", Comment="", Icon="Home_FileManager_S.gif",
                BigIcon="Home_FileManager_B.gif", AniIcon="Home_FileManager_ani.gif",
                Type="2", Attribute="1", MassStorageStatus="1", Daemon="0", LockEnabled="1",
                FixedPosition="0", FixedAllPosition="0", Directory="mystuff", Args="",
                UserID="ezx", GroupID="ezx", Shared="1", Group="", Vendor="",
                OsVersion="1", Region="", Version="",
                AppID="{9faafa35-0688-4529-8310-04f215cb2d0c}")),
        "IDE（真机 IDE.desktop）": dict(
            sep=" = ", fields=dict(
                Name="IDE", Exec="IDE", Comment="IDE For E6/A1200", Icon="IDE-sm.png",
                BigIcon="IDE-big.png", AniIcon="", Type="Application", Attribute="1",
                MassStorageStatus="", Daemon="0", LockEnabled="", FixedPosition="",
                FixedAllPosition="", Directory="", Args="", UserID="", GroupID="",
                Shared="", Group="", Vendor="移动天使/梦中蝶舞", OsVersion="1.0.0",
                Region="prc", Version="", Domain="", AppID="")),
    }

    def _nd_tpl(self):
        name = self.var_nd_tpl.get() if hasattr(self, "var_nd_tpl") else ""
        return self.ND_TPL.get(name) or self.ND_TPL["MScreen（信安易卫士·完整）"]

    def _nd_set(self, fields):
        for k, var in getattr(self, "nd_vars", {}).items():
            if k in fields:
                var.set(str(fields[k]))

    def _nd_apply_tpl(self):
        tpl = self._nd_tpl()
        base = tpl["fields"].get("Exec") or "app"
        self.nd_vars["File"].set(base + ".desktop")
        self._nd_set(tpl["fields"])
        self.var_nd_sep.set(tpl["sep"])
        self._nd_preview(self._nd_text())
        self.log("已套用模板：%s" % self.var_nd_tpl.get())

    def _nd_autofill(self, base):
        """按选中的程序名补空字段（已填过的不动）；Directory 用程序名。"""
        for k, v in (("Exec", base), ("Name", base), ("Directory", base),
                     ("Icon", base + "-sm.png"), ("BigIcon", base + "-big.png")):
            var = self.nd_vars.get(k)
            if var is not None and not var.get().strip():
                var.set(v)
        cur = self.nd_vars["File"].get().strip()
        if not cur or cur in ("IDE.desktop", "MCleaner.desktop"):
            self.nd_vars["File"].set(base + ".desktop")

    def _nd_fields(self):
        f = {}
        for k, var in self.nd_vars.items():
            if k == "File":
                continue
            v = var.get().strip()
            if v:
                f[k] = v
        f.setdefault("Name", "App")
        f.setdefault("Exec", "app")
        if not f.get("Directory"):
            f["Directory"] = f["Exec"]
        f.setdefault("Type", "2")
        f.setdefault("Daemon", "0")
        f.setdefault("Shared", "1")
        return f

    def _pick_nd_prog(self):
        p = filedialog.askopenfilename(title="选择 Exec 指向的本地程序文件")
        if not p:
            return
        self.var_nd_prog.set(p)
        base = os.path.splitext(os.path.basename(p))[0]
        self._nd_autofill(base)
        self.log("已带入：Exec=%s，Directory=%s，图标按 %s-sm.png / %s-big.png 规则填。"
                 % (base, base, base, base))

    def _desktop_sample(self):
        """回到默认模板：信安易卫士完整块（sep 与键序都照原件）。"""
        self.var_nd_tpl.set("MScreen（信安易卫士·完整）")
        self._nd_apply_tpl()

    def _nd_text(self):
        sep = self.var_nd_sep.get() or self._nd_tpl()["sep"]
        return fg.desktop_build(self._nd_fields(), order=self.ND_ORDER, sep=sep)

    def _nd_preview(self, text):
        self.txt_desk.delete("1.0", "end")
        self.txt_desk.insert("1.0", text)
        self.txt_desk.edit_reset()

    def _nd_out_path(self):
        name = self.var_nd_file.get().strip() or "IDE.desktop"
        if not name.lower().endswith(".desktop"):
            name += ".desktop"
        out_dir = self.var_out.get().strip() if hasattr(self, "var_out") else ""
        return filedialog.asksaveasfilename(defaultextension=".desktop", initialfile=name,
                                            initialdir=out_dir or None,
                                            filetypes=[("desktop", "*.desktop"), ("all", "*.*")])

    def _new_desktop(self, sign=False):
        """只更新预览，不落盘（sign 参数保留兼容旧调用）。"""
        self._nd_preview(self._nd_text())
        self.status.set("预览已更新（点「生成并保存」落盘）")
        self.log("已刷新预览：%s" % self.var_nd_file.get())

    def _nd_ensure_entries(self, text):
        """两条 EzXApp 键缺失、或证书已换成新链时，按当前 Exec 的内容成对重制。"""
        keys = fg.parse_desktop(text)
        need = [k for k in ("EzXApp-Certificate-1-1", "EzXApp-Exec-RSA-SHA1")
                if not keys.get(k)]
        try:
            leaf_der, key = self._nd_leaf_key()
        except Exception as e:
            leaf_der, key, err = None, None, e
        else:
            err = None
        cert_stale = bool(leaf_der and keys.get("EzXApp-Certificate-1-1")
                          and keys["EzXApp-Certificate-1-1"] != base64.b64encode(leaf_der).decode())
        if not need and not cert_stale:
            return text, None
        data, p = self._nd_exe_bytes()
        if data is None:
            self.log("缺 %s，但还没选「签名对象程序」，这次先不补（保存后仍算未签名）。"
                     % ("、".join(need) if need else "证书已变、密文待重算"))
            return text, "缺少两条目，未选签名对象程序"
        if leaf_der is None:
            self.log("缺 %s，但取不到签名证书：%s" % ("、".join(need), err))
            return text, "缺少两条目，取不到证书"
        e = fg.make_entries(leaf_der, key, data)
        new_text = fg.patch_desktop(text, e["cert_b64"], e["sig_b64"])
        why = ("证书链已换" if cert_stale else "缺失 %s" % "、".join(need))
        self.log("两条 EzXApp 键已同步重制：%s，按 %s 的 SHA1 %s 重签（证书 SHA1 %s）"
                 % (why, os.path.basename(p), e["file_sha1"][:16],
                    fg.cert_brief(leaf_der)["sha1"][:16]))
        return new_text, "已自动补齐两条目"

    def _new_desktop_save(self):
        text = self._nd_text()
        text, note = self._nd_ensure_entries(text)
        self._nd_preview(text)
        out = self._nd_out_path()
        if not out:
            return
        with open(out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        self._nd_state("已签名" if not note or note.startswith("已自动") else "未签名",
                       "ok" if note and note.startswith("已自动") else "dim")
        self._show_desktop(out, "已保存：%s%s" % (out, "（" + note + "）" if note else ""))

    def _new_desktop_sign(self):
        exe = self.var_nd_prog.get().strip()
        if not exe or not os.path.isfile(exe):
            messagebox.showinfo("提示", "注入签名需要先选「签名对象程序」（Exec 指向的那个文件）。")
            return
        text = self._nd_text()
        self._nd_preview(text)
        out = self._nd_out_path()
        if not out:
            return
        try:
            leaf_der, key = self._nd_leaf_key()
        except Exception as e:
            messagebox.showwarning("证书/私钥", str(e))
            return

        exec_field = self.var_nd_exec.get().strip()
        if exec_field and os.path.basename(exe) != exec_field and \
                os.path.basename(exe) != os.path.splitext(exec_field)[0]:
            self.log("注意：Exec=%s，但签名对象是 %s —— 签名覆盖的是后者，Exec 若指向别的文件会验不过。"
                     % (exec_field, os.path.basename(exe)))

        def work():
            r = fg.write_desktop_file(text, out, key, leaf_der, exe)
            msg = "desktop 已生成并签名：%s（签名 %d B）" % (r["out"], r["sig_len"])
            b, a = r["entries"]["before"], r["entries"]["after"]
            msg += "\n两条目重制：证书 SHA1 %s → %s；重制后 %s" % (
                b["cert_sha1"][:16] or "（缺失）", a["cert_sha1"][:16],
                "两条均匹配当前 Exec" if not a["stale"] else "仍异常（" + a["reason"] + "）")
            self.q.put(("log", msg))
            self.q.put(("text", (self.txt_desk, open(out, encoding="utf-8", errors="replace").read()[:8000])))
            self.q.put(("ndt", "已签名"))
            self.q.put(("status", "desktop 已生成并签名"))

        self._run(work)

    def _one_click_desktop(self):
        """一键：用当前模板的字段 + 当前链的签名证书/私钥 + Exec 实算密文，直接落一个 .desktop。"""
        if not self.chain:
            messagebox.showinfo("一键生成", "还没有证书链。先到「① 创建证链」生成（或加载已有链），再来一键生成。")
            self.nb.select(0)
            return

        # 1) 签名对象：优先已选；没选就从 Exec 名字在输出目录里找；再不行弹一次选文件
        exe = self.var_nd_prog.get().strip()
        if not exe or not os.path.isfile(exe):
            exec_field = self.var_nd_exec.get().strip()
            out_dir = self.var_out.get().strip() if hasattr(self, "var_out") else ""
            guess = ""
            if exec_field and out_dir:
                for nm in (exec_field, exec_field + ".bin", os.path.splitext(exec_field)[0]):
                    cand = os.path.join(out_dir, nm)
                    if os.path.isfile(cand):
                        guess = cand
                        break
            if not guess:
                guess = filedialog.askopenfilename(
                    title="选择 Exec 指向的程序文件（密文按它的字节算 SHA1）",
                    initialdir=out_dir or None)
            if not guess:
                self.log("一键生成：还没指定 Exec 指向的程序文件，已取消。")
                return
            self.var_nd_prog.set(guess)
            exe = guess

        # 2) 组文本：模板字段 → 预览；两条目一律按新证书 + 新密文成对写入
        text = self._nd_text()
        try:
            leaf_der, key = self._nd_leaf_key()
        except Exception as e:
            messagebox.showwarning("证书/私钥", "取不到当前链的签名证书或私钥：%s" % e)
            return
        data = open(exe, "rb").read()
        e = fg.make_entries(leaf_der, key, data)
        text = fg.patch_desktop(text, e["cert_b64"], e["sig_b64"])
        self._nd_preview(text)

        # 3) 落盘：输出目录里按 File 字段命名，重名就近覆盖，之前内容留 .bak
        name = self.var_nd_file.get().strip() or (os.path.basename(exe) + ".desktop")
        if not name.lower().endswith(".desktop"):
            name += ".desktop"
        out_dir = (self.var_out.get().strip() if hasattr(self, "var_out") else "") \
            or os.path.join(os.path.expanduser("~"), "E6CertChain", "desktop")
        os.makedirs(out_dir, exist_ok=True)
        out = os.path.join(out_dir, name)
        if os.path.isfile(out):
            try:
                shutil.copy2(out, out + ".bak")
            except Exception:
                pass
        with open(out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

        st = fg.entries_status(text, data)
        self._nd_state("有效（新证书 + 新密文）" if not st["stale"] else "仍异常",
                       "ok" if not st["stale"] else "bad")
        self.log("一键生成完成：%s" % out)
        self.log("  证书 : EzXApp-Certificate-1-1 = %d 字符，SHA1 %s"
                 % (len(e["cert_b64"]), fg.cert_brief(leaf_der)["sha1"][:16]))
        self.log("  密文 : EzXApp-Exec-RSA-SHA1 = %d 字符，签名对象 %s，Exec SHA1 %s"
                 % (len(e["sig_b64"]), os.path.basename(exe), e["file_sha1"][:16]))
        self.log("  结论 : %s" % ("两条目成对、与当前 Exec 一致" if not st["stale"]
                                 else "异常 —— " + st["reason"]))
        self.status.set("已一键生成 %s" % name)
        self._show_desktop(out, "已生成：%s" % out)

    def _show_desktop(self, path, msg):
        self.log(msg)
        self.txt_desk.delete("1.0", "end")
        self.txt_desk.insert("1.0", open(path, encoding="utf-8", errors="replace").read())
        self.status.set(msg)

    def _nd_sync_now(self):
        """按当前证书链（leaf）+ 当前 Exec 内容，把两条 EzXApp 键成对重制并刷新预览。"""
        data, p = self._nd_exe_bytes()
        if data is None:
            messagebox.showinfo("提示", "先在「签名对象程序」里选上 Exec 指向的那个文件。")
            return
        try:
            leaf_der, key = self._nd_leaf_key()
        except Exception as e:
            messagebox.showwarning("证书/私钥", str(e))
            return
        text = self.txt_desk.get("1.0", "end")
        e = fg.make_entries(leaf_der, key, data)
        text = fg.patch_desktop(text, e["cert_b64"], e["sig_b64"])
        self._nd_preview(text)
        st = fg.entries_status(text, data)
        self._nd_state("有效" if not st["stale"] else "已失效", "ok" if not st["stale"] else "bad")
        self.log("两条目已按 %s 重制：证书 SHA1 %s，Exec SHA1 %s"
                 % (os.path.basename(p), fg.cert_brief(leaf_der)["sha1"][:16], e["file_sha1"][:16]))
        self.status.set("两条目已同步（记得落盘）")

    def _nd_exe_bytes(self):
        """签名对象程序的字节；没选就返回 (None, "")。"""
        p = self.var_nd_prog.get().strip()
        if not p or not os.path.isfile(p):
            return None, p
        with open(p, "rb") as fh:
            return fh.read(), p

    def _nd_state(self, text, kind="dim"):
        lab = getattr(self, "lab_nd_state", None)
        if lab is not None:
            lab.configure(text="两条目：" + text, fg={"ok": OKC, "bad": BAD, "dim": DIM}.get(kind, DIM))

    def _nd_check_entries(self, silent=False):
        """检查 EzXApp 的两条是否还匹配当前 Exec；不匹配就提示并可选重制。"""
        data, p = self._nd_exe_bytes()
        if data is None:
            if not silent:
                messagebox.showinfo("提示", "先在「签名对象程序」里选上 Exec 指向的那个文件。")
            return None
        text = self.txt_desk.get("1.0", "end")
        st = fg.entries_status(text, data)
        msg = ("证书条目 SHA1 : %s\n签名条目      : %s\nExec 文件 SHA1 : %s\n结论          : %s"
               % (st["cert_sha1"] or "（缺失）",
                  "仍然有效" if st["sig_ok"] else "已失效（%s）" % (st["reason"] or "签名不匹配"),
                  st["file_sha1"], "两条都匹配，无需重制" if not st["stale"] else "必须重制两条"))
        self.log("检查两条目（%s）：%s" % (os.path.basename(p), "有效" if not st["stale"] else "失效"))
        for line in msg.splitlines():
            self.log("  " + line)
        self._nd_state("有效" if not st["stale"] else "已失效（" + (st["reason"] or "签名不匹配") + "）",
                       "ok" if not st["stale"] else "bad")
        if not silent:
            self.status.set("两条目有效" if not st["stale"] else "两条目已失效")
        if st["stale"] and not silent:
            if messagebox.askyesno("两条目已失效",
                                    "Exec 内容已经变了，证书条目与签名条目必须一起重制。\n现在重制这两条（只改文本框，落盘请再保存）？"):
                self._nd_rebuild_entries(data)
        return st

    def _nd_leaf_key(self):
        """签名用的 leaf：优先 ② 页指定的证书/私钥文件，没有就用 ①/⑨ 生成在内存里的链。"""
        try:
            return self._load_leaf_key()
        except Exception as e:
            if self.chain is not None:
                self.log("② 页未指定证书文件，改用内存里的链：%s"
                         % fg.cert_brief(self.chain.leaf_der)["subject"])
                return self.chain.leaf_der, self.chain.leaf_key
            raise ValueError("%s；也没有已生成的链，请先在 ①/⑨ 生成，或在 ② 选证书与私钥。" % e)

    def _nd_rebuild_entries(self, data=None):
        """按当前链的 leaf 与当前 Exec 内容，把两条 EzXApp 条目一起重写进文本框。"""
        if data is None:
            data, p = self._nd_exe_bytes()
            if data is None:
                messagebox.showinfo("提示", "先在「签名对象程序」里选上 Exec 指向的那个文件。")
                return
        try:
            leaf_der, key = self._nd_leaf_key()
        except Exception as e:
            messagebox.showwarning("证书/私钥", str(e))
            return
        e = fg.make_entries(leaf_der, key, data)
        text = self.txt_desk.get("1.0", "end")
        new_text = fg.patch_desktop(text, e["cert_b64"], e["sig_b64"])
        self.txt_desk.delete("1.0", "end")
        self.txt_desk.insert("1.0", new_text)
        self.log("两条目已重制：证书 SHA1 %s / 签名 %d B / Exec SHA1 %s"
                 % (hashlib.sha1(leaf_der).hexdigest().upper()[:16], e["sig_len"], e["file_sha1"][:16]))
        self._nd_state("已重制 · 有效（记得保存文本）", "ok")
        self.status.set("两条目已重制（记得保存文本）")

    def _desktop_use_chain(self):
        p = self.var_nd_prog.get().strip()
        if not p:
            messagebox.showinfo("提示", "先选「签名对象程序」，再把它的名字填进 Exec。")
            return
        base = os.path.splitext(os.path.basename(p))[0]
        self._nd_autofill(base)
        self.log("签名对象已设为 %s，Exec 等空字段按它补齐。" % base)

    # ================================================================ Tab 6 注册登记
    def _tab_registry(self):
        f = tk.Frame(self.nb, bg=SKY_50, padx=10, pady=8)
        self.nb.add(f, text="④ 注册登记")

        body = tk.Frame(f, bg=SKY_50)
        body.pack(fill="x")
        body.columnconfigure(0, weight=3, uniform="rg")
        body.columnconfigure(1, weight=2, uniform="rg")
        left = tk.Frame(body, bg=SKY_50)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        right = tk.Frame(body, bg=SKY_50)
        right.grid(row=0, column=1, sticky="nsew")

        self.var_reg_id = tk.StringVar(value="")
        self.var_reg_name = tk.StringVar(value="")
        self.var_reg_cat = tk.StringVar(value="Extra")
        self.var_reg_dir = tk.StringVar(value="")
        self.var_reg_exec = tk.StringVar(value="")
        self.var_reg_icon = tk.StringVar(value="")
        self.var_reg_bigicon = tk.StringVar(value="")
        self.var_reg_ani = tk.StringVar(value="")
        self.var_reg_mime = tk.StringVar(value="")
        self.var_reg_type = tk.StringVar(value="2")
        self.var_reg_attr = tk.StringVar(value="1")
        self.var_reg_args = tk.StringVar(value="")
        self.var_reg_uid = tk.StringVar(value="root")
        self.var_reg_gid = tk.StringVar(value="root")
        self.var_reg_lock = tk.StringVar(value="1")
        self.var_reg_fixed = tk.StringVar(value="0")
        self.var_reg_fixed_all = tk.StringVar(value="0")
        self.var_reg_osver = tk.StringVar(value="1")
        self.var_reg_vendor = tk.StringVar(value="")

        outer, card = self._card(left, "一 · 应用身份（对应 SysRegistry 段头）", pad=8)
        outer.pack(fill="x", pady=(0, 8))
        r = 0
        self._lab(card, "应用 ID").grid(row=r, column=0, sticky="w", pady=2)
        ttk.Entry(card, textvariable=self.var_reg_id, width=42).grid(row=r, column=1, sticky="we", padx=8)
        bb = tk.Frame(card, bg=WHITE)
        bb.grid(row=r, column=2, sticky="w")
        ttk.Button(bb, text="生成新 ID", command=self._reg_new_id).pack(side="left")
        ttk.Button(bb, text="取 5 页", command=self._reg_from_desktop).pack(side="left", padx=(6, 0))

        r += 1
        self._lab(card, "显示名").grid(row=r, column=0, sticky="w", pady=2)
        ttk.Entry(card, textvariable=self.var_reg_name, width=22).grid(row=r, column=1, sticky="we", padx=8)
        self._lab(card, "分类").grid(row=r, column=2, sticky="e")
        ttk.Combobox(card, textvariable=self.var_reg_cat, width=12, state="readonly",
                     values=[c for c, _ in fg.REG_CATEGORIES]).grid(row=r, column=3, sticky="w", padx=(6, 0))

        r += 1
        self._lab(card, "Directory").grid(row=r, column=0, sticky="w", pady=2)
        ttk.Entry(card, textvariable=self.var_reg_dir, width=22).grid(row=r, column=1, sticky="we", padx=8)
        self._lab(card, "Exec").grid(row=r, column=2, sticky="e")
        ttk.Entry(card, textvariable=self.var_reg_exec, width=16).grid(row=r, column=3, sticky="we", padx=(6, 0))

        r += 1
        self._lab(card, "Icon（小）").grid(row=r, column=0, sticky="w", pady=2)
        ttk.Entry(card, textvariable=self.var_reg_icon, width=22).grid(row=r, column=1, sticky="we", padx=8)
        self._lab(card, "BigIcon").grid(row=r, column=2, sticky="e")
        ttk.Entry(card, textvariable=self.var_reg_bigicon, width=16).grid(row=r, column=3, sticky="we", padx=(6, 0))

        r += 1
        self._lab(card, "AniIcon").grid(row=r, column=0, sticky="w", pady=2)
        ttk.Entry(card, textvariable=self.var_reg_ani, width=22).grid(row=r, column=1, sticky="we", padx=8)
        self._lab(card, "MIME").grid(row=r, column=2, sticky="e")
        ttk.Entry(card, textvariable=self.var_reg_mime, width=16).grid(row=r, column=3, sticky="we", padx=(6, 0))
        card.columnconfigure(1, weight=1)

        outer2, card2 = self._card(left, "二 · 注册项参数（Type / 权限 / 归属）", pad=8)
        outer2.pack(fill="x")
        rows2 = [("Type", self.var_reg_type, "Attribute", self.var_reg_attr,
                  "Args", self.var_reg_args),
                 ("UserID", self.var_reg_uid, "GroupID", self.var_reg_gid,
                  "OsVersion", self.var_reg_osver),
                 ("LockEnabled", self.var_reg_lock, "FixedPosition", self.var_reg_fixed,
                  "FixedAllPosition", self.var_reg_fixed_all)]
        for i, (l1, v1, l2, v2, l3, v3) in enumerate(rows2):
            self._lab(card2, l1).grid(row=i, column=0, sticky="w", pady=2)
            self._id_widget(card2, v1, 8).grid(row=i, column=1, sticky="w", padx=(8, 16))
            self._lab(card2, l2).grid(row=i, column=2, sticky="w", pady=2)
            self._id_widget(card2, v2, 8).grid(row=i, column=3, sticky="w", padx=(8, 16))
            self._lab(card2, l3).grid(row=i, column=4, sticky="w", pady=2)
            ttk.Entry(card2, textvariable=v3, width=10).grid(row=i, column=5, sticky="w", padx=(8, 0))
        i += 1
        self._lab(card2, "Vendor").grid(row=i, column=0, sticky="w", pady=2)
        ttk.Entry(card2, textvariable=self.var_reg_vendor, width=40).grid(
            row=i, column=1, columnspan=5, sticky="we", padx=(8, 0))

        outer3, card3 = self._card(right, "怎么用（四步）", pad=8)
        outer3.pack(fill="x", pady=(0, 8))
        self._lab(card3,
                  "1. ④ 的应用 ID 必须与 ③ desktop 的 AppID\n   一致，否则图标点不开。\n"
                  "2. 填好 Exec / Directory / 图标后点\n   「生成三份片段」。\n"
                  "3. 三段分别追加到真机\n   /ezx_user/download/appwrite/am/ 下的\n   SysRegistry、SysMenuTree\n"
                  "   （对应分类段末尾）、SysMime（填了 MIME\n   才需要）。\n"
                  "4. 图标与 .desktop 一起放到\n   /mmc/mmca1/.system/QTDownLoad/<目录>/。\n"
                  "改完重启手机或重进桌面，新图标才会出现。",
                  fg=INK, bg=WHITE, font=FONT_SM, wraplength=self._wrap(370)).pack(anchor="w", padx=4, pady=2)

        outer4, card4 = self._card(right, "完整性检查（生成前先跑一遍）", pad=8)
        outer4.pack(fill="x")
        ttk.Button(card4, text="检查完整性", style="Accent.TButton",
                   command=self._reg_check).pack(anchor="w")
        self.lab_reg_check = self._lab(card4, "还没检查。", fg=DIM, bg=WHITE, font=FONT_SM, wraplength=self._wrap(330))
        self.lab_reg_check.pack(anchor="w", pady=(6, 0))
        self._lab(card4, "出厂副本在 /usr/data_resource/preloadapps/，刷机会覆盖。",
                  fg=DIM, bg=WHITE, font=FONT_SM).pack(anchor="w", pady=(4, 0))

        bar = tk.Frame(f, bg=SKY_50)
        bar.pack(fill="x", pady=6)
        ttk.Button(bar, text="生成三份片段", style="Accent.TButton",
                   command=self._reg_build).pack(side="left")
        ttk.Button(bar, text="保存到输出目录", command=self._reg_save).pack(side="left", padx=8)
        ttk.Button(bar, text="只看 SysRegistry", command=lambda: self._reg_show("SysRegistry")).pack(side="left", padx=(8, 0))
        ttk.Button(bar, text="只看 SysMenuTree", command=lambda: self._reg_show("SysMenuTree")).pack(side="left", padx=(8, 0))
        ttk.Button(bar, text="只看 SysMime", command=lambda: self._reg_show("SysMime")).pack(side="left", padx=(8, 0))
        ttk.Button(bar, text="按 ③ 注册键值刷新", command=self._reg_refresh_from_nd).pack(side="left", padx=(10, 0))
        ttk.Button(bar, text="追加到设备 am 目录（telnet）", style="Accent.TButton",
                   command=self._reg_push_device).pack(side="left", padx=(14, 0))
        ttk.Button(bar, text="回滚设备 am…", command=self._reg_rollback_dialog).pack(side="left", padx=(6, 0))
        ttk.Button(bar, text="回读校验设备 am", command=self._reg_verify_device).pack(side="left", padx=(6, 0))

        wrap = tk.Frame(f, bg=SKY_50)
        wrap.pack(fill="both", expand=True)
        self.txt_reg = self._frame_text(wrap, height=8)
        self._fill_text(self.txt_reg,
                        "还没有生成片段。\n\n"
                        "按上面的字段填好后点「生成三份片段」，这里会出现：\n"
                        "  · SysRegistry —— 应用注册（对应桌面项的 AppID / Exec / Directory / Icon）\n"
                        "  · SysMenuTree —— 菜单树（分类、排序、显示名）\n"
                        "  · SysMime —— 文件关联（填了 MIME 才有）\n\n"
                        "确认无误再点「追加到设备 am 目录（telnet）」，写入 /ezx_user/download/appwrite/am/。")
        self._reg_bundle = {}

    def _id_widget(self, parent, var, width=8):
        """UserID / GroupID：可选 ezx 或 root，也可直接输入别的值。"""
        return ttk.Combobox(parent, textvariable=var, width=width, state="normal",
                            values=["root", "ezx"])

    def _use_chain_root(self):
        """把当前在用链的域根写成一个 DER，直接当作校验根。"""
        if not self.chain or getattr(self.chain, "root_der", None) is None:
            messagebox.showinfo("设置根域", "当前链没有域根（自定义链只有 leaf），请先载入带域根的链。")
            return
        outdir = self.var_out.get().strip() or self.last_dir
        try:
            os.makedirs(outdir, exist_ok=True)
            out = os.path.join(outdir, "verify_root_DOMAIN.%s-1.der" % self.chain.dom)
            with open(out, "wb") as fh:
                fh.write(self.chain.root_der)
        except Exception as e:
            messagebox.showwarning("设置根域", "写临时根文件失败：%s" % e)
            return
        self.var_vroot.set(out)
        dv = fg.cert_detail(self.chain.root_der)
        self.log("已把当前链域根设为校验根：DOMAIN.%s-1（%d B）Subject=%s"
                 % (self.chain.dom, len(self.chain.root_der), dv["subject"]))
        self.status.set("校验根：当前链 DOMAIN.%s-1" % self.chain.dom)

    def _use_store_root(self):
        """从备份仓库里挑一条链，把它自己的域根设为校验根（不改当前在用链）。"""
        lst = fg.list_chains()
        if not lst:
            messagebox.showinfo("设置根域", "备份仓库里还没有链。")
            return
        win = tk.Toplevel(self)
        win.title("从备份链选根域")
        win.configure(bg=SKY_50)
        win.transient(self)
        win.resizable(False, False)
        self._lab(win, "选一条链，用它的域根（DOMAIN.<域>-1）做校验根：",
                  bg=SKY_50, fg=INK, font=FONT).pack(anchor="w", padx=14, pady=(12, 6))
        lb = tk.Listbox(win, height=min(12, max(3, len(lst))), width=64, font=FONT_SM,
                        bg=WHITE, fg=INK, relief="flat", highlightthickness=1,
                        highlightbackground=LINE, activestyle="none")
        for m in lst:
            lb.insert("end", "%s（域 %s，leaf %s）" % (m.get("name", "?"), m.get("domain", "?"),
                                                       (m.get("leaf_sha1") or "")[:10]))
        lb.selection_set(0)
        lb.pack(fill="x", padx=14)

        def take():
            sel = lb.curselection()
            if not sel:
                return
            m = lst[sel[0]]
            try:
                ch = fg.load_chain(m["dir"])
            except Exception as e:
                messagebox.showwarning("设置根域", "这条链读不出来：%s" % e)
                return
            if getattr(ch, "root_der", None) is None:
                messagebox.showinfo("设置根域", "这条链没有域根，不能当校验根。")
                return
            outdir = self.var_out.get().strip() or self.last_dir
            os.makedirs(outdir, exist_ok=True)
            out = os.path.join(outdir, "verify_root_%s.der" % m.get("name", "chain"))
            with open(out, "wb") as fh:
                fh.write(ch.root_der)
            self.var_vroot.set(out)
            self.log("已用备份链「%s」的域根作校验根（当前在用链不变）" % m.get("name", "?"))
            win.destroy()

        rowb = tk.Frame(win, bg=SKY_50)
        rowb.pack(fill="x", padx=14, pady=12)
        ttk.Button(rowb, text="用这条的域根", style="Accent.TButton", command=take).pack(side="right")
        ttk.Button(rowb, text="取消", command=win.destroy).pack(side="right", padx=8)
        lb.bind("<Double-Button-1>", lambda e: take())
        center_window(win)

    def _reg_int(self, var, dflt=0):
        try:
            return int(var.get().strip() or dflt)
        except ValueError:
            return dflt

    def _reg_args(self):
        return dict(
            ani_icon=self.var_reg_ani.get().strip(),
            type_=self._reg_int(self.var_reg_type, 2),
            attribute=self._reg_int(self.var_reg_attr, 1),
            user_id=self.var_reg_uid.get().strip() or "ezx",
            group_id=self.var_reg_gid.get().strip() or "ezx",
            lock=self._reg_int(self.var_reg_lock, 1),
            fixed=self._reg_int(self.var_reg_fixed, 0),
            fixed_all=self._reg_int(self.var_reg_fixed_all, 0),
            args=self.var_reg_args.get().strip(),
            extra=({"Vendor": self.var_reg_vendor.get().strip(),
                    "OsVersion": self.var_reg_osver.get().strip()}
                   if self.var_reg_vendor.get().strip() or self.var_reg_osver.get().strip()
                   else None))

    def _reg_check(self):
        """生成前把容易漏的几处点一遍。"""
        out = []
        uid = self.var_reg_id.get().strip().strip("{}")
        if not uid:
            out.append(("bad", "应用 ID 为空：点「生成新 ID」，或从 5 页的 AppID 取"))
        elif not re.match(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                          r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", uid):
            out.append(("bad", "应用 ID 不是标准 UUID 形式：%s" % uid))
        else:
            out.append(("ok", "应用 ID 形式正确：%s" % uid))
        dtext = self.txt_desk.get("1.0", "end") if hasattr(self, "txt_desk") else ""
        dkeys = fg.parse_desktop_fields(dtext) if dtext.strip() else {}
        appid = dkeys.get("AppID", "").strip().strip("{}")
        if appid and uid and appid.lower() != uid.lower():
            out.append(("bad", "5 页 AppID（%s）与这里（%s）不一致：桌面图标点不开" % (appid, uid)))
        elif uid and not appid:
            out.append(("warn", "5 页 desktop 里没有 AppID：建议点「取 5 页」把 ID 写进 5 页表单"))
        elif uid and appid:
            out.append(("ok", "5 页 AppID 与注册 ID 一致"))
        name = self.var_reg_name.get().strip()
        out.append(("ok", "显示名：%s" % name) if name else ("bad", "显示名为空"))
        ex = self.var_reg_exec.get().strip()
        if not ex:
            out.append(("bad", "Exec 为空：填程序名（不带路径，与 desktop 的 Exec 相同）"))
        else:
            out.append(("ok", "Exec：%s" % ex))
        if dkeys.get("Exec", "").strip() and ex and dkeys["Exec"].strip() != ex:
            out.append(("bad", "5 页 Exec（%s）与注册 Exec（%s）不一致" % (dkeys["Exec"].strip(), ex)))
        dr = self.var_reg_dir.get().strip()
        if dr and dkeys.get("Directory", "").strip() and dkeys["Directory"].strip() != dr:
            out.append(("bad", "5 页 Directory（%s）与注册 Directory（%s）不一致"
                        % (dkeys["Directory"].strip(), dr)))
        for k, lbl in (("Icon", "小图标"), ("BigIcon", "大图标")):
            a = self.var_reg_icon.get().strip() if k == "Icon" else self.var_reg_bigicon.get().strip()
            b = dkeys.get(k, "").strip()
            if not a:
                out.append(("warn", "%s 没填：桌面上可能是空白图标" % lbl))
            elif b and a != b:
                out.append(("bad", "%s 两页不一致（注册 %s / 桌面 %s）" % (lbl, a, b)))
        for m in self._reg_mimes():
            if "/" not in m:
                out.append(("bad", "MIME 写法不对：%s（应形如 image/jpeg）" % m))
        if not self._reg_mimes():
            out.append(("warn", "没填 MIME：不会生成 SysMime 段（普通应用可以不填）"))
        bad = sum(1 for t, _ in out if t == "bad")
        warn = sum(1 for t, _ in out if t == "warn")
        summary = "通过 %d 项，问题 %d 项，提示 %d 项" % (len(out) - bad - warn, bad, warn)
        for t, s in out:
            self.log(("  [X] " if t == "bad" else "  [i] " if t == "warn" else "  [v] ") + s)
        self.lab_reg_check.configure(
            text=summary, fg=BAD if bad else ("#b45309" if warn else OKC))
        self.status.set(summary)
        return out

    def _reg_new_id(self):
        import uuid as _uuid
        self.var_reg_id.set(str(_uuid.uuid4()))

    def _reg_from_desktop(self):
        text = self.txt_desk.get("1.0", "end") if hasattr(self, "txt_desk") else ""
        keys = fg.parse_desktop_fields(text) if text.strip() else {}
        appid = keys.get("AppID", "").strip("{} ")
        if appid:
            self.var_reg_id.set(appid)
        else:
            self.var_reg_id.set("")
            self.log("③ 的文本里没有 AppID 键，先点「生成新 ID」或手工填。")
        for src, dst in ((self.var_nd_name, self.var_reg_name),
                         (self.var_nd_exec, self.var_reg_exec),
                         (self.var_nd_dir, self.var_reg_dir),
                         (self.var_nd_icon, self.var_reg_icon),
                         (self.var_nd_bigicon, self.var_reg_bigicon),
                         (self.nd_vars.get("AniIcon"), self.var_reg_ani),
                         (self.nd_vars.get("Type"), self.var_reg_type),
                         (self.nd_vars.get("Attribute"), self.var_reg_attr),
                         (self.nd_vars.get("Args"), self.var_reg_args),
                         (self.nd_vars.get("UserID"), self.var_reg_uid),
                         (self.nd_vars.get("GroupID"), self.var_reg_gid),
                         (self.nd_vars.get("Version"), None),
                         (self.var_nd_vendor, self.var_reg_vendor),
                         (self.var_nd_osver, self.var_reg_osver)):
            if dst is not None and src is not None and src.get().strip():
                dst.set(src.get().strip())
        mime = keys.get("MimeType", "").strip()
        if mime:
            self.var_reg_mime.set(mime)

    def _reg_mimes(self):
        raw = self.var_reg_mime.get().replace(";", ",")
        return [m.strip() for m in raw.split(",") if m.strip()]

    def _reg_build(self):
        uid = self.var_reg_id.get().strip()
        if not uid:
            self._reg_new_id()
            uid = self.var_reg_id.get()
        name = self.var_reg_name.get().strip() or self.var_nd_name.get().strip() or "App"
        exe = self.var_reg_exec.get().strip() or name
        self._reg_bundle = fg.registry_bundle(
            uid, name, exe, self.var_reg_dir.get().strip(),
            category=self.var_reg_cat.get(),
            mimes=self._reg_mimes(),
            icon=self.var_reg_icon.get().strip(), bigicon=self.var_reg_bigicon.get().strip(),
            **self._reg_args())
        self._reg_render()
        self.log("已生成三份片段：应用 ID %s，分类 %s" % (uid, self.var_reg_cat.get()))
        self.status.set("注册片段已生成")

    def _reg_render(self, only=None):
        parts = []
        for k in ("SysRegistry", "SysMenuTree", "SysMime"):
            if only and k != only:
                continue
            body = self._reg_bundle.get(k, "")
            if not body.strip():
                body = "（这一项为空：未填 MIME 时不生成 SysMime 段）\n"
            parts.append("===== %s =====\n%s" % (k, body.rstrip() + "\n"))
        self._fill_text(self.txt_reg, "\n".join(parts), readonly=False)

    def _reg_show(self, which):
        if not self._reg_bundle:
            self._reg_build()
        self._reg_render(only=which)

    def _reg_refresh_from_nd(self):
        self._reg_from_nd(force=True)
        self.log("已按 ③ 注册键值刷新 ④ 注册登记：Name / Exec / Directory / 图标 / 权限 / AppID。")
        self.status.set("已同步 ③ → ④")

    def _reg_push_device(self):
        """把三段片段追加到真机 /ezx_user/download/appwrite/am/（先备份原文件）。"""
        if not self._reg_bundle:
            self._reg_build()
        segs = [(k, v) for k, v in self._reg_bundle.items() if v.strip()]
        if not segs:
            messagebox.showinfo("追加", "没有可追加的片段，先点「生成三份片段」。")
            return
        D = "/ezx_user/download/appwrite/am"
        try:
            t, _ = self._dev_conn()
        except Exception as e:
            self.log("telnet 连不上（%s），改用 FTP 通道" % e)
            self._reg_push_ftp(segs, D)
            return
        self.log("开始追加注册片段到 %s（%d 段）" % (D, len(segs)))

        def work():
            try:
                t.login()
                chk = t.run("mkdir -p %s 2>/dev/null; [ -w %s ] && echo REG_OK || echo REG_BLOCKED"
                            % (D, D), 2.5)
                if "REG_BLOCKED" in chk and "REG_OK" not in chk:
                    self.q.put(("log", "✗ 追加被拦：%s 不存在或不可写（先确认 /ezx_user 挂载与权限）" % D))
                    self.q.put(("status", "追加未执行：目标不可写"))
                    return
                uid = self.var_reg_id.get().strip()
                for k, body in segs:
                    dst = "%s/%s" % (D, k)
                    if uid:
                        cnt = t.run("grep -c '%s' %s 2>/dev/null" % (uid, dst), 2.0)
                        nums = [x for x in cnt.replace("\r", " ").split() if x.isdigit()]
                        if nums and int(nums[-1]) > 0:
                            self.q.put(("log", "跳过 %s：设备里已有该 AppID（%s），未重复追加" % (k, uid)))
                            continue
                    t.run("cp -f %s %s.bak.$(date +%%s) 2>/dev/null; echo BAK" % (dst, dst), 2.5)
                    body = body.replace("\r\n", "\n")
                    if not body.endswith("\n"):
                        body += "\n"
                    script = "cat >> %s <<'E6EOF'\n%sE6EOF\n" % (dst, body)
                    t.run_script(script, 4.5)
                    chk = t.run("grep -c . %s; wc -c %s" % (dst, dst), 2.5)
                    self.q.put(("log", "已追加 %s：%s" % (k, " ".join(chk.split())[:60])))
                self.q.put(("log", "✓ 三段已追加到 %s（原文件备份为 .bak）" % D))
                self.q.put(("status", "注册片段已追加到设备"))
            except Exception as e:
                self.q.put(("log", "telnet 追加中断（%s），改用 FTP 重试" % e))
                try:
                    t.close()
                except Exception:
                    pass
                self._reg_push_ftp(segs, D)
                return
            finally:
                try:
                    t.close()
                except Exception:
                    pass

        self.status.set("正在追加注册片段…")
        self._run(work)

    # ---------- FTP 通道（telnet 不稳时的兜底） ----------
    def _ftp_conn(self):
        host = self.var_dev_host.get().strip() or "192.168.16.2"
        try:
            port = int(self.var_dev_port.get().strip() or "23")
        except Exception:
            port = 23
        if port == 23:
            port = 21
        user = (self.var_dev_user.get().strip() if hasattr(self, "var_dev_user") else "") or "root"
        pwd = self.var_dev_pwd.get() if hasattr(self, "var_dev_pwd") else ""
        f = ftplib.FTP()
        f.connect(host, port, timeout=10)
        f.login(user, pwd or "")
        return f

    def _ftp_read_bytes(self, ftp, path):
        buf = []
        try:
            ftp.retrbinary("RETR " + path, buf.append)
        except Exception:
            return b""
        return b"".join(buf)

    def _reg_push_ftp(self, segs, D):
        """FTP 兜底：读回远端文件 → 本地追加 → STOR（尽量保留原内容）。"""
        def work():
            ftp = None
            try:
                ftp = self._ftp_conn()
                uid = self.var_reg_id.get().strip()
                try:
                    ftp.cwd(D)
                except Exception:
                    self.q.put(("log", "FTP 上 %s 不存在：am 目录要先由 telnet 或 adb 建出来" % D))
                    return
                ts = time.strftime("%Y%m%d_%H%M%S")
                for k, body in segs:
                    name = k
                    old = self._ftp_read_bytes(ftp, name)
                    if uid and uid.encode() in old:
                        self.q.put(("log", "跳过 %s：FTP 上已有该 AppID（%s）" % (k, uid)))
                        continue
                    if old:
                        try:
                            ftp.rename(name, "%s.bak.%s" % (name, ts))
                        except Exception:
                            pass
                    data = old + (b"" if old.endswith(b"\n") or not old else b"\n") + body.encode("utf-8")
                    ftp.storbinary("STOR " + name, io_bytes(data))
                    self.q.put(("log", "✓ FTP 已写入 %s（%d B）" % (k, len(data))))
                self.q.put(("log", "✓ 注册片段已通过 FTP 写入 %s" % D))
                self.q.put(("status", "注册片段已写入（FTP 通道）"))
            except Exception as e:
                self.q.put(("log", "FTP 通道也失败：%s" % e))
                self.q.put(("status", "注册片段写入失败"))
            finally:
                try:
                    if ftp:
                        ftp.quit()
                except Exception:
                    pass

        self.status.set("正在用 FTP 写入注册片段…")
        self._run(work)

    def _reg_rollback_dialog(self):
        """列出设备 am 目录里的 .bak.* 备份，选一个还原。"""
        try:
            t, _ = self._dev_conn()
        except Exception as e:
            messagebox.showwarning("真机", str(e))
            return
        D = "/ezx_user/download/appwrite/am"

        def work():
            try:
                t.login()
                out = t.run("ls -1 %s/*.bak.* 2>/dev/null | tail -30" % D, 3.0)
                names = [x.strip() for x in out.replace("\r", "\n").split("\n")
                         if x.strip().startswith(D) or x.strip().startswith("/")]
                self.q.put(("regbak", (names, D)))
            except Exception as e:
                self.q.put(("log", "列备份失败：%s" % e))
            finally:
                try:
                    t.close()
                except Exception:
                    pass

        self.status.set("正在读取设备备份清单…")
        self._run(work)

    def _reg_verify_device(self):
        """把设备上三段文件读回来，核对本题 AppID 的条目是否写全、括号是否闭合。"""
        if not self._reg_bundle:
            self._reg_build()
        uid = self.var_reg_id.get().strip()
        if not uid:
            messagebox.showinfo("回读校验", "先填 AppID（③ 页的 AppID 一栏）。")
            return
        try:
            t, _ = self._dev_conn()
        except Exception as e:
            messagebox.showwarning("真机", str(e))
            return
        D = "/ezx_user/download/appwrite/am"
        names = ("SysRegistry", "SysMenuTree", "SysMime")

        def work():
            try:
                t.login()
                script = ""
                for k in names:
                    script += "echo __M_%s__; cat %s/%s 2>/dev/null; echo __E_%s__\n" % (k, D, k, k)
                out = t.run_script(script, 6.0).replace("\r", "")
                got = {}
                for k in names:
                    a = out.find("__M_%s__" % k)
                    b = out.find("__E_%s__" % k, a + 1)
                    if a >= 0 and b > a:
                        got[k] = out[a + len("__M_%s__" % k):b]
                self.q.put(("log", "—— 回读校验（AppID %s）——" % uid))
                all_ok = True
                for k in names:
                    txt = got.get(k, "")
                    if not txt.strip() or "No such file" in txt:
                        self.q.put(("log", "✗ %s：设备上不存在或读不到" % k))
                        all_ok = False
                        continue
                    cnt = txt.count(uid)
                    issues = []
                    if cnt == 0:
                        issues.append("找不到这个 AppID")
                    if k == "SysRegistry":
                        if txt.count("{") != txt.count("}"):
                            issues.append("花括号不配对（{ %d / } %d）" % (txt.count("{"), txt.count("}")))
                    if k == "SysMenuTree" and cnt != 1:
                        issues.append("AppID 出现 %d 次（正常应 1 次）" % cnt)
                    if issues:
                        self.q.put(("log", "✗ %s：%s" % (k, "；".join(issues))))
                        all_ok = False
                    else:
                        nl = len(txt.strip().splitlines())
                        msg = "✓ %s：含该 AppID（%d 处），花括号 %d/%d，%d 行" % (
                            k, cnt, txt.count("{"), txt.count("}"), nl)
                        self.q.put(("log", msg))
                # 三段互相引用
                reg = got.get("SysRegistry", "")
                import re as _re
                uu = _re.findall(r'UUID["\s:=]+([0-9A-Fa-f-]{36})', reg)
                if uu:
                    uu = uu[-1]
                    if uu.upper() in got.get("SysMenuTree", "").upper():
                        self.q.put(("log", "✓ 引用一致：SysRegistry 的 UUID %s 也出现在 SysMenuTree" % uu))
                    else:
                        self.q.put(("log", "! SysMenuTree 里没找到 UUID %s（可能追加到别的分类段）" % uu))
                self.q.put(("status", "设备回读校验%s" % ("通过" if all_ok else "未通过")))
            except Exception as e:
                self.q.put(("log", "回读校验失败：%s" % e))
                self.q.put(("status", "设备回读校验出错"))
            finally:
                try:
                    t.close()
                except Exception:
                    pass

        self.status.set("正在回读设备三段文件…")
        self._run(work)

    def _reg_do_rollback(self, bak, D):
        try:
            t, _ = self._dev_conn()
        except Exception as e:
            messagebox.showwarning("真机", str(e))
            return

        def work():
            try:
                t.login()
                target = "/".join(bak.split("/")[:-1]) + "/" + bak.split("/")[-1].split(".bak.")[0]
                t.run("cp -f %s %s && echo RESTORED" % (bak, target), 3.0)
                chk = t.run("grep -c . %s; wc -c %s" % (target, target), 2.5)
                self.q.put(("log", "✓ 已回滚 %s ← %s（%s）" % (target, bak, " ".join(chk.split())[:50])))
                self.q.put(("status", "已回滚设备注册文件"))
            except Exception as e:
                self.q.put(("log", "回滚失败：%s" % e))
            finally:
                try:
                    t.close()
                except Exception:
                    pass

        self.status.set("正在回滚…")
        self._run(work)

    def _reg_save(self):
        if not self._reg_bundle:
            self._reg_build()
        out_dir = self.var_out.get().strip() if hasattr(self, "var_out") else ""
        if not out_dir:
            out_dir = filedialog.askdirectory(title="选择输出目录")
            if not out_dir:
                return
        reg_dir = os.path.join(out_dir, "registry")
        os.makedirs(reg_dir, exist_ok=True)
        written = []
        for k, body in self._reg_bundle.items():
            if not body.strip():
                continue
            p = os.path.join(reg_dir, k + ".append.txt")
            with open(p, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(body)
            written.append(os.path.basename(p))
        self.log("注册片段已保存：%s" % ", ".join(written) if written else "没有可保存的内容")
        self.status.set("注册片段已保存到 registry/")

    # ================================================================ Tab 6 密钥
    def _tab_keys(self):
        f = tk.Frame(self.nb, bg=SKY_50, padx=14, pady=12)
        self.nb.add(f, text="⑦ 密钥详情")

        outer, card = self._card(f)
        outer.pack(fill="x")
        row = tk.Frame(card, bg=WHITE)
        row.pack(fill="x")
        tk.Label(row, text="来源", bg=WHITE, fg=INK, font=FONT).pack(side="left")
        self.var_src = tk.StringVar(value="当前链·签名证书")
        self.cmb_src = ttk.Combobox(row, textvariable=self.var_src, width=22, state="readonly",
                                    values=["当前链·HAB CA", "当前链·域根", "当前链·签名证书",
                                            "官方·固件域根", "官方·应用签名证书", "文件…"])
        self.cmb_src.pack(side="left", padx=8)
        self.cmb_src.bind("<<ComboboxSelected>>", self._key_src_changed)
        ttk.Button(row, text="读取", command=self._show_key).pack(side="left", padx=6)
        ttk.Button(row, text="导出参数", command=self._export_key_params).pack(side="left")
        ttk.Button(row, text="复制全部", command=self._copy_key_all).pack(side="left", padx=6)
        tk.Label(row, text="进制", bg=WHITE, fg=INK, font=FONT).pack(side="left", padx=(10, 0))
        self.var_radix = tk.StringVar(value="十六进制")
        self.cmb_radix = ttk.Combobox(row, textvariable=self.var_radix, width=14, state="readonly",
                                      values=["十六进制", "十进制", "十六进制 + 十进制"])
        self.cmb_radix.pack(side="left", padx=6)
        self.cmb_radix.bind("<<ComboboxSelected>>", self._radix_changed)
        self.var_keyfile = tk.StringVar()
        ttk.Entry(row, textvariable=self.var_keyfile, width=28).pack(side="left", padx=(10, 4))
        ttk.Button(row, text="选文件…", command=self._pick_keyfile).pack(side="left")
        self._lab(card, "私钥文件（PEM，PKCS#8 或 RSA PRIVATE KEY）会解析出 P/Q/D/DP/DQ/QINV；"
                        "证书/公钥只能给出 N/E。切换「来源」下拉即自动读取，切换「进制」立即按新进制重排。",
                 fg=DIM, font=FONT_SM).pack(anchor="w", pady=(6, 0))

        split = tk.PanedWindow(f, orient="horizontal", bg=SKY_50, sashwidth=6, bd=0)
        split.pack(fill="both", expand=True, pady=(10, 0))
        lw = tk.Frame(split, bg=SKY_50)
        head1 = tk.Frame(lw, bg=SKY_50)
        head1.pack(fill="x", pady=(0, 4))
        tk.Label(head1, text="证书信息", bg=SKY_50, fg=SKY_700, font=FONT_SM).pack(anchor="w")
        body1 = tk.Frame(lw, bg=SKY_50)
        body1.pack(fill="both", expand=True)
        self.txt_certinfo = self._frame_text(body1, height=20)
        split.add(lw, minsize=int(400 * min(DPI_SCALE, 1.6)), width=560)

        rw = tk.Frame(split, bg=SKY_50)
        head2 = tk.Frame(rw, bg=SKY_50)
        head2.pack(fill="x", pady=(0, 4))
        tk.Label(head2, text="密钥参数（十六进制）", bg=SKY_50, fg=SKY_700, font=FONT_SM).pack(anchor="w")
        body2 = tk.Frame(rw, bg=SKY_50)
        body2.pack(fill="both", expand=True)
        self.txt_keyinfo = self._frame_text(body2, height=20)
        split.add(rw, minsize=int(400 * min(DPI_SCALE, 1.6)), width=560)
        self.split_keys = split
        self._keys_split_done = False
        split.bind("<Configure>", self._keys_split_even)
        split.bind("<ButtonRelease-1>", lambda e: setattr(self, "_keys_split_done", True))
        self.after(400, self._keys_split_even)
        self.after(1000, self._keys_split_even)

        hint = ("尚未载入对象。\n\n"
                "① 先到「① 创建证链」点“生成证书链”，再回到本页，来源选\n"
                "   「当前链·签名证书」即可看到 P/Q/N/E/D/DP/DQ/QINV 全参数；\n"
                "⑨ 或把来源切到「官方·固件域根 / 官方·签名证书」看官方公钥 N/E；\n"
                "⑩ 或点「选文件…」指定本地 PEM/DER 证书或私钥。\n\n"
                "提示：只看证书或公钥时，只能得到 N 与 E——这是 RSA 公钥的全部内容，\n"
                "P、Q、D 属于私钥，公钥里根本不存在。")
        self._fill_text(self.txt_keyinfo, hint)

        note = tk.Frame(f, bg=SKY_50)
        note.pack(fill="x", pady=(10, 0))
        self._lab(note, "证书管理、PFX 打包、系统证书库这些工具已独立成「⑭ 证书工具」页签。",
                  fg=DIM, font=FONT_SM).pack(side="left")
        ttk.Button(note, text="打开 ⑭ 证书工具 →",
                   command=lambda: self._goto_tab("证书工具")).pack(side="left", padx=10)

    # ================================================================ Tab 14 证书工具
    def _goto_tab(self, keyword):
        """按页签标题里的关键字切换页签（标题带圈号，不含固定下标）。"""
        try:
            for i in range(self.nb.index("end")):
                if keyword in self.nb.tab(i, "text"):
                    self.nb.select(i)
                    return True
        except Exception:
            pass
        return False

    def _tab_certtools(self):
        f = tk.Frame(self.nb, bg=SKY_50, padx=14, pady=12)
        self.nb.add(f, text="⑭ 证书工具")

        outer, card = self._card(f, "系统证书管理器（Windows 自带，安装 / 删除 / 导出都在这里做）")
        outer.pack(fill="x")
        r = tk.Frame(card, bg=WHITE)
        r.pack(fill="x")
        ttk.Button(r, text="用系统查看器打开证书…",
                   command=self._open_cert_system).pack(side="left")
        ttk.Button(r, text="计算机证书 certlm.msc",
                   command=lambda: self._open_cert_store("machine")).pack(side="left", padx=(8, 0))
        ttk.Button(r, text="用户证书 certmgr.msc",
                   command=lambda: self._open_cert_store("user")).pack(side="left", padx=(6, 0))
        self._lab(card, "「用系统查看器」把 .cer/.der 交给 Windows 证书查看器（.pfx 会弹导入向导）；"
                        "两个 .msc 是系统自带证书管理器。",
                 fg=DIM, font=FONT_SM).pack(anchor="w", pady=(6, 0))

        outer2, card2 = self._card(f, "PFX：打包 / 查看管理 / 导入")
        outer2.pack(fill="x", pady=(10, 0))
        r2 = tk.Frame(card2, bg=WHITE)
        r2.pack(fill="x")
        ttk.Button(r2, text="创建 PFX…", style="Accent.TButton",
                   command=self._create_pfx_dialog).pack(side="left")
        ttk.Button(r2, text="查看 / 管理 PFX…",
                   command=self._pfx_tool_dialog).pack(side="left", padx=(8, 0))
        ttk.Button(r2, text="打开 pfx（系统默认）…",
                   command=self._open_pfx_any).pack(side="left", padx=(6, 0))
        ttk.Button(r2, text="从 PFX 导入证书 + 私钥…",
                   command=self._pfx_import).pack(side="left", padx=(6, 0))
        self._lab(card2, "创建 PFX 默认取当前链的签名证书 + 私钥；导入时会把私钥解出来存进链库。",
                  fg=DIM, font=FONT_SM).pack(anchor="w", pady=(6, 0))

        outer3, card3 = self._card(f, "当前链导出（PEM + DER 双份，直接给 Windows 或手机用）")
        outer3.pack(fill="x", pady=(10, 0))
        r3 = tk.Frame(card3, bg=WHITE)
        r3.pack(fill="x")
        ttk.Button(r3, text="导出三张证书（PEM + DER）…", style="Accent.TButton",
                   command=self._export_chain_certs).pack(side="left")
        ttk.Button(r3, text="导出私钥（PEM PKCS#8）…",
                   command=self._export_chain_key).pack(side="left", padx=(8, 0))
        ttk.Button(r3, text="打开链库目录",
                   command=self._open_chains_dir).pack(side="left", padx=(6, 0))
        self._lab(card3, "文件名形如 DOMAIN.162-1-root.pem / -root.der，HAB CA、域根、签名证书各一对。",
                  fg=DIM, font=FONT_SM).pack(anchor="w", pady=(6, 0))

    def _export_chain_certs(self):
        if self.chain is None:
            messagebox.showinfo("导出", "还没有证链，先到「① 创建证链」生成一条。")
            return
        d = filedialog.askdirectory(title="选择导出目录")
        if not d:
            return
        dom = getattr(self.chain, "dom", "chain")
        parts = (("hab", getattr(self.chain, "hab_der", None)),
                 ("root", getattr(self.chain, "root_der", None)),
                 ("leaf", getattr(self.chain, "leaf_der", None)))
        n = 0
        for tag, der in parts:
            if not der:
                continue
            base = os.path.join(d, "%s-%s" % (dom, tag))
            with open(base + ".der", "wb") as fh:
                fh.write(der)
            with open(base + ".pem", "wb") as fh:
                fh.write(fg.pem_of(der))
            n += 2
        self.log("✓ 已导出 %d 个文件到 %s" % (n, d))
        self.status.set("证书已导出：%s" % os.path.basename(d))

    def _export_chain_key(self):
        if self.chain is None:
            messagebox.showinfo("导出", "还没有证链，先到「① 创建证链」生成一条。")
            return
        p = filedialog.asksaveasfilename(title="保存私钥", defaultextension=".pem",
                                         initialfile="%s-leaf-key.pem" % getattr(self.chain, "dom", "chain"),
                                         filetypes=[("PEM 私钥", "*.pem"), ("全部", "*.*")])
        if not p:
            return
        try:
            with open(p, "wb") as fh:
                fh.write(fg._key_pem(self.chain.leaf_key))
            self.log("✓ 私钥已导出：%s" % os.path.basename(p))
        except Exception as e:
            messagebox.showerror("导出", "写私钥失败：%s" % e)

    def _open_chains_dir(self):
        store = getattr(fg, "CHAIN_STORE", None) or os.path.join(fg.BASE_DIR if hasattr(fg, "BASE_DIR") else os.getcwd(), "chains")
        os.makedirs(store, exist_ok=True)
        try:
            os.startfile(store)          # noqa: 仅 Windows
        except Exception as e:
            messagebox.showinfo("打开目录", "打开失败：%s\n路径：%s" % (e, store))

    def _split_ratio(self, pane, ratio, done_attr, tries_attr):
        if getattr(self, done_attr, False):
            return
        try:
            w = pane.winfo_width()
            if w >= int(600 * min(DPI_SCALE, 1.6)):
                target = int(w * ratio)
                cur = pane.sash_coord(0)[0]
                if abs(cur - target) > 20:
                    pane.sash_place(0, target, 0)
                else:
                    setattr(self, done_attr, True)
        except Exception:
            pass
        tries = getattr(self, tries_attr, 0) + 1
        setattr(self, tries_attr, tries)
        if not getattr(self, done_attr, False) and tries < 12:
            self.after(150, lambda: self._split_ratio(pane, ratio, done_attr, tries_attr))

    def _keys_split_even(self, ev=None):
        """证书信息 / 密钥参数两栏按窗口宽度各占一半；窗口还没稳定就过一会儿再试。"""
        if getattr(self, "_keys_split_done", False):
            return
        try:
            w = self.split_keys.winfo_width()
            if w < int(600 * min(DPI_SCALE, 1.6)):
                raise ValueError("too narrow")
            target = w // 2
            cur = self.split_keys.sash_coord(0)[0]
            if abs(cur - target) > 20:
                self.split_keys.sash_place(0, target, 0)
            else:
                self._keys_split_done = True
        except Exception:
            pass
        tries = getattr(self, "_keys_split_tries", 0) + 1
        self._keys_split_tries = tries
        if not getattr(self, "_keys_split_done", False) and tries < 12:
            self.after(150, self._keys_split_even)

    # ================================================================ Tab 7 日志
    def _tab_xfer(self):
        """⑫ 文件传输：任意文件上传/下载，通道按效率排序（FTP > HTTP-wget > telnet > USB）。"""
        f = tk.Frame(self.nb, bg=SKY_50, padx=14, pady=12)
        self.nb.add(f, text="⑫ 文件传输")
        f.columnconfigure(0, weight=3, uniform="xf")
        f.columnconfigure(1, weight=2, uniform="xf")
        f.rowconfigure(2, weight=1)

        # ---------- 连接 ----------
        outer, card = self._card(f, "一 · 连接（telnet 用于探测和分块通道，FTP 直接用地址）")
        outer.grid(row=0, column=0, sticky="nsew", pady=(0, 8))
        self.var_xf_host = tk.StringVar(value=getattr(self, "var_dev_host", tk.StringVar(value="192.168.16.2")).get())
        self.var_xf_port = tk.StringVar(value="23")
        self.var_xf_user = tk.StringVar(value="root")
        self.var_xf_pwd = tk.StringVar(value="")

        pairs = [("地址", self.var_xf_host, 18), ("端口", self.var_xf_port, 6),
                 ("用户", self.var_xf_user, 10), ("密码", self.var_xf_pwd, 10)]
        r = 0
        for i, (lab, var, w) in enumerate(pairs):
            self._lab(card, lab).grid(row=r, column=i * 2, sticky="w", padx=(0, 4), pady=3)
            ttk.Entry(card, textvariable=var, width=w).grid(row=r, column=i * 2 + 1, sticky="w",
                                                            padx=(0, 12), pady=3)
        ttk.Button(card, text="检测设备通道", style="Accent.TButton",
                   command=self._xf_detect).grid(row=r, column=8, sticky="w")

        r += 1
        self.var_xf_probe = tk.StringVar(value="尚未检测。FTP 需要设备 /etc/passwd 里有可写家目录，工具会自动处理。")
        self.lbl_xf_probe = self._lab(card, "", textvariable=self.var_xf_probe, fg=DIM, font=FONT_SM)
        self.lbl_xf_probe.configure(wraplength=self._wrap(760))
        self.lbl_xf_probe.grid(row=r, column=0, columnspan=9, sticky="w", pady=(4, 0))

        # ---------- 传输参数 ----------
        outer2, card2 = self._card(f, "二 · 传什么（上传=电脑→手机，下载=手机→电脑）")
        outer2.grid(row=1, column=0, sticky="nsew", pady=(0, 8))
        card2.columnconfigure(1, weight=1)

        r = 0
        self.var_xf_dir = tk.StringVar(value="up")
        dirbar = tk.Frame(card2, bg=WHITE)
        dirbar.grid(row=r, column=0, columnspan=3, sticky="w")
        ttk.Radiobutton(dirbar, text="上传（电脑 → 手机）", value="up",
                        variable=self.var_xf_dir).pack(side="left")
        ttk.Radiobutton(dirbar, text="下载（手机 → 电脑）", value="down",
                        variable=self.var_xf_dir).pack(side="left", padx=14)

        r += 1
        self._lab(card2, "本机文件").grid(row=r, column=0, sticky="w", pady=3)
        self.var_xf_local = tk.StringVar()
        ttk.Entry(card2, textvariable=self.var_xf_local, width=58).grid(row=r, column=1, sticky="we", padx=6)
        ttk.Button(card2, text="选择…", command=self._xf_pick_local).grid(row=r, column=2)

        r += 1
        self._lab(card2, "设备路径").grid(row=r, column=0, sticky="w", pady=3)
        self.var_xf_remote = tk.StringVar(value="/mmc/mmca1/")
        ttk.Entry(card2, textvariable=self.var_xf_remote, width=58).grid(row=r, column=1, sticky="we", padx=6)
        ttk.Button(card2, text="用右侧选中", command=self._xf_use_selected).grid(row=r, column=2)

        r += 1
        self._lab(card2, "通道").grid(row=r, column=0, sticky="w", pady=3)
        self.var_xf_method = tk.StringVar(value="auto")
        self.cmb_xf = ttk.Combobox(card2, textvariable=self.var_xf_method, state="readonly", width=26,
                                   values=("自动优选（推荐）", "FTP（最快）", "HTTP（需设备 wget）",
                                           "telnet 分块（兜底）", "USB 大容量（人工）"))
        self.cmb_xf.current(0)
        self.cmb_xf.grid(row=r, column=1, sticky="w", padx=6)
        self.cmb_xf.bind("<<ComboboxSelected>>", lambda e: self._xf_note_method())

        r += 1
        self.var_xf_verify = tk.BooleanVar(value=True)
        ttk.Checkbutton(card2, text="完成后校验（大小 + 读回逐字节比对，FTP 下几乎不额外耗时）",
                        variable=self.var_xf_verify).grid(row=r, column=0, columnspan=3, sticky="w",
                                                          pady=(4, 0))

        r += 1
        pb = ttk.Progressbar(card2, length=self._wrap(560), mode="determinate")
        pb.grid(row=r, column=0, columnspan=3, sticky="we", pady=(10, 2))
        self._xf_pb = pb

        r += 1
        lbl = self._lab(card2, "等待开始", fg=DIM, font=FONT_SM)
        lbl.grid(row=r, column=0, columnspan=3, sticky="w")
        self._xf_lbl = lbl

        r += 1
        btnbar = tk.Frame(card2, bg=WHITE)
        btnbar.grid(row=r, column=0, columnspan=3, sticky="w", pady=(8, 0))
        self.btn_xf_go = ttk.Button(btnbar, text="开始传输", style="Accent.TButton", command=self._xf_start)
        self.btn_xf_go.pack(side="left")
        ttk.Button(btnbar, text="打开本机文件夹", command=self._xf_open_local).pack(side="left", padx=8)

        # ---------- 设备目录 ----------
        outer3, card3 = self._card(f, "三 · 设备目录（双击目录进入，单击文件填入「设备路径」）")
        outer3.grid(row=0, column=1, rowspan=2, sticky="nsew", padx=(8, 0), pady=(0, 8))
        card3.rowconfigure(2, weight=1)
        card3.columnconfigure(0, weight=1)

        self.var_xf_ls = tk.StringVar(value="/mmc/mmca1")
        e = ttk.Entry(card3, textvariable=self.var_xf_ls, width=30)
        e.grid(row=0, column=0, sticky="we", pady=(0, 6))
        e.bind("<Return>", lambda ev: self._xf_refresh())
        bb = tk.Frame(card3, bg=WHITE)
        bb.grid(row=1, column=0, sticky="w", pady=(0, 6))
        ttk.Button(bb, text="刷新", command=self._xf_refresh).pack(side="left")
        ttk.Button(bb, text="上级", command=lambda: self._xf_up()).pack(side="left", padx=6)

        tvf = tk.Frame(card3, bg=WHITE)
        tvf.grid(row=2, column=0, sticky="nsew")
        tvf.rowconfigure(0, weight=1)
        tvf.columnconfigure(0, weight=1)
        self.tv_xf = ttk.Treeview(tvf, columns=("size", "kind"), show="tree headings", height=12)
        self.tv_xf.heading("#0", text="名称")
        self.tv_xf.heading("size", text="大小")
        self.tv_xf.heading("kind", text="类型")
        self.tv_xf.column("#0", width=210, anchor="w")
        self.tv_xf.column("size", width=86, anchor="e")
        self.tv_xf.column("kind", width=60, anchor="center")
        self.tv_xf.grid(row=0, column=0, sticky="nsew")
        sb = ttk.Scrollbar(tvf, orient="vertical", command=self.tv_xf.yview)
        sb.grid(row=0, column=1, sticky="ns")
        self.tv_xf.configure(yscrollcommand=sb.set)
        self.tv_xf.bind("<Double-1>", lambda ev: self._xf_tree_open(True))
        self.tv_xf.bind("<<TreeviewSelect>>", lambda ev: self._xf_tree_open(False))

        # ---------- 日志 ----------
        outer4, card4 = self._card(f, "四 · 传输日志（✓ 成功 / ✗ 失败 / 灰色为提示）")
        outer4.grid(row=2, column=0, columnspan=2, sticky="nsew")
        card4.rowconfigure(0, weight=1)
        card4.columnconfigure(0, weight=1)
        self.txt_xf = tk.Text(card4, height=8, wrap="word", bg=WHITE, relief="flat",
                              font=FONT_SM, fg="#33475b")
        self.txt_xf.grid(row=0, column=0, sticky="nsew")
        sb2 = ttk.Scrollbar(card4, orient="vertical", command=self.txt_xf.yview)
        sb2.grid(row=0, column=1, sticky="ns")
        self.txt_xf.configure(yscrollcommand=sb2.set, state="disabled")
        self.txt_xf.tag_configure("ok", foreground="#137333")
        self.txt_xf.tag_configure("bad", foreground="#c5221f")
        self.txt_xf.tag_configure("dim", foreground="#6b7a90")
        self.txt_xf.tag_configure("i", foreground="#1a73e8")

    def _xf_log(self, msg):
        self.q.put(("xflog", msg))

    def _xf_vals(self):
        return (self.var_xf_host.get().strip() or "192.168.16.2",
                int(self.var_xf_port.get().strip() or "23"),
                (self.var_xf_user.get().strip() or "root"),
                self.var_xf_pwd.get())

    def _xf_method_key(self):
        idx = self.cmb_xf.current()
        return ("auto", "ftp", "http", "telnet", "usb")[idx if 0 <= idx <= 4 else 0]

    def _xf_note_method(self):
        notes = {
            "auto": "自动优选：按实测效率挑（FTP 约 1.5 MB/s > HTTP > telnet 约 5 KB/s）",
            "ftp": "FTP 用设备自带 Pure-FTPd（端口 21），实测 1 MB 约 0.6 秒",
            "http": "HTTP 需要设备端有 wget；本机固件里没有，选了会提示不可用",
            "telnet": "telnet 分块：用 printf 八进制上传、sed -n 'l' 下载，无需任何依赖，约 5 KB/s",
            "usb": "USB 大容量是人工操作，工具只能提示：设备执行 usbswitch storage on",
        }
        self.var_xf_probe.set(notes.get(self._xf_method_key(), ""))

    def _xf_detect(self):
        host, port, user, pwd = self._xf_vals()

        def work():
            t = None
            try:
                self._xf_log("· 正在探测 %s …" % host)
                t = DevTelnet(host, port, user, pwd)
                t.login()
                res, _ = et.detect(t, host, user, pwd)
                lines = []
                for k, name, ok, note in res:
                    mark = "✓" if ok else "✗"
                    lines.append("%s %s：%s（%s）" % (mark, name, "可用" if ok else "不可用", note))
                    self._xf_log("%s %s —— %s" % (mark, name, note))
                best = et.best(res)
                self.after(0, lambda: self.var_xf_probe.set("；".join(lines)[:600]))
                self._xf_log("· 自动优选结果：%s" % best)
                self.q.put(("status", "设备通道探测完成：优选 %s" % best))
            except Exception as e:
                self._xf_log("✗ 探测失败：%s" % e)
                self.after(0, lambda: self.var_xf_probe.set("探测失败：%s" % e))
            finally:
                try:
                    if t:
                        t.close()
                except Exception:
                    pass

        import threading
        threading.Thread(target=work, daemon=True).start()

    def _xf_refresh(self):
        host, port, user, pwd = self._xf_vals()
        path = self.var_xf_ls.get().strip() or "/"

        def work():
            t = None
            try:
                t = DevTelnet(host, port, user, pwd)
                t.login()
                ok, _ = er.ftp_enable(t)
                rows = et.ls_dir(t, host, user, pwd, path, prefer="ftp" if ok else "telnet")
                self.after(0, lambda: self._xf_fill_tree(path, rows))
                self._xf_log("· 列出 %s：%d 项（%s）" % (path, len(rows), "FTP" if ok else "telnet"))
            except Exception as e:
                self._xf_log("✗ 列目录失败：%s" % e)
            finally:
                try:
                    if t:
                        t.close()
                except Exception:
                    pass

        import threading
        threading.Thread(target=work, daemon=True).start()

    def _xf_fill_tree(self, path, rows):
        try:
            for i in self.tv_xf.get_children():
                self.tv_xf.delete(i)
            rows = sorted(rows, key=lambda x: (not x[2], x[0].lower()))
            for name, size, isdir in rows:
                self.tv_xf.insert("", "end", text=name,
                                  values=(_hsize(size) if not isdir else "", "目录" if isdir else "文件"))
            self.var_xf_ls.set(path)
            self._xf_rows = rows
        except Exception:
            pass

    def _xf_up(self):
        p = self.var_xf_ls.get().strip().rstrip("/")
        if not p or p == "/":
            return
        self.var_xf_ls.set(p.rsplit("/", 1)[0] or "/")
        self._xf_refresh()

    def _xf_tree_open(self, enter):
        sel = self.tv_xf.selection()
        if not sel:
            return
        name = self.tv_xf.item(sel[0], "text")
        vals = self.tv_xf.item(sel[0], "values")
        isdir = vals and vals[1] == "目录" if vals else False
        base = self.var_xf_ls.get().strip().rstrip("/")
        full = base + "/" + name
        if isdir:
            if enter:
                self.var_xf_ls.set(full)
                self._xf_refresh()
            else:
                self.var_xf_remote.set(full + "/")
        else:
            self.var_xf_remote.set(full)
            if enter:
                self.var_xf_local.set(os.path.join(self.last_dir, name))

    def _xf_use_selected(self):
        sel = self.tv_xf.selection()
        if not sel:
            self.var_xf_probe.set("先在右侧目录里选中一个文件再点这里")
            return
        self._xf_tree_open(False)

    def _xf_pick_local(self):
        if self.var_xf_dir.get() == "up":
            p = filedialog.askopenfilename(title="选择要上传的文件", initialdir=self.last_dir)
            if p:
                self.var_xf_local.set(p)
                if not self.var_xf_remote.get().strip().rstrip("/").endswith(os.path.basename(p)):
                    base = self.var_xf_remote.get().strip().rstrip("/") or "/mmc/mmca1"
                    if "." in base.rsplit("/", 1)[-1]:
                        base = base.rsplit("/", 1)[0]
                    self.var_xf_remote.set(base + "/" + os.path.basename(p))
        else:
            p = filedialog.asksaveasfilename(title="保存到本机", initialdir=self.last_dir,
                                             initialfile=os.path.basename(self.var_xf_remote.get().strip()))
            if p:
                self.var_xf_local.set(p)

    def _xf_open_local(self):
        p = self.var_xf_local.get().strip()
        folder = p if p and os.path.isdir(p) else (os.path.dirname(p) if p else self.last_dir)
        try:
            os.startfile(folder)
        except Exception:
            pass

    def _xf_start(self):
        host, port, user, pwd = self._xf_vals()
        mode = self.var_xf_dir.get()
        local = self.var_xf_local.get().strip()
        remote = self.var_xf_remote.get().strip()
        method = self._xf_method_key()
        verify = bool(self.var_xf_verify.get())

        if mode == "up" and not os.path.isfile(local):
            messagebox.showwarning("文件传输", "先选择一个存在的本机文件")
            return
        if not remote.startswith("/"):
            messagebox.showwarning("文件传输", "设备路径要以 / 开头，例如 /mmc/mmca1/xxx.mpkg")
            return
        if mode == "down" and not local:
            self._xf_pick_local()
            local = self.var_xf_local.get().strip()
            if not local:
                return

        self.btn_xf_go.state(["disabled"])
        self._xf_pb["value"] = 0
        self._xf_lbl.configure(text="连接设备…")

        def work():
            t = None
            try:
                self._xf_log("· 开始：%s %s ⇄ %s" % ("上传" if mode == "up" else "下载",
                                                 local, remote))
                t = DevTelnet(host, port, user, pwd)
                t.login()
                use = method
                if use == "auto":
                    res, _ = et.detect(t, host, user, pwd)
                    use = et.best(res)
                    self._xf_log("· 自动选中通道：%s" % use)
                if use == "usb":
                    raise RuntimeError("USB 大容量：请在设备执行 usbswitch storage on，然后在资源管理器里拖拽")

                t0 = time.time()
                if mode == "up":
                    got, dt = et.upload("ftp" if use == "ftp" else use, t, host, user, pwd, local, remote,
                                        progress=lambda a, b: self.q.put(
                                            ("xfprog", (a, b, a / max(time.time() - t0, 0.01)))))
                    size = os.path.getsize(local)
                else:
                    got, dt = et.download("ftp" if use == "ftp" else use, t, host, user, pwd, remote, local,
                                          progress=lambda a, b: self.q.put(
                                              ("xfprog", (a, b, a / max(time.time() - t0, 0.01)))))
                    size = got

                spd = (size / max(dt, 0.001)) / 1024.0
                self._xf_log("✓ %s完成：%s，%.1f 秒，%.0f KB/s"
                             % ("上传" if mode == "up" else "下载", _hsize(size), dt, spd))
                if got != size and mode == "up":
                    self._xf_log("✗ 设备侧大小 %s ≠ 本机 %s" % (got, _hsize(size)))
                if verify:
                    if mode == "up":
                        same = True
                        if use == "ftp":
                            f = er.ftp_conn(host, user, pwd)
                            got2 = f.size(remote)
                            f.quit()
                            same = got2 == size
                        else:
                            same = got == size
                        self._xf_log("· 校验（大小）：" + ("一致" if same else "不一致"))
                    else:
                        self._xf_log("· 校验：下载 %s 字节写入 %s" % (_hsize(got), local))
                self.q.put(("status", "文件传输完成：%s" % os.path.basename(remote)))
                self.after(0, lambda: messagebox.showinfo(
                    "传输完成", "%s\n\n%s" % ("已上传到 " + remote if mode == "up" else "已保存到 " + local,
                                            _hsize(size))))
            except Exception as e:
                self._xf_log("✗ 传输失败：%s" % e)
                self.after(0, lambda: messagebox.showwarning("传输失败", str(e)))
            finally:
                try:
                    if t:
                        t.close()
                except Exception:
                    pass
                self.after(0, lambda: self.btn_xf_go.state(["!disabled"]))

        import threading
        threading.Thread(target=work, daemon=True).start()

    def _tab_log(self):
        f = tk.Frame(self.nb, bg=SKY_50, padx=14, pady=12)
        self.nb.add(f, text="⑬ 日志")
        wrap = tk.Frame(f, bg=SKY_50)
        wrap.pack(fill="both", expand=True)
        self.txt_log = self._frame_text(wrap, height=12)
        self.txt_log.configure(bg="#0b3b57", fg="#e0f2fe", insertbackground=WHITE,
                              highlightbackground=SKY_700)
        self.txt_log.tag_configure("flt", background="#f59e0b", foreground="#111827")
        self.txt_log.bind("<Double-Button-1>", self._log_copy_line)

        btns = tk.Frame(f, bg=SKY_50)
        btns.pack(fill="x", pady=8)
        ttk.Button(btns, text="复制日志", command=self._copy_log).pack(side="left")
        self._lab(btns, "过滤", fg=DIM, bg=SKY_50, font=FONT_SM).pack(side="left", padx=(12, 4))
        self.var_log_filter = tk.StringVar()
        ttk.Entry(btns, textvariable=self.var_log_filter, width=26).pack(side="left")
        ttk.Button(btns, text="应用", command=self._apply_log_filter).pack(side="left", padx=(4, 2))
        ttk.Button(btns, text="显示全部", command=lambda: (self.var_log_filter.set(""), self._apply_log_filter())).pack(side="left")
        ttk.Button(btns, text="导出日志…", command=self._export_log).pack(side="left", padx=8)
        ttk.Button(btns, text="清空", command=self._clear_log).pack(side="left")

        legend = tk.Frame(f, bg=SKY_50)
        legend.pack(fill="x", pady=(0, 6))
        self._lab(legend, "颜色：", fg=DIM).pack(side="left")
        for txt, col in (("通过 / 成功", "#15803d"), ("失败 / 错误", "#b91c1c"),
                         ("注意 / 待处理", "#b45309"), ("段头", "#0369a1"),
                         ("参数与哈希", "#6d28d9"), ("细节 / 缩进", "#64748b")):
            tk.Label(legend, text="■ " + txt, bg=SKY_50, fg=col, font=FONT_SM).pack(side="left", padx=(6, 0))
        legend_note = self._lab(legend, "（深底亮色；白底结果框自动换深色版同样六色）", fg=DIM)
        legend_note.pack(side="left", padx=(10, 0))

        note = (
            "机制备忘（实测结论）\n"
            "1) 本版固件 flex 0xA2 = 0：AM_QtPackageManager::install 读到 0 就直接返回成功，验签整段不执行——只装自制包不需要证书。\n"
            "2) 要让开启验签的机器通过：改只读分区的 _certmgt_domain.txt（mapDeviceDomain 唯一加载的信任源，type 0）。\n"
            "3) HMAC 保护的是可写区 <EZX_LOCAL_APP_WRITE_PATH>/cmsec/.policy/._policy.txt，与出厂域表无关；"
            "出厂态该文件不存在 → isDeviceDomainChanged 返回 1 → initiate 早退 return 0，HMAC 不执行。\n"
            "4) verifyPath：域根必须非自签（iss≠sub），否则返回 1 换根；链尾 leaf 由域根公钥验通即返回 0。\n"
            "5) CG37 是独立只读镜像，落地需重打包 CG37.smg 刷入，或在可写文件系统上 remount。\n"
            "6) 官方 leaf 有效期为 2005-12-14 → 2020-12-14；设备时钟晚于它必须选「延长」。\n"
            "7) 两张内置官方证书：固件域根 943 B（自签？否，由 HAB CA 162 签发）、应用签名证书 1029 B（由域根签发）。"
        )
        tk.Label(f, text=note, bg=SKY_50, fg="#334155", justify="left",
                 font=FONT_SM, anchor="w").pack(anchor="w", pady=(4, 0))

    # ================================================================ 日志 / 队列
    # ---------------------------------------------------------------- 着色
    # 每一类日志用固定颜色：成功=绿、失败=红、提醒=琥珀、段头=天蓝加粗、
    # 参数/哈希=紫、缩进细节=灰蓝、正文=正文色。深底（日志页、密文页）与
    # 浅底（各结果框）各用一套色值，保证两边都看得清。
    _BAD_W = ("失败", "不一致", "不通过", "不匹配", "错误", "无效", "已失效", "异常",
              "缺 ", "缺少", "未找到", "不是", "FAIL", "ERROR", "False", "✗", "×",
              "不可用", "拒绝", "越界", "验不过", "不是标准")
    _WARN_W = ("注意", "警告", "提示", "待", "未签名", "建议", "可空", "仅",
               "已过", "过期", "将到期", "即将", "仍", "尚未", "未选", "留空", "先")
    _OK_W = ("通过", "一致", "有效", "成功", "匹配", "Verified OK", "OK", "True", "✓",
             "完成", "已保存", "已写入", "已生成", "命中", "自洽")
    _KEY_W = ("SHA1", "SHA-1", "SHA256", "N =", "E =", "P =", "Q =", "D =", "序列号",
              "偏移", "DigestInfo", "Base64", "指纹", "模数", "公钥", "私钥", "证书 SHA1")

    def _line_tag(self, line: str) -> str:
        s = line.strip()
        if not s:
            return ""
        # 1) 段头：整行分隔线、以【开头的标题、"—— xx ——"、表头
        if s.startswith(("==", "---", "###", "#")) or (s.startswith("——") and s.endswith("——")) \
                or s.endswith("==") or s.startswith("【") and s.endswith("】"):
            return "hd"
        # 2) 明确的对错标记优先于关键词
        if s.startswith(("✓", "[OK]", "[PASS]", "OK ", "成功")) or s in ("OK", "True"):
            return "ok"
        if s.startswith(("✗", "×", "[FAIL]", "[ERR]", "FAIL", "ERROR")):
            return "bad"
        # 3) 关键词
        if any(w in s for w in self._BAD_W):
            return "bad"
        if any(w in s for w in self._WARN_W):
            return "warn"
        if any(w in s for w in self._OK_W):
            return "ok"
        # 4) 参数、哈希、偏移这类技术细节
        if any(w in s for w in self._KEY_W):
            return "key"
        # 5) 未着色：缩进行当细节，其余按正文
        return "" if not line.startswith((" ", "\t")) else "dim"

    def _tag_setup(self, box):
        """按控件底色选色板：深底用亮色，浅底用深色。"""
        dark = False
        try:
            bg = str(box.cget("bg")).lstrip("#")
            if len(bg) == 6:
                r, g, b = int(bg[0:2], 16), int(bg[2:4], 16), int(bg[4:6], 16)
                dark = (0.299 * r + 0.587 * g + 0.114 * b) < 110
        except Exception:
            dark = False
        if dark:
            pal = {"ok": "#4ade80", "bad": "#fca5a5", "warn": "#fbbf24",
                   "hd": "#7dd3fc", "key": "#c4b5fd", "dim": "#94a3b8"}
        else:
            pal = {"ok": "#15803d", "bad": "#b91c1c", "warn": "#b45309",
                   "hd": "#0369a1", "key": "#6d28d9", "dim": "#64748b"}
        for tag, color in pal.items():
            try:
                box.tag_configure(tag, foreground=color)
            except Exception:
                pass
        try:
            box.tag_configure("hd", font=(MONO[0], MONO[1], "bold"))
        except Exception:
            pass

    def _text_colored(self, box, text):
        """把文本按行着色：通过=绿、失败=红、提醒=琥珀、段头=天蓝、参数=紫。"""
        self._tag_setup(box)
        box.configure(state="normal")
        box.delete("1.0", "end")
        for ln in text.splitlines(True):
            box.insert("end", ln, self._line_tag(ln))
        box.see("1.0")

    def _fill_text(self, box, text, readonly=True):
        """把一段文本写进结果框并按行上色（成功绿 / 失败红 / 提醒琥珀 / 段头天蓝 / 参数紫）。"""
        self._text_colored(box, text)
        if readonly:
            box.configure(state="disabled")
        return box

    def _hist_add(self, kind, **kv):
        """签名/推送历史：一行一条 JSON，方便事后审计与导出。"""
        try:
            rec = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "kind": kind}
            rec.update({k: v for k, v in kv.items() if v is not None})
            with open(self._hist_path(), "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except Exception:
            pass

    def _hist_path(self):
        return os.path.join(exe_dir(), "history.jsonl")

    def log(self, msg: str):
        self._tag_setup(self.txt_log)
        self.txt_log.configure(state="normal")
        plog = getattr(self, "txt_plog", None)
        if plog is not None:
            try:
                self._tag_setup(plog)
                plog.configure(state="normal")
            except Exception:
                plog = None
        buf = getattr(self, "_log_buf", None)
        if buf is None:
            buf = self._log_buf = []
        flt = ""
        try:
            flt = self.var_log_filter.get().strip().lower() if hasattr(self, "var_log_filter") else ""
        except Exception:
            flt = ""
        for ln in msg.rstrip().splitlines() or [""]:
            buf.append(ln)
            if len(buf) > 3000:
                del buf[:1000]
            if flt and flt not in ln.lower():
                continue
            tag = self._line_tag(ln)
            self.txt_log.insert("end", ln + "\n", tag)
            if plog is not None:
                plog.insert("end", ln + "\n", tag)
        self.txt_log.see("end")
        self.txt_log.configure(state="disabled")
        if plog is not None:
            plog.see("end")
            plog.configure(state="disabled")

        # 会话日志落盘：崩了也能事后看
        try:
            lg = getattr(self, "_session_log", None)
            if lg is None:
                ld = os.path.join(exe_dir(), "logs")
                os.makedirs(ld, exist_ok=True)
                try:
                    olds = sorted(f for f in os.listdir(ld)
                                  if f.startswith("会话_") and f.endswith(".log"))
                    for f in olds[:-30]:
                        os.remove(os.path.join(ld, f))
                except Exception:
                    pass
                lg = self._session_log = os.path.join(
                    ld, "会话_%s.log" % time.strftime("%Y%m%d_%H%M%S"))
            with open(lg, "a", encoding="utf-8") as fh:
                fh.write(msg.rstrip() + "\n")
        except Exception:
            pass

    def _log_copy_line(self, ev=None):
        try:
            ln = self.txt_log.get("insert linestart", "insert lineend")
            if ln.strip():
                self.clipboard_clear()
                self.clipboard_append(ln)
                self.status.set("已复制该行日志（%d 字）" % len(ln))
        except Exception:
            pass

    def _apply_log_filter(self):
        key = self.var_log_filter.get().strip().lower()
        buf = getattr(self, "_log_buf", None) or []
        box = getattr(self, "txt_log", None)
        if box is None:
            return
        box.configure(state="normal")
        box.delete("1.0", "end")
        shown = 0
        for ln in buf:
            if key and key not in ln.lower():
                continue
            box.insert("end", ln + "\n", self._line_tag(ln))
            if key:
                low = ln.lower()
                st = 0
                while True:
                    i = low.find(key, st)
                    if i < 0:
                        break
                    box.tag_add("flt", "end-1c linestart+%dc" % i,
                                "end-1c linestart+%dc" % (i + len(key)))
                    st = i + len(key)
            shown += 1
        box.configure(state="disabled")
        plog = getattr(self, "txt_plog", None)
        if plog is not None:
            try:
                plog.configure(state="normal")
                plog.delete("1.0", "end")
                for ln in buf[-400:]:
                    if key and key not in ln.lower():
                        continue
                    plog.insert("end", ln + "\n", self._line_tag(ln))
                plog.see("end")
                plog.configure(state="disabled")
            except Exception:
                pass
        if key:
            self.status.set("日志过滤：%d / %d 行含「%s」（已隐藏 %d 行）"
                            % (shown, len(buf), key, len(buf) - shown))
        else:
            self.status.set("日志：%d 行" % len(buf))

    def _clear_log(self):
        self._log_buf = []
        for name in ("txt_log", "txt_plog"):
            box = getattr(self, name, None)
            if box is None:
                continue
            try:
                box.configure(state="normal")
                box.delete("1.0", "end")
                box.configure(state="disabled")
            except Exception:
                pass

    def _poll(self):
        # 配置文件热更新：每 2 秒看一眼修改时间，变了就重读并套用（不用重启）
        try:
            now = time.time()
            if now >= self._ext_next:
                self._ext_next = now + 2
                m = ext_cfg_mtime()
                if m and m != self._ext_mtime and self.ext_cfg.get("hot_reload", True):
                    self._ext_mtime = m
                    self._reload_ext_cfg(True)
        except Exception:
            pass
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "drop":
                    self._dispatch_drop(payload)
                    continue
                if kind == "prog":
                    cur, total, name = payload
                    try:
                        self.pb_sign["maximum"] = max(1, total)
                        self.pb_sign["value"] = cur
                    except Exception:
                        pass
                    if total:
                        self.status.set("重签中：%d / %d  %s" % (cur + 1, total, name))
                    continue
                if kind == "xflog":
                    tb = getattr(self, "txt_xf", None)
                    if tb is not None and tb.winfo_exists():
                        tag = "i"
                        low = payload
                        if low.startswith("✓") or "一致" in low or "成功" in low:
                            tag = "ok"
                        elif low.startswith("✗") or "失败" in low or "不可用" in low:
                            tag = "bad"
                        elif low.startswith("·") or "提示" in low:
                            tag = "dim"
                        tb.configure(state="normal")
                        tb.insert("end", payload + "\n", tag)
                        tb.see("end")
                        tb.configure(state="disabled")
                    continue
                if kind == "xfprog":
                    done, total, spd = payload
                    pb = getattr(self, "_xf_pb", None)
                    lb = getattr(self, "_xf_lbl", None)
                    try:
                        if pb is not None and pb.winfo_exists():
                            pb["maximum"] = max(1, total)
                            pb["value"] = min(done, total)
                        if lb is not None and lb.winfo_exists():
                            left = (total - done) / max(spd, 0.001)
                            lb.configure(text="%.1f%%（%s / %s）  %.1f KB/s  剩余约 %d 秒"
                                             % (done * 100.0 / max(total, 1), _hsize(done),
                                                _hsize(total), spd / 1024.0, int(left)))
                    except Exception:
                        pass
                    continue
                if kind == "pushprog":
                    done, total, spd = payload
                    pb = getattr(self, "_push_pb", None)
                    lb = getattr(self, "_push_lbl", None)
                    try:
                        if pb is not None and pb.winfo_exists():
                            pb["maximum"] = max(1, total)
                            pb["value"] = min(done, total)
                        if lb is not None and lb.winfo_exists():
                            left = (total - done) / max(spd, 0.001)
                            lb.configure(text="%.1f%%（%d/%d B）  %.1f KB/s  剩余约 %d 秒"
                                             % (done * 100.0 / max(total, 1), done, total,
                                                spd / 1024.0, int(left)))
                    except Exception:
                        pass
                    continue
                if kind == "log":
                    self.log(payload)
                elif kind == "status":
                    self.status.set(payload)
                    if hasattr(self, "var_pol_state"):
                        self.var_pol_state.set(payload)
                        col = DIM
                        if "效验通过" in payload or "成功" in payload:
                            col = OKC
                        if "未通过" in payload or "出错" in payload or "连不上" in payload:
                            col = BAD
                        self.lbl_pol_state.configure(fg=col)
                elif kind == "done":
                    self.progress.stop()
                    self.progress.pack_forget()
                elif kind == "chain":
                    self._after_chain(payload)
                elif kind == "custom":
                    self.custom = payload
                elif kind == "clone":
                    self.clone_result = payload
                elif kind == "text":
                    box, txt = payload
                    if box in (getattr(self, "txt_sign", None), getattr(self, "txt_chain", None),
                               getattr(self, "txt_custom", None), getattr(self, "txt_clone", None)):
                        self._text_colored(box, txt)
                    else:
                        box.configure(state="normal")
                        box.delete("1.0", "end")
                        box.insert("1.0", txt)
                elif kind == "compare":
                    self._refresh_compare()
                elif kind == "ndt":
                    self._nd_state(payload, "ok" if payload.startswith(("已签名", "已重制")) else "bad")
                elif kind == "ndpaths":
                    self._nd_paths_dialog(payload)
                elif kind == "ndread":
                    path, txt = payload
                    self._nd_fill_from_text(path, txt)
                elif kind == "regbak":
                    names, D = payload
                    if not names:
                        self.log("设备上没有 .bak 备份（还没推送过，或备份被删了）")
                        self.status.set("没有可回滚的备份")
                        break
                    w = CenterToplevel(self)
                    w.title("回滚设备注册文件 · 选一个备份")
                    w.geometry(geo_px(760, 460))
                    w.configure(bg=SKY_100)
                    self._lab(w, "设备 %s 下的备份（按时间倒序，越靠下越新）" % D,
                              fg=SKY_900, bg=SKY_100, font=FONT_H2).pack(anchor="w", padx=12, pady=(10, 4))
                    body = tk.Frame(w, bg=SKY_100)
                    body.pack(fill="both", expand=True, padx=12)
                    lb = tk.Listbox(body, font=MONO, bg=WHITE, fg=INK, bd=0,
                                    highlightthickness=1, highlightbackground=LINE)
                    ys = ttk.Scrollbar(body, orient="vertical", command=lb.yview)
                    lb.configure(yscrollcommand=ys.set)
                    ys.pack(side="right", fill="y")
                    lb.pack(side="left", fill="both", expand=True)
                    for n in names:
                        lb.insert("end", os.path.basename(n))
                    bar = tk.Frame(w, bg=SKY_100)
                    bar.pack(fill="x", padx=12, pady=10)

                    def do():
                        sel = lb.curselection()
                        if not sel:
                            return
                        self._reg_do_rollback(names[sel[0]], D)
                        w.destroy()

                    ttk.Button(bar, text="还原这个备份", style="Accent.TButton",
                               command=do).pack(side="right")
                    ttk.Button(bar, text="取消", command=w.destroy).pack(side="right", padx=8)
                    lb.bind("<Double-Button-1>", lambda e: do())
                    center_window(w)
                elif kind == "batch":
                    rows, n_ok, n_bad, d = payload
                    head = ["批量校验：%d 个文件，通过 %d，未通过 %d" % (len(rows), n_ok, n_bad), ""]
                    body = []
                    for name, res, why in rows:
                        body.append("%s %s%s" % ("✓" if res == "通过" else "✗", name,
                                                 "" if res == "通过" else "  ← " + why))
                    txt = "\n".join(head + body)
                    if hasattr(self, "txt_verify"):
                        self._text_colored(self.txt_verify, txt)
                    # 顺手写一份 CSV，方便留档 / 用表格软件看
                    try:
                        import csv as _csv
                        cp = os.path.join(d, "batch_verify.csv")
                        with open(cp, "w", encoding="utf-8-sig", newline="") as fh:
                            w = _csv.writer(fh)
                            w.writerow(["文件", "结果", "原因"])
                            for row in rows:
                                w.writerow(row)
                        self.log("批量校验报告已保存：%s" % cp)
                    except Exception as e:
                        self.log("批量校验 CSV 写入失败：%s" % e)
                elif kind == "policy":
                    box = self.txt_policy
                    box.configure(state="normal")
                    box.delete("1.0", "end")
                    box.insert("1.0", payload)
                    box.see("1.0")
        except queue.Empty:
            pass
        except Exception:
            try:
                self.log("ERROR（界面更新）:\n" + traceback.format_exc())
            except Exception:
                pass
        self.after(120, self._poll)

    def _run(self, fn):
        self.progress.pack(side="right", padx=12, pady=8)
        self.progress.start(12)
        self.status.set("处理中…")

        def worker():
            try:
                fn()
            except Exception:
                self.q.put(("log", "ERROR:\n" + traceback.format_exc()))
                self.q.put(("status", "出错"))
            finally:
                self.q.put(("done", None))

        threading.Thread(target=worker, daemon=True).start()

    # ================================================================ 动作：生成
    def _pick_out(self):
        d = filedialog.askdirectory(initialdir=self.var_out.get() or self.last_dir)
        if d:
            self.var_out.set(d)

    def _gen_chain(self):
        dom = (self.var_dom.get() or "").strip()
        if not dom.isdigit():
            messagebox.showwarning("域号", "域号必须是数字，例如 162。")
            return
        try:
            serial = int((self.var_serial.get() or "06A5"), 16)
        except ValueError:
            messagebox.showwarning("序列号", "序列号需为十六进制，例如 06A5。")
            return
        if serial < 0 or serial > 0x7FFFFFFF:
            messagebox.showwarning("序列号", "序列号需在 0 – 7FFFFFFF 之间。")
            return
        outdir = self.var_out.get().strip() or self.last_dir
        try:
            os.makedirs(outdir, exist_ok=True)
            if not os.access(outdir, os.W_OK):
                raise PermissionError
        except Exception:
            messagebox.showwarning("输出目录", "输出目录不可写：%s" % outdir)
            return
        bits = int(self.var_bits.get())
        extend = self.var_valid.get() == "extend"
        official_ski = self.var_official_ski.get()

        # 已有同参数的链就不重算：加载备份即可（想强制重生成，取消上面的勾选）
        if getattr(self, "var_reuse", None) is not None and self.var_reuse.get():
            hit = fg.find_chain(dom, bits, serial, extend, official_ski)
            if hit:
                self.log("检测到同参数的链已存在：%s，直接加载（不重新生成）" % hit["name"])
                self._load_chain_dir(hit["dir"])
                return
        if getattr(self, "var_reuse", None) is not None and self.var_reuse.get():
            # 输出目录里已有同一套证书（用户自己导出的），也直接复用
            for tag in ("DOMAIN_%s-1" % dom, "Signing_Key_%s-1-1" % dom):
                kp = os.path.join(outdir, "keys", tag + ".key.pem")
                dp = os.path.join(outdir, "certs", tag + ".der")
                if not (os.path.isfile(kp) and os.path.isfile(dp)):
                    break
            else:
                try:
                    ch = fg.chain_from_dir(outdir, dom)
                    self.log("输出目录里已有同一套证书，直接加载：%s" % outdir)
                    self._after_chain((ch, ch.verify_structure(), fg.chain_paths(ch)), store_dir=outdir)
                    return
                except Exception as e:
                    self.log("复用输出目录里的证书失败，改为重新生成：%s" % e)

        def work():
            self.q.put(("log", "生成中：域 %s，RSA %d 位，序列号 %X…" % (dom, bits, serial)))
            ski = None
            if official_ski:
                tpl = x509.load_der_x509_certificate(fg.official_root_der())
                ski = tpl.extensions.get_extension_for_oid(
                    x509.ObjectIdentifier(fg.OID_SKI)).value.digest
                self.q.put(("log", "沿用官方 SKI：%s" % ski.hex().upper()))
            ch = fg.Chain(dom, bits=bits, serial_seed=serial, extend_validity=extend,
                          use_official_ski=official_ski, official_root_ski=ski).generate()
            msgs = ch.verify_structure()
            paths = ch.dump(outdir)
            for m in msgs:
                self.q.put(("log", m))
            self.q.put(("log", "输出目录：%s" % outdir))
            self.q.put(("chain", (ch, msgs, paths)))

        self._run(work)

    def _after_chain(self, payload, store_dir=None):
        ch, msgs, paths = payload
        self.chain = ch
        self.chain_dir = os.path.abspath(store_dir) if store_dir else ""
        self.paths = paths
        try:
            bf = fg.cert_brief(ch.root_der or ch.leaf_der)
            self._set_active_badge("当前证书链：%s ｜ 域 %s ｜ 根 SHA1 %s ｜ 有效期至 %s ｜ 其余链仅作备份"
                                   % (self._chain_tag(store_dir), ch.dom, bf["sha1"],
                                      bf["na"].strftime("%Y-%m-%d")))
            self.log("【当前使用证书链】%s（域 %s，根 SHA1 %s…）；其余链仅作备份，不影响本程序。"
                     % (self._chain_tag(store_dir), ch.dom, bf["sha1"][:10]))
        except Exception:
            pass
        try:
            self._policy_autofill()
        except Exception:
            pass
        self.tree.delete(*self.tree.get_children())
        rows = [("HAB CA %s" % ch.dom, getattr(ch, "hab_der", None)),
                ("DOMAIN.%s-1" % ch.dom, getattr(ch, "root_der", None)),
                ("Signing Key %s-1-1" % ch.dom, ch.leaf_der)]
        for label, der in rows:
            if der is None:
                self.tree.insert("", "end", values=(label, "（没有这张证书）", "-", "-", "-", "-"))
                continue
            d = fg.cert_detail(der)
            skis = []
            for e in d["exts"]:
                if e["name"] in ("SubjectKeyIdentifier", "AuthorityKeyIdentifier"):
                    skis.append(e["text"][:40] + ("…" if len(e["text"]) > 40 else ""))
            self.tree.insert("", "end", values=(
                label, d["subject"], "%X" % d["serial"],
                "%s → %s" % (d["not_before"].strftime("%Y-%m-%d"), d["not_after"].strftime("%Y-%m-%d")),
                " / ".join(skis), d["der_len"]))
        self._fill_text(self.txt_chain, "\n".join(msgs) +
                        "\n\n策略条目：\n" + (paths.get("policy_entry") or
                        "（这条链没有域根，生成不了策略条目；签名仍可用）") +
                        "\n键值长度：EzXApp-Certificate-1-1 = %d 字符，签名 = 344 字符（2048 位）"
                        % len(paths["desktop_keys"]["EzXApp-Certificate-1-1"]))
        self.var_leaf.set(paths["Signing_Key_%s-1-1" % ch.dom]["pem"])
        self.var_key.set(paths["Signing_Key_%s-1-1" % ch.dom]["key"])
        if store_dir:
            self.status.set("已加载：DOMAIN.%s-1" % ch.dom)
        else:
            self.status.set("已生成：DOMAIN.%s-1" % ch.dom)
            self.log("已生成证书链并写入 %s" % self.var_out.get())
        in_store = str(getattr(ch, "store_dir", "")).startswith(fg.CHAIN_STORE)
        if not in_store:
            try:
                meta = fg.save_chain(ch)
                self.chain_dir = os.path.abspath(meta["dir"])
                self._save_last_chain(meta["dir"])
                self.log("已备份这条链到 %s（下次启动或再点生成会直接加载）" % meta["dir"])
            except Exception as e:
                self.log("备份失败（不影响使用）：%s" % e)
        self._refresh_store_list()
        self._refresh_compare()
        self._show_key(silent=True)

    def _set_active_badge(self, label=None):
        """全程序唯一的「当前在用链」指示：顶部绿色徽标 + 状态栏文字。"""
        if not hasattr(self, "lbl_active"):
            return
        if not label:
            self.lbl_active.configure(text="当前证书链：未加载", bg="#475569")
            if hasattr(self, "bar_active"):
                self.bar_active.configure(bg="#475569")
            self.chain_name = ""
            return
        self.lbl_active.configure(text=label, bg="#047857")
        if hasattr(self, "bar_active"):
            self.bar_active.configure(bg="#047857")
        self.chain_name = label

    @staticmethod
    def _chain_tag(store_dir, fallback="新生成"):
        if not store_dir:
            return fallback
        return os.path.basename(os.path.normpath(store_dir)) or fallback

    def _refresh_store_list(self):
        """把备份仓库里的链列进下拉（新的在前）。"""
        if not hasattr(self, "cb_store"):
            return
        lst = fg.list_chains()
        self._store_map = {}
        labels = []
        cur = os.path.abspath(getattr(self, "chain_dir", "") or "")
        for m in lst:
            active = os.path.abspath(m.get("dir", "")) == cur and cur
            tag = "● 在用" if active else "○ 备份"
            label = "%s  %s  leaf %s" % (tag, m.get("name", "?"), (m.get("leaf_sha1") or "")[:8])
            self._store_map[label] = m
            labels.append(label)
        self.cb_store.configure(values=labels)
        if labels and not self.var_store_pick.get():
            self.var_store_pick.set(labels[0])

    def _picked_meta(self):
        label = self.var_store_pick.get()
        return label, getattr(self, "_store_map", {}).get(label)

    @staticmethod
    def _write_meta(d, **kv):
        import json as _j
        p = os.path.join(d, "meta.json")
        try:
            with open(p, encoding="utf-8") as fh:
                meta = _j.load(fh)
        except Exception:
            meta = {}
        meta.update(kv)
        with open(p, "w", encoding="utf-8") as fh:
            _j.dump(meta, fh, ensure_ascii=False, indent=2)
        return meta

    def _chain_rename(self):
        from tkinter import simpledialog
        _lbl, m = self._picked_meta()
        if not m:
            messagebox.showinfo("重命名", "先在「备份」下拉里选一条链。")
            return
        new = simpledialog.askstring("重命名链", "新的显示名：", initialvalue=m.get("name", ""),
                                     parent=self)
        if not new:
            return
        self._write_meta(m["dir"], name=new.strip())
        self._refresh_store_list()
        self.log("链已重命名：%s → %s" % (m.get("name"), new.strip()))

    def _chain_note(self):
        from tkinter import simpledialog
        _lbl, m = self._picked_meta()
        if not m:
            messagebox.showinfo("备注", "先在「备份」下拉里选一条链。")
            return
        new = simpledialog.askstring("链备注", "给这条链写一句备注（用在哪台机 / 什么用途）：",
                                     initialvalue=m.get("note", ""), parent=self)
        if new is None:
            return
        self._write_meta(m["dir"], note=new.strip())
        self._refresh_store_list()
        self.log("链备注已保存：%s" % new.strip())

    def _chain_delete(self):
        _lbl, m = self._picked_meta()
        if not m:
            messagebox.showinfo("删除", "先在「备份」下拉里选一条链。")
            return
        if os.path.abspath(m["dir"]) == os.path.abspath(getattr(self, "chain_dir", "") or ""):
            messagebox.showwarning("删除", "这条链正在用，先切到别的链再删。")
            return
        if not messagebox.askyesno("删除链", "把「%s」移到回收目录？\n%s\n（不会彻底删除，可在 _trash 里找回）"
                                   % (m.get("name"), m["dir"])):
            return
        try:
            trash = os.path.join(fg.CHAIN_STORE, "_trash")
            os.makedirs(trash, exist_ok=True)
            dst = os.path.join(trash, os.path.basename(m["dir"]) + "." +
                               time.strftime("%Y%m%d_%H%M%S"))
            shutil.move(m["dir"], dst)
            self.log("链已移入回收目录：%s" % dst)
            self.status.set("链已删除（可回收）")
            self._refresh_store_list()
        except Exception as e:
            messagebox.showwarning("删除", "失败：%s" % e)

    def _load_picked_chain(self):
        m = getattr(self, "_store_map", {}).get(self.var_store_pick.get())
        if not m:
            messagebox.showinfo("提示", "备份列表里还没有链，先生成一条。")
            return
        try:
            self._load_chain_dir(m["dir"])
            self.status.set("已加载备份：%s" % m.get("name"))
        except Exception as e:
            messagebox.showwarning("加载失败", str(e))

    def _backup_chain(self):
        if self.chain is None:
            messagebox.showinfo("提示", "还没有链可备份，先生成。")
            return
        try:
            meta = fg.save_chain(self.chain)
        except Exception as e:
            messagebox.showwarning("备份失败", str(e))
            return
        self._save_last_chain(meta["dir"])
        self._refresh_store_list()
        self.log("已备份到 %s" % meta["dir"])
        self.status.set("已备份：%s" % meta["name"])

    def _export_chain_zip(self):
        """把当前链整个目录（证书 / 私钥 / 元数据 / 策略条目）打成一个 zip。"""
        if self.chain is None or not getattr(self, "chain_dir", ""):
            messagebox.showinfo("提示", "当前链还没有备份目录，先点「备份当前链」。")
            return
        base = os.path.basename(os.path.normpath(self.chain_dir)) or "chain"
        out = filedialog.asksaveasfilename(defaultextension=".zip", initialfile=base + ".zip",
                                           filetypes=[("zip", "*.zip")])
        if not out:
            return
        import zipfile
        with_key = messagebox.askyesno(
            "打包内容", "要不要把私钥（keys/）一起打进 zip？\n\n"
                       "自己要留档/换电脑恢复 → 选「是」；\n"
                       "给别人、只让对方验签 → 选「否」（只含证书 + 策略 + 说明）。")
        try:
            with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
                for root, _dirs, files in os.walk(self.chain_dir):
                    if (not with_key) and os.path.basename(root).lower() == "keys":
                        continue
                    for fn in files:
                        full = os.path.join(root, fn)
                        arc = os.path.relpath(full, self.chain_dir)
                        z.write(full, os.path.join(base, arc))
                pol = fg.policy_text(self.chain.dom, self.chain.root_der) if self.chain.root_der else ""
                if pol:
                    if os.path.join(base, "policy", "_certmgt_domain.txt").replace("\\", "/") not in z.namelist():
                     z.writestr(os.path.join(base, "policy", "_certmgt_domain.txt"),
                               pol.replace("\n", "\r\n").encode("utf-8"))
                readme = ("摩托罗拉E6证书管理工具 · 证书链导出\n"
                          "包含私钥：%s\n"
                          "链 ID：%s\n域号：%s\n根 SHA1：%s\n签发证书：%s\n\n"
                          "导入方法：工具 ① 页「从 zip 导入链…」选择本压缩包即可。\n"
                          "注意：%s\n"
                          % ("是" if with_key else "否（只含证书，不能用来签名）",
                             base, self.chain.dom,
                             fg.cert_brief(self.chain.root_der or self.chain.leaf_der)["sha1"],
                             fg.cert_brief(self.chain.leaf_der)["subject"],
                             "keys/ 里是明文私钥，别外传。" if with_key else "包里没有私钥，不能直接用来签名。"))
                if os.path.join(base, "说明.txt").replace("\\", "/") not in z.namelist():
                    z.writestr(os.path.join(base, "说明.txt"), readme)
            self.log("✓ 已打包整链：%s（%.1f KB）" % (out, os.path.getsize(out) / 1024.0))
            self.status.set("链已打包")
        except Exception as e:
            messagebox.showwarning("打包", "失败：%s" % e)

    def _import_chain_zip(self, preset=None):
        """从导出的 zip 恢复一条链到备份仓库并载入。"""
        p = preset or filedialog.askopenfilename(title="选择链 zip", filetypes=[("zip", "*.zip"), ("all", "*.*")])
        if not p:
            return
        import zipfile
        try:
            with zipfile.ZipFile(p) as z:
                tops = {n.split("/")[0] for n in z.namelist() if "/" in n}
                if len(tops) != 1:
                    messagebox.showwarning("导入", "这个压缩包里应该只有一个顶层目录（链目录）。")
                    return
                base = tops.pop()
                dest = os.path.join(fg.CHAIN_STORE, base)
                if os.path.isdir(dest):
                    if not messagebox.askyesno("已存在", "备份仓库里已有同名链 %s，覆盖吗？" % base):
                        return
                    shutil.rmtree(dest, ignore_errors=True)
                os.makedirs(dest, exist_ok=True)
                for n in z.namelist():
                    rel = n[len(base) + 1:]
                    if not rel or n.endswith("/"):
                        continue
                    full = os.path.join(dest, rel.replace("/", os.sep))
                    os.makedirs(os.path.dirname(full), exist_ok=True)
                    with open(full, "wb") as fh:
                        fh.write(z.read(n))
            # 找到 DOMAIN.<域>-1 证书，载入这条链
            dom = None
            for fn in os.listdir(os.path.join(dest, "certs")) if os.path.isdir(os.path.join(dest, "certs")) else []:
                if fn.startswith("DOMAIN_"):
                    dom = fn[len("DOMAIN_"):].split("-")[0]
                    break
            if not dom:
                messagebox.showwarning("导入", "压缩包里没找到 DOMAIN_*.cer，无法识别域号。")
                return
            self._refresh_store_list()
            self._load_chain_dir(dest)
            self.log("✓ 已从 %s 导入链 %s（域 %s）" % (os.path.basename(p), base, dom))
            self.status.set("已导入链：%s" % base)
        except Exception as e:
            messagebox.showwarning("导入", "失败：%s" % e)

    def _open_store(self):
        d = fg.CHAIN_STORE
        os.makedirs(d, exist_ok=True)
        webbrowser.open("file://" + os.path.abspath(d).replace("\\", "/"))

    def _export_policy(self):
        if not self.chain:
            messagebox.showinfo("提示", "先生成证书链。")
            return
        src = None
        p = self.var_policy_src.get().strip()
        if p and os.path.isfile(p):
            src = open(p, encoding="utf-8", errors="replace").read()
        if self.chain.root_der is None:
            messagebox.showwarning("策略", "这条链没有域根，生成不了策略条目。先导入或生成带域根的链。")
            return
        text = fg.policy_text(self.chain.dom, self.chain.root_der, src)
        out = os.path.join(self.var_out.get().strip() or self.last_dir, "policy", "_certmgt_domain.txt")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "w", encoding="utf-8", newline="\r\n") as f:
            f.write(text)
        self.txt_policy.configure(state="normal")
        self.txt_policy.delete("1.0", "end")
        self.txt_policy.insert("1.0", text)
        self.nb.select(6)
        self.log("策略文件已导出：%s" % out)

    def _open_out(self):
        d = self.var_out.get().strip() or self.last_dir
        if os.path.isdir(d):
            webbrowser.open("file://" + os.path.abspath(d).replace("\\", "/"))
        else:
            messagebox.showinfo("提示", "输出目录还不存在：%s" % d)

    # ================================================================ 官方样板
    def _cert_text(self, der: bytes, title: str) -> str:
        d = fg.cert_detail(der)
        L = []
        L.append("【%s】" % title)
        L.append("DER 长度      : %d B" % d["der_len"])
        L.append("SHA1 指纹     : %s" % d["sha1"])
        L.append("SHA256 指纹   : %s" % d["sha256"])
        L.append("自签(iss=sub) : %s" % ("是" if d["self_signed"] else "否"))
        L.append("")
        L.append("Subject       : %s" % d["subject"])
        L.append("Issuer        : %s" % d["issuer"])
        L.append("序列号        : %X（十进制 %d）" % (d["serial"], d["serial"]))
        L.append("有效期        : %s → %s (UTC)" % (d["not_before"].strftime("%Y-%m-%d %H:%M:%S"),
                                                  d["not_after"].strftime("%Y-%m-%d %H:%M:%S")))
        L.append("签名算法      : %s" % d["sig_alg"])
        L.append("")
        L.append("—— Subject / Issuer 逐属性（含 ASN.1 字符串类型）——")
        for tag, oid, nm, val, st in d["name_attrs"]:
            L.append("  [%s] %s (%s) = %s  <%s>" % (tag, nm, oid, val, st))
        L.append("")
        if d["pub"]:
            L.append("—— 公钥 ——")
            L.append("算法          : %s  %d 位" % (d["pub"]["alg"], d["pub"]["bits"]))
            L.append("E (指数)      : %d（0x%X）" % (d["pub"]["e"], d["pub"]["e"]))
            L.append("N (模数)      : %d 字节 / %d 位" % ((d["pub"]["n"].bit_length() + 7) // 8, d["pub"]["n"].bit_length()))
            L.append(fg.hex_block(d["pub"]["n"], indent="  "))
        L.append("")
        L.append("—— 扩展（按证书内出现顺序）——")
        for i, e in enumerate(d["exts"], 1):
            L.append("  [%d] %s  (%s)%s" % (i, e["name"], e["oid"], "  critical" if e["critical"] else ""))
            L.append("      值: %s" % (e["text"] or "(未解析)"))
            L.append("      DER: %s" % (e["der"] if len(e["der"]) <= 96 else e["der"][:96] + "…"))
        L.append("")
        L.append("—— DER (Base64，单行，可直接填 policy / desktop) ——")
        b64 = base64.b64encode(der).decode()
        L.append(b64)
        return "\n".join(L)

    def _show_official(self):
        which = self.var_off.get()
        if which == "root":
            der, title = fg.official_root_der(), "官方固件域根 DOMAIN.162-1"
        else:
            der, title = fg.official_leaf_der(), "官方应用签名证书 Signing Key 162-1-1"
        self._fill_text(self.txt_off, self._cert_text(der, title))

    # ================================================================ 证书 / 密钥 / 密文 查看器
    def _entry_text(self, e):
        kind = e["kind"]
        if kind == "cert":
            txt = self._cert_text(e["der"], e["name"])
        elif kind == "key":
            txt = self._key_params_text(e["key"], extra_head="【私钥 / 密钥对象 %s】" % e["name"],
                                        radix="十六进制 + 十进制")
        elif kind == "text":
            txt = e["text"]
        else:  # sig：一段 RSA 密文的完整解剖
            rep = e["rep"]
            b64 = base64.b64encode(e["sig"]).decode()
            L = ["【EzXApp-Exec-RSA-SHA1 密文解剖】",
                 "Base64 长度   : %d 字符" % len(b64),
                 "解码后        : %d 字节（= RSA %d 位块，2048 位即 256 B）"
                 % (rep["sig_len"], rep["block_len"] * 8),
                 "",
                 "—— 密文（Base64，就是 .desktop 里那一行）——", b64,
                 "",
                 "—— 公钥解密后的填充块（m = s^e mod n），PKCS#1 v1.5 ——"]
            blk = rep["block"]
            for i in range(0, len(blk), 32):
                L.append("  %04X  %s" % (i, " ".join("%02X" % b for b in blk[i:i + 32])))
            L += ["",
                  "开头 00 01           : %s" % ("是，块类型 1（签名）" if rep["pad_ok"] else "否"),
                  "分隔符 00 位置       : %d" % (blk.find(b"\x00", 2) if b"\x00" in blk[2:] else -1),
                  "DigestInfo 起点      : %s" % (("偏移 %d" % rep["digest_info_at"])
                                                 if rep["digest_info_at"] >= 0 else "未找到"),
                  "DigestInfo 内容      : 30 21 30 09 06 05 2B 0E 03 02 1A 05 00 04 14"
                  "（SHA1 = 1.3.14.3.2.26）",
                  "",
                  "—— 解出来的 SHA1 ——",
                  "签名内 SHA1          : %s" % rep["embedded_hash"].hex().upper(),
                  "文件实算 SHA1        : %s" % rep["file_hash"].hex().upper(),
                  "两者一致（老工具判据）: %s" % ("是" if rep["raw_match"] else "否"),
                  "标准 RSA 验签         : %s %s" % ("通过" if rep["standard_ok"] else "失败",
                                                 rep["standard_err"] and "（%s）" % rep["standard_err"]),
                  "",
                  "文件大小            : %d B" % rep["file_len"]]
            txt = "\n".join(L)
            if e.get("extra"):
                txt = e["extra"] + "\n\n" + txt
            return txt
        if e.get("extra"):
            txt = e["extra"] + "\n\n" + txt
        return txt

    def _viewer_window(self, title, entries, note=""):
        """通用查看器：左边条目，右边把证书 / 私钥 / 密文展开成可读报告。"""
        if not entries:
            messagebox.showinfo("查看", "没有可看的对象。")
            return
        w = CenterToplevel(self)
        w.title(title)
        w.geometry(geo_px(1080, 830))
        w.configure(bg=SKY_100)
        try:
            w.iconbitmap(default="")
        except Exception:
            pass

        hd = tk.Frame(w, bg=SKY_700, padx=14, pady=10)
        hd.pack(fill="x")
        self._lab(hd, title, fg=WHITE, bg=SKY_700, font=FONT_H2).pack(anchor="w")
        if note:
            self._lab(hd, note, fg=SKY_100, bg=SKY_700, font=FONT_SM,
                      wraplength=self._wrap(1000)).pack(anchor="w")

        body = tk.PanedWindow(w, orient="horizontal", bg=SKY_100, sashwidth=6, bd=0)
        body.pack(fill="both", expand=True, padx=10, pady=10)

        left = tk.Frame(body, bg=WHITE)
        lb = tk.Listbox(left, font=FONT, bg=WHITE, fg=INK, activestyle="none",
                        selectbackground=SKY_500, selectforeground=WHITE,
                        highlightthickness=1, highlightbackground=LINE, bd=0)
        lb.pack(fill="both", expand=True, padx=2, pady=2)
        for e in entries:
            lb.insert("end", "  " + e["name"])
        body.add(left, minsize=320)

        right = tk.Frame(body, bg=WHITE)
        txt = tk.Text(right, wrap="none", font=MONO, bg="#0b3b57", fg="#e0f2fe",
                      insertbackground=WHITE, highlightthickness=0, bd=0, padx=10, pady=8)
        ys = ttk.Scrollbar(right, orient="vertical", command=txt.yview)
        xs = ttk.Scrollbar(right, orient="horizontal", command=txt.xview)
        txt.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        ys.pack(side="right", fill="y")
        xs.pack(side="bottom", fill="x")
        txt.pack(fill="both", expand=True)
        body.add(right, minsize=560)

        state = {"last": ""}

        def show(_evt=None):
            sel = lb.curselection()
            i = sel[0] if sel else 0
            e = entries[i]
            text = self._entry_text(e)
            state["last"] = text
            txt.configure(state="normal")
            txt.delete("1.0", "end")
            txt.insert("1.0", text)

        lb.bind("<<ListboxSelect>>", show)

        bar = tk.Frame(w, bg=SKY_50, padx=12, pady=8)
        bar.pack(fill="x")

        def copy_all():
            self.clipboard_clear()
            self.clipboard_append(state["last"] or txt.get("1.0", "end"))
            messagebox.showinfo("复制", "当前这份详情已复制到剪贴板。", parent=w)

        def save_as():
            sel = lb.curselection()
            i = sel[0] if sel else 0
            base = entries[i]["name"].replace(" ", "_").replace("/", "_")
            p = filedialog.asksaveasfilename(parent=w, defaultextension=".txt",
                                            initialfile=base + ".txt",
                                            filetypes=[("文本", "*.txt"), ("全部", "*.*")])
            if not p:
                return
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(state["last"] or txt.get("1.0", "end"))
            messagebox.showinfo("保存", "已写入：\n%s" % p, parent=w)

        ttk.Button(bar, text="关闭", command=w.destroy).pack(side="right")
        ttk.Button(bar, text="另存为…", command=save_as).pack(side="right", padx=8)
        ttk.Button(bar, text="复制全文", style="Accent.TButton",
                   command=copy_all).pack(side="right")
        self._lab(bar, "换条目即刷新；N/E/P/Q/D 双进制显示。",
                  fg=DIM, bg=SKY_50, font=FONT_SM).pack(side="left", padx=8)

        lb.selection_set(0)
        show()

    def _tab_cipher(self):
        f = tk.Frame(self.nb, bg=SKY_50, padx=12, pady=10)
        self.nb.add(f, text="⑥ 密文解析")

        outer, card = self._card(f, "输入：一段 EzXApp-Exec-RSA-SHA1 密文 + 一张证书", pad=10)
        outer.pack(fill="x")
        self.cipher_t_cipher = None

        r = 0
        self._lab(card, "密文（Base64）").grid(row=r, column=0, sticky="nw", pady=(2, 4))
        t_cipher = tk.Text(card, height=3, font=MONO, bg=SKY_50, fg=INK, wrap="char",
                           highlightthickness=1, highlightbackground=LINE, bd=0)
        t_cipher.grid(row=r, column=1, columnspan=3, sticky="we", padx=8, pady=(2, 4))
        card.columnconfigure(1, weight=1)

        r += 1
        cb1 = tk.Frame(card, bg=WHITE)
        cb1.grid(row=r, column=1, columnspan=3, sticky="w", padx=8)
        ttk.Button(cb1, text="从 .desktop 取…",
                   command=lambda: self._cipher_fill(t_cipher, None, None, "desktop")).pack(side="left")
        ttk.Button(cb1, text="从 mpkg 取…",
                   command=lambda: self._cipher_fill(t_cipher, None, None, "mpkg")).pack(side="left", padx=6)
        ttk.Button(cb1, text="从文件读（.desktop/.txt/.mpkg）…",
                   command=self._cipher_read_any).pack(side="left", padx=6)
        ttk.Button(cb1, text="清空", command=lambda: t_cipher.delete("1.0", "end")).pack(side="left")

        r += 1
        self._lab(card, "证书").grid(row=r, column=0, sticky="nw", pady=(8, 4))
        t_cert = tk.Text(card, height=3, font=MONO, bg=SKY_50, fg=INK, wrap="char",
                         highlightthickness=1, highlightbackground=LINE, bd=0)
        t_cert.grid(row=r, column=1, columnspan=3, sticky="we", padx=8, pady=(8, 4))

        r += 1
        cb2 = tk.Frame(card, bg=WHITE)
        cb2.grid(row=r, column=1, columnspan=3, sticky="w", padx=8)
        ttk.Button(cb2, text="从文件读…", command=lambda: self._cipher_pick_cert(t_cert)).pack(side="left")
        ttk.Button(cb2, text="用当前链的签名证书",
                   command=lambda: self._cipher_use_chain(t_cert)).pack(side="left", padx=6)
        ttk.Button(cb2, text="用官方签名证书",
                   command=lambda: self._cipher_use_official(t_cert)).pack(side="left")
        ttk.Button(cb2, text="清空", command=lambda: t_cert.delete("1.0", "end")).pack(side="left", padx=6)

        r += 1
        self._lab(card, "原程序（可选）").grid(row=r, column=0, sticky="w", pady=(8, 0))
        self.var_cipher_exe = tk.StringVar()
        ttk.Entry(card, textvariable=self.var_cipher_exe, width=70).grid(
            row=r, column=1, columnspan=2, sticky="we", padx=8, pady=(8, 0))
        cb3 = tk.Frame(card, bg=WHITE)
        cb3.grid(row=r, column=3, sticky="w", pady=(8, 0))
        ttk.Button(cb3, text="选择文件…", command=self._cipher_pick_exe).pack(side="left")
        ttk.Button(cb3, text="从 mpkg 里的 Exec 取",
                   command=self._cipher_exe_from_mpkg).pack(side="left", padx=6)

        r += 1
        bar = tk.Frame(card, bg=WHITE)
        bar.grid(row=r, column=0, columnspan=4, sticky="w", pady=(10, 0))
        ttk.Button(bar, text="解析密文", style="Accent.TButton",
                   command=self._cipher_parse).pack(side="left")
        ttk.Button(bar, text="复制结果", command=self._cipher_copy).pack(side="left", padx=8)
        ttk.Button(bar, text="另存为…", command=self._cipher_save).pack(side="left")
        self._lab(bar, "判据：块头 00 01 · DigestInfo@221（2048 位）· 块尾 20 B = Exec 的 SHA1。",
                  fg=DIM, bg=WHITE, font=FONT_SM).pack(side="left", padx=10)

        out = tk.Frame(f, bg=SKY_50)
        out.pack(fill="both", expand=True, pady=(10, 0))
        self.txt_cipher = tk.Text(out, wrap="none", font=MONO, bg="#0b3b57", fg="#e0f2fe",
                                  bd=0, padx=10, pady=8)
        ys = ttk.Scrollbar(out, orient="vertical", command=self.txt_cipher.yview)
        xs = ttk.Scrollbar(out, orient="horizontal", command=self.txt_cipher.xview)
        self.txt_cipher.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        ys.pack(side="right", fill="y")
        xs.pack(side="bottom", fill="x")
        self.txt_cipher.pack(fill="both", expand=True)
        self.txt_cipher.insert("1.0", "粘贴密文与证书后点「解析密文」。\n"
                                      "有原程序就看得到 SHA1 比对；没有就只解结构。")

        self.cipher_t_cipher = t_cipher
        self.cipher_t_cert = t_cert
        self._cipher_last = ""

    def _cipher_parse(self):
        """解析当前页上的密文：给原程序就做完整验签，不给只解结构。"""
        t_cipher, t_cert = self.cipher_t_cipher, self.cipher_t_cert
        sig_b64 = "".join(t_cipher.get("1.0", "end").split())
        cert_txt = t_cert.get("1.0", "end").strip()
        if not sig_b64:
            messagebox.showinfo("解析", "先填密文。")
            return
        try:
            sig = base64.b64decode(sig_b64)
        except Exception as e:
            messagebox.showwarning("解析", "密文不是合法 Base64：%s" % e)
            return
        cert_der = None
        if cert_txt:
            body = "".join([ln for ln in cert_txt.splitlines()
                            if not ln.startswith("-----")]).strip()
            try:
                cert_der = base64.b64decode(body)
            except Exception:
                try:
                    cert_der = fg.load_cert_any(cert_txt)
                except Exception:
                    cert_der = None
        if cert_der is None:
            messagebox.showinfo("解析", "证书这栏没给可用的 DER / Base64。")
            return
        exe_p = self.var_cipher_exe.get().strip()
        data = None
        if exe_p and os.path.isfile(exe_p):
            data = open(exe_p, "rb").read()

        try:
            if data is not None:
                rep = fg.signature_report(cert_der, sig, data, label=os.path.basename(exe_p))
                text = self._entry_text({"kind": "sig", "name": "手工解析", "sig": sig, "rep": rep})
                block = rep["block"]
            else:
                info = fg.cert_brief(cert_der)
                block = fg.rsa_public_block(info["pub"], sig)
                bits = info["pub"].key_size
                b64 = base64.b64encode(sig).decode()
                L = ["【密文解析（未给原程序，只解结构）】",
                     "Base64 长度 : %d 字符" % len(b64),
                     "解码后      : %d 字节" % len(sig),
                     "RSA 位数    : %d（模数 %d B）" % (bits, (bits + 7) // 8),
                     "",
                     "—— 密文（Base64）——", b64,
                     "",
                     "—— 公钥解密后的填充块 ——"]
                for i in range(0, len(block), 32):
                    L.append("  %04X  %s" % (i, " ".join("%02X" % b for b in block[i:i + 32])))
                di = block.find(fg.DIGESTINFO_SHA1)
                ok = block[:2] == b"\x00\x01" and b"\x00" in block[2:]
                L += ["",
                      "块类型 00 01 : %s" % ("签名（PKCS#1 v1.5 type 1）" if ok else "不是标准签名块"),
                      "DigestInfo   : %s" % (("偏移 %d" % di) if di >= 0 else "未找到"),
                      "签名内 SHA1  : %s" % block[-20:].hex().upper()]
                text = "\n".join(L)
        except Exception as e:
            messagebox.showwarning("解析", "解不开：%s" % e)
            return

        layout = self._cipher_layout(block)
        text += "\n\n" + "\n".join(layout)
        self._cipher_last = text
        self._fill_text(self.txt_cipher, text, readonly=False)
        self.log(self._cipher_verify_log(sig, rep if data is not None else None,
                                         cert_der, block, os.path.basename(exe_p) if exe_p else ""))
        for line in layout:
            self.log(line)

    def _cipher_verify_log(self, sig, rep, cert_der, block, exe_name):
        """密文解析的详细校验日志：分段、逐项打勾，供 ⑫ 日志页按颜色区分。"""
        c = fg.cert_brief(cert_der)
        di = block.find(fg.DIGESTINFO_SHA1)
        zero_at = block[2:].find(b"\x00") + 2 if b"\x00" in block[2:] else -1
        ff_len = (zero_at - 2) if zero_at > 0 else 0
        head_ok = block[:2] == b"\x00\x01"
        L = ["—— 密文解析 · 校验日志 ——",
             "密文      : Base64 %d 字符 → %d 字节（%d 位密钥的块长 %d B）"
             % (len(base64.b64encode(sig)), len(sig), c["pub"].key_size, len(block)),
             "证书      : %s" % c["subject"],
             "签发者    : %s" % c["issuer"],
             "证书序列  : 0x%04X    有效期 %s → %s"
             % (c["serial"], c["nb"].strftime("%Y-%m-%d"), c["na"].strftime("%Y-%m-%d")),
             "证书 SHA1 : %s" % c["sha1"],
             "",
             "— 第一步：公钥运算 s^e mod n —",
             "得到填充块: %d B = %d 位（e=65537）" % (len(block), len(block) * 8),
             "块头两字节: %s  %s" % (" ".join("%02X" % b for b in block[:2]),
                                   "✓ 00 01 —— 标准签名块" if head_ok else "✗ 不是 00 01，可能换过证书"),
             "FF 填充   : %d B（偏移 2..%d）" % (ff_len, max(2, zero_at - 1)),
             "分隔符 00 : %s" % ("✓ 偏移 %d" % zero_at if zero_at > 0 else "✗ 没找到"),
             "DigestInfo: %s" % ("✓ SHA1 OID 头在偏移 %d（15 B）" % di if di >= 0
                                 else "✗ 没找到 SHA1 的 DigestInfo 头"),
             "块尾 20 B : %s" % block[-20:].hex().upper(),
             ""]
        if rep is not None:
            same = rep["raw_match"]
            L += ["— 第二步：与 %s 的 SHA1 比对 —" % (exe_name or "原程序"),
                  "文件长度  : %d B" % rep["file_len"],
                  "文件 SHA1 : %s" % rep["file_hash"].hex().upper(),
                  "老工具判据（块尾 20 B == 文件 SHA1）: %s"
                  % ("✓ Verified OK" if same else "✗ Verification Failure（文件被改过或证书不配套）"),
                  "严格 PKCS#1 v1.5 验签: %s"
                  % ("✓ OK" if rep["standard_ok"] else "✗ FAIL（%s）" % rep["standard_err"]),
                  ""]
            ok_all = same and rep["standard_ok"]
            L.append("结论      : %s" % ("✓ 两条目有效 —— 证书与密文对得上当前 Exec，可直接使用"
                                        if ok_all else "✗ 不匹配 —— Exec 变了或用错了证书，需要重签"))
            k = fg.known_app(rep["embedded_hash"].hex().upper())
            L.append("官方样本  : %s" % ("✓ 与官方「%s」(%s) 的 SHA1 一致" % (k["name"], k["exec"])
                                        if k else "在官方五样本表里没有对应项（自制包正常）"))
        else:
            L += ["— 第二步：未给原程序，只解结构 —",
                  "结构判定  : %s" % ("✓ 块结构合法（00 01 + FF + 00 + DigestInfo）"
                                    if head_ok and di >= 0 and zero_at > 0
                                    else "✗ 块结构异常，见上面各项"),
                  "提示      : 想验证“这段密文是不是当前 Exec 的签名”，把原程序填上再解析一次"]
        return "\n".join(L)

    def _cipher_layout(self, block):
        """把这 N 字节逐段讲清楚：每段偏移/长度/含义，以及数字之间的对应关系。"""
        n = len(block)
        bits = n * 8
        di = block.find(fg.DIGESTINFO_SHA1)
        zero_at = block[2:].find(b"\x00") + 2 if b"\x00" in block[2:] else -1
        ff_len = (zero_at - 2) if zero_at > 0 else 0
        h = block[-20:].hex().upper()
        known = fg.known_app(h)
        ok = block[:2] == b"\x00\x01"

        seg = lambda a, b: "%s .. %s" % (("%4d" % a), ("%4d" % b))
        L = ["—— 这 %d 字节是什么 ——" % n,
             "它不是“加密过的文件”，而是“可执行文件”的 RSA 签名块（PKCS#1 v1.5，块类型 1）：",
             "  [字节]           长度   内容      含义",
             "  [" + seg(0, 0) + "]     1 B   00        块首，固定为 0",
             "  [" + seg(1, 1) + "]     1 B   01        块类型 1 = 签名块（加密块会是 02）",
             "  [" + seg(2, zero_at) + "]  %3d B   FF…FF     填充，用来把整块凑满 %d B" % (ff_len, n) if zero_at > 0 else
             "  [   2 ..   2]     0 B   （无 FF 填充）",
             "  [" + seg(zero_at, zero_at) + "]     1 B   00        填充结束分隔符" if zero_at > 0 else "",
             "  [" + seg(di, di + 14) + "]    15 B   %s" % (" ".join("%02X" % b for b in block[di:di + 15])
                                                          if di >= 0 else "（未找到 DigestInfo 头）"),
             "                                        DigestInfo 头 = SHA1 的 OID(1.3.14.3.2.26) + 05 00 + 04 14",
             "  [" + seg(di + 15, n - 1) + "]    20 B   %s" % h,
             "                                        真正的 SHA1 —— 可执行文件的摘要",
             "  合计 %d B = %d 位模数长度，所以 %d 位下 DigestInfo 永远落在偏移 %d（%d+15+20=%d）。"
             % (n, bits, bits, di, di, di + 35),
             "",
             "—— 数字是怎么对应上的 ——",
             "1. 生成：h = SHA1(Exec 可执行文件) → DigestInfo = 头(15 B) ‖ h(20 B)",
             "        → EM = 00 01 ‖ FF…FF ‖ 00 ‖ DigestInfo，补齐到 %d B" % n,
             "        → s = EM^d mod n（用 EzXApp-Certificate-1-1 对应私钥）→ Base64(s) 写进 EzXApp-Exec-RSA-SHA1=",
             "2. 验证：取证书公钥 → EM' = s^e mod n（e=65537，公钥指数）",
             "        → 检查前两字节 %s、第 %d 字节为 00、偏移 %d 是 SHA1 的 DigestInfo 头"
             % ("00 01（符合）" if ok else "不是 00 01", zero_at, di),
             "        → 取块尾 20 字节 %s，与现算 SHA1(Exec) 比对，相等才放行" % h,
             "3. 这段密文末尾 20 字节 %s %s。" %
             (h, ("与官方样本「%s」的 SHA1 完全一致（签的就是它本体）" % known["name"]) if known
              else "在官方五样本表里没有对应项"),
             "4. 证书与密文必须成对：换 leaf 就要用新私钥重算，否则公钥解出来的头两字节不是 00 01；",
             "   文件任何一字节改动，SHA1 就变，第 3 步的比对立刻失败——这正是防篡改的全部机制。"]
        return L

    def _cipher_copy(self):
        txt = self._cipher_last or self.txt_cipher.get("1.0", "end")
        self.clipboard_clear()
        self.clipboard_append(txt)
        messagebox.showinfo("复制", "解析结果已复制到剪贴板。")

    def _cipher_save(self):
        txt = self._cipher_last or self.txt_cipher.get("1.0", "end")
        p = filedialog.asksaveasfilename(defaultextension=".txt", initialfile="密文解析.txt",
                                         initialdir=self.var_out.get().strip() or None,
                                         filetypes=[("文本", "*.txt"), ("全部", "*.*")])
        if not p:
            return
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(txt)
        messagebox.showinfo("保存", "已写入：\n%s" % p)

    def _cipher_dialog(self):
        """兼容旧入口：切到 ⑫ 页。"""
        self.nb.select(7)
        self.log("已切到 ⑫ 密文解析页")

    def _cipher_exe_from_mpkg(self):
        """从 mpkg 里挑一个可执行文件当「原程序」。"""
        p = filedialog.askopenfilename(title="选择 mpkg",
                                       filetypes=[("mpkg", "*.mpkg *.tar.gz"), ("全部", "*.*")])
        if not p:
            return
        try:
            datas = fg._mpkg_members(p)
            desk = fg.find_desktop(datas)
            exe = fg.find_exec(datas, desk, fg.desktop_exec_name(datas[desk].decode("utf-8", "replace")) or "") \
                if desk else None
            if not exe:
                messagebox.showinfo("读取", "这个包里找不到 Exec 指向的文件。")
                return
            tmp = os.path.join(tempfile.gettempdir(), "e6_exe_" + os.path.basename(exe))
            with open(tmp, "wb") as fh:
                fh.write(datas[exe])
            self.var_cipher_exe.set(tmp)
            self.log("密文解析：已从包内取出 %s（%d B）" % (exe, len(datas[exe])))
        except Exception as e:
            messagebox.showwarning("读取", str(e))

    def _cipher_fill(self, t_cipher, _a, _b, kind):
        p = filedialog.askopenfilename(
            title="选中 %s" % ("mpkg" if kind == "mpkg" else ".desktop"),
            filetypes=[("mpkg", "*.mpkg *.tar.gz"), ("desktop", "*.desktop"), ("全部", "*.*")]
            if kind == "mpkg" else [("desktop", "*.desktop"), ("全部", "*.*")])
        if not p:
            return
        try:
            if kind == "mpkg":
                datas = fg._mpkg_members(p)
                desk = fg.find_desktop(datas)
                if not desk:
                    messagebox.showinfo("读取", "包里没有签名过的 .desktop。")
                    return
                text = datas[desk].decode("utf-8", "replace")
            else:
                text = open(p, encoding="utf-8", errors="replace").read()
            keys = fg.parse_desktop(text)
            sig = keys.get("EzXApp-Exec-RSA-SHA1")
            if not sig:
                messagebox.showinfo("读取", "这份文件里没有 EzXApp-Exec-RSA-SHA1。")
                return
            t_cipher.configure(state="normal")
            t_cipher.delete("1.0", "end")
            t_cipher.insert("1.0", sig)
        except Exception as e:
            messagebox.showwarning("读取", str(e))

    def _desktop_text_from(self, p):
        """读 .desktop 正文；如果是 mpkg 就取包里的那份。"""
        if p.lower().endswith((".mpkg", ".tar.gz", ".tgz")):
            datas = fg._mpkg_members(p)
            desk = fg.find_desktop(datas)
            if not desk:
                raise ValueError("包里没有签名过的 .desktop")
            return datas[desk].decode("utf-8", "replace")
        return open(p, encoding="utf-8", errors="replace").read()

    def _cert_from_any(self, p):
        """证书文件直接用；.desktop / mpkg 取 EzXApp-Certificate-1-1。"""
        if p.lower().endswith((".desktop", ".mpkg", ".tar.gz", ".tgz")):
            text = self._desktop_text_from(p)
            keys = fg.parse_desktop(text)
            b64 = keys.get("EzXApp-Certificate-1-1")
            if not b64:
                raise ValueError("这份文件里没有 EzXApp-Certificate-1-1")
            return base64.b64decode("".join(b64.split()))
        return fg.load_cert_any(p)

    def _cipher_read_any(self):
        """一次把密文 + 证书（+ 同目录下的 Exec）都填好：支持 .desktop / .txt / .mpkg。"""
        p = filedialog.askopenfilename(
            title="从文件读：.desktop / .txt / .mpkg",
            filetypes=[("desktop / mpkg / 文本", "*.desktop *.mpkg *.tar.gz *.txt"),
                       ("全部", "*.*")])
        if not p:
            return
        try:
            keys = {}
            if p.lower().endswith((".desktop", ".mpkg", ".tar.gz", ".tgz")):
                text = self._desktop_text_from(p)
                keys = fg.parse_desktop(text)
                sig = keys.get("EzXApp-Exec-RSA-SHA1")
                cert_b64 = keys.get("EzXApp-Certificate-1-1")
                exe_name = fg.desktop_exec_name(text) or ""
            else:
                # 文本：整段当密文；同时容忍“键=值”格式
                text = open(p, encoding="utf-8", errors="replace").read()
                keys = fg.parse_desktop(text) if "EzXApp-" in text else {}
                sig = keys.get("EzXApp-Exec-RSA-SHA1") or "".join(text.split())
                cert_b64 = keys.get("EzXApp-Certificate-1-1")
                exe_name = ""
            if not sig:
                messagebox.showinfo("读取", "文件里没有可用的密文。")
                return
            self.cipher_t_cipher.configure(state="normal")
            self.cipher_t_cipher.delete("1.0", "end")
            self.cipher_t_cipher.insert("1.0", sig)
            if cert_b64:
                self._cipher_set_cert(self.cipher_t_cert,
                                      base64.b64decode("".join(cert_b64.split())),
                                      os.path.basename(p))
            # 同目录下若有 Exec 指向的文件，顺手填进“原程序”，这样点解析就是完整验签
            if exe_name:
                cand = os.path.join(os.path.dirname(p), os.path.basename(exe_name))
                if os.path.isfile(cand):
                    self.var_cipher_exe.set(cand)
                    self.log("从文件读：已自动带上原程序 %s" % os.path.basename(cand))
            self.log("从文件读：%s（密文 %d 字符%s）"
                     % (os.path.basename(p), len("".join(sig.split())),
                        "，证书已填" if cert_b64 else "，文件里没有证书"))
            self.status.set("已从 %s 读入" % os.path.basename(p))
        except Exception as e:
            messagebox.showwarning("读取", "读不了：%s" % e)

    def _cipher_pick_cert(self, t_cert):
        p = filedialog.askopenfilename(
            title="选择证书，或一个签过名的 .desktop / mpkg（自动取其中的证书）",
            filetypes=[("证书", "*.cer *.crt *.pem *.der"),
                       ("desktop / mpkg", "*.desktop *.mpkg *.tar.gz"), ("全部", "*.*")])
        if not p:
            return
        try:
            der = self._cert_from_any(p)
            b64 = base64.b64encode(der).decode()
            t_cert.configure(state="normal")
            t_cert.delete("1.0", "end")
            t_cert.insert("1.0", "-----BEGIN CERTIFICATE-----\n")
            for i in range(0, len(b64), 64):
                t_cert.insert("end", b64[i:i + 64] + "\n")
            t_cert.insert("end", "-----END CERTIFICATE-----")
        except Exception as e:
            messagebox.showwarning("证书", str(e))

    def _cipher_use_chain(self, t_cert):
        if self.chain is None:
            messagebox.showinfo("证书", "还没生成链。")
            return
        self._cipher_set_cert(t_cert, self.chain.leaf_der, "当前链的签名证书")

    def _cipher_use_official(self, t_cert):
        self._cipher_set_cert(t_cert, fg.official_leaf_der(), "官方 Signing Key 162-1-1")

    def _cipher_set_cert(self, t_cert, der, label):
        b64 = base64.b64encode(der).decode()
        t_cert.configure(state="normal")
        t_cert.delete("1.0", "end")
        t_cert.insert("1.0", "-----BEGIN CERTIFICATE-----\n")
        for i in range(0, len(b64), 64):
            t_cert.insert("end", b64[i:i + 64] + "\n")
        t_cert.insert("end", "-----END CERTIFICATE-----")
        self.log("密文解析：已填入证书（%s，%d B）" % (label, len(der)))

    def _cipher_pick_exe(self, var_exe=None):
        p = filedialog.askopenfilename(title="选择原程序（可执行文件）")
        if p:
            (var_exe or self.var_cipher_exe).set(p)

    def _view_chain_files(self):
        """查看本次（或上次）生成的三张证书与三把私钥。"""
        ch = self.chain
        entries = []
        if ch is not None:
            dom = ch.dom
            entries.append({"name": "HAB CA %s（离线根，签发域根）" % dom, "kind": "cert",
                            "der": ch.hab_der,
                            "extra": "这一张不进包、不进策略，只在设备信任库里当“发行者”存在；"
                                     "它的私钥留在本机，用来让域根不成自签。"})
            entries.append({"name": "DOMAIN.%s-1（域根，写进 _certmgt_domain.txt）" % dom, "kind": "cert",
                            "der": ch.root_der,
                            "extra": "这张的 Base64 就是策略条目 rootcert: 后面的那一串。"})
            entries.append({"name": "Signing Key %s-1-1（签名证书，填进 desktop）" % dom, "kind": "cert",
                            "der": ch.leaf_der,
                            "extra": "这张的 Base64 就是 EzXApp-Certificate-1-1= 后面的那一串。"})
            for nm, k in (("HAB CA 私钥", ch.hab_key), ("域根私钥", ch.root_key),
                          ("签名证书私钥", ch.leaf_key)):
                entries.append({"name": nm + "（N/E/P/Q/D 全参数）", "kind": "key", "key": k})
        d = self.var_out.get().strip()
        if d and os.path.isdir(d):
            for root_, _, files in os.walk(d):
                for fn in sorted(files):
                    if fn.endswith((".cer", ".der", ".key.pem")):
                        entries.append({"name": "磁盘：" + os.path.relpath(os.path.join(root_, fn), d),
                                        "kind": "text",
                                        "text": "文件：%s\n大小：%d B\n\n用 ⑥ 页「文件…」可以载入后逐字段看。"
                                                % (os.path.join(root_, fn), os.path.getsize(os.path.join(root_, fn)))})
        if not entries:
            messagebox.showinfo("查看", "还没生成链，也没有已导出的文件。先点「生成证书链」。")
            return
        self._viewer_window("生成的证书与私钥", entries,
                            note="三张证书按 HAB CA → 域根 → 签名证书的顺序排列；每张都能看到 Subject/Issuer、"
                                 "扩展、公钥 N 与 E，以及可以直接填进策略 / desktop 的 Base64。")

    def _view_embedded_cert(self):
        """查看 mpkg 或 .desktop 里自带的那张证书，以及那段签名密文的解剖。"""
        p = ""
        for name in ("var_vmpkg", "var_vfile", "var_input"):
            if hasattr(self, name):
                v = getattr(self, name).get().strip()
                if v and os.path.isfile(v):
                    p = v
                    break
        if not p:
            p = filedialog.askopenfilename(title="选择 mpkg 或 .desktop",
                                           filetypes=[("mpkg / desktop", "*.mpkg *.tar.gz *.desktop"),
                                                      ("全部", "*.*")])
        if not p:
            return
        try:
            datas = None
            if p.endswith(".desktop"):
                text = open(p, encoding="utf-8", errors="replace").read()
                exe_name, exe_data, exe_raw = "", None, ""
            else:
                datas = fg._mpkg_members(p)
                desk = fg.find_desktop(datas)
                if not desk:
                    messagebox.showinfo("查看", "包里没有含 EzXApp-Certificate 的 .desktop。")
                    return
                text = datas[desk].decode("utf-8", "replace")
                exe_raw = fg.desktop_exec_name(text) or ""
                exe_name = fg.find_exec(datas, desk, exe_raw) or ""
                exe_data = datas.get(exe_name) if exe_name else None
            keys = fg.parse_desktop(text)
        except Exception as e:
            messagebox.showwarning("查看", "读取失败（%s）：%s\n文件：%s"
                                  % (type(e).__name__, e, p))
            return

        cert_b64 = keys.get("EzXApp-Certificate-1-1")
        sig_b64 = keys.get("EzXApp-Exec-RSA-SHA1")
        if not cert_b64:
            messagebox.showinfo("查看", "这份文件里没有 EzXApp-Certificate-1-1（未签名）。")
            return
        try:
            cert_der = base64.b64decode(cert_b64)
        except Exception as e:
            messagebox.showwarning("查看", "证书 Base64 解不开：%s" % e)
            return

        entries = [{"name": "包内证书（EzXApp-Certificate-1-1 解码后）", "kind": "cert", "der": cert_der,
                    "extra": "文件：%s\n来源：%s\nBase64 长度：%d 字符\n"
                             % (p, ("包内 " + exe_name) if exe_name else "desktop 文件", len(cert_b64))}]
        if sig_b64 and exe_data:
            try:
                sig = base64.b64decode(sig_b64)
                rep = fg.signature_report(cert_der, sig, exe_data, label=os.path.basename(p))
                k = fg.known_app(hashlib.sha1(exe_data).hexdigest())
                rep["_k"] = k
                entries.append({"name": "签名密文解剖（%s，%d B）" % (exe_name or "Exec", len(exe_data)),
                                "kind": "sig", "sig": sig, "rep": rep,
                                "extra": ("已知应用：与官方「%s」的 Exec SHA1 一致" % k["name"]) if k else ""})
            except Exception as e:
                entries.append({"name": "签名（解码失败）", "kind": "text",
                                "text": "无法解析签名：%s" % e})
        elif sig_b64:
            entries.append({"name": "签名（找不到可执行文件，无法解密验证）", "kind": "text",
                            "text": "EzXApp-Exec-RSA-SHA1 长度 %d 字符。\n没有对应的可执行文件，就只能看到密文本身。"
                                    % len(sig_b64)})
        entries.append({"name": ".desktop 原文", "kind": "text", "text": text})
        entries.append({"name": "策略里的两个键值（可复制）", "kind": "text",
                        "text": "EzXApp-Certificate-1-1=%s\n\nEzXApp-Exec-RSA-SHA1=%s"
                                % (cert_b64, sig_b64 or "（缺失）")})
        self._viewer_window("包内证书与签名密文", entries,
                            note="这张证书就是设备验签时的那把公钥；下面那段 256 B 密文，正是拿它的私钥对"
                                 "可执行文件的 SHA1 做的 RSA 签名。")

    def _export_official(self):
        which = self.var_off.get()
        der = fg.official_root_der() if which == "root" else fg.official_leaf_der()
        name = "official_DOMAIN.162-1.der" if which == "root" else "official_SigningKey_162-1-1.der"
        p = filedialog.asksaveasfilename(defaultextension=".der", initialfile=name,
                                         filetypes=[("DER", "*.der"), ("PEM", "*.cer")])
        if not p:
            return
        if p.lower().endswith(".cer"):
            open(p, "wb").write(fg.pem_of(der))
        else:
            open(p, "wb").write(der)
        self.log("官方证书已导出：%s" % p)

    def _refresh_compare(self):
        self.tree_cmp.delete(*self.tree_cmp.get_children())
        if not self.chain:
            self.tree_cmp.insert("", "end", values=("-", "尚未生成证书链", "先点①生成", "-", "-"))
            return
        bad = 0
        checked = 0
        for obj, mine, which in (("域根", self.chain.root_der, "root"),
                                 ("签名证书", self.chain.leaf_der, "leaf")):
            if mine is None:
                self.tree_cmp.insert("", "end", values=(obj, "（这条链没有该证书）", "-", "-", "-"))
                continue
            checked += 1
            for item, off, cur in fg.compare_with_official(mine, which):
                same = (off == cur)
                if not same:
                    bad += 1
                self.tree_cmp.insert("", "end", values=(obj, item, off, cur, "是" if same else "否"),
                                     tags=() if same else ("bad",))
        self.status.set("对比完成：%d 处差异（红色）" % bad)
        self.log("与官方样板比对完成：%d 张证书，差异 %d 处。" % (checked, bad))

    # ================================================================ 策略
    def _load_policy(self):
        p = filedialog.askopenfilename(filetypes=[("policy", "*.txt"), ("all", "*.*")])
        if p:
            self.var_policy_src.set(p)
            self.txt_policy.configure(state="normal")
            self.txt_policy.delete("1.0", "end")
            self.txt_policy.insert("1.0", open(p, encoding="utf-8", errors="replace").read())
            self._policy_autofill()

    def _factory_policy_text(self):
        """读固件自带的 _certmgt_domain.txt，找不到就返回 None。"""
        for cand in (
            r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG37\.policy\_certmgt_domain.txt",
            os.path.join(os.getcwd(), "chains", "_certmgt_domain.txt"),
        ):
            try:
                if os.path.isfile(cand):
                    return open(cand, encoding="utf-8", errors="replace").read()
            except Exception:
                pass
        return None

    def _policy_autofill(self, quiet=False):
        """把当前链的域根写进策略正文：空则新建，旧则更新，已是最新则不动。"""
        ch = getattr(self, "chain", None)
        box = getattr(self, "txt_policy", None)
        if box is None or ch is None or not getattr(ch, "root_der", None):
            return False
        target = "DOMAIN.%s-1" % ch.dom
        b64 = base64.b64encode(ch.root_der).decode()
        cur = box.get("1.0", "end")
        if not cur.strip():
            text = fg.policy_text(ch.dom, ch.root_der, self._factory_policy_text())
            box.configure(state="normal")
            box.delete("1.0", "end")
            box.insert("1.0", text)
            if not quiet:
                self.log("策略正文已按当前链填充：%s（域根 %d 字节）" % (target, len(ch.root_der)))
            return True
        blocks = fg.parse_policy(cur)
        hit = None
        for b in blocks:
            if (b.get("domain") or "").strip() == target:
                hit = b
                break
        if hit is not None and (hit.get("rootcert") or "").strip() == b64:
            if not quiet:
                self.log("策略正文里的 %s 已经是当前链的域根，不需要改" % target)
            return False
        text = fg.policy_text(ch.dom, ch.root_der, cur)
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("1.0", text)
        if not quiet:
            self.log(("策略正文已更新 %s：换成当前链域根" if hit is not None
                      else "策略正文已追加 %s：使用当前链域根") % target)
        return True

    def _load_policy_default(self):
        cands = [
            os.path.join(r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R",
                         "CG37", ".policy", "_certmgt_domain.txt"),
        ]
        for cand in cands:
            if os.path.isfile(cand):
                self.var_policy_src.set(cand)
                self.txt_policy.configure(state="normal")
                self.txt_policy.delete("1.0", "end")
                self.txt_policy.insert("1.0", open(cand, encoding="utf-8", errors="replace").read())
                self._policy_autofill()
                self.log("已载入固件原始策略：%s" % cand)
                return
        messagebox.showinfo("未找到", "固件目录下没有找到 _certmgt_domain.txt，请手动载入。")

    def _make_policy(self):
        if not self.chain:
            messagebox.showinfo("提示", "先生成证书链。")
            return
        if self.chain.root_der is None:
            messagebox.showwarning("策略", "这条链没有域根，无法生成策略条目。")
            return
        src = self.txt_policy.get("1.0", "end")
        text = fg.policy_text(self.chain.dom, self.chain.root_der, src if src.strip() else None)
        self.txt_policy.delete("1.0", "end")
        self.txt_policy.insert("1.0", text)
        blocks = fg.parse_policy(text)
        self.log("已替换域 DOMAIN.%s-1 的条目；当前域表：%s"
                 % (self.chain.dom, ", ".join(b["domain"] for b in blocks)))

    def _save_policy(self):
        txt = self.txt_policy.get("1.0", "end")
        if not txt.strip():
            messagebox.showinfo("提示", "内容为空。")
            return
        p = filedialog.asksaveasfilename(defaultextension=".txt", initialfile="_certmgt_domain.txt",
                                         filetypes=[("policy", "*.txt")])
        if p:
            with open(p, "w", encoding="utf-8", newline="\r\n") as f:
                f.write(txt)
            self.log("已保存：%s" % p)


    # ---------------------------------------------------------------- ⑤ 策略：设备侧动作
    def _dev_default_login(self):
        """把设备登录置为出厂默认：telnet 192.168.16.2 / root / 空密码。"""
        try:
            self.var_dev_host.set("192.168.16.2")
            self.var_dev_port.set("23")
            self.var_dev_user.set("root")
            self.var_dev_pwd.set("")
            self.log("设备登录已置为默认：telnet 192.168.16.2 · 用户 root · 密码空")
        except Exception:
            pass

    @staticmethod
    def _poly_between(text, begin="E6POLY_BEGIN", end="E6POLY_END"):
        """取标记行之间的内容；telnet 会把整条脚本回显，所以按整行匹配并取最后一次出现。"""
        lines = text.replace("\r", "").split("\n")

        def norm(ln):
            s2 = ln.strip()
            for pfx in ("# ", "$ ", "> ", "#", "$", ">"):
                if s2.startswith(pfx) and len(s2) > len(pfx):
                    s2 = s2[len(pfx):].strip()
            return s2

        bi = None
        for i, ln in enumerate(lines):
            if norm(ln) == begin:
                bi = i
        if bi is None:
            return ""
        keep = []
        for ln in lines[bi + 1:]:
            s2 = norm(ln)
            if s2 == end:
                break
            if not s2:
                continue
            if "echo E6POLY" in s2 or s2.startswith("cat "):
                continue
            keep.append(s2)
        return "\n".join(keep) + "\n" if keep else ""

    def _policy_check(self, text, where="设备可写路径"):
        """把读回的策略文本与当前链的域根逐字段比对，返回 (ok, 行列表)。"""
        ch = getattr(self, "chain", None)
        blocks = fg.parse_policy(text or "")
        if not blocks:
            return False, ["✗ 读回内容里一个 domain 段都没有，可能不是策略文件"]
        if ch is None:
            return None, ["! 当前没有链，先在 ①/⑨/⑩ 生成或载入一条，才能比对"]
        target = "DOMAIN.%s-1" % ch.dom
        hit = None
        for b in blocks:
            if (b.get("domain") or "").strip() == target:
                hit = b
                break
        doms = [(b.get("domain") or "").strip() for b in blocks if b.get("domain")]
        if hit is None:
            return False, ["✗ 策略里没有 %s 段；现有段：%s" % (target, " / ".join(doms) or "无")]
        got = (hit.get("rootcert") or "").strip()
        if not got:
            return False, ["✗ %s 段的 rootcert 是空的" % target]
        try:
            der = base64.b64decode(got + "=" * (-len(got) % 4))
        except Exception as e:
            return False, ["✗ rootcert 不是合法 Base64：%s" % e]
        want = getattr(ch, "root_der", b"")
        try:
            a = fg.cert_brief(der)
            b2 = fg.cert_brief(want)
        except Exception as e:
            return False, ["✗ 证书解析失败：%s" % e]
        same = der == want
        lines = [
            "· [%s] %s：%d 字节，SHA1 %s" % (where, target, len(der), a["sha1"]),
            "· 新链域根　　　：%d 字节，SHA1 %s" % (len(want), b2["sha1"]),
            "· Subject 设备侧：%s" % a["subject"],
            "· Subject 新链　：%s" % b2["subject"],
            "· 序列号：设备侧 %016X ｜ 新链 %016X" % (a["serial"], b2["serial"]),
            "· 有效期：设备侧 %s ~ %s" % (a["nb"].strftime("%Y-%m-%d %H:%M:%S"),
                                      a["na"].strftime("%Y-%m-%d %H:%M:%S")),
            "·        新链　　：%s ~ %s" % (b2["nb"].strftime("%Y-%m-%d %H:%M:%S"),
                                     b2["na"].strftime("%Y-%m-%d %H:%M:%S")),
        ]
        if same:
            lines.append("✓ 逐字节一致：设备上的中间证书就是本工具当前链的域根")
        elif a["sha1"] == b2["sha1"]:
            lines.append("✓ 内容一致（DER 字节序有差异，SHA1 相同）")
        else:
            lines.append("✗ 不一致：设备上还是旧/别的域根，重新推送后重启 am 才会生效")
        return same, lines

    def _telnet_warn(self):
        """telnet 是明文 + root 空密码：只记一行提示，不再打断操作。"""
        if not getattr(self, "_telnet_warned", False):
            self._telnet_warned = True
            self.log("提示：telnet 为明文协议、root 空密码，建议只在直连或隔离网段使用。")
        return True

    def _policy_dev(self, action):
        """把策略推到真机：backup / push / pull / am / bind / unbind / status。"""
        try:
            self._policy_expect = self.txt_policy.get("1.0", "end").strip()
        except Exception:
            self._policy_expect = ""
        txt = self.txt_policy.get("1.0", "end").strip()
        dst = self.var_pol_dst.get().strip() or "/ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt"
        ro = self.var_pol_ro.get().strip() or "/usr/securesetup/.policy/_certmgt_domain.txt"
        if not self._telnet_warn():
            self.status.set("已取消连接")
            return
        host = self.var_dev_host.get().strip() or "192.168.16.2"
        try:
            port = int(self.var_dev_port.get().strip() or "23")
        except ValueError:
            messagebox.showwarning("设备", "端口必须是数字。")
            return
        user = self.var_dev_user.get().strip() or "root"
        pwd = self.var_dev_pwd.get()
        if getattr(self, "_pol_busy", False):
            self.log("! 上一个设备动作还在跑，等它结束再点（日志里有“完成/出错”就是结束了）")
            return
        self._pol_busy = True
        if action in ("push",) and not txt:
            messagebox.showinfo("推送", "策略正文是空的，先生成或载入。")
            return

        def work():
            tag = {"ensure": "建立目标路径（0777）", "backup": "备份设备原文件",
                   "push": "推送策略", "verify": "读回效验", "pull": "读回设备策略",
                   "am": "重启 am", "bind": "mount --bind", "unbind": "解除挂载",
                   "deploy": "一键部署策略（写入+bind+重启 am）",
                   "rollback": "回滚上次策略", "precheck": "推送前预检",
                   "clock": "校准设备时间",
                   "status": "查看挂载状态", "test": "测试连接"}.get(action, action)
            self.q.put(("log", "—— ⑤ 策略 · %s ——" % tag))
            try:
                t = dev_open(host, port, user, pwd)
                if action in ("push", "bind", "verify", "precheck", "deploy"):
                    self._dev_calibrate(t, tag)
            except Exception as e:
                self.q.put(("log", "✗ 连不上设备（已重试 3 次）：%s\n  检查：手机是否连着 USB、"
                                   "屏幕是否点亮、地址是否为 %s" % (e, host)))
                self.q.put(("status", "%s：连不上" % tag))
                return
            try:
                ts = time.strftime("%Y%m%d_%H%M%S")
                # 目标路径不存在就建出来：目录 0777、文件 0777（先建空文件，再写内容）
                # 注意：E6 的 busybox 没有 dirname，用 ${F%%/*} 取目录
                ensure = ("F=%s; D=${F%%/*}; mkdir -p $D 2>/dev/null; chmod 777 $D 2>/dev/null; "
                          "[ -d $D ] && echo DIR_OK || echo DIR_FAIL; "
                          "if [ -f $F ]; then echo FILE_EXIST; else : > $F && echo FILE_CREATED; fi; "
                          "chmod 777 $F 2>/dev/null; ls -ld $D; ls -l $F; echo ENSURE_OK\n"
                          ) % dst
                if action == "test":
                    script = "echo LINK_OK; uname -a; ls -ld %s 2>/dev/null; echo ENSURE_OK" % dst
                elif action == "ensure":
                    script = ensure + "ls -l %s" % dst
                elif action == "backup":
                    script = ensure + (
                        "cp -f %s %s.bak.%s 2>/dev/null && echo BACKUP_OK || echo BACKUP_NONE; "
                        "ls -l %s* 2>/dev/null | tail -6") % (dst, dst, ts, dst)
                elif action == "push":
                    script = ensure + (
                        "if [ ! -w $F ]; then echo PUSH_BLOCKED; exit 1; fi; "
                        "cp -f %s %s.bak.%s 2>/dev/null; "
                        "cat > %s <<'E6EOF'\n%s\nE6EOF\n"
                        "chmod 777 %s 2>/dev/null; sync; grep -c 'domain:' %s; "
                        "ls -l %s; echo PUSH_OK; echo E6POLY_BEGIN; cat $F; echo; echo E6POLY_END"
                        ) % (dst, dst, ts, dst, txt, dst, dst, dst)
                elif action == "verify":
                    script = ensure + ("echo E6POLY_BEGIN; cat %s; echo; echo E6POLY_END; "
                                       "echo E6POLY_RO; cat %s; echo; echo E6POLY_RO_END") % (dst, ro)
                elif action == "pull":
                    script = ensure + ("echo E6POLY_BEGIN; cat %s; echo; echo E6POLY_END") % dst
                elif action == "precheck":
                    dom = self.chain.dom if self.chain is not None else ""
                    script = ensure + (
                        "echo ---SPACE---; df -h %s 2>/dev/null | tail -2; "
                        "echo ---PERM---; [ -w $F ] && echo FILE_WRITABLE || echo FILE_READONLY; "
                        "echo ---AM---; pidof am || echo AM_NOT_RUNNING; "
                        "echo ---TIME---; date; "
                        "echo ---DOM---; grep -c 'domain: %s' $F 2>/dev/null || echo 0; "
                        "echo ---BAK---; ls -1 %s.bak.* 2>/dev/null | wc -l; echo PRECHECK_DONE"
                        ) % (dst.rsplit("/", 1)[0], dom, dst)
                elif action == "rollback":
                    script = ensure + (
                        "B=$(ls -1 %s.bak.* 2>/dev/null | tail -1); "
                        "if [ -z \"$B\" ]; then echo NO_BAK; else cp -f $B %s && echo RESTORED:$B; fi; "
                        "sync; grep -c 'domain:' %s; ls -l %s; echo ROLLBACK_DONE"
                        ) % (dst, dst, dst, dst)
                elif action == "deploy":
                    # 真机实测（2026-11-20）：install 实际按 /usr/securesetup/.policy 判域，
                    # 只往 appwrite 推一份并不会被读，必须 bind 顶上去，再让 am 重新 initiate。
                    script = ensure + (
                        "if [ ! -w $F ]; then echo PUSH_BLOCKED; exit 1; fi; "
                        "cp -f %s %s.bak.%s 2>/dev/null; "
                        "cat > %s <<'E6EOF'\n%s\nE6EOF\n"
                        "chmod 777 %s 2>/dev/null; sync; echo DOMAINS=$(grep -c 'domain:' %s); "
                        "umount %s 2>/dev/null; "
                        "mount --bind %s %s && echo BIND_OK || echo BIND_FAIL; "
                        "for p in $(pidof am); do kill $p; done; sleep 3; "
                        "echo NEW_PID=$(pidof am); mount | grep _certmgt; "
                        "ls -l %s; echo DEPLOY_OK"
                        ) % (dst, dst, ts, dst, txt, dst, dst, ro, dst, ro, ro)
                elif action == "am":
                    script = ("for p in $(pidof am); do kill $p; done; sleep 3; "
                              "echo NEW_PID=$(pidof am); ps | grep '/usr/SYSqtapp/am/am' | grep -v grep | head -3")
                elif action == "bind":
                    src = dst
                    script = ensure + ("S=%s\nT=%s\n"
                                       "if [ ! -f $S ]; then echo NO_SRC; exit 1; fi\n"
                                       "umount $T 2>/dev/null\n"
                                       "mount --bind $S $T && echo BIND_OK || echo BIND_FAIL\n"
                                       "mount | grep _certmgt; ls -l $T; echo BIND_DONE") % (src, ro)
                elif action == "unbind":
                    script = "umount %s 2>/dev/null && echo UM_OK || echo UM_FAIL; ls -l %s" % (ro, ro)
                elif action == "clock":
                    okc, cur = self._dev_set_clock(t, datetime.datetime.now())
                    self.q.put(("log", ("✓ 设备时间已校准：" + cur.strftime("%Y-%m-%d %H:%M:%S"))
                               if okc else ("! 校时未生效，设备仍为 " +
                                            (cur.strftime("%Y-%m-%d") if cur else "未知"))))
                    script = "date; echo CLOCK_DONE"
                elif action == "status":
                    script = ("mount | grep -E '_certmgt|securesetup' ; echo ---; F=%s; "
                              "ls -ld ${F%%/*} 2>&1; ls -l %s %s 2>&1; cat %s | head -14") % (
                        dst, dst, ro, dst)
                else:
                    self.q.put(("log", "✗ 未知动作：%s" % action))
                    return
                out = t.run_script(script + "\r\n", 9.0)
                for line in out.replace("\r", "").split("\n"):
                    line = line.strip()
                    if not line or line in ("E6EOF",) or line.startswith("cat >"):
                        continue
                    self.q.put(("log", "  设备> " + line[:240]))
                if action in ("pull", "verify"):
                    body = out.replace("\r", "")
                    got = self._poly_between(body)
                    if got.strip():
                        self.q.put(("policy", got))
                        self.q.put(("log", "✓ 已把设备上的策略读回编辑框（%d 字符，%d 行）"
                                    % (len(got.strip()), len(got.strip().splitlines()))))
                    else:
                        self.q.put(("log", "! 没读到内容（目标文件不存在？先推送一次）"))
                    if action == "verify":
                        exp = (getattr(self, "_policy_expect", "") or "").strip()
                        got_s = got.strip()
                        if exp and got_s and got_s != exp:
                            self.q.put(("log", "✗ 回读与当前链不一致：设备上是旧策略或写得残缺"))
                            self.q.put(("log", "  处理：先「备份设备策略」→ 再「推送」一次；"
                                               "仍不一致就「回滚上次策略」看设备是否只读。"))
                            self.q.put(("status", "回读不一致：建议先备份后重推，或回滚上次策略"))
                verdict = {"ensure": "ENSURE_OK", "test": "LINK_OK", "push": "PUSH_OK", "bind": "BIND_OK",
                           "unbind": "UM_OK", "verify": "E6POLY_END", "rollback": "ROLLBACK_DONE",
                           "precheck": "PRECHECK_DONE", "deploy": "DEPLOY_OK",
                           "clock": "CLOCK_DONE",
                           "backup": "BACKUP_OK", "pull": "E6POLY_END", "am": "NEW_PID="}.get(action)
                ok = verdict in out if verdict else True
                self.q.put(("log", ("✓ %s 完成" if ok else "! %s 输出里没有成功标记，逐条看上面") % tag))
                self.q.put(("status", "%s %s" % (tag, "成功" if ok else "完成，详见日志")))
                if action == "push" and "PUSH_BLOCKED" in out:
                    self.q.put(("log", "✗ 推送被拦：目标文件不可写（分区只读或权限不足），没有覆盖设备文件"))
                    self.q.put(("status", "推送未执行：目标不可写"))
                    return
                if action == "precheck":
                    body = out.replace("\r", "")
                    seg = {}
                    for key in ("SPACE", "PERM", "AM", "DOM", "BAK"):
                        a = body.find("---%s---" % key)
                        if a >= 0:
                            nxt = min([body.find("---%s---" % x, a + 1) for x in ("SPACE", "PERM", "AM", "DOM", "BAK", "PRE") if body.find("---%s---" % x, a + 1) >= 0] or [len(body)])
                            seg[key] = body[a + len("---%s---" % key):nxt].strip()
                    self.q.put(("log", "—— 推送前预检 ——"))
                    sp = seg.get("SPACE", "")
                    self.q.put(("log", ("✓ 空间：%s" % sp.replace("\n", " | ")) if sp else "! 取不到 df，手动看一下剩余空间"))
                    per = seg.get("PERM", "")
                    self.q.put(("log", "✓ 目标文件可写" if "FILE_WRITABLE" in per else "✗ 目标文件不可写（先点 1 建路径+文件 0777）"))
                    amv = seg.get("AM", "")
                    self.q.put(("log", "✓ am 在跑：%s" % amv.split("\n")[0] if "AM_NOT_RUNNING" not in amv else "! am 没在跑，推送后需手动拉起/重启"))
                    dv = seg.get("DOM", "")
                    nums = [x for x in dv.split() if x.isdigit()]
                    self.q.put(("log", ("i 当前策略里已有 %s 段（推送会替换）" % nums[-1]) if nums and int(nums[-1]) else "i 当前策略里没有该域段（推送会追加）"))
                    bv = seg.get("BAK", "")
                    nums = [x for x in bv.split() if x.isdigit()]
                    self.q.put(("log", "i 已有备份 %s 份" % (nums[-1] if nums else "0")))
                    marks = [ln for ln in out.replace("\r", "").split("\n") if ln.startswith("RESTORED:")]
                    self.q.put(("log", ("✓ 已回滚到 %s（重启 am 后生效）" % marks[0][9:].strip())
                                if marks else "! 没有找到 .bak 备份：设备上还没推送过，或者备份被删了"))
                if action in ("push", "verify"):
                    body2 = out.replace("\r", "")
                    rb = self._poly_between(body2)
                    self.q.put(("log", "—— 效验：设备上的中间证书 vs 当前链 ——"))
                    ok_chk, chk = self._policy_check(rb, "可写 " + dst.rsplit("/", 1)[-1])
                    for ln in chk:
                        self.q.put(("log", ln))
                    if action == "verify":
                        rb2 = self._poly_between(body2, "E6POLY_RO", "E6POLY_RO_END")
                        ok_ro, chk2 = self._policy_check(rb2, "只读 " + ro.rsplit("/", 1)[-1])
                        for ln in chk2:
                            self.q.put(("log", ln))
                        if ok_ro is True:
                            self.q.put(("log", "✓ 只读路径也已换成新域根（bind 生效中）"))
                        elif ok_ro is False:
                            self.q.put(("log", "i 只读路径仍是旧域根：要么没 bind，要么 bind 后没重启 am"))
                    if ok_chk is True:
                        self.q.put(("log", "✓ 效验通过" + ("，重启 am 后即按新链验签"
                                                          if action == "push" else "")))
                        self.q.put(("status", "效验通过"))
                    elif ok_chk is False:
                        self.q.put(("status", "效验未通过"))
                    else:
                        self.q.put(("status", "效验跳过"))
            except Exception as e:
                self.q.put(("log", "✗ %s 出错：%s" % (tag, e)))
                self.q.put(("status", "%s 出错" % tag))
            finally:
                t.close()
                self._pol_busy = False

        self._run(work)

    # ================================================================ 签名
    REG_KEYS = ("Name", "Exec", "Directory", "Args", "Icon", "BigIcon", "AniIcon",
                "Type", "Attribute", "LockEnabled", "FixedPosition", "FixedAllPosition",
                "UserID", "GroupID", "OsVersion", "Vendor", "Version", "Domain", "AppID",
                "Daemon", "Shared", "Group", "MassStorageStatus", "Region", "Comment")

    def _sync_pkg_forms(self, *a):
        """②页选好 mpkg/desktop 后，把包里的字段同步到 ③ 注册键值、④ 注册登记。"""
        if not hasattr(self, "nd_vars"):
            return
        p = (self.var_input.get().strip() if hasattr(self, "var_input") else "")
        keys, fname = None, ""
        if p and os.path.isfile(p):
            try:
                if p.endswith(".desktop"):
                    text = open(p, encoding="utf-8", errors="replace").read()
                    keys = fg.parse_desktop(text)
                    fname = os.path.basename(p)
                else:
                    datas = fg._mpkg_members(p)
                    name = fg.find_desktop(datas)
                    if name:
                        keys = fg.parse_desktop(datas[name].decode("utf-8", "replace"))
                        fname = os.path.basename(name)
            except Exception as e:
                self.log("同步包内字段失败：%s" % e)
                return
        if not keys:
            # 没选包 → 回到默认值
            for k, v in self.ND_DEFAULTS.items():
                if k in self.nd_vars:
                    self.nd_vars[k].set(v)
            self._reg_from_nd(force=True)
            self.log("未选择安装包：③ 注册键值 / ④ 注册登记 已恢复默认值。")
            return
        filled = 0
        for k in self.REG_KEYS:
            v = keys.get(k)
            if v is None or k not in self.nd_vars:
                continue
            self.nd_vars[k].set(v)
            filled += 1
        if fname:
            self.nd_vars["File"].set(fname)
        if not keys.get("Name") and keys.get("Exec"):
            self.nd_vars["Name"].set(keys["Exec"])
        self._reg_from_nd(force=True)
        if not self.var_reg_id.get().strip():
            self._reg_new_id()              # 包内没有 AppID → 生成一个，③/④ 共用
            self.nd_vars["AppID"].set(self.var_reg_id.get())
        self.log("已按安装包「%s」同步 ③ 注册键值与 ④ 注册登记（%d 个字段），AppID=%s"
                 % (os.path.basename(p), filled, self.nd_vars.get("AppID").get() or "（无）"))

    def _reg_from_nd(self, force=False):
        """把注册键值里的字段抄到注册登记页，保持两页同步。"""
        if not hasattr(self, "var_reg_name"):
            return
        pairs = [(self.nd_vars.get("Name"), self.var_reg_name),
                 (self.nd_vars.get("Exec"), self.var_reg_exec),
                 (self.nd_vars.get("Directory"), self.var_reg_dir),
                 (self.nd_vars.get("Icon"), self.var_reg_icon),
                 (self.nd_vars.get("BigIcon"), self.var_reg_bigicon),
                 (self.nd_vars.get("AniIcon"), self.var_reg_ani),
                 (self.nd_vars.get("Args"), self.var_reg_args),
                 (self.nd_vars.get("Type"), self.var_reg_type),
                 (self.nd_vars.get("Attribute"), self.var_reg_attr),
                 (self.nd_vars.get("UserID"), self.var_reg_uid),
                 (self.nd_vars.get("GroupID"), self.var_reg_gid),
                 (self.nd_vars.get("OsVersion"), self.var_reg_osver),
                 (self.nd_vars.get("LockEnabled"), self.var_reg_lock),
                 (self.nd_vars.get("FixedPosition"), self.var_reg_fixed),
                 (self.nd_vars.get("FixedAllPosition"), self.var_reg_fixed_all),
                 (self.nd_vars.get("Vendor"), self.var_reg_vendor),
                 (self.nd_vars.get("AppID"), self.var_reg_id)]
        for src, dst in pairs:
            if src is None or dst is None:
                continue
            v = src.get().strip()
            if v or force:
                dst.set(v)

    def _pick_input(self, kind):
        if kind == "mpkg":
            p = filedialog.askopenfilename(filetypes=[("mpkg", "*.mpkg *.tar.gz *.tgz"), ("all", "*.*")])
        else:
            p = filedialog.askopenfilename(filetypes=[("desktop", "*.desktop"), ("all", "*.*")])
        if not p:
            return
        if (getattr(self, "_input_path", "") or "") != os.path.abspath(p):
            if getattr(self, "_sign_sel", None):
                self._sign_sel = []
                self._refresh_sign_sel_label()
                self.log("换了输入文件，已清空上次勾选的桌面项")
        self._input_path = os.path.abspath(p)
        self.var_input.set(p)
        self._remember(p)
        try:
            if p.endswith(".desktop"):
                text = open(p, encoding="utf-8", errors="replace").read()
                keys = fg.parse_desktop(text)
                ex = fg.desktop_exec_name(text)
                out = "desktop Exec = %s\n现有键：%s" % (ex, ", ".join(keys.keys()) or "无")
            else:
                info = fg.open_mpkg(p)
                out = "desktop = %s\nExec = %s\n成员数 = %d" % (info.get("desktop"), info.get("exec"), len(info["members"]))
            self._fill_text(self.txt_sign, out)
            self._sync_pkg_forms()
        except Exception as e:
            self.log("解析失败：%s" % e)

    def _pick_into(self, var):
        p = filedialog.askopenfilename()
        if p:
            var.set(p)

    def _refresh_sign_sel_label(self):
        lbl = getattr(self, "lbl_sign_sel", None)
        if lbl is None:
            return
        sel = getattr(self, "_sign_sel", []) or []
        if sel:
            tail = ("（「全部」也勾了 → 实际签全部）"
                    if getattr(self, "var_sign_all", None) is not None and self.var_sign_all.get() else "")
            txt = "已勾选 %d 个：%s%s" % (len(sel), "、".join(os.path.basename(x) for x in sel[:4]) +
                                        ("…" if len(sel) > 4 else ""), tail)
            try:
                lbl.configure(text=txt, fg="#b45309" if tail else "#047857")
            except Exception:
                pass
        else:
            try:
                lbl.configure(text="已勾选：无（按单选 / 全部走）", fg=DIM)
            except Exception:
                pass

    def _sign_pick_desktops(self):
        """列出包内全部 .desktop，勾选要重签的那几个。"""
        src = self.var_input.get().strip()
        if not src or not os.path.isfile(src):
            messagebox.showinfo("提示", "先在 ② 选一个 mpkg。")
            return
        try:
            import tarfile
            with tarfile.open(src, "r:*") as tf:
                members = [m.name for m in tf.getmembers() if m.isfile()]
            desks = [m for m in members if str(m).lower().endswith(".desktop")]
        except Exception as e:
            messagebox.showwarning("读包失败", str(e))
            return
        if not desks:
            messagebox.showinfo("提示", "这个包里没有 .desktop。")
            return
        cur = set(getattr(self, "_sign_sel", []) or [])
        w = CenterToplevel(self)
        w.title("勾选要重签的桌面项（不勾 = 按上面的单选/全部走）")
        w.geometry(geo_px(780, 470))
        w.configure(bg=SKY_100)
        self._lab(w, "包内共 %d 个桌面项，勾上的才会重新签名（其余原样保留）" % len(desks),
                  fg=SKY_900, bg=SKY_100, font=FONT_H2).pack(anchor="w", padx=12, pady=(10, 6))
        box = tk.Frame(w, bg=WHITE)
        box.pack(fill="both", expand=True, padx=12)
        canvas = tk.Canvas(box, bg=WHITE, highlightthickness=0)
        sb = ttk.Scrollbar(box, orient="vertical", command=canvas.yview)
        inner = tk.Frame(canvas, bg=WHITE)
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=inner, anchor="nw")
        canvas.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        vars_ = {}
        for d in desks:
            v = tk.BooleanVar(value=(d in cur))
            vars_[d] = v
            tk.Checkbutton(inner, text=d, variable=v, bg=WHITE, fg=INK, font=FONT_SM,
                           anchor="w", activebackground=SKY_100).pack(fill="x", padx=8, pady=2)
        bar = tk.Frame(w, bg=SKY_100)
        bar.pack(fill="x", padx=12, pady=10)

        def all_on():
            for v in vars_.values():
                v.set(True)

        def all_off():
            for v in vars_.values():
                v.set(False)

        def ok():
            self._sign_sel = [d for d, v in vars_.items() if v.get()]
            w.destroy()
            self._refresh_sign_sel_label()
            if self._sign_sel:
                self.log("已勾选 %d 个桌面项：%s" % (len(self._sign_sel), "、".join(self._sign_sel)))
                self.status.set("将重签 %d 个桌面项" % len(self._sign_sel))
            else:
                self.log("没有勾选：按单选 desktop 或「全部」走")
                self.status.set("未勾选桌面项")

        ttk.Button(bar, text="全选", command=all_on).pack(side="left")
        ttk.Button(bar, text="全不选", command=all_off).pack(side="left", padx=6)
        ttk.Button(bar, text="确定", style="Accent.TButton", command=ok).pack(side="right")
        ttk.Button(bar, text="取消", command=w.destroy).pack(side="right", padx=8)
        center_window(w)

    def _pick_leaf(self):
        p = filedialog.askopenfilename(filetypes=[("cert", "*.pem *.cer *.crt *.der"), ("all", "*.*")])
        if p:
            self.var_leaf.set(p)
            self._remember(p)

    def _pick_key(self):
        p = filedialog.askopenfilename(filetypes=[("key", "*.pem *.key"), ("all", "*.*")])
        if p:
            self.var_key.set(p)
            self._remember(p)

    def _load_leaf_key(self):
        cert_p = self.var_leaf.get().strip()
        key_p = self.var_key.get().strip()
        if not cert_p or not os.path.isfile(cert_p):
            raise ValueError("未指定签名证书")
        if not key_p or not os.path.isfile(key_p):
            raise ValueError("未指定签名私钥")
        der = fg.load_cert_any(cert_p)
        key = fg.load_key_any(key_p)
        if not hasattr(key, "private_numbers"):
            raise ValueError("所选文件是公钥，签名需要私钥")
        return der, key

    def _pick_member(self, var, kind):
        """列出 mpkg 里的成员，挑一个 .desktop 或可执行文件填进 Entry。"""
        src = self.var_input.get().strip()
        if not src or not os.path.isfile(src):
            src = filedialog.askopenfilename(title="选择 mpkg",
                                             filetypes=[("mpkg", "*.mpkg *.tar.gz"), ("全部", "*.*")])
            if not src:
                return
        try:
            datas = fg._mpkg_members(src)
        except Exception as e:
            messagebox.showwarning("mpkg", "读不了这个包：%s" % e)
            return
        names = [n for n in datas]
        if kind == "desktop":
            names = [n for n in names if n.endswith(".desktop")]
        names.sort()
        if not names:
            messagebox.showinfo("包内文件", "包里没有符合条件的文件。")
            return

        w = CenterToplevel(self)
        w.title("包内文件 · " + os.path.basename(src))
        w.geometry(geo_px(640, 440))
        w.configure(bg=SKY_100)
        self._lab(w, "挑一个%s：" % ("桌面项 .desktop" if kind == "desktop" else "可执行文件"),
                  fg=SKY_900, bg=SKY_100, font=FONT_H2).pack(anchor="w", padx=12, pady=(10, 4))
        body = tk.Frame(w, bg=SKY_100)
        body.pack(fill="both", expand=True, padx=12, pady=(0, 8))
        lb = tk.Listbox(body, font=MONO, bg=WHITE, fg=INK, activestyle="none",
                        selectmode="browse", bd=0, highlightthickness=1, highlightbackground=LINE)
        ys = ttk.Scrollbar(body, orient="vertical", command=lb.yview)
        lb.configure(yscrollcommand=ys.set)
        ys.pack(side="right", fill="y")
        lb.pack(side="left", fill="both", expand=True)
        for n in names:
            lb.insert("end", "%s   (%d B)" % (n, len(datas[n])))
        self._member_names = names

        bar = tk.Frame(w, bg=SKY_100)
        bar.pack(fill="x", padx=12, pady=(0, 10))

        def take():
            sel = lb.curselection()
            if not sel:
                return
            var.set(names[sel[0]])
            w.destroy()

        ttk.Button(bar, text="确定", style="Accent.TButton", command=take).pack(side="right")
        ttk.Button(bar, text="取消", command=w.destroy).pack(side="right", padx=8)
        lb.bind("<Double-Button-1>", lambda _e: take())

    def _sign_batch_dir(self):
        """选一个目录，把里面的包一次签完（复用批量流程，出 CSV）。"""
        src = filedialog.askdirectory(title="选择要批量签名的目录")
        if not src:
            return
        files = sorted(os.path.join(src, fn) for fn in os.listdir(src)
                       if fn.lower().endswith((".mpkg", ".tar.gz", ".tgz")))
        if not files:
            messagebox.showinfo("批量签名", "这个目录里没有 mpkg / tar.gz。")
            return
        base = self.var_out.get().strip() or self.last_dir or src
        self._sign_mpkg_batch(files, os.path.join(base, "批量_" + time.strftime("%Y%m%d_%H%M%S")))

    def _sign_scope(self):
        """把「范围」下拉折算成 default / pick / all，并同步 var_sign_all（其它流程还看它）。"""
        txt = ""
        try:
            txt = self.var_sign_scope.get()
        except Exception:
            pass
        scope = "all" if txt.startswith("全部") else ("pick" if txt.startswith("勾选") else "default")
        if scope == "default":
            try:
                if self.var_sign_all.get():
                    scope = "all"
            except Exception:
                pass
        try:
            self.var_sign_all.set(scope == "all")
        except Exception:
            pass
        return scope

    def _on_sign_scope(self):
        scope = self._sign_scope()
        if scope == "pick":
            self._sign_pick_desktops()
        self._refresh_sign_sel_label()

    def _sign_mpkg(self):
        src = self.var_input.get().strip()
        if not src or not os.path.isfile(src):
            messagebox.showinfo("提示", "先选择一个 mpkg。")
            return
        try:
            leaf_der, key = self._load_leaf_key()
        except Exception as e:
            messagebox.showwarning("证书/私钥", str(e))
            return
        out = filedialog.asksaveasfilename(defaultextension=".mpkg.tar.gz",
                                           initialfile=os.path.basename(src).replace(".mpkg", "_signed.mpkg"))
        if not out:
            return
        if os.path.exists(out):
            stem, ext = os.path.splitext(out)
            if ext.lower() == ".gz" and stem.lower().endswith(".tar"):
                stem, ext = stem[:-4], ".mpkg.tar.gz"
            out = "%s_%s%s" % (stem, time.strftime("%Y%m%d_%H%M%S"), ext)
            self.log("目标已存在，改写到新文件：%s" % out)

        scope = self._sign_scope()
        desk_name = self.var_sign_desk.get().strip() or None
        exe_name = self.var_sign_exe.get().strip() or None
        all_desktops = scope == "all"
        sel_desks = list(self._sign_sel or []) if scope == "pick" else []
        if all_desktops:
            sel_desks = []
        multi = all_desktops or bool(sel_desks)
        try:
            _issues = self._exec_precheck(src, sel_desks or [])
        except Exception:
            _issues = []
        if _issues:
            msg = "\n".join("· %s：Exec=%s，%s" % (a, b, c) for a, b, c in _issues[:8])
            if not messagebox.askyesno("Exec 对不上", "这些桌面项写的 Exec 在包里找不到对应程序：\n\n"
                                       "%s\n\n继续签可能出现「装得上但点不开」。仍要签吗？" % msg):
                self.status.set("已取消：Exec 与实际程序不一致")
                return
            self.log("! Exec 预检有 %d 处不一致，用户选择继续" % len(_issues))
        if all_desktops and getattr(self, "_sign_sel", None):
            self.log("「同时重签全部」已勾选：忽略之前勾选的 %d 个桌面项，签全部" % len(self._sign_sel))
        self._cancel_flag = threading.Event()
        try:
            self.btn_sign_cancel.configure(state="normal")
            self.pb_sign["value"] = 0
            self.pb_sign["maximum"] = 100
        except Exception:
            pass

        def work():
            if multi:
                try:
                    r = fg.patch_mpkg_multi(
                        src, out, key, leaf_der, only_signed=False,
                        desktops=sel_desks or None,
                        progress=lambda i, n, nm: self.q.put(("prog", (i, n, nm))),
                        cancel=lambda: self._cancel_flag.is_set())
                except fg.Canceled as e:
                    self.q.put(("log", "已取消：%s" % e))
                    self.q.put(("status", "重签已取消"))
                    self.q.put(("done", None))
                    return
                except Exception as e:
                    self.q.put(("log", "批量重签失败：%s" % e))
                    self.q.put(("status", "重签失败"))
                    return
                self.q.put(("log", "%s完成：%s（%d 个桌面项，成功 %d）"
                            % ("按勾选重签" if sel_desks else "批量重签", r["out"], len(r["items"]), r["signed"])))
                for it in r["items"]:
                    if it.get("error"):
                        self.q.put(("log", "  ✗ %s：%s" % (it["desktop"], it["error"])))
                    else:
                        k = fg.known_app(it["sha1"])
                        self.q.put(("log", "  %s %s → Exec=%s SHA1=%s%s"
                                    % ("✓" if it["after_ok"] else "✗", it["desktop"], it["exe"],
                                       it["sha1"][:16],
                                       ("（%s）" % k["name"] if k else ""))))
                self.q.put(("log", "新包 %d B（原 %d B）" % (r["out_size"], os.path.getsize(src))))
                self._sign_common_verify(r["out"], leaf_der)
                return
            r = fg.patch_mpkg(src, out, key, leaf_der,
                              desktop_name=desk_name, exe_name=exe_name)
            self._last_sign = {"src": src, "out": out, "desktop": r["desktop"], "exe": r["exe"],
                               "exe_sha1": r["exe_sha1"], "cert_sha1": r["entries"]["after"]["cert_sha1"],
                               "sig_len": r["sig_b64_len"], "when": time.strftime("%Y-%m-%d %H:%M:%S")}
            self.q.put(("log", "重签完成：%s" % r["out"]))
            self.q.put(("log", "desktop=%s  Exec=%s  SHA1=%s" % (r["desktop"], r["exe"], r["exe_sha1"])))
            k = fg.known_app(r["exe_sha1"])
            if k:
                self.q.put(("log", "这个 Exec 的 SHA1 与官方「%s」一致" % k["name"]))
            self.q.put(("log", "新包 %d B（原 %d B）" % (r["out_size"], os.path.getsize(src))))
            b, a = r["entries"]["before"], r["entries"]["after"]
            self.q.put(("log", "两条目重制：证书 SHA1 %s → %s；签名 %d B；Exec SHA1 %s"
                        % (b["cert_sha1"][:16] or "（缺失）", a["cert_sha1"][:16],
                           r["sig_b64_len"], a["file_sha1"][:16])))
            self.q.put(("log", "对比旧包：Exec %s；EzXApp-Certificate-1-1 %s；EzXApp-Exec-RSA-SHA1 已按新 Exec 重算（新密文 %d B）"
                        % ("与旧签名对不上（Exec 被改过）" if b["stale"] else "未变，旧签名本来就有效",
                           "已换成本次链的证书" if b["cert_sha1"] != a["cert_sha1"] else "未变",
                           r["sig_b64_len"])))
            self.q.put(("log", "重制前状态：%s；重制后：%s"
                        % ("签名已对不上（" + (b["reason"] or "旧签名") + "）" if b["stale"] else "签名本来有效",
                           "两条均匹配当前 Exec" if not a["stale"] else "仍异常（" + a["reason"] + "）")))
            self._sign_common_verify(r["out"], leaf_der)

        def wrapped():
            try:
                work()
            finally:
                try:
                    self.btn_sign_cancel.configure(state="disabled")
                    self.pb_sign["value"] = 0
                except Exception:
                    pass

        self._run(wrapped)

    def _sign_common_verify(self, out_path, leaf_der):
        """签完立刻验一遍：包结构 + 证书有效期自检，并把结论推进日志与文本区。"""
        root = None
        try:
            rp = self.var_vroot.get().strip()
        except Exception:
            rp = ""
        if rp and os.path.isfile(rp):
            try:
                root = fg.load_cert_any(rp)
            except Exception:
                root = None
        if root is None and self.chain is not None:
            root = self.chain.root_der
        try:
            rep = fg.verify_mpkg(out_path, root_der=root)
        except Exception as e:
            rep = ["校验异常：%s" % e]
        for m in rep:
            self.q.put(("log", "  " + m))
        try:
            v = fg.cert_validity(leaf_der)
            if v["expired"]:
                self.q.put(("log", "证书有效期：%s ~ %s —— 已过期；设备不校验日期，所以签名仍能通过"
                            % (v["not_before"].strftime("%Y-%m-%d"),
                               v["not_after"].strftime("%Y-%m-%d"))))
            elif v["not_yet"]:
                self.q.put(("log", "证书有效期：%s ~ %s —— 尚未生效（设备不校验日期）"
                            % (v["not_before"].strftime("%Y-%m-%d"),
                               v["not_after"].strftime("%Y-%m-%d"))))
            else:
                self.q.put(("log", "证书有效期：%s ~ %s —— 有效"
                            % (v["not_before"].strftime("%Y-%m-%d"),
                               v["not_after"].strftime("%Y-%m-%d"))))
            rep = rep + ["", "证书有效期 %s ~ %s（%s）" % (
                v["not_before"].strftime("%Y-%m-%d %H:%M"),
                v["not_after"].strftime("%Y-%m-%d %H:%M"),
                "已过期，但设备不校验日期" if v["expired"] else "有效")]
        except Exception:
            pass
        try:
            items = fg.sim_verdict(out_path, root_der=root)
            bad = [x for x in items if x[0] == "bad"]
            rep = rep + ["", "设备判据自检：%s" % (
                "全部通过，按设备逻辑能装" if not bad else "%d 项阻断（详见 ② 页「模拟设备判据复检」）" % len(bad))]
            for x in bad:
                self.q.put(("log", "  ✗ " + x[1]))
        except Exception as e:
            rep = rep + ["", "设备判据自检跳过：%s" % e]
        self._last_verify = "\n".join(rep)
        self._last_verify_path = out_path
        self.q.put(("text", (self.txt_sign, "\n".join(rep))))
        self._hist_add("sign", pkg=os.path.basename(out_path),
                       chain=getattr(self, "chain_name", ""), out=out_path)
        self.q.put(("status", "重签完成并已校验"))

    @staticmethod
    def _pkg_members(path):
        """把包内全部成员读成 {name: bytes}（zip 与 tar.gz 都支持）。"""
        import zipfile, tarfile
        out = {}
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as z:
                for n in z.namelist():
                    try:
                        out[n] = z.read(n)
                    except Exception:
                        pass
        else:
            with tarfile.open(path, "r:*") as t:
                for m in t.getmembers():
                    if not m.isfile():
                        continue
                    f = t.extractfile(m)
                    if f:
                        out[m.name] = f.read()
        return out

    def _exec_precheck(self, path, desks):
        """桌面项写的 Exec 在包里找不到对应程序时返回清单（最常见的“签完装得上、点不开”）。"""
        try:
            mem = self._pkg_members(path)
        except Exception:
            return []
        names = list(mem.keys())
        pre = ""
        if names:
            first = names[0].split("/")
            if len(first) > 1 and all(n.startswith(first[0] + "/") or n == first[0] for n in names):
                pre = first[0] + "/"
        issues = []
        for d in (desks or []):
            key = None
            if d in mem:
                key = d
            elif (pre + d) in mem:
                key = pre + d
            else:
                for n in names:
                    if n.lower().endswith(d.lower()):
                        key = n
                        break
            if key is None:
                continue
            ex = fg.desktop_exec_name(mem[key].decode("utf-8", "replace"))
            if not ex:
                continue
            hit = ex in mem or (pre + ex) in mem or ((ex + "/" + os.path.basename(ex)) in mem)
            if not hit:
                for n in names:
                    if n.lower() == ex.lower() or n.lower().endswith("/" + ex.lower()):
                        hit = True
                        break
            if not hit:
                issues.append((d, ex, "包内找不到这个程序"))
        return issues

    def _export_verify(self):
        txt = self.txt_verify.get("1.0", "end").strip()
        if not txt:
            messagebox.showinfo("导出", "② 页还没有校验结果，先校验一次。")
            return
        p = filedialog.asksaveasfilename(defaultextension=".txt",
                                          initialfile="校验结果_%s.txt" % time.strftime("%Y%m%d_%H%M%S"),
                                          filetypes=[("txt", "*.txt")])
        if not p:
            return
        try:
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(txt + "\n")
            self.log("校验结果已导出：%s" % p)
            self.status.set("校验结果已导出")
        except Exception as e:
            messagebox.showwarning("导出", "失败：%s" % e)

    def _make_report(self):
        """把当前链 + 最近一次签名/校验结论导出成一页 HTML，便于留档。"""
        out_dir = self.var_out.get().strip() if hasattr(self, "var_out") else ""
        if not out_dir or not os.path.isdir(out_dir):
            out_dir = filedialog.askdirectory(title="选择报告保存目录")
            if not out_dir:
                return
        ch = self.chain
        if ch is None:
            messagebox.showinfo("提示", "先生成或载入一条链再出报告。")
            return
        rows = []
        try:
            rows.append(("链 ID", getattr(self, "chain_name", "") or "（未命名）"))
            rows.append(("域号 domain", str(ch.dom)))
            for label, c in (("签名证书（leaf）", ch.leaf_der), ("域根", ch.root_der),
                             ("域根上级（HAB CA）", getattr(ch, "hab_der", None))):
                if not c:
                    rows.append((label, "（无）"))
                    continue
                d = fg.cert_detail(c)
                rows.append((label, "%s<br><small>SHA1 %s · 序列号 %s · 有效期 %s ~ %s</small>"
                             % (d.get("subject", ""), d.get("sha1", ""), d.get("serial", ""),
                                d["not_before"].strftime("%Y-%m-%d"), d["not_after"].strftime("%Y-%m-%d"))))
        except Exception as e:
            rows.append(("读取证书", "失败：%s" % e))
        sign_rows = ""
        ls = getattr(self, "_last_sign", None)
        if ls:
            sign_rows = """
  <h2>最近一次重签</h2>
  <table><tbody>
    <tr><th>源包</th><td>%s</td></tr>
    <tr><th>输出包</th><td>%s</td></tr>
    <tr><th>桌面项 / Exec</th><td>%s / %s</td></tr>
    <tr><th>Exec SHA1</th><td><code>%s</code></td></tr>
    <tr><th>写入证书 SHA1</th><td><code>%s</code></td></tr>
    <tr><th>密文长度</th><td>%d B</td></tr>
    <tr><th>时间</th><td>%s</td></tr>
  </tbody></table>""" % (ls["src"], ls["out"], ls["desktop"], ls["exe"],
                        ls["exe_sha1"], ls["cert_sha1"].upper(), ls["sig_len"], ls["when"])
        else:
            sign_rows = "<h2>最近一次重签</h2><p class=\"dim\">本次运行还没有签过包。</p>"
        vfy = getattr(self, "_last_verify", "")
        vfy_html = ("<pre>%s</pre>" % vfy.replace("<", "&lt;")) if vfy else "<p class=\"dim\">还没有校验记录。</p>"
        html = """<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<title>E6 签名报告 %(ts)s</title>
<style>
 body{font-family:"Microsoft YaHei",system-ui,sans-serif;background:#f1f6fb;color:#0f172a;margin:0;padding:28px}
 .wrap{max-width:980px;margin:0 auto;background:#fff;border-radius:14px;padding:26px 30px;
   box-shadow:0 6px 26px rgba(15,23,42,.10)}
 h1{font-size:22px;margin:0 0 4px;color:#0369a1}
 .sub{color:#64748b;font-size:13px;margin-bottom:22px}
 h2{font-size:15px;color:#075985;margin:24px 0 8px;border-left:4px solid #0ea5e9;padding-left:9px}
 table{width:100%%;border-collapse:collapse;font-size:13px}
 th{width:150px;text-align:left;color:#475569;font-weight:600;background:#f8fafc;padding:7px 10px;
   border-bottom:1px solid #e2e8f0;vertical-align:top}
 td{padding:7px 10px;border-bottom:1px solid #e2e8f0;word-break:break-all}
 code,pre{font-family:Consolas,monospace;background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px}
 pre{padding:10px;font-size:12px;white-space:pre-wrap;line-height:1.6}
 code{padding:1px 5px}
 .dim{color:#94a3b8;font-size:13px}
 footer{margin-top:26px;color:#94a3b8;font-size:12px;text-align:center}
</style></head><body><div class="wrap">
<h1>摩托罗拉 E6 证书 / 签名报告</h1>
<div class="sub">生成时间 %(ts)s · 工具版本 %(ver)s</div>
<h2>当前证书链</h2>
<table><tbody>
%(rows)s
</tbody></table>
%(sign)s
<h2>最近一次校验结论</h2>
%(vfy)s
<footer>摩托罗拉E6证书管理工具 · 作者 赵良军 15193821978</footer>
</div></body></html>""" % {
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "ver": APP_VER if "APP_VER" in globals() else "",
            "rows": "\n".join("<tr><th>%s</th><td>%s</td></tr>" % (a, b) for a, b in rows),
            "sign": sign_rows, "vfy": vfy_html,
        }
        path = os.path.join(out_dir, "签名报告_%s.html" % time.strftime("%Y%m%d_%H%M%S"))
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(html)
        except Exception as e:
            messagebox.showwarning("报告", "写文件失败：%s" % e)
            return
        self.log("签名报告已生成：%s" % path)
        try:
            os.startfile(path)
        except Exception:
            pass

    def _sign_desktop(self):
        src = self.var_input.get().strip()
        if not src or not src.endswith(".desktop"):
            messagebox.showinfo("提示", "先选择一个 .desktop。")
            return
        exe = filedialog.askopenfilename(title="选择 Exec 指向的可执行文件")
        if not exe:
            return
        try:
            leaf_der, key = self._load_leaf_key()
        except Exception as e:
            messagebox.showwarning("证书/私钥", str(e))
            return
        text = open(src, encoding="utf-8", errors="replace").read()
        out = filedialog.asksaveasfilename(defaultextension=".desktop", initialfile=os.path.basename(src))
        if not out:
            return

        def work():
            r = fg.write_desktop_file(text, out, key, leaf_der, exe)
            self.q.put(("log", "desktop 已生成：%s（签名 %d B）" % (r["out"], r["sig_len"])))
            self.q.put(("text", (self.txt_sign, open(out, encoding="utf-8", errors="replace").read()[:4000])))
            self.q.put(("status", "desktop 已生成"))

        self._run(work)

    def _copy_keys(self):
        if not self.chain:
            messagebox.showinfo("提示", "先生成证书链。")
            return
        b64 = base64.b64encode(self.chain.leaf_der).decode()
        self.clipboard_clear()
        self.clipboard_append("EzXApp-Certificate-1-1=%s" % b64)
        self.log("已复制 EzXApp-Certificate-1-1（%d 字符）" % len(b64))

    # ================================================================ 校验
    def _batch_verify_dir(self):
        """把一个目录里的 mpkg / desktop 全部验一遍，出汇总表 + CSV。"""
        d = filedialog.askdirectory(title="选择要批量校验的目录")
        if not d:
            return
        files = []
        for n in sorted(os.listdir(d)):
            if n.lower().endswith((".mpkg", ".desktop", ".tgz")):
                files.append(os.path.join(d, n))
        if not files:
            messagebox.showinfo("批量校验", "这个目录里没有 .mpkg / .desktop 文件。")
            return
        root_p = self.var_vroot.get().strip() if hasattr(self, "var_vroot") else ""
        root_der = None
        if root_p and os.path.isfile(root_p):
            try:
                root_der = fg.load_cert_any(root_p)
            except Exception as e:
                messagebox.showwarning("域根", "域根读不出来：%s" % e)
                return
        self.status.set("正在批量校验 %d 个文件…" % len(files))

        def work():
            rows, n_ok, n_bad = [], 0, 0
            for pth in files:
                try:
                    if pth.lower().endswith(".desktop"):
                        lines = fg.verify_desktop(pth)
                    else:
                        lines = fg.verify_mpkg(pth, root_der=root_der)
                except Exception as e:
                    lines = ["校验异常：%s" % e]
                txt = "\n".join(lines)
                good = ("Verified OK" in txt) and ("Verification Failure" not in txt)
                if good:
                    n_ok += 1
                else:
                    n_bad += 1
                rows.append((os.path.basename(pth), "通过" if good else "未通过",
                             "" if good else (lines[0][:110] if lines else "")))
                self.q.put(("log", "%s %s" % ("✓" if good else "✗", os.path.basename(pth))))
            self.q.put(("batch", (rows, n_ok, n_bad, d)))
            self.q.put(("status", "批量校验完成：通过 %d，未通过 %d" % (n_ok, n_bad)))

        self._run(work)

    def _pick_verify(self):
        p = filedialog.askopenfilename(filetypes=[("mpkg", "*.mpkg *.tar.gz *.tgz"), ("desktop", "*.desktop"),
                                                  ("all", "*.*")])
        if p:
            self.var_vmpkg.set(p)

    def _pick_vroot(self):
        p = filedialog.askopenfilename(title="选择域根证书",
                                       filetypes=[("cert", "*.cer *.pem *.crt *.der"), ("all", "*.*")])
        if p:
            self.var_vroot.set(p)

    def _do_verify(self):
        p = self.var_vmpkg.get().strip()
        if not p or not os.path.isfile(p):
            messagebox.showinfo("提示", "先选择一个文件。")
            return
        if p.endswith(".desktop"):
            text = open(p, encoding="utf-8", errors="replace").read()
            exe_raw = fg.desktop_exec_name(text) or ""
            given = self.var_verify_exe.get().strip() if hasattr(self, "var_verify_exe") else ""
            cand = given if (given and os.path.isfile(given)) else os.path.join(os.path.dirname(p), exe_raw)
            exe = cand if os.path.isfile(cand) else filedialog.askopenfilename(
                title="选择 Exec 指向的程序：%s" % exe_raw)
            if not exe:
                return
            root = None
            rp = self.var_vroot.get().strip()
            if rp and os.path.isfile(rp):
                try:
                    root = fg.load_cert_any(rp)
                except Exception as e:
                    messagebox.showwarning("域根", "域根证书读取失败：%s" % e)
                    return
            msgs = fg.verify_desktop(p, exe_path=exe, root_der=root)
            self.txt_verify.configure(state="normal")
            self.txt_verify.delete("1.0", "end")
            self.txt_verify.insert("1.0", "\n".join(msgs))
            for m in msgs:
                self.log("  " + m)
            self.status.set("desktop 校验完成")
            return

        root = None
        rp = self.var_vroot.get().strip()
        if rp and os.path.isfile(rp):
            try:
                root = fg.load_cert_any(rp)
            except Exception as e:
                messagebox.showwarning("域根", "域根证书读取失败：%s" % e)
                return

        def work():
            msgs = fg.verify_mpkg(p, root)
            self.q.put(("log", "校验：%s" % p))
            for m in msgs:
                self.q.put(("log", "  " + m))
            self.q.put(("text", (self.txt_verify, "\n".join(msgs))))
            self.q.put(("status", "校验完成"))

        self._run(work)

    def _copy_log(self):
        self.clipboard_clear()
        self.clipboard_append(self.txt_log.get("1.0", "end"))

    def _export_log(self):
        text = self.txt_log.get("1.0", "end").strip()
        if not text:
            messagebox.showinfo("导出", "日志还是空的。")
            return
        out = filedialog.asksaveasfilename(
            defaultextension=".txt",
            initialfile="E6证书管理_日志_%s.txt" % datetime.datetime.now().strftime("%Y%m%d_%H%M%S"),
            initialdir=self.var_out.get().strip() or None,
            filetypes=[("文本", "*.txt"), ("全部", "*.*")])
        if not out:
            return
        head = ["# 摩托罗拉E6证书管理工具 %s 运行日志" % APP_VER,
                "# 导出时间：%s" % datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "# 链参数：DOMAIN.%s-1，%s 位，序列号 %s" % (
                    self.var_dom.get().strip() or "162",
                    self.var_bits.get().strip() or "2048",
                    self.var_serial.get().strip() or "06A5"),
                ""]
        with open(out, "w", encoding="utf-8") as fh:
            fh.write("\n".join(head) + text + "\n")
        self.log("日志已导出：%s" % out)
        messagebox.showinfo("导出", "已写入：\n%s" % out)

    # ================================================================ 密钥详情
    def _key_src_changed(self, _evt=None):
        if self.var_src.get() == "文件…":
            self._pick_keyfile()
            return
        self._show_key(silent=True)

    def _radix_changed(self, _evt=None):
        if self._cur_key:
            self._render_key(*self._cur_key)
        else:
            self._show_key(silent=True)

    def _pick_keyfile(self):
        p = filedialog.askopenfilename(filetypes=[("key/cert", "*.pem *.key *.cer *.crt *.der"),
                                                  ("all", "*.*")])
        if p:
            self.var_keyfile.set(p)
            self.var_src.set("文件…")
            self._show_key()
        else:
            self.var_src.set("当前链·签名证书")

    def _resolve_source(self):
        src = self.var_src.get()
        if src.startswith("当前链"):
            if not self.chain:
                raise ValueError("还没有生成证书链（先点①生成）。")
            if src.endswith("HAB CA"):
                if self.chain.hab_der is None:
                    raise ValueError("这条是导入链，没有 HAB CA 证书。")
                return self.chain.hab_der, self.chain.hab_key, "当前链 HAB CA %s" % self.chain.dom
            if src.endswith("域根"):
                if self.chain.root_der is None:
                    raise ValueError("这条是导入链，没有域根证书。")
                return self.chain.root_der, self.chain.root_key, "当前链域根 DOMAIN.%s-1" % self.chain.dom
            return self.chain.leaf_der, self.chain.leaf_key, "当前链签名证书 Signing Key %s-1-1" % self.chain.dom
        if src == "官方·固件域根":
            return fg.official_root_der(), None, "官方固件域根 DOMAIN.162-1"
        if src == "官方·应用签名证书":
            return fg.official_leaf_der(), None, "官方应用签名证书 Signing Key 162-1-1"
        p = self.var_keyfile.get().strip()
        if not p or not os.path.isfile(p):
            raise ValueError("没有选择文件。")
        raw = open(p, "rb").read()
        if b"PRIVATE KEY" in raw:
            key = fg.load_key_any(p)
            return None, key, "私钥文件 %s" % os.path.basename(p)
        if b"CERTIFICATE" in raw or p.lower().endswith((".cer", ".crt", ".der")):
            try:
                return fg.load_cert_any(p), None, "证书文件 %s" % os.path.basename(p)
            except Exception:
                pass
        if b"PUBLIC KEY" in raw:
            key = fg.load_key_any(p)
            return None, key, "公钥文件 %s" % os.path.basename(p)
        key = fg.load_key_any(p)
        return None, key, "密钥文件 %s" % os.path.basename(p)

    def _key_params_text(self, key, extra_head="", radix="十六进制") -> str:
        k = fg.key_detail(key)
        show_hex = radix in ("十六进制", "十六进制 + 十进制")
        show_dec = radix in ("十进制", "十六进制 + 十进制")

        def blk(v):
            out = []
            if show_hex:
                out.append(fg.hex_block(v, indent="    "))
            if show_dec:
                if show_hex:
                    out.append("    十进制：")
                out.append(_dec_block(v))
            return "\n".join(out)

        L = [extra_head] if extra_head else []
        L.append("类型          : %s" % k["kind"])
        L.append("位数          : %d" % k["bits"])
        L.append("E (公开指数)  : %d（0x%X）" % (k["e"], k["e"]))
        nb = lambda v: (v.bit_length() + 7) // 8
        L.append("")
        L.append("N (模数, %d 字节)" % nb(k["n"]))
        L.append(blk(k["n"]))
        if "p" in k:
            for label, f_ in (("P (素数, %d 字节)", "p"), ("Q (素数, %d 字节)", "q"),
                              ("D (私有指数, %d 字节)", "d")):
                L.append("")
                L.append(label % nb(k[f_]))
                L.append(blk(k[f_]))
            L.append("")
            L.append("DP = D mod (P-1)")
            L.append(blk(k["dp"]))
            L.append("")
            L.append("DQ = D mod (Q-1)")
            L.append(blk(k["dq"]))
            L.append("")
            L.append("QINV = Q^-1 mod P")
            L.append(blk(k["qinv"]))
            L.append("")
            L.append("—— 一致性自检 ——")
            L.append("P×Q == N                : %s" % (k["p"] * k["q"] == k["n"]))
            L.append("(D×E) mod lcm(P-1,Q-1)  : 1 ? %s" % (
                (k["d"] * k["e"]) % ((k["p"] - 1) * (k["q"] - 1) // math.gcd(k["p"] - 1, k["q"] - 1)) == 1))
            L.append("(QINV×Q) mod P          : 1 ? %s" % ((k["qinv"] * k["q"]) % k["p"] == 1))
        L.append("")
        L.append("公钥 DER (SPKI) : %d B" % len(k["der"]))
        L.append("公钥 SHA1 指纹  : %s" % k["fingerprint"])
        L.append("PEM 类型        : %s" % k["pem_type"])
        return "\n".join(L)

    def _show_key(self, silent=False):
        try:
            der, key, title = self._resolve_source()
        except Exception as e:
            if not silent:
                messagebox.showinfo("来源", str(e))
            return
        self._cur_key = (der, key, title)
        self._render_key(der, key, title)

    def _render_key(self, der, key, title):
        if der:
            left = self._cert_text(der, title)
        else:
            left = ("【%s】\n\n没有附带证书（只有密钥）。\n"
                    "若要查看证书字段，请从证书文件或内置官方样板读取。" % title)
        if key is None and der:
            key = x509.load_der_x509_certificate(der).public_key()
        right = (self._key_params_text(key, extra_head="【%s】" % title,
                                       radix=self.var_radix.get())
                 if key else "（无可解析的密钥）")
        for box, txt in ((self.txt_certinfo, left), (self.txt_keyinfo, right)):
            self._fill_text(box, txt, readonly=False)

    def _export_key_params(self):
        p = filedialog.asksaveasfilename(defaultextension=".txt", initialfile="key_params.txt",
                                         filetypes=[("text", "*.txt")])
        if not p:
            return
        with open(p, "w", encoding="utf-8") as f:
            f.write(self.txt_certinfo.get("1.0", "end").rstrip() + "\n\n" +
                    "=" * 60 + "\n\n" + self.txt_keyinfo.get("1.0", "end").rstrip())
        self.log("参数已导出：%s" % p)

    def _copy_key_all(self):
        self.clipboard_clear()
        self.clipboard_append(self.txt_certinfo.get("1.0", "end").rstrip() + "\n\n" +
                              self.txt_keyinfo.get("1.0", "end").rstrip())
        self.status.set("已复制证书信息与密钥参数")

    # ================================================================ Tab 9 创建证书
    def _tab_custom(self):
        f = tk.Frame(self.nb, bg=SKY_50, padx=14, pady=12)
        self.nb.add(f, text="⑨ 创建证书")

        pane = tk.PanedWindow(f, orient="horizontal", bg=SKY_50, sashwidth=6, bd=0)
        pane.pack(fill="both", expand=True)
        lf = tk.Frame(pane, bg=SKY_50)
        outer, card = self._card(lf, "链结构与字段")
        outer.pack(fill="both", expand=True)

        r = 0
        self._lab(card, "层数").grid(row=r, column=0, sticky="w", pady=4)
        self.var_layers = tk.StringVar(value="3")
        cb = ttk.Combobox(card, textvariable=self.var_layers, width=6, state="readonly",
                          values=["2", "3", "4"])
        cb.grid(row=r, column=1, sticky="w", padx=(10, 26))
        cb.bind("<<ComboboxSelected>>", self._custom_layers_changed)
        self._lab(card, "第 0 层自签根；中间层为 CA；最后一层是终端证书", fg=DIM,
                  font=FONT_SM).grid(row=r, column=2, columnspan=4, sticky="w")

        r += 1
        self._lab(card, "RSA 位数").grid(row=r, column=0, sticky="w", pady=4)
        self.var_c_bits = tk.StringVar(value="2048")
        ttk.Combobox(card, textvariable=self.var_c_bits, width=6, state="readonly",
                     values=["1024", "2048", "3072", "4096"]).grid(row=r, column=1, sticky="w", padx=(10, 26))
        self._lab(card, "序列号起点").grid(row=r, column=2, sticky="w", padx=(0, 8))
        self.var_c_serial = tk.StringVar(value="06A5")
        ttk.Entry(card, textvariable=self.var_c_serial, width=10).grid(row=r, column=3, sticky="w")
        self._lab(card, "十六进制，逐层 +1", fg=DIM, font=FONT_SM).grid(row=r, column=4, sticky="w")

        r += 1
        self._lab(card, "末层 EKU").grid(row=r, column=0, sticky="w", pady=4)
        self.var_c_eku = tk.StringVar(value="codeSigning")
        ttk.Combobox(card, textvariable=self.var_c_eku, width=14, state="readonly",
                     values=["codeSigning", "serverAuth", "clientAuth", "emailProtection", "无"]
                     ).grid(row=r, column=1, sticky="w", padx=(10, 26))
        self.var_c_ns = tk.BooleanVar(value=False)
        ttk.Checkbutton(card, text="末层加 Netscape Cert Type（Object signing）",
                        variable=self.var_c_ns).grid(row=r, column=2, columnspan=3, sticky="w")

        # 组织字段（C/ST/L/O/OU 各一行两列）
        r += 1
        self.var_c_org = []
        for pair in (("O", "Motorola Inc", "OU", "Mobile Devices"),
                     ("C", "US", "ST", "Illinois"),
                     ("L", "Libertyville", "CN 前缀", "")):
            col = 0
            for lbl, dflt in ((pair[0], pair[1]), (pair[2], pair[3])):
                if lbl == "CN 前缀":
                    break
                self._lab(card, lbl).grid(row=r, column=col, sticky="w", pady=3)
                v = tk.StringVar(value=dflt)
                self.var_c_org.append(v)
                ttk.Entry(card, textvariable=v, width=22).grid(row=r, column=col + 1, sticky="w", padx=(8, 26))
                col += 2
            r += 1

        self._lab(card, "各层 CN（按层数从上往下取）").grid(row=r, column=0, columnspan=2,
                                                    sticky="w", pady=(8, 2))
        r += 1
        self.var_cn = []
        self.cn_entries = []
        defaults = ["Custom Root CA", "Custom Intermediate CA", "Custom Issuing CA", "Custom Signing Cert"]
        for i, d in enumerate(defaults):
            self._lab(card, "第 %d 层" % i).grid(row=r, column=0, sticky="w", pady=2)
            v = tk.StringVar(value=d)
            self.var_cn.append(v)
            e = ttk.Entry(card, textvariable=v, width=52)
            e.grid(row=r, column=1, columnspan=3, sticky="w", padx=(10, 0))
            self.cn_entries.append(e)
            r += 1

        bar = tk.Frame(card, bg=WHITE)
        bar.grid(row=r, column=0, columnspan=5, sticky="w", pady=(12, 0))
        ttk.Button(bar, text="生成自定义链", style="Accent.TButton",
                   command=self._custom_gen).pack(side="left")
        ttk.Button(bar, text="导出到目录", command=self._custom_export).pack(side="left", padx=10)
        ttk.Button(bar, text="载入为当前链（供 ② 校验用）",
                   command=self._custom_use).pack(side="left")

        rf = tk.Frame(pane, bg=SKY_50)
        lb = tk.Frame(rf, bg=SKY_50)
        lb.pack(fill="both", expand=True, padx=(10, 0))
        tk.Label(lb, text="生成结果 / 逐层自检", bg=SKY_50, fg=SKY_700, font=FONT_SM).pack(anchor="w", pady=(0, 4))
        body = tk.Frame(lb, bg=SKY_50)
        body.pack(fill="both", expand=True)
        self.txt_custom = self._frame_text(body, height=12)
        pane.add(lf, minsize=int(520 * min(DPI_SCALE, 1.6)))
        pane.add(rf, minsize=int(360 * min(DPI_SCALE, 1.6)))
        self.split_custom = pane
        pane.bind("<ButtonRelease-1>", lambda e: setattr(self, "_custom_split_done", True))
        self.after(500, lambda: self._split_ratio(pane, 0.45, "_custom_split_done", "_custom_split_tries"))
        self._custom_layers_changed()

    def _custom_layers_changed(self, _evt=None):
        n = int(self.var_layers.get())
        for i, e in enumerate(self.cn_entries):
            e.configure(state="normal" if i < n else "disabled")

    def _custom_gen(self):
        n = int(self.var_layers.get())
        names = [v.get().strip() for v in self.var_cn][:n]
        if any(not x for x in names):
            messagebox.showinfo("参数", "层数对应的 CN 不能为空。")
            return
        try:
            serial = int(self.var_c_serial.get().strip() or "06A5", 16)
        except ValueError:
            messagebox.showinfo("参数", "序列号起点要写十六进制，例如 06A5。")
            return
        bits = int(self.var_c_bits.get())
        o, ou, c, st, l = [v.get().strip() for v in self.var_c_org]
        eku = None if self.var_c_eku.get() == "无" else self.var_c_eku.get()
        ns = bool(self.var_c_ns.get())
        self.status.set("正在生成自定义链…")

        def work():
            ch = fg.CustomChain(names, bits=bits, o=o, ou=ou, c=c, st=st, l=l,
                                serial_start=serial, leaf_eku=eku, ns_cert_type=ns).generate()
            msgs = ch.verify_structure()
            self.q.put(("custom", ch))
            self.q.put(("text", (self.txt_custom, "\n".join(msgs))))
            for m in msgs:
                self.q.put(("log", "  " + m))
            self.q.put(("status", "自定义链已生成（%d 层）" % len(ch.ders)))

        self._run(work)

    def _custom_export(self):
        if not self.custom:
            messagebox.showinfo("导出", "还没有生成自定义链。")
            return
        d = filedialog.askdirectory(initialdir=self.var_out.get() if hasattr(self, "var_out") else self.last_dir)
        if not d:
            return
        sub = os.path.join(d, "custom_chain")
        paths = self.custom.dump(sub)
        self.log("自定义链已导出：%s（%d 组文件）" % (sub, len(paths)))
        self.status.set("已导出到 %s" % sub)

    def _custom_use(self):
        if not self.custom:
            messagebox.showinfo("载入", "还没有生成自定义链。")
            return
        self.chain = self.custom
        self.chain_dir = ""
        try:
            self._policy_autofill()
        except Exception:
            pass
        try:
            nm = getattr(self.custom, "names", None)
            self._set_active_badge("当前证书链：自定义链（%d 层）"
                                   % (len(nm) if nm else 0))
            self.log("【当前使用证书链】已切换为自定义链；其余链仅作备份。")
            self._refresh_store_list()
        except Exception:
            pass
        self.status.set("已将自定义链设为当前链（② 页校验、⑦ 页密钥详情同步生效）")
        self.log("当前链已切换为自定义链：%s" % " / ".join(self.custom.names))

    # ================================================================ Tab 10 复刻证书
    def _tab_clone(self):
        f = tk.Frame(self.nb, bg=SKY_50, padx=14, pady=12)
        self.nb.add(f, text="⑩ 复刻证书")

        outer, card = self._card(f, "模板与签发方式")
        outer.pack(fill="x")

        r = 0
        self._lab(card, "模板证书").grid(row=r, column=0, sticky="w", pady=4)
        self.var_clone_src = tk.StringVar(value="官方·固件域根 (943 B)")
        cmb = ttk.Combobox(card, textvariable=self.var_clone_src, width=26, state="readonly",
                           values=["官方·固件域根 (943 B)", "官方·应用签名证书 (1029 B)", "本地文件…"])
        cmb.grid(row=r, column=1, sticky="w", padx=(10, 20))
        cmb.bind("<<ComboboxSelected>>", self._clone_src_changed)
        self.var_clone_file = tk.StringVar()
        ttk.Entry(card, textvariable=self.var_clone_file, width=44).grid(row=r, column=2, columnspan=3, sticky="w")
        ttk.Button(card, text="选文件…", command=self._clone_pick).grid(row=r, column=5, sticky="w", padx=(6, 0))

        r += 1
        self._lab(card, "新密钥").grid(row=r, column=0, sticky="w", pady=4)
        self.var_clone_key = tk.StringVar(value="自动生成新密钥")
        cmb2 = ttk.Combobox(card, textvariable=self.var_clone_key, width=26, state="readonly",
                            values=["自动生成新密钥", "当前链·域根私钥", "当前链·签名证书私钥",
                                    "当前链·HAB CA 私钥"])
        cmb2.grid(row=r, column=1, sticky="w", padx=(10, 20))
        self._lab(card, "自动生成时位数").grid(row=r, column=2, sticky="w")
        self.var_clone_bits = tk.StringVar(value="2048")
        ttk.Combobox(card, textvariable=self.var_clone_bits, width=8, state="readonly",
                     values=["1024", "2048", "3072"]).grid(row=r, column=3, sticky="w", padx=(8, 0))

        r += 1
        self._lab(card, "签发方式").grid(row=r, column=0, sticky="w", pady=4)
        self.var_clone_sign = tk.StringVar(value="强制自签")
        ttk.Combobox(card, textvariable=self.var_clone_sign, width=26, state="readonly",
                     values=["强制自签（issuer = 复刻后 subject）",
                             "由当前链域根签发（需要先建链）"]
                     ).grid(row=r, column=1, sticky="w", padx=(10, 20))
        self._lab(card, "模板非自签时，选自签会丢掉原 issuer", fg=DIM, font=FONT_SM
                  ).grid(row=r, column=2, columnspan=4, sticky="w")

        r += 1
        self._lab(card, "序列号").grid(row=r, column=0, sticky="w", pady=4)
        self.var_clone_serial = tk.StringVar(value="照抄模板")
        ttk.Combobox(card, textvariable=self.var_clone_serial, width=18, state="readonly",
                     values=["照抄模板", "自定义"]).grid(row=r, column=1, sticky="w", padx=(10, 20))
        self.var_clone_serial_v = tk.StringVar(value="")
        ttk.Entry(card, textvariable=self.var_clone_serial_v, width=14).grid(row=r, column=2, sticky="w")
        self._lab(card, "自定义时填十六进制", fg=DIM, font=FONT_SM).grid(row=r, column=3, sticky="w")

        r += 1
        self._lab(card, "有效期").grid(row=r, column=0, sticky="w", pady=4)
        self.var_clone_valid = tk.StringVar(value="照抄模板")
        ttk.Combobox(card, textvariable=self.var_clone_valid, width=18, state="readonly",
                     values=["照抄模板", "延长到 2049-12-31"]).grid(row=r, column=1, sticky="w", padx=(10, 20))

        bar = tk.Frame(card, bg=WHITE)
        bar.grid(row=r + 1, column=0, columnspan=6, sticky="w", pady=(12, 0))
        ttk.Button(bar, text="复刻证书", style="Accent.TButton",
                   command=self._clone_run).pack(side="left")
        ttk.Button(bar, text="导出 DER / PEM", command=self._clone_export).pack(side="left", padx=10)

        lb = tk.Frame(f, bg=SKY_50)
        lb.pack(fill="both", expand=True, pady=(10, 0))
        tk.Label(lb, text="复刻结果（字段照抄 / 替换项逐条列出）", bg=SKY_50, fg=SKY_700,
                 font=FONT_SM).pack(anchor="w", pady=(0, 4))
        body = tk.Frame(lb, bg=SKY_50)
        body.pack(fill="both", expand=True)
        self.txt_clone = self._frame_text(body, height=12)
        self._clone_src_changed()

    def _clone_src_changed(self, _evt=None):
        v = self.var_clone_src.get()
        if v == "本地文件…":
            self._clone_pick()

    def _clone_pick(self):
        p = filedialog.askopenfilename(filetypes=[("cert", "*.cer *.crt *.der *.pem"), ("all", "*.*")])
        if p:
            self.var_clone_file.set(p)
            self.var_clone_src.set("本地文件…")

    def _clone_template_der(self):
        v = self.var_clone_src.get()
        if v.startswith("官方·固件域根"):
            return fg.official_root_der()
        if v.startswith("官方·应用签名证书"):
            return fg.official_leaf_der()
        p = self.var_clone_file.get().strip()
        if not p or not os.path.isfile(p):
            raise ValueError("没有选择模板证书文件。")
        return fg.load_cert_any(p)

    def _clone_run(self):
        try:
            tpl = self._clone_template_der()
        except Exception as e:
            messagebox.showinfo("模板", str(e))
            return
        ks = self.var_clone_key.get()
        nbits = int(self.var_clone_bits.get())
        force_self = self.var_clone_sign.get().startswith("强制自签")
        serial_mode = self.var_clone_serial.get()
        try:
            serial = int(self.var_clone_serial_v.get().strip(), 16) if serial_mode == "自定义" else None
        except ValueError:
            messagebox.showinfo("序列号", "自定义序列号要写十六进制。")
            return
        keep_valid = self.var_clone_valid.get() == "照抄模板"
        self.status.set("正在复刻…")

        def work():
            if ks == "自动生成新密钥":
                new_key = fg.rsa.generate_private_key(public_exponent=65537, key_size=nbits)
            else:
                if not self.chain:
                    raise ValueError("当前没有链，无法取链上的私钥。")
                new_key = {"当前链·域根私钥": self.chain.root_key,
                           "当前链·签名证书私钥": self.chain.leaf_key,
                           "当前链·HAB CA 私钥": self.chain.hab_key}[ks]
                if new_key is None:
                    raise ValueError("这条链是导入的，没有对应的私钥。")
            signer_key = signer_der = None
            if not force_self:
                if not self.chain:
                    raise ValueError("选择“由当前链域根签发”前需要先在①创建证链。")
                signer_key, signer_der = self.chain.root_key, self.chain.root_der
            nb = na = None
            if not keep_valid:
                nb, na = fg.EXTENDED_ROOT_VALID[0], fg.EXTENDED_ROOT_VALID[1]
            res = fg.clone_cert(tpl, new_key, signer_key=signer_key, signer_der=signer_der,
                                keep_serial=(serial is None), serial=serial,
                                keep_validity=keep_valid, nb=nb, na=na,
                                force_self_signed=force_self)
            res["key"] = new_key
            old = fg.cert_detail(tpl)
            new = fg.cert_detail(res["der"])
            L = ["【复刻结果】", "",
                 "Subject   : %s" % res["subject"],
                 "Issuer    : %s" % res["issuer"],
                 "序列号    : %X" % res["serial"],
                 "有效期    : %s → %s (UTC)" % (res["not_before"].strftime("%Y-%m-%d %H:%M:%S"),
                                                res["not_after"].strftime("%Y-%m-%d %H:%M:%S")),
                 "DER 长度  : %d B（模板 %d B）" % (len(res["der"]), len(tpl)),
                 "公钥位数  : %d（模板 %d）" % (new["pub"].get("bits", 0), old["pub"].get("bits", 0)),
                 "指纹 SHA1 : %s" % new["sha1"], ""]
            L.append("—— 照抄 / 替换明细 ——")
            L += ["  " + n for n in res["notes"]]
            ext_new = len(x509.load_der_x509_certificate(res["der"]).extensions)
            ext_old = len(x509.load_der_x509_certificate(tpl).extensions)
            L += ["", "扩展数量 : %d（模板 %d）" % (ext_new, ext_old)]
            body = "\n".join(L)
            self.q.put(("clone", res))
            self.q.put(("text", (self.txt_clone, body)))
            self.q.put(("status", "复刻完成"))

        self._run(work)

    def _clone_export(self):
        if not self.clone_result:
            messagebox.showinfo("导出", "还没有复刻结果。")
            return
        d = filedialog.askdirectory(initialdir=self.last_dir)
        if not d:
            return
        res = self.clone_result
        base = os.path.join(d, "cloned_cert")
        with open(base + ".der", "wb") as fh:
            fh.write(res["der"])
        with open(base + ".cer", "wb") as fh:
            fh.write(fg.pem_of(res["der"]))
        with open(base + ".key.pem", "wb") as fh:
            fh.write(res["key"].private_bytes(serialization.Encoding.PEM,
                                              serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
        self.log("复刻证书已导出：%s(.der/.cer/.key.pem)" % base)
        self.status.set("已导出复刻证书")

    # ================================================================ Tab 5 桌面项
    def _nd_card(self, parent, title, keys, width=16):
        outer, card = self._card(parent, title, pad=6)
        outer.pack(fill="both", expand=True, pady=(0, 6))
        for r, k in enumerate(keys):
            self._lab(card, self.ND_LABELS[k], font=FONT_SM).grid(row=r, column=0, sticky="w", pady=1)
            if k in ("UserID", "GroupID"):
                ttk.Combobox(card, textvariable=self.nd_vars[k], width=width, font=FONT_SM,
                             state="normal", values=["root", "ezx"]).grid(
                    row=r, column=1, sticky="we", padx=(6, 0), pady=1)
                continue
            ttk.Entry(card, textvariable=self.nd_vars[k], width=width, font=FONT_SM).grid(
                row=r, column=1, sticky="we", padx=(6, 0), pady=1)
        card.columnconfigure(1, weight=1)
        return card

    def _tab_desktop(self):
        f = tk.Frame(self.nb, bg=SKY_50, padx=10, pady=8)
        self.nb.add(f, text="③ 注册键值")

        self.nd_vars = {k: tk.StringVar(value=v) for k, v in self.ND_DEFAULTS.items()}
        self.var_nd_file = self.nd_vars["File"]
        self.var_nd_name = self.nd_vars["Name"]
        self.var_nd_exec = self.nd_vars["Exec"]
        self.var_nd_comment = self.nd_vars["Comment"]
        self.var_nd_icon = self.nd_vars["Icon"]
        self.var_nd_bigicon = self.nd_vars["BigIcon"]
        self.var_nd_vendor = self.nd_vars["Vendor"]
        self.var_nd_daemon = self.nd_vars["Daemon"]
        self.var_nd_type = self.nd_vars["Type"]
        self.var_nd_dir = self.nd_vars["Directory"]
        self.var_nd_domain = self.nd_vars["Domain"]
        self.var_nd_osver = self.nd_vars["OsVersion"]
        self.var_nd_region = self.nd_vars["Region"]
        self.var_nd_appid = self.nd_vars["AppID"]
        self.var_nd_prog = tk.StringVar(value="")
        self.var_nd_sep = tk.StringVar(value="=")
        self.var_nd_tpl = tk.StringVar(value="MScreen（信安易卫士·完整）")

        body = tk.Frame(f, bg=SKY_50)
        body.pack(fill="x")
        for c in (0, 1, 2):
            body.columnconfigure(c, weight=1, uniform="nd")
        left = tk.Frame(body, bg=SKY_50)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        mid = tk.Frame(body, bg=SKY_50)
        mid.grid(row=0, column=1, sticky="nsew", padx=(0, 8))
        right = tk.Frame(body, bg=SKY_50)
        right.grid(row=0, column=2, sticky="nsew")

        self._nd_card(left, "一 · 名称与执行", self.ND_GROUP["一 · 名称与执行"], width=14)
        self._nd_card(mid, "二 · 图标与类型", self.ND_GROUP["二 · 图标与类型"], width=13)
        self._lab(mid,
                  "留空的键不写进文件；\n两条 EzXApp 专有键不在这里手填，\n保存或签名时缺失会自动补齐。",
                  fg=DIM, bg=SKY_50, font=FONT_SM, wraplength=self._wrap(330)).pack(
                      anchor="w", padx=4, pady=(2, 0))
        self._nd_card(right, "三 · 权限与位置", self.ND_GROUP["三 · 权限与位置"], width=13)

        outer, card = self._card(f, "四 · 模板 / 签名对象 / 生成", pad=8)
        outer.pack(fill="x", pady=(0, 6))

        row_t = tk.Frame(card, bg=WHITE)
        row_t.pack(fill="x")
        self._lab(row_t, "模板").pack(side="left")
        self.cb_nd_tpl = ttk.Combobox(row_t, textvariable=self.var_nd_tpl, state="readonly",
                                      values=list(self.ND_TPL.keys()), width=26)
        self.cb_nd_tpl.pack(side="left", padx=(6, 8))
        ttk.Button(row_t, text="套用模板", command=self._nd_apply_tpl).pack(side="left")
        ttk.Button(row_t, text="从真机读取…", command=self._nd_dev_read).pack(side="left", padx=(10, 0))
        ttk.Button(row_t, text="载入本地文件…", command=self._desktop_load).pack(side="left", padx=(10, 0))
        ttk.Button(row_t, text="校验字段", command=self._desktop_validate).pack(side="left", padx=(10, 0))
        ttk.Button(row_t, text="检查两条目", command=self._nd_check_entries).pack(side="left", padx=(10, 0))
        ttk.Button(row_t, text="图标自检", command=self._nd_icon_check).pack(side="left", padx=(8, 0))
        self._lab(row_t, "分隔符").pack(side="left", padx=(14, 4))
        ttk.Combobox(row_t, textvariable=self.var_nd_sep, width=6, state="readonly",
                     values=[" = ", "="]).pack(side="left")

        row_p = tk.Frame(card, bg=WHITE)
        row_p.pack(fill="x", pady=(8, 0))
        self._lab(row_p, "签名对象程序").pack(side="left")
        ttk.Entry(row_p, textvariable=self.var_nd_prog, width=48).pack(side="left", padx=6)
        ttk.Button(row_p, text="选文件…", command=self._pick_nd_prog).pack(side="left")
        ttk.Button(row_p, text="用 4/1 页的 leaf", command=self._desktop_use_chain).pack(side="left", padx=(10, 0))

        b2 = tk.Frame(card, bg=WHITE)
        b2.pack(fill="x", pady=(10, 0))
        ttk.Button(b2, text="① 一键生成 .desktop（新证书 + 新密文）", style="Accent.TButton",
                   command=self._one_click_desktop).pack(side="left")
        ttk.Button(b2, text="生成预览", command=lambda: self._new_desktop(False)).pack(side="left", padx=(10, 0))
        ttk.Button(b2, text="生成并保存", command=self._new_desktop_save).pack(side="left", padx=8)
        ttk.Button(b2, text="生成 + 注入签名", command=self._new_desktop_sign).pack(side="left")
        ttk.Button(b2, text="同步两条目（证书 + Exec）", command=self._nd_sync_now).pack(side="left", padx=(8, 0))
        ttk.Button(b2, text="保存下面的文本", command=self._desktop_save).pack(side="left", padx=(14, 0))
        self.lab_nd_state = self._lab(b2, "两条目：未检查", fg=DIM, font=FONT_SM)
        self.lab_nd_state.pack(side="left", padx=(18, 0))

        wrap = tk.Frame(f, bg=SKY_50)
        wrap.pack(fill="both", expand=True, pady=(4, 0))
        self.txt_desk = self._frame_text(wrap, height=8, font=MONO)
        self.txt_desk.configure(wrap="none")
        self.txt_desk.insert("1.0", self._nd_text())
        self._lab(f, "上面的文本框是最终落盘内容，可手工改；签名只覆盖 Exec 指向的那一个程序文件。",
                  fg=DIM, bg=SKY_50, font=FONT_SM).pack(anchor="w", pady=(4, 0))

    # ================================================================ v2.8 Windows 证书工具 / PFX
    def _open_cert_system(self):
        p = filedialog.askopenfilename(
            initialdir=self.last_dir,
            filetypes=[("证书 / PFX", "*.cer *.der *.crt *.pem *.pfx *.p12"), ("all", "*.*")],
            title="选一个证书交给系统查看器")
        if not p:
            return
        try:
            fg.open_with_system(p)
            self.log("已用系统查看器打开：%s" % p)
            self.status.set("系统查看器：%s" % os.path.basename(p))
        except Exception as e:
            messagebox.showwarning("系统查看器", "打不开：%s" % e)

    def _open_cert_store(self, scope):
        try:
            fg.open_cert_store(scope)
            self.log("已打开系统证书管理器：%s" % ("certlm.msc（计算机）" if scope == "machine"
                                               else "certmgr.msc（当前用户）"))
            self.status.set("证书管理器：%s" % ("计算机" if scope == "machine" else "当前用户"))
        except Exception as e:
            messagebox.showwarning("证书管理器", "打不开 %s：%s"
                                   % ("certlm.msc" if scope == "machine" else "certmgr.msc", e))

    def _pfx_list(self, d):
        """列出目录里现成的 pfx / p12（只列这一层，按修改时间倒序）。"""
        out = []
        if d and os.path.isdir(d):
            for fn in os.listdir(d):
                if fn.lower().endswith((".pfx", ".p12")):
                    p = os.path.join(d, fn)
                    try:
                        st = os.stat(p)
                    except OSError:
                        continue
                    out.append((p, st.st_size, st.st_mtime))
        out.sort(key=lambda x: -x[2])
        return out


    def _open_pfx_any(self):
        """选一个 pfx 交给 Windows 默认程序（证书导入向导）。"""
        p = filedialog.askopenfilename(
            title="选一个 pfx 用系统默认程序打开",
            initialdir=self.last_dir or None,
            filetypes=[("pfx", "*.pfx *.p12"), ("全部", "*.*")])
        if not p:
            return
        try:
            fg.open_with_system(p)
            self.log("用系统默认程序打开 PFX：%s" % os.path.basename(p))
        except Exception as e:
            messagebox.showwarning("PFX", "打不开：%s" % e)

    def _create_pfx_dialog(self):
        """证书 + 私钥（可带域根/HAB CA）→ PKCS#12；可指定目录与文件名，并列出目录里已有的 pfx。"""
        dlg = CenterToplevel(self)
        dlg.title("创建 PFX（PKCS#12）")
        dlg.configure(bg=SKY_50)
        dlg.geometry(geo_px(940, 640))
        dlg.transient(self)
        outer, card = self._card(dlg, "证书 + 私钥打包成 .pfx；可一并带上域根与 HAB CA，导入后链就完整了",
                                 pad=12)
        outer.pack(fill="both", expand=True, padx=12, pady=12)

        v_cert = tk.StringVar(value=self.var_leaf.get().strip())
        v_key = tk.StringVar(value=self.var_key.get().strip())
        d0 = self.var_out.get().strip() or self.last_dir
        v_dir = tk.StringVar(value=d0)
        v_name = tk.StringVar(value="E6_%s.pfx" % (self.chain.dom if getattr(self, "chain", None) else "chain"))
        v_pwd = tk.StringVar()
        v_chain = tk.BooleanVar(value=True)
        v_sel = tk.StringVar()

        r = 0
        for lab, var, filt in (("证书（leaf）", v_cert, [("证书", "*.cer *.der *.crt *.pem"), ("all", "*.*")]),
                               ("私钥（PEM）", v_key, [("私钥", "*.pem *.key"), ("all", "*.*")])):
            self._lab(card, lab).grid(row=r, column=0, sticky="w", pady=4)
            ttk.Entry(card, textvariable=var, width=62).grid(row=r, column=1, columnspan=2,
                                                             sticky="we", padx=8, pady=4)
            card.columnconfigure(1, weight=1)
            ttk.Button(card, text="选择…",
                       command=lambda v=var, f=filt: v.set(
                           filedialog.askopenfilename(initialdir=self.last_dir, filetypes=f) or v.get())
                       ).grid(row=r, column=3, pady=4)
            r += 1

        self._lab(card, "保存目录").grid(row=r, column=0, sticky="w", pady=4)
        ttk.Entry(card, textvariable=v_dir, width=62).grid(row=r, column=1, columnspan=2,
                                                          sticky="we", padx=8, pady=4)
        ttk.Button(card, text="选择目录…",
                   command=lambda: v_dir.set(filedialog.askdirectory(initialdir=v_dir.get() or None)
                                             or v_dir.get())).grid(row=r, column=3, pady=4)
        r += 1
        self._lab(card, "文件名").grid(row=r, column=0, sticky="w", pady=4)
        ttk.Entry(card, textvariable=v_name, width=34).grid(row=r, column=1, sticky="w", padx=8, pady=4)
        self._lab(card, "pfx 密码").grid(row=r, column=2, sticky="e", padx=(6, 0))
        ttk.Entry(card, textvariable=v_pwd, width=18, show="*").grid(row=r, column=3, sticky="w", pady=4)
        r += 1
        ttk.Checkbutton(card, text="同时装入当前链的域根与 HAB CA（推荐，导入后证书链完整）",
                        variable=v_chain).grid(row=r, column=0, columnspan=4, sticky="w", pady=(2, 0))
        r += 1
        self._lab(card, "密码留空 = 无密码 pfx；文件名不带 .pfx 会自动补。同名文件存在时会先问一句再覆盖。",
                  fg=DIM, font=FONT_SM).grid(row=r, column=0, columnspan=4, sticky="w", pady=(2, 0))
        r += 1

        # ---- 已有的 pfx 列表
        self._lab(card, "这个目录里已有的 pfx（双击 = 用系统默认打开）").grid(
            row=r, column=0, columnspan=4, sticky="w", pady=(8, 2))
        r += 1
        lw = tk.Frame(card, bg=WHITE)
        lw.grid(row=r, column=0, columnspan=4, sticky="we", pady=2)
        lb = tk.Listbox(lw, height=5, font=MONO, bg=SKY_50, fg=INK, bd=1, relief="solid",
                        highlightthickness=0, selectmode="browse")
        lsb = ttk.Scrollbar(lw, orient="vertical", command=lb.yview)
        lb.configure(yscrollcommand=lsb.set)
        lsb.pack(side="right", fill="y")
        lb.pack(side="left", fill="both", expand=True)
        r += 1

        def refresh():
            lb.delete(0, "end")
            items = self._pfx_list(v_dir.get().strip())
            for p, size, mt in items:
                lb.insert("end", "%-46s %8.1f KB   %s"
                          % (os.path.basename(p), size / 1024.0,
                             time.strftime("%Y-%m-%d %H:%M", time.localtime(mt))))
                lb.itemconfigure("end", foreground=(INK if size else DIM))
            if not items:
                lb.insert("end", "（这个目录里还没有 pfx）")
            return items

        def picked():
            i = lb.curselection()
            items = self._pfx_list(v_dir.get().strip())
            if not i or i[0] >= len(items):
                return None
            return items[i[0]][0]

        def open_sel(evt=None):
            p = picked()
            if not p:
                messagebox.showinfo("PFX", "先在上面选一个 pfx。")
                return
            try:
                fg.open_with_system(p)
                self.log("用系统默认程序打开：%s" % os.path.basename(p))
            except Exception as e:
                messagebox.showwarning("PFX", "打不开：%s" % e)

        lb.bind("<Double-Button-1>", open_sel)
        lb.bind("<<ListboxSelect>>", lambda e: v_sel.set(picked() or ""))

        bar2 = tk.Frame(card, bg=WHITE)
        bar2.grid(row=r, column=0, columnspan=4, sticky="w", pady=(6, 0))
        ttk.Button(bar2, text="刷新列表", command=refresh).pack(side="left")
        ttk.Button(bar2, text="用系统默认打开选中项", command=open_sel).pack(side="left", padx=8)
        ttk.Button(bar2, text="打开所在目录",
                   command=lambda: (os.startfile(v_dir.get().strip())
                                    if os.path.isdir(v_dir.get().strip()) else None)
                   ).pack(side="left")
        r += 1

        bar = tk.Frame(card, bg=WHITE)
        bar.grid(row=r, column=0, columnspan=4, sticky="w", pady=(10, 0))

        def go():
            cert_p, key_p = v_cert.get().strip(), v_key.get().strip()
            d = v_dir.get().strip()
            nm = v_name.get().strip()
            if not (cert_p and os.path.isfile(cert_p) and key_p and os.path.isfile(key_p)):
                messagebox.showwarning("创建 PFX", "证书或私钥文件不存在。")
                return
            if not d or not os.path.isdir(d):
                messagebox.showwarning("创建 PFX", "先选一个存在的保存目录。")
                return
            if not nm:
                messagebox.showwarning("创建 PFX", "先写文件名。")
                return
            if not nm.lower().endswith((".pfx", ".p12")):
                nm += ".pfx"
            out = os.path.join(d, nm)
            if os.path.exists(out) and not messagebox.askyesno(
                    "覆盖", "同名文件已存在：\n%s\n\n要覆盖它吗？（原来的会先备份成 .bak）" % out):
                return
            try:
                der = fg.load_cert_any(cert_p)
                key = fg.load_key_any(key_p)
                if not hasattr(key, "private_numbers"):
                    raise ValueError("所选文件是公钥，创建 pfx 需要私钥")
                extras = []
                ch = getattr(self, "chain", None)
                if v_chain.get() and ch is not None:
                    for nm2 in ("root_der", "hab_der"):
                        d2 = getattr(ch, nm2, None)
                        if d2:
                            extras.append(d2)
                if os.path.exists(out):
                    bak = out + ".bak." + time.strftime("%Y%m%d_%H%M%S")
                    try:
                        shutil.copy2(out, bak)
                        self.log("旧 pfx 已备份：%s" % os.path.basename(bak))
                    except Exception:
                        pass
                r2 = fg.make_pfx(der, key, out, v_pwd.get().strip() or None, extras)
            except Exception as e:
                messagebox.showwarning("创建 PFX", "创建失败：%s" % e)
                return
            self.log("✓ 已创建 PFX：%s（%.1f KB，含 %d 张中间/根证书，%s）"
                     % (out, r2["size"] / 1024.0, r2["chain_len"],
                        "有密码" if r2["encrypted"] else "无密码"))
            self.log("   Subject：%s" % r2["subject"])
            self.status.set("PFX 已创建：%s" % os.path.basename(out))
            refresh()
            try:
                if messagebox.askyesno("完成", "PFX 已创建：\n%s\n\n现在用系统默认程序打开它吗？" % out):
                    fg.open_with_system(out)
            except Exception:
                pass
            dlg.destroy()

        ttk.Button(bar, text="创建", style="Accent.TButton", command=go).pack(side="left")
        ttk.Button(bar, text="查看 / 管理 pfx…", command=self._pfx_tool_dialog).pack(side="left", padx=8)
        ttk.Button(bar, text="关闭", command=dlg.destroy).pack(side="left")
        self._lab(bar, "列表里的 pfx 双击就能交给 Windows 证书导入向导。",
                  fg=DIM, font=FONT_SM).pack(side="left", padx=10)

        refresh()

    def _pfx_import(self, preset=None):
        """.pfx → 落地为 cert.pem + key.pem，并填进 ②/⑦ 的证书与私钥栏。"""
        from tkinter import simpledialog
        from cryptography.hazmat.primitives import serialization as _ser
        p = preset or filedialog.askopenfilename(
            title="选择 PFX / P12", filetypes=[("PFX", "*.pfx *.p12"), ("all", "*.*")])
        if not p:
            return
        self._remember(p)
        pwd = self._ask_pwd("PFX 密码", "这个 pfx 有密码就填（没有直接留空）：")
        if pwd is None:
            return
        try:
            info = fg.read_pfx(p, pwd or None)
        except Exception as e:
            messagebox.showwarning("导入 PFX", str(e))
            return
        if info.get("key") is None or info.get("leaf") is None:
            messagebox.showwarning("导入 PFX", "这个 pfx 里没有私钥或没有签名证书，无法用来签名。")
            return
        out_dir = self.var_out.get().strip() if hasattr(self, "var_out") else ""
        if not out_dir or not os.path.isdir(out_dir):
            out_dir = filedialog.askdirectory(title="证书/私钥保存目录")
            if not out_dir:
                return
        sub = os.path.join(out_dir, "pfx_import")
        os.makedirs(sub, exist_ok=True)
        stem = os.path.splitext(os.path.basename(p))[0]
        cert_pem = os.path.join(sub, stem + ".cert.pem")
        key_pem = os.path.join(sub, stem + ".key.pem")
        der = info["leaf"].public_bytes(_ser.Encoding.DER)
        with open(cert_pem, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(fg.pem_cert(der) if hasattr(fg, "pem_cert") else
                     "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n"
                     % base64.b64encode(der).decode())
        kpw = self._ask_pwd("私钥口令",
                            "给落盘的私钥加个口令（留空 = 不加密）；加密后是 PKCS#8 加密 PEM。")
        if kpw:
            enc = _ser.BestAvailableEncryption(kpw.encode("utf-8"))
        else:
            enc = _ser.NoEncryption()
        with open(key_pem, "wb") as fh:
            fh.write(info["key"].private_bytes(encoding=_ser.Encoding.PEM,
                                               format=_ser.PrivateFormat.PKCS8,
                                               encryption_algorithm=enc))
        self.var_leaf.set(cert_pem)
        self.var_key.set(key_pem)
        b = fg.cert_brief(der)
        self.log("✓ 已从 %s 导入：%s（RSA %d 位，含中间/根 %d 张）"
                 % (os.path.basename(p), b["subject"], info["key_bits"], info["chain_len"]))
        self.log("  证书 → %s\n  私钥 → %s" % (cert_pem, key_pem))
        if kpw:
            self.log("  私钥已用口令加密（PKCS#8 加密 PEM），用「选择…」载入时若提示需要口令，"
                     "先在 openssl 或本工具 ⑦ 页解密成明文 PEM。")
        else:
            self.log("  提醒：私钥是明文 PEM，放在安全目录，别外传。")
        self.status.set("已从 PFX 导入证书与私钥")

    def _pfx_tool_dialog(self):
        """查看 / 管理 PFX：列出证书、导出 PEM、交给系统查看器。"""
        dlg = CenterToplevel(self)
        dlg.title("查看 / 管理 PFX")
        dlg.configure(bg=SKY_50)
        dlg.geometry(geo_px(1000, 620))
        dlg.transient(self)
        outer, card = self._card(dlg, "选一个 .pfx，输入密码后读取；可导出证书与私钥，或交给系统证书查看器", pad=12)
        outer.pack(fill="both", expand=True, padx=12, pady=12)
        v_p = tk.StringVar()
        v_pwd = tk.StringVar()
        row = tk.Frame(card, bg=WHITE)
        row.pack(fill="x")
        ttk.Entry(row, textvariable=v_p, width=62).pack(side="left")
        ttk.Button(row, text="选 pfx…", command=lambda: v_p.set(
            filedialog.askopenfilename(initialdir=self.last_dir,
                                       filetypes=[("pfx", "*.pfx *.p12"), ("all", "*.*")]) or v_p.get())
        ).pack(side="left", padx=6)
        tk.Label(row, text="密码", bg=WHITE, fg=INK, font=FONT).pack(side="left", padx=(10, 0))
        ttk.Entry(row, textvariable=v_pwd, width=18, show="*").pack(side="left", padx=6)
        btns = tk.Frame(card, bg=WHITE)
        btns.pack(fill="x", pady=(8, 0))
        wrap = tk.Frame(card, bg=WHITE)
        wrap.pack(fill="both", expand=True, pady=(8, 0))
        box = self._frame_text(wrap, height=18, font=MONO)
        box.insert("1.0", "选一个 pfx 再点「读取」。密码错会直接提示。")

        def do_read():
            p = v_p.get().strip()
            if not os.path.isfile(p):
                messagebox.showwarning("PFX", "先选一个 .pfx 文件。")
                return
            try:
                lines = fg.pfx_lines(p, v_pwd.get().strip() or None)
            except Exception as e:
                messagebox.showwarning("PFX", str(e))
                return
            box.delete("1.0", "end")
            box.insert("1.0", "\n".join(lines))
            self.log("PFX 读取：%s（%d 张证书）" % (os.path.basename(p), len(fg.read_pfx(
                p, v_pwd.get().strip() or None)["certs"])))

        def do_extract():
            p = v_p.get().strip()
            if not os.path.isfile(p):
                messagebox.showwarning("PFX", "先选一个 .pfx 文件。")
                return
            d = filedialog.askdirectory(title="导出 PEM 到哪个目录")
            if not d:
                return
            try:
                r2 = fg.pfx_extract(p, v_pwd.get().strip() or None, d)
            except Exception as e:
                messagebox.showwarning("PFX", str(e))
                return
            self.log("✓ 已从 pfx 导出 %d 个文件到 %s（私钥：%s）"
                     % (r2["count"] + (2 if r2["key"] else 1), d,
                        "有，key.pem" if r2["key"] else "无"))

        def do_system():
            p = v_p.get().strip()
            if os.path.isfile(p):
                try:
                    fg.open_with_system(p)
                except Exception as e:
                    messagebox.showwarning("系统", str(e))

        ttk.Button(row, text="读取", style="Accent.TButton", command=do_read).pack(side="left")
        ttk.Button(btns, text="导出证书+私钥为 PEM…", command=do_extract).pack(side="left")
        ttk.Button(btns, text="交给系统导入向导", command=do_system).pack(side="left", padx=8)
        ttk.Button(btns, text="关闭", command=dlg.destroy).pack(side="left")

    # ================================================================ v2.6 配置 / 对比 / 批量 / 部署 / 快照 / 诊断
    def _config_dialog(self):
        """把 config.json 做成表单：改完点保存即生效（同时写入文件，热更新也会读到）。"""
        cfg = ext_cfg_load()
        dlg = CenterToplevel(self)
        dlg.title("配置（config.json）")
        dlg.configure(bg=SKY_50)
        dlg.geometry(geo_px(880, 640))
        dlg.transient(self)
        outer, card = self._card(dlg, "这些值就是 config.json 的内容；保存后立刻生效，也能继续手改文件",
                                 pad=12)
        outer.pack(fill="both", expand=True, padx=12, pady=12)

        d = cfg["defaults"]
        dv = cfg["device"]
        uv = cfg["ui"]
        v_dom = tk.StringVar(value=str(d.get("domain", 162)))
        v_bits = tk.StringVar(value=str(d.get("bits", 2048)))
        v_ser = tk.StringVar(value=str(d.get("serial", "06A5")))
        v_valid = tk.StringVar(value="extend" if d.get("extend_validity", True) else "official")
        v_ski = tk.BooleanVar(value=bool(d.get("official_ski", True)))
        v_out = tk.StringVar(value=d.get("out_dir", "") or "")
        v_tpl = tk.StringVar(value=d.get("desktop_template", ""))
        v_dfile = tk.StringVar(value=d.get("desktop_file", ""))
        v_host = tk.StringVar(value=str(dv.get("host", "")))
        v_port = tk.StringVar(value=str(dv.get("port", 23)))
        v_user = tk.StringVar(value=str(dv.get("user", "root")))
        v_pwd = tk.StringVar(value=str(dv.get("password", "")))
        v_hot = tk.BooleanVar(value=bool(cfg.get("hot_reload", True)))
        v_tab = tk.StringVar(value=str(uv.get("tab", 0)))
        v_geo = tk.StringVar(value=str(uv.get("geometry", "")))

        rows = [
            ("默认域号", v_dom, "例如 162，决定 DOMAIN.<n>-1 / HAB CA <n>"),
            ("默认 RSA 位数", v_bits, "1024 / 2048 / 3072 / 4096，官方 2048"),
            ("默认域根序列号", v_ser, "十六进制，官方 06A5"),
            ("默认输出目录", v_out, "留空 = 上次用的目录"),
            ("默认 desktop 模板", v_tpl, "模板下拉里的名字，留空 = 用内置 MScreen"),
            ("默认 desktop 文件名", v_dfile, "例如 MCleaner.desktop"),
            ("设备地址", v_host, "手机连 USB 后一般是 192.168.16.2"),
            ("设备端口", v_port, "telnet 23"),
            ("设备用户", v_user, "MOTO E6 默认 root"),
            ("设备密码", v_pwd, "E6 默认空密码"),
            ("启动页签（0 基）", v_tab, "0 = ① 创建证链"),
            ("窗口尺寸", v_geo, "例如 1196x959；留空 = 按屏幕与 DPI 自动"),
        ]
        r = 0
        for lab, var, hint in rows:
            self._lab(card, lab).grid(row=r, column=0, sticky="w", pady=3)
            ttk.Entry(card, textvariable=var, width=36).grid(row=r, column=1, sticky="w", padx=8, pady=3)
            self._lab(card, hint, fg=DIM, font=FONT_SM).grid(row=r, column=2, sticky="w")
            r += 1

        self._lab(card, "默认有效期").grid(row=r, column=0, sticky="w", pady=3)
        fv = tk.Frame(card, bg=WHITE)
        fv.grid(row=r, column=1, columnspan=2, sticky="w", padx=8)
        ttk.Radiobutton(fv, text="照官方（2020 过期）", variable=v_valid,
                        value="official").pack(side="left")
        ttk.Radiobutton(fv, text="延长到 2049", variable=v_valid,
                        value="extend").pack(side="left", padx=(14, 0))
        r += 1
        ttk.Checkbutton(card, text="默认 SKI/AKI 沿用官方字节值",
                        variable=v_ski).grid(row=r, column=0, columnspan=3, sticky="w", pady=(2, 2))
        r += 1
        ttk.Checkbutton(card, text="config.json 热更新（每 2 秒检查修改时间）",
                        variable=v_hot).grid(row=r, column=0, columnspan=3, sticky="w", pady=(2, 2))
        r += 1

        bar = tk.Frame(card, bg=WHITE)
        bar.grid(row=r, column=0, columnspan=3, sticky="w", pady=(12, 0))

        def do_save():
            try:
                if not v_dom.get().strip().isdigit():
                    raise ValueError("域号必须是数字。")
                int(v_bits.get())
                int(v_ser.get(), 16)
                int(v_port.get())
                int(v_tab.get())
            except Exception as e:
                messagebox.showwarning("配置", "有值格式不对：%s" % e)
                return
            geo = v_geo.get().strip()
            if geo and "x" not in geo:
                messagebox.showwarning("配置", "窗口尺寸要写成 宽x高，例如 1196x959。")
                return
            new = json.loads(json.dumps(DEFAULT_EXT_CFG))
            new["hot_reload"] = bool(v_hot.get())
            new["defaults"].update({
                "domain": int(v_dom.get()), "bits": int(v_bits.get()),
                "serial": v_ser.get().strip().upper(),
                "extend_validity": v_valid.get() == "extend",
                "official_ski": bool(v_ski.get()),
                "out_dir": v_out.get().strip(),
                "desktop_template": v_tpl.get().strip(),
                "desktop_file": v_dfile.get().strip(),
            })
            new["device"] = {"host": v_host.get().strip(), "port": int(v_port.get()),
                             "user": v_user.get().strip(), "password": v_pwd.get()}
            new["ui"] = {"geometry": geo, "tab": int(v_tab.get())}
            try:
                with open(EXT_CFG_PATH, "w", encoding="utf-8") as f:
                    json.dump(new, f, ensure_ascii=False, indent=2)
            except Exception as e:
                messagebox.showwarning("配置", "写不进 config.json：%s" % e)
                return
            self.ext_cfg = ext_cfg_load(write_if_missing=False)
            self._apply_ext_cfg(self.ext_cfg, announce=True, tab=False)
            self.log("配置已保存并生效：%s" % EXT_CFG_PATH)
            self.status.set("配置已保存（config.json）")
            dlg.destroy()

        def do_default():
            dd = DEFAULT_EXT_CFG["defaults"]
            v_dom.set(str(dd["domain"])); v_bits.set(str(dd["bits"]))
            v_ser.set(dd["serial"]); v_valid.set("extend" if dd["extend_validity"] else "official")
            v_ski.set(bool(dd["official_ski"])); v_out.set(dd["out_dir"])
            v_tpl.set(dd["desktop_template"]); v_dfile.set(dd["desktop_file"])
            dvv = DEFAULT_EXT_CFG["device"]
            v_host.set(dvv["host"]); v_port.set(str(dvv["port"]))
            v_user.set(dvv["user"]); v_pwd.set(dvv["password"])
            v_hot.set(True); v_tab.set("0"); v_geo.set("")
            self.log("配置表单已恢复为程序默认值（还没写文件，点保存才生效）")

        ttk.Button(bar, text="保存并生效", style="Accent.TButton", command=do_save).pack(side="left")
        ttk.Button(bar, text="恢复默认", command=do_default).pack(side="left", padx=8)
        ttk.Button(bar, text="直接打开文件", command=self._open_ext_cfg).pack(side="left")
        ttk.Button(bar, text="关闭", command=dlg.destroy).pack(side="left", padx=8)

    def _chain_diff_dialog(self, dir_a, dir_b):
        """两条链逐字段对比：域号、序列、SHA1、Subject、公钥 n/e。"""
        try:
            items = fg.compare_chains(dir_a, dir_b)
        except Exception as e:
            messagebox.showwarning("对比", "读不了这两条链：%s" % e)
            return
        text = "\n".join(
            ("—— %s ——" % x[1]) if lv == "hd" else
            ("✓ %s：%s" % (x[1], x[2]) if x[4] and x[2] == x[3] else
             ("! %s：A=%s  B=%s" % (x[1], x[2], x[3]) if x[4] is False else
              "  %s：%s" % (x[1], x[2])))
            for lv, x in [(i[0], i) for i in items])
        w = CenterToplevel(self)
        w.title("链对比")
        w.geometry(geo_px(1000, 640))
        w.configure(bg=SKY_50)
        w.transient(self)
        outer, card = self._card(w, "A：%s    B：%s" % (os.path.basename(dir_a), os.path.basename(dir_b)),
                                 pad=12)
        outer.pack(fill="both", expand=True, padx=12, pady=12)
        box = self._frame_text(card, height=20, font=MONO)
        self._text_colored(box, text)
        bar = tk.Frame(card, bg=WHITE)
        bar.grid(row=2, column=0, columnspan=2, sticky="w", pady=(10, 0))
        ttk.Button(bar, text="保存对比…", command=lambda: self._save_text_box(
            box, "链对比_%s_vs_%s.txt" % (os.path.basename(dir_a), os.path.basename(dir_b)))).pack(side="left")
        ttk.Button(bar, text="关闭", command=w.destroy).pack(side="left", padx=8)
        self.log("链对比：%s vs %s（差异 %d 处）"
                 % (os.path.basename(dir_a), os.path.basename(dir_b),
                    sum(1 for x in items if x[0] == "warn")))

    def _sign_mpkg_batch(self, files=None, outdir=None):
        """批量重签：可传文件清单，也可现场选多个包或整个目录，最后出 batch_sign.csv。"""
        if not files:
            files = filedialog.askopenfilenames(
                filetypes=[("mpkg", "*.mpkg *.tar.gz *.tgz"), ("all", "*.*")], title="选多个 mpkg")
        if not files:
            return
        if not outdir:
            outdir = filedialog.askdirectory(title="输出目录（重签后的包放这里）")
        if not outdir:
            return
        try:
            os.makedirs(outdir, exist_ok=True)
        except Exception:
            pass
        try:
            leaf_der, key = self._load_leaf_key()
        except Exception as e:
            messagebox.showwarning("证书/私钥", str(e))
            return
        all_desktops = self._sign_scope() == "all"
        self._cancel_flag = threading.Event()
        try:
            self.btn_sign_cancel.configure(state="normal")
            self.pb_sign["maximum"] = len(files)
            self.pb_sign["value"] = 0
        except Exception:
            pass

        rows = [("包名", "结果", "备注")]

        def work():
            ok = fail = 0
            failed = []
            for i, src in enumerate(files):
                if self._cancel_flag.is_set():
                    self.q.put(("log", "批量重签已取消：已处理 %d / %d 个包" % (i, len(files))))
                    break
                self.q.put(("prog", (i, len(files), os.path.basename(src))))
                base = os.path.basename(src)
                for ext in (".mpkg", ".tar.gz", ".tgz"):
                    if base.endswith(ext):
                        base = base[:-len(ext)]
                        break
                out = os.path.join(outdir, base + "_signed.mpkg")
                try:
                    if all_desktops:
                        r = fg.patch_mpkg_multi(src, out, key, leaf_der, only_signed=False)
                        self.q.put(("log", "✓ %s → %s（%d 个桌面项）" % (os.path.basename(src),
                                                                       os.path.basename(out), r["signed"])))
                    else:
                        r = fg.patch_mpkg(src, out, key, leaf_der)
                        self.q.put(("log", "✓ %s → %s（Exec SHA1 %s）"
                                    % (os.path.basename(src), os.path.basename(out), r["exe_sha1"][:16])))
                    ok += 1
                    rows.append((os.path.basename(src), "OK", ""))
                except fg.Canceled:
                    self.q.put(("log", "批量重签已取消（第 %d 个包中途停下）" % (i + 1)))
                    break
                except Exception as e:
                    fail += 1
                    failed.append(src)
                    rows.append((os.path.basename(src), "BAD", str(e)[:100]))
                    self.q.put(("log", "✗ %s 失败：%s" % (os.path.basename(src), e)))
            self._batch_failed = failed
            self._batch_outdir = outdir
            csvp = os.path.join(outdir, "batch_sign_%s.csv" % time.strftime("%Y%m%d_%H%M%S"))
            try:
                import csv
                with open(csvp, "w", newline="", encoding="utf-8-sig") as fh:
                    csv.writer(fh).writerows(rows)
                self.q.put(("log", "清单已写出：%s" % csvp))
            except Exception as e:
                self.q.put(("log", "! 清单写入失败：%s" % e))
            self.q.put(("log", "批量重签结束：成功 %d，失败 %d，共 %d 个包" % (ok, fail, len(files))))
            self._hist_add("batch", pkg="%d 个包 → %s" % (len(files), outdir),
                           chain=getattr(self, "chain_name", ""),
                           out="成功 %d / 失败 %d" % (ok, fail))
            self.q.put(("status", "批量重签：成功 %d / 失败 %d" % (ok, fail)))

        def wrapped():
            try:
                work()
            finally:
                try:
                    self.btn_sign_cancel.configure(state="disabled")
                    self.pb_sign["value"] = 0
                except Exception:
                    pass

        self.nb.select(3)
        self.log("开始批量重签：%d 个包 → %s" % (len(files), outdir))
        self._run(wrapped)

    # ---------------------------------------------------------------- ⑪ 一键部署 / 快照
    def _dev_deploy_dialog(self):
        dlg = CenterToplevel(self)
        dlg.title("一键部署到设备（会写设备，需勾选确认）")
        dlg.configure(bg=SKY_50)
        dlg.geometry(geo_px(880, 460))
        dlg.transient(self)
        outer, card = self._card(dlg, "通过 telnet 把 desktop 推到设备并替换；旧文件先备份成 .bak.<时间戳>",
                                 pad=12)
        outer.pack(fill="both", expand=True, padx=12, pady=12)

        v_src = tk.StringVar()
        v_dst = tk.StringVar(value="/mmc/mmca1/.system/QTDownLoad/MScreen")
        v_name = tk.StringVar(value=(self.var_nd_file.get() or "MCleaner.desktop"))
        v_ok = tk.BooleanVar(value=False)

        r = 0
        for lab, var in (("要部署的 .desktop", v_src), ("设备目标目录", v_dst), ("设备上的文件名", v_name)):
            self._lab(card, lab).grid(row=r, column=0, sticky="w", pady=4)
            ttk.Entry(card, textvariable=var, width=62).grid(row=r, column=1, sticky="we", padx=8, pady=4)
            card.columnconfigure(1, weight=1)
            if lab.startswith("要部署"):
                ttk.Button(card, text="选择…",
                           command=lambda: v_src.set(filedialog.askopenfilename(
                               initialdir=self.last_dir,
                               filetypes=[("desktop", "*.desktop"), ("all", "*.*")]) or v_src.get())
                           ).grid(row=r, column=2)
            r += 1
        ttk.Checkbutton(card, text="我确认要写入设备（覆盖前会备份，误操作可用 rollback 脚本还原）",
                        variable=v_ok).grid(row=r, column=0, columnspan=3, sticky="w", pady=(8, 0))
        r += 1
        self._lab(card, "设备地址/端口/用户/密码取 ⑪ 页上方的值；执行完会把设备输出贴到下面日志。",
                  fg=DIM, font=FONT_SM).grid(row=r, column=0, columnspan=3, sticky="w")
        r += 1
        bar = tk.Frame(card, bg=WHITE)
        bar.grid(row=r, column=0, columnspan=3, sticky="w", pady=(12, 0))

        def go():
            src = v_src.get().strip()
            if not (src and os.path.isfile(src)):
                messagebox.showwarning("部署", "先选一个 .desktop 文件。")
                return
            if not v_ok.get():
                messagebox.showwarning("部署", "请先勾选“我确认要写入设备”。")
                return
            host = self.var_dev_host.get().strip()
            try:
                port = int(self.var_dev_port.get().strip() or "23")
            except ValueError:
                messagebox.showwarning("部署", "端口必须是数字。")
                return
            user = self.var_dev_user.get().strip() or "root"
            pwd = self.var_dev_pwd.get()
            tag = os.path.splitext(v_name.get().strip())[0] or "app"
            script = self._deploy_text(src, v_dst.get().strip(), v_name.get().strip(), tag)
            dlg.destroy()

            def work():
                self.q.put(("log", "部署开始：%s → %s:%s" % (os.path.basename(src), host, port)))
                try:
                    t = DevTelnet(host, port, user, pwd)
                except Exception as e:
                    self.q.put(("log", "✗ 连不上设备：%s" % e))
                    self.q.put(("status", "部署失败：连不上"))
                    return
                try:
                    t.login()
                    remote = "/tmp/e6deploy_%s.sh" % tag
                    t.send("cat > %s <<'E6EOF'\r\n" % remote)
                    t.send(script.replace("\n", "\r\n") + "\r\n")
                    t.send("E6EOF\r\n")
                    t.pump(1.0)
                    out = t.run("sh %s; echo E6_RC=$?" % remote, 8.0)
                    for line in out.replace("\r", "").split("\n"):
                        if line.strip():
                            self.q.put(("log", "  设备> " + line.strip()[:200]))
                    ok = "已部署" in out and "E6_RC=0" in out
                    self.q.put(("status", "部署成功" if ok else "部署完成，详见日志"))
                    self.q.put(("log", "✓ 部署完成" if ok else "! 输出里没看到“已部署”，检查目标目录与文件名"))
                finally:
                    t.close()

            self._run(work)

        ttk.Button(bar, text="开始部署", style="Accent.TButton", command=go).pack(side="left")
        ttk.Button(bar, text="只看脚本（不连设备）", command=self._make_deploy_script).pack(side="left", padx=8)
        ttk.Button(bar, text="关闭", command=dlg.destroy).pack(side="left")

    def _snap_dir(self):
        d = os.path.join(os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False)
                                                          else __file__)), "snapshots")
        os.makedirs(d, exist_ok=True)
        return d

    def _dev_snapshot(self):
        text = self.txt_dev.get("1.0", "end").strip()
        if not text:
            messagebox.showinfo("快照", "先点「连接并采集」，有了结果再存快照。")
            return
        stamp = time.strftime("%Y%m%d-%H%M%S")
        stamp += "-%03d" % (int(time.time() * 1000) % 1000)
        p = os.path.join(self._snap_dir(), "snap_%s_%s.json" % (
            self.var_dev_host.get().strip().replace(".", "_") or "dev", stamp))
        with open(p, "w", encoding="utf-8") as f:
            json.dump({"time": stamp, "host": self.var_dev_host.get().strip(),
                       "text": text}, f, ensure_ascii=False, indent=1)
        self.log("已保存设备快照：%s" % p)
        self.status.set("快照已保存：%s" % os.path.basename(p))

    def _dev_diff_snapshots(self):
        d = self._snap_dir()
        snaps = sorted(f for f in os.listdir(d) if f.startswith("snap_") and f.endswith(".json"))
        if len(snaps) < 2:
            messagebox.showinfo("对比快照", "至少要有两次快照才能对比；先采集并保存快照。")
            return
        a, b = snaps[-2], snaps[-1]
        ta = json.load(open(os.path.join(d, a), encoding="utf-8"))
        tb = json.load(open(os.path.join(d, b), encoding="utf-8"))
        import difflib
        diff = list(difflib.unified_diff(ta["text"].splitlines(), tb["text"].splitlines(),
                                         fromfile="%s（%s）" % (a, ta.get("time")),
                                         tofile="%s（%s）" % (b, tb.get("time")), lineterm="", n=2))
        w = CenterToplevel(self)
        w.title("设备快照对比")
        w.geometry(geo_px(1040, 660))
        w.configure(bg=SKY_50)
        w.transient(self)
        outer, card = self._card(w, "最近两次采集的差异（+ 为新增、- 为消失）", pad=12)
        outer.pack(fill="both", expand=True, padx=12, pady=12)
        box = self._frame_text(card, height=22, font=MONO)
        self._text_colored(box, "\n".join(diff) if diff else "两次采集完全一致。")
        bar = tk.Frame(card, bg=WHITE)
        bar.grid(row=2, column=0, columnspan=2, sticky="w", pady=(10, 0))
        ttk.Button(bar, text="保存差异…",
                   command=lambda: self._save_text_box(box, "设备快照差异_%s.txt" % time.strftime("%Y%m%d-%H%M%S"))
                   ).pack(side="left")
        ttk.Button(bar, text="关闭", command=w.destroy).pack(side="left", padx=8)
        self.log("快照对比：%s vs %s（差异行 %d）" % (a, b, sum(1 for x in diff if x[:1] in "+-")))

    def _save_text_box(self, box, default_name):
        out = filedialog.asksaveasfilename(defaultextension=".txt", initialfile=default_name)
        if not out:
            return
        with open(out, "w", encoding="utf-8") as f:
            f.write(box.get("1.0", "end").rstrip("\n") + "\n")
        self.log("已保存：%s" % out)

    def _export_diag(self):
        """导出诊断包：配置、链指纹、最近日志、自检报告，打成一个 zip。"""
        stamp = time.strftime("%Y%m%d-%H%M%S")
        out = filedialog.asksaveasfilename(defaultextension=".zip",
                                           initialfile="E6证书管理_诊断_%s.zip" % stamp)
        if not out:
            return
        logp = os.path.join(os.path.dirname(out), "._e6_diag_log.txt")
        try:
            with open(logp, "w", encoding="utf-8") as f:
                f.write(self.txt_log.get("1.0", "end"))
        except Exception:
            logp = ""
        base = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__))
        selp = os.path.join(base, "selftest_report.txt")
        notes = "\n".join([
            "摩托罗拉E6证书管理工具 %s 诊断包" % APP_VER,
            "生成时间：%s" % time.strftime("%Y-%m-%d %H:%M:%S"),
            "系统：%s" % os.environ.get("OS", ""),
            "DPI 缩放：%s" % DPI_SCALE,
            "配置：%s" % EXT_CFG_PATH,
            "链仓库：%s" % fg.CHAIN_STORE,
            "当前链：%s" % (getattr(self.chain, "dom", "") and ("DOMAIN.%s-1" % self.chain.dom) or "（无）"),
        ])
        try:
            res = fg.diag_bundle(out, [EXT_CFG_PATH, CFG_PATH, logp, selp], notes=notes)
        except Exception as e:
            messagebox.showwarning("诊断包", "打包失败：%s" % e)
            return
        finally:
            try:
                if logp and os.path.isfile(logp):
                    os.remove(logp)
            except Exception:
                pass
        self.log("诊断包已导出：%s（%d 个文件，%.1f KB）"
                 % (out, res["entries"], res["size"] / 1024.0))
        self.status.set("诊断包已导出")

    # ================================================================ v2.5 链管理与外部导入
    def _cancel_sign(self):
        """批量重签时点它：下一项开始前停下（已处理的不写包）。"""
        if getattr(self, "_cancel_flag", None) is None:
            return
        self._cancel_flag.set()
        self.status.set("正在取消…（当前这一项做完就停）")

    def _manage_chains(self):
        dlg = CenterToplevel(self)
        dlg.title("管理证书链仓库")
        dlg.configure(bg=SKY_50)
        dlg.geometry(geo_px(980, 580))
        dlg.transient(self)
        outer, card = self._card(dlg, "改个看得懂的名字、写备注、清掉不要的（删除只是移到 _trash，可再捡回来）", pad=12)
        outer.pack(fill="both", expand=True, padx=12, pady=12)

        cols = ("name", "dom", "kind", "bits", "created", "note")
        tv = ttk.Treeview(card, columns=cols, show="headings", height=14, selectmode="extended")
        for c, txt, w in (("name", "目录名", 190), ("dom", "域号", 60), ("kind", "类型", 80),
                          ("bits", "位数", 60), ("created", "生成时间", 150), ("note", "备注", 330)):
            tv.heading(c, text=txt)
            tv.column(c, width=self._sw(w), anchor="w")
        tv.pack(fill="both", expand=True)
        rows = {}

        def refresh(select=None):
            tv.delete(*tv.get_children())
            rows.clear()
            for m in fg.list_chains():
                kind = {"chain": "自建", "imported": "导入", "leaf-only": "仅证书"}.get(m.get("kind"), "链")
                iid = tv.insert("", "end", values=(
                    m.get("name", "?"), m.get("dom", "?"), kind, m.get("bits", "?"),
                    m.get("created", "")[:19].replace("T", " "), m.get("note", "")))
                rows[iid] = m
            if select:
                for iid, m in rows.items():
                    if m.get("dir") == select:
                        tv.selection_set(iid)
                        tv.see(iid)

        def picked():
            sel = tv.selection()
            if not sel:
                messagebox.showinfo("管理链", "先在上面选中一条。")
                return None
            return rows.get(sel[0])

        bar = tk.Frame(card, bg=WHITE)
        bar.pack(fill="x", pady=(10, 0))

        def act_load():
            m = picked()
            if not m:
                return
            dlg.destroy()
            self._load_chain_dir(m["dir"])

        def act_rename():
            m = picked()
            if not m:
                return
            new = simpledialog.askstring("改名", "新名字（只改目录名，证书内容不动）：",
                                         initialvalue=m.get("name", ""), parent=dlg)
            if not new:
                return
            try:
                nd = fg.rename_chain_dir(m["dir"], new)
            except Exception as e:
                messagebox.showwarning("改名", str(e))
                return
            self.log("已改名：%s → %s" % (m.get("name"), new))
            if (self.cfg or {}).get("last_chain") == m["dir"]:
                self._save_last_chain(nd)
            refresh(select=nd)

        def act_note():
            m = picked()
            if not m:
                return
            note = simpledialog.askstring("备注", "写一句备注（列表里能看到）：",
                                          initialvalue=m.get("note", ""), parent=dlg)
            if note is None:
                return
            fg.set_chain_note(m["dir"], note)
            refresh(select=m["dir"])

        def act_delete():
            m = picked()
            if not m:
                return
            if not messagebox.askyesno("删除", "把「%s」移到 _trash？\n（不会真删，目录还在，只是不在列表里）"
                                       % m.get("name")):
                return
            dst = fg.delete_chain_dir(m["dir"])
            self.log("已移入回收：%s" % dst)
            refresh()

        def act_open():
            m = picked()
            if m:
                os.startfile(m["dir"]) if os.name == "nt" else None

        def act_diff():
            sel = tv.selection()
            if len(sel) < 2:
                messagebox.showinfo("对比", "按住 Ctrl 选中两条链再点对比。")
                return
            a, b = rows.get(sel[0]), rows.get(sel[1])
            if not a or not b:
                return
            self._chain_diff_dialog(a["dir"], b["dir"])

        ttk.Button(bar, text="加载这条", style="Accent.TButton", command=act_load).pack(side="left")
        ttk.Button(bar, text="改名…", command=act_rename).pack(side="left", padx=8)
        ttk.Button(bar, text="写备注…", command=act_note).pack(side="left")
        ttk.Button(bar, text="移到回收", command=act_delete).pack(side="left", padx=8)
        ttk.Button(bar, text="打开目录", command=act_open).pack(side="left")
        ttk.Button(bar, text="对比两条…", command=act_diff).pack(side="left", padx=(8, 0))
        ttk.Button(bar, text="关闭", command=dlg.destroy).pack(side="right")
        ttk.Button(bar, text="刷新", command=refresh).pack(side="right", padx=8)

        refresh(select=(getattr(self.chain, "store_dir", "") or None))

    def _import_chain_dialog(self):
        dlg = CenterToplevel(self)
        dlg.title("导入现成证书链")
        dlg.configure(bg=SKY_50)
        dlg.geometry(geo_px(840, 380))
        dlg.transient(self)
        outer, card = self._card(dlg, "手上已有 leaf 证书与私钥（比如官方包里的 Signing Key 162-1-1）时直接导入", pad=12)
        outer.pack(fill="both", expand=True, padx=12, pady=12)

        v_leaf, v_key, v_root, v_dom, v_note = (tk.StringVar(), tk.StringVar(),
                                               tk.StringVar(), tk.StringVar(), tk.StringVar())
        v_hab, v_habkey = tk.StringVar(), tk.StringVar()

        def pick(var, kinds):
            var.set(filedialog.askopenfilename(
                initialdir=self.last_dir, filetypes=kinds) or var.get())

        r = 0
        for lab, var, kinds in (
                ("签名证书（必填）", v_leaf,
                 [("证书", "*.cer *.crt *.der *.pem"), ("all", "*.*")]),
                ("对应私钥（必填）", v_key,
                 [("私钥", "*.pem *.key *.der"), ("all", "*.*")]),
                ("域根证书（可选）", v_root,
                 [("证书", "*.cer *.crt *.der *.pem"), ("all", "*.*")]),
                ("HAB CA 证书（可选）", v_hab,
                 [("证书", "*.cer *.crt *.der *.pem"), ("all", "*.*")]),
                ("HAB CA 私钥（可选）", v_habkey,
                 [("私钥", "*.pem *.key *.der"), ("all", "*.*")])):
            self._lab(card, lab).grid(row=r, column=0, sticky="w", pady=4)
            ttk.Entry(card, textvariable=var, width=60).grid(row=r, column=1, sticky="we", padx=8, pady=4)
            card.columnconfigure(1, weight=1)
            ttk.Button(card, text="选择…", command=lambda v=var, k=kinds: pick(v, k)).grid(row=r, column=2)
            r += 1

        self._lab(card, "域号（留空自动识别）").grid(row=r, column=0, sticky="w", pady=4)
        ttk.Entry(card, textvariable=v_dom, width=10).grid(row=r, column=1, sticky="w", padx=8, pady=4)
        r += 1
        self._lab(card, "备注").grid(row=r, column=0, sticky="w", pady=4)
        ttk.Entry(card, textvariable=v_note, width=60).grid(row=r, column=1, sticky="we", padx=8, pady=4)
        r += 1
        self._lab(card, "导入后会校验私钥与证书是否一对（比 n/e），不匹配直接拒绝；"
                        "落进链仓库，下次可直接加载。",
                  fg=DIM, font=FONT_SM, wraplength=self._wrap(760)).grid(row=r, column=0, columnspan=3, sticky="w",
                                                            pady=(6, 0))
        r += 1
        bar = tk.Frame(card, bg=WHITE)
        bar.grid(row=r, column=0, columnspan=3, sticky="w", pady=(12, 0))

        def go():
            leaf, key = v_leaf.get().strip(), v_key.get().strip()
            if not (leaf and os.path.isfile(leaf)):
                messagebox.showwarning("导入", "先选签名证书。")
                return
            if not (key and os.path.isfile(key)):
                messagebox.showwarning("导入", "先选对应私钥。")
                return
            try:
                meta = fg.import_chain(leaf, key, v_root.get().strip() or None,
                                       v_dom.get().strip() or None, note=v_note.get().strip(),
                                       hab_path=v_hab.get().strip() or None,
                                       hab_key_path=v_habkey.get().strip() or None)
            except Exception as e:
                messagebox.showwarning("导入失败", str(e))
                return
            self.log("已导入链：%s（域 %s，%d 位，%s）" % (
                meta["name"], meta["dom"], meta["bits"],
                "带域根" if meta.get("root_name") else "仅签名证书"))
            if not meta.get("root_name"):
                self.log("  注意：没有域根，签名能过本地校验，但设备侧链验证会失败。")
            dlg.destroy()
            self._load_chain_dir(meta["dir"])

        def load_dir():
            d = filedialog.askdirectory(title="选择链目录（含 certs/ 与 keys/，或 meta.json）",
                                        initialdir=self.last_dir)
            if not d:
                return
            try:
                # ① 本身就是一个链目录：直接加载，不重复导入
                if os.path.isfile(os.path.join(d, "meta.json")):
                    dlg.destroy()
                    self._load_chain_dir(d)
                    self.log("目录已存在，直接加载：%s" % d)
                    return
                # ② 链仓库里已有同名目录：也直接加载
                base = os.path.basename(d.rstrip("\\/"))
                cand = os.path.join(fg.CHAIN_STORE, base)
                if os.path.isfile(os.path.join(cand, "meta.json")):
                    dlg.destroy()
                    self._load_chain_dir(cand)
                    self.log("仓库里已有同名链，直接加载：%s" % base)
                    return
                # ③ 只有 certs/ keys/：识别域号后导入
                dom = None
                cd = os.path.join(d, "certs")
                names = os.listdir(cd) if os.path.isdir(cd) else []
                for n in names:
                    m = re.match(r"DOMAIN_([0-9]+)-1\.(der|cer|pem)$", n)
                    if m:
                        dom = m.group(1)
                        break
                if not dom:
                    messagebox.showwarning("导入", "这个目录里找不到 DOMAIN_<域号>-1 证书，无法识别。")
                    return
                ch = fg.chain_from_dir(d, dom)
                meta = fg.save_chain(ch)
                dlg.destroy()
                self._load_chain_dir(meta["dir"])
                self.log("已从目录导入链：%s（域 %s）" % (meta["name"], dom))
            except Exception as e:
                messagebox.showwarning("导入失败", "目录导入失败：%s" % e)

        def attach_hab():
            if not self.chain:
                messagebox.showwarning("HAB CA", "先加载或生成一条链。")
                return
            d = getattr(self.chain, "store_dir", "") or ""
            if not d or not os.path.isfile(os.path.join(d, "meta.json")):
                messagebox.showwarning("HAB CA", "当前链不在链仓库里，先保存到仓库再补。")
                return
            hab = filedialog.askopenfilename(title="选择 HAB CA 证书（DER/PEM）",
                                             initialdir=self.last_dir,
                                             filetypes=[("证书", "*.cer *.crt *.der *.pem"), ("all", "*.*")])
            if not hab:
                return
            hk = filedialog.askopenfilename(title="选择 HAB CA 私钥（可取消，仅有证书也行）",
                                            initialdir=self.last_dir,
                                            filetypes=[("私钥", "*.pem *.key *.der"), ("all", "*.*")])
            try:
                dom = str(getattr(self.chain, "dom", "162"))
                cd, kd = os.path.join(d, "certs"), os.path.join(d, "keys")
                for x in (cd, kd):
                    os.makedirs(x, exist_ok=True)
                hab_der = fg.load_cert_any(hab)
                with open(os.path.join(cd, "HAB_CA_%s.der" % dom), "wb") as f:
                    f.write(hab_der)
                from cryptography import x509 as _x509
                from cryptography.hazmat.primitives import serialization as _ser
                with open(os.path.join(cd, "HAB_CA_%s.cer" % dom), "wb") as f:
                    f.write(_x509.load_der_x509_certificate(hab_der).public_bytes(_ser.Encoding.PEM))
                meta = {"hab_name": "HAB_CA_%s.der" % dom}
                if hk:
                    with open(os.path.join(kd, "HAB_CA_%s.key.pem" % dom), "wb") as f:
                        f.write(fg._key_pem(fg.load_key_any(hk)))
                    meta["hab_key_name"] = "HAB_CA_%s.key.pem" % dom
                mp = os.path.join(d, "meta.json")
                with open(mp, encoding="utf-8") as f:
                    m = json.load(f)
                m.update(meta)
                with open(mp, "w", encoding="utf-8") as f:
                    json.dump(m, f, ensure_ascii=False, indent=2)
                dlg.destroy()
                self._load_chain_dir(d)
                self.log("✓ 已补入 HAB CA %s（%s）" % (dom, fg.cert_brief(hab_der)["subject"]))
                self.status.set("HAB CA 已补入")
            except Exception as e:
                messagebox.showwarning("HAB CA", "补入失败：%s" % e)

        ttk.Button(bar, text="导入并加载", style="Accent.TButton", command=go).pack(side="left")
        ttk.Button(bar, text="从目录加载…", command=load_dir).pack(side="left", padx=8)
        ttk.Button(bar, text="给当前链补 HAB CA…", command=attach_hab).pack(side="left")
        ttk.Button(bar, text="关闭", command=dlg.destroy).pack(side="left")

    # ================================================================ v2.4 拖放 / 复检 / 新建包 / 部署脚本
    def _setup_dnd(self):
        """Windows 拖放（WM_DROPFILES）：拖进来的文件按类型分派到对应页。"""
        if getattr(self, "_dnd_ok", None) is not None:
            return
        try:
            import windnd
        except Exception:
            self._dnd_ok = False
            self.log("拖放：缺少 windnd 模块，拖放不可用（其余功能不受影响）。")
            return

        def cb(files):
            for f in files:
                p = None
                if isinstance(f, (bytes, bytearray)):
                    for enc in ("utf-8", "gbk", "mbcs"):
                        try:
                            p = bytes(f).decode(enc)
                            break
                        except Exception:
                            p = None
                else:
                    p = str(f)
                if p:
                    self.q.put(("drop", p))

        try:
            windnd.hook_dropfiles(self.winfo_id(), func=cb)
            self._dnd_ok = True
            self.log("拖放：已启用。可把 .desktop / .mpkg / 证书 / 可执行文件直接拖进窗口。")
        except Exception as e:
            self._dnd_ok = False
            self.log("拖放：挂钩失败（%s）。" % e)

    def _dispatch_drop(self, path):
        """把拖入的文件送到该去的页，并把已知路径填好。"""
        if not path or not os.path.isfile(path):
            self.log("拖放：不是文件或路径读不到 —— %s" % path)
            return
        name = os.path.basename(path)
        low = path.lower()
        if low.endswith(".desktop"):
            try:
                raw = open(path, "rb").read().decode("utf-8", "replace")
                self._nd_fill_from_text(path, raw)
            except Exception as e:
                self.log("拖放：读 %s 失败（%s）" % (name, e))
                return
            self.nb.select(4)
            exe_cand = os.path.join(os.path.dirname(path),
                                    (fg.parse_desktop_fields(raw).get("Exec") or "").strip())
            if os.path.isfile(exe_cand):
                self.var_nd_prog.set(exe_cand)
                self._nd_check_entries(silent=True)
            self.log("拖放：%s 已载入「③ 桌面项」，%d 个字段。" % (
                name, len(fg.parse_desktop_fields(raw))))
            return
        if low.endswith((".mpkg", ".tar", ".gz", ".tgz")):
            self.var_input.set(path)
            if hasattr(self, "var_vmpkg"):
                self.var_vmpkg.set(path)
            self.nb.select(3)
            self.log("拖放：%s 已填入「② 签名校验」（待验文件也一起填好了）。" % name)
            return
        if low.endswith(".zip"):
            self.nb.select(0)
            self.var_zip_path = path
            self._import_chain_zip(path)
            self.log("拖放：%s 作为整链 zip 导入。" % name)
            return
        if low.endswith((".pfx", ".p12")):
            self._pfx_import(preset=path)
            self.nb.select(6)
            self.log("拖放：%s 作为 PFX，已导入证书与私钥。" % name)
            return
        if low.endswith((".cer", ".crt", ".cert", ".der", ".pem", ".key")):
            self.var_src.set("文件…")
            self.var_keyfile.set(path)
            self.nb.select(8)
            try:
                self._show_key()
            except Exception:
                pass
            self.log("拖放：%s 已作为证书/私钥来源交给「⑦ 密钥详情」。" % name)
            return
        if low.endswith((".png", ".gif", ".bmp", ".jpg", ".jpeg")):
            self.nb.select(4)
            base = os.path.basename(path)
            if base.lower().startswith(("b", "big")) or "big" in base.lower():
                self.var_nd_bigicon.set(base)
                self.log("拖放：%s 填进 BigIcon。" % name)
            else:
                self.var_nd_icon.set(base)
                self.log("拖放：%s 填进 Icon（图标文件要跟 desktop 放同一目录）。" % name)
            return
        # 其余一律当可执行程序：mac/elf/无扩展名都可能是设备上的程序
        self.var_nd_prog.set(path)
        self.nb.select(4)
        try:
            self._nd_autofill(os.path.splitext(name)[0])
        except Exception:
            pass
        self.log("拖放：%s 作为「签名对象程序」（Exec 指向的那个文件）。" % name)

    @staticmethod
    def _leveled(items):
        """把 [(level, text)] 变成带前缀的行，交给 _text_colored / log 上色。"""
        out = []
        for lv, txt in items:
            if lv == "hd":
                out.append("—— %s ——" % txt)
            elif lv == "ok":
                out.append("✓ " + txt)
            elif lv == "bad":
                out.append("✗ " + txt)
            elif lv == "warn":
                out.append("! " + txt)
            else:
                out.append("  " + txt)
        return "\n".join(out)

    def _sim_device(self):
        """不连设备，按设备侧判据把证书、密文、图标全查一遍，给一个“装上去会不会过”的结论。"""
        path = (self.var_vmpkg.get() or "").strip() or (self.var_input.get() or "").strip()
        root = (self.var_vroot.get() or "").strip()
        if not path:
            messagebox.showinfo("模拟复检", "先在「待验文件」里选一个 mpkg（或单个 .desktop 文件）。")
            return
        root_der = None
        if root:
            try:
                root_der = fg.load_cert_any(root)
            except Exception as e:
                messagebox.showwarning("域根", "读不了这张域根：%s" % e)
                return
        elif self.chain is not None:
            root_der = self.chain.root_der
        datas = None
        if path.lower().endswith(".desktop"):
            datas = {os.path.basename(path): open(path, "rb").read()}
        try:
            items = fg.sim_verdict(path=None if datas is not None else path,
                                   datas=datas, root_der=root_der)
        except Exception as e:
            messagebox.showwarning("模拟复检", "复检失败：%s" % e)
            return
        text = self._leveled(items)
        self._text_colored(self.txt_verify, text)
        self.nb.select(3)
        self.log("模拟复检：%s（%s）" % (
            os.path.basename(path), "用当前链的域根" if root_der is not None and not root else
            ("用指定域根" if root else "未指定域根，只验自洽")))
        bad = [x for x in items if x[0] == "bad"]
        self.status.set("复检：%d 项阻断，详见 ② 页" % len(bad) if bad else "复检：全部通过")

    # ---------------------------------------------------------------- 从目录新建 mpkg
    def _new_mpkg(self):
        dlg = CenterToplevel(self)
        dlg.title("从目录新建 mpkg")
        dlg.configure(bg=SKY_50)
        dlg.geometry(geo_px(820, 300))
        dlg.transient(self)
        outer, card = self._card(dlg, "把目录打成 mpkg（tar.gz），并用当前链重制 desktop 两条目", pad=12)
        outer.pack(fill="both", expand=True, padx=12, pady=12)

        v_dir, v_out, v_desk, v_exe = tk.StringVar(), tk.StringVar(), tk.StringVar(), tk.StringVar()
        rows = [("源目录", v_dir, "dir"), ("输出 mpkg", v_out, "save"),
                ("包内 desktop（留空自动找）", v_desk, "member"),
                ("包内 Exec（留空按 Exec= 找）", v_exe, "member")]
        for i, (lab, var, kind) in enumerate(rows):
            self._lab(card, lab).grid(row=i, column=0, sticky="w", pady=4)
            ttk.Entry(card, textvariable=var, width=64).grid(row=i, column=1, sticky="we", padx=8, pady=4)
            card.columnconfigure(1, weight=1)
            if kind == "dir":
                cmd = lambda: var.set(filedialog.askdirectory(initialdir=self.last_dir) or var.get())
            elif kind == "save":
                cmd = lambda: var.set(filedialog.asksaveasfilename(
                    initialdir=self.last_dir, defaultextension=".mpkg",
                    filetypes=[("mpkg", "*.mpkg"), ("all", "*.*")]) or var.get())
            else:
                cmd = lambda: var.set(filedialog.askopenfilename(initialdir=self.last_dir) or var.get())
            ttk.Button(card, text="选择…", command=cmd).grid(row=i, column=2, pady=4)

        msg = self._lab(card, "会按目录结构打包：目录里的 MCleaner/ → 包内 MCleaner/。"
                             "打包时用当前链的签名证书与私钥对 Exec 做 SHA1，"
                             "两条 EzXApp 键成对写进 desktop；打完立刻回读自检。",
                        fg=DIM, font=FONT_SM, wraplength=self._wrap(740))
        msg.grid(row=4, column=0, columnspan=3, sticky="w", pady=(8, 0))

        bar = tk.Frame(card, bg=WHITE)
        bar.grid(row=5, column=0, columnspan=3, sticky="w", pady=(12, 0))

        def go():
            if self.chain is None:
                messagebox.showinfo("新建 mpkg", "还没有证书链，先到「① 创建证链」生成。")
                return
            src = v_dir.get().strip()
            out = v_out.get().strip()
            if not (src and os.path.isdir(src)):
                messagebox.showwarning("新建 mpkg", "源目录不对：%s" % src)
                return
            if not out:
                messagebox.showwarning("新建 mpkg", "先指定输出 mpkg 的路径。")
                return
            try:
                res = fg.build_mpkg(src, out, self.chain.leaf_key, self.chain.leaf_der,
                                   desktop_rel=v_desk.get().strip() or None,
                                   exe_rel=v_exe.get().strip() or None)
            except Exception as e:
                messagebox.showwarning("新建 mpkg", "打包失败：%s" % e)
                return
            self.log("新建 mpkg：%s" % out)
            self.log("  desktop = %s；Exec = %s；Exec SHA1 = %s" % (
                res["desktop"], res["exe"], res["exe_sha1"]))
            self.log("  成员 %d 个；证书条目 %d 字符、密文条目 %d 字符；两条目 %s" % (
                res["members"], res["cert_b64_len"], res["sig_b64_len"],
                "新鲜" if not res["entries"]["stale"] else "仍失效"))
            self.status.set("已新建 mpkg：%s" % os.path.basename(out))
            dlg.destroy()

        ttk.Button(bar, text="生成 mpkg", style="Accent.TButton", command=go).pack(side="left")
        ttk.Button(bar, text="关闭", command=dlg.destroy).pack(side="left", padx=8)

    # ---------------------------------------------------------------- 图标自检
    def _nd_icon_check(self):
        fields = self._nd_fields()
        datas = None
        p = (self.var_input.get() or "").strip()
        if p and os.path.isfile(p):
            try:
                datas = fg._mpkg_members(p)
            except Exception:
                datas = None
        prog = (self.var_nd_prog.get() or "").strip()
        base = os.path.dirname(prog) if prog else None
        rep = fg.desktop_icon_report(fields, base_dir=base, datas=datas)
        self.log("图标自检（来源：%s）：" % ("包 " + os.path.basename(p) if datas else
                                          (base or "（没有可查目录，只验字段）")))
        self.log(self._leveled(rep))
        bad = [x for x in rep if x[0] == "bad"]
        warn = [x for x in rep if x[0] == "warn"]
        self.status.set("图标自检：%d 个缺 / %d 个提醒" % (len(bad), len(warn)))

    # ---------------------------------------------------------------- 部署脚本
    def _make_deploy_script(self):
        dlg = CenterToplevel(self)
        dlg.title("生成部署脚本（真机上执行，含回滚）")
        dlg.configure(bg=SKY_50)
        dlg.geometry(geo_px(840, 340))
        dlg.transient(self)
        outer, card = self._card(dlg, "只生成脚本，不直接写设备：脚本粘到 telnet 里执行，先自动备份再覆盖", pad=12)
        outer.pack(fill="both", expand=True, padx=12, pady=12)

        v_src = tk.StringVar()
        v_dst = tk.StringVar(value="/mmc/mmca1/.system/QTDownLoad/MScreen")
        v_name = tk.StringVar(value=(self.var_nd_file.get() or "MCleaner.desktop"))
        v_pol = tk.StringVar()

        def pick_src():
            v_src.set(filedialog.askopenfilename(initialdir=self.last_dir,
                                                 filetypes=[("desktop", "*.desktop"), ("all", "*.*")])
                      or v_src.get())
        def pick_pol():
            v_pol.set(filedialog.askopenfilename(initialdir=self.last_dir,
                                                 filetypes=[("policy", "*.txt"), ("all", "*.*")])
                      or v_pol.get())

        r = 0
        for lab, var, btn in (("要部署的 .desktop", v_src, ("从磁盘选…", pick_src)),
                              ("设备目标目录", v_dst, None),
                              ("设备上的文件名", v_name, None),
                              ("策略文件（可选）", v_pol, ("从磁盘选…", pick_pol))):
            self._lab(card, lab).grid(row=r, column=0, sticky="w", pady=4)
            ttk.Entry(card, textvariable=var, width=64).grid(row=r, column=1, sticky="we", padx=8, pady=4)
            card.columnconfigure(1, weight=1)
            if btn:
                ttk.Button(card, text=btn[0], command=btn[1]).grid(row=r, column=2, pady=4)
            r += 1

        self._lab(card, "生成两个文件到输出目录：deploy_<名字>.sh 与 rollback_<名字>.sh。"
                        "上面文本框里的路径只是脚本里的变量，不用真机也存在。",
                  fg=DIM, font=FONT_SM, wraplength=self._wrap(760)).grid(row=r, column=0, columnspan=3, sticky="w",
                                                            pady=(6, 0))
        r += 1
        bar = tk.Frame(card, bg=WHITE)
        bar.grid(row=r, column=0, columnspan=3, sticky="w", pady=(12, 0))

        def go():
            src = v_src.get().strip()
            dst = v_dst.get().strip()
            name = v_name.get().strip()
            if not src or not os.path.isfile(src):
                messagebox.showwarning("部署脚本", "先选一个要部署的 .desktop 文件。")
                return
            if not dst or not name:
                messagebox.showwarning("部署脚本", "目标目录与文件名都要填。")
                return
            tag = os.path.splitext(name)[0]
            outdir = (self.var_out.get().strip() if hasattr(self, "var_out") else "") or self.last_dir
            try:
                deploy = self._deploy_text(src, dst, name, tag,
                                           v_pol.get().strip() or None, rollback=False)
                back = self._deploy_text(src, dst, name, tag,
                                         v_pol.get().strip() or None, rollback=True)
                p1 = os.path.join(outdir, "deploy_%s.sh" % tag)
                p2 = os.path.join(outdir, "rollback_%s.sh" % tag)
                os.makedirs(outdir, exist_ok=True)
                for p, body in ((p1, deploy), (p2, back)):
                    with open(p, "w", encoding="utf-8", newline="\n") as f:
                        f.write(body)
                self.log("部署脚本：%s" % p1)
                self.log("回滚脚本：%s" % p2)
                self.log("用法：设备上 telnet 后用 `cat > /tmp/deploy.sh` 粘贴执行；"
                         "或 FTP 传到 /tmp 再 sh /tmp/deploy.sh。")
                self.status.set("已生成部署 / 回滚脚本：%s" % tag)
                dlg.destroy()
            except Exception as e:
                messagebox.showwarning("部署脚本", "生成失败：%s" % e)

        ttk.Button(bar, text="生成脚本", style="Accent.TButton", command=go).pack(side="left")
        ttk.Button(bar, text="关闭", command=dlg.destroy).pack(side="left", padx=8)

    @staticmethod
    def _deploy_text(src, dst, name, tag, policy=None, rollback=False):
        """生成部署 / 回滚脚本正文。desktop 正文直接内嵌 heredoc，粘到设备上就能跑。"""
        desk = open(src, "rb").read().decode("utf-8", "replace").rstrip("\n")
        if rollback:
            return "\n".join([
                "#!/bin/sh",
                "# E6CertChainForge 生成的回滚脚本",
                "# 用法：sh rollback_%s.sh <deploy 时打印的备份路径>" % tag,
                "set -e",
                'DST_DIR="%s"' % dst,
                'DST_NAME="%s"' % name,
                'BAK="$1"',
                'if [ -z "$BAK" ] || [ ! -f "$BAK" ]; then',
                '  echo "用法：sh rollback_%s.sh <备份路径>"' % tag,
                "  exit 1",
                "fi",
                'cp -f "$BAK" "$DST_DIR/$DST_NAME"',
                'chmod 644 "$DST_DIR/$DST_NAME"',
                "sync",
                'echo "已回滚：$DST_DIR/$DST_NAME <- $BAK"',
                "",
            ])

        lines = [
            "#!/bin/sh",
            "# E6CertChainForge 生成的部署脚本（在设备上以 root 执行）",
            "# 用法：cat > /tmp/deploy_%s.sh 粘贴本文件，然后 sh /tmp/deploy_%s.sh" % (tag, tag),
            "set -e",
            'SRC_DESK="%s"' % src,
            'DST_DIR="%s"' % dst,
            'DST_NAME="%s"' % name,
            "TMP=/tmp/%s.desktop" % tag,
            'if [ ! -d "$DST_DIR" ]; then',
            '  echo "目标目录不存在：$DST_DIR（先确认应用已经装好）"',
            "  exit 1",
            "fi",
            'BAK="$DST_DIR/$DST_NAME.bak.$(date +%s)"',
            'if [ -f "$DST_DIR/$DST_NAME" ]; then',
            '  cp -f "$DST_DIR/$DST_NAME" "$BAK"',
            '  echo "已备份：$BAK"',
            "fi",
            'cat > "$TMP" <<\'E6DESK\'',
            desk,
            "E6DESK",
            'cp -f "$TMP" "$DST_DIR/$DST_NAME"',
            'chmod 644 "$DST_DIR/$DST_NAME"',
            "sync",
            'echo "已部署：$DST_DIR/$DST_NAME"',
            'echo "回滚：sh rollback_%s.sh $BAK"' % tag,
        ]
        if policy:
            pol = open(policy, "rb").read().decode("utf-8", "replace").rstrip("\n")
            lines += [
                'POL_DST=/ezx_user/download/appwrite/cmsec/.policy_certmgt_domain.txt',
                "POL_DIR=$(dirname $POL_DST)",
                'if [ ! -d "$POL_DIR" ]; then',
                '  echo "策略目录不存在：$POL_DIR，跳过策略"; POL_SKIP=1',
                "fi",
                'if [ -z "$POL_SKIP" ]; then',
                '  if [ -f "$POL_DST" ]; then cp -f "$POL_DST" "$POL_DST.bak.$(date +%s)"; fi',
                '  cat > "$POL_DST" <<\'E6POL\'',
                pol,
                "E6POL",
                "  sync",
                '  echo "已写入策略：$POL_DST"',
                "fi",
            ]
        lines.append("")
        return "\n".join(lines)

    # ---------------------------------------------------------------- 从真机读取
    def _push_mpkg_dialog(self):
        """一键把签名后的 mpkg 推到手机：优先 FTP（设备自带 Pure-FTPd，MB/s 级），
        FTP 不可用时回落到 telnet 八进制分块（约 5 KB/s）。"""
        dlg = CenterToplevel(self)
        dlg.title("一键推送安装包到手机")
        dlg.configure(bg=SKY_50)
        dlg.geometry(geo_px(860, 420))
        dlg.transient(self)
        outer, card = self._card(dlg, "把签名好的 .mpkg 直接写进手机（默认 /mmc/mmca1），推完在手机上安装",
                                 pad=12)
        outer.pack(fill="both", expand=True, padx=12, pady=12)

        v_file = tk.StringVar()
        v_dir = tk.StringVar(value="/mmc/mmca1")
        v_mode = tk.StringVar(value="ftp")
        v_back = tk.BooleanVar(value=True)

        def pick():
            p = filedialog.askopenfilename(title="选择要推送的 mpkg",
                                           initialdir=self.var_out.get() or self.last_dir,
                                           filetypes=[("安装包", "*.mpkg *.tar.gz *.tgz"), ("all", "*.*")])
            if p:
                v_file.set(p)

        r = 0
        self._lab(card, "安装包").grid(row=r, column=0, sticky="w", pady=4)
        ttk.Entry(card, textvariable=v_file, width=64).grid(row=r, column=1, sticky="we", padx=8)
        ttk.Button(card, text="选择…", command=pick).grid(row=r, column=2)
        card.columnconfigure(1, weight=1)

        r += 1
        self._lab(card, "目标目录").grid(row=r, column=0, sticky="w", pady=4)
        ttk.Entry(card, textvariable=v_dir, width=32).grid(row=r, column=1, sticky="w", padx=8)

        r += 1
        self._lab(card, "通道").grid(row=r, column=0, sticky="w", pady=(8, 0))
        modebar = tk.Frame(card, bg=WHITE)
        modebar.grid(row=r, column=1, columnspan=2, sticky="w", padx=8, pady=(8, 0))
        ttk.Radiobutton(modebar, text="FTP（推荐，MB/s 级）", value="ftp",
                        variable=v_mode).pack(side="left")
        ttk.Radiobutton(modebar, text="telnet 分块（备用，约 5 KB/s）", value="tel",
                        variable=v_mode).pack(side="left", padx=12)

        r += 1
        ttk.Checkbutton(card, text="推送后读回比对（确认字节一致）", variable=v_back).grid(
            row=r, column=0, columnspan=3, sticky="w", pady=(6, 0))

        r += 1
        self._lab(card, "FTP 通道首次会自动把 /etc/passwd 里 root 的家目录指向 /mmc/mmca1"
                        "（设备 / 是 cramfs 写不进，用 mount --bind 临时生效，重启恢复原样）。",
                  fg=DIM, font=FONT_SM, wraplength=self._wrap(760)).grid(
            row=r, column=0, columnspan=3, sticky="w", pady=(6, 0))

        # 进度区
        r += 1
        pb = ttk.Progressbar(card, length=self._wrap(660), mode="determinate")
        pb.grid(row=r, column=0, columnspan=3, sticky="we", pady=(12, 2))
        self._push_pb = pb
        r += 1
        lbl = self._lab(card, "等待开始", fg=DIM, font=FONT_SM)
        lbl.grid(row=r, column=0, columnspan=3, sticky="w")
        self._push_lbl = lbl

        r += 1
        bar = tk.Frame(card, bg=WHITE)
        bar.grid(row=r, column=0, columnspan=3, sticky="w", pady=(10, 0))
        btn = ttk.Button(bar, text="开始推送", style="Accent.TButton")
        btn.pack(side="left")
        ttk.Button(bar, text="关闭", command=dlg.destroy).pack(side="left", padx=8)

        # 默认挑输出目录里最新的已签名包
        try:
            od = self.var_out.get()
            cand = []
            if od and os.path.isdir(od):
                for n in os.listdir(od):
                    if n.lower().endswith((".mpkg", ".tar.gz", ".tgz")):
                        fp = os.path.join(od, n)
                        cand.append((os.path.getmtime(fp), fp))
            if cand:
                v_file.set(sorted(cand)[-1][1])
        except Exception:
            pass

        def work():
            src = v_file.get().strip()
            tdir = v_dir.get().strip().rstrip("/") or "/mmc/mmca1"
            mode = v_mode.get()
            name = os.path.basename(src)
            remote = tdir + "/" + name
            size = os.path.getsize(src)
            host = self.var_dev_host.get().strip() or "192.168.16.2"
            user = (self.var_dev_user.get().strip() or "root")
            pwd = self.var_dev_pwd.get()
            t = None
            try:
                self.q.put(("log", "推送开始：%s（%.1f KB）→ %s" % (name, size / 1024.0, remote)))

                if mode == "ftp":
                    t = self._dev_conn()
                    t.login()
                    okh, msg = er.ftp_enable(t)
                    self.q.put(("log", ("FTP：" if okh else "✗ ") + msg))
                    if not okh:
                        raise RuntimeError("FTP 不可用：" + msg)
                    self.q.put(("status", "FTP 上传中：%s" % name))
                    t0 = time.time()
                    got, dt = er.ftp_put(host, src, remote, user, pwd,
                                         progress=lambda a, b: self.q.put(
                                             ("pushprog", (a, b, a / max(time.time() - t0, 0.01)))))
                    spd = size / max(dt, 0.01)
                    self.q.put(("log", "✓ FTP 上传完成：%.1f KB / %.1fs（%.0f KB/s）"
                               % (size / 1024.0, dt, spd / 1024.0)))
                else:
                    t = self._dev_conn()
                    t.login()
                    t.run("mkdir -p %s" % tdir, 1.2)
                    t0 = time.time()
                    er.push(t, src, remote, progress=lambda a, b: self.q.put(
                        ("pushprog", (a, b, a / max(time.time() - t0, 0.01)))))
                    got = t.file_size(remote)
                    self.q.put(("log", "✓ telnet 分块写入完成：%.0f KB/s"
                               % (size / 1024.0 / max(time.time() - t0, 0.01))))

                if got != size:
                    self.q.put(("log", "✗ 设备侧大小不对：%s / %d" % (got, size)))
                    self.after(0, lambda: messagebox.showwarning(
                        "推送", "设备侧大小与本地不一致（%s / %d），可能没写完整。" % (got, size)))
                    return
                self.q.put(("log", "✓ 设备侧大小一致：%d 字节" % size))
                self.q.put(("status", "推送完成：%s" % name))

                if v_back.get():
                    self.q.put(("log", "读回比对中…"))
                    if mode == "ftp":
                        f = er.ftp_conn(host, user, pwd)
                        buf = bytearray()
                        f.retrbinary("RETR " + remote, buf.extend, blocksize=16384)
                        f.quit()
                        same = bytes(buf) == open(src, "rb").read()
                    else:
                        back, _ = er.pull(t, remote, size)
                        same = back is not None and back == open(src, "rb").read()
                    self.q.put(("log", "读回比对：" + ("一致，字节无损" if same else "不一致！请重推")))

                self.after(0, lambda: messagebox.showinfo(
                    "推送完成", "已写到手机：%s\n\n在手机的「文件管理」里打开这个 .mpkg 安装即可。" % remote))
            except Exception as e:
                self.q.put(("log", "✗ 推送失败：%s" % e))
                self.after(0, lambda: messagebox.showwarning("推送失败", str(e)))
            finally:
                try:
                    if t:
                        t.close()
                except Exception:
                    pass

        def start():
            btn.state(["disabled"])
            pb["value"] = 0
            lbl.configure(text="连接设备…")
            import threading
            threading.Thread(target=work, daemon=True).start()

        btn.configure(command=start)

    def _dev_clock(self, t):
        """读设备时间，返回 datetime 或 None。"""
        try:
            out = t.run("date", 1.8).replace("\r", "")
            for ln in out.split("\n"):
                ln = ln.strip()
                if not ln or ln.startswith("date") or ln == "#":
                    continue
                for fmt in ("%a %b %d %H:%M:%S %Z %Y", "%a %b %d %H:%M:%S UTC %Y"):
                    try:
                        return datetime.datetime.strptime(ln, fmt)
                    except Exception:
                        pass
        except Exception:
            pass
        return None

    def _dev_set_clock(self, t, dt=None):
        """把设备时间设成电脑当前时间（老设备 RTC 停在 2000 会让新证书"尚未生效"）。"""
        dt = dt or datetime.datetime.now()
        got = None
        for cmd in ('date -s "%s"' % dt.strftime("%Y-%m-%d %H:%M:%S"),
                    "date %s" % dt.strftime("%m%d%H%M%Y")):
            try:
                t.run(cmd, 1.8)
                got = self._dev_clock(t)
                if got and got.year == dt.year:
                    return True, got
            except Exception:
                pass
        return False, got

    def _dev_calibrate(self, t, tag="部署"):
        """部署/安装前自动校时：设备年份早于 2001，或与电脑差超过 30 天，就纠正。"""
        cur = self._dev_clock(t)
        now = datetime.datetime.now()
        if cur is None:
            self.q.put(("log", "· %s：读不到设备时间，跳过校时" % tag))
            return
        if cur.year < 2001 or abs((cur - now).total_seconds()) > 86400 * 30:
            ok, after = self._dev_set_clock(t, now)
            if ok:
                msg = ("· %s：设备时间 %s → %s（否则新证书会「尚未生效」，安装报「文档无效」）"
                       % (tag, cur.strftime("%Y-%m-%d %H:%M"), after.strftime("%Y-%m-%d %H:%M")))
            else:
                still = (after or cur).strftime("%Y-%m-%d")
                msg = ("✗ %s：校时未生效，设备仍是 %s；证链有效期起点已回溯到 2000，通常仍能装"
                       % (tag, still))
            self.q.put(("log", msg))
        else:
            self.q.put(("log", "· %s：设备时间正常（%s）" % (tag, cur.strftime("%Y-%m-%d %H:%M"))))

    def _dev_conn(self):
        host = getattr(self, "var_dev_host", tk.StringVar(value="192.168.16.2")).get().strip()
        port = int((getattr(self, "var_dev_port", tk.StringVar(value="23")).get().strip() or "23"))
        user = (getattr(self, "var_dev_user", tk.StringVar(value="root")).get().strip() or "root")
        pwd = getattr(self, "var_dev_pwd", tk.StringVar(value="")).get()
        return DevTelnet(host, port, user, pwd), host

    def _nd_dev_read(self):
        """连真机，列出所有 .desktop（/mmc/mmca1/.system/QTDownLoad 与 appwrite 两处）。"""
        try:
            t, host = self._dev_conn()
        except Exception as e:
            messagebox.showwarning("真机", "地址/端口不对：%s" % e)
            return
        self.status.set("正在读取真机桌面项…")

        def work():
            found = []
            try:
                t.login()
                for base in ("/mmc/mmca1/.system/QTDownLoad", "/ezxlocal/download/appwrite"):
                    out = t.run("ls %s 2>/dev/null" % base, 3.0)
                    for d in out.replace("\r", " ").replace("\n", " ").split():
                        if not d or d.startswith("/") or d in ("ls:", "No", "such", "file"):
                            continue
                        more = t.run("ls %s/%s/*.desktop 2>/dev/null" % (base, d), 3.0)
                        for p in more.replace("\r", " ").replace("\n", " ").split():
                            if p.endswith(".desktop") and p not in found:
                                found.append(p)
            except Exception as e:
                self.q.put(("log", "读取真机失败：%s（检查手机是否连上、telnet 是否通）" % e))
                self.q.put(("status", "读取失败"))
                return
            finally:
                t.close()
            self.q.put(("ndpaths", found))

        self._run(work)

    def _nd_paths_dialog(self, paths):
        if not paths:
            messagebox.showinfo("真机", "没找到 .desktop 文件。\n可手工在「载入本地文件…」里选，或先用 ⑪ 探针确认路径。")
            self.status.set("真机没有可列出的桌面项")
            return
        w = CenterToplevel(self)
        w.title("真机上的桌面项（双击载入）")
        w.geometry(geo_px(760, 420))
        w.configure(bg=SKY_50)
        w.transient(self)
        head = tk.Frame(w, bg=SKY_700, height=46)
        head.pack(fill="x")
        head.pack_propagate(False)
        tk.Label(head, text="共 %d 个 .desktop，选中后点「载入」" % len(paths),
                 bg=SKY_700, fg=WHITE, font=FONT_H2).pack(side="left", padx=14, pady=10)
        body = tk.Frame(w, bg=SKY_50, padx=12, pady=10)
        body.pack(fill="both", expand=True)
        lb = tk.Listbox(body, font=MONO, bg=WHITE, fg=INK, selectbackground=SKY_500,
                        selectforeground=WHITE, activestyle="none")
        sb = ttk.Scrollbar(body, orient="vertical", command=lb.yview)
        lb.configure(yscrollcommand=sb.set)
        lb.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        for p in paths:
            lb.insert("end", p)

        def take(_=None):
            sel = lb.curselection()
            if not sel:
                return
            w.destroy()
            self._nd_read_path(paths[sel[0]])

        lb.bind("<Double-Button-1>", take)

        def push():
            sel = lb.curselection()
            if not sel:
                messagebox.showinfo("回写", "先在列表里选中一个 .desktop。", parent=w)
                return
            path = paths[sel[0]]
            text = self.txt_desk.get("1.0", "end").rstrip() + "\n"
            if "EzXApp-Certificate-1-1" not in text or "EzXApp-Exec-RSA-SHA1" not in text:
                if not messagebox.askyesno(
                        "回写", "当前文本框里没有 EzXApp 两条目，回写后设备上这份会变成未签名。仍继续？",
                        parent=w):
                    return
            else:
                if not messagebox.askyesno(
                        "回写", "把当前文本框内容写到真机：\n%s\n\n会先备份成 %s.bak，确认？" % (path, path),
                        parent=w):
                    return
            w.destroy()
            self._nd_push_path(path, text)

        bar = tk.Frame(w, bg=SKY_50, padx=12, pady=8)
        bar.pack(fill="x")
        ttk.Button(bar, text="载入", style="Accent.TButton", command=take).pack(side="right")
        ttk.Button(bar, text="取消", command=w.destroy).pack(side="right", padx=8)
        ttk.Button(bar, text="把当前文本回写到这一项…", command=push).pack(side="left")
        self._lab(bar, "回写前自动留 .bak；只写 .desktop，不动程序文件。",
                  fg=DIM, bg=SKY_50, font=FONT_SM).pack(side="left", padx=10)

    def _nd_push_path(self, path, text):
        """把文本写回真机（先 cp .bak，再用 heredoc 覆盖）。"""
        try:
            t, _ = self._dev_conn()
        except Exception as e:
            messagebox.showwarning("真机", str(e))
            return

        def work():
            try:
                t.login()
                t.run("cp -f %s %s.bak && echo BAK_OK" % (path, path), 2.5)
                body = text.replace("\r\n", "\n")
                if not body.endswith("\n"):
                    body += "\n"
                script = "cat > %s <<'E6EOF'\n%sE6EOF\n" % (path, body)
                out = t.run_script(script, 4.5)
                after = t.run("wc -c %s" % path, 2.5)
                self.q.put(("log", "已回写 %s（%s）" % (path, after.strip().replace("\r", " ")[:40])))
                self.q.put(("status", "已回写桌面项"))
                return out
            except Exception as e:
                self.q.put(("log", "回写 %s 失败：%s" % (path, e)))
            finally:
                t.close()

        self.status.set("正在回写 %s …" % path)
        self._run(work)

    def _nd_read_path(self, path):
        try:
            t, _ = self._dev_conn()
        except Exception as e:
            messagebox.showwarning("真机", str(e))
            return

        def work():
            try:
                t.login()
                txt = t.run("cat %s" % path, 4.0)
            except Exception as e:
                self.q.put(("log", "读取 %s 失败：%s" % (path, e)))
                return
            finally:
                t.close()
            self.q.put(("ndread", (path, txt)))

        self.status.set("正在读取 %s …" % path)
        self._run(work)

    def _desktop_validate(self):
        text = self.txt_desk.get("1.0", "end").rstrip()
        issues = fg.validate_desktop(text)
        errs = [i for i in issues if not i.startswith("提示：")]
        tips = [i for i in issues if i.startswith("提示：")]
        if not errs:
            body = "字段检查没有发现问题。\n\n段头：[Desktop Entry]\n键数：%d" % len(fg.parse_desktop_all(text))
            if tips:
                body += "\n\n" + "\n".join("· " + t[3:] for t in tips)
            self._dialog("校验通过", body, 560, 300)
            self.status.set("桌面文件校验通过（%d 条提示）" % len(tips))
        else:
            body = "\n".join("· " + i for i in errs)
            if tips:
                body += "\n\n提示：\n" + "\n".join("· " + t[3:] for t in tips)
            self._dialog("字段检查发现 %d 项" % len(errs), body, 640, 380)
            self.status.set("桌面文件有 %d 项待修" % len(errs))

    def _desktop_reset(self):
        """回到默认模板（信安易卫士完整块），表单与预览一起复位。"""
        self.var_nd_tpl.set("MScreen（信安易卫士·完整）")
        self._nd_apply_tpl()

    def _desktop_reset_filemgr(self):
        self.var_nd_tpl.set("FileMgr（v1.1 模板·完整）")
        self._nd_apply_tpl()

    def _nd_fill_from_text(self, path, raw):
        """把一份 desktop 的全部键反填进表单，缺 Directory 时按 Exec 补。"""
        i = raw.find("[Desktop Entry]")
        if i > 0:
            raw = raw[i:]
        self.txt_desk.delete("1.0", "end")
        self.txt_desk.insert("1.0", raw)
        keys = fg.parse_desktop_fields(raw)
        for k, var in self.nd_vars.items():
            if k != "File" and keys.get(k, "").strip():
                var.set(keys[k].strip())
        self.var_nd_file.set(os.path.basename(path))
        self.var_nd_sep.set(" = " if " = " in raw else "=")
        if not self.var_nd_dir.get().strip():
            ex = keys.get("Exec", "").strip()
            if ex:
                self.var_nd_dir.set(os.path.basename(ex))
        if keys.get("AppID", "").strip():
            self.var_reg_id.set(keys["AppID"].strip().strip("{}"))
        st = fg.parse_desktop(raw)
        if st.get("EzXApp-Certificate-1-1"):
            try:
                der = base64.b64decode(st["EzXApp-Certificate-1-1"])
                self.log("真机/文件里的证书条目 SHA1：%s（%d B）"
                         % (hashlib.sha1(der).hexdigest().upper()[:16], len(der)))
            except Exception:
                pass
        self.log("已载入并反填 %d 个字段：%s" % (len(keys), os.path.basename(path)))
        self.status.set("已载入并反填：%s" % os.path.basename(path))

    def _desktop_load(self):
        p = filedialog.askopenfilename(filetypes=[("desktop", "*.desktop"), ("all", "*.*")])
        if not p:
            return
        raw = open(p, "rb").read().decode("utf-8", "replace")
        self._nd_fill_from_text(p, raw)
        # 同目录若有 Exec 指向的程序，顺手判两条目是否还跟得上
        keys = fg.parse_desktop_fields(raw)
        exe_cand = os.path.join(os.path.dirname(p), (keys.get("Exec") or "").strip())
        if os.path.isfile(exe_cand):
            self.var_nd_prog.set(exe_cand)
            self._nd_check_entries(silent=True)

    def _desktop_save(self):
        text = self.txt_desk.get("1.0", "end").rstrip() + "\n"
        issues = fg.validate_desktop(text)
        p = filedialog.asksaveasfilename(defaultextension=".desktop", initialfile="FileMgr.desktop",
                                         filetypes=[("desktop", "*.desktop")])
        if not p:
            return
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        self.log("桌面文件已保存：%s（%d 项待确认）" % (p, len(issues)))
        self.status.set("已保存 %s" % os.path.basename(p))

    def _desktop_pick_exe(self):
        p = filedialog.askopenfilename(filetypes=[("binary", "*.*")])
        if p:
            self.var_desk_exe.set(p)

    def _desktop_sign(self):
        if not self.chain:
            messagebox.showinfo("签名", "还没有链。签名键值要用①生成的签名证书与私钥。")
            return
        exe = self.var_desk_exe.get().strip()
        if not exe or not os.path.isfile(exe):
            messagebox.showinfo("签名", "请先选择 Exec 指向的程序文件（要与 Exec 里的名字一致）。")
            return
        text = self.txt_desk.get("1.0", "end")
        try:
            sig = fg.sign_file(exe, self.chain.leaf_key)
            cert_b64 = fg.desktop_keys(self.chain.leaf_der)["EzXApp-Certificate-1-1"]
            new_text = fg.patch_desktop(text, cert_b64, base64.b64encode(sig).decode())
        except Exception as e:
            messagebox.showerror("签名", str(e))
            return
        self.txt_desk.delete("1.0", "end")
        self.txt_desk.insert("1.0", new_text)
        self.log("已注入 EzXApp-Exec-RSA-SHA1（%d B 签名）与 EzXApp-Certificate-1-1"
                 % len(sig))
        self.status.set("两个专有键已写入")

    # ================================================================ 帮助 / 关于
    def _tab_device(self):
        f = tk.Frame(self.nb, bg=SKY_50, padx=14, pady=12)
        self.nb.add(f, text="⑪ 设备探针")

        outer, card = self._card(f, "连接真机 · 采集安全配置（不改设备任何文件）")
        outer.pack(fill="x")

        # ⑤ 页可能已经建过这几个变量，这里不能重建（重建会让旧 Entry 绑到一个被回收的变量上，显示空白）
        if not hasattr(self, "var_dev_host"):
            self.var_dev_host = tk.StringVar(value="192.168.16.2")
        if not hasattr(self, "var_dev_port"):
            self.var_dev_port = tk.StringVar(value="23")
        if not hasattr(self, "var_dev_user"):
            self.var_dev_user = tk.StringVar(value="root")
        if not hasattr(self, "var_dev_pwd"):
            self.var_dev_pwd = tk.StringVar(value="")

        self._lab(card, "地址").grid(row=0, column=0, sticky="w", pady=3)
        ttk.Entry(card, textvariable=self.var_dev_host, width=16).grid(row=0, column=1, sticky="w", padx=6, pady=3)
        self._lab(card, "端口").grid(row=0, column=2, sticky="w", pady=3)
        ttk.Entry(card, textvariable=self.var_dev_port, width=6).grid(row=0, column=3, sticky="w", padx=6, pady=3)
        self._lab(card, "用户").grid(row=0, column=4, sticky="w", pady=3)
        ttk.Entry(card, textvariable=self.var_dev_user, width=8).grid(row=0, column=5, sticky="w", padx=6, pady=3)
        self._lab(card, "密码").grid(row=0, column=6, sticky="w", pady=3)
        ttk.Entry(card, textvariable=self.var_dev_pwd, width=8).grid(row=0, column=7, sticky="w", padx=6, pady=3)

        b = tk.Frame(card, bg=WHITE)
        b.grid(row=1, column=0, columnspan=8, sticky="w", pady=(8, 0))
        ttk.Button(b, text="连接并采集", style="Accent.TButton", command=self._dev_probe).pack(side="left")
        ttk.Button(b, text="查 cmsec 可写路径", command=self._dev_cmsec).pack(side="left", padx=8)
        ttk.Button(b, text="保存报告…", command=self._dev_save).pack(side="left")
        ttk.Button(b, text="生成部署脚本", width=13, command=self._make_deploy_script).pack(side="left", padx=(8, 0))
        ttk.Button(b, text="一键部署到设备…", command=self._dev_deploy_dialog).pack(side="left", padx=(8, 0))
        ttk.Button(b, text="保存快照…", command=self._dev_snapshot).pack(side="left", padx=(8, 0))
        ttk.Button(b, text="对比快照…", command=self._dev_diff_snapshots).pack(side="left", padx=(6, 0))
        ttk.Button(b, text="目录对比（本机 vs 真机）…", command=self._dir_compare_dialog).pack(
            side="left", padx=(6, 0))
        self._lab(b, "MOTO E6 默认 root + 空密码；同时开放 21 端口（Pure-FTPd），"
                   "FTP 可用于传 policy/desktop。", fg=DIM, font=FONT_SM).pack(side="left", padx=6)

        wrap = tk.Frame(f, bg=SKY_50)
        wrap.pack(fill="both", expand=True, pady=(10, 0))
        self.txt_dev = self._frame_text(wrap, height=20)
        self.txt_dev.insert("1.0", "点「连接并采集」后，这里会列出：系统版本、安全分区挂载、"
                                   "出厂域表 _certmgt_domain.txt、本机域表 _devdomain.txt、"
                                   "FLEX 表、证书库、桌面项位置、分区占用。")
        self._dev_report = ""

    def _dev_probe(self):
        host = self.var_dev_host.get().strip()
        try:
            port = int(self.var_dev_port.get().strip() or "23")
        except ValueError:
            messagebox.showwarning("端口", "端口必须是数字。")
            return
        user = self.var_dev_user.get().strip() or "root"
        pwd = self.var_dev_pwd.get()

        def work():
            rep = []
            try:
                t = DevTelnet(host, port, user, pwd)
            except Exception as e:
                self.q.put(("text", (self.txt_dev, "连接失败：%s\n（检查网段：手机连 USB 后应能 ping %s）" % (e, host))))
                self.q.put(("status", "连接失败"))
                return
            try:
                ok = t.login()
                rep.append("# 连接 %s:%d %s" % (host, port, user))
                rep.append("# 登录提示符：%s" % ("已获得" if ok else "未确认（命令仍继续执行）"))
                for title, cmd in DEV_CMDS:
                    out = t.run(cmd, 3.2)
                    rep.append("\n== %s ==\n$ %s\n%s" % (title, cmd, out.strip()[:3000]))
            finally:
                t.close()
            text = "\n".join(rep)
            self._dev_report = text
            self.q.put(("text", (self.txt_dev, text)))
            self.q.put(("status", "采集完成"))

        self.txt_dev.configure(state="normal")
        self.txt_dev.delete("1.0", "end")
        self.txt_dev.insert("1.0", "采集中…（约 30 s，串行执行 10 条只读命令）")
        self._run(work)

    def _dev_cmsec(self):
        """只读查 cmsec 策略目录与环境变量：可写路径在哪、当前用哪一级。"""
        host = self.var_dev_host.get().strip()
        try:
            port = int(self.var_dev_port.get().strip() or "23")
        except ValueError:
            messagebox.showwarning("端口", "端口必须是数字。")
            return
        user = self.var_dev_user.get().strip() or "root"
        pwd = self.var_dev_pwd.get()

        def work():
            rep = ["# cmsec 策略路径探测（只读，不写设备）"]
            try:
                t = DevTelnet(host, port, user, pwd)
            except Exception as e:
                self.q.put(("text", (self.txt_dev, "连接失败：%s" % e)))
                self.q.put(("status", "连接失败"))
                return
            try:
                t.login()
                cmds = [
                    ("两条环境变量", "echo DOMAIN_POLICY_DIR=$DOMAIN_POLICY_DIR; "
                                    "echo EZX_LOCAL_APP_WRITE_PATH=$EZX_LOCAL_APP_WRITE_PATH"),
                    ("cmsec 目录是否存在", "ls -ld /ezxlocal/download/appwrite /ezxlocal/download/appwrite/cmsec "
                                          "/ezxlocal/download/appwrite/.policy 2>&1"),
                    ("目录内文件", "ls -l /ezxlocal/download/appwrite/cmsec 2>&1; "
                                  "ls -l /ezxlocal/download/appwrite/.policy 2>&1"),
                    ("只读基底", "ls -l /usr/securesetup/.policy 2>&1"),
                    ("是否可写（touch 试探后立刻删）", "cd /ezxlocal/download/appwrite 2>/dev/null && "
                                                      "touch .e6wtest && echo WRITABLE && rm -f .e6wtest || echo NOT_WRITABLE"),
                    ("挂载与分区", "mount | grep -i appwrite; df -k /ezxlocal 2>&1"),
                    ("libezxam 里的策略串", "strings /usr/lib/libezxam.so 2>/dev/null | grep -i -E 'cmsec|policy_dir|appwrite' | head -20"),
                ]
                for title, cmd in cmds:
                    out = t.run(cmd, 3.0)
                    rep.append("\n== %s ==\n$ %s\n%s" % (title, cmd, out.strip()[:1800]))
            finally:
                t.close()
            text = "\n".join(rep)
            self.q.put(("text", (self.txt_dev, text)))
            self.q.put(("log", "cmsec 路径探测完成：%s" % host))
            self.q.put(("status", "cmsec 探测完成"))

        self.txt_dev.configure(state="normal")
        self.txt_dev.delete("1.0", "end")
        self.txt_dev.insert("1.0", "正在探测 cmsec 可写路径…（7 条只读命令）")
        self._run(work)

    def _dev_save(self):
        text = self.txt_dev.get("1.0", "end").strip()
        if not text:
            messagebox.showinfo("提示", "先采集一次。")
            return
        out = filedialog.asksaveasfilename(defaultextension=".txt",
                                           initialfile="设备探针_%s.txt" % self.var_dev_host.get().strip().replace(".", "_"))
        if not out:
            return
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        self.log("探针报告已保存：%s" % out)

    def _dialog(self, title, body, width=760, height=560):
        w = CenterToplevel(self)
        w.title(title)
        w.geometry(geo_px(width, height))
        w.configure(bg=SKY_50)
        w.transient(self)
        head = tk.Frame(w, bg=SKY_700, height=52)
        head.pack(fill="x")
        head.pack_propagate(False)
        tk.Label(head, text=title, bg=SKY_700, fg=WHITE, font=FONT_H2).pack(side="left", padx=16, pady=12)
        body_f = tk.Frame(w, bg=SKY_50, padx=14, pady=12)
        body_f.pack(fill="both", expand=True)
        box = self._frame_text(body_f, height=20, font=FONT_SM)
        box.insert("1.0", body)
        box.configure(state="disabled")
        tk.Button(w, text="关闭", command=w.destroy, bg=SKY_500, fg=WHITE, font=FONT,
                  relief="flat", bd=0, padx=22, pady=6, cursor="hand2",
                  activebackground=SKY_700, activeforeground=WHITE).pack(pady=(0, 12))
        w.focus_set()
        return w

    # ------------------------------------------------------------ v4.4 向导 / 历史 / 对比 / 备份
    def _wizard_dialog(self):
        """一条龙：重签 → 导出 desktop → 追加注册 → 推策略 → 重启 am → 读回效验。"""
        if self.chain is None:
            messagebox.showinfo("一键全流程", "先在 ① 生成或载入一条链。")
            return
        dlg = CenterToplevel(self)
        dlg.title("一键全流程（签名 → 部署 → 效验）")
        dlg.configure(bg=SKY_50)
        dlg.geometry(fit_geo(1040, 720, self.winfo_screenwidth(), self.winfo_screenheight()))
        dlg.minsize(int(820 * min(DPI_SCALE, 1.6)), int(560 * min(DPI_SCALE, 1.6)))
        dlg.resizable(True, True)
        dlg.transient(self)
        outer, card = self._card(dlg, "按顺序执行，每一步都可单独勾掉；设备相关步骤失败会跳过并继续")
        outer.pack(fill="both", expand=True, padx=14, pady=12)

        var_pkg = tk.StringVar(value=self.var_input.get().strip())
        var_out = tk.StringVar(value=self.var_out.get().strip() or self.last_dir or "")

        r = tk.Frame(card, bg=WHITE); r.pack(fill="x")
        self._lab(r, "输入 mpkg").pack(side="left")
        ttk.Entry(r, textvariable=var_pkg, width=52).pack(side="left", padx=6)
        ttk.Button(r, text="选择…", command=lambda: (lambda p: p and var_pkg.set(p))(
            filedialog.askopenfilename(filetypes=[("mpkg", "*.mpkg *.tar.gz *.tgz")]))).pack(side="left")

        r2 = tk.Frame(card, bg=WHITE); r2.pack(fill="x", pady=(6, 0))
        self._lab(r2, "输出目录").pack(side="left")
        ttk.Entry(r2, textvariable=var_out, width=52).pack(side="left", padx=6)
        ttk.Button(r2, text="选择…", command=lambda: (lambda p: p and var_out.set(p))(
            filedialog.askdirectory())).pack(side="left")

        chk = tk.Frame(card, bg=WHITE); chk.pack(fill="x", pady=(10, 0))
        v_desktop = tk.BooleanVar(value=True)
        v_reg = tk.BooleanVar(value=False)
        v_pol = tk.BooleanVar(value=False)
        v_am = tk.BooleanVar(value=False)
        v_ver = tk.BooleanVar(value=False)
        for txt, v in (("导出 .desktop 到输出目录", v_desktop), ("追加注册条目（需设备）", v_reg),
                       ("推送策略到设备", v_pol), ("重启 am", v_am), ("读回效验（md5 比对）", v_ver)):
            ttk.Checkbutton(chk, text=txt, variable=v).pack(side="left", padx=(0, 12))

        logwrap = tk.Frame(card, bg=WHITE)
        logwrap.pack(fill="both", expand=True, pady=(10, 0))
        txtw = tk.Text(logwrap, height=16, font=MONO, bg="#0b3b57", fg="#e0f2fe", relief="flat",
                       wrap="word")
        sb = ttk.Scrollbar(logwrap, orient="vertical", command=txtw.yview)
        txtw.configure(yscrollcommand=sb.set, state="disabled")
        txtw.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        def put(msg):
            try:
                txtw.configure(state="normal")
                txtw.insert("end", msg + "\n")
                txtw.see("end")
                txtw.configure(state="disabled")
            except Exception:
                pass

        def go():
            src = var_pkg.get().strip()
            outd = var_out.get().strip()
            if not src or not os.path.isfile(src):
                messagebox.showinfo("一键全流程", "先选一个 mpkg。")
                return
            if not outd:
                messagebox.showinfo("一键全流程", "先选输出目录。")
                return
            os.makedirs(outd, exist_ok=True)
            ch = self.chain
            stem = os.path.basename(src)
            for ext in (".mpkg.tar.gz", ".mpkg", ".tar.gz", ".tgz"):
                if stem.lower().endswith(ext):
                    stem = stem[:-len(ext)]
                    break
            dst = os.path.join(outd, stem + "_signed.mpkg")
            pol_txt = self.txt_policy.get("1.0", "end").strip()
            dst_pol = self.var_pol_dst.get().strip() or "/ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt"
            host = self.var_dev_host.get().strip() or "192.168.16.2"
            port = int(self.var_dev_port.get().strip() or "23")
            user = self.var_dev_user.get().strip() or "root"
            pwd = self.var_dev_pwd.get().strip()
            reg_bundle = None
            if v_reg.get():
                try:
                    self._reg_build()
                    reg_bundle = dict(self._reg_bundle)
                    reg_bundle["_id"] = self.var_reg_id.get().strip() or "E6WIZ"
                except Exception as e:
                    put("! 注册条目生成失败：%s" % e)

            def work():
                oksteps = 0
                if True:
                    put("① 重签：%s" % os.path.basename(src))
                    try:
                        r = fg.patch_mpkg_multi(src, dst, ch.leaf_key, ch.leaf_der, only_signed=False)
                        put("   ✓ 输出 %s（%d 个桌面项）" % (os.path.basename(dst), len(r["items"])))
                        oksteps += 1
                    except Exception as e:
                        put("   ✗ 签名失败：%s" % e)
                        return
                if v_desktop.get():
                    try:
                        db = os.path.join(outd, "desktop")
                        os.makedirs(db, exist_ok=True)
                        mem = self._pkg_members(dst)
                        n = 0
                        for nm, data in mem.items():
                            if nm.lower().endswith(".desktop"):
                                with open(os.path.join(db, os.path.basename(nm)), "wb") as fh:
                                    fh.write(data)
                                n += 1
                        put("② 导出 desktop：%d 个 → %s" % (n, db))
                    except Exception as e:
                        put("② 导出 desktop 失败：%s" % e)
                dev = None
                if v_reg.get() or v_pol.get() or v_am.get() or v_ver.get():
                    try:
                        dev = DevTelnet(host, port, user, pwd)
                        dev.login()
                        put("设备已连接 %s:%d" % (host, port))
                    except Exception as e:
                        put("! 设备连接失败：%s（跳过后续设备步骤）" % e)
                        dev = None
                try:
                    if dev and v_reg.get() and reg_bundle:
                        D = "/ezx_user/download/appwrite/am"
                        out = dev.run("mkdir -p %s 2>/dev/null; [ -w %s ] && echo REG_OK || echo REG_BLOCKED"
                                      % (D, D), 2.5)
                        if "REG_BLOCKED" in out:
                            put("③ 追加注册被拦：目录不可写")
                        else:
                            for k, fn in (("SysRegistry", "SysRegistry"), ("SysMenuTree", "SysMenuTree"),
                                          ("SysMime", "SysMime")):
                                b64 = base64.b64encode(reg_bundle[k].encode("utf-8")).decode("ascii")
                                dev.run("echo %s | base64 -d >> %s/%s" % (b64, D, fn), 3.0)
                            put("③ 注册条目已追加（%s）" % reg_bundle.get("_id"))
                    if dev and v_pol.get():
                        b64 = base64.b64encode(pol_txt.encode("utf-8")).decode("ascii")
                        dev.run_script("echo %s | base64 -d > %s; sync; echo PUSH_OK\r\n"
                                       % (b64, dst_pol), 6.0)
                        put("④ 策略已推送：%s" % dst_pol)
                    if dev and v_am.get():
                        dev.run("for p in $(pidof am); do kill $p; done; sleep 3; echo NEW_PID=$(pidof am)", 6.0)
                        put("⑤ 已重启 am")
                    if dev and v_ver.get():
                        import hashlib
                        want = hashlib.md5(pol_txt.encode("utf-8")).hexdigest()
                        got = dev.run("md5sum %s" % dst_pol, 2.0)
                        g = got.split()[0].strip() if got.strip() else ""
                        put("⑥ 读回 md5：设备 %s / 本地 %s → %s"
                            % (g[:12], want[:12], "一致" if g == want else "不一致（建议重推或回滚）"))
                except Exception as e:
                    put("设备步骤出错：%s" % e)
                finally:
                    if dev:
                        try:
                            dev.close()
                        except Exception:
                            pass
                self._hist_add("wizard", pkg=os.path.basename(src), chain=getattr(self, "chain_name", ""),
                               out=os.path.basename(dst))
                self.q.put(("log", "一键全流程结束：%s → %s" % (os.path.basename(src), dst)))
                self.q.put(("status", "一键全流程完成"))
                self.q.put(("done", None))

            def wrapped():
                try:
                    work()
                finally:
                    pass

            self._run(wrapped)

        bar = tk.Frame(card, bg=WHITE)
        bar.pack(fill="x", pady=(8, 0))
        ttk.Button(bar, text="开始执行", style="Accent.TButton", command=go).pack(side="left")
        ttk.Button(bar, text="打开输出目录", command=lambda: (
            os.path.isdir(var_out.get().strip()) and os.startfile(var_out.get().strip()))
                   ).pack(side="left", padx=8)
        ttk.Button(bar, text="关闭", command=dlg.destroy).pack(side="left")

    def _history_dialog(self):
        path = self._hist_path()
        if not os.path.isfile(path):
            messagebox.showinfo("签名历史", "还没有记录（签一次包或推送一次策略后自动记）。")
            return
        dlg = CenterToplevel(self)
        dlg.title("签名 / 部署历史")
        dlg.configure(bg=SKY_50)
        dlg.geometry(fit_geo(960, 620, self.winfo_screenwidth(), self.winfo_screenheight()))
        dlg.transient(self)
        cols = ("ts", "kind", "pkg", "chain", "out")
        tv = ttk.Treeview(dlg, columns=cols, show="headings")
        for c, t, w in (("ts", "时间", 150), ("kind", "类型", 70), ("pkg", "包", 220),
                        ("chain", "链", 160), ("out", "输出", 220)):
            tv.heading(c, text=t)
            tv.column(c, width=w, anchor="w")
        tv.pack(fill="both", expand=True, padx=12, pady=12)
        recs = []
        try:
            for ln in open(path, encoding="utf-8"):
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    recs.append(json.loads(ln))
                except Exception:
                    pass
        except Exception as e:
            messagebox.showwarning("签名历史", "读不了 history.jsonl：%s" % e)
            return
        rowmap = {}
        for rec in reversed(recs[-300:]):
            iid = tv.insert("", "end", values=(rec.get("ts", ""), rec.get("kind", ""),
                                               rec.get("pkg", ""), rec.get("chain", ""),
                                               rec.get("out", "")))
            rowmap[iid] = rec

        def export():
            p = filedialog.asksaveasfilename(defaultextension=".csv",
                                             initialfile="签名历史_%s.csv" % time.strftime("%Y%m%d"))
            if not p:
                return
            import csv
            with open(p, "w", newline="", encoding="utf-8-sig") as fh:
                w = csv.writer(fh)
                w.writerow(["时间", "类型", "包", "链", "输出"])
                for rec in recs:
                    w.writerow([rec.get("ts", ""), rec.get("kind", ""), rec.get("pkg", ""),
                                rec.get("chain", ""), rec.get("out", "")])
            self.log("历史已导出：%s" % p)

        def del_sel():
            sel = tv.selection()
            if not sel:
                messagebox.showinfo("签名历史", "先选中要删的行。")
                return
            if not messagebox.askyesno("签名历史", "删除选中的 %d 条记录？" % len(sel)):
                return
            drop = [rowmap[i] for i in sel if i in rowmap]
            keep = [r for r in recs if r not in drop]
            try:
                with open(path, "w", encoding="utf-8") as fh:
                    for r in keep:
                        fh.write(json.dumps(r, ensure_ascii=False) + "\n")
                recs[:] = keep
                for i in sel:
                    tv.delete(i)
                self.log("历史已删除 %d 条，剩 %d 条" % (len(drop), len(keep)))
            except Exception as e:
                messagebox.showwarning("签名历史", "写回失败：%s" % e)

        def clear_all():
            if not messagebox.askyesno("签名历史", "清空全部历史记录？（不可恢复）"):
                return
            try:
                open(path, "w", encoding="utf-8").close()
                for i in tv.get_children():
                    tv.delete(i)
                recs.clear()
                self.log("历史记录已清空")
            except Exception as e:
                messagebox.showwarning("签名历史", "清空失败：%s" % e)

        bar = tk.Frame(dlg, bg=SKY_50)
        bar.pack(fill="x", padx=12, pady=(0, 12))
        ttk.Button(bar, text="导出 CSV…", command=export).pack(side="left")
        ttk.Button(bar, text="删除选中", command=del_sel).pack(side="left", padx=8)
        ttk.Button(bar, text="清空历史", command=clear_all).pack(side="left")
        ttk.Button(bar, text="关闭", command=dlg.destroy).pack(side="left", padx=8)

    def _dir_compare_dialog(self):
        """本机目录 vs 真机目录：列出缺什么、多什么。"""
        dlg = CenterToplevel(self)
        dlg.title("目录对比（本机 vs 真机）")
        dlg.configure(bg=SKY_50)
        dlg.geometry(fit_geo(960, 640, self.winfo_screenwidth(), self.winfo_screenheight()))
        dlg.resizable(True, True)
        dlg.transient(self)
        outer, card = self._card(dlg, "列出两边文件差异（只读，不改设备）")
        outer.pack(fill="both", expand=True, padx=14, pady=12)
        v_local = tk.StringVar(value="")
        v_remote = tk.StringVar(value="/usr/SYSqtapp/am")
        r = tk.Frame(card, bg=WHITE); r.pack(fill="x")
        self._lab(r, "本机目录").pack(side="left")
        ttk.Entry(r, textvariable=v_local, width=46).pack(side="left", padx=6)
        ttk.Button(r, text="选择…", command=lambda: (lambda p: p and v_local.set(p))(
            filedialog.askdirectory())).pack(side="left")
        r2 = tk.Frame(card, bg=WHITE); r2.pack(fill="x", pady=(6, 0))
        self._lab(r2, "真机目录").pack(side="left")
        ttk.Entry(r2, textvariable=v_remote, width=46).pack(side="left", padx=6)
        v_content = tk.BooleanVar(value=False)
        ttk.Checkbutton(r2, text="比较文件内容（md5）", variable=v_content).pack(side="left", padx=(10, 0))
        box = tk.Text(card, height=14, font=MONO, bg=WHITE, fg=INK)
        box.pack(fill="both", expand=True, pady=(8, 0))

        def go():
            lp = v_local.get().strip()
            rp = v_remote.get().strip()
            if not lp or not os.path.isdir(lp):
                box.delete("1.0", "end"); box.insert("1.0", "本机目录不存在。")
                return
            if not self._telnet_warn():
                return
            host = self.var_dev_host.get().strip() or "192.168.16.2"
            port = int(self.var_dev_port.get().strip() or "23")
            local = set(f for f in os.listdir(lp))
            box.delete("1.0", "end")
            box.insert("end", "本机 %d 个条目；读取设备 %s …\n" % (len(local), rp))
            t = None
            try:
                t = DevTelnet(host, port, self.var_dev_user.get().strip() or "root",
                              self.var_dev_pwd.get().strip())
                t.login()
                out = t.run("ls -1 %s 2>/dev/null; echo DIR_END" % rp, 3.0)
                names = set()
                for ln in out.replace("\r", "").split("\n"):
                    ln = ln.strip()
                    if not ln or ln == "DIR_END" or "ls -1" in ln:
                        continue
                    names.add(ln)
                missing = sorted(local - names)
                extra = sorted(names - local)
                both = sorted(local & names)
                box.insert("end", "设备 %d 个条目\n\n两边都有 %d：\n%s\n\n本机有、设备没有 %d：\n%s\n\n"
                                  "设备有、本机没有 %d：\n%s\n" % (
                                      len(names), len(both), "  ".join(both) or "-",
                                      len(missing), "  ".join(missing) or "-",
                                      len(extra), "  ".join(extra) or "-"))
                self.log("目录对比：本机 %d / 设备 %d，缺 %d，多 %d"
                         % (len(local), len(names), len(missing), len(extra)))
                if v_content.get():
                    rem = {}
                    try:
                        out2 = t.run('cd %s 2>/dev/null; for f in *; do [ -f "$f" ] && md5sum "$f"; done; '
                                     'echo MD5_END' % rp, 6.0)
                        for ln in out2.replace("\r", "").split("\n"):
                            p = ln.split()
                            if len(p) == 2 and len(p[0]) == 32:
                                rem[p[1]] = p[0].lower()
                    except Exception as e:
                        box.insert("end", "\n读设备 md5 失败：%s\n" % e)
                    same_n, diff = 0, []
                    for f in sorted(both):
                        fp = os.path.join(lp, f)
                        if not os.path.isfile(fp) or f not in rem:
                            continue
                        h = hashlib.md5(open(fp, "rb").read()).hexdigest()
                        if h == rem[f]:
                            same_n += 1
                        else:
                            diff.append("%s  本机 %s / 设备 %s" % (f, h[:12], rem[f][:12]))
                    box.insert("end", "\n内容对比：一致 %d，不同 %d\n%s\n"
                               % (same_n, len(diff), "\n".join(diff) or "（没有差异）"))
                    self.log("内容对比：一致 %d / 不同 %d" % (same_n, len(diff)))
            except Exception as e:
                box.insert("end", "\n读设备失败：%s" % e)
            finally:
                if t:
                    try:
                        t.close()
                    except Exception:
                        pass

        bar = tk.Frame(card, bg=WHITE)
        bar.pack(fill="x", pady=(8, 0))
        ttk.Button(bar, text="开始对比", style="Accent.TButton", command=go).pack(side="left")
        ttk.Button(bar, text="关闭", command=dlg.destroy).pack(side="left", padx=8)

    def _backup_all(self):
        """把链仓库 + config + 日志打成一个 zip，换电脑可直接恢复。"""
        p = filedialog.asksaveasfilename(defaultextension=".zip",
                                         initialfile="E6工具备份_%s.zip" % time.strftime("%Y%m%d_%H%M"),
                                         filetypes=[("zip", "*.zip")])
        if not p:
            return
        import zipfile
        n = 0
        try:
            with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
                if os.path.isdir(fg.CHAIN_STORE):
                    for root, _d, files in os.walk(fg.CHAIN_STORE):
                        for fn in files:
                            full = os.path.join(root, fn)
                            z.write(full, os.path.join("chains",
                                                       os.path.relpath(full, fg.CHAIN_STORE)))
                            n += 1
                for extra in ("config.json", "history.jsonl"):
                    fp = os.path.join(exe_dir(), extra)
                    if os.path.isfile(fp):
                        z.write(fp, extra)
                        n += 1
                lg = os.path.join(exe_dir(), "logs")
                if os.path.isdir(lg):
                    for fn in sorted(os.listdir(lg))[-20:]:
                        full = os.path.join(lg, fn)
                        if os.path.isfile(full):
                            z.write(full, os.path.join("logs", fn))
                            n += 1
            self.log("整体备份完成：%s（%d 个文件，%.1f KB）" % (p, n, os.path.getsize(p) / 1024.0))
            self.status.set("备份完成")
        except Exception as e:
            messagebox.showwarning("备份", "失败：%s" % e)

    # ------------------------------------------------------------ v4.5 独立验签 / 还原 / 配置档 / 批量
    def _ask_pwd(self, title, prompt, initial=""):
        """自绘口令框（掩码输入，居中，返回 str 或 None）。"""
        dlg = CenterToplevel(self)
        dlg.title(title)
        dlg.configure(bg=SKY_50)
        dlg.geometry(fit_geo(520, 190))
        dlg.transient(self)
        dlg.resizable(False, False)
        outer, card = self._card(dlg, prompt, pad=12)
        outer.pack(fill="both", expand=True, padx=14, pady=12)
        var = tk.StringVar(value=initial)
        ent = ttk.Entry(card, textvariable=var, show="*", width=42)
        ent.pack(fill="x", pady=(4, 0))
        res = {"v": None}

        def ok():
            res["v"] = var.get()
            dlg.destroy()

        bar = tk.Frame(card, bg=WHITE)
        bar.pack(fill="x", pady=(10, 0))
        ttk.Button(bar, text="确定", style="Accent.TButton", command=ok).pack(side="left")
        ttk.Button(bar, text="取消", command=dlg.destroy).pack(side="left", padx=8)
        ent.bind("<Return>", lambda e: ok())
        dlg.grab_set()
        ent.focus_set()
        self.wait_window(dlg)
        return res["v"]

    def _sig_verify_dialog(self):
        """独立验签：证书公钥把签名解成 PKCS#1 块，与文件 SHA1 对比，并逐段解释填充。"""
        dlg = CenterToplevel(self)
        dlg.title("独立验签（公钥解签 + PKCS#1 块解析）")
        dlg.configure(bg=SKY_50)
        dlg.geometry(fit_geo(1000, 700, self.winfo_screenwidth(), self.winfo_screenheight()))
        dlg.resizable(True, True)
        dlg.transient(self)
        outer, card = self._card(dlg, "不碰私钥：用 desktop 里那张证书的公钥做 RSA 公开运算，"
                                       "把 256 字节签名块拆开看", pad=10)
        outer.pack(fill="both", expand=True, padx=14, pady=12)

        v_pkg = tk.StringVar(value=(getattr(self, "var_vmpkg", tk.StringVar()).get() or ""))
        v_desk = tk.StringVar()
        v_exe = tk.StringVar()

        r = tk.Frame(card, bg=WHITE); r.pack(fill="x")
        self._lab(r, "安装包").pack(side="left")
        ttk.Entry(r, textvariable=v_pkg, width=64).pack(side="left", padx=6)
        ttk.Button(r, text="选择…", command=lambda: (lambda p: p and v_pkg.set(p))(
            filedialog.askopenfilename(filetypes=[("mpkg", "*.mpkg *.tar.gz *.tgz")]))).pack(side="left")

        r2 = tk.Frame(card, bg=WHITE); r2.pack(fill="x", pady=(6, 0))
        self._lab(r2, "desktop").pack(side="left")
        ttk.Entry(r2, textvariable=v_desk, width=54).pack(side="left", padx=6)
        ttk.Button(r2, text="选择…", command=lambda: (lambda p: p and v_desk.set(p))(
            filedialog.askopenfilename(filetypes=[("desktop", "*.desktop"), ("all", "*.*")]))).pack(side="left")

        r3 = tk.Frame(card, bg=WHITE); r3.pack(fill="x", pady=(6, 0))
        self._lab(r3, "可执行文件").pack(side="left")
        ttk.Entry(r3, textvariable=v_exe, width=54).pack(side="left", padx=6)
        ttk.Button(r3, text="选择…", command=lambda: (lambda p: p and v_exe.set(p))(
            filedialog.askopenfilename())).pack(side="left")
        self._lab(r3, "留空：从包里按 Exec 取，或取 desktop 同目录同名文件", fg=DIM,
                  bg=WHITE, font=FONT_SM).pack(side="left", padx=6)

        box = tk.Text(card, height=20, font=MONO, bg=WHITE, fg=INK, wrap="none")
        box.pack(fill="both", expand=True, pady=(8, 0))

        def out(line=""):
            box.insert("end", line + "\n")
            box.see("end")

        def go():
            box.delete("1.0", "end")
            import tarfile
            pkg = v_pkg.get().strip()
            desk_p = v_desk.get().strip()
            exe_p = v_exe.get().strip()
            try:
                if pkg:
                    m = fg.open_mpkg(pkg)
                    if not m.get("desktop_text"):
                        out("✗ 包里没有带 EzXApp- 的 .desktop")
                        return
                    text = m["desktop_text"]
                    exe_nm = (m.get("exec") or fg.desktop_exec_name(text) or "").strip()
                    out("包        : %s" % os.path.basename(pkg))
                    out("desktop   : %s" % m.get("desktop"))
                    out("Exec      : %s" % exe_nm)
                    data = None
                    with tarfile.open(pkg, "r:*") as tf:
                        for mem in tf.getmembers():
                            base = mem.name.split("/")[-1]
                            if mem.isfile() and (base == exe_nm or mem.name == exe_nm):
                                data = tf.extractfile(mem).read()
                                out("取到程序  : %s（%d B）" % (mem.name, len(data)))
                                break
                    if data is None:
                        out("✗ 包里找不到 Exec 指向的文件：%s" % exe_nm)
                        return
                elif desk_p:
                    text = open(desk_p, "rb").read().decode("utf-8", "replace")
                    out("desktop   : %s" % os.path.basename(desk_p))
                    if exe_p:
                        data = open(exe_p, "rb").read()
                        out("程序      : %s（%d B）" % (os.path.basename(exe_p), len(data)))
                    else:
                        exe_nm = (fg.desktop_exec_name(text) or "").strip()
                        cand = os.path.join(os.path.dirname(desk_p), exe_nm)
                        if not exe_nm or not os.path.isfile(cand):
                            out("✗ 找不到 Exec 指向的文件：%s（请手选）" % (exe_nm or "(空)"))
                            return
                        data = open(cand, "rb").read()
                        out("程序      : %s（%d B）" % (exe_nm, len(data)))
                else:
                    out("先选一个 mpkg 或 .desktop。")
                    return

                keys = fg.parse_desktop(text)
                cert_b64 = keys.get("EzXApp-Certificate-1-1")
                sig_b64 = keys.get("EzXApp-Exec-RSA-SHA1")
                if not cert_b64 or not sig_b64:
                    out("✗ desktop 里缺 EzXApp-Certificate-1-1 或 EzXApp-Exec-RSA-SHA1")
                    return
                cert_der = base64.b64decode(cert_b64)
                det = fg.verify_signature_detail(sig_b64, cert_der, data)
                out()
                out("── 证书与公钥 ──")
                out("签名 base64 长度 : %d（解码 %d B）" % (len(sig_b64), det["sig_len"]))
                out("模数 n           : %d bit" % det["modulus_bits"])
                out("公钥指数 e       : %d" % det["e"])
                out("n 前 32 HEX      : %s" % det["modulus_hex"][:32])
                out()
                out("── 解出的签名块（%d B）──" % det["block_len"])
                bh = det["block_hex"]
                out("前 64 HEX        : %s" % bh[:64])
                out("后 64 HEX        : %s" % bh[-64:])
                out("填充 00 01 + FF  : FF×%d" % det["ff_count"])
                out("DigestInfo 头    : %s" % det["digest_prefix_hex"])
                out()
                out("── 逐段解释 ──")
                for k, v in det["layers"].items():
                    out("  %-16s %s" % (k, v))
                out()
                out("SHA1（块内）     : %s" % det["hash_in_sig"])
                out("SHA1（文件）     : %s" % det["hash_of_data"])
                out()
                out("结论: %s" % ("✓ Verified OK —— 这把公钥确实签的就是这个程序"
                                if det["verified"] else
                                "✗ 不匹配（填充%s / DigestInfo %s / SHA1 %s）"
                                % ("OK" if det["padding_ok"] else "坏",
                                   "OK" if det["digest_ok"] else "坏",
                                   "一致" if det["hash_in_sig"] == det["hash_of_data"] else "不一致")))
                self.log("独立验签：%s → %s" % (os.path.basename(pkg or desk_p),
                                             "通过" if det["verified"] else "未通过"))
            except Exception as e:
                out("✗ 验签失败：%s" % e)

        bar = tk.Frame(card, bg=WHITE)
        bar.pack(fill="x", pady=(8, 0))
        ttk.Button(bar, text="开始验签", style="Accent.TButton", command=go).pack(side="left")
        ttk.Button(bar, text="关闭", command=dlg.destroy).pack(side="left", padx=8)

    def _restore_backup(self):
        """把整体备份 zip 解回程序目录（含路径穿越检查 + 覆盖前备份）。"""
        import zipfile
        zp = filedialog.askopenfilename(filetypes=[("zip", "*.zip")], title="选整体备份 zip")
        if not zp:
            return
        try:
            zf = zipfile.ZipFile(zp)
            names = zf.namelist()
        except Exception as e:
            messagebox.showwarning("恢复备份", "打不开这个 zip：%s" % e)
            return
        n_chain = sum(1 for n in names if n.startswith("chains/"))
        if not n_chain:
            messagebox.showwarning("恢复备份", "这不像整体备份：里面没有 chains/ 目录。")
            return
        if not messagebox.askyesno("恢复备份",
                                   "将恢复 %d 个链文件，并覆盖 config.json / history.jsonl / logs。\n"
                                   "覆盖前会把当前 chains 备份到 backup_pre_restore_<时间戳>。继续？" % n_chain):
            return
        pre = os.path.join(exe_dir(), "backup_pre_restore_" + time.strftime("%Y%m%d_%H%M%S"))
        try:
            if os.path.isdir(fg.CHAIN_STORE):
                shutil.copytree(fg.CHAIN_STORE, pre)
        except Exception as e:
            messagebox.showwarning("恢复备份", "预备份失败，已中止：%s" % e)
            return
        ok = 0
        try:
            for nm in names:
                norm = os.path.normpath(nm).replace("\\", "/")
                if norm.startswith("..") or norm.startswith("/") or ":" in norm:
                    self.log("跳过可疑条目：%s" % nm)
                    continue
                if norm.startswith("chains/"):
                    dst = os.path.join(fg.CHAIN_STORE, *norm[len("chains/"):].split("/"))
                elif norm in ("config.json", "history.jsonl"):
                    dst = os.path.join(exe_dir(), norm)
                elif norm.startswith("logs/"):
                    dst = os.path.join(exe_dir(), "logs", *norm[len("logs/"):].split("/"))
                else:
                    continue
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                with zf.open(nm) as src, open(dst, "wb") as fh:
                    shutil.copyfileobj(src, fh)
                ok += 1
            zf.close()
            self.cfg = load_cfg()
            try:
                self._refresh_store_list()
            except Exception:
                pass
            self.log("恢复完成：%d 个文件；旧 chains 已备份到 %s" % (ok, pre))
            self.status.set("备份已恢复")
        except Exception as e:
            messagebox.showwarning("恢复备份", "恢复失败：%s" % e)

    def _export_log(self):
        p = filedialog.asksaveasfilename(defaultextension=".txt",
                                        initialfile="E6日志_%s.txt" % time.strftime("%Y%m%d_%H%M"),
                                        filetypes=[("txt", "*.txt")])
        if not p:
            return
        buf = list(getattr(self, "_log_buf", []) or [])
        try:
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("\n".join(buf) + "\n")
            self.log("日志已导出：%s（%d 行）" % (p, len(buf)))
        except Exception as e:
            messagebox.showwarning("导出日志", "失败：%s" % e)

    # ---------- 设备配置档 ----------
    def _dev_profiles(self):
        v = (self.cfg or {}).get("devices")
        return list(v) if isinstance(v, list) else []

    def _dev_profile_names(self):
        return [p.get("name") or p.get("host", "") for p in self._dev_profiles()]

    def _refresh_dev_profiles(self):
        try:
            self.cb_dev_profile.configure(values=self._dev_profile_names())
        except Exception:
            pass

    def _dev_apply_profile(self, ev=None):
        nm = self.var_dev_profile.get().strip()
        for p in self._dev_profiles():
            if (p.get("name") or p.get("host", "")) == nm:
                self.var_dev_host.set(p.get("host", ""))
                self.var_dev_port.set(str(p.get("port", "23")))
                self.var_dev_user.set(p.get("user", "root"))
                self.var_dev_pwd.set(p.get("pwd", ""))
                self.log("已切换设备配置档：%s（%s）" % (nm, p.get("host", "")))
                return

    def _dev_save_profile(self):
        nm = simpledialog.askstring("保存设备配置", "给这台设备起个名字：",
                                    initialvalue=self.var_dev_host.get().strip(), parent=self)
        if not nm:
            return
        nm = nm.strip()
        rec = {"name": nm, "host": self.var_dev_host.get().strip(),
               "port": self.var_dev_port.get().strip() or "23",
               "user": self.var_dev_user.get().strip() or "root",
               "pwd": self.var_dev_pwd.get()}
        lst = [p for p in self._dev_profiles() if (p.get("name") or "") != nm]
        lst.append(rec)
        self.cfg["devices"] = lst
        save_cfg(self.cfg)
        self.var_dev_profile.set(nm)
        self._refresh_dev_profiles()
        self.log("设备配置档已保存：%s" % nm)

    def _dev_del_profile(self):
        nm = self.var_dev_profile.get().strip()
        if not nm:
            messagebox.showinfo("设备配置", "先在下拉里选一个档。")
            return
        if not messagebox.askyesno("设备配置", "删除配置档「%s」？" % nm):
            return
        self.cfg["devices"] = [p for p in self._dev_profiles() if (p.get("name") or "") != nm]
        save_cfg(self.cfg)
        self.var_dev_profile.set("")
        self._refresh_dev_profiles()
        self.log("已删除设备配置档：%s" % nm)

    # ---------- 批量：重试失败项 / 多机推送 ----------
    def _retry_batch(self):
        failed = list(getattr(self, "_batch_failed", []) or [])
        if not failed:
            messagebox.showinfo("重试失败项", "没有失败记录（先跑一次批量重签）。")
            return
        outdir = getattr(self, "_batch_outdir", "") or filedialog.askdirectory(title="输出目录")
        if not outdir:
            return
        self.log("重试上次失败的 %d 个包" % len(failed))
        self._sign_mpkg_batch(files=failed, outdir=outdir)

    def _push_all_profiles(self):
        profs = self._dev_profiles()
        if not profs:
            messagebox.showinfo("多机推送", "还没有配置档：先在 ⑤ 页「保存为配置档」。")
            return
        txt = self.txt_policy.get("1.0", "end").strip()
        if not txt:
            messagebox.showinfo("多机推送", "策略正文是空的。")
            return
        dst = self.var_pol_dst.get().strip() or "/ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt"
        if not messagebox.askyesno("多机推送",
                                   "向 %d 台设备推送同一份策略并回读 md5 校验？\n%s"
                                   % (len(profs), "\n".join("· %s（%s）" % (p.get("name"), p.get("host"))
                                                             for p in profs))):
            return
        b64 = base64.b64encode(txt.encode("utf-8")).decode("ascii")
        want = hashlib.md5(txt.encode("utf-8")).hexdigest()

        def work():
            okn = badn = 0
            for p in profs:
                nm = "%s(%s)" % (p.get("name"), p.get("host"))
                try:
                    t = DevTelnet(p.get("host"), int(p.get("port", 23) or 23),
                                  p.get("user", "root"), p.get("pwd", ""))
                    t.login()
                    t.run_script("mkdir -p $(dirname %s) 2>/dev/null; echo %s | base64 -d > %s; sync; echo PUSH_OK"
                                 % (dst, b64, dst), 6.0)
                    got = t.run("md5sum %s" % dst, 2.0)
                    g = got.split()[0].strip() if got.strip() else ""
                    t.close()
                    if g == want:
                        okn += 1
                        self.q.put(("log", "✓ %s 推送成功且 md5 一致" % nm))
                    else:
                        badn += 1
                        self.q.put(("log", "✗ %s md5 不一致（设备 %s / 本地 %s）" % (nm, g[:12], want[:12])))
                except Exception as e:
                    badn += 1
                    self.q.put(("log", "✗ %s 失败：%s" % (nm, e)))
            self.q.put(("log", "多机推送结束：成功 %d / 失败 %d" % (okn, badn)))
            self.q.put(("status", "多机推送：成功 %d / 失败 %d" % (okn, badn)))

        self._run(work)

    def _open_manual(self):
        """在 exe 同目录 / 当前目录找说明书 HTML 并用浏览器打开。"""
        cands = []
        for base in (os.path.dirname(os.path.abspath(sys.argv[0])), os.getcwd()):
            for fn in os.listdir(base) if os.path.isdir(base) else []:
                low = fn.lower()
                if low.endswith(".html") and "说明" in fn:
                    cands.append(os.path.join(base, fn))
        if not cands:
            messagebox.showinfo("使用说明", "没找到说明书 HTML。\n把它放到程序同目录再点这里，"
                                            "文件名含「说明」即可。")
            return
        p = cands[0]
        try:
            os.startfile(p)
            self.log("已打开使用说明：%s" % p)
        except Exception as e:
            messagebox.showwarning("使用说明", "打不开：%s" % e)

    def _run_selftest_ui(self):
        """把 --selftest 那套环境自检搬进界面里跑，结论写日志。"""
        def work():
            try:
                rep = run_selftest()
            except Exception as e:
                rep = "[FAIL] 自检异常：%s" % e
            for ln in rep.splitlines():
                self.q.put(("log", ln))
            bad = rep.count("[FAIL]")
            self.q.put(("status", "自检完成：%d 项失败" % bad if bad else "自检全部通过"))

        self.status.set("正在跑自检…")
        self.nb.select(11)
        self._run(work)

    def _help(self):
        self._dialog("使用帮助", HELP_TEXT, 820, 620)

    def _about(self):
        w = CenterToplevel(self)
        w.title("关于 摩托罗拉E6证书管理工具")
        w.geometry(geo_px(700, 520))
        w.configure(bg=SKY_50)
        w.transient(self)
        head = tk.Frame(w, bg=SKY_700, height=52)
        head.pack(fill="x")
        head.pack_propagate(False)
        tk.Label(head, text="关于 摩托罗拉E6证书管理工具", bg=SKY_700, fg=WHITE,
                 font=FONT_H2).pack(side="left", padx=16, pady=12)
        body_f = tk.Frame(w, bg=SKY_50, padx=14, pady=12)
        body_f.pack(fill="both", expand=True)
        box = self._frame_text(body_f, height=18, font=FONT_SM)
        box.insert("1.0", ABOUT_TEXT)
        box.configure(state="disabled")
        bar = tk.Frame(w, bg=SKY_50)
        bar.pack(fill="x", pady=(0, 12))
        ttk.Button(bar, text="导出诊断包…", command=self._export_diag).pack(side="left", padx=16)
        tk.Button(bar, text="关闭", command=w.destroy, bg=SKY_500, fg=WHITE, font=FONT,
                  relief="flat", bd=0, padx=22, pady=6, cursor="hand2",
                  activebackground=SKY_700, activeforeground=WHITE).pack(side="right", padx=16)
        w.focus_set()


HELP_TEXT = """摩托罗拉E6证书管理工具 使用帮助
════════════════════════════════════━━

一、这个工具做什么
  按官方 DOMAIN.162-1 / Signing Key 162-1-1 的字段结构，生成一条
  HAB CA → 域根 → 签名证书 的三层链，并产出：
    · _certmgt_domain.txt 的域条目（可直接替换）
    · mpkg 内 .desktop 的两个键值（EzXApp-Certificate-1-1 / EzXApp-Exec-RSA-SHA1）
    · 私钥/证书文件（keys/、certs/、policy/）

  不做的事：不破解厂商私钥；HAB CA 只是自造的“同名替身”，
  只为满足 verifyPath 的“域根必须非自签”，其私钥不进设备。

二、先说清前提
  本版 Nolock 固件 flex 0xA2 = 0，install 读到 0 直接返回成功，
  验签整段不执行 —— 只装自制包根本不需要证书。
  本工具真正有用的场景：要在“验签已开启”的机器上通过校验，
  或要把某个固件的信任锚换成自己的。

三、十二个页签怎么用（造链 ①⑨⑩ → 签名与落地 ②③④⑤ → 解析与查看 ⑥⑦⑧⑪ → 日志 ⑫）
  ① 创建证链
     选域号 → RSA 位数（官方 2048）→ 序列号（官方 06A5）→ 有效期。
     点「生成证书链」，表格出现三张证书，下方是自检结果。
     「查看生成的证书与私钥…」把三张证书与三把私钥逐字段展开（N/E/P/Q/D 双进制）。
     有效期默认“延长到 2049-12-31”：官方那张止于 2020-12-14，
     设备时钟晚于它就会被 isValid() 拦下。
     勾「SKI/AKI 沿用官方字节值」可做到字节级同构，但语义上不再自洽
     （默认按新公钥派生，更规范）。
     已有的链不会重算：启动时自动加载上次那条（备份在程序目录下的 chains\\\\ 子目录里）。
     点「生成证书链」时若勾着「已有同参数的链就直接加载」，则按 域号/位数/序列号/
     有效期/SKI 五项比对，命中就直接载入备份；取消勾选才会重新生成。
     每次生成都会自动备份（三张证书 + 三把私钥 + meta.json），同一条链重复备份
     落在同一目录；「备份当前链」可手动再备份，下拉里选一条点「载入」即可切回。

  ⑨ 创建证书
     不是只有“域根 + 签名证书”这一种固定结构：
     层数 2~4，第 0 层自签根、中间层 CA（带 pathLen）、末层终端证书；
     CN 逐层自己填，C/ST/L/O/OU 与末层 EKU（codeSigning / serverAuth /
     clientAuth / emailProtection / 无）可改，可选加 Netscape Cert Type。
     生成后下方列出逐层签发的校验结果与每层 CA 标志、序列号。
     「载入为当前链」会把这条链顶成全程序的当前链（② 页校验、⑦ 页密钥详情同步生效）。

  ⑩ 复刻证书
     给一张模板证书，按它的字段造一张新证书：
     模板自签 → 复刻后仍自签；模板非自签 → 必须指定签发者
     （本工具里选「由当前链域根签发」）。SKI 按新公钥重算，
     AKI 改指新签发者，其余扩展原文照抄。序列号 / 有效期可选照抄或重设。
     结果里逐条列出“哪些照抄、哪些替换”，并给新旧 DER 长度与扩展数。

  ② 签名 / 校验
     一 · 重签 mpkg
       选 mpkg 与签名证书 + 私钥 →「重签 mpkg（输出新包）」。
       签名对象只有 Exec 指向的那一个可执行文件（SHA1 + PKCS#1 v1.5），
       不覆盖整包、不覆盖文件清单；Exec 是相对 .desktop 所在目录的路径，
       工具会自动解析。「复制证书键值」把两个键值拷进剪贴板。
       证书与私钥默认取 ① 刚生成的 leaf（DOMAIN.<域号>-1-1）。
       「包内 desktop（可选）」与「包内 Exec（可选）」可指定重签哪一个桌面项、
       签哪一个文件；留空就按包里默认（第一个含 EzXApp- 的 .desktop 与它
       Exec 指向的文件）。点后面的「选择…」会弹包内清单，直接从 tar 成员里挑。
       不论证书是否换、条目是否缺，重签都会用 Exec 的真实 SHA1 成对重算
       证书条目 + 密文条目；只有换成显式指定的 Exec 才签别的文件。
     二 · 校验 mpkg / desktop（原来单独一页，已合并到这里）
       选文件 →「开始校验」。留空域根只验自洽（包内证书验 Exec 的签名）；
       指定域根后额外验证“包内证书是否由该根签发”。
       想验证“官方根能否认我的 leaf”，选官方域根，结果应为失败 ——
       那正说明密钥确实换了。
     校验的输出照搬自题主早年的 rsa-src 工具，逐行给出可自查的证据：
       · 证书主体 / 签发者 / 序列号 / 有效期 / 证书 SHA1
       · Base64 签名长度、公钥解密出的整块 Padding（00 01 FF…00）
       · 块内 DigestInfo（SHA1 1.3.14.3.2.26）所在偏移
       · “签名内 SHA1”与“文件 SHA1”两行，以及末尾 20 字节是否相等
       · 老工具判据（Verified OK / Verification Failure）与严格 PKCS#1 v1.5 验签
       · 与内置官方签名证书的对比：是否同一张、用官方证书能否验通本包
     .desktop 单独校验时，Exec 指向的程序默认取同目录同名文件，找不到会弹框让你指。

  ③ 注册键值（桌面注册文件的唯一入口：25 字段表单 + 预览编辑合一）
     表单按真机三份原件对齐，共 25 个键：名称与执行（文件名 / Name / Exec /
     Directory / Args / Comment / Vendor / Version / Domain）、图标与类型（Icon /
     BigIcon / AniIcon / Type / Attribute / MassStorageStatus）、权限与位置（Daemon /
     LockEnabled / FixedPosition / FixedAllPosition / UserID / GroupID / Shared /
     Group / OsVersion / Region / AppID）。留空的键不写进文件；Directory 默认取
     Exec 的程序名。
     「模板」下拉三套完整原厂块：信安易卫士（默认，21 键）/ FileMgr（含 AppID）/
     IDE（真机那份）；「套用模板」整组填入并自动切换分隔符
     （IDE 用 `Key = v`，另两套用 `Key=v`，也可用右侧下拉手动改）。
     「从真机读取…」按 ⑪ 页的地址 telnet 上去，列出
     /mmc/mmca1/.system/QTDownLoad 与 /ezxlocal/download/appwrite 下全部 .desktop，
     选一份 cat 回来，25 个键全部反填（缺 Directory 时按 Exec 补）；
     「载入本地文件…」做同样的事但读本地文件。
     两条 EzXApp 键不用手填：「生成并保存」发现缺 EzXApp-Certificate-1-1 /
     EzXApp-Exec-RSA-SHA1 且已经选了「签名对象程序」时，
     用当前链的 leaf 与那个程序的内容自动补齐两条；没选程序就只存未签名版。
     「载入已有…」读入一个 .desktop，既放进下面的文本框，也反填回上面表单；
     「校验字段」查段头、Type、Exec、Name、AppID 形式与未知键
     （“未写 Type”只作提示 —— 原厂 MScreen 桌面项本来就没有 Type）。
     下半部分是可编辑文本框：上面四个按钮生成的文本直接落在这里，
     可以继续手工改，再点「保存下面的文本」落盘。
     「① 一键生成 .desktop（新证书 + 新密文）」是最省事的一条路：
     用当前模板字段建文件，自动取「签名对象程序」（没选就按 Exec 名在
     输出目录里找，找不到才弹一次选文件），用当前链的签名证书与私钥
     算 SHA1 + PKCS#1 v1.5，两个 EzXApp 键必定成对写入，直接落到输出
     目录（重名时旧文件留 .bak），生成后马上复核两条目与 Exec 是否一致。
     「生成预览」只刷新文本不落盘；「生成并保存」写字段（未签名）；
     「生成 + 注入签名」再对「签名对象程序」（Exec 指向的那个文件）
     做 SHA1 + PKCS#1 v1.5，写入 EzXApp-Exec-RSA-SHA1 与
     EzXApp-Certificate-1-1 两个键，分隔符跟随原文件风格。
     选签名对象程序后，空的 Exec / Name / 文件名会自动补成程序名，
     图标补成 <程序名>-sm.png / <程序名>-big.png。
     「检查两条目」对比文本框里的证书/签名条目与当前 Exec 的 SHA1：
     对不上就提示“必须重制两条”，可选择立即重写（证书 + 签名一起换），
     落盘仍由你点「保存下面的文本」。载入 .desktop 时若同目录有 Exec 程序，
     会自动跑一次这个检查并在日志里给出结论。

  ④ 注册登记（让应用真的出现在桌面上）
     只放 .desktop 不够，am（应用管理器）还要在注册表里登记：
       · SysRegistry  加一段 [应用UUID]，写 Type/Attribute/图标/Name/
                      Directory/Exec/Args/UserID/GroupID/Daemon
       · SysMenuTree  在所属分类段的 Items 末尾追加这个 UUID
       · SysMime      声明 MIME 的候选程序与默认程序（可选）
     「生成新 ID」出 UUID；「取 ③ 的 ID」把桌面项里的 AppID 与应用名/
     Exec/Directory/图标/MimeType 拉过来。「分类」下拉是 am 里那 7 个分类
     （All / Office / Multimedia / Extra / Games / User1 / User2）。
     参数区另有 Type / Attribute / Args / UserID / GroupID / LockEnabled /
     FixedPosition / FixedAllPosition / OsVersion / Vendor，按真机 SysRegistry 段序输出。
     「检查完整性」逐项核对：UUID 形式、③ 的 AppID 与本页 ID 是否一致、
     Exec / Directory / 两个图标名在两页是否一致、MIME 写法；
     通过记 [v]、提示记 [i]、问题记 [X]，绿/琥珀/红三色显示。
     「生成三份片段」在文本框里给出可直接追加的文本；
     「保存到输出目录」写到 <输出目录>\\registry\\SysRegistry.append.txt 等三份。
     追加位置：/ezx_user/download/appwrite/am/ 下的三个文件；
     /usr/data_resource/preloadapps/ 是出厂副本，刷机恢复会覆盖。

  ⑤ 策略文件
     「用固件默认」载入 CG37/.policy/_certmgt_domain.txt 原件，
     点「生成/替换本域条目」——只替换同名域，其余条目顺序与空行原样保留；
     另存为同名文件即可回填分区。
     前提：域根非自签（工具已保证）且有效期覆盖设备时钟。

     一键部署（真机实测路径）：
       · 目标路径不存在时，任何动作都会先自动建：mkdir -p 目录 + 空文件 + chmod 777
         （目录与文件都 0777），日志里会打 FILE_CREATED / FILE_EXIST 与 ls -l 结果；
         也可单独点「建路径+文件（0777）」先确认一遍。
       · 可写位置 /ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt（jffs2）
         点「推送当前策略（一键）」：先备份成 .bak.<时间戳> 再覆盖；
         但只推它并不够（见下方实测），install 真正读的是只读那条路径。
       · 只读位置 /usr/securesetup/.policy/_certmgt_domain.txt（cramfs，roflash4）
         文件写不进去，但 mount --bind 单文件可用：
           「mount --bind 挂上去」→ 把 ezxlocal 那份顶到这个路径（路径不变、内容变新）
           「解除挂载（umount）」→ 立刻回落到出厂那份
         掉电/重启后 bind 失效，需再挂一次，所以首选可写位置。
       · 真机实测（2026-11-20）：只往 appwrite 写一份、并重启 am，mpkg 仍报「文档无效」；
         接着 mount --bind 顶到 /usr/securesetup/.policy/_certmgt_domain.txt 后，同一个包立刻装上。
         结论：install 判域实际读的是 securesetup 那条路径，appwrite 那份只是素材。
         所以推荐点「⓪ 一键部署（写入 + bind + 重启 am）」，三步合一次，别只用「推送」。
         注意 bind 不落盘：手机重启后要再点一次 ⓪（或「mount --bind 挂上去」）。
       · 「推送当前策略」写完后会立刻回读，把设备上的 DOMAIN.<域>-1 的 rootcert 解出来，
         与本工具当前链的域根逐字节 + SHA1 + 序列号 + 有效期比对，结论直接写在日志里；
         「一键效验（读回比对）」可以随时单独跑这一套，不用重新推送。
       · 「重启 am」= for p in $(pidof am); do kill $p; done，am 由 windowsserver 自动拉起，
         新 PID 出现即表示已重新读策略，不用整机重启。
       · 「读回设备策略」把设备上那份抓回编辑框，便于核对是否真的生效。

  ⑥ 证书 / 密钥详情
     来源可选：当前链三张证书、两张官方样板、任意文件。
     选完「来源」下拉即自动读取，不用再点按钮。
     左栏：证书全字段（含扩展 DER 与 Base64）。
     右栏：RSA 数学参数 P/Q/N/E/D/DP/DQ/QINV，并给出一致性自检
           （P×Q==N、D×E≡1、QINV×Q≡1）。
     「进制」下拉可切十六进制 / 十进制 / 两者同时显示，切换立即重排。
     私钥文件才能给出 P/Q/D；只给证书或公钥时只有 N/E。

  ⑦ 日志 / 机制
     运行日志 + 逆向实测出的机制备忘（flex 0xA2、HMAC 保护对象、
     verifyPath 判据、分区只读等）。

  ⑧ 官方样板对比
     内置两张官方证书（从固件 policy 和应用包 desktop 原样抽取）：
       · 固件域根 DOMAIN.162-1（943 B）
       · 应用签名证书 Signing Key 162-1-1（1029 B）
     上半部分显示选中证书的全部字段：Subject/Issuer 逐属性（含
     ASN.1 字符串类型）、序列号、有效期、公钥 N/E、全部扩展及其
     DER、整张证书的 DER Base64。
     下半部分是“官方 vs 本工具”逐字段比对，红色行就是差异。
     生成证书链后会自动刷新。

  ⑪ 设备探针（只读）
     填地址/端口/用户/密码（MOTO E6 默认 root + 空密码，23 端口），
     点「连接并采集」，串行执行 10 条只读命令并落进文本框：
     系统版本 / 运行参数 / 安全分区挂载 / 域策略文件清单 /
     出厂域表 _certmgt_domain.txt / 本机域表 _devdomain.txt 的域名 /
     FLEX 表 ezx_security.cfg / 证书库 cert/x509 / 全盘 *.desktop / df。
     「保存报告…」把结果存成 txt。
     真机实测（本工具验证过的）：/usr/securesetup 是 roflash4 cramfs 只读；
     /dev/mmca1 同时挂在 /mmc/mmca1、/usr/sbin 与
     /usr/securesetup/ezx_security.cfg 三处；本机只有
     MotorolaE2E（自签，2000–2037）与 DOMAIN.162-1 系列域；
     已装应用的 .desktop 在 /mmc/mmca1/.system/QTDownLoad/<应用>/ 下。
     「查 cmsec 可写路径」是只读的专项探测：打两条环境变量
     （DOMAIN_POLICY_DIR / EZX_LOCAL_APP_WRITE_PATH）、列 cmsec 与 .policy
     两个目录、试写一个 .e6wtest 后立刻删掉以判断是否可写，
     并顺手 strings libezxam.so 找策略串。

  ⑫ 密文解析（页签，不再是弹窗）
     输入只有两样：一段 EzXApp-Exec-RSA-SHA1 的 Base64 密文、一张能验它的证书。
     密文可粘贴，也可「从 .desktop 取…」「从 mpkg 取…」直接读；
     证书可「从文件读…」，或一键取当前链的签名证书 / 官方 162-1-1。
     「原程序（可选）」填 Exec 指向的那个可执行文件（有「选择文件…」与
     「从 mpkg 里的 Exec 取」两个入口）；填了就把签出的 SHA1 与文件实算值比对。
     结果在下方深色区：密文长度、公钥解密出的整块填充、块类型、
     DigestInfo 偏移、签名内 SHA1；另附「这 N 字节是什么」逐段表
     （偏移 / 长度 / 内容 / 含义）与「数字是怎么对应上的」四步说明，
     同一份详解也会逐行写进 ⑦ 日志，便于归档。可「复制结果」「另存为…」。

五、v2.0 新增的六件事
  1. ③ 真机桌面项可「回写」：列表里选中一项，把当前文本框写回去；
     先 cp 成 .bak 再用 heredoc 覆盖，只动 .desktop，不碰程序文件。
  2. ⑪「查 cmsec 可写路径」：只读探测两条环境变量与两个候选目录的可写性。
  3. ⑧ 内置官方五样本指纹表（信安易卫士 / MSN / 随身黄页 / 摩托笔书 /
     万花筒）；② 签包或校验时会按 Exec 的 SHA1 自动反查“这是不是官方原版”。
  4. ⑤ 策略页写明三级查找顺序与两条环境变量：DOMAIN_POLICY_DIR >
     /ezxlocal/download/appwrite/cmsec > /usr/securesetup/.policy。
  5. ② 勾上「同时重签包内全部 .desktop」：包里每个桌面项各签自己的 Exec，
     逐个打印 desktop / Exec / SHA1 / 是否命中官方表。
  6. 签名证书有效期自检（② 与校验结果里直接给出“已过期/有效”，
     并说明设备不校验日期）；⑦ 日志页新增「导出日志…」，带版本与链参数头。

四、落地两条路径
  A（推荐）改只读分区的 _certmgt_domain.txt：重打包 CG37.smg 刷入，
    或设备已 root 且分区可写时 remount 后直接写。
    出厂态 <EZX_LOCAL_APP_WRITE_PATH>/cmsec/.policy/._policy.txt 不存在
    → isDeviceDomainChanged() 返回 1 → initiate 早退 return 0
    → HMAC 检查整段不执行，所以这条路不需要伪造 HMAC。
  B 可写区追加 _policy.txt + _hmac.txt。这条路会触发 HMAC 校验，
    密钥是库内明文 "Motorola Proprietary"，但 HMAC 的具体构造
    我没有真实样本标定过 —— 建议先用 A。

五、命令行（不用开界面）
  E6CertChainForge.exe --gen-chain --domain 162 --out D:\\E6Chain
      [--bits 2048] [--serial 06A5] [--valid extend|official] [--official-ski]
  输出逐行列出：域号、位数、三个序列号、有效期档、域根/leaf 的 DER 与私钥路径、
  策略条目文件、整份 policy、以及四条结构自检结果。
  E6CertChainForge.exe --selftest  只跑八项环境自检，报告写到 selftest_report.txt。

六、配置文件 config.json（热更新）与参数记忆
  1) EXE 同目录的 config.json 是“可编辑的配置”，第一次运行自动生成一份带说明的默认文件。
     改完保存即生效：程序每 2 秒看一次文件的修改时间，变了就重读并套到界面上，
     不用重启；日志里会写“配置热更新：域号、位数、设备地址…”。
     菜单「文件 → 打开配置文件 config.json」可直接编辑；
     「文件 → 重新加载配置（立即生效）」可手动触发一次。
  2) 字段说明：
       "hot_reload": true           是否启用热更新（false 则只在启动时读一次）
       "defaults": {
         "domain": 162               域号 → DOMAIN.162-1
         "bits": 2048                RSA 位数（2048 时签名 344 字符）
         "serial": "06A5"            域根序列号（leaf 自动 +1）
         "extend_validity": true     有效期按“延长到 2049”而不是官方 2020 到期
         "official_ski": true        沿用官方域根的 SubjectKeyIdentifier
         "out_dir": ""               输出目录；空 = 上次用的目录
         "desktop_template": "MScreen（信安易卫士·完整）"
         "desktop_file": "MCleaner.desktop"
       }
       "device": {"host","port","user","password"}   ⑪ 设备探针默认值
       "ui": {"geometry": "1180x900", "tab": 0}       窗口尺寸与启动页
     空字符串 / 删掉的键 = 沿用程序默认或上次记忆。
  3) 关窗口时仍把当前界面上的参数写进 %USERPROFILE%\\.e6certchain.json；
     config.json 的优先级高于这份记忆（启动时先恢复记忆、再套 config）。
  4) 页签顺序（按功能分组）：
     ① 创建证链 ② 签名校验 ③ 注册键值 ④ 注册登记 ⑤ 设备策略
      →  ⑥ 密文解析 ⑦ 密钥详情 ⑧ 官方对照 ⑨ 创建证书 ⑩ 复刻证书 ⑪ 设备探针 ⑫ 文件传输 ⑬ 日志
      →  ⑭ 证书工具

  4.1) ⑭ 证书工具（原来是 ⑦ 页底部那一小块，现已独立成页）
     · 系统证书管理器：用系统查看器打开 .cer/.der/.pfx、certlm.msc（计算机证书）、certmgr.msc（用户证书）
     · PFX：创建 PFX（取当前链签名证书 + 私钥）、查看 / 管理 PFX、打开 pfx、从 PFX 导入证书 + 私钥
     · 当前链导出：三张证书各导 PEM + DER（<域>-hab/root/leaf.*）、签名私钥导 PKCS#8 PEM、打开链库目录
     ⑦ 页底部只留一个「打开 ⑭ 证书工具 →」跳转按钮，不再重复摆这些工具。

六、密文解析：一整套技术细节（想看懂 EzXApp 两条目就看这一节）
  6.1 两条键到底是什么
     EzXApp-Exec-RSA-SHA1=  —— 一段 RSA 密文（Base64），签名对象是“可执行文件本身”。
     EzXApp-Certificate-1-1= —— 签发者的证书（DER 的 Base64），也就是验签要用的公钥来源。
     两者是一对：换程序要重签，换证书也要重签。只改其中一条，另一条立刻失效。

  6.2 生成（也就是打包时 IDE 干的活）
     (1) h = SHA1(可执行文件字节)                       —— 只算程序，不算整个 mpkg
     (2) 按 PKCS#1 v1.5 造 DigestInfo：
         DigestInfo = 30 21 30 09 06 05 2B 0E 03 02 1A 05 00 04 14 ‖ h
                      ↑SEQUENCE ↑SEQUENCE ↑OID sha1(1.3.14.3.2.26) ↑NULL ↑OCTET STRING(20 B)
     (3) 拼填充块  EM = 00 01 ‖ FF FF … FF ‖ 00 ‖ DigestInfo
         长度必须正好等于模数字节数（2048 位 → 256 B）：前 2 字节标志 + 中间 FF 填充 + 1 字节 00
         + 15 字节 DigestInfo 头 + 20 字节 SHA1。所以 DigestInfo 的起点固定在偏移 221。
     (4) 密文 s = EM^d mod n                            —— 用签名证书私钥做“原始 RSA”
     (5) Base64(s) → 344 个字符，写进 EzXApp-Exec-RSA-SHA1=
     注：这一步等价于标准 RSA 签名，但设备端只认 SHA1 + PKCS#1 v1.5，换成 SHA256 会直接验不过。

  6.3 解密（本工具在 ②「查看包内证书与密文…」里做的）
     (1) Base64 解码 → 256 B 定长密文（2048 位；1024 位则是 128 B）
     (2) 从证书里取公钥 N、E → m = s^E mod N     —— 这就是“RSA 解密”，得到上面那个填充块
     (3) 校验块头 00 01，找 00 分隔符，在填充里搜 DigestInfo 模板，定位到偏移 221
     (4) 取块尾 20 B = 签名里的 SHA1，与 SHA1(可执行文件) 比；相等即“老工具判据”通过
     (5) 再走一遍标准 PKCS#1 v1.5 verify（摘要比对 + 结构校验），作为严格判据
     两个判据都过，才是原厂意义上的“签名有效”。

  6.4 文件格式
     · .desktop 是纯文本 INI：[Desktop Entry] 段 + key=value 行。
     · 两条 EzXApp 键都写成“Base64 单行、无换行、无文件头尾”，与 PEM 不同；
       想给人看时加 -----BEGIN CERTIFICATE----- / -----END CERTIFICATE----- 就是标准 PEM 证书。
     · 长度参照（2048 位）：EzXApp-Exec-RSA-SHA1 = 344 字符（256 B），
       EzXApp-Certificate-1-1 = 1372 字符（1029 B 证书）。位数变了长度跟着变。
     · mpkg 是 tar.gz（旧版也有 tar），.desktop 与它 Exec 指向的程序通常同目录。

  6.5 证书链验证（设备端 verifyPath 的逻辑）
     设备读 /usr/securesetup/.policy/_certmgt_domain.txt（或可写侧的 cmsec 那份），
     按 domain 取域根；先用域根公钥验 EzXApp-Certificate-1-1 的签名，验通再拿它验可执行文件。
     域根必须“非自签”（issuer ≠ subject），否则返回 1 直接换根——这就是为什么要多造一张 HAB CA。

  6.6 手上一份密文想自己复核，三条命令就够
     openssl base64 -d -A -in cipher.pem -out sig.bin
     openssl x509 -in cert.pem -pubkey -noout > pub.pem
     openssl dgst -sha1 -verify pub.pem -signature sig.bin <可执行文件>

  6.7 判读速查
     DigestInfo 偏移不是 221 / 找不到模板 → 位数不是 2048，或不是 SHA1 PKCS#1 v1.5。
     签名内 SHA1 与实算不一致       → 程序被改过（或那条签名是从别的程序搬来的）。
     密文长度不是模数字节数         → Base64 被截断或折叠换行。
     证书能验通但设备仍拒绝         → 域根不在信任表，或域根自签、或域名对不上。

八、v2.4 新增的六件事

  1) 拖放即分派。把文件直接拖进窗口：
     · .desktop → ③ 注册键值，字段全部反填，同目录若找到 Exec 指向的程序会顺手校验两条目；
     · .mpkg / .tar.gz → ② 签名校验，「输入 mpkg」与「待验文件」一起填好；
     · .cer / .der / .pem → ⑦ 密钥详情，当成“文件…”来源读出来；
     · .png / .gif → ③ 页的 Icon 或 BigIcon（名字里带 big 的进 BigIcon）；
     · 其它（ELF、无扩展名）→ 当作签名对象程序，填进 ③ 页并自动补 Exec / Directory 等空字段。
  2) 模拟设备判据复检（② 页）。不连设备，按设备侧顺序走一遍：
     包结构（install 首部 flex）→ 两条目长度 → 证书字段 → 证书链（给定域根 / 内置官方根）
     → 密文填充块与 DigestInfo → 内嵌 SHA1 与 Exec 实算比对 → 图标资源 → 有效期提示。
     末尾给一句结论：能不能装上就过、还差哪一步（例如“必须把新域根写进 cmsec 的 .policy”）。
  3) 从目录新建 mpkg（② 页）。选源目录与输出路径，desktop / Exec 可留空自动找。
     打包用 tar.gz，目录结构原样保留；同时对 Exec 做 SHA1 + PKCS#1 v1.5 并把两条目写回 desktop，
     打完立刻回读自检（缺 EzXApp-Certificate 会直接报错，不会给你一个空壳包）。
  4) 图标自检（③ 页）。查 Icon / BigIcon / AniIcon 三个字段指向的文件：
     在不在（包内或同目录）、是不是 GIF/PNG（读文件头）、宽高多少；
     小图标建议 24~48 px、大图标 48~96 px，超 256 px 会提醒。
  5) 生成部署脚本（⑪ 页）。只写文件、不碰设备：产出 deploy_<名>.sh 与 rollback_<名>.sh，
     deploy 脚本内嵌 desktop 正文（heredoc），会自动备份旧文件再覆盖；可选一并推送策略文件。
     用法：在设备上 cat > /tmp/deploy.sh 粘进去执行，或 FTP 传到 /tmp 再 sh。
  6) 高 DPI。启动时做系统级 DPI 感知，按 dpi/72 设置 tk scaling，窗口与对话框尺寸同比放大
     （最多 1.6 倍并夹在屏幕内），125% / 150% 缩放下字号不再被裁。

九、v2.5：链仓库管理、外部链导入、批量重签进度与取消

  1) ① 页「管理链」。列出仓库里每一条链：目录名、域号、类型（自建 / 导入 / 仅证书）、位数、生成时间、备注。
     可“加载这条”“改名”（只改目录名，证书内容不动）“写备注”“移到回收”“打开目录”。
     删除是移到同级 `_trash\\` 并带时间戳，删错了把目录挪回来就行。
  2) ① 页「导入现成证书链」。三行输入：签名证书（必填）、对应私钥（必填）、域根（可选）。
     先比私钥与证书的模数 n 与指数 e，不是一对直接拒绝；域号留空会从 Subject/Issuer 里
     认 `Domain EzX Native <n>` 或 `DOMAIN.<n>-1`。导入后落进仓库，下次直接加载。
     只给证书不给域根也能签，但设备侧链验证会失败，界面会明确警告。
  3) ② 页批量重签加了进度条与「取消」。进度按包内 .desktop 顺序走；
     点「取消」在下一项开始时生效，已处理的不写包，不会给你半成品。
  4) 导入链没有 HAB CA / 域根时：⑤ 策略生成、⑦ 密钥详情里的“当前链·HAB CA / 域根”会
     直接说明“这条链没有这张证书”，不会抛异常。
  5) 布局自检：程序支持环境变量 `E6_DPI_SCALE=1.25 / 1.5` 强制按该缩放渲染，
     方便在 100% 的机器上也能看出高 DPI 下的排版问题。

七、注意事项
  · 设备端只认 SHA1withRSA + PKCS#1 v1.5；换 SHA256 验不过。
  · 域根私钥 = 完全伪造能力，务必本地保管，别放共享目录。
  · CG37 是独立只读镜像，不是普通文件，直接拷进去不生效。
"""

ABOUT_TEXT = ("""摩托罗拉E6证书管理工具 %s
Moto E6 (EZX) 证书链 / mpkg 重签 / 策略部署
════════════════════════════════════━━

版本      : %s（2026-11-17）
作者      : %s
联系      : %s
平台      : Windows（Python + tkinter，单文件 EXE）
目标固件  : R535C12_G_11.85.06R（E6E CMCC Nolock）

功能
  · 生成 HAB CA → 域根 → 签名证书 三层链，字段与官方逐项同构
  · 自定义证书链：层数 2~4、逐层 CN / CA 标志 / pathLen / EKU 自定
  · 证书复刻：给一张模板证书，按它的字段与扩展重造一张新证书
  · 内置两张官方证书用于对照：固件域根 943 B、应用签名证书 1029 B
  · 可查看官方与原版证书的公钥 N/E、全部扩展及其 DER
  · 可查看私钥的 P/Q/N/E/D/DP/DQ/QINV，十六进制与十进制可切换
  · 生成 / 替换 _certmgt_domain.txt 域条目，其余条目原样保留
  · 重签 mpkg（22 成员顺序与权限保留）或单独生成 .desktop
  · 新建 .desktop：默认 IDE.desktop，字段同真机 IDE 项，可一键注入签名
  · 桌面项三套原厂模板（IDE / MScreen / FileMgr），选程序自动补 Exec 与图标名
  · 桌面注册文件：默认就是 MScreen / 信安易卫士 原文件，可校验、编辑并注入两个专有键
  · 校验 mpkg / desktop 的签名与证书链
  · 设备探针：telnet 只读采集真机 policy / 挂载 / FLEX 表 / 桌面项清单
  · 命令行造链 --gen-chain，参数与界面设置自动记忆到 ~\\.e6certchain.json
  · 外部配置 config.json（EXE 同目录）热更新：改完保存 2 秒内生效，无需重启
  · ③ 页「一键生成 .desktop」：用当前链的证书与私钥，按 Exec 自动算出新密文并成对写入
  · 拖放：.desktop / .mpkg / 证书 / 可执行文件直接拖进窗口，自动跳到对应页并填好路径
  · ② 页「模拟设备判据复检」：不连设备，把 install → 验签 → 证书链 → 密文 → 图标全走一遍并给结论
  · ② 页「从目录新建 mpkg」：目录打成 tar.gz，同时用当前链对 Exec 重算密文并写回 desktop
  · ③ 页「图标自检」：Icon/BigIcon/AniIcon 在不在、是不是 GIF/PNG、尺寸合不合理
  · ⑪ 页「生成部署脚本」：只生成 deploy / rollback 两个 sh，粘到设备上执行，先备份再覆盖
  · 高 DPI：按系统缩放设置 tk scaling 与窗口尺寸，125%% / 150%% 下字号不再被裁
  · ① 页「管理链」：改名、写备注、移入 _trash（可捡回），删错了也不怕
  · ① 页「导入现成证书链」：leaf 证书 + 私钥（可带域根），先比 n/e 验成对再入库
  · ② 页批量重签带进度条与「取消」：下一项开始前停，不写出半成品
  · 导入链缺域根时，生成策略会明确拒绝并说明缺哪张证书
  · ⑤ 页一键部署策略：telnet 推到可写路径并自动备份，可一键重启 am 生效
  · ⑤ 页只读分区对策：mount --bind 把新策略顶到 /usr/securesetup/.policy 上，可一键解除
  · 创建 PFX 可指定目录与文件名，列出目录里已有 pfx，双击即用系统默认程序打开

技术要点
  证书 DER 由本工具自行编码（cryptography 50 已禁止 SHA1 签发证书），
  签名用 RSA PKCS#1 v1.5 + SHA1 直接对 TBS 计算，因此结构可精确复刻。
  实测域根 943 B、签名证书 1029 B，与官方逐一字节等长；
  desktop 两个键值 1372 / 344 字符，与官方完全一致。

依据
  固件 R535C12 全量反汇编（libezx-cmseccert / libezxam / libezxaid）
  与实包 Signed_Mscreen_E6_1.2.mpkg 的重签验证。

声明
  仅供自有设备的备份、恢复与兼容性研究使用。生成的域根私钥等同于
  该固件的完全签名能力，请自行妥善保管，勿用于任何未授权的用途。
""" % (APP_VER, APP_VER, APP_AUTHOR, APP_PHONE))


def run_selftest():
    """无界面自检：验证打包后的运行环境（cryptography/rust DLL、tk、核心库）。"""
    import sys
    import tempfile
    import traceback
    rep = []

    def step(name, fn):
        try:
            rep.append("[OK] %s: %s" % (name, fn()))
        except Exception as e:
            rep.append("[FAIL] %s: %s: %s" % (name, type(e).__name__, e))
            rep.append(traceback.format_exc())

    step("python", lambda: sys.version.replace("\n", " "))
    step("frozen", lambda: bool(getattr(sys, "frozen", False)))
    step("cryptography import", lambda: __import__("cryptography").__version__)

    def _k():
        from cryptography.hazmat.primitives.asymmetric import rsa, padding
        from cryptography.hazmat.primitives import hashes
        k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        sig = k.sign(b"selftest", padding.PKCS1v15(), hashes.SHA1())
        return "RSA %d bits, SHA1 sign = %d B" % (k.key_size, len(sig))

    step("RSA keygen + SHA1 sign", _k)
    step("tkinter", lambda: __import__("tkinter").TkVersion)

    def _official():
        r, l = fg.official_root_der(), fg.official_leaf_der()
        dr, dl = fg.cert_detail(r), fg.cert_detail(l)
        return "root %d B E=%d, leaf %d B, exts %d/%d" % (
            len(r), dr["pub"]["e"], len(l), len(dr["exts"]), len(dl["exts"]))

    step("official samples", _official)

    def _chain():
        out = os.path.join(tempfile.gettempdir(), "e6forge_selftest")
        os.makedirs(out, exist_ok=True)
        c = fg.Chain("162", extend_validity=True).generate()
        res = c.verify_structure()
        kd = fg.key_detail(c.leaf_key)
        return "root %d B / leaf %d B; P×Q=N %s; %s" % (
            len(c.root_der), len(c.leaf_der), kd["p"] * kd["q"] == kd["n"], " / ".join(res))

    step("e6forge chain", _chain)

    def _extras():
        ch = fg.CustomChain(["ST Root CA", "ST Signing Cert"], bits=1024).generate()
        cl = fg.clone_cert(fg.official_root_der(), ch.keys[1], force_self_signed=True)
        return "自定义链 %d 层；复刻 %d B；桌面模板问题 %d 项" % (
            len(ch.ders), len(cl["der"]), len(fg.validate_desktop(fg.DESKTOP_TEMPLATE)))

    step("custom chain / clone / desktop", _extras)

    def _registry():
        b = fg.registry_bundle("11111111-2222-3333-4444-555555555555", "IDE", "IDE",
                              category="Extra", mimes=["text/x-e6-ide"])
        return "SysRegistry %d B / SysMenuTree %d B / SysMime %d B / 分类 %d" % (
            len(b["SysRegistry"]), len(b["SysMenuTree"]), len(b["SysMime"]), len(fg.REG_CATEGORIES))

    step("registry sections", _registry)

    def _dfields():
        d = fg.parse_desktop_fields(fg.DESKTOP_TEMPLATE)
        return "字段 %d 个，Name=%s，Exec=%s" % (len(d), d.get("Name"), d.get("Exec"))

    step("desktop fields parse", _dfields)

    def _sigrep():
        c = fg.Chain("162", extend_validity=True).generate()
        data = b"\x7fELF" + bytes(range(256)) * 4
        rep = fg.signature_report(c.leaf_der, fg.sign_sha1(c.leaf_key, data), data)
        return "raw_match=%s standard_ok=%s DigestInfo@%d" % (
            rep["raw_match"], rep["standard_ok"], rep["digest_info_at"])

    step("rsa-src signature check", _sigrep)

    def _pair():
        c = fg.Chain("162", extend_validity=True).generate()
        exe = b"\x7fELF" + b"Z" * 4096
        text = fg.desktop_build({"Name": "T", "Exec": "T"})
        e = fg.make_entries(c.leaf_der, c.leaf_key, exe)
        txt = fg.patch_desktop(text, e["cert_b64"], e["sig_b64"])
        fresh = fg.entries_status(txt, exe)
        changed = fg.entries_status(txt, exe + b"\x00")
        return "fresh=%s changed=%s（两条目成对判定）" % (not fresh["stale"], changed["stale"])

    step("two entries pair check", _pair)

    def _store():
        d = tempfile.mkdtemp(prefix="e6st_")
        c = fg.Chain("162", extend_validity=True).generate()
        m = fg.save_chain(c, store=d)
        lst = fg.list_chains(d)
        c2 = fg.load_chain(lst[0]["dir"])
        hit = fg.find_chain("162", 2048, 0x06A5, True, False, store=d)
        return "save/list/load=%d 条，leaf 一致=%s，find=%s" % (
            len(lst), c2.leaf_der == c.leaf_der, bool(hit))

    step("chain store save/load", _store)

    def _extimport():
        d = tempfile.mkdtemp(prefix="e6imp_")
        c = fg.Chain("162", extend_validity=True).generate()
        lp = os.path.join(d, "leaf.cer")
        kp = os.path.join(d, "leaf.key")
        rp = os.path.join(d, "root.cer")
        with open(lp, "wb") as f:
            f.write(fg.x509.load_der_x509_certificate(c.leaf_der).public_bytes(
                fg.serialization.Encoding.PEM))
        with open(kp, "wb") as f:
            f.write(c.leaf_key.private_bytes(fg.serialization.Encoding.PEM,
                                             fg.serialization.PrivateFormat.PKCS8,
                                             fg.serialization.NoEncryption()))
        with open(rp, "wb") as f:
            f.write(fg.x509.load_der_x509_certificate(c.root_der).public_bytes(
                fg.serialization.Encoding.PEM))
        meta = fg.import_chain(lp, kp, rp, store=os.path.join(d, "store"))
        ch2 = fg.load_chain(meta["dir"])
        return "导入 %s，leaf 一致=%s，域根=%s" % (
            meta["name"], ch2.leaf_der == c.leaf_der, ch2.root_der is not None)

    step("import external chain", _extimport)

    def _mgmt():
        d = tempfile.mkdtemp(prefix="e6mg_")
        m1 = fg.save_chain(fg.Chain("162", extend_validity=True).generate(), store=d)
        fg.set_chain_note(m1["dir"], "给 MScreen 用")
        note = fg.list_chains(d)[0].get("note")
        m2 = fg.rename_chain_dir(m1["dir"], "MScreen-A")
        renamed = os.path.basename(m2)
        tr = fg.delete_chain_dir(m2)
        left = len(fg.list_chains(d))
        return "备注=%s / 改名=%s / 回收=%s / 列表剩余=%d" % (
            note, renamed, os.path.basename(os.path.dirname(tr)), left)

    step("chain rename/note/trash", _mgmt)

    def _dnd():
        try:
            import windnd
        except Exception as e:
            return "windnd 缺失（拖放不可用）：%s" % e
        return "windnd 可用，hook_dropfiles=%s" % hasattr(windnd, "hook_dropfiles")

    step("drag&drop module", _dnd)

    def _multi():
        d = tempfile.mkdtemp(prefix="e6mu_")
        root = os.path.join(d, "pkg", "App")
        os.makedirs(root)
        c = fg.Chain("162", extend_validity=True).generate()
        e1 = fg.make_entries(c.leaf_der, c.leaf_key, b"\x7fELF" + b"A" * 300)
        e2 = fg.make_entries(c.leaf_der, c.leaf_key, b"\x7fELF" + b"B" * 300)
        for nm, exe, ent in (("A", b"\x7fELF" + b"A" * 300, e1), ("B", b"\x7fELF" + b"B" * 300, e2)):
            txt = fg.desktop_build({"Name": nm, "Exec": nm})
            txt = fg.patch_desktop(txt, ent["cert_b64"], ent["sig_b64"])
            with open(os.path.join(root, nm + ".desktop"), "w", encoding="utf-8") as f:
                f.write(txt)
            with open(os.path.join(root, nm), "wb") as f:
                f.write(exe)
        src = os.path.join(d, "in.mpkg")
        fg.build_mpkg(os.path.join(d, "pkg"), src, c.leaf_key, c.leaf_der)
        seen = []
        out = os.path.join(d, "out.mpkg")
        r = fg.patch_mpkg_multi(src, out, c.leaf_key, c.leaf_der, only_signed=True,
                                progress=lambda i, n, nm: seen.append((i, n)), cancel=lambda: False)
        # 取消：第一项就返回 True，应抛 Canceled 且不产出
        try:
            fg.patch_mpkg_multi(src, os.path.join(d, "cancel.mpkg"), c.leaf_key, c.leaf_der,
                                only_signed=True, cancel=lambda: True)
            canceled = "没有抛 Canceled"
        except fg.Canceled:
            canceled = "按取消即停"
        return "进度回调 %d 次（%s）；%s；重签 %d 个" % (len(seen), seen, canceled, r["signed"])

    step("multi sign progress/cancel", _multi)

    base = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__))
    def _enckey():
        from cryptography.hazmat.primitives import serialization as _ser
        c = fg.Chain("162", extend_validity=True).generate()
        pem = c.leaf_key.private_bytes(_ser.Encoding.PEM, _ser.PrivateFormat.PKCS8,
                                       _ser.BestAvailableEncryption(b"selftest"))
        back = _ser.load_pem_private_key(pem, b"selftest")
        return "加密私钥 %d B（ENCRYPTED=%s），解回 key_size=%s" % (
            len(pem), b"ENCRYPTED" in pem, back.key_size)

    step("encrypted key PEM", _enckey)

    def _pfxrt():
        d = tempfile.mkdtemp(prefix="e6pfx_")
        c = fg.Chain("162", extend_validity=True).generate()
        pf = os.path.join(d, "t.pfx")
        fg.make_pfx(c.leaf_der, c.leaf_key, pf, password=None)
        info = fg.read_pfx(pf)
        from cryptography.hazmat.primitives import serialization as _ser2
        leaf = info["leaf"]
        same = leaf is not None and leaf.public_bytes(_ser2.Encoding.DER) == c.leaf_der
        return "pfx %d B，证书一致=%s，私钥可读=%s（bits=%d）" % (
            os.path.getsize(pf), same, bool(info["key"]), info["key_bits"])

    step("pfx make/read", _pfxrt)

    def _execchk():
        d = tempfile.mkdtemp(prefix="e6ex_")
        root = os.path.join(d, "pkg", "App")
        os.makedirs(root)
        c = fg.Chain("162", extend_validity=True).generate()
        ent = fg.make_entries(c.leaf_der, c.leaf_key, b"\x7fELF" + b"X" * 300)
        t = fg.patch_desktop(fg.desktop_build({"Name": "A", "Exec": "A"}), ent["cert_b64"], ent["sig_b64"])
        with open(os.path.join(root, "A.desktop"), "w", encoding="utf-8") as f:
            f.write(t)
        with open(os.path.join(root, "A"), "wb") as f:
            f.write(b"\x7fELF" + b"X" * 300)
        src = os.path.join(d, "in.mpkg")
        fg.build_mpkg(os.path.join(d, "pkg"), src, c.leaf_key, c.leaf_der)
        m = fg.open_mpkg(src)
        ex = fg.desktop_exec_name(m["desktop_text"])
        names = [n for n, _o, _s, _d in m["members"]]
        return "默认 desktop=%s Exec=%s 包内有该程序=%s" % (
            m["desktop"], ex, any(n == ex or n.endswith("/" + ex) for n in names))

    step("exec precheck primitive", _execchk)

    def _sigver():
        import base64 as _b64
        c = fg.Chain("162", extend_validity=True).generate()
        d = b"\x7fELF" + b"S" * 300
        sig = _b64.b64encode(fg.sign_sha1(c.leaf_key, d)).decode()
        ok = fg.verify_signature_detail(sig, c.leaf_der, d)
        bad = fg.verify_signature_detail(sig, c.leaf_der, d + b"x")
        return "公钥解签：FF×%d / 原件=%s / 篡改=%s" % (
            ok["ff_count"], ok["verified"], bad["verified"])

    step("independent signature verify", _sigver)

    path = os.path.join(base, "selftest_report.txt")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(rep))
    return path


APP_TITLE_FULL = "%s · %s" % (APP_TITLE, APP_SUB)


def run_gen_cli(argv) -> int:
    """无界面造链（可被批处理 / 脚本调用）。

    用法：E6CertChainForge.exe --gen-chain --domain 162 --out D:\\E6Chain
              [--bits 2048] [--serial 06A5] [--valid extend|official] [--official-ski]
    """
    def opt(name, default=None):
        if name in argv:
            i = argv.index(name)
            if i + 1 < len(argv):
                return argv[i + 1]
        return default

    dom = opt("--domain", "162")
    outdir = opt("--out") or os.path.join(os.path.expanduser("~"), "E6CertChain")
    bits = int(opt("--bits", "2048"))
    try:
        serial = int(opt("--serial", "06A5"), 16)
    except ValueError:
        print("[FAIL] --serial 需为十六进制，例如 06A5")
        return 2
    if not dom.isdigit():
        print("[FAIL] --domain 需为数字，例如 162")
        return 2
    extend = opt("--valid", "extend") != "official"
    use_ski = "--official-ski" in argv

    ski = None
    if use_ski:
        tpl = x509.load_der_x509_certificate(fg.official_root_der())
        ski = tpl.extensions.get_extension_for_oid(x509.ObjectIdentifier(fg.OID_SKI)).value.digest

    os.makedirs(outdir, exist_ok=True)
    ch = fg.Chain(dom, bits=bits, serial_seed=serial, extend_validity=extend,
                  use_official_ski=use_ski, official_root_ski=ski).generate()
    msgs = ch.verify_structure()
    paths = ch.dump(outdir)

    lines = [
        "domain      : DOMAIN.%s-1" % dom,
        "bits        : %d" % bits,
        "serial      : %X / %X / %X" % (serial - 1, serial, serial + 1),
        "validity    : %s" % ("extend -> 2049" if extend else "official 2005->2020"),
        "root der    : %s (%d B)" % (paths["DOMAIN_%s-1" % dom]["der"], len(ch.root_der)),
        "leaf der    : %s (%d B)" % (paths["Signing_Key_%s-1-1" % dom]["der"], len(ch.leaf_der)),
        "root key    : %s" % paths["DOMAIN_%s-1" % dom]["key"],
        "leaf key    : %s" % paths["Signing_Key_%s-1-1" % dom]["key"],
        "policy entry: %s" % paths["policy_entry_file"],
        "policy file : %s" % paths.get("policy_file", "-"),
        "desktop cert: %d chars（EzXApp-Exec-RSA-SHA1 在「注入签名」时才生成）"
        % len(paths["desktop_keys"]["EzXApp-Certificate-1-1"]),
    ]
    for m in msgs:
        lines.append("check       : %s" % m)
    text = "\n".join(lines)

    # 打包成 --windowed 的 EXE 没有控制台，stdout 会丢，所以同时落一份报告
    rep = os.path.join(outdir, "gen_chain_report.txt")
    try:
        with open(rep, "w", encoding="utf-8") as f:
            f.write(text.replace("\n", "\r\n"))
        lines.append("report      : %s" % rep)
    except Exception as e:
        lines.append("report      : 写入失败 %s" % e)
    print("\n".join(lines))
    return 0


def run_sign_cli(argv) -> int:
    """命令行批量签名：--sign <包或目录> --chain <链目录> --out <输出目录> [--all]"""
    import glob
    args = list(argv)
    src = chain_dir = out = ""
    do_all = "--all" in args
    for i, a in enumerate(args):
        if a == "--sign" and i + 1 < len(args):
            src = args[i + 1]
        elif a == "--chain" and i + 1 < len(args):
            chain_dir = args[i + 1]
        elif a == "--out" and i + 1 < len(args):
            out = args[i + 1]
    if not src or not chain_dir:
        print("用法：--sign <mpkg 或目录> --chain <链目录> [--out <输出目录>] [--all]")
        return 2
    if not os.path.isfile(chain_dir):
        pass
    ch = fg.load_chain(chain_dir)
    out = out or os.path.dirname(os.path.abspath(src if os.path.isfile(src) else src + "/x"))
    os.makedirs(out, exist_ok=True)
    files = []
    if os.path.isfile(src):
        files = [src]
    else:
        for pat in ("*.mpkg", "*.tar.gz", "*.tgz"):
            files += sorted(glob.glob(os.path.join(src, pat)))
    if not files:
        print("没有找到可签的包")
        return 1
    ok = bad = 0
    for f in files:
        stem = os.path.basename(f)
        for ext in (".mpkg.tar.gz", ".mpkg", ".tar.gz", ".tgz"):
            if stem.lower().endswith(ext):
                stem = stem[:-len(ext)]
                break
        dst = os.path.join(out, stem + "_signed.mpkg")
        try:
            if do_all:
                r = fg.patch_mpkg_multi(f, dst, ch.leaf_key, ch.leaf_der, only_signed=False)
                n = len(r["items"])
                fail = [it for it in r["items"] if it.get("error")]
            else:
                r = fg.patch_mpkg(f, dst, ch.leaf_key, ch.leaf_der)
                n = 1
                fail = []
            lines = fg.verify_mpkg(dst, root_der=ch.root_der)
            okv = ("Verified OK" in "\n".join(lines)) and ("Verification Failure" not in "\n".join(lines))
            print("[%s] %s -> %s（%d 个桌面项%s）"
                  % ("OK" if okv and not fail else "BAD", little_name(f), little_name(dst), n,
                     "，%d 项失败" % len(fail) if fail else ""))
            if okv and not fail:
                ok += 1
            else:
                bad += 1
        except Exception as e:
            print("[BAD] %s：%s" % (little_name(f), e))
            bad += 1
    print("完成：成功 %d，失败 %d" % (ok, bad))
    return 0 if bad == 0 else 1


def little_name(p: str) -> str:
    return os.path.basename(p)


if __name__ == "__main__":
    import sys
    if "--selftest" in sys.argv:
        print(run_selftest())
        sys.exit(0)
    if "--gen-chain" in sys.argv:
        sys.exit(run_gen_cli(sys.argv[1:]))
    if "--sign" in sys.argv:
        sys.exit(run_sign_cli(sys.argv[1:]))
    _app = App()
    _tab = os.environ.get("E6_TAB")
    if _tab and _tab.isdigit():
        _app.nb.select(int(_tab))
    _app.mainloop()
