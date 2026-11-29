# -*- coding: utf-8 -*-
"""极简 telnet 客户端：处理 IAC 协商，登录并逐条执行命令，输出落盘。

用法：python telnet_dev.py [user] [password]
提示串触发式交互，适合 EZX 上的 utelnetd / busybox telnetd。
"""
import socket, sys, time, codecs

HOST = "192.168.16.2"
PORT = 23
IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240


class Telnet:
    def __init__(self, host, port, timeout=6):
        self.s = socket.create_connection((host, port), timeout=timeout)
        self.s.settimeout(0.4)
        self.text = ""
        self.in_sb = False

    def _send(self, data):
        if isinstance(data, str):
            data = data.encode("utf-8", "replace")
        self.s.sendall(data)

    def pump(self, seconds):
        end = time.time() + seconds
        while time.time() < end:
            try:
                chunk = self.s.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if not chunk:
                break
            self._feed(chunk)
        return self.text

    def _feed(self, chunk):
        i = 0
        out = []
        while i < len(chunk):
            b = chunk[i]
            if b == IAC and i + 1 < len(chunk):
                c = chunk[i + 1]
                if c == SB:
                    self.in_sb = True
                    i += 2
                    continue
                if c == SE:
                    self.in_sb = False
                    i += 2
                    continue
                if c in (DO, DONT, WILL, WONT) and i + 2 < len(chunk):
                    opt = chunk[i + 2]
                    # 一律拒绝对方选项：DO -> WONT, WILL -> DONT
                    reply = WONT if c == DO else DONT
                    self._send(bytes([IAC, reply, opt]))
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
        # 去掉控制残留
        s = "".join(ch for ch in s if ch == "\n" or ch == "\r" or (32 <= ord(ch) < 127) or ord(ch) > 127)
        self.text += s

    def wait_for(self, needles, seconds=8):
        end = time.time() + seconds
        while time.time() < end:
            self.pump(0.5)
            for n in needles:
                if n.lower() in self.text.lower():
                    return n
        return None

    def cmd(self, line, wait=2.5):
        self._send(line + "\r\n")
        self.pump(wait)
        return self.text


def main():
    user = sys.argv[1] if len(sys.argv) > 1 else "root"
    pwd = sys.argv[2] if len(sys.argv) > 2 else ""
    t = Telnet(HOST, PORT)
    print("=== banner ===")
    t.pump(3.0)
    print(repr(t.text[-400:]))
    t._send("\r\n")
    t.pump(2.0)
    print("=== after enter ===\n" + t.text[-600:])

    if "login" in t.text.lower():
        t._send(user + "\r\n")
        t.pump(2.0)
        if "assword" in t.text.lower() or "password" in t.text.lower():
            t._send(pwd + "\r\n")
            t.pump(3.0)
        print("=== after login ===\n" + t.text[-600:])

    cmds = ["id", "uname -a", "pwd", "ls -la /", "cat /etc/passwd"]
    for c in cmds:
        print("\n=== $ %s ===" % c)
        t.cmd(c, 3.0)
        print(t.text[-1500:])

    open("telnet_session.log", "w", encoding="utf-8").write(t.text)
    t.s.close()


if __name__ == "__main__":
    main()
