# -*- coding: utf-8 -*-
"""在真机上按命令清单执行并保存增量输出。

python telnet_run.py cmd.txt [out.log]
"""
import socket, sys, time

HOST, PORT = "192.168.16.2", 23
IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240


class Telnet:
    def __init__(self, host, port, timeout=6):
        self.s = socket.create_connection((host, port), timeout=timeout)
        self.s.settimeout(0.35)
        self.text = ""
        self.in_sb = False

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
                    self.send(bytes([IAC, WONT if c == DO else DONT, chunk[i + 2]]))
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
        s = "".join(ch for ch in s if ch in "\r\n" or 32 <= ord(ch) < 127 or ord(ch) > 127)
        self.text += s

    def run(self, line, wait=3.0):
        self.send(line + "\r\n")
        mark = len(self.text)
        self.pump(wait)
        return self.text[mark:]


def main():
    cmds_path = sys.argv[1]
    out_path = sys.argv[2] if len(sys.argv) > 2 else "device_probe.log"
    lines = [l.rstrip("\n") for l in open(cmds_path, encoding="utf-8") if l.strip()
             and not l.strip().startswith("#")]

    t = Telnet(HOST, PORT)
    t.pump(2.5)
    if "login" in t.text.lower():
        t.send("root\r\n")
        t.pump(2.0)
        if "assword" in t.text.lower():
            t.send("\r\n")
            t.pump(3.0)
    if "#" not in t.text[-80:]:
        print("登录未拿到提示符，尾部：", repr(t.text[-200:]))

    rep = []
    for c in lines:
        out = t.run(c, 3.2)
        rep.append("$ " + c + "\n" + out.strip() + "\n")
        print("$ %s\n%s\n" % (c, out.strip()[:1200]))
    open(out_path, "w", encoding="utf-8").write("\n".join(rep))
    print("saved:", out_path)
    t.s.close()


if __name__ == "__main__":
    main()
