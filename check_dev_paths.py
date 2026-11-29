# -*- coding: utf-8 -*-
"""只读探一下真机：看两处策略路径到底哪个存在、有没有 _policy.txt / _hmac.txt。"""
import socket, time, sys

HOST, PORT = "192.168.16.2", 23
CMDS = [
    "echo ===A",
    "ls -l /usr/securesetup/ /usr/securesetup/.policy/ /usr/securesetup/cmsec/ 2>&1",
    "echo ===B",
    "ls -l /ezxlocal/ /ezxlocal/download/appwrite/ /ezxlocal/download/appwrite/cmsec/"
    " /ezxlocal/download/appwrite/cmsec/.policy/ 2>&1",
    "echo ===C",
    "ls -l /ezx_user/download/appwrite/ 2>&1",
    "echo ===D",
    "cat /proc/1/environ 2>/dev/null | tr '\\0' '\\n' | grep -i -E 'EZX|DOMAIN|POLICY' 2>&1",
    "echo ===E",
    "cat /proc/self/environ 2>/dev/null | tr '\\0' '\\n' | grep -i -E 'EZX|DOMAIN|POLICY' 2>&1",
    "echo ===END",
]


def main():
    out = []
    s = socket.create_connection((HOST, PORT), timeout=4)
    s.settimeout(3)
    time.sleep(0.6)
    try:
        s.recv(4096)
    except Exception:
        pass
    for c in CMDS:
        s.sendall((c + "\r\n").encode())
        time.sleep(0.7)
    s.sendall(b"exit\r\n")
    t_end = time.time() + 6
    buf = b""
    while time.time() < t_end:
        try:
            d = s.recv(4096)
            if not d:
                break
            buf += d
        except socket.timeout:
            continue
    s.close()
    text = buf.decode("utf-8", "replace")
    open("dev_policy.txt", "w", encoding="utf-8").write(text)
    print(text[-4000:])


try:
    main()
except Exception as e:
    print("连接失败：%s" % e)
