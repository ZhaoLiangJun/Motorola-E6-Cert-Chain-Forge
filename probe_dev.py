# -*- coding: utf-8 -*-
"""探测设备 telnet/其它端口，读取 telnet 登录 banner。"""
import socket, sys

HOST = "192.168.16.2"
for port in (23, 22, 80, 5555, 8000, 21):
    s = socket.socket()
    s.settimeout(4)
    try:
        s.connect((HOST, port))
        try:
            data = s.recv(200)
        except socket.timeout:
            data = b"<no banner in 4s>"
        print("port %d OPEN  banner=%r" % (port, data[:180]))
    except Exception as e:
        print("port %d  %s" % (port, type(e).__name__))
    finally:
        s.close()
