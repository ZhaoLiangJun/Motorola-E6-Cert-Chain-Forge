# -*- coding: utf-8 -*-
"""GUI 内的 DevTelnet 实机只读验证（不写设备）。"""
import E6CertChainForge as g

t = g.DevTelnet("192.168.16.2", 23, "root", "")
print("登录提示符拿到:", t.login())
for title, cmd in g.DEV_CMDS[:4]:
    out = t.run(cmd, 3.2)
    print("\n== %s ==\n%s" % (title, out.strip()[:600]))
t.close()
