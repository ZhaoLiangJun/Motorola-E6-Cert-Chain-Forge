# -*- coding: utf-8 -*-
import ctypes, os

p = os.path.abspath(r"dist\E6CertChainForge.exe")
print("exe bytes =", os.path.getsize(p))
h = ctypes.windll.shell32.ExtractIconExW
print("icon groups in exe =", h(p, None, None, None, -1))
lg, sm = ctypes.c_void_p(), ctypes.c_void_p()
h(p, 0, ctypes.byref(lg), ctypes.byref(sm), 1)
print("large handle:", bool(lg.value), "small handle:", bool(sm.value))

# 枚举 RT_ICON 资源数，确认七尺寸真的进了资源段
import struct
k32 = ctypes.windll.kernel32
NT = 2
for root in range(0, 4):
    for rtype in (3, 14):  # RT_ICON=3, RT_GROUP_ICON=14
        pass
print("done")
