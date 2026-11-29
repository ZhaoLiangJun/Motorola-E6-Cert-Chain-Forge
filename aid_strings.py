# -*- coding: utf-8 -*-
import struct,re
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxaid.so.1.0.0"
b=open(P,"rb").read()
for m in re.finditer(rb"[ -~]{6,120}",b):
    s=m.group().decode("latin1")
    if re.search(r"(?i)(untrusted|trusted|install|signature|certificate|domain|permission)",s):
        print("  0x%06X  %s"%(m.start(),s))
