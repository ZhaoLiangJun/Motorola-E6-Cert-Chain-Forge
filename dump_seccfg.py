# -*- coding: utf-8 -*-
import os,struct
B=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG37"
p=os.path.join(B,"ezx_security.cfg")
b=open(p,"rb").read()
print("ezx_security.cfg = %d B"%len(b))
print("原始字节:")
for i in range(0,len(b),16):
    print("  %04X  %s"%(i," ".join("%02X"%x for x in b[i:i+16])))
print("\n前 8 字节可打印?", bytes(b[:8]))
