# -*- coding: utf-8 -*-
import struct,sys
P=sys.argv[1]
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode("latin1","ignore")
S={nm(s[0]):s for s in secs if nm(s[0])}
d=S[".dynsym"]; ds=secs[d[6]]
for i in range(d[5]//16):
    n,val,sz,info,oth,shn=struct.unpack_from("<IIIBBH",b,d[4]+i*16)
    s=b[ds[4]+n:ds[4]+n+130].split(b"\x00")[0].decode("latin1","ignore")
    if "FlexBitFileName" in s or "initFlexbit" in s or "FlexBitFromBPE" in s or "getFlexBit" in s:
        print("  0x%06X %5dB shn=%d %s"%(val,sz,shn,s))
print("\n== 含 flex 字样的字符串 (.rodata/.dynstr) ==")
for k in (".rodata",".dynstr"):
    if k not in S: continue
    data=b[S[k][4]:S[k][4]+S[k][5]]
    for ch in data.split(b"\x00"):
        if 3<len(ch)<80 and (b"flex" in ch.lower() or b".cfg" in ch.lower()):
            print("  [%s] %s"%(k,ch.decode("latin1","ignore")))
