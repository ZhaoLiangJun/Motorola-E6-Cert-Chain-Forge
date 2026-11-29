import struct,sys
P=sys.argv[1]
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode("latin1")
S={nm(s[0]):s for s in secs}
dyn,dstr=S[".dynsym"],secs[S[".dynsym"][6]]
und=[]
for i in range(dyn[5]//16):
    n,val,sz,info,oth,shn=struct.unpack_from("<IIIBBH",b,dyn[4]+i*16)
    s=b[dstr[4]+n:dstr[4]+n+100].split(b"\x00")[0].decode("latin1")
    if s and shn==0: und.append(s)
print("== 导入符号中含安全/证书/策略关键字的 ==")
for k in ("CM_SEC","cert","tkt","sign","Sign","sec","Sec","policy","Policy","hmac","Hmac","timestamp","domain","Domain","verify","Verify","dlopen","dlsym"):
    hit=sorted(set(x for x in und if k in x))
    if hit: print(f"[{k}] {', '.join(hit)}")
print("\n== DT_NEEDED ==")
d=S[".dynamic"]
for i in range(d[5]//8):
    tag,val=struct.unpack_from("<iI",b,d[4]+i*8)
    if tag==1: print("  "+b[dstr[4]+val:dstr[4]+val+60].split(b"\x00")[0].decode("latin1"))
    if tag==0: break
ro=S[".rodata"]
print("\n== .rodata 中与证书/策略/域 有关的字符串 ==")
i=0; data=b[ro[4]:ro[4]+ro[5]]
cur=b""
for ch in data.split(b"\x00"):
    if 3<len(ch)<100:
        try: t=ch.decode("latin1")
        except: continue
        if any(k in t for k in ("domain","Domain","rootcert","cert","Cert",".policy","_policy","hmac","timestamp","Motorola","Manufacturer","Operator","Third Party","allowinstall","securesetup","J2ME","sig",".cer","EzX","ezx")):
            print("  "+t)
