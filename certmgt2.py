# -*- coding: utf-8 -*-
import base64,re,sys,importlib.util
spec=importlib.util.spec_from_file_location("c","certmgt.py")
# 直接复用 DER 解析：从 certmgt.py 里复制核心函数
def tlv(d,i):
    tag=d[i]; l=d[i+1]; o=i+2
    if l&0x80:
        n=l&0x7F; l=int.from_bytes(d[o:o+n],"big"); o+=n
    return tag,o,o+l
def kids(d,o,e):
    i=o; out=[]
    while i<e:
        t,a,en=tlv(d,i); out.append((t,a,en,i)); i=en
    return out
OIDM={"550403":"CN","550406":"C","550407":"L","550408":"ST","55040A":"O","55040B":"OU","550405":"serialNumber","55040C":"ID"}
def name(d,o,e):
    res=[]
    for t,a,en,_ in kids(d,o,e):
        if t!=0x31: continue
        for t2,a2,e2,_ in kids(d,a,en):
            if t2!=0x30: continue
            c=kids(d,a2,e2)
            oid="".join("%02X"%x for x in d[c[0][1]:c[0][2]])
            v=d[c[1][1]:c[1][2]]
            try: val=v.decode("utf-8")
            except: val="<bin>"
            res.append(f"{OIDM.get(oid,oid)}={val}")
    return ", ".join(res)
def cert(der):
    t,o,e=tlv(der,0)
    c=kids(der,o,e)
    t2,o2,e2=tlv(der,c[0][1])
    f=kids(der,o2,e2)
    i=1 if der[f[0][1]]==0xA0 else 0
    serial=der[f[i][1]:f[i][2]]; i+=1
    i+=1  # sigalg
    issuer=name(der,f[i][1],f[i][2]); i+=1
    vt,vo,ve=tlv(der,f[i][1]); vk=kids(der,vo,ve)
    nb=der[vk[0][1]:vk[0][2]].decode(); na=der[vk[1][1]:vk[1][2]].decode(); i+=1
    subj=name(der,f[i][1],f[i][2]); i+=1
    t3,so,se=tlv(der,f[i][1]); sk=kids(der,so,se)
    bits=der[sk[1][1]+1:sk[1][2]]
    nbits="?"
    if bits[:2]==b"\x30":
        t4,o4,e4=tlv(bits,0); kk=kids(bits,o4,e4)
        nbits=int.from_bytes(bits[kk[0][1]:kk[0][2]],"big").bit_length()
    return dict(serial=serial.hex(),issuer=issuer,subject=subj,not_before=nb,not_after=na,bits=nbits)
def show(title,P):
    txt=open(P,"rb").read().decode("utf-8","replace")
    b64s=re.findall(r"[A-Za-z0-9+/=]{200,}",txt)
    doms=[m for m in re.findall(r"domain:\s*(\S+)",txt)]
    tys=re.findall(r"type:\s*(\d+)",txt); als=re.findall(r"allowinstall:\s*(\d+)",txt)
    print("=== %s: %d 域, %d 张 rootcert ==="%(title,len(doms),len(b64s)))
    for k,nm in enumerate(doms):
        ty=tys[k] if k<len(tys) else "?"; al=als[k] if k<len(als) else "?"
        print(f"\n  域 {nm}  type={ty}  allowinstall={al}")
        if k>=len(b64s): print("   (无 rootcert)"); continue
        der=base64.b64decode(b64s[k])
        try:
            i=cert(der)
            print(f"   rootcert {len(der)} B DER, {i['bits']} bit RSA")
            print(f"   subject : {i['subject']}")
            print(f"   issuer  : {i['issuer']}")
            print(f"   validity: {i['not_before']} -> {i['not_after']}")
        except Exception as ex: print("   解析失败:",ex)
base=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG37\.policy\\"
show("_certmgt_domain.txt",base+"_certmgt_domain.txt")
show("_devdomain.txt",base+"_devdomain.txt")
