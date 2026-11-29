# -*- coding: utf-8 -*-
import base64,re,struct
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG37\.policy\_certmgt_domain.txt"
raw=open(P,"rb").read()
txt=raw.decode("utf-8","replace")
lines=txt.split("\n")
print("文件大小 %d B，行数 %d\n"%(len(raw),len(lines)))
for ln in lines:
    s=ln.rstrip("\r")
    if not s.strip(): continue
    if len(s)>120: print("  [长行 %d B] %s ..."%(len(s),s[:60]))
    else: print("  "+s)
print("\n=== 提取 rootcert base64 并解析 ===")
certs=re.findall(r"([A-Za-z0-9+/=]{200,})",txt)
def parse_der(der):
    def tlv(off):
        tag=der[off]; l=der[off+1]; off2=off+2
        if l&0x80:
            n=l&0x7F; l=int.from_bytes(der[off2:off2+n],"big"); off2+=n
        return tag,off2,off2+l
    out={}
    t,o,e=tlv(0)  # Certificate -> SEQ
    t,o,e=tlv(o)  # tbsCertificate
    if der[o]==0xA0: t,o,e=tlv(o)  # version
    t,o,e=tlv(o)  # serial
    out["serial"]=der[o:e].hex()
    t,o,e=tlv(o)  # signature alg
    t,o,e=tlv(o)  # issuer
    out["issuer"]=dn(der,o,e)
    t,o,e=tlv(o)  # validity
    t2,o2,e2=tlv(o); out["not_before"]=time_str(der,o2,e2)
    t3,o3,e3=tlv(o2); out["not_after"]=time_str(der,o3,e3)
    t,o,e=tlv(o3+e3-o)  # subject
    out["subject"]=dn(der,o,e)
    # pubkey: skip to SPKI
    return out
def dn(der,o,e):
    parts=[]; i=o
    while i<e:
        t,l,a=tl(der,i); i=a+l
        if t==0x31:
            j=a
            while j<a+l:
                t2,l2,a2=tl(der,j); j=a2+l2
                if t2==0x30:
                    k=a2
                    t3,l3,a3=tl(der,k); oid=der[a3:a3+l3]
                    k=a3+l3
                    t4,l4,a4=tl(der,k); val=der[a4:a4+l4]
                    m={"\x55\x04\x03":"CN","\x55\x04\x06":"C","\x55\x04\x07":"L","\x55\x04\x08":"ST","\x55\x04\x0a":"O","\x55\x04\x0b":"OU"}.get(oid.hex(),oid.hex())
                    parts.append(f"{m}={val.decode('utf-8','replace')}")
    return ", ".join(parts)
def tl(d,i):
    tag=d[i]; l=d[i+1]; o=i+2
    if l&0x80:
        n=l&0x7F; l=int.from_bytes(d[o:o+n],"big"); o+=n
    return tag,l,o
def time_str(d,o,e):
    return d[o:e].decode().replace("Z"," UTC").replace(" GMT","")
for idx,b64 in enumerate(certs,1):
    try: der=base64.b64decode(b64,validate=False)
    except Exception as ex: print("  #%d base64 解码失败 %s"%(idx,ex)); continue
    try:
        info=parse_der(der)
        print("  #%d  %d B DER"%(idx,len(der)))
        for k,v in info.items(): print("     %-10s %s"%(k,v))
    except Exception as ex:
        print("  #%d  %d B DER, 解析异常: %s"%(idx,len(der),ex))
