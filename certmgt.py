# -*- coding: utf-8 -*-
import base64,re,sys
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
OIDM={"55 04 03":"CN","55 04 06":"C","55 04 07":"L","55 04 08":"ST","55 04 0A":"O","55 04 0B":"OU","55 04 05":"serialNumber","55 04 0C":"ID"}
def name(d,o,e):
    res=[]
    for t,a,en,_ in kids(d,o,e):
        if t!=0x31: continue
        for t2,a2,e2,_ in kids(d,a,en):
            if t2!=0x30: continue
            c=kids(d,a2,e2)
            if len(c)<2: continue
            oid=d[c[0][1]:c[0][2]]; v=d[c[1][1]:c[1][2]]
            key=OIDM.get(" ".join("%02X"%x for x in oid), ".".join("%X"%x for x in oid))
            try: val=v.decode("utf-8")
            except: val="<bin>"
            res.append(f"{key}={val}")
    return ", ".join(res)
def timestr(d,a,e):
    return d[a:e].decode()
def cert(der):
    t,o,e=tlv(der,0)
    c=kids(der,o,e)
    tbs=c[0]; t2,o2,e2=tlv(der,tbs[1])
    f=kids(der,o2,e2)
    i=0
    info={}
    if der[f[0][1]]==0xA0: i=1
    serial=der[f[i][1]:f[i][2]]; i+=1
    sigalg_oid=der[f[i][1]:f[i][2]]; i+=1
    issuer=name(der,f[i][1],f[i][2]); i+=1
    vt,vo,ve=tlv(der,f[i][1])
    vk=kids(der,vo,ve)
    nb=timestr(der,vk[0][1],vk[0][2]); na=timestr(der,vk[1][1],vk[1][2]); i+=1
    subj=name(der,f[i][1],f[i][2]); i+=1
    spki=f[i]; t,so,se=tlv(der,spki[1]); sk=kids(der,so,se)
    alg=der[sk[0][1]:sk[0][2]]
    bits=der[sk[1][1]+1:sk[1][2]]
    if bits[:2]==b"\x30":
        t3,oo3,ee3=tlv(bits,0); kk=kids(bits,oo3,ee3)
        mod=bits[kk[0][1]:kk[0][2]]
        info["bits"]=int.from_bytes(mod,"big").bit_length()
    info.update(dict(serial=serial.hex(),issuer=issuer,subject=subj,not_before=nb,not_after=na))
    return info
P=sys.argv[1] if len(sys.argv)>1 else r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG37\.policy\_certmgt_domain.txt"
txt=open(P,"rb").read().decode("utf-8","replace")
doms=re.split(r"domain:\s*",txt)[1:]
print("=== %s ==="%P.split("\\")[-1])
for blk in doms:
    nm=blk.split("\n")[0].strip()
    ty=re.search(r"type:\s*(\d+)",blk); al=re.search(r"allowinstall:\s*(\d+)",blk)
    rc=re.search(r"rootcert:\s*([A-Za-z0-9+/=\s]+?)\s*(allowinstall|\Z)",blk,re.S)
    print(f"\n域 {nm}   type={ty.group(1) if ty else '?'}   allowinstall={al.group(1) if al else '?'}")
    if rc:
        b64="".join(rc.group(1).split())
        der=base64.b64decode(b64)
        i=cert(der)
        print(f"   rootcert: {len(der)} B DER, {i.get('bits','?')} bit RSA")
        print(f"   subject   : {i['subject']}")
        print(f"   issuer    : {i['issuer']}")
        print(f"   validity  : {i['not_before']}  ->  {i['not_after']}")
        print(f"   自签: {'是' if i['subject']==i['issuer'] else '否'}")
