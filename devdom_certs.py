import base64, re
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG37\.policy\_devdomain.txt"
t=open(P,encoding="utf-8",errors="replace").read()
OID={"55040a":"O","55040b":"OU","550403":"CN","550406":"C","550408":"ST","550407":"L"}
def der(x,o):
    t_=x[o];o+=1;l=x[o];o+=1
    if l&0x80:
        k=l&0x7F;l=int.from_bytes(x[o:o+k],"big");o+=k
    return t_,x[o:o+l],o+l
def name(v):
    out=[];o=0
    while o<len(v):
        _,st,o=der(v,o);o2=0
        while o2<len(st):
            _,sq,o2=der(st,o2);_,oid,o3=der(sq,0);t4,val,o3=der(sq,o3)
            out.append(f"{OID.get(oid.hex(),oid.hex())}={val.decode('utf-16-be' if t4==0x1E else 'utf-8','replace')}")
    return ", ".join(out)
for blk in t.split("\n\n"):
    kv={}
    for line in blk.strip().splitlines():
        if ": " in line:
            k,v=line.split(": ",1); kv[k]=v
    if "domain" not in kv: continue
    print(f"domain={kv['domain']:<14} type={kv.get('type')}")
    try:
        cb=base64.b64decode(kv["rootcert"]+"="*((4-len(kv['rootcert'])%4)%4))
        _,c,_=der(cb,0);_,tbs,_=der(c,0);p=0
        if tbs[0]==0xA0: _,_,p=der(tbs,0)
        _,ser,p=der(tbs,p);_,alg,p=der(tbs,p);_,iss,p=der(tbs,p);_,val,p=der(tbs,p)
        _,sub,p=der(tbs,p);_,spki,p=der(tbs,p)
        _,aid,q=der(spki,0);_,bits,q=der(spki,q);_,rsa,_=der(bits[1:],0);_,mod,_=der(rsa,0)
        vv=[];q2=0
        while q2<len(val):
            _,s,q2=der(val,q2);vv.append(s.decode())
        print(f"    subject : {name(sub)}")
        print(f"    issuer  : {name(iss)}")
        print(f"    valid   : {vv[0]} → {vv[-1]}   RSA {len(mod)*8} bit   DER {len(cb)} B")
    except Exception as e:
        print("    [解析失败]",e)
