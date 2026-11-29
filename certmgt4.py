# -*- coding: utf-8 -*-
import base64,re,sys
sys.path.insert(0,".")
import cg37_certs as C
base=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG37\.policy\\"
def run(fn):
    txt=open(base+fn,"rb").read().decode("utf-8","replace")
    b64s=re.findall(r"[A-Za-z0-9+/=]{200,}",txt)
    doms=re.findall(r"domain:\s*(\S+)",txt); tys=re.findall(r"type:\s*(\d+)",txt); als=re.findall(r"allowinstall:\s*(\d+)",txt)
    print("=== %s  (%d 域 / %d 证书) ==="%(fn,len(doms),len(b64s)))
    for k,nm in enumerate(doms):
        print(f"\n  [{k+1}] {nm}   type={tys[k] if k<len(tys) else '?'}   allowinstall={als[k] if k<len(als) else '-'}")
        der=base64.b64decode(b64s[k])
        open("_tmp.der","wb").write(der)
        i=C.cert("_tmp.der")
        print(f"     size={i['size']} B  RSA {i['bits']} bit")
        print(f"     subject : {i['sub']}")
        print(f"     issuer  : {i['iss']}")
        print(f"     serial  : {i['ser']}")
        print(f"     validity: {i['val'][0][1]}  ->  {i['val'][1][1]}")
        print(f"     self-signed: {'YES' if i['sub']==i['iss'] else 'NO'}")
run("_certmgt_domain.txt"); print(); run("_devdomain.txt")
