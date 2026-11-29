# -*- coding: utf-8 -*-
import tarfile, base64, hashlib, io
P=r"F:\motorola\E6\MOTO E6 证书\mpkg\Signed_Mscreen_E6_1.2.mpkg.tar.gz"
CP=r"F:\motorola\E6\MOTO E6 证书\mpkg\Signed_Mscreen_E6_1.2_EzXApp-Certificate-1-1.bin"
tf=tarfile.open(P,"r:gz")
desk=None
for m in tf.getmembers():
    if m.name.endswith(".desktop"):
        desk=tf.extractfile(m).read()
sig_b64=None; cert_b64=None
for line in desk.split(b"\n"):
    if line.startswith(b"EzXApp-Exec-RSA-SHA1="): sig_b64=line.split(b"=",1)[1]
    elif line.startswith(b"EzXApp-Certificate-1-1="): cert_b64=line.split(b"=",1)[1]
sig=base64.b64decode(sig_b64); cert=base64.b64decode(cert_b64)
print("签名 %d B  cert %d B"%(len(sig),len(cert)))
print("cert 与用户提供的 .bin 相同? %s"%(cert==open(CP,"rb").read()))
# 从证书取 n,e（复用 cert_pair 的解析思路，简版）
def tlv(b,o):
    t=b[o];l=b[o+1]
    if l<0x80: return t,l,o+2,o+2+l
    n=l&0x7f;l=int.from_bytes(b[o+2:o+2+n],"big");s=o+2+n;return t,l,s,s+l
def kids(b,s,e):
    o=s
    while o<e:
        t,l,cs,ce=tlv(b,o);yield t,cs,ce,o;o=ce
top=list(kids(cert,tlv(cert,0)[2],tlv(cert,0)[3]))
tbs=top[0]
items=list(kids(cert,tbs[1],tbs[2]))
idx=1 if items[0][0]==0xA0 else 0
spki=items[idx+5]
sp=list(kids(cert,spki[1],spki[2]))
key=cert[sp[1][1]+1:sp[1][2]]
kt,kl,ks,ke=tlv(key,0);ki=list(kids(key,ks,ke))
n=int.from_bytes(key[ki[0][1]:ki[0][2]],"big");e2=int.from_bytes(key[ki[1][1]:ki[1][2]],"big")
print("leaf 公钥 n=%d bit e=%d"%(n.bit_length(),e2))
k=(n.bit_length()+7)//8
em=pow(int.from_bytes(sig,"big"),e2,n).to_bytes(k,"big")
print("EM 头 %s"%em[:4].hex(), " 尾部 %s"%em[-40:].hex())
di=bytes.fromhex("3021300906052b0e03021a05000414")
i=em.find(di)
print("DigestInfo 偏移: %d"%i)
tgt=em[i+len(di):i+len(di)+20] if i>=0 else None
print("签名内 SHA1 = %s"%(tgt.hex() if tgt else "未找到"))
# 候选
cands={}
cands["desktop 全文"]=desk
d2=b"\n".join([l for l in desk.split(b"\n") if not l.startswith(b"EzXApp-Exec-RSA-SHA1=")])
cands["desktop 去掉签名行"]=d2
d3=b"\n".join([l for l in desk.split(b"\n") if not l.startswith(b"EzXApp-Exec-RSA-SHA1=") and not l.startswith(b"EzXApp-Certificate-1-1=")])
cands["desktop 去掉签名与证书行"]=d3
# 各文件 sha1 按名排序拼接多种方式
ms=[m for m in tf.getmembers() if m.isfile()]
cands["所有文件内容按名序拼接"]=b"".join(tf.extractfile(m).read() for m in sorted(ms,key=lambda x:x.name))
cands["所有文件SHA1按名序拼接(小写hex)"]="".join(hashlib.sha1(tf.extractfile(m).read()).hexdigest() for m in sorted(ms,key=lambda x:x.name)).encode()
cands["所有文件SHA1按名序拼接(大写hex)"]="".join(hashlib.sha1(tf.extractfile(m).read()).hexdigest().upper() for m in sorted(ms,key=lambda x:x.name)).encode()
cands["所有文件SHA1按tar序拼接"]="".join(hashlib.sha1(tf.extractfile(m).read()).hexdigest() for m in ms).encode()
cands["所有文件SHA1原始拼接"]=b"".join(hashlib.sha1(tf.extractfile(m).read()).digest() for m in sorted(ms,key=lambda x:x.name))
print()
for k2,v in cands.items():
    h=hashlib.sha1(v).hexdigest()
    print("  %-34s sha1=%s %s"%(k2,h,"<== 命中" if tgt and h==tgt.hex() else ""))
# Exec 指定的可执行文件
exe=[m for m in tf.getmembers() if m.isfile() and m.name.endswith("MCleaner")]
for m in exe:
    b=tf.extractfile(m).read()
    print("  %-34s sha1=%s %s"%(m.name+" 内容",hashlib.sha1(b).hexdigest(),"<== 命中" if tgt and hashlib.sha1(b).hexdigest()==tgt.hex() else ""))
