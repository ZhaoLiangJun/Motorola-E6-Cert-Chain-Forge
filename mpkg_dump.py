# -*- coding: utf-8 -*-
import tarfile, hashlib
P=r"F:\motorola\E6\MOTO E6 证书\mpkg\Signed_Mscreen_E6_1.2.mpkg.tar.gz"
tf=tarfile.open(P,"r:gz")
ms=tf.getmembers()
print("== 包内成员 %d 个 =="%len(ms))
for m in ms:
    print("  %-46s %8d %s"%(m.name,m.size,"DIR" if m.isdir() else ""))
print()
# 找 desktop 文件
for m in ms:
    if m.isfile() and (m.name.lower().endswith(".desktop") or m.name.lower().endswith(".txt") or "certificate" in m.name.lower() or "rsa-sha1" in m.name.lower()):
        data=tf.extractfile(m).read()
        print("="*70)
        print("成员: %s  (%d B)  sha256=%s"%(m.name,len(data),hashlib.sha256(data).hexdigest()))
        if b"EzXApp" in data or b"Desktop Entry" in data:
            # 按行分，值可能是二进制
            for line in data.split(b"\n"):
                if b"=" in line:
                    k,v=line.split(b"=",1)
                    print("   KEY %-28s val %5d B  %s"%(k.decode("latin1")[:28],len(v),v[:24].hex() if len(v)>24 else v.hex()))
                    if len(v)>64: print("        hex尾: %s"%v[-24:].hex())
                elif line.strip():
                    print("   RAW %r"%line[:60])
        else:
            print("   前 40 行:")
            for line in data.split(b"\n")[:40]:
                print("   %r"%line[:100])
        print()
