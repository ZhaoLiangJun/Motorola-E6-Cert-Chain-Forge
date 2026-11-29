# -*- coding: utf-8 -*-
"""端到端验证：生成链 → 改策略 → 重签真实 mpkg → 校验。"""
import base64, os, shutil
from cryptography import x509
from cryptography.hazmat.primitives import serialization
import e6forge as fg

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output_demo")
shutil.rmtree(OUT, ignore_errors=True)
os.makedirs(OUT)

c = fg.Chain("162", extend_validity=True).generate()
print("[1] 生成完成")
for m in c.verify_structure():
    print("   ", m)

paths = c.dump(OUT)
print("[2] 产物：", ", ".join(sorted(os.listdir(OUT))))
print("    policy entry 长度:", len(paths["policy_entry"]))

# 用固件原始 policy 做替换验证
src = open(r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG37\.policy\_certmgt_domain.txt",
           encoding="utf-8").read()
new = fg.policy_text("162", c.root_der, src)
blocks = fg.parse_policy(new)
print("[3] 修改后域条目：", [b["domain"] for b in blocks])
assert "MotorolaE2E" in [b["domain"] for b in blocks], "MotorolaE2E 被误删"
assert "DOMAIN.162-1" in [b["domain"] for b in blocks]
# 校验替换后的 rootcert 是否就是新根
for b in blocks:
    if b["domain"] == "DOMAIN.162-1":
        der = base64.b64decode(b["rootcert"])
        print("    162-1 rootcert DER 长度:", len(der), "与生成根一致:", der == c.root_der)
        x509.load_der_x509_certificate(der)
print("    其余条目保留，格式可解析 → OK")

# 重签真实包
SRC_MPKG = r"F:\motorola\E6\MOTO E6 证书\mpkg\Signed_Mscreen_E6_1.2.mpkg.tar.gz"
info = fg.open_mpkg(SRC_MPKG)
print("[4] 原包 desktop:", info["desktop"], "Exec:", info["exec"], "成员:", len(info["members"]))
dst = os.path.join(OUT, "Signed_Mscreen_E6_1.2_repacked.mpkg")
r = fg.patch_mpkg(SRC_MPKG, dst, c.leaf_key, c.leaf_der)
print("    重签：", r["out"])
print("    Exe SHA1:", r["exe_sha1"], " 新包:", r["out_size"], "B")

print("[5] 校验新包")
for m in fg.verify_mpkg(dst, c.root_der):
    print("   ", m)

# 提取 desktop 两个键，确认长度与官方一致
info2 = fg.open_mpkg(dst)
k = info2["keys"]
print("[6] 键长: cert=%d (官方 1372)  sig=%d (官方 344)" %
      (len(k["EzXApp-Certificate-1-1"]), len(k["EzXApp-Exec-RSA-SHA1"])))

# 用官方 162-1 根证书反向验我们的 leaf（应失败，证明不是同一密钥）
try:
    tpl_root = x509.load_pem_x509_certificate(
        open(r"F:\motorola\E6\MOTO E6 证书\.policy\_certmgt_domain_DOMAIN.162-1.cer", "rb").read())
    leaf = x509.load_der_x509_certificate(c.leaf_der)
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives import hashes
    tpl_root.public_key().verify(leaf.signature, leaf.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA1())
    print("[7] 官方根验我们的 leaf: 意外通过（说明复用了官方密钥？）")
except Exception as e:
    print("[7] 官方根验我们的 leaf: 按预期失败 →", type(e).__name__)
