# -*- coding: utf-8 -*-
"""新功能的裸库自测：自定义链、复刻证书、desktop 模板。"""
import tempfile
import e6forge as fg
from cryptography import x509

ok = []

# 1) 三层自定义链
c = fg.CustomChain(["Test Root CA", "Test Intermediate CA", "Test Signing Cert"],
                   bits=2048).generate()
msgs = c.verify_structure()
print("\n".join("  " + m for m in msgs))
ok.append(("三层链生成", len(c.ders) == 3))
ok.append(("根 CA=True", x509.load_der_x509_certificate(c.ders[0]).extensions
           .get_extension_for_oid(x509.ObjectIdentifier(fg.OID_BC)).value.ca is True))
ok.append(("终端 CA=False", x509.load_der_x509_certificate(c.ders[-1]).extensions
           .get_extension_for_oid(x509.ObjectIdentifier(fg.OID_BC)).value.ca is False))
d = tempfile.mkdtemp()
p = c.dump(d)
ok.append(("导出文件齐", len(p) == 3))

# 2) 两层链（根 + 终端）
c2 = fg.CustomChain(["Only Root", "Only Leaf"], bits=1024).generate()
ok.append(("两层链生成+验签", "层 1「Only Leaf」由层 0 签发，签名校验通过" in c2.verify_structure()[0]))

# 3) 复刻官方域根（自签？否 —— 官方根由 HAB CA 签，非自签）
key0 = fg.CustomChain(["x", "y"], bits=1024).generate().keys[0]
r = fg.clone_cert(fg.official_root_der(), key0, force_self_signed=True)
print("clone root:", r["subject"][:60], "| 自签", r["self_signed"])
ok.append(("复刻官方域根为自签", len(r["der"]) > 500 and r["self_signed"] is True))

# 4) 复刻官方签名证书，指定签发者
signer_chain = fg.CustomChain(["Clone Issuer", "Placeholder"], bits=2048).generate()
lr = fg.clone_cert(fg.official_leaf_der(), signer_chain.keys[1],
                   signer_key=signer_chain.keys[0], signer_der=signer_chain.ders[0])
print("clone leaf subject:", lr["subject"])
ok.append(("复刻 leaf 后由指定签发者签名", lr["issuer"].startswith("CN=Clone Issuer")))
ok.append(("复刻 leaf 扩展数与原一致",
           len(x509.load_der_x509_certificate(lr["der"]).extensions) ==
           len(x509.load_der_x509_certificate(fg.official_leaf_der()).extensions)))

# 5) desktop 模板校验
tpl = fg.DESKTOP_TEMPLATE
issues = fg.validate_desktop(tpl)
print("desktop issues:", issues)
ok.append(("默认模板可校验通过", all("缺少" not in i for i in issues)))
bad = tpl.replace("Exec=MCleaner", "Exec=")
ok.append(("空 Exec 会被报出", any("Exec" in i for i in fg.validate_desktop(bad))))
ok.append(("缺段头会被报出",
           any("段头" in i for i in fg.validate_desktop(tpl.split("\n", 1)[1]))))
fields = {k: v for _, k, v in fg.parse_desktop_all(tpl)}
ok.append(("字段回写保序", fg.desktop_build(fields).split("\n")[1].startswith("BigIcon")))

print()
for n, v in ok:
    print(("  [OK]   " if v else "  [FAIL] ") + n)
print("总计 %d，失败 %d" % (len(ok), sum(1 for _, v in ok if not v)))
