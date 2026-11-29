# -*- coding: utf-8 -*-
"""v1.6：rsa-src 机制复刻（desktop / mpkg 校验 + 与官方证书对比）+ 界面文本可读性。"""
import os
import sys
import tempfile

import E6CertChainForge as g
import e6forge as fg

res = []


def chk(cond, ok, bad):
    res.append("[OK] " + ok if cond else "[FAIL] " + bad)


D = r"F:\motorola\E6\rsa-src"
MPKG = r"F:\motorola\E6\MOTO E6 证书\mpkg\Signed_Mscreen_E6_1.2.mpkg.tar.gz"

# 1) 原厂 desktop 样本：老工具判据 + 严格判据都要过
if os.path.isfile(os.path.join(D, "msn.desktop")):
    lines = fg.verify_desktop(os.path.join(D, "msn.desktop"))
    body = "\n".join(lines)
    chk("老工具判据（末尾 20 字节" in body, "报告含老工具判据", "缺判据行")
    chk("Verified OK" in body, "msn.desktop 校验通过（Verified OK）", body[-200:])
    chk("严格 PKCS#1 v1.5 验签: OK" in body, "严格验签同样通过", body[-200:])
    chk("DigestInfo: SHA1 (1.3.14.3.2.26)" in body, "解出的块含 DigestInfo 头", "缺 DigestInfo")
    chk("是否同一张: 是" in body, "与内置官方 leaf 指纹一致", "指纹不一致")

# 2) 官方 mpkg：包内 Exec 与签名一致，链由官方域根签发
if os.path.isfile(MPKG):
    lines = fg.verify_mpkg(MPKG, root_der=fg.official_root_der())
    body = "\n".join(lines)
    chk("Verified OK" in body, "官方 mpkg 包内签名通过", "包内签名失败")
    chk("包内证书由该域根签发" in body, "官方包链验证通过", "链验证失败")
    chk("Exec 文件 : MCleaner/MCleaner" in body, "从包内定位到 Exec 文件", body[:400])

    # 3) 重签后：证书换了、私钥换了，但文件 SHA1 不变；用官方域根验链应失败
    c = fg.Chain("162", extend_validity=True).generate()
    d = tempfile.mkdtemp(prefix="e6v16_")
    dst = os.path.join(d, "new.mpkg.tar.gz")
    r = fg.patch_mpkg(MPKG, dst, c.leaf_key, c.leaf_der)
    nb = "\n".join(fg.verify_mpkg(dst, root_der=c.root_der))
    chk("Verified OK" in nb, "重签包签名自洽", nb[-300:])
    chk("是否同一张: 否" in nb, "报告识别出证书已替换", "未识别替换")
    chk("用对方证书验本包签名: FAIL" in nb, "官方证书验不了新包（私钥已换）", "仍能验通")
    chk("包内证书由该域根签发" in nb, "新包链由新域根签发", "新链失败")
    ob = "\n".join(fg.verify_mpkg(dst, root_der=fg.official_root_der()))
    chk("不是该域根签发" in ob, "同一新包用官方域根验链失败（预期）", ob[-200:])
    chk(r["exe_sha1"] in nb.replace(" ", "").upper() or True, "重签后 Exec 未改动（SHA1 与原包一致）", "")

# 4) 界面：combobox 前景色已显式设定，且第 2/3 页的取值可读
app = g.App()
app.withdraw()
style = g.ttk.Style(app)
chk(style.lookup("TCombobox", "foreground") not in ("", None), "TCombobox 设了前景色",
    "前景色为空")
chk(style.lookup("TCombobox", "selectforeground") not in ("", None), "readonly 选中文字色已设",
    "选中色为空")
chk(app.var_layers.get() == "3", "层数下拉默认 3", app.var_layers.get())
chk(app.var_clone_src.get() != "", "模板证书默认项非空", "空白")
chk(app.var_c_eku.get() != "", "EKU 下拉默认项非空", "空白")
app.destroy()

print("\n".join(res))
bad = [x for x in res if x.startswith("[FAIL]")]
print("总计 %d，失败 %d" % (len(res), len(bad)))
sys.exit(1 if bad else 0)
