# -*- coding: utf-8 -*-
"""真样本校验：msn.desktop 单独 + 官方 mpkg 包内 + 重签后再验。"""
import os, sys, tempfile
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
import e6forge as fg

out = []
D = r"F:\motorola\E6\rsa-src"
lines = fg.verify_desktop(os.path.join(D, "msn.desktop"))
out += ["### msn.desktop（原厂样本）"] + lines

mpkg = r"F:\motorola\E6\MOTO E6 证书\mpkg\Signed_Mscreen_E6_1.2.mpkg.tar.gz"
out += ["", "### 官方 mpkg"] + fg.verify_mpkg(mpkg, root_der=fg.official_root_der())

# 用新链重签官方包，再验一次，并指定新域根
c = fg.Chain("162", extend_validity=True).generate()
d = tempfile.mkdtemp(prefix="e6cmp_")
dst = os.path.join(d, "signed_new.mpkg.tar.gz")
r = fg.patch_mpkg(mpkg, dst, c.leaf_key, c.leaf_der)
out += ["", "### 用新证书重签后"] + fg.verify_mpkg(dst, root_der=c.root_der)
out += ["", "### 新包再用官方域根验链（应为失败）"] + [l for l in fg.verify_mpkg(dst, root_der=fg.official_root_der()) if "链结论" in l]

open(r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat\verify_report.txt", "w", encoding="utf-8").write("\n".join(out))
print("ok", len(out))
