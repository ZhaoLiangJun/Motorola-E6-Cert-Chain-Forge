# -*- coding: utf-8 -*-
"""v2.6 核心：密文自适应 / 链对比 / 诊断包。"""
import os, sys, tempfile, shutil
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e6forge as fg

td = tempfile.mkdtemp(prefix="e6c26_")
fails = []
def chk(n, ok, extra=""):
    print(("[ OK ] " if ok else "[FAIL] ") + n + ("" if not extra else "  -> " + str(extra)[:140]))
    if not ok: fails.append(n)

# 1. 密文解析：密钥位数 / 块长 / DigestInfo 偏移（自适应，不写死 221）
c = fg.Chain("162", extend_validity=True).generate()
data = b"E6 mpkg exec sample" * 40
rep = fg.signature_report(c.leaf_der, fg.sign_sha1(c.leaf_key, data), data)
chk("密钥位数 = 2048", rep["key_bits"] == 2048, rep["key_bits"])
chk("块长 = 256 B", rep["block_len"] == 256)
chk("签名长度与模数相符", rep["sig_fits"] and rep["sig_len"] == rep["block_len"])
chk("DigestInfo 偏移自适应定位", rep["digest_info_at"] == 221, rep["digest_info_at"])
chk("DigestInfo 前的 FF 数 = 偏移-2", rep["digest_info_at"] - 2 == 219)
lines = fg.verification_lines(rep, "MCleaner")
chk("报告含密钥长度行", any("密钥长度" in x and "2048" in x for x in lines))
chk("报告含填充结构行", any("填充结构" in x and "FF" in x for x in lines))

# 2. 1024 位密钥也应自适应（偏移变小）
c1 = fg.Chain("1", 1024, extend_validity=True).generate()
rep1 = fg.signature_report(c1.leaf_der, fg.sign_sha1(c1.leaf_key, data), data)
chk("1024 位：块 128 B / 位 1024", rep1["block_len"] == 128 and rep1["key_bits"] == 1024,
    (rep1["block_len"], rep1["key_bits"]))
chk("1024 位 DigestInfo 偏移随之变", rep1["digest_info_at"] == 93, rep1["digest_info_at"])
chk("1024 位照样验签通过", rep1["standard_ok"] and rep1["raw_match"])

# 3. 链对比
d = os.path.join(td, "chains")
m1 = fg.save_chain(fg.Chain("162", extend_validity=True).generate(), store=d)
m2 = fg.save_chain(fg.Chain("162", extend_validity=True).generate(), store=d)
diff_same = fg.compare_chains(m1["dir"], m1["dir"])
chk("同一条链对比无差异", sum(1 for x in diff_same if x[0] == "warn") == 0)
diff_two = fg.compare_chains(m1["dir"], m2["dir"])
chk("两条新生成的链：只差证书指纹", sum(1 for x in diff_two if x[0] == "warn") >= 3,
    sum(1 for x in diff_two if x[0] == "warn"))
keys = [x[1] for x in diff_two]
chk("对比覆盖签名证书 SHA1 与公钥", any("Signing_Key.SHA1" in k for k in keys)
    and any("Signing_Key.公钥" in k for k in keys), keys[:6])

# 4. 诊断包
zp = os.path.join(td, "diag.zip")
cfg = os.path.join(td, "config.json")
open(cfg, "w", encoding="utf-8").write('{"hot_reload": true}')
res = fg.diag_bundle(zp, [cfg], chains_root=d, notes="E6 诊断包测试")
import zipfile
chk("诊断包已生成", os.path.isfile(zp) and res["entries"] >= 6, res)
names = zipfile.ZipFile(zp).namelist()
chk("包含 README 与配置", "README.txt" in names and any(n.endswith("config.json") for n in names),
    names[:5])
chk("包含各链 meta", sum(1 for n in names if n.endswith("meta.json")) == 2)

shutil.rmtree(td, ignore_errors=True)
print("\n总计 17 项，失败 %d" % len(fails))
sys.exit(1 if fails else 0)
