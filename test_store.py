# -*- coding: utf-8 -*-
"""链备份仓库 + 启动自动加载。"""
import os, tempfile, time
import e6forge as fg

res = []


def chk(cond, ok, bad=""):
    res.append("[OK] " + ok if cond else "[FAIL] " + (bad or ok))


store = tempfile.mkdtemp(prefix="e6store_")
fg.CHAIN_STORE = store           # GUI 里按调用时读取，先改掉

c = fg.Chain("162", extend_validity=True).generate()
meta = fg.save_chain(c)
chk(os.path.isfile(os.path.join(meta["dir"], "meta.json")), "save_chain 落盘 meta.json")
chk(meta["leaf_sha1"] == fg.cert_brief(c.leaf_der)["sha1"], "meta 记录 leaf 指纹")
chk(meta["name"].startswith("162-"), "目录名带域号：%s" % meta["name"])

lst = fg.list_chains()
chk(len(lst) == 1 and lst[0]["dir"] == meta["dir"], "list_chains 只列出这一条")

c2 = fg.load_chain(meta["dir"])
chk(c2.leaf_der == c.leaf_der and c2.root_der == c.root_der, "load_chain 证书字节一致")
chk(c2.leaf_key.private_numbers() == c.leaf_key.private_numbers(), "load_chain 私钥一致")
chk("验签通过" in c2.verify_structure()[0], "还原后可继续验签")

p = fg.chain_paths(c2)
chk(os.path.isfile(p["Signing_Key_162-1-1"]["key"]), "chain_paths 指向仓库私钥文件")
chk(p["Signing_Key_162-1-1"]["pem"].endswith(".cer"), "chain_paths 指向 PEM 证书")
chk("desktop_keys" in p and p["desktop_keys"]["EzXApp-Certificate-1-1"], "chain_paths 带 desktop 证书键")

chk(fg.find_chain("162", 2048, 0x06A5, True, False) is not None, "find_chain 命中同参数")
chk(fg.find_chain("162", 1024, 0x06A5, True, False) is None, "find_chain 不同位数不命中")
chk(fg.find_chain("162", 2048, 0x06A4, True, False) is None, "find_chain 不同序列号不命中")

m2 = fg.save_chain(c2)
chk(m2["dir"] == meta["dir"], "同一条链重复备份落在同一目录（不堆积）")

# 输出目录复用
outd = tempfile.mkdtemp(prefix="e6out_")
c.dump(outd)
c3 = fg.chain_from_dir(outd, "162")
chk(c3.leaf_der == c.leaf_der, "chain_from_dir 还原同一张 leaf")
chk(c3.bits == 2048 and c3.root_serial == 0x06A5, "chain_from_dir 还原位数与序列号")

# ---------------- GUI：启动自动加载 / 点击不再重生成 ----------------
import E6CertChainForge as g
g.CFG_PATH = os.path.join(tempfile.mkdtemp(prefix="e6cfg_"), "cfg.json")   # 隔离配置，别踩真实 last_chain
app = g.App()
app.update()
chk(app.chain is not None and app.chain.leaf_der == c.leaf_der, "启动即加载已存在的链")
chk(len(app.tree.get_children()) == 3, "表格按加载结果填了三张证书")
chk(os.path.isfile(app.var_leaf.get()), "④ 页证书路径已指向备份里的 leaf")
chk(app.var_dom.get() == "162" and app.var_bits.get() == "2048", "参数按备份回填")
chk(app.var_store_pick.get() != "", "备份下拉已列出这条链")

leaf_before = app.chain.leaf_der
app.var_serial.set("06A5")
app._gen_chain()                       # 勾着“已有就加载”→不该重算
for _ in range(60):
    app.update(); time.sleep(0.05)
chk(app.chain.leaf_der == leaf_before, "点生成链复用了已有链（证书未变）")

app.var_reuse.set(False)               # 取消勾选 → 重新生成
app._gen_chain()
for _ in range(240):
    app.update(); time.sleep(0.05)
    if app.chain is not None and app.chain.leaf_der != leaf_before:
        break
chk(app.chain.leaf_der != leaf_before, "取消勾选后确实重新生成")
chk(len(fg.list_chains()) == 2, "新链也自动进备份（%d 条）" % len(fg.list_chains()))

app.destroy()

print("\n".join(res))
bad = [x for x in res if x.startswith("[FAIL]")]
print("总计 %d，失败 %d" % (len(res), len(bad)))
