# -*- coding: utf-8 -*-
"""v2.5 核心回归：外部链导入、链仓库管理、批量重签进度与取消。"""
import os, sys, tempfile, shutil
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e6forge as fg

fails = []
def chk(name, cond, extra=""):
    print(("[ OK ] " if cond else "[FAIL] ") + name + ("" if not extra else "  -> " + str(extra)[:180]))
    if not cond:
        fails.append(name)

td = tempfile.mkdtemp(prefix="e6v25c_")
ch = fg.Chain("162", bits=2048).generate()

# ---------- 准备 PEM 文件
lp = os.path.join(td, "leaf.cer"); kp = os.path.join(td, "leaf.key"); rp = os.path.join(td, "root.cer")
open(lp, "wb").write(fg.x509.load_der_x509_certificate(ch.leaf_der).public_bytes(fg.serialization.Encoding.PEM))
open(kp, "wb").write(ch.leaf_key.private_bytes(fg.serialization.Encoding.PEM,
                                               fg.serialization.PrivateFormat.PKCS8,
                                               fg.serialization.NoEncryption()))
open(rp, "wb").write(fg.x509.load_der_x509_certificate(ch.root_der).public_bytes(fg.serialization.Encoding.PEM))

store = os.path.join(td, "store")
m = fg.import_chain(lp, kp, rp, store=store, note="测试导入")
chk("导入成功", m["kind"] == "imported" and os.path.isdir(m["dir"]), m["name"])
ch2 = fg.load_chain(m["dir"])
chk("导入链 leaf 一致", ch2.leaf_der == ch.leaf_der)
chk("导入链带域根", ch2.root_der == ch.root_der)
chk("导入链无 HAB", ch2.hab_der is None and ch2.hab_key is None)
chk("导入链结构自检有结论", any("确由该域根签发" in x and "是" in x for x in ch2.verify_structure()))

paths = fg.chain_paths(ch2)
chk("chain_paths 不含 HAB", not any("HAB_CA" in k for k in paths))
chk("chain_paths 含域根", "DOMAIN_162-1" in paths)
chk("chain_paths 有策略条目", "DOMAIN.162-1" in paths["policy_entry"])

# 私钥不配对要拒绝
other = fg.Chain("162", bits=2048).generate()
op = os.path.join(td, "other.key")
open(op, "wb").write(other.leaf_key.private_bytes(fg.serialization.Encoding.PEM,
                                                 fg.serialization.PrivateFormat.PKCS8,
                                                 fg.serialization.NoEncryption()))
try:
    fg.import_chain(lp, op, rp, store=os.path.join(td, "store2"))
    mismatch = "没有拒绝"
except ValueError as e:
    mismatch = "拒绝"
chk("私钥与证书不配对会拒绝", mismatch == "拒绝", mismatch)

# 只给证书
m3 = fg.import_chain(lp, kp, None, store=store)
c3 = fg.load_chain(m3["dir"])
chk("仅证书导入可用", c3.root_der is None and c3.leaf_key is not None)
chk("仅证书 chain_paths 无策略条目", fg.chain_paths(c3)["policy_entry"] == "")

# ---------- 管理
fg.set_chain_note(m["dir"], "给 MScreen 用")
lst = [x for x in fg.list_chains(store) if x["dir"] == m["dir"]][0]
chk("备注已写入", lst.get("note") == "给 MScreen 用", lst.get("note"))

nd = fg.rename_chain_dir(m["dir"], "MScreen-A")
chk("改名成功", os.path.basename(nd) == "MScreen-A" and os.path.isdir(nd))
chk("改名后 meta.name 同步", fg.list_chains(store)[0]["name"] == "MScreen-A")

tr = fg.delete_chain_dir(nd)
chk("删除是移入回收", os.path.isdir(tr) and "_trash" in tr)
chk("回收后列表不再出现", all(x["dir"] != nd for x in fg.list_chains(store)))

chk("chain_label 可读", "DOMAIN.162-1" in fg.chain_label(lst) and "位" in fg.chain_label(lst),
    fg.chain_label(lst))
chk("域号可从证书猜出", fg._guess_dom_from_cert(fg.official_leaf_der()) == "162",
    fg._guess_dom_from_cert(fg.official_leaf_der()))

# ---------- 批量重签：进度与取消
d = os.path.join(td, "pkg", "App")
os.makedirs(d)
for nm, payload in (("A", b"\x7fELF" + b"A" * 300), ("B", b"\x7fELF" + b"B" * 300)):
    ent = fg.make_entries(ch.leaf_der, ch.leaf_key, payload)
    txt = fg.patch_desktop(fg.desktop_build({"Name": nm, "Exec": nm}), ent["cert_b64"], ent["sig_b64"])
    open(os.path.join(d, nm + ".desktop"), "w", encoding="utf-8").write(txt)
    open(os.path.join(d, nm), "wb").write(payload)

src = os.path.join(td, "in.mpkg")
fg.build_mpkg(os.path.join(td, "pkg"), src, ch.leaf_key, ch.leaf_der)

seen = []
out = os.path.join(td, "out.mpkg")
r = fg.patch_mpkg_multi(src, out, ch.leaf_key, ch.leaf_der, only_signed=True,
                        progress=lambda i, n, nm: seen.append((i, n, nm)), cancel=lambda: False)
chk("进度回调逐项触发", len(seen) == r["signed"] and seen[-1][1] == len(seen), seen)
chk("多包重签产出", os.path.isfile(out) and r["signed"] == 2, r["signed"])

cancel_out = os.path.join(td, "cancel.mpkg")
raised = None
try:
    fg.patch_mpkg_multi(src, cancel_out, ch.leaf_key, ch.leaf_der, only_signed=True,
                        cancel=lambda: True)
except fg.Canceled as e:
    raised = str(e)
chk("取消会抛 Canceled", raised is not None, raised)
chk("取消后不产出新包", not os.path.exists(cancel_out))

shutil.rmtree(td, ignore_errors=True)
print("\n总计 24 项，失败 %d" % len(fails))
sys.exit(1 if fails else 0)
