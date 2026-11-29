# -*- coding: utf-8 -*-
"""GUI 功能冒烟：不走 mainloop，直接驱动各页签的关键动作并断言输出。"""
import os, tempfile, time, base64
import E6CertChainForge as g
import e6forge as fg


def base64_len_ok(b64, expect_der):
    try:
        return base64.b64decode(b64) == expect_der
    except Exception:
        return False


app = g.App()
app.update()

# 1) 官方样板渲染（两个）
ok = []
app.var_off.set("root"); app._show_official(); app.update()
t_root = app.txt_off.get("1.0", "end")
app.var_off.set("leaf"); app._show_official(); app.update()
t_leaf = app.txt_off.get("1.0", "end")
ok.append(("官方域根详情含 N/扩展", "N (模数)" in t_root and "BasicConstraints" in t_root))
ok.append(("官方签名证书详情含 codeSigning", "codeSigning" in t_leaf and "N (模数)" in t_leaf))

# 2) 密钥详情：官方证书 → 只有 N/E
app.var_src.set("官方·固件域根"); app._show_key(); app.update()
certinfo = app.txt_certinfo.get("1.0", "end")
keyinfo = app.txt_keyinfo.get("1.0", "end")
ok.append(("官方根左栏是证书字段", "Subject" in certinfo and "DER (Base64" in certinfo))
ok.append(("官方根右栏只有公钥", "N (模数" in keyinfo and "P (素数" not in keyinfo))

# 3) 生成链（走 worker + 队列）
outdir = os.path.join(tempfile.gettempdir(), "e6gui_smoke")
app.var_out.set(outdir)
app.var_bits.set("2048")
app._gen_chain()
for _ in range(240):
    app.update(); time.sleep(0.05)
    if len(app.tree.get_children()) == 3:
        break
ok.append(("生成链成功", app.chain is not None))
ok.append(("表格三行", len(app.tree.get_children()) == 3))
ok.append(("自检文本含链验签", "链验签通过" in app.txt_chain.get("1.0", "end")))

# 4) 对比表
app._refresh_compare(); app.update()
rows = app.tree_cmp.get_children()
bad = [r for r in rows if app.tree_cmp.item(r, "tags") and "bad" in app.tree_cmp.item(r, "tags")]
ok.append(("对比表有内容", len(rows) > 10))
ok.append(("对比表标出差异项", len(bad) >= 1))
print("   对比差异行:", [app.tree_cmp.item(r, "values")[:2] for r in bad])

# 5) 密钥详情：当前链私钥 → 必须有 P/Q/D
app.var_src.set("当前链·签名证书"); app._show_key(); app.update()
keyinfo = app.txt_keyinfo.get("1.0", "end")
ok.append(("私钥含 P", "P (素数" in keyinfo))
ok.append(("私钥含 Q", "Q (素数" in keyinfo))
ok.append(("私钥含 D", "D (私有指数" in keyinfo))
ok.append(("私钥含 DP/DQ/QINV", all(x in keyinfo for x in ("DP = D mod", "DQ = D mod", "QINV"))))
ok.append(("数学自检通过", "P×Q == N                : True" in keyinfo))

# 6) 策略：替换后保留 MotorolaE2E
src = open(r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG37\.policy\_certmgt_domain.txt",
           encoding="utf-8").read()
app.txt_policy.insert("1.0", src)
app._make_policy()
pol = app.txt_policy.get("1.0", "end")
blocks = fg.parse_policy(pol)
ok.append(("策略保留原域", [b["domain"] for b in blocks] == ["MotorolaE2E", "DOMAIN.162-1"]))
line162 = [b for b in blocks if b["domain"] == "DOMAIN.162-1"][0]
ok.append(("策略根已换为新根", base64_len_ok(line162["rootcert"], app.chain.root_der)))

# 7) 校验（用真实重签包）
mpkg = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output_demo", "Signed_Mscreen_E6_1.2_repacked.mpkg")
if os.path.isfile(mpkg):
    app.var_vmpkg.set(mpkg)
    app.var_vroot.set("")
    app._do_verify()
    for _ in range(120):
        app.update(); time.sleep(0.05)
        if "校验" in app.txt_verify.get("1.0", "end") and "签名验证" in app.txt_verify.get("1.0", "end"):
            break
    ok.append(("校验页出结果", "Verified OK" in app.txt_verify.get("1.0", "end")))

# 8) 帮助 / 关于 可打开
app._help(); app.update(); app._about(); app.update()
ok.append(("帮助与关于可打开", len(app.winfo_children()) > 5))

app.destroy()
print()
for name, val in ok:
    print(("  [OK]   " if val else "  [FAIL] ") + name)
print("\n总计 %d 项，失败 %d" % (len(ok), sum(1 for _, v in ok if not v)))
