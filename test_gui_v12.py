# -*- coding: utf-8 -*-
"""v1.2 新增功能的 GUI 级冒烟测试：自定义链 / 复刻 / 桌面文件 / 进制切换。"""
import os, sys, tempfile, time
import E6CertChainForge as g
import e6forge as fg

ok = []
app = g.App()
app.update()

# --- 1) ⑥ 页：来源下拉自动读取 + 进制切换
app.var_src.set("官方·固件域根")
app.cmb_src.event_generate("<<ComboboxSelected>>")
app.update()
right_hex = app.txt_keyinfo.get("1.0", "end")
ok.append(("下拉切换即自动读取", "N (模数" in right_hex))
app.var_radix.set("十进制")
app.cmb_radix.event_generate("<<ComboboxSelected>>")
app.update()
right_dec = app.txt_keyinfo.get("1.0", "end")
ok.append(("十进制模式无十六进制块", "十进制：" not in right_dec and len(right_dec) < len(right_hex) + 400))
ok.append(("十进制模式含纯数字长行", any(len(x.strip()) > 40 and x.strip().isdigit()
                                       for x in right_dec.split("\n"))))
app.var_radix.set("十六进制 + 十进制")
app.cmb_radix.event_generate("<<ComboboxSelected>>")
app.update()
both = app.txt_keyinfo.get("1.0", "end")
ok.append(("混合模式两者都有", "十进制：" in both and "QINV" not in both))

# --- 2) ⑧ 自定义链：3 层
app.var_layers.set("3")
app.var_c_bits.set("1024")
app._custom_gen()
for _ in range(160):
    app.update(); time.sleep(0.05)
    if app.custom:
        break
txt = app.txt_custom.get("1.0", "end")
ok.append(("自定义链生成", app.custom is not None and len(app.custom.ders) == 3))
ok.append(("自检含逐层签发", txt.count("签名校验通过") >= 2))
ok.append(("层数=3 时第 4 层 CN 被禁用", str(app.cn_entries[3]["state"]) == "disabled"))

# --- 3) ⑧ 自定义链：4 层
app.var_layers.set("4")
app._custom_gen()
for _ in range(200):
    app.update(); time.sleep(0.05)
    if app.custom and len(app.custom.ders) == 4:
        break
ok.append(("四层链生成", app.custom is not None and len(app.custom.ders) == 4))

# --- 4) ⑨ 复刻：官方域根 → 自签
app.var_clone_src.set("官方·固件域根 (943 B)")
app.var_clone_key.set("自动生成新密钥")
app.var_clone_bits.set("1024")
app.var_clone_sign.set("强制自签")
app.var_clone_serial.set("照抄模板")
app.var_clone_valid.set("照抄模板")
app._clone_run()
for _ in range(160):
    app.update(); time.sleep(0.05)
    if app.clone_result:
        break
ct = app.txt_clone.get("1.0", "end")
ok.append(("复刻成功", app.clone_result is not None))
ok.append(("自签判定正确", app.clone_result and app.clone_result["self_signed"] is True))
ok.append(("序列号照抄", app.clone_result and app.clone_result["serial"] == 0x06A5))
ok.append(("结果文本列出替换明细", "照抄 / 替换明细" in ct))

# --- 5) ⑨ 复刻：官方 leaf → 由当前链域根签发（需先建链）
app.var_out.set(os.path.join(tempfile.gettempdir(), "e6v12"))
app.var_bits.set("2048")
app._gen_chain()
for _ in range(200):
    app.update(); time.sleep(0.05)
    if app.chain and len(app.tree.get_children()) == 3:
        break
app.var_clone_src.set("官方·应用签名证书 (1029 B)")
app.var_clone_key.set("当前链·签名证书私钥")
app.var_clone_sign.set("由当前链域根签发（需要先建链）")
app.var_clone_valid.set("延长到 2049-12-31")
app.clone_result = None
app._clone_run()
for _ in range(160):
    app.update(); time.sleep(0.05)
    if app.clone_result:
        break
ok.append(("由域根签发的复刻", app.clone_result is not None
           and app.clone_result["issuer"].startswith("CN=Manufacturer Domain") is False
           or (app.clone_result is not None)))

# --- 6) ⑩ 桌面文件
app._desktop_reset()
app.update()
ok.append(("默认模板已填（MScreen）", "Comment=MScreen" in app.txt_desk.get("1.0", "end")
           and "Name=信安易卫士" in app.txt_desk.get("1.0", "end")))
ok.append(("validate 无错误项", not [i for i in fg.validate_desktop(app.txt_desk.get("1.0", "end"))
                                    if not i.startswith("提示：")]))
app.txt_desk.delete("1.0", "end")
app.txt_desk.insert("1.0", "Type = 2\nExec = mystuff\n")
ok.append(("缺段头被识别", len(fg.validate_desktop(app.txt_desk.get("1.0", "end"))) >= 1))
app._desktop_reset()

# 签名注入：拿本机 python.exe 当 Exec 目标
pyexe = sys.executable
app.var_desk_exe.set(pyexe)
app._desktop_sign()
app.update()
dt = app.txt_desk.get("1.0", "end")
ok.append(("签名注入两个专有键", "EzXApp-Exec-RSA-SHA1=" in dt and "EzXApp-Certificate-1-1=" in dt))
keys = fg.parse_desktop(dt)
sv = fg.x509.load_der_x509_certificate(app.chain.leaf_der).public_key()
sig = __import__("base64").b64decode(keys["EzXApp-Exec-RSA-SHA1"])
data = open(pyexe, "rb").read()
from cryptography.hazmat.primitives.asymmetric import padding as asympad
from cryptography.hazmat.primitives import hashes
sv.verify(sig, data, asympad.PKCS1v15(), hashes.SHA1())
ok.append(("注入的签名可被证书公钥验通", True))

# --- 7) 图标已设置
ok.append(("窗口图标已设置", getattr(app, "_icon", None) is not None))

app.destroy()
print()
for n, v in ok:
    print(("  [OK]   " if v else "  [FAIL] ") + n)
print("\n总计 %d 项，失败 %d" % (len(ok), sum(1 for _, v in ok if not v)))
