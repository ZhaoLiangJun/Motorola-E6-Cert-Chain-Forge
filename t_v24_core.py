# -*- coding: utf-8 -*-
"""v2.4 核心库自测：build_mpkg / desktop_icon_report / sim_verdict。"""
import os, sys, tempfile, shutil, base64, zlib, struct

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e6forge as fg

fails = []
def chk(name, cond, extra=""):
    print(("[ OK ] " if cond else "[FAIL] ") + name + ("" if not extra else "  -> " + str(extra)))
    if not cond:
        fails.append(name)

def png(w, h, rgb=(40, 120, 190)):
    raw = b"".join(b"\x00" + bytes(rgb) * w for _ in range(h))
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))

td = tempfile.mkdtemp(prefix="e6v24_")
pkg = os.path.join(td, "src", "MScreen")
os.makedirs(pkg)
text = fg._default_desktop_template()
open(os.path.join(pkg, "MCleaner.desktop"), "w", encoding="utf-8").write(text)
exe = b"\x7fELF" + b"E6 fake exec payload " * 40
open(os.path.join(pkg, "MCleaner"), "wb").write(exe)
open(os.path.join(pkg, "s.png"), "wb").write(png(32, 32))
open(os.path.join(pkg, "b.png"), "wb").write(png(64, 64))

ch = fg.Chain("162", bits=2048).generate()
out = os.path.join(td, "MSCREEN_new.mpkg")
r = fg.build_mpkg(os.path.join(td, "src"), out, ch.leaf_key, ch.leaf_der)
chk("build_mpkg 出包", os.path.isfile(out) and r["out_size"] > 0, r.get("out_size"))
chk("成员数 >= 4", r["members"] >= 4, r["members"])
chk("desktop 名", r["desktop"].endswith("MCleaner.desktop"), r["desktop"])
chk("Exec 名", r["exe"].endswith("MCleaner"), r["exe"])
chk("签的是可执行文件 SHA1", r["exe_sha1"].lower() == __import__("hashlib").sha1(exe).hexdigest(), r["exe_sha1"])
chk("两条目长度 1372 / 344", r["cert_b64_len"] == 1372 and r["sig_b64_len"] == 344,
    (r["cert_b64_len"], r["sig_b64_len"]))
chk("条目状态新鲜", not r["entries"]["stale"], r["entries"])

datas = fg._mpkg_members(out)
chk("回读包内成员", len(datas) == r["members"], len(datas))
lines = fg.verify_mpkg(out, root_der=ch.root_der)
flat = "\n".join(lines)
chk("verify_mpkg 验签通过", "Verif" in flat or "一致" in flat, flat[:160].replace("\n", " "))

# 图标自检
fields = fg.parse_desktop_fields(datas[r["desktop"]].decode("utf-8"))
rep = fg.desktop_icon_report(fields, datas=datas)
lv = [x[0] for x in rep]
chk("图标三档都有结论", len(rep) == 3, rep)
chk("图标都能找到且合法（空 AniIcon 记 warn）", all(x[0] in ("ok", "warn") for x in rep) and not any(x[0] == "bad" for x in rep), rep)
bad_fields = dict(fields, Icon="nope.png")
rep2 = fg.desktop_icon_report(bad_fields, datas=datas)
chk("缺图标判 bad", rep2[0][0] == "bad", rep2[0])

# 设备判据复检
v = fg.sim_verdict(datas=datas, root_der=ch.root_der)
levels = [x[0] for x in v]
bad = [x for x in v if x[0] == "bad"]
chk("复检无 bad 项", not bad, bad)
chk("复检有结论行", any("结论" in x[1] for x in v), levels)
chk("复检报 SHA1 一致", any("内嵌 SHA1 与实算一致" in x[1] for x in v), "")

# 官方原包的反例：光有证书对不上密文的场景
dst = os.path.join(td, "broken.mpkg")
import tarfile, io
with tarfile.open(dst, "w:gz") as tf:
    for name, data in datas.items():
        data2 = data
        if name.endswith(".desktop"):
            data2 = data2.replace(b"EzXApp-Exec-RSA-SHA1=", b"EzXApp-Exec-RSA-SHA1=AAA")
        ti = tarfile.TarInfo(name)
        ti.size = len(data2)
        tf.addfile(ti, io.BytesIO(data2))
vb = fg.sim_verdict(path=dst, root_der=ch.root_der)
chk("坏密文被判 bad", any(x[0] == "bad" for x in vb), [x for x in vb if x[0] == "bad"])

shutil.rmtree(td, ignore_errors=True)
print("\n总计 %d 项，失败 %d" % (12, len(fails)))
if fails:
    print("失败项：", fails)
sys.exit(1 if fails else 0)
