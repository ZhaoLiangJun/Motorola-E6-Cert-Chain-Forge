# -*- coding: utf-8 -*-
"""两条目成对重制：Exec 一变，证书条目与签名条目都得换，且新内容必须验通。"""
import io
import os
import sys
import tarfile
import tempfile

sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
import e6forge as fg

res = []


def chk(cond, ok, bad):
    res.append("[OK] " + ok if cond else "[FAIL] " + bad)


c = fg.Chain("162", extend_validity=True).generate()
d = tempfile.mkdtemp(prefix="e6pair_")
exe1 = os.path.join(d, "app")          # 假可执行文件 1
exe2 = os.path.join(d, "app2")         # 内容不同 2
open(exe1, "wb").write(b"\x7fELF" + b"A" * 5000)
open(exe2, "wb").write(b"\x7fELF" + b"B" * 5000)

dst = os.path.join(d, "app.desktop")
open(dst, "w", encoding="utf-8").write(
    "[Desktop Entry]\nType = 2\nName = Test\nExec = app\n")

# 1) 首次制作：两条目写入
r = fg.write_desktop_file(open(dst, encoding="utf-8").read(), dst, c.leaf_key, c.leaf_der, exe1)
chk(not r["entries"]["after"]["stale"], "首次制作后两条目有效", r["entries"]["after"])
chk(r["entries"]["after"]["cert_sha1"] != "", "证书条目已写入", "证书条目缺失")
print("[1] 首次：证书 %s 签名 %d B" % (r["entries"]["after"]["cert_sha1"][:16], r["sig_len"]))

# 2) 换一个内容不同的可执行文件：两条目必须同时被判失效
text = open(dst, encoding="utf-8").read()
st = fg.entries_status(text, open(exe2, "rb").read())
chk(st["stale"] and st["sig_ok"] is False, "Exec 变更 → 两条目判失效", st)

# 3) 重制：证书与签名都写新值，且签名验通
e = fg.make_entries(c.leaf_der, c.leaf_key, open(exe2, "rb").read())
new_text = fg.patch_desktop(text, e["cert_b64"], e["sig_b64"])
after = fg.entries_status(new_text, open(exe2, "rb").read())
chk(not after["stale"], "重制后验通新 Exec", after["reason"])
chk(after["file_sha1"] == st["file_sha1"], "重制后签名覆盖的是新文件", "SHA1 不一致")
chk(new_text.count("EzXApp-Certificate-1-1") == 1 and new_text.count("EzXApp-Exec-RSA-SHA1") == 1,
    "两条各出现且仅出现一次（未重复插入）", "键重复")
chk(st["cert_sha1"] == after["cert_sha1"], "证书内容未变（同一 leaf）", "证书被误改")
print("[3] 重制后：签名 %d B，Exec SHA1 %s" % (e["sig_len"], after["file_sha1"][:16]))

# 4) 空文件必须被拒绝（曾经会「签空文件」而悄悄产出坏包）
empty = os.path.join(d, "empty")
open(empty, "wb").close()
try:
    fg.write_desktop_file(text, os.path.join(d, "x.desktop"), c.leaf_key, c.leaf_der, empty)
    chk(False, "空可执行文件应被拒绝", "没有报错")
except ValueError:
    chk(True, "空可执行文件被拒绝（不会签出空哈希）", "")

# 5) mpkg：包内 Exec 被替换后再重签，两条目一起换且验通
MPKG = r"F:\motorola\E6\MOTO E6 证书\mpkg\Signed_Mscreen_E6_1.2.mpkg.tar.gz"
if os.path.isfile(MPKG):
    # 造一个“Exec 已变”的包：给成员里的可执行文件尾部追加一字节（保留成员类型）
    src2 = os.path.join(d, "changed.mpkg.tar.gz")
    with tarfile.open(MPKG, "r:gz") as tf, tarfile.open(src2, "w:gz") as out:
        for m in tf.getmembers():
            if not m.isfile():
                out.addfile(m)
                continue
            data = tf.extractfile(m).read()
            if m.name.endswith("/MCleaner"):
                data = data + b"\x00"
            mi = tarfile.TarInfo(m.name)
            mi.size = len(data)
            mi.mode, mi.mtime, mi.uid, mi.gid = m.mode, m.mtime, m.uid, m.gid
            out.addfile(mi, io.BytesIO(data))
    old = "\n".join(fg.verify_mpkg(src2, root_der=fg.official_root_der()))
    chk("已失效" in old and "Verification Failure" in old, "改动 Exec 后旧签名被判失效、两条目标记失效",
        old[-200:])
    new_pkg = os.path.join(d, "re.mpkg.tar.gz")
    rp = fg.patch_mpkg(src2, new_pkg, c.leaf_key, c.leaf_der)
    chk(rp["entries"]["before"]["stale"] is True, "重签时检测到旧签名已失效", rp["entries"]["before"]["reason"])
    chk(not rp["entries"]["after"]["stale"], "重签后两条目一起有效", rp["entries"]["after"])
    nb = "\n".join(fg.verify_mpkg(new_pkg, root_der=c.root_der))
    chk("Verified OK" in nb, "重签包老工具判据 Verified OK", nb[-200:])
    chk("两条目    : 有效" in nb, "重签包两条目有效", nb[-200:])
    chk("链结论    : 包内证书由该域根签发" in nb, "重签包链验证通过", nb[-200:])
    chk(rp["entries"]["after"]["cert_sha1"] != "E86C3B52F9E662E8E4B59888D6AC5BBD5B872FF1",
        "证书条目已换成新 leaf", "仍是官方证书")

print("\n".join(res))
bad = [x for x in res if x.startswith("[FAIL]")]
print("总计 %d，失败 %d" % (len(res), len(bad)))
sys.exit(1 if bad else 0)
