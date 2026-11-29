# -*- coding: utf-8 -*-
"""从设备 FTP 只读拉取 /usr/SYSqtapp/am 下文件，供本地分析。"""
import ftplib, os, sys

HOST, USER, PWD = "192.168.16.2", "root", ""
LOCAL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "am_dump")
FILES = ["SysMenuTree", "SysMime", "SysRegistry", "am", "idlefetchdb", "statmemprog"]
os.makedirs(LOCAL, exist_ok=True)

ftp = ftplib.FTP(encoding="gbk")
ftp.connect(HOST, 21, timeout=20)
print("banner:", ftp.getwelcome())
ftp.login(USER, PWD)
print("cwd root:", ftp.pwd())
for base in ("/usr/SYSqtapp/am", "/usr/SYSqtapp/am/", "."):
    try:
        ftp.cwd(base)
        print("cwd ok:", base, ftp.pwd())
        break
    except Exception as e:
        print("cwd fail", base, e)
else:
    sys.exit("找不到目录")

for name in FILES:
    lp = os.path.join(LOCAL, name)
    try:
        with open(lp, "wb") as f:
            ftp.retrbinary("RETR " + name, f.write)
        print("%-14s %8d B" % (name, os.path.getsize(lp)))
    except Exception as e:
        print("FAIL", name, e)
ftp.quit()
