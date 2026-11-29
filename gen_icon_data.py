# -*- coding: utf-8 -*-
import base64

b = base64.b64encode(open("icon_64.png", "rb").read()).decode()
with open("icon_data.py", "w", encoding="utf-8") as f:
    f.write("# -*- coding: utf-8 -*-\n")
    f.write("# 64x64 PNG base64（与 app.ico 同源），供 tkinter 窗口图标使用\n")
    f.write('ICON_B64 = "%s"\n' % b)
print("icon_data.py ok, b64 len", len(b))
