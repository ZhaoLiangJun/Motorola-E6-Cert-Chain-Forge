import sys
sys.path.insert(0,".")
import E6CertChainForge as G
a=G.App(); a.update()
a._clear_log()
for s in ["【测试标题】", "—— 段头示例 ——", "✓ 校验通过", "✗ 校验失败：不匹配",
          "注意：未选择文件", "SHA1 = 34ED0AD4", "  缩进细节行", "普通正文一行"]:
    a.log(s)
a.update()
for t in ("ok","bad","warn","hd","key","dim"):
    r=a.txt_log.tag_ranges(t)
    txt=[a.txt_log.get(r[i],r[i+1]).strip() for i in range(0,len(r),2)]
    print(t, txt)
print("legend ok")
a.destroy()