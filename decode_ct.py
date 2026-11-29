import base64, sys
sys.path.insert(0, ".")
import e6forge as fg

b64 = open("_ct.txt", encoding="utf-8").read().strip()
sig = base64.b64decode(b64)
print("chars", len(b64), "bytes", len(sig))
leaf = fg.official_leaf_der()
info = fg.cert_brief(leaf)
print("cert:", info["subject"])
print("bits", info["pub"].key_size)
block = fg.rsa_public_block(info["pub"], sig)
print("block len", len(block))
print("head", block[:4].hex(" ").upper())
di = block.find(fg.DIGESTINFO_SHA1)
print("digestinfo at", di)
print("digestinfo hdr", block[di:di + 15].hex(" ").upper())
h = block[-20:]
print("embedded sha1", h.hex().upper())
ff = block[2:].find(b"\x00")
print("FF count", ff, "zero at", 2 + ff)
print("EM start", block[:40].hex(" ").upper())
print("EM end", block[-32:].hex(" ").upper())
