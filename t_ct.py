import sys, base64
sys.path.insert(0,".")
import E6CertChainForge as G
a=G.App(); a.update()
ct="Wm6nnZ9LKUuLtCYe855s/3/A3X5C3s8B3an0c/CI3z3cTi10z9wQA8iJt7OufCSTXoiSdebvKO9+MeAfagV7J99EDbzjgv9BQwg7PJXcUuK9Ihh7UPZ9ADjmtI6o8e+iTk65NzrKo7z8dMZ42nwE5bwDRiIGhbu5ga2pVbb2whN2C9bmtpsew8MQGlN2yLuP7mpyUiIK0IJ2DV8gnnIDRrPwSeAYqIR6p99ajNhsr5dfChG9rcxjUpRXBBPsO2o/E78r1MiboASDKhe77q4YV1JR5z2QwBtWYxrhB9g76bqmp/TrTJYgmUK2hQ6QCPzc8Z9bVcqZpJgtfxhShU6pug=="
a.cipher_t_cipher.insert("1.0", ct)
a._cipher_use_official(a.cipher_t_cert)
a._cipher_parse()
print(a.txt_cipher.get("1.0","end"))
a.destroy()