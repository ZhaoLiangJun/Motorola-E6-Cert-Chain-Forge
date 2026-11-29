# -*- coding: utf-8 -*-
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import E6CertChainForge as G

t = G.dev_open("192.168.16.2", 23, "root", "")
t.login()
dst = "/ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt"
ro = "/usr/securesetup/.policy/_certmgt_domain.txt"
ensure = ("F=%s; D=${F%%/*}; mkdir -p $D; chmod 777 $D; [ -f $F ] || : > $F; "
          "chmod 777 $F; ls -ld $D; ls -l $F; echo ENSURE_OK") % dst
out = t.run_script(ensure + ("echo E6POLY_RO; cat %s; echo; echo E6POLY_RO_END") % ro)
print(repr(out[-900:]))
print("---- between ----")
print(repr(G.App._poly_between(out, "E6POLY_RO", "E6POLY_RO_END")))
t.close()
