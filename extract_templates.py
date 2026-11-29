# -*- coding: utf-8 -*-
import base64, binascii
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

ROOT = r"F:\motorola\E6\MOTO E6 证书\.policy\_certmgt_domain_DOMAIN.162-1.cer"
LEAF = r"F:\motorola\E6\MOTO E6 证书\mpkg\Signed_Mscreen_E6_1.2_EzXApp-Certificate-1-1.cer"

def der_of(path):
    raw = open(path, "rb").read()
    if b"-----BEGIN" in raw:
        return x509.load_pem_x509_certificate(raw).public_bytes(serialization.Encoding.DER)
    return raw

def dump(tag, der):
    c = x509.load_der_x509_certificate(der)
    print("=== %s ===" % tag)
    print("DER bytes: %d" % len(der))
    print("serial    : %X" % c.serial_number)
    print("subject   : %s" % c.subject.rfc4514_string())
    print("issuer    : %s" % c.issuer.rfc4514_string())
    print("valid    : %s -> %s" % (c.not_valid_before_utc, c.not_valid_after_utc))
    print("sig algo  : %s / %s" % (c.signature_algorithm_oid.dotted_string, c.signature_hash_algorithm))
    print("pubkey    : %s %d bits" % (type(c.public_key()).__name__, c.public_key().key_size))
    for i, e in enumerate(c.extensions, 1):
        v = e.value
        desc = type(v).__name__
        if isinstance(v, x509.UnrecognizedExtension):
            desc = "UNRECOGNIZED der=%s" % binascii.hexlify(v.value).decode()
        print("  ext%d %-34s critical=%s  %s" % (i, e.oid.dotted_string, e.critical, desc))
    print("BASE64:")
    print(base64.b64encode(der).decode())
    print()

dump("ROOT 162-1", der_of(ROOT))
dump("LEAF 162-1-1", der_of(LEAF))

