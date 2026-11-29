# -*- coding: utf-8 -*-
"""Prototype: clone official 162-1/162-1-1 field structure with new keys."""
import base64, datetime, binascii
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT_B64 = base64.b64encode(__import__("cryptography").x509.load_pem_x509_certificate(open(r"F:\motorola\E6\MOTO E6 证书\.policy\_certmgt_domain_DOMAIN.162-1.cer","rb").read()).public_bytes(__import__("cryptography").hazmat.primitives.serialization.Encoding.DER)).decode()

def test_name_type():
    try:
        from cryptography.x509.name import _ASN1Type
        a = x509.NameAttribute(NameOID.COMMON_NAME, "x", _type=_ASN1Type.PrintableString)
        print("NameAttribute _type: OK ->", a._type)
    except Exception as e:
        print("NameAttribute _type: FAIL", type(e).__name__, e)

test_name_type()

tpl = x509.load_der_x509_certificate(base64.b64decode(ROOT_B64))
print("tpl name attrs:")
for rdn in tpl.subject.rdns:
    for at in rdn:
        print("   ", at.oid.dotted_string, repr(at.value), getattr(at, "_type", None))

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
hab = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ca_name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Motorola Inc"),
                     x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Motorola PKI"),
                     x509.NameAttribute(NameOID.COMMON_NAME, "HAB CA 162")])
root = (x509.CertificateBuilder()
        .subject_name(tpl.subject)
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(0x06A5)
        .not_valid_before(datetime.datetime(2005, 12, 14, 18, 18, 28))
        .not_valid_after(datetime.datetime(2020, 12, 14, 18, 18, 28))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("2.16.840.1.113730.1.1"), b"\x03\x02\x00\x81"), False)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                     crl_sign=True, encipher_only=False, decipher_only=False), True)
        .sign(hab, hashes.SHA1()))
print("root DER:", len(root.public_bytes(serialization.Encoding.DER), ), "sha1fp:", root.fingerprint(hashes.SHA1()).hex())

leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
leaf = (x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                                 x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Illinois"),
                                 x509.NameAttribute(NameOID.LOCALITY_NAME, "Libertyville"),
                                 x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Motorola Inc"),
                                 x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Mobile Devices"),
                                 x509.NameAttribute(NameOID.COMMON_NAME, "Manufacturer Signing Key 162-1-1")]))
        .issuer_name(root.subject)
        .public_key(leaf_key.public_key())
        .serial_number(0x06A6)
        .not_valid_before(datetime.datetime(2005, 12, 14, 18, 23, 13))
        .not_valid_after(datetime.datetime(2020, 12, 14, 18, 23, 13))
        .add_extension(x509.AuthorityKeyIdentifier(key_identifier=x509.SubjectKeyIdentifier.from_public_key(key.public_key()).digest, authority_cert_issuer=None, authority_cert_serial_number=None), False)
        .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("2.16.840.1.113730.1.1"), b"\x03\x02\x04\x10"), False)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=True, key_encipherment=True,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                     crl_sign=False, encipher_only=False, decipher_only=False), True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), False)
        .sign(key, hashes.SHA1()))
print("leaf DER:", len(leaf.public_bytes(serialization.Encoding.DER)))
from cryptography.hazmat.primitives.asymmetric import padding
leaf.public_key().verify(root.signature, root.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA1())
print("root signs leaf: OK")
sig = leaf_key.sign(b"hello", padding.PKCS1v15(), hashes.SHA1())
print("sig len:", len(sig))
