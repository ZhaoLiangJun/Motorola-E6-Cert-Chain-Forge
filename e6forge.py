# -*- coding: utf-8 -*-
"""
e6forge —— Moto E6 (EZX) mpkg 证书链/签名锻造核心。

用途：按官方字段（subject / issuer / serial / 有效期 / 扩展 / SHA1withRSA）
生成一条完全同构的信任链：HAB CA <域号> → Manufacturer Domain EzX Native <域号>-1
→ Manufacturer Signing Key <域号>-1-1，并可产出 _certmgt_domain.txt 条目、
mpkg 内 .desktop 的 EzXApp-Exec-RSA-SHA1 / EzXApp-Certificate-1-1 两个键值。

依赖：仅标准库 + cryptography（RSA 密钥生成 / 密钥导出 / 验签）。
证书本身由本模块自实现 DER 编码 + PKCS#1 v1.5 SHA1 签名，因为 cryptography
新版禁止用 SHA1 签发证书，而设备端只认 SHA1。
"""
from __future__ import annotations

import base64
import binascii
import copy
import datetime
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

# ---------------------------------------------------------------- 官方常量
# 从 CG37/.policy/_certmgt_domain.txt 与实包 desktop 实测得到
OID_SHA1_WITH_RSA = "1.2.840.113549.1.1.5"
OID_C = "2.5.4.6"
OID_ST = "2.5.4.8"
OID_L = "2.5.4.7"
OID_O = "2.5.4.10"
OID_OU = "2.5.4.11"
OID_CN = "2.5.4.3"
OID_SKI = "2.5.29.14"
OID_AKI = "2.5.29.35"
OID_BC = "2.5.29.19"
OID_KU = "2.5.29.15"
OID_EKU = "2.5.29.37"
OID_NS_CERT_TYPE = "2.16.840.1.113730.1.1"
OID_CODE_SIGNING = "1.3.6.1.5.5.7.3.3"

PRN = 0x13   # PrintableString
UTF8 = 0x0C  # UTF8String

ROOT_SERIAL_DEFAULT = 0x06A5
LEAF_SERIAL_DEFAULT = 0x06A6
OFFICIAL_ROOT_VALID = (datetime.datetime(2005, 12, 14, 18, 18, 28),
                       datetime.datetime(2020, 12, 14, 18, 18, 28))
OFFICIAL_LEAF_VALID = (datetime.datetime(2005, 12, 14, 18, 23, 13),
                       datetime.datetime(2020, 12, 14, 18, 23, 13))
# UTCTime 只支持 1950–2049，延长有效期必须停在这一年内
# 起点回溯到 2000-01-01：E6 这类老机器 RTC 常停在 2000（甚至 1970），
# 证书若从 2005 起算就是"尚未生效"，安装会直接报"文档无效"。
EXTENDED_ROOT_VALID = (datetime.datetime(2000, 1, 1, 0, 0, 0),
                       datetime.datetime(2049, 12, 31, 23, 59, 59))
EXTENDED_LEAF_VALID = (datetime.datetime(2000, 1, 1, 0, 0, 0),
                       datetime.datetime(2049, 12, 31, 23, 59, 59))

# 官方模板（由 build_assets.py 注入；用于字段自检与 GUI 展示）
ROOT_TEMPLATE_B64 = "MIIDqzCCApOgAwIBAgICBqUwDQYJKoZIhvcNAQEFBQAwQzEVMBMGA1UEChMMTW90b3JvbGEgSW5jMRUwEwYDVQQLEwxNb3Rvcm9sYSBQS0kxEzARBgNVBAMTCkhBQiBDQSAxNjIwHhcNMDUxMjE0MTgxODI4WhcNMjAxMjE0MTgxODI4WjCBljELMAkGA1UEBhMCVVMxETAPBgNVBAgTCElsbGlub2lzMRUwEwYDVQQHEwxMaWJlcnR5dmlsbGUxFTATBgNVBAoTDE1vdG9yb2xhIEluYzEXMBUGA1UECxMOTW9iaWxlIERldmljZXMxLTArBgNVBAMTJE1hbnVmYWN0dXJlciBEb21haW4gRXpYIE5hdGl2ZSAxNjItMTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALKmc2EWrsyW/OlL4oDxgYGrFHoP3BX9HQjMKp+9Qwv/JE8T0oWm+gjyV/qZg1yemAV4GcnpTOIY0z3758mzWFghaMGx2TuXvJjx6XFq/AcdsRNOwa60EazSKcqaNUiRWH4Os9Nu/yOmF0L5gWP1JE5bWzYfTTaCUdidlXjzcEGK3DPPoSv1NlNLEbPHmL4nZddWRlXH4dmXQuKLtEyOAmVoo6LsudFAvb8eASDNZD/pwkU5M7VHRQKjCFR7g0G+fIZrsdjz8ryOZ2B2N1M/LZg2Dog2XF1SvprLot7d5RHjNlVXvs0xqZyjMHilaS9nu3dZXta2fAEyNb4dV6kb8KsCAwEAAaNVMFMwHQYDVR0OBBYEFE6bQdd6tLUZxMKV8EIEqx+/wV9NMA8GA1UdEwEB/wQFMAMBAf8wEQYJYIZIAYb4QgEBBAQDAgCBMA4GA1UdDwEB/wQEAwIBhjANBgkqhkiG9w0BAQUFAAOCAQEAGsXPrxeTdjlT/uYdzvCOcdkhBbBj4B4ckYhCx+M3mkk8cTfcxl4dCUXfC1Sw+8GY9J/2XRI5zcIGLtAzd0hfmDeFFrPIgv0c4BcJ6qYPgUvDFknZ8Yd/2DB0xnv2U5fbFVanrnZzfQg6ANtovPZKzLfZ+kXWZm0RA+txjfTQYWDWESTKpt73BmVA5gmLk/T7lenri6FHrzNUeLHz8jSEf3GG1Y3WZEENO0RPehsFwHCNaaBXXM6SC8BdPzJa89Wm1/EI0TO9nCV/O8177+lCYbK8m2D6OcC89ATLUwWENRovczQEy3/bLREwXyEqi+3ttQBQuHzAIg/kMzwH5o1lrg=="
LEAF_TEMPLATE_B64 = "MIIEATCCAumgAwIBAgICBqYwDQYJKoZIhvcNAQEFBQAwgZYxCzAJBgNVBAYTAlVTMREwDwYDVQQIEwhJbGxpbm9pczEVMBMGA1UEBxMMTGliZXJ0eXZpbGxlMRUwEwYDVQQKEwxNb3Rvcm9sYSBJbmMxFzAVBgNVBAsTDk1vYmlsZSBEZXZpY2VzMS0wKwYDVQQDEyRNYW51ZmFjdHVyZXIgRG9tYWluIEV6WCBOYXRpdmUgMTYyLTEwHhcNMDUxMjE0MTgyMzEzWhcNMjAxMjE0MTgyMzEzWjCBkjELMAkGA1UEBhMCVVMxETAPBgNVBAgTCElsbGlub2lzMRUwEwYDVQQHEwxMaWJlcnR5dmlsbGUxFTATBgNVBAoTDE1vdG9yb2xhIEluYzEXMBUGA1UECxMOTW9iaWxlIERldmljZXMxKTAnBgNVBAMTIE1hbnVmYWN0dXJlciBTaWduaW5nIEtleSAxNjItMS0xMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuuAFb5l78bKyhhV6WV3/STJr7XAsQ6Fxk2bLgy76qiNMZMPvvHbIMGVhCwCrthg0RtZiedPEe4MlmqQQV8KRhf6MhrAk+sAOY4o0isssHLsMXutrsEn+Tmnm32o2ray9I3NiomCIOEkYPudnvHNvfh7OF3I3b3Oh+E3NqlfFGv4UIjrW+thnpsVpiYGkK3g3MPJL/ht3lLEpRpUdJ7O1F/KBwIoSNv8uTVD7zLgyw2snC+zRK9n6QTarghKHyF2t7KlkxWMkgKGIY8L7O/g3b7L7X7DQWM00VJqpjQxSBk7JcjfAUVLMauuCApq2JfYUYNpqj9CqfgCPSxvTBFFhrQIDAQABo1swWTAfBgNVHSMEGDAWgBROm0HXerS1GcTClfBCBKsfv8FfTTARBglghkgBhvhCAQEEBAMCBBAwDgYDVR0PAQH/BAQDAgXgMBMGA1UdJQQMMAoGCCsGAQUFBwMDMA0GCSqGSIb3DQEBBQUAA4IBAQAWCmlhqVnhmoHug9bdW/wvWU/s/mv19CZuTMinuWIWCdSJ/+8muv+nrdIcRqynyDO2QrI5r6XAsJ+AYyXWBd7yM2Vq5k6I1iWzu9OAIMZpRFJmVp8Bd8Ab3gTGM6TcsxhQV7rythz+EH8h/Il1y8bxWufTjItXv2Zbonvjy9h1Gdxg/ie0be4AHGBUuDr6F6b+AbN3BcDVR1FH99nmUC551z+CPNyS60xuSyQVqXDJgim1V12//Drjw+Cb8UZr//pLanslqinl/OP+B0RiBXntDfKsLyqR8+c0kL8IC0TWHDIqz48TLFajUcJTURpj/iSHMna1sANpiSO8vFTU4X59"
HAS_TEMPLATES = not ROOT_TEMPLATE_B64.startswith("@@")

# 官方样例应用（E6 出厂 mpkg 的可执行文件 SHA1，来自 rsa-src 实测笔记）
KNOWN_APPS = [
    ("信安易卫士", "MCleaner", "34ED0AD4902EA07C33A3B88D221A0055DEE95B2F"),
    ("MSN", "msn", "F844792C2C63321D195C97086021018CF9C284BA"),
    ("随身黄页", "ctyp", "4AD9393AB7A313D7A46AF989B368D17A1DB13B79"),
    ("摩托笔书", "contest", "CAAB80572774A29018C650D562AE255E0C72428A"),
    ("万花筒", "wonhot", "A71E13FED46F2E4DD1188D4ADB9AB755A68F1C11"),
]

DOMAINS = {
    "162": {"name": "DOMAIN.162-1", "hab_ca": "HAB CA 162"},
    "159": {"name": "DOMAIN.159-1", "hab_ca": "HAB CA 159"},
    "160": {"name": "DOMAIN.160-1", "hab_ca": "HAB CA 160"},
    "161": {"name": "DOMAIN.161-1", "hab_ca": "HAB CA 161"},
}

# ---------------------------------------------------------------- DER 编码
def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _len(len(content)) + content


def d_seq(*items: bytes) -> bytes:
    return tlv(0x30, b"".join(items))


def d_set(*items: bytes) -> bytes:
    return tlv(0x31, b"".join(items))


def d_int(v: int) -> bytes:
    if v == 0:
        return tlv(0x02, b"\x00")
    b = v.to_bytes((v.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return tlv(0x02, b)


def d_bool(v: bool) -> bytes:
    return tlv(0x01, b"\xff" if v else b"\x00")


def d_null() -> bytes:
    return b"\x05\x00"


def _enc_b128(p: int) -> list[int]:
    out = [p & 0x7F]
    p >>= 7
    while p:
        out.append((p & 0x7F) | 0x80)
        p >>= 7
    return list(reversed(out))


def d_oid(dotted: str) -> bytes:
    parts = [int(x) for x in dotted.split(".")]
    body = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        body += bytes(_enc_b128(p))
    return tlv(0x06, body)


def d_utc(dt: datetime.datetime) -> bytes:
    if not (1950 <= dt.year <= 2049):
        raise ValueError("UTCTime 仅支持 1950–2049，年份=%d" % dt.year)
    return tlv(0x17, dt.strftime("%y%m%d%H%M%SZ").encode())


def d_bitstr(data: bytes, unused: int = 0) -> bytes:
    return tlv(0x03, bytes([unused]) + data)


def d_octstr(data: bytes) -> bytes:
    return tlv(0x04, data)


def d_validity(nb: datetime.datetime, na: datetime.datetime) -> bytes:
    return d_seq(d_utc(nb), d_utc(na))


def d_name(attrs) -> bytes:
    """attrs: [(oid, value, tag)]，按给定顺序编码为 RDNSequence。"""
    rdns = []
    for oid, val, tag in attrs:
        enc = val.encode("ascii" if tag == PRN else "utf-8")
        rdns.append(d_set(d_seq(d_oid(oid), tlv(tag, enc))))
    return d_seq(*rdns)


def ku_der(*bits: int) -> bytes:
    """KeyUsage 位串。bit0=digitalSignature(0x80) … bit7=decipherOnly(0x01)。"""
    maxbit = max(bits)
    nbytes = (maxbit + 1 + 7) // 8
    val = 0
    for b in bits:
        val |= 0x80 >> b
    unused = nbytes * 8 - (maxbit + 1)
    return tlv(0x03, bytes([unused]) + val.to_bytes(nbytes, "big"))


def ext(oid: str, critical: bool, value_der: bytes) -> bytes:
    parts = [d_oid(oid)]
    if critical:
        parts.append(d_bool(True))
    parts.append(d_octstr(value_der))
    return d_seq(*parts)


# ---------------------------------------------------------------- ASN.1 读取
def _read_tlv(data: bytes, i: int = 0):
    tag = data[i]
    i += 1
    l = data[i]
    i += 1
    if l & 0x80:
        n = l & 0x7F
        l = int.from_bytes(data[i:i + n], "big")
        i += n
    return tag, data[i:i + l], i + l


def spki_pubkey_bits(spki_der: bytes) -> bytes:
    """取 SubjectPublicKeyInfo 里 BIT STRING 的内容（去掉 unused-bits 字节）。"""
    _, body, _ = _read_tlv(spki_der, 0)
    _, _alg, j = _read_tlv(body, 0)
    tag2, bits, _ = _read_tlv(body, j)
    if tag2 != 0x03:
        raise ValueError("SPKI 内未找到 BIT STRING")
    return bits[1:]


def ski_of(spki_der: bytes, method: str = "sha1") -> bytes:
    """RFC 5280 method 1：SHA1(公钥 BIT STRING 内容)。"""
    if method == "sha256":
        return hashlib.sha256(spki_pubkey_bits(spki_der)).digest()
    return hashlib.sha1(spki_pubkey_bits(spki_der)).digest()


# ---------------------------------------------------------------- 证书构建
def sign_sha1(key, data: bytes) -> bytes:
    """PKCS#1 v1.5 + SHA1，输出与 OpenSSL 一致。"""
    return key.sign(data, padding.PKCS1v15(), hashes.SHA1())


# SHA1 DigestInfo（PKCS#1 v1.5 里签名块尾部那段固定头）
SHA1_DIGEST_INFO = bytes.fromhex("3021300906052b0e03021a05000414")


def verify_signature_detail(sig_b64: str, cert_der: bytes, data: bytes) -> dict:
    """不用私钥，用证书公钥做一次 RSA 公开运算，把签名块逐段拆开看。

    返回 dict：签名长度/模数位数/指数、解出的整块 HEX、填充是否合法（00 01 FF… FF 00）、
    DigestInfo 头是否 SHA1、块内 SHA1、数据 SHA1、最终 verified。
    """
    from cryptography import x509 as _x509
    import base64 as _b64
    import hashlib as _hl

    cert = _x509.load_der_x509_certificate(cert_der)
    pub = cert.public_key()
    try:
        nums = pub.public_numbers()
    except Exception:
        raise ValueError("证书公钥不是 RSA（E6 的链只支持 RSA）")
    sig = _b64.b64decode(sig_b64)
    k = (nums.n.bit_length() + 7) // 8
    c = int.from_bytes(sig, "big")
    if c >= nums.n:
        raise ValueError("签名数值 >= 模数 n，块不合法（可能不是这把公钥签的）")
    block = pow(c, nums.e, nums.n).to_bytes(k, "big")

    info = {
        "modulus_bits": nums.n.bit_length(),
        "modulus_hex": "%X" % nums.n,
        "e": nums.e,
        "sig_len": len(sig),
        "block_len": k,
        "block_hex": block.hex().upper(),
        "padding_ok": False,
        "ff_count": 0,
        "digest_prefix_hex": block[0:0].hex(),
        "digest_ok": False,
        "hash_in_sig": "",
        "hash_of_data": _hl.sha1(data).hexdigest().upper(),
        "verified": False,
        "layers": {},
    }

    if block[:2] != b"\x00\x01":
        info["layers"] = {"块头": block[:2].hex().upper(), "判定": "不是 00 01，填充无效"}
        return info
    i = 2
    while i < k and block[i] == 0xFF:
        i += 1
    info["ff_count"] = i - 2
    if i >= k or block[i] != 0x00:
        info["layers"] = {"块头": "00 01", "FF 个数": info["ff_count"],
                          "判定": "FF 串后面没有 00 分隔，填充无效"}
        return info
    info["padding_ok"] = info["ff_count"] >= 8
    tail = block[i + 1:]
    info["digest_prefix_hex"] = tail[:len(SHA1_DIGEST_INFO)].hex().upper()
    info["digest_ok"] = tail.startswith(SHA1_DIGEST_INFO) and len(tail) == len(SHA1_DIGEST_INFO) + 20
    if len(tail) >= 20:
        info["hash_in_sig"] = tail[-20:].hex().upper()
    info["verified"] = bool(info["padding_ok"] and info["digest_ok"]
                            and info["hash_in_sig"] == info["hash_of_data"])
    info["layers"] = {
        "00 01": "块头（PKCS#1 v1.5 签名）",
        "FF x %d" % info["ff_count"]: "填充字节（至少 8 个 0xFF）",
        "00": "分隔符",
        "DigestInfo 头": "%s（SHA1, OID 1.3.14.3.2.26）"
                          % SHA1_DIGEST_INFO.hex().upper(),
        "SHA1（块内）": info["hash_in_sig"],
        "SHA1（文件）": info["hash_of_data"],
    }
    return info


def build_cert(*, serial: int, subject_attrs, issuer_attrs, nb, na,
               spki_der: bytes, exts, signer_key) -> bytes:
    alg = d_seq(d_oid(OID_SHA1_WITH_RSA), d_null())
    tbs = d_seq(
        tlv(0xA0, d_int(2)),          # version = v3
        d_int(serial),
        alg,
        d_name(issuer_attrs),
        d_validity(nb, na),
        d_name(subject_attrs),
        spki_der,
        tlv(0xA3, d_seq(*exts)) if exts else b"",
    )
    sig = sign_sha1(signer_key, tbs)
    return d_seq(tbs, alg, d_bitstr(sig))


def spki_of(key) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


# ---------------------------------------------------------------- 字段规则
def domain_subject(dom: str, official_ski_hex: str | None = None) -> str:
    return "Manufacturer Domain EzX Native %s-1" % dom


def hab_ca_attrs(dom: str):
    """官方 issuer 名：O/OU/CN 用 UTF8String。"""
    return [(OID_O, "Motorola Inc", UTF8),
            (OID_OU, "Motorola PKI", UTF8),
            (OID_CN, "HAB CA %s" % dom, UTF8)]


def leaf_ou_attrs():
    """官方 subject 前五段：C/ST/L/O/OU 用 PrintableString。"""
    return [(OID_C, "US", PRN),
            (OID_ST, "Illinois", PRN),
            (OID_L, "Libertyville", PRN),
            (OID_O, "Motorola Inc", PRN),
            (OID_OU, "Mobile Devices", PRN)]


def domain_root_attrs(dom: str):
    return leaf_ou_attrs() + [(OID_CN, domain_subject(dom), PRN)]


def leaf_attrs(dom: str):
    return leaf_ou_attrs() + [(OID_CN, "Manufacturer Signing Key %s-1-1" % dom, PRN)]


def root_exts(ski: bytes) -> list[bytes]:
    return [
        ext(OID_SKI, False, d_octstr(ski)),
        ext(OID_BC, True, d_seq(d_bool(True))),
        ext(OID_NS_CERT_TYPE, False, ku_der(0, 7)),      # 0x81
        ext(OID_KU, True, ku_der(0, 5, 6)),              # 0x86 digitalSignature|keyCertSign|cRLSign
    ]


def leaf_exts(aki: bytes) -> list[bytes]:
    return [
        ext(OID_AKI, False, d_seq(tlv(0x80, aki))),
        ext(OID_NS_CERT_TYPE, False, ku_der(3)),         # 0x10 object signing
        ext(OID_KU, True, ku_der(0, 1, 2)),               # 0xE0 digitalSignature|nonRepudiation|keyEncipherment
        ext(OID_EKU, False, d_seq(d_oid(OID_CODE_SIGNING))),
    ]


def hob_ca_exts(ski: bytes) -> list[bytes]:
    return [
        ext(OID_SKI, False, d_octstr(ski)),
        ext(OID_BC, True, d_seq(d_bool(True))),
        ext(OID_KU, True, ku_der(5, 6)),                 # 0x06 keyCertSign|cRLSign
    ]


# ---------------------------------------------------------------- 一键铸造
class Chain:
    def __init__(self, dom: str, bits: int = 2048, serial_seed: int | None = None,
                 extend_validity: bool = True, use_official_ski: bool = False,
                 official_root_ski: bytes | None = None):
        self.dom = dom
        self.bits = bits
        self.extend_validity = extend_validity
        self.use_official_ski = use_official_ski
        self.official_root_ski = official_root_ski
        self.root_serial = ROOT_SERIAL_DEFAULT if serial_seed is None else serial_seed
        self.leaf_serial = LEAF_SERIAL_DEFAULT if serial_seed is None else serial_seed + 1
        self.hab_serial = 0x06A4

    def generate(self):
        self.hab_key = rsa.generate_private_key(public_exponent=65537, key_size=self.bits)
        self.root_key = rsa.generate_private_key(public_exponent=65537, key_size=self.bits)
        self.leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=self.bits)

        rv = EXTENDED_ROOT_VALID if self.extend_validity else OFFICIAL_ROOT_VALID
        lv = EXTENDED_LEAF_VALID if self.extend_validity else OFFICIAL_LEAF_VALID

        # 1) HAB CA（离线根，不进包，只用来让域根“非自签”）
        hab_spki = spki_of(self.hab_key)
        hab_ski = ski_of(hab_spki)
        self.hab_der = build_cert(
            serial=self.hab_serial,
            subject_attrs=hab_ca_attrs(self.dom),
            issuer_attrs=hab_ca_attrs(self.dom),
            nb=rv[0], na=rv[1], spki_der=hab_spki,
            exts=hob_ca_exts(hab_ski), signer_key=self.hab_key)

        # 2) 域根
        root_spki = spki_of(self.root_key)
        root_ski = self.official_root_ski if (self.use_official_ski and self.official_root_ski) \
            else ski_of(root_spki)
        self.root_der = build_cert(
            serial=self.root_serial,
            subject_attrs=domain_root_attrs(self.dom),
            issuer_attrs=hab_ca_attrs(self.dom),
            nb=rv[0], na=rv[1], spki_der=root_spki,
            exts=root_exts(root_ski), signer_key=self.hab_key)

        # 3) 签名证书（leaf）
        leaf_spki = spki_of(self.leaf_key)
        self.leaf_der = build_cert(
            serial=self.leaf_serial,
            subject_attrs=leaf_attrs(self.dom),
            issuer_attrs=domain_root_attrs(self.dom),
            nb=lv[0], na=lv[1], spki_der=leaf_spki,
            exts=leaf_exts(root_ski), signer_key=self.root_key)

        self.root_ski = root_ski
        self.hab_ski = hab_ski
        return self

    # ---- 自检
    def verify_structure(self) -> list[str]:
        msgs = []
        root = x509.load_der_x509_certificate(self.root_der)
        leaf = x509.load_der_x509_certificate(self.leaf_der)
        hab = x509.load_der_x509_certificate(self.hab_der)
        root.public_key().verify(leaf.signature, leaf.tbs_certificate_bytes,
                                 padding.PKCS1v15(), hashes.SHA1())
        msgs.append("链验签通过：域根公钥 → leaf 签名")
        hab.public_key().verify(root.signature, root.tbs_certificate_bytes,
                                padding.PKCS1v15(), hashes.SHA1())
        msgs.append("链验签通过：HAB CA 公钥 → 域根签名")
        if leaf.issuer != root.subject:
            msgs.append("警告：leaf issuer 与域根 subject 不一致")
        if root.issuer == root.subject:
            msgs.append("警告：域根是自签证书，verifyPath 会判 rc=1（必须由 HAB CA 签发）")
        else:
            msgs.append("域根非自签（iss≠sub），符合 verifyPath 期望")
        msgs.append("DER 长度：域根 %d B（官方 943 B）／leaf %d B（官方 1029 B）"
                    % (len(self.root_der), len(self.leaf_der)))
        return msgs

    # ---- 导出
    def dump(self, outdir: str, policy_src: str | None = None, write_policy=True) -> dict:
        paths = {}
        for sub in ("keys", "certs", "policy"):
            os.makedirs(os.path.join(outdir, sub), exist_ok=True)

        pairs = [("HAB_CA_%s" % self.dom, self.hab_key, self.hab_der),
                 ("DOMAIN_%s-1" % self.dom, self.root_key, self.root_der),
                 ("Signing_Key_%s-1-1" % self.dom, self.leaf_key, self.leaf_der)]
        for name, key, der in pairs:
            kp = os.path.join(outdir, "keys", name + ".key.pem")
            with open(kp, "wb") as f:
                f.write(key.private_bytes(serialization.Encoding.PEM,
                                          serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
            cp = os.path.join(outdir, "certs", name + ".cer")
            with open(cp, "wb") as f:
                f.write(x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM))
            dp = os.path.join(outdir, "certs", name + ".der")
            with open(dp, "wb") as f:
                f.write(der)
            paths[name] = {"key": kp, "pem": cp, "der": dp}

        entry = policy_entry(self.dom, self.root_der)
        paths["policy_entry"] = entry
        ep = os.path.join(outdir, "policy", "policy_entry_%s-1.txt" % self.dom)
        with open(ep, "w", encoding="utf-8", newline="\r\n") as f:
            f.write(entry)
        paths["policy_entry_file"] = ep

        if write_policy:
            text = policy_text(self.dom, self.root_der, policy_src)
            pp = os.path.join(outdir, "policy", "_certmgt_domain.txt")
            with open(pp, "w", encoding="utf-8", newline="\r\n") as f:
                f.write(text)
            paths["policy_file"] = pp

        # 供填 desktop 的两个键值
        paths["desktop_keys"] = desktop_keys(self.leaf_der)
        return paths


# ---------------------------------------------------------------- policy
def policy_entry(dom: str, root_der: bytes, allow: int = 1) -> str:
    b64 = base64.b64encode(root_der).decode()
    return "domain: DOMAIN.%s-1\ntype: 0\nrootcert: %s\nallowinstall: %d\n" % (dom, b64, allow)


def parse_policy(text: str) -> list[dict]:
    blocks = []
    cur = {}
    for line in text.replace("\r\n", "\n").split("\n"):
        s = line.strip()
        if not s:
            if cur:
                blocks.append(cur)
                cur = {}
            continue
        if ":" not in s:
            continue
        k, v = s.split(":", 1)
        cur[k.strip().lower()] = v.strip()
    if cur:
        blocks.append(cur)
    return blocks


def policy_text(dom: str, root_der: bytes, src_text: str | None = None) -> str:
    """把 DOMAIN.<dom>-1 的条目替换/追加进去，其余条目原样保留。"""
    target = "DOMAIN.%s-1" % dom
    if src_text:
        blocks = parse_policy(src_text)
        found = False
        out = []
        for b in blocks:
            d = b.get("domain", "")
            if d == target:
                b["rootcert"] = base64.b64encode(root_der).decode()
                b["type"] = b.get("type", "0")
                b["allowinstall"] = b.get("allowinstall", "1")
                found = True
            out.append(b)
        if not found:
            out.append({"domain": target, "type": "0",
                        "rootcert": base64.b64encode(root_der).decode(),
                        "allowinstall": "1"})
    else:
        out = [{"domain": "MotorolaE2E", "type": "0",
                "rootcert": base64.b64encode(
                    x509.load_der_x509_certificate(base64.b64decode(ROOT_TEMPLATE_B64.encode()))
                    .public_bytes(serialization.Encoding.DER)).decode() if HAS_TEMPLATES else "",
                "allowinstall": "1"},
               {"domain": target, "type": "0",
                "rootcert": base64.b64encode(root_der).decode(), "allowinstall": "1"}]

    lines = []
    for b in out:
        lines.append("domain: %s" % b.get("domain", ""))
        lines.append("type: %s" % b.get("type", "0"))
        lines.append("rootcert: %s" % b.get("rootcert", ""))
        lines.append("allowinstall: %s" % b.get("allowinstall", "1"))
        lines.append("")
    return "\n".join(lines) + "\n"


def desktop_keys(leaf_der: bytes, sig_b64: str | None = None) -> dict:
    return {
        "EzXApp-Certificate-1-1": base64.b64encode(leaf_der).decode(),
        "EzXApp-Exec-RSA-SHA1": sig_b64 or "",
    }


# ---------------------------------------------------------------- 文件签名
def sign_file(path: str, leaf_key) -> bytes:
    with open(path, "rb") as f:
        data = f.read()
    return sign_sha1(leaf_key, data)


def entries_status(text: str, exe_bytes: bytes | None = None) -> dict:
    """判断 desktop 里那两个 EzXApp- 条目是否还跟得上当前可执行文件。

    E6 的桌面注册项里这两条是一对：证书条目（EzXApp-Certificate-1-1）
    与签名条目（EzXApp-Exec-RSA-SHA1）。只要 Exec 指向的文件内容变了，
    签名就对不上，两条必须一起重制——单换签名而留旧证书同样通不过校验。
    """
    keys = parse_desktop(text)
    cert_b64 = keys.get("EzXApp-Certificate-1-1") or ""
    sig_b64 = keys.get("EzXApp-Exec-RSA-SHA1") or ""
    st = {"cert_b64": cert_b64, "sig_b64": sig_b64, "cert_sha1": "",
          "sig_len": len(sig_b64), "file_sha1": "", "sig_ok": None,
          "stale": True, "reason": ""}
    cert_der = b""
    if cert_b64:
        try:
            cert_der = base64.b64decode(cert_b64)
            st["cert_sha1"] = hashlib.sha1(cert_der).hexdigest().upper()
        except Exception:
            st["reason"] = "证书条目不是合法 Base64"
    if not cert_b64:
        st["reason"] = "缺证书条目"
    elif not sig_b64:
        st["reason"] = "缺签名条目"
    if exe_bytes is not None:
        st["file_sha1"] = hashlib.sha1(exe_bytes).hexdigest().upper()
        if cert_der and sig_b64:
            try:
                sig = base64.b64decode(sig_b64)
                x509.load_der_x509_certificate(cert_der).public_key().verify(
                    sig, exe_bytes, padding.PKCS1v15(), hashes.SHA1())
                st["sig_ok"] = True
                st["stale"] = False
            except Exception as e:
                st["sig_ok"] = False
                st["stale"] = True
                st["reason"] = "可执行文件已变更（%s）" % type(e).__name__
    return st


def make_entries(leaf_der: bytes, leaf_key, data: bytes) -> dict:
    """重制一对条目：证书取当前 leaf，签名取当前可执行文件内容。"""
    return {
        "cert_b64": base64.b64encode(leaf_der).decode(),
        "sig_b64": base64.b64encode(sign_sha1(leaf_key, data)).decode(),
        "sig_len": len(sign_sha1(leaf_key, data)),
        "file_sha1": hashlib.sha1(data).hexdigest().upper(),
    }


# ---------------------------------------------------------------- desktop
KEY_RE = re.compile(r"^(?P<k>EzXApp-(?:Exec-RSA-SHA1|Certificate-[0-9A-Za-z_.-]+))\s*=\s*(?P<v>.*)$")


def parse_desktop_fields(text: str) -> dict:
    """取 [Desktop Entry] 段的全部普通键值（Name/Exec/Icon…），EzXApp 两键也在其中。"""
    d = {}
    for sec, k, v in parse_desktop_all(text):
        if sec in ("Desktop Entry", ""):
            d[k] = v
    return d


def parse_desktop(text: str) -> dict:
    d = {}
    for line in text.replace("\r\n", "\n").split("\n"):
        m = KEY_RE.match(line.strip())
        if m:
            d[m.group("k")] = m.group("v")
    return d


def desktop_exec_name(text: str) -> str | None:
    """取 [Desktop Entry] 的 Exec 值（去参数；容忍 `Exec = x` 与 `Exec=x` 两种写法）。"""
    in_entry = False
    for line in text.replace("\r\n", "\n").split("\n"):
        s = line.strip()
        if s.startswith("["):
            in_entry = (s == "[Desktop Entry]")
            continue
        if not in_entry or "=" not in s:
            continue
        k, v = s.split("=", 1)
        if k.strip() == "Exec":
            v = v.strip()
            return v.split()[0] if v else None
    return None


def patch_desktop(text: str, cert_b64: str, sig_b64: str) -> str:
    """替换或插入两个专有键，保留其余内容与换行风格。"""
    nl = "\r\n" if "\r\n" in text else "\n"
    lines = text.replace("\r\n", "\n").split("\n")
    # 沿用原文件的键值分隔风格（原厂两种都出现过：`Key = v` 与 `Key=v`）
    spaced = any(re.search(r"[^\s=]\s+=\s+", l) for l in lines
                 if l.strip() and not l.strip().startswith(("[", "#")))
    sep = " = " if spaced else "="
    keys = {"EzXApp-Exec-RSA-SHA1": sig_b64, "EzXApp-Certificate-1-1": cert_b64}
    found = {}
    for i, line in enumerate(lines):
        m = KEY_RE.match(line.strip())
        if m and m.group("k") in keys:
            found[m.group("k")] = i
    for k, v in keys.items():
        if k in found:
            lines[found[k]] = "%s%s%s" % (k, sep, v)
    if not found:
        # 没有旧键：插到 [Desktop Entry] 段末尾
        start = None
        end = len(lines)
        for i, line in enumerate(lines):
            s = line.strip()
            if s == "[Desktop Entry]":
                start = i
            elif start is not None and (s.startswith("[") and s.endswith("]")):
                end = i
                break
        if start is None:
            lines += ["%s%s%s" % (k, sep, v) for k, v in keys.items()]
        else:
            ins = start + 1
            while ins < end and lines[ins].strip() == "":
                ins += 1
            lines[ins:ins] = ["%s%s%s" % (k, sep, v) for k, v in keys.items()]
    return nl.join(lines)


# ---------------------------------------------------------------- mpkg
def _iter_members(tf):
    for m in tf.getmembers():
        yield m


def open_mpkg(path: str) -> dict:
    info = {"desktop": None, "members": [], "exec": None}
    with tarfile.open(path, "r:*") as tf:
        for m in tf.getmembers():
            info["members"].append((m.name, m.size, m.mode, m.isfile()))
        for m in tf.getmembers():
            if m.isfile() and m.name.endswith(".desktop"):
                f = tf.extractfile(m)
                text = f.read().decode("utf-8", "replace")
                if "EzXApp-" in text:
                    info["desktop"] = m.name
                    info["desktop_text"] = text
                    info["keys"] = parse_desktop(text)
                    info["exec"] = desktop_exec_name(text)
                    break
    return info


def patch_mpkg(src: str, dst: str, leaf_key, leaf_der: bytes,
               desktop_name: str | None = None, exe_name: str | None = None) -> dict:
    """重签 mpkg 内 Exec 指向的文件，并把两个键值写回 .desktop，再打包。"""
    tmp = tempfile.mkdtemp(prefix="e6mpkg_")
    result = {}
    try:
        with tarfile.open(src, "r:*") as tf:
            members = tf.getmembers()
            datas = {}
            for m in members:
                if m.isfile():
                    datas[m.name] = tf.extractfile(m).read()
                elif m.isdir():
                    os.makedirs(os.path.join(tmp, m.name), exist_ok=True)

        desk = desktop_name
        if desk is None:
            for name in datas:
                if name.endswith(".desktop") and b"EzXApp-" in datas[name]:
                    desk = name
                    break
        if desk is None:
            raise ValueError("包内找不到含 EzXApp- 的 .desktop")

        text = datas[desk].decode("utf-8", "replace")
        raw_exe = exe_name or desktop_exec_name(text)
        if not raw_exe:
            raise ValueError(".desktop 里没有 Exec=")
        # Exec 是相对 .desktop 所在目录的（MCleaner/MCleaner.desktop → Exec=MCleaner）
        exe_rel = raw_exe if raw_exe in datas else find_exec(datas, desk, raw_exe)
        if exe_rel is None:
            cands = ", ".join(n for n in datas
                              if n.endswith(os.path.basename(raw_exe)))
            raise ValueError("包内找不到非空的可执行文件：%s（候选：%s）" % (raw_exe, cands or "无"))
        exe_bytes = datas[exe_rel]
        if not exe_bytes:
            raise ValueError("可执行文件为空，拒绝签空文件：%s" % exe_rel)
        before = entries_status(text, exe_bytes)
        sig = sign_sha1(leaf_key, exe_bytes)
        cert_b64 = base64.b64encode(leaf_der).decode()
        new_text = patch_desktop(text, cert_b64, base64.b64encode(sig).decode())
        datas[desk] = new_text.encode("utf-8")
        after = entries_status(new_text, exe_bytes)

        result.update({"desktop": desk, "exe": exe_rel, "exe_sha1": hashlib.sha1(exe_bytes).hexdigest(),
                       "sig_b64_len": len(base64.b64encode(sig)), "cert_b64_len": len(cert_b64),
                       "entries": {"before": before, "after": after,
                                   "exec_changed": not before["stale"]}})   # stale=True 表示签名本来就对不上

        # 按原成员顺序重打包，保留 mode/mtime/uid/gid
        with tarfile.open(dst, "w:gz") as tf_out:
            for m in members:
                ti = copy.copy(m)
                data = datas.get(m.name) if m.isfile() else None
                if data is not None:
                    ti.size = len(data)
                    tf_out.addfile(ti, io.BytesIO(data))
                else:
                    tf_out.addfile(ti)
        result["out"] = dst
        result["out_size"] = os.path.getsize(dst)
        return result
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


class Canceled(Exception):
    """用户点了“取消”。"""
    pass


def patch_mpkg_multi(src: str, dst: str, leaf_key, leaf_der: bytes,
                     only_signed: bool = True, progress=None, cancel=None,
                     desktops: list[str] | None = None) -> dict:
    """把包内所有 .desktop 的 Exec 程序各自重签，再按原顺序重新打包。

    only_signed=True 时只处理已经带 EzXApp-Certificate-1-1 的桌面项（原厂包）；
    False 时连没有 EzXApp 键的也一起签。返回逐条结果，便于逐个对照。
    """
    with tarfile.open(src, "r:*") as tf:
        members = tf.getmembers()
        datas = {}
        for m in members:
            if m.isfile():
                datas[m.name] = tf.extractfile(m).read()
    desks = []
    for name in datas:
        if not name.endswith(".desktop"):
            continue
        text = datas[name].decode("utf-8", "replace")
        if only_signed and "EzXApp-Certificate-1-1" not in text:
            continue
        if not desktop_exec_name(text):
            continue
        desks.append(name)
    if desktops:
        picked = [d for d in desktops if d in datas]
        missing = [d for d in desktops if d not in datas]
        if missing:
            raise ValueError("这些桌面项不在包里：%s" % ", ".join(missing))
        if not picked:
            raise ValueError("没有勾选任何桌面项")
        desks = picked
    if not desks:
        raise ValueError("包内没有可重签的 .desktop")
    items = []
    for idx, desk in enumerate(desks):
        if cancel and cancel():
            raise Canceled("已取消（已处理 %d / %d 个桌面项，未写出新包）" % (idx, len(desks)))
        if progress:
            try:
                progress(idx, len(desks), desk)
            except Exception:
                pass
        text = datas[desk].decode("utf-8", "replace")
        raw_exe = desktop_exec_name(text)
        exe_rel = find_exec(datas, desk, raw_exe)
        if exe_rel is None or not datas.get(exe_rel):
            items.append({"desktop": desk, "exe": raw_exe, "error": "找不到非空可执行文件"})
            continue
        exe_bytes = datas[exe_rel]
        before = entries_status(text, exe_bytes)
        sig = sign_sha1(leaf_key, exe_bytes)
        cert_b64 = base64.b64encode(leaf_der).decode()
        new_text = patch_desktop(text, cert_b64, base64.b64encode(sig).decode())
        datas[desk] = new_text.encode("utf-8")
        after = entries_status(new_text, exe_bytes)
        items.append({"desktop": desk, "exe": exe_rel,
                      "sha1": hashlib.sha1(exe_bytes).hexdigest().upper(),
                      "before_stale": before["stale"], "after_ok": not after["stale"]})
    with tarfile.open(dst, "w:gz") as tf_out:
        for m in members:
            ti = copy.copy(m)
            data = datas.get(m.name) if m.isfile() else None
            if data is not None:
                ti.size = len(data)
                tf_out.addfile(ti, io.BytesIO(data))
            else:
                tf_out.addfile(ti)
    return {"out": dst, "out_size": os.path.getsize(dst), "items": items,
            "signed": sum(1 for i in items if i.get("after_ok"))}


def known_app(sha1_hex: str):
    """按可执行文件 SHA1 反查官方样例应用。"""
    h = (sha1_hex or "").upper()
    for name, exe, digest in KNOWN_APPS:
        if digest == h:
            return {"name": name, "exec": exe, "sha1": digest}
    return None


def cert_validity(der: bytes) -> dict:
    """取证书有效期并判定是否已过期（设备侧不校验日期，这里只做提示）。"""
    d = cert_detail(der)
    nb, na = d.get("not_before"), d.get("not_after")
    now = datetime.datetime.now(datetime.timezone.utc)
    expired = bool(na and na < now)
    future = bool(nb and nb > now)
    return {"not_before": nb, "not_after": na, "expired": expired, "not_yet": future}


def write_desktop_file(src_text: str, out_path: str, leaf_key, leaf_der, exe_path) -> dict:
    with open(exe_path, "rb") as f:
        data = f.read()
    if not data:
        raise ValueError("可执行文件为空，拒绝签空文件：%s" % exe_path)
    before = entries_status(src_text, data)
    sig = sign_sha1(leaf_key, data)
    text = patch_desktop(src_text, base64.b64encode(leaf_der).decode(),
                         base64.b64encode(sig).decode())
    after = entries_status(text, data)
    with open(out_path, "w", encoding="utf-8", newline="") as f:
        f.write(text)
    return {"sig_len": len(sig), "out": out_path,
            "entries": {"before": before, "after": after}}


# ---------------------------------------------------------------- 校验
# 老工具 rsa-src 的判据：解出来的块末尾 20 字节就是文件 SHA1。
# 标准 PKCS#1 v1.5 里这一段的完整前缀是 DigestInfo(SHA1)。
DIGESTINFO_SHA1 = bytes.fromhex("3021300906052b0e03021a05000414")


def rsa_public_block(pub, sig: bytes) -> bytes:
    """做一次 RSA 公钥运算（等价于 C 里的 RSA_public_decrypt），拿到整块 2048 位数据。"""
    nums = pub.public_numbers()
    size = (nums.n.bit_length() + 7) // 8
    return pow(int.from_bytes(sig, "big"), nums.e, nums.n).to_bytes(size, "big")


def cert_brief(der: bytes) -> dict:
    c = x509.load_der_x509_certificate(der)
    return {
        "der": der,
        "subject": c.subject.rfc4514_string(),
        "issuer": c.issuer.rfc4514_string(),
        "serial": c.serial_number,
        "nb": c.not_valid_before_utc,
        "na": c.not_valid_after_utc,
        "sha1": hashlib.sha1(der).hexdigest().upper(),
        "pub": c.public_key(),
    }


def signature_report(cert_der: bytes, sig: bytes, data: bytes, label: str = "") -> dict:
    """复刻 rsa-src 的校验过程，另加一列标准 PKCS#1 v1.5 验签结果。

    返回 dict：block / pad_ok / digest_info_at / embedded_hash / file_hash /
    raw_match（老工具判据）/ standard_ok（严格判据）/ cert 摘要信息。
    """
    info = cert_brief(cert_der)
    pub = info["pub"]
    block = rsa_public_block(pub, sig)
    file_hash = hashlib.sha1(data).digest()
    embedded = block[-20:]
    pad_ok = block[:2] == b"\x00\x01" and b"\x00" in block[2:]
    di_at = block.find(DIGESTINFO_SHA1)
    try:
        pub.verify(sig, data, padding.PKCS1v15(), hashes.SHA1())
        standard_ok = True
        standard_err = ""
    except Exception as e:
        standard_ok = False
        standard_err = "%s: %s" % (type(e).__name__, e)
    key_bits = pub.key_size
    return {
        "label": label,
        "cert": info,
        "sig_len": len(sig),
        "block": block,
        "block_len": len(block),
        "key_bits": key_bits,
        "sig_fits": len(sig) <= (key_bits + 7) // 8,
        "block_bits": len(block) * 8,
        "pad_ok": pad_ok,
        "digest_info_at": di_at,
        "embedded_hash": embedded,
        "file_hash": file_hash,
        "raw_match": embedded == file_hash,
        "standard_ok": standard_ok,
        "standard_err": standard_err,
        "file_len": len(data),
        "file_sha1": file_hash.hex(),
    }


def verification_lines(rep: dict, exe_name: str = "", root_der: bytes | None = None,
                       compare_der: bytes | None = None) -> list[str]:
    """把 signature_report 排成界面上那段可读报告。"""
    L = []
    c = rep["cert"]
    if rep.get("label"):
        L.append("对象      : %s" % rep["label"])
    if exe_name:
        L.append("Exec 文件 : %s（%d B）" % (exe_name, rep["file_len"]))
    L.append("包内证书  : %s" % c["subject"])
    L.append("签发者    : %s" % c["issuer"])
    L.append("序列号    : 0x%04X    有效期 %s → %s"
             % (c["serial"], c["nb"].strftime("%Y-%m-%d"), c["na"].strftime("%Y-%m-%d")))
    L.append("证书 SHA1 : %s" % c["sha1"])
    L.append("")
    L.append("— rsa-src 复刻：公钥解密签名块 —")
    L.append("密钥长度  : RSA %d 位（模数 %d B，解出块 %d B）"
             % (rep.get("key_bits", rep["block_len"] * 8), rep["block_len"], rep["block_len"]))
    L.append("签名长度  : %d B（%s）"
             % (rep["sig_len"],
                "与密钥长度相符" if rep["sig_len"] == rep["block_len"]
                else ("比模数短 %d B —— 非标准，可能是别的位数或截断" % (rep["block_len"] - rep["sig_len"])
                      if rep["sig_len"] < rep["block_len"] else "比模数还长 —— 不是这把公钥签的")))
    if rep.get("digest_info_at", -1) >= 0:
        pad_len = rep["digest_info_at"] - 2
        L.append("填充结构  : 00 01 + %d 个 FF + 00 + DigestInfo（长度随密钥位数变化）" % pad_len)
    L.append("Padding   : %s…%s（%s）"
             % (rep["block"][:8].hex().upper(), rep["block"][-16:].hex().upper(),
                "00 01 FF…00 结构正确" if rep["pad_ok"] else "填充结构异常"))
    if rep["digest_info_at"] >= 0:
        L.append("DigestInfo: SHA1 (1.3.14.3.2.26) @ 偏移 %d" % rep["digest_info_at"])
    else:
        L.append("DigestInfo: 未找到（签名可能不是标准 PKCS#1 v1.5）")
    L.append("签名内 SHA1: %s" % rep["embedded_hash"].hex().upper())
    L.append("文件  SHA1: %s" % rep["file_hash"].hex().upper())
    L.append("老工具判据（末尾 20 字节 == 文件 SHA1）: %s"
             % ("Verified OK" if rep["raw_match"] else "Verification Failure"))
    L.append("严格 PKCS#1 v1.5 验签: %s%s"
             % ("OK" if rep["standard_ok"] else "FAIL",
                "" if rep["standard_ok"] else "（" + rep["standard_err"] + "）"))
    L.append("两条目    : " + ("有效 —— 证书条目与签名条目都匹配当前 Exec，无需重制"
                               if rep["raw_match"] else
                               "已失效 —— Exec 内容变了，证书与签名两条必须一起重制"))
    if compare_der:
        other = cert_brief(compare_der)
        same = other["sha1"] == c["sha1"]
        L.append("")
        L.append("— 对比另一张证书 —")
        L.append("对方 SHA1 : %s（%s）" % (other["sha1"], other["subject"]))
        L.append("是否同一张: %s%s" % ("是" if same else "否",
                                    "" if same else "，说明包内证书已被替换"))
        if rep.get("sig_bytes"):
            try:
                other["pub"].verify(rep["sig_bytes"], rep["data"],
                                    padding.PKCS1v15(), hashes.SHA1())
                L.append("用对方证书验本包签名: OK（私钥仍是同一把）")
            except Exception:
                L.append("用对方证书验本包签名: FAIL（私钥已更换）")
    if root_der:
        root = cert_brief(root_der)
        L.append("")
        L.append("— 链验证 —")
        L.append("域根      : %s（SHA1 %s）" % (root["subject"], root["sha1"]))
        L.append("链结论    : %s" % ("包内证书由该域根签发" if rep.get("chain_ok") else
                                    rep.get("chain_msg", "无法验证")))
    return L


def _mpkg_members(path: str) -> dict:
    out = {}
    with tarfile.open(path, "r:*") as tf:
        for m in tf.getmembers():
            if m.isfile():
                out[m.name] = tf.extractfile(m).read()
    return out


def find_desktop(datas: dict) -> str | None:
    for name in datas:
        if name.endswith(".desktop") and b"EzXApp-Certificate" in datas[name]:
            return name
    return None


def find_exec(datas: dict, desk: str, exec_name: str) -> str | None:
    """定位 Exec 指向的成员：优先 desktop 同级，且跳过 0 字节的伪文件。"""
    base = os.path.dirname(desk)
    cands = []
    if base:
        cands.append(base + "/" + exec_name)
    cands.append(exec_name)
    for c in cands:
        if c in datas and len(datas[c]) > 0:
            return c
    for name in datas:
        if (name.endswith("/" + exec_name) or name == exec_name) and len(datas[name]) > 0:
            return name
    return None


def verify_mpkg(path: str, root_der: bytes | None = None, compare_official: bool = True) -> list[str]:
    """从 mpkg 里取 .desktop → 取证书与签名 → 对包内 Exec 文件复刻 rsa-src 的校验。"""
    try:
        datas = _mpkg_members(path)
    except Exception as e:
        return ["打不开 mpkg：%s" % e]
    desk = find_desktop(datas)
    if not desk:
        return ["包内找不到含 EzXApp-Certificate 的 .desktop"]
    text = datas[desk].decode("utf-8", "replace")
    keys = parse_desktop(text)
    cert_b64 = keys.get("EzXApp-Certificate-1-1")
    sig_b64 = keys.get("EzXApp-Exec-RSA-SHA1")
    if not cert_b64 or not sig_b64:
        return ["desktop（%s）缺少签名键值" % desk]
    exe_raw = desktop_exec_name(text) or ""
    exe_name = find_exec(datas, desk, exe_raw)
    if not exe_name:
        return [".desktop 的 Exec=%s 在包内不存在" % exe_raw]

    try:
        cert_der = base64.b64decode(cert_b64)
        sig = base64.b64decode(sig_b64)
    except Exception as e:
        return ["键值不是合法 Base64：%s" % e]
    data = datas[exe_name]

    rep = signature_report(cert_der, sig, data, label=desk)
    rep["sig_bytes"] = sig
    rep["data"] = data
    rep["cert_der_bytes"] = cert_der
    if root_der:
        try:
            leaf_cert = x509.load_der_x509_certificate(cert_der)
            root_pub = x509.load_der_x509_certificate(root_der).public_key()
            root_pub.verify(leaf_cert.signature, leaf_cert.tbs_certificate_bytes,
                            padding.PKCS1v15(), hashes.SHA1())
            rep["chain_ok"] = True
        except Exception as e:
            rep["chain_ok"] = False
            rep["chain_msg"] = "包内证书不是该域根签发的（%s）" % type(e).__name__

    lines = verification_lines(rep, exe_name, root_der,
                               compare_der=official_leaf_der() if compare_official else None)
    try:
        v = cert_validity(cert_der)
        k = known_app(hashlib.sha1(data).hexdigest())
        if k:
            lines.append("已知应用  : 该 Exec 的 SHA1 与官方「%s」（%s）一致" % (k["name"], k["exec"]))
        lines.append("证书有效期: %s ~ %s（%s；设备不校验日期）" % (
            v["not_before"].strftime("%Y-%m-%d"), v["not_after"].strftime("%Y-%m-%d"),
            "已过期" if v["expired"] else ("未生效" if v["not_yet"] else "有效")))
    except Exception:
        pass
    lines.insert(0, "mpkg      : %s（%d 个成员）" % (path, len(datas)))
    return lines


def verify_desktop(path: str, exe_path: str | None = None,
                   root_der: bytes | None = None, compare_official: bool = True) -> list[str]:
    """.desktop 单独校验：Exec 默认取同目录下同名文件。"""
    text = open(path, "rb").read().decode("utf-8", "replace")
    keys = parse_desktop(text)
    cert_b64 = keys.get("EzXApp-Certificate-1-1")
    sig_b64 = keys.get("EzXApp-Exec-RSA-SHA1")
    if not cert_b64 or not sig_b64:
        return ["这个 .desktop 里没有 EzXApp-Certificate-1-1 / EzXApp-Exec-RSA-SHA1"]
    exe_raw = desktop_exec_name(text) or ""
    if not exe_path:
        cand = os.path.join(os.path.dirname(os.path.abspath(path)), exe_raw)
        exe_path = cand if os.path.isfile(cand) else None
    if not exe_path or not os.path.isfile(exe_path):
        return ["找不到 Exec 指向的程序：%s（请手动指定）" % exe_raw]
    data = open(exe_path, "rb").read()
    cert_der = base64.b64decode(cert_b64)
    sig = base64.b64decode(sig_b64)
    rep = signature_report(cert_der, sig, data, label=os.path.basename(path))
    rep["sig_bytes"] = sig
    rep["data"] = data
    rep["cert_der_bytes"] = cert_der
    if root_der:
        root = cert_brief(root_der)
        try:
            leaf = x509.load_der_x509_certificate(cert_der)
            root["pub"].verify(leaf.signature, leaf.tbs_certificate_bytes,
                               padding.PKCS1v15(), hashes.SHA1())
            rep["chain_ok"] = True
        except Exception:
            rep["chain_ok"] = False
            rep["chain_msg"] = "包内证书不是该域根签发的"
    lines = verification_lines(rep, exe_path, root_der,
                              compare_der=official_leaf_der() if compare_official else None)
    try:
        v = cert_validity(cert_der)
        k = known_app(hashlib.sha1(data).hexdigest())
        if k:
            lines.append("已知应用  : 该 Exec 的 SHA1 与官方「%s」（%s）一致" % (k["name"], k["exec"]))
        lines.append("证书有效期: %s ~ %s（%s；设备不校验日期）" % (
            v["not_before"].strftime("%Y-%m-%d"), v["not_after"].strftime("%Y-%m-%d"),
            "已过期" if v["expired"] else ("未生效" if v["not_yet"] else "有效")))
    except Exception:
        pass
    return lines


# ---------------------------------------------------------------- 证书 / 密钥解析（GUI 展示用）
EXT_NAME = {
    OID_SKI: "SubjectKeyIdentifier",
    OID_AKI: "AuthorityKeyIdentifier",
    OID_BC: "BasicConstraints",
    OID_KU: "KeyUsage",
    OID_EKU: "ExtendedKeyUsage",
    OID_NS_CERT_TYPE: "NetscapeCertType",
}
KU_BITS = [(0x80, "digitalSignature"), (0x40, "nonRepudiation"), (0x20, "keyEncipherment"),
           (0x10, "dataEncipherment"), (0x08, "keyAgreement"), (0x04, "keyCertSign"),
           (0x02, "cRLSign"), (0x01, "encipherOnly")]
NS_BITS = [(0x80, "SSL client"), (0x40, "SSL server"), (0x20, "S/MIME"), (0x10, "Object signing"),
           (0x08, "Reserved"), (0x04, "SSL CA"), (0x02, "S/MIME CA"), (0x01, "Object signing CA")]


def official_root_der() -> bytes:
    """固件自带的域根：DOMAIN.162-1（943 B，来自 _certmgt_domain.txt）。"""
    return base64.b64decode(ROOT_TEMPLATE_B64)


def official_leaf_der() -> bytes:
    """应用包内自带的签名证书：Signing Key 162-1-1（1029 B，来自 .desktop）。"""
    return base64.b64decode(LEAF_TEMPLATE_B64)


def cert_detail(der: bytes) -> dict:
    """把一张证书拆成可直接展示的字段（含公钥 N/E 与全部扩展）。"""
    c = x509.load_der_x509_certificate(der)
    sig_oid = c.signature_algorithm_oid
    pub = c.public_key()
    d = {
        "der_len": len(der),
        "sha1": hashlib.sha1(der).hexdigest().upper(),
        "sha256": hashlib.sha256(der).hexdigest().upper(),
        "subject": c.subject.rfc4514_string(),
        "issuer": c.issuer.rfc4514_string(),
        "serial": c.serial_number,
        "sig_alg": sig_oid.dotted_string,
        "not_before": c.not_valid_before_utc,
        "not_after": c.not_valid_after_utc,
        "self_signed": c.issuer == c.subject,
        "name_attrs": [],
        "exts": [],
        "pub": {},
    }
    for tag, nm in (("subject", c.subject), ("issuer", c.issuer)):
        for rdn in nm.rdns:
            for a in rdn:
                try:
                    stype = a._type.name if getattr(a, "_type", None) else "?"
                except Exception:
                    stype = "?"
                d["name_attrs"].append((tag, a.oid.dotted_string, a.oid._name,
                                        a.value if isinstance(a.value, str) else str(a.value), stype))

    if isinstance(pub, rsa.RSAPublicKey):
        pn = pub.public_numbers()
        d["pub"] = {"alg": "RSA", "bits": pub.key_size, "n": pn.n, "e": pn.e}

    for e in c.extensions:
        oid = e.oid.dotted_string
        item = {"oid": oid, "name": EXT_NAME.get(oid, e.oid._name), "critical": e.critical,
                "der": "", "text": ""}
        try:
            item["der"] = e.value.public_bytes().hex().upper()
        except Exception:
            item["der"] = getattr(e.value, "value_bytes", b"").hex().upper()
        v = e.value
        if oid == OID_SKI:
            item["text"] = v.digest.hex().upper()
        elif oid == OID_AKI:
            item["text"] = "keyid=" + (v.key_identifier or b"").hex().upper()
        elif oid == OID_KU:
            flags = []
            for attr in ("digital_signature", "content_commitment", "key_encipherment",
                         "data_encipherment", "key_agreement", "key_cert_sign",
                         "crl_sign", "encipher_only", "decipher_only"):
                try:
                    if getattr(v, attr):
                        flags.append(attr)
                except Exception:
                    pass
            item["text"] = " | ".join(flags)
        elif oid == OID_BC:
            item["text"] = "CA=%s%s" % (v.ca, "" if v.path_length is None else ", pathlen=%d" % v.path_length)
        elif oid == OID_EKU:
            item["text"] = ", ".join(o.dotted_string + (" (codeSigning)" if o.dotted_string == OID_CODE_SIGNING else "")
                                     for o in v)
        elif oid == OID_NS_CERT_TYPE:
            # 值本身已是 DER BIT STRING（03 02 0x00 <flags>），最后 1 字节是位标志
            try:
                raw = bytes.fromhex(item["der"])
            except ValueError:
                raw = b""
            if len(raw) >= 2:
                byte = raw[-1]
                bits = [n for m, n in NS_BITS if byte & m]
                item["text"] = "0x%02X = %s" % (byte, " | ".join(bits) or "无")
            else:
                item["text"] = "(无法解析)"
        else:
            item["text"] = "(未解析)"
        d["exts"].append(item)
    return d


def key_detail(key) -> dict:
    """私钥或公钥的完整数学参数（P/Q/N/E/D/DP/DQ/QINV）。"""
    priv = hasattr(key, "private_numbers")
    if priv:
        pn = key.private_numbers()
        pubnums = pn.public_numbers
        out = {"kind": "私钥（含 P/Q/D 与 CRT 参数）", "bits": key.key_size,
               "n": pubnums.n, "e": pubnums.e, "p": pn.p, "q": pn.q, "d": pn.d,
               "dp": pn.dmp1, "dq": pn.dmq1, "qinv": pn.iqmp}
        out["pem"] = key.private_bytes(serialization.Encoding.PEM,
                                       serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption())
        out["pem_type"] = "PRIVATE KEY (PKCS#8)"
        pubkey = key.public_key()
    else:
        pubnums = key.public_numbers()
        out = {"kind": "公钥（仅 N / E）", "bits": key.key_size, "n": pubnums.n, "e": pubnums.e}
        out["pem"] = key.public_bytes(serialization.Encoding.PEM,
                                      serialization.PublicFormat.SubjectPublicKeyInfo)
        out["pem_type"] = "PUBLIC KEY (SPKI)"
        pubkey = key
    out["der"] = pubkey.public_bytes(serialization.Encoding.DER,
                                     serialization.PublicFormat.SubjectPublicKeyInfo)
    out["fingerprint"] = hashlib.sha1(out["der"]).hexdigest().upper()
    return out


def hex_block(v: int, indent: str = "    ", width: int = 64) -> str:
    """大整数按每行 width 个十六进制字符排版，便于人工核对 N/D。"""
    h = "%X" % v
    if len(h) % 2:
        h = "0" + h
    lines = [h[i:i + width] for i in range(0, len(h), width)]
    return ("\n" + indent).join(lines)


def load_cert_any(path: str) -> bytes:
    """读证书文件（PEM 或 DER），统一返回 DER。"""
    raw = open(path, "rb").read()
    if b"-----BEGIN" in raw:
        return x509.load_pem_x509_certificate(raw).public_bytes(serialization.Encoding.DER)
    return raw


def load_key_any(path: str):
    """读私钥或公钥文件（PEM/DER），返回 cryptography 密钥对象。"""
    raw = open(path, "rb").read()
    if b"PRIVATE KEY" in raw:
        return serialization.load_pem_private_key(raw, password=None)
    if b"PUBLIC KEY" in raw:
        return serialization.load_pem_public_key(raw)
    try:
        return serialization.load_der_private_key(raw, password=None)
    except Exception:
        pass
    try:
        return serialization.load_der_public_key(raw)
    except Exception:
        raise ValueError("无法识别的密钥文件（既非 PEM 私钥/公钥，也非 DER）")


def pem_of(der: bytes) -> bytes:
    return x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM)


def compare_with_official(mine_der: bytes, which: str = "root") -> list[tuple]:
    """把自造证书与官方同角色证书逐项比对，返回 (项目, 官方, 本工具) 列表。"""
    ref = official_root_der() if which == "root" else official_leaf_der()
    a, b = cert_detail(ref), cert_detail(mine_der)
    rows = [
        ("DER 长度", "%d B" % a["der_len"], "%d B" % b["der_len"]),
        ("Subject", a["subject"], b["subject"]),
        ("Issuer", a["issuer"], b["issuer"]),
        ("序列号", "%X" % a["serial"], "%X" % b["serial"]),
        ("有效期起", a["not_before"].strftime("%Y-%m-%d %H:%M:%S"), b["not_before"].strftime("%Y-%m-%d %H:%M:%S")),
        ("有效期止", a["not_after"].strftime("%Y-%m-%d %H:%M:%S"), b["not_after"].strftime("%Y-%m-%d %H:%M:%S")),
        ("签名算法", a["sig_alg"], b["sig_alg"]),
        ("公钥 N 位数", str(a["pub"].get("bits")), str(b["pub"].get("bits"))),
        ("公钥 E", str(a["pub"].get("e")), str(b["pub"].get("e"))),
        ("证书 SHA1 前 16", a["sha1"][:16], b["sha1"][:16]),
        ("扩展顺序", " / ".join(x["name"] for x in a["exts"]), " / ".join(x["name"] for x in b["exts"])),
    ]
    for i in range(max(len(a["exts"]), len(b["exts"]))):
        ea = a["exts"][i] if i < len(a["exts"]) else {"name": "-", "critical": "", "text": "-"}
        eb = b["exts"][i] if i < len(b["exts"]) else {"name": "-", "critical": "", "text": "-"}
        rows.append(("扩展[%d]" % (i + 1), "%s %s: %s" % (ea["name"], ea["critical"], ea["text"]),
                     "%s %s: %s" % (eb["name"], eb["critical"], eb["text"])))
    return rows


# ---------------------------------------------------------------- 通用字段工具
EKU_OIDS = {
    "codeSigning": OID_CODE_SIGNING,
    "serverAuth": "1.3.6.1.5.5.7.3.1",
    "clientAuth": "1.3.6.1.5.5.7.3.2",
    "emailProtection": "1.3.6.1.5.5.7.3.4",
    "timeStamping": "1.3.6.1.5.5.7.3.8",
    "any": "2.5.29.37.0",
}


def attrs_of_name(name) -> list:
    """x509 Name → [(dotted_oid, value, tag)]；值全为可打印 ASCII 时用 PrintableString。"""
    out = []
    for rdn in name.rdns:
        for atv in rdn:
            val = atv.value
            if isinstance(val, bytes):
                val = val.decode("utf-8", "replace")
            val = str(val)
            ok = all(32 <= ord(ch) < 127 for ch in val)
            out.append((atv.oid.dotted_string, val, PRN if ok else UTF8))
    return out


def common_attrs(o="Motorola Inc", ou="Mobile Devices", c="US",
                 st="Illinois", l="Libertyville") -> list:
    return [(OID_C, c, PRN), (OID_ST, st, PRN), (OID_L, l, PRN),
            (OID_O, o, PRN), (OID_OU, ou, PRN)]


def cn_attr(cn: str) -> tuple:
    ok = all(32 <= ord(ch) < 127 for ch in cn)
    return (OID_CN, cn, PRN if ok else UTF8)


# ---------------------------------------------------------------- 自定义证书链
class CustomChain:
    """任意层数的 RSA/SHA1 证书链：第 0 层自签根 CA，末层为终端证书。

    names 给出每层的 CN，顺序为由根到叶，至少两层。
    """

    def __init__(self, names, bits=2048, o="Motorola Inc", ou="Mobile Devices",
                 c="US", st="Illinois", l="Libertyville", serial_start=0x06A5,
                 nb=None, na=None, leaf_eku="codeSigning", ns_cert_type=False,
                 middle_eku=None):
        names = [str(x).strip() for x in names if str(x).strip()]
        if len(names) < 2:
            raise ValueError("至少需要两层（根 + 终端）")
        self.names = names
        self.bits = int(bits)
        self.o, self.ou, self.c, self.st, self.l = o, ou, c, st, l
        self.serial_start = int(serial_start)
        self.nb = nb or EXTENDED_ROOT_VALID[0]
        self.na = na or EXTENDED_ROOT_VALID[1]
        self.leaf_eku = leaf_eku
        self.ns_cert_type = bool(ns_cert_type)
        self.middle_eku = middle_eku

    def _attrs(self, cn):
        return common_attrs(self.o, self.ou, self.c, self.st, self.l) + [cn_attr(cn)]

    def generate(self):
        n = len(self.names)
        self.keys = [rsa.generate_private_key(public_exponent=65537, key_size=self.bits)
                     for _ in range(n)]
        self.ders = []
        prev_subject, prev_ski = None, None
        for i, cn in enumerate(self.names):
            subject = self._attrs(cn)
            spki = spki_of(self.keys[i])
            ski = ski_of(spki)
            serial = self.serial_start + i
            if i == 0:
                issuer, signer = subject, self.keys[0]
                exts = [ext(OID_SKI, False, d_octstr(ski)),
                        ext(OID_BC, True, d_seq(d_bool(True), d_int(max(0, n - 2)))),
                        ext(OID_KU, True, ku_der(0, 5, 6))]
            elif i < n - 1:
                issuer, signer = prev_subject, self.keys[i - 1]
                exts = [ext(OID_SKI, False, d_octstr(ski)),
                        ext(OID_AKI, False, d_seq(tlv(0x80, prev_ski))),
                        ext(OID_BC, True, d_seq(d_bool(True), d_int(max(0, n - 2 - i)))),
                        ext(OID_KU, True, ku_der(0, 5, 6))]
                if self.middle_eku:
                    exts.append(ext(OID_EKU, False, d_seq(d_oid(EKU_OIDS[self.middle_eku]))))
            else:
                issuer, signer = prev_subject, self.keys[i - 1]
                exts = [ext(OID_AKI, False, d_seq(tlv(0x80, prev_ski))),
                        ext(OID_BC, True, d_seq()),
                        ext(OID_KU, True, ku_der(0, 1, 2))]
                if self.leaf_eku:
                    exts.append(ext(OID_EKU, False, d_seq(d_oid(EKU_OIDS[self.leaf_eku]))))
                if self.ns_cert_type:
                    exts.append(ext(OID_NS_CERT_TYPE, False, ku_der(3)))
            der = build_cert(serial=serial, subject_attrs=subject, issuer_attrs=issuer,
                             nb=self.nb, na=self.na, spki_der=spki, exts=exts,
                             signer_key=signer)
            self.ders.append(der)
            prev_subject, prev_ski = subject, ski
        self.root_der = self.ders[0]
        self.leaf_der = self.ders[-1]
        return self

    def verify_structure(self) -> list[str]:
        msgs = []
        for i in range(1, len(self.ders)):
            parent = x509.load_der_x509_certificate(self.ders[i - 1])
            child = x509.load_der_x509_certificate(self.ders[i])
            parent.public_key().verify(child.signature, child.tbs_certificate_bytes,
                                       padding.PKCS1v15(), hashes.SHA1())
            msgs.append("层 %d「%s」由层 %d 签发，签名校验通过"
                        % (i, self.names[i], i - 1))
            if child.issuer.rfc4514_string() != parent.subject.rfc4514_string():
                msgs.append("警告：层 %d 的 issuer 与上层 subject 不一致" % i)
        root_c = x509.load_der_x509_certificate(self.ders[0])
        msgs.append("根是否自签：%s" % (
            "是" if root_c.issuer.rfc4514_string() == root_c.subject.rfc4514_string() else "否"))
        for i, d in enumerate(self.ders):
            c = x509.load_der_x509_certificate(d)
            ca = c.extensions.get_extension_for_oid(x509.ObjectIdentifier(OID_BC)).value.ca
            msgs.append("层 %d 长度 %d B，CA=%s，序列号 %X" % (i, len(d), ca, c.serial_number))
        return msgs

    def dump(self, outdir: str) -> dict:
        paths = {}
        for sub in ("keys", "certs"):
            os.makedirs(os.path.join(outdir, sub), exist_ok=True)
        for i, (cn, key, der) in enumerate(zip(self.names, self.keys, self.ders)):
            safe = re.sub(r"[^0-9A-Za-z_.-]+", "_", cn)[:60] or ("layer%d" % i)
            name = "%02d_%s" % (i, safe)
            kp = os.path.join(outdir, "keys", name + ".key.pem")
            with open(kp, "wb") as f:
                f.write(key.private_bytes(serialization.Encoding.PEM,
                                          serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
            cp = os.path.join(outdir, "certs", name + ".cer")
            with open(cp, "wb") as f:
                f.write(x509.load_der_x509_certificate(der).public_bytes(
                    serialization.Encoding.PEM))
            dp = os.path.join(outdir, "certs", name + ".der")
            with open(dp, "wb") as f:
                f.write(der)
            paths[name] = {"key": kp, "pem": cp, "der": dp}
        return paths


# ---------------------------------------------------------------- 复刻证书
def clone_cert(template_der: bytes, new_key, signer_key=None, signer_der=None,
               keep_serial=True, serial=None, keep_validity=True,
               nb=None, na=None, force_self_signed=False) -> dict:
    """按一张模板证书逐字段复刻：字段照抄，公钥换成 new_key，重新签名。

    - 模板自签（iss == sub）：issuer 跟随新 subject，用 new_key 自签。
    - 模板非自签：必须给 signer_key（签发者私钥）+ signer_der（签发者证书），
      issuer 取签发者证书的 subject，AKI 取签发者证书的 SKI。
    """
    tpl = x509.load_der_x509_certificate(template_der)
    subj_attrs = attrs_of_name(tpl.subject)
    self_signed = tpl.issuer.rfc4514_string() == tpl.subject.rfc4514_string()
    notes = []

    if self_signed or force_self_signed:
        signer = new_key
        iss_attrs = subj_attrs
        signer_ski = ski_of(spki_of(new_key))
        if self_signed:
            notes.append("模板为自签证书 → 复刻后仍自签（issuer = subject）")
        else:
            notes.append("模板原为「%s」签发，已强制改为自签（issuer = 新 subject）" % tpl.issuer)
        self_signed = True
    else:
        if signer_key is None:
            raise ValueError("模板不是自签证书，必须提供签发者私钥与签发者证书")
        signer = signer_key
        if signer_der:
            sc = x509.load_der_x509_certificate(signer_der)
            iss_attrs = attrs_of_name(sc.subject)
            try:
                signer_ski = sc.extensions.get_extension_for_oid(
                    x509.ObjectIdentifier(OID_SKI)).value.digest
            except Exception:
                signer_ski = ski_of(spki_of(sc.public_key()))
        else:
            iss_attrs = attrs_of_name(tpl.issuer)
            signer_ski = ski_of(spki_of(signer.public_key()))
        notes.append("模板不是自签证书 → 由给定签发者私钥重签")

    new_serial = tpl.serial_number if keep_serial else (serial if serial is not None else tpl.serial_number)
    if keep_validity:
        nbf = tpl.not_valid_before_utc
        naf = tpl.not_valid_after_utc
    else:
        nbf = nb or tpl.not_valid_before_utc
        naf = na or tpl.not_valid_after_utc

    spki = spki_of(new_key)
    new_ski = ski_of(spki)
    exts = []
    for e in tpl.extensions:
        oid = e.oid.dotted_string
        try:
            val_der = e.value.public_bytes()
        except Exception:
            val_der = getattr(e.value, "value_bytes", None)
        if oid == OID_SKI:
            exts.append(ext(OID_SKI, e.critical, d_octstr(new_ski)))
            notes.append("KeyIdentifier(SKI) 已按新公钥重算")
            continue
        if oid == OID_AKI:
            exts.append(ext(OID_AKI, e.critical, d_seq(tlv(0x80, signer_ski))))
            notes.append("AuthorityKeyIdentifier 已改指向新签发者")
            continue
        if val_der is None:
            notes.append("扩展 %s 无法取原始值，已跳过" % oid)
            continue
        exts.append(ext(oid, e.critical, val_der))
        notes.append("扩展 %s 原文照抄%s" % (oid, "（critical）" if e.critical else ""))

    der = build_cert(serial=new_serial, subject_attrs=subj_attrs, issuer_attrs=iss_attrs,
                     nb=nbf, na=naf, spki_der=spki, exts=exts, signer_key=signer)
    # 自检：签名可验通
    issue = x509.load_der_x509_certificate(der)
    verifier = (signer.public_key() if not self_signed else new_key.public_key())
    verifier.verify(issue.signature, issue.tbs_certificate_bytes,
                    padding.PKCS1v15(), hashes.SHA1())
    return {"der": der, "notes": notes, "self_signed": self_signed,
            "serial": issue.serial_number,
            "subject": issue.subject.rfc4514_string(),
            "issuer": issue.issuer.rfc4514_string(),
            "not_before": issue.not_valid_before_utc, "not_after": issue.not_valid_after_utc}


# ---------------------------------------------------------------- .desktop 注册文件
# MScreen / 信安易卫士 桌面项：字段顺序照用户提供的原文件
DESKTOP_SIG_MS = (
    "Wm6nnZ9LKUuLtCYe855s/3/A3X5C3s8B3an0c/CI3z3cTi10z9wQA8iJt7OufCSTXoiSdebvKO9+MeAfagV7J99EDbzjg"
    "v9BQwg7PJXcUuK9Ihh7UPZ9ADjmtI6o8e+iTk65NzrKo7z8dMZ42nwE5bwDRiIGhbu5ga2pVbb2whN2C9bmtpsew8MQGlN2y"
    "LuP7mpyUiIK0IJ2DV8gnnIDRrPwSeAYqIR6p99ajNhsr5dfChG9rcxjUpRXBBPsO2o/E78r1MiboASDKhe77q4YV1JR5z"
    "2QwBtWYxrhB9g76bqmp/TrTJYgmUK2hQ6QCPzc8Z9bVcqZpJgtfxhShU6pug=="
)

DESKTOP_HEAD_MS = """[Desktop Entry]
BigIcon=b.png
Comment=MScreen
Exec=MCleaner
Icon=s.png
Name=信安易卫士
OsVersion=1
Shared=1
Group=1
Daemon=1
Vendor=Beijing Mobile Security Technology Co., Ltd.
"""


def _default_desktop_template() -> str:
    """默认桌面项：字段照 MScreen 原文，证书段用内嵌官方签名证书（1029 B）的 Base64。"""
    cert_b64 = base64.b64encode(official_leaf_der()).decode()
    return DESKTOP_HEAD_MS + "EzXApp-Exec-RSA-SHA1=%s\nEzXApp-Certificate-1-1=%s\n" % (
        DESKTOP_SIG_MS, cert_b64)


# FileMgr 那套字段（v1.1 起的默认项，保留以便对照与快速切换）
DESKTOP_TEMPLATE_FILEMGR = """[Desktop Entry]
Type = 2
Attribute = 1
Daemon = 0
MassStorageStatus = 1
BigIcon =  Home_FileManager_B.gif
Icon =  Home_FileManager_S.gif
AniIcon = Home_FileManager_ani.gif
AppID = {9faafa35-0688-4529-8310-04f215cb2d0c}
LockEnabled = 1
FixedPosition = 0
FixedAllPosition = 0
Directory = mystuff
Exec = mystuff
Args = 
UserID = ezx
GroupID = ezx
Name = FileMgr
"""

DESKTOP_TEMPLATE = _default_desktop_template()

DESKTOP_KNOWN = {
    "Type", "Attribute", "Daemon", "MassStorageStatus", "BigIcon", "Icon", "AniIcon",
    "AppID", "LockEnabled", "FixedPosition", "FixedAllPosition", "Directory",
    "Exec", "Args", "UserID", "GroupID", "Name", "Comment", "MimeType",
    "OsVersion", "Shared", "Group", "Vendor", "AniIcon",
    "EzXApp-Certificate-1-1", "EzXApp-Exec-RSA-SHA1",
}


def parse_desktop_all(text: str) -> list:
    """宽松解析：返回 [(section, key, value)]，保留出现顺序与空值。"""
    rows, section = [], ""
    for line in text.replace("\r\n", "\n").split("\n"):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("[") and s.endswith("]"):
            section = s[1:-1]
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            rows.append((section, k.strip(), v.strip()))
    return rows


def validate_desktop(text: str) -> list[str]:
    issues = []
    if "[Desktop Entry]" not in text.replace("\r\n", "\n"):
        issues.append("缺少 [Desktop Entry] 段头，设备端不会识别该文件")
    rows = parse_desktop_all(text)
    if not rows:
        issues.append("没有任何 key = value 行")
        return issues
    keys = [k for _, k, _ in rows]
    for k in set(keys):
        if keys.count(k) > 1:
            issues.append("键 %s 重复出现 %d 次" % (k, keys.count(k)))
    d = {k: v for _, k, v in rows}
    if "Type" not in d:
        issues.append("提示：未写 Type（原厂 MScreen 桌面项同样省略此项；桌面不显示时补 Type = 2）")
    if not d.get("Exec"):
        issues.append("Exec 为空，桌面项点击后无程序可启动")
    if not d.get("Name"):
        issues.append("Name 为空，桌面显示名会留白")
    appid = d.get("AppID", "")
    if appid and not (appid.startswith("{") and appid.endswith("}")):
        issues.append("AppID 建议写成 {uuid} 形式")
    if "Args" in d and d["Args"] == "":
        pass  # 空参数合法
    for k in keys:
        if k not in DESKTOP_KNOWN:
            issues.append("未知键 %s（会照写，设备是否识别需实测）" % k)
    return issues


def desktop_build(fields: dict, order: list | None = None, sep: str = " = ") -> str:
    """按给定顺序（缺省用 DESKTOP_TEMPLATE 的顺序）输出 [Desktop Entry] 文本。

    sep 控制键值分隔符：原厂两种写法都有（"key = value" 与 "key=value"）。
    """
    order = order or [k for _, k, _ in parse_desktop_all(DESKTOP_TEMPLATE)]
    lines = ["[Desktop Entry]"]
    for k in order:
        if k in fields:
            lines.append("%s%s%s" % (k, sep, fields[k]))
    for k, v in fields.items():
        if k not in order:
            lines.append("%s%s%s" % (k, sep, v))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- 注册三件套（SysRegistry / SysMenuTree / SysMime）

# 真机 /usr/SYSqtapp/am 的三份注册表里，7 个分类与根节点的 UUID
REG_ROOT = "2a58c0d6-05c6-45aa-8938-63059d41a4e9"
REG_CATEGORIES = [
    ("All", "cb839c8f-72c3-42ac-bf17-b01080cb5705"),
    ("Office", "e8c83dac-db4e-4fb5-98a6-61de1998b277"),
    ("Multimedia", "b18dbbd2-503a-4442-9308-5575ee38c210"),
    ("Extra", "51f2cb88-3040-4f00-b66c-c4bb974e4d18"),
    ("Games", "67dc1191-2928-4938-abce-1a73cb5ce490"),
    ("User1", "48973844-3955-4323-b5a0-f69435a1dba0"),
    ("User2", "3bb7f1b5-12bb-4b79-985b-96436e094256"),
]


def registry_section(app_uuid: str, name: str, exec_name: str, directory: str = "",
                     icon: str = "", bigicon: str = "", ani_icon: str = "",
                     type_: int = 2, attribute: int = 1, daemon: int = 0,
                     user_id: str = "ezx", group_id: str = "ezx",
                     lock: int = 1, fixed: int = 0, fixed_all: int = 0,
                     args: str = "", extra: dict | None = None) -> str:
    """生成 SysRegistry 里的一段（顺序照真机：Type/Attribute/图标/Lock/Name/Directory/Exec…）。"""
    L = ["[%s]" % app_uuid]
    L.append("Type = %d" % type_)
    L.append("Attribute = %d" % attribute)
    L.append("BigIcon = %s" % bigicon)
    L.append("Icon = %s" % icon)
    if ani_icon:
        L.append("AniIcon = %s" % ani_icon)
    L.append("LockEnabled = %d" % lock)
    L.append("FixedPosition = %d" % fixed)
    L.append("FixedAllPosition = %d" % fixed_all)
    L.append("Name = %s" % name)
    if directory:
        L.append("Directory = %s" % directory)
    if exec_name:
        L.append("Exec = %s" % exec_name)
    if args:
        L.append("Args = %s" % args)
    L.append("UserID = %s" % user_id)
    L.append("GroupID = %s" % group_id)
    L.append("Daemon = %d" % daemon)
    for k, v in (extra or {}).items():
        L.append("%s = %s" % (k, v))
    return "\n".join(L) + "\n"


def menutree_section(cat_uuid: str, app_uuid: str, existing: str = "") -> str:
    """生成 SysMenuTree 段。existing 传该分类原来的 Items 行时，会追加到末尾而不是覆盖。"""
    items = [x for x in existing.replace("Items", "").replace("=", "").split(";") if x.strip()]
    items.append(app_uuid)
    return "[%s]\nItems = %s\n" % (cat_uuid, ";".join(items))


def mime_section(mime: str, app_uuid: str, default: bool = True) -> str:
    """生成 SysMime 段：AppList 为候选列表，AppID 为默认打开程序。"""
    body = "[%s]\nAppList = {%s};\n" % (mime, app_uuid)
    if default:
        body += "AppID = {%s}\n" % app_uuid
    return body


def registry_bundle(app_uuid: str, name: str, exec_name: str, directory: str = "",
                    category: str = "Extra", mimes=None, **kw) -> dict:
    """一次生成三份补丁文本，键为文件名。"""
    cat_uuid = dict(REG_CATEGORIES).get(category, dict(REG_CATEGORIES)["Extra"])
    out = {
        "SysRegistry": registry_section(app_uuid, name, exec_name, directory, **kw),
        "SysMenuTree": menutree_section(cat_uuid, app_uuid),
        "SysMime": "",
    }
    if mimes:
        out["SysMime"] = "\n".join(mime_section(m, app_uuid, i == 0)
                                   for i, m in enumerate(mimes))
    return out


# ---------------------------------------------------------------- 链备份仓库
def app_dir() -> str:
    """软件所在目录：打包后是 EXE 所在目录，源码运行时是本文件所在目录。"""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def _pick_store() -> str:
    """备份放在软件运行目录下的 chains\\；该目录不可写时退回用户目录，避免备份丢失。"""
    cand = os.path.join(app_dir(), "chains")
    try:
        os.makedirs(cand, exist_ok=True)
        probe = os.path.join(cand, ".writable")
        with open(probe, "w", encoding="utf-8") as f:
            f.write("ok")
        os.remove(probe)
        return cand
    except Exception:
        return os.path.join(os.path.expanduser("~"), ".e6certchain", "chains")


CHAIN_STORE = _pick_store()


def _key_pem(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def save_chain(ch, store: str | None = None) -> dict:
    """把一条链（三张证书 + 三把私钥）落到仓库里，供以后直接加载。

    目录名取 域号-序列号-证书指纹前 8 位，同名重跑会覆盖同一目录（内容自洽）。
    """
    store = store or CHAIN_STORE
    os.makedirs(store, exist_ok=True)
    leaf_sha1 = hashlib.sha1(ch.leaf_der).hexdigest().upper()
    root_sha1 = hashlib.sha1(ch.root_der).hexdigest().upper()
    name = "%s-%03X-%s" % (ch.dom, ch.root_serial, leaf_sha1[:8])
    d = os.path.join(store, name)
    for sub in ("keys", "certs"):
        os.makedirs(os.path.join(d, sub), exist_ok=True)
    files = {}
    for tag, key, der in (("HAB_CA_%s" % ch.dom, ch.hab_key, ch.hab_der),
                          ("DOMAIN_%s-1" % ch.dom, ch.root_key, ch.root_der),
                          ("Signing_Key_%s-1-1" % ch.dom, ch.leaf_key, ch.leaf_der)):
        kp = os.path.join(d, "keys", tag + ".key.pem")
        cp = os.path.join(d, "certs", tag + ".cer")
        dp = os.path.join(d, "certs", tag + ".der")
        with open(kp, "wb") as f:
            f.write(_key_pem(key))
        with open(cp, "wb") as f:
            f.write(x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM))
        with open(dp, "wb") as f:
            f.write(der)
        files[tag] = {"key": "keys/%s.key.pem" % tag,
                      "pem": "certs/%s.cer" % tag,
                      "der": "certs/%s.der" % tag}
    meta = {
        "kind": "chain", "dir": name, "name": name,
        "created": datetime.datetime.now().isoformat(timespec="seconds"),
        "dom": ch.dom, "bits": ch.bits, "serial_seed": ch.root_serial,
        "extend_validity": bool(ch.extend_validity),
        "use_official_ski": bool(getattr(ch, "use_official_ski", False)),
        "root_sha1": root_sha1, "leaf_sha1": leaf_sha1,
        "subject": cert_brief(ch.leaf_der)["subject"], "files": files,
    }
    with open(os.path.join(d, "meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)
    back = dict(meta)
    back["dir"] = d        # 调用方要能直接 load：磁盘存目录名，返回绝对路径
    return back


def list_chains(store: str | None = None) -> list[dict]:
    """列出仓库里可加载的链，新的在前。"""
    store = store or CHAIN_STORE
    out = []
    if not os.path.isdir(store):
        return out
    for name in os.listdir(store):
        mp = os.path.join(store, name, "meta.json")
        if not os.path.isfile(mp):
            continue
        try:
            with open(mp, encoding="utf-8") as f:
                meta = json.load(f)
            meta["mtime"] = os.path.getmtime(mp)
            meta["dir"] = os.path.join(store, name)
            _fix_meta_paths(meta, meta["dir"])
            out.append(meta)
        except Exception:
            continue
    out.sort(key=lambda m: m.get("mtime", 0), reverse=True)
    return out


def _fix_meta_paths(meta: dict, d: str) -> None:
    """把 meta 里的目录/文件路径改成“相对当前 meta.json 所在目录”，用于换机/搬目录。"""
    files = meta.get("files") or {}
    for tag, ent in list(files.items()):
        if isinstance(ent, dict):
            new = {}
            for k, sub in (("key", "keys"), ("pem", "certs"), ("der", "certs")):
                rel = ent.get(k)
                if rel:
                    new[k] = os.path.join(d, sub, os.path.basename(rel))
            files[tag] = new
    meta["files"] = files


def fix_chain_store(store: str | None = None) -> int:
    """把仓库里所有 meta.json 的绝对路径改写成相对/当前路径，返回修复条数。"""
    store = store or CHAIN_STORE
    n = 0
    if not os.path.isdir(store):
        return 0
    for name in os.listdir(store):
        mp = os.path.join(store, name, "meta.json")
        if not os.path.isfile(mp):
            continue
        try:
            with open(mp, encoding="utf-8") as f:
                meta = json.load(f)
            meta["dir"] = name
            _fix_meta_paths(meta, os.path.join(store, name))
            with open(mp, "w", encoding="utf-8") as f:
                json.dump(meta, f, ensure_ascii=False, indent=2)
            n += 1
        except Exception:
            continue
    return n


def load_chain(path: str):
    """从仓库目录（或 meta.json 路径）还原可继续使用的 Chain 对象。"""
    mp = path if path.endswith(".json") else os.path.join(path, "meta.json")
    with open(mp, encoding="utf-8") as f:
        meta = json.load(f)
    d = os.path.dirname(mp)
    if meta.get("kind") != "chain":
        def _rd_cert(nm):
            return open(os.path.join(d, "certs", nm), "rb").read() \
                if nm and os.path.isfile(os.path.join(d, "certs", nm)) else None

        def _rd_key(nm):
            return load_key_any(os.path.join(d, "keys", nm)) \
                if nm and os.path.isfile(os.path.join(d, "keys", nm)) else None

        ch = ExternalChain(meta.get("dom") or "162",
                           open(os.path.join(d, "certs", meta.get("leaf_name")), "rb").read(),
                           load_key_any(os.path.join(d, "keys", meta.get("leaf_key_name"))),
                           _rd_cert(meta.get("root_name")),
                           _rd_cert(meta.get("hab_name")),
                           _rd_key(meta.get("hab_key_name")))
        ch.store_dir = d
        ch.note = meta.get("note") or ""
        return ch
    ch = Chain(meta["dom"], bits=meta.get("bits", 2048),
               serial_seed=meta.get("serial_seed"),
               extend_validity=meta.get("extend_validity", True),
               use_official_ski=meta.get("use_official_ski", False))
    ch.hab_key = load_key_any(os.path.join(d, "keys", "HAB_CA_%s.key.pem" % ch.dom))
    ch.hab_der = open(os.path.join(d, "certs", "HAB_CA_%s.der" % ch.dom), "rb").read()
    ch.root_key = load_key_any(os.path.join(d, "keys", "DOMAIN_%s-1.key.pem" % ch.dom))
    ch.root_der = open(os.path.join(d, "certs", "DOMAIN_%s-1.der" % ch.dom), "rb").read()
    ch.leaf_key = load_key_any(os.path.join(d, "keys", "Signing_Key_%s-1-1.key.pem" % ch.dom))
    ch.leaf_der = open(os.path.join(d, "certs", "Signing_Key_%s-1-1.der" % ch.dom), "rb").read()
    ch.store_dir = d
    return ch


def chain_from_dir(outdir: str, dom: str):
    """从一次 dump 出来的目录（keys/ certs/）还原 Chain，用于复用已导出的那套证书。"""
    ch = Chain(dom)
    kd, cd = os.path.join(outdir, "keys"), os.path.join(outdir, "certs")
    ch.hab_key = load_key_any(os.path.join(kd, "HAB_CA_%s.key.pem" % dom))
    ch.root_key = load_key_any(os.path.join(kd, "DOMAIN_%s-1.key.pem" % dom))
    ch.leaf_key = load_key_any(os.path.join(kd, "Signing_Key_%s-1-1.key.pem" % dom))
    ch.hab_der = open(os.path.join(cd, "HAB_CA_%s.der" % dom), "rb").read()
    ch.root_der = open(os.path.join(cd, "DOMAIN_%s-1.der" % dom), "rb").read()
    ch.leaf_der = open(os.path.join(cd, "Signing_Key_%s-1-1.der" % dom), "rb").read()
    root = x509.load_der_x509_certificate(ch.root_der)
    ch.root_serial = root.serial_number
    ch.leaf_serial = x509.load_der_x509_certificate(ch.leaf_der).serial_number
    ch.bits = ch.leaf_key.key_size
    ch.extend_validity = root.not_valid_after_utc.year > 2030
    ch.store_dir = outdir
    return ch


def chain_paths(ch) -> dict:
    """还原 dump 风格的路径表（指向仓库文件），供界面复用。缺的文件不列进去。"""
    d = getattr(ch, "store_dir", None) or ""
    paths = {}
    has = {"HAB_CA_%s" % ch.dom: getattr(ch, "hab_der", None) is not None,
           "DOMAIN_%s-1" % ch.dom: getattr(ch, "root_der", None) is not None,
           "Signing_Key_%s-1-1" % ch.dom: True}
    for tag in ("HAB_CA_%s" % ch.dom, "DOMAIN_%s-1" % ch.dom, "Signing_Key_%s-1-1" % ch.dom):
        if not has[tag]:
            continue
        paths[tag] = {"key": os.path.join(d, "keys", tag + ".key.pem"),
                      "pem": os.path.join(d, "certs", tag + ".cer"),
                      "der": os.path.join(d, "certs", tag + ".der")}
    paths["policy_entry"] = policy_entry(ch.dom, ch.root_der) if getattr(ch, "root_der", None) else ""
    paths["desktop_keys"] = {"EzXApp-Certificate-1-1": base64.b64encode(ch.leaf_der).decode()}
    return paths


def find_chain(dom: str, bits: int, serial_seed: int, extend_validity: bool,
               use_official_ski: bool = False, store: str | None = None) -> dict | None:
    """按参数找一条已经存在的链；参数不一致的不算，避免拿错链。"""
    for m in list_chains(store):
        if (m.get("kind") == "chain" and str(m.get("dom")) == str(dom)
                and int(m.get("bits", 0)) == int(bits)
                and int(m.get("serial_seed", -1)) == int(serial_seed)
                and bool(m.get("extend_validity")) == bool(extend_validity)
                and bool(m.get("use_official_ski")) == bool(use_official_ski)):
            return m
    return None


# ---------------------------------------------------------------- v2.8 Windows 证书工具 / PFX

def open_with_system(path: str) -> None:
    """交给 Windows 关联程序打开：.cer/.der → 系统证书查看器，.pfx → 导入向导。"""
    os.startfile(path)          # noqa: 仅 Windows


def open_cert_store(scope: str = "machine") -> None:
    """打开系统证书管理器：machine = certlm.msc，user = certmgr.msc。"""
    os.startfile("certlm.msc" if scope == "machine" else "certmgr.msc")


def make_pfx(cert_der: bytes, key, out: str, password: str | None = None,
             extra_certs: list[bytes] | None = None, friendly: str | None = None) -> dict:
    """把「证书 + 私钥（+ 可选中间/根证书）」打成 PKCS#12(.pfx)。"""
    from cryptography.hazmat.primitives.serialization import (pkcs12, BestAvailableEncryption, NoEncryption)
    from cryptography.x509.oid import NameOID
    cert = x509.load_der_x509_certificate(cert_der)
    cas = [x509.load_der_x509_certificate(c) for c in (extra_certs or []) if c]
    name = friendly
    if not name:
        try:
            name = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        except Exception:
            name = "E6 chain"
    enc = (BestAvailableEncryption(password.encode("utf-8"))
           if password else NoEncryption())
    blob = pkcs12.serialize_key_and_certificates(name.encode("utf-8"), key, cert,
                                                cas or None, enc)
    with open(out, "wb") as f:
        f.write(blob)
    return {"out": out, "size": len(blob), "encrypted": bool(password),
            "chain_len": len(cas), "subject": cert.subject.rfc4514_string()}


def read_pfx(path: str, password: str | None = None) -> dict:
    """读取 pfx：证书列表 + 是否带私钥 + 私钥位数。密码错抛 ValueError。"""
    from cryptography.hazmat.primitives.serialization import (pkcs12, BestAvailableEncryption, NoEncryption)
    with open(path, "rb") as f:
        blob = f.read()
    try:
        key, cert, cas = pkcs12.load_key_and_certificates(
            blob, password.encode("utf-8") if password else None)
    except Exception as e:
        raise ValueError("打不开这个 pfx：密码不对或文件损坏（%s）" % e)
    certs = ([cert] if cert else []) + list(cas or [])
    return {"key": key, "leaf": cert, "certs": certs, "chain_len": len(cas or []),
            "key_bits": key.key_size if key is not None else 0}


def pfx_lines(path: str, password: str | None = None) -> list[str]:
    """把 pfx 内容排成可读报告（每张证书 Subject / Issuer / 序列 / 有效期 / SHA1）。"""
    info = read_pfx(path, password)
    L = ["文件      : %s（%d B）" % (os.path.basename(path), os.path.getsize(path)),
         "私钥      : %s" % ("有，RSA %d 位" % info["key_bits"] if info["key"] else "没有（只含证书）"),
         "证书数量  : %d（含中间/根 %d）" % (len(info["certs"]), info["chain_len"]), ""]
    for i, c in enumerate(info["certs"], 1):
        b = cert_brief(c.public_bytes(serialization.Encoding.DER))
        L.append("[%d] %s" % (i, b["subject"]))
        L.append("    签发者 : %s" % b["issuer"])
        L.append("    序列号 : 0x%X    有效期 %s → %s"
                 % (b["serial"], b["nb"].strftime("%Y-%m-%d"), b["na"].strftime("%Y-%m-%d")))
        L.append("    SHA1   : %s" % b["sha1"])
    return L


def pfx_extract(path: str, password: str | None, outdir: str) -> dict:
    """把 pfx 里的证书与私钥导出成 PEM：cert_1.pem… / chain.pem / key.pem。"""
    info = read_pfx(path, password)
    os.makedirs(outdir, exist_ok=True)
    made = []
    for i, c in enumerate(info["certs"], 1):
        p = os.path.join(outdir, "cert_%d.pem" % i)
        with open(p, "wb") as f:
            f.write(c.public_bytes(serialization.Encoding.PEM))
        made.append(p)
    if info["certs"]:
        p = os.path.join(outdir, "chain.pem")
        with open(p, "wb") as f:
            for c in info["certs"]:
                f.write(c.public_bytes(serialization.Encoding.PEM))
        made.append(p)
    if info["key"] is not None:
        p = os.path.join(outdir, "key.pem")
        with open(p, "wb") as f:
            f.write(info["key"].private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()))
        made.append(p)
    return {"files": made, "count": len(info["certs"]),
            "key": bool(info["key"])}


# ---------------------------------------------------------------- v2.6 链对比 / 诊断

def _chain_meta_and_certs(d: str) -> tuple:
    mp = os.path.join(d, "meta.json")
    with open(mp, encoding="utf-8") as f:
        meta = json.load(f)
    certs = {}
    cd = os.path.join(d, "certs")
    dom = meta.get("dom")
    for tag, nm in (("HAB_CA", "HAB_CA_%s.der" % dom),
                    ("DOMAIN", "DOMAIN_%s-1.der" % dom),
                    ("Signing_Key", "Signing_Key_%s-1-1.der" % dom)):
        p = os.path.join(cd, nm)
        if os.path.isfile(p):
            certs[tag] = open(p, "rb").read()
    return meta, certs


def compare_chains(dir_a: str, dir_b: str) -> list[tuple]:
    """两条链逐字段对比，返回 [(层级, 字段, A值, B值, 是否相同)]，层级取 hd/ok/warn。"""
    ma, ca = _chain_meta_and_certs(dir_a)
    mb, cb = _chain_meta_and_certs(dir_b)
    out = [("hd", "链 A：%s" % ma.get("name"), "", "", True),
           ("hd", "链 B：%s" % mb.get("name"), "", "", True)]
    for key, label in (("kind", "类型"), ("dom", "域号"), ("bits", "位数"),
                       ("serial_seed", "域根序列号"), ("extend_validity", "有效期策略"),
                       ("leaf_sha1", "签名证书 SHA1"), ("root_sha1", "域根 SHA1"),
                       ("created", "生成时间"), ("note", "备注")):
        a, b = ma.get(key), mb.get(key)
        if key == "serial_seed":
            a = "%X" % int(a) if a is not None else ""
            b = "%X" % int(b) if b is not None else ""
        if key in ("extend_validity",):
            a = "延长" if a else "照官方"
            b = "延长" if b else "照官方"
        out.append(("ok" if str(a) == str(b) else "warn", label, str(a), str(b), str(a) == str(b)))
    for tag in ("HAB_CA", "DOMAIN", "Signing_Key"):
        da, db = ca.get(tag), cb.get(tag)
        if da is None and db is None:
            continue
        if da is None or db is None:
            out.append(("warn", tag, "有" if da else "无", "有" if db else "无", False))
            continue
        ba, bb = cert_brief(da), cert_brief(db)
        for key, label in (("subject", "Subject"), ("issuer", "Issuer"), ("sha1", "SHA1")):
            same = ba[key] == bb[key]
            out.append(("ok" if same else "warn", "%s.%s" % (tag, label),
                        ba[key][:80], bb[key][:80], same))
        na_, nb_ = ba["pub"].public_numbers(), bb["pub"].public_numbers()
        same_pub = (na_.n == nb_.n and na_.e == nb_.e)
        out.append(("ok" if same_pub else "warn", "%s.公钥 n/e" % tag,
                    "相同" if same_pub else "不同",
                    "相同" if same_pub else "不同", same_pub))
    diff = sum(1 for x in out if x[0] == "warn")
    out.append(("hd", "差异合计：%d 处" % diff, "", "", True))
    return out


def diag_bundle(out_zip: str, extra_files: list[str] | None = None,
                chains_root: str | None = None, notes: str = "") -> dict:
    """打一个诊断包：配置 + 各链的 meta + 可选日志/自检报告，便于排查。"""
    import zipfile
    n = 0
    with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as z:
        if notes:
            z.writestr("README.txt", notes)
            n += 1
        for p in (extra_files or []):
            if p and os.path.isfile(p):
                z.write(p, "files/" + os.path.basename(p))
                n += 1
        root = chains_root or CHAIN_STORE
        if os.path.isdir(root):
            for nm in os.listdir(root):
                d = os.path.join(root, nm)
                mp = os.path.join(d, "meta.json")
                if os.path.isfile(mp):
                    z.write(mp, "chains/%s/meta.json" % nm)
                    n += 1
                    for sub_nm in ("certs", "keys"):
                        sd = os.path.join(d, sub_nm)
                        if os.path.isdir(sd):
                            for f2 in os.listdir(sd):
                                if f2.endswith((".cer", ".der")):
                                    z.write(os.path.join(sd, f2), "chains/%s/%s/%s" % (nm, sub_nm, f2))
                                    n += 1
    return {"zip": out_zip, "entries": n,
            "size": os.path.getsize(out_zip) if os.path.isfile(out_zip) else 0}


# ---------------------------------------------------------------- v2.5 链管理与外部导入

class ExternalChain:
    """导入的现成链：只有签名证书（+ 可选域根），没有 HAB CA 与私钥。

    字段故意与 Chain 对齐，让签名流程可以直接用它的 leaf_der / leaf_key。
    """

    def __init__(self, dom, leaf_der, leaf_key, root_der=None, hab_der=None, hab_key=None):
        self.dom = str(dom)
        self.leaf_der = leaf_der
        self.leaf_key = leaf_key
        self.root_der = root_der
        self.hab_der = hab_der
        self.hab_key = hab_key
        self.root_key = None
        cert = x509.load_der_x509_certificate(leaf_der)
        self.leaf_serial = cert.serial_number
        self.root_serial = 0
        self.bits = leaf_key.key_size
        self.extend_validity = True
        self.use_official_ski = False
        self.kind = "imported" if root_der else "leaf-only"
        self.note = ""
        self.store_dir = ""
        self._cert = cert

    def verify_structure(self) -> list:
        out = ["导入链：只包含签名证书%s。" % ("与域根" if self.root_der else "")]
        out.append("签名证书 Subject：%s" % cert_brief(self.leaf_der)["subject"])
        out.append("签名证书序列号：%X，RSA %d 位，SHA1 %s"
                   % (self.leaf_serial, self.bits, cert_brief(self.leaf_der)["sha1"][:16]))
        if self.root_der:
            d = cert_detail(self.root_der)
            out.append("域根 Subject：%s（序列 %X）" % (d["subject"], d["serial"]))
            try:
                pub = x509.load_der_x509_certificate(self.root_der).public_key()
                pub.verify(self._cert.signature, self._cert.tbs_certificate_bytes,
                           padding.PKCS1v15(), self._cert.signature_hash_algorithm)
                out.append("签名证书确由该域根签发：是")
            except Exception as e:
                out.append("签名证书与该域根不匹配（%s）" % type(e).__name__)
        else:
            out.append("没有域根：签名可用，但设备侧链验证会失败，需要另配域根。")
        return out


def _guess_dom_from_cert(der: bytes) -> str:
    """从 Subject / Issuer 里的 DOMAIN.<n>-1 或 162 字样猜域号。"""
    import re
    try:
        txt = cert_brief(der)["subject"] + " | " + cert_brief(der)["issuer"]
    except Exception:
        return "162"
    m = re.search(r"Domain\s+EzX\s+Native\s+(\d+)", txt) or re.search(r"DOMAIN\.(\d+)-1", txt)
    return m.group(1) if m else "162"


def import_chain(leaf_path: str, key_path: str, root_path: str | None = None,
                 dom: str | None = None, store: str | None = None, note: str = "",
                 hab_path: str | None = None, hab_key_path: str | None = None) -> dict:
    """把现成的签名证书 + 私钥（可带域根）导入成一条可用链，并落进仓库。

    返回 meta（含 dir / name），可直接 fg.load_chain(dir) 还原。
    """
    leaf = load_cert_any(leaf_path)
    key = load_key_any(key_path)
    try:
        pub = x509.load_der_x509_certificate(leaf).public_key()
        n_key = key.public_key().public_numbers()
        n_cert = pub.public_numbers()
        if (n_key.n, n_key.e) != (n_cert.n, n_cert.e):
            raise ValueError("私钥与签名证书的模数/指数不一致，不是一对。")
    except AttributeError:
        raise ValueError("私钥或证书读不出来。")
    root = load_cert_any(root_path) if root_path else None
    dom = str(dom or _guess_dom_from_cert(leaf))
    if not dom.isdigit():
        dom = "162"
    store = store or CHAIN_STORE
    tag = "Signing_Key_%s-1-1" % dom
    leaf_sha1 = hashlib.sha1(leaf).hexdigest().upper()
    name = "EXT-%s-%03X-%s" % (dom, x509.load_der_x509_certificate(leaf).serial_number & 0xFFF,
                               leaf_sha1[:8])
    d = os.path.join(store, name)
    for s in ("keys", "certs"):
        os.makedirs(os.path.join(d, s), exist_ok=True)
    leaf_obj = x509.load_der_x509_certificate(leaf)
    with open(os.path.join(d, "keys", tag + ".key.pem"), "wb") as f:
        f.write(_key_pem(key))
    with open(os.path.join(d, "certs", tag + ".der"), "wb") as f:
        f.write(leaf)
    with open(os.path.join(d, "certs", tag + ".cer"), "wb") as f:
        f.write(leaf_obj.public_bytes(serialization.Encoding.PEM))
    root_name = None
    if root:
        root_name = "DOMAIN_%s-1.der" % dom
        with open(os.path.join(d, "certs", root_name), "wb") as f:
            f.write(root)
        with open(os.path.join(d, "certs", "DOMAIN_%s-1.cer" % dom), "wb") as f:
            f.write(x509.load_der_x509_certificate(root).public_bytes(serialization.Encoding.PEM))
    hab = load_cert_any(hab_path) if hab_path else None
    hab_key = load_key_any(hab_key_path) if hab_key_path else None
    hab_name = hab_key_name = None
    if hab:
        hab_name = "HAB_CA_%s.der" % dom
        with open(os.path.join(d, "certs", hab_name), "wb") as f:
            f.write(hab)
        with open(os.path.join(d, "certs", "HAB_CA_%s.cer" % dom), "wb") as f:
            f.write(x509.load_der_x509_certificate(hab).public_bytes(serialization.Encoding.PEM))
    if hab_key:
        hab_key_name = "HAB_CA_%s.key.pem" % dom
        with open(os.path.join(d, "keys", hab_key_name), "wb") as f:
            f.write(_key_pem(hab_key))
    meta = {
        "kind": "imported" if root else "leaf-only", "dir": d, "name": name,
        "created": datetime.datetime.now().isoformat(timespec="seconds"),
        "dom": dom, "bits": key.key_size, "serial_seed": leaf_obj.serial_number,
        "extend_validity": True, "use_official_ski": False,
        "root_sha1": hashlib.sha1(root).hexdigest().upper() if root else "",
        "leaf_sha1": leaf_sha1,
        "subject": cert_brief(leaf)["subject"],
        "note": note,
        "leaf_name": tag + ".der", "leaf_key_name": tag + ".key.pem",
        "root_name": root_name, "hab_name": hab_name, "hab_key_name": hab_key_name,
    }
    disk = dict(meta)
    disk["dir"] = name
    with open(os.path.join(d, "meta.json"), "w", encoding="utf-8") as f:
        json.dump(disk, f, ensure_ascii=False, indent=2)
    meta["dir"] = d
    return meta


def chain_label(m: dict) -> str:
    """列表里一行的简短描述（域号 / 类型 / 位数 / 备注）。"""
    kind = {"chain": "自建", "imported": "导入", "leaf-only": "仅证书"}.get(m.get("kind"), "链")
    note = (m.get("note") or "").strip()
    return "DOMAIN.%s-1 · %s · %s位%s" % (
        m.get("dom", "?"), kind, m.get("bits", "?"), ("· " + note if note else ""))


def resolve_dir(d: str) -> str:
    """把“目录名 / 绝对路径”统一成能直接操作的绝对路径。"""
    d = str(d or "")
    if os.path.isabs(d):
        return os.path.normpath(d)
    if d and os.path.isdir(d):
        return os.path.abspath(d)
    return os.path.join(CHAIN_STORE, os.path.basename(d))


def delete_chain_dir(d: str, trash: bool = True) -> str:
    """删链：默认移到同级的 _trash 目录而不是真删，给一次反悔机会。"""
    d = resolve_dir(d)
    store = os.path.dirname(d)
    if trash:
        td = os.path.join(store, "_trash")
        os.makedirs(td, exist_ok=True)
        dst = os.path.join(td, os.path.basename(d) + "." + datetime.datetime.now().strftime("%Y%m%d%H%M%S"))
        os.rename(d, dst)
        return dst
    import shutil
    shutil.rmtree(d, ignore_errors=True)
    return ""


def rename_chain_dir(d: str, new_name: str) -> str:
    """给链改名（同时改目录名与 meta.name），返回新目录。"""
    d = resolve_dir(d)
    store = os.path.dirname(d)
    new_name = (new_name or "").strip().replace("/", "_").replace("\\", "_")
    if not new_name:
        raise ValueError("名字不能为空。")
    dst = os.path.join(store, new_name)
    if os.path.exists(dst) and os.path.abspath(dst) != d:
        raise ValueError("同名目录已存在：%s" % new_name)
    if os.path.abspath(dst) != d:
        os.rename(d, dst)
    mp = os.path.join(dst, "meta.json")
    with open(mp, encoding="utf-8") as f:
        meta = json.load(f)
    meta["name"] = new_name
    meta["dir"] = new_name
    with open(mp, "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)
    return dst


def set_chain_note(d: str, note: str) -> dict:
    """写备注（用来区分“给 MScreen 用的”“给 XX 试的”）。"""
    d = resolve_dir(d)
    mp = os.path.join(d, "meta.json")
    with open(mp, encoding="utf-8") as f:
        meta = json.load(f)
    meta["note"] = note
    meta["note_time"] = datetime.datetime.now().isoformat(timespec="seconds")
    with open(mp, "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)
    return meta


# ---------------------------------------------------------------- v2.4 扩展

def _img_size(b: bytes):
    """只认 GIF / PNG 的文件头，返回 (w, h) 或 None。"""
    if len(b) >= 10 and b[:6] in (b"GIF87a", b"GIF89a"):
        return int.from_bytes(b[6:8], "little"), int.from_bytes(b[8:10], "little")
    if len(b) >= 24 and b[:8] == b"\x89PNG\r\n\x1a\n" and b[12:16] == b"IHDR":
        return int.from_bytes(b[16:20], "big"), int.from_bytes(b[20:24], "big")
    return None


def desktop_icon_report(fields: dict, base_dir: str | None = None,
                        datas: dict | None = None) -> list[tuple]:
    """检查 desktop 里 Icon / BigIcon / AniIcon 指向的文件在不在、是什么格式多大。

    返回 [(level, text)]，level 取 ok / warn / bad，供界面着色。
    素材来源二选一：base_dir（磁盘目录）或 datas（mpkg 成员表，键为包内相对路径）。
    """
    out = []
    for key, hint in (("Icon", "小图标"), ("BigIcon", "大图标"), ("AniIcon", "动画图标")):
        name = (fields.get(key) or "").strip()
        if not name:
            out.append(("warn", "%s      : 空值，设备会画一个空白格（模板里官方都有值）" % key))
            continue
        data, where = None, None
        if datas:
            for n in datas:
                if os.path.basename(n).lower() == name.lower():
                    data, where = datas[n], n
                    break
        if data is None and base_dir:
            p = os.path.join(base_dir, name)
            if os.path.isfile(p):
                data, where = open(p, "rb").read(), p
        if data is None:
            out.append(("bad", "%s      : %s「%s」找不到（包内与同目录都没有）" % (key, hint, name)))
            continue
        if not data:
            out.append(("bad", "%s      : %s「%s」是 0 字节" % (key, hint, name)))
            continue
        sz = _img_size(data)
        if sz is None:
            out.append(("bad", "%s      : %s「%s」不是 GIF/PNG（%d 字节）"
                        % (key, hint, name, len(data))))
            continue
        w, h = sz
        msg = "%s      : %s「%s」= %d×%d，%d 字节（%s）" % (
            key, hint, name, w, h, len(data), where)
        level = "ok"
        if key == "Icon" and not (16 <= w <= 64):
            level = "warn"
            msg += "；小图标一般 24~48 px"
        if key == "BigIcon" and not (32 <= w <= 128):
            level = "warn"
            msg += "；大图标一般 48~96 px"
        if w > 256 or h > 256:
            level = "warn"
            msg += "；尺寸偏大，面板按 48~96 px 绘制"
        out.append((level, msg))
    return out


def build_mpkg(src_dir: str, out_path: str, leaf_key, leaf_der: bytes,
               desktop_rel: str | None = None, exe_rel: str | None = None,
               compress: bool = True) -> dict:
    """从目录直接打包成 mpkg（tar.gz），并把 desktop 两条目换成新证书 + 新密文。

    目录结构就是包内结构：<src_dir>/MCleaner/MCleaner.desktop → 包内 MCleaner/MCleaner.desktop。
    包里必须先有带 Exec= 的 .desktop；Exec 指向的文件必须在目录里且非空。
    """
    src_dir = os.path.abspath(src_dir)
    if not os.path.isdir(src_dir):
        raise ValueError("不是目录：%s" % src_dir)
    files, dirs = [], []
    for root, dnames, fnames in os.walk(src_dir):
        rel = os.path.relpath(root, src_dir).replace("\\", "/")
        if rel != ".":
            dirs.append(rel)
        for fn in fnames:
            files.append((fn if rel == "." else rel + "/" + fn))
    files.sort()
    if not files:
        raise ValueError("目录是空的：%s" % src_dir)

    desks = [f for f in files if f.endswith(".desktop")]
    if desktop_rel:
        desk = desktop_rel.replace("\\", "/")
        if desk not in files:
            raise ValueError("指定的 desktop 不在目录里：%s" % desk)
    else:
        desk = None
        for f in desks:
            text = open(os.path.join(src_dir, f), "rb").read().decode("utf-8", "replace")
            if desktop_exec_name(text):
                desk = f
                break
        if desk is None:
            raise ValueError("目录里没有带 Exec= 的 .desktop")
    desk_path = os.path.join(src_dir, desk.replace("/", os.sep))
    text = open(desk_path, "rb").read().decode("utf-8", "replace")
    raw_exe = (exe_rel or "").replace("\\", "/") or (desktop_exec_name(text) or "")
    if not raw_exe:
        raise ValueError("desktop 里没有 Exec=，也不知道该签哪个程序")
    base = os.path.dirname(desk)
    cands = [base + "/" + raw_exe, raw_exe]
    exe = None
    for c in cands:
        if c.lstrip("/") in files:
            exe = c.lstrip("/")
            break
    if exe is None:
        for f in files:
            if os.path.basename(f) == os.path.basename(raw_exe):
                exe = f
                break
    if exe is None:
        raise ValueError("找不到 Exec 指向的文件：%s" % raw_exe)
    exe_bytes = open(os.path.join(src_dir, exe.replace("/", os.sep)), "rb").read()
    if not exe_bytes:
        raise ValueError("可执行文件是 0 字节，拒绝签空文件：%s" % exe)

    e = make_entries(leaf_der, leaf_key, exe_bytes)
    new_text = patch_desktop(text, e["cert_b64"], e["sig_b64"])
    st = entries_status(new_text, exe_bytes)

    now = time.time()
    with tarfile.open(out_path, "w:gz" if compress else "w") as tf:
        for d in sorted(dirs):
            ti = tarfile.TarInfo(d)
            ti.type = tarfile.DIRTYPE
            ti.mode = 0o755
            ti.mtime = int(now)
            tf.addfile(ti)
        for f in files:
            p = os.path.join(src_dir, f.replace("/", os.sep))
            data = new_text.encode("utf-8") if f == desk else open(p, "rb").read()
            ti = tarfile.TarInfo(f)
            ti.size = len(data)
            ti.mtime = int(now)
            ti.mode = 0o755 if (f == exe or (f.endswith(".desktop"))) else 0o644
            tf.addfile(ti, io.BytesIO(data))
    res = {"out": out_path, "out_size": os.path.getsize(out_path), "members": len(files),
           "desktop": desk, "exe": exe, "exe_sha1": e["file_sha1"],
           "cert_b64_len": len(e["cert_b64"]), "sig_b64_len": len(e["sig_b64"]),
           "entries": st}
    # 打包后立刻回读，确认两条目已经落到包里
    back = _mpkg_members(out_path)
    if desk not in back or b"EzXApp-Certificate-1-1" not in back[desk]:
        raise ValueError("打包后回读失败：desktop 里没有 EzXApp-Certificate-1-1")
    return res


def sim_verdict(path: str | None = None, datas: dict | None = None,
                root_der: bytes | None = None, desktop: str | None = None,
                exe_name: str | None = None) -> list[tuple]:
    """不连设备，在本地把设备侧会走的判据全走一遍，给出结论。

    返回 [(level, text)]，level 取 ok / warn / bad / hd。
    顺序对应 verifySecurityByInstall → verifySecurity → parseSignedFile →
    CM_SEC_VerifyFileSignatureByPathGetAllow → verifyPath(0x41AC3F70)。
    """
    out = []
    if datas is None:
        if not path or not os.path.isfile(path):
            return [("bad", "文件不存在：%s" % path)]
        try:
            datas = _mpkg_members(path)
        except Exception as e:
            return [("bad", "打不开包（应当是 tar 归档）：%s" % e)]

    out.append(("hd", "一 · 包结构（install 入口）"))
    out.append(("ok", "归档可读，%d 个成员；首部 flex 判定在 Nolock 固件上是 0，"
                      "install 会直接返回成功。" % len(datas)))

    desk = desktop or find_desktop(datas)
    if not desk:
        out.append(("bad", "包内没有含 EzXApp-Certificate 的 .desktop："
                          "装上去既没有桌面图标，也不会验签"))
        return out
    text = datas[desk].decode("utf-8", "replace")
    keys = parse_desktop(text)
    cert_b64 = keys.get("EzXApp-Certificate-1-1")
    sig_b64 = keys.get("EzXApp-Exec-RSA-SHA1")
    fields = parse_desktop_fields(text)
    exec_name_in_desk = desktop_exec_name(text) or ""

    out.append(("hd", "二 · 桌面项两条目"))
    _nm = fields.get("Name", "（缺）")
    out.append(("ok", "desktop = %s（%d 字节），Exec = %s，Name = %s" % (
        desk, len(text), exec_name_in_desk or "（缺）", _nm)))

    if not cert_b64 or not sig_b64:
        out.append(("bad", "两条目缺一：Certificate %s / Sig %s；"
                          "设备 parseSignedFile 会直接判失败" % (
                              "有" if cert_b64 else "无", "有" if sig_b64 else "无")))
        return out

    lc, ls = len(cert_b64), len(sig_b64)
    if ls >= 340:
        out.append(("ok", "Certificate 条目 %d 字符，Sig 条目 %d 字符（2048 位签名定长 344 字符）"
                    % (lc, ls)))
    else:
        out.append(("warn", "Sig 条目只有 %d 字符，与 2048 位签名长度不符" % ls))

    try:
        cert_der = base64.b64decode(cert_b64, validate=False)
        sig = base64.b64decode(sig_b64, validate=False)
    except Exception as e:
        out.append(("bad", "键值不是合法 Base64：%s" % e))
        return out

    out.append(("hd", "三 · 证书"))
    try:
        cd = cert_detail(cert_der)
        out.append(("ok", "Subject = %s" % cd["subject"]))
        out.append(("ok", "Issuer  = %s" % cd["issuer"]))
        _nb = cd["not_before"].strftime("%Y-%m-%d")
        _na = cd["not_after"].strftime("%Y-%m-%d")
        out.append(("ok", "序列号  = 0x%X，有效期 %s ~ %s" % (cd["serial"], _nb, _na)))
    except Exception as e:
        out.append(("bad", "证书解析失败：%s" % e))
        return out

    out.append(("hd", "四 · 签发链（verifyPath 0x41AC3F70）"))
    leaf_cert = x509.load_der_x509_certificate(cert_der)
    if root_der:
        try:
            root_cert = x509.load_der_x509_certificate(root_der)
            root_cert.public_key().verify(leaf_cert.signature,
                                          leaf_cert.tbs_certificate_bytes,
                                          padding.PKCS1v15(), hashes.SHA1())
            out.append(("ok", "包内证书由给定域根签发，验签通过；"
                              "设备证书库里换上这张域根就能过判据"))
        except Exception:
            out.append(("bad", "包内证书不是给定域根签发的：设备侧 verifyPath 会返回非 0，装包被拦"))
    else:
        try:
            of = x509.load_der_x509_certificate(official_root_der())
            of.public_key().verify(leaf_cert.signature, leaf_cert.tbs_certificate_bytes,
                                   padding.PKCS1v15(), hashes.SHA1())
            out.append(("warn", "只与内置官方域根比对：验签通过，说明这是官方证书，不是自造链"))
        except Exception:
            out.append(("warn", "不是内置官方域根签发的，这是自造链（正常）。要过判据，"
                                "必须把新域根同时写进设备 cmsec 的 .policy_certmgt_domain.txt"))

    exe = exe_name
    if not exe and exec_name_in_desk:
        exe = find_exec(datas, desk, exec_name_in_desk)
    if not exe or not datas.get(exe):
        out.append(("bad", "Exec=%s 在包里找不到非空文件，签不了也验不了" % exec_name_in_desk))
        return out

    data = datas[exe]
    out.append(("hd", "五 · 密文与可执行文件"))
    rep = signature_report(cert_der, sig, data, label=desk)
    got = rep["embedded_hash"].hex().upper()
    calc = rep["file_sha1"].upper()
    blk = rep["block"]
    out.append(("ok", "签名对象 = %s（%d 字节），实算 SHA1 = %s" % (exe, len(data), calc)))
    out.append(("ok", "解密块 %d 字节：头 %02X %02X，DigestInfo 在偏移 %d，内嵌 SHA1 = %s" % (
        rep["block_len"], blk[0], blk[1], rep["digest_info_at"], got)))
    if rep["pad_ok"] and rep["digest_info_at"] >= 0:
        out.append(("ok", "填充结构 00 01 FF…FF 00 DigestInfo 完整"))
    else:
        out.append(("bad", "填充块不合法（pad_ok=%s，DigestInfo 偏移 %d）" % (
            rep["pad_ok"], rep["digest_info_at"])))
    if got == calc:
        out.append(("ok", "内嵌 SHA1 与实算一致，CM_SEC 验签这一关通过"))
    else:
        out.append(("bad", "内嵌 SHA1 与实算不一致：密文对应的不是这个程序（多半改了程序没重签）"))

    k = known_app(rep["file_sha1"])
    if k:
        out.append(("warn", "该 Exec 的 SHA1 与官方「%s」（%s）一致，仍是原厂程序" % (
            k["name"], k["exec"])))

    out.append(("hd", "六 · 图标资源"))
    for lv, msg in desktop_icon_report(fields, datas=datas):
        out.append((lv, msg))

    v = cert_validity(cert_der)
    if v["expired"]:
        out.append(("warn", "证书已于 %s 到期；设备侧目前不校验日期，"
                            "换到校验日期的固件就会拦" % v["not_after"].strftime("%Y-%m-%d")))

    out.append(("hd", "结论"))
    nb_bad = sum(1 for lv, _ in out if lv == "bad")
    if nb_bad == 0:
        out.append(("ok", "本地判据全部通过：装到 Nolock 固件会过 install，"
                          "证书与密文这一对也能过真身校验。"))
    else:
        out.append(("bad", "有 %d 项会阻断校验，先修标红的项再装。" % nb_bad))
    return out



if __name__ == "__main__":
    import tempfile
    import time
    c = Chain("162", extend_validity=True).generate()
    for m in c.verify_structure():
        print("  " + m)
    d = tempfile.mkdtemp()
    p = c.dump(d)
    print("output dir:", d)
    print("policy entry len:", len(p["policy_entry"]))
