#!/usr/bin/env python3
from pathlib import Path
from datetime import datetime, timedelta, timezone
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding

out = Path("/home/hizel/dev/webpki/tests/v1_pki")
out.mkdir(parents=True, exist_ok=True)

OID_COMMON_NAME = bytes([0x55, 0x04, 0x03])
OID_RSA_ENCRYPTION = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01])
OID_SHA256_WITH_RSA = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B])

valid_from = datetime(2020, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
valid_until = datetime(2030, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

def der_len(data: bytes) -> bytes:
    length = len(data)
    if length < 0x80:
        return bytes([length])
    elif length < 0x100:
        return bytes([0x81, length])
    elif length < 0x10000:
        return bytes([0x82, length >> 8, length & 0xFF])
    else:
        raise ValueError("too long")

def tag(tag_byte: int, content: bytes) -> bytes:
    return bytes([tag_byte]) + der_len(content) + content

def integer(value: int) -> bytes:
    if value == 0:
        data = b'\x00'
    else:
        n_bytes = (value.bit_length() + 7) // 8
        data = value.to_bytes(n_bytes, 'big')
        if data[0] & 0x80:
            data = b'\x00' + data
    return tag(0x02, data)

def utc_time(dt: datetime) -> bytes:
    return tag(0x17, dt.strftime('%y%m%d%H%M%SZ').encode('ascii'))

def utf8_string(s: str) -> bytes:
    return tag(0x0C, s.encode('utf-8'))

def oid(oid_bytes: bytes) -> bytes:
    return tag(0x06, oid_bytes)

def null() -> bytes:
    return tag(0x05, b'')

def bit_string(data: bytes) -> bytes:
    return tag(0x03, b'\x00' + data)

def sequence(*parts: bytes) -> bytes:
    return tag(0x30, b''.join(parts))

def set_of(*parts: bytes) -> bytes:
    return tag(0x31, b''.join(parts))

def algorithm_identifier(oid_bytes: bytes) -> bytes:
    return sequence(oid(oid_bytes), null())

def name(cn: str) -> bytes:
    return sequence(
        set_of(
            sequence(
                oid(OID_COMMON_NAME),
                utf8_string(cn),
            )
        )
    )

def validity(not_before: datetime, not_after: datetime) -> bytes:
    return sequence(utc_time(not_before), utc_time(not_after))

def spki(pubkey) -> bytes:
    return pubkey.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )

def sign_tbs(tbs: bytes, signer_key) -> bytes:
    return signer_key.sign(tbs, padding.PKCS1v15(), hashes.SHA256())

def make_cert(subject_cn: str, issuer_name_bytes: bytes, pubkey, signer_key, serial: int) -> bytes:
    tbs = sequence(
        integer(serial),
        algorithm_identifier(OID_SHA256_WITH_RSA),
        issuer_name_bytes,
        validity(valid_from, valid_until),
        name(subject_cn),
        spki(pubkey),
    )
    sig = sign_tbs(tbs, signer_key)
    return sequence(
        tbs,
        algorithm_identifier(OID_SHA256_WITH_RSA),
        bit_string(sig),
    )

root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
root_name = name("Test Root")
root_cert = make_cert("Test Root", root_name, root_key.public_key(), root_key, 1)

inter_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
inter_cert = make_cert("Test Intermediate", root_name, inter_key.public_key(), root_key, 2)

ee_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ee_cert = make_cert("test.example.com", name("Test Intermediate"), ee_key.public_key(), inter_key, 3)

(out / "ca.der").write_bytes(root_cert)
(out / "intermediate.der").write_bytes(inter_cert)
(out / "ee.der").write_bytes(ee_cert)

print("generated")
