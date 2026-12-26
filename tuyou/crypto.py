"""Tuya wire crypto: API bodies, request signatures, MQTT frames and TLS-PSK.

Keys are ASCII strings. AES always uses the first 16 bytes of the key.
"""
import base64
import binascii
import hashlib
import json
import os
import struct
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Identity hint sent to PSK clients. Firmware derives its key from the last 16 bytes.
PSK_HINT = b"1dHRsc2NjbHltbGx3eWh5" + b"0" * 16


class CryptoError(ValueError):
    """The data could not be decrypted with this key."""


def _ecb(key: str) -> Cipher:
    return Cipher(algorithms.AES(key.encode()[:16]), modes.ECB())


def ecb_encrypt(data: bytes, key: str) -> bytes:
    padder = padding.PKCS7(128).padder()
    enc = _ecb(key).encryptor()
    return enc.update(padder.update(data) + padder.finalize()) + enc.finalize()


def ecb_decrypt(data: bytes, key: str) -> bytes:
    try:
        dec = _ecb(key).decryptor()
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(dec.update(data) + dec.finalize()) + unpadder.finalize()
    except ValueError as err:
        raise CryptoError(str(err)) from None


def gcm_encrypt(data: bytes, key: str, aad: bytes | None = None) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key.encode()[:16]).encrypt(nonce, data, aad)


def gcm_decrypt(data: bytes, key: str, aad: bytes | None = None) -> bytes:
    if len(data) < 28:
        raise CryptoError("GCM data too short")
    try:
        return AESGCM(key.encode()[:16]).decrypt(data[:12], data[12:], aad)
    except InvalidTag:
        raise CryptoError("GCM tag mismatch") from None


# --- HTTP API ("atop") ------------------------------------------------------

def sign(params: dict, key: str) -> str:
    text = "||".join(f"{k}={params[k]}" for k in sorted(params)) + "||" + key
    return hashlib.md5(text.encode()).hexdigest()


def parse_json(raw: bytes) -> dict:
    """Decode a device's JSON. Some firmware includes the C string terminator."""
    try:
        value = json.loads(raw.rstrip(b"\0"))
    except (ValueError, UnicodeDecodeError) as err:
        raise CryptoError(f"not JSON: {err}") from None
    if not isinstance(value, dict):
        raise CryptoError("not a JSON object")
    return value


def compact(value) -> str:
    return json.dumps(value, separators=(",", ":"))


def decode_request(data_hex: str, et: str, key: str) -> dict:
    try:
        raw = bytes.fromhex(data_hex)
    except ValueError:
        raise CryptoError("body is not hex") from None
    return parse_json(gcm_decrypt(raw, key) if et == "3" else ecb_decrypt(raw, key))


def encode_response(response: dict, et: str, key: str) -> dict:
    raw = compact(response).encode()
    encrypted = gcm_encrypt(raw, key) if et == "3" else ecb_encrypt(raw, key)
    out = {"result": base64.b64encode(encrypted).decode(), "t": response["t"]}
    out["sign"] = sign(out, key)[8:24]
    return out


# --- MQTT -------------------------------------------------------------------

def mqtt_password(key: str) -> str:
    return hashlib.md5(key.encode()).hexdigest()[8:24]


def mqtt_encode(message: dict, key: str, pv: str, seq: int = 1) -> bytes:
    raw = compact(message).encode()
    if pv == "2.1":
        body = base64.b64encode(ecb_encrypt(raw, key))
        digest = hashlib.md5(b"data=" + body + b"||pv=2.1||" + key.encode()).hexdigest()
        return b"2.1" + digest[8:24].encode() + body
    if pv == "2.3":
        header = b"2.3" + struct.pack(">IIB", seq & 0xFFFFFFFF, 1, 0)
        return header + gcm_encrypt(raw, key, header)
    body = struct.pack(">II", seq & 0xFFFFFFFF, 1) + ecb_encrypt(raw, key)
    return b"2.2" + struct.pack(">I", binascii.crc32(body)) + body


def mqtt_decode(payload: bytes, key: str) -> tuple[str, dict]:
    """Return (protocol version, message)."""
    pv = payload[:3]
    if pv == b"2.1":
        try:
            body = base64.b64decode(payload[19:], validate=True)
        except binascii.Error:
            raise CryptoError("bad base64") from None
        return "2.1", parse_json(ecb_decrypt(body, key))
    if pv == b"2.2":
        if len(payload) < 15 or struct.unpack(">I", payload[3:7])[0] != binascii.crc32(payload[7:]):
            raise CryptoError("bad CRC")
        return "2.2", parse_json(ecb_decrypt(payload[15:], key))
    if pv == b"2.3":
        return "2.3", parse_json(gcm_decrypt(payload[12:], key, payload[:12]))
    raise CryptoError(f"unknown protocol version {pv!r}")


# --- TLS-PSK ----------------------------------------------------------------

def psk_v1(identity: bytes) -> bytes:
    """Older firmware: the key follows from the identity, no device secret needed."""
    key = hashlib.md5(PSK_HINT[-16:]).digest()
    iv = hashlib.md5(identity[1:]).digest()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(identity[1:33]) + enc.finalize()


def psk_v2_matches(identity: bytes, uuid: str) -> bool:
    """Newer firmware: 0x02, 16 random bytes, sha256(uuid); NUL bytes become '?'."""
    digest = hashlib.sha256(uuid.encode()).digest().replace(b"\0", b"?")
    return identity[17:49] == digest


def now() -> int:
    return int(time.time())
