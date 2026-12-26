"""A minimal device: just what the tests need, on top of the shared crypto."""
import asyncio
import base64
import hashlib
import json
import struct

from OpenSSL import SSL

from tuyou import crypto
from tuyou.mqtt import CONNACK, CONNECT, PUBLISH, SUBACK, SUBSCRIBE, packet, read_packet, take, text
from tuyou.tls import TLSWriter, DeviceTLS

_lib, _ffi = SSL._lib, SSL._ffi


async def http(port, method, target, body=b"", headers=()):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    return await http_on(reader, writer, method, target, body, headers)


async def http_on(reader, writer, method, target, body=b"", headers=()):
    head = f"{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {len(body)}\r\n"
    writer.write((head + "".join(h + "\r\n" for h in headers) + "\r\n").encode() + body)
    status = int((await reader.readline()).split()[1])
    size = 0
    while (line := (await reader.readline()).strip()):
        if line.lower().startswith(b"content-length"):
            size = int(line.split(b":")[1])
    value = json.loads(await reader.readexactly(size))
    writer.close()
    return status, value


async def api_call(port, name, key, et, data, conn=None, **query):
    raw = json.dumps(data).encode()
    body = crypto.gcm_encrypt(raw, key) if et == "3" else crypto.ecb_encrypt(raw, key)
    params = {"a": name, "et": et, "t": "1", **query}
    params["sign"] = crypto.sign(params, key)
    target = "/d.json?" + "&".join(f"{k}={v}" for k, v in params.items())
    conn = conn or await asyncio.open_connection("127.0.0.1", port)
    _, reply = await http_on(*conn, "POST", target, b"data=" + body.hex().upper().encode())
    if "sign" not in reply:
        return reply
    raw = base64.b64decode(reply["result"])
    return json.loads(crypto.gcm_decrypt(raw, key) if et == "3" else crypto.ecb_decrypt(raw, key))


async def tls_psk(port, make):
    """Connect with TLS-PSK. make(hint) -> (identity, key)."""
    ctx = SSL.Context(SSL.TLS_CLIENT_METHOD)
    ctx.set_max_proto_version(SSL.TLS1_2_VERSION)
    ctx.set_cipher_list(b"PSK-AES128-CBC-SHA256:@SECLEVEL=0")

    @_ffi.callback("unsigned int (SSL *, const char *, char *, unsigned int, "
                   "unsigned char *, unsigned int)")
    def client_psk(_ssl, hint, identity_out, _max_id, key_out, _max_key):
        identity, key = make(_ffi.string(hint))
        _ffi.memmove(identity_out, identity + b"\0", len(identity) + 1)
        _ffi.memmove(key_out, key, len(key))
        return len(key)

    _lib.SSL_CTX_set_psk_client_callback(ctx._context, client_psk)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    conn = SSL.Connection(ctx, None)
    conn.set_connect_state()
    tls = TLSWriter(conn, writer)
    while True:
        try:
            conn.do_handshake()
            break
        except SSL.WantReadError:
            tls.flush()
            data = await reader.read(16384)
            if not data:
                raise ConnectionError("handshake refused") from None
            conn.bio_write(data)
    tls.flush()
    tls.keep = client_psk
    plain = asyncio.StreamReader()
    tls.task = asyncio.create_task(DeviceTLS._pump(conn, reader, plain, tls))
    return plain, tls


def psk_v1_identity(uuid, auth_key):
    """As firmware builds it. The 0xff bytes are not valid UTF-8, like real ones."""
    ident = (b"\x01" + b"\xff\xfe" * 8 + hashlib.md5(uuid.encode()).digest() + b"_"
             + hashlib.md5(auth_key.encode()).digest())
    return ident.replace(b"\0", b"?")


def psk_v2_identity(uuid):
    ident = b"\x02" + b"\xff\xfe" * 8 + hashlib.sha256(uuid.encode()).digest()
    return ident.replace(b"\0", b"?")


class MQTTDevice:
    def __init__(self, reader, writer, key, pv):
        self.reader, self.writer, self.key, self.pv = reader, writer, key, pv

    @classmethod
    async def login(cls, port, name, secret, key, pv, conn=None):
        reader, writer = conn or await asyncio.open_connection("127.0.0.1", port)
        self = cls(reader, writer, key, pv)
        writer.write(packet(CONNECT, text("MQTT") + b"\x04\xc2" + struct.pack(">H", 60)
                            + text(name) + text(name) + text(crypto.mqtt_password(secret))))
        kind, _, body = await read_packet(reader)
        assert (kind, body) == (CONNACK, b"\0\0")
        return self

    async def subscribe(self, topic):
        self.writer.write(packet(SUBSCRIBE, b"\0\1" + text(topic) + b"\1", 2))
        kind, _, _ = await read_packet(self.reader)
        assert kind == SUBACK

    def publish(self, topic, payload):
        self.writer.write(packet(PUBLISH, text(topic) + payload))

    def report(self, device_id, data):
        self.publish(f"smart/device/out/{device_id}", crypto.mqtt_encode(
            {"protocol": 4, "t": 1, "data": data}, self.key, self.pv))

    async def receive(self):
        """Return (topic, raw payload) of the next message."""
        kind, flags, body = await read_packet(self.reader)
        assert kind == PUBLISH
        topic, pos = take(body, 0)
        return topic.decode(), body[pos + (2 if flags >> 1 & 3 else 0):]

    async def command(self):
        _, payload = await self.receive()
        pv, message = crypto.mqtt_decode(payload, self.key)
        assert pv == self.pv
        return message
