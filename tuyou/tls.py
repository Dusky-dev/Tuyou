"""TLS for devices: PSK and certificates on the same port.

asyncio only accepts ssl.SSLContext, and that decodes PSK identities as UTF-8.
Tuya identities are raw bytes, so this drives OpenSSL through pyOpenSSL instead.
"""
import asyncio
import datetime
import logging
import struct
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from OpenSSL import SSL

from . import crypto
from .dns import TUYA_DOMAINS
from .store import Store

log = logging.getLogger("tuyou.tls")
_lib, _ffi = SSL._lib, SSL._ffi

# Old devices offer exactly one of these, so weak suites have to stay enabled.
CIPHERS = (b"PSK-AES128-CBC-SHA256:ECDHE-PSK-AES128-CBC-SHA256:"
           b"ECDHE+AESGCM:ECDHE+AES:kRSA+AESGCM:kRSA+AES:@SECLEVEL=0")
HANDSHAKE_TIMEOUT = 20
# TLS 1.2 suites that use a pre-shared key, from the IANA registry
PSK_SUITES = {0x2C, 0x2D, 0x2E, *range(0x8A, 0x96), *range(0xA8, 0xBA), *range(0xC033, 0xC03C),
              *range(0xC0A4, 0xC0A6), *range(0xC0A8, 0xC0AC), *range(0xCCAB, 0xCCAF),
              *range(0xD001, 0xD006)}


def ensure_certificates(folder: Path) -> tuple[Path, Path, bytes]:
    """Create the CA and server certificate once. Returns (cert, key, CA in DER)."""
    ca_path, cert_path, key_path = folder / "ca.der", folder / "server.pem", folder / "server.key"
    if ca_path.exists() and cert_path.exists() and key_path.exists():
        return cert_path, key_path, ca_path.read_bytes()
    folder.mkdir(parents=True, exist_ok=True)
    start = datetime.datetime(2020, 1, 1)  # devices often boot with a clock in the past
    end = datetime.datetime(2049, 1, 1)

    def build(name, issuer, public_key, signing_key, extensions):
        def dn(text):
            return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])
        builder = (x509.CertificateBuilder().subject_name(dn(name)).issuer_name(dn(issuer))
                   .public_key(public_key).serial_number(x509.random_serial_number())
                   .not_valid_before(start).not_valid_after(end))
        for extension, critical in extensions:
            builder = builder.add_extension(extension, critical)
        return builder.sign(signing_key, hashes.SHA256())

    ca_key = rsa.generate_private_key(65537, 2048)
    key = rsa.generate_private_key(65537, 2048)
    ca = build("Tuyou CA", "Tuyou CA", ca_key.public_key(), ca_key,
               [(x509.BasicConstraints(True, None), True)])
    names = [x509.DNSName(n) for d in TUYA_DOMAINS for n in (d, f"*.{d}")]
    cert = build("tuyou", "Tuyou CA", key.public_key(), ca_key,
                 [(x509.SubjectAlternativeName(names), False)])
    key_path.touch(mode=0o600)
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    ca_der = ca.public_bytes(serialization.Encoding.DER)
    ca_path.write_bytes(ca_der)
    return cert_path, key_path, ca_der


def describe_hello(data: bytes) -> str:
    """Say what a client's first TLS message shows about how it checks the server."""
    if data[:1] != b"\x16" or data[5:6] != b"\x01":
        return "not TLS"
    try:
        pos = 43 + 1 + data[43]  # fixed fields, then the session id
        size = int.from_bytes(data[pos:pos + 2], "big")
        raw = data[pos + 2:pos + 2 + size]
        suites = [int.from_bytes(raw[i:i + 2], "big") for i in range(0, len(raw), 2)]
        pos += 2 + size
        pos += 1 + data[pos]  # compression methods
        end = pos + 2 + int.from_bytes(data[pos:pos + 2], "big")
        pos, name = pos + 2, ""
        while pos + 4 <= min(end, len(data)):
            kind, size = struct.unpack_from(">HH", data, pos)
            if kind == 0:  # server name
                name = data[pos + 9:pos + 4 + size].decode("ascii", "replace")
            pos += 4 + size
    except (IndexError, struct.error):
        return "an unreadable TLS greeting"
    suites = [s for s in suites if s not in (0x00FF, 0x5600)]  # signals, not ciphers
    psk = [s for s in suites if s in PSK_SUITES]
    kind = ("PSK" if len(psk) == len(suites) else "PSK or certificate") if psk else "certificate"
    return f"{kind}, for {name or 'no name'}, ciphers {' '.join(f'{s:04x}' for s in suites)}"


class DeviceTLS:
    def __init__(self, store: Store, cert: Path, key: Path):
        self.store = store
        self.context = ctx = SSL.Context(SSL.TLS_SERVER_METHOD)
        ctx.set_min_proto_version(SSL.TLS1_VERSION)
        ctx.set_max_proto_version(SSL.TLS1_2_VERSION)
        ctx.set_cipher_list(CIPHERS)
        ctx.use_certificate_file(str(cert))
        ctx.use_privatekey_file(str(key))
        if not _lib.Cryptography_HAS_PSK:
            raise RuntimeError("this build of cryptography has no TLS-PSK support")
        # Keep a reference: OpenSSL only holds the raw pointer.
        self._callback = _ffi.callback(
            "unsigned int (SSL *, const char *, unsigned char *, unsigned int)", self._psk, error=0)
        _lib.SSL_CTX_use_psk_identity_hint(ctx._context, crypto.PSK_HINT)
        _lib.SSL_CTX_set_psk_server_callback(ctx._context, self._callback)

    def _psk(self, _ssl, identity, out, max_len) -> int:
        psk = self.find_psk(_ffi.string(identity))
        if not psk or len(psk) > max_len:
            return 0
        _ffi.memmove(out, psk, len(psk))
        return len(psk)

    def find_psk(self, identity: bytes) -> bytes:
        if identity[:1] == b"\x02":
            for device in self.store.devices.values():
                if device.uuid and crypto.psk_v2_matches(identity, device.uuid):
                    if not device.psk_key:
                        log.warning("%s needs its psk_key before it can connect", device.id)
                    return device.psk_key.encode()
            log.warning("a device with an unknown uuid tried to connect (uuid sha256 %s); "
                        "it needs a uuid and psk_key", identity[17:49].hex())
            return b""
        return crypto.psk_v1(identity) if len(identity) >= 33 else b""

    async def accept(self, reader, writer) -> tuple[asyncio.StreamReader, "TLSWriter"]:
        """Do the handshake, then return a plaintext reader and writer."""
        conn = SSL.Connection(self.context, None)
        conn.set_accept_state()
        tls_writer = TLSWriter(conn, writer)

        async def handshake():
            greeted = False
            while True:
                try:
                    conn.do_handshake()
                    return
                except SSL.WantReadError:
                    tls_writer.flush()
                    data = await reader.read(16384)
                    if not data:
                        raise ConnectionError("closed during TLS handshake") from None
                    if not greeted:
                        greeted = True
                        peer = writer.get_extra_info("peername") or ("?",)
                        log.info("%s starts TLS: %s", peer[0], describe_hello(data))
                    conn.bio_write(data)
                finally:
                    tls_writer.flush()

        await asyncio.wait_for(handshake(), HANDSHAKE_TIMEOUT)
        plain = asyncio.StreamReader()
        tls_writer.task = asyncio.create_task(self._pump(conn, reader, plain, tls_writer))
        return plain, tls_writer

    @staticmethod
    async def _pump(conn, reader, plain, tls_writer):
        try:
            while True:
                try:
                    while True:
                        plain.feed_data(conn.recv(16384))
                except SSL.WantReadError:
                    pass
                tls_writer.flush()
                data = await reader.read(16384)
                if not data:
                    break
                conn.bio_write(data)
        except (SSL.Error, OSError):
            pass
        finally:
            plain.feed_eof()


class TLSWriter:
    """The part of asyncio.StreamWriter that the servers use."""

    def __init__(self, conn, writer):
        self.conn, self.writer, self.task = conn, writer, None

    def flush(self):
        try:
            while True:
                self.writer.write(self.conn.bio_read(65536))
        except SSL.WantReadError:
            pass

    def write(self, data: bytes):
        try:
            for i in range(0, len(data), 16384):
                self.conn.sendall(data[i:i + 16384])
                self.flush()
        except SSL.Error as err:
            raise ConnectionError(str(err)) from None

    async def drain(self):
        await self.writer.drain()

    def get_extra_info(self, name):
        return self.writer.get_extra_info(name)

    def close(self):
        try:
            self.conn.shutdown()
            self.flush()
        except SSL.Error:
            pass
        if self.task:
            self.task.cancel()
        self.writer.close()

    async def wait_closed(self):
        await self.writer.wait_closed()
