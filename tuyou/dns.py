"""A small DNS server that sends Tuya's cloud names to this machine."""
import asyncio
import logging
import socket
import struct

log = logging.getLogger("tuyou.dns")

TUYA_DOMAINS = (
    "iot-dns.com", "tuya.com", "tuyacn.com", "tuyaus.com", "tuyaeu.com", "tuyain.com",
    "tuyajp.com", "tuyaas.com", "tuyaaf.com", "tuyasa.com", "tuyarf.com", "tuya-inc.cn",
    "tuya-inc.com", "wgine.com",
)
TYPE_A, NOERROR, SERVFAIL, REFUSED = 1, 0, 2, 5
UPSTREAM_TIMEOUT = 4


def is_tuya(name: str) -> bool:
    name = name.lower().rstrip(".")
    return any(name == d or name.endswith("." + d) for d in TUYA_DOMAINS)


def parse_question(packet: bytes) -> tuple[str, int, int]:
    """Return (name, record type, end offset) of the first question."""
    labels, pos = [], 12
    while (size := packet[pos]):
        if size > 63:
            raise ValueError("compressed name in a question")
        labels.append(packet[pos + 1:pos + 1 + size].decode("ascii"))
        pos += size + 1
    kind = struct.unpack_from(">H", packet, pos + 1)[0]
    return ".".join(labels), kind, pos + 5


def build_reply(packet: bytes, end: int, address: str | None, code: int = NOERROR) -> bytes:
    flags = 0x8080 | (struct.unpack_from(">H", packet, 2)[0] & 0x0100) | code
    reply = packet[:2] + struct.pack(">HHHHH", flags, 1, 1 if address else 0, 0, 0) + packet[12:end]
    if address:
        reply += struct.pack(">HHHIH", 0xC00C, TYPE_A, 1, 60, 4) + socket.inet_aton(address)
    return reply


class DNSServer(asyncio.DatagramProtocol):
    def __init__(self, address: str, upstream: str | None = None):
        self.address, self.upstream = address, upstream
        self.tasks: set[asyncio.Task] = set()

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, packet, peer):
        try:
            if packet[2] & 0x80:
                return  # a reply, not a query
            name, kind, end = parse_question(packet)
        except (IndexError, ValueError, struct.error):
            return
        if is_tuya(name):
            log.info("%s asked for %s", peer[0], name)
            # No AAAA record: devices then fall back to the IPv4 answer.
            answer = self.address if kind == TYPE_A else None
            self.transport.sendto(build_reply(packet, end, answer), peer)
        elif self.upstream:
            log.debug("%s asked for %s, passed on", peer[0], name)
            task = asyncio.create_task(self._forward(packet, end, peer))
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)
        else:
            self.transport.sendto(build_reply(packet, end, None, REFUSED), peer)

    async def _forward(self, packet, end, peer):
        loop = asyncio.get_running_loop()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            try:
                sock.connect((self.upstream, 53))
                await loop.sock_sendall(sock, packet)
                reply = await asyncio.wait_for(loop.sock_recv(sock, 4096), UPSTREAM_TIMEOUT)
            except (OSError, asyncio.TimeoutError):
                reply = build_reply(packet, end, None, SERVFAIL)
        self.transport.sendto(reply, peer)
