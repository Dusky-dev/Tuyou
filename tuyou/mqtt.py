"""The MQTT 3.1.1 endpoint devices stay connected to.

This is not a general broker. A device can only use its own topics, and
messages go to the cloud logic, never to other devices.
"""
import asyncio
import itertools
import logging
import struct

from . import crypto
from .cloud import Cloud
from .crypto import CryptoError, compact, now
from .store import Device

log = logging.getLogger("tuyou.mqtt")

CONNECT, CONNACK, PUBLISH, PUBACK, PUBREC, PUBREL, PUBCOMP = 1, 2, 3, 4, 5, 6, 7
SUBSCRIBE, SUBACK, UNSUBSCRIBE, UNSUBACK, PINGREQ, PINGRESP, DISCONNECT = 8, 9, 10, 11, 12, 13, 14
MAX_PACKET = 256 * 1024

# Message numbers inside Tuya's payloads
DP_REPORT, DP_COMMAND, RESET, SUB_ONLINE, BIND_TOKEN = 4, 5, 11, 25, 46


class ProtocolError(Exception):
    pass


async def read_packet(reader) -> tuple[int, int, bytes]:
    first = (await reader.readexactly(1))[0]
    size = shift = 0
    while True:
        byte = (await reader.readexactly(1))[0]
        size |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            break
        if shift > 21:
            raise ProtocolError("bad length")
    if size > MAX_PACKET:
        raise ProtocolError("packet too large")
    return first >> 4, first & 0x0F, await reader.readexactly(size)


def packet(kind: int, body: bytes = b"", flags: int = 0) -> bytes:
    head, size = bytearray([kind << 4 | flags]), len(body)
    while True:
        size, byte = divmod(size, 128)
        head.append(byte | (0x80 if size else 0))
        if not size:
            return bytes(head) + body


def text(value: str) -> bytes:
    raw = value.encode()
    return struct.pack(">H", len(raw)) + raw


def take(body: bytes, pos: int) -> tuple[bytes, int]:
    size = struct.unpack_from(">H", body, pos)[0]
    end = pos + 2 + size
    if end > len(body):
        raise ProtocolError("truncated field")
    return body[pos + 2:end], end


class Session:
    def __init__(self, writer, device: Device, binding: bool, keepalive: int):
        self.writer, self.device, self.binding = writer, device, binding
        self.keepalive = keepalive
        self.topics: dict[str, int] = {}
        self.ids = itertools.cycle(range(1, 65536))
        self.seq = itertools.count(1)

    @property
    def topic_in(self) -> str:
        return f"d/ai/{self.device.uuid}" if self.binding else f"smart/device/in/{self.device.id}"

    async def publish(self, topic: str, payload: bytes) -> bool:
        if topic not in self.topics:
            return False
        qos = self.topics[topic]
        body = text(topic) + (struct.pack(">H", next(self.ids)) if qos else b"") + payload
        self.writer.write(packet(PUBLISH, body, qos << 1))
        await self.writer.drain()
        return True

    async def send(self, number: int, data: dict, **extra) -> bool:
        key = self.device.auth_key if self.binding else self.device.local_key
        message = {"protocol": number, "t": now(), "data": data} | extra
        payload = crypto.mqtt_encode(message, key, self.device.pv or "2.2", next(self.seq))
        return await self.publish(self.topic_in, payload)


class MQTTServer:
    def __init__(self, cloud: Cloud):
        self.cloud, self.store = cloud, cloud.store
        self.sessions: dict[str, Session] = {}

    def online(self, device: Device) -> bool:
        return (device.parent or device.id) in self.sessions

    # --- Commands -------------------------------------------------------------

    async def set_dps(self, device: Device, dps: dict) -> bool:
        """Ask a device to change datapoints. False when it is not connected."""
        session = self.sessions.get(device.parent or device.id)
        if session is None:
            return False
        data = {"devId": device.id, "dps": dps}
        if device.node_id:
            data["cid"] = device.node_id
        return await session.send(DP_COMMAND, data)

    async def reset(self, device: Device) -> bool:
        session = self.sessions.get(device.id)
        return bool(session) and await session.send(RESET, {"gwId": device.id})

    # --- Connections ------------------------------------------------------------

    def authenticate(self, username: str, password: str, peer: str) -> tuple[Device, bool] | None:
        name, *options = username.split("|")
        binding = name.startswith("acon_")
        device = (self.store.by_uuid(name[5:]) if binding else self.store.devices.get(name))
        if device is None:
            self.cloud.note_unknown(name, peer, "MQTT login", False)
            return None
        secret = device.auth_key if binding else device.sec_key
        # Someone may know only a local key, which is enough to talk to the device.
        if secret and password != crypto.mqtt_password(secret) or not (secret or device.local_key):
            self.cloud.note_unknown(name, peer, "MQTT login", True)
            return None
        for option in options:
            if option in ("pv=2.1", "pv=2.2", "pv=2.3"):
                device.pv = option[3:]
        return device, binding

    async def handle(self, reader, writer) -> None:
        peer = (writer.get_extra_info("peername") or ("?",))[0]
        session = None
        try:
            kind, _, body = await asyncio.wait_for(read_packet(reader), 20)
            if kind != CONNECT:
                raise ProtocolError("expected CONNECT")
            session = self.connect(body, writer, peer)
            if session is None:
                # Just hang up. Firmware answers a "not authorized" reply by
                # wiping its activation, and would then need pairing again.
                return
            writer.write(packet(CONNACK, b"\0\0"))
            await writer.drain()
            timeout = session.keepalive * 1.5 if session.keepalive else None
            while True:
                kind, flags, body = await asyncio.wait_for(read_packet(reader), timeout)
                if kind == DISCONNECT:
                    return
                await self.on_packet(session, kind, flags, body)
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            pass
        except (ProtocolError, struct.error, UnicodeDecodeError, IndexError) as err:
            log.warning("dropping %s: %s", peer, err)
        finally:
            if session and self.sessions.get(session.device.id) is session:
                del self.sessions[session.device.id]
                log.info("%s disconnected", session.device.id)
                self.store.save()
                self.cloud.on_change(session.device, "offline")

    def connect(self, body: bytes, writer, peer: str) -> Session | None:
        _, pos = take(body, 0)
        flags, keepalive = struct.unpack_from(">xBH", body, pos)
        _, pos = take(body, pos + 4)
        if flags & 0x04:  # last will: not needed, the dropped connection says it all
            _, pos = take(body, pos)
            _, pos = take(body, pos)
        username = password = b""
        if flags & 0x80:
            username, pos = take(body, pos)
        if flags & 0x40:
            password, pos = take(body, pos)
        found = self.authenticate(username.decode(), password.decode(), peer)
        if found is None:
            return None
        device, binding = found
        session = Session(writer, device, binding, keepalive)
        if binding:
            log.info("%s connected and is waiting to be paired", device.uuid)
            return session
        old = self.sessions.get(device.id)
        self.sessions[device.id] = session
        if old:
            old.writer.close()
        device.last_seen, device.active = now(), True
        log.info("%s connected from %s", device.id, peer)
        self.cloud.on_change(device, "online")
        return session

    async def on_packet(self, session: Session, kind: int, flags: int, body: bytes) -> None:
        write = session.writer.write
        if kind == PUBLISH:
            raw_topic, pos = take(body, 0)
            qos = flags >> 1 & 3
            if qos:
                write(packet(PUBACK if qos == 1 else PUBREC, body[pos:pos + 2]))
                pos += 2
            await self.on_message(session, raw_topic.decode(), body[pos:])
        elif kind == PUBREL:
            write(packet(PUBCOMP, body[:2]))
        elif kind == SUBSCRIBE:
            await self.on_subscribe(session, body)
        elif kind == UNSUBSCRIBE:
            pos = 2
            while pos < len(body):
                topic, pos = take(body, pos)
                session.topics.pop(topic.decode(), None)
            write(packet(UNSUBACK, body[:2]))
        elif kind == PINGREQ:
            write(packet(PINGRESP))
        elif kind not in (PUBACK, PUBREC, PUBCOMP):
            raise ProtocolError(f"unexpected packet type {kind}")
        await session.writer.drain()

    async def on_subscribe(self, session: Session, body: bytes) -> None:
        allowed = {session.topic_in, f"rpc/rsp/{session.device.id}", f"rpc/file/{session.device.id}"}
        pos, codes, fresh = 2, bytearray(), False
        while pos < len(body):
            raw, pos = take(body, pos)
            topic, qos = raw.decode(), min(body[pos], 1)
            pos += 1
            if topic not in allowed:
                # Accepted so the device carries on, but nothing is ever sent there.
                log.info("%s subscribed to unused topic %s", session.device.id, topic)
            session.topics[topic] = qos
            codes.append(qos)
            fresh |= topic == session.topic_in
        session.writer.write(packet(SUBACK, body[:2] + bytes(codes)))
        if session.binding and fresh:
            # The Tuya app would normally supply this token after a QR scan.
            await session.send(BIND_TOKEN, {"token": "localtok", "region": "EU", "env": "pro"})

    async def on_message(self, session: Session, topic: str, payload: bytes) -> None:
        device = session.device
        device.last_seen = now()
        if session.binding:
            return
        if topic == f"rpc/req/{device.id}":
            await self.on_rpc(session, payload)
            return
        if topic != f"smart/device/out/{device.id}":
            log.warning("%s published to unexpected topic %s", device.id, topic)
            return
        if not device.local_key:
            log.warning("%s sent data, but its local_key is not known", device.id)
            return
        try:
            device.pv, message = crypto.mqtt_decode(payload, device.local_key)
        except CryptoError as err:
            log.warning("cannot read a message from %s: %s", device.id, err)
            return
        data = message.get("data")
        if message.get("protocol") == DP_REPORT and isinstance(data, dict):
            self.on_report(device, data)
        else:
            log.info("%s sent message %s: %s", device.id, message.get("protocol"), data)

    def on_report(self, device: Device, data: dict) -> None:
        if data.get("cid"):
            device = self.cloud.adopt_child(device, str(data["cid"]))
            device.last_seen = now()
        dps = data.get("dps")
        if isinstance(dps, dict):
            log.info("%s reports %s", device.id, compact(dps))
            device.dps.update(dps)
            self.cloud.on_change(device, "dps")

    async def on_rpc(self, session: Session, payload: bytes) -> None:
        try:
            request = crypto.parse_json(payload)
        except CryptoError as err:
            log.warning("bad request from %s: %s", session.device.id, err)
            return
        data = request.get("data")
        result = self.cloud.respond(str(request.get("a", "")), session.device,
                                    data if isinstance(data, dict) else {})
        reply = {"id": request.get("id"), "data": {"result": result, "t": now()}}
        await session.publish(f"rpc/rsp/{session.device.id}", compact(reply).encode())
