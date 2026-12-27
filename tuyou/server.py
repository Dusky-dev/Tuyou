"""Starts every listener."""
import asyncio
import logging
from dataclasses import dataclass, field
from pathlib import Path

from .api import ControlAPI
from .cloud import Cloud
from .dns import DNSServer
from .http import serve_http
from .mqtt import MQTTServer
from .store import Store
from .tls import DeviceTLS, ensure_certificates
from .watch import watch_http, watch_mqtt

log = logging.getLogger("tuyou")


@dataclass
class Config:
    address: str  # the IPv4 address devices reach this machine on
    data: Path = Path("data")
    bind: str = ""  # defaults to address, which leaves local resolvers on 127.0.0.x alone
    api_bind: str = "127.0.0.1"
    api_port: int = 8080
    api_token: str = ""
    upstream_dns: str = ""
    offer_psk: bool = False
    watch: bool = False  # log what devices do, answer nothing but DNS
    utc_offset: str = "+00:00"
    http_ports: list[int] = field(default_factory=lambda: [80])
    https_ports: list[int] = field(default_factory=lambda: [443, 4433])
    mqtt_ports: list[int] = field(default_factory=lambda: [1883])
    mqtts_ports: list[int] = field(default_factory=lambda: [8883, 8886])
    dns_port: int | None = 53


class Server:
    def __init__(self, config: Config):
        if config.api_bind not in ("127.0.0.1", "::1", "localhost") and not config.api_token:
            raise ValueError("set an API token before opening the control API to the network")
        self.config = config
        self.store = Store(config.data / "devices.json")
        cert, key, ca = ensure_certificates(config.data)
        self.tls = DeviceTLS(self.store, cert, key)
        self.cloud = Cloud(self.store, config.address, ca, offer_psk=config.offer_psk,
                           utc_offset=config.utc_offset)
        self.mqtt = MQTTServer(self.cloud)
        self.api = ControlAPI(self.store, self.mqtt, config.api_token)
        self.listeners: list[asyncio.Server] = []
        self.dns_transport = None

    async def _listen(self, handler, host: str, port: int, tls: bool = False) -> None:
        async def on_connect(reader, writer):
            try:
                if tls:
                    peer = writer.get_extra_info("peername")
                    try:
                        reader, writer = await self.tls.accept(reader, writer)
                    except Exception as err:
                        log.warning("TLS handshake with %s on port %d failed: %s",
                                    peer and peer[0], port, err or type(err).__name__)
                        return
                await handler(reader, writer)
            except ConnectionError:
                pass
            except Exception:
                log.exception("connection error on port %d", port)
            finally:
                writer.close()

        self.listeners.append(await asyncio.start_server(on_connect, host, port))

    async def start(self) -> None:
        c = self.config

        async def device_http(reader, writer):
            await serve_http(reader, writer, self.cloud.handle, "text/plain; charset=utf-8")

        async def control_http(reader, writer):
            await serve_http(reader, writer, self.api.handle, "application/json")

        bind = c.bind or c.address
        device_mqtt = self.mqtt.handle
        if c.watch:
            device_http, device_mqtt = watch_http, watch_mqtt
        try:
            for ports, handler, tls in ((c.http_ports, device_http, False),
                                        (c.https_ports, device_http, True),
                                        (c.mqtt_ports, device_mqtt, False),
                                        (c.mqtts_ports, device_mqtt, True)):
                for port in ports:
                    await self._listen(handler, bind, port, tls)
            if not c.watch:
                await self._listen(control_http, c.api_bind, c.api_port)
            if c.dns_port is not None:
                self.dns_transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                    lambda: DNSServer(c.address, c.upstream_dns or None),
                    local_addr=(bind, c.dns_port))
        except OSError:
            await self.stop()
            raise
        log.info("%s: devices should reach this server at %s",
                 "watching only" if c.watch else "ready", c.address)

    async def stop(self) -> None:
        for listener in self.listeners:
            listener.close()
        for session in list(self.mqtt.sessions.values()):
            session.writer.close()
        if self.dns_transport:
            self.dns_transport.close()
        self.store.save()
