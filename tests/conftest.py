import asyncio
import socket

import pytest

from tuyou.server import Config, Server


def free_ports(count):
    socks = [socket.socket() for _ in range(count)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


@pytest.fixture
def with_server(tmp_path):
    """Run an async test body against a live server on free ports."""
    def run(body, **options):
        async def main():
            http, https, mqtt, mqtts, api, dns = free_ports(6)
            server = Server(Config(address="127.0.0.1", bind="127.0.0.1", data=tmp_path,
                                   http_ports=[http], https_ports=[https], mqtt_ports=[mqtt],
                                   mqtts_ports=[mqtts], api_port=api, dns_port=dns, **options))
            await server.start()
            try:
                await asyncio.wait_for(body(server), 20)
            finally:
                await server.stop()
        asyncio.run(main())
    return run
