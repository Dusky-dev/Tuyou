import asyncio
import logging
import struct

import pytest
from fake_device import MQTTDevice, http, psk_v1_identity, psk_v2_identity, tls_psk

from tuyou import crypto
from tuyou.tls import describe_hello


def hello(*suites):
    """A TLS 1.2 greeting that names h2.iot-dns.com."""
    name = b"h2.iot-dns.com"
    entry = b"\0" + struct.pack(">H", len(name)) + name
    extension = struct.pack(">HHH", 0, len(entry) + 2, len(entry)) + entry
    ids = b"".join(struct.pack(">H", s) for s in suites)
    body = (b"\3\3" + bytes(32) + b"\0" + struct.pack(">H", len(ids)) + ids + b"\1\0"
            + struct.pack(">H", len(extension)) + extension)
    message = b"\1" + len(body).to_bytes(3, "big") + body
    return b"\x16\3\1" + struct.pack(">H", len(message)) + message


def test_describe_hello():
    assert describe_hello(hello(0x00AE, 0x00FF)) == "PSK, for h2.iot-dns.com, ciphers 00ae"
    assert describe_hello(hello(0xC037)).startswith("PSK, ")  # ECDHE-PSK, in TuyaOpen
    assert describe_hello(hello(0xC02F)).startswith("certificate, ")
    assert describe_hello(hello(0xC02F, 0x00AE)).startswith("PSK or certificate, ")
    assert describe_hello(b"GET / HTTP/1.1") == "not TLS"
    for size in range(len(hello(0xC02F))):
        describe_hello(hello(0xC02F)[:size])


def test_watch_answers_nothing_and_changes_nothing(with_server, caplog):
    caplog.set_level(logging.INFO)

    async def body(server):
        c = server.config
        for port, target in ((c.http_ports[0], "/d.json?a=tuya.device.active&et=1&uuid=secret-uuid"),
                             (c.http_ports[0], "/gw.json?a=s.gw.dev.pk.active&gwId=old")):
            with pytest.raises((IndexError, ConnectionError)):
                await http(port, "POST", target, b"data={}")
        with pytest.raises((asyncio.IncompleteReadError, ConnectionError)):
            await MQTTDevice.login(c.mqtt_ports[0], "secret-id", "x", "k" * 16, "2.2")

        identity = psk_v1_identity("secret-uuid", "a" * 32)
        _, writer = await tls_psk(c.https_ports[0],
                                  lambda hint: (identity, crypto.psk_v1(identity)))
        writer.write(b'POST /v2/url_config HTTP/1.1\r\nContent-Length: 41\r\n\r\n'
                     b'{"config":[{"key":"mqttsPSKUrl"}],"a":"b"}'[:-1])
        with pytest.raises(Exception):
            await tls_psk(c.https_ports[0], lambda hint: (psk_v2_identity("other"), b"k"))
        await asyncio.sleep(0.2)
        assert not server.store.devices and not server.store.unknown
        with pytest.raises(OSError):
            await asyncio.open_connection("127.0.0.1", c.api_port)

    with_server(body, watch=True)
    assert "tuya.device.active" in caplog.text and "tried to log in to MQTT" in caplog.text
    assert "starts TLS: PSK" in caplog.text and "unknown uuid" in caplog.text
    assert "secret" not in caplog.text
