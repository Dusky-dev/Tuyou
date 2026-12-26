import asyncio
import json
import stat
import struct

import pytest
from fake_device import (MQTTDevice, api_call, http, psk_v1_identity, psk_v2_identity, tls_psk)

from tuyou import crypto
from tuyou.dns import parse_question

UUID, AUTH, PSK = "uuid1234567890ab", "authkeyauthkeyauthkeyauthkey1234", "p" * 37
SEC, LOCAL = "secsecsecsecsec1", "loclocloclocloc1"


async def until(check):
    for _ in range(200):
        if check():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("condition was never met")


@pytest.mark.parametrize("et,pv", [("1", "2.2"), ("3", "2.3")])
def test_activation_then_control(with_server, et, pv):
    async def body(server):
        c = server.config
        await http(c.api_port, "POST", "/api/devices",
                   json.dumps({"uuid": UUID, "auth_key": AUTH}).encode())
        reply = await api_call(c.http_ports[0], "tuya.device.active", AUTH, et,
                               {"token": "x", "productKey": "prod"}, uuid=UUID)
        got = reply["result"]
        assert reply["success"] and len(got["secKey"]) == len(got["localKey"]) == 16
        assert json.loads(got["schema"])[0]["id"] == 1

        dev = await MQTTDevice.login(c.mqtt_ports[0], got["devId"], got["secKey"],
                                     got["localKey"], pv)
        await dev.subscribe(f"smart/device/in/{got['devId']}")
        dev.report(got["devId"], {"dps": {"1": False}})
        device = server.store.devices[got["devId"]]
        await until(lambda: device.dps == {"1": False})

        status, _ = await http(c.api_port, "POST", f"/api/devices/{device.id}/dps", b'{"1": true}')
        assert status == 200
        command = await dev.command()
        assert command["protocol"] == 5 and command["data"]["dps"] == {"1": True}
        dev.writer.close()
        await until(lambda: not server.mqtt.online(device))
        status, _ = await http(c.api_port, "POST", f"/api/devices/{device.id}/dps", b'{"1": true}')
        assert status == 409
    with_server(body)


def test_reactivation_keeps_keys(with_server):
    async def body(server):
        server.store.upsert({"id": "dev", "uuid": UUID, "auth_key": AUTH,
                             "sec_key": SEC, "local_key": LOCAL})
        reply = await api_call(server.config.http_ports[0], "tuya.device.active", AUTH, "1",
                               {"token": "x"}, uuid=UUID)
        got = reply["result"]
        assert (got["devId"], got["secKey"], got["localKey"]) == ("dev", SEC, LOCAL)
    with_server(body)


def test_old_plaintext_device_is_adopted(with_server):
    async def body(server):
        port = server.config.http_ports[0]
        _, reply = await http(port, "POST", "/gw.json?a=s.gw.dev.pk.active&gwId=oldgw&t=1", b"data={}")
        got = reply["result"]
        dev = await MQTTDevice.login(server.config.mqtt_ports[0], "oldgw", got["secKey"],
                                     got["localKey"], "2.1")
        await dev.subscribe("smart/device/in/oldgw")
        await server.mqtt.set_dps(server.store.devices["oldgw"], {"1": True})
        assert (await dev.command())["data"]["dps"] == {"1": True}
    with_server(body)


def test_psk_v1_needs_no_secret(with_server):
    async def body(server):
        server.store.upsert({"id": "dev", "local_key": LOCAL})
        identity = psk_v1_identity(UUID, AUTH)
        conn = await tls_psk(server.config.mqtts_ports[0],
                             lambda hint: (identity, crypto.psk_v1(identity)))
        dev = await MQTTDevice.login(0, "dev", "unknown-secret", LOCAL, "2.2", conn)
        dev.report("dev", {"dps": {"20": "x" * 40000}})  # spans several TLS records
        await until(lambda: len(server.store.devices["dev"].dps.get("20", "")) == 40000)
    with_server(body)


def test_psk_v2_uses_the_device_key(with_server):
    async def body(server):
        server.store.upsert({"uuid": UUID, "auth_key": AUTH, "psk_key": PSK})
        port = server.config.https_ports[0]
        conn = await tls_psk(port, lambda hint: (psk_v2_identity(UUID), PSK.encode()))
        reply = await api_call(0, "tuya.device.active", AUTH, "1", {}, conn, uuid=UUID)
        assert reply["success"]
        for uuid, key in ((UUID, "wrong"), ("someone-else", PSK)):
            with pytest.raises(Exception):
                await tls_psk(port, lambda hint: (psk_v2_identity(uuid), key.encode()))
    with_server(body)


def test_bad_mqtt_login_is_dropped_without_a_refusal(with_server):
    """A 'not authorized' reply would make real firmware forget its activation."""
    async def body(server):
        server.store.upsert({"id": "dev", "sec_key": SEC, "local_key": LOCAL})
        for name in ("dev", "stranger"):
            with pytest.raises((asyncio.IncompleteReadError, ConnectionError)) as err:
                await MQTTDevice.login(server.config.mqtt_ports[0], name, "wrong", LOCAL, "2.2")
            if isinstance(err.value, asyncio.IncompleteReadError):
                assert err.value.partial == b""
        _, unknown = await http(server.config.api_port, "GET", "/api/unknown")
        assert set(unknown) == {"dev", "stranger"}
    with_server(body)


def test_devices_cannot_reach_each_other(with_server):
    async def body(server):
        for name in ("a", "b"):
            server.store.upsert({"id": name, "sec_key": SEC, "local_key": LOCAL})
        port = server.config.mqtt_ports[0]
        a = await MQTTDevice.login(port, "a", SEC, LOCAL, "2.2")
        b = await MQTTDevice.login(port, "b", SEC, LOCAL, "2.2")
        await b.subscribe("smart/device/in/a")
        a.report("b", {"dps": {"1": True}})
        a.report("a", {"dps": {"1": True}})
        await until(lambda: server.store.devices["a"].dps)
        assert not server.store.devices["b"].dps
        assert not await server.mqtt.set_dps(server.store.devices["b"], {"1": True})
    with_server(body)


def test_gateway_child_reports_and_receives(with_server):
    async def body(server):
        gateway = server.store.upsert({"id": "gw", "sec_key": SEC, "local_key": LOCAL})
        dev = await MQTTDevice.login(server.config.mqtt_ports[0], "gw", SEC, LOCAL, "2.2")
        await dev.subscribe("smart/device/in/gw")
        dev.report("gw", {"cid": "00124b00", "dps": {"1": 215}})
        await until(lambda: server.store.child("gw", "00124b00"))
        child = server.store.child("gw", "00124b00")
        assert child.dps == {"1": 215} and not gateway.dps
        assert server.mqtt.online(child)
        await server.mqtt.set_dps(child, {"2": 1})
        assert (await dev.command())["data"]["cid"] == "00124b00"
    with_server(body)


def test_rpc_never_offers_firmware(with_server):
    async def body(server):
        server.store.upsert({"id": "dev", "sec_key": SEC, "local_key": LOCAL})
        dev = await MQTTDevice.login(server.config.mqtt_ports[0], "dev", SEC, LOCAL, "2.2")
        await dev.subscribe("rpc/rsp/dev")
        dev.publish("rpc/req/dev", b'{"id":7,"a":"tuya.device.upgrade.get","t":1,"data":{}}')
        _, payload = await dev.receive()
        reply = json.loads(payload)
        assert reply["id"] == 7 and reply["data"]["result"]["success"]
        assert "result" not in reply["data"]["result"]
    with_server(body)


def test_url_config(with_server):
    async def body(server):
        port = server.config.http_ports[0]
        _, plain = await http(port, "POST", "/v2/url_config")
        assert plain["mqttUrl"]["addr"] == "127.0.0.1:1883" and plain["caArr"] is None
        asked = json.dumps({"config": [{"key": "mqttsSelfUrl", "need_ca": True}],
                            "region": "AZ"}).encode()
        _, secure = await http(port, "POST", "/v2/url_config", asked)
        assert secure["mqttsSelfUrl"]["addr"] == "m2.tuyaus.com:8883" and secure["caArr"]
    with_server(body)


def test_api_guards(with_server):
    async def body(server):
        port = server.config.api_port
        assert (await http(port, "GET", "/api/devices", headers=["Origin: http://evil"]))[0] == 403
        assert (await http(port, "POST", "/api/devices", b'{"id":"x","local_key":"short"}'))[0] == 400
        assert (await http(port, "POST", "/api/devices", b'{"id":"x","nope":"1"}'))[0] == 400
        assert (await http(port, "GET", "/api/devices/missing"))[0] == 404
        server.store.save()
        assert stat.S_IMODE(server.store.path.stat().st_mode) == 0o600
    with_server(body)

    async def with_token(server):
        port = server.config.api_port
        assert (await http(port, "GET", "/api/devices"))[0] == 401
        assert (await http(port, "GET", "/api/devices", headers=["Authorization: Bearer t0k"]))[0] == 200
    with_server(with_token, api_token="t0k")


def test_garbage_does_not_kill_the_server(with_server):
    async def body(server):
        c = server.config
        for port in c.http_ports + c.https_ports + c.mqtt_ports + c.mqtts_ports:
            _, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(b"\xff\xff\xff\xff\xffgarbage\r\n\r\n")
            await writer.drain()
            writer.close()
        reply = await api_call(c.http_ports[0], "x", SEC, "1", {}, devId="nobody")
        assert reply["success"] is False
    with_server(body)


def test_dns(with_server):
    async def body(server):
        loop = asyncio.get_running_loop()

        async def ask(name, kind=1):
            answer = loop.create_future()

            class Client(asyncio.DatagramProtocol):
                def datagram_received(self, data, _):
                    answer.set_result(data)
            transport, _ = await loop.create_datagram_endpoint(
                Client, remote_addr=("127.0.0.1", server.config.dns_port))
            question = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
            transport.sendto(b"\x12\x34\x01\x00\0\1\0\0\0\0\0\0" + question
                             + struct.pack(">HH", kind, 1))
            reply = await answer
            transport.close()
            assert parse_question(reply)[0] == name
            return reply[3] & 15, struct.unpack_from(">H", reply, 6)[0], reply[-4:]
        assert await ask("m2.tuyaeu.com") == (0, 1, b"\x7f\0\0\1")
        assert (await ask("h2.iot-dns.com", 28))[:2] == (0, 0)
        assert (await ask("nottuya.com"))[0] == 5
    with_server(body)


def test_state_survives_restart(with_server):
    async def first(server):
        server.store.upsert({"id": "dev", "local_key": LOCAL})
        first.ca = server.cloud.ca

    async def second(server):
        assert server.store.devices["dev"].local_key == LOCAL
        assert server.cloud.ca == first.ca
    with_server(first)
    with_server(second)
