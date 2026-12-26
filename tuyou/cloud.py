"""What the cloud says back: endpoint lookup, activation and the device API."""
import base64
import json
import logging
from urllib.parse import parse_qsl

from . import crypto
from .crypto import CryptoError, compact, now
from .http import Request
from .store import Device, Store, new_key

log = logging.getLogger("tuyou.cloud")

ACTIVATE = {"tuya.device.active", "thing.device.opensdk.active", "s.gw.dev.pk.active"}


class Cloud:
    def __init__(self, store: Store, address: str, ca_der: bytes, *, offer_psk: bool = False,
                 utc_offset: str = "+00:00"):
        self.store, self.address, self.offer_psk = store, address, offer_psk
        self.ca = base64.b64encode(ca_der).decode()
        self.utc_offset = utc_offset
        self.on_change = lambda device, event: None

    # --- HTTP ---------------------------------------------------------------

    async def handle(self, request: Request) -> tuple[int, str]:
        if request.path.endswith("/url_config"):
            return 200, compact(self.url_config(request))
        if request.path in ("/d.json", "/gw.json"):
            return 200, compact(self.api(request))
        log.info("%s requested unknown path %s", request.peer, request.path)
        return 404, "{}"

    def url_config(self, request: Request) -> dict:
        ip = self.address
        if request.path.startswith("/device/"):  # 2018 SDKs expect bare strings
            reply = {"caArr": None, "httpUrl": f"http://{ip}/d.json", "mqttUrl": f"{ip}:1883"}
            if self.offer_psk:
                reply |= {"httpPSKUrl": f"https://{ip}/d.json", "mqttPSKUrl": f"{ip}:8886"}
            return reply
        try:
            body = json.loads(request.body or b"{}")
            asked = {item["key"] for item in body.get("config", [])}
            region = str(body.get("region") or "EU")
        except (ValueError, KeyError, TypeError, AttributeError):
            asked, region = set(), "EU"
        log.info("%s asked where the cloud is (%s)", request.peer,
                 ", ".join(sorted(asked)) or "no keys named")

        def url(addr):
            return {"addr": addr, "ips": [ip]}

        reply = {"caArr": None, "httpUrl": url(f"http://{ip}/d.json"),
                 "mqttUrl": url(f"{ip}:1883"), "ttl": 600}
        if asked & {"httpsSelfUrl", "mqttsSelfUrl"}:
            # These devices check the host name, so they need names that our DNS answers.
            domain = {"AY": "tuyacn.com", "AZ": "tuyaus.com", "UE": "tuyaus.com",
                      "IN": "tuyain.com"}.get(region.upper(), "tuyaeu.com")
            reply |= {"caArr": [self.ca], "httpsSelfUrl": url(f"https://a2.{domain}/d.json"),
                      "mqttsSelfUrl": url(f"m2.{domain}:8883")}
        if self.offer_psk:
            reply |= {"httpsPSKUrl": url(f"https://{ip}/d.json"),
                      "mqttsPSKUrl": url(f"{ip}:8886")}
        return reply

    def api(self, request: Request) -> dict:
        query = request.query
        name, et = query.get("a", ""), query.get("et", "")
        device_id = query.get("devId") or query.get("gwId") or ""
        uuid = query.get("uuid", "")
        device = self.store.devices.get(device_id) or self.store.by_uuid(uuid or device_id)
        form = dict(parse_qsl(request.body.decode("latin-1"), keep_blank_values=True))
        data_hex = form.get("data", "")

        if et not in ("1", "3"):  # old ESP8266 firmware: no body encryption yet
            try:
                data = crypto.parse_json(data_hex.encode("latin-1"))
            except CryptoError:
                data = {}
            if device is None and name.endswith(".active"):
                device = self.store.upsert({"id": device_id or new_key(20), "pv": "2.1"})
            return self.respond(name, device, data) | {"e": False}

        keys = [k for k in (device.sec_key, device.auth_key) if k] if device else []
        if device and not device_id:
            keys.reverse()  # requests that name only a uuid use the auth key
        for key in keys:
            try:
                data = crypto.decode_request(data_hex, et, key)
                break
            except CryptoError:
                continue
        else:
            self.note_unknown(device_id or uuid, request.peer, name, bool(device))
            return {"success": False, "errorCode": "ILLEGAL_ACCESS_TOKEN",
                    "errorMsg": "unknown key", "t": now()}
        if et == "3" and device.pv != "2.3":
            device.pv = "2.3"
        device.last_seen = now()
        return crypto.encode_response(self.respond(name, device, data), et, key)

    def note_unknown(self, contact: str, peer: str, what: str, known: bool) -> None:
        reason = "the stored keys do not match" if known else "no such device is configured"
        log.warning("cannot answer %s from %s (%s): %s", what, contact or "?", peer, reason)
        if len(self.store.unknown) < 1000 or contact in self.store.unknown:
            self.store.unknown[contact or peer] = {
                "address": peer, "last_request": what, "reason": reason, "last_seen": now()}

    # --- API methods, shared by HTTP and the MQTT request channel -------------

    def respond(self, name: str, device: Device | None, data: dict) -> dict:
        ok = {"success": True, "t": now()}
        if device is None:
            return ok
        log.info("%s called %s", device.id, name)
        if name in ACTIVATE or name.endswith(".active"):
            return ok | {"result": self.activate(device, data)}
        if name == "s.gw.token.get":
            ip = self.address
            return ok | {"result": {
                "gwApiUrl": f"http://{ip}/gw.json", "gwMqttUrl": ip, "mediaMqttUrl": ip,
                "httpsPSKUrl": f"https://{ip}/gw.json", "mqttsPSKUrl": ip, "mqttRanges": "",
                "stdTimeZone": self.utc_offset, "timeZone": self.utc_offset,
                "dstIntervals": []}}
        if name == "tuya.device.uuid.pskkey.get":
            return ok | {"result": {"pskKey": device.psk_key}}
        if name == "tuya.device.dynamic.config.get":
            config = {"ackId": "0-0", "validTime": 1800, "time": now(),
                      "config": {"stdTimeZone": self.utc_offset, "dstIntervals": []}}
            return ok | {"result": config | {"timezone": config}}
        if name == "tuya.device.info.sync":
            return ok | {"result": {"status": "enable"}}
        if name == "tuya.device.dev.dp.get":
            wanted = [str(d) for d in data.get("dps") or device.dps]
            return ok | {"result": {d: device.dps[d] for d in wanted if d in device.dps}}
        if name in ("tuya.device.timer.count", "s.gw.dev.timer.count"):
            return ok | {"result": {"devId": device.id, "count": 0, "lastFetchTime": 0}}
        if name == "tuya.device.timer.astronomical.list":
            return ok | {"result": {"code": 200, "data": {}}}
        if name == "atop.online.debug.log":
            return ok | {"result": True}
        if name == "tuya.device.versions.update":
            device.versions = str(data.get("versions", ""))
            self.store.save()
        elif name == "tuya.device.reset":
            device.active = False
            self.store.save()
            self.on_change(device, "reset")
        # Everything else gets a bare success. For the upgrade calls that means
        # "no update available", so devices keep the firmware they have.
        return ok

    def activate(self, device: Device, data: dict) -> dict:
        node_id = str(data.get("cid") or data.get("nodeId") or "")
        if device.active and node_id:
            device = self.adopt_child(device, node_id)
        product = data.get("productKeyStr") or data.get("productKey") or ""
        device.product_key = str(product) or device.product_key
        device.sec_key = device.sec_key or new_key()
        device.local_key = device.local_key or new_key()
        device.active, device.last_seen = True, now()
        schema_id, schema, generic = self.store.schema_for(device)
        if generic:
            log.warning("no schema for product %s: using a generic on/off schema, so other "
                        "datapoints may not work until you import one", device.product_key)
        self.store.save()
        log.info("activated %s", device.id)
        self.on_change(device, "activated")
        return {"devId": device.id, "secKey": device.sec_key, "localKey": device.local_key,
                "schemaId": schema_id, "schema": compact(schema), "resetFactory": False,
                "capability": 1025, "stdTimeZone": self.utc_offset,
                "timeZone": self.utc_offset, "dstIntervals": [], "uid": "0" * 20,
                "devEtag": "0000000000"}

    def adopt_child(self, gateway: Device, node_id: str) -> Device:
        child = self.store.child(gateway.id, node_id)
        if child is None:
            child = self.store.upsert({"id": new_key(20), "parent": gateway.id,
                                       "node_id": node_id})
            log.info("gateway %s has a new device %s (%s)", gateway.id, child.id, node_id)
        return child
