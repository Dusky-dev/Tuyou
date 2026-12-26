"""Control API for people and home automation. It exposes device keys, so it
listens on localhost unless a token is set."""
import hmac
import json
from dataclasses import asdict

from .crypto import compact
from .http import Request
from .mqtt import MQTTServer
from .store import Device, Store


LOCAL_HOSTS = ("127.0.0.1", "localhost", "[::1]")


class ControlAPI:
    def __init__(self, store: Store, mqtt: MQTTServer, token: str = ""):
        self.store, self.mqtt, self.token = store, mqtt, token

    def view(self, device: Device) -> dict:
        return asdict(device) | {"online": self.mqtt.online(device)}

    async def handle(self, request: Request) -> tuple[int, str]:
        if self.token:
            given = request.headers.get("authorization", "").removeprefix("Bearer ")
            if not hmac.compare_digest(given.encode(), self.token.encode()):
                return 401, '{"error":"missing or wrong token"}'
        elif request.headers.get("host", "").rsplit(":", 1)[0] not in LOCAL_HOSTS:
            # Stops a web page from reaching us by pointing its own name at 127.0.0.1.
            return 403, '{"error":"use 127.0.0.1 or localhost, or set a token"}'
        # Browsers send Origin on cross-site requests. No web page needs this API.
        if "origin" in request.headers:
            return 403, '{"error":"browser requests are not allowed"}'
        try:
            status, value = await self.route(request)
        except ValueError as err:
            status, value = 400, {"error": str(err)}
        return status, compact(value)

    async def route(self, request: Request) -> tuple[int, object]:
        parts = [p for p in request.path.split("/") if p][1:]
        body = json.loads(request.body) if request.body else {}
        if not isinstance(body, dict):
            raise ValueError("the body must be a JSON object")
        match request.method, parts:
            case "GET", ["devices"]:
                return 200, [self.view(d) for d in self.store.devices.values()]
            case "POST", ["devices"]:
                return 200, self.view(self.store.upsert(body))
            case "GET", ["unknown"]:
                return 200, self.store.unknown
            case "POST", ["schemas"]:
                if not (isinstance(body.get("product_key"), str) and body["product_key"]
                        and isinstance(body.get("schema"), list)):
                    raise ValueError("product_key and schema (a list) are required")
                self.store.schemas[body["product_key"]] = {
                    "id": str(body.get("schema_id") or "0000000000"), "schema": body["schema"]}
                self.store.save()
                return 200, {"ok": True}
            case method, ["devices", device_id, *rest]:
                device = self.store.devices.get(device_id)
                if device is None:
                    return 404, {"error": "no such device"}
                return await self.device_route(method, rest, device, body)
        return 404, {"error": "not found"}

    async def device_route(self, method, rest, device, body) -> tuple[int, object]:
        match method, rest:
            case "GET", []:
                return 200, self.view(device)
            case "DELETE", []:
                del self.store.devices[device.id]
                self.store.save()
                session = self.mqtt.sessions.pop(device.id, None)
                if session:
                    session.writer.close()
                return 200, {"ok": True}
            case "POST", ["dps"]:
                if not body:
                    raise ValueError('send datapoints, for example {"1": true}')
                if not await self.mqtt.set_dps(device, body):
                    return 409, {"error": "the device is not connected"}
                return 200, {"ok": True}
            case "POST", ["reset"]:
                if not await self.mqtt.reset(device):
                    return 409, {"error": "the device is not connected"}
                return 200, {"ok": True}
        return 404, {"error": "not found"}
