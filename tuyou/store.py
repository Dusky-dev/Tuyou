"""Device records, kept in one JSON file."""
import json
import os
import secrets
import string
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

# Used when a product's real schema is unknown. Firmware may ignore datapoints
# that are missing from its schema, so import the real one where possible.
GENERIC_SCHEMA = [{"mode": "rw", "property": {"type": "bool"}, "id": 1, "type": "obj"}]

_ALPHABET = string.ascii_lowercase + string.digits


def new_key(length: int = 16) -> str:
    return "".join(secrets.choice(_ALPHABET) for _ in range(length))


@dataclass
class Device:
    id: str
    name: str = ""
    uuid: str = ""
    auth_key: str = ""
    psk_key: str = ""
    sec_key: str = ""
    local_key: str = ""
    product_key: str = ""
    schema_id: str = ""
    schema: list | None = None
    pv: str = ""  # MQTT protocol version, learned from the device
    parent: str = ""  # gateway id, for Zigbee/Bluetooth devices behind a gateway
    node_id: str = ""  # the address the gateway uses for it
    active: bool = False
    versions: str = ""
    dps: dict = field(default_factory=dict)
    last_seen: int = 0


SETTABLE = {f.name for f in fields(Device)} - {"id", "dps", "last_seen", "active", "versions"}


class Store:
    def __init__(self, path: Path):
        self.path = path
        self.devices: dict[str, Device] = {}
        self.schemas: dict[str, dict] = {}  # product key -> {"id", "schema"}
        self.unknown: dict[str, dict] = {}  # contacts we hold no key for (not saved)
        if path.exists():
            data = json.loads(path.read_text())
            self.devices = {d["id"]: Device(**d) for d in data["devices"]}
            self.schemas = data.get("schemas", {})

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        data = {"devices": [asdict(d) for d in self.devices.values()], "schemas": self.schemas}
        # The file holds every device's keys, so only the owner may read it.
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, self.path)

    def by_uuid(self, uuid: str) -> Device | None:
        return next((d for d in self.devices.values() if uuid and d.uuid == uuid), None)

    def child(self, parent: str, node_id: str) -> Device | None:
        return next((d for d in self.devices.values()
                     if d.parent == parent and d.node_id == node_id), None)

    def upsert(self, values: dict) -> Device:
        """Add a device, or update the one with the same id or uuid."""
        bad = set(values) - SETTABLE - {"id"}
        if bad:
            raise ValueError(f"unknown fields: {', '.join(sorted(bad))}")
        for key, value in values.items():
            if key != "schema" and not isinstance(value, str):
                raise ValueError(f"{key} must be a string")
        for key in ("auth_key", "sec_key", "local_key"):
            if values.get(key) and len(values[key].encode()) < 16:
                raise ValueError(f"{key} must be at least 16 characters")
        if values.get("schema") is not None and not isinstance(values.get("schema"), list):
            raise ValueError("schema must be a list")
        device = self.devices.get(values.get("id", "")) or self.by_uuid(values.get("uuid", ""))
        if device is None:
            if not values.get("id") and not values.get("uuid"):
                raise ValueError("a device needs an id or a uuid")
            device = Device(id=values.get("id") or new_key(20))
        elif values.get("id") and values["id"] != device.id:
            del self.devices[device.id]
            device.id = values["id"]
        for key, value in values.items():
            setattr(device, key, value)
        self.devices[device.id] = device
        for contact in (device.id, device.uuid):
            self.unknown.pop(contact, None)
        self.save()
        return device

    def schema_for(self, device: Device) -> tuple[str, list, bool]:
        """Return (schema id, schema, whether it is the generic fallback)."""
        if device.schema:
            return device.schema_id or "0000000000", device.schema, False
        known = self.schemas.get(device.product_key)
        if known:
            return known["id"], known["schema"], False
        return "0000000000", GENERIC_SCHEMA, True
