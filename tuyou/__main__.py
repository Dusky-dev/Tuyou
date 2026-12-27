"""Command line: run the server, or talk to one that is running."""
import argparse
import asyncio
import json
import logging
import os
import signal
import socket
import struct
import sys
import urllib.error
import urllib.request
import zlib
from pathlib import Path

from .server import Config, Server


def local_address() -> str:
    """The address of the interface that has the default route."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.connect(("192.0.2.1", 9))  # picks a route, sends nothing
            return sock.getsockname()[0]
        except OSError:
            sys.exit("could not work out this machine's address: pass --address")


async def run(config: Config) -> None:
    server = Server(config)
    await server.start()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:  # Windows
            signal.signal(sig, lambda *_: loop.call_soon_threadsafe(stop.set))
    await stop.wait()
    await server.stop()


def call(args, method: str, path: str, body=None):
    request = urllib.request.Request(
        args.api + "/api" + path, method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {args.token}"} if args.token else {})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.load(response)
    except urllib.error.HTTPError as err:
        sys.exit(f"error: {json.load(err).get('error')}")
    except OSError as err:
        sys.exit(f"cannot reach the server at {args.api}: {err}")


def read_import(path: str) -> tuple[list[dict], list[dict]]:
    """Return (devices, schemas) from a file that another tool wrote."""
    content = json.loads(Path(path).read_text())
    if isinstance(content, list):  # tinytuya's devices.json
        fields = {"id": "id", "name": "name", "uuid": "uuid", "key": "local_key",
                  "node_id": "node_id", "parent": "parent"}
        return [{new: d[old] for old, new in fields.items() if d.get(old)} for d in content], []
    if "auth_key" in content:  # tuya-cloudcutter's .deviceconfig
        fields = {"device_id": "id", "uuid": "uuid", "auth_key": "auth_key",
                  "sec_key": "sec_key", "local_key": "local_key", "psk": "psk_key",
                  "device_slug": "name"}
        return [{new: content[old] for old, new in fields.items() if content.get(old)}], []
    profile = content.get("device", content)  # tuya-cloudcutter's device profile
    if profile.get("schemas") and profile.get("key"):
        schema_id, schema = next(iter(profile["schemas"].items()))
        return [], [{"product_key": profile["key"], "schema_id": schema_id, "schema": schema}]
    sys.exit("unrecognised file: expected tinytuya's devices.json, or a cloudcutter "
             ".deviceconfig or device profile")


def wifi_packet(ssid: str, password: str, token: str) -> bytes:
    payload = json.dumps({"ssid": ssid, "passwd": password, "token": token}).encode()
    head = struct.pack(">IIII", 0x55AA, 0, 1, len(payload) + 8) + payload
    return head + struct.pack(">II", zlib.crc32(head), 0xAA55)


def pairs(items: list[str]) -> dict:
    out = {}
    for item in items:
        key, found, value = item.partition("=")
        if not found:
            sys.exit(f"expected NAME=VALUE, got {item}")
        out[key] = value
    return out


def main() -> None:
    parser = argparse.ArgumentParser(prog="tuyou", description="A local stand-in for the Tuya cloud.")
    parser.add_argument("--api", default="http://127.0.0.1:8080", help="address of a running server")
    parser.add_argument("--token", default=os.environ.get("TUYOU_TOKEN", ""),
                        help="control API token (or set TUYOU_TOKEN)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("serve", help="run the server")
    p.add_argument("--address", help="this machine's IPv4 address on your network")
    p.add_argument("--data", type=Path, default=Path("data"), help="where keys and certificates go")
    p.add_argument("--bind", default="", help="address to listen on (default: the --address value)")
    p.add_argument("--api-bind", default="127.0.0.1", help="control API address; needs a token if not local")
    p.add_argument("--api-port", type=int, default=8080)
    p.add_argument("--upstream-dns", default="", help="forward other DNS lookups here")
    p.add_argument("--no-dns", action="store_true", help="your router redirects the names instead")
    p.add_argument("--watch", action="store_true",
                   help="only log how devices connect: answer no requests, change nothing on them")
    p.add_argument("--offer-psk", action="store_true", help="also offer encrypted PSK endpoints")
    p.add_argument("--utc-offset", default="+00:00", help="time zone for devices, for example +01:00")
    p.add_argument("-v", "--verbose", action="store_true")

    sub.add_parser("devices", help="list devices")
    sub.add_parser("unknown", help="list devices that tried to connect but have no usable keys")
    p = sub.add_parser("add", help="add or update a device: id=... uuid=... auth_key=...")
    p.add_argument("fields", nargs="+", metavar="NAME=VALUE")
    p = sub.add_parser("import", help="import keys or schemas from tinytuya or tuya-cloudcutter")
    p.add_argument("file")
    p = sub.add_parser("set", help="set datapoints: tuyou set DEVICE 1=true 2=50")
    p.add_argument("device")
    p.add_argument("dps", nargs="+", metavar="DP=VALUE")
    p = sub.add_parser("wifi", help="give Wi-Fi details to a device in AP pairing mode")
    p.add_argument("--ssid", required=True)
    p.add_argument("--password", default="")
    p.add_argument("--device-ip", default="192.168.175.1")
    args = parser.parse_args()

    if args.command == "serve":
        logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                            format="%(asctime)s %(levelname)-7s %(message)s")
        config = Config(address=args.address or local_address(), data=args.data,
                        bind=args.bind, watch=args.watch,
                        api_bind=args.api_bind, api_port=args.api_port, api_token=args.token,
                        upstream_dns=args.upstream_dns, offer_psk=args.offer_psk,
                        utc_offset=args.utc_offset, dns_port=None if args.no_dns else 53)
        try:
            asyncio.run(run(config))
        except (OSError, ValueError) as err:
            sys.exit(f"cannot start: {err}")
    elif args.command == "devices":
        for d in call(args, "GET", "/devices"):
            state = "online" if d["online"] else "offline"
            print(f"{d['id']}  {state:7}  {d['name'] or '-'}  {json.dumps(d['dps'])}")
    elif args.command == "unknown":
        print(json.dumps(call(args, "GET", "/unknown"), indent=2))
    elif args.command == "add":
        print(call(args, "POST", "/devices", pairs(args.fields))["id"])
    elif args.command == "import":
        devices, schemas = read_import(args.file)
        for device in devices:
            call(args, "POST", "/devices", device)
        for schema in schemas:
            call(args, "POST", "/schemas", schema)
        print(f"imported {len(devices)} device(s) and {len(schemas)} schema(s)")
    elif args.command == "set":
        dps = {}
        for key, value in pairs(args.dps).items():
            try:
                dps[key] = json.loads(value)
            except ValueError:
                dps[key] = value
        call(args, "POST", f"/devices/{args.device}/dps", dps)
    elif args.command == "wifi":
        data = wifi_packet(args.ssid, args.password, "EUlocaltok0000")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for _ in range(4):
                sock.sendto(data, (args.device_ip, 6669))
        print("sent: the device should now leave pairing mode and join your network")


if __name__ == "__main__":
    main()
