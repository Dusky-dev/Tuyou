# Tuyou

A local stand-in for the Tuya cloud. Tuya devices look up, activate against and stay connected to this server instead of Tuya's, so nothing leaves your network.

This is different from tuya-local and localtuya. Those talk to devices over the LAN while the devices still look for the cloud. Tuyou *is* the cloud the devices find.

**Status: early.** Tuya's own official device SDK pairs, activates, takes commands, reports back and reconnects against this server. No retail device has been tested yet. Read [which devices can connect](docs/devices.md) first, because it depends on the firmware and on which keys you have.

## Install

Python 3.10 or newer, on a machine that stays on.

```sh
git clone https://github.com/Dusky-dev/Tuyou && cd Tuyou
python3 -m venv .venv && . .venv/bin/activate
pip install .
sudo .venv/bin/tuyou serve --address 192.168.1.10
```

Use the machine's own LAN address. `sudo` is there because the ports are below 1024. Tuyou listens only on that address, so it can run next to systemd-resolved. If another program already uses port 53 there, such as Pi-hole, add `--no-dns` and redirect the names in that program instead.

| Port | Used for |
|---|---|
| 53/udp | DNS for Tuya's names |
| 80, 443, 4433 | device API |
| 1883, 8883, 8886 | MQTT |
| 8080 (localhost only) | control API |

## Try one device first

`tuyou serve --watch` only logs how a device connects and leaves its pairing alone. [docs/test-a-device.md](docs/test-a-device.md) has the steps, including how to send just one device to it from a GL.iNet or other OpenWrt router.

## Send your devices to it

Devices find the cloud by name, so those names have to resolve to this machine. Either:

- set this machine as the DNS server in your router's DHCP settings, and start Tuyou with `--upstream-dns 1.1.1.1` so everything else keeps resolving, or
- in Pi-hole, AdGuard Home or dnsmasq, point the domains listed in [`tuyou/dns.py`](tuyou/dns.py) at this machine.

Then block your devices from the internet at the router. Some firmware falls back to other DNS servers, and a device that still reaches the real cloud will use it.

## Add devices

```sh
tuyou unknown                          # who has tried to connect, and why they were refused
tuyou add uuid=... auth_key=... psk_key=... name=lamp
tuyou import devices.json              # from tinytuya's wizard
tuyou import abc123.deviceconfig       # from tuya-cloudcutter
tuyou import some-device-profile.json  # a product's datapoints, from cloudcutter
```

[docs/devices.md](docs/devices.md) says which keys each kind of device needs and where they come from.

To pair a device, put it in AP mode, join its Wi-Fi network and run `tuyou wifi --ssid HOME --password ...`. Some newer firmware only accepts this step over Bluetooth, which Tuyou does not do yet.

## Control

```sh
tuyou devices
tuyou set DEVICE_ID 1=true 2=50
```

The same over HTTP, on `http://127.0.0.1:8080`:

| Request | Does |
|---|---|
| `GET /api/devices`, `GET /api/devices/ID` | state, datapoints and keys |
| `POST /api/devices` | add or update a device |
| `POST /api/devices/ID/dps` with `{"1": true}` | set datapoints |
| `POST /api/devices/ID/reset` | tell the device to unpair |
| `DELETE /api/devices/ID` | forget a device |
| `POST /api/schemas` | add a product's datapoint list |
| `GET /api/unknown` | devices that could not connect |

A successful `dps` call means the command was sent. The new value shows up in the device's state once the device reports it.

This API can read every device's keys. To open it to your network, use `--api-bind 0.0.0.0` with `--token`, and send `Authorization: Bearer TOKEN`.

`data/` holds the keys and this server's certificate authority. Keep it private, and back it up: a device that was given new keys here can't reconnect without it.

## Development

```sh
pip install -e '.[dev]' && pytest
```

[docs/protocol.md](docs/protocol.md) describes the wire format and how to test against Tuya's SDK.
