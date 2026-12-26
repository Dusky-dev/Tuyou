# Which devices can connect

A Tuya device checks that it is talking to the real cloud. How it checks decides whether it will accept this server.

| How the firmware checks | Typical of | What you need |
|---|---|---|
| Not at all, or TLS with a key anyone can derive ("PSK v1") | older firmware (ESP8266, early BK7231 and RTL87xx) | see "Keys" below |
| TLS with a secret stored in the device ("PSK v2") | later BK7231 and RTL87xx firmware | `uuid`, `auth_key` and `psk_key`, or tuya-cloudcutter |
| A certificate built into the firmware | newer firmware, and devices built on Tuya's published SDKs | changed firmware: this server's `data/ca.der` has to replace the built-in certificate |

The "typical of" column is a guide from published research, not a test result. The chip alone does not settle it, because the same chip ships with different firmware versions. To find out for a given device, let it try to connect, then look at `tuyou unknown` and the server log:

- **`needs its psk_key` or `unknown uuid`**: PSK v2.
- **`TLS handshake ... failed`** right after it asked for `httpsSelfUrl` or `mqttsSelfUrl`: it checks a certificate. No server can get past that without changing the firmware.
- **`the stored keys do not match` or `no such device is configured`**: the encryption is fine and only keys are missing.

## Keys

| Key | Needed for | Where it comes from |
|---|---|---|
| `local_key` | commands and reports of a device that is already paired | tinytuya's wizard |
| `sec_key` | API calls of a device that is already paired | a flash dump |
| `uuid`, `auth_key` | pairing a device to this server | a flash dump, or the serial log on some devices |
| `psk_key` | connecting at all, with PSK v2 | a flash dump |

Paired with this server, a device gets a fresh `sec_key` and `local_key` from it, and you need nothing from Tuya any more.

Very old firmware (ESP8266) sends its first request unencrypted. Tuyou adopts such a device without any keys.

**tuya-cloudcutter** is the easiest route for the BK7231 and RTL87xx devices it supports. It replaces the device's secrets with known ones over Wi-Fi and leaves Tuya's firmware in place. Import the `.deviceconfig` file it writes. It relies on a flaw that Tuya has since patched, so recent devices need a flash dump instead.

## Datapoints

When a device pairs, the cloud tells it which datapoints its product has. Tuyou knows this only for products you import. Otherwise it sends a single on/off datapoint, and the log says so. Import the right profile *before* pairing. A device that is already paired keeps the list it has.

## Zigbee, Bluetooth and Matter

**Zigbee and Bluetooth devices behind a Tuya gateway.** The gateway is the only part that talks to the cloud, so it has to accept this server, by the rules above. Most gateways run Linux firmware, and we have not tested any.

If a gateway does connect, Tuyou:

- lists each device behind it that sends a report, and can send it commands, using the address the gateway reports for it (tested with a simulated gateway);
- answers a gateway that registers a new device, in a format that is our best reading and **not confirmed against a real gateway**;
- cannot yet tell a gateway to start searching for new devices.

Buying a Tuya gateway for this is a gamble until one is confirmed to work. For Zigbee, a generic USB coordinator with Zigbee2MQTT or ZHA already runs many Tuya Zigbee devices fully locally.

**Bluetooth devices without a gateway** never contact a cloud themselves: the phone app does it for them. A server cannot replace that. It would take a local Bluetooth radio, which is a separate piece of work.

**Matter devices** are controlled locally by any Matter controller, such as Home Assistant, and need no cloud for that. A Matter device that also runs Tuya's Wi-Fi firmware follows the rules at the top of this page.
