# Protocol notes

From Tuya's published device SDKs ([connect kit](https://github.com/tuya/tuya-connect-kit-for-mqtt-embedded-c), [TuyaOpen v1.10.0](https://github.com/tuya/TuyaOpen/tree/v1.10.0)), [tuya-convert](https://github.com/ct-Open-Source/tuya-convert) and [tuya-cloudcutter](https://github.com/tuya-cloudcutter/tuya-cloudcutter).

## What a device does

1. `POST /v2/url_config` to `h1`/`h2.iot-dns.com` asks where the API and MQTT servers are. The answer can include a certificate authority, which the device then trusts for both.
2. `tuya.device.active`, encrypted with `auth_key`, returns `devId`, `secKey`, `localKey` and the datapoint schema. Devices paired by QR code first connect to MQTT as `acon_<uuid>` and wait on `d/ai/<uuid>` for a pairing token (message 46). Tuyou sends one immediately.
3. MQTT login: the user name is `devId` and the password is characters 8 to 24 of `md5(secKey)`.
4. The device reports on `smart/device/out/<devId>` (message 4) and takes commands on `smart/device/in/<devId>` (message 5). API calls can also go over `rpc/req/<devId>` and `rpc/rsp/<devId>` in plain JSON.

## Encryption

AES-128, with the first 16 characters of the key.

| | API, `et=1` | API, `et=3` | MQTT 2.1 | MQTT 2.2 | MQTT 2.3 |
|---|---|---|---|---|---|
| Cipher | ECB | GCM | ECB, base64 | ECB | GCM |
| Layout | data | nonce, data, tag | `2.1`, md5 part, data | `2.2`, crc32, seq, source, data | `2.3`, seq, source, 0, nonce, data, tag |

For 2.3, the first 12 bytes are the additional authenticated data.

## TLS-PSK

The cipher is `PSK-AES128-CBC-SHA256`. The first byte of the identity is the version.

- **v1**: AES-CBC of identity bytes 1 to 32, with key `md5(last 16 bytes of the hint)` and IV `md5(identity[1:])`. It contains no secret.
- **v2**: the identity is random bytes and `sha256(uuid)`. The key is the device's `psk_key`.

## Things to know before changing the server

- Never answer an MQTT login with "not authorized". The SDK responds by erasing its activation. Tuyou closes the connection instead, and the device retries.
- Firmware update calls get an answer without a `result`, which means "no update".
- Old and new devices share the TLS ports, so weak ciphers must stay enabled there.

## Testing against Tuya's SDK

The connect kit builds on Linux and behaves as a real device. In `src/iotdns.c`, replace the bytes of `iot_dns_cert_der` with your `data/ca.der`. Build the `switch_demo_non_qrcode` target with `-DCMAKE_C_FLAGS="-w -fcommon"`, add the `uuid` and `auth_key` from its `tuya_config.h` with `tuyou add`, and run it with this server as the DNS resolver.
