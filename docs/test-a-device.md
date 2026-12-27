# Test a device without changing it

`tuyou serve --watch` shows how a device tries to reach the cloud, and answers none of its requests. To the device the cloud looks down, so it keeps its pairing. When you undo the change on the router, it goes back to the real cloud.

These steps use a Linux computer and a GL.iNet router (the router commands follow OpenWrt's DHCP scripts and have not been run on a GL.iNet router yet). Replace:

- `PC_IP` with the computer's address, for example `192.168.8.50`. Reserve it in the router first, so it doesn't change.
- `ROUTER_IP` with the router's address, usually `192.168.8.1` on GL.iNet.
- `DEVICE_MAC` with the device's MAC address, from the router's client list.

The computer and the device must be on the same network, not a guest or isolated one.

**For a door lock or keypad:** have another way through the door before you start. Restarting it cuts its power, and some locks open or stay shut without power. Don't reset it or pair it again. During the test the app can't reach it.

## 1. Start the server on the computer

```sh
git clone https://github.com/Dusky-dev/Tuyou && cd Tuyou
python3 -m venv .venv && .venv/bin/pip install .
sudo .venv/bin/tuyou serve --watch --address PC_IP --upstream-dns ROUTER_IP -v
```

It should say `watching only`. If it says an address is already in use, find the other program with `sudo ss -lntup` and stop it for the test.

If the computer has a firewall, let the device in. With ufw:

```sh
sudo ufw allow from DEVICE_IP
```

`DEVICE_IP` is the device's current address. Remove the rule afterwards with `sudo ufw delete allow from DEVICE_IP`.

## 2. Point only this device at the computer

If the router already has an address reservation for the device, remove it first and note its settings.

```sh
ssh root@ROUTER_IP
```

The password is the router's admin password. Then, on the router:

```sh
cp /etc/config/dhcp /root/dhcp.before-tuyou
uci set dhcp.tuyou=tag
uci add_list dhcp.tuyou.dhcp_option='6,PC_IP'
uci set dhcp.tuyou_device=host
uci set dhcp.tuyou_device.name='tuyou-device'
uci set dhcp.tuyou_device.mac='DEVICE_MAC'
uci set dhcp.tuyou_device.tag='tuyou'
uci commit dhcp
/etc/init.d/dnsmasq restart
```

Every other device keeps its normal DNS.

## 3. Restart the device

Switch its power off for ten seconds and on again, so it asks the router for its settings. Watch the server for about five minutes.

## 4. Read the result

| The server shows | Meaning |
|---|---|
| `starts TLS: PSK`, then `sent POST ...` | It can probably connect with no changes to it. |
| `starts TLS: PSK`, then `handshake ... failed` | It probably has its own secret key, which has to be read from the device. |
| `starts TLS: certificate`, then `sent POST ...` | It doesn't check who the server is. It can probably connect. |
| `starts TLS: certificate`, then `handshake ... failed` | It only trusts Tuya's certificate, so it needs changed firmware. |
| `sent POST ...` with no TLS line | It uses plain HTTP. It can probably connect. |
| `asked for ...` and nothing else | It found the server but didn't connect. Check the firewall. |
| Nothing from the device | It isn't using the computer for DNS. Check the MAC address. It may have its own DNS server built in. |

The log leaves out keys, tokens and device ids. It does show local addresses and, with `-v`, the names the device looked up.

## 5. Undo

On the router:

```sh
uci delete dhcp.tuyou
uci delete dhcp.tuyou_device
uci commit dhcp
/etc/init.d/dnsmasq restart
```

Restart the device once more, check that it works in the app, then stop the server with Ctrl+C.
