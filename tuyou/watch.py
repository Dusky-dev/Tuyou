"""Watch-only handlers: log a device's first request, then hang up.

To the device this looks like a cloud that is down, so a paired device keeps
its pairing and its settings.
"""
import asyncio
import json
import logging

from .http import read_request
from .mqtt import CONNECT, ProtocolError, read_packet, take

log = logging.getLogger("tuyou.watch")
TIMEOUT = 20


async def watch_http(reader, writer) -> None:
    peer = (writer.get_extra_info("peername") or ("?",))[0]
    try:
        request = await asyncio.wait_for(read_request(reader, peer), TIMEOUT)
    except (ValueError, asyncio.IncompleteReadError, asyncio.TimeoutError):
        log.info("%s connected but sent no readable web request", peer)
        return
    if request is None:
        log.info("%s connected and left without a request", peer)
        return
    # Only the parts that tell firmware versions apart: no ids, tokens or signatures.
    details = {k: request.query[k] for k in ("a", "et", "v", "pv") if k in request.query}
    if request.path.endswith("/url_config"):
        try:
            details["wants"] = [item["key"] for item in json.loads(request.body)["config"]]
        except (ValueError, KeyError, TypeError):
            pass
    log.info("%s sent %s %s %s", peer, request.method, request.path, json.dumps(details))


async def watch_mqtt(reader, writer) -> None:
    peer = (writer.get_extra_info("peername") or ("?",))[0]
    try:
        kind, _, body = await asyncio.wait_for(read_packet(reader), TIMEOUT)
        if kind != CONNECT:
            raise ProtocolError("not a login")
        name, pos = take(body, 0)
        log.info("%s tried to log in to MQTT (%s version %d)", peer,
                 name.decode("ascii", "replace"), body[pos])
    except (ProtocolError, IndexError, asyncio.IncompleteReadError, asyncio.TimeoutError):
        log.info("%s connected but sent no readable MQTT login", peer)
