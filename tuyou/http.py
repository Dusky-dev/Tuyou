"""Just enough HTTP/1.1 for devices and the control API."""
import asyncio
import logging
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

log = logging.getLogger("tuyou.http")
MAX_BODY = 1024 * 1024
IDLE_TIMEOUT = 60
REASONS = {200: "OK", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
           404: "Not Found", 409: "Conflict", 500: "Internal Server Error"}


@dataclass
class Request:
    method: str
    path: str
    query: dict
    headers: dict
    body: bytes
    peer: str


async def read_request(reader, peer: str) -> Request | None:
    line = await reader.readline()
    if not line.strip():
        return None
    method, target, _version = line.decode("latin-1").split()
    headers = {}
    while (raw := (await reader.readline()).strip()):
        name, _, value = raw.decode("latin-1").partition(":")
        headers[name.strip().lower()] = value.strip()
        if len(headers) > 100:
            raise ValueError("too many headers")
    body = b""
    if headers.get("transfer-encoding", "").lower() == "chunked":
        while (size := int((await reader.readline()).split(b";")[0], 16)):
            if size < 0 or len(body) + size > MAX_BODY:
                raise ValueError("body too large")
            body += await reader.readexactly(size)
            await reader.readline()
        await reader.readline()
    else:
        size = int(headers.get("content-length", 0))
        if not 0 <= size <= MAX_BODY:
            raise ValueError("body too large")
        body = await reader.readexactly(size)
    url = urlsplit(target)
    return Request(method, url.path, dict(parse_qsl(url.query, keep_blank_values=True)),
                   headers, body, peer)


async def serve_http(reader, writer, handler, content_type: str) -> None:
    """Answer requests until the peer hangs up. handler(request) -> (status, text)."""
    peer = (writer.get_extra_info("peername") or ("?",))[0]
    while True:
        try:
            request = await asyncio.wait_for(read_request(reader, peer), IDLE_TIMEOUT)
        except (ValueError, asyncio.IncompleteReadError, asyncio.TimeoutError):
            return
        if request is None:
            return
        try:
            status, text = await handler(request)
        except Exception:
            log.exception("error while handling %s %s", request.method, request.path)
            status, text = 500, '{"error":"internal error"}'
        body = text.encode()
        close = request.headers.get("connection", "").lower() == "close"
        writer.write((f"HTTP/1.1 {status} {REASONS[status]}\r\n"
                      f"Content-Type: {content_type}\r\nContent-Length: {len(body)}\r\n"
                      f"Connection: {'close' if close else 'keep-alive'}\r\n\r\n").encode() + body)
        await writer.drain()
        if close:
            return
