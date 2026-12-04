"""A minimal asyncio HTTP/HTTPS client for ReconHawk's one outbound dependency:
the crt.sh certificate-transparency JSON endpoint.

Built on raw asyncio streams (no requests/httpx/aiohttp) to keep `rich` the only
third-party dependency. It handles exactly what crt.sh needs: a GET over TLS,
`Connection: close` read-to-EOF, chunked transfer-decoding and a gzip fallback.
TLS verification is left ON — crt.sh is a public service with a valid cert and
there is no reason to trust a tampered response.
"""

from __future__ import annotations

import asyncio
import gzip
import ssl
from dataclasses import dataclass
from urllib.parse import urlsplit

DEFAULT_UA = "ReconHawk/0.1 (+https://github.com/0xKroveth)"
_SSL_CTX = ssl.create_default_context()


@dataclass
class TextResponse:
    status: int = 0
    body: str = ""
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error and 200 <= self.status < 300


def _dechunk(data: bytes) -> bytes:
    out = bytearray()
    i = 0
    while i < len(data):
        j = data.find(b"\r\n", i)
        if j == -1:
            break
        size_token = data[i:j].split(b";", 1)[0].strip()
        try:
            size = int(size_token, 16)
        except ValueError:
            break
        i = j + 2
        if size == 0:
            break
        out += data[i:i + size]
        i += size + 2  # skip trailing CRLF
    return bytes(out)


def _build_request(host: str, path: str, headers: dict[str, str] | None) -> bytes:
    base = {
        "Host": host,
        "User-Agent": DEFAULT_UA,
        "Accept": "application/json, */*",
        "Accept-Encoding": "identity",
        "Connection": "close",
    }
    if headers:
        base.update(headers)
    lines = [f"GET {path} HTTP/1.1"]
    lines += [f"{k}: {v}" for k, v in base.items()]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace")


async def fetch_text(url: str, *, timeout: float = 25.0,
                     headers: dict[str, str] | None = None,
                     read_limit: int = 16 * 1024 * 1024) -> TextResponse:
    parts = urlsplit(url)
    scheme = (parts.scheme or "https").lower()
    host = parts.hostname
    if not host:
        return TextResponse(error="bad-url")
    port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    use_ssl = scheme == "https"

    try:
        open_coro = asyncio.open_connection(
            host, port,
            ssl=_SSL_CTX if use_ssl else None,
            server_hostname=host if use_ssl else None,
        )
        reader, writer = await asyncio.wait_for(open_coro, timeout=timeout)
    except asyncio.TimeoutError:
        return TextResponse(error="timeout")
    except ssl.SSLError:
        return TextResponse(error="ssl-error")
    except (ConnectionRefusedError, ConnectionResetError):
        return TextResponse(error="refused")
    except OSError as e:
        return TextResponse(error=type(e).__name__.lower())

    try:
        writer.write(_build_request(host, path, headers))
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        buf = bytearray()
        while len(buf) < read_limit:
            try:
                chunk = await asyncio.wait_for(reader.read(65536), timeout=timeout)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            buf.extend(chunk)
    except (OSError, ssl.SSLError) as e:
        return TextResponse(error=type(e).__name__.lower())
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
        except (asyncio.TimeoutError, OSError, ssl.SSLError):
            pass

    sep = buf.find(b"\r\n\r\n")
    if sep == -1:
        return TextResponse(error="no-headers")
    head = bytes(buf[:sep]).decode("latin-1", "replace")
    body = bytes(buf[sep + 4:])

    status = 0
    hdrs: dict[str, str] = {}
    head_lines = head.split("\r\n")
    if head_lines:
        sl = head_lines[0].split(" ", 2)
        if len(sl) >= 2 and sl[1].isdigit():
            status = int(sl[1])
    for line in head_lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()

    if hdrs.get("transfer-encoding", "").lower() == "chunked":
        body = _dechunk(body)
    if hdrs.get("content-encoding", "").lower() == "gzip" or body[:2] == b"\x1f\x8b":
        try:
            body = gzip.decompress(body)
        except (OSError, EOFError):
            pass
    return TextResponse(status=status, body=body.decode("utf-8", "replace"))
