"""A tiny dependency-free asyncio DNS resolver.

Speaks the DNS wire format (RFC 1035) directly over UDP — building queries,
parsing answers, following name-compression pointers and falling back to TCP
when a response is truncated. No `dnspython`, no `resolver` library: just the
standard library, so ReconHawk's only third-party dependency stays `rich`.

Supports the record types recon actually needs: A, AAAA, CNAME, MX, NS, TXT and
SOA. Queries are sent to public resolvers (not the target), so enumerating a
domain here never touches the domain's own infrastructure.
"""

from __future__ import annotations

import asyncio
import random
import socket
import struct
from dataclasses import dataclass, field

DEFAULT_RESOLVERS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")

# name -> numeric query type
QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28}
_QTYPE_NAMES = {v: k for k, v in QTYPES.items()}

RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL",
               3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


@dataclass
class DNSResponse:
    rcode: int = 0
    records: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.rcode == 0

    @property
    def rcode_name(self) -> str:
        return RCODE_NAMES.get(self.rcode, f"RCODE{self.rcode}")


# --------------------------------------------------------------------------- #
# Wire format
# --------------------------------------------------------------------------- #
def encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.rstrip(".").split("."):
        label_bytes = label.encode("idna") if any(ord(c) > 127 for c in label) \
            else label.encode("latin-1")
        if len(label_bytes) > 63:
            raise ValueError(f"label too long: {label!r}")
        out.append(len(label_bytes))
        out += label_bytes
    out.append(0)
    return bytes(out)


def build_query(name: str, qtype: int) -> bytes:
    tid = random.getrandbits(16)
    flags = 0x0100  # standard query, recursion desired
    header = struct.pack(">HHHHHH", tid, flags, 1, 0, 0, 0)
    question = encode_name(name) + struct.pack(">HH", qtype, 1)  # class IN
    return header + question


def read_name(msg: bytes, off: int) -> tuple[str, int]:
    """Decode a (possibly compressed) domain name; return (name, next_offset)."""
    labels: list[str] = []
    jumped = False
    end_off = off
    hops = 0
    while True:
        if off >= len(msg):
            break
        length = msg[off]
        if length & 0xC0 == 0xC0:  # compression pointer
            if off + 1 >= len(msg):
                break
            pointer = ((length & 0x3F) << 8) | msg[off + 1]
            if not jumped:
                end_off = off + 2
            off = pointer
            jumped = True
            hops += 1
            if hops > 128:  # guard against pointer loops
                break
            continue
        off += 1
        if length == 0:
            break
        labels.append(msg[off:off + length].decode("latin-1"))
        off += length
    name = ".".join(labels)
    return name, (end_off if jumped else off)


def _parse_rdata(msg: bytes, rtype: int, off: int, rdlen: int) -> str | None:
    end = off + rdlen
    if rtype == 1 and rdlen == 4:  # A
        return socket.inet_ntoa(msg[off:end])
    if rtype == 28 and rdlen == 16:  # AAAA
        return socket.inet_ntop(socket.AF_INET6, msg[off:end])
    if rtype in (2, 5):  # NS, CNAME
        return read_name(msg, off)[0]
    if rtype == 15:  # MX
        pref = struct.unpack(">H", msg[off:off + 2])[0]
        exchange = read_name(msg, off + 2)[0] or "."  # "." = null MX (RFC 7505)
        return f"{pref} {exchange}"
    if rtype == 16:  # TXT
        parts: list[str] = []
        p = off
        while p < end:
            slen = msg[p]
            p += 1
            parts.append(msg[p:p + slen].decode("latin-1", "replace"))
            p += slen
        return "".join(parts)
    if rtype == 6:  # SOA
        mname, p = read_name(msg, off)
        rname, p = read_name(msg, p)
        serial, refresh, retry, expire, minimum = struct.unpack(">IIIII", msg[p:p + 20])
        return f"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
    return None


def parse_message(msg: bytes, want_type: int | None) -> DNSResponse:
    if len(msg) < 12:
        return DNSResponse(rcode=1)
    _tid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    rcode = flags & 0x000F
    off = 12
    for _ in range(qd):
        _, off = read_name(msg, off)
        off += 4  # qtype + qclass
    records: list[str] = []
    for _ in range(an):
        _name, off = read_name(msg, off)
        if off + 10 > len(msg):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
        off += 10
        value = _parse_rdata(msg, rtype, off, rdlen)
        if value is not None and (want_type is None or rtype == want_type):
            records.append(value)
        off += rdlen
    return DNSResponse(rcode=rcode, records=records)


def is_truncated(msg: bytes) -> bool:
    if len(msg) < 4:
        return False
    flags = struct.unpack(">H", msg[2:4])[0]
    return bool((flags >> 9) & 1)


# --------------------------------------------------------------------------- #
# Transport
# --------------------------------------------------------------------------- #
class _DatagramProto(asyncio.DatagramProtocol):
    def __init__(self, fut: "asyncio.Future[bytes]") -> None:
        self.fut = fut

    def datagram_received(self, data: bytes, addr: object) -> None:
        if not self.fut.done():
            self.fut.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.fut.done():
            self.fut.set_exception(exc)

    def connection_lost(self, exc: Exception | None) -> None:
        if exc and not self.fut.done():
            self.fut.set_exception(exc)


async def _udp_query(packet: bytes, server: str, timeout: float) -> bytes:
    loop = asyncio.get_running_loop()
    fut: "asyncio.Future[bytes]" = loop.create_future()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: _DatagramProto(fut), remote_addr=(server, 53))
    try:
        transport.sendto(packet)
        return await asyncio.wait_for(fut, timeout)
    finally:
        transport.close()


async def _tcp_query(packet: bytes, server: str, timeout: float) -> bytes:
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(server, 53), timeout=timeout)
    try:
        writer.write(struct.pack(">H", len(packet)) + packet)
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        raw_len = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        n = struct.unpack(">H", raw_len)[0]
        return await asyncio.wait_for(reader.readexactly(n), timeout=timeout)
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
        except (asyncio.TimeoutError, OSError):
            pass


async def resolve(name: str, qtype: str, *,
                  servers: tuple[str, ...] = DEFAULT_RESOLVERS,
                  timeout: float = 3.0) -> DNSResponse:
    """Resolve `name` for record type `qtype` (e.g. 'A', 'MX'), trying each
    resolver in turn and upgrading to TCP on a truncated response."""
    qt = QTYPES[qtype.upper()]
    packet = build_query(name, qt)
    last_err: Exception | None = None
    for server in servers:
        try:
            data = await _udp_query(packet, server, timeout)
            if is_truncated(data):
                data = await _tcp_query(packet, server, timeout)
            return parse_message(data, qt)
        except (asyncio.TimeoutError, OSError, struct.error) as e:
            last_err = e
            continue
    raise (last_err or OSError("all resolvers failed"))


async def resolve_all(domain: str, *, servers: tuple[str, ...] = DEFAULT_RESOLVERS,
                      timeout: float = 3.0,
                      types: tuple[str, ...] = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"),
                      ) -> tuple[dict[str, list[str]], dict[str, str]]:
    """Resolve several record types concurrently. Returns (records, errors)."""
    async def one(t: str) -> tuple[str, DNSResponse | Exception]:
        try:
            return t, await resolve(domain, t, servers=servers, timeout=timeout)
        except Exception as e:  # noqa: BLE001 - surfaced per-type below
            return t, e

    records: dict[str, list[str]] = {}
    errors: dict[str, str] = {}
    for t, res in await asyncio.gather(*(one(t) for t in types)):
        if isinstance(res, Exception):
            errors[t] = type(res).__name__.lower()
        elif res.ok and res.records:
            records[t] = res.records
        elif not res.ok:
            errors[t] = res.rcode_name
    return records, errors
