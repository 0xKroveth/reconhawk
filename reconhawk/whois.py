"""A tiny dependency-free asyncio WHOIS client (RFC 3912, port 43).

Starts at IANA's WHOIS server, follows the `refer:` line to the authoritative
registry server, then follows one more hop to the registrar's WHOIS server when
the registry advertises one — so the answer is as specific as the chain allows.
A small, tolerant parser lifts the fields recon cares about out of the free-form
text that every registry formats slightly differently.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

IANA_WHOIS = "whois.iana.org"

# A handful of well-known multi-label public suffixes so that the WHOIS query
# uses the registrable domain (foo.co.uk, not sub.foo.co.uk). Not exhaustive —
# full PSL handling is out of scope for a dependency-free tool.
_MULTI_SUFFIXES = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk",
    "com.au", "net.au", "org.au", "com.br", "com.cn", "com.mx",
    "co.nz", "co.jp", "co.za", "com.ar", "com.tr",
}


@dataclass
class WhoisResult:
    domain: str = ""
    query_domain: str = ""
    server: str = ""
    registrar: str = ""
    created: str = ""
    updated: str = ""
    expires: str = ""
    name_servers: list[str] = field(default_factory=list)
    status: list[str] = field(default_factory=list)
    registrant_org: str = ""
    registrant_country: str = ""
    error: str = ""

    def as_dict(self) -> dict[str, object]:
        return {
            "domain": self.domain,
            "query_domain": self.query_domain,
            "server": self.server,
            "registrar": self.registrar,
            "created": self.created,
            "updated": self.updated,
            "expires": self.expires,
            "name_servers": self.name_servers,
            "status": self.status,
            "registrant_org": self.registrant_org,
            "registrant_country": self.registrant_country,
            "error": self.error,
        }


def registrable(domain: str) -> str:
    """Best-effort registrable domain (strip subdomains)."""
    labels = domain.strip(".").lower().split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    if last_two in _MULTI_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


async def _query(server: str, request: str, timeout: float) -> str:
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(server, 43), timeout=timeout)
    try:
        writer.write((request + "\r\n").encode("latin-1", "replace"))
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        chunks: list[bytes] = []
        while True:
            chunk = await asyncio.wait_for(reader.read(8192), timeout=timeout)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", "replace")
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
        except (asyncio.TimeoutError, OSError):
            pass


def _find(text: str, keys: tuple[str, ...]) -> str:
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        if key.strip().lower() in keys:
            value = value.strip()
            if value:
                return value
    return ""


def _find_all(text: str, keys: tuple[str, ...]) -> list[str]:
    out: list[str] = []
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        if key.strip().lower() in keys:
            value = value.strip()
            if value and value.lower() not in [o.lower() for o in out]:
                out.append(value)
    return out


def parse(text: str) -> WhoisResult:
    r = WhoisResult()
    r.registrar = _find(text, ("registrar", "sponsoring registrar"))
    r.created = _find(text, ("creation date", "created", "created on",
                             "registered on", "registration time", "domain registration date"))
    r.updated = _find(text, ("updated date", "last updated", "last modified",
                             "changed", "modification date"))
    r.expires = _find(text, ("registry expiry date", "expiry date", "expiration date",
                             "registrar registration expiration date", "expire",
                             "expires", "paid-till", "expiration time"))
    r.name_servers = [ns.split()[0].lower().rstrip(".")
                      for ns in _find_all(text, ("name server", "nserver",
                                                 "name servers", "dns"))]
    r.status = _find_all(text, ("domain status", "status"))
    r.registrant_org = _find(text, ("registrant organization", "registrant org",
                                    "org", "organization", "registrant"))
    r.registrant_country = _find(text, ("registrant country", "country"))
    return r


async def lookup(domain: str, *, timeout: float = 8.0) -> tuple[WhoisResult, str]:
    """Resolve `domain`'s WHOIS record. Returns (parsed_result, raw_text)."""
    query = registrable(domain)
    result = WhoisResult(domain=domain, query_domain=query)
    try:
        iana = await _query(IANA_WHOIS, query, timeout)
    except (asyncio.TimeoutError, OSError) as e:
        result.error = f"iana: {type(e).__name__.lower()}"
        return result, ""

    raw = iana
    server = _find(iana, ("refer", "whois"))
    if server:
        try:
            raw = await _query(server, query, timeout)
            result.server = server
            # Follow one more hop to the registrar's own WHOIS if advertised.
            reg_server = _find(raw, ("registrar whois server",))
            if reg_server and reg_server.lower() != server.lower():
                try:
                    deeper = await _query(reg_server, query, timeout)
                    if deeper.strip():
                        raw = deeper
                        result.server = reg_server
                except (asyncio.TimeoutError, OSError):
                    pass
        except (asyncio.TimeoutError, OSError) as e:
            result.error = f"{server}: {type(e).__name__.lower()}"
            return result, iana

    parsed = parse(raw)
    parsed.domain = domain
    parsed.query_domain = query
    parsed.server = result.server or IANA_WHOIS
    return parsed, raw
