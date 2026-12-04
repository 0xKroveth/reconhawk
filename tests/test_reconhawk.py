"""Offline unit tests for ReconHawk — no network required.

They exercise the hand-rolled DNS wire codec, the WHOIS parser, the HTTP
chunked/gzip decoding, subdomain filtering (with a stubbed crt.sh + resolver)
and report generation.
"""

from __future__ import annotations

import asyncio
import gzip
import json
import socket
import struct

import pytest

from reconhawk import client, dns, recon, report, whois


# --------------------------------------------------------------------------- #
# DNS wire format
# --------------------------------------------------------------------------- #
def _make_response(qname: str, answers: list[tuple[int, bytes]], rcode: int = 0) -> bytes:
    """Build a minimal DNS response: one question + given (type, rdata) answers."""
    tid = 0x1234
    flags = 0x8180 | (rcode & 0xF)  # QR + RD + RA + rcode
    header = struct.pack(">HHHHHH", tid, flags, 1, len(answers), 0, 0)
    question = dns.encode_name(qname) + struct.pack(">HH", 1, 1)
    body = b""
    name_ptr = struct.pack(">H", 0xC000 | 12)  # pointer to the question name at offset 12
    for rtype, rdata in answers:
        body += name_ptr + struct.pack(">HHIH", rtype, 1, 300, len(rdata)) + rdata
    return header + question + body


def test_encode_name_roundtrip():
    encoded = dns.encode_name("www.example.com")
    assert encoded == b"\x03www\x07example\x03com\x00"


def test_parse_a_record():
    rdata = socket.inet_aton("93.184.216.34")
    msg = _make_response("example.com", [(1, rdata)])
    resp = dns.parse_message(msg, dns.QTYPES["A"])
    assert resp.ok
    assert resp.records == ["93.184.216.34"]


def test_parse_aaaa_record():
    rdata = socket.inet_pton(socket.AF_INET6, "2606:2800:220:1:248:1893:25c8:1946")
    msg = _make_response("example.com", [(28, rdata)])
    resp = dns.parse_message(msg, dns.QTYPES["AAAA"])
    assert resp.records == ["2606:2800:220:1:248:1893:25c8:1946"]


def test_parse_mx_with_compression():
    # exchange name uses a compression pointer back to the question name
    rdata = struct.pack(">H", 10) + struct.pack(">H", 0xC000 | 12)
    msg = _make_response("example.com", [(15, rdata)])
    resp = dns.parse_message(msg, dns.QTYPES["MX"])
    assert resp.records == ["10 example.com"]


def test_parse_txt_record():
    payload = b"v=spf1 include:_spf.example.com ~all"
    rdata = bytes([len(payload)]) + payload
    msg = _make_response("example.com", [(16, rdata)])
    resp = dns.parse_message(msg, dns.QTYPES["TXT"])
    assert resp.records == ["v=spf1 include:_spf.example.com ~all"]


def test_parse_nxdomain():
    msg = _make_response("nope.example.com", [], rcode=3)
    resp = dns.parse_message(msg, dns.QTYPES["A"])
    assert not resp.ok
    assert resp.rcode_name == "NXDOMAIN"


def test_truncation_flag():
    msg = bytearray(_make_response("example.com", []))
    # set TC bit (bit 9 of the flags word)
    flags = struct.unpack(">H", bytes(msg[2:4]))[0] | (1 << 9)
    msg[2:4] = struct.pack(">H", flags)
    assert dns.is_truncated(bytes(msg))


# --------------------------------------------------------------------------- #
# WHOIS
# --------------------------------------------------------------------------- #
def test_registrable():
    assert whois.registrable("www.example.com") == "example.com"
    assert whois.registrable("a.b.c.example.co.uk") == "example.co.uk"
    assert whois.registrable("example.org") == "example.org"


def test_whois_parse():
    text = """
    Domain Name: EXAMPLE.COM
    Registrar: Example Registrar LLC
    Creation Date: 1995-08-14T04:00:00Z
    Registry Expiry Date: 2026-08-13T04:00:00Z
    Updated Date: 2024-08-14T07:01:44Z
    Name Server: A.IANA-SERVERS.NET
    Name Server: B.IANA-SERVERS.NET
    Domain Status: clientTransferProhibited
    """
    r = whois.parse(text)
    assert r.registrar == "Example Registrar LLC"
    assert r.created.startswith("1995-08-14")
    assert r.expires.startswith("2026-08-13")
    assert "a.iana-servers.net" in r.name_servers
    assert "b.iana-servers.net" in r.name_servers
    assert r.status == ["clientTransferProhibited"]


# --------------------------------------------------------------------------- #
# HTTP client
# --------------------------------------------------------------------------- #
def test_dechunk():
    chunked = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"
    assert client._dechunk(chunked) == b"Wikipedia"


def test_gzip_detection_roundtrip():
    original = json.dumps([{"name_value": "a.example.com"}]).encode()
    blob = gzip.compress(original)
    assert blob[:2] == b"\x1f\x8b"
    assert gzip.decompress(blob) == original


# --------------------------------------------------------------------------- #
# Subdomain enumeration (stubbed network)
# --------------------------------------------------------------------------- #
def test_gather_subdomains_merges_sources(monkeypatch):
    async def fake_crtsh(domain, timeout):
        return {f"api.{domain}", f"ghost.{domain}"}, "ok"

    async def fake_resolve(name, qtype, *, servers, timeout):
        # api.* and www.* resolve to an A record; everything else is NXDOMAIN
        if qtype == "A" and (name.startswith("api.") or name.startswith("www.")):
            return dns.DNSResponse(rcode=0, records=["192.0.2.1"])
        return dns.DNSResponse(rcode=3, records=[])

    monkeypatch.setattr(recon, "_from_crtsh", fake_crtsh)
    monkeypatch.setattr(recon.dnsmod, "resolve", fake_resolve)

    subs, status = asyncio.run(recon.gather_subdomains(
        "example.com", resolvers=("1.1.1.1",), timeout=1.0,
        wordlist=("www", "mail")))
    names = {s.name: s for s in subs}
    # api resolved and came from crt.sh; www resolved and came from the wordlist;
    # ghost came from crt.sh but did not resolve, so it is dropped.
    assert "api.example.com" in names
    assert "www.example.com" in names
    assert "ghost.example.com" not in names
    assert names["api.example.com"].sources == ["crtsh"]
    assert names["www.example.com"].sources == ["brute"]
    assert names["api.example.com"].addresses == ["192.0.2.1"]
    assert status["resolved"] == "2"


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #
def test_reports_render():
    result = recon.ReconResult(
        target="example.com",
        dns={"A": ["93.184.216.34"], "MX": ["10 mail.example.com"]},
        whois={"registrar": "Example Registrar LLC", "name_servers": ["a.ns.example"],
               "status": ["ok"]},
        subdomains=[recon.Subdomain("www.example.com", ["brute"], ["93.184.216.34"])],
        sources={"crtsh": "ok (3)", "resolved": "1"},
        duration=1.2,
    )
    js = json.loads(report.to_json(result))
    assert js["target"] == "example.com"
    assert js["dns"]["A"] == ["93.184.216.34"]
    assert js["subdomains"][0]["name"] == "www.example.com"

    csv_out = report.to_csv(result)
    assert "www.example.com" in csv_out

    html_out = report.to_html(result)
    assert "ReconHawk report" in html_out
    assert "example.com" in html_out
    assert "Example Registrar LLC" in html_out


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
