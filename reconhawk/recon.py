"""Recon orchestration: the data model plus the async gatherers that fill it.

Each gatherer is independent and tolerant of failure so the interactive menu can
run them one at a time or all at once, accumulating into a single ReconResult.
"""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass, field

from . import dns as dnsmod
from . import whois as whoismod
from .client import fetch_text

# Common subdomain labels for the active brute-force sweep.
COMMON_SUBDOMAINS = (
    "www", "mail", "webmail", "smtp", "imap", "pop", "ns1", "ns2", "ns3",
    "dns", "mx", "mx1", "mx2", "ftp", "sftp", "vpn", "remote", "gateway",
    "api", "api-dev", "dev", "staging", "stage", "test", "testing", "qa",
    "uat", "demo", "beta", "alpha", "preprod", "prod", "app", "apps",
    "admin", "portal", "dashboard", "panel", "cpanel", "whm", "manage",
    "blog", "shop", "store", "cdn", "static", "assets", "img", "images",
    "media", "files", "download", "downloads", "docs", "doc", "wiki",
    "support", "help", "status", "monitor", "grafana", "kibana", "jenkins",
    "git", "gitlab", "jira", "confluence", "vpn2", "mail2", "owa",
    "autodiscover", "autoconfig", "m", "mobile", "secure", "login", "sso",
    "auth", "id", "account", "accounts", "my", "internal", "intranet",
    "corp", "cloud", "db", "database", "sql", "redis", "cache", "proxy",
    "lb", "edge", "origin", "backup", "old", "new", "v1", "v2", "ns",
)


@dataclass
class Subdomain:
    name: str
    sources: list[str] = field(default_factory=list)
    addresses: list[str] = field(default_factory=list)


@dataclass
class ReconResult:
    target: str
    dns: dict[str, list[str]] = field(default_factory=dict)
    dns_errors: dict[str, str] = field(default_factory=dict)
    whois: dict[str, object] = field(default_factory=dict)
    whois_raw: str = ""
    subdomains: list[Subdomain] = field(default_factory=list)
    sources: dict[str, str] = field(default_factory=dict)
    resolvers: tuple[str, ...] = dnsmod.DEFAULT_RESOLVERS
    duration: float = 0.0


# --------------------------------------------------------------------------- #
# DNS
# --------------------------------------------------------------------------- #
async def gather_dns(domain: str, *, resolvers: tuple[str, ...], timeout: float
                     ) -> tuple[dict[str, list[str]], dict[str, str]]:
    return await dnsmod.resolve_all(domain, servers=resolvers, timeout=timeout)


# --------------------------------------------------------------------------- #
# WHOIS
# --------------------------------------------------------------------------- #
async def gather_whois(domain: str, *, timeout: float
                       ) -> tuple[dict[str, object], str]:
    result, raw = await whoismod.lookup(domain, timeout=timeout)
    return result.as_dict(), raw


# --------------------------------------------------------------------------- #
# Subdomains
# --------------------------------------------------------------------------- #
async def _from_crtsh(domain: str, timeout: float, retries: int = 3) -> tuple[set[str], str]:
    # crt.sh is notoriously flaky (intermittent 502s), so retry transient failures.
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    resp = None
    for attempt in range(retries):
        resp = await fetch_text(url, timeout=timeout)
        if resp.ok:
            break
        transient = bool(resp.error) or resp.status >= 500
        if not transient or attempt == retries - 1:
            break
        await asyncio.sleep(1.5 * (attempt + 1))
    if resp is None or not resp.ok:
        return set(), (resp.error or f"http {resp.status}") if resp else "no-response"
    try:
        data = json.loads(resp.body)
    except json.JSONDecodeError:
        return set(), "bad-json"
    names: set[str] = set()
    suffix = "." + domain.lower()
    for entry in data:
        blob = f"{entry.get('common_name', '')}\n{entry.get('name_value', '')}"
        for raw in blob.split("\n"):
            name = raw.strip().lower().lstrip("*.")
            if name == domain.lower() or name.endswith(suffix):
                if "@" not in name and " " not in name:
                    names.add(name)
    return names, "ok"


async def _resolve_candidate(name: str, resolvers: tuple[str, ...], timeout: float,
                             sem: asyncio.Semaphore) -> list[str]:
    async with sem:
        addrs: list[str] = []
        for qt in ("A", "AAAA"):
            try:
                resp = await dnsmod.resolve(name, qt, servers=resolvers, timeout=timeout)
                if resp.ok:
                    addrs.extend(resp.records)
            except (asyncio.TimeoutError, OSError):
                pass
        return addrs


async def gather_subdomains(domain: str, *, resolvers: tuple[str, ...],
                            timeout: float, concurrency: int = 50,
                            use_crtsh: bool = True,
                            wordlist: tuple[str, ...] = COMMON_SUBDOMAINS,
                            on_found=None) -> tuple[list[Subdomain], dict[str, str]]:
    status: dict[str, str] = {}
    candidates: dict[str, set[str]] = {}

    crt_names: set[str] = set()
    if use_crtsh:
        crt_names, crt_status = await _from_crtsh(domain, max(timeout * 6, 20.0))
        status["crtsh"] = f"{crt_status} ({len(crt_names)})"
        for n in crt_names:
            candidates.setdefault(n, set()).add("crtsh")

    brute_names = {f"{label}.{domain}" for label in wordlist}
    for n in brute_names:
        candidates.setdefault(n, set()).add("brute")
    status["brute"] = f"wordlist ({len(brute_names)})"

    sem = asyncio.Semaphore(concurrency)
    names = list(candidates)
    results = await asyncio.gather(
        *(_resolve_candidate(n, resolvers, timeout, sem) for n in names))

    found: list[Subdomain] = []
    for name, addrs in zip(names, results):
        if not addrs:
            continue
        sub = Subdomain(name=name, sources=sorted(candidates[name]),
                        addresses=sorted(set(addrs)))
        found.append(sub)
        if on_found:
            on_found(sub)
    found.sort(key=lambda s: s.name)
    status["resolved"] = str(len(found))
    return found, status


# --------------------------------------------------------------------------- #
# Full run
# --------------------------------------------------------------------------- #
async def run_all(domain: str, *, resolvers: tuple[str, ...],
                  timeout: float, use_crtsh: bool = True) -> ReconResult:
    start = time.monotonic()
    result = ReconResult(target=domain, resolvers=resolvers)
    result.dns, result.dns_errors = await gather_dns(
        domain, resolvers=resolvers, timeout=timeout)
    result.whois, result.whois_raw = await gather_whois(domain, timeout=max(timeout * 2, 8.0))
    result.subdomains, result.sources = await gather_subdomains(
        domain, resolvers=resolvers, timeout=timeout, use_crtsh=use_crtsh)
    result.duration = time.monotonic() - start
    return result
