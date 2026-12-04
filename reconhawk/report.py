"""Render a ReconResult to the terminal, JSON, CSV and a purple HTML page."""

from __future__ import annotations

import csv
import html
import io
import json
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.table import Table

from .recon import ReconResult

ACCENT = "#a855f7"

# Human labels + display order for the WHOIS summary.
_WHOIS_FIELDS = (
    ("registrar", "Registrar"),
    ("created", "Created"),
    ("updated", "Updated"),
    ("expires", "Expires"),
    ("registrant_org", "Registrant"),
    ("registrant_country", "Country"),
)


# --------------------------------------------------------------------------- #
# Terminal
# --------------------------------------------------------------------------- #
def render_dns(result: ReconResult, console: Console) -> None:
    if not result.dns and not result.dns_errors:
        console.print("[dim]No DNS data gathered yet.[/]")
        return
    table = Table(title="[bold]DNS records[/]", title_justify="left",
                  border_style="grey30")
    table.add_column("Type", style=ACCENT, width=6)
    table.add_column("Value", overflow="fold")
    for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"):
        for value in result.dns.get(rtype, []):
            table.add_row(rtype, value)
    if table.row_count:
        console.print(table)
    if result.dns_errors:
        errs = "  ".join(f"{t}:{e}" for t, e in sorted(result.dns_errors.items()))
        console.print(f"[dim]no answer:[/] {errs}")


def render_whois(result: ReconResult, console: Console) -> None:
    w = result.whois
    if not w:
        console.print("[dim]No WHOIS data gathered yet.[/]")
        return
    if w.get("error"):
        console.print(f"[yellow]WHOIS: {w['error']}[/]")
    table = Table(title="[bold]WHOIS[/]", title_justify="left", border_style="grey30",
                  show_header=False)
    table.add_column("Field", style=ACCENT, width=12)
    table.add_column("Value", overflow="fold")
    for key, label in _WHOIS_FIELDS:
        value = w.get(key)
        if value:
            table.add_row(label, str(value))
    for ns in (w.get("name_servers") or []):
        table.add_row("Name server", str(ns))
    for st in (w.get("status") or [])[:6]:
        table.add_row("Status", str(st))
    if table.row_count:
        console.print(table)
    elif not w.get("error"):
        console.print("[dim]WHOIS returned no parseable fields "
                      f"(server: {w.get('server', '?')}).[/]")


def render_subdomains(result: ReconResult, console: Console) -> None:
    if not result.subdomains and not result.sources:
        console.print("[dim]No subdomain data gathered yet.[/]")
        return
    table = Table(title="[bold]Subdomains[/]", title_justify="left",
                  border_style="grey30")
    table.add_column("Subdomain", style=ACCENT, overflow="fold")
    table.add_column("Source", width=12)
    table.add_column("Addresses", overflow="fold")
    for s in result.subdomains:
        table.add_row(s.name, ",".join(s.sources), ", ".join(s.addresses) or "-")
    if result.subdomains:
        console.print(table)
    else:
        console.print("[dim]No subdomains resolved.[/]")
    if result.sources:
        src = "  ".join(f"{k}:{v}" for k, v in result.sources.items())
        console.print(f"[dim]sources:[/] {src}")


def print_terminal(result: ReconResult, console: Console) -> None:
    console.print(f"\n[bold {ACCENT}]── {result.target} ──[/]")
    render_dns(result, console)
    console.print()
    render_whois(result, console)
    console.print()
    render_subdomains(result, console)
    console.print(f"\n[{ACCENT}]{len(result.subdomains)} subdomain(s)[/], "
                  f"{sum(len(v) for v in result.dns.values())} DNS record(s), "
                  f"{result.duration:.1f}s")


# --------------------------------------------------------------------------- #
# Serialisation
# --------------------------------------------------------------------------- #
def to_json(result: ReconResult) -> str:
    return json.dumps({
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": result.target,
        "resolvers": list(result.resolvers),
        "duration_seconds": round(result.duration, 2),
        "dns": result.dns,
        "dns_errors": result.dns_errors,
        "whois": result.whois,
        "subdomains": [
            {"name": s.name, "sources": s.sources, "addresses": s.addresses}
            for s in result.subdomains
        ],
        "sources": result.sources,
    }, indent=2)


def to_csv(result: ReconResult) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["subdomain", "sources", "addresses"])
    for s in result.subdomains:
        w.writerow([s.name, "|".join(s.sources), "|".join(s.addresses)])
    return out.getvalue()


def _dns_rows_html(result: ReconResult) -> str:
    rows = []
    for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"):
        for value in result.dns.get(rtype, []):
            rows.append(f"<tr><td class='pl'>{rtype}</td>"
                        f"<td>{html.escape(value)}</td></tr>")
    return "".join(rows) or "<tr><td colspan='2' class='mut'>No records.</td></tr>"


def _whois_rows_html(result: ReconResult) -> str:
    w = result.whois
    rows = []
    for key, label in _WHOIS_FIELDS:
        if w.get(key):
            rows.append(f"<tr><td class='pl'>{label}</td>"
                        f"<td>{html.escape(str(w[key]))}</td></tr>")
    for ns in (w.get("name_servers") or []):
        rows.append(f"<tr><td class='pl'>Name server</td><td>{html.escape(str(ns))}</td></tr>")
    for st in (w.get("status") or [])[:8]:
        rows.append(f"<tr><td class='pl'>Status</td><td>{html.escape(str(st))}</td></tr>")
    return "".join(rows) or "<tr><td colspan='2' class='mut'>No WHOIS fields.</td></tr>"


def _sub_rows_html(result: ReconResult) -> str:
    rows = []
    for s in result.subdomains:
        rows.append(
            f"<tr><td class='pl'>{html.escape(s.name)}</td>"
            f"<td class='mut'>{html.escape(','.join(s.sources))}</td>"
            f"<td>{html.escape(', '.join(s.addresses) or '-')}</td></tr>")
    return "".join(rows) or "<tr><td colspan='3' class='mut'>No subdomains resolved.</td></tr>"


def to_html(result: ReconResult) -> str:
    gen = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ReconHawk report</title><style>
:root{{color-scheme:dark}}*{{box-sizing:border-box}}
body{{margin:0;font-family:system-ui,sans-serif;background:#0f1115;color:#e6e6e6}}
header{{padding:2rem;background:#161a22;border-bottom:2px solid {ACCENT}}}
h1{{margin:0 0 .3rem;font-size:1.5rem}}h1 span{{color:{ACCENT}}}
h2{{margin:2rem 0 .6rem;font-size:1.1rem;color:{ACCENT}}}
.by{{color:{ACCENT};font-size:.85rem}}.by a{{color:#c084fc;text-decoration:none}}
.meta{{color:#9aa4b2;font-size:.9rem;margin-top:.4rem}}
.tgt{{color:#c084fc;font-size:.95rem;margin-top:.2rem;word-break:break-all}}
.wrap{{max-width:1040px;margin:0 auto;padding:1.5rem 2rem}}
table{{width:100%;border-collapse:collapse;font-size:.88rem;
background:#161a22;border:1px solid #262c38;border-radius:12px;overflow:hidden}}
td,th{{text-align:left;padding:.45rem .7rem;border-bottom:1px solid #262c38;
word-break:break-all}}
th{{color:#9aa4b2}}.pl{{color:{ACCENT};font-weight:600;white-space:nowrap}}
.mut{{color:#9aa4b2}}
footer{{text-align:center;color:#6b7280;padding:2rem;font-size:.8rem}}
</style></head><body><header><div class="wrap" style="padding:0">
<h1>Recon<span>Hawk</span> report</h1>
<p class="by">by 0xKroveth · <a href="https://github.com/0xKroveth">github.com/0xKroveth</a></p>
<div class="tgt">{html.escape(result.target)}</div>
<div class="meta">{gen} · {len(result.subdomains)} subdomains ·
{sum(len(v) for v in result.dns.values())} DNS records · {result.duration:.1f}s</div>
</div></header><div class="wrap">
<h2>DNS records</h2>
<table><thead><tr><th>Type</th><th>Value</th></tr></thead>
<tbody>{_dns_rows_html(result)}</tbody></table>
<h2>WHOIS</h2>
<table><thead><tr><th>Field</th><th>Value</th></tr></thead>
<tbody>{_whois_rows_html(result)}</tbody></table>
<h2>Subdomains</h2>
<table><thead><tr><th>Subdomain</th><th>Source</th><th>Addresses</th></tr></thead>
<tbody>{_sub_rows_html(result)}</tbody></table>
</div>
<footer>Generated by ReconHawk · For authorized reconnaissance only.</footer>
</body></html>"""


def write_reports(result: ReconResult, out_dir: str = "reconhawk-report") -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    files = {
        out / "report.json": to_json(result),
        out / "report.csv": to_csv(result),
        out / "report.html": to_html(result),
    }
    for path, content in files.items():
        path.write_text(content, encoding="utf-8")
    return list(files)
