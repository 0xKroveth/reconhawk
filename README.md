# ReconHawk — by 0xKroveth

An interactive **OSINT & DNS reconnaissance** tool written in Python: point it at
a domain and it profiles it from a menu — resolving DNS records, pulling the
WHOIS record, and enumerating subdomains from certificate transparency
(**crt.sh**) *and* an active DNS brute-force — then writes a clean report. The
footprint phase of an **authorized** assessment, with a hand-rolled, dependency-free
asyncio DNS resolver and WHOIS client under the hood.

Part of the Hawk toolkit alongside
[NetHawk](https://github.com/0xKroveth/nethawk) (network recon),
[VulnHawk](https://github.com/0xKroveth/vulnhawk) (web scanning),
[FuzzHawk](https://github.com/0xKroveth/fuzzhawk) (content discovery),
[HoneyHawk](https://github.com/0xKroveth/honeyhawk) (honeypot), and
[LogHawk](https://github.com/0xKroveth/loghawk) (log analysis / mini-SIEM). Built
as a portfolio project: a from-scratch DNS wire-format codec over asyncio UDP/TCP,
a WHOIS referral client, a tiny HTTPS client, source-merged subdomain enumeration,
and multi-format reporting.

> **Legal.** ReconHawk gathers DNS, WHOIS and certificate-transparency data about
> the domain you give it and resolves candidate subdomains against public
> resolvers. Profiling domains you do not own or lack permission to assess may be
> inappropriate or illegal. It refuses to run until you confirm authorization.

## Features

- **Interactive menu** — one target, then pick DNS, WHOIS, subdomains, a full
  run, or write reports — results accumulate into a single report.
- **Hand-rolled DNS resolver** — speaks the DNS wire format (RFC 1035) directly
  over asyncio UDP, follows name-compression pointers, and falls back to TCP on
  truncation. Resolves **A, AAAA, CNAME, MX, NS, TXT and SOA** against public
  resolvers (Cloudflare / Google / Quad9) — no `dnspython`.
- **WHOIS client** — connects to port 43, starts at IANA and follows the
  `refer:` chain to the registry *and* the registrar's own WHOIS server, then
  parses registrar, dates, name servers and status out of the free-form text.
- **Subdomain enumeration** — passive discovery via **crt.sh** certificate
  transparency (with retries for its flaky 502s) merged with an active
  **DNS brute-force** of a built-in wordlist; every candidate is resolved and
  only live names are kept, tagged with the source(s) that found it.
- **Live output** — resolved subdomains stream in as they are found.
- **No heavy deps** — the DNS, WHOIS and HTTPS clients are all built on raw
  asyncio sockets; `rich` is the only third-party dependency.
- **Reports** — terminal tables plus `report.json`, `report.csv`, and a purple
  `report.html` covering DNS records, the WHOIS summary and the subdomain table.

## Install

```bash
git clone https://github.com/0xKroveth/reconhawk.git
cd reconhawk
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

## Usage

It's **interactive** — run it, give it a domain, then work the menu:

```bash
reconhawk
```

```
Target domain (e.g. example.com): github.com
Confirm you are authorized to profile github.com. Type 'yes': yes

  Choose an action:
    1  DNS records      (A, AAAA, CNAME, MX, NS, TXT, SOA)
    2  WHOIS            (registrar, dates, name servers)
    3  Subdomains       (crt.sh + DNS brute-force)
    4  Full recon       (everything above)
    5  Write reports    (json / csv / html)
    6  Quit
  reconhawk> 4
```

Reports land in `./reconhawk-report/`.

### Flags (automation)

| Flag | Purpose |
|------|---------|
| `--domain D` | Target domain (skips the prompt) |
| `--dns` | Run DNS enumeration |
| `--whois` | Run WHOIS lookup |
| `--subdomains` | Run subdomain enumeration |
| `--all` | Run everything |
| `--no-crtsh` | Skip crt.sh; use DNS brute-force only |
| `--resolvers A,B` | DNS resolvers to use (default `1.1.1.1,8.8.8.8,9.9.9.9`) |
| `--timeout S` | Per-query timeout (default 3s) |
| `--concurrency N` | Max simultaneous subdomain resolutions (default 50) |
| `--i-am-authorized` | Skip the authorization prompt |
| `--out DIR` | Report output directory |

Passing any of `--dns` / `--whois` / `--subdomains` / `--all` runs
non-interactively and writes the report automatically.

```bash
# Full recon, non-interactive, custom resolver
reconhawk --domain github.com --all --resolvers 1.1.1.1 --i-am-authorized

# Subdomains from DNS brute-force only (no crt.sh), to a chosen folder
reconhawk --domain example.com --subdomains --no-crtsh \
          --out ./example-recon --i-am-authorized
```

## Architecture

```
reconhawk/
├── dns.py       dependency-free asyncio DNS resolver (wire codec, UDP + TCP fallback)
├── whois.py     asyncio WHOIS client (port 43, IANA -> registry -> registrar referral)
├── client.py    minimal asyncio HTTPS client for crt.sh (chunked + gzip handling)
├── recon.py     data model + DNS / WHOIS / subdomain gatherers (crt.sh + brute-force)
├── report.py    terminal + JSON + CSV + HTML reporting
└── cli.py       interactive menu, authorization gate, automation flags
```

## Development

```bash
pip install -e ".[dev]"
pytest        # DNS wire codec, WHOIS parser, chunked/gzip, subdomain merge, reports
```

The test suite is fully offline — the DNS, WHOIS and HTTP layers are exercised
against hand-crafted packets and stubbed network calls.

## License

MIT — see [LICENSE](LICENSE).
