"""Interactive entry point for ReconHawk.

Run `reconhawk`: it asks for the target domain, confirms you are authorized to
profile it, then drops you into a menu — DNS records, WHOIS, subdomain
enumeration, or a full run — accumulating everything into one report you can
write to disk. Flags can pre-pick actions and pre-answer prompts for automation.
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from rich.console import Console

from . import __version__
from . import dns as dnsmod
from . import recon as reconmod
from .recon import ReconResult, Subdomain
from .report import (print_terminal, render_dns, render_subdomains,
                     render_whois, write_reports)

console = Console()
ACCENT = "#a855f7"
BANNER = r"""
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⠴⠒⠋⠉⠉⠉⠉⠉⠙⠒⠦⣄⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⡠⠊⠁⠀⠀⠀⣀⣀⣠⠤⠤⠤⠤⠤⣄⠙⢦⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣸⡥⠴⠒⠊⠉⠉⠀⠀⠀⠀⠀⠀⠀⠀⠈⢧⠀⢳⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢠⡟⠀⡀⠀⠀⠀⠀⠀⠀⢀⣠⣶⣿⣷⣤⣀⠈⡆⠘⡆⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢷⣸⣿⣿⣶⣤⡀⠀⣴⣿⡟⢉⠀⠀⠀⠉⠀⢸⡀⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⠁⠀⢀⣩⡛⢿⠉⡍⠛⣷⣾⣿⣷⢤⠴⠷⢄⣇⣿⣄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⡧⢰⣿⣿⣿⠇⠀⣷⠀⠉⠉⠉⠉⠀⠀⠀⠸⢿⠥⢿⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⡇⠀⠀⠀⠀⠀⠀⣿⡇⠀⠀⠀⠀⠀⠀⢀⠀⢹⣦⡼⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢧⠀⠀⢀⡀⢠⡀⢛⣁⣬⠆⠉⠉⣱⡿⡍⠀⢸⠛⠃⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⣇⢺⣧⣀⣈⣿⣿⣿⣷⣤⣴⣶⡿⣻⠁⠀⣼⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠸⡎⢿⠛⠛⠛⣿⣾⣏⣩⠍⠀⡸⠃⠀⣰⡧⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠘⢮⡳⡌⠉⠻⣿⡿⠀⠀⠼⠁⢠⠞⡟⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣿⢄⠀⠀⣿⣿⠀⠀⢀⡜⠁⠚⠀⣇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⡞⠈⠻⣗⠦⠽⠿⠤⠞⠁⠀⠀⠀⠀⣿⢷⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣤⠞⠁⣇⠀⠀⠈⠳⢄⡀⠀⠀⠀⠀⠀⠀⢀⡟⢸⣦⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⢀⣀⡠⠤⠖⠒⠋⠉⡇⠀⠀⢹⡀⠀⠀⠀⠀⠙⠲⢤⡀⠀⢀⡴⠋⠀⢀⡇⠉⠲⣄⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⣠⠤⠒⠋⠉⠀⠀⠀⠀⠀⠀⢰⣧⠀⠀⠈⣧⠀⠀⠀⠀⠀⠀⠀⡹⠓⠋⠲⡄⠀⠈⣧⠀⠀⠸⡍⠙⠲⠤⣄⣀⠀⠀⠀⠀⠀
⡞⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠘⡿⠀⠀⠀⢻⡳⣄⠀⠀⠀⣠⠞⠀⠀⠀⠀⠘⣆⠀⣾⡄⠀⠀⠹⡄⠀⠀⠀⠈⠉⠒⢤⡀⠀
⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠠⡇⠀⠀⠀⠈⣇⠈⢣⡀⣰⢳⡀⠀⠀⠀⢀⡞⠉⠶⠁⢧⠀⠀⠀⢱⡀⠀⠀⠀⠀⠀⠀⢧⠀
⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣇⠀⠀⠀⠀⢸⡀⠀⠙⠇⠀⢹⠒⠒⠒⢯⠀⠀⠀⠀⢸⡀⠀⠀⢀⡇⠀⠀⠀⠀⠀⠀⠘⣆
⠇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠉⠂⠀⠀⠸⠇⠀⠀⠀⠀⠟⠀⠀⠀⠈⠧⠀⠀⠀⠘⠇⠀⠀⠉⠀⠀⠀⠀⠀⠀⠀⠀⠻
⠀⠀⠀⠁⠁⠀⠁⠀⠀⠀⠀⠈⠀⠀⠀⠈⠉⠉⠋⠉⠉⠉⠉⠁⠉⠉⠀⠉⠈⠁⠉⠉⠛⠛⠋⠉⠉⠉⠉⠉⠉⠉⠉⠀⠈⠀⠀
"""

AUTH_NOTICE = ("ReconHawk gathers DNS, WHOIS and certificate-transparency data "
               "about the domain you specify and resolves candidate subdomains. "
               "Only profile domains you own or are authorized to assess.")

MENU = f"""[{ACCENT}]  Choose an action:[/]
    [bold]1[/]  DNS records      (A, AAAA, CNAME, MX, NS, TXT, SOA)
    [bold]2[/]  WHOIS            (registrar, dates, name servers)
    [bold]3[/]  Subdomains       (crt.sh + DNS brute-force)
    [bold]4[/]  Full recon       (everything above)
    [bold]5[/]  Write reports    (json / csv / html)
    [bold]6[/]  Quit"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="reconhawk",
        description="Interactive OSINT & DNS reconnaissance tool.")
    p.add_argument("--domain", help="Target domain (skips the prompt).")
    p.add_argument("--dns", action="store_true", help="Run DNS enumeration.")
    p.add_argument("--whois", action="store_true", help="Run WHOIS lookup.")
    p.add_argument("--subdomains", action="store_true", help="Run subdomain enumeration.")
    p.add_argument("--all", action="store_true", help="Run everything (default for flags).")
    p.add_argument("--no-crtsh", action="store_true",
                   help="Skip crt.sh; use DNS brute-force only for subdomains.")
    p.add_argument("--resolvers", help="Comma list of DNS resolvers "
                   f"(default: {','.join(dnsmod.DEFAULT_RESOLVERS)}).")
    p.add_argument("--timeout", type=float, default=3.0, help="Per-query timeout (s).")
    p.add_argument("--concurrency", type=int, default=50,
                   help="Max simultaneous subdomain resolutions.")
    p.add_argument("--i-am-authorized", action="store_true",
                   help="Skip the authorization prompt (automation).")
    p.add_argument("--out", default="reconhawk-report", help="Report output directory.")
    p.add_argument("--version", action="version", version=f"ReconHawk {__version__}")
    return p


def _resolvers(args: argparse.Namespace) -> tuple[str, ...]:
    if args.resolvers:
        servers = tuple(s.strip() for s in args.resolvers.split(",") if s.strip())
        if servers:
            return servers
    return dnsmod.DEFAULT_RESOLVERS


def ask_domain(default: str | None) -> str:
    if default:
        return default
    return console.input(f"[{ACCENT}]Target domain[/] (e.g. example.com): ").strip()


def ask_authorized(domain: str, assumed: bool) -> bool:
    if assumed:
        console.print("[dim]Authorization asserted via --i-am-authorized.[/]")
        return True
    console.print(f"[yellow]{AUTH_NOTICE}[/]")
    ans = console.input(f"Confirm you are authorized to profile [bold]{domain}[/]. "
                        "Type 'yes': ").strip().lower()
    return ans in ("yes", "y")


# --------------------------------------------------------------------------- #
# Action runners (each mutates the shared result)
# --------------------------------------------------------------------------- #
def run_dns(result: ReconResult, args: argparse.Namespace) -> None:
    with console.status(f"[{ACCENT}]Resolving DNS records...[/]"):
        result.dns, result.dns_errors = asyncio.run(reconmod.gather_dns(
            result.target, resolvers=result.resolvers, timeout=args.timeout))
    console.print()
    render_dns(result, console)


def run_whois(result: ReconResult, args: argparse.Namespace) -> None:
    with console.status(f"[{ACCENT}]Querying WHOIS...[/]"):
        result.whois, result.whois_raw = asyncio.run(reconmod.gather_whois(
            result.target, timeout=max(args.timeout * 2, 8.0)))
    console.print()
    render_whois(result, console)


def run_subdomains(result: ReconResult, args: argparse.Namespace) -> None:
    use_crtsh = not args.no_crtsh
    label = "crt.sh + brute-force" if use_crtsh else "brute-force"
    console.print(f"\n[{ACCENT}]  enumerating subdomains ({label})...[/]\n")

    def on_found(sub: Subdomain) -> None:
        addrs = ", ".join(sub.addresses) or "-"
        console.print(f"  [green]+[/] [{ACCENT}]{sub.name}[/] "
                      f"[dim]{','.join(sub.sources)}[/]  {addrs}")

    with console.status(f"[{ACCENT}]Resolving candidates...[/]"):
        result.subdomains, result.sources = asyncio.run(reconmod.gather_subdomains(
            result.target, resolvers=result.resolvers, timeout=args.timeout,
            concurrency=args.concurrency, use_crtsh=use_crtsh, on_found=on_found))
    console.print()
    render_subdomains(result, console)


def run_full(result: ReconResult, args: argparse.Namespace) -> None:
    run_dns(result, args)
    run_whois(result, args)
    run_subdomains(result, args)


def do_write(result: ReconResult, out_dir: str) -> None:
    for path in write_reports(result, out_dir):
        console.print(f"[dim]Report written: {path}[/]")


# --------------------------------------------------------------------------- #
# Menu loop
# --------------------------------------------------------------------------- #
def menu_loop(result: ReconResult, args: argparse.Namespace) -> int:
    wrote = False
    while True:
        console.print()
        console.print(MENU)
        try:
            choice = console.input(f"[{ACCENT}]  reconhawk>[/] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]Aborted.[/]")
            break
        if choice in ("1", "dns"):
            run_dns(result, args)
        elif choice in ("2", "whois"):
            run_whois(result, args)
        elif choice in ("3", "sub", "subdomains"):
            run_subdomains(result, args)
        elif choice in ("4", "all", "full"):
            run_full(result, args)
        elif choice in ("5", "write", "report"):
            do_write(result, args.out)
            wrote = True
        elif choice in ("6", "q", "quit", "exit"):
            break
        else:
            console.print("[yellow]  Unknown choice.[/]")

    if not wrote and (result.dns or result.whois or result.subdomains):
        try:
            ans = console.input("Write reports before quitting? [dim](y/N)[/] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            ans = ""
        if ans in ("y", "yes"):
            do_write(result, args.out)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    console.print(f"[bold {ACCENT}]{BANNER}[/]")
    console.print(f"[{ACCENT}]  ReconHawk · OSINT & DNS reconnaissance · by 0xKroveth[/]")
    console.print("[dim]  https://github.com/0xKroveth[/]\n")

    try:
        domain = ask_domain(args.domain)
        if not domain:
            console.print("[red]No target domain provided. Aborting.[/]")
            return 2
        domain = domain.lower().strip().rstrip(".")
        if "://" in domain:
            domain = domain.split("://", 1)[1]
        domain = domain.split("/", 1)[0]

        if not ask_authorized(domain, args.i_am_authorized):
            console.print("[red]Authorization not confirmed. Aborting.[/]")
            return 1
    except (EOFError, KeyboardInterrupt):
        console.print("\n[dim]Aborted.[/]")
        return 1

    result = ReconResult(target=domain, resolvers=_resolvers(args))

    # Non-interactive: specific actions requested via flags.
    selected = args.dns or args.whois or args.subdomains or args.all
    if selected:
        try:
            if args.all or (args.dns and args.whois and args.subdomains):
                run_full(result, args)
            else:
                if args.dns:
                    run_dns(result, args)
                if args.whois:
                    run_whois(result, args)
                if args.subdomains:
                    run_subdomains(result, args)
        except KeyboardInterrupt:
            console.print("\n[dim]Interrupted.[/]")
        console.print()
        print_terminal(result, console)
        do_write(result, args.out)
        return 0

    return menu_loop(result, args)


if __name__ == "__main__":
    sys.exit(main())
