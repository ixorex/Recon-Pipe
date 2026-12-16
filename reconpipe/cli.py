"""ReconPipe command-line interface. Run `reconpipe` with no arguments for the interactive shell."""

from __future__ import annotations

import sys
from pathlib import Path

import typer
from rich.console import Console

from reconpipe import __version__
from reconpipe.config import EXAMPLE_CONFIG
from reconpipe.log import setup_logging
from reconpipe.phases import PHASE_NAMES
from reconpipe.runner import ScanOptions, authorize, build_config, execute, parse_phases

app = typer.Typer(add_completion=False, invoke_without_command=True, rich_markup_mode="rich",
                  help="[bold]ReconPipe[/] - async, phase-based recon pipeline. Run with no arguments for "
                       "the interactive shell. [red]Only scan targets you are authorized to test.[/]")
console = Console()

# Typer options shared by `scan` and `blast` (module-level singletons, see ruff B008)
O_DOMAIN = typer.Option(..., "-d", "--domain", help="Target: example.com, a URL, or a lab host like localhost:3000")
O_OUTPUT = typer.Option(Path("./results"), "-o", "--output", help="Output directory")
O_THREADS = typer.Option(None, "-t", "--threads", help="Concurrent network tasks (default 50)")
O_RATE = typer.Option(None, "--rate-limit", help="Max requests/sec, 0 = unlimited (default 100)")
O_TIMEOUT = typer.Option(None, "--timeout", help="Per-request timeout (s)")
O_RESUME = typer.Option(False, "--resume", help="Skip phases already completed in the output dir")
O_CONFIG = typer.Option(None, "-c", "--config", help="YAML config file")
O_PROXY = typer.Option(None, "--proxy", help="HTTP proxy, e.g. http://127.0.0.1:8080")
O_NOBRUTE = typer.Option(False, "--no-bruteforce", help="Skip DNS brute-force")
O_SUBWL = typer.Option(None, "--sub-wordlist", help="Custom subdomain wordlist")
O_CONTWL = typer.Option(None, "--content-wordlist", help="Custom path wordlist")
O_TOPPORTS = typer.Option(None, "--top-ports", help="Number of top ports to scan (max 100)")
O_DEFCREDS = typer.Option(False, "--default-creds",
                          help="Try default creds on Basic-auth admin panels (intrusive, asks for authorization)")
O_YES = typer.Option(False, "-y", "--yes", help="Skip the authorization prompt for intrusive checks (scripts/CI)")
O_EXCLUDE = typer.Option(None, "--exclude", help="Regex of hosts to exclude (repeatable)")
O_NOCVE = typer.Option(False, "--no-cve", help="Skip CVE lookups (no queries to OSV/NVD/CISA; fully offline)")
O_PRIVATE = typer.Option(False, "--allow-private",
                         help="Also test hosts of a public target that resolve to private/loopback IPs")
O_VERBOSE = typer.Option(0, "-v", "--verbose", count=True, help="-v info, -vv debug, -vvv trace")
O_LOGFILE = typer.Option(None, "--log-file", help="Also write logs to this file")
A_RESULTS = typer.Argument(..., exists=True, file_okay=False, help="e.g. ./results/example.com/")
A_CFGPATH = typer.Argument(Path("reconpipe.yaml"))


def version_cb(v: bool) -> None:
    if v:
        console.print(f"ReconPipe {__version__}")
        raise typer.Exit()


@app.callback()
def main(ctx: typer.Context,
         version: bool | None = typer.Option(None, "--version", callback=version_cb, is_eager=True)) -> None:
    """ReconPipe CLI. With no command, starts the interactive shell."""
    if ctx.invoked_subcommand is None:
        from reconpipe.shell import run_shell
        run_shell()


def _run(domain_in: str, opts: ScanOptions, phases: list[str], resume: bool, yes: bool, blast: bool) -> None:
    try:
        domain, cfg = build_config(domain_in, opts)
    except (ValueError, FileNotFoundError) as e:
        console.print(f"[red]Error:[/] {e}")
        raise typer.Exit(2) from e
    if not authorize(domain, cfg, console, yes=yes):
        raise typer.Exit(1)
    from reconpipe.pipeline import print_findings_summary

    try:
        root = execute(domain, cfg, opts, phases, console, resume=resume, blast=blast)
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted. Completed phases are saved; rerun with --resume.[/]")
        raise typer.Exit(130) from None
    print_findings_summary(root, console)
    console.print(f"\nResults: [bold]{root}[/]")


@app.command()
def scan(
    domain: str = O_DOMAIN, output: Path = O_OUTPUT, threads: int | None = O_THREADS,
    rate_limit: float | None = O_RATE, timeout: float | None = O_TIMEOUT,
    phases: str | None = typer.Option(None, "-p", "--phases",
                                      help=f"Comma list or 'all': {','.join(PHASE_NAMES)}"),
    resume: bool = O_RESUME, config: Path | None = O_CONFIG, proxy: str | None = O_PROXY,
    no_bruteforce: bool = O_NOBRUTE, sub_wordlist: Path | None = O_SUBWL, content_wordlist: Path | None = O_CONTWL,
    top_ports: int | None = O_TOPPORTS, default_creds: bool = O_DEFCREDS,
    active: bool = typer.Option(False, "--active",
                                help="Send attack payloads (SQLi, XSS, traversal, JWT, login bypass). "
                                     "ONLY on targets you own or are authorized to test"),
    yes: bool = O_YES, exclude: list[str] | None = O_EXCLUDE, no_cve: bool = O_NOCVE,
    allow_private: bool = O_PRIVATE, verbose: int = O_VERBOSE, log_file: Path | None = O_LOGFILE,
) -> None:
    """Run the recon pipeline against a target."""
    setup_logging(verbose, str(log_file) if log_file else None)
    try:
        selected = parse_phases(phases)
    except ValueError as e:
        raise typer.BadParameter(str(e)) from e
    opts = ScanOptions(output=output, threads=threads, rate_limit=rate_limit, timeout=timeout, proxy=proxy,
                       config=config, no_bruteforce=no_bruteforce, sub_wordlist=sub_wordlist,
                       content_wordlist=content_wordlist, top_ports=top_ports, default_creds=default_creds,
                       active=active, no_cve=no_cve, allow_private=allow_private, exclude=exclude or [])
    _run(domain, opts, selected, resume, yes, blast=False)


@app.command()
def blast(
    domain: str = O_DOMAIN, output: Path = O_OUTPUT, threads: int | None = O_THREADS,
    rate_limit: float | None = O_RATE, timeout: float | None = O_TIMEOUT, resume: bool = O_RESUME,
    config: Path | None = O_CONFIG, proxy: str | None = O_PROXY,
    passive: bool = typer.Option(False, "--passive", help="Full blast without active attack payloads"),
    default_creds: bool = O_DEFCREDS, yes: bool = O_YES, exclude: list[str] | None = O_EXCLUDE,
    no_cve: bool = O_NOCVE, allow_private: bool = O_PRIVATE,
    max_depth: int | None = typer.Option(None, "--max-depth", help="Recursion rounds (default 3)"),
    max_hosts: int | None = typer.Option(None, "--max-hosts",
                                         help="Max new hosts followed across rounds (default 100)"),
    verbose: int = O_VERBOSE, log_file: Path | None = O_LOGFILE,
) -> None:
    """FULL BLAST: every phase incl. active tests, deep content/JS crawling, then recursively follow
    every new host and web port found until a dead end (bounded by --max-depth / --max-hosts)."""
    setup_logging(verbose, str(log_file) if log_file else None)
    opts = ScanOptions(output=output, threads=threads, rate_limit=rate_limit, timeout=timeout, proxy=proxy,
                       config=config, default_creds=default_creds, active=not passive, no_cve=no_cve,
                       allow_private=allow_private, exclude=exclude or [],
                       extra={"blast": {"max_depth": max_depth, "max_new_hosts": max_hosts}})
    _run(domain, opts, list(PHASE_NAMES), resume, yes, blast=True)


@app.command()
def shell() -> None:
    """Interactive shell: set a target once, then type simple commands (scan, blast, deps, cves...)."""
    from reconpipe.shell import run_shell
    run_shell()


@app.command()
def report(results_dir: Path = A_RESULTS, verbose: int = O_VERBOSE) -> None:
    """(Re)generate JSON, HTML and Markdown reports from saved phase data."""
    setup_logging(verbose)
    from reconpipe.pipeline import print_findings_summary
    from reconpipe.report.generator import generate

    paths = generate(results_dir)
    print_findings_summary(results_dir, console)
    for k, p in paths.items():
        console.print(f"[green]✓[/] {k}: {p}")


@app.command("init-config")
def init_config(path: Path = A_CFGPATH) -> None:
    """Write an example YAML config file (owner-only permissions: it holds API keys)."""
    if path.exists():
        console.print(f"[red]{path} already exists[/]")
        raise typer.Exit(1)
    from reconpipe.state import write_private
    write_private(path, EXAMPLE_CONFIG)
    console.print(f"[green]Wrote {path}[/]")


@app.command()
def phases() -> None:
    """List pipeline phases."""
    from reconpipe.phases import PHASES
    for i, P in enumerate(PHASES, 1):
        note = " [red](opt-in: --active)[/]" if P.name == "active" else ""
        console.print(f"{i}. [bold]{P.name}[/] - {P.title}{note}")
    console.print(f"{len(PHASES) + 1}. [bold]report[/] - Report Generation (with MITRE ATT&CK plan)")


if __name__ == "__main__":  # pragma: no cover
    sys.exit(app())
