"""ReconPipe command-line interface."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import typer
from rich.console import Console

from reconpipe import __version__
from reconpipe.config import EXAMPLE_CONFIG, load_config
from reconpipe.log import setup_logging
from reconpipe.phases import PHASE_NAMES
from reconpipe.utils import normalize_domain, split_target

app = typer.Typer(add_completion=False, no_args_is_help=True, rich_markup_mode="rich",
                  help="[bold]ReconPipe[/] - async, phase-based recon pipeline. "
                       "[red]Only scan targets you are authorized to test.[/]")
console = Console()

ALIASES = {"subdomains": "subdomain", "sub": "subdomain", "resolve": "dns", "http": "probe",
           "tech": "fingerprint", "fp": "fingerprint", "port": "ports", "portscan": "ports",
           "dirs": "content", "content-discovery": "content", "javascript": "js", "endpoints": "js",
           "vuln": "vulns", "vulnerabilities": "vulns", "reports": "report", "attack": "active",
           "exploit": "active"}


def parse_phases(value: str | None) -> list[str]:
    if not value or value == "all":
        return list(PHASE_NAMES)
    out = []
    for p in value.split(","):
        p = ALIASES.get(p.strip().lower(), p.strip().lower())
        if p not in PHASE_NAMES:
            raise typer.BadParameter(f"Unknown phase '{p}'. Valid: {', '.join(PHASE_NAMES)}")
        out.append(p)
    return out


def version_cb(v: bool) -> None:
    if v:
        console.print(f"ReconPipe {__version__}")
        raise typer.Exit()


@app.callback()
def main(version: bool | None = typer.Option(None, "--version", callback=version_cb, is_eager=True)) -> None:
    """ReconPipe CLI."""


@app.command()
def scan(
    domain: str = typer.Option(..., "-d", "--domain", help="Target domain, e.g. example.com, or a lab host like localhost:3000"),
    output: Path = typer.Option(Path("./results"), "-o", "--output", help="Output directory"),
    threads: int | None = typer.Option(None, "-t", "--threads", help="Concurrent network tasks (default 50)"),
    rate_limit: float | None = typer.Option(None, "--rate-limit", help="Max requests/sec, 0 = unlimited"),
    timeout: float | None = typer.Option(None, "--timeout", help="Per-request timeout (s)"),
    phases: str | None = typer.Option(None, "-p", "--phases",
                                         help=f"Comma list or 'all': {','.join(PHASE_NAMES)}"),
    resume: bool = typer.Option(False, "--resume", help="Skip phases already completed in the output dir"),
    config: Path | None = typer.Option(None, "-c", "--config", help="YAML config file"),
    proxy: str | None = typer.Option(None, "--proxy", help="HTTP proxy, e.g. http://127.0.0.1:8080"),
    no_bruteforce: bool = typer.Option(False, "--no-bruteforce", help="Skip DNS brute-force"),
    sub_wordlist: Path | None = typer.Option(None, "--sub-wordlist", help="Custom subdomain wordlist"),
    content_wordlist: Path | None = typer.Option(None, "--content-wordlist", help="Custom path wordlist"),
    top_ports: int | None = typer.Option(None, "--top-ports", help="Number of top ports to scan (max 100)"),
    default_creds: bool = typer.Option(False, "--default-creds",
                                       help="Try default creds on Basic-auth admin panels (active, opt-in)"),
    active: bool = typer.Option(False, "--active",
                                help="Send attack payloads (SQLi, XSS, traversal, JWT, login bypass). "
                                     "ONLY on targets you own or are authorized to test"),
    yes: bool = typer.Option(False, "-y", "--yes", help="Skip the --active authorization prompt"),
    exclude: list[str] | None = typer.Option(None, "--exclude", help="Regex of hosts to exclude (repeatable)"),
    verbose: int = typer.Option(0, "-v", "--verbose", count=True, help="-v info, -vv debug, -vvv trace"),
    log_file: Path | None = typer.Option(None, "--log-file", help="Also write logs to this file"),
) -> None:
    """Run the recon pipeline against a domain."""
    setup_logging(verbose, str(log_file) if log_file else None)
    try:
        _, target_port = split_target(domain)
        domain = normalize_domain(domain)
    except ValueError as e:
        raise typer.BadParameter(str(e)) from e
    overrides: dict = {"threads": threads, "rate_limit": rate_limit, "timeout": timeout, "proxy": proxy,
                       "subdomain": {"wordlist": str(sub_wordlist) if sub_wordlist else None},
                       "content": {"wordlist": str(content_wordlist) if content_wordlist else None},
                       "ports": {"top": top_ports}, "scope": {"exclude": exclude or None}}
    if no_bruteforce:
        overrides["subdomain"]["bruteforce"] = False
    if default_creds:
        overrides["vulns"] = {"default_creds": True}
    if active:
        console.print(f"[bold red]--active sends attack payloads to {domain}.[/] Only continue if you own it "
                      "or have written permission to test it.")
        if not yes and not typer.confirm("Are you authorized to actively test this target?", default=False):
            raise typer.Exit(1)
        overrides["active"] = {"enabled": True}
    try:
        cfg = load_config(config, overrides)
    except (FileNotFoundError, ValueError) as e:
        console.print(f"[red]Config error:[/] {e}")
        raise typer.Exit(2) from e
    if target_port:
        # e.g. -d localhost:3000 - probe that port first, then the configured web ports
        probe = cfg.data.setdefault("probe", {})
        probe["ports"] = [target_port] + [p for p in probe.get("ports", []) if p != target_port]
    selected = parse_phases(phases)
    console.print(f"[bold cyan]ReconPipe {__version__}[/] target=[bold]{domain}[/] phases={','.join(selected)} "
                  f"threads={cfg['threads']} rate={cfg['rate_limit']}/s")
    from reconpipe.pipeline import print_findings_summary, run_pipeline

    try:
        root = asyncio.run(run_pipeline(domain, cfg, output, selected, resume, console))
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted. Completed phases are saved; rerun with --resume.[/]")
        raise typer.Exit(130) from None
    print_findings_summary(root, console)
    console.print(f"\nResults: [bold]{root}[/]")


@app.command()
def report(results_dir: Path = typer.Argument(..., exists=True, file_okay=False, help="e.g. ./results/example.com/"),
           verbose: int = typer.Option(0, "-v", "--verbose", count=True)) -> None:
    """(Re)generate JSON, HTML and Markdown reports from saved phase data."""
    setup_logging(verbose)
    from reconpipe.pipeline import print_findings_summary
    from reconpipe.report.generator import generate

    paths = generate(results_dir)
    print_findings_summary(results_dir, console)
    for k, p in paths.items():
        console.print(f"[green]✓[/] {k}: {p}")


@app.command("init-config")
def init_config(path: Path = typer.Argument(Path("reconpipe.yaml"))) -> None:
    """Write an example YAML config file."""
    if path.exists():
        console.print(f"[red]{path} already exists[/]")
        raise typer.Exit(1)
    path.write_text(EXAMPLE_CONFIG, encoding="utf-8")
    try:
        path.chmod(0o600)  # contains API keys
    except OSError:
        pass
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
