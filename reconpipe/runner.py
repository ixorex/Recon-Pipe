"""Shared scan setup for the CLI and the interactive shell: option handling, config building and the
authorization gate for intrusive modes."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rich.console import Console

from reconpipe.config import Config, load_config
from reconpipe.phases import PHASE_NAMES
from reconpipe.utils import is_local_target, normalize_domain, safe_text, split_target

ALIASES = {"subdomains": "subdomain", "sub": "subdomain", "resolve": "dns", "http": "probe",
           "tech": "fingerprint", "fp": "fingerprint", "port": "ports", "portscan": "ports",
           "dirs": "content", "content-discovery": "content", "javascript": "js", "endpoints": "js",
           "vuln": "vulns", "vulnerabilities": "vulns", "reports": "report", "attack": "active",
           "exploit": "active", "dependencies": "deps", "dep": "deps", "libs": "deps", "stack": "deps",
           "cves": "cve", "vulndb": "cve"}
QUICK_PHASES = ["subdomain", "dns", "probe", "fingerprint", "js", "deps", "cve", "report"]


def parse_phases(value: str | list[str] | None) -> list[str]:
    """'all' / None -> every phase; otherwise a comma list with aliases. Raises ValueError."""
    if not value or value == "all":
        return list(PHASE_NAMES)
    items = value.split(",") if isinstance(value, str) else value
    out = []
    for p in items:
        p = ALIASES.get(p.strip().lower(), p.strip().lower())
        if p not in PHASE_NAMES:
            raise ValueError(f"Unknown phase '{p}'. Valid: {', '.join(PHASE_NAMES)}")
        if p not in out:
            out.append(p)
    return out


@dataclass
class ScanOptions:
    output: Path = Path("./results")
    threads: int | None = None
    rate_limit: float | None = None
    timeout: float | None = None
    proxy: str | None = None
    config: Path | None = None
    no_bruteforce: bool = False
    sub_wordlist: Path | None = None
    content_wordlist: Path | None = None
    top_ports: int | None = None
    default_creds: bool = False
    active: bool = False
    no_cve: bool = False
    allow_private: bool = False
    exclude: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)  # raw config overrides (shell 'set')


def _check_wordlist(p: Path | None) -> str | None:
    if p is None:
        return None
    p = Path(p).expanduser()
    if not p.is_file():
        raise ValueError(f"Wordlist not found: {p}")
    if p.stat().st_size > 200_000_000:
        raise ValueError(f"Wordlist too large (>200 MB): {p}")
    return str(p)


def build_config(target: str, opts: ScanOptions) -> tuple[str, Config]:
    """Validate the target and options and return (normalized domain, Config). Raises ValueError."""
    _, port = split_target(target)
    domain = normalize_domain(target)
    overrides: dict[str, Any] = {
        "threads": opts.threads, "rate_limit": opts.rate_limit, "timeout": opts.timeout, "proxy": opts.proxy,
        "subdomain": {"wordlist": _check_wordlist(opts.sub_wordlist)},
        "content": {"wordlist": _check_wordlist(opts.content_wordlist)},
        "ports": {"top": opts.top_ports}, "scope": {"exclude": list(opts.exclude) or None},
    }
    if opts.no_bruteforce:
        overrides["subdomain"]["bruteforce"] = False
    if opts.default_creds:
        overrides["vulns"] = {"default_creds": True}
    if opts.active:
        overrides["active"] = {"enabled": True}
    if opts.no_cve:
        overrides["cve"] = {"enabled": False}
    if opts.allow_private:
        overrides["scope"]["allow_private"] = True
    cfg = load_config(opts.config, _merge(opts.extra, overrides))
    if port:
        # e.g. -d localhost:3000 - probe that port first, then the configured web ports
        probe = cfg.data.setdefault("probe", {})
        probe["ports"] = [port] + [p for p in probe.get("ports", []) if p != port]
    return domain, cfg


def _merge(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    out = dict(a)
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        elif v is not None or k not in out:
            out[k] = v
    return out


def intrusive_parts(cfg: Config) -> list[str]:
    parts = []
    if cfg.section("active").get("enabled"):
        parts.append("active attack payloads (SQLi, XSS, traversal, JWT forgery, login bypass)")
    if cfg.section("vulns").get("default_creds"):
        parts.append("default-credential login attempts (may lock accounts)")
    return parts


def authorize(domain: str, cfg: Config, console: Console, *, yes: bool = False,
              ask: Callable[[str], str] = input) -> bool:
    """Authorization gate for intrusive modes. Public targets require typing the target name;
    local lab targets need a y/N answer. Records who/when in the config (saved to manifest.json)."""
    parts = intrusive_parts(cfg)
    if not parts:
        return True
    console.print(f"[bold red]This run sends {' and '.join(parts)} to {safe_text(domain)}.[/] "
                  "Only continue if you own it or have written permission to test it.")
    method = "--yes"
    if yes:
        console.print("[yellow]Authorization prompt skipped (--yes). You are responsible for having permission.[/]")
    else:
        try:
            if is_local_target(domain):
                ok = ask("Are you authorized to actively test this target? [y/N]: ").strip().lower() in ("y", "yes")
            else:
                ok = ask(f"Type the target name ({domain}) to confirm written permission: ").strip().lower() == domain
        except (EOFError, KeyboardInterrupt):
            ok = False
        if not ok:
            console.print("[yellow]Not authorized: intrusive checks cancelled.[/]")
            return False
        method = "prompt"
    cfg.data["authorization"] = {"target": domain, "confirmed": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                 "method": method, "covers": parts}
    return True


def execute(domain: str, cfg: Config, opts: ScanOptions, phases: list[str], console: Console, *,
            resume: bool = False, blast: bool = False) -> Path:
    from reconpipe.pipeline import run_blast, run_pipeline

    console.print(f"[bold cyan]ReconPipe[/] target=[bold]{safe_text(domain)}[/] "
                  f"{'mode=[magenta]FULL BLAST[/] ' if blast else ''}phases={','.join(phases)} "
                  f"threads={cfg['threads']} rate={cfg['rate_limit']}/s")
    if blast:
        return asyncio.run(run_blast(domain, cfg, opts.output, console, resume=resume, phases=phases))
    return asyncio.run(run_pipeline(domain, cfg, opts.output, phases, resume, console))
