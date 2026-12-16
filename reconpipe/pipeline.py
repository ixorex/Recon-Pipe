"""Pipeline runner: executes selected phases in order, saving state after each one.

Also implements full blast mode: run every phase, then keep following what was found (new in-scope
hosts from certificates, JS, sitemaps, redirects and CNAMEs, and web services on non-standard ports
from the port scan) in further rounds until a round discovers nothing new or a depth/host limit is hit.
"""

from __future__ import annotations

import copy
import logging
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from rich.console import Console
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

from reconpipe.config import Config
from reconpipe.net import DnsClient, HttpClient
from reconpipe.phases import PHASES
from reconpipe.phases.base import Context, host_in_scope
from reconpipe.report.generator import generate, round_stores
from reconpipe.state import StateStore, safe_name
from reconpipe.utils import is_local_target, normalize_host, safe_text

log = logging.getLogger("reconpipe")


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


async def run_pipeline(domain: str, cfg: Config, outdir: Path, phases: list[str], resume: bool,
                       console: Console, *, root: Path | None = None, title: str | None = None) -> Path:
    root = Path(root) if root else Path(outdir) / safe_name(domain)
    store = StateStore(root)
    store.set_meta(domain=domain, started=_now(), config=cfg.redacted(), phases_requested=phases)
    selected = [P for P in PHASES if P.name in phases]
    summary: list[tuple[str, str, str]] = []

    progress = Progress(SpinnerColumn(), TextColumn("[bold]{task.description}"), BarColumn(),
                        MofNCompleteColumn(), TimeElapsedColumn(), console=console, transient=False)
    async with HttpClient(cfg) as http:
        ctx = Context(domain=domain, cfg=cfg, http=http, dns=DnsClient(cfg), store=store, progress=progress)
        with progress:
            overall = progress.add_task("Pipeline", total=len(selected) + (1 if "report" in phases else 0))
            for idx, P in enumerate(PHASES, start=1):
                if P not in selected:
                    continue
                phase = P()
                if resume and store.done(phase.name):
                    progress.console.print(f"[dim]↷ {idx}. {phase.title}: already done, skipping (--resume)")
                    summary.append((phase.title, "skipped", "-"))
                    progress.advance(overall)
                    continue
                for req in phase.requires:
                    if not ctx.data(req):
                        log.warning("%s needs output of '%s' which is missing; results may be empty",
                                    phase.name, req)
                progress.update(overall, description=f"Phase {idx}/{len(PHASES) + 1}: {phase.title}")
                t0 = time.monotonic()
                try:
                    data = await phase.execute(ctx)
                except Exception as e:
                    log.exception("Phase %s failed", phase.name)
                    store.mark_failed(phase.name, repr(e))
                    summary.append((phase.title, "[red]failed", f"{time.monotonic() - t0:.1f}s"))
                    progress.advance(overall)
                    continue
                elapsed = time.monotonic() - t0
                store.save(idx, phase.name, data, elapsed)
                ctx.cache[phase.name] = data
                nf = len(data.get("findings", []))
                if data.get("skipped"):
                    progress.console.print(f"[yellow]↷ {idx}. {phase.title}: skipped - "
                                           f"{safe_text(data.get('reason', ''))}[/]")
                    summary.append((phase.title, "[yellow]skipped", f"{elapsed:.1f}s"))
                else:
                    extra = ""
                    if phase.name == "active":
                        st = data.get("stats", {})
                        extra = f", {st.get('tests', 0)} tests, {st.get('forms', 0)} forms"
                    progress.console.print(f"[green]✓[/] {idx}. {phase.title} "
                                           f"[dim]({elapsed:.1f}s, {nf} findings{extra})[/]")
                    summary.append((phase.title, "[green]done", f"{elapsed:.1f}s"))
                progress.advance(overall)
            if "report" in phases:
                n = len(PHASES) + 1
                progress.update(overall, description=f"Phase {n}/{n}: Report Generation")
                paths = generate(root)
                summary.append(("Report Generation", "[green]done", "-"))
                progress.advance(overall)
                progress.console.print(f"[green]✓[/] {n}. Report: {paths['html']}")
                progress.console.print(f"   ATT&CK Navigator layer: {paths['navigator']}")
        store.set_meta(finished=_now(), http_stats=http.stats)

    t = Table(title=title or f"ReconPipe - {safe_text(domain)}")
    t.add_column("Phase")
    t.add_column("Status")
    t.add_column("Time", justify="right")
    for row in summary:
        t.add_row(*row)
    console.print(t)
    return root


# ---------------------------------------------------------------------------------------------- blast
def blast_config(cfg: Config) -> Config:
    """Settings for full blast: every check on, deeper content/JS crawling, all top ports."""
    data = copy.deepcopy(cfg.data)
    data.setdefault("content", {}).update(
        recursive_depth=max(int(data["content"].get("recursive_depth", 0)), 2))
    data.setdefault("js", {}).update(crawl_pages=max(int(data["js"].get("crawl_pages", 0)), 25),
                                     max_files_per_host=max(int(data["js"].get("max_files_per_host", 30)), 80))
    data.setdefault("ports", {})["top"] = 100
    data.setdefault("subdomain", {})["bruteforce"] = data["subdomain"].get("bruteforce", True)
    return Config(data)


def collect_leads(domain: str, cfg: Config, store: StateStore) -> tuple[set[str], set[tuple[str, int]]]:
    """New in-scope hosts and (host, port) web targets suggested by one run's results."""
    hosts: set[str] = set()
    targets: set[tuple[str, int]] = set()

    def add_host(h: str | None) -> None:
        h = normalize_host(h or "") if h and not is_local_target(h) else (h or "").lower()
        if h and host_in_scope(domain, cfg, h):
            hosts.add(h)

    def add_url(u: str) -> None:
        try:
            add_host(urlparse(u if "//" in u else "//" + u).hostname)
        except ValueError:
            pass

    probe = store.load("probe") or {}
    for h in probe.get("new_hosts_from_certs", []):
        add_host(h)
    for s in probe.get("services", []):
        add_url(s.get("final_url", ""))
        for hop in s.get("redirects", []):
            add_url(hop.get("location") or "")
    js = store.load("js") or {}
    for f in js.get("files", []):
        for u in f.get("in_scope_urls", []):
            add_url(u)
    for e in js.get("endpoints", []):
        if e.startswith(("http://", "https://", "//")):
            add_url(e)
    for h in (store.load("fingerprint") or {}).get("hosts", []):
        files = h.get("files", {})
        for u in (files.get("/sitemap.xml") or {}).get("urls", []) + (files.get("/robots.txt") or {}).get(
                "sitemaps", []):
            add_url(u)
    for rec in ((store.load("dns") or {}).get("resolved") or {}).values():
        for cn in rec.get("CNAME", []):
            add_host(cn)
    # Web services on ports the probe phase did not cover (e.g. :3000, :8000, :9000)
    probe_ports = set(cfg.section("probe").get("ports") or [])
    for h in (store.load("ports") or {}).get("hosts", []):
        names = [n for n in h.get("hostnames", []) if host_in_scope(domain, cfg, n)]
        for o in h.get("open", []):
            webby = o.get("service") == "http" or str(o.get("banner", "")).upper().startswith("HTTP/")
            if webby and o["port"] not in probe_ports:
                for n in names[:3]:
                    targets.add((n, int(o["port"])))
    return hosts, targets


def _known(store: StateStore) -> tuple[set[str], set[tuple[str, int]]]:
    hosts = set(((store.load("subdomain") or {}).get("subdomains") or {}).keys())
    hosts |= set(((store.load("dns") or {}).get("resolved") or {}).keys())
    probed = {(s["host"], int(s["port"])) for s in (store.load("probe") or {}).get("services", [])}
    return hosts, probed


async def run_blast(domain: str, cfg: Config, outdir: Path, console: Console, resume: bool = False,
                    phases: list[str] | None = None) -> Path:
    """Full blast: all phases, then recursive rounds on newly discovered hosts / web ports."""
    cfg = blast_config(cfg)
    names = [p.name for p in PHASES]
    phases = phases or names
    root = await run_pipeline(domain, cfg, outdir, phases, resume, console,
                              title=f"Full blast round 0 - {safe_text(domain)}")
    store = StateStore(root)
    known_hosts, probed = _known(store)
    bcfg = cfg.section("blast")
    max_depth, max_new = int(bcfg.get("max_depth", 3)), int(bcfg.get("max_new_hosts", 100))
    added = 0
    rounds: list[dict[str, Any]] = []
    stores = [store]
    for depth in range(1, max_depth + 1):
        hosts: set[str] = set()
        targets: set[tuple[str, int]] = set()
        for st in stores:
            h, t = collect_leads(domain, cfg, st)
            hosts |= h
            targets |= t
        new_hosts = sorted(hosts - known_hosts)[: max(max_new - added, 0)]
        new_targets = sorted(t for t in targets - probed if t[0] in known_hosts | set(new_hosts))
        if not new_hosts and not new_targets:
            console.print(f"[bold green]Full blast: dead end after {depth - 1} recursion round(s), "
                          "nothing new to follow.[/]")
            break
        console.print(f"[bold magenta]Full blast round {depth}:[/] {len(new_hosts)} new host(s), "
                      f"{len(new_targets)} new web port(s): "
                      + safe_text(", ".join(new_hosts[:8] + [f"{h}:{p}" for h, p in new_targets[:8]]), 300))
        rcfg = Config(copy.deepcopy(cfg.data))
        rcfg.data["probe"]["extra_targets"] = [f"{h}:{p}" for h, p in new_targets]
        if not new_hosts:
            rcfg.data["probe"]["ports"] = []  # only the newly found ports on already-known hosts
        rroot = root / "rounds" / f"r{depth}"
        rstore = StateStore(rroot)
        seeds = new_hosts or sorted({h for h, _ in new_targets})
        rstore.save(1, "subdomain", {"domain": domain, "count": len(seeds), "sources": {f"blast-r{depth}": len(seeds)},
                                     "subdomains": {h: [f"blast-r{depth}"] for h in seeds}, "findings": []}, 0)
        # Port-only rounds skip the port scan: those IPs were already scanned in an earlier round.
        skip = {"subdomain", "report"} | (set() if new_hosts else {"ports"})
        await run_pipeline(domain, rcfg, outdir, [p for p in phases if p not in skip], False,
                           console, root=rroot, title=f"Full blast round {depth} - {safe_text(domain)}")
        rh, rp = _known(rstore)
        known_hosts |= set(new_hosts) | rh
        probed |= set(new_targets) | rp
        added += len(new_hosts)
        rstore.set_meta(blast_round={"round": depth, "new_hosts": new_hosts,
                                     "new_targets": [f"{h}:{p}" for h, p in new_targets]})
        rounds.append({"round": depth, "new_hosts": new_hosts, "new_targets": [f"{h}:{p}" for h, p in new_targets],
                       "dir": str(rroot.relative_to(root))})
        stores.append(rstore)
    else:
        console.print(f"[yellow]Full blast: stopped at blast.max_depth={max_depth}; more leads may remain.[/]")
    store.set_meta(blast={"rounds": rounds, "max_depth": max_depth, "max_new_hosts": max_new,
                          "finished": _now()})
    if "report" in phases:
        paths = generate(root)
        console.print(f"[green]✓[/] Merged report ({len(round_stores(root))} round(s)): {paths['html']}")
    return root


# ---------------------------------------------------------------------------------------------- output
def print_findings_summary(root: Path, console: Console) -> None:
    from reconpipe.report.generator import collect
    r: dict[str, Any] = collect(StateStore(root))
    colors = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim"}
    t = Table(title="Top findings")
    t.add_column("Severity")
    t.add_column("Finding")
    t.add_column("Where", overflow="fold")
    for f in [f for f in r["findings"] if f["severity"] != "info"][:25]:
        # SECURITY: titles/URLs contain target-controlled text: escape rich markup + control chars.
        t.add_row(f"[{colors[f['severity']]}]{f['severity'].upper()}", safe_text(f["title"], 200),
                  safe_text(f.get("url") or f["host"], 200))
    console.print(t)
    console.print("  ".join(f"[{colors[s]}]{s}: {n}" for s, n in r["severity_counts"].items()))
