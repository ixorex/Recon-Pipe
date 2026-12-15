"""Pipeline runner: executes selected phases in order, saving state after each one."""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Any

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
from reconpipe.phases.base import Context
from reconpipe.report.generator import generate
from reconpipe.state import StateStore, safe_name

log = logging.getLogger("reconpipe")


async def run_pipeline(domain: str, cfg: Config, outdir: Path, phases: list[str], resume: bool,
                       console: Console) -> Path:
    root = Path(outdir) / safe_name(domain)
    store = StateStore(root)
    store.set_meta(domain=domain, started=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   config=cfg.redacted(), phases_requested=phases)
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
                    log.exception("Phase %s failed: %s", phase.name, e)
                    store.mark_failed(phase.name, repr(e))
                    summary.append((phase.title, "[red]failed", f"{time.monotonic() - t0:.1f}s"))
                    progress.advance(overall)
                    continue
                elapsed = time.monotonic() - t0
                store.save(idx, phase.name, data, elapsed)
                ctx.cache[phase.name] = data
                nf = len(data.get("findings", []))
                progress.console.print(f"[green]✓[/] {idx}. {phase.title} "
                                       f"[dim]({elapsed:.1f}s, {nf} findings)[/]")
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
        store.set_meta(finished=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), http_stats=http.stats)

    t = Table(title=f"ReconPipe - {domain}")
    t.add_column("Phase")
    t.add_column("Status")
    t.add_column("Time", justify="right")
    for row in summary:
        t.add_row(*row)
    console.print(t)
    return root


def print_findings_summary(root: Path, console: Console) -> None:
    from reconpipe.report.generator import collect
    r: dict[str, Any] = collect(StateStore(root))
    colors = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim"}
    t = Table(title="Top findings")
    t.add_column("Severity")
    t.add_column("Finding")
    t.add_column("Where", overflow="fold")
    for f in r["findings"][:25]:
        if f["severity"] == "info":
            continue
        t.add_row(f"[{colors[f['severity']]}]{f['severity'].upper()}", f["title"], f.get("url") or f["host"])
    console.print(t)
    console.print("  ".join(f"[{colors[s]}]{s}: {n}" for s, n in r["severity_counts"].items()))
