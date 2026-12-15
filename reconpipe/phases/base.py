"""Phase base class and the shared run context."""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from typing import Any, TypeVar

from rich.progress import Progress

from reconpipe.config import Config
from reconpipe.models import Finding
from reconpipe.net import DnsClient, HttpClient
from reconpipe.state import StateStore

T = TypeVar("T")
log = logging.getLogger("reconpipe")


@dataclass
class Context:
    domain: str
    cfg: Config
    http: HttpClient
    dns: DnsClient
    store: StateStore
    progress: Progress | None = None
    cache: dict[str, Any] = field(default_factory=dict)

    def data(self, phase: str) -> dict[str, Any]:
        """Output of an earlier phase (from memory this run, else from disk for --resume)."""
        if phase not in self.cache:
            self.cache[phase] = self.store.load(phase) or {}
        return self.cache[phase]

    def in_scope(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        if not (host == self.domain or host.endswith("." + self.domain)):
            return False
        for pat in self.cfg.section("scope").get("exclude") or []:
            try:
                if re.search(pat, host):
                    return False
            except re.error:
                if pat == host:
                    return False
        return True

    # --- convenience accessors used by later phases -------------------------------------
    def resolved_hosts(self) -> list[str]:
        return sorted(self.data("dns").get("resolved", {}).keys())

    def live_services(self) -> list[dict[str, Any]]:
        """Live HTTP services from the probe phase."""
        return list(self.data("probe").get("services", []))

    def live_base_urls(self) -> list[str]:
        """Unique in-scope origins (post-redirect) from the probe phase."""
        targets = self.data("probe").get("targets")
        if targets:
            return [t["origin"] for t in targets]
        seen, out = set(), []
        for s in self.live_services():
            u = s["url"].rstrip("/")
            if u not in seen:
                seen.add(u)
                out.append(u)
        return out

    async def run_tasks(self, desc: str, items: Iterable[T],
                        worker: Callable[[T], Awaitable[Any]]) -> list[Any]:
        """Run worker(item) concurrently with a progress bar. Exceptions are logged per item
        and swallowed so one bad host cannot kill the phase."""
        items = list(items)
        task_id = self.progress.add_task(f"  {desc}", total=len(items)) if self.progress else None
        results: list[Any] = []

        async def wrapped(it: T) -> Any:
            try:
                return await worker(it)
            except asyncio.CancelledError:
                raise
            except Exception as e:
                log.debug("%s: worker failed on %r: %r", desc, it, e, exc_info=log.isEnabledFor(5))
                return None
            finally:
                if self.progress is not None and task_id is not None:
                    self.progress.advance(task_id)

        # Bound the number of pending coroutines so huge lists don't blow memory.
        sem = asyncio.Semaphore(max(int(self.cfg["threads"]) * 4, 100))

        async def bounded(it: T) -> Any:
            async with sem:
                return await wrapped(it)

        results = await asyncio.gather(*(bounded(i) for i in items))
        if self.progress is not None and task_id is not None:
            self.progress.remove_task(task_id)
        return [r for r in results if r is not None]


class Phase:
    name: str = "base"
    title: str = "Base phase"
    requires: tuple[str, ...] = ()

    def __init__(self) -> None:
        self.findings: list[Finding] = []
        self.log = logging.getLogger(f"reconpipe.{self.name}")

    def finding(self, **kw: Any) -> None:
        kw.setdefault("phase", self.name)
        self.findings.append(Finding(**kw))

    async def run(self, ctx: Context) -> dict[str, Any]:  # pragma: no cover - abstract
        raise NotImplementedError

    async def execute(self, ctx: Context) -> dict[str, Any]:
        self.findings = []
        data = await self.run(ctx)
        data["findings"] = [f.to_dict() for f in self.findings]
        return data
