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
from reconpipe.utils import host_of, is_ip, is_local_target, is_public_ip

T = TypeVar("T")
log = logging.getLogger("reconpipe")


def host_in_scope(domain: str, cfg: Config, host: str) -> bool:
    """The target itself or one of its subdomains, and not matched by a scope.exclude regex."""
    host = (host or "").lower().rstrip(".")
    if not host or not (host == domain or host.endswith("." + domain)):
        return False
    for pat in cfg.section("scope").get("exclude") or []:
        try:
            if re.search(pat, host):
                return False
        except re.error:
            if pat == host:
                return False
    return True


@dataclass
class Context:
    domain: str
    cfg: Config
    http: HttpClient
    dns: DnsClient
    store: StateStore
    progress: Progress | None = None
    cache: dict[str, Any] = field(default_factory=dict)
    _warned: set[str] = field(default_factory=set, repr=False)

    def __post_init__(self) -> None:
        # Every redirect the shared client follows during this run must stay in scope.
        if getattr(self.http, "redirect_guard", None) is None:
            self.http.redirect_guard = self.url_allowed

    def data(self, phase: str) -> dict[str, Any]:
        """Output of an earlier phase (from memory this run, else from disk for --resume)."""
        if phase not in self.cache:
            self.cache[phase] = self.store.load(phase) or {}
        return self.cache[phase]

    def in_scope(self, host: str) -> bool:
        return host_in_scope(self.domain, self.cfg, host)

    # --- network safety -------------------------------------------------------------------
    @property
    def local_target(self) -> bool:
        return is_local_target(self.domain)

    def ip_allowed(self, ip: str) -> bool:
        """Public targets may only reach public IPs unless scope.allow_private is set. Stops a hostile
        zone from pointing in-scope names at 127.0.0.1, your LAN or 169.254.169.254."""
        return self.local_target or bool(self.cfg.section("scope").get("allow_private")) or is_public_ip(ip)

    def url_allowed(self, url: str) -> bool:
        """Redirect guard: follow only to in-scope hosts, and never to a disallowed IP literal."""
        host = host_of(url).strip("[]")
        if not host or not self.in_scope(host):
            return False
        return not is_ip(host) or self.ip_allowed(host)

    # --- convenience accessors used by later phases -------------------------------------
    def resolved_hosts(self) -> list[str]:
        """Resolved in-scope hosts, minus hosts whose every address is disallowed by ip_allowed()."""
        out = []
        for h, rec in self.data("dns").get("resolved", {}).items():
            ips = list(rec.get("A", [])) + list(rec.get("AAAA", []))
            if ips and not any(self.ip_allowed(ip) for ip in ips):
                if h not in self._warned:
                    self._warned.add(h)
                    log.warning("Skipping %s: resolves only to private/loopback addresses %s "
                                "(set scope.allow_private: true / --allow-private if that is intended)",
                                h, ", ".join(ips[:4]))
                continue
            out.append(h)
        return sorted(out)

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
