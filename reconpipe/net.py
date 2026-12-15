"""Shared async networking: rate limiter, HTTP client and DNS resolver.

Every phase goes through these so concurrency (--threads) and --rate-limit are
enforced globally, and every call fails soft (returns None) instead of raising.
"""

from __future__ import annotations

import asyncio
import logging
import ssl
import time
from dataclasses import dataclass, field
from typing import Any

import aiohttp
import dns.asyncresolver
import dns.exception
import dns.resolver

from reconpipe.config import Config

log = logging.getLogger("reconpipe.net")


class RateLimiter:
    """Simple async token bucket: at most `rate` acquisitions per second."""

    def __init__(self, rate: float):
        self.rate = float(rate)
        self.tokens = self.rate
        self.updated = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        if self.rate <= 0:
            return
        async with self._lock:
            while True:
                now = time.monotonic()
                self.tokens = min(self.rate, self.tokens + (now - self.updated) * self.rate)
                self.updated = now
                if self.tokens >= 1:
                    self.tokens -= 1
                    return
                await asyncio.sleep((1 - self.tokens) / self.rate)


@dataclass
class HttpResult:
    url: str
    status: int
    headers: dict[str, str]
    cookies: list[str]
    body: str
    final_url: str
    history: list[dict[str, Any]] = field(default_factory=list)
    elapsed: float = 0.0
    raw_headers: list[tuple[str, str]] = field(default_factory=list)


class HttpClient:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.sem = asyncio.Semaphore(int(cfg["threads"]))
        self.limiter = RateLimiter(cfg["rate_limit"])
        self.timeout = aiohttp.ClientTimeout(total=float(cfg["timeout"]), sock_connect=float(cfg["timeout"]))
        self.proxy = cfg.get("proxy")
        self._session: aiohttp.ClientSession | None = None
        self.max_body = 2_000_000
        self.stats = {"requests": 0, "errors": 0}

    async def __aenter__(self) -> HttpClient:
        if self.cfg.get("verify_tls"):
            ssl_ctx: ssl.SSLContext | bool = ssl.create_default_context()
        else:
            # SECURITY: TLS verification disabled by default so recon works against hosts with
            # invalid certs. Do not reuse this client for anything carrying real credentials.
            ssl_ctx = False
        conn = aiohttp.TCPConnector(limit=int(self.cfg["threads"]) * 2, ssl=ssl_ctx, ttl_dns_cache=300,
                                    force_close=False)
        self._session = aiohttp.ClientSession(
            connector=conn, timeout=self.timeout,
            headers={"User-Agent": self.cfg["user_agent"]},
            cookie_jar=aiohttp.DummyCookieJar(),  # never persist target cookies between hosts
        )
        return self

    async def __aexit__(self, *exc: object) -> None:
        if self._session:
            await self._session.close()

    async def request(self, method: str, url: str, *, allow_redirects: bool = True,
                      headers: dict[str, str] | None = None, data: Any = None,
                      max_body: int | None = None, max_redirects: int = 5) -> HttpResult | None:
        assert self._session is not None, "use 'async with HttpClient(...)'"
        await self.limiter.acquire()
        async with self.sem:
            self.stats["requests"] += 1
            t0 = time.monotonic()
            try:
                async with self._session.request(
                    method, url, allow_redirects=allow_redirects, headers=headers, data=data,
                    proxy=self.proxy, max_redirects=max_redirects,
                ) as resp:
                    # Cap body size: a hostile server could stream unbounded data (memory DoS).
                    # StreamReader.read(n) returns as soon as *any* data is buffered, so loop
                    # until EOF or the cap; a single read() silently truncated large bodies.
                    limit = max_body or self.max_body
                    buf = bytearray()
                    while len(buf) < limit:
                        chunk = await resp.content.read(limit - len(buf))
                        if not chunk:
                            break
                        buf += chunk
                    raw = bytes(buf)
                    charset = resp.charset or "utf-8"
                    body = raw.decode(charset, errors="replace")
                    return HttpResult(
                        url=url,
                        status=resp.status,
                        headers={k.lower(): v for k, v in resp.headers.items()},
                        cookies=resp.headers.getall("Set-Cookie", []),
                        body=body,
                        final_url=str(resp.url),
                        history=[{"url": str(h.url), "status": h.status,
                                  "location": h.headers.get("Location")} for h in resp.history],
                        elapsed=round(time.monotonic() - t0, 3),
                        raw_headers=[(k, v) for k, v in resp.headers.items()],
                    )
            except (aiohttp.ClientError, asyncio.TimeoutError, UnicodeError, ValueError, OSError) as e:
                self.stats["errors"] += 1
                log.debug("HTTP %s %s failed: %s", method, url, type(e).__name__)
                return None
            except Exception as e:  # noqa: BLE001 - never let one host kill the pipeline
                self.stats["errors"] += 1
                log.debug("HTTP %s %s unexpected error: %r", method, url, e)
                return None

    async def get(self, url: str, **kw: Any) -> HttpResult | None:
        return await self.request("GET", url, **kw)

    async def get_json(self, url: str, headers: dict[str, str] | None = None) -> Any:
        import json
        r = await self.get(url, headers=headers, max_body=50_000_000)
        if not r or r.status != 200:
            return None
        try:
            return json.loads(r.body)
        except ValueError:
            return None


class DnsClient:
    def __init__(self, cfg: Config):
        self.resolver = dns.asyncresolver.Resolver(configure=True)
        if cfg.get("resolvers"):
            self.resolver.nameservers = list(cfg["resolvers"])
        self.resolver.timeout = 3
        self.resolver.lifetime = 6
        self.sem = asyncio.Semaphore(max(int(cfg["threads"]) * 2, 50))
        self.limiter = RateLimiter(max(cfg["rate_limit"] * 3, 0))

    async def query(self, name: str, rtype: str) -> list[str]:
        """Records for name/rtype; [] on NXDOMAIN, no answer or error."""
        return await self.query_strict(name, rtype) or []

    async def query_strict(self, name: str, rtype: str) -> list[str] | None:
        """Like query() but returns None when resolution failed (timeout/SERVFAIL), so callers can
        tell 'record absent' from 'could not check' and avoid false-positive findings."""
        await self.limiter.acquire()
        async with self.sem:
            try:
                ans = await self.resolver.resolve(name, rtype, raise_on_no_answer=False)
                if ans.rrset is None:
                    return []
                return [r.to_text().rstrip(".").strip('"') if rtype != "TXT"
                        else b"".join(r.strings).decode(errors="replace") for r in ans]
            except dns.resolver.NXDOMAIN:
                return []
            except (dns.exception.DNSException, OSError) as e:
                log.debug("DNS %s %s: %s", rtype, name, type(e).__name__)
                return None

    async def nxdomain(self, name: str) -> bool | None:
        """True if NXDOMAIN, False if it exists, None if unknown (timeout)."""
        async with self.sem:
            try:
                await self.resolver.resolve(name, "A", raise_on_no_answer=False)
                return False
            except dns.resolver.NXDOMAIN:
                return True
            except dns.exception.DNSException:
                return None
