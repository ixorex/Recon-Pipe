"""Shared async networking: rate limiter, HTTP client and DNS resolver.

Every phase goes through these so concurrency (--threads) and --rate-limit are
enforced globally, and every call fails soft (returns None) instead of raising.
"""

from __future__ import annotations

import asyncio
import codecs
import json
import logging
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlparse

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


REDIRECT_CODES = (301, 302, 303, 307, 308)


class HttpClient:
    """Shared aiohttp client.

    Target traffic: TLS verification off by default (recon targets often have broken certs), and
    redirects are followed hop by hop through `redirect_guard`, so a target cannot bounce ReconPipe
    to out-of-scope hosts or internal addresses. Third-party API traffic (`trusted=True`: passive DNS
    sources, OSV/NVD/KEV) always verifies TLS, because it carries API keys.
    """

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.sem = asyncio.Semaphore(int(cfg["threads"]))
        self.limiter = RateLimiter(cfg["rate_limit"])
        self.timeout = aiohttp.ClientTimeout(total=float(cfg["timeout"]), sock_connect=float(cfg["timeout"]))
        self.proxy = cfg.get("proxy")
        self._session: aiohttp.ClientSession | None = None
        self._verified_ssl = ssl.create_default_context()
        self.max_body = 2_000_000
        self.stats = {"requests": 0, "errors": 0, "redirects_blocked": 0}
        # Callable(url) -> bool deciding whether a redirect hop may be followed (set by the pipeline
        # from the run's scope). None = any http(s) URL.
        self.redirect_guard: Callable[[str], bool] | None = None

    async def __aenter__(self) -> HttpClient:  # noqa: PYI034
        if self.cfg.get("verify_tls"):
            ssl_ctx: ssl.SSLContext | bool = ssl.create_default_context()
        else:
            # SECURITY: TLS verification disabled for target traffic only, so recon works against hosts
            # with invalid certs. Never send real credentials through target requests.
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

    def _redirect_ok(self, target: str, trusted: bool) -> bool:
        if urlparse(target).scheme not in ("http", "https"):
            return False
        if trusted or self.redirect_guard is None:
            return True
        try:
            return bool(self.redirect_guard(target))
        except Exception:  # noqa: BLE001 - a broken guard must fail closed
            return False

    async def _once(self, method: str, url: str, headers: dict[str, str] | None, data: Any, limit: int,
                    trusted: bool) -> tuple[aiohttp.ClientResponse, bytes]:
        assert self._session is not None, "use 'async with HttpClient(...)'"
        kw: dict[str, Any] = {"ssl": self._verified_ssl} if trusted else {}
        async with self._session.request(method, url, allow_redirects=False, headers=headers, data=data,
                                         proxy=self.proxy, **kw) as resp:
            # Cap body size: a hostile server could stream unbounded data (memory DoS).
            # StreamReader.read(n) returns as soon as *any* data is buffered, so loop until EOF or cap.
            buf = bytearray()
            while len(buf) < limit:
                chunk = await resp.content.read(limit - len(buf))
                if not chunk:
                    break
                buf += chunk
            return resp, bytes(buf)

    async def request(self, method: str, url: str, *, allow_redirects: bool = True,
                      headers: dict[str, str] | None = None, data: Any = None,
                      max_body: int | None = None, max_redirects: int = 5,
                      trusted: bool = False) -> HttpResult | None:
        limit = max_body or self.max_body
        history: list[dict[str, Any]] = []
        cur, meth, body_data = url, method, data
        t0 = time.monotonic()
        for hop in range(max_redirects + 1):
            await self.limiter.acquire()
            async with self.sem:
                self.stats["requests"] += 1
                try:
                    resp, raw = await self._once(meth, cur, headers, body_data, limit, trusted)
                except (aiohttp.ClientError, asyncio.TimeoutError, UnicodeError, ValueError, OSError) as e:
                    self.stats["errors"] += 1
                    log.debug("HTTP %s %s failed: %s", meth, cur, type(e).__name__)
                    return None
                except Exception as e:  # noqa: BLE001 - never let one host kill the pipeline
                    self.stats["errors"] += 1
                    log.debug("HTTP %s %s unexpected error: %r", meth, cur, e)
                    return None
            loc = resp.headers.get("Location")
            if allow_redirects and resp.status in REDIRECT_CODES and loc and hop < max_redirects:
                nxt = urljoin(cur, loc)
                if self._redirect_ok(nxt, trusted):
                    history.append({"url": cur, "status": resp.status, "location": loc})
                    if resp.status == 303 or (resp.status in (301, 302) and meth == "POST"):
                        meth, body_data = "GET", None
                    cur = nxt
                    continue
                self.stats["redirects_blocked"] += 1
                log.debug("Redirect %s -> %s blocked (out of scope)", cur, nxt)
            return HttpResult(
                url=url,
                status=resp.status,
                headers={k.lower(): v for k, v in resp.headers.items()},
                cookies=resp.headers.getall("Set-Cookie", []),
                body=raw.decode(resp.charset or "utf-8", errors="replace") if _known_charset(resp.charset)
                else raw.decode("utf-8", errors="replace"),
                final_url=str(resp.url),
                history=history,
                elapsed=round(time.monotonic() - t0, 3),
                raw_headers=list(resp.headers.items()),
            )
        return None  # pragma: no cover - loop always returns

    async def get(self, url: str, **kw: Any) -> HttpResult | None:
        return await self.request("GET", url, **kw)

    async def get_json(self, url: str, headers: dict[str, str] | None = None, trusted: bool = True) -> Any:
        """JSON from a third-party API (TLS verified by default)."""
        r = await self.get(url, headers=headers, max_body=50_000_000, trusted=trusted)
        if not r or r.status != 200:
            return None
        try:
            return json.loads(r.body)
        except ValueError:
            return None


def _known_charset(cs: str | None) -> bool:
    if not cs:
        return False
    try:
        codecs.lookup(cs)
        return True
    except LookupError:
        return False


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
