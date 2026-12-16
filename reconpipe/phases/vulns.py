"""Phase 10 - Low-hanging vulnerability checks.

Checks: security headers, cookie flags, open redirect, CORS misconfig, exposed .git,
directory listing, subdomain-takeover verification and (opt-in) default credentials.

All checks are non-destructive (GET/HEAD only), except default-credential testing which
performs real login attempts and is therefore disabled unless `vulns.default_creds: true`.
"""

from __future__ import annotations

import base64
import re
from typing import Any
from urllib.parse import urlencode, urlparse

from reconpipe.phases.base import Context, Phase
from reconpipe.signatures import TAKEOVER

CANARY_HOST = "reconpipe-canary.example"  # RFC 2606 reserved: can never be a real attacker host
REDIRECT_PARAMS = ["next", "url", "redirect", "redirect_uri", "redirect_url", "return", "returnTo",
                   "return_to", "returnUrl", "goto", "dest", "destination", "continue", "r", "u", "target",
                   "redir", "callback", "forward", "out", "view", "to"]
REDIRECT_PAYLOADS = [f"https://{CANARY_HOST}/", f"//{CANARY_HOST}/", f"/\\{CANARY_HOST}/",
                     f"https:{CANARY_HOST}"]
DIR_LISTING = re.compile(r"<title>\s*(Index of /|Directory listing for|Directory Listing|listing directory /)|"
                         r"\[To Parent Directory\]|<h1>Index of /", re.IGNORECASE)
SEC_HEADERS = {
    "content-security-policy": ("Content-Security-Policy", "Mitigates XSS and data injection."),
    "strict-transport-security": ("Strict-Transport-Security", "Forces HTTPS, prevents SSL stripping."),
    "x-frame-options": ("X-Frame-Options", "Prevents clickjacking (or use CSP frame-ancestors)."),
    "x-content-type-options": ("X-Content-Type-Options", "Prevents MIME sniffing."),
    "referrer-policy": ("Referrer-Policy", "Limits referrer leakage."),
    "permissions-policy": ("Permissions-Policy", "Restricts powerful browser features."),
}
# Tiny, well-known default credential list. Intentionally short to avoid account lockouts.
DEFAULT_CREDS = [("admin", "admin"), ("admin", "password"), ("admin", "123456"), ("root", "root"),
                 ("tomcat", "tomcat"), ("tomcat", "s3cret"), ("admin", ""), ("guest", "guest")]


class VulnPhase(Phase):
    name = "vulns"
    title = "Vulnerability Checks"
    requires = ("probe",)

    async def run(self, ctx: Context) -> dict[str, Any]:
        vcfg = ctx.cfg.section("vulns")
        targets = ctx.live_base_urls()
        checks: dict[str, list[dict[str, Any]]] = {}

        async def per_host(base: str) -> None:
            r = await ctx.http.get(base + "/", max_body=300_000)
            if not r:
                return
            res: list[dict[str, Any]] = []
            res += self.header_checks(base, r.headers, r.cookies)
            if DIR_LISTING.search(r.body):
                self._dirlist(base, base + "/")
                res.append({"check": "directory_listing", "url": base + "/"})
            if vcfg.get("cors", True):
                res += await self.cors(ctx, base)
            if vcfg.get("open_redirect", True):
                res += await self.open_redirect(ctx, base)
            res += await self.git_exposure(ctx, base)
            checks[base] = res

        await ctx.run_tasks("vuln checks", targets, per_host)

        # Directory listing on directories found by content discovery
        # (any HTML hit, not just paths ending in "/": many servers list /ftp without the slash)
        dirs = [h["url"] for hits in ctx.data("content").get("results", {}).values() for h in hits
                if h["status"] == 200 and (h["path"].endswith("/") or "text/html" in h.get("content_type", ""))]

        async def dir_check(url: str) -> None:
            r = await ctx.http.get(url, max_body=100_000)
            if r and r.status == 200 and DIR_LISTING.search(r.body):
                self._dirlist(url.split("/", 3)[2], url)

        await ctx.run_tasks("directory listing", dirs, dir_check)
        await self.verify_takeovers(ctx)
        if vcfg.get("default_creds"):
            await self.default_creds(ctx)
        return {"checks": checks, "stats": {"hosts": len(targets)}}

    # ---------------------------------------------------------------------------------------
    def header_checks(self, base: str, headers: dict[str, str], cookies: list[str]) -> list[dict[str, Any]]:
        missing = []
        for h, (name, _why) in SEC_HEADERS.items():
            if h == "strict-transport-security" and not base.startswith("https"):
                continue
            if h == "x-frame-options" and "frame-ancestors" in headers.get("content-security-policy", ""):
                continue
            if h not in headers:
                missing.append(name)
        if missing:
            sev = "medium" if ("Content-Security-Policy" in missing and "X-Frame-Options" in missing) else "low"
            self.finding(title="Missing security headers", severity=sev, host=base, url=base,
                         evidence=", ".join(missing),
                         description="; ".join(f"{SEC_HEADERS[k.lower()][0]}: {SEC_HEADERS[k.lower()][1]}"
                                               for k in missing),
                         remediation="Add the missing response headers at the web server / CDN.",
                         tags=["headers"])
        csp = headers.get("content-security-policy", "")
        if csp and ("'unsafe-inline'" in csp or "'unsafe-eval'" in csp) and "script-src" in csp:
            self.finding(title="Weak Content-Security-Policy (unsafe-inline/unsafe-eval)", severity="low",
                         host=base, url=base, evidence=csp[:300], tags=["headers"])
        hsts = headers.get("strict-transport-security", "")
        if hsts and (m := re.search(r"max-age=(\d+)", hsts)) and int(m.group(1)) < 15552000:
            self.finding(title="HSTS max-age below 180 days", severity="info", host=base, url=base,
                         evidence=hsts, tags=["headers"])
        bad_cookies = []
        for c in cookies:
            name = c.split("=", 1)[0]
            low = c.lower()
            flags = [f for f, ok in (("Secure", "secure" in low or not base.startswith("https")),
                                     ("HttpOnly", "httponly" in low), ("SameSite", "samesite" in low)) if not ok]
            if flags and re.search(r"(?i)sess|auth|token|sid|jwt|login", name):
                bad_cookies.append(f"{name} (missing {', '.join(flags)})")
        if bad_cookies:
            self.finding(title="Session cookie missing security flags", severity="low", host=base, url=base,
                         evidence="; ".join(bad_cookies)[:500], tags=["cookies"])
        return [{"check": "headers", "missing": missing}]

    async def cors(self, ctx: Context, base: str) -> list[dict[str, Any]]:
        out = []
        host = urlparse(base).hostname or ""
        origins = [f"https://{CANARY_HOST}", "null", f"https://{host}.{CANARY_HOST}",
                   f"https://{CANARY_HOST.split('.')[0]}{host}"]  # suffix/prefix-match bypasses
        for origin in origins:
            r = await ctx.http.get(base + "/", headers={"Origin": origin}, allow_redirects=False, max_body=1000)
            if not r:
                continue
            acao = r.headers.get("access-control-allow-origin", "")
            acac = r.headers.get("access-control-allow-credentials", "").lower() == "true"
            if acao == origin:
                sev = "high" if acac else "medium"
                if origin == "null":
                    sev = "medium" if acac else "low"
                self.finding(title=f"CORS misconfiguration: arbitrary origin reflected"
                                   f"{' with credentials' if acac else ''}", severity=sev, host=base, url=base,
                             evidence=f"Origin: {origin} -> ACAO: {acao}, ACAC: {acac}",
                             remediation="Validate Origin against a strict allowlist; never reflect blindly.",
                             tags=["cors"])
                out.append({"check": "cors", "origin": origin, "acao": acao, "credentials": acac})
                break
            if acao == "*" and acac:
                self.finding(title="CORS wildcard with credentials", severity="low", host=base, url=base,
                             evidence="ACAO: * with ACAC: true", tags=["cors"])
                break
        return out

    async def open_redirect(self, ctx: Context, base: str) -> list[dict[str, Any]]:
        out = []
        paths = ["/", "/login", "/logout", "/redirect", "/auth/login"]
        for path in paths:
            for payload in REDIRECT_PAYLOADS[:2]:
                qs = urlencode({p: payload for p in REDIRECT_PARAMS})
                url = f"{base}{path}?{qs}"
                r = await ctx.http.get(url, allow_redirects=False, max_body=5000)
                if not r:
                    continue
                loc = r.headers.get("location", "")
                refresh = re.search(r"http-equiv=[\"']?refresh[^>]+url=([^\"'>]+)", r.body, re.IGNORECASE)
                target = loc or (refresh.group(1) if refresh else "")
                if target and (urlparse(target if "//" in target else "//" + target).hostname or "") \
                        .endswith(CANARY_HOST):
                    # Narrow down which parameter is responsible
                    param = await self._which_param(ctx, base + path, payload)
                    self.finding(title="Open redirect", severity="medium", host=base,
                                 url=f"{base}{path}?{param or 'next'}={payload}",
                                 evidence=f"Location: {target}", tags=["redirect"],
                                 remediation="Only redirect to relative paths or an allowlist of hosts.")
                    out.append({"check": "open_redirect", "url": base + path, "param": param})
                    return out
        return out

    async def _which_param(self, ctx: Context, url: str, payload: str) -> str | None:
        for p in REDIRECT_PARAMS:
            r = await ctx.http.get(f"{url}?{urlencode({p: payload})}", allow_redirects=False, max_body=1000)
            if r and CANARY_HOST in r.headers.get("location", ""):
                return p
        return None

    async def git_exposure(self, ctx: Context, base: str) -> list[dict[str, Any]]:
        # Skip if the content phase already reported it for this host
        if any(f.get("host") == base and "git-exposure" in f.get("tags", [])
               for f in ctx.data("content").get("findings", [])):
            return []
        r = await ctx.http.get(base + "/.git/HEAD", allow_redirects=False, max_body=1000)
        if r and r.status == 200 and r.body.startswith("ref: refs/"):
            cfg = await ctx.http.get(base + "/.git/config", allow_redirects=False, max_body=5000)
            remote = re.search(r"url\s*=\s*(\S+)", cfg.body).group(1) if cfg and "[core]" in cfg.body and \
                re.search(r"url\s*=\s*(\S+)", cfg.body) else ""
            self.finding(title="Exposed .git repository", severity="high", host=base, url=base + "/.git/",
                         description="Source code and history can likely be downloaded (e.g. git-dumper).",
                         evidence=r.body.strip() + (f" | remote: {remote}" if remote else ""),
                         remediation="Block access to /.git in the web server config and remove it from the web root.",
                         tags=["git"])
            return [{"check": "git", "url": base + "/.git/HEAD"}]
        return []

    def _dirlist(self, host: str, url: str) -> None:
        self.finding(title="Directory listing enabled", severity="medium", host=host, url=url,
                     remediation="Disable autoindex / Options -Indexes.", tags=["dirlisting"])

    async def verify_takeovers(self, ctx: Context) -> None:
        for cand in ctx.data("dns").get("takeover_candidates", []):
            svc = cand.get("service")
            if not svc or cand.get("cname_nxdomain"):
                continue  # NXDOMAIN case already reported by the DNS phase
            fp = TAKEOVER[svc][1]
            for scheme in ("https", "http"):
                r = await ctx.http.get(f"{scheme}://{cand['host']}/", max_body=200_000)
                if r and fp.lower() in r.body.lower():
                    self.finding(title=f"Subdomain takeover likely ({svc})", severity="high", host=cand["host"],
                                 url=f"{scheme}://{cand['host']}/",
                                 description=f"CNAME -> {cand['cname']} and the response matches the "
                                             f"unclaimed-resource fingerprint for {svc}.",
                                 evidence=fp, remediation="Claim the resource or delete the DNS record.",
                                 tags=["takeover"])
                    break

    async def default_creds(self, ctx: Context) -> None:
        """SECURITY / SCOPE: performs real authentication attempts against HTTP Basic-auth admin panels.
        Can trigger account lockouts or alerts. Only enabled by explicit opt-in (--default-creds)."""
        candidates = [h["url"] for hits in ctx.data("content").get("results", {}).values() for h in hits
                      if h.get("category") == "admin-panel" and h["status"] == 401]
        candidates += [s["url"] + "/" for s in ctx.live_services() if s["status"] == 401]

        async def attempt(url: str) -> None:
            r = await ctx.http.get(url, allow_redirects=False, max_body=1000)
            if not r or r.status != 401 or "basic" not in r.headers.get("www-authenticate", "").lower():
                return
            for user, pw in DEFAULT_CREDS:
                tok = base64.b64encode(f"{user}:{pw}".encode()).decode()
                ar = await ctx.http.get(url, headers={"Authorization": f"Basic {tok}"},
                                        allow_redirects=False, max_body=1000)
                if ar and ar.status in (200, 301, 302):
                    self.finding(title="Default credentials accepted (HTTP Basic)", severity="critical",
                                 host=urlparse(url).hostname or url, url=url,
                                 evidence=f"{user}:{'*' * len(pw) if pw else '(empty)'} -> HTTP {ar.status}",
                                 remediation="Change the default credentials immediately.", tags=["auth"])
                    return

        await ctx.run_tasks("default creds", list(dict.fromkeys(candidates)), attempt)
