"""Phase 6 - Content discovery: path brute-force on live origins with soft-404 calibration."""

from __future__ import annotations

import hashlib
import random
import re
import string
from typing import Any

from reconpipe.phases.base import Context, Phase
from reconpipe.utils import load_wordlist, truncate

# (regex on path, category, severity, content validator regex or None)
RULES: list[tuple[str, str, str, str | None]] = [
    (r"/\.git/(HEAD|config)$", "git-exposure", "high", r"(ref: refs/|\[core\])"),
    (r"/\.env(\.\w+)?$", "env-file", "critical", r"^[A-Z_][A-Z0-9_]*\s*=", ),
    (r"/\.(svn|hg)/", "vcs-exposure", "high", None),
    (r"/\.DS_Store$", "metadata", "low", r"Bud1"),
    (r"\.(sql|sql\.gz|dump|db|sqlite3?)$", "database-backup", "critical", None),
    (r"\.(bak|old|orig|backup|save|swp|~)$", "backup-file", "high", None),
    (r"\.(zip|tar|tar\.gz|tgz|rar|7z)$", "archive", "high", None),
    ((r"(wp-config\.php\.|config\.(php|yml|yaml|json|inc)|settings\.py|web\.config|appsettings\.json|"
     r"database\.yml|\.htpasswd|\.npmrc|\.dockercfg|docker-compose\.ya?ml|credentials)"), "config-file", "high",
     None),
    (r"(phpinfo\.php|info\.php)$", "phpinfo", "medium", r"phpinfo\(\)|PHP Version"),
    (r"(server-status|server-info)$", "apache-status", "medium", r"Apache Server (Status|Information)"),
    (r"(actuator(/env|/heapdump|/mappings)?|actuator/health)$", "spring-actuator", "medium", None),
    (r"/(metrics|prometheus)$", "metrics", "low", r"^# (HELP|TYPE) "),
    (r"(swagger(-ui)?(\.html)?|api-docs|openapi\.json|swagger\.json|graphql|graphiql)$", "api-docs", "low", None),
    ((r"(admin|administrator|wp-admin|wp-login\.php|manager/html|phpmyadmin|adminer\.php|cpanel|console|"
     r"login|dashboard|jenkins|grafana|kibana)"), "admin-panel", "info", None),
    (r"(\.well-known/|crossdomain\.xml|clientaccesspolicy\.xml)", "metadata", "info", None),
    (r"(debug|trace\.axd|elmah\.axd|_profiler|__debug__)", "debug", "medium", None),
]
CAT_LABEL = {"git-exposure": "Git repository", "vcs-exposure": "VCS metadata", "env-file": ".env file",
             "database-backup": "database backup", "backup-file": "backup file", "config-file": "config file",
             "phpinfo": "phpinfo()", "apache-status": "Apache status page", "spring-actuator": "Spring Actuator",
             "api-docs": "API documentation", "metrics": "Prometheus metrics", "admin-panel": "admin panel", "debug": "debug endpoint"}
_RULES = [(re.compile(p, re.IGNORECASE), c, s, re.compile(v, re.MULTILINE) if v else None) for p, c, s, v in RULES]


def classify(path: str) -> tuple[str, str, re.Pattern[str] | None] | None:
    for rx, cat, sev, val in _RULES:
        if rx.search(path):
            return cat, sev, val
    return None


_LISTING = re.compile(r"<title>\s*(Index of /|Directory listing for|listing directory /)", re.IGNORECASE)


def _is_dir(hit: dict[str, Any]) -> bool:
    """A content hit worth recursing into: a directory listing, a /dir/ redirect or a slash path."""
    last = hit["path"].rstrip("/").rsplit("/", 1)[-1]
    if "." in last:
        return False
    return bool(hit.get("listing") or hit["path"].endswith("/") or hit["status"] in (301, 302, 307, 308)
                or (hit["status"] == 403 and not hit.get("category")))


def _sig(status: int, body: str) -> tuple[int, int, str]:
    # Normalize: strip numbers/the random token so dynamic 404 pages still hash the same.
    norm = re.sub(r"\d+", "", body)[:5000]
    return status, len(body) // 50, hashlib.md5(norm.encode(), usedforsecurity=False).hexdigest()


class ContentPhase(Phase):
    name = "content"
    title = "Content Discovery"
    requires = ("probe",)

    async def run(self, ctx: Context) -> dict[str, Any]:
        cfg = ctx.cfg.section("content")
        words = load_wordlist(cfg.get("wordlist"), "common_paths.txt")
        for ext in cfg.get("extensions") or []:
            words += [f"{w}.{ext.lstrip('.')}" for w in list(words) if "." not in w]
        targets = ctx.live_base_urls()[: int(cfg.get("max_hosts", 50))]

        # Add robots.txt Disallow entries discovered in the fingerprint phase
        robots: dict[str, list[str]] = {}
        for h in ctx.data("fingerprint").get("hosts", []):
            paths = (h.get("files", {}).get("/robots.txt") or {}).get("paths", [])
            robots[h["url"]] = [p.lstrip("/") for p in paths if "*" not in p and p not in ("/", "")]

        results: dict[str, list[dict[str, Any]]] = {}

        depth = int(cfg.get("recursive_depth", 0))
        sub_words = words[: int(cfg.get("recursive_words", 300))]

        for base in targets:
            calib = await self._calibrate(ctx, base)
            paths = list(dict.fromkeys(words + robots.get(base, [])))
            res = await ctx.run_tasks(f"content {base}", paths,
                                      lambda p, base=base, calib=calib: self._check(ctx, base, p, calib))
            if len(res) > 0.5 * max(len(paths), 1):
                self.log.warning("%s: %d/%d paths returned content - likely catch-all, results discarded",
                                 base, len(res), len(paths))
                res = [r for r in res if r.get("severity") not in (None, "info")]
            # Full blast: recurse into discovered directories (e.g. /ftp/ -> /ftp/backup.bak)
            expanded: set[str] = set()
            for level in range(depth):
                dirs = [h["path"].rstrip("/") for h in res if _is_dir(h) and h["path"] not in expanded
                        and h["path"].count("/") <= level + 2]
                if not dirs:
                    break
                for d in dirs[:20]:
                    expanded.add(d + "/")
                    expanded.add(d)
                    dcal = await self._calibrate(ctx, base, prefix=d)
                    known = {h["path"] for h in res}
                    sub = [f"{d}/{w.lstrip('/')}" for w in sub_words if f"{d}/{w.lstrip('/')}" not in known]
                    found = await ctx.run_tasks(f"content {base}{d}/ (depth {level + 1})", sub,
                                                lambda p, base=base, dcal=dcal: self._check(ctx, base, p, dcal))
                    if len(found) > 0.5 * max(len(sub), 1):
                        found = [r for r in found if r.get("severity") not in (None, "info")]
                    for h in found:
                        h["depth"] = level + 1
                    res += found
            results[base] = sorted(res, key=lambda x: x["path"])

        return {"results": results, "stats": {"hosts": len(targets), "paths": len(words),
                                              "hits": sum(len(v) for v in results.values())}}

    async def _check(self, ctx: Context, base: str, p: str, calib: set) -> dict[str, Any] | None:
        url = f"{base}/{p.lstrip('/')}"
        r = await ctx.http.get(url, allow_redirects=False, max_body=65_536)
        if r is None or r.status in (404, 400, 410, 429, 500, 502, 503, 504):
            return None
        # Remove the requested path (servers echo it in 404 pages) exactly like _calibrate does.
        if _sig(r.status, r.body.replace(p.lstrip("/"), "")) in calib:
            return None
        if r.status in (301, 302, 307, 308):
            loc = r.headers.get("location", "")
            # Directory redirect (/admin -> /admin/) is interesting; redirect to login/home is noise
            if not loc.rstrip("/").endswith(p.rstrip("/").rsplit("/", 1)[-1]):
                return None
        hit = {"url": url, "path": "/" + p.lstrip("/"), "status": r.status,
               "length": len(r.body), "content_type": r.headers.get("content-type", ""),
               "listing": bool(r.status == 200 and _LISTING.search(r.body[:5000]))}
        cls = classify(hit["path"])
        if cls:
            cat, sev, validator = cls
            hit["category"] = cat
            if r.status == 200 and (validator is None or validator.search(r.body)):
                if validator is None and cat in ("env-file", "git-exposure") and \
                        "text/html" in hit["content_type"]:
                    sev = "info"
                hit["severity"] = sev
            else:
                hit["severity"] = "info"  # 401/403 or failed validation: exists but not readable
            if hit["severity"] != "info" or cat == "admin-panel":
                self.finding(
                    title=f"Exposed {CAT_LABEL.get(cat, cat.replace('-', ' '))}: {hit['path']}",
                    severity=hit["severity"], host=base, url=url,
                    evidence=f"HTTP {r.status}, {len(r.body)} bytes: {truncate(r.body.strip(), 160)!r}",
                    remediation="Remove the file from the web root or block access to it.",
                    tags=["content", cat])
        return hit

    async def _calibrate(self, ctx: Context, base: str, prefix: str = "") -> set[tuple[int, int, str]]:
        """Soft-404 signatures for random paths under base+prefix (prefix: a directory such as /ftp)."""
        sigs = set()
        for suffix in ("", ".php", ".bak", "/"):
            rnd = f"{prefix.strip('/')}/" * bool(prefix.strip("/")) + \
                "".join(random.choices(string.ascii_lowercase, k=12)) + suffix
            r = await ctx.http.get(f"{base}/{rnd}", allow_redirects=False, max_body=65_536)
            if r is not None and r.status != 404:
                sigs.add(_sig(r.status, r.body.replace(rnd, "")))
        return sigs
