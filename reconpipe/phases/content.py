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
    (r"(wp-config\.php\.|config\.(php|yml|yaml|json|inc)|settings\.py|web\.config|appsettings\.json|"
     r"database\.yml|\.htpasswd|\.npmrc|\.dockercfg|docker-compose\.ya?ml|credentials)", "config-file", "high",
     None),
    (r"(phpinfo\.php|info\.php)$", "phpinfo", "medium", r"phpinfo\(\)|PHP Version"),
    (r"(server-status|server-info)$", "apache-status", "medium", r"Apache Server (Status|Information)"),
    (r"(actuator(/env|/heapdump|/mappings)?|actuator/health)$", "spring-actuator", "medium", None),
    (r"/(metrics|prometheus)$", "metrics", "low", r"^# (HELP|TYPE) "),
    (r"(swagger(-ui)?(\.html)?|api-docs|openapi\.json|swagger\.json|graphql|graphiql)$", "api-docs", "low", None),
    (r"(admin|administrator|wp-admin|wp-login\.php|manager/html|phpmyadmin|adminer\.php|cpanel|console|"
     r"login|dashboard|jenkins|grafana|kibana)", "admin-panel", "info", None),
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

        for base in targets:
            calib = await self._calibrate(ctx, base)
            paths = list(dict.fromkeys(words + robots.get(base, [])))

            async def check(p: str, base: str = base, calib: set = calib) -> dict[str, Any] | None:
                url = f"{base}/{p.lstrip('/')}"
                r = await ctx.http.get(url, allow_redirects=False, max_body=65_536)
                if r is None or r.status in (404, 400, 410, 429, 500, 502, 503, 504):
                    return None
                if _sig(r.status, r.body.replace(p, "")) in calib:
                    return None
                if r.status in (301, 302, 307, 308):
                    loc = r.headers.get("location", "")
                    # Directory redirect (/admin -> /admin/) is interesting; redirect to login/home is noise
                    if not loc.rstrip("/").endswith(p.rstrip("/")):
                        return None
                hit = {"url": url, "path": "/" + p.lstrip("/"), "status": r.status,
                       "length": len(r.body), "content_type": r.headers.get("content-type", "")}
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
                            title=f"Exposed {CAT_LABEL.get(cat, cat.replace('-', ' '))}: {hit['path']}", severity=hit["severity"],
                            host=base, url=url, evidence=f"HTTP {r.status}, {len(r.body)} bytes: "
                                                         f"{truncate(r.body.strip(), 160)!r}",
                            remediation="Remove the file from the web root or block access to it.",
                            tags=["content", cat])
                return hit

            res = await ctx.run_tasks(f"content {base}", paths, check)
            if len(res) > 0.5 * max(len(paths), 1):
                self.log.warning("%s: %d/%d paths returned content - likely catch-all, results discarded",
                                 base, len(res), len(paths))
                res = [r for r in res if r.get("severity") not in (None, "info")]
            results[base] = sorted(res, key=lambda x: x["path"])

        return {"results": results, "stats": {"hosts": len(targets), "paths": len(words),
                                              "hits": sum(len(v) for v in results.values())}}

    async def _calibrate(self, ctx: Context, base: str) -> set[tuple[int, int, str]]:
        sigs = set()
        for suffix in ("", ".php", ".bak", "/"):
            rnd = "".join(random.choices(string.ascii_lowercase, k=12)) + suffix
            r = await ctx.http.get(f"{base}/{rnd}", allow_redirects=False, max_body=65_536)
            if r is not None and r.status != 404:
                sigs.add(_sig(r.status, r.body.replace(rnd, "")))
        return sigs
