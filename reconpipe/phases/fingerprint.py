"""Phase 4 - Technology fingerprinting from headers, cookies, HTML, meta tags and common files."""

from __future__ import annotations

import re
from typing import Any

from reconpipe.phases.base import Context, Phase
from reconpipe.techdb import TECH

META_RE = re.compile(r"<meta\s+[^>]*?name=[\"']([^\"']+)[\"'][^>]*?content=[\"']([^\"']*)[\"']", re.IGNORECASE)
SCRIPT_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.IGNORECASE)
COMMON_FILES = ["/robots.txt", "/sitemap.xml", "/.well-known/security.txt"]
# Version-disclosing headers worth flagging
LEAKY_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"]

_COMPILED: dict[str, dict[str, Any]] = {}


def _c(p: str) -> re.Pattern[str]:
    return re.compile(p, re.IGNORECASE)


for _name, _sig in TECH.items():
    _COMPILED[_name] = {
        "headers": {k.lower(): _c(v) for k, v in _sig.get("headers", {}).items()},
        "cookies": {k: _c(v) for k, v in _sig.get("cookies", {}).items()},
        "html": [_c(p) for p in _sig.get("html", [])],
        "meta": {k.lower(): _c(v) for k, v in _sig.get("meta", {}).items()},
        "script": [_c(p) for p in _sig.get("script", [])],
    }


def fingerprint(headers: dict[str, str], cookies: list[str], body: str) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    metas = {k.lower(): v for k, v in META_RE.findall(body)}
    scripts = SCRIPT_RE.findall(body)
    cookie_names = [c.split("=", 1)[0].strip() for c in cookies]

    def hit(name: str, via: str, m: re.Match[str] | None) -> None:
        ver = m.group(1) if m and m.re.groups and m.group(1) else None
        e = found.setdefault(name, {"categories": TECH[name]["cats"], "version": None, "evidence": []})
        if ver and not e["version"]:
            e["version"] = ver
        if via not in e["evidence"]:
            e["evidence"].append(via)

    for name, sig in _COMPILED.items():
        for h, rx in sig["headers"].items():
            if h in headers and (m := rx.search(headers[h])):
                hit(name, f"header:{h}", m)
        for ck, rx in sig["cookies"].items():
            if any(cn.startswith(ck) for cn in cookie_names):
                hit(name, f"cookie:{ck}", None)
        for rx in sig["html"]:
            if m := rx.search(body):
                hit(name, "html", m)
        for mk, rx in sig["meta"].items():
            if mk in metas and (m := rx.search(metas[mk])):
                hit(name, f"meta:{mk}", m)
        for rx in sig["script"]:
            for s in scripts:
                if m := rx.search(s):
                    hit(name, "script", m)
                    break
    # Resolve implies
    for name in list(found):
        for imp in TECH[name].get("implies", []):
            if imp not in found and imp in TECH:
                found[imp] = {"categories": TECH[imp]["cats"], "version": None, "evidence": [f"implied:{name}"]}
    return found


class FingerprintPhase(Phase):
    name = "fingerprint"
    title = "Technology Fingerprinting"
    requires = ("probe",)

    async def run(self, ctx: Context) -> dict[str, Any]:
        targets = ctx.live_base_urls()
        services = {s["url"].rstrip("/"): s for s in ctx.live_services()}

        async def work(base: str) -> dict[str, Any]:
            r = await ctx.http.get(base + "/", max_body=1_000_000)
            headers = r.headers if r else services.get(base, {}).get("headers", {})
            cookies = r.cookies if r else services.get(base, {}).get("cookies", [])
            body = r.body if r else ""
            techs = fingerprint(headers, cookies, body)
            files: dict[str, Any] = {}
            for path in COMMON_FILES:
                fr = await ctx.http.get(base + path, allow_redirects=False, max_body=500_000)
                if fr and fr.status == 200 and not _looks_like_html_404(fr.body, path):
                    files[path] = self._parse_common_file(path, fr.body)
            # Path-based confirmations (e.g. /wp-login.php)
            for tname, sig in TECH.items():
                for p in sig.get("paths", []):
                    if tname in techs:
                        continue
                    pr = await ctx.http.get(base + p, allow_redirects=False, max_body=50_000)
                    if pr and pr.status in (200, 401, 403) and tname.lower().split()[0] in pr.body.lower():
                        techs[tname] = {"categories": sig["cats"], "version": None, "evidence": [f"path:{p}"]}
            leaky = {h: headers[h] for h in LEAKY_HEADERS if h in headers and re.search(r"\d", headers[h])}
            if leaky:
                self.finding(title="Version disclosure in HTTP headers", severity="info", host=base, url=base,
                             evidence="; ".join(f"{k}: {v}" for k, v in leaky.items()),
                             remediation="Suppress version banners (server_tokens off, expose_php Off, etc.).",
                             tags=["disclosure"])
            if "/.well-known/security.txt" not in files and base.startswith("https"):
                pass  # absence of security.txt is informational only; not reported per host to limit noise
            return {"url": base, "technologies": techs, "files": files}

        results = await ctx.run_tasks("fingerprinting", targets, work)
        summary: dict[str, dict[str, Any]] = {}
        for r in results:
            for t, info in r["technologies"].items():
                s = summary.setdefault(t, {"categories": info["categories"], "hosts": [], "versions": []})
                s["hosts"].append(r["url"])
                if info["version"] and info["version"] not in s["versions"]:
                    s["versions"].append(info["version"])
        by_cat: dict[str, list[str]] = {}
        for t, s in summary.items():
            for c in s["categories"]:
                by_cat.setdefault(c, []).append(t)
        return {"hosts": results, "summary": summary, "by_category": by_cat}

    @staticmethod
    def _parse_common_file(path: str, body: str) -> dict[str, Any]:
        body = body[:200_000]
        if path == "/robots.txt":
            dis = [ln.split(":", 1)[1].strip() for ln in body.splitlines()
                   if ln.lower().startswith(("disallow:", "allow:")) and ":" in ln]
            sm = [ln.split(":", 1)[1].strip() for ln in body.splitlines() if ln.lower().startswith("sitemap:")]
            return {"paths": [p for p in dis if p][:500], "sitemaps": sm}
        if path == "/sitemap.xml":
            return {"urls": re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", body)[:500]}
        return {"content": body[:4000]}


def _looks_like_html_404(body: str, path: str) -> bool:
    """Soft-404 guard: robots/security.txt served as an HTML page is almost always a catch-all."""
    head = body.lstrip()[:200].lower()
    return path.endswith(".txt") and (head.startswith("<!doctype html") or head.startswith("<html"))
