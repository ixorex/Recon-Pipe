"""Phase 8 - Dependency scanning: what the target runs on and relies on.

Builds a software inventory (server software, frameworks, CMS, JavaScript libraries and, when exposed,
full package manifests) with versions, from:
  * fingerprint results (headers, meta generators, HTML)   * every Server / X-Powered-By token
  * port-scan service banners (OpenSSH, FTP, SMTP, MySQL)   * JS library version headers
  * script URLs incl. third-party CDNs (jquery-3.4.1.min.js, /npm/pkg@1.2.3/)
  * exposed package.json / package-lock.json / yarn.lock / composer.lock / requirements.txt / Gemfile.lock

Only GET requests for the six manifest paths per origin are sent (deps.manifests: false disables them).
The CVE phase maps this inventory to known vulnerabilities.
"""

from __future__ import annotations

from typing import Any

from reconpipe.deps import (
    FINGERPRINT_ALIASES,
    MANIFESTS,
    Inventory,
    from_banner,
    from_header,
    from_script_url,
    make,
    parse_manifest,
)
from reconpipe.phases.base import Context, Phase


class DepsPhase(Phase):
    name = "deps"
    title = "Dependency Scanning"
    requires = ("fingerprint",)

    async def run(self, ctx: Context) -> dict[str, Any]:
        inv = Inventory()

        # 1. Fingerprinted technologies with a version
        for h in ctx.data("fingerprint").get("hosts", []):
            for tech, info in (h.get("technologies") or {}).items():
                if info.get("version"):
                    inv.add(make(FINGERPRINT_ALIASES.get(tech, tech), info["version"], "fingerprint", h["url"]))

        # 2. Every version token in server-identifying headers of live services
        for s in ctx.live_services():
            hdrs = s.get("headers") or {}
            for hname in ("server", "x-powered-by", "x-aspnet-version", "via"):
                for name, ver in from_header(hdrs.get(hname, "")):
                    inv.add(make(name, ver, f"header:{hname}", s["url"]))

        # 3. Port-scan banners
        for host in ctx.data("ports").get("hosts", []):
            for o in host.get("open", []):
                for name, ver in from_banner(o.get("banner", ""), o.get("port")):
                    inv.add(make(name, ver, f"banner:{o.get('port')}/tcp", host["ip"]))

        # 4. JavaScript: library headers inside first-party files, and every script URL
        js = ctx.data("js")
        for f in js.get("files", []):
            for name, ver in f.get("libraries", []):
                inv.add(make(name, ver, "js-header", f["host"]))
        for base, urls in (js.get("script_srcs") or {}).items():
            for u in urls:
                for name, ver in from_script_url(u):
                    inv.add(make(name, ver, "script-url", base))

        # 5. Exposed package manifests
        manifests: list[dict[str, Any]] = []
        if ctx.cfg.section("deps").get("manifests", True):
            jobs = [(b, p) for b in ctx.live_base_urls() for p in MANIFESTS]

            async def fetch(job: tuple[str, str]) -> dict[str, Any] | None:
                base, path = job
                r = await ctx.http.get(base + path, allow_redirects=False, max_body=5_000_000)
                if not r or r.status != 200 or "text/html" in r.headers.get("content-type", ""):
                    return None
                entries = parse_manifest(path, r.body)
                if entries is None:
                    return None
                return {"base": base, "path": path, "url": base + path, "entries": entries}

            manifests = await ctx.run_tasks("dependency manifests", jobs, fetch)
            for m in manifests:
                for eco, pkg, ver, approx in m["entries"]:
                    inv.add(make(pkg, ver, f"manifest:{m['path']}", m["base"], ecosystem=eco, package=pkg,
                                 approximate=approx))
                self.finding(title=f"Exposed dependency manifest: {m['path']}",
                             severity=MANIFESTS[m["path"]][2], host=m["base"], url=m["url"],
                             description=f"Lists {len(m['entries'])} dependencies with versions, giving "
                                         "attackers an exact map of vulnerable packages to target.",
                             evidence=", ".join(f"{p}@{v}" for _, p, v, _ in m["entries"][:15]),
                             remediation="Remove build/manifest files from the web root or deny access to them.",
                             tags=["deps", "dependency-manifest"])

        deps = [d.to_dict() for d in inv.list()]
        if deps:
            names = ", ".join(f"{d['name']} {d['version']}" for d in deps[:20])
            self.finding(title="Software dependency inventory", severity="info", host=ctx.domain,
                         description=f"{len(deps)} versioned components identified (see the dependencies "
                                     "section / 08_deps.json). Versions are matched to CVEs in the next phase.",
                         evidence=names + (" ..." if len(deps) > 20 else ""), tags=["deps"])
        return {
            "dependencies": deps,
            "manifests": [{k: m[k] for k in ("url", "path")} | {"count": len(m["entries"])} for m in manifests],
            "stats": {"dependencies": len(deps), "manifests": len(manifests),
                      "client_side": sum(1 for d in deps if d["client_side"])},
        }
