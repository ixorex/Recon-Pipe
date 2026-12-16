"""Phase 9 - CVE mapping: match the dependency inventory against current public vulnerability data.

Sources: OSV.dev (npm/PyPI/Packagist/RubyGems packages and JS libraries), NVD CVE API 2.0 (server
software by CPE + version range) and CISA KEV (known exploited in the wild). Lookups are cached on disk.
Only product names and versions leave the machine; nothing is sent to the target. Disable with
--no-cve / cve.enabled: false for fully offline runs.
"""

from __future__ import annotations

from typing import Any

from reconpipe.cve import SEVERITIES, CveClient, max_severity, version_key
from reconpipe.phases.base import Context, Phase


class CvePhase(Phase):
    name = "cve"
    title = "CVE Mapping"
    requires = ("deps",)

    async def run(self, ctx: Context) -> dict[str, Any]:
        if not ctx.cfg.section("cve").get("enabled", True):
            return {"skipped": True, "reason": "cve.enabled is false (--no-cve)", "dependencies": []}
        deps: list[dict[str, Any]] = ctx.data("deps").get("dependencies", [])
        if not deps:
            return {"dependencies": [], "stats": {"checked": 0, "vulnerable": 0, "cves": 0}}
        client = CveClient(ctx.cfg, ctx.http)
        kev = await client.kev()
        osv = await client.osv(deps)

        results = []
        for d in deps:
            vulns = list(osv.get(d["key"], []))
            if d.get("cpe") and not d.get("package"):
                for vp in str(d["cpe"]).split("|"):
                    vulns += await client.nvd(vp, d["version"]) or []
            # De-duplicate across sources/CPE aliases by CVE id, keep the richest record
            by_id: dict[str, dict[str, Any]] = {}
            for v in vulns:
                cur = by_id.get(v["id"])
                if cur is None or (not cur.get("fixed") and v.get("fixed")):
                    by_id[v["id"]] = v
            for v in by_id.values():
                k = kev.get(v["id"])
                v["kev"] = bool(k) or bool(v.pop("nvd_kev", False))
                v["ransomware"] = bool(k and k.get("ransomware"))
            vl = sorted(by_id.values(), key=lambda v: (not v["kev"], SEVERITIES.index(v["severity"])
                                                       if v["severity"] in SEVERITIES else 9,
                                                       -(v.get("score") or 0), v["id"]))
            results.append({**{k: d[k] for k in ("key", "name", "version", "ecosystem", "package", "cpe",
                                                 "client_side", "approximate", "hosts")},
                            "vulns": vl, "max_severity": max_severity([v["severity"] for v in vl]),
                            "kev": any(v["kev"] for v in vl)})
            if vl:
                self._finding(ctx, results[-1], int(ctx.cfg.section("cve").get("max_per_dependency", 25)))

        vulnerable = [r for r in results if r["vulns"]]
        return {
            "dependencies": results,
            "errors": client.errors,
            "cache": {"dir": str(client.cache.dir), "hits": client.cache.hits, "misses": client.cache.misses},
            "stats": {"checked": len(results), "vulnerable": len(vulnerable),
                      "cves": sum(len(r["vulns"]) for r in results),
                      "kev": sum(1 for r in results for v in r["vulns"] if v["kev"])},
        }

    def _finding(self, ctx: Context, r: dict[str, Any], limit: int) -> None:
        vl = r["vulns"]
        sev = "critical" if r["kev"] and not r["client_side"] else r["max_severity"]
        n = len(vl)
        fixed = sorted({f for v in vl for f in v.get("fixed", [])
                        if version_key(f) > version_key(r["version"])}, key=version_key)
        lines = []
        for v in vl[:limit]:
            score = f" {v['score']}" if v.get("score") is not None else ""
            tag = " [KNOWN EXPLOITED]" if v["kev"] else ""
            fix = f", fixed in {', '.join(v['fixed'][-2:])}" if v.get("fixed") else ""
            lines.append(f"{v['id']} ({v['severity']}{score}{fix}){tag}: {v['summary'][:140]}")
        if n > limit:
            lines.append(f"... and {n - limit} more (see 09_cve.json)")
        kev_n = sum(1 for v in vl if v["kev"])
        where = ", ".join(r["hosts"][:3]) or ctx.domain
        self.finding(
            title=f"{r['name']} {r['version']}: {n} known vulnerabilit{'y' if n == 1 else 'ies'}"
                  + (f" ({kev_n} actively exploited)" if kev_n else ""),
            severity=sev, host=r["hosts"][0] if r["hosts"] else ctx.domain, url=None,
            description=(f"{r['name']} {r['version']} ({'client-side library' if r['client_side'] else 'server side'}"
                         f", seen on {where}) matches {n} published vulnerabilities."
                         + (" CISA lists some as exploited in the wild: patch first." if kev_n else "")
                         + (" The version comes from a dependency range, so confirm the installed version."
                            if r["approximate"] else "")
                         + " Version detection is passive: back-ported distro patches can cause false positives."),
            evidence="\n".join(lines),
            remediation=(f"Upgrade {r['name']} to {fixed[-1]} or later (minimum fixed: {fixed[0]})." if fixed
                         else f"Upgrade {r['name']} to a current, supported release."),
            tags=["cve", "cve-client" if r["client_side"] else "cve-server"] + (["kev"] if kev_n else []))
