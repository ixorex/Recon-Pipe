"""Phase 1 - Subdomain enumeration (passive sources + DNS brute-force + wildcard detection)."""

from __future__ import annotations

import asyncio
import random
import string
from typing import Any
from urllib.parse import quote

from reconpipe.phases.base import Context, Phase
from reconpipe.utils import is_local_target, load_wordlist, normalize_host


class SubdomainPhase(Phase):
    name = "subdomain"
    title = "Subdomain Enumeration"

    async def run(self, ctx: Context) -> dict[str, Any]:
        d = ctx.domain
        if is_local_target(d):
            # Never send localhost / private IPs to public passive-DNS services.
            self.log.info("Local target %s: skipping subdomain enumeration", d)
            return {"domain": d, "wildcard": {"enabled": False, "ips": []}, "sources": {}, "errors": {},
                    "count": 1, "subdomains": {d: ["input"]}}
        sources: dict[str, set[str]] = {}
        errors: dict[str, str] = {}

        async def src(name: str, coro: Any) -> None:
            try:
                found = await coro
                sources[name] = {h for h in (normalize_host(x) for x in found) if h and ctx.in_scope(h)}
                self.log.info("%s: %d subdomains", name, len(sources[name]))
            except Exception as e:  # noqa: BLE001 - a dead API must not stop enumeration
                errors[name] = repr(e)
                sources[name] = set()
                self.log.warning("%s source failed: %s", name, e)

        passive = [src("crtsh", self.crtsh(ctx)), src("hackertarget", self.hackertarget(ctx)),
                   src("alienvault", self.otx(ctx))]
        if ctx.cfg.api_key("securitytrails"):
            passive.append(src("securitytrails", self.securitytrails(ctx)))
        else:
            self.log.info("SecurityTrails skipped (no API key)")
        if ctx.progress:
            t = ctx.progress.add_task("  passive sources", total=None)
        await asyncio.gather(*passive)
        if ctx.progress:
            ctx.progress.remove_task(t)

        wildcard = await self.detect_wildcard(ctx, d)
        if wildcard["enabled"]:
            self.log.warning("Wildcard DNS detected for *.%s -> %s", d, ", ".join(wildcard["ips"]))
            self.finding(title="Wildcard DNS record", severity="info", host=d,
                         description="Random subdomains resolve. Brute-force results matching the wildcard "
                                     "IPs were discarded.", evidence=", ".join(wildcard["ips"]))

        sub_cfg = ctx.cfg.section("subdomain")
        brute: set[str] = set()
        if sub_cfg.get("bruteforce", True):
            brute = await self.bruteforce(ctx, d, wildcard, sub_cfg)
        sources["bruteforce"] = brute

        all_subs: dict[str, list[str]] = {}
        for name, hosts in sources.items():
            for h in hosts:
                all_subs.setdefault(h, []).append(name)
        all_subs.setdefault(d, []).append("input")

        return {
            "domain": d,
            "wildcard": wildcard,
            "sources": {k: len(v) for k, v in sources.items()},
            "errors": errors,
            "count": len(all_subs),
            "subdomains": dict(sorted(all_subs.items())),
        }

    # ----- passive sources ------------------------------------------------------------
    async def crtsh(self, ctx: Context) -> list[str]:
        data = None
        for _ in range(3):  # crt.sh is flaky; retry a couple of times
            data = await ctx.http.get_json(f"https://crt.sh/?q=%25.{quote(ctx.domain)}&output=json")
            if data is not None:
                break
            await asyncio.sleep(2)
        out: list[str] = []
        for row in data or []:
            out.extend(str(row.get("name_value", "")).splitlines())
            out.append(str(row.get("common_name", "")))
        return out

    async def hackertarget(self, ctx: Context) -> list[str]:
        r = await ctx.http.get(f"https://api.hackertarget.com/hostsearch/?q={quote(ctx.domain)}", trusted=True)
        if not r or r.status != 200 or "error" in r.body[:100].lower() or "API count" in r.body:
            return []
        return [line.split(",")[0] for line in r.body.splitlines() if "," in line]

    async def otx(self, ctx: Context) -> list[str]:
        headers = {}
        if key := ctx.cfg.api_key("otx"):
            headers["X-OTX-API-KEY"] = key
        data = await ctx.http.get_json(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{quote(ctx.domain)}/passive_dns",
            headers=headers)
        return [str(x.get("hostname", "")) for x in (data or {}).get("passive_dns", [])]

    async def securitytrails(self, ctx: Context) -> list[str]:
        key = ctx.cfg.api_key("securitytrails")
        data = await ctx.http.get_json(
            f"https://api.securitytrails.com/v1/domain/{quote(ctx.domain)}/subdomains?children_only=false",
            headers={"APIKEY": key or "", "Accept": "application/json"})
        return [f"{s}.{ctx.domain}" for s in (data or {}).get("subdomains", [])]

    # ----- wildcard + brute force -----------------------------------------------------
    async def detect_wildcard(self, ctx: Context, d: str) -> dict[str, Any]:
        ips: set[str] = set()
        hits = 0
        for _ in range(3):
            label = "".join(random.choices(string.ascii_lowercase + string.digits, k=16))
            a = await ctx.dns.query(f"{label}.{d}", "A")
            if a:
                hits += 1
                ips.update(a)
        return {"enabled": hits >= 2, "ips": sorted(ips)}

    async def bruteforce(self, ctx: Context, d: str, wildcard: dict[str, Any],
                         sub_cfg: dict[str, Any]) -> set[str]:
        words = load_wordlist(sub_cfg.get("wordlist"), "subdomains.txt")
        words = words[: int(sub_cfg.get("max_bruteforce", 5000))]
        wild_ips = set(wildcard["ips"]) if wildcard["enabled"] else set()

        async def check(w: str) -> str | None:
            name = f"{w}.{d}"
            a = await ctx.dns.query(name, "A")
            if not a:
                a = await ctx.dns.query(name, "CNAME")
                return name if a else None
            if wild_ips and set(a) <= wild_ips:
                return None  # wildcard false positive
            return name

        res = await ctx.run_tasks("DNS brute-force", words, check)
        return {h for h in res if h and ctx.in_scope(h)}
