"""Phase 2 - DNS resolution & analysis: records, IP grouping, CDN/WAF, takeover candidates."""

from __future__ import annotations

import asyncio
import socket
from typing import Any

from reconpipe.phases.base import Context, Phase
from reconpipe.signatures import cdn_from_cname, cdn_from_ip, takeover_service
from reconpipe.utils import is_ip, is_local_target

HOST_RTYPES = ["A", "AAAA", "CNAME"]
ZONE_RTYPES = ["MX", "TXT", "NS"]


class DnsPhase(Phase):
    name = "dns"
    title = "DNS Resolution & Analysis"
    requires = ("subdomain",)

    async def run(self, ctx: Context) -> dict[str, Any]:
        if is_local_target(ctx.domain):
            return await self._local(ctx)
        subs =list(ctx.data("subdomain").get("subdomains", {}).keys()) or [ctx.domain]

        async def resolve(host: str) -> dict[str, Any]:
            rec: dict[str, Any] = {"host": host}
            for rt in HOST_RTYPES:
                rec[rt] = await ctx.dns.query(host, rt)
            # MX/TXT/NS on every name is expensive; only do it for the apex and names with CNAME-less
            # records at depth 1 (likely zone apexes / delegated zones).
            if host == ctx.domain or host.count(".") == ctx.domain.count(".") + 1:
                for rt in ZONE_RTYPES:
                    rec[rt] = await ctx.dns.query(host, rt)
            return rec

        records = await ctx.run_tasks("resolving", subs, resolve)

        resolved: dict[str, Any] = {}
        unresolved: list[str] = []
        by_ip: dict[str, list[str]] = {}
        cdn_hosts: dict[str, str] = {}
        takeover: list[dict[str, Any]] = []

        for rec in records:
            h = rec["host"]
            ips = rec["A"] + rec["AAAA"]
            cnames = rec["CNAME"]
            if not ips and not cnames:
                unresolved.append(h)
                continue
            cdn = next((c for c in (cdn_from_cname(x) for x in cnames) if c), None) or \
                next((c for c in (cdn_from_ip(ip) for ip in ips) if c), None)
            if cdn:
                cdn_hosts[h] = cdn
            rec["cdn"] = cdn
            resolved[h] = rec
            for ip in ips:
                by_ip.setdefault(ip, []).append(h)

            # Takeover candidates: CNAME into a third-party service
            for cn in cnames:
                svc = takeover_service(cn)
                dangling = await ctx.dns.nxdomain(cn) if (svc or not ips) else False
                if svc or dangling:
                    cand = {"host": h, "cname": cn, "service": svc, "cname_nxdomain": bool(dangling)}
                    takeover.append(cand)
                    if dangling:
                        self.finding(
                            title=f"Dangling CNAME - possible subdomain takeover{f' ({svc})' if svc else ''}",
                            severity="high" if svc else "medium", host=h,
                            description=f"{h} is a CNAME to {cn}, which returns NXDOMAIN. If the target "
                                        "resource can be registered by anyone, the subdomain can be taken over.",
                            evidence=f"{h} CNAME {cn} -> NXDOMAIN",
                            remediation="Remove the stale DNS record or reclaim the resource.",
                            tags=["takeover", "dns"])

        apex = resolved.get(ctx.domain, {})
        self._email_checks(ctx, apex)
        # Only judge DMARC when the apex actually resolves; otherwise a broken/sinkholed resolver
        # would produce a false "No DMARC" finding.
        dmarc = await self._dmarc_lookup(ctx) if apex else None
        if dmarc is None:
            self.log.warning("Apex did not resolve or DMARC lookup failed; skipping DMARC check")
            dmarc = []
        elif not any(t.lower().startswith("v=dmarc1") for t in dmarc):
            self.finding(title="No DMARC record", severity="low", host=ctx.domain,
                         description="Domain has no DMARC policy, which makes email spoofing easier.",
                         remediation="Publish a _dmarc TXT record (start with p=none, move to reject).",
                         tags=["email", "dns"])

        return {
            "resolved": resolved,
            "unresolved": sorted(unresolved),
            "by_ip": {ip: sorted(hs) for ip, hs in sorted(by_ip.items(), key=lambda x: -len(x[1]))},
            "cdn": cdn_hosts,
            "takeover_candidates": takeover,
            "dmarc": dmarc,
            "stats": {"resolved": len(resolved), "unresolved": len(unresolved), "unique_ips": len(by_ip)},
        }

    async def _local(self, ctx: Context) -> dict[str, Any]:
        """localhost / IP literal: resolve through the OS (hosts file), skip zone and email checks."""
        h = ctx.domain
        ips: list[str] = [h] if is_ip(h) else []
        if not ips:
            try:
                infos = await asyncio.get_running_loop().getaddrinfo(h, None, type=socket.SOCK_STREAM)
                ips = sorted({i[4][0] for i in infos})
            except OSError as e:
                self.log.warning("Could not resolve %s: %s", h, e)
        rec = {"host": h, "A": [ip for ip in ips if ":" not in ip], "AAAA": [ip for ip in ips if ":" in ip],
               "CNAME": [], "cdn": None}
        resolved = {h: rec} if ips else {}
        return {"resolved": resolved, "unresolved": [] if ips else [h],
                "by_ip": {ip: [h] for ip in ips}, "cdn": {}, "takeover_candidates": [], "dmarc": [],
                "stats": {"resolved": len(resolved), "unresolved": 0 if ips else 1, "unique_ips": len(ips)}}

    async def _dmarc_lookup(self, ctx: Context) -> list[str] | None:
        """DMARC TXT for the target, falling back to parent domains like a mail receiver would
        (RFC 7489 6.6.3), so a subdomain target is not flagged when its parent has a policy.
        Stops at two labels (approximate organizational domain, no public-suffix list)."""
        labels = ctx.domain.split(".")
        for i in range(0, max(len(labels) - 1, 1)):
            name = ".".join(labels[i:])
            recs = await ctx.dns.query_strict(f"_dmarc.{name}", "TXT")
            if recs is None:
                return None
            if any(t.lower().startswith("v=dmarc1") for t in recs):
                return recs
        return []

    def _email_checks(self, ctx: Context, apex: dict[str, Any]) -> None:
        txt = apex.get("TXT", [])
        spf = [t for t in txt if t.lower().startswith("v=spf1")]
        if apex.get("MX") and not spf:
            self.finding(title="No SPF record", severity="low", host=ctx.domain,
                         description="Domain receives mail (MX present) but publishes no SPF record.",
                         remediation="Publish an SPF TXT record ending in -all or ~all.", tags=["email", "dns"])
        for s in spf:
            if s.rstrip().endswith("+all"):
                self.finding(title="Permissive SPF (+all)", severity="medium", host=ctx.domain,
                             description="SPF '+all' authorizes any server to send mail for the domain.",
                             evidence=s, tags=["email", "dns"])
