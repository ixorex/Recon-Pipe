"""Phase 5 - Lightweight async TCP connect scan (top-N ports) with banner grabbing."""

from __future__ import annotations

import asyncio
import ipaddress
import re
from typing import Any

from reconpipe.phases.base import Context, Phase
from reconpipe.signatures import COMMON_SERVICES, RISKY_PORTS, TOP_PORTS, cdn_from_ip

HTTPISH = {80, 81, 3000, 5000, 7070, 8000, 8008, 8080, 8081, 8888, 9000, 5601, 9200}
BANNER_PROBES = {
    # Polite probes that elicit a banner from services that wait for the client to speak first.
    "http": b"HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: ReconPipe\r\n\r\n",
    "redis": b"PING\r\n",
}
NONPRINT = re.compile(r"[^\x20-\x7e\r\n\t]")


class PortScanPhase(Phase):
    name = "ports"
    title = "Port Scanning"
    requires = ("dns",)

    async def run(self, ctx: Context) -> dict[str, Any]:
        cfg = ctx.cfg.section("ports")
        ports = TOP_PORTS[: int(cfg.get("top", 100))]
        ct, bt = float(cfg.get("connect_timeout", 2.0)), float(cfg.get("banner_timeout", 2.0))
        scan_cdn = bool(cfg.get("scan_cdn", False))
        sem = asyncio.Semaphore(int(cfg.get("concurrency", 300)))

        by_ip: dict[str, list[str]] = ctx.data("dns").get("by_ip", {})
        ips = [ip for ip in by_ip if ":" not in ip]  # IPv4 only by default
        blocked = [ip for ip in ips if not ctx.ip_allowed(ip)]
        if blocked:
            self.log.warning("Not scanning %d private/loopback IPs of a public target: %s "
                             "(--allow-private to include)", len(blocked), ", ".join(blocked[:5]))
            ips = [ip for ip in ips if ip not in blocked]
        skipped = [ip for ip in ips if cdn_from_ip(ip) and not scan_cdn]
        ips = [ip for ip in ips if ip not in skipped]
        if skipped:
            self.log.info("Skipping %d CDN IPs (set ports.scan_cdn: true to include)", len(skipped))

        async def scan(job: tuple[str, int]) -> dict[str, Any] | None:
            ip, port = job
            async with sem:
                await ctx.http.limiter.acquire()
                try:
                    r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), ct)
                except (OSError, asyncio.TimeoutError):
                    return None
                banner = ""
                try:
                    try:
                        data = await asyncio.wait_for(r.read(1024), bt)
                    except asyncio.TimeoutError:
                        data = b""
                    if not data:
                        probe = BANNER_PROBES["http"] if port in HTTPISH else \
                            BANNER_PROBES["redis"] if port == 6379 else None
                        if probe:
                            host = (by_ip.get(ip) or [ip])[0]
                            w.write(probe.replace(b"%s", host.encode()) if b"%s" in probe else probe)
                            await w.drain()
                            data = await asyncio.wait_for(r.read(1024), bt)
                    banner = NONPRINT.sub(".", data.decode("latin-1", errors="replace")).strip()[:300]
                except (OSError, asyncio.TimeoutError):
                    pass
                finally:
                    w.close()
                return {"ip": ip, "port": port, "service": _guess_service(port, banner), "banner": banner}

        jobs = [(ip, p) for ip in ips for p in ports]
        opens = await ctx.run_tasks(f"TCP scan ({len(ips)} IPs x {len(ports)} ports)", jobs, scan)

        hosts: dict[str, dict[str, Any]] = {}
        for o in sorted(opens, key=lambda x: (x["ip"], x["port"])):
            h = hosts.setdefault(o["ip"], {"ip": o["ip"], "hostnames": by_ip.get(o["ip"], []), "open": []})
            h["open"].append({k: o[k] for k in ("port", "service", "banner")})
            if o["port"] in RISKY_PORTS:
                title, sev = RISKY_PORTS[o["port"]]
                if o["port"] == 6379 and "NOAUTH" in o["banner"]:
                    sev = "medium"  # auth required
                ipobj = ipaddress.ip_address(o["ip"])
                if ipobj.is_loopback or ipobj.is_private:
                    # Reachable only from this machine / LAN: not an internet exposure.
                    sev, where = "info", "open on a loopback/private address (not internet-facing)"
                else:
                    where = "reachable from the internet"
                self.finding(title=title, severity=sev, host=o["ip"],
                             description=f"Port {o['port']}/tcp is {where}. "
                                         f"Hostnames: {', '.join(by_ip.get(o['ip'], [])[:5])}",
                             evidence=o["banner"] or "(no banner)", tags=["ports", "exposure"],
                             remediation="Restrict access with a firewall / security group or VPN.")
        return {"hosts": list(hosts.values()), "skipped_cdn_ips": skipped, "blocked_private_ips": blocked,
                "stats": {"ips_scanned": len(ips), "ports_per_ip": len(ports), "open": len(opens)}}


def _guess_service(port: int, banner: str) -> str:
    b = banner.lower()
    for key, name in (("ssh-", "ssh"), ("http/", "http"), ("smtp", "smtp"), ("ftp", "ftp"),
                      ("mysql", "mysql"), ("+pong", "redis"), ("-noauth", "redis"), ("imap", "imap"),
                      ("pop3", "pop3"), ("+ok", "pop3")):
        if key in b:
            return name
    return COMMON_SERVICES.get(port, "unknown")
