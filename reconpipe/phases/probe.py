"""Phase 3 - HTTP probing on 80/443/8080/8443: status, title, length, redirects, headers, TLS cert."""

from __future__ import annotations

import asyncio
import re
import ssl
from datetime import datetime, timezone
from html import unescape
from typing import Any
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtensionOID, NameOID

from reconpipe.phases.base import Context, Phase
from reconpipe.signatures import CDN_HEADERS, CDN_SERVER
from reconpipe.utils import truncate

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
SCHEMES = {80: ["http"], 443: ["https"], 8080: ["http", "https"], 8443: ["https", "http"]}


def origin(url: str) -> str:
    p = urlparse(url)
    port = p.port
    default = (p.scheme == "http" and port in (None, 80)) or (p.scheme == "https" and port in (None, 443))
    return f"{p.scheme}://{p.hostname}" + ("" if default else f":{port}")


def detect_cdn_headers(headers: dict[str, str]) -> str | None:
    for name, keys in CDN_HEADERS.items():
        if any(k in headers for k in keys):
            return name
    server = headers.get("server", "").lower()
    for k, v in CDN_SERVER.items():
        if k in server:
            return v
    return None


async def fetch_cert(host: str, port: int, timeout: float) -> dict[str, Any] | None:
    """Grab and parse the peer certificate without validating it, then separately record
    whether it validates against the system trust store."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # SECURITY: intentional - we inspect the cert, we don't trust it.
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ctx, server_hostname=host),
                                      timeout)
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        return None
    try:
        sslobj = w.get_extra_info("ssl_object")
        der = sslobj.getpeercert(binary_form=True) if sslobj else None
        proto = sslobj.version() if sslobj else None
        cipher = sslobj.cipher()[0] if sslobj and sslobj.cipher() else None
    finally:
        w.close()
    if not der:
        return None
    try:
        cert = x509.load_der_x509_certificate(der)
    except ValueError:
        return {"error": "unparseable certificate"}

    def cn(name: x509.Name) -> str | None:
        attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        return str(attrs[0].value) if attrs else None

    try:
        sans = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value \
            .get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    nb = cert.not_valid_before_utc
    na = cert.not_valid_after_utc
    now = datetime.now(timezone.utc)

    valid, verify_error = True, None
    vctx = ssl.create_default_context()
    try:
        _, w2 = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=vctx, server_hostname=host),
                                       timeout)
        w2.close()
    except ssl.SSLCertVerificationError as e:
        valid, verify_error = False, e.verify_message
    except (OSError, asyncio.TimeoutError, ssl.SSLError) as e:
        valid, verify_error = False, type(e).__name__

    return {
        "subject_cn": cn(cert.subject), "issuer_cn": cn(cert.issuer), "issuer": cert.issuer.rfc4514_string(),
        "sans": sans[:200], "not_before": nb.isoformat(), "not_after": na.isoformat(),
        "days_left": (na - now).days, "expired": na < now, "self_signed": cert.issuer == cert.subject,
        "serial": format(cert.serial_number, "x"), "sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "protocol": proto, "cipher": cipher, "trusted": valid, "verify_error": verify_error,
    }


class ProbePhase(Phase):
    name = "probe"
    title = "HTTP Probing"
    requires = ("dns",)

    @staticmethod
    def _extra(ctx: Context, hosts: list[str]) -> list[tuple[str, int]]:
        """probe.extra_targets ("host:port"), e.g. web ports found by the port scan in full blast mode.
        Only in-scope hosts that passed DNS/IP filtering are accepted."""
        out = []
        allowed = set(hosts) | {ctx.domain}
        for t in ctx.cfg.section("probe").get("extra_targets") or []:
            host, _, port = str(t).rpartition(":")
            if port.isdigit() and 0 < int(port) < 65536 and host in allowed and ctx.in_scope(host):
                out.append((host, int(port)))
        return out

    async def run(self, ctx: Context) -> dict[str, Any]:
        pcfg = ctx.cfg.section("probe")
        # No DNS data at all (phase not run) -> probe the input; DNS ran but every host was filtered
        # out by the private-address guard -> probe nothing.
        hosts = ctx.resolved_hosts() if ctx.data("dns").get("resolved") else [ctx.domain]
        ports = pcfg.get("ports", [80, 443, 8080, 8443])
        max_redirects = int(pcfg.get("max_redirects", 5))
        jobs = list(dict.fromkeys([(h, p) for h in hosts for p in ports] + self._extra(ctx, hosts)))
        certs: dict[str, Any] = {}

        async def probe(job: tuple[str, int]) -> dict[str, Any] | None:
            host, port = job
            for scheme in SCHEMES.get(port, ["https", "http"]):
                url = f"{scheme}://{host}" + ("" if (scheme, port) in (("http", 80), ("https", 443)) else f":{port}")
                r = await ctx.http.get(url + "/", max_redirects=max_redirects, max_body=500_000)
                if r is None:
                    continue
                m = TITLE_RE.search(r.body)
                svc = {
                    "host": host, "port": port, "scheme": scheme, "url": url,
                    "status": r.status, "title": truncate(unescape(m.group(1).strip()), 200) if m else "",
                    "content_length": int(r.headers.get("content-length", len(r.body.encode()))
                                          if r.headers.get("content-length", "").isdigit() else len(r.body)),
                    "final_url": r.final_url, "redirects": r.history, "headers": r.headers,
                    "cookies": r.cookies, "elapsed": r.elapsed, "cdn": detect_cdn_headers(r.headers),
                    "server": r.headers.get("server", ""),
                }
                if scheme == "https":
                    key = f"{host}:{port}"
                    certs[key] = await fetch_cert(host, port, float(ctx.cfg["timeout"]))
                    svc["tls"] = certs[key]
                return svc
            return None

        services = await ctx.run_tasks("probing", jobs, probe)
        services.sort(key=lambda x: (x["host"], x["port"]))

        # Unique in-scope origins to feed later phases (avoids scanning http+https twice)
        targets: dict[str, dict[str, Any]] = {}
        for s in services:
            o = origin(s["final_url"])
            if ctx.in_scope(urlparse(o).hostname or "") and o not in targets:
                targets[o] = {"origin": o, "host": s["host"], "status": s["status"], "title": s["title"]}
        cert_hosts = sorted({n.lstrip("*.").lower() for c in certs.values() if c for n in c.get("sans", [])
                             if ctx.in_scope(n.lstrip("*."))} - set(hosts))

        for s in services:
            tls = s.get("tls") or {}
            if tls.get("expired"):
                self.finding(title="Expired TLS certificate", severity="medium", host=s["host"], url=s["url"],
                             evidence=f"notAfter={tls.get('not_after')}", tags=["tls"])
            elif tls and not tls.get("trusted"):
                self.finding(title="Untrusted TLS certificate", severity="low", host=s["host"], url=s["url"],
                             evidence=str(tls.get("verify_error")), tags=["tls"])
            if tls.get("protocol") in ("TLSv1", "TLSv1.1", "SSLv3"):
                self.finding(title=f"Deprecated TLS protocol negotiated ({tls['protocol']})", severity="medium",
                             host=s["host"], url=s["url"], tags=["tls"])
            if s["scheme"] == "http" and s["status"] == 200 and not s["final_url"].startswith("https"):
                self.finding(title="Site served over plain HTTP without redirect to HTTPS", severity="low",
                             host=s["host"], url=s["url"], tags=["tls"])

        return {
            "services": services,
            "targets": list(targets.values()),
            "new_hosts_from_certs": cert_hosts,
            "stats": {"probed": len(jobs), "live": len(services), "unique_origins": len(targets)},
        }
