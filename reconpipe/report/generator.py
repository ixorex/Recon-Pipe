"""Phase 9 - Report generation: aggregate all phase outputs into JSON, HTML and Markdown."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any

from reconpipe import __version__
from reconpipe.models import SEV_RANK, SEVERITIES
from reconpipe.state import StateStore

SEV_COLOR = {"critical": "#b00020", "high": "#e65100", "medium": "#f9a825", "low": "#1e88e5", "info": "#607d8b"}
PHASE_ORDER = ["subdomain", "dns", "probe", "fingerprint", "ports", "content", "js", "vulns"]


def collect(store: StateStore) -> dict[str, Any]:
    phases = {p: store.load(p) for p in PHASE_ORDER}
    phases = {k: v for k, v in phases.items() if v is not None}
    findings = []
    seen = set()
    for data in phases.values():
        for f in data.get("findings", []):
            key = (f["title"], f["host"], f.get("url"))
            if key not in seen:
                seen.add(key)
                findings.append(f)
    findings.sort(key=lambda f: (SEV_RANK.get(f["severity"], 9), f["host"], f["title"]))
    counts = Counter(f["severity"] for f in findings)
    return {
        "tool": "ReconPipe", "version": __version__,
        "target": store.meta.get("domain", store.root.name),
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "meta": store.meta, "manifest": store.manifest.get("phases", {}),
        "severity_counts": {s: counts.get(s, 0) for s in SEVERITIES},
        "findings": findings,
        "phases": phases,
    }


def stats(r: dict[str, Any]) -> dict[str, Any]:
    p = r["phases"]
    return {
        "Subdomains": p.get("subdomain", {}).get("count", 0),
        "Resolved hosts": p.get("dns", {}).get("stats", {}).get("resolved", 0),
        "Unique IPs": p.get("dns", {}).get("stats", {}).get("unique_ips", 0),
        "Live HTTP services": p.get("probe", {}).get("stats", {}).get("live", 0),
        "Technologies": len(p.get("fingerprint", {}).get("summary", {})),
        "Open ports": p.get("ports", {}).get("stats", {}).get("open", 0),
        "Content hits": p.get("content", {}).get("stats", {}).get("hits", 0),
        "JS endpoints": p.get("js", {}).get("stats", {}).get("endpoints", 0),
        "Findings": len(r["findings"]),
    }


# --------------------------------------------------------------------------------- markdown
def _md(s: Any) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def render_markdown(r: dict[str, Any]) -> str:
    out = [f"# ReconPipe report: {r['target']}", "",
           f"Generated {r['generated']} by ReconPipe {r['version']}", "", "## Summary", "",
           "| Metric | Value |", "|---|---|"]
    out += [f"| {k} | {v} |" for k, v in stats(r).items()]
    out += ["", "## Findings by severity", "", "| " + " | ".join(s.title() for s in SEVERITIES) + " |",
            "|" + "---|" * len(SEVERITIES),
            "| " + " | ".join(str(r["severity_counts"][s]) for s in SEVERITIES) + " |", ""]
    for sev in SEVERITIES:
        fs = [f for f in r["findings"] if f["severity"] == sev]
        if not fs or sev == "info":
            continue
        out += [f"### {sev.title()} ({len(fs)})", "", "| Finding | Host | Evidence |", "|---|---|---|"]
        out += [f"| {_md(f['title'])} | {_md(f.get('url') or f['host'])} | {_md(f['evidence'][:120])} |"
                for f in fs]
        out.append("")
    info = [f for f in r["findings"] if f["severity"] == "info"]
    if info:
        out += [f"### Info ({len(info)})", ""] + [f"- {_md(f['title'])}: {_md(f.get('url') or f['host'])}"
                                                   for f in info[:100]] + [""]
    tech = r["phases"].get("fingerprint", {}).get("summary", {})
    if tech:
        out += ["## Technologies", "", "| Technology | Categories | Versions | Hosts |", "|---|---|---|---|"]
        out += [f"| {_md(t)} | {_md(', '.join(v['categories']))} | {_md(', '.join(v['versions']) or '-')} | "
                f"{len(v['hosts'])} |" for t, v in sorted(tech.items(), key=lambda x: -len(x[1]["hosts"]))]
        out.append("")
    svcs = r["phases"].get("probe", {}).get("services", [])
    if svcs:
        out += ["## Live HTTP services", "", "| URL | Status | Title | Server |", "|---|---|---|---|"]
        out += [f"| {_md(s['url'])} | {s.get('status', '')} | {_md((s.get('title') or '')[:60])} | {_md(s.get('server', ''))} |"
                for s in svcs[:300]]
        out.append("")
    return "\n".join(out)


# --------------------------------------------------------------------------------- html
CSS = """
body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#f5f6f8;color:#1d2330}
header{background:#1d2330;color:#fff;padding:24px 32px}header h1{margin:0 0 4px;font-size:22px}
header p{margin:0;opacity:.7;font-size:13px}main{padding:24px 32px;max-width:1400px;margin:auto}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:12px;margin-bottom:24px}
.card{background:#fff;border-radius:8px;padding:14px 16px;box-shadow:0 1px 2px rgba(0,0,0,.06)}
.card .v{font-size:24px;font-weight:600}.card .k{font-size:12px;color:#667;text-transform:uppercase}
.sev{display:inline-block;padding:2px 8px;border-radius:10px;color:#fff;font-size:11px;font-weight:600;
text-transform:uppercase;min-width:56px;text-align:center}
details{background:#fff;border-radius:8px;margin:10px 0;box-shadow:0 1px 2px rgba(0,0,0,.06)}
summary{cursor:pointer;padding:12px 16px;font-weight:600}details>div{padding:0 16px 16px}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:6px 8px;
border-bottom:1px solid #eceef2;vertical-align:top;word-break:break-word}th{background:#fafbfc}
code,pre{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px}pre{white-space:pre-wrap;
background:#f5f6f8;padding:8px;border-radius:4px;max-height:300px;overflow:auto}
.f{border-left:4px solid;padding:8px 12px;margin:8px 0;background:#fbfbfc}.f h4{margin:0 0 4px}
.muted{color:#778;font-size:12px}input{padding:6px 10px;width:300px;border:1px solid #ccd;border-radius:4px}
"""
JS = """
function filt(v){v=v.toLowerCase();document.querySelectorAll('.f').forEach(e=>{
e.style.display=e.textContent.toLowerCase().includes(v)?'':'none'})}
"""


def e(x: Any) -> str:
    # SECURITY: everything rendered comes from untrusted target responses (titles, banners, JS).
    # Always HTML-escape to prevent stored XSS in the report when it is opened in a browser.
    return escape(str(x if x is not None else ""), quote=True)


def _table(rows: list[list[Any]], head: list[str]) -> str:
    if not rows:
        return "<p class=muted>Nothing found.</p>"
    h = "".join(f"<th>{e(c)}</th>" for c in head)
    b = "".join("<tr>" + "".join(f"<td>{e(c)}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{h}</tr></thead><tbody>{b}</tbody></table>"


def _section(title: str, body: str, open_: bool = False, count: int | None = None) -> str:
    c = f" ({count})" if count is not None else ""
    return f"<details{' open' if open_ else ''}><summary>{e(title)}{c}</summary><div>{body}</div></details>"


def render_html(r: dict[str, Any]) -> str:
    p = r["phases"]
    cards = "".join(f"<div class=card><div class=v>{e(v)}</div><div class=k>{e(k)}</div></div>"
                    for k, v in stats(r).items())
    sevcards = "".join(f"<div class=card style='border-top:4px solid {SEV_COLOR[s]}'><div class=v>"
                       f"{r['severity_counts'][s]}</div><div class=k>{s}</div></div>" for s in SEVERITIES)
    fsec = []
    for sev in SEVERITIES:
        fs = [f for f in r["findings"] if f["severity"] == sev]
        if not fs:
            continue
        items = "".join(
            f"<div class=f style='border-color:{SEV_COLOR[sev]}'><h4><span class=sev style='background:"
            f"{SEV_COLOR[sev]}'>{sev}</span> {e(f['title'])}</h4><div class=muted>{e(f.get('url') or f['host'])}"
            f" &middot; phase: {e(f['phase'])}</div>"
            + (f"<p>{e(f['description'])}</p>" if f.get("description") else "")
            + (f"<pre>{e(f['evidence'])}</pre>" if f.get("evidence") else "")
            + (f"<p><b>Fix:</b> {e(f['remediation'])}</p>" if f.get("remediation") else "") + "</div>"
            for f in fs)
        fsec.append(_section(f"{sev.title()} findings", items, open_=sev in ("critical", "high"), count=len(fs)))

    sub = p.get("subdomain", {})
    dns = p.get("dns", {})
    probe = p.get("probe", {})
    fp = p.get("fingerprint", {})
    ports = p.get("ports", {})
    content = p.get("content", {})
    js = p.get("js", {})

    secs = [
        _section("Subdomains", f"<p class=muted>Sources: {e(sub.get('sources', {}))} &middot; wildcard: "
                 f"{e(sub.get('wildcard', {}))}</p>" + _table(
                     [[h, ", ".join(s)] for h, s in sub.get("subdomains", {}).items()], ["Host", "Sources"]),
                 count=sub.get("count")),
        _section("DNS", _table([[h, ", ".join(v.get("A", []) + v.get("AAAA", [])), ", ".join(v.get("CNAME", [])),
                                 v.get("cdn") or ""] for h, v in dns.get("resolved", {}).items()],
                               ["Host", "IPs", "CNAME", "CDN/WAF"])
                 + "<h4>Grouped by IP</h4>" + _table([[ip, ", ".join(hs)] for ip, hs in dns.get("by_ip", {}).items()],
                                                    ["IP", "Hosts"])
                 + "<h4>Takeover candidates</h4>" + _table(
                     [[c["host"], c["cname"], c.get("service") or "", c["cname_nxdomain"]]
                      for c in dns.get("takeover_candidates", [])], ["Host", "CNAME", "Service", "NXDOMAIN"]),
                 count=len(dns.get("resolved", {}))),
        _section("HTTP services", _table(
            [[s["url"], s.get("status", ""), s.get("title", ""), s.get("content_length", ""), s.get("server", ""), s.get("cdn") or "",
              " -> ".join(str(h["status"]) for h in s.get("redirects", [])) + (f" -> {s['final_url']}"
                                                                               if s.get("redirects") else ""),
              (s.get("tls") or {}).get("issuer_cn", "") if s.get("tls") else ""]
             for s in probe.get("services", [])],
            ["URL", "Status", "Title", "Length", "Server", "CDN", "Redirects", "TLS issuer"]),
            count=len(probe.get("services", []))),
        _section("Technologies", _table(
            [[t, ", ".join(v["categories"]), ", ".join(v["versions"]), ", ".join(v["hosts"][:10])]
             for t, v in fp.get("summary", {}).items()], ["Technology", "Categories", "Versions", "Hosts"]),
            count=len(fp.get("summary", {}))),
        _section("Open ports", _table(
            [[h["ip"], ", ".join(h["hostnames"][:5]), o["port"], o["service"], o["banner"][:120]]
             for h in ports.get("hosts", []) for o in h["open"]], ["IP", "Hostnames", "Port", "Service", "Banner"]),
            count=ports.get("stats", {}).get("open")),
        _section("Content discovery", _table(
            [[h["url"], h["status"], h["length"], h.get("category", ""), h.get("severity", "")]
             for hits in content.get("results", {}).values() for h in hits],
            ["URL", "Status", "Length", "Category", "Severity"]), count=content.get("stats", {}).get("hits")),
        _section("JavaScript", _table(
            [[f["url"], len(f["endpoints"]), len(f["secrets"]), ", ".join(f["internal_urls"][:3])]
             for f in js.get("files", [])], ["File", "Endpoints", "Secrets", "Internal URLs"])
            + "<h4>Endpoints</h4><pre>" + e("\n".join(js.get("endpoints", [])[:2000])) + "</pre>",
            count=len(js.get("files", []))),
    ]
    return f"""<!DOCTYPE html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>ReconPipe - {e(r['target'])}</title><style>{CSS}</style><script>{JS}</script></head><body>
<header><h1>ReconPipe report: {e(r['target'])}</h1><p>Generated {e(r['generated'])} &middot; ReconPipe {e(r['version'])}</p></header>
<main><div class=grid>{cards}</div><h2>Findings</h2><div class=grid>{sevcards}</div>
<p><input placeholder="Filter findings..." oninput="filt(this.value)"></p>
{''.join(fsec) or '<p class=muted>No findings.</p>'}
<h2>Recon data</h2>{''.join(secs)}
</main></body></html>"""


def generate(results_dir: str | Path) -> dict[str, Path]:
    store = StateStore(Path(results_dir))
    r = collect(store)
    root = Path(results_dir)
    paths = {"json": root / "report.json", "html": root / "report.html", "markdown": root / "report.md"}
    paths["json"].write_text(json.dumps(r, indent=2, default=str, ensure_ascii=False), encoding="utf-8")
    paths["html"].write_text(render_html(r), encoding="utf-8")
    paths["markdown"].write_text(render_markdown(r), encoding="utf-8")
    return paths
