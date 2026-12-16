"""Phase 12 - Report generation: aggregate all phase outputs into JSON, HTML and Markdown."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any

from reconpipe import __version__
from reconpipe.attack import build_plan, enrich, navigator_layer
from reconpipe.models import SEV_RANK, SEVERITIES
from reconpipe.state import StateStore, write_private

SEV_COLOR = {"critical": "#b00020", "high": "#e65100", "medium": "#f9a825", "low": "#1e88e5", "info": "#607d8b"}
PHASE_ORDER = ["subdomain", "dns", "probe", "fingerprint", "ports", "content", "js", "deps", "cve", "vulns",
               "active"]


def round_stores(root: Path) -> list[StateStore]:
    """Full blast recursion rounds saved under <root>/rounds/rN (in order)."""
    rdir = Path(root) / "rounds"
    if not rdir.is_dir():
        return []
    dirs = sorted((d for d in rdir.iterdir() if d.is_dir() and d.name[1:].isdigit()), key=lambda d: int(d.name[1:]))
    return [StateStore(d) for d in dirs]


def _phases(store: StateStore) -> dict[str, Any]:
    phases = {p: store.load(p) for p in PHASE_ORDER}
    return {k: v for k, v in phases.items() if v is not None}


def merged_dependencies(phase_sets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Dependencies (with CVEs when the cve phase ran) merged across the main run and blast rounds."""
    out: dict[str, dict[str, Any]] = {}
    for ph in phase_sets:
        cve_deps = {d["key"]: d for d in ph.get("cve", {}).get("dependencies", [])}
        for d in ph.get("deps", {}).get("dependencies", []):
            rec = cve_deps.get(d["key"], {**d, "vulns": [], "max_severity": "info", "kev": False})
            cur = out.get(d["key"])
            if cur is None:
                out[d["key"]] = {**rec, "hosts": list(d.get("hosts", []))}
            else:
                cur["hosts"] += [h for h in d.get("hosts", []) if h not in cur["hosts"]]
    return sorted(out.values(), key=lambda d: (SEV_RANK.get(d.get("max_severity", "info"), 9),
                                               -len(d.get("vulns", [])), d["name"].lower()))


def collect(store: StateStore) -> dict[str, Any]:
    phases = _phases(store)
    rounds = [(st, _phases(st)) for st in round_stores(store.root)]
    findings = []
    seen = set()
    for data in [*phases.values(), *(v for _, ph in rounds for v in ph.values())]:
        for f in data.get("findings", []):
            key = (f["title"], f["host"], f.get("url"))
            if key not in seen:
                seen.add(key)
                findings.append(f)
    findings.sort(key=lambda f: (SEV_RANK.get(f["severity"], 9), f["host"], f["title"]))
    enrich(findings)  # computed at report time, so older result folders get ATT&CK tags too
    ran = sorted({p for ph in [phases, *(ph for _, ph in rounds)] for p, d in ph.items() if not d.get("skipped")})
    counts = Counter(f["severity"] for f in findings)
    return {
        "tool": "ReconPipe", "version": __version__,
        "target": store.meta.get("domain", store.root.name),
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "meta": store.meta, "manifest": store.manifest.get("phases", {}),
        "severity_counts": {s: counts.get(s, 0) for s in SEVERITIES},
        "findings": findings,
        "dependencies": merged_dependencies([phases, *(ph for _, ph in rounds)]),
        "attack_plan": build_plan(findings, ran),
        "phases": phases,
        "rounds": [{"dir": st.root.name, **(st.meta.get("blast_round") or {}), "phases": ph} for st, ph in rounds],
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
        "Dependencies": len(r.get("dependencies", [])),
        "Known CVEs": len({v["id"] for d in r.get("dependencies", []) for v in d.get("vulns", [])}),
        "Active tests": p.get("active", {}).get("stats", {}).get("tests", "off"),
        "Findings": len(r["findings"]),
        "ATT&CK techniques": len({a["id"] for f in r["findings"] for a in f.get("attack", [])}),
        **({"Blast rounds": len(r["rounds"])} if r.get("rounds") else {}),
    }


def _dep_rows(r: dict[str, Any]) -> list[list[Any]]:
    rows = []
    for d in r.get("dependencies", []):
        vl = d.get("vulns", [])
        rows.append([d["name"], d["version"] + (" (range)" if d.get("approximate") else ""),
                     d.get("ecosystem") or (d.get("cpe") or "").split("|")[0] or "-",
                     "client" if d.get("client_side") else "server",
                     len(vl), d.get("max_severity", "info") if vl else "-",
                     ", ".join(v["id"] + (" (KEV)" if v.get("kev") else "") for v in vl[:6])
                     + (" ..." if len(vl) > 6 else ""),
                     ", ".join(d.get("hosts", [])[:3])])
    return rows


DEP_HEAD = ["Component", "Version", "Ecosystem / CPE", "Side", "CVEs", "Worst", "Top CVEs", "Seen on"]


# --------------------------------------------------------------------------------- markdown
def _md(s: Any) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def _md_plan(r: dict[str, Any]) -> list[str]:
    plan = r["attack_plan"]
    out = [f"## MITRE ATT&CK attack plan (ATT&CK v{plan['attack_version']})", "",
           "Findings grouped by tactic in kill-chain order. Each step is what an attacker would do next.", ""]
    if not plan["steps"]:
        out += ["No actionable techniques mapped.", ""]
    for i, s in enumerate(plan["steps"], 1):
        out += [f"### Step {i}: {s['tactic_name']}", ""]
        for t in s["techniques"]:
            out.append(f"- **[{t['id']}]({t['url']}) {_md(t['name'])}** ({t['max_severity']}): {_md(t['next_step'])}")
            out += [f"  - {_md(f['title'])} ({f['severity']}): {_md(f['where'])}" for f in t["findings"][:8]]
        out.append("")
    if plan["recon_techniques"]:
        out += ["Reconnaissance performed by ReconPipe: "
                + ", ".join(f"{t['id']} {t['name']}" for t in plan["recon_techniques"]), "",
                ("Load `attack-navigator-layer.json` in https://mitre-attack.github.io/attack-navigator/ "
                "to view the heat map."), ""]
    return out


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
        out += [f"### {sev.title()} ({len(fs)})", "", "| Finding | Host | ATT&CK | Evidence |", "|---|---|---|---|"]
        out += [f"| {_md(f['title'])} | {_md(f.get('url') or f['host'])} | "
                f"{_md(', '.join(a['id'] for a in f.get('attack', [])) or '-')} | {_md(f['evidence'][:120])} |"
                for f in fs]
        out.append("")
    info = [f for f in r["findings"] if f["severity"] == "info"]
    if info:
        out += [f"### Info ({len(info)})", ""] + [f"- {_md(f['title'])}: {_md(f.get('url') or f['host'])}"
                                                   for f in info[:100]] + [""]
    out += _md_plan(r)
    if r.get("dependencies"):
        out += ["## Dependencies and CVEs", "", "| " + " | ".join(DEP_HEAD) + " |", "|" + "---|" * len(DEP_HEAD)]
        out += ["| " + " | ".join(_md(c) for c in row) + " |" for row in _dep_rows(r)[:500]]
        out.append("")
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
.chip{display:inline-block;background:#eef1f6;color:#1d2330;border-radius:4px;padding:2px 6px;margin:2px 4px 0 0;
font-size:11px;text-decoration:none}.chip:hover{background:#dde3ee}.atk{margin:6px 0 0}
.step h3{display:flex;align-items:center;gap:8px;margin:20px 0 6px}.num{background:#1d2330;color:#fff;
border-radius:50%;width:24px;height:24px;display:inline-flex;align-items:center;justify-content:center;font-size:13px}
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


def _attack_url(tid: str) -> str:
    return f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"


def _attack_chips(f: dict[str, Any]) -> str:
    if not f.get("attack"):
        return ""
    return "<p class=atk>" + "".join(
        f"<a class=chip href='{e(_attack_url(a['id']))}' target=_blank rel=noopener "
        f"title='{e(', '.join(a['tactics']))}'>{e(a['id'])} {e(a['name'])}</a>" for a in f["attack"]) + "</p>"


def _html_plan(r: dict[str, Any]) -> str:
    plan = r["attack_plan"]
    if not plan["steps"]:
        return "<p class=muted>No actionable ATT&amp;CK techniques mapped.</p>"
    parts = []
    for i, s in enumerate(plan["steps"], 1):
        techs = "".join(
            f"<div class=f style='border-color:{SEV_COLOR[t['max_severity']]}'><h4><span class=sev "
            f"style='background:{SEV_COLOR[t['max_severity']]}'>{e(t['max_severity'])}</span> "
            f"<a href='{e(t['url'])}' target=_blank rel=noopener>{e(t['id'])}</a> {e(t['name'])}</h4>"
            f"<p><b>Next step:</b> {e(t['next_step'])}</p><ul>"
            + "".join(f"<li>{e(f['title'])} <span class=muted>({e(f['severity'])}, {e(f['where'])})</span></li>"
                      for f in t["findings"][:10]) + "</ul></div>"
            for t in s["techniques"])
        parts.append(f"<div class=step><h3><span class=num>{i}</span>{e(s['tactic_name'])}</h3>{techs}</div>")
    recon = ", ".join(f"{t['id']} {t['name']}" for t in plan["recon_techniques"])
    return ("".join(parts) + (f"<p class=muted>Reconnaissance performed by ReconPipe: {e(recon)}</p>" if recon else "")
            + "<p class=muted>Open <code>attack-navigator-layer.json</code> in the ATT&amp;CK Navigator "
              "(mitre-attack.github.io/attack-navigator) for a heat map.</p>")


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
            + (f"<p><b>Fix:</b> {e(f['remediation'])}</p>" if f.get("remediation") else "")
            + _attack_chips(f) + "</div>"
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
        _section("Dependencies & CVEs", _table(_dep_rows(r), DEP_HEAD), open_=bool(r.get("dependencies")),
                 count=len(r.get("dependencies", []))),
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
<h2>MITRE ATT&amp;CK attack plan <span class=muted>(ATT&amp;CK v{e(r['attack_plan']['attack_version'])})</span></h2>
{_html_plan(r)}
<h2>Recon data</h2>{''.join(secs)}
</main></body></html>"""


def generate(results_dir: str | Path) -> dict[str, Path]:
    store = StateStore(Path(results_dir))
    r = collect(store)
    root = Path(results_dir)
    paths = {"json": root / "report.json", "html": root / "report.html", "markdown": root / "report.md",
             "navigator": root / "attack-navigator-layer.json"}
    # Reports contain secrets harvested from the target: owner-only permissions, atomic writes.
    write_private(paths["json"], json.dumps(r, indent=2, default=str, ensure_ascii=False))
    layer = navigator_layer(r["target"], r["findings"], r["attack_plan"])
    write_private(paths["navigator"], json.dumps(layer, indent=2, ensure_ascii=False))
    write_private(paths["html"], render_html(r))
    write_private(paths["markdown"], render_markdown(r))
    return paths
