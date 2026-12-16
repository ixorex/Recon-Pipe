"""MITRE ATT&CK mapping: tag findings with techniques, build an attack plan and a Navigator layer.

Technique names and tactics come from reconpipe/data/attack.json, generated from MITRE's official
STIX bundle by tools/update_attack_data.py, so IDs stay valid when ATT&CK is updated.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from importlib import resources
from typing import Any

from reconpipe.models import SEV_RANK

# Remote-access services: exposure maps to External Remote Services as well as service discovery.
REMOTE_PORTS = {22, 23, 445, 139, 3389, 5900, 5985, 5986}

# (tag regex, title regex, [technique ids]). A rule matches if either regex matches (None = ignore).
# Order does not matter: all matching rules contribute.
RULES: list[tuple[str | None, str | None, list[str]]] = [
    # DNS / email / infrastructure
    (r"^takeover$", None, ["T1584.001"]),
    (r"^email$", None, ["T1684.002", "T1566.002"]),
    (r"^tls$", None, ["T1557"]),
    # Exposed network services (ports handled specially below)
    (r"^exposure$", None, ["T1046"]),
    # Content discovery
    (r"^(git|git-exposure|vcs-exposure|env-file|config-file|backup-file|database-backup|archive)$", None,
     ["T1552.001", "T1213", "T1595.003"]),
    (r"^(api-docs|metrics|phpinfo|apache-status|spring-actuator|debug)$", None, ["T1592.002", "T1595.003"]),
    (r"^admin-panel$", None, ["T1595.003"]),
    (r"^dirlisting$", r"Directory listing", ["T1083", "T1595.003"]),
    (r"^disclosure$", None, ["T1592.002"]),
    # JavaScript
    (r"^secret$", None, ["T1552.001"]),
    (None, r"Private Key", ["T1552.004"]),
    (None, r"Internal URLs", ["T1590"]),
    (r"^xss-sink$", None, ["T1059.007", "T1189"]),
    # Passive web checks
    (r"^headers$", None, ["T1189"]),
    (r"^cookies$", None, ["T1539"]),
    (r"^cors$", None, ["T1189", "T1539"]),
    (r"^redirect$", r"Open redirect", ["T1566.002"]),
    (r"^auth$", r"Default credentials", ["T1078.001", "T1110.001"]),
    # Active checks
    (r"^sqli$", None, ["T1190", "T1213"]),
    (r"^auth-bypass$", None, ["T1190", "T1078"]),
    (r"^xss$", None, ["T1189", "T1059.007", "T1539"]),
    (r"^traversal$", None, ["T1190", "T1005", "T1083"]),
    (r"^ssrf$", None, ["T1190", "T1046"]),
    (r"^unauth-api$", None, ["T1213", "T1087"]),
    (r"^idor$", None, ["T1213"]),
    (r"^jwt-forge$", None, ["T1606", "T1550.001"]),
    (r"^jwt-data$", None, ["T1552"]),
    (r"^verbose-error$", None, ["T1592.002"]),
    # Dependencies / CVE mapping
    (r"^dependency-manifest$", None, ["T1592.002", "T1595.003"]),
    (r"^cve-server$", None, ["T1190", "T1588.006"]),
    (r"^cve-client$", None, ["T1189", "T1588.006"]),
    (r"^kev$", None, ["T1190"]),
]
_RULES = [(re.compile(t) if t else None, re.compile(n, re.IGNORECASE) if n else None, ids) for t, n, ids in RULES]

# Techniques ReconPipe itself performs in each phase (shown as context in the plan/layer).
PHASE_TECHNIQUES = {
    "subdomain": ["T1596.001", "T1596.003", "T1590.002"],
    "dns": ["T1590.002"],
    "probe": ["T1595.002", "T1596.003"],
    "fingerprint": ["T1592.002"],
    "ports": ["T1595.001", "T1046"],
    "content": ["T1595.003"],
    "js": ["T1593", "T1592.002"],
    "deps": ["T1592.002"],
    "cve": ["T1588.006"],
    "vulns": ["T1595.002"],
    "active": ["T1595.002", "T1190"],
}

# What an operator would do next with each technique (attack-plan narrative).
PLAYBOOK: dict[str, str] = {
    "T1584.001": "Claim the dangling resource to serve content on the victim's subdomain (phishing, cookie theft).",
    "T1684.002": "Send mail that appears to come from the target domain; no DMARC/SPF enforcement blocks it.",
    "T1566.002": "Craft phishing links that start on the trusted domain (open redirect / spoofed sender).",
    "T1557": "Intercept plain-HTTP or weak-TLS traffic on a shared network to capture sessions.",
    "T1046": "Fingerprint the exposed services and look up known CVEs for their versions.",
    "T1133": "Attempt access to the exposed remote service (SSH/RDP/SMB/WinRM) with valid or guessed credentials.",
    "T1552.001": "Download the exposed files and harvest credentials, keys and connection strings.",
    "T1552.004": "Use the leaked private key to authenticate or decrypt traffic.",
    "T1552": "Extract credentials or hashes from the leaked material and crack or replay them.",
    "T1213": "Pull data straight from the exposed repository/API and look for more credentials.",
    "T1592.002": "Use the disclosed software versions/stack traces to pick exploits.",
    "T1595.003": "Expand wordlist scanning around the discovered paths.",
    "T1083": "Browse the listed directories for backups, configs and sensitive documents.",
    "T1590": "Map the internal hosts referenced in client code for later pivoting (SSRF targets).",
    "T1059.007": "Deliver a JavaScript payload through the unsafe sink to run in victims' browsers.",
    "T1189": "Host a malicious page or payload that abuses missing browser protections (XSS, CORS, framing).",
    "T1539": "Steal session cookies via XSS or the permissive CORS policy and replay them.",
    "T1078.001": "Log in with the default account and enumerate what it can reach.",
    "T1110.001": "Extend password guessing against the same login (mind lockout).",
    "T1078": "Use the obtained account/session to act as a legitimate user.",
    "T1190": "Exploit the injection/vulnerability to dump data or gain a foothold on the server.",
    "T1005": "Read local server files (configs, keys, source) through the traversal.",
    "T1087": "Enumerate user accounts from the exposed API for targeted attacks.",
    "T1606": "Forge authentication tokens to impersonate any user, including admins.",
    "T1550.001": "Replay or forge application tokens to access APIs as other users.",
    "T1588.006": "Pull public exploits / PoCs for the mapped CVEs (KEV-listed first) and test them in a lab.",
}

SEV_SCORE = {"critical": 100, "high": 80, "medium": 60, "low": 40, "info": 20}
SEV_COLOR = {"critical": "#b00020", "high": "#e65100", "medium": "#f9a825", "low": "#1e88e5", "info": "#90a4ae"}


@lru_cache(maxsize=1)
def attack_data() -> dict[str, Any]:
    text = resources.files("reconpipe").joinpath("data/attack.json").read_text(encoding="utf-8")
    return json.loads(text)


def technique(tid: str) -> dict[str, Any] | None:
    t = attack_data()["techniques"].get(tid)
    return {"id": tid, **t} if t else None


def _port_of(f: dict[str, Any]) -> int | None:
    m = re.search(r"Port (\d+)/tcp", f.get("description", ""))
    return int(m.group(1)) if m else None


def map_finding(f: dict[str, Any]) -> list[dict[str, Any]]:
    """ATT&CK techniques for one finding (dicts with id, name, tactics, url)."""
    tags = f.get("tags") or []
    title = f.get("title", "")
    ids: list[str] = []
    for tag_rx, title_rx, tids in _RULES:
        if (tag_rx and any(tag_rx.search(t) for t in tags)) or (title_rx and title_rx.search(title)):
            ids += tids
    if "ports" in tags and _port_of(f) in REMOTE_PORTS:
        ids.append("T1133")
    out = []
    for tid in dict.fromkeys(ids):
        t = technique(tid)
        if t:
            out.append(t)
    return out


def enrich(findings: list[dict[str, Any]]) -> None:
    for f in findings:
        f["attack"] = [{"id": t["id"], "name": t["name"], "tactics": t["tactics"]} for t in map_finding(f)]


def build_plan(findings: list[dict[str, Any]], phases_run: list[str]) -> dict[str, Any]:
    """Group mapped findings by tactic in kill-chain order, with a next step per technique."""
    data = attack_data()
    order = [t["shortname"] for t in data["tactics"]]
    names = {t["shortname"]: t["name"] for t in data["tactics"]}
    by_tactic: dict[str, dict[str, dict[str, Any]]] = {}
    for f in findings:
        if f["severity"] == "info" and not f.get("attack"):
            continue
        for a in f.get("attack", []):
            # A technique can belong to several tactics; place it in its earliest one for the plan.
            tac = min(a["tactics"], key=lambda s: order.index(s) if s in order else 99)
            entry = by_tactic.setdefault(tac, {}).setdefault(a["id"], {
                "id": a["id"], "name": a["name"], "url": technique(a["id"])["url"],
                "next_step": PLAYBOOK.get(a["id"], ""), "findings": [], "max_severity": "info"})
            entry["findings"].append({"title": f["title"], "where": f.get("url") or f["host"],
                                      "severity": f["severity"]})
            if SEV_RANK[f["severity"]] < SEV_RANK[entry["max_severity"]]:
                entry["max_severity"] = f["severity"]
    steps = []
    for tac in order:
        techs = sorted(by_tactic.get(tac, {}).values(), key=lambda t: (SEV_RANK[t["max_severity"]], t["id"]))
        # Drop info-only techniques from the actionable plan
        techs = [t for t in techs if t["max_severity"] != "info"]
        if techs:
            steps.append({"tactic": tac, "tactic_name": names[tac], "techniques": techs})
    recon = sorted({tid for p in phases_run for tid in PHASE_TECHNIQUES.get(p, [])})
    return {"attack_version": data["attack_version"], "steps": steps,
            "recon_techniques": [technique(t) for t in recon if technique(t)]}


def navigator_layer(target: str, findings: list[dict[str, Any]], plan: dict[str, Any]) -> dict[str, Any]:
    """ATT&CK Navigator layer: finding techniques scored by worst severity; recon techniques in grey."""
    best: dict[str, tuple[str, list[str]]] = {}
    for f in findings:
        for a in f.get("attack", []):
            sev, titles = best.get(a["id"], ("info", []))
            if SEV_RANK[f["severity"]] < SEV_RANK[sev]:
                sev = f["severity"]
            best[a["id"]] = (sev, titles + [f["title"]])
    techniques = [{"techniqueID": tid, "score": SEV_SCORE[sev], "color": SEV_COLOR[sev], "enabled": True,
                   "comment": "; ".join(dict.fromkeys(titles))[:1000], "showSubtechniques": True}
                  for tid, (sev, titles) in sorted(best.items())]
    for t in plan["recon_techniques"]:
        if t["id"] not in best:
            techniques.append({"techniqueID": t["id"], "score": 1, "color": "#cfd8dc", "enabled": True,
                               "comment": "Performed by ReconPipe during reconnaissance",
                               "showSubtechniques": True})
    major = str(plan["attack_version"]).split(".")[0]
    return {
        "name": f"ReconPipe - {target}", "domain": "enterprise-attack",
        "versions": {"attack": major, "navigator": "5.1.0", "layer": "4.5"},
        "description": f"Techniques mapped from ReconPipe findings for {target} (ATT&CK v{plan['attack_version']}).",
        "sorting": 3, "hideDisabled": False, "techniques": techniques,
        "gradient": {"colors": ["#cfd8dc", "#b00020"], "minValue": 0, "maxValue": 100},
        "legendItems": [{"label": s.title(), "color": c} for s, c in SEV_COLOR.items()]
        + [{"label": "Recon performed", "color": "#cfd8dc"}],
        "showTacticRowBackground": True, "selectTechniquesAcrossTactics": True,
    }
