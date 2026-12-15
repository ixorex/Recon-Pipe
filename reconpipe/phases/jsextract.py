"""Phase 7 - JS scraping: endpoints, secrets, internal URLs and interesting comments."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlparse

from reconpipe.phases.base import Context, Phase
from reconpipe.utils import truncate

SCRIPT_SRC = re.compile(r"<script[^>]+src\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
INLINE_SCRIPT = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)

# LinkFinder-style endpoint regex (simplified)
ENDPOINT_RE = re.compile(
    r"""["'`]((?:https?:)?//[a-zA-Z0-9.\-]+\.[a-z]{2,}[^"'`\s<>]*|"""
    # Optional template-literal prefix such as `${this.hostServer}/rest/...`
    r"""(?:\$\{[\w.]{1,60}\})?/(?:api|v\d+|graphql|rest|internal|admin|auth|oauth|user|users|account|"""
    r"""upload|file-upload|download|redirect|search|login|logout|profile|b2b|ftp)\b[^"'`\s<>]*|"""
    r"""\./[a-zA-Z0-9_\-/]+\?[^"'`\s<>]*|"""
    # Any relative path carrying query parameters (inputs for active testing)
    r"""/[a-zA-Z0-9_\-/.]+\?[a-zA-Z_][\w\-]*=[^"'`\s<>]*|"""
    r"""[a-zA-Z0-9_\-/]{1,}/[a-zA-Z0-9_\-/]{1,}\.(?:php|asp|aspx|jsp|json|action|do|html?)(?:\?[^"'`\s<>]*)?)["'`]"""
)
TEMPLATE_VAR = re.compile(r"\$\{[^}]{0,80}\}")
# Explicitly unsafe HTML sinks (framework escape hatches). Generic innerHTML is too noisy in bundles.
DOM_SINKS = re.compile(r"bypassSecurityTrust(?:Html|Script|ResourceUrl|Url)|dangerouslySetInnerHTML|"
                       r"\bv-html\b|document\.write\(")

# Secret patterns. (name, regex, severity). Kept high-precision to limit false positives.
SECRETS: list[tuple[str, str, str]] = [
    ("AWS Access Key ID", r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b", "high"),
    ("AWS Secret Access Key", r"(?i)aws.{0,20}?(?:secret|private).{0,20}?['\"]([A-Za-z0-9/+=]{40})['\"]", "critical"),
    ("Google API Key", r"\b(AIza[0-9A-Za-z\-_]{35})\b", "medium"),
    ("Google OAuth Client Secret", r"\b(GOCSPX-[0-9A-Za-z\-_]{28})\b", "high"),
    ("GitHub Token", r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b", "critical"),
    ("GitHub Fine-grained Token", r"\b(github_pat_[A-Za-z0-9_]{82})\b", "critical"),
    ("GitLab Token", r"\b(glpat-[A-Za-z0-9\-_]{20})\b", "critical"),
    ("Slack Token", r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b", "high"),
    ("Slack Webhook", r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)", "medium"),
    ("Stripe Live Secret Key", r"\b(sk_live_[0-9a-zA-Z]{24,})\b", "critical"),
    ("Stripe Restricted Key", r"\b(rk_live_[0-9a-zA-Z]{24,})\b", "high"),
    ("Twilio API Key", r"\b(SK[0-9a-fA-F]{32})\b", "medium"),
    ("SendGrid API Key", r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b", "high"),
    ("Mailgun API Key", r"\b(key-[0-9a-zA-Z]{32})\b", "medium"),
    ("OpenAI API Key", r"\b(sk-(?:proj-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,})\b", "critical"),
    ("Anthropic API Key", r"\b(sk-ant-[A-Za-z0-9_\-]{80,})\b", "critical"),
    ("Private Key", r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)", "critical"),
    ("JSON Web Token", r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b", "medium"),
    ("Firebase URL", r"([a-z0-9\-]+\.firebaseio\.com)", "info"),
    ("Basic Auth in URL", r"(https?://[^/\s:@'\"]+:[^/\s:@'\"]+@[a-zA-Z0-9.\-]+)", "high"),
    ("Hardcoded password", r"(?i)[\"']?(?:password|passwd|pwd|secret|api_?key|access_?token)[\"']?\s*[:=]\s*"
                           r"[\"']([^\"'\s]{8,64})[\"']", "medium"),
]
_SECRETS = [(n, re.compile(p), s) for n, p, s in SECRETS]
PLACEHOLDER = re.compile(r"(?i)(x{4,}|\*{3,}|your[_-]?|example|changeme|placeholder|dummy|test|sample|<|\$\{|"
                         r"process\.env|undefined|null)")
PRIVATE_URL = re.compile(
    r"""(https?://(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|"""
    r"""[a-z0-9\-.]+\.(?:internal|local|corp|lan|intranet|staging|dev))(?::\d+)?[^\s"'`<>]*)""", re.IGNORECASE)
COMMENT_RE = re.compile(r"(?://[^\n]{0,200}|/\*.{0,400}?\*/)", re.DOTALL)
COMMENT_KEYWORDS = re.compile(r"(?i)\b(todo|fixme|hack|xxx|bug|password|secret|token|key|admin|debug|"
                              r"internal|deprecated|remove|temporary|bypass|backdoor)\b")


def extract(js: str, domain: str) -> dict[str, Any]:
    # `${...}` placeholders are dropped, keeping the path and parameter names (e.g. search?q=)
    endpoints = sorted({e for e in (TEMPLATE_VAR.sub("", m) for m in ENDPOINT_RE.findall(js) if len(m) < 300)
                        if e and e != "/"})
    sinks = sorted(set(DOM_SINKS.findall(js)))
    secrets = []
    for name, rx, sev in _SECRETS:
        for m in rx.finditer(js):
            val = m.group(1)
            if name == "Hardcoded password" and PLACEHOLDER.search(val):
                continue
            ctx_snip = js[max(0, m.start() - 40): m.end() + 40].replace("\n", " ")
            secrets.append({"type": name, "value": val, "severity": sev, "context": ctx_snip})
    internal = sorted(set(PRIVATE_URL.findall(js)))
    in_scope = sorted({u for u in re.findall(r"https?://[a-zA-Z0-9.\-]+", js)
                       if (urlparse(u).hostname or "").endswith(domain)})
    comments = []
    for c in COMMENT_RE.findall(js):
        # Skip URLs mistaken for // comments and license headers
        if c.startswith("//") and re.match(r"//[a-z0-9.\-]+\.[a-z]{2,}", c):
            continue
        if COMMENT_KEYWORDS.search(c) and "license" not in c.lower() and "@preserve" not in c:
            comments.append(truncate(c.strip(), 300))
    return {"endpoints": endpoints[:1000], "secrets": secrets[:100], "internal_urls": internal[:200],
            "in_scope_urls": in_scope[:500], "comments": comments[:100], "dom_sinks": sinks}


def redact(v: str) -> str:
    # Store only a redacted form of the secret in reports; the full value stays in the JSON phase file.
    return v if len(v) <= 12 else f"{v[:6]}...{v[-4:]}"


class JsPhase(Phase):
    name = "js"
    title = "JS / Endpoint Extraction"
    requires = ("probe",)

    async def run(self, ctx: Context) -> dict[str, Any]:
        cfg = ctx.cfg.section("js")
        max_files = int(cfg.get("max_files_per_host", 30))
        max_size = int(cfg.get("max_file_size", 3_000_000))
        seen_js: set[str] = set()
        out_files: list[dict[str, Any]] = []

        async def host_work(base: str) -> None:
            r = await ctx.http.get(base + "/", max_body=2_000_000)
            if not r:
                return
            page_url = r.final_url
            srcs = []
            for s in SCRIPT_SRC.findall(r.body):
                u = urljoin(page_url, s.strip())
                host = urlparse(u).hostname or ""
                # Only fetch first-party JS (in-scope hosts). Third-party CDNs are out of scope & noisy.
                if ctx.in_scope(host) and u not in seen_js:
                    seen_js.add(u)
                    srcs.append(u)
            inline = "\n".join(INLINE_SCRIPT.findall(r.body))
            if inline.strip():
                res = extract(inline, ctx.domain)
                if any(res.values()):
                    out_files.append({"url": page_url + "#inline", "host": base, **res})
            for u in srcs[:max_files]:
                jr = await ctx.http.get(u, max_body=max_size)
                if not jr or jr.status != 200:
                    continue
                res = extract(jr.body, ctx.domain)
                res["size"] = len(jr.body)
                sm = re.search(r"//[#@]\s*sourceMappingURL=(\S+)", jr.body[-500:])
                if sm and not sm.group(1).startswith("data:"):
                    map_url = urljoin(u, sm.group(1))
                    mr = await ctx.http.get(map_url, max_body=100, allow_redirects=False)
                    if mr and mr.status == 200 and '"version"' in mr.body:
                        res["source_map"] = map_url
                        self.finding(title="JavaScript source map exposed", severity="low", host=base,
                                     url=map_url, description="Source maps disclose original source code.",
                                     tags=["js", "disclosure"])
                out_files.append({"url": u, "host": base, **res})

        await ctx.run_tasks("JS analysis", ctx.live_base_urls(), host_work)

        all_endpoints: set[str] = set()
        for f in out_files:
            all_endpoints.update(f["endpoints"])
            for s in f["secrets"]:
                self.finding(title=f"Possible secret in JavaScript: {s['type']}", severity=s["severity"],
                             host=f["host"], url=f["url"], evidence=f"{s['type']}: {redact(s['value'])}",
                             description="Verify manually; rotate the credential if it is valid.",
                             remediation="Remove secrets from client-side code and rotate them.",
                             tags=["js", "secret"])
            if f.get("dom_sinks"):
                self.finding(title="Unsafe DOM sink in JavaScript (possible DOM XSS)", severity="low",
                             host=f["host"], url=f["url"], evidence=", ".join(f["dom_sinks"]),
                             description="Client code bypasses the framework's HTML escaping. If any of these "
                                         "sinks receives user input (URL, search, API data) it is DOM XSS.",
                             remediation="Avoid sanitizer bypasses; sanitize input bound to these sinks.",
                             tags=["js", "xss-sink"])
            if f["internal_urls"]:
                self.finding(title="Internal URLs referenced in JavaScript", severity="info", host=f["host"],
                             url=f["url"], evidence=", ".join(f["internal_urls"][:5]), tags=["js"])
        return {"files": out_files, "endpoints": sorted(all_endpoints),
                "stats": {"js_files": len(out_files), "endpoints": len(all_endpoints),
                          "secrets": sum(len(f["secrets"]) for f in out_files)}}
