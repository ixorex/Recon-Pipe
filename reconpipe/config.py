"""YAML configuration loading with sane defaults.

Lookup order (later wins): built-in defaults -> ~/.config/reconpipe/config.yaml
-> ./reconpipe.yaml -> --config path -> CLI flags -> environment variables for API keys.
"""

from __future__ import annotations

import copy
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULTS: dict[str, Any] = {
    "threads": 50,                 # global concurrency for network tasks
    "rate_limit": 100,             # max requests / second (0 = unlimited)
    "timeout": 10,                 # per-request timeout (seconds)
    "user_agent": "Mozilla/5.0 (compatible; ReconPipe/0.2; +authorized-security-testing)",
    "verify_tls": False,           # recon targets often have broken certs; cert info is still captured
    "proxy": None,                 # e.g. http://127.0.0.1:8080 (Burp)
    "resolvers": ["1.1.1.1", "8.8.8.8", "9.9.9.9"],
    "api_keys": {"securitytrails": None, "otx": None, "nvd": None},
    "subdomain": {"bruteforce": True, "wordlist": None, "max_bruteforce": 5000},
    "probe": {"ports": [80, 443, 8080, 8443], "max_redirects": 5, "extra_targets": []},
    "ports": {"top": 100, "connect_timeout": 2.0, "banner_timeout": 2.0, "concurrency": 300},
    "content": {"wordlist": None, "max_hosts": 50, "extensions": [], "recursive_depth": 0,
                "recursive_words": 300},
    "js": {"max_files_per_host": 30, "max_file_size": 3_000_000, "crawl_pages": 0},
    "deps": {"manifests": True},   # also look for exposed package.json / composer.lock / ...
    "cve": {                       # CVE mapping against public vulnerability databases
        "enabled": True,
        "osv": True, "nvd": True, "kev": True,
        "cache_dir": None,         # default: ~/.cache/reconpipe/cve
        "cache_ttl_hours": 24,
        "max_nvd_queries": 40,     # NVD allows 5 req / 30 s without a key, 50 with one
        "max_per_dependency": 25,  # CVEs listed per dependency in findings
        "osv_url": "https://api.osv.dev",
        "nvd_url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
        "kev_url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    },
    "blast": {"max_depth": 3, "max_new_hosts": 100},  # full blast recursion limits
    "vulns": {"default_creds": False, "open_redirect": True, "cors": True},
    "active": {"enabled": False, "max_endpoints": 150, "crawl_pages": 40},  # attack payloads: authorized targets only
    # exclude: host regexes. allow_private: for a public target, also test hosts that resolve to
    # private/loopback/link-local IPs (off by default: a hostile DNS zone could point "its" subdomains
    # at your LAN or the cloud metadata service and make ReconPipe attack them).
    "scope": {"exclude": [], "allow_private": False},
}

ENV_KEYS = {
    "securitytrails": "RECONPIPE_SECURITYTRAILS_KEY",
    "otx": "RECONPIPE_OTX_KEY",
    "nvd": "RECONPIPE_NVD_KEY",
}

# (dotted key, min, max) numeric bounds enforced by validate()
BOUNDS: list[tuple[str, float, float]] = [
    ("threads", 1, 1000), ("rate_limit", 0, 10_000), ("timeout", 1, 300),
    ("subdomain.max_bruteforce", 0, 1_000_000), ("probe.max_redirects", 0, 20),
    ("ports.top", 1, 100), ("ports.concurrency", 1, 5000), ("content.max_hosts", 1, 10_000),
    ("content.recursive_depth", 0, 5), ("content.recursive_words", 1, 100_000),
    ("js.max_files_per_host", 1, 1000), ("js.crawl_pages", 0, 500),
    ("active.max_endpoints", 1, 10_000), ("active.crawl_pages", 1, 2000), ("cve.cache_ttl_hours", 0, 24 * 365),
    ("cve.max_nvd_queries", 0, 10_000), ("cve.max_per_dependency", 1, 1000),
    ("blast.max_depth", 0, 10), ("blast.max_new_hosts", 0, 10_000),
]
PROXY_RE = re.compile(r"^https?://([^\s/@]+@)?[^\s/@:]+(:\d{1,5})?/?$", re.IGNORECASE)


def _deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        elif v is not None:
            out[k] = v
    return out


@dataclass
class Config:
    data: dict[str, Any] = field(default_factory=lambda: copy.deepcopy(DEFAULTS))

    def __getitem__(self, key: str) -> Any:
        return self.data[key]

    def get(self, key: str, default: Any = None) -> Any:
        return self.data.get(key, default)

    def section(self, name: str) -> dict[str, Any]:
        return self.data.get(name, {}) or {}

    def api_key(self, name: str) -> str | None:
        return os.environ.get(ENV_KEYS.get(name, ""), None) or (self.data.get("api_keys") or {}).get(name)

    def redacted(self) -> dict[str, Any]:
        """Copy safe to write to disk / reports (API keys masked)."""
        d = copy.deepcopy(self.data)
        for k, v in (d.get("api_keys") or {}).items():
            if v:
                d["api_keys"][k] = str(v)[:3] + "***"
        if isinstance(d.get("proxy"), str) and "@" in d["proxy"]:
            scheme, rest = d["proxy"].split("://", 1)
            d["proxy"] = f"{scheme}://***@{rest.rsplit('@', 1)[1]}"
        return d


def load_config(path: str | Path | None = None, overrides: dict[str, Any] | None = None) -> Config:
    data = copy.deepcopy(DEFAULTS)
    candidates = [Path.home() / ".config" / "reconpipe" / "config.yaml", Path.cwd() / "reconpipe.yaml"]
    if path:
        candidates.append(Path(path))
    for p in candidates:
        if p.is_file():
            # SECURITY: yaml.safe_load only - yaml.load() on an untrusted config allows code execution.
            with p.open(encoding="utf-8") as fh:
                data = _deep_merge(data, yaml.safe_load(fh) or {})
        elif path and p == Path(path):
            raise FileNotFoundError(f"Config file not found: {p}")
    if overrides:
        data = _deep_merge(data, overrides)
    validate(data)
    return Config(data)


def _get(data: dict[str, Any], dotted: str) -> Any:
    cur: Any = data
    for part in dotted.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def validate(data: dict[str, Any]) -> None:
    """Reject malformed or out-of-range settings early (raises ValueError with a clear message),
    instead of failing deep inside a phase or silently running with a dangerous value."""
    for key, lo, hi in BOUNDS:
        v = _get(data, key)
        if v is None:
            continue
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise ValueError(f"{key} must be a number, got {v!r}")  # noqa: TRY004
        if not lo <= v <= hi:
            raise ValueError(f"{key} must be between {lo:g} and {hi:g}, got {v!r}")
    proxy = data.get("proxy")
    if proxy is not None and (not isinstance(proxy, str) or not PROXY_RE.match(proxy)):
        raise ValueError(f"proxy must look like http://host:port, got {proxy!r}")
    for pat in (data.get("scope") or {}).get("exclude") or []:
        try:
            re.compile(str(pat))
        except re.error as e:
            raise ValueError(f"invalid scope.exclude regex {pat!r}: {e}") from e
    ports = _get(data, "probe.ports") or []
    extra = _get(data, "probe.extra_targets") or []
    if not isinstance(ports, list) or not all(isinstance(p, int) and 0 < p < 65536 for p in ports):
        raise ValueError(f"probe.ports must be a list of TCP ports, got {ports!r}")
    if not isinstance(extra, list):
        raise ValueError("probe.extra_targets must be a list of host:port strings")  # noqa: TRY004
    for name in ("osv_url", "nvd_url", "kev_url"):
        u = _get(data, f"cve.{name}")
        if u is not None and not (isinstance(u, str) and u.startswith(("https://", "http://"))):
            raise ValueError(f"cve.{name} must be an http(s) URL, got {u!r}")


EXAMPLE_CONFIG = """\
# ReconPipe configuration. Keep this file private (chmod 600): it holds API keys.
threads: 50
rate_limit: 100        # requests/sec, 0 = unlimited
timeout: 10
verify_tls: false
proxy: null            # http://127.0.0.1:8080
resolvers: [1.1.1.1, 8.8.8.8, 9.9.9.9]
api_keys:
  securitytrails: null # or env RECONPIPE_SECURITYTRAILS_KEY
  otx: null            # or env RECONPIPE_OTX_KEY
subdomain:
  bruteforce: true
  wordlist: null       # path to custom wordlist
  max_bruteforce: 5000
ports:
  top: 100
content:
  wordlist: null
  max_hosts: 50
vulns:
  default_creds: false # active login attempts: enable ONLY when explicitly in scope
active:
  enabled: false       # SQLi/XSS/traversal/JWT payloads (--active): authorized targets ONLY
  max_endpoints: 150
cve:
  enabled: true        # map dependencies to CVEs via OSV.dev, NVD and CISA KEV (cached)
  cache_ttl_hours: 24  # NVD API key: env RECONPIPE_NVD_KEY (raises the rate limit 10x)
  max_nvd_queries: 40
blast:                 # full blast mode (reconpipe blast / shell 'blast')
  max_depth: 3         # recursion rounds following new hosts/ports found in earlier rounds
  max_new_hosts: 100
scope:
  exclude: []          # e.g. ["^vpn\\\\.", "legacy.example.com"]
  allow_private: false # test hosts of a public target that resolve to private/loopback IPs
"""
