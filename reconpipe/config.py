"""YAML configuration loading with sane defaults.

Lookup order (later wins): built-in defaults -> ~/.config/reconpipe/config.yaml
-> ./reconpipe.yaml -> --config path -> CLI flags -> environment variables for API keys.
"""

from __future__ import annotations

import copy
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULTS: dict[str, Any] = {
    "threads": 50,                 # global concurrency for network tasks
    "rate_limit": 100,             # max requests / second (0 = unlimited)
    "timeout": 10,                 # per-request timeout (seconds)
    "user_agent": "Mozilla/5.0 (compatible; ReconPipe/0.1; +authorized-security-testing)",
    "verify_tls": False,           # recon targets often have broken certs; cert info is still captured
    "proxy": None,                 # e.g. http://127.0.0.1:8080 (Burp)
    "resolvers": ["1.1.1.1", "8.8.8.8", "9.9.9.9"],
    "api_keys": {"securitytrails": None, "otx": None},
    "subdomain": {"bruteforce": True, "wordlist": None, "max_bruteforce": 5000},
    "probe": {"ports": [80, 443, 8080, 8443], "max_redirects": 5},
    "ports": {"top": 100, "connect_timeout": 2.0, "banner_timeout": 2.0, "concurrency": 300},
    "content": {"wordlist": None, "max_hosts": 50, "extensions": []},
    "js": {"max_files_per_host": 30, "max_file_size": 3_000_000},
    "vulns": {"default_creds": False, "open_redirect": True, "cors": True},
    "active": {"enabled": False, "max_endpoints": 150},  # attack payloads: authorized targets only
    "scope": {"exclude": []},      # subdomains/regex to exclude
}

ENV_KEYS = {
    "securitytrails": "RECONPIPE_SECURITYTRAILS_KEY",
    "otx": "RECONPIPE_OTX_KEY",
}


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
                d["api_keys"][k] = v[:3] + "***"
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
    return Config(data)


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
scope:
  exclude: []          # e.g. ["^vpn\\\\.", "legacy.example.com"]
"""
