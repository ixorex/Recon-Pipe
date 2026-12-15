"""Small helpers."""

from __future__ import annotations

import ipaddress
import re
from importlib import resources
from pathlib import Path
from urllib.parse import urlparse

HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9_-]{1,63}\.)+[a-z]{2,63}$")


def normalize_host(h: str) -> str | None:
    h = h.strip().lower().rstrip(".")
    h = h.removeprefix("*.")
    h = h.split(":")[0]
    return h if HOST_RE.match(h) else None


def is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def is_local_target(h: str) -> bool:
    """localhost, *.localhost or an IP literal: a lab target with no public DNS to enumerate."""
    h = h.lower().rstrip(".")
    return h == "localhost" or h.endswith(".localhost") or is_ip(h)


def split_target(d: str) -> tuple[str, int | None]:
    """Parse a -d value (domain, host:port or URL) into (host, port). Port is None if not given."""
    d = d.strip()
    p = urlparse(d if "://" in d else f"//{d}")
    try:
        port = p.port
    except ValueError as e:
        raise ValueError(f"Invalid port in {d!r}") from e
    return (p.hostname or "").lower().rstrip("."), port


def normalize_domain(d: str) -> str:
    d, _ = split_target(d)
    if not (HOST_RE.match(d) or is_local_target(d)):
        raise ValueError(f"Invalid domain: {d!r}")
    return d


def load_wordlist(name_or_path: str | None, builtin: str) -> list[str]:
    """Load a user-supplied wordlist path, or a wordlist bundled in reconpipe/wordlists/."""
    if name_or_path:
        text = Path(name_or_path).expanduser().read_text(encoding="utf-8", errors="ignore")
    else:
        text = resources.files("reconpipe.wordlists").joinpath(builtin).read_text(encoding="utf-8")
    out, seen = [], set()
    for line in text.splitlines():
        w = line.strip()
        if w and not w.startswith("#") and w not in seen:
            seen.add(w)
            out.append(w)
    return out


def host_of(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def truncate(s: str, n: int = 200) -> str:
    s = s or ""
    return s if len(s) <= n else s[: n - 3] + "..."
