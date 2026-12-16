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


# ---------------------------------------------------------------------------------------------- safety
# C0/C1 control characters (incl. ESC) except tab/newline: target-controlled text (titles, banners,
# paths from robots.txt) must not be able to drive the operator's terminal with escape sequences.
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def safe_text(s: object, limit: int = 500) -> str:
    """Target-controlled text made safe for a rich console: control chars stripped, markup escaped."""
    from rich.markup import escape

    return escape(truncate(_CONTROL.sub("", str(s if s is not None else "")), limit))


def is_public_ip(ip: str) -> bool:
    """True for globally routable addresses. False for loopback, RFC 1918, link-local (cloud metadata
    169.254.169.254), CGNAT, multicast, reserved and unparseable values."""
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False
