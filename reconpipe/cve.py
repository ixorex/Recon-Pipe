"""CVE lookups for dependencies: OSV.dev (language packages), NVD (server software by CPE) and the
CISA Known Exploited Vulnerabilities catalog, with an on-disk cache.

Privacy: only product names and versions are sent to these public APIs, never the target's name.
All requests verify TLS. NVD's rate limit (5 requests / 30 s, 50 with an API key in
RECONPIPE_NVD_KEY) is respected, and every response is cached (cve.cache_ttl_hours, default 24 h).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

from reconpipe.config import Config
from reconpipe.net import HttpClient
from reconpipe.state import private_dir, write_private

log = logging.getLogger("reconpipe.cve")

SEVERITIES = ["critical", "high", "medium", "low"]
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")


# ------------------------------------------------------------------------------------------- cache
class CveCache:
    """JSON cache keyed by sha256(key): file names are never derived from API data (no traversal)."""

    def __init__(self, directory: str | Path | None, ttl_hours: float):
        self.dir = Path(directory).expanduser() if directory else Path.home() / ".cache" / "reconpipe" / "cve"
        self.ttl = float(ttl_hours) * 3600
        self.hits = self.misses = 0

    def _path(self, key: str) -> Path:
        return self.dir / (hashlib.sha256(key.encode()).hexdigest() + ".json")

    def get(self, key: str) -> Any:
        p = self._path(key)
        try:
            blob = json.loads(p.read_text(encoding="utf-8"))
            if self.ttl > 0 and time.time() - float(blob["ts"]) < self.ttl and blob.get("key") == key:
                self.hits += 1
                return blob["data"]
        except (OSError, ValueError, KeyError, TypeError):
            pass
        self.misses += 1
        return None

    def put(self, key: str, data: Any) -> None:
        try:
            private_dir(self.dir)
            write_private(self._path(key), json.dumps({"key": key, "ts": time.time(), "data": data}))
        except OSError as e:  # a read-only cache must not break the scan
            log.debug("CVE cache write failed: %s", e)


# ------------------------------------------------------------------------------------------- scoring
_W = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44},
      "UI": {"N": .85, "R": .62}, "CIA": {"H": .56, "L": .22, "N": 0.0}}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    """Base score of a CVSS v3.0/3.1 vector (FIRST specification formula)."""
    try:
        m = dict(p.split(":", 1) for p in vector.split("/")[1:])
        scope_changed = m["S"] == "C"
        pr = {"N": .85, "L": .68 if scope_changed else .62, "H": .5 if scope_changed else .27}[m["PR"]]
        iss = 1 - (1 - _W["CIA"][m["C"]]) * (1 - _W["CIA"][m["I"]]) * (1 - _W["CIA"][m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
        expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    return _roundup(min((1.08 if scope_changed else 1) * (impact + expl), 10))


def severity_of(score: float | None) -> str | None:
    if score is None:
        return None
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def max_severity(sevs: list[str]) -> str:
    ranked = [s for s in SEVERITIES if s in sevs]
    return ranked[0] if ranked else "info"


# ------------------------------------------------------------------------------------------- versions
def version_key(v: str) -> tuple[tuple[int, int, str], ...]:
    """Sortable key: 1.1.1k > 1.1.1, 8.9p1 > 8.9, 2.4.10 > 2.4.9."""
    return tuple((1, int(p), "") if p.isdigit() else (0, 0, p) for p in re.findall(r"\d+|[a-z]+", v.lower()))


def in_range(v: str, m: dict[str, Any], vendor_product: str) -> bool:
    """Does an NVD cpeMatch entry cover version v of vendor:product?"""
    parts = str(m.get("criteria", "")).split(":")
    if len(parts) < 6 or not m.get("vulnerable", True) or \
            f"{parts[3]}:{parts[4]}".replace("\\", "").lower() != vendor_product.replace("\\", "").lower():
        return False
    crit_ver = parts[5]
    k = version_key(v)
    if crit_ver not in ("*", "-", ""):
        return version_key(crit_ver) == k
    checks = [("versionStartIncluding", lambda b: k >= b), ("versionStartExcluding", lambda b: k > b),
              ("versionEndIncluding", lambda b: k <= b), ("versionEndExcluding", lambda b: k < b)]
    bounded = False
    for field, ok in checks:
        if m.get(field):
            bounded = True
            if not ok(version_key(str(m[field]))):
                return False
    return bounded  # "all versions" (no bounds) entries are too broad to attribute to this version


def _nodes_match(cve: dict[str, Any], version: str, vendor_product: str) -> bool:
    for conf in cve.get("configurations", []) or []:
        for node in conf.get("nodes", []) or []:
            if any(in_range(version, m, vendor_product) for m in node.get("cpeMatch", []) or []):
                return True
    return False


# ------------------------------------------------------------------------------------------- client
class CveClient:
    def __init__(self, cfg: Config, http: HttpClient):
        c = cfg.section("cve")
        self.cfg = c
        self.http = http
        self.cache = CveCache(c.get("cache_dir"), float(c.get("cache_ttl_hours", 24)))
        self.osv_url = str(c.get("osv_url", "https://api.osv.dev")).rstrip("/")
        self.nvd_url = str(c.get("nvd_url"))
        self.kev_url = str(c.get("kev_url"))
        self.nvd_key = cfg.api_key("nvd")
        self.nvd_budget = int(c.get("max_nvd_queries", 40))
        self.nvd_delay = 0.7 if self.nvd_key else 6.5  # stay under 50 / 5 requests per rolling 30 s
        self._nvd_last = 0.0
        self._nvd_lock = asyncio.Lock()
        self.errors: dict[str, str] = {}

    async def _json(self, method: str, url: str, body: Any = None,
                    headers: dict[str, str] | None = None) -> Any:
        hdrs = {"Accept": "application/json", **(headers or {})}
        data = None
        if body is not None:
            hdrs["Content-Type"] = "application/json"
            data = json.dumps(body)
        r = await self.http.request(method, url, data=data, headers=hdrs, max_body=60_000_000, trusted=True)
        if r is None:
            raise ConnectionError(f"no response from {url.split('?')[0]}")
        if r.status != 200:
            raise ConnectionError(f"HTTP {r.status} from {url.split('?')[0]}")
        return json.loads(r.body)

    # ----------------------------------------------------------------------------- CISA KEV
    async def kev(self) -> dict[str, dict[str, Any]]:
        if not self.cfg.get("kev", True):
            return {}
        cached = self.cache.get("kev")
        if cached is not None:
            return cached
        try:
            data = await self._json("GET", self.kev_url)
            out = {v["cveID"]: {"added": v.get("dateAdded"),
                                "ransomware": v.get("knownRansomwareCampaignUse") == "Known"}
                   for v in data.get("vulnerabilities", []) if isinstance(v, dict) and v.get("cveID")}
        except (ConnectionError, ValueError, AttributeError) as e:
            self.errors["kev"] = str(e)
            log.warning("CISA KEV catalog unavailable: %s", e)
            return {}
        self.cache.put("kev", out)
        return out

    # ----------------------------------------------------------------------------- OSV
    async def osv(self, deps: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
        """dep key -> normalized vulns, for dependencies with an OSV ecosystem/package."""
        out: dict[str, list[dict[str, Any]]] = {}
        if not self.cfg.get("osv", True):
            return out
        todo = []
        for d in deps:
            if not (d.get("ecosystem") and d.get("package")):
                continue
            ids = self.cache.get(f"osv-q:{d['key']}")
            if ids is None:
                todo.append(d)
            else:
                out[d["key"]] = ids
        for i in range(0, len(todo), 500):
            chunk = todo[i:i + 500]
            body = {"queries": [{"package": {"ecosystem": d["ecosystem"], "name": d["package"]},
                                 "version": d["version"]} for d in chunk]}
            try:
                res = await self._json("POST", f"{self.osv_url}/v1/querybatch", body)
            except (ConnectionError, ValueError) as e:
                self.errors["osv"] = str(e)
                log.warning("OSV query failed: %s", e)
                break
            for d, r in zip(chunk, res.get("results", []), strict=False):
                ids = [v["id"] for v in (r or {}).get("vulns", []) if isinstance(v, dict) and v.get("id")]
                self.cache.put(f"osv-q:{d['key']}", ids)
                out[d["key"]] = ids
        # Resolve ids -> full records (cached per id)
        sem = asyncio.Semaphore(10)
        details: dict[str, dict[str, Any] | None] = {}

        async def detail(vid: str) -> None:
            cached = self.cache.get(f"osv-v:{vid}")
            if cached is not None:
                details[vid] = cached
                return
            async with sem:
                try:
                    v = await self._json("GET", f"{self.osv_url}/v1/vulns/{quote(vid, safe='')}")
                except (ConnectionError, ValueError) as e:
                    self.errors.setdefault("osv", str(e))
                    details[vid] = None
                    return
            self.cache.put(f"osv-v:{vid}", v)
            details[vid] = v

        all_ids = sorted({i for ids in out.values() for i in ids})
        await asyncio.gather(*(detail(i) for i in all_ids))
        pkg_of = {d["key"]: d for d in deps}
        return {k: [n for vid in ids if (n := self._norm_osv(vid, details.get(vid), pkg_of[k]))]
                for k, ids in out.items() if k in pkg_of}

    @staticmethod
    def _norm_osv(vid: str, v: dict[str, Any] | None, dep: dict[str, Any]) -> dict[str, Any] | None:
        if v is None:
            return {"id": vid, "aliases": [], "summary": "", "severity": "medium", "score": None,
                    "fixed": [], "source": "osv", "url": f"https://osv.dev/vulnerability/{vid}"}
        if v.get("withdrawn"):
            return None
        aliases = [a for a in v.get("aliases", []) if isinstance(a, str)]
        cve = next((a for a in [vid, *aliases] if CVE_ID.match(a)), None)
        score = None
        for s in v.get("severity", []) or []:
            if str(s.get("type", "")).startswith("CVSS_V3"):
                score = cvss3_score(str(s.get("score", "")))
                break
        sev = severity_of(score)
        if sev is None:
            ds = str((v.get("database_specific") or {}).get("severity", "")).lower()
            sev = {"moderate": "medium"}.get(ds, ds) if ds in ("low", "moderate", "medium", "high", "critical") \
                else "medium"
        fixed = []
        for a in v.get("affected", []) or []:
            if str((a.get("package") or {}).get("name", "")).lower() != str(dep.get("package", "")).lower():
                continue
            for rng in a.get("ranges", []) or []:
                fixed += [e["fixed"] for e in rng.get("events", []) if isinstance(e, dict) and e.get("fixed")]
        return {"id": cve or vid, "aliases": [x for x in [vid, *aliases] if x != (cve or vid)][:6],
                "summary": str(v.get("summary") or v.get("details") or "")[:300],
                "severity": sev, "score": score, "fixed": sorted(set(fixed), key=version_key),
                "source": "osv", "url": f"https://osv.dev/vulnerability/{vid}",
                "published": v.get("published")}

    # ----------------------------------------------------------------------------- NVD
    async def nvd(self, vendor_product: str, version: str) -> list[dict[str, Any]] | None:
        """CVEs whose NVD configurations cover vendor:product at version (None if lookup failed)."""
        if not self.cfg.get("nvd", True):
            return None
        key = f"nvd:{vendor_product}:{version}".lower()
        cached = self.cache.get(key)
        if cached is not None:
            return cached
        if self.nvd_budget <= 0:
            self.errors["nvd"] = "max_nvd_queries reached; remaining products not checked"
            return None
        self.nvd_budget -= 1
        vendor, product = vendor_product.split(":", 1)
        params = {"virtualMatchString": f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*",
                  "versionStart": version, "versionStartType": "including",
                  "versionEnd": version, "versionEndType": "including", "resultsPerPage": 2000}
        headers = {"apiKey": self.nvd_key} if self.nvd_key else None
        async with self._nvd_lock:  # serialize + pace NVD calls
            wait = self._nvd_last + self.nvd_delay - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            try:
                data = await self._json("GET", f"{self.nvd_url}?{urlencode(params, safe=':*!')}",
                                        headers=headers)
            except (ConnectionError, ValueError) as e:
                self.errors["nvd"] = str(e)
                log.warning("NVD lookup for %s %s failed: %s", vendor_product, version, e)
                return None
            finally:
                self._nvd_last = time.monotonic()
        out = []
        for item in data.get("vulnerabilities", []) or []:
            cve = item.get("cve") or {}
            if not CVE_ID.match(str(cve.get("id", ""))) or str(cve.get("vulnStatus", "")).lower() == "rejected":
                continue
            # Defensive: re-check the version against the CVE's own match criteria.
            if not _nodes_match(cve, version, vendor_product):
                continue
            out.append(self._norm_nvd(cve))
        self.cache.put(key, out)
        return out

    @staticmethod
    def _norm_nvd(cve: dict[str, Any]) -> dict[str, Any]:
        score, sev = None, None
        metrics = cve.get("metrics") or {}
        for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(k):
                m = metrics[k][0]
                data = m.get("cvssData") or {}
                score = data.get("baseScore")
                sev = str(data.get("baseSeverity") or m.get("baseSeverity") or "").lower() or severity_of(score)
                break
        desc = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        return {"id": cve["id"], "aliases": [], "summary": desc[:300],
                "severity": sev if sev in SEVERITIES else (severity_of(score) or "medium"),
                "score": score, "fixed": [], "source": "nvd",
                "url": f"https://nvd.nist.gov/vuln/detail/{cve['id']}", "published": cve.get("published"),
                "nvd_kev": bool(cve.get("cisaExploitAdd"))}
