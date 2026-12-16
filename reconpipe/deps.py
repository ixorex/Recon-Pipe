"""Dependency extraction: turn banners, headers, script URLs, JS library headers and exposed package
manifests into (product, version) records that can be looked up in vulnerability databases.

Everything here is pure parsing of data the earlier phases already collected (or that the deps phase
fetched); nothing is sent anywhere.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any

# Canonical product -> (OSV ecosystem, OSV package name, NVD CPE "vendor:product").
# OSV covers language packages (npm, PyPI, Packagist, RubyGems...); NVD covers server software.
CATALOG: dict[str, tuple[str | None, str | None, str | None]] = {
    # JavaScript libraries (client side)
    "jQuery": ("npm", "jquery", None),
    "jQuery UI": ("npm", "jquery-ui", None),
    "jQuery Migrate": ("npm", "jquery-migrate", None),
    "Bootstrap": ("npm", "bootstrap", None),
    "AngularJS": ("npm", "angular", None),
    "Angular": ("npm", "@angular/core", None),
    "React": ("npm", "react", None),
    "Vue.js": ("npm", "vue", None),
    "Lodash": ("npm", "lodash", None),
    "Underscore": ("npm", "underscore", None),
    "Moment.js": ("npm", "moment", None),
    "Handlebars": ("npm", "handlebars", None),
    "DOMPurify": ("npm", "dompurify", None),
    "Axios": ("npm", "axios", None),
    "Socket.IO": ("npm", "socket.io-client", None),
    "Chart.js": ("npm", "chart.js", None),
    "Select2": ("npm", "select2", None),
    "TinyMCE": ("npm", "tinymce", None),
    "CKEditor": ("npm", "ckeditor4", None),
    # Node / Python / Ruby server frameworks
    "Express": ("npm", "express", None),
    "Next.js": ("npm", "next", None),
    "Gunicorn": ("PyPI", "gunicorn", None),
    "Werkzeug": ("PyPI", "werkzeug", None),
    "Django": ("PyPI", "django", None),
    # Server software, CMS and appliances (NVD CPE)
    "Nginx": (None, None, "f5:nginx|nginx:nginx"),  # "|" = CPE renamed over time; all are queried
    "Apache": (None, None, "apache:http_server"),
    "Apache Tomcat": (None, None, "apache:tomcat"),
    "Microsoft IIS": (None, None, "microsoft:internet_information_services"),
    "LiteSpeed": (None, None, "litespeedtech:litespeed_web_server"),
    "Lighttpd": (None, None, "lighttpd:lighttpd"),
    "OpenResty": (None, None, "openresty:openresty"),
    "Jetty": (None, None, "eclipse:jetty"),
    "Caddy": (None, None, "caddyserver:caddy"),
    "PHP": (None, None, "php:php"),
    "OpenSSL": (None, None, "openssl:openssl"),
    "OpenSSH": (None, None, "openbsd:openssh"),
    "Dropbear SSH": (None, None, "dropbear_ssh_project:dropbear_ssh"),
    "vsftpd": (None, None, "beasts:vsftpd"),
    "ProFTPD": (None, None, "proftpd:proftpd"),
    "Exim": (None, None, "exim:exim"),
    "MySQL": (None, None, "oracle:mysql"),
    "WordPress": (None, None, "wordpress:wordpress"),
    "Drupal": (None, None, "drupal:drupal"),
    "Joomla": (None, None, "joomla:joomla\\!"),
    "Jenkins": (None, None, "jenkins:jenkins"),
    "Kibana": (None, None, "elastic:kibana"),
    "Grafana": (None, None, "grafana:grafana"),
    "Ghost": (None, None, "ghost:ghost"),
    "Python": (None, None, "python:python"),
}
CLIENT_SIDE = {n for n, (eco, _, _) in CATALOG.items() if eco == "npm"} - {"Express", "Next.js"}

# Fingerprint-phase technology names that differ from catalog names.
FINGERPRINT_ALIASES = {"Flask": "Werkzeug", "Tomcat": "Apache Tomcat"}

# Lower-case "Product/1.2.3" tokens in Server / X-Powered-By headers and HTTP banners.
SERVER_TOKENS = {
    "apache": "Apache", "nginx": "Nginx", "openresty": "OpenResty", "microsoft-iis": "Microsoft IIS",
    "litespeed": "LiteSpeed", "lighttpd": "Lighttpd", "jetty": "Jetty", "caddy": "Caddy", "php": "PHP",
    "openssl": "OpenSSL", "gunicorn": "Gunicorn", "werkzeug": "Werkzeug", "python": "Python",
    "next.js": "Next.js", "apache-tomcat": "Apache Tomcat", "tomcat": "Apache Tomcat",
}
TOKEN_RE = re.compile(r"([A-Za-z][\w.\-]*)/v?(\d+(?:\.\d+)+[a-z]?\d*)", re.IGNORECASE)

# Service banners from the port scan.
BANNER_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("OpenSSH", re.compile(r"OpenSSH[_-](\d+\.\d+(?:\.\d+)?)(p\d+)?", re.IGNORECASE)),
    ("Dropbear SSH", re.compile(r"dropbear[_-](\d{4}\.\d+)", re.IGNORECASE)),
    ("vsftpd", re.compile(r"vsFTPd (\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("ProFTPD", re.compile(r"ProFTPD (\d+\.\d+\.\d+[a-z]?)", re.IGNORECASE)),
    ("Exim", re.compile(r"\bExim (\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
]
MYSQL_BANNER = re.compile(r"(\d+\.\d+\.\d+)(?:-[\w.\-]+)?")

# Version headers inside JavaScript bundles / library files.
JS_LIBRARY_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("jQuery", re.compile(r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)")),
    ("jQuery UI", re.compile(r"jQuery UI - v(\d+\.\d+\.\d+)")),
    ("jQuery Migrate", re.compile(r"jQuery Migrate - v(\d+\.\d+\.\d+)")),
    ("Bootstrap", re.compile(r"Bootstrap v(\d+\.\d+\.\d+)")),
    ("AngularJS", re.compile(r"AngularJS v(\d+\.\d+\.\d+)")),
    ("Angular", re.compile(r"@license Angular v(\d+\.\d+\.\d+)")),
    ("React", re.compile(r"@license React v(\d+\.\d+\.\d+)")),
    ("Vue.js", re.compile(r"Vue\.js v(\d+\.\d+\.\d+)")),
    ("Lodash", re.compile(r"@license\s+(?:Lodash|lodash)\s+(\d+\.\d+\.\d+)")),
    ("Underscore", re.compile(r"Underscore\.js (\d+\.\d+\.\d+)")),
    ("Moment.js", re.compile(r"//! version : (\d+\.\d+\.\d+)")),
    ("Handlebars", re.compile(r"@license\s+handlebars v(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("DOMPurify", re.compile(r"@license DOMPurify (\d+\.\d+\.\d+)")),
    ("Axios", re.compile(r"Axios v(\d+\.\d+\.\d+)")),
    ("Chart.js", re.compile(r"Chart\.js v(\d+\.\d+\.\d+)")),
]

# Script URLs: file names (jquery-3.4.1.min.js) and CDN paths (/npm/pkg@1.2.3/, /ajax/libs/pkg/1.2.3/).
URL_NAMES = {"jquery": "jQuery", "jquery-ui": "jQuery UI", "jquery-migrate": "jQuery Migrate",
             "bootstrap": "Bootstrap", "angular": "AngularJS", "angular.js": "AngularJS", "react": "React",
             "react-dom": "React", "vue": "Vue.js", "lodash": "Lodash", "lodash.js": "Lodash",
             "underscore": "Underscore", "underscore.js": "Underscore", "moment": "Moment.js",
             "moment.js": "Moment.js", "handlebars": "Handlebars", "handlebars.js": "Handlebars",
             "dompurify": "DOMPurify", "axios": "Axios", "socket.io": "Socket.IO", "chart.js": "Chart.js",
             "select2": "Select2", "tinymce": "TinyMCE", "twitter-bootstrap": "Bootstrap"}
URL_FILE_RE = re.compile(r"/([a-z][a-z.\-]*?)[.\-@]v?(\d+\.\d+\.\d+)(?:[.\-](?:min|slim|bundle|esm))*\.js(?:$|\?)",
                         re.IGNORECASE)
URL_CDN_RE = re.compile(r"/(?:npm|gh)/([@a-z0-9.\-/]+?)@v?(\d+\.\d+\.\d+)/|/ajax/libs/([a-z0-9.\-]+)/(\d+\.\d+\.\d+)/",
                        re.IGNORECASE)

SEMVER_PREFIX = re.compile(r"^[\s^~>=<v]*")
VERSION_OK = re.compile(r"^\d+(?:\.\d+){0,3}[\w.\-+]*$")


@dataclass
class Dependency:
    name: str
    version: str
    ecosystem: str | None = None
    package: str | None = None
    cpe: str | None = None  # "vendor:product", alternatives separated by "|"
    client_side: bool = False
    approximate: bool = False  # version taken from a range such as ^1.2.0
    sources: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        ident = f"{self.ecosystem}:{self.package}" if self.package else (self.cpe or self.name.lower())
        return f"{ident}@{self.version}"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["key"] = self.key
        return d


def make(name: str, version: str, source: str, host: str = "", *, ecosystem: str | None = None,
         package: str | None = None, approximate: bool = False) -> Dependency | None:
    """Build a Dependency for a catalog product (or an explicit package from a manifest)."""
    version = SEMVER_PREFIX.sub("", str(version or "")).strip()
    if not version or not VERSION_OK.match(version) or len(version) > 40:
        return None
    eco, pkg, cpe = CATALOG.get(name, (None, None, None))
    if ecosystem:  # manifest entry: the package itself is the dependency
        eco, pkg, cpe = ecosystem, package or name, None
    if not (pkg or cpe):
        return None
    return Dependency(name=name, version=version, ecosystem=eco, package=pkg, cpe=cpe,
                      client_side=name in CLIENT_SIDE,
                      approximate=approximate, sources=[source], hosts=[host] if host else [])


class Inventory:
    """De-duplicating collection of dependencies (merges sources and hosts)."""

    def __init__(self) -> None:
        self.items: dict[str, Dependency] = {}

    def add(self, dep: Dependency | None) -> None:
        if dep is None:
            return
        cur = self.items.get(dep.key)
        if cur is None:
            self.items[dep.key] = dep
            return
        cur.sources += [s for s in dep.sources if s not in cur.sources]
        cur.hosts += [h for h in dep.hosts if h not in cur.hosts]
        cur.approximate = cur.approximate and dep.approximate

    def list(self) -> list[Dependency]:
        return sorted(self.items.values(), key=lambda d: (d.name.lower(), d.version))


# --------------------------------------------------------------------------------------------- parsers
def from_header(value: str) -> list[tuple[str, str]]:
    """'Apache/2.4.49 (Unix) OpenSSL/1.1.1k PHP/7.4.3' -> [(Apache, 2.4.49), (OpenSSL, 1.1.1k), ...]"""
    out = []
    for tok, ver in TOKEN_RE.findall(value or ""):
        name = SERVER_TOKENS.get(tok.lower())
        if name:
            out.append((name, ver))
    return out


def from_banner(banner: str, port: int | None = None) -> list[tuple[str, str]]:
    out = [(name, m.group(1)) for name, rx in BANNER_RULES if (m := rx.search(banner or ""))]
    out += from_header(banner)
    if port == 3306 and not out and (m := MYSQL_BANNER.search(banner or "")):
        out.append(("MySQL", m.group(1)))
    return out


def from_js(text: str) -> list[tuple[str, str]]:
    """Library version headers in a JavaScript file (first match per library)."""
    head = text[:400_000]
    return [(name, m.group(1)) for name, rx in JS_LIBRARY_RULES if (m := rx.search(head))]


def from_script_url(url: str) -> list[tuple[str, str]]:
    out = []
    for m in URL_CDN_RE.finditer(url):
        pkg, ver = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
        name = URL_NAMES.get(pkg.lower().rstrip("/"))
        if name:
            out.append((name, ver))
    if not out and (m := URL_FILE_RE.search(url)):
        name = URL_NAMES.get(m.group(1).lower())
        if name:
            out.append((name, m.group(2)))
    return out


# Manifest parsers: return (ecosystem, package, version, approximate)
ManifestEntry = tuple[str, str, str, bool]
MAX_MANIFEST_ENTRIES = 3000


def parse_package_json(text: str) -> list[ManifestEntry]:
    data = json.loads(text)
    if not isinstance(data, dict):
        return []
    out = []
    for sect in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(sect) or {}).items():
            if isinstance(spec, str) and re.match(r"^[\s^~>=v]*\d", spec):
                out.append(("npm", str(name), spec, not re.match(r"^v?\d", spec.strip())))
    return out


def parse_package_lock(text: str) -> list[ManifestEntry]:
    data = json.loads(text)
    out: list[ManifestEntry] = []
    if not isinstance(data, dict):
        return out
    for path, info in (data.get("packages") or {}).items():  # lockfile v2/v3
        if path and isinstance(info, dict) and info.get("version"):
            out.append(("npm", path.rsplit("node_modules/", 1)[-1], str(info["version"]), False))
    if not out:  # lockfile v1
        for name, info in (data.get("dependencies") or {}).items():
            if isinstance(info, dict) and info.get("version"):
                out.append(("npm", str(name), str(info["version"]), False))
    return out


YARN_BLOCK = re.compile(r'^"?(@?[^@\s"]+)@[^\n]*:\n\s+version "?([^"\n]+)"?', re.MULTILINE)


def parse_yarn_lock(text: str) -> list[ManifestEntry]:
    return [("npm", n, v, False) for n, v in YARN_BLOCK.findall(text)]


def parse_composer_lock(text: str) -> list[ManifestEntry]:
    data = json.loads(text)
    out = []
    for sect in ("packages", "packages-dev"):
        for p in (data.get(sect) or []) if isinstance(data, dict) else []:
            if isinstance(p, dict) and p.get("name") and p.get("version"):
                out.append(("Packagist", str(p["name"]), str(p["version"]).lstrip("v"), False))
    return out


REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)\s*==\s*([\w.\-+]+)", re.MULTILINE)


def parse_requirements(text: str) -> list[ManifestEntry]:
    return [("PyPI", n, v, False) for n, v in REQ_LINE.findall(text)]


GEM_LINE = re.compile(r"^    ([A-Za-z0-9_.\-]+) \(([\d][\w.\-]*)\)$", re.MULTILINE)


def parse_gemfile_lock(text: str) -> list[ManifestEntry]:
    return [("RubyGems", n, v, False) for n, v in GEM_LINE.findall(text)]


# path -> (parser, validator regex on the raw body, severity of the exposure finding)
MANIFESTS: dict[str, tuple[Any, re.Pattern[str], str]] = {
    "/package.json": (parse_package_json, re.compile(r'^\s*\{[\s\S]*"(dependencies|devDependencies)"'), "low"),
    "/package-lock.json": (parse_package_lock, re.compile(r'^\s*\{[\s\S]*"lockfileVersion"'), "medium"),
    "/yarn.lock": (parse_yarn_lock, re.compile(r"(?m)^# yarn lockfile|^\s+version \""), "medium"),
    "/composer.lock": (parse_composer_lock, re.compile(r'^\s*\{[\s\S]*"packages"'), "medium"),
    "/requirements.txt": (parse_requirements, re.compile(r"(?m)^[A-Za-z0-9][\w.\-]*\s*==\s*\d"), "low"),
    "/Gemfile.lock": (parse_gemfile_lock, re.compile(r"(?m)^GEM$|^  specs:$"), "medium"),
}


def parse_manifest(path: str, body: str) -> list[ManifestEntry] | None:
    """Entries of a manifest, or None if the body does not look like that manifest (soft 404 etc.)."""
    spec = MANIFESTS.get(path)
    if not spec:
        return None
    parser, validator, _ = spec
    if not validator.search(body[:200_000]):
        return None
    try:
        return parser(body)[:MAX_MANIFEST_ENTRIES]
    except (ValueError, TypeError, AttributeError):
        return None
