# ReconPipe

Async, phase-based automated reconnaissance pipeline for **authorized** security testing
(bug bounty programs in scope, pentest engagements, your own assets).

> ⚠️ Only scan targets you have written permission to test. Port scanning, content brute-forcing,
> default-credential checks, `--active` attack payloads and full blast mode are active techniques and may
> be illegal without authorization.

**New in 0.2:** dependency scanning, CVE mapping (OSV.dev + NVD + CISA KEV), full blast recursive mode,
an interactive shell, and a security hardening pass (see [Security and safe use](#security-and-safe-use)).

## Features

- **Async everywhere**: `asyncio` + `aiohttp` + `dnspython`, global concurrency (`--threads`) and rate limiting (`--rate-limit`)
- **Modular pipeline**: each phase reads the previous phase's JSON and writes its own (`NN_<phase>.json`)
- **Resumable**: state saved atomically after every phase; `--resume` skips completed phases
- **Fault tolerant**: a failing host, API or even a whole phase is logged and the pipeline continues
- **Rich CLI** with progress bars, `-v/-vv/-vvv` logging, YAML config, bundled wordlists
- **Interactive shell**: run `reconpipe` once, then type `target example.com`, `quick`, `scan`, `blast`, `cves`...
- **Dependency scanning + CVE mapping**: what the target runs on, matched against current public CVE data
- **Full blast mode**: every phase, then recursively follows new hosts and web ports until a dead end
- **Reports**: `report.json`, collapsible/filterable `report.html`, and `report.md`

| # | Phase | Name | What it does |
|---|-------|------|--------------|
| 1 | Subdomain Enumeration | `subdomain` | crt.sh, HackerTarget, AlienVault OTX, SecurityTrails (API key), DNS brute-force, wildcard detection |
| 2 | DNS Resolution & Analysis | `dns` | A/AAAA/CNAME (+MX/TXT/NS for zone names), IP grouping, CDN/WAF detection, dangling-CNAME takeover candidates, SPF/DMARC |
| 3 | HTTP Probing | `probe` | 80/443/8080/8443: status, title, length, redirect chain, headers, TLS cert (SANs, issuer, expiry, trust) |
| 4 | Tech Fingerprinting | `fingerprint` | headers, cookies, HTML, meta tags, scripts, robots.txt / sitemap.xml / security.txt, Wappalyzer-style categories |
| 5 | Port Scanning | `ports` | async TCP connect scan of top 100 ports per unique IP, banner grabbing (CDN IPs skipped by default) |
| 6 | Content Discovery | `content` | built-in path wordlist + robots.txt entries, soft-404 calibration, flags admin panels/backups/configs/.git/.env |
| 7 | JS/Endpoint Extraction | `js` | first-party JS + inline scripts: endpoints, secrets (AWS, GitHub, Stripe, Slack, JWT, keys...), internal URLs, comments, source maps |
| 8 | Dependency Scanning | `deps` | server software, frameworks, CMS, JS libraries and package versions from headers, banners, JS headers, script/CDN URLs and exposed `package.json` / `package-lock.json` / `yarn.lock` / `composer.lock` / `requirements.txt` / `Gemfile.lock` |
| 9 | CVE Mapping | `cve` | matches every versioned dependency against OSV.dev, the NVD CVE API 2.0 and the CISA Known Exploited Vulnerabilities catalog (cached); CVSS scores, fixed versions, KEV flags |
| 10 | Vulnerability Checks | `vulns` | missing security headers, cookie flags, open redirect, CORS, exposed .git, directory listing, takeover verification, default creds (opt-in) |
| 11 | Active Testing (opt-in `--active`) | `active` | SQLi (error-based, path, JSON and HTML-form login bypass), HTML link/form crawl, reflected XSS, path traversal, null-byte file-filter bypass, open redirect (incl. allowlist bypass), SSRF candidates, JWT checks (alg=none, sensitive claims), unauthenticated API data, IDOR, verbose errors |
| 12 | Report Generation | `report` | severity-ranked JSON + HTML + Markdown, every finding mapped to MITRE ATT&CK, a kill-chain attack plan, and an ATT&CK Navigator layer |

### MITRE ATT&CK mapping

Every finding is tagged with ATT&CK Enterprise techniques (e.g. SQLi login bypass → T1190 + T1078,
exposed `.env` → T1552.001). The report adds an **attack plan**: techniques grouped by tactic in
kill-chain order, each with the next step an attacker would take. `attack-navigator-layer.json`
opens directly in the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) as a
severity heat map. Technique names and tactics come from MITRE's official STIX data bundled in
`reconpipe/data/attack.json` (currently v20.1); refresh with `python tools/update_attack_data.py
enterprise-attack.json` and run the tests, which fail if a mapped technique was revoked.

### Dependency scanning and CVE mapping

The `deps` phase builds a software inventory with versions: `Server`/`X-Powered-By` tokens
(`Apache/2.4.49 OpenSSL/1.1.1k PHP/7.4.3`), fingerprinted CMS/framework versions, service banners from
the port scan (OpenSSH, vsftpd, ProFTPD, Exim, MySQL), library headers inside JavaScript
(`/*! jQuery v3.4.1`), script URLs including third-party CDNs (`jquery-3.4.1.min.js`,
`/npm/bootstrap@4.3.1/`) and, when they are exposed, full package manifests and lockfiles.

The `cve` phase looks each one up in current public data:

- **OSV.dev** for packages and JS libraries (npm, PyPI, Packagist, RubyGems), with fixed versions
- **NVD CVE API 2.0** for server software by CPE and version range (results are re-checked against each
  CVE's own version ranges to avoid false matches)
- **CISA KEV** to flag CVEs exploited in the wild: a server component with a KEV CVE is reported as critical

One finding per vulnerable component lists its CVEs (KEV first, then by CVSS), the minimum fixed version
and an upgrade recommendation, and is mapped to ATT&CK (T1190 / T1189 + T1588.006). Only product names and
versions are sent to these APIs, never your target. Responses are cached in `~/.cache/reconpipe/cve` for
24 h (`cve.cache_ttl_hours`). Without an API key NVD allows 5 requests per 30 s, so ReconPipe paces NVD
calls and stops after `cve.max_nvd_queries`; set `RECONPIPE_NVD_KEY` (free from NVD) for 10x the rate.
`--no-cve` skips all lookups for a fully offline run. Versions are detected passively, so distro
back-ported patches can produce false positives: confirm before reporting.

### Full blast mode

```bash
reconpipe blast -d example.com            # asks for authorization (type the target name)
reconpipe blast -d example.com --passive  # everything except active attack payloads
```

Runs every phase including active tests, with deeper settings (recursive content discovery into found
directories, crawling of discovered pages and lazy-loaded JS chunks, all top ports). It then keeps
following what it found: new in-scope hosts from TLS certificates, JavaScript, sitemaps, redirects and
CNAMEs, and web services on non-standard ports from the port scan. Each recursion round is saved under
`results/<target>/rounds/rN/` and merged into one report. It stops at a dead end (a round finds nothing new)
or at the limits: `--max-depth` (default 3 rounds), `--max-hosts` (default 100 new hosts) and the normal
`--rate-limit` / `--threads`. Scope rules always apply: only the target and its subdomains, minus
`--exclude`, and never private addresses of a public target.

### Active testing

`--active` sends real attack payloads and asks you to confirm authorization: for a public target you type
its name, for a local lab target you answer y/N (`-y` skips the prompt for scripts; the confirmation is
recorded in `manifest.json`). The same gate applies to `--default-creds`, `blast`, and to
`active.enabled: true` set in a config file.
Without `--active` the phase shows as **skipped** in the summary, with the reason and how to turn it on.
Inputs come from JS endpoints, content-discovery hits and a same-origin HTML crawl (`active.crawl_pages`,
default 40) that picks up links with query parameters and GET/POST forms, so classic server-rendered
sites (JSP, PHP, ASP) get their search boxes, feedback forms and login forms tested too.
Payloads are detection-only: nothing is modified and there are no out-of-band callbacks, but login
bypass attempts do create sessions. **Only use it on systems you own or have written permission to test**,
e.g. a local [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/).

## Install

Requires **Python 3.10+** and Git. `requirements.txt` pins every runtime dependency (direct and
transitive) to exact, tested versions; `pyproject.toml` keeps compatible ranges with security floors.

### Windows (PowerShell)

```powershell
git clone https://github.com/ixorex/reconpipe.git
cd reconpipe
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # cmd.exe: .venv\Scripts\activate.bat
pip install -r requirements.txt       # exact, tested dependency pins
pip install -e . --no-deps            # adds the `reconpipe` command
reconpipe                             # starts the interactive shell
```

If PowerShell refuses to run `Activate.ps1` ("running scripts is disabled on this system"), allow
local scripts for your user once with `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, or call
the venv directly without activating: `.\.venv\Scripts\reconpipe.exe --help`.

### macOS / Linux

```bash
git clone https://github.com/ixorex/reconpipe.git
cd reconpipe
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e . --no-deps
reconpipe
```

Activate the venv (`.venv\Scripts\Activate.ps1` or `source .venv/bin/activate`) in every new terminal
before running `reconpipe`. Without `pip install -e .` you can still run it as `python -m reconpipe`.

### Updating

```bash
git pull
pip install -r requirements.txt       # picks up any new dependencies
```

## Quick start: safe local lab (OWASP Juice Shop)

The safest way to try every phase, including `--active`, is a deliberately vulnerable app on your own machine.

1. Start [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) on port 3000, either with Docker
   (`docker run -d -p 3000:3000 bkimminich/juice-shop`) or, without Docker, by downloading the
   `juice-shop-<version>_node<NN>_win32_x64.zip` (or linux/macOS) build that matches your Node.js
   version from the [releases page](https://github.com/juice-shop/juice-shop/releases), unzipping it and
   running `npm start` (or `node build/app`) inside the folder.
2. Check http://localhost:3000 opens in your browser.
3. Scan it:

   ```bash
   reconpipe scan -d localhost:3000 --threads 10 --active
   ```

4. Open `results/localhost/report.html`, and load `results/localhost/attack-navigator-layer.json` in the
   [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) ("Open Existing Layer" →
   "Upload from local").

## Interactive shell

Run `reconpipe` (or `reconpipe shell`) once, then type short commands:

```text
reconpipe> target example.com
reconpipe (example.com)> quick              # passive: subdomains, DNS, HTTP, tech, JS, dependencies, CVEs
reconpipe (example.com)> deps               # what the target relies on
reconpipe (example.com)> cves               # known CVEs in those dependencies (KEV = exploited in the wild)
reconpipe (example.com)> findings high
reconpipe (example.com)> set rate 20        # also: threads, proxy, timeout, output, top-ports, cve, depth...
reconpipe (example.com)> scan --active      # full pipeline + attack payloads (asks for authorization once)
reconpipe (example.com)> blast              # full blast, recursive until a dead end
reconpipe (example.com)> open               # open the HTML report
reconpipe (example.com)> target localhost:3000
```

`help` lists every command, `options` shows current settings, `run deps,cve` runs chosen phases, and
`scan --resume` continues an interrupted run. Ctrl-C stops the current scan and returns to the prompt.
Authorization for intrusive checks is asked once per target per session.

## Usage

```bash
# Full pipeline
reconpipe scan -d example.com --threads 50 --output ./results/

# Selected phases, resuming from saved state
reconpipe scan -d example.com --phases subdomain,dns,probe --resume

# Regenerate the reports from saved phase data
reconpipe report ./results/example.com/

# Through Burp, slower, more logging, exclude hosts
reconpipe scan -d example.com --proxy http://127.0.0.1:8080 --rate-limit 10 -vv \
  --exclude '^vpn\.' --exclude 'legacy\.example\.com'

# Custom wordlists, fewer ports, no DNS brute-force
reconpipe scan -d example.com --sub-wordlist big.txt --content-wordlist raft.txt --top-ports 30 --no-bruteforce

# Local lab target (e.g. OWASP Juice Shop): subdomain/DNS/email checks are skipped,
# and the given port is probed first
reconpipe scan -d localhost:3000 --threads 10

# Active vulnerability testing + MITRE ATT&CK attack plan (authorized targets ONLY)
reconpipe scan -d localhost:3000 --active

# Opt-in default credential checks on HTTP Basic-auth admin panels
reconpipe scan -d example.com --default-creds

# Full blast (everything, recursive), or without attack payloads
reconpipe blast -d localhost:3000 --max-depth 3
reconpipe blast -d example.com --passive --rate-limit 20

# Offline run: no CVE lookups
reconpipe scan -d example.com --no-cve

reconpipe                 # interactive shell
reconpipe phases          # list phases
reconpipe init-config     # write an example reconpipe.yaml
```

On Windows PowerShell, continue long commands with a backtick (`` ` ``) instead of `\`, and quote
regexes with single quotes as shown.

Phase aliases are accepted (`sub`, `http`, `tech`, `portscan`, `dirs`, `endpoints`, `libs`, `cves`, `vuln`, `attack`...).

### `scan` options

| Option | Description |
|---|---|
| `-d, --domain` | Target: `example.com`, a URL, or a lab host such as `localhost:3000` / `127.0.0.1:8080` (required) |
| `-o, --output` | Output directory (default `./results`) |
| `-t, --threads` | Concurrent network tasks (default 50) |
| `--rate-limit` | Max requests per second, `0` = unlimited (default 100) |
| `--timeout` | Per-request timeout in seconds (default 10) |
| `-p, --phases` | Comma list of phases or `all` (default) |
| `--resume` | Skip phases already completed in the output directory |
| `-c, --config` | YAML config file |
| `--proxy` | HTTP proxy, e.g. Burp at `http://127.0.0.1:8080` |
| `--no-bruteforce` | Skip DNS brute-force |
| `--sub-wordlist`, `--content-wordlist` | Custom wordlists |
| `--top-ports` | Number of top ports to scan (max 100) |
| `--exclude` | Regex of hosts to exclude (repeatable) |
| `--default-creds` | Try default credentials on HTTP Basic-auth admin panels (opt-in) |
| `--active` | Run the active testing phase (attack payloads, opt-in, asks for confirmation) |
| `-y, --yes` | Skip the authorization prompt for intrusive checks (for scripts/CI) |
| `--no-cve` | Skip CVE lookups (no queries to OSV/NVD/CISA) |
| `--allow-private` | Also test hosts of a public target that resolve to private/loopback/link-local IPs |
| `-v, --verbose` | `-v` info, `-vv` debug, `-vvv` trace |
| `--log-file` | Also write logs to this file |

`blast` takes the same connection/scope options plus `--passive`, `--max-depth` and `--max-hosts`.

Other commands: `reconpipe shell` (also the default with no command), `reconpipe report <results-dir>` regenerates reports (including the ATT&CK plan) from
saved data, `reconpipe phases` lists phases, `reconpipe init-config` writes an example `reconpipe.yaml`.

## Configuration

Config is merged from: defaults → `~/.config/reconpipe/config.yaml` → `./reconpipe.yaml` → `--config` → CLI flags.
API keys can also come from env vars `RECONPIPE_SECURITYTRAILS_KEY`, `RECONPIPE_OTX_KEY` and
`RECONPIPE_NVD_KEY`. Every value is validated on load (ranges for threads/rate/timeout/ports, proxy
format, scope regexes, API URLs), so a typo fails fast with a clear message.

```yaml
threads: 50
rate_limit: 100          # requests/sec, 0 = unlimited
timeout: 10
verify_tls: false
proxy: null
resolvers: [1.1.1.1, 8.8.8.8, 9.9.9.9]
api_keys:
  securitytrails: "YOUR_KEY"
  otx: null
subdomain: {bruteforce: true, wordlist: null, max_bruteforce: 5000}
ports: {top: 100, scan_cdn: false, concurrency: 300}
content: {wordlist: null, max_hosts: 50, extensions: [php, bak]}
js: {max_files_per_host: 30}
vulns: {default_creds: false, open_redirect: true, cors: true}
active: {enabled: false, max_endpoints: 150, crawl_pages: 40}   # enabled: true is the same as --active (still asks)
deps: {manifests: true}                        # probe for exposed package manifests
cve: {enabled: true, osv: true, nvd: true, kev: true, cache_ttl_hours: 24, max_nvd_queries: 40}
blast: {max_depth: 3, max_new_hosts: 100}
scope: {exclude: [], allow_private: false}
```

API keys are masked (`abc***`) before config is written into `manifest.json`. `reconpipe.yaml`,
`config.yaml`, `.env` files and `results/` are in `.gitignore`, so keys and scan output are never committed.

## Output layout

```
results/example.com/
├── manifest.json        # phase status, timings, redacted config (drives --resume)
├── 01_subdomain.json
├── 02_dns.json
├── 03_probe.json
├── 04_fingerprint.json
├── 05_ports.json
├── 06_content.json
├── 07_js.json           # contains FULL secret values (also embedded in report.json); HTML/MD show redacted values
├── 08_deps.json         # dependency inventory (component, version, ecosystem/CPE, where seen)
├── 09_cve.json          # CVEs per dependency (CVSS, fixed versions, KEV)
├── 10_vulns.json
├── 11_active.json       # every active test run, with payload URL and result
├── rounds/r1/ ...       # full blast recursion rounds (merged into the report)
├── report.json          # includes per-finding ATT&CK techniques and the attack plan
├── report.html
├── report.md
└── attack-navigator-layer.json
```

Every phase file has a `findings` list; the report merges, de-duplicates and severity-sorts them.

## Development

```bash
pip install -r requirements.txt -r requirements-dev.txt
pip install -e . --no-deps
pytest -q                   # unit + integration tests against local vulnerable apps and fake OSV/NVD/KEV APIs
ruff check reconpipe tests
```

New active checks should be opt-in and tagged so `reconpipe/attack.py` can map them to ATT&CK
(add a rule to `RULES`; the tests verify every mapped technique ID exists).

Add a phase by subclassing `reconpipe.phases.base.Phase` (set `name`, `title`, `requires`, implement
`async run(ctx) -> dict`) and registering it in `reconpipe/phases/__init__.py`.

## Troubleshooting

| Problem | Fix |
|---|---|
| `reconpipe: command not found` / not recognized | Activate the venv, or run `pip install -e .` (or use `python -m reconpipe`) |
| `ModuleNotFoundError: No module named 'aiohttp'` (or typer, rich, dns, yaml...) | `pip install -r requirements.txt` inside the activated venv |
| `Activate.ps1 cannot be loaded` on Windows | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, or call `.\.venv\Scripts\reconpipe.exe` directly |
| Garbled box characters in old Windows consoles | Use Windows Terminal, or set `$env:PYTHONIOENCODING="utf-8"` |
| Scan finds no live services | Check the target opens in a browser from the same machine; firewalls/VPNs can block it |
| CVE Mapping phase is slow | NVD allows 5 requests / 30 s without a key: set `RECONPIPE_NVD_KEY`, lower `cve.max_nvd_queries`, or `--no-cve`. Results are cached for 24 h |
| `Skipping <host>: resolves only to private/loopback addresses` | Expected for public targets (safety guard). Use `--allow-private` only if those internal hosts are in scope |
| No arrow-key history in the shell on Windows | Optional: `pip install pyreadline3`; the shell works without it |
| `Invalid domain` | Pass a hostname (`example.com`), URL, or `localhost:PORT`, not a path |

## Security and safe use

ReconPipe is built so that a mistake by the operator, or a hostile target, does not turn it against
something you did not mean to test:

- **Authorization gate**: active payloads, default-credential attempts and full blast require explicit
  confirmation (type the target's name for public targets), whatever enabled them (flag, shell or config
  file). The confirmation is recorded in `manifest.json`.
- **Scope enforcement**: only the target and its subdomains are contacted, minus `--exclude` regexes.
  Redirects are followed hop by hop and only within scope, so a target cannot bounce the scanner to other
  sites or internal addresses.
- **Private address guard**: for a public target, hosts that resolve to loopback, RFC 1918, link-local
  (including cloud metadata at 169.254.169.254) or other non-public addresses are skipped by probing, port
  scanning and active tests, unless you pass `--allow-private`. A hostile DNS zone cannot aim ReconPipe at
  your LAN. Local lab targets (`localhost`, IP literals) are unaffected.
- **Input validation**: targets, phases, numeric settings, proxy URLs, scope regexes and wordlist paths are
  validated; the shell splits arguments with `shlex` and never invokes a system shell.
- **Safe output**: results directories are created owner-only (0700) and every JSON/HTML/Markdown file is
  written atomically with 0600 permissions on POSIX; target names are sanitized before becoming paths, and
  manifest file references outside the results directory are ignored.
- **Untrusted content handling**: the HTML report escapes all target data and ships a restrictive CSP;
  terminal output strips control characters and escapes rich markup, so banners/titles cannot inject
  terminal escape sequences.
- **Third-party APIs** (passive DNS sources, OSV, NVD, CISA) always verify TLS, because they may carry API
  keys; only target traffic skips verification so broken-cert hosts can be probed. API keys and proxy
  credentials are masked in `manifest.json`.
- **Supply chain**: exact dependency pins in `requirements.txt`, security floors in `pyproject.toml`, no
  secrets in the repo (`reconpipe.yaml`, `.env*` and `results/` are git-ignored).

Results still contain sensitive data (secrets found in JS, exposed `.env` content): protect and delete
them when done. `yaml.safe_load` is used for config files.

## License

MIT, see [LICENSE](LICENSE).
