# ReconPipe

Async, phase-based automated reconnaissance pipeline for **authorized** security testing
(bug bounty programs in scope, pentest engagements, your own assets).

> ⚠️ Only scan targets you have written permission to test. Port scanning, content brute-forcing and
> default-credential checks are active techniques and may be illegal without authorization.

## Features

- **Async everywhere**: `asyncio` + `aiohttp` + `dnspython`, global concurrency (`--threads`) and rate limiting (`--rate-limit`)
- **Modular pipeline**: each phase reads the previous phase's JSON and writes its own (`NN_<phase>.json`)
- **Resumable**: state saved atomically after every phase; `--resume` skips completed phases
- **Fault tolerant**: a failing host, API or even a whole phase is logged and the pipeline continues
- **Rich CLI** with progress bars, `-v/-vv/-vvv` logging, YAML config, bundled wordlists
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
| 8 | Vulnerability Checks | `vulns` | missing security headers, cookie flags, open redirect, CORS, exposed .git, directory listing, takeover verification, default creds (opt-in) |
| 9 | Active Testing (opt-in `--active`) | `active` | SQLi (error-based, path, JSON login bypass), reflected XSS, path traversal, null-byte file-filter bypass, open redirect (incl. allowlist bypass), SSRF candidates, JWT checks (alg=none, sensitive claims), unauthenticated API data, IDOR, verbose errors |
| 10 | Report Generation | `report` | severity-ranked JSON + HTML + Markdown, every finding mapped to MITRE ATT&CK, a kill-chain attack plan, and an ATT&CK Navigator layer |

### MITRE ATT&CK mapping

Every finding is tagged with ATT&CK Enterprise techniques (e.g. SQLi login bypass → T1190 + T1078,
exposed `.env` → T1552.001). The report adds an **attack plan**: techniques grouped by tactic in
kill-chain order, each with the next step an attacker would take. `attack-navigator-layer.json`
opens directly in the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) as a
severity heat map. Technique names and tactics come from MITRE's official STIX data bundled in
`reconpipe/data/attack.json` (currently v20.1); refresh with `python tools/update_attack_data.py
enterprise-attack.json` and run the tests, which fail if a mapped technique was revoked.

### Active testing

`--active` sends real attack payloads and asks you to confirm authorization (`-y` skips the prompt).
Payloads are detection-only: nothing is modified and there are no out-of-band callbacks, but login
bypass attempts do create sessions. **Only use it on systems you own or have written permission to test**,
e.g. a local [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/).

## Install

```bash
git clone https://github.com/ixorex/reconpipe.git && cd reconpipe
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pip install -e .         # adds the `reconpipe` command (or: pip install -e '.[dev]' for tests/lint)
reconpipe --help         # without installing: python -m reconpipe --help
```

Requires Python 3.10+.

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

reconpipe phases          # list phases
reconpipe init-config     # write an example reconpipe.yaml
```

Phase aliases are accepted (`sub`, `http`, `tech`, `portscan`, `dirs`, `endpoints`, `vuln`...).

## Configuration

Config is merged from: defaults → `~/.config/reconpipe/config.yaml` → `./reconpipe.yaml` → `--config` → CLI flags.
API keys can also come from env vars `RECONPIPE_SECURITYTRAILS_KEY` and `RECONPIPE_OTX_KEY`.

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
scope: {exclude: []}
```

API keys are masked (`abc***`) before config is written into `manifest.json`.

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
├── 08_vulns.json
├── 09_active.json       # every active test run, with payload URL and result
├── report.json          # includes per-finding ATT&CK techniques and the attack plan
├── report.html
├── report.md
└── attack-navigator-layer.json
```

Every phase file has a `findings` list; the report merges, de-duplicates and severity-sorts them.

## Development

```bash
pip install -e '.[dev]'
pytest -q          # unit tests + integration test against a local deliberately-vulnerable aiohttp app
```

Add a phase by subclassing `reconpipe.phases.base.Phase` (set `name`, `title`, `requires`, implement
`async run(ctx) -> dict`) and registering it in `reconpipe/phases/__init__.py`.

## Security notes

- TLS verification is **off** by default so broken-cert hosts can be probed. Don't route real credentials through it.
- Results contain sensitive data (secrets found in JS, exposed `.env` content). Protect the output directory.
- The HTML report escapes all target-controlled data and ships a restrictive CSP.
- `yaml.safe_load` is used for config; the target domain is sanitized before being used as a directory name.

## License

MIT, see [LICENSE](LICENSE).
