"""Tests for dependency scanning, CVE mapping, full blast mode, the interactive shell and hardening."""

from __future__ import annotations

import asyncio
import json
import os
import socket
from pathlib import Path

import pytest
from aiohttp import web

from reconpipe.config import load_config
from reconpipe.cve import CveCache, cvss3_score, in_range, version_key
from reconpipe.deps import (
    Inventory,
    from_banner,
    from_header,
    from_js,
    from_script_url,
    make,
    parse_manifest,
)
from reconpipe.net import DnsClient, HttpClient
from reconpipe.phases.base import Context
from reconpipe.state import StateStore
from reconpipe.utils import is_public_ip, safe_text


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


async def start(app: web.Application) -> tuple[web.AppRunner, int]:
    port = free_port()
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", port).start()
    return runner, port


# ============================================================================== dependency parsing
def test_header_tokens():
    got = from_header("Apache/2.4.49 (Unix) OpenSSL/1.1.1k PHP/7.4.3 mod_perl/2.0")
    assert ("Apache", "2.4.49") in got and ("OpenSSL", "1.1.1k") in got and ("PHP", "7.4.3") in got
    assert all(n != "mod_perl" for n, _ in got)


def test_banners():
    assert ("OpenSSH", "8.9") in from_banner("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1", 22)
    assert ("vsftpd", "3.0.3") in from_banner("220 (vsFTPd 3.0.3)", 21)
    assert ("Exim", "4.92") in from_banner("220 mx ESMTP Exim 4.92 Tue", 25)
    assert ("MySQL", "5.7.33") in from_banner("J...5.7.33-0ubuntu0.18.04.1...", 3306)
    assert from_banner("random noise", 9999) == []


def test_js_library_headers_and_urls():
    js = "/*! jQuery v3.4.1 | (c) JS Foundation */ ... /**\n * @license AngularJS v1.7.9\n */"
    assert ("jQuery", "3.4.1") in from_js(js) and ("AngularJS", "1.7.9") in from_js(js)
    assert from_script_url("https://code.jquery.com/jquery-3.4.1.min.js") == [("jQuery", "3.4.1")]
    assert from_script_url("https://cdn.jsdelivr.net/npm/bootstrap@4.3.1/dist/js/bootstrap.min.js") == \
        [("Bootstrap", "4.3.1")]
    assert from_script_url("https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.15/lodash.min.js") == \
        [("Lodash", "4.17.15")]
    assert from_script_url("/static/app.4f3a.js") == []


def test_manifest_parsers_and_validation():
    pj = json.dumps({"name": "x", "dependencies": {"lodash": "^4.17.15", "express": "4.17.1",
                                                   "local": "file:../x"}})
    e = parse_manifest("/package.json", pj)
    assert ("npm", "lodash", "^4.17.15", True) in e and ("npm", "express", "4.17.1", False) in e
    assert all(p != "local" for _, p, _, _ in e)
    lock = json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/minimist": {"version": "1.2.5"},
                                                          "node_modules/a/node_modules/@scope/b": {"version": "2.0.0"}}})
    assert ("npm", "@scope/b", "2.0.0", False) in parse_manifest("/package-lock.json", lock)
    assert parse_manifest("/requirements.txt", "django==3.2.1\nrequests>=2\n") == [("PyPI", "django", "3.2.1", False)]
    assert ("RubyGems", "rails", "6.1.0", False) in parse_manifest("/Gemfile.lock", "GEM\n  specs:\n    rails (6.1.0)\n")
    assert parse_manifest("/composer.lock", '{"packages":[{"name":"a/b","version":"v1.2.3"}]}') == \
        [("Packagist", "a/b", "1.2.3", False)]
    # Soft-404 HTML pages are not manifests
    assert parse_manifest("/package.json", "<html>not found</html>") is None
    assert parse_manifest("/package-lock.json", "{broken") is None


def test_inventory_dedup_and_version_cleanup():
    inv = Inventory()
    inv.add(make("jQuery", "3.4.1", "js-header", "http://a"))
    inv.add(make("jQuery", "3.4.1", "script-url", "http://b"))
    inv.add(make("lodash", "^4.17.15", "manifest:/package.json", "http://a", ecosystem="npm", package="lodash",
                 approximate=True))
    inv.add(make("Unknown Thing", "1.0", "x"))  # not in catalog -> ignored
    inv.add(make("jQuery", "not a version!", "x"))
    items = {d.key: d for d in inv.list()}
    assert set(items) == {"npm:jquery@3.4.1", "npm:lodash@4.17.15"}
    assert items["npm:jquery@3.4.1"].sources == ["js-header", "script-url"]
    assert items["npm:jquery@3.4.1"].client_side
    assert items["npm:lodash@4.17.15"].approximate


# ============================================================================== CVE helpers
def test_cvss3_scores_match_spec():
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert cvss3_score("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H") == 8.8
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert cvss3_score("garbage") is None


def test_version_compare_and_nvd_ranges():
    assert version_key("1.1.1k") > version_key("1.1.1") > version_key("1.1.0z")
    assert version_key("2.4.10") > version_key("2.4.9")
    m = {"criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", "vulnerable": True,
         "versionStartIncluding": "2.4.0", "versionEndExcluding": "2.4.51"}
    assert in_range("2.4.49", m, "apache:http_server")
    assert not in_range("2.4.51", m, "apache:http_server")
    assert not in_range("2.4.49", m, "f5:nginx")
    exact = {"criteria": "cpe:2.3:a:joomla:joomla\\!:3.9.0:*:*:*:*:*:*:*", "vulnerable": True}
    assert in_range("3.9.0", exact, "joomla:joomla\\!") and not in_range("3.9.1", exact, "joomla:joomla\\!")
    unbounded = {"criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", "vulnerable": True}
    assert not in_range("8.1.0", unbounded, "php:php")  # too broad to attribute


def test_cve_cache_ttl_and_hashed_names(tmp_path):
    c = CveCache(tmp_path, ttl_hours=1)
    c.put("../../evil", {"a": 1})
    assert c.get("../../evil") == {"a": 1}
    assert all(len(p.stem) == 64 for p in tmp_path.iterdir())  # sha256 names, no traversal
    assert CveCache(tmp_path, ttl_hours=0).get("../../evil") is None  # ttl 0 = always refresh


# ============================================================================== deps + cve phases (fake APIs)
OSV_VULN = {"id": "GHSA-gxr4-xjj5-5px2", "aliases": ["CVE-2020-11022"], "summary": "jQuery XSS",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"}],
            "affected": [{"package": {"ecosystem": "npm", "name": "jquery"},
                          "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.2.0"}, {"fixed": "3.5.0"}]}]}]}
NVD_RESP = {"vulnerabilities": [
    {"cve": {"id": "CVE-2021-41773", "vulnStatus": "Analyzed",
             "descriptions": [{"lang": "en", "value": "Path traversal in Apache 2.4.49"}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]},
             "configurations": [{"nodes": [{"cpeMatch": [
                 {"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}]}]}]}},
    {"cve": {"id": "CVE-2099-0001", "vulnStatus": "Analyzed", "descriptions": [],
             "metrics": {}, "configurations": [{"nodes": [{"cpeMatch": [
                 {"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                  "versionEndExcluding": "2.4.0"}]}]}]}},  # does NOT cover 2.4.49 -> must be dropped
]}


def make_target_and_api(calls: list[str]) -> web.Application:
    async def index(req):
        return web.Response(text='<html><script src="/static/jquery-3.4.1.min.js"></script>'
                                 '<script src="https://cdn.jsdelivr.net/npm/bootstrap@4.3.1/x.js"></script></html>',
                            content_type="text/html", headers={"Server": "Apache/2.4.49 (Unix) OpenSSL/1.1.1k"})

    async def jq(req):
        return web.Response(text="/*! jQuery v3.4.1 | (c) JS Foundation */ var a=1;",
                            content_type="application/javascript")

    async def pkg(req):
        return web.json_response({"name": "shop", "dependencies": {"express": "4.17.1"}})

    async def nf(req):
        return web.Response(status=404, text="nope")

    # --- fake vulnerability APIs on the same server
    async def osv_batch(req):
        calls.append("osv-batch")
        body = await req.json()
        return web.json_response({"results": [
            {"vulns": [{"id": OSV_VULN["id"]}]} if q["package"]["name"] == "jquery" else {}
            for q in body["queries"]]})

    async def osv_vuln(req):
        calls.append("osv-vuln")
        return web.json_response(OSV_VULN)

    async def nvd(req):
        calls.append("nvd:" + req.query.get("virtualMatchString", ""))
        assert req.query["versionStart"] == req.query["versionEnd"]
        if "apache:http_server" in req.query["virtualMatchString"]:
            return web.json_response(NVD_RESP)
        return web.json_response({"vulnerabilities": []})

    async def kev(req):
        calls.append("kev")
        return web.json_response({"vulnerabilities": [{"cveID": "CVE-2021-41773",
                                                       "knownRansomwareCampaignUse": "Known"}]})

    app = web.Application()
    app.router.add_get("/", index)
    app.router.add_get("/static/jquery-3.4.1.min.js", jq)
    app.router.add_get("/package.json", pkg)
    app.router.add_post("/osv/v1/querybatch", osv_batch)
    app.router.add_get("/osv/v1/vulns/{id}", osv_vuln)
    app.router.add_get("/nvd", nvd)
    app.router.add_get("/kev.json", kev)
    app.router.add_get("/{tail:.*}", nf)
    return app


def test_deps_and_cve_phases_against_fake_apis(tmp_path):
    from reconpipe.phases.cvemap import CvePhase
    from reconpipe.phases.deps import DepsPhase
    from reconpipe.phases.fingerprint import FingerprintPhase
    from reconpipe.phases.jsextract import JsPhase
    from reconpipe.report.generator import generate

    calls: list[str] = []

    async def main(cache_dir: Path) -> dict:
        runner, port = await start(make_target_and_api(calls))
        api = f"http://127.0.0.1:{port}"
        cfg = load_config(None, {"threads": 10, "rate_limit": 0, "timeout": 5, "cve": {
            "cache_dir": str(cache_dir), "osv_url": f"{api}/osv", "nvd_url": f"{api}/nvd",
            "kev_url": f"{api}/kev.json"}})
        store = StateStore(tmp_path / "t")
        store.set_meta(domain="127.0.0.1")
        store.save(3, "probe", {"services": [{"url": api, "host": "127.0.0.1", "port": port, "status": 200,
                                              "headers": {"server": "Apache/2.4.49 (Unix) OpenSSL/1.1.1k"},
                                              "cookies": []}],
                                "targets": [{"origin": api}], "findings": []}, 0)
        async with HttpClient(cfg) as http:
            ctx = Context("127.0.0.1", cfg, http, DnsClient(cfg), store)
            for i, P in ((4, FingerprintPhase), (7, JsPhase), (8, DepsPhase), (9, CvePhase)):
                d = await P().execute(ctx)
                store.save(i, P.name, d, 0)
                ctx.cache[P.name] = d
        await runner.cleanup()
        return json.loads(generate(store.root)["json"].read_text(encoding="utf-8"))

    r = asyncio.run(main(tmp_path / "cache"))
    deps = {d["key"]: d for d in r["dependencies"]}
    assert "npm:jquery@3.4.1" in deps and "npm:bootstrap@4.3.1" in deps and "npm:express@4.17.1" in deps
    assert "apache:http_server@2.4.49" in deps and "openssl:openssl@1.1.1k" in deps
    jq = deps["npm:jquery@3.4.1"]
    assert jq["vulns"][0]["id"] == "CVE-2020-11022" and jq["vulns"][0]["score"] == 6.1
    assert jq["vulns"][0]["fixed"] == ["3.5.0"]
    ap = deps["apache:http_server@2.4.49"]
    assert [v["id"] for v in ap["vulns"]] == ["CVE-2021-41773"]  # out-of-range CVE dropped
    assert ap["vulns"][0]["kev"] and ap["kev"]
    titles = {f["title"]: f for f in r["findings"]}
    apache = titles["Apache 2.4.49: 1 known vulnerability (1 actively exploited)"]
    assert apache["severity"] == "critical" and "kev" in apache["tags"]
    assert any(a["id"] == "T1190" for a in apache["attack"])
    jqf = titles["jQuery 3.4.1: 1 known vulnerability"]
    assert jqf["severity"] == "medium" and "Upgrade jQuery to 3.5.0" in jqf["remediation"]
    assert "Exposed dependency manifest: /package.json" in titles
    assert r["severity_counts"]["critical"] >= 1
    # Second run is served from the cache: no new API calls
    n = len(calls)
    asyncio.run(main(tmp_path / "cache"))
    assert [c for c in calls[n:] if not c.startswith("nvd:cpe:2.3:a:openssl")] == []


def test_cve_phase_disabled_is_offline(tmp_path):
    from reconpipe.phases.cvemap import CvePhase

    async def main():
        cfg = load_config(None, {"cve": {"enabled": False}})
        async with HttpClient(cfg) as http:
            ctx = Context("example.com", cfg, http, DnsClient(cfg), StateStore(tmp_path / "o"))
            ctx.cache["deps"] = {"dependencies": [make("jQuery", "3.4.1", "x").to_dict()]}
            return await CvePhase().execute(ctx), http.stats["requests"]

    data, requests = asyncio.run(main())
    assert data["skipped"] and requests == 0


# ============================================================================== full blast
def make_blast_app() -> web.Application:
    async def index(req):
        return web.Response(text="<html><title>main</title></html>", content_type="text/html")

    async def ftp(req):
        return web.Response(text="<html><title>listing directory /ftp</title><a href='backup.bak'>b</a></html>",
                            content_type="text/html")

    async def bak(req):
        return web.Response(text="secret backup contents")

    async def nf(req):
        return web.Response(status=404, text="nope")

    app = web.Application()
    app.router.add_get("/", index)
    app.router.add_get("/ftp", ftp)
    app.router.add_get("/ftp/", ftp)
    app.router.add_get("/ftp/backup.bak", bak)
    app.router.add_get("/{tail:.*}", nf)
    return app


def make_side_app() -> web.Application:
    async def index(req):
        return web.Response(text="<html><title>admin api</title><script>/* TODO remove debug */</script></html>",
                            content_type="text/html", headers={"Server": "nginx/1.18.0"})

    async def nf(req):
        return web.Response(status=404)

    app = web.Application()
    app.router.add_get("/", index)
    app.router.add_get("/{tail:.*}", nf)
    return app


def test_blast_recurses_into_new_ports_and_directories(tmp_path):
    from rich.console import Console

    from reconpipe.pipeline import run_blast

    wl = tmp_path / "paths.txt"
    wl.write_text("ftp\nbackup.bak\nadmin\n", encoding="utf-8")

    quiet = Console(file=open(os.devnull, "w", encoding="utf-8"))  # noqa: SIM115

    async def main():
        r1, main_port = await start(make_blast_app())
        r2, side_port = await start(make_side_app())
        cfg = load_config(None, {"threads": 10, "rate_limit": 0, "timeout": 3, "cve": {"enabled": False},
                                 "probe": {"ports": [main_port]}, "content": {"wordlist": str(wl)},
                                 "blast": {"max_depth": 3}})
        # Pretend the port scan found the side service (scanning real top ports would be slow/flaky).
        from reconpipe.phases import ports as ports_mod

        orig = ports_mod.PortScanPhase.run

        async def fake_ports(self, ctx):
            return {"hosts": [{"ip": "127.0.0.1", "hostnames": ["127.0.0.1"],
                               "open": [{"port": side_port, "service": "http", "banner": "HTTP/1.1 200 OK"}]}],
                    "skipped_cdn_ips": [], "stats": {"open": 1}}

        ports_mod.PortScanPhase.run = fake_ports
        try:
            root = await run_blast("127.0.0.1", cfg, tmp_path, quiet,
                                   phases=["subdomain", "dns", "probe", "fingerprint", "ports", "content",
                                           "js", "deps", "report"])
        finally:
            ports_mod.PortScanPhase.run = orig
            await r1.cleanup()
            await r2.cleanup()
        return root, side_port

    root, side_port = asyncio.run(main())
    r = json.loads((root / "report.json").read_text(encoding="utf-8"))
    rounds = r["meta"]["blast"]["rounds"]
    assert rounds and rounds[0]["new_targets"] == [f"127.0.0.1:{side_port}"]
    assert len(rounds) == 1  # round 2 found nothing new -> dead end
    titles = " | ".join(f["title"] for f in r["findings"])
    assert "/ftp/backup.bak" in titles  # recursive content discovery inside /ftp
    deps = {d["key"] for d in r["dependencies"]}
    assert "f5:nginx|nginx:nginx@1.18.0" in deps  # from the service discovered in round 1


def test_collect_leads_scope(tmp_path):
    from reconpipe.pipeline import collect_leads

    cfg = load_config(None, {"scope": {"exclude": ["^vpn\\."]}})
    st = StateStore(tmp_path / "s")
    st.save(3, "probe", {"new_hosts_from_certs": ["api.example.com", "evil.com", "vpn.example.com"],
                         "services": [{"final_url": "https://www.example.com/", "redirects": [
                             {"location": "https://login.other.net/"}]}]}, 0)
    st.save(7, "js", {"files": [{"in_scope_urls": ["https://cdn.example.com/x"]}],
                      "endpoints": ["https://static.example.com/a.js", "/rel"]}, 0)
    hosts, _ = collect_leads("example.com", cfg, st)
    assert hosts == {"api.example.com", "www.example.com", "cdn.example.com", "static.example.com"}


# ============================================================================== interactive shell
def _shell(tmp_path, answers=("n",)):
    from rich.console import Console

    from reconpipe.shell import ReconShell

    runs: list[dict] = []
    ans = list(answers)

    def runner(domain, cfg, opts, phases, console, resume=False, blast=False):
        runs.append({"domain": domain, "phases": phases, "blast": blast, "active": cfg.section("active")
                     .get("enabled"), "auth": cfg.data.get("authorization"), "rate": cfg["rate_limit"]})

    sh = ReconShell(Console(file=open(os.devnull, "w", encoding="utf-8"), width=200), ask=lambda _: ans.pop(0), runner=runner)  # noqa: SIM115
    sh.opts.output = tmp_path
    return sh, runs


def test_shell_target_and_scan_commands(tmp_path):
    sh, runs = _shell(tmp_path)
    sh.onecmd("scan")  # no target -> error, nothing run
    assert runs == []
    sh.onecmd("target https://Example.com/")
    assert sh.domain == "example.com" and sh.prompt == "reconpipe (https://Example.com/)> "
    sh.onecmd("set rate 7")
    sh.onecmd("quick")
    assert runs[-1]["phases"][-3:] == ["deps", "cve", "report"] and not runs[-1]["active"]
    assert runs[-1]["rate"] == 7
    sh.onecmd("run probe,tech,libs")
    assert runs[-1]["phases"] == ["probe", "fingerprint", "deps"]
    sh.onecmd("target bad host!!")  # invalid -> rejected, target unchanged
    assert sh.domain == "example.com"


def test_shell_active_requires_authorization(tmp_path):
    sh, runs = _shell(tmp_path, answers=["wrong.com", "example.com"])
    sh.onecmd("target example.com")
    sh.onecmd("scan --active")  # typed the wrong name -> refused
    assert runs == []
    sh.onecmd("blast")  # typed the right name -> runs with authorization recorded
    assert runs[-1]["blast"] and runs[-1]["active"] and runs[-1]["auth"]["method"] == "prompt"
    sh.onecmd("scan --active")  # already authorized this session: no further prompt (answers exhausted)
    assert runs[-1]["active"] and runs[-1]["auth"]["method"] == "shell-session"
    sh.onecmd("blast --passive")
    assert not runs[-1]["active"]


def test_shell_rejects_bad_settings(tmp_path):
    sh, _ = _shell(tmp_path)
    for bad in ("set threads 0", "set proxy file:///etc/passwd", "set exclude (", "set nope 1", "set active maybe"):
        sh.onecmd(bad)
    assert sh.opts.threads is None and sh.opts.proxy is None and sh.opts.exclude == [] and not sh.opts.active
    sh.onecmd("set active on")
    sh.onecmd("set cve off")
    assert sh.opts.active and sh.opts.no_cve
    sh.onecmd("unset active")
    assert not sh.opts.active


def test_shell_never_invokes_a_system_shell(tmp_path, monkeypatch):
    import subprocess
    called = []
    monkeypatch.setattr(os, "system", lambda *a: called.append(a))
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: called.append(a))
    sh, runs = _shell(tmp_path)
    sh.onecmd("!whoami")
    sh.onecmd("target example.com; rm -rf /")
    sh.onecmd("target $(whoami).example.com")
    assert called == [] and runs == [] and sh.domain is None


# ============================================================================== hardening
def test_config_validation():
    for bad in ({"threads": 0}, {"rate_limit": -1}, {"timeout": 0}, {"ports": {"top": 500}},
                {"proxy": "javascript:alert(1)"}, {"scope": {"exclude": ["("]}}, {"threads": "10"},
                {"cve": {"nvd_url": "file:///etc/passwd"}}, {"probe": {"ports": [0]}}):
        with pytest.raises(ValueError):
            load_config(None, bad)
    cfg = load_config(None, {"proxy": "http://user:pw@127.0.0.1:8080", "api_keys": {"nvd": "abcdef123"}})
    red = cfg.redacted()
    assert red["proxy"] == "http://***@127.0.0.1:8080" and red["api_keys"]["nvd"] == "abc***"


def test_public_ip_guard():
    assert is_public_ip("8.8.8.8") and not is_public_ip("10.0.0.1") and not is_public_ip("127.0.0.1")
    assert not is_public_ip("169.254.169.254") and not is_public_ip("::1") and not is_public_ip("nonsense")
    cfg = load_config(None, {})
    ctx = Context("example.com", cfg, HttpClient(cfg), DnsClient(cfg), None)  # type: ignore[arg-type]
    ctx.cache["dns"] = {"resolved": {"www.example.com": {"A": ["93.184.215.14"]},
                                     "intranet.example.com": {"A": ["10.1.2.3"]},
                                     "meta.example.com": {"A": ["169.254.169.254"]}}}
    assert ctx.resolved_hosts() == ["www.example.com"]
    assert ctx.url_allowed("https://api.example.com/x")
    assert not ctx.url_allowed("https://evil.com/")
    assert not ctx.url_allowed("http://10.0.0.1/admin")
    cfg2 = load_config(None, {"scope": {"allow_private": True}})
    ctx2 = Context("example.com", cfg2, HttpClient(cfg2), DnsClient(cfg2), None)  # type: ignore[arg-type]
    ctx2.cache["dns"] = ctx.cache["dns"]
    assert len(ctx2.resolved_hosts()) == 3


def test_redirects_are_kept_in_scope(tmp_path):
    async def main():
        hits: list[str] = []

        async def go_out(req):
            raise web.HTTPFound("http://evil.example.net/steal")

        async def go_in(req):
            raise web.HTTPFound("/landing")

        async def landing(req):
            hits.append("landing")
            return web.Response(text="ok")

        app = web.Application()
        app.router.add_get("/out", go_out)
        app.router.add_get("/in", go_in)
        app.router.add_get("/landing", landing)
        runner, port = await start(app)
        cfg = load_config(None, {"rate_limit": 0, "timeout": 3})
        async with HttpClient(cfg) as http:
            Context("127.0.0.1", cfg, http, DnsClient(cfg), StateStore(tmp_path / "r"))  # installs the guard
            out = await http.get(f"http://127.0.0.1:{port}/out")
            inn = await http.get(f"http://127.0.0.1:{port}/in")
            blocked = http.stats["redirects_blocked"]
        await runner.cleanup()
        return out, inn, hits, blocked

    out, inn, hits, blocked = asyncio.run(main())
    assert out.status == 302 and "evil" not in out.final_url and blocked == 1
    assert inn.status == 200 and inn.final_url.endswith("/landing") and hits == ["landing"]
    assert inn.history[0]["status"] == 302


def test_safe_text_strips_terminal_escapes_and_markup():
    s = safe_text("\x1b]0;pwned\x07[bold red]title[/]\x1b[2J")
    assert "\x1b" not in s and "\x07" not in s
    assert "\\[bold red]" in s  # rich markup escaped, rendered literally


def test_state_store_refuses_paths_outside_results(tmp_path):
    secret = tmp_path / "secret.json"
    secret.write_text('{"leak": true}', encoding="utf-8")
    st = StateStore(tmp_path / "res")
    st.manifest["phases"]["dns"] = {"status": "done", "file": str(secret)}
    assert st.load("dns") is None and not st.done("dns")


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_outputs_are_owner_only(tmp_path):
    from reconpipe.report.generator import generate
    st = StateStore(tmp_path / "res")
    st.set_meta(domain="example.com")
    paths = generate(st.root)
    assert (st.root.stat().st_mode & 0o777) == 0o700
    for p in [st.manifest_path, *paths.values()]:
        assert (p.stat().st_mode & 0o777) == 0o600


def test_authorization_gate_for_config_file_active(tmp_path):
    """active.enabled set in a config file (not --active) must still hit the authorization prompt."""
    from rich.console import Console

    from reconpipe.runner import ScanOptions, authorize, build_config

    cfgfile = tmp_path / "c.yaml"
    cfgfile.write_text("active:\n  enabled: true\n", encoding="utf-8")
    domain, cfg = build_config("example.com", ScanOptions(config=cfgfile))
    quiet = Console(file=open(os.devnull, "w", encoding="utf-8"))  # noqa: SIM115
    assert not authorize(domain, cfg, quiet, ask=lambda _: "y")  # public target needs the name, not "y"
    assert authorize(domain, cfg, quiet, ask=lambda _: "example.com")
    assert cfg.data["authorization"]["target"] == "example.com"

    def eof(_):
        raise EOFError

    assert not authorize(domain, build_config("example.com", ScanOptions(config=cfgfile))[1], quiet, ask=eof)
    d2, c2 = build_config("example.com", ScanOptions())
    assert authorize(d2, c2, quiet, ask=eof)  # passive run: no prompt needed


# ============================================================================== active: classic HTML apps
def make_classic_app() -> web.Application:
    """Server-rendered site (no JS endpoints): inputs exist only as links and HTML forms."""
    async def index(req):
        return web.Response(content_type="text/html", text=(
            '<html><a href="/page.jsp?content=about.htm">About</a><a href="page.jsp?content=x.htm">X</a>'
            '<a href="/login.jsp">Login</a><a href="/style.css">css</a><a href="https://other.example/?q=1">ext</a>'
            '<form id="s" method="get" action="/search.jsp"><input type="text" name="query">'
            '<input type="submit" value="Go"></form></html>'))

    async def login_page(req):
        return web.Response(content_type="text/html", text=(
            '<form action="doLogin" method="post"><input type="text" name="uid" value="">'
            '<input type="password" name="passw"><input type="submit" name="btnSubmit" value="Login"></form>'))

    async def do_login(req):
        data = await req.post()
        if "'" in data.get("uid", "") and ("--" in data["uid"] or "OR" in data["uid"].upper()):
            raise web.HTTPFound("/bank/main.jsp", headers={"Set-Cookie": "AltoroAccounts=123"})
        raise web.HTTPFound("/login.jsp?error=1")

    async def search(req):
        q = req.query.get("query", "")
        return web.Response(content_type="text/html", text=f"<p>No results for {q}</p>")

    async def page(req):
        if "'" in req.query.get("content", ""):
            return web.Response(status=500, text="java.sql.SQLException: unterminated quoted string")
        return web.Response(content_type="text/html", text="<p>page</p>")

    async def nf(req):
        return web.Response(status=404, text="nope")

    app = web.Application()
    app.router.add_get("/", index)
    app.router.add_get("/login.jsp", login_page)
    app.router.add_post("/doLogin", do_login)
    app.router.add_get("/search.jsp", search)
    app.router.add_get("/page.jsp", page)
    app.router.add_get("/{tail:.*}", nf)
    return app


def test_active_crawls_links_and_forms(tmp_path):
    from reconpipe.phases.active import ActivePhase, parse_forms

    forms = parse_forms('<form action="doLogin" method="POST"><input name="uid" value="a&amp;b">'
                        '<input type=password name=passw><textarea name="msg"></textarea>'
                        '<input type="submit" name="go" value="Login"></form>', "http://h/login.jsp")
    assert forms == [{"url": "http://h/doLogin", "method": "post", "fields": {"uid": "a&b", "passw": "", "msg": "",
                                                                             "go": "Login"},
                      "types": {"uid": "text", "passw": "password", "msg": "textarea", "go": "submit"}}]

    async def main():
        runner, port = await start(make_classic_app())
        cfg = load_config(None, {"threads": 5, "rate_limit": 0, "timeout": 5, "active": {"enabled": True}})
        origin = f"http://127.0.0.1:{port}"
        store = StateStore(tmp_path / "c")
        async with HttpClient(cfg) as http:
            ctx = Context("127.0.0.1", cfg, http, DnsClient(cfg), store)
            ctx.cache.update({"probe": {"targets": [{"origin": origin}]}, "js": {}, "content": {}, "vulns": {}})
            d = await ActivePhase().execute(ctx)
        await runner.cleanup()
        return d

    d = asyncio.run(main())
    titles = {f["title"] for f in d["findings"]}
    assert "SQL injection authentication bypass" in titles
    assert "SQL injection in parameter 'content'" in titles
    assert "Reflected XSS in parameter 'query'" in titles
    assert d["stats"]["forms"] == 2
    # index.jsp?content=a / ?content=b dedupe to one input; off-origin links ignored
    assert sum(1 for t in d["tests"] if t["test"] == "sqli-error" and "content" in t["url"]) == 1
    assert not any("other.example" in t["url"] for t in d["tests"])
