"""Runs content/js/vulns/report phases against a local deliberately-vulnerable aiohttp app."""

import asyncio
import socket

from aiohttp import web

from reconpipe.config import load_config
from reconpipe.net import DnsClient, HttpClient
from reconpipe.phases.base import Context
from reconpipe.phases.content import ContentPhase
from reconpipe.phases.fingerprint import FingerprintPhase
from reconpipe.phases.jsextract import JsPhase
from reconpipe.phases.vulns import VulnPhase
from reconpipe.report.generator import generate
from reconpipe.state import StateStore


def make_app() -> web.Application:
    async def index(req):
        resp = web.Response(text='<html><title>Test &lt;app&gt;</title><script src="/static/app.js"></script>'
                                 '<meta name="generator" content="WordPress 6.1"></html>',
                            content_type="text/html", headers={"Server": "nginx/1.18.0"})
        o = req.headers.get("Origin")
        if o:
            resp.headers["Access-Control-Allow-Origin"] = o
            resp.headers["Access-Control-Allow-Credentials"] = "true"
        nxt = req.query.get("next")
        if nxt:
            raise web.HTTPFound(nxt)
        return resp

    async def js(req):
        return web.Response(text='const api="/api/v2/orders";const t="ghp_' + "a" * 36 + '";',
                            content_type="application/javascript")

    async def env(req):
        return web.Response(text="DB_PASSWORD=hunter2\nAPP_KEY=x\n")

    async def git(req):
        return web.Response(text="ref: refs/heads/main\n")

    async def nf(req):
        return web.Response(status=404, text="nope")

    app = web.Application()
    app.router.add_get("/", index)
    app.router.add_get("/static/app.js", js)
    app.router.add_get("/.env", env)
    app.router.add_get("/.git/HEAD", git)
    app.router.add_get("/{tail:.*}", nf)
    return app


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_pipeline_against_local_app(tmp_path):
    async def main():
        port = free_port()
        runner = web.AppRunner(make_app())
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", port).start()
        cfg = load_config(None, {"threads": 20, "rate_limit": 0, "timeout": 5})
        store = StateStore(tmp_path / "t")
        store.set_meta(domain="127.0.0.1")
        origin = f"http://127.0.0.1:{port}"
        probe = {"services": [{"url": origin, "host": "127.0.0.1", "status": 200, "headers": {}, "cookies": []}],
                 "targets": [{"origin": origin}], "findings": []}
        store.save(3, "probe", probe, 0)
        async with HttpClient(cfg) as http:
            ctx = Context("127.0.0.1", cfg, http, DnsClient(cfg), store)
            for i, P in ((4, FingerprintPhase), (6, ContentPhase), (7, JsPhase), (8, VulnPhase)):
                d = await P().execute(ctx)
                store.save(i, P.name, d, 0)
                ctx.cache[P.name] = d
        await runner.cleanup()
        return generate(store.root)

    paths = asyncio.run(main())
    import json
    r = json.loads(paths["json"].read_text())
    titles = " | ".join(f["title"] for f in r["findings"])
    assert "env file" in titles
    assert "git" in titles.lower()
    assert "CORS" in titles
    assert "Open redirect" in titles
    assert "GitHub Token" in titles
    assert "WordPress" in r["phases"]["fingerprint"]["summary"]
    assert r["severity_counts"]["critical"] >= 1
    html = paths["html"].read_text()
    assert "<app>" not in html  # escaped
    # ATT&CK enrichment and Navigator layer
    assert any(a["id"] == "T1552.001" for f in r["findings"] for a in f["attack"])
    layer = json.loads(paths["navigator"].read_text())
    assert layer["domain"] == "enterprise-attack" and layer["techniques"]


# ------------------------------------------------------------------------------------------ active phase
def _b64(d):
    import base64
    import json
    return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")


def make_vuln_app() -> web.Application:
    tok = f"eyJ{_b64({'alg': 'HS256'})[3:]}.{_b64({'data': {'email': 'admin@x.test', 'password': 'abc123'}})}.sig"

    async def index(req):
        return web.Response(text='<html><script src="/app.js"></script></html>', content_type="text/html")

    async def js(req):
        return web.Response(text="get(`${this.host}/rest/search?q=${t}`);post(this.h+'/rest/user/login');"
                                 "a='/page?file=readme.txt';b='/hello?name=x';c='/go?url=https://ok.test'",
                            content_type="application/javascript")

    async def search(req):
        if "'" in req.query.get("q", ""):
            return web.Response(status=500, text="SQLITE_ERROR: unrecognized token")
        return web.json_response({"data": []})

    async def login(req):
        body = await req.json()
        if "' OR 1=1--" in body.get("email", ""):
            return web.json_response({"authentication": {"token": tok}})
        return web.Response(status=401, text="Invalid email or password.")

    async def page(req):
        if "etc/passwd" in req.query.get("file", ""):
            return web.Response(text="root:x:0:0:root:/root:/bin/bash\n")
        return web.Response(text="readme")

    async def hello(req):
        return web.Response(text=f"<p>Hello {req.query.get('name', '')}</p>", content_type="text/html")

    async def go(req):
        raise web.HTTPFound(req.query.get("url", "/"))

    app = web.Application()
    for path, h in (("/", index), ("/app.js", js), ("/rest/search", search), ("/page", page),
                    ("/hello", hello), ("/go", go)):
        app.router.add_get(path, h)
    app.router.add_post("/rest/user/login", login)
    return app


def test_active_phase_against_vulnerable_app(tmp_path):
    from reconpipe.phases.active import ActivePhase

    async def main():
        port = free_port()
        runner = web.AppRunner(make_vuln_app())
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", port).start()
        cfg = load_config(None, {"threads": 10, "rate_limit": 0, "timeout": 5, "active": {"enabled": True}})
        store = StateStore(tmp_path / "a")
        store.set_meta(domain="127.0.0.1")
        origin = f"http://127.0.0.1:{port}"
        store.save(3, "probe", {"services": [], "targets": [{"origin": origin}], "findings": []}, 0)
        async with HttpClient(cfg) as http:
            ctx = Context("127.0.0.1", cfg, http, DnsClient(cfg), store)
            for i, P in ((7, JsPhase), (9, ActivePhase)):
                d = await P().execute(ctx)
                store.save(i, P.name, d, 0)
                ctx.cache[P.name] = d
        await runner.cleanup()
        return generate(store.root)

    import json
    r = json.loads(asyncio.run(main())["json"].read_text())
    titles = " | ".join(f["title"] for f in r["findings"])
    assert "SQL injection in parameter 'q'" in titles
    assert "SQL injection authentication bypass" in titles
    assert "Path traversal in parameter 'file'" in titles
    assert "Reflected XSS in parameter 'name'" in titles
    assert "Open redirect via 'url'" in titles
    assert "Sensitive data in JWT payload" in titles
    tactics = [s["tactic"] for s in r["attack_plan"]["steps"]]
    assert "initial-access" in tactics
    assert tactics == sorted(tactics, key=[t["shortname"] for t in
                                           __import__("reconpipe.attack").attack.attack_data()["tactics"]].index)


def test_active_phase_off_by_default(tmp_path):
    from reconpipe.phases.active import ActivePhase

    async def main():
        cfg = load_config(None, {})
        async with HttpClient(cfg) as http:
            ctx = Context("example.com", cfg, http, DnsClient(cfg), StateStore(tmp_path / "o"))
            return await ActivePhase().execute(ctx)

    assert asyncio.run(main())["skipped"] is True
