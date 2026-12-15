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
