from reconpipe.phases.content import classify
from reconpipe.phases.fingerprint import fingerprint
from reconpipe.phases.jsextract import extract
from reconpipe.report.generator import e
from reconpipe.state import safe_name
from reconpipe.utils import is_local_target, normalize_domain, normalize_host, split_target


def test_normalize():
    assert normalize_domain("https://Example.com/") == "example.com"
    assert normalize_host("*.api.example.com.") == "api.example.com"
    assert normalize_host("bad host") is None


def test_local_targets():
    assert normalize_domain("localhost:3000") == "localhost"
    assert normalize_domain("http://127.0.0.1:8080/") == "127.0.0.1"
    assert split_target("localhost:3000") == ("localhost", 3000)
    assert split_target("example.com") == ("example.com", None)
    assert is_local_target("localhost") and is_local_target("10.0.0.5")
    assert not is_local_target("example.com")


def test_safe_name_blocks_traversal():
    assert "/" not in safe_name("../../etc/passwd")
    assert not safe_name("..").startswith(".")


def test_fingerprint():
    t = fingerprint({"server": "nginx/1.25.3", "x-powered-by": "PHP/8.2.1"}, ["PHPSESSID=abc"],
                    '<meta name="generator" content="WordPress 6.4"><link href="/wp-content/x.css">')
    assert t["Nginx"]["version"] == "1.25.3"
    assert t["PHP"]["version"] == "8.2.1"
    assert t["WordPress"]["version"] == "6.4"


def test_js_extract():
    js = 'fetch("/api/v1/users");var k="AKIAABCDEFGHIJKLMNOP";var u="http://10.0.0.5:8080/x";// TODO remove admin bypass'
    r = extract(js, "example.com")
    assert "/api/v1/users" in r["endpoints"]
    assert r["secrets"][0]["type"] == "AWS Access Key ID"
    assert r["internal_urls"]
    assert r["comments"]


def test_placeholder_password_ignored():
    r = extract('password: "changeme123"', "example.com")
    assert not r["secrets"]


def test_classify():
    assert classify("/.env")[0] == "env-file"
    assert classify("/backup.sql")[1] == "critical"
    assert classify("/.git/HEAD")[0] == "git-exposure"
    assert classify("/metrics")[0] == "metrics"


def test_dir_listing_express():
    from reconpipe.phases.vulns import DIR_LISTING
    assert DIR_LISTING.search("<title>listing directory /ftp</title>")


def test_html_escape():
    assert "<script>" not in e("<script>alert(1)</script>")
