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


def test_attack_mapping_ids_exist():
    # Fails when ATT&CK revokes a technique we map to (refresh with tools/update_attack_data.py)
    from reconpipe.attack import PHASE_TECHNIQUES, PLAYBOOK, RULES, attack_data
    known = attack_data()["techniques"]
    used = {t for _, _, ids in RULES for t in ids} | {t for v in PHASE_TECHNIQUES.values() for t in v}
    used |= set(PLAYBOOK) | {"T1133"}
    assert not sorted(used - set(known))


def test_attack_map_finding():
    from reconpipe.attack import map_finding
    ids = [a["id"] for a in map_finding({"title": "SQL injection authentication bypass",
                                         "tags": ["active", "auth-bypass", "sqli"]})]
    assert "T1190" in ids and "T1078" in ids
    smb = {"title": "SMB exposed", "tags": ["ports", "exposure"], "description": "Port 445/tcp is open"}
    assert "T1133" in [a["id"] for a in map_finding(smb)]
    assert map_finding({"title": "x", "tags": []}) == []


def test_js_template_endpoints():
    r = extract("get(`${this.hostServer}/rest/products/search?q=${t}`);x='./redirect?to=https://a.b'"
                ";this.sanitizer.bypassSecurityTrustHtml(v)", "example.com")
    assert "/rest/products/search?q=" in r["endpoints"]
    assert "./redirect?to=https://a.b" in r["endpoints"]
    assert r["dom_sinks"] == ["bypassSecurityTrustHtml"]


def test_with_param():
    from reconpipe.phases.active import _with_param
    assert _with_param("http://h/s?q=1&a=2", "q", "x'") == "http://h/s?a=2&q=x%27"
    assert _with_param("http://h/s", "f", "..%2fetc", raw=True) == "http://h/s?f=..%2fetc"


def test_dir_listing_express():
    from reconpipe.phases.vulns import DIR_LISTING
    assert DIR_LISTING.search("<title>listing directory /ftp</title>")


def test_html_escape():
    assert "<script>" not in e("<script>alert(1)</script>")
