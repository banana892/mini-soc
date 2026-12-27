import http.client
import re
import threading
from urllib.parse import urlencode

import pytest

from minisoc.dashboard import CSS, make_server
from minisoc.engine import detect, load_engine
from minisoc.parsers import load_dir
from minisoc.simulate import main as simulate
from minisoc.store import Store

XSS = "<script>alert(1)</script>"


def fake_alert(user=XSS, ts="2026-12-01T10:00:00.000000+00:00"):
    ev = {"timestamp": ts, "host": "sim-web01", "logsource": {"product": "linux", "service": "sshd"},
          "user": user, "src_ip": "203.0.113.5", "message": f"Failed password for {user}", "label": "SIM:X"}
    return {"rule_name": "brute_force", "title": "Brute force against one account", "level": "high",
            "mitre": ["T1110.001"], "type": "event_count", "timestamp": ts, "host": "sim-web01",
            "group": {"src_ip": "203.0.113.5", "user": user}, "count": 1, "evidence": [ev]}


@pytest.fixture
def server(tmp_path):
    srv = make_server(tmp_path / "t.db", port=0)
    srv.store.add([fake_alert()])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()


def req(srv, method, path, body=None, headers=None):
    port = srv.server_address[1]
    c = http.client.HTTPConnection("127.0.0.1", port)
    h = {"Host": f"127.0.0.1:{port}", **(headers or {})}
    if body is not None:
        body = urlencode(body)
        h["Content-Type"] = "application/x-www-form-urlencoded"
    c.request(method, path, body, h)
    r = c.getresponse()
    return r.status, dict(r.getheaders()), r.read().decode()


def test_store_dedupes_and_validates(tmp_path):
    s = Store(tmp_path / "s.db")
    assert s.add([fake_alert("a"), fake_alert("a")]) == 1  # same alert twice -> stored once
    assert s.add([fake_alert("b")]) == 1
    aid = s.list()[0]["id"]
    with pytest.raises(ValueError):
        s.set_status(aid, "deleted")
    assert s.set_status(aid, "true_positive", "x" * 5000)
    got = s.get(aid)
    assert got["status"] == "true_positive" and len(got["note"]) == 2000 and len(got["history"]) == 1
    assert s.counts()["true_positive"] == 1 and not s.set_status(9999, "new")


def test_binds_to_localhost_only(server):
    assert server.server_address[0] == "127.0.0.1"


def test_queue_and_detail_escape_attacker_text(server):
    for path in ("/", "/alert/1"):
        code, headers, body = req(server, "GET", path)
        assert code == 200
        assert XSS not in body and "&lt;script&gt;alert(1)&lt;/script&gt;" in body
        assert "default-src 'none'" in headers["Content-Security-Policy"] and "script-src" not in headers["Content-Security-Policy"]


def test_triage_roundtrip(server):
    _, _, body = req(server, "GET", "/alert/1")
    token = re.search(r'name=token value="([^"]+)"', body)[1]
    code, headers, _ = req(server, "POST", "/alert/1/status", {"token": token, "status": "investigating", "note": "on it"})
    assert code == 303 and headers["Location"] == "/alert/1?saved=1"
    _, _, body = req(server, "GET", "/alert/1?saved=1")
    assert "Saved." in body and "on it" in body
    assert server.store.get(1)["status"] == "investigating"


def test_post_without_token_or_cross_origin_is_refused(server):
    assert req(server, "POST", "/alert/1/status", {"status": "false_positive"})[0] == 403
    _, _, body = req(server, "GET", "/alert/1")
    token = re.search(r'name=token value="([^"]+)"', body)[1]
    evil = {"Origin": "http://evil.example"}
    assert req(server, "POST", "/alert/1/status", {"token": token, "status": "false_positive"}, evil)[0] == 403
    assert req(server, "POST", "/alert/1/status", {"token": token, "status": "bogus"})[0] == 400
    assert server.store.get(1)["status"] == "new"


def test_browser_form_posts_carry_our_origin(server):
    # With "no-referrer" browsers send "Origin: null" for our own forms, which do_POST must refuse.
    assert req(server, "GET", "/alert/1")[1]["Referrer-Policy"] == "same-origin"
    token = server.token
    form = {"token": token, "status": "investigating"}
    assert req(server, "POST", "/alert/1/status", form, {"Origin": "null"})[0] == 403
    assert req(server, "POST", "/alert/1/status", form, {"Origin": f"http://127.0.0.1:{server.server_address[1]}"})[0] == 303


def switch(srv, theme, next="/", token=None, headers=None):
    return req(srv, "POST", "/theme", {"token": token or srv.token, "theme": theme, "next": next}, headers)


def test_theme_switch_is_remembered_on_every_page(server):
    for path in ("/", "/alert/1", "/nope"):
        assert 'data-theme="light"' in req(server, "GET", path)[2]
    code, headers, _ = switch(server, "dark", "/?status=all&q=203.0.113")
    assert code == 303 and headers["Location"] == "/?status=all&q=203.0.113"
    cookie = headers["Set-Cookie"].split(";")[0]
    for path in ("/", "/?q=nothing-matches", "/alert/1", "/nope"):
        assert 'data-theme="dark"' in req(server, "GET", path, headers={"Cookie": cookie})[2]
    body = req(server, "GET", "/alert/1", headers={"Cookie": cookie})[2]
    assert "Light mode</button>" in body and 'name=next value="/alert/1"' in body
    assert "theme=light" in switch(server, "light")[1]["Set-Cookie"]


def test_theme_switch_refuses_forged_requests_and_foreign_redirects(server):
    assert switch(server, "dark", token="wrong")[0] == 403
    assert switch(server, "dark", headers={"Origin": "http://evil.example"})[0] == 403
    assert switch(server, "neon")[0] == 400
    for bad in ("//evil.example", "https://evil.example", "/\\evil.example", "/?a\r\nSet-Cookie: x=1", ""):
        code, headers, _ = switch(server, "dark", bad)
        assert code == 303 and headers["Location"] == "/"
    body = req(server, "GET", "/", headers={"Cookie": 'theme="><script>'})[2]
    assert 'data-theme="light"' in body and "<script" not in body


def test_both_themes_meet_wcag_aa_contrast():
    def lum(c):
        c = "".join(x * 2 for x in c) if len(c) == 3 else c
        r, g, b = (v / 12.92 if v <= .04045 else ((v + .055) / 1.055) ** 2.4
                   for v in (int(c[i:i + 2], 16) / 255 for i in (0, 2, 4)))
        return .2126 * r + .7152 * g + .0722 * b

    def colours(selector):
        return dict(re.findall(r"--([\w-]+):#(\w+)", CSS.split(selector + "{", 1)[1].split("}", 1)[0]))

    light, dark = colours(":root"), colours(":root[data-theme=dark]")
    assert light.keys() == dark.keys()
    pairs = [(fg, bg) for bg in ("card", "closed") for fg in ("ink", "muted", "teal", "critical", "high", "medium", "low")]
    pairs += [("ink", "bg"), ("muted", "bg"), ("teal", "bg"), ("teal", "teal-soft"), ("ink", "code"),
              ("on-teal", "teal"), ("on-ink", "ink")]
    for name, t in (("light", light), ("dark", dark)):
        for fg, bg in pairs:
            hi, lo = sorted((lum(t[fg]), lum(t[bg])), reverse=True)
            assert (hi + .05) / (lo + .05) >= 4.5, (name, fg, bg)


def test_dns_rebinding_host_header_refused(server):
    assert req(server, "GET", "/", headers={"Host": "attacker.example:80"})[0] == 421


def test_filters_and_404(server):
    assert "No alerts match" in req(server, "GET", "/?status=all&level=critical")[2]
    assert "Brute force" in req(server, "GET", "/?status=all&q=203.0.113")[2]
    assert req(server, "GET", "/alert/999")[0] == 404
    assert req(server, "GET", "/nope")[0] == 404


def test_full_pipeline_into_dashboard(tmp_path):
    simulate(["--out", str(tmp_path / "sim")])
    alerts = detect(load_dir(tmp_path / "sim"), load_engine())
    s = Store(tmp_path / "p.db")
    assert s.add(alerts) == len(alerts) > 20
    assert s.add(alerts) == 0  # re-running detection on the same logs adds nothing


def test_collapse_runs_of_lookalike_events():
    from minisoc.dashboard import collapse
    a = {"timestamp": "t1", "user": "root", "outcome": "failure"}
    b = {"timestamp": "t2", "user": "root", "outcome": "failure"}
    c = {"timestamp": "t3", "user": "root", "outcome": "success"}
    runs = collapse([a, b, c])
    assert [(r[0]["timestamp"], r[1]["timestamp"], r[2]) for r in runs] == [("t1", "t2", 2), ("t3", "t3", 1)]


def test_accessibility_landmarks_and_names(server):
    _, _, q = req(server, "GET", "/?status=all")
    assert q.count("<main id=main>") == 1 and 'href="#main"' in q
    assert "aria-current=page" in q and 'All <b>1</b><span class=vh> alert</span>' in q
    assert "<caption" in q and 'role=search aria-label="Filter alerts"' in q
    _, _, d = req(server, "GET", "/alert/1")
    assert "aria-labelledby=triage-h" in d and "aria-labelledby=story-h" in d and "<legend" in d
    assert d.count("<main id=main>") == 1
    _, _, nf = req(server, "GET", "/nope")
    assert "<main id=main>" in nf
