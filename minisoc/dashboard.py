"""Local-only web dashboard: alert queue, evidence timeline, triage.

Security notes (log data is attacker-controlled, so treat it as hostile):
  * binds to 127.0.0.1 only (not configurable)
  * every value is HTML-escaped; CSP forbids all scripts, so even a missed escape cannot run code
  * POSTs need a per-run CSRF token and a same-origin Origin header; the Host header is checked
    to block DNS-rebinding attacks from web pages
Standard library only: http.server + sqlite3.
"""
import hmac
import html
import json
import re
import secrets
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

from .engine import load_engine
from .store import LEVELS, STATUSES, Store

HOST = "127.0.0.1"
MAX_BODY = 10_000
THEMES = ("light", "dark")
LOCAL_PAGE = re.compile(r"/(alert/\d+)?(\?[!-~]*)?")  # where the theme switch may redirect: our own pages only
KEY_FIELDS = ["event_action", "outcome", "user", "src_ip", "target_user", "reason", "EventID", "LogonType",
              "TargetUserName", "IpAddress", "Image", "ParentImage", "OriginalFileName", "User"]
CODE_FIELDS = ["CommandLine", "ScriptBlockText"]

CSS = """
:root{--bg:#EEF2F5;--card:#fff;--ink:#1B2733;--muted:#566474;--line:#D5DDE5;--teal:#0F5C63;--teal-soft:#E1EEEF;
--critical:#B3261E;--high:#B04E0B;--medium:#946700;--low:#5B6B7F;
--closed:#F6F8FA;--code:#F4F7F9;--on-teal:#fff;--on-ink:#fff;color-scheme:light;
--sans:"Adwaita Sans","Inter","Noto Sans",system-ui,sans-serif;--mono:"Adwaita Mono","Noto Sans Mono",ui-monospace,monospace}
:root[data-theme=dark]{--bg:#11181F;--card:#1B2530;--ink:#E4EAF0;--muted:#A3B1BF;--line:#3A4957;--teal:#6CC5CC;--teal-soft:#1E3A3E;
--critical:#FF8A80;--high:#FFA366;--medium:#E5BC4B;--low:#A9B7C6;
--closed:#161F28;--code:#131B23;--on-teal:#0B1A1C;--on-ink:#11181F;color-scheme:dark}
*{box-sizing:border-box}
.vh{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.skip{position:absolute;left:-9999px}.skip:focus{left:24px;top:8px;background:var(--card);padding:6px 12px;border-radius:6px}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 var(--sans)}
a{color:var(--teal)} a:focus-visible,button:focus-visible,select:focus-visible,input:focus-visible,textarea:focus-visible,summary:focus-visible{outline:3px solid var(--teal);outline-offset:2px}
.wrap{max-width:1180px;margin:0 auto;padding:28px 24px 64px}
header.top{display:flex;align-items:baseline;gap:10px 24px;flex-wrap:wrap;margin-bottom:20px}
header.top h1{font-size:22px;margin:0;font-weight:700}
header.top h1 a{color:inherit;text-decoration:none}
form.theme{margin:0 0 0 auto}
.tabs{flex-basis:100%;display:flex;gap:6px;flex-wrap:wrap}
.tabs a{padding:5px 12px;border-radius:999px;text-decoration:none;color:var(--muted);border:1px solid transparent}
.tabs a b{color:var(--ink);font-weight:600;margin-left:4px}
.tabs a.on{background:var(--card);border-color:var(--line);color:var(--ink)}
form.filters{display:flex;gap:8px;flex-wrap:wrap;margin:0 0 14px}
select,input[type=search],textarea{font:inherit;color:inherit;background:var(--card);border:1px solid var(--line);border-radius:6px;padding:6px 10px}
input[type=search]{flex:1;min-width:200px}
button{font:inherit;background:var(--teal);color:var(--on-teal);border:0;border-radius:6px;padding:7px 16px;cursor:pointer}
button.quiet{background:var(--card);color:var(--teal);border:1px solid var(--line)}
table.queue{width:100%;border-collapse:separate;border-spacing:0 6px}
.queue th{font-size:13px;font-weight:600;color:var(--muted);text-align:left;padding:0 12px}
.queue td{background:var(--card);padding:11px 12px;vertical-align:top}
.queue td:first-child{border-left:5px solid var(--sev);border-radius:6px 0 0 6px}
.queue td:last-child{border-radius:0 6px 6px 0}
.queue tr.closed td{background:var(--closed)}
.queue .t{font-weight:600;color:var(--ink);text-decoration:none}
.queue .t:hover{text-decoration:underline}
.sev{color:var(--sev);font-weight:700}
.critical{--sev:var(--critical)}.high{--sev:var(--high)}.medium{--sev:var(--medium)}.low{--sev:var(--low)}
.when{white-space:nowrap;color:var(--muted);font-variant-numeric:tabular-nums}
.tech a{display:inline-block;margin:0 4px 2px 0;padding:0 6px;border-radius:4px;background:var(--teal-soft);text-decoration:none;font-size:13px}
.kv{color:var(--muted);font-size:14px} td.kv{white-space:nowrap} .kv b{color:var(--ink);font-weight:600}
.pill{display:inline-block;padding:1px 9px;border-radius:999px;font-size:13px;border:1px solid var(--line);white-space:nowrap}
.pill.new{background:var(--ink);color:var(--on-ink);border-color:var(--ink)}
.pill.true_positive{border-color:var(--critical);color:var(--critical)}
.empty{background:var(--card);border-radius:8px;padding:28px;color:var(--muted)}
.back{display:inline-block;margin-bottom:12px}
.case{display:grid;grid-template-columns:minmax(0,1fr) 320px;gap:20px;align-items:start}
.card{background:var(--card);border-radius:8px;padding:20px 22px}
.case h2{font-size:28px;line-height:1.2;margin:6px 0 10px;max-width:30ch}
.case p{max-width:70ch}
dl.facts{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;margin:14px 0 0}
dl.facts dt{color:var(--muted)} dl.facts dd{margin:0}
.triage h3,.story h3{font-size:16px;margin:0 0 10px}
.triage fieldset{border:0;padding:0;margin:0 0 12px}
.triage label{display:flex;gap:8px;align-items:center;padding:3px 0}
.triage textarea{width:100%;min-height:90px;margin-bottom:12px}
.history{margin:16px 0 0;padding:0;list-style:none;font-size:14px;color:var(--muted)}
.history li{padding:6px 0;border-top:1px solid var(--line)}
.story{margin-top:20px}
.story ol{list-style:none;margin:0;padding:0 0 0 18px;border-left:2px solid var(--line)}
.story li{position:relative;padding:0 0 18px 18px}
.story li::before{content:"";position:absolute;left:-25px;top:6px;width:12px;height:12px;border-radius:50%;background:var(--card);border:2px solid var(--sev,var(--teal))}
.story .meta{color:var(--muted);font-size:14px}
.story .count{color:var(--ink)}
.story li.key::before{background:var(--sev);width:16px;height:16px;left:-27px;top:4px}
.story .flag{margin:0 0 2px;font-weight:700;color:var(--sev);font-size:17px}
.story pre{font:13.5px/1.45 var(--mono);background:var(--code);border:1px solid var(--line);border-radius:6px;padding:8px 10px;margin:6px 0;white-space:pre-wrap;word-break:break-all}
.story details{font-size:13px;color:var(--muted)}
.story details pre{max-height:260px;overflow:auto}
.note{font-size:14px;color:var(--muted)}
@media (max-width:820px){.case{grid-template-columns:1fr}
table.queue,.queue tbody{display:block}.queue thead{display:none}
.queue tr{display:block;background:var(--card);border-left:5px solid var(--sev);border-radius:6px;margin-bottom:8px;padding:8px 0}
.queue td,.queue td:first-child,.queue td:last-child{display:block;background:none;border:0;border-radius:0;padding:2px 14px}
.queue td:nth-child(4),.queue td:nth-child(5){display:none}.queue td.sev,.queue td:last-child{display:inline-block}}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}
"""


def e(v):
    return html.escape("" if v is None else str(v), quote=True)


def when(ts):
    return e(str(ts)[:19].replace("T", " ") + " UTC")


def tech_links(ids):
    out = []
    for t in ids:
        if re.fullmatch(r"T\d{4}(\.\d{3})?", t):
            out.append(f'<a href="https://attack.mitre.org/techniques/{t.replace(".", "/")}/" rel="noreferrer">{e(t)}</a>')
    return "".join(out)


def who(alert):
    pairs = alert["group"] or {k: alert["evidence"][-1].get(k) for k in ("user", "src_ip", "User")
                               if alert["evidence"][-1].get(k)}
    return " ".join(f"{e(k)} <b>{e(v)}</b>" for k, v in pairs.items())


def page(title, body, theme="light"):
    if "id=main" not in body:
        body = f"<main id=main>{body}</main>"
    return (f'<!doctype html><html lang="en" data-theme="{theme}"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>{e(title)} · Mini SOC</title>'
            f'<style>{CSS}</style></head><body><a class=skip href="#main">Skip to main content</a>'
            f"<div class=wrap>{body}</div></body></html>")


def theme_form(theme, token, here):
    """A plain form, because the CSP forbids scripts. `here` is the page to come back to."""
    other = "light" if theme == "dark" else "dark"
    return (f'<form class=theme method=post action="/theme"><input type=hidden name=token value="{e(token)}">'
            f'<input type=hidden name=next value="{e(here)}">'
            f'<button class=quiet name=theme value={other}>{other.title()} mode</button></form>')


def header(counts, active, theme, token, here):
    tabs = [("open", "Open", counts["new"] + counts["investigating"])] + \
           [(k, label, counts[k]) for k, label in STATUSES.items()] + [("all", "All", sum(counts.values()))]
    links = "".join(f'<a href="/?{urlencode({"status": k})}"' + (' class=on aria-current=page' if k == active else "") +
                    f'>{e(label)} <b>{n}</b><span class=vh> alert{"s" if n != 1 else ""}</span></a>'
                    for k, label, n in tabs)
    return (f'<header class=top><h1><a href="/">Mini SOC alert queue</a></h1>'
            f'{theme_form(theme, token, here)}<nav class=tabs aria-label="Filter by status">{links}</nav></header><main id=main>')


def queue_page(store, query, theme="light", token="", here="/"):
    status = query.get("status", "open")
    level, q = query.get("level", ""), query.get("q", "").strip()[:200]
    alerts = store.list(None if status == "all" else status, level or None, q or None)
    level_opts = "".join(f'<option value="{lv}"{" selected" if lv == level else ""}>{lv.title()}</option>' for lv in LEVELS)
    filters = (f'<form class=filters method=get action="/" role=search aria-label="Filter alerts">'
               f'<input type=hidden name=status value="{e(status)}">'
               f'<select name=level aria-label="Severity">'
               f'<option value="">Any severity</option>{level_opts}</select>'
               f'<input type=search name=q value="{e(q)}" placeholder="Search rule, host, user, IP or technique" aria-label="Search">'
               f'<button class=quiet>Filter</button></form>')
    head = header(store.counts(), status, theme, token, here)
    if not alerts:
        hint = "Run <code>python -m minisoc detect --data data/sim</code> to load alerts." if not sum(store.counts().values()) \
            else "No alerts match these filters."
        return page("Alert queue", head + filters + f"<div class=empty role=status>{hint}</div></main>", theme)
    rows = []
    for a in alerts:
        closed = " closed" if a["status"] in ("true_positive", "false_positive") else ""
        rows.append(
            f'<tr class="{e(a["level"])}{closed}"><td class=when>{when(a["timestamp"])}</td>'
            f'<td><a class=t href="/alert/{a["id"]}">{e(a["title"])}</a><div class=kv>{e(a["host"])} &nbsp; {who(a)}</div></td>'
            f'<td class=sev>{e(a["level"].title())}</td><td class=tech>{tech_links(a["mitre"])}</td>'
            f'<td class="kv n">{a["count"]} event{"s" if a["count"] != 1 else ""}</td>'
            f'<td><span class="pill {e(a["status"])}">{e(STATUSES.get(a["status"], a["status"]))}</span></td></tr>')
    table = ('<table class=queue><caption class=vh>Alerts, newest first</caption><thead><tr><th>Time</th><th>Alert</th><th>Severity</th><th>ATT&amp;CK</th>'
             f'<th>Evidence</th><th>Status</th></tr></thead><tbody>{"".join(rows)}</tbody></table>')
    return page("Alert queue", head + filters + table + "</main>", theme)


def _signature(ev):
    return (json.dumps(ev.get("logsource"), sort_keys=True),) + tuple(str(ev.get(k)) for k in KEY_FIELDS + CODE_FIELDS)


def collapse(events):
    """Group consecutive look-alike events (e.g. 10 failed logins) into [(first, last, count)]."""
    runs = []
    for ev in events:
        if runs and _signature(runs[-1][0]) == _signature(ev):
            runs[-1][1:] = [ev, runs[-1][2] + 1]
        else:
            runs.append([ev, ev, 1])
    return runs


def evidence_item(run, level):
    ev, last, n = run
    facts = " &nbsp; ".join(f"{e(k)} <b>{e(ev[k])}</b>" for k in KEY_FIELDS if ev.get(k) not in (None, ""))
    code = "".join(f"<pre>{e(ev[k])}</pre>" for k in CODE_FIELDS if ev.get(k))
    msg = "" if code or not ev.get("message") else f"<pre>{e(ev['message'])}</pre>"
    src = ev.get("logsource", {})
    label = f' &nbsp; label <b>{e(ev["label"])}</b>' if ev.get("label") else ""
    span = when(ev.get("timestamp")) if n == 1 else \
        f'<b class=count>{n} events</b> &nbsp; {when(ev.get("timestamp"))} to {when(last.get("timestamp"))}'
    key = ev.get("outcome") == "success" and ev.get("event_action") in ("ssh_login", "logon")
    flag = "<p class=flag>The login succeeded.</p>" if key else ""
    return (f'<li class="{e(level)}{" key" if key else ""}">{flag}<div class=meta>{span} &nbsp; {e(ev.get("host"))} &nbsp; '
            f'{e(src.get("product"))}/{e(src.get("service") or src.get("category"))}{label}</div>'
            f'<div class=kv>{facts}</div>{code}{msg}'
            f'<details><summary>Full event<span class=vh>, {when(ev.get("timestamp"))}</span></summary><pre>{e(json.dumps(ev, indent=2, default=str))}</pre></details></li>')


def alert_page(store, rules, alert_id, token, saved=False, theme="light"):
    a = store.get(alert_id)
    if not a:
        return None
    doc = rules.get(a["rule_name"], {})
    fps = doc.get("falsepositives") or []
    group = "".join(f"<dt>{e(k)}</dt><dd>{e(v)}</dd>" for k, v in a["group"].items())
    facts = (f"<dl class=facts><dt>Severity</dt><dd class='sev {e(a['level'])}'>{e(a['level'].title())}</dd>"
             f"<dt>ATT&amp;CK</dt><dd class=tech>{tech_links(a['mitre']) or '-'}</dd>"
             f"<dt>Rule</dt><dd>{e(a['rule_name'])} ({e(a['type'])})</dd><dt>Host</dt><dd>{e(a['host'])}</dd>{group}"
             f"<dt>First event</dt><dd>{when(a['evidence'][0]['timestamp'])}</dd>"
             f"<dt>Last event</dt><dd>{when(a['timestamp'])}</dd><dt>Events</dt><dd>{a['count']}</dd></dl>")
    fp_text = f"<p class=note>Known false positives: {e('; '.join(fps))}.</p>" if fps else ""
    radios = "".join(f'<label><input type=radio name=status value="{k}"{" checked" if k == a["status"] else ""}> {e(v)}</label>'
                     for k, v in STATUSES.items())
    history = "".join(f"<li>{when(h['at'])}: {e(STATUSES.get(h['status'], h['status']))}"
                      f"{' - ' + e(h['note']) if h['note'] else ''}</li>" for h in reversed(a["history"]))
    triage = (f'<aside class="card triage" aria-labelledby=triage-h><h3 id=triage-h>Triage</h3>{"<p class=note role=status>Saved.</p>" if saved else ""}'
              f'<form method=post action="/alert/{a["id"]}/status"><input type=hidden name=token value="{e(token)}">'
              f'<fieldset><legend class=note>Status</legend>{radios}</fieldset>'
              f'<label class=note for=note>Analyst note</label><textarea id=note name=note maxlength=2000>{e(a["note"])}</textarea>'
              f'<button>Save triage</button></form><ul class=history>{history}</ul></aside>')
    shown = len(a["evidence"])
    more = f"<p class=note>Showing the last {shown} of {a['count']} events.</p>" if a["count"] > shown else ""
    story = (f'<section class="card story" aria-labelledby=story-h><h3 id=story-h>What happened, event by event</h3>{more}<ol>'
             f'{"".join(evidence_item(run, a["level"]) for run in collapse(a["evidence"]))}</ol></section></main>')
    body = (header(store.counts(), "", theme, token, f"/alert/{a['id']}") + '<a class=back href="/">Back to the queue</a>'
            f'<div class=case><article class=card><span class="pill {e(a["status"])}">{e(STATUSES.get(a["status"]))}</span>'
            f'<h2>{e(a["title"])}</h2><p>{e(doc.get("description", ""))}</p>{fp_text}{facts}</article>{triage}</div>{story}')
    return page(a["title"], body, theme)


class Handler(BaseHTTPRequestHandler):
    server_version = "MiniSOC"

    def log_message(self, fmt, *args):  # keep the terminal quiet
        pass

    def _send(self, code, body="", ctype="text/html; charset=utf-8", location=None, cookie=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "
                                                    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        # not "no-referrer": browsers then send "Origin: null" with our own forms, and do_POST refuses them
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        if location:
            self.send_header("Location", location)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def _host_ok(self):
        port = self.server.server_address[1]
        return self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def _theme(self):
        try:
            saved = SimpleCookie(self.headers.get("Cookie", "")).get("theme")
        except CookieError:
            saved = None
        return "dark" if saved and saved.value == "dark" else "light"

    def do_GET(self):
        if not self._host_ok():
            return self._send(421, "Wrong host", "text/plain")
        url = urlparse(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        store, theme = self.server.store, self._theme()
        if url.path == "/":
            return self._send(200, queue_page(store, query, theme, self.server.token, self.path))
        if url.path == "/api/alerts":
            return self._send(200, json.dumps(store.list(query.get("status"), query.get("level"), query.get("q"))),
                              "application/json")
        m = re.fullmatch(r"/alert/(\d+)", url.path)
        if m:
            body = alert_page(store, self.server.rules, int(m[1]), self.server.token, saved="saved" in query, theme=theme)
            return self._send(200, body) if body else self._send(404, page("Not found", "<p>No such alert.</p>", theme))
        self._send(404, page("Not found", '<p>Nothing here. <a href="/">Go to the queue</a>.</p>', theme))

    def do_POST(self):
        port = self.server.server_address[1]
        origin = self.headers.get("Origin")
        if not self._host_ok() or (origin and origin not in (f"http://127.0.0.1:{port}", f"http://localhost:{port}")):
            return self._send(403, "Cross-origin request refused", "text/plain")
        path = urlparse(self.path).path
        m = re.fullmatch(r"/alert/(\d+)/status", path)
        length = int(self.headers.get("Content-Length") or 0)
        found = m or path == "/theme"
        if not found or length > MAX_BODY:
            return self._send(404 if not found else 413, "Bad request", "text/plain")
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("utf-8", "replace")).items()}
        if not hmac.compare_digest(form.get("token", ""), self.server.token):
            return self._send(403, "Missing or wrong form token: reload the page and try again.", "text/plain")
        if path == "/theme":
            if form.get("theme") not in THEMES:
                return self._send(400, "Unknown theme", "text/plain")
            here = form.get("next", "")
            return self._send(303, location=here if LOCAL_PAGE.fullmatch(here) else "/",
                              cookie=f"theme={form['theme']}; Path=/; Max-Age=31536000; SameSite=Strict; HttpOnly")
        try:
            ok = self.server.store.set_status(int(m[1]), form.get("status", ""), form.get("note", ""))
        except ValueError as err:
            return self._send(400, str(err), "text/plain")
        if not ok:
            return self._send(404, page("Not found", "<p>No such alert.</p>", self._theme()))
        self._send(303, location=f"/alert/{m[1]}?saved=1")  # post/redirect/get: refresh won't resubmit


def make_server(db_path, port=8765):
    srv = ThreadingHTTPServer((HOST, port), Handler)
    srv.store = Store(db_path)
    srv.token = secrets.token_urlsafe(32)
    engine = load_engine()
    srv.rules = {r.name: r.doc for r in engine.rules + engine.correlations}
    return srv


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Local-only alert dashboard (binds to 127.0.0.1).")
    ap.add_argument("--db", default="data/minisoc.db")
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args(argv)
    srv = make_server(args.db, args.port)
    print(f"Mini SOC dashboard on http://{HOST}:{srv.server_address[1]}/  (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
