import json
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone

import pytest

from minisoc import live
from minisoc.engine import load_engine
from minisoc.live import _since_utc, journal_cmd, process, run, windows_cmd
from minisoc.parsers import parse_journald, parse_windows
from minisoc.store import Store

T0 = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)


def jline(sec, msg, ident="sshd-session"):
    ts = int((T0 + timedelta(seconds=sec)).timestamp() * 1_000_000)
    return json.dumps({"__REALTIME_TIMESTAMP": str(ts), "_HOSTNAME": "fedora", "SYSLOG_IDENTIFIER": ident, "MESSAGE": msg})


def brute_force_lines(n=10, user="root", ip="203.0.113.9", start=0):
    return [jline(start + i, f"Failed password for {user} from {ip} port {4000 + i} ssh2") for i in range(n)]


def test_process_stores_alerts_as_they_happen(tmp_path):
    store, seen = Store(tmp_path / "l.db"), []
    n = process(parse_journald(brute_force_lines()), load_engine(), store, on_alert=seen.append)
    assert n == 10 and [a["rule_name"] for a in seen] == ["brute_force"]
    assert store.list()[0]["rule_name"] == "brute_force"


def test_prune_forgets_stale_windows_but_keeps_fresh_ones():
    engine = load_engine()
    for ev in parse_journald(brute_force_lines(5, ip="203.0.113.1")):
        engine.process(ev)
    bf = next(c for c in engine.correlations if c.name == "brute_force")
    assert len(bf.state) == 1
    engine.prune((T0 + timedelta(minutes=2)).isoformat())
    assert len(bf.state) == 1  # still inside the 5 minute window
    engine.prune((T0 + timedelta(minutes=10)).isoformat())
    assert bf.state == {}


def test_prune_does_not_change_results(tmp_path):
    lines = brute_force_lines(6, start=0) + brute_force_lines(10, start=1000)  # 2nd burst 16 min later
    got = []
    process(parse_journald(lines), load_engine(), Store(tmp_path / "p.db"), on_alert=got.append, prune_every=1)
    assert [a["count"] for a in got] == [10]


def test_run_with_a_real_subprocess_source(tmp_path):
    f = tmp_path / "j.jsonl"
    f.write_text("\n".join(brute_force_lines()) + "\n")
    seen = []
    n = run([("test", [sys.executable, "-c", f"print(open({str(f)!r}).read(), end='')"], parse_journald)],
            db=tmp_path / "r.db", on_alert=seen.append)
    assert n == 10 and len(seen) == 1


def test_missing_command_is_reported_not_fatal(tmp_path, capsys):
    assert run([("ghost", ["/nonexistent/tool"], parse_journald)], db=tmp_path / "g.db") == 0
    assert "could not start" in capsys.readouterr().out


def test_journal_command_has_no_sudo_and_filters_sources():
    cmd = journal_cmd()
    assert cmd[0] == "journalctl" and "sudo" not in cmd and "SYSLOG_IDENTIFIER=sshd-session" in cmd
    assert journal_cmd("-1h")[cmd.index("-n")] == "--since"


def script_block(text):
    return json.dumps({"EventID": 4104, "TimeCreated": "2026-12-27T10:00:00.1234567Z", "Computer": "pc",
                       "Channel": "Microsoft-Windows-PowerShell/Operational", "ScriptBlockText": text},
                      ensure_ascii=False)


def test_windows_events_through_a_subprocess_raise_an_alert_and_keep_unicode(tmp_path):
    f = tmp_path / "w.jsonl"
    f.write_text(script_block("Get-Date") + "\n" + script_block("Invoke-Expression 'é 日本'") + "\n", encoding="utf-8")
    seen = []
    copy = f"import sys; sys.stdout.buffer.write(open({str(f)!r}, 'rb').read())"
    n = run([("test", [sys.executable, "-c", copy], parse_windows)], db=tmp_path / "w.db", on_alert=seen.append)
    assert n == 2 and [a["rule_name"] for a in seen] == ["suspicious_powershell_script"]
    assert "é 日本" in seen[0]["evidence"][0]["ScriptBlockText"]


def test_windows_since():
    now = datetime(2026, 12, 27, 15, 30, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    assert _since_utc("-30m", now) == "2026-12-27T09:30:00.000Z"
    assert _since_utc("-2d", now) == "2026-12-25T10:00:00.000Z"
    assert _since_utc("today", now) == "2026-12-26T18:30:00.000Z"
    for bad in ("yesterday", "-1", "1h", "-1h'; Get-Date; '"):  # the value goes into a script
        with pytest.raises(ValueError):
            _since_utc(bad, now)


@pytest.mark.parametrize("platform, tool", [("win32", "powershell.exe"), ("linux", "journalctl")])
def test_main_picks_the_source_for_the_platform(monkeypatch, platform, tool):
    got = []
    monkeypatch.setattr(live.sys, "platform", platform)
    monkeypatch.setattr(live, "run", lambda sources, db: got.extend(sources))
    live.main([])
    assert [s[1][0] for s in got] == [tool]


@pytest.mark.parametrize("args", [["--auditd"], ["--since=yesterday"]])
def test_main_rejects_unsupported_options_on_windows(monkeypatch, args):
    monkeypatch.setattr(live.sys, "platform", "win32")
    monkeypatch.setattr(live, "run", lambda *a: pytest.fail("must not start"))
    with pytest.raises(SystemExit):
        live.main(args)


@pytest.mark.skipif(sys.platform != "win32", reason="needs the Windows PowerShell log")
def test_real_powershell_log_reaches_the_parser():
    marker = f"minisoc-test-{time.time_ns()}"
    # Harmless; Windows records script blocks containing Add-Type even without Script Block Logging.
    trigger = f"Add-Type -AssemblyName System.Web; Write-Output '{marker}'"
    subprocess.run(["powershell.exe", "-NoProfile", "-Command", trigger], check=True, capture_output=True)
    proc = subprocess.Popen(windows_cmd("-5m"), stdout=subprocess.PIPE, encoding="utf-8")
    timer = live.threading.Timer(30, proc.kill)  # ends the loop below if the event never shows up
    timer.start()
    try:
        assert any(marker in ev["ScriptBlockText"] and ev["logsource"]["category"] == "ps_script"
                   for ev in parse_windows(proc.stdout))
    finally:
        timer.cancel()
        proc.kill()
        proc.wait()


@pytest.mark.skipif(sys.platform != "win32", reason="needs the Windows PowerShell log")
def test_windows_reader_exits_when_minisoc_is_gone(monkeypatch):
    gone = subprocess.Popen([sys.executable, "-c", ""])
    gone.wait()
    monkeypatch.setattr(live.os, "getpid", lambda: gone.pid)
    assert subprocess.run(windows_cmd(), capture_output=True, timeout=30).returncode == 0
