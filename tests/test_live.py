import json
import sys
from datetime import datetime, timedelta, timezone

from minisoc.engine import load_engine
from minisoc.live import journal_cmd, process, run
from minisoc.parsers import parse_journald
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
