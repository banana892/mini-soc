from datetime import datetime, timedelta, timezone

import pytest

from minisoc.engine import Correlation, Engine, detect, load_engine, parse_timespan
from minisoc.sigma import Rule, RuleError

T0 = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)


def at(sec):
    return (T0 + timedelta(seconds=sec)).isoformat(timespec="microseconds")


def ssh(sec, outcome="failure", user="root", ip="203.0.113.5"):
    return {"timestamp": at(sec), "host": "lab", "logsource": {"product": "linux", "service": "sshd"},
            "event_action": "ssh_login", "outcome": outcome, "user": user, "src_ip": ip}


def win_logon(sec, eid, user="Administrator", ip="198.51.100.2", logon_type=3):
    return {"timestamp": at(sec), "host": "WIN10", "logsource": {"product": "windows", "service": "security"},
            "EventID": eid, "LogonType": logon_type, "user": user, "src_ip": ip}


def discovery(sec, image, user="alice"):
    return {"timestamp": at(sec), "host": "lab", "logsource": {"product": "linux", "service": "auditd",
            "category": "process_creation"}, "Image": image, "CommandLine": image.rsplit("/", 1)[1], "User": user}


def titles(alerts):
    return [a["rule_name"] for a in alerts]


@pytest.fixture
def engine():
    return load_engine()  # fresh state per test


def test_brute_force_fires_once_at_threshold(engine):
    alerts = detect([ssh(i * 5) for i in range(10)], engine)
    assert titles(alerts) == ["brute_force"]
    a = alerts[0]
    assert a["group"] == {"src_ip": "203.0.113.5", "user": "root"} and a["count"] == 10
    assert len(a["evidence"]) == 10 and a["mitre"] == ["T1110.001"]


def test_nine_failures_do_not_fire_and_base_rules_are_silent(engine):
    assert detect([ssh(i) for i in range(9)] + [ssh(20, "success")], engine) == []


def test_slow_brute_force_outside_window_is_missed(engine):
    # 10 attempts, one every 40 s = 6 minutes > 5 minute window: an evasive attacker beats the threshold
    assert detect([ssh(i * 40) for i in range(10)], engine) == []


def test_windows_failures_count_too(engine):
    alerts = detect([win_logon(i, 4625) for i in range(10)], engine)
    assert titles(alerts) == ["brute_force"]


def test_password_spraying_distinct_users(engine):
    users = ["alice", "bob", "carol", "dave", "erin"]
    alerts = detect([ssh(i * 30, user=u) for i, u in enumerate(users)], engine)
    assert titles(alerts) == ["password_spraying"]
    assert alerts[0]["count"] == 5 and alerts[0]["group"] == {"src_ip": "203.0.113.5"}


def test_same_user_repeated_is_not_spraying(engine):
    assert "password_spraying" not in titles(detect([ssh(i, user="root") for i in range(4)], engine))


def test_success_after_brute_force(engine):
    events = [ssh(i) for i in range(12)] + [ssh(60, "success")]
    alerts = detect(events, engine)
    assert titles(alerts) == ["brute_force", "ssh_success_after_brute_force"]
    chain = alerts[-1]
    assert chain["level"] == "critical"
    assert chain["evidence"][-1]["outcome"] == "success" and len(chain["evidence"]) == 11  # 10 failures + success


def test_success_before_brute_force_does_not_chain(engine):
    events = [ssh(0, "success")] + [ssh(10 + i) for i in range(10)]
    assert titles(detect(events, engine)) == ["brute_force"]


def test_success_for_other_user_does_not_chain(engine):
    events = [ssh(i) for i in range(10)] + [ssh(60, "success", user="alice")]
    assert titles(detect(events, engine)) == ["brute_force"]


def test_success_too_late_does_not_chain(engine):
    events = [ssh(i) for i in range(10)] + [ssh(31 * 60, "success")]
    assert titles(detect(events, engine)) == ["brute_force"]


def test_windows_success_after_brute_force(engine):
    events = [win_logon(i, 4625) for i in range(10)] + [win_logon(30, 4624, logon_type=10)]
    assert titles(detect(events, engine)) == ["brute_force", "windows_success_after_brute_force"]


def test_discovery_burst(engine):
    cmds = ["/usr/bin/whoami", "/usr/bin/id", "/usr/bin/uname", "/usr/bin/hostname", "/usr/sbin/ss"]
    assert titles(detect([discovery(i * 10, c) for i, c in enumerate(cmds)], engine)) == ["discovery_burst"]
    assert detect([discovery(i * 60, c, user="bob") for i, c in enumerate(cmds)], engine) == []


def test_events_without_group_field_are_ignored(engine):
    assert detect([ssh(i, ip=None) for i in range(20)], engine) == []


def test_temporal_unordered():
    a = Rule({"title": "A", "name": "a", "logsource": {}, "detection": {"s": {"k": "a"}, "condition": "s"}})
    b = Rule({"title": "B", "name": "b", "logsource": {}, "detection": {"s": {"k": "b"}, "condition": "s"}})
    c = Correlation({"title": "AB", "name": "ab", "tags": [], "correlation": {
        "type": "temporal", "rules": ["a", "b"], "group-by": ["h"], "timespan": "1m"}})
    e = Engine([a, b], [c])
    ev = lambda s, k: {"timestamp": at(s), "logsource": {}, "k": k, "h": "x"}
    assert titles(detect([ev(0, "b"), ev(30, "a")], e)) == ["ab"]           # any order
    assert detect([ev(0, "b"), ev(90, "a")], Engine([a, b], [Correlation(c.doc)])) == []  # too far apart


def test_generate_true_keeps_base_alerts():
    a = Rule({"title": "A", "name": "a", "logsource": {}, "detection": {"s": {"k": "a"}, "condition": "s"}})
    c = Correlation({"title": "C", "name": "c", "correlation": {
        "type": "event_count", "rules": ["a"], "timespan": "1m", "condition": {"gte": 2}, "generate": True}})
    alerts = detect([{"timestamp": at(i), "logsource": {}, "k": "a"} for i in range(2)], Engine([a], [c]))
    assert titles(alerts) == ["a", "a", "c"]


def test_bad_correlations_fail_loudly():
    with pytest.raises(RuleError):
        Engine([], [Correlation({"title": "x", "correlation": {"type": "event_count", "rules": ["nope"],
                                 "timespan": "5m", "condition": {"gte": 2}}})])
    with pytest.raises(RuleError):
        Correlation({"title": "x", "correlation": {"type": "event_count", "rules": ["a"], "timespan": "5m",
                                                   "condition": {"lt": 2}}})
    with pytest.raises(RuleError):
        parse_timespan("5 minutes")
