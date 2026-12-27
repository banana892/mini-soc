import pytest
import yaml

from minisoc.sigma import Rule, RuleError, load_rules

WIN_PROC = {"product": "windows", "service": "sysmon", "category": "process_creation"}


def rule(detection, logsource=None, **extra):
    return Rule({"title": "t", "logsource": logsource or {}, "detection": detection, **extra})


def ev(**fields):
    return {"logsource": WIN_PROC, **fields}


def test_plain_value_is_exact_and_case_insensitive():
    r = rule({"sel": {"Image": "C:\\Windows\\System32\\whoami.exe"}, "condition": "sel"})
    assert r.matches(ev(Image="c:\\windows\\system32\\WHOAMI.exe"))
    assert not r.matches(ev(Image="C:\\Windows\\System32\\whoami.exe.bak"))


@pytest.mark.parametrize("mod,value,hit,miss", [
    ("contains", "urlcache", "certutil -URLCACHE -f", "certutil -decode"),
    ("startswith", "/tmp/", "/tmp/x.sh", "/var/tmp/x.sh"),
    ("endswith", "\\certutil.exe", "C:\\Windows\\certutil.exe", "C:\\certutil.exe.txt"),
    ("re", r"-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}", "powershell -enc SQBFAFgAIAAoAE4AZQB3AC0A",
     "powershell -enc short"),
])
def test_modifiers(mod, value, hit, miss):
    r = rule({"sel": {f"CommandLine|{mod}": value}, "condition": "sel"})
    assert r.matches(ev(CommandLine=hit))
    assert not r.matches(ev(CommandLine=miss))


def test_wildcards_and_escape():
    r = rule({"sel": {"CommandLine": "*vssadmin*delete*shadows*"}, "condition": "sel"})
    assert r.matches(ev(CommandLine="vssadmin.exe Delete Shadows /all /quiet"))
    lit = rule({"sel": {"CommandLine": "a\\*b"}, "condition": "sel"})
    assert lit.matches(ev(CommandLine="a*b")) and not lit.matches(ev(CommandLine="axxb"))
    q = rule({"sel": {"user": "ro?t"}, "condition": "sel"})
    assert q.matches(ev(user="root")) and not q.matches(ev(user="rooot"))


def test_list_is_or_and_all_is_and():
    any_r = rule({"sel": {"CommandLine|contains": ["-enc", "-e "]}, "condition": "sel"})
    all_r = rule({"sel": {"CommandLine|contains|all": ["-nop", "-w hidden"]}, "condition": "sel"})
    assert any_r.matches(ev(CommandLine="powershell -enc AAA"))
    assert all_r.matches(ev(CommandLine="powershell -nop -w hidden -c x"))
    assert not all_r.matches(ev(CommandLine="powershell -nop -c x"))


def test_int_vs_string_null_exists_cidr():
    r = rule({"sel": {"EventID": 4625}, "condition": "sel"})
    assert r.matches(ev(EventID="4625")) and r.matches(ev(EventID=4625))
    nul = rule({"sel": {"ParentImage": None}, "condition": "sel"})
    assert nul.matches(ev()) and not nul.matches(ev(ParentImage="x"))
    ex = rule({"sel": {"src_ip|exists": True}, "condition": "sel"})
    assert ex.matches(ev(src_ip="1.2.3.4")) and not ex.matches(ev(src_ip=None))
    cidr = rule({"sel": {"src_ip|cidr": ["10.0.0.0/8", "192.168.0.0/16"]}, "condition": "not sel"})
    assert cidr.matches(ev(src_ip="203.0.113.5")) and not cidr.matches(ev(src_ip="10.1.2.3"))
    assert cidr.matches(ev(src_ip="not-an-ip"))


def test_missing_field_never_matches():
    assert not rule({"sel": {"Image|contains": "x"}, "condition": "sel"}).matches(ev())


def test_list_valued_event_field():
    r = rule({"sel": {"record_types": "EXECVE"}, "condition": "sel"})
    assert r.matches(ev(record_types=["SYSCALL", "EXECVE"]))


def test_list_of_maps_and_keywords():
    r = rule({"sel": [{"Image|endswith": "\\nc.exe"}, {"Image|endswith": "\\ncat.exe"}], "condition": "sel"})
    assert r.matches(ev(Image="C:\\t\\ncat.exe"))
    kw = rule({"keywords": ["NOT in sudoers", "incorrect password attempts"], "condition": "keywords"})
    assert kw.matches(ev(message="bob : user NOT in sudoers ; TTY=pts/1"))
    assert not kw.matches(ev(message="session opened"))


def test_condition_precedence_and_parentheses():
    d = {"a": {"x": 1}, "b": {"y": 1}, "c": {"z": 1}}
    # not > and > or :  a or b and not c  ==  a or (b and (not c))
    r = rule({**d, "condition": "a or b and not c"})
    assert r.matches(ev(x=1, z=1))
    assert not r.matches(ev(y=1, z=1))
    p = rule({**d, "condition": "(a or b) and not c"})
    assert not p.matches(ev(x=1, z=1)) and p.matches(ev(y=1))


def test_of_patterns():
    d = {"sel_a": {"x": 1}, "sel_b": {"y": 1}, "filter": {"z": 1}}
    one = rule({**d, "condition": "1 of sel_* and not filter"})
    allof = rule({**d, "condition": "all of sel_*"})
    them = rule({**d, "condition": "all of them"})
    assert one.matches(ev(y=1)) and not one.matches(ev(y=1, z=1))
    assert allof.matches(ev(x=1, y=1)) and not allof.matches(ev(x=1))
    assert them.matches(ev(x=1, y=1, z=1)) and not them.matches(ev(x=1, y=1))


def test_logsource_must_match():
    r = rule({"sel": {"Image|endswith": "whoami"}, "condition": "sel"},
             logsource={"product": "linux", "category": "process_creation"})
    linux = {"logsource": {"product": "linux", "service": "auditd", "category": "process_creation"},
             "Image": "/usr/bin/whoami"}
    assert r.matches(linux)
    assert not r.matches({**linux, "logsource": WIN_PROC})


@pytest.mark.parametrize("det", [
    {"sel": {"x|base64offset": "a"}, "condition": "sel"},  # unsupported modifier
    {"sel": {"x": 1}, "condition": "sel and"},              # dangling operator
    {"sel": {"x": 1}, "condition": "nope"},                 # unknown selection
    {"sel": {"x": 1}, "condition": "1 of zzz*"},            # pattern matches nothing
    {"sel": {"x": 1}},                                      # no condition
])
def test_bad_rules_fail_loudly(det):
    with pytest.raises(RuleError):
        rule(det)


def test_mitre_tags_and_load_rules(tmp_path):
    docs = [
        {"title": "A", "id": "1", "tags": ["attack.credential-access", "attack.t1110.001"],
         "logsource": {"product": "linux"}, "detection": {"s": {"x": 1}, "condition": "s"}},
        {"title": "corr", "correlation": {"type": "event_count", "rules": ["A"]}},
    ]
    (tmp_path / "r.yml").write_text(yaml.safe_dump_all(docs))
    [r] = load_rules(tmp_path)
    assert r.mitre == ["T1110.001"] and r.title == "A"
