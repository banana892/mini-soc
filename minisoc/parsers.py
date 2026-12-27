"""Turn raw log lines into normalized event dicts.

Every event has: timestamp (ISO-8601 UTC, microseconds), host, source, logsource, message.
Login events add normalized fields so one rule can cover Linux and Windows:
    event_action, outcome ("success"/"failure"), user, src_ip
Process events add Sigma taxonomy fields: Image, CommandLine, User.
Vendor fields (EventID, TargetUserName, exe, key, ...) are kept so standard Sigma rules still match.
"""
import json
import re
from datetime import datetime, timezone


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="microseconds")


RESERVED = {"timestamp", "host", "source", "logsource", "message"}


def _event(source, ts, host, logsource, message, **fields):
    return {"timestamp": ts, "host": host, "source": source, "logsource": logsource,
            "message": message, **fields}


# ---------------------------------------------------------------- journald (sshd, sudo)

SSH_IDENTIFIERS = {"sshd", "sshd-session", "sshd-auth"}  # OpenSSH 10 logs as sshd-session
SSH_PATTERNS = [
    (re.compile(r"^Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S*) from (?P<ip>\S+) port (?P<port>\d+)"),
     "ssh_login", "failure"),
    (re.compile(r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"),
     "ssh_login", "success"),
    # Also logged before "Failed password for invalid user", so it has its own action (no double counting).
    (re.compile(r"^Invalid user (?P<user>\S*) from (?P<ip>\S+) port (?P<port>\d+)"),
     "ssh_invalid_user", "failure"),
]
SUDO_RE = re.compile(r"^\s*(?P<user>\S+) : (?P<rest>.*)$")
SUDO_PAM_FAIL_RE = re.compile(r"pam_unix\(sudo:auth\): authentication failure;.*\buser=(?P<user>\S+)")


def _parse_ssh(msg):
    for regex, action, outcome in SSH_PATTERNS:
        m = regex.search(msg)
        if m:
            return {"event_action": action, "outcome": outcome, "user": m["user"],
                    "src_ip": m["ip"], "src_port": int(m["port"]),
                    "auth_method": m.groupdict().get("method")}
    return {}


def _parse_sudo(msg):
    m = SUDO_PAM_FAIL_RE.search(msg)
    if m:
        return {"event_action": "sudo_auth", "outcome": "failure", "user": m["user"]}
    m = SUDO_RE.match(msg)
    if not m or "COMMAND=" not in m["rest"] and "TTY=" not in m["rest"]:
        return {}
    head, _, command = m["rest"].partition("COMMAND=")
    parts = [p.strip() for p in head.split(" ; ") if p.strip()]
    kv = dict(p.split("=", 1) for p in parts if "=" in p)
    reasons = [p for p in parts if "=" not in p]  # e.g. "3 incorrect password attempts", "user NOT in sudoers"
    out = {"event_action": "sudo_command", "outcome": "failure" if reasons else "success",
           "user": m["user"], "target_user": kv.get("USER"), "tty": kv.get("TTY"), "cwd": kv.get("PWD")}
    if reasons:
        out["reason"] = "; ".join(reasons)
    if command:
        out.update(CommandLine=command.strip(), Image=command.split()[0])
    return out


def parse_journald(lines):
    """Parse `journalctl -o json` output (one JSON object per line)."""
    for line in lines:
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        msg = rec.get("MESSAGE", "")
        if isinstance(msg, list):  # journald encodes non-UTF-8 messages as a byte array
            msg = bytes(msg).decode("utf-8", "replace")
        ident = rec.get("SYSLOG_IDENTIFIER") or rec.get("_COMM", "")
        service = "sshd" if ident in SSH_IDENTIFIERS else ident
        ts = _iso(int(rec["__REALTIME_TIMESTAMP"]) / 1e6)
        fields = _parse_ssh(msg) if service == "sshd" else _parse_sudo(msg) if service == "sudo" else {}
        logsource = {"product": "linux", "service": service}
        if fields.get("event_action") == "sudo_command" and fields["outcome"] == "success" and "CommandLine" in fields:
            # A sudo command that ran is a process start; Fedora's auditd does not log execve by default.
            logsource["category"] = "process_creation"
            fields["User"] = fields["user"]  # who ran it, not the target (root)
        extra = {k: rec[k] for k in ("_PID", "_UID", "label") if k in rec}  # label: simulator ground truth
        yield _event("journald", ts, rec.get("_HOSTNAME"), logsource, msg, **extra, **fields)


# ---------------------------------------------------------------- auditd

AUDIT_RE = re.compile(r"type=(?P<type>\S+) msg=audit\((?P<ts>[\d.]+):(?P<serial>\d+)\):\s*(?P<body>.*)")
KV_RE = re.compile(r"""([\w-]+)=("[^"]*"|'[^']*'|\S+)""")
HEX_RE = re.compile(r"(?:[0-9A-F]{2})+")
# auditd quotes plain strings and hex-encodes strings with spaces/special chars (unquoted).
HEX_STRING_FIELDS = {"comm", "exe", "proctitle", "name", "cwd", "cmd"}


def _audit_kv(body, rtype):
    out = {}
    for key, val in KV_RE.findall(body.replace("\x1d", " ")):  # \x1d separates the enriched part
        if val[0] in "\"'":
            val = val[1:-1]
            if key == "msg":  # USER_* records nest key=values inside msg='...'
                for k, v in _audit_kv(val, rtype).items():
                    out.setdefault(k, v)
                continue
        elif (key in HEX_STRING_FIELDS or (rtype == "EXECVE" and re.fullmatch(r"a\d+", key))) \
                and HEX_RE.fullmatch(val):
            val = bytes.fromhex(val).replace(b"\0", b" ").decode("utf-8", "replace")
        out.setdefault(key, val)
    return out


def _audit_event(records):
    types = [r["type"] for r in records]
    fields, execve = {}, {}
    for r in records:
        kv = _audit_kv(r["body"], r["type"])
        if r["type"] == "EXECVE":
            execve = kv  # kept apart: SYSCALL has its own numeric a0..a3
            kv = {"argc": kv.get("argc")}
        for k, v in kv.items():
            fields.setdefault(k, v)  # first record (usually SYSCALL) wins on name clashes
    ev = _event("auditd", _iso(float(records[0]["ts"])), fields.get("node"),
                {"product": "linux", "service": "auditd"},
                "\n".join(r["line"] for r in records),
                audit_serial=int(records[0]["serial"]), record_types=types, type=types[0], **fields)
    if "EXECVE" in types:
        argc = int(execve.get("argc", 0))
        ev["logsource"]["category"] = "process_creation"
        ev["CommandLine"] = " ".join(execve.get(f"a{i}", "") for i in range(argc))
        ev["Image"] = fields.get("exe")
        ev["User"] = fields.get("AUID") or fields.get("auid")
    if types[0] in ("USER_AUTH", "USER_LOGIN"):
        ev.update(event_action=types[0].lower(), outcome="success" if fields.get("res") == "success" else "failure",
                  user=fields.get("acct") or fields.get("AUID"))
        if fields.get("addr", "?") != "?":
            ev["src_ip"] = fields["addr"]
    return ev


def parse_auditd(lines):
    """Parse raw /var/log/audit/audit.log lines; records with the same serial form one event."""
    group = []
    for line in lines:
        line = line.rstrip("\n")
        m = AUDIT_RE.search(line)
        if not m:
            continue
        rec = {**m.groupdict(), "line": line}
        if rec["type"] == "EOE":
            if group:
                yield _audit_event(group)
            group = []
            continue
        if group and group[0]["serial"] != rec["serial"]:
            # shortcut: in live mode a single-record event is emitted only when the next line arrives
            yield _audit_event(group)
            group = []
        group.append(rec)
    if group:
        yield _audit_event(group)


# ---------------------------------------------------------------- Windows (exported JSON lines)

CHANNEL_SERVICE = {
    "security": "security",
    "system": "system",
    "microsoft-windows-sysmon/operational": "sysmon",
    "microsoft-windows-powershell/operational": "powershell",
    "windows powershell": "powershell",
}


def _flatten_evtx(event):
    """Flatten the evtx_dump JSON shape {"Event": {"System": ..., "EventData": ...}}."""
    system = event.get("System", {})
    eid = system.get("EventID")
    tc = system.get("TimeCreated", {})
    return {**(event.get("EventData") or {}),
            "EventID": eid.get("#text") if isinstance(eid, dict) else eid,
            "TimeCreated": tc.get("#attributes", {}).get("SystemTime") if isinstance(tc, dict) else tc,
            "Computer": system.get("Computer"), "Channel": system.get("Channel")}


def _win_time(s):
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)  # Windows writes 7 fractional digits
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds")


def parse_windows(lines):
    """Parse Windows events exported as JSON lines: flat {"EventID":..} or evtx_dump {"Event":..}."""
    for line in lines:
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        if "Event" in rec:
            rec = _flatten_evtx(rec["Event"])
        rec["EventID"] = eid = int(rec["EventID"])
        service = CHANNEL_SERVICE.get(str(rec.get("Channel", "")).lower(), str(rec.get("Channel", "")).lower())
        logsource = {"product": "windows", "service": service}
        if (service, eid) in (("sysmon", 1), ("security", 4688)):
            logsource["category"] = "process_creation"
            rec.setdefault("Image", rec.get("NewProcessName"))
            rec.setdefault("User", rec.get("SubjectUserName"))
        elif (service, eid) == ("powershell", 4104):
            logsource["category"] = "ps_script"
        if (service, eid) in (("security", 4624), ("security", 4625)):
            ip = rec.get("IpAddress")
            rec.update(event_action="logon", outcome="success" if eid == 4624 else "failure",
                       user=rec.get("TargetUserName"), src_ip=ip if ip not in (None, "-", "") else None)
        # vendor fields that clash with our own names (e.g. a shipper's "host") are kept as raw_<name>
        vendor = {(f"raw_{k}" if k in RESERVED else k): v for k, v in rec.items() if k != "Message"}
        yield _event("windows", _win_time(rec["TimeCreated"]), rec.get("Computer"), logsource,
                     rec.get("Message", ""), **vendor)


PARSERS = {"journald": parse_journald, "auditd": parse_auditd, "windows": parse_windows}
FILES = {"journald.jsonl": parse_journald, "audit.log": parse_auditd, "windows.jsonl": parse_windows}


def _jsonl_in_time_order(path, parse):
    """Two passes over a JSON-lines file: index (timestamp, byte offset), then re-read lines in time order.
    Memory is a small index per line instead of every parsed event."""
    index = []
    with open(path, "rb") as fh:
        offset = 0
        for line in fh:
            ev = next(parse([line.decode("utf-8", "replace")]), None)
            if ev:
                index.append((ev["timestamp"], offset))
            offset += len(line)
        index.sort()
        for _, off in index:
            fh.seek(off)
            yield from parse([fh.readline().decode("utf-8", "replace")])


def iter_dir(path):
    """Every event in a folder, merged in time order, without loading them all at once."""
    import heapq
    from pathlib import Path
    streams = []
    for name, parse in FILES.items():
        f = Path(path) / name
        if not f.exists():
            continue
        if name.endswith(".jsonl"):
            streams.append(_jsonl_in_time_order(f, parse))
        else:  # audit.log: multi-line records; files are rotated small, so sort in memory
            with f.open(errors="replace") as fh:
                streams.append(iter(sorted(parse(fh), key=lambda e: e["timestamp"])))
    return heapq.merge(*streams, key=lambda e: e["timestamp"])


def load_dir(path):
    """Parse every known log file in a folder (as written by the simulator)."""
    from pathlib import Path
    events = []
    for name, parse in FILES.items():
        f = Path(path) / name
        if f.exists():
            with f.open(errors="replace") as fh:
                events.extend(parse(fh))
    return events
