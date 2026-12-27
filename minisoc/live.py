"""Live mode: watch this PC's own logs and raise alerts as they happen.

  python -m minisoc live                 journald only (sshd, sudo); no sudo needed for wheel users
  python -m minisoc live --since -1h     also replay the last hour first
  python -m minisoc live --auditd        also follow /var/log/audit/audit.log (runs `sudo tail`, asks for your password)

Alerts go into the dashboard database; open `python -m minisoc dashboard` alongside.
Design: one reader thread per source puts parsed events on a queue; a single worker feeds the
engine (its correlation state is not thread-safe) and stores alerts.
"""
import argparse
import queue
import subprocess
import threading

from .engine import load_engine
from .parsers import parse_auditd, parse_journald
from .store import Store

AUDIT_LOG = "/var/log/audit/audit.log"
IDENTIFIERS = ["sshd", "sshd-session", "sshd-auth", "sudo"]  # same field -> journalctl ORs them
PRUNE_EVERY = 500
_EOF = object()


def journal_cmd(since=None):
    cmd = ["journalctl", "-f", "-o", "json", "--no-pager"] + (["--since", since] if since else ["-n", "0"])
    return cmd + [f"SYSLOG_IDENTIFIER={i}" for i in IDENTIFIERS]


def audit_cmd():
    return ["sudo", "tail", "-F", "-n", "0", AUDIT_LOG]


def _reader(name, cmd, parser, q):
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
    except OSError as e:
        q.put((_EOF, name, f"could not start {cmd[0]}: {e}"))
        return
    q.put(("proc", name, proc))
    try:
        for ev in parser(proc.stdout):
            q.put(ev)
    except Exception as e:  # a parser bug must not silently kill the source
        q.put((_EOF, name, f"parser error: {e!r}"))
        proc.terminate()
        return
    q.put((_EOF, name, (proc.stderr.read() or "").strip() or f"exited with code {proc.wait()}"))


def process(events, engine, store, on_alert=None, prune_every=PRUNE_EVERY):
    """Run events through the engine one by one, store and report alerts. Returns events processed."""
    n = 0
    for ev in events:
        n += 1
        alerts = engine.process(ev)
        if alerts:
            store.add(alerts)
            for a in alerts:
                (on_alert or print_alert)(a)
        if n % prune_every == 0:
            engine.prune(ev["timestamp"])
    return n


def print_alert(a):
    who = " ".join(f"{k}={v}" for k, v in (a["group"] or {}).items())
    print(f"[{a['timestamp'][:19]}] {a['level'].upper():8} {a['title']}  {who}  ({','.join(a['mitre'])})", flush=True)


def run(sources, db="data/minisoc.db", on_alert=None):
    """sources: [(name, command, parser)]. Blocks until every source ends (or Ctrl+C)."""
    q, procs, live = queue.Queue(), [], len(sources)
    for name, cmd, parser in sources:
        threading.Thread(target=_reader, args=(name, cmd, parser, q), daemon=True).start()

    def events():
        nonlocal live
        while live:
            item = q.get()
            if isinstance(item, tuple) and item and item[0] == "proc":
                procs.append(item[2])
            elif isinstance(item, tuple) and item and item[0] is _EOF:
                live -= 1
                print(f"source '{item[1]}' stopped: {item[2]}", flush=True)
            else:
                yield item

    store, engine = Store(db), load_engine()
    try:
        return process(events(), engine, store, on_alert)
    except KeyboardInterrupt:
        return None
    finally:
        for p in procs:
            p.terminate()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Watch this PC's logs live and store alerts for the dashboard.")
    ap.add_argument("--db", default="data/minisoc.db")
    ap.add_argument("--since", help="replay journald from this time first, e.g. -1h or 'today'")
    ap.add_argument("--auditd", action="store_true", help=f"also follow {AUDIT_LOG} via sudo (asks for your password)")
    args = ap.parse_args(argv)
    sources = [("journald", journal_cmd(args.since), parse_journald)]
    if args.auditd:
        sources.append(("auditd", audit_cmd(), parse_auditd))
    print(f"Watching {', '.join(s[0] for s in sources)}; alerts go to {args.db}. Ctrl+C to stop.", flush=True)
    run(sources, args.db)


if __name__ == "__main__":
    main()
