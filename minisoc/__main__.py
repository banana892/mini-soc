"""python -m minisoc <command> [options]

  simulate    write safe, fake, labelled attack logs          (python -m minisoc simulate --help)
  detect      parse a log folder, run the rules, store alerts in the dashboard database
  evaluate    score detections against ground truth
  otrf        download and convert OTRF Security-Datasets recordings
  live        watch this PC's own logs (journald, or the PowerShell log on Windows)
  dashboard   local web dashboard on http://127.0.0.1:8765/
"""
import argparse
import sys


def detect_cmd(argv):
    from .engine import detect, load_engine
    from .parsers import iter_dir
    from .store import Store
    ap = argparse.ArgumentParser(prog="minisoc detect", description="Parse logs, run the rules, store the alerts.")
    ap.add_argument("--data", default="data/sim", help="folder with journald.jsonl / audit.log / windows.jsonl")
    ap.add_argument("--db", default="data/minisoc.db")
    args = ap.parse_args(argv)
    alerts = detect(iter_dir(args.data), load_engine(), presorted=True)
    new = Store(args.db).add(alerts)
    print(f"{len(alerts)} alerts ({new} new) stored in {args.db}")


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    from . import dashboard, evaluate, live, otrf, simulate
    commands = {"simulate": simulate.main, "detect": detect_cmd, "evaluate": evaluate.main,
                "otrf": otrf.main, "live": live.main, "dashboard": dashboard.main}
    if not argv or argv[0] not in commands:
        print(__doc__)
        return 1 if argv and argv[0] not in ("-h", "--help") else 0
    return commands[argv[0]](argv[1:])


if __name__ == "__main__":
    sys.exit(main() or 0)
