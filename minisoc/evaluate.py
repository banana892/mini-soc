"""Score detections against ground truth and write an honest report.

Definitions (also printed in the report):
  * A malicious scenario is DETECTED if at least one alert has an evidence event with its label;
    otherwise it is MISSED.
  * An alert is a TRUE POSITIVE if its evidence contains a malicious scenario's label, else a FALSE POSITIVE.
  * A benign scenario is FLAGGED if any alert has its label in the evidence.
  * recall    = detected malicious scenarios / all malicious scenarios        (scenario level)
  * precision = true-positive alerts / all alerts                            (alert level)
  * in-scope recall = recall over scenarios whose ATT&CK technique one of our rules claims to cover
    (worked out from the rules' tags, never picked by hand).

Ground truth comes from, in order: --labels CSV, <data>/labels.csv, <data>/ground_truth.json.
With none of them, every event is treated as benign: every alert is a false positive.

Usage:
  python -m minisoc.evaluate [--data data/sim] [--out reports]           one dataset
  python -m minisoc.evaluate --data data/external/otrf --out reports/otrf
  python -m minisoc.evaluate --seeds 20                                   simulator, 20 random seeds
"""
import argparse
import csv
import json
import re
import statistics
import tempfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .engine import detect, load_engine
from .parsers import iter_dir, load_dir

BACKGROUND = {"id": "background", "category": "benign", "malicious": False, "split": "both",
              "technique": None, "expected_rules": [], "description": "Everything outside a labelled scenario"}


def _ratio(a, b):
    return round(a / b, 3) if b else None


def _pct(x):
    return "n/a" if x is None else f"{x:.0%}"


def scenario_ids(alert):
    return {str(e["label"]).removeprefix("SIM:") for e in alert["evidence"] if e.get("label")}


# ---------------------------------------------------------------- ground truth

def _utc(text):
    dt = datetime.fromisoformat(text.strip())
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def make_labeler(csv_path):
    """Read time windows (start,end,host,scenario,malicious,technique,description); return (truth, labeler)."""
    rows = list(csv.DictReader(Path(csv_path).open()))
    windows, truth = [], {}
    for r in rows:
        sid = r["scenario"].strip()
        mal = r.get("malicious", "").strip().lower() in ("true", "1", "yes")
        windows.append((_utc(r["start"]), _utc(r["end"]), (r.get("host") or "").strip().lower(), sid))
        truth.setdefault(sid, {"id": sid, "category": "attack" if mal else "benign", "malicious": mal,
                               "split": "external", "technique": (r.get("technique") or "").strip() or None,
                               "expected_rules": [], "description": (r.get("description") or "").strip()})
    def label(ev):
        t, host = _utc(ev["timestamp"]), str(ev.get("host") or "").lower()
        ev["label"] = next((sid for start, end, h, sid in windows
                            if start <= t <= end and (not h or host == h or host.startswith(h + "."))), "background")
        return ev

    return list(truth.values()) + [BACKGROUND], label


def apply_labels(events, csv_path):
    truth, label = make_labeler(csv_path)
    for ev in events:
        label(ev)
    return truth


def _background(ev):
    ev["label"] = "background"
    return ev


def load_truth(data, labels=None):
    """(truth, labeler): the labeler sets ev['label'] on each event as it streams past."""
    d = Path(data)
    if labels or (d / "labels.csv").exists():
        return make_labeler(labels or d / "labels.csv")
    if (d / "ground_truth.json").exists():
        return json.loads((d / "ground_truth.json").read_text()), lambda ev: ev
    return [BACKGROUND], _background


def subset(truth, split):
    return truth if split == "all" else [t for t in truth if t.get("split") in (split, "both")]


def techniques_of(t):
    return [x for x in re.split(r"[/,\s]+", t.get("technique") or "") if x]


def in_scope(t, covered):
    return any(x == c or x.startswith(c + ".") for x in techniques_of(t) for c in covered)


def same_technique(t, rule_techs):
    """A fired rule is mapped to the scenario's technique, its parent, or one of its sub-techniques."""
    return any(x == r or x.startswith(r + ".") or r.startswith(x + ".") for x in techniques_of(t) for r in rule_techs)


# ---------------------------------------------------------------- scoring

def evaluate(alerts, truth, rule_names=(), covered=()):
    ids = {t["id"] for t in truth}
    alerts = [a for a in alerts if not scenario_ids(a) or scenario_ids(a) & ids]  # drop alerts of other splits
    malicious = {t["id"] for t in truth if t["malicious"]}
    fired = defaultdict(set)  # scenario id -> rule names that alerted on it
    fired_tech = defaultdict(set)  # scenario id -> ATT&CK techniques of those rules
    rules = {n: {"alerts": 0, "tp": 0, "fp": 0} for n in rule_names}
    tp_alerts = 0
    for a in alerts:
        sids = scenario_ids(a)
        for i in sids:
            fired[i].add(a["rule_name"])
            fired_tech[i].update(a.get("mitre") or [])
        hit = bool(sids & malicious)
        tp_alerts += hit
        r = rules.setdefault(a["rule_name"], {"alerts": 0, "tp": 0, "fp": 0})
        r["alerts"] += 1
        r["tp" if hit else "fp"] += 1
    for r in rules.values():
        r["precision"] = _ratio(r["tp"], r["alerts"])

    scenarios = []
    for t in truth:
        got = sorted(fired.get(t["id"], ()))
        if t["malicious"]:
            status = "detected" if got else "missed"
            exp = set(t["expected_rules"])
            expected_fired = "n/a" if not exp else "all" if exp <= set(got) else "some" if exp & set(got) else "none"
        else:
            status, expected_fired = ("false_positive" if got else "quiet"), "n/a"
        scenarios.append({**t, "status": status, "fired_rules": got, "expected_fired": expected_fired,
                          "in_scope": in_scope(t, covered),
                          "technique_match": bool(got) and same_technique(t, fired_tech.get(t["id"], ()))})

    def recall(keep):
        pool = [s for s in scenarios if s["malicious"] and keep(s)]
        return _ratio(sum(s["status"] == "detected" for s in pool), len(pool))

    benign = [s for s in scenarios if not s["malicious"]]
    precision, rec = _ratio(tp_alerts, len(alerts)), recall(lambda s: True)
    metrics = {
        "alerts": len(alerts), "true_positive_alerts": tp_alerts, "false_positive_alerts": len(alerts) - tp_alerts,
        "precision": precision, "recall": rec,
        "f1": round(2 * precision * rec / (precision + rec), 3) if precision and rec else 0.0,
        "malicious_scenarios": len(malicious),
        "detected": sum(s["status"] == "detected" for s in scenarios),
        "missed": sum(s["status"] == "missed" for s in scenarios),
        "recall_plain_attacks": recall(lambda s: s["category"] == "attack"),
        "recall_evasive_attacks": recall(lambda s: s["category"] == "evasive"),
        "in_scope_scenarios": sum(s["malicious"] and s["in_scope"] for s in scenarios),
        "recall_in_scope": recall(lambda s: s["in_scope"]),
        # stricter: only count a detection if a fired rule is mapped to the attack's own technique
        "recall_matching_technique": _ratio(sum(s["malicious"] and s["technique_match"] for s in scenarios),
                                            len(malicious)),
        "recall_in_scope_matching": _ratio(sum(s["malicious"] and s["in_scope"] and s["technique_match"] for s in scenarios),
                                           sum(s["malicious"] and s["in_scope"] for s in scenarios)),
        "benign_scenarios": len(benign),
        "benign_flagged": sum(s["status"] == "false_positive" for s in benign),
    }
    return {"metrics": metrics, "scenarios": scenarios, "rules": rules}


# ---------------------------------------------------------------- report

def _row(*cells):
    return "| " + " | ".join(str(c).replace("|", "\\|") for c in cells) + " |"


def render_markdown(result, n_events, splits=None, title="Mini SOC evaluation report", source=""):
    m, sc = result["metrics"], result["scenarios"]
    has_benign = any(not s["malicious"] and s["id"] != "background" for s in sc)
    cols = {"All": m, **{k.title(): v["metrics"] for k, v in (splits or {}).items()}}
    metric_rows = [
        ("Alerts raised", lambda x: x["alerts"]),
        ("True-positive / false-positive alerts", lambda x: f"{x['true_positive_alerts']} / {x['false_positive_alerts']}"),
        ("**Precision** (alert level)", lambda x: _pct(x["precision"]) if has_benign or x["false_positive_alerts"] else "not measurable*"),
        ("**Recall** (scenario level)", lambda x: f"{_pct(x['recall'])} ({x['detected']}/{x['malicious_scenarios']})"),
        ("Recall on plain attacks", lambda x: _pct(x["recall_plain_attacks"])),
        ("Recall on evasive attacks", lambda x: _pct(x["recall_evasive_attacks"])),
        ("Recall on in-scope techniques", lambda x: f"{_pct(x['recall_in_scope'])} (of {x['in_scope_scenarios']})"),
        ("Recall, counting only rules with a matching technique", lambda x: _pct(x["recall_matching_technique"])),
        ("In-scope recall, matching technique only", lambda x: _pct(x["recall_in_scope_matching"])),
        ("F1", lambda x: x["f1"] if has_benign or x["false_positive_alerts"] else "n/a"),
        ("Benign scenarios that raised an alert", lambda x: f"{x['benign_flagged']}/{x['benign_scenarios']}"),
    ]
    out = [f"# {title}", "",
           f"Generated automatically by `python -m minisoc.evaluate` from {n_events} events{source}. "
           f"{m['malicious_scenarios']} malicious scenarios, {m['benign_scenarios']} benign.",
           "Nothing here is hand-edited: the misses are what the rules really missed.", "",
           "## Summary", "", _row("Metric", *cols), _row(*["---"] * (len(cols) + 1))]
    out += [_row(name, *(f(c) for c in cols.values())) for name, f in metric_rows]
    out += [""]
    if splits:
        out += ["**Tune / Test.** Every third scenario of each category is held out as *test*. Rules may only be "
                "changed while looking at *tune* results; the *test* column is the honest estimate.", ""]
    if not has_benign and not m["false_positive_alerts"]:
        out += ["\\* Every event in this dataset carries an attack label (including the lab machine's normal "
                "background noise inside each recording), so every alert counts as a true positive. Only recall "
                "is meaningful here.", ""]
    out += ["**Definitions.** A malicious scenario is *detected* if any alert's evidence carries its label. "
            "An alert is a *true positive* if its evidence carries a malicious label, otherwise a *false positive*. "
            "Recall is per scenario, precision per alert. *In scope* = the scenario's ATT&CK technique equals "
            "(or is a sub-technique of) a technique in our rule tags. *Matching technique* = a rule that fired is "
            "mapped to the attack's own technique, so detections 'by luck' (an unrelated rule firing on side "
            "activity in the recording) are not counted.", ""]

    def table(title, rows, cols, note=""):
        out.extend([f"## {title} ({len(rows)})", ""] + ([note, ""] if note else []))
        out.extend([_row(*cols), _row(*["---"] * len(cols))] + rows + [""] if rows else ["None.", ""])

    yn = lambda b: "yes" if b else "no"
    table("Missed attacks", [_row(s["id"], s["category"], s.get("split", ""), s["technique"], yn(s["in_scope"]),
                                  ", ".join(s["expected_rules"]) or "-", s["description"])
                             for s in sc if s["status"] == "missed"],
          ["Scenario", "Category", "Split", "ATT&CK", "In scope", "Rule that should catch it", "What happened"])
    table("False positives", [_row(s["id"], s.get("split", ""), ", ".join(s["fired_rules"]), s["description"])
                              for s in sc if s["status"] == "false_positive"],
          ["Scenario", "Split", "Rules that fired", "Benign activity"])
    table("Detected attacks", [_row(s["id"], s["category"], s.get("split", ""), s["technique"], ", ".join(s["fired_rules"]),
                                    yn(s["technique_match"]), s["expected_fired"], s["description"])
                               for s in sc if s["status"] == "detected"],
          ["Scenario", "Category", "Split", "ATT&CK", "Rules that fired", "Technique match", "Expected rules fired", "Attack"],
          "'Expected rules fired' = whether the rule(s) written for this attack fired (all / some / none / n/a).")
    rules = sorted(result["rules"].items(), key=lambda kv: (-kv[1]["fp"], -kv[1]["alerts"], kv[0]))
    table("Per-rule results", [_row(n, r["alerts"], r["tp"], r["fp"], _pct(r["precision"])) for n, r in rules],
          ["Rule", "Alerts", "TP", "FP", "Precision"])
    return "\n".join(out)


def run(data="data/sim", out="reports", labels=None, title=None):
    truth, label = load_truth(data, labels)
    engine = load_engine()
    covered = {t for r in engine.alerting_rules for t in r.mitre}
    n_events = 0

    def stream():  # events flow through one at a time; only alerts (with capped evidence) are kept
        nonlocal n_events
        for ev in iter_dir(data):
            n_events += 1
            yield label(ev)

    alerts = detect(stream(), engine, presorted=True)
    names = [r.name for r in engine.alerting_rules]
    result = evaluate(alerts, truth, names, covered)
    splits = None
    if any(t.get("split") in ("tune", "test") for t in truth):
        splits = {s: evaluate(alerts, subset(truth, s), names, covered) for s in ("tune", "test")}
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    src = f" in `{data}`"
    (out / "evaluation.md").write_text(render_markdown(result, n_events, splits,
                                                       title or "Mini SOC evaluation report", src))
    metrics = {"all": result["metrics"], **{k: v["metrics"] for k, v in (splits or {}).items()}}
    (out / "metrics.json").write_text(json.dumps(metrics, indent=2) + "\n")
    return result, alerts


# ---------------------------------------------------------------- many seeds

KEY_METRICS = ["precision", "recall", "recall_plain_attacks", "recall_evasive_attacks", "recall_matching_technique",
               "f1", "false_positive_alerts"]


def multi_seed(seeds, out="reports"):
    from .simulate import Sim
    per_split = {s: defaultdict(list) for s in ("all", "tune", "test")}
    status = defaultdict(list)
    truth = None
    for seed in seeds:
        with tempfile.TemporaryDirectory() as d:
            Sim(seed).run().write(d)  # through the real files and parsers, like a single run
            events, truth = load_dir(d), json.loads((Path(d) / "ground_truth.json").read_text())
        alerts = detect(events, load_engine())
        for split in per_split:
            res = evaluate(alerts, subset(truth, split))
            for k in KEY_METRICS:
                if res["metrics"][k] is not None:
                    per_split[split][k].append(res["metrics"][k])
            if split == "all":
                for s in res["scenarios"]:
                    status[s["id"]].append(s["status"])
    stats = {split: {k: {"mean": round(statistics.mean(v), 3), "std": round(statistics.pstdev(v), 3),
                         "min": min(v), "max": max(v)} for k, v in vals.items()}
             for split, vals in per_split.items()}

    fmt = lambda s, k: (f"{s[k]['mean']:.1f} ± {s[k]['std']:.1f}" if k == "false_positive_alerts"
                        else f"{s[k]['mean']:.0%} ± {s[k]['std']:.0%} ({s[k]['min']:.0%}–{s[k]['max']:.0%})")
    md = [f"# Mini SOC evaluation over {len(seeds)} random seeds", "",
          "Each seed re-generates every scenario with different attempt counts, timings, IPs, user names and "
          "order (scenarios may overlap). Mean ± standard deviation, with min–max in brackets.", "",
          _row("Metric", "All", "Tune", "Test"), _row("---", "---", "---", "---")]
    md += [_row(k, *(fmt(stats[s], k) for s in ("all", "tune", "test"))) for k in KEY_METRICS]
    md += ["", "## How often each scenario was caught", "",
           "Malicious: share of seeds where it was detected. Benign: share of seeds where it raised a false positive.", "",
           _row("Scenario", "Category", "Split", "Rate", "Description"), _row("---", "---", "---", "---", "---")]
    for t in truth:
        st = status[t["id"]]
        bad = "detected" if t["malicious"] else "false_positive"
        md.append(_row(t["id"], t["category"], t.get("split", ""), f"{st.count(bad) / len(st):.0%}", t["description"]))
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "multiseed.md").write_text("\n".join(md) + "\n")
    (out / "multiseed.json").write_text(json.dumps(stats, indent=2) + "\n")
    return stats, status


def main(argv=None):
    ap = argparse.ArgumentParser(description="Evaluate detections against ground truth.")
    ap.add_argument("--data", default="data/sim")
    ap.add_argument("--out", default="reports")
    ap.add_argument("--labels", help="CSV of labelled time windows (default: <data>/labels.csv if present)")
    ap.add_argument("--seeds", type=int, help="run the simulator with seeds 1..N and report mean ± std")
    args = ap.parse_args(argv)
    if args.seeds:
        stats, _ = multi_seed(range(1, args.seeds + 1), args.out)
        a = stats["test"]
        print(f"{args.seeds} seeds, test split: precision {a['precision']['mean']:.0%} ± {a['precision']['std']:.0%}, "
              f"recall {a['recall']['mean']:.0%} ± {a['recall']['std']:.0%} -> {args.out}/multiseed.md")
        return
    result, _ = run(args.data, args.out, args.labels)
    m = result["metrics"]
    print(f"precision {_pct(m['precision'])}  recall {_pct(m['recall'])}  in-scope recall {_pct(m['recall_in_scope'])} "
          f"technique-matched recall {_pct(m['recall_matching_technique'])} "
          f"(plain {_pct(m['recall_plain_attacks'])}, evasive {_pct(m['recall_evasive_attacks'])})  "
          f"missed {m['missed']}  false-positive alerts {m['false_positive_alerts']}  -> {args.out}/evaluation.md")


if __name__ == "__main__":
    main()
