"""Detection engine: single-event Sigma rules plus Sigma correlation rules.

Correlation types (Sigma correlation spec):
  event_count       N matching events in a time window, per group      -> brute force
  value_count       N distinct values of a field in a window, per group -> password spraying
  temporal          all listed rules matched within the window (any order)
  temporal_ordered  all listed rules matched within the window, in order -> success after brute force
A correlation may reference other correlations (e.g. "success after brute force" uses "brute force").

Alert behaviour: single-event rules referenced by a correlation are "base rules" and stay silent
unless a referencing correlation says `generate: true`. Correlation rules always alert.
"""
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

from .sigma import Rule, RuleError, load_documents, mitre_ids

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
MAX_EVIDENCE = 50
UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_timespan(text) -> timedelta:
    m = re.fullmatch(r"(\d+)([smhd])", str(text))
    if not m:
        raise RuleError(f"bad timespan '{text}' (use e.g. 30s, 5m, 1h)")
    return timedelta(seconds=int(m[1]) * UNITS[m[2]])


def _time(ev):
    return datetime.fromisoformat(ev["timestamp"])


def _field(ev, name):
    return ev.get("group", {}).get(name) if ev.get("alert") else ev.get(name)


def make_alert(rule, kind, evidence, group=None, count=None):
    flat = []
    for e in evidence:  # a nested correlation alert contributes its own evidence events
        flat.extend(e["evidence"]) if e.get("alert") else flat.append(e)
    return {"alert": True, "rule_id": rule.id, "rule_name": rule.name, "title": rule.title,
            "level": rule.level, "mitre": rule.mitre, "tags": rule.tags, "type": kind,
            "timestamp": evidence[-1]["timestamp"], "host": flat[-1].get("host"),
            "group": group or {}, "count": count or len(flat), "evidence": flat[-MAX_EVIDENCE:]}


class Correlation:
    COUNT_TYPES = ("event_count", "value_count")
    TEMPORAL_TYPES = ("temporal", "temporal_ordered")

    def __init__(self, doc, path=None):
        try:
            c = doc["correlation"]
            self.doc, self.id, self.name, self.title = doc, doc.get("id"), doc.get("name"), doc["title"]
            self.level, self.tags = doc.get("level", "medium"), doc.get("tags", [])
            self.type = c["type"]
            self.rules = list(c["rules"])
            self.group_by = list(c.get("group-by", []))
            self.timespan = parse_timespan(c["timespan"])
            self.generate = bool(c.get("generate", False))
            if self.type in self.COUNT_TYPES:
                cond = c["condition"]
                ops = {k: cond[k] for k in ("gte", "gt") if k in cond}
                if len(ops) != 1:
                    raise RuleError("condition needs exactly one of gte / gt")  # lt/lte need window-close logic
                self.threshold = ops.get("gte", ops.get("gt", 0) + 1)
                self.field = cond["field"] if self.type == "value_count" else None
            elif self.type not in self.TEMPORAL_TYPES:
                raise RuleError(f"unknown correlation type '{self.type}'")
        except (KeyError, TypeError, RuleError) as e:
            raise RuleError(f"{path or doc.get('title', '?')}: {e}") from e
        self.state = {}

    @property
    def mitre(self):
        return mitre_ids(self.tags)

    def prune(self, now):
        """Forget groups whose newest hit is older than the window: they can never fire again."""
        cutoff = now - self.timespan
        for key in list(self.state):
            st = self.state[key]
            times = [_time(e) for e in st] if isinstance(st, deque) else [t for t, _ in st.values()]
            if not times or max(times) < cutoff:
                del self.state[key]

    def feed(self, ref, ev):
        """Add one hit of referenced rule `ref`; return an alert if the correlation fires."""
        key = tuple(_field(ev, f) for f in self.group_by)
        if any(k in (None, "") for k in key):
            return None  # e.g. a local console login has no src_ip to group on
        t, group = _time(ev), dict(zip(self.group_by, key))

        if self.type in self.COUNT_TYPES:
            window = self.state.setdefault(key, deque())
            window.append(ev)
            while t - _time(window[0]) > self.timespan:
                window.popleft()
            n = len(window) if self.type == "event_count" else \
                len({_field(e, self.field) for e in window} - {None, ""})
            if n >= self.threshold:
                del self.state[key]  # one alert per burst; a new burst starts a new count
                return make_alert(self, self.type, list(window), group, n)
            return None

        idx = self.rules.index(ref)
        steps = self.state.setdefault(key, {})  # step index -> (start time, evidence so far)
        if self.type == "temporal_ordered":
            if idx == 0:
                steps[0] = (t, [ev])
            elif idx - 1 in steps and t - steps[idx - 1][0] <= self.timespan:
                start, evidence = steps[idx - 1]
                steps[idx] = (start, evidence + [ev])
            else:
                return None
            if idx == len(self.rules) - 1:
                del self.state[key]
                return make_alert(self, self.type, steps[idx][1], group)
            return None

        steps[idx] = (t, [ev])  # temporal (any order): keep the latest hit of each rule
        for i in [i for i, (ti, _) in steps.items() if t - ti > self.timespan]:
            del steps[i]
        if len(steps) == len(self.rules):
            del self.state[key]
            evidence = [e for _, (_, evs) in sorted(steps.items(), key=lambda s: s[1][0]) for e in evs]
            return make_alert(self, self.type, evidence, group)
        return None


class Engine:
    def __init__(self, rules, correlations=()):
        self.rules, self.correlations = list(rules), list(correlations)
        by_ref = {}
        for r in self.rules + self.correlations:
            for k in (r.name, r.id):
                if k:
                    by_ref[k] = r
        self.subscribers = defaultdict(list)  # rule -> [(correlation, the name it is referenced by)]
        for c in self.correlations:
            for ref in c.rules:
                if ref not in by_ref:
                    raise RuleError(f"correlation '{c.title}' references unknown rule '{ref}'")
                self.subscribers[by_ref[ref]].append((c, ref))
        self.silent = {r for r in self.rules if r in self.subscribers
                       and not any(c.generate for c, _ in self.subscribers[r])}

    def process(self, event):
        """Feed one event (in time order); return the alerts it triggers."""
        alerts = []
        for r in self.rules:
            if r.matches(event):
                if r not in self.silent:
                    alerts.append(make_alert(r, "single", [event]))
                self._propagate(r, event, alerts)
        return alerts

    def _propagate(self, rule, hit, alerts):
        for corr, ref in self.subscribers.get(rule, []):
            alert = corr.feed(ref, hit)
            if alert:
                alerts.append(alert)
                self._propagate(corr, alert, alerts)

    def prune(self, timestamp):
        now = datetime.fromisoformat(timestamp)
        for c in self.correlations:
            c.prune(now)

    @property
    def alerting_rules(self):
        return [r for r in self.rules if r not in self.silent] + self.correlations


def load_engine(path=RULES_DIR):
    rules, corrs = [], []
    for doc, f in load_documents(path):
        (corrs.append(Correlation(doc, f)) if "correlation" in doc else rules.append(Rule(doc, f)))
    return Engine(rules, corrs)


def detect(events, engine, presorted=False):
    """Batch mode: sort by time (ISO-8601 UTC strings sort correctly) and run every event.
    presorted=True streams an iterator that is already in time order (see parsers.iter_dir)."""
    alerts = []
    for ev in (events if presorted else sorted(events, key=lambda e: e["timestamp"])):
        alerts.extend(engine.process(ev))
    return alerts
