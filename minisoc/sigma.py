"""A small Sigma engine for single-event rules.

Supported subset of the Sigma spec:
  * logsource matching on product / service / category
  * field modifiers: contains, startswith, endswith, all, re, cidr, exists
  * wildcards * and ? in plain values (escape with \\* and \\?), case-insensitive
  * a list of values = OR (AND with |all); a list of maps = OR of maps; a list of strings = keywords
  * conditions: and / or / not / parentheses, "1 of sel_*", "all of them", "N of ..."
Rules are compiled once into Python closures, so matching an event is just function calls.
Correlation rules (type: correlation) are left for minisoc.correlation.
"""
import fnmatch
import ipaddress
import re
from pathlib import Path

import yaml

MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "cidr", "exists"}


class RuleError(ValueError):
    pass


def mitre_ids(tags):
    """ATT&CK technique ids from tags like attack.t1110.001 -> T1110.001."""
    return [t.split(".", 1)[1].upper() for t in tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]


def _wildcard_regex(value: str) -> str:
    out, i = [], 0
    while i < len(value):
        c = value[i]
        if c == "\\" and i + 1 < len(value) and value[i + 1] in "*?":
            out.append(re.escape(value[i + 1]))
            i += 2
            continue
        out.append(".*" if c == "*" else "." if c == "?" else re.escape(c))
        i += 1
    return "".join(out)


def _in_net(v, net):
    try:
        return ipaddress.ip_address(str(v)) in net
    except ValueError:
        return False


def _value_matcher(mods, value):
    """Return a function(event_value) -> bool for one rule value."""
    if "exists" in mods:
        return lambda v, want=bool(value): (v not in (None, "")) == want
    if value is None:
        return lambda v: v in (None, "")
    if "re" in mods:
        rx = re.compile(str(value))  # Sigma regexes are case-sensitive and unanchored
        return lambda v: v is not None and rx.search(str(v)) is not None
    if "cidr" in mods:
        net = ipaddress.ip_network(str(value), strict=False)
        return lambda v: v is not None and _in_net(v, net)
    pat = _wildcard_regex(str(value).lower() if isinstance(value, bool) else str(value))
    if "contains" in mods:
        pat = f".*{pat}.*"
    elif "startswith" in mods:
        pat = f"{pat}.*"
    elif "endswith" in mods:
        pat = f".*{pat}"
    rx = re.compile(pat, re.IGNORECASE | re.DOTALL)
    return lambda v: v is not None and rx.fullmatch(str(v)) is not None


def _field_matcher(key, values):
    field, *mods = key.split("|")
    unknown = set(mods) - MODIFIERS
    if unknown:
        raise RuleError(f"unsupported modifier(s) {sorted(unknown)} in '{key}'")
    vals = values if isinstance(values, list) else [values]
    matchers = [_value_matcher(mods, v) for v in vals]
    combine = all if "all" in mods else any

    def check(m, v):  # an event field may itself be a list (e.g. auditd record_types)
        return any(m(x) for x in v) if isinstance(v, list) else m(v)

    return lambda ev: combine(check(m, ev.get(field)) for m in matchers)


def _selection(defn):
    if isinstance(defn, dict):
        parts = [_field_matcher(k, v) for k, v in defn.items()]
        return lambda ev: all(p(ev) for p in parts)
    if isinstance(defn, list) and defn and all(isinstance(d, dict) for d in defn):
        subs = [_selection(d) for d in defn]
        return lambda ev: any(s(ev) for s in subs)
    if isinstance(defn, (list, str)):  # keywords: search the raw message
        ms = [_value_matcher(["contains"], k) for k in (defn if isinstance(defn, list) else [defn])]
        return lambda ev: any(m(ev.get("message")) for m in ms)
    raise RuleError(f"bad detection item: {defn!r}")


# ---------------------------------------------------------------- condition parser
# expr := term ("or" term)* ; term := factor ("and" factor)* ;
# factor := "not" factor | "(" expr ")" | (N|"all") "of" pattern | name

def _parse_condition(text, sels):
    tokens = re.findall(r"\(|\)|[^\s()]+", text)
    pos = 0

    def peek():
        return tokens[pos].lower() if pos < len(tokens) else None

    def take(expected=None):
        nonlocal pos
        tok = peek()
        if tok is None or (expected and tok != expected):
            raise RuleError(f"condition '{text}': expected {expected or 'more'} at token {pos}")
        pos += 1
        return tokens[pos - 1]

    def expr():
        parts = [term()]
        while peek() == "or":
            take()
            parts.append(term())
        return parts[0] if len(parts) == 1 else lambda ev: any(p(ev) for p in parts)

    def term():
        parts = [factor()]
        while peek() == "and":
            take()
            parts.append(factor())
        return parts[0] if len(parts) == 1 else lambda ev: all(p(ev) for p in parts)

    def factor():
        tok = peek()
        if tok == "not":
            take()
            inner = factor()
            return lambda ev: not inner(ev)
        if tok == "(":
            take()
            inner = expr()
            take(")")
            return inner
        if pos + 1 < len(tokens) and tokens[pos + 1].lower() == "of":
            quant = take().lower()
            take("of")
            pattern = take()
            names = list(sels) if pattern == "them" else fnmatch.filter(sels, pattern)
            if not names:
                raise RuleError(f"condition '{text}': '{pattern}' matches no selection")
            fs = [sels[n] for n in names]
            need = len(fs) if quant == "all" else int(quant)
            return lambda ev: sum(1 for f in fs if f(ev)) >= need
        name = take()
        if name not in sels:
            raise RuleError(f"condition '{text}': unknown selection '{name}'")
        return sels[name]

    result = expr()
    if pos != len(tokens):
        raise RuleError(f"condition '{text}': unexpected '{tokens[pos]}'")
    return result


# ---------------------------------------------------------------- rules

class Rule:
    def __init__(self, doc, path=None):
        try:
            self.doc = doc
            self.id = doc.get("id")
            self.name = doc.get("name")
            self.title = doc["title"]
            self.level = doc.get("level", "medium")
            self.tags = doc.get("tags", [])
            self.logsource = {k: str(v).lower() for k, v in doc.get("logsource", {}).items()
                              if k in ("product", "service", "category")}
            det = dict(doc["detection"])
            cond = det.pop("condition")
            det.pop("timeframe", None)
            sels = {k: _selection(v) for k, v in det.items()}
            conds = [_parse_condition(c, sels) for c in (cond if isinstance(cond, list) else [cond])]
            self._cond = conds[0] if len(conds) == 1 else (lambda ev: any(c(ev) for c in conds))
        except (KeyError, RuleError, re.error, ValueError) as e:
            raise RuleError(f"{path or doc.get('title', '?')}: {e}") from e

    @property
    def mitre(self):
        return mitre_ids(self.tags)

    def matches(self, event) -> bool:
        ls = event.get("logsource", {})
        return all(str(ls.get(k, "")).lower() == v for k, v in self.logsource.items()) and self._cond(event)

    def __repr__(self):
        return f"Rule({self.title!r})"


def load_documents(path):
    """All YAML documents under a file or directory, as (doc, file) pairs."""
    p = Path(path)
    files = sorted(p.rglob("*.yml")) + sorted(p.rglob("*.yaml")) if p.is_dir() else [p]
    for f in files:
        for doc in yaml.safe_load_all(f.read_text()):
            if doc:
                yield doc, f


def load_rules(path):
    """Single-event Sigma rules under path (correlation documents are skipped here)."""
    return [Rule(doc, f) for doc, f in load_documents(path) if "correlation" not in doc]
