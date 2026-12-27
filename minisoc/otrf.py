"""Import OTRF Security-Datasets (https://github.com/OTRF/Security-Datasets) Windows recordings.

Each "atomic" dataset is a recording of ONE attack technique (plus whatever else the lab machine did
at the time). We convert every recording into the flat Windows JSON format the parser reads and label
all its events with the dataset id. Metadata gives the ATT&CK technique.

Because every event in a recording gets the attack label, this data measures RECALL only;
alert precision is meaningless here (background noise inside a recording is labelled malicious too).

Usage: python -m minisoc.otrf [--out data/external/otrf] [--limit N]
Downloads ~60 MB once (cached in <out>/raw/). Zip files are read in memory, never extracted to disk.
"""
import argparse
import io
import json
import tarfile
import urllib.request
import zipfile
from pathlib import Path

import yaml

API = "https://api.github.com/repos/OTRF/Security-Datasets/contents/datasets/atomic/_metadata"
TIME_KEYS = ("TimeCreated", "@timestamp", "EventTime", "UtcTime")


def _get(url, cache: Path):
    if not cache.exists():
        req = urllib.request.Request(url, headers={"User-Agent": "minisoc-dataset-importer"})
        with urllib.request.urlopen(req, timeout=60) as r:
            cache.write_bytes(r.read())
    return cache.read_bytes()


def techniques(meta):
    out = []
    for m in meta.get("attack_mappings") or []:
        t, sub = m.get("technique"), m.get("sub-technique")
        if t:
            out.append(f"{t}.{int(sub):03d}" if sub not in (None, "") else str(t))
    return out


def convert_record(rec, label):
    """One OTRF JSON record -> the flat format parse_windows reads, or None if unusable."""
    if isinstance(rec.get("event_data"), dict) or "event_id" in rec:  # older Winlogbeat 6 layout
        rec = {**(rec.get("event_data") or {}), "EventID": rec.get("event_id"), "Channel": rec.get("log_name"),
               "TimeCreated": rec.get("@timestamp"), "Computer": rec.get("computer_name")}
    if rec.get("EventID") is None or not rec.get("Channel"):
        return None
    ts = next((rec[k] for k in TIME_KEYS if rec.get(k)), None)
    if not ts:
        return None
    out = {k: v for k, v in rec.items() if k not in ("Message", "label")}  # Message is long, rules don't use it
    out.update(TimeCreated=str(ts).replace(" ", "T"), Computer=rec.get("Hostname") or rec.get("Computer"),
               label=label)
    return out


def _json_members(data: bytes, name: str):
    """(member name, bytes) for each .json file inside a .zip or .tar.gz, read in memory only."""
    if name.endswith((".tar.gz", ".tgz")):
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
            for m in t.getmembers():
                if m.isfile() and m.name.endswith(".json"):
                    yield m.name, t.extractfile(m).read()
    else:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for n in z.namelist():
                if n.endswith(".json"):
                    yield n, z.read(n)


def records_from_archive(data: bytes, name: str):
    for member, content in _json_members(data, name):
        if "__MACOSX" in member:
            continue
        for line in content.decode("utf-8", "replace").splitlines():
            line = line.strip()
            if line:
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue


def run(out="data/external/otrf", limit=None):
    out = Path(out)
    raw = out / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    listing = json.loads(_get(API, raw / "_listing.json"))
    truth, lines, skipped = [], [], 0
    metas = [m for m in sorted(listing, key=lambda m: m["name"]) if m["name"].startswith("SDWIN")]
    for m in metas[:limit]:
        meta = yaml.safe_load(_get(m["download_url"], raw / m["name"]))
        hosts = [f["link"] for f in meta.get("files") or [] if f.get("type") == "Host"]
        if not hosts:
            continue
        n = 0
        for link in hosts:
            try:
                data = _get(link, raw / f"{meta['id']}__{Path(link).name}")
                for rec in records_from_archive(data, link):
                    conv = convert_record(rec, meta["id"])
                    if conv is None:
                        skipped += 1
                        continue
                    lines.append(json.dumps(conv))
                    n += 1
            except (zipfile.BadZipFile, tarfile.TarError, OSError) as e:
                print(f"  skip {meta['id']} {Path(link).name}: {e}")
        if n:
            truth.append({"id": meta["id"], "category": "attack", "malicious": True, "split": "external",
                          "technique": ",".join(techniques(meta)), "expected_rules": [],
                          "description": meta.get("title", ""), "events": n})
    (out / "windows.jsonl").write_text("".join(l + "\n" for l in lines))
    (out / "ground_truth.json").write_text(json.dumps(truth, indent=2) + "\n")
    print(f"{len(truth)} OTRF recordings, {len(lines)} events ({skipped} records without time/EventID skipped) -> {out}/")
    return truth


def main(argv=None):
    ap = argparse.ArgumentParser(description="Download and convert OTRF Security-Datasets Windows recordings.")
    ap.add_argument("--out", default="data/external/otrf")
    ap.add_argument("--limit", type=int, help="only the first N datasets (for a quick try)")
    args = ap.parse_args(argv)
    run(args.out, args.limit)


if __name__ == "__main__":
    main()
