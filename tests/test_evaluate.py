import pytest

from minisoc.evaluate import evaluate, run
from minisoc.simulate import main as simulate

TRUTH = [
    {"id": "A1", "category": "attack", "malicious": True, "technique": "T1", "expected_rules": ["r1", "r2"], "description": ""},
    {"id": "E1", "category": "evasive", "malicious": True, "technique": "T2", "expected_rules": ["r1"], "description": ""},
    {"id": "B1", "category": "benign", "malicious": False, "technique": None, "expected_rules": [], "description": ""},
    {"id": "B2", "category": "benign", "malicious": False, "technique": None, "expected_rules": [], "description": ""},
]


def alert(rule, *labels):
    return {"rule_name": rule, "evidence": [{"label": f"SIM:{l}"} for l in labels]}


def test_metric_math_on_hand_made_case():
    alerts = [alert("r1", "A1"), alert("r1", "A1"), alert("r3", "B1"), alert("r3", "B1", "A1"), alert("r4")]
    res = evaluate(alerts, TRUTH, ["r1", "r2", "r3", "r4", "r5"])
    m = res["metrics"]
    # alerts 1, 2 and 4 carry a malicious label; 3 is benign-only; 5 has no label at all
    assert (m["alerts"], m["true_positive_alerts"], m["false_positive_alerts"]) == (5, 3, 2)
    assert m["precision"] == 0.6
    assert (m["detected"], m["missed"], m["recall"]) == (1, 1, 0.5)
    assert (m["recall_plain_attacks"], m["recall_evasive_attacks"]) == (1.0, 0.0)
    assert m["f1"] == round(2 * 0.6 * 0.5 / 1.1, 3)
    assert (m["benign_flagged"], m["benign_scenarios"]) == (1, 2)
    by = {s["id"]: s for s in res["scenarios"]}
    assert by["A1"]["expected_fired"] == "some" and by["A1"]["fired_rules"] == ["r1", "r3"]
    assert by["E1"]["status"] == "missed" and by["B2"]["status"] == "quiet"
    assert res["rules"]["r5"] == {"alerts": 0, "tp": 0, "fp": 0, "precision": None}
    assert res["rules"]["r3"]["tp"] == 1 and res["rules"]["r3"]["fp"] == 1


def test_no_alerts_gives_zero_recall_not_crash():
    m = evaluate([], TRUTH)["metrics"]
    assert m["recall"] == 0 and m["precision"] is None and m["f1"] == 0.0


@pytest.fixture(scope="module")
def full(tmp_path_factory):
    d = tmp_path_factory.mktemp("eval")
    simulate(["--out", str(d / "sim")])
    return run(d / "sim", d / "reports"), d


def test_every_plain_attack_is_caught_by_its_own_rule(full):
    (res, _), _ = full
    for s in res["scenarios"]:
        if s["category"] == "attack":
            assert s["expected_fired"] == "all", f"{s['id']} fired {s['fired_rules']}, expected {s['expected_rules']}"


def test_report_is_written_and_lists_misses(full):
    (res, _), d = full
    md = (d / "reports" / "evaluation.md").read_text()
    assert "## Missed attacks" in md and "Precision" in md
    for s in res["scenarios"]:
        if s["status"] == "missed":
            assert f"| {s['id']} |" in md
    assert (d / "reports" / "metrics.json").exists()


from minisoc.evaluate import apply_labels, in_scope, load_truth, multi_seed, subset


def ev(ts, host="labvm", **f):
    return {"timestamp": ts, "host": host, **f}


def test_labels_csv_time_windows(tmp_path):
    (tmp_path / "labels.csv").write_text(
        "start,end,host,scenario,malicious,technique,description\n"
        "2026-12-28T10:00:00Z,2026-12-28T10:05:00Z,labvm,ART-1,true,T1110.001,brute force\n"
        "2026-12-28T11:00:00+05:30,2026-12-28T11:30:00+05:30,,admin,false,,admin work\n")
    events = [ev("2026-12-28T10:02:00.000000+00:00"), ev("2026-12-28T10:02:00.000000+00:00", host="other"),
              ev("2026-12-28T05:40:00.000000+00:00", host="any"), ev("2026-12-28T12:00:00.000000+00:00"),
              ev("2026-12-28T10:03:00.000000+00:00", host="labvm.corp.local")]
    truth = apply_labels(events, tmp_path / "labels.csv")
    assert [e["label"] for e in events] == ["ART-1", "background", "admin", "background", "ART-1"]
    by = {t["id"]: t for t in truth}
    assert by["ART-1"]["malicious"] and not by["admin"]["malicious"] and "background" in by


def test_no_labels_means_all_benign(tmp_path):
    truth, label = load_truth(tmp_path)
    assert label(ev("2026-12-28T10:00:00.000000+00:00"))["label"] == "background" and truth[0]["malicious"] is False
    res = evaluate([alert("r1", "background")], truth)
    assert res["metrics"]["false_positive_alerts"] == 1


def test_split_subset_drops_other_alerts():
    truth = [dict(t, split=s) for t, s in zip(TRUTH, ["tune", "test", "tune", "test"])]
    alerts = [alert("r1", "A1"), alert("r1", "E1")]
    m = evaluate(alerts, subset(truth, "test"))["metrics"]
    assert (m["alerts"], m["detected"], m["malicious_scenarios"]) == (1, 1, 1)


def test_in_scope_matches_technique_and_subtechnique():
    covered = {"T1003.001", "T1110"}
    assert in_scope({"technique": "T1003.001"}, covered)
    assert in_scope({"technique": "T1110.003,T1558.003"}, covered)
    assert not in_scope({"technique": "T1003"}, covered)  # the broad parent is not covered by one sub-technique
    assert not in_scope({"technique": None}, covered)


def test_multi_seed_plain_attacks_always_caught(tmp_path):
    stats, status = multi_seed(range(1, 6), tmp_path)
    assert stats["all"]["recall_plain_attacks"]["min"] == 1.0
    assert (tmp_path / "multiseed.md").exists()
    assert all(len(v) == 5 for v in status.values())


def test_technique_match_ignores_lucky_detections():
    truth = [{"id": "X", "category": "attack", "malicious": True, "technique": "T1055.001", "expected_rules": [],
              "description": ""},
             {"id": "Y", "category": "attack", "malicious": True, "technique": "T1003", "expected_rules": [],
              "description": ""}]
    lucky = dict(alert("security_log_cleared", "X"), mitre=["T1070.001"])
    right = dict(alert("lsass_dump", "Y"), mitre=["T1003.001"])  # sub-technique of the attack's broad technique
    res = evaluate([lucky, right], truth)
    assert res["metrics"]["recall"] == 1.0 and res["metrics"]["recall_matching_technique"] == 0.5
