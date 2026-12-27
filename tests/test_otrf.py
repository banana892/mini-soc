import io
import json
import tarfile
import zipfile

from minisoc.otrf import convert_record, records_from_archive, techniques
from minisoc.parsers import parse_windows


def test_flat_otrf_record():
    rec = {"TimeCreated": "2020-10-18 07:50:05.910", "EventID": 4688, "Channel": "Security", "Hostname": "WORKSTATION5",
           "NewProcessName": "C:\\Windows\\System32\\rundll32.exe", "Message": "long text",
           "CommandLine": "rundll32.exe C:\\windows\\System32\\comsvcs.dll MiniDump 756 l.dmp full"}
    [ev] = parse_windows([json.dumps(convert_record(rec, "SDWIN-1"))])
    assert ev["label"] == "SDWIN-1" and ev["host"] == "WORKSTATION5"
    assert ev["timestamp"] == "2020-10-18T07:50:05.910000+00:00" and ev["logsource"]["category"] == "process_creation"
    assert "Message" not in json.dumps(convert_record(rec, "x"))


def test_old_winlogbeat_record():
    rec = {"@timestamp": "2019-05-18T20:20:32.811Z", "event_id": 1, "log_name": "Microsoft-Windows-Sysmon/Operational",
           "computer_name": "HR001.shire.com", "host": {"name": "WECserver"},
           "event_data": {"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd /c whoami"}}
    [ev] = parse_windows([json.dumps(convert_record(rec, "SDWIN-2"))])
    assert ev["EventID"] == 1 and ev["Image"].endswith("cmd.exe") and ev["host"] == "HR001.shire.com"


def test_unusable_record_is_skipped():
    assert convert_record({"foo": 1}, "x") is None


def test_archives_read_in_memory():
    line = b'{"EventID": 1, "Channel": "Security", "TimeCreated": "2020-01-01 00:00:00"}\nnot json\n'
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as z:
        z.writestr("a.json", line)
        z.writestr("__MACOSX/._a.json", b"junk")
    tbuf = io.BytesIO()
    with tarfile.open(fileobj=tbuf, mode="w:gz") as t:
        info = tarfile.TarInfo("../../evil.json")  # path tricks are harmless: nothing is written to disk
        info.size = len(line)
        t.addfile(info, io.BytesIO(line))
    assert len(list(records_from_archive(zbuf.getvalue(), "x.zip"))) == 1
    assert len(list(records_from_archive(tbuf.getvalue(), "x.tar.gz"))) == 1


def test_techniques_from_metadata():
    meta = {"attack_mappings": [{"technique": "T1003", "sub-technique": "001"}, {"technique": "T1112", "sub-technique": None}]}
    assert techniques(meta) == ["T1003.001", "T1112"]
