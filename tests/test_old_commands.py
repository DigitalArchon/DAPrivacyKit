"""History's entries from before 0.1.0b15: the deletions made as administrator were recorded as commands that delete more
than the app did. They are shown, exported and kept with the commands of today."""

import json

import pytest

from daprivacyscanner import helper
from daprivacyscanner.report import export_all
from daprivacyscanner.undo import UndoLog

from conftest import make_host

# as the helper of 0.1.0b1 to 0.1.0b14 answered (helper.DID), word for word
DUMPS = "rm -f /var/lib/systemd/coredump/core.*"
REPORTS = "rm -f /var/crash/*.crash /var/crash/*.upload /var/crash/*.uploaded"
SYSLOG = ("rm -f /var/log/{syslog,messages,auth.log,kern.log,user.log,daemon.log,debug,secure,maillog,spooler,mail.log,mail.err,"
          "mail.warn,mail.info,cron,cron.log,syslog.log,messages.log,messages-kv.log,everything.log,kernel.log,crond.log,"
          "debug.log,errors.log,acpid.log,iptables.log,lpr.log,news.log,ppp.log,uucp.log}{,.[0-9]*,-[0-9]*,.old}")
JOURNAL = "rm -f /var/log/journal/*/*.journal /var/log/journal/*/*.journal~"
OPENSNITCH = "truncate -s 0 /var/log/opensnitchd.log; rm -f /var/log/opensnitchd.log{.[0-9]*,-[0-9]*,.old}"
OS_TEXT = "Empty /var/log/opensnitchd.log and delete its older copies: "


def step(text, *ran):
    return {"kind": "root-clear", "text": text, "ran": list(ran)}


def log_with(tmp_path, *records):
    log = UndoLog(tmp_path / "state")
    log.dir.mkdir()
    log.file.write_text(json.dumps({"version": 1, "forgotten": ["c9"], "entries": [
        {"id": f"e{i}", "check_id": "enc.coredumps_retained", "title": "t", "applied": 1, "state": "applied", "records": [r]}
        for i, r in enumerate(records)]}))
    return log


def planned(action):
    return helper.planned(action, {})


@pytest.mark.parametrize("record, now", [
    (step("Delete core dumps: 3 files deleted", DUMPS, REPORTS), planned("clear_crash_dumps")),
    (step("Delete core dumps: 1 files deleted", DUMPS), planned("clear_crash_dumps")[:1]),
    (step("Delete core dumps: 1 files deleted", REPORTS), planned("clear_crash_dumps")[1:]),
    (step("Delete the text logs: 9 files deleted", SYSLOG), planned("clear_syslog")),
    (step("Delete the journal files in /var/log/journal: 4 files deleted", JOURNAL), planned("clear_journal_files")),
    # OpenSnitch's one command stood for emptying the log and deleting its copies, whichever was done
    (step(OS_TEXT + "1 emptied, 2 files deleted", OPENSNITCH), planned("clear_opensnitch_log")),
    (step(OS_TEXT + "1 emptied, 0 files deleted", OPENSNITCH), planned("clear_opensnitch_log")[:1]),
    (step(OS_TEXT + "2 files deleted", OPENSNITCH), planned("clear_opensnitch_log")[1:]),
    (step("words that don't say", OPENSNITCH), planned("clear_opensnitch_log")),
    # beside a command of another kind, which stays as it is, in its place
    (step("x", "systemctl stop rsyslog.service", SYSLOG, "systemctl start rsyslog.service"),
     ["systemctl stop rsyslog.service", *planned("clear_syslog"), "systemctl start rsyslog.service"]),
])
def test_an_old_deletion_gets_the_command_of_today(tmp_path, record, now):
    log = log_with(tmp_path, record)
    assert now and not any(c.startswith(("rm ", "truncate ")) for c in now)
    # shown so at once, before the log is rewritten (it may be in use, or its folder read-only)
    [entry] = log.entries()
    assert UndoLog.summary(entry)["steps"][0]["commands"] == now and log.get("e0")["records"][0]["ran"] == now
    assert record["ran"][0] in json.loads(log.file.read_text())["entries"][0]["records"][0]["ran"]
    # and then kept so; nothing else of the entry, or of the file, changes
    assert log.bring_up_to_date() == 1
    kept = json.loads(log.file.read_text())
    assert kept["entries"][0] == {**entry, "records": [{**record, "ran": now}]} and kept["forgotten"] == ["c9"]
    before = log.file.stat().st_mtime_ns
    assert log.bring_up_to_date() == 0 and log.file.stat().st_mtime_ns == before


def test_what_isnt_an_old_deletion_stays_as_it_is(tmp_path):
    records = [step("x", *planned("clear_syslog")), step("x", "journalctl --vacuum-time=2weeks"), step("x", DUMPS + " "),
               {"kind": "root", "change_id": "c1", "text": "x", "ran": ["systemctl restart systemd-journald.service"]},
               {"kind": "root-clear", "text": "x"}, {"kind": "root-clear", "text": "x", "ran": None}]
    log = log_with(tmp_path, *records)
    before = log.file.read_bytes()
    assert log.bring_up_to_date() == 0 and log.file.read_bytes() == before
    assert [e["records"] for e in log.entries()] == [[r] for r in records]


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize("redact", [False, True])
def test_no_export_has_an_old_command(cat, tmp_path, fmt, redact):
    host = make_host(tmp_path / "host")
    log = log_with(tmp_path, step("a: 2 files deleted", DUMPS, REPORTS), step("b: 1 files deleted", SYSLOG),
                   step("c: 1 files deleted", JOURNAL), step(OS_TEXT + "1 emptied, 1 files deleted", OPENSNITCH))
    out = export_all(None, cat, log.entries(), {}, fmt, host, redact)
    assert "rm -f" not in out and "truncate -s 0 /var" not in out and out.count("-delete") >= 5


def test_the_page_finds_them_rewritten(cat, tmp_path):
    from fastapi.testclient import TestClient

    from daprivacyscanner.server import create_app
    host = make_host(tmp_path)
    folder = host.home / ".local/state/daprivacyscanner"
    folder.mkdir(parents=True)
    log_with(tmp_path, step("a: 1 files deleted", JOURNAL)).file.rename(folder / "undo.json")
    c = TestClient(create_app("t0ken", cat, make_host=lambda: host))
    assert c.get("/api/state", headers={"X-Token": "t0ken"}).status_code == 200
    assert JOURNAL not in (folder / "undo.json").read_text()
    [entry] = c.get("/api/undo", headers={"X-Token": "t0ken"}).json()["entries"]
    assert entry["steps"][0]["commands"] == planned("clear_journal_files")
