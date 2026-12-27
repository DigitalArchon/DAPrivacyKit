"""The review of 0.1.0b13 (2026-12-27): each finding as it was reproduced, then what the correction holds to."""

from __future__ import annotations

import sqlite3

import pytest

from daprivacyscanner.checks import load_all
from daprivacyscanner.fix import apply_plan
from daprivacyscanner.model import Status
from daprivacyscanner.undo import UndoLog

from conftest import detect, ev, make_host, make_scan
from test_fixes import redetect, run_fix, zathura_db, zathura_rows

ZDB = ".local/share/zathura/bookmarks.sqlite"


def planned(cat, host, check_id, **scan_kw):
    """The plan as the app keeps it between showing and applying it, and the log it is applied with."""
    check = load_all()[check_id](cat[check_id])
    scan = make_scan(host, **scan_kw)
    return check.plan_fix(scan, check.detect(scan)), UndoLog(host.home / ".local/state/daprivacyscanner")


# ------------------------------------------------------------------ 1: Zathura's history and the user's bookmarks

def add_bookmark(path, wal=False):
    """What Zathura does as the user marks a page; `wal`: left in the write-ahead log, as a running program leaves it
    (the connection is returned, open)."""
    db = sqlite3.connect(path)
    if wal:
        db.execute("PRAGMA journal_mode = WAL")
        db.execute("PRAGMA wal_autocheckpoint = 0")
    db.execute(f"INSERT INTO {'quickmarks' if wal else 'bookmarks'} VALUES ('/home/alice/Documents/secret.pdf', 'q')")
    db.commit()
    if wal:
        return db
    db.close()


@pytest.mark.parametrize("wal", [False, True])
def test_a_bookmark_made_after_the_plan_was_shown_is_kept(cat, tmp_path, wal):
    host = make_host(tmp_path)
    zathura_db(host.home / ZDB)
    plan, log = planned(cat, host, "app.pdf_readers")
    con = add_bookmark(host.home / ZDB, wal)
    res = apply_plan(plan, host, log, confirmed_irreversible=True)
    # nothing is done on a database that has changed since it was shown; opened again, the fix keeps the mark
    assert not res.ok and not res.blocked and "has changed since this was shown" in res.error and not log.entries()
    assert sum(zathura_rows(host.home / ZDB).values()) == 4
    plan, res, _ = run_fix(cat, host, "app.pdf_readers")
    rows = zathura_rows(host.home / ZDB)
    assert res.ok and rows["fileinfo"] == rows["jumplist"] == rows["history"] == 0
    assert rows["bookmarks"] + rows["quickmarks"] == 1
    if con:
        con.close()


def test_a_bookmark_made_as_the_fix_is_applied_is_kept(cat, tmp_path):
    """After the last look, before the deletion: only the history tables are named, so no moment can lose a mark."""
    host = make_host(tmp_path)
    zathura_db(host.home / ZDB)
    plan, log = planned(cat, host, "app.pdf_readers")
    step, = plan.actions
    step.outdated = lambda host: add_bookmark(host.home / ZDB) or ""
    assert apply_plan(plan, host, log, confirmed_irreversible=True).ok
    assert zathura_rows(host.home / ZDB) == {"fileinfo": 0, "jumplist": 0, "history": 0, "bookmarks": 1, "quickmarks": 0}


def test_a_zathura_database_that_cant_be_read_is_unknown_and_left(cat, tmp_path):
    host = make_host(tmp_path)
    zathura_db(host.home / ZDB, marks=1)
    before = (host.home / ZDB).read_bytes()
    (host.home / ZDB).chmod(0)
    o = detect(cat, "app.pdf_readers", make_scan(host))
    assert o.status is Status.UNKNOWN and o.partial and "~/" + ZDB in str(o.evidence)
    # the older plain history beside it is readable: what it lists is found, and is all that goes
    (host.home / ".local/share/zathura/history").write_text("[test.pdf]\npage=1\n")
    o = detect(cat, "app.pdf_readers", make_scan(host))
    assert o.status is Status.FAIL and o.partial and ev(o)["Documents Zathura remembers"] == 1
    plan, res, _ = run_fix(cat, host, "app.pdf_readers")
    assert res.ok and not (host.home / ".local/share/zathura/history").exists()
    assert any("left alone" in e for e in plan.side_effects)
    (host.home / ZDB).chmod(0o600)
    assert (host.home / ZDB).read_bytes() == before


def test_a_zathura_database_of_another_form_is_left(cat, tmp_path):
    host = make_host(tmp_path)
    (host.home / ZDB).parent.mkdir(parents=True)
    db = sqlite3.connect(host.home / ZDB)
    db.execute("CREATE TABLE documents (uri TEXT)")
    db.commit()
    db.close()
    o = detect(cat, "app.pdf_readers", make_scan(host))
    assert o.status is Status.UNKNOWN and "fileinfo" in o.notes[-1].text


def test_a_zathura_database_in_use_is_left_as_it_was(cat, tmp_path, monkeypatch):
    from daprivacyscanner.fix import ClearRows
    monkeypatch.setattr(ClearRows, "BUSY_SECONDS", 0.05)
    host = make_host(tmp_path)
    zathura_db(host.home / ZDB)
    plan, log = planned(cat, host, "app.pdf_readers")
    con = sqlite3.connect(host.home / ZDB, isolation_level=None)
    con.execute("BEGIN IMMEDIATE")
    res = apply_plan(plan, host, log, confirmed_irreversible=True)
    con.execute("ROLLBACK")
    con.close()
    assert not res.ok and "is as it was" in res.error and zathura_rows(host.home / ZDB)["fileinfo"] == 1
    assert redetect(cat, host, "app.pdf_readers").status is Status.FAIL


def test_a_zathura_database_reached_through_a_link_is_left(cat, tmp_path):
    host = make_host(tmp_path)
    zathura_db(host.home / "Sync/bookmarks.sqlite")
    (host.home / ZDB).parent.mkdir(parents=True)
    (host.home / ZDB).symlink_to(host.home / "Sync/bookmarks.sqlite")
    plan, _ = planned(cat, host, "app.pdf_readers")
    assert not plan.actions and any("through a link" in e for e in plan.side_effects)


# ------------------------------------------------------------------ 2: a saved network's name in a redacted export

def wifi_report(cat, tmp_path, name, listed=""):
    """net.mac_permanent's result for a network called `name`, and the machine as it is when the report is exported:
    nmcli then lists `listed` (None: NetworkManager doesn't answer)."""
    from daprivacyscanner.host import CommandResult
    from daprivacyscanner.runner import Runner
    from fakes import FakeNmcli, fail
    host = make_host(tmp_path)
    nm = FakeNmcli({"u1": {"type": "802-11-wireless", "connection.id": name,
                           "802-11-wireless.cloned-mac-address": "permanent"}})
    host.runner.handlers["nmcli"] = nm
    report = Runner(cat, host).scan(only=["net.mac_permanent"]).to_dict()
    names = ["nmcli", "-g", "NAME", "connection", "show"]
    host.runner.handlers["nmcli"] = lambda argv: nm(argv) if list(argv) != names else \
        fail("NetworkManager is not running") if listed is None else CommandResult(argv, 0, listed)
    return host, report


@pytest.mark.parametrize("name, listed", [("Orchid Partners", ""), ("Orchid Partners", "Renamed\n"),
                                          ("Orchid Partners", None), ("Orchid (guest)", ""), ("Qz", "Qz\n"), ("Qz", None)])
def test_a_saved_networks_name_is_redacted_whatever_nmcli_lists_now(cat, tmp_path, name, listed):
    from daprivacyscanner.report import export, export_all
    host, report = wifi_report(cat, tmp_path, name, listed)
    report["results"]["net.mac_permanent"]["notes"].append(
        {"kind": "info", "title": "", "text": "Orchid Partners came up again."})
    for fmt in ("text", "json"):
        for out in (export(report, cat, fmt, host, True), export_all(report, cat, [], {}, fmt, host, True)):
            assert "Qz" not in out and (name != "Orchid Partners" or "Orchid" not in out) and "guest" not in out
            assert "permanent: 1" in out                            # what it is set to stays: that is the finding
        assert name in export(report, cat, fmt, host, False)


# ------------------------------------------------------------------ 3: addresses in a sentence

@pytest.mark.parametrize("text, redacted", [
    ("Only used at 203.0.113.9.", "Only used at [ipv4]."),
    ("203.0.113.9...", "[ipv4]..."),
    ("from...203.0.113.9, or (203.0.113.9)?", "from...[ipv4], or ([ipv4])?"),
    ("203.0.113.9:8443 and 203.0.113.0/24.", "[ipv4]:8443 and [ipv4]/24."),
    ("at 2001:db8::1. Then 2001:db8::2: refused", "at [ipv6]. Then [ipv6]: refused"),
    ("DNS:2001:db8::1, interface:2001:db8::2", "DNS:[ipv6], interface:[ipv6]"),
    ("2001:db8:1:2:3:4:5:6: refused", "[ipv6]: refused"),
    ("[2001:db8::1]:22 and fe80::1%wlan0", "[[ipv6]]:22 and [ipv6]%wlan0"),
    ("mapped ::ffff:203.0.113.9.", "mapped [ipv6]."),
    ("::ffff:127.0.0.1 is this computer", "::ffff:127.0.0.1 is this computer"),
    # what isn't an address, or says nothing of the machine, stays
    ("version 1.2.3.4.5, 1.2.3 and 155.0.7390.54.", "version 1.2.3.4.5, 1.2.3 and 155.0.7390.54."),
    ("at 14:26:05. On 127.0.0.1. or 0.0.0.0:631, [::]:22, ::1.", "at 14:26:05. On 127.0.0.1. or 0.0.0.0:631, [::]:22, ::1."),
    ("std::add and foo::bad", "std::add and foo::bad")])
def test_addresses_in_a_sentence(text, redacted):
    from daprivacyscanner.report import replace_addresses
    assert replace_addresses(text, "[ipv4]", "[ipv6]") == redacted


def test_an_address_ending_an_accepted_findings_note_is_redacted(cat, tmp_path):
    from daprivacyscanner.report import export, export_all
    host = make_host(tmp_path)
    report = {"started": 1, "context": {"values": {}, "desktop": {"label": "GNOME"}},
              "results": {"auth.screen_lock": {"status": "fail", "effective_severity": 7, "kind": "finding",
                                               "is_finding": True, "summary": "", "evidence": [], "notes": []}}}
    accepted = {"auth.screen_lock": {"note": "Only used at 203.0.113.9.", "when": 1, "severity": 7}}
    for fmt in ("text", "json"):
        for out in (export(report, cat, fmt, host, True, accepted), export_all(report, cat, [], accepted, fmt, host, True)):
            assert "203.0.113.9" not in out and "Only used at [ipv4]." in out
