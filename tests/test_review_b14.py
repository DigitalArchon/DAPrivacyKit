"""The review of 2026-12-27 of the fixes before it: each finding as it was reproduced, then what the correction holds to."""

from __future__ import annotations

import inspect
import json
import sqlite3

import pytest

from daprivacyscanner import history
from daprivacyscanner.checks import load_all
from daprivacyscanner.fix import apply_plan
from daprivacyscanner.history import LastReport, forget_scans
from daprivacyscanner.model import Status
from daprivacyscanner.paths import PathResolver
from daprivacyscanner.report import export, export_all
from daprivacyscanner.runner import Runner

from conftest import detect, ev, make_host, make_scan, sample, skip_if_root
from fakes import FakeNmcli
from test_fixes import run_fix, zathura_db, zathura_rows
from test_review_b13 import CHROME_POLICIES, OPEN_NET, ZDB, planned, state_folder


def last_report(host):
    return LastReport(PathResolver(host.home, host.environ))


def networks(host, *names, **more):
    nm = FakeNmcli({f"u{i}": {**OPEN_NET, "connection.id": n, **more} for i, n in enumerate(names)})
    host.runner.handlers["nmcli"] = nm
    return nm


def redacted(cat, host, report, entries=()):
    """The four redacted files the app gives: the report's and everything's, as text and as JSON."""
    return [f(*a) for fmt in ("text", "json") for f, *a in (
        (export, report, cat, fmt, host, True), (export_all, report, cat, list(entries), {}, fmt, host, True))]


# ------------------------------------------------------------------ 1: a hidden network's name an older version saved

# as 0.1.0b13 wrote them (its own files, the network's fix applied, then the setting turned back on)
B13_TITLE = "Orchid Partners: stop probing for it"
B13_ENTRY = {"id": "e1", "check_id": "net.hidden_ssid", "title": B13_TITLE, "applied": 1, "state": "applied",
             "records": [{"kind": "nmcli", "uuid": "u0", "prop": "802-11-wireless.hidden", "before": "yes", "after": "no",
                          "text": "Saved connection: 802-11-wireless.hidden yes → no"}],
             "via": {"guide": "Stop probing for hidden networks", "step": 1, "option": B13_TITLE},
             "outcome": {"status": "pass", "severity": 0, "at": 2}, "undone_since": 3}
B13_REPORT = {"started": 3, "context": {"values": {}, "desktop": {"label": "GNOME"}}, "results": {}, "modifiers": {}, "undone": [{
    "entry_id": "e1", "check_id": "net.hidden_ssid", "title": B13_TITLE, "applied": 1, "undone_since": 3, "severity": 3,
    "changed_back": ["Orchid Partners: 802-11-wireless.hidden is yes again (the fix set no)"]}]}
# and what 0.1.0b14, as it was first built, made of the report: it cleaned one of the two places
B14_REPORT = {**B13_REPORT, "undone": [{**B13_REPORT["undone"][0], "changed_back": [
    "Saved connection: 802-11-wireless.hidden is yes again (the fix set no)"]}]}


def served(cat, tmp_path, report):
    """The app opened on an older version's files, the network gone since: its client, and the state folder."""
    from fastapi.testclient import TestClient
    from daprivacyscanner.server import create_app
    from test_server import LSBLK, TOKEN
    host = make_host(tmp_path, commands={LSBLK: sample("lsblk/debian-12-partial.json")})
    host.runner.handlers["nmcli"] = FakeNmcli({})
    folder = host.home / ".local/state/daprivacyscanner"
    folder.mkdir(parents=True, exist_ok=True)
    if not (folder / "undo.json").exists():
        (folder / "undo.json").write_text(json.dumps({"version": 1, "entries": [B13_ENTRY]}))
        (folder / "last-report.json").write_text(json.dumps(report))
    return host, folder, TestClient(create_app(TOKEN, cat, make_host=lambda: host), headers={"X-Token": TOKEN})


@pytest.mark.parametrize("report", [B13_REPORT, B14_REPORT])
def test_a_hidden_networks_name_an_older_version_saved_is_in_no_file_and_no_export(cat, tmp_path, report):
    for _ in (1, 2):                                # the second start reads what the first wrote
        host, folder, c = served(cat, tmp_path, report)
        [u] = c.get("/api/state").json()["report"]["undone"]
        assert u["title"] == "Stop probing for a hidden network" and u["changed_back"] == [
            "Saved connection: 802-11-wireless.hidden is yes again (the fix set no)"]
        assert "Orchid" not in state_folder(host) and len(list(folder.glob("*.json"))) == 2
        for what in ("report", "export"):
            for fmt in ("text", "json"):
                r = c.get(f"/api/{what}?format={fmt}&redact=1")
                assert r.status_code == 200 and "Orchid" not in r.text and "Stop probing for a hidden network" in r.text


@skip_if_root
def test_files_that_cant_be_rewritten_are_still_never_exported_with_the_name(cat, tmp_path):
    host, folder, _ = served(cat, tmp_path, B13_REPORT)
    folder.chmod(0o500)
    try:
        host, folder, c = served(cat, tmp_path, B13_REPORT)
        assert c.get("/api/state").status_code == 200           # the app opens all the same
        assert "Orchid" in state_folder(host)
        for what in ("report", "export"):
            for fmt in ("text", "json"):
                r = c.get(f"/api/{what}?format={fmt}&redact=1")
                assert r.status_code == 200 and "Orchid" not in r.text
    finally:
        folder.chmod(0o700)


@skip_if_root
def test_the_app_opens_though_its_history_cant_be_rewritten(cat, tmp_path):
    """Only History holds a name, in a folder that can't be written: cleaning it failed the start."""
    host, folder, c = served(cat, tmp_path, {**B13_REPORT, "undone": []})
    folder.chmod(0o500)
    try:
        assert c.get("/api/state").status_code == 200
        for fmt in ("text", "json"):
            r = c.get(f"/api/export?format={fmt}&redact=1")
            assert r.status_code == 200 and "Orchid" not in r.text and "Stop probing for a hidden network" in r.text
    finally:
        folder.chmod(0o700)


# ------------------------------------------------------------------ 2: a network named by a fix that was undone

def undone_report(cat, host, nm):
    """Open networks fixed, set back, and scanned again, as the app has the report before it is saved."""
    _, res, log = run_fix(cat, host, "net.open_autoconnect")
    assert res.ok
    log.set_outcome(res.entry_id, {"status": "pass", "effective_severity": 0})
    for c in nm.connections.values():
        c["connection.autoconnect"] = "yes"
    report = Runner(cat, host).scan(only=["net.open_autoconnect"]).to_dict()
    report["undone"] = log.undone(report["results"], {}, host)
    assert len(report["undone"][0]["changed_back"]) == len(nm.connections)
    return report, log


def test_a_short_name_is_not_in_a_redacted_export(cat, tmp_path):
    host = make_host(tmp_path)
    report, log = undone_report(cat, host, networks(host, "Qz"))
    for out in redacted(cat, host, report, log.entries()):
        assert "Qz" not in out and "Saved connection: connection.autoconnect is yes again (the fix set no)" in out
    # the page, and an export for the user's own use, name it
    assert report["undone"][0]["changed_back"] == ["Qz: connection.autoconnect is yes again (the fix set no)"]
    assert "changed back: Qz: connection.autoconnect" in export(report, cat, "text", host, False)


def test_a_network_past_the_listed_ones_and_forgotten_since_is_not_in_a_redacted_export(cat, tmp_path):
    host = make_host(tmp_path)
    nm = networks(host, *(f"Cafe {i}" for i in range(20)), "Orchid Partners")
    report, log = undone_report(cat, host, nm)
    assert "Orchid" not in str(report["results"])               # past the 20 the evidence names
    del nm.connections["u20"]
    for out in redacted(cat, host, report, log.entries()):
        assert "Orchid" not in out and "Cafe" not in out


def test_a_report_without_the_nameless_words_is_converted(cat, tmp_path):
    """One a version before 0.1.0b14 made, still in memory or never rewritten."""
    host = make_host(tmp_path)
    host.runner.handlers["nmcli"] = FakeNmcli({})
    report = {**B13_REPORT, "undone": [{**B13_REPORT["undone"][0], "changed_back": [
        "Qz: 802-11-wireless.hidden is yes again (the fix set no)", "~/.netrc is mode 644 again (the fix set 600)"]}]}
    for out in redacted(cat, host, report, [B13_ENTRY]):
        assert "Qz" not in out and "Orchid" not in out and "is mode 644 again" in out


# ------------------------------------------------------------------ 3: a login item that can't be read

@skip_if_root
def test_a_login_items_file_that_cant_be_read_is_shown_and_never_saved(cat, tmp_path):
    entry = "[Desktop Entry]\nType=Application\nName=x\nExec=foo\n"
    host = make_host(tmp_path, home_files={f".config/autostart/{n}.desktop": entry for n in ("OrchidPartners", "Lily", "Rose")})
    folder = host.home / ".config/autostart"
    (folder / "OrchidPartners.desktop").chmod(0)
    (folder / "Lily.desktop").chmod(0)
    report = Runner(cat, host).scan(only=["app.login_items"]).to_dict()
    live = report["results"]["app.login_items"]
    assert "~/.config/autostart/OrchidPartners.desktop" in [e["value"] for e in live["evidence"]]
    last_report(host).save(report)
    for _ in range(2):
        back = last_report(host).load()
        r = back["results"]["app.login_items"]
        assert not any(n in state_folder(host) + json.dumps(back) for n in ("Orchid", "Lily", "Rose"))
        # how many stays, and that the result is partial
        assert r["partial"] and "2 files in your home folder couldn't be read" in [n["title"] for n in r["notes"]]
        assert [n["title"] for n in r["notes"]].count("Not kept between runs") == 1
        assert back["not_kept"] == ["the entries of app.login_items"]


def test_a_report_0_1_0b14_saved_with_a_login_items_file_is_cleaned(cat, tmp_path):
    host = make_host(tmp_path)
    last = last_report(host)
    row = {"label": "Couldn't be read", "value": "~/.config/autostart/OrchidPartners.desktop", "kind": "path"}
    history.write_json(last.file, {"started": 1, "context": {"values": {}}, "results": {
        "app.login_items": {"status": "warn", "evidence": [row], "notes": [], "partial": True},
        "cred.plaintext": {"status": "unknown", "evidence": [{**row, "value": "~/.netrc"}], "notes": []}}})
    r = last.load()["results"]
    assert "Orchid" not in state_folder(host) and r["app.login_items"]["partial"]
    assert r["cred.plaintext"]["evidence"][0]["value"] == "~/.netrc"        # what to look into, elsewhere, stays


def test_every_check_that_lists_entries_is_an_inventory():
    lists = {cid for cid, c in load_all().items() if "items=" in inspect.getsource(c)}
    assert "app.login_items" in lists and lists == {cid for cid, c in load_all().items() if c.inventory}


# ------------------------------------------------------------------ 4: changed while the fix is applied

def test_a_network_given_a_password_after_the_first_step_is_left_alone(cat, tmp_path):
    host = make_host(tmp_path)
    nm = networks(host, "Orchid", "Partners")
    plan, log = planned(cat, host, "net.open_autoconnect")
    asked = []

    def nmcli(argv):
        asked.append(list(argv))
        out = nm(argv)
        if list(argv[1:4]) == ["connection", "modify", "u0"]:
            nm.connections["u1"]["802-11-wireless-security.key-mgmt"] = "wpa-psk"
        return out
    host.runner.handlers["nmcli"] = nmcli
    res = apply_plan(plan, host, log)
    assert not res.ok and "set differently since this was shown. Open the fix again" in res.error
    # the second is as its owner left it, the first is put back, and History says what happened, without a name
    assert nm.connections["u1"]["connection.autoconnect"] == nm.connections["u0"]["connection.autoconnect"] == "yes"
    assert not any(a[1:4] == ["connection", "modify", "u1"] for a in asked)
    [entry] = log.entries()
    assert entry["state"] == "failed" and [r["reverted"] for r in entry["records"]] == [True]
    assert not any(n in state_folder(host) + res.error for n in ("Orchid", "Partners"))


def test_the_last_thing_read_before_a_network_is_changed_is_everything_it_was_judged_by(cat, tmp_path):
    host = make_host(tmp_path)
    nm = networks(host, "Orchid")
    plan, log = planned(cat, host, "net.open_autoconnect")
    asked = []
    host.runner.handlers["nmcli"] = lambda argv: (asked.append(list(argv)), nm(argv))[1]
    assert apply_plan(plan, host, log).ok
    before = asked[next(i for i, a in enumerate(asked) if a[1:3] == ["connection", "modify"]) - 1]
    assert {"connection.autoconnect", "802-11-wireless-security.key-mgmt"} <= set(before[before.index("-f") + 1].split(","))


@pytest.mark.parametrize("wal", [False, True])
def test_a_document_added_once_the_fix_has_begun_is_kept(cat, tmp_path, wal):
    host = make_host(tmp_path)
    zathura_db(host.home / ZDB, marks=1)
    if wal:
        with sqlite3.connect(host.home / ZDB) as db:
            db.execute("PRAGMA journal_mode = WAL")
        db.close()
    plan, log = planned(cat, host, "app.pdf_readers")
    begin, open_ = log.begin, []

    def then_another(*a, **kw):
        begin(*a, **kw)
        db = sqlite3.connect(host.home / ZDB)
        db.execute("INSERT INTO fileinfo VALUES ('/home/alice/second.pdf', 1)")
        db.commit()
        open_.append(db)
    log.begin = then_another
    res = apply_plan(plan, host, log, confirmed_irreversible=True)
    assert not res.ok and "has changed since this was shown. Open the fix again" in res.error and not log.entries()
    assert zathura_rows(host.home / ZDB) == {"fileinfo": 2, "jumplist": 1, "history": 1, "bookmarks": 1, "quickmarks": 0}
    open_[0].close()


def test_a_database_with_a_write_ahead_log_nobody_changed_is_cleared(cat, tmp_path):
    """Opening it makes the log's file, empty: not a change since the plan was shown."""
    host = make_host(tmp_path)
    zathura_db(host.home / ZDB, marks=1)
    db = sqlite3.connect(host.home / ZDB)
    db.execute("PRAGMA journal_mode = WAL")
    db.close()
    assert not (host.home / (ZDB + "-wal")).exists()
    _, res, _ = run_fix(cat, host, "app.pdf_readers")
    assert res.ok, res.error
    assert zathura_rows(host.home / ZDB) == {"fileinfo": 0, "jumplist": 0, "history": 0, "bookmarks": 1, "quickmarks": 0}


# ------------------------------------------------------------------ 5: the saved report, cleaned while another writes it

def between_the_reading_and_the_writing(monkeypatch, last, then):
    """`then` runs once, just after `load` has first read the report."""
    real, ran = history._load, []

    def load(path):
        data = real(path)
        if path == last.file and not ran:
            ran.append(True)
            then()
        return data
    monkeypatch.setattr(history, "_load", load)


def test_a_report_forgotten_while_it_is_cleaned_stays_gone(cat, tmp_path, monkeypatch):
    host = make_host(tmp_path)
    last = last_report(host)
    history.write_json(last.file, B13_REPORT)
    between_the_reading_and_the_writing(monkeypatch, last, lambda: forget_scans(PathResolver(host.home, host.environ)))
    assert last.load() is None and not last.file.exists()


def test_a_newer_report_saved_while_an_older_one_is_cleaned_is_the_one_kept(cat, tmp_path, monkeypatch):
    host = make_host(tmp_path)
    last = last_report(host)
    history.write_json(last.file, B13_REPORT)
    between_the_reading_and_the_writing(monkeypatch, last, lambda: last.save({**B13_REPORT, "started": 9}))
    assert last.load()["started"] == 9 and json.loads(last.file.read_text())["started"] == 9
    assert "Orchid" not in state_folder(host)


def test_the_saved_report_is_written_and_deleted_only_under_the_lock(cat, tmp_path, monkeypatch):
    host = make_host(tmp_path)
    last, paths = last_report(host), PathResolver(host.home, host.environ)
    held = []

    def is_held(path):
        if path.name != "last-report.json":
            return
        try:
            with history.locked(last.file.parent, 0):
                held.append(False)
        except history.Busy:
            held.append(True)
    write, unlink = history.write_json, type(last.file).unlink
    monkeypatch.setattr(history, "write_json", lambda p, d, *a: (is_held(p), write(p, d, *a))[1])
    monkeypatch.setattr(type(last.file), "unlink", lambda p, *a, **kw: (is_held(p), unlink(p, *a, **kw))[1])
    write(last.file, B13_REPORT)
    last.load()
    last.save(B13_REPORT)
    assert forget_scans(paths) == 1
    assert held == [True, True, True]


def test_a_report_that_cant_be_cleaned_now_is_shown_clean(cat, tmp_path):
    """Another copy of the app holds the records: the start doesn't wait for it, and nothing is written."""
    host = make_host(tmp_path)
    last = last_report(host)
    history.write_json(last.file, B13_REPORT)
    with history.locked(last.file.parent):
        assert "Orchid" not in json.dumps(last.load())
    assert json.loads(last.file.read_text()) == B13_REPORT


def test_what_was_done_is_answered_though_the_report_couldnt_be_saved(cat, tmp_path, monkeypatch):
    _, _, c = served(cat, tmp_path, B13_REPORT)

    def busy(self, report):
        raise history.Busy("held")
    monkeypatch.setattr(LastReport, "save", busy)
    r = c.post("/api/scan")
    assert r.status_code == 200 and r.json()["results"]


# ------------------------------------------------------------------ 6: the commands typed in Zathura

def zathura_with(path, *kept):
    """zathura_db, only these tables with anything in them."""
    zathura_db(path, marks=1)
    with sqlite3.connect(path) as db:
        for t in {"fileinfo", "jumplist", "history", "bookmarks"} - set(kept):
            db.execute(f"DELETE FROM {t}")
    db.close()


def test_commands_alone_are_found_and_cleared(cat, tmp_path):
    host = make_host(tmp_path)
    zathura_with(host.home / ZDB, "history", "bookmarks")
    o = detect(cat, "app.pdf_readers", make_scan(host))
    assert o.status is Status.FAIL and "commands and searches typed in it" in o.summary and "opened and where" not in o.summary
    assert ev(o)["Documents Zathura remembers"] == 0 and ev(o)["Commands and searches typed in Zathura"] == 1
    assert "secret" not in o.summary + str(o.evidence) + str(o.notes)
    _, res, _ = run_fix(cat, host, "app.pdf_readers")
    assert res.ok and zathura_rows(host.home / ZDB) == {"fileinfo": 0, "jumplist": 0, "history": 0, "bookmarks": 1,
                                                        "quickmarks": 0}
    assert detect(cat, "app.pdf_readers", make_scan(host)).status is Status.PASS


def test_the_users_own_marks_alone_are_no_history(cat, tmp_path):
    host = make_host(tmp_path)
    zathura_with(host.home / ZDB, "bookmarks")
    assert detect(cat, "app.pdf_readers", make_scan(host)).status is Status.PASS
    assert not planned(cat, host, "app.pdf_readers")[0].actions


def test_an_older_database_without_the_commands_table(cat, tmp_path):
    host = make_host(tmp_path)
    zathura_with(host.home / ZDB, "fileinfo", "bookmarks")
    with sqlite3.connect(host.home / ZDB) as db:
        db.execute("DROP TABLE history")
    db.close()
    o = detect(cat, "app.pdf_readers", make_scan(host))
    assert o.status is Status.FAIL and ev(o)["Commands and searches typed in Zathura"] == 0
    _, res, _ = run_fix(cat, host, "app.pdf_readers")
    assert res.ok and detect(cat, "app.pdf_readers", make_scan(host)).status is Status.PASS


@pytest.mark.parametrize("history_file", ["", "[/home/alice/a.pdf]\npage=1\n"])
def test_the_older_plain_files_commands_are_found_and_cleared(cat, tmp_path, history_file):
    """input-history, which nothing of the app's read: what was typed stayed, and wasn't said."""
    folder = ".local/share/zathura"
    host = make_host(tmp_path, home_files={f"{folder}/input-history": ":open /home/alice/secret.pdf\n/orchid\n\n",
                                           f"{folder}/history": history_file, f"{folder}/bookmarks": "[/home/alice/a.pdf]\nq=1\n"})
    o = detect(cat, "app.pdf_readers", make_scan(host))
    assert o.status is Status.FAIL and ev(o)["Commands and searches typed in Zathura"] == 2
    assert "orchid" not in o.summary + str(o.evidence) + str(o.notes)
    _, res, _ = run_fix(cat, host, "app.pdf_readers")
    left = {f.name for f in (host.home / folder).iterdir()}
    assert res.ok and "bookmarks" in left and "input-history" not in left and ("history" in left) is not bool(history_file)


@pytest.mark.parametrize("text, status", [("", Status.PASS), ("something else\n", Status.UNKNOWN)])
def test_a_plain_commands_file_empty_or_of_another_form(cat, tmp_path, text, status):
    host = make_host(tmp_path, home_files={".local/share/zathura/input-history": text})
    assert detect(cat, "app.pdf_readers", make_scan(host)).status is status
    assert not planned(cat, host, "app.pdf_readers")[0].actions


# ------------------------------------------------------------------ 7: what Chrome remembers, and what its policies let work

A, B = "https://a.example", "https://b.example"
NOW = "new requests blocked"


@pytest.mark.parametrize("policy, remembered, said, usable", [
    # the switch: only the sites the policy allows can use it, whatever the profile remembers
    ({"VideoCaptureAllowed": False}, {"camera": [A]}, f"camera: 1 site, which can't use it now (a policy blocks it), {NOW}", 0),
    ({"VideoCaptureAllowed": False, "VideoCaptureAllowedUrls": [B]}, {"camera": [A]},
     f"camera: 2 sites (1 by a policy), only 1 of which can use it now (a policy blocks the others), {NOW}", 1),
    ({"AudioCaptureAllowed": False, "AudioCaptureAllowedUrls": [A]}, {"microphone": [A]},
     f"microphone: 1 site (by a policy), {NOW}", 1),            # one site, in both places
    ({"VideoCaptureAllowed": True}, {"camera": [A]}, "camera: 1 site;", 1),
    # a default set by policy, whichever it is: Chromium ignores what the profile remembers
    ({"DefaultGeolocationSetting": 2}, {"location": [A, B]},
     f"location: 2 sites, none of which can use it now (a policy blocks them), {NOW}", 0),
    ({"DefaultGeolocationSetting": 3}, {"location": [A]},
     "location: 1 site, which can't use it without asking now (a policy has it ask each time)", 0),
    ({"DefaultGeolocationSetting": 2, "PreciseGeolocationAllowedForUrls": [B]}, {"location": [A]},
     f"location: 2 sites (1 by a policy), only 1 of which can use it now (a policy blocks the others), {NOW}", 1),
    ({"DefaultMediaStreamSetting": 2}, {"camera": [A], "microphone": [A]},
     f"camera: 1 site, which can't use it now (a policy blocks it), {NOW}; microphone: 1 site, which can't", 0),
    # sites it refuses by name or pattern
    ({"GeolocationBlockedForUrls": ["[*.]example"]}, {"location": [A, "https://c.test"]},
     "location: 2 sites, only 1 of which can use it now (a policy blocks the others)", 1),
    ({"GeolocationBlockedForUrls": ["http://a.example", "b.example"]}, {"location": [A, B + ":8443"]},
     "location: 2 sites, only 1 of which can use it now (a policy blocks the others)", 1),
    ({"GeolocationBlockedForUrls": ["*"], "PreciseGeolocationAllowedForUrls": [B]}, {"location": [A]},
     f"location: 2 sites (1 by a policy), only 1 of which can use it now (a policy blocks the others), {NOW}", 1)])
def test_what_chrome_remembers_counts_only_where_its_policies_let_it(cat, tmp_path, policy, remembered, said, usable):
    from test_checks_telemetry_browser import chrome
    from test_guides import build
    from test_site_permissions import CHECK
    host = make_host(tmp_path, files={CHROME_POLICIES: json.dumps(policy)})
    keys = {"camera": "media_stream_camera", "microphone": "media_stream_mic", "location": "geolocation"}
    prof = chrome(host.home, prefs={"profile": {"content_settings": {"exceptions": {
        keys[k]: {f"{s},*": {"setting": 1} for s in sites} for k, sites in remembered.items()}}}})
    (prof.parent / "Last Version").write_text("159.0.0.0")
    o = detect(cat, CHECK, make_scan(host))
    row = ev(o)["Google Chrome, Default"] + ";"
    assert said in row
    assert o.status is (Status.FAIL if usable else Status.PASS)
    assert not usable or o.summary.startswith(f"{usable} permission{'s' if usable > 1 else ''} for websites")
    # what the browser remembers is said, whatever it can do now
    held = "of which can" in row or "which can't" in row
    assert any("remembered permission" in n.title for n in o.notes) is held
    if usable:                                      # one with nothing to review has no guide
        guide = build(cat, host, CHECK)
        assert said.rstrip(";") in guide.steps[0].text and ("unless a policy" in guide.intro) is held
    assert "example" not in o.summary + str(o.evidence) + str(o.notes)


def test_a_policy_that_has_every_site_ask_is_over_the_profiles_own_default(cat, tmp_path):
    from test_checks_telemetry_browser import chrome
    from test_site_permissions import CHECK
    host = make_host(tmp_path, files={CHROME_POLICIES: json.dumps({"DefaultGeolocationSetting": 3})})
    chrome(host.home, prefs={"profile": {"default_content_setting_values": {"geolocation": 1}}})
    o = detect(cat, CHECK, make_scan(host))
    assert o.status is Status.PASS and o.findings == {"site_default_allow": False}


def test_a_site_a_firefox_policy_blocks_isnt_counted_as_able_to(cat, tmp_path):
    from test_checks_telemetry_browser import firefox
    from test_review_b13 import ff_policy
    from test_site_permissions import CHECK, perms_db
    host = make_host(tmp_path, files=ff_policy(Camera={"Block": [A], "Allow": [B]}))
    perms_db(firefox(host.home), [(A, "camera", 1, 0, 0), (B, "camera", 1, 0, 0)])
    o = detect(cat, CHECK, make_scan(host))
    assert o.status is Status.FAIL and o.summary.startswith("1 permission ")
    assert "camera: 2 sites (1 by a policy), only 1 of which can use it now" in ev(o)["Firefox profile abcd.default-release"]
