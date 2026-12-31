"""The server's part of the review of 2026-12-28: what the app says when its records are held by another copy just as a
change is made or put back, an update overtaken by another copy, and Stop while a download is checked."""

from __future__ import annotations

import json
import os
import threading
import time

import pytest

from daprivacyscanner import history, update as U
from daprivacyscanner.online import FakeNet, HttpResult
from daprivacyscanner.paths import PathResolver
from daprivacyscanner.tools import keys as K
from daprivacyscanner.undo import UndoLog

import test_update as TU
from test_easy import easy_client
from test_server import TOKEN, fix_client
from test_update import keys, needs_gpg, safe_above  # noqa: F401 - fixtures

H = {"X-Token": TOKEN}
LOCATION = ("org.gnome.system.location", "enabled")


class Held:
    """The records' lock, held by a thread of its own as another copy of the app would."""

    def __init__(self, host):
        self.dir = UndoLog.for_user(PathResolver(host.home, host.environ)).dir
        self.go, self.has, self.thread = threading.Event(), threading.Event(), None

    def take(self):
        def hold():
            with history.locked(self.dir):
                self.has.set()
                self.go.wait(20)
        self.thread = threading.Thread(target=hold, daemon=True)
        self.thread.start()
        assert self.has.wait(5)

    def give(self):
        self.go.set()
        if self.thread:
            self.thread.join(5)


@pytest.fixture
def ready(cat, tmp_path, monkeypatch):
    """A scanned app with one plan waiting, and the lock another copy can take."""
    c, host, gs = fix_client(cat, tmp_path)
    c.post("/api/scan", headers=H)
    plan = c.post("/api/fix/tel.location/plan", headers=H).json()["plan"]
    monkeypatch.setattr(history, "LOCK_WAIT", 0.2)
    held = Held(host)
    yield c, host, gs, plan["id"], held
    held.give()


def after(monkeypatch, name, held):
    """Another copy takes the lock right after UndoLog.<name> let it go."""
    real = getattr(UndoLog, name)

    def then(self, *a, **k):
        out = real(self, *a, **k)
        if not held.has.is_set():
            held.take()
        return out
    monkeypatch.setattr(UndoLog, name, then)


def test_a_fix_that_was_made_is_said_to_be_made_though_the_records_are_busy_after_it(ready, monkeypatch):
    c, _host, gs, plan, held = ready
    after(monkeypatch, "finish", held)
    r = c.post("/api/fix/apply", headers=H, json={"plan_id": plan})
    assert held.has.is_set()
    assert gs.values[LOCATION] == "false"
    assert r.status_code == 200 and r.json()["ok"], r.json()
    assert "Nothing was changed" not in r.text


def test_the_easy_fixes_that_were_made_are_said_to_be_made_too(cat, tmp_path, monkeypatch):
    c, host, gs = easy_client(cat, tmp_path)
    easy = c.post("/api/easy/plan", headers=H, json={}).json()
    [plan] = [p["id"] for i in easy["items"] if i["check_id"] == "auth.lockscreen_notifications" for p in i["plans"]]
    monkeypatch.setattr(history, "LOCK_WAIT", 0.2)
    held = Held(host)
    after(monkeypatch, "finish", held)
    r = c.post("/api/easy/apply", headers=H, json={"plan_ids": [plan]})
    held.give()
    assert gs.values[("org.gnome.desktop.notifications", "show-in-lock-screen")] == "false"
    assert r.status_code == 200 and r.json()["results"][0]["ok"], r.text


def test_a_fix_not_begun_for_busy_records_can_be_applied_again(ready):
    c, _host, gs, plan, held = ready
    held.take()
    r = c.post("/api/fix/apply", headers=H, json={"plan_id": plan})
    assert r.status_code == 409 and r.json()["blocked"] and "Nothing was changed" in r.json()["error"]
    assert gs.values[LOCATION] == "true"
    held.give()
    r = c.post("/api/fix/apply", headers=H, json={"plan_id": plan})
    assert r.status_code == 200 and r.json()["ok"], r.json()          # "That plan has expired" came back


def test_busy_records_stop_a_revert_before_it_begins(ready):
    c, _host, gs, plan, held = ready
    entry = c.post("/api/fix/apply", headers=H, json={"plan_id": plan}).json()["entry_id"]
    held.take()
    r = c.post(f"/api/undo/{entry}/revert", headers=H, json={})
    assert gs.values[LOCATION] == "false"                              # as the answer says: it was put back before
    assert not r.json().get("ok") and "Not reverted" in " ".join(r.json()["messages"])
    held.give()
    assert c.post(f"/api/undo/{entry}/revert", headers=H, json={}).json()["ok"] and gs.values[LOCATION] == "true"


def test_a_revert_history_couldnt_note_isnt_said_to_have_changed_nothing(ready, monkeypatch):
    c, _host, gs, plan, held = ready
    entry = c.post("/api/fix/apply", headers=H, json={"plan_id": plan}).json()["entry_id"]
    real = UndoLog.update

    def update(self, e):
        held.take()                                                   # taken while the steps were put back
        return real(self, e)
    monkeypatch.setattr(UndoLog, "update", update)
    r = c.post(f"/api/undo/{entry}/revert", headers=H, json={})
    assert gs.values[LOCATION] == "true"
    assert r.status_code == 200 and "Nothing was changed" not in r.text
    assert any("It was put back, but History couldn't note it" in m for m in r.json()["messages"]), r.json()


# ------------------------------------------------------------------ an update overtaken by another copy

def overtaken(tmp_path, version="9.2.0"):
    """Updated from 0.1.0b9 to 9.1.0, which was never started, then another copy put in its place some other way."""
    host, f, staged = TU.verified_copy(tmp_path)
    U.replace(host, staged, "0.1.0b9")
    keep = f.with_name(f".{f.name}.0.1.0b9.old")
    assert keep.exists() and U.load_pending(host)
    new = f.with_name("dl")
    new.write_bytes(TU.new_copy(f"DA Privacy Kit {version}"))
    new.chmod(0o750)
    os.replace(new, f)
    return host, f, keep


def test_a_later_copy_put_there_by_hand_can_update_and_the_old_one_goes(tmp_path):
    host, _f, keep = overtaken(tmp_path)
    assert U.situation(host, "9.2.0", started=U.started_from(host.environ))["problem"] == ""
    out = U.finish_pending(host, "9.2.0")
    assert out["removed"] and out["to"] == "9.1.0" and not keep.exists() and U.load_pending(host) is None


def test_a_file_that_isnt_the_kept_copy_stays_there_as_well(tmp_path):
    host, _f, keep = overtaken(tmp_path)
    keep.unlink()
    keep.write_bytes(b"mine")
    out = U.finish_pending(host, "9.2.0")
    assert not out["removed"] and keep.read_bytes() == b"mine" and U.load_pending(host) is None


def test_the_old_copy_still_running_keeps_its_file_and_is_told_to_start_again(tmp_path):
    """A control: the window the update was made from, or another of the same version."""
    host, f, staged = TU.verified_copy(tmp_path)
    started = U.started_from(host.environ)
    U.replace(host, staged, "0.1.0b9")
    keep = f.with_name(f".{f.name}.0.1.0b9.old")
    assert U.finish_pending(host, "0.1.0b9") is None and keep.exists() and U.load_pending(host)
    assert "by version 9.1.0" in U.situation(host, "0.1.0b9", started=started)["problem"]
    assert "by version 9.1.0" in U.situation(host, "0.1.0b9")["problem"]
    # and an older copy still running from before, which never was the one updated
    assert U.finish_pending(host, "0.1.0b8") is None and keep.exists() and U.load_pending(host)


# ------------------------------------------------------------------ Stop while a download is checked

@needs_gpg
def test_stop_ends_the_check_of_a_download_at_once(cat, tmp_path, keys, monkeypatch):  # noqa: F811
    project = keys.project(keys.primary)
    monkeypatch.setattr(K, "load", lambda *a, **kw: (project,))
    host, _f = TU.appimage_host(tmp_path)
    ran = tmp_path / "ran"
    data = f"#!/bin/sh\n: > {ran}\nexec sleep 30\n".encode()          # a copy that never says its version
    d = tmp_path / "sig"
    d.mkdir()
    (d / TU.NAME).write_bytes(data)
    keys.sign(d / TU.NAME, keys.sub)
    sig = (d / (TU.NAME + ".asc")).read_bytes()
    rel = TU.release_json()
    for a in rel["assets"]:
        a["size"] = {TU.NAME: len(data), TU.NAME + ".asc": len(sig)}.get(a["name"], a["size"])
        a.pop("digest", None)
    net = FakeNet(http={U.LATEST: HttpResult(200, json.dumps(rel).encode())},
                  files={TU.DL + TU.NAME: data, TU.DL + TU.NAME + ".asc": sig})
    with TU.client(cat, host, net) as (c, _):
        job = lambda: c.get("/api/update", headers=TU.H).json()["job"]  # noqa: E731
        c.post("/api/update/check", headers=TU.H)
        c.post("/api/update/download", headers=TU.H)
        end = time.monotonic() + 15
        while not ran.exists() and time.monotonic() < end:
            time.sleep(0.02)
        assert ran.exists(), job()
        start = time.monotonic()
        c.post("/api/update/stop", headers=TU.H)
        while job()["state"] == "running" and time.monotonic() < start + 12:
            time.sleep(0.02)
        took, j = time.monotonic() - start, job()
    assert j["state"] == "stopped" and "nothing was replaced" in j["error"], j
    assert took < 5
    assert not [p for p in _f.parent.iterdir() if p.is_dir() and p.name.startswith(".") and "update" in p.name]
