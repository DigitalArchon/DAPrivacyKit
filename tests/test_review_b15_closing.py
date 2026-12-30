"""What fresh readers found in quitting while a RAM disk is being closed (the last looks at the fixes for the review of 90f51be): what is left open is said,
what asks for the password meanwhile is withdrawn, and what needs nothing more is closed."""

from __future__ import annotations

import contextlib
import os
import socket
import threading
import time
from types import SimpleNamespace

import pytest

from daprivacyscanner import helper, privileged, server
from daprivacyscanner.privileged import HelperDeclined
from daprivacyscanner.tools import browser as B
from daprivacyscanner.tools import owner, presentation
from daprivacyscanner.tools import ramdisk as R
from fakes import mountinfo
from test_browser_tool import open_ramdisk
from test_server_tools import H, app_for, close_disk, host, mounting  # noqa: F401


class Helper:
    def __init__(self, calls):
        self.calls = calls

    def alive(self):
        return True

    def close(self):
        pass

    def call(self, action, args, timeout=None):
        self.calls.append(action)
        return {}


@pytest.fixture
def slowly(monkeypatch):
    """The overwriting takes until it is let go on, as a large RAM disk's does."""
    begun, on, real = threading.Event(), threading.Event(), R.wipe

    def wipe(*a, **kw):
        begun.set()
        assert on.wait(20)
        return real(*a, **kw)
    monkeypatch.setattr(R, "wipe", wipe)
    yield SimpleNamespace(begun=begun, on=on)
    on.set()


def mine(host, monkeypatch):  # noqa: F811
    disk = open_ramdisk(host)
    monkeypatch.setattr(owner, "_HELD", {})
    assert owner.claim(host, "TempBrowser", disk)
    (disk / "draft").write_bytes(b"private")
    return disk


def wait_for(what):
    until = time.monotonic() + 10
    while not what():
        assert time.monotonic() < until
        time.sleep(0.02)


@contextlib.contextmanager
def beside(work, *on):
    """`work` in a thread, over before the app is left, whatever fails meanwhile (it is waited for there without a limit)."""
    got = []
    t = threading.Thread(target=lambda: got.append(work()), daemon=True)
    t.start()
    try:
        yield t, got
    finally:
        for x in on:
            x.set()
        t.join(20)


@pytest.mark.parametrize("how", ["told to hurry", "waited for too long"])
def test_a_close_quitting_didnt_wait_for_is_said_at_the_next_start(cat, host, slowly, monkeypatch, how):  # noqa: F811
    """Its mark was gone, so quitting took it for nobody's: it stayed open with the files in it, and nothing said so."""
    disk, calls, notes = mine(host, monkeypatch), [], []
    monkeypatch.setattr(B, "note_left_open", lambda _host, why: notes.append(why))
    with app_for(cat, host, start_helper=lambda: Helper(calls), start_closing_helper=lambda: Helper(calls)) as c:
        with beside(lambda: close_disk(c, "browser"), slowly.on):
            assert slowly.begun.wait(10)
            if how == "told to hurry":
                c.app.state.hurry_quit()
            done = c.app.state.shutdown(changes_wait=0.3)
            assert not done["settled"] and "still being closed" in done["browser_disk"] and (disk / "draft").exists()
            assert notes == ["it was still being closed as the app quit, so some of its files may still be in it"]


def test_a_close_that_was_waited_for_leaves_no_such_note(cat, host, slowly, monkeypatch):  # noqa: F811
    disk, calls, notes = mine(host, monkeypatch), [], []
    monkeypatch.setattr(B, "note_left_open", lambda _host, why: notes.append(why))
    with app_for(cat, host, start_helper=lambda: Helper(calls), start_closing_helper=lambda: Helper(calls)) as c:
        with beside(lambda: close_disk(c, "browser"), slowly.on):
            assert slowly.begun.wait(10)
            with beside(c.app.state.shutdown, slowly.on) as (_, done):
                assert c.app.state.quit_begun.wait(5)
        assert done[0]["settled"] and not notes and calls == ["ramdisk_close"] and not (disk / "draft").exists()


def test_nor_does_another_change_that_wasnt_waited_for(cat, host, slowly, monkeypatch):  # noqa: F811
    """~/RAMDisk is no part of what quitting closes, and says so in its own panel."""
    disk, notes = open_ramdisk(host, name="RAMDisk"), []
    (disk / "draft").write_bytes(b"private")
    monkeypatch.setattr(B, "note_left_open", lambda _host, why: notes.append(why))
    with app_for(cat, host) as c:
        with beside(lambda: close_disk(c), slowly.on):
            assert slowly.begun.wait(10)
            done = c.app.state.shutdown(changes_wait=0.3)
            assert not done["settled"] and not done["browser_disk"] and not notes


@pytest.mark.parametrize("access", [True, False], ids=["open", "to be asked for"])
def test_the_other_ram_disk_is_closed_where_nothing_has_to_be_asked(cat, host, mounting, slowly, monkeypatch, access):  # noqa: F811
    """It was refused as the app was quitting, though administrator access was open, and stayed open, emptied."""
    asked = []

    def start():
        asked.append(1)
        return mounting
    with app_for(cat, host, start_helper=start) as c:
        assert c.post("/api/tools/ramdisk/open", headers=H, json={"size_mb": 256, "noexec": True}).status_code == 200
        disk = host.home / "RAMDisk"
        disk.chmod(0o700)
        (disk / "draft").write_bytes(b"private")
        if not access:
            c.app.state.admin.drop()
        asked.clear()
        with beside(lambda: close_disk(c), slowly.on) as (_, answer):
            assert slowly.begun.wait(10)
            with beside(c.app.state.shutdown, slowly.on) as (_, done):
                assert c.app.state.quit_begun.wait(5)
        assert done[0]["settled"] and not asked and not (disk / "draft").exists()
        assert (answer[0].status_code == 200) is access and R.mounted(host, "RAMDisk") is (not access)


def test_a_prompt_that_comes_up_as_the_app_quits_is_withdrawn_too(cat, host, monkeypatch):  # noqa: F811
    """It came up in the moment after quitting had withdrawn those there were, and quitting waited two minutes for it."""
    mine(host, monkeypatch)
    calls, about, up, gone = [], threading.Event(), threading.Event(), threading.Event()

    def ask():                                                  # nobody answers it
        up.set()
        gone.wait(30)
        raise HelperDeclined("withdrawn")
    monkeypatch.setattr(server.AdminSession, "cancel_prompt", lambda _self: gone.set() if up.is_set() else None)
    real = server.AdminSession.get

    def get(self, prompt):
        if prompt:
            about.set()
            assert c.app.state.quit_begun.wait(10)
            time.sleep(0.4)                                     # (looking for the helper, starting pkexec)
        return real(self, prompt)
    monkeypatch.setattr(server.AdminSession, "get", get)
    with app_for(cat, host, start_helper=ask, start_closing_helper=lambda: Helper(calls)) as c:
        with beside(lambda: close_disk(c, "browser"), gone) as (_, answer):
            assert about.wait(10)
            began = time.monotonic()
            done = c.app.state.shutdown(changes_wait=6)
            assert time.monotonic() - began < 5 and done["settled"] and calls == ["ramdisk_close"]
        assert answer[0].status_code == 403


def test_a_helper_that_reads_nothing_is_told_once_and_waited_for_by_nobody():
    """Quitting tells it again and again while a change is under way: 278 of them filled what is between the two, and the next one waited."""
    ours, its = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with ours, its:
        ours.settimeout(5)
        h = privileged.PkexecHelper(SimpleNamespace(stdin=None, stdout=None, stderr=None, poll=lambda: None), [], ours)
        action = min(helper.CONSENT_ACTIONS)
        h._inflight = (7, action)
        for _ in range(600):
            assert h.cancel({action})
        assert not h.cancel({"another"})
        its.settimeout(5)
        assert its.recv(1 << 20).count(b"\n") == 1
        h._inflight = (8, action)                               # the next request is told too
        assert h.cancel({action}) and b'"id": 8' in its.recv(1 << 20)


# ------------------------------------------------------------------ what the next readers found

def test_what_an_error_left_open_is_said_too(cat, host, monkeypatch):  # noqa: F811
    """One that nobody thought of ended quitting's close: it stayed open with its files in it, and only a terminal was told."""
    disk, notes = mine(host, monkeypatch), []

    def wipe(*_a, **_kw):
        raise MemoryError
    monkeypatch.setattr(R, "wipe", wipe)
    monkeypatch.setattr(B, "note_left_open", lambda _host, why: notes.append(why))
    with app_for(cat, host, start_closing_helper=lambda: Helper([])) as c:
        assert "MemoryError" in c.app.state.shutdown()["browser_disk"]
    assert (disk / "draft").exists() and notes == ["it couldn't be closed, so some of its files may still be in it"]


def gone(host):  # noqa: F811
    """As the helper's unmounting leaves it."""
    mounts = host.root / "proc/self/mounts"
    mounts.write_text("".join(ln + "\n" for ln in mounts.read_text().splitlines() if "/TempBrowser " not in ln))
    mountinfo(host.root, host.uid)


def test_one_that_was_closed_as_quitting_stopped_waiting_isnt_said_to_be_open(cat, host, monkeypatch):  # noqa: F811
    mine(host, monkeypatch)
    closed, on, notes = threading.Event(), threading.Event(), []

    class Closes(Helper):
        def call(self, action, args, timeout=None):
            gone(host)
            closed.set()
            assert on.wait(20)
            return {}
    monkeypatch.setattr(B, "note_left_open", lambda _host, why: notes.append(why))
    with app_for(cat, host, start_helper=lambda: Closes([])) as c, beside(lambda: close_disk(c, "browser"), on):
        assert closed.wait(10)
        c.app.state.hurry_quit()
        done = c.app.state.shutdown()
        assert not done["settled"] and not done["browser_disk"] and not notes


@pytest.mark.parametrize("ends", ["given back", "under way"])
def test_one_whose_mark_goes_while_quitting_looks_at_it(cat, host, monkeypatch, ends):  # noqa: F811
    """Quitting found it owned, and then nobody's: "another one was opened there since", which was the same one, open and with no note. Where the other
    close gives it back, quitting closes it after all."""
    disk = mine(host, monkeypatch)
    real, looks, calls, notes, about, on = B.close_disk, [], [], [], threading.Event(), threading.Event()

    def close(h, helper):
        looks.append(1)
        if len(looks) > 1:
            return real(h, helper)
        if ends == "given back":
            on.set()
            wait_for(lambda: owner.owns(host, "TempBrowser", disk) and not (disk / "draft").exists())
            closing.join(20)
        return "~/TempBrowser was closed elsewhere as the app quit, and another one opened there since: that one isn't this window's, and stays as it is."
    monkeypatch.setattr(B, "close_disk", close)
    monkeypatch.setattr(B, "note_left_open", lambda _host, why: notes.append(why))
    wipe = R.wipe

    def slowly(*a, **kw):
        about.set()
        assert on.wait(20)
        return wipe(*a, **kw)
    monkeypatch.setattr(R, "wipe", slowly)
    with app_for(cat, host, start_closing_helper=lambda: Helper(calls)) as c, beside(lambda: close_disk(c, "browser"), on) as (closing, _):
        assert about.wait(10)
        c.app.state.hurry_quit()
        done = c.app.state.shutdown()
        assert "another one" not in done["browser_disk"] and len(notes) == 1 and len(looks) == (2 if ends == "given back" else 1)
        assert ("without administrator access" if ends == "given back" else "still being closed") in notes[0]


def test_a_hurry_that_comes_as_the_last_prompt_does_withdraws_it(cat, host, monkeypatch):  # noqa: F811
    """Between the look at whether to hurry and the prompt's being there to withdraw: it stood for up to five minutes."""
    mine(host, monkeypatch)
    withdrawn = threading.Event()
    monkeypatch.setattr(server.AdminSession, "cancel_prompt", lambda _self: withdrawn.set() if up.is_set() else None)
    up = threading.Event()

    def ask():
        c.app.state.hurry_quit()                                # (nothing to withdraw yet)
        up.set()
        if withdrawn.wait(10):
            raise HelperDeclined("withdrawn")
        raise AssertionError("it stayed up")
    with app_for(cat, host, start_closing_helper=ask) as c:
        assert "without administrator access" in c.app.state.shutdown()["browser_disk"]


@pytest.mark.parametrize("hurried", [True, False])
def test_a_busy_helper_isnt_waited_for_in_a_hurry(monkeypatch, hurried):
    monkeypatch.setattr(privileged, "BUSY_WAIT", 3.0 if hurried else 0.3)
    h = privileged.PkexecHelper(SimpleNamespace(stdin=None, stdout=None, stderr=None, poll=lambda: None), [])
    h.hurried = lambda: hurried
    began = time.monotonic()
    with h._lock, pytest.raises(privileged.HelperBusy):
        h.call("ramdisk_close", {})
    assert time.monotonic() - began < 1.5


@pytest.fixture
def noting(host):  # noqa: F811
    """A runtime folder, where what quitting left open is noted for the next start."""
    host.environ["XDG_RUNTIME_DIR"] = "/run/user/1000"
    (host.root / "run/user/1000").mkdir(parents=True, exist_ok=True)
    return host


def test_what_another_window_left_open_stays_said(cat, noting, monkeypatch):
    """This window's was closed in another one, which opened its own and left it open as it quit, saying so. This one then quit, and took that for what an
    earlier quit had said of its own: nobody said any more that there was a disk with files in it."""
    disk = mine(noting, monkeypatch)
    this_one = dict(owner._HELD)
    (disk / owner.TOKEN).unlink()                               # (the other closed it: its mark goes with it)
    monkeypatch.setattr(owner, "_HELD", {})
    assert owner.claim(noting, "TempBrowser", disk)
    monkeypatch.setattr(B, "disk_users", lambda *_: ["A viewer"])
    with app_for(cat, noting, start_closing_helper=lambda: Helper([])) as c:
        assert "A viewer still uses it" in c.app.state.shutdown()["browser_disk"] and B.is_left_open_said(noting)
    for fd, _ in owner._HELD.values():
        os.close(fd)
    monkeypatch.setattr(owner, "_HELD", this_one)
    with app_for(cat, noting, start_closing_helper=lambda: Helper([])) as c:
        c.app.state.shutdown()
    monkeypatch.setattr(owner, "_HELD", {})
    with app_for(cat, noting) as c:
        assert "A viewer was still using it" in c.get("/api/tools/browser", headers=H).json()["left_open"]["why"]


def test_and_what_it_said_of_this_windows_own(cat, noting, monkeypatch):
    """The other was asked to close this window's, and quit in the middle of that."""
    disk = mine(noting, monkeypatch)
    (disk / owner.TOKEN).unlink()                               # (its overwriting begins with that)
    B.note_left_open(noting, "it was still being closed")
    with app_for(cat, noting, start_closing_helper=lambda: Helper([])) as c:
        c.app.state.shutdown()
    assert B.is_left_open_said(noting) and (disk / "draft").exists()


def test_but_not_what_was_said_of_one_that_is_closed_now(cat, noting, monkeypatch):
    mine(noting, monkeypatch)
    B.note_left_open(noting, "a viewer was still using it")

    class Closes(Helper):
        def call(self, action, args, timeout=None):
            gone(noting)
            return super().call(action, args)
    with app_for(cat, noting, start_closing_helper=lambda: Closes([])) as c:
        assert "stays open" not in c.app.state.shutdown()["browser_disk"]
    assert not B.is_left_open_said(noting)


def test_a_tools_prompt_that_comes_up_at_the_end_is_withdrawn_too(cat, host, monkeypatch):  # noqa: F811
    """It came up after quitting had withdrawn those there were, and stood on the screen with no app behind it."""
    up, withdrawn = threading.Event(), threading.Event()
    monkeypatch.setattr(server.AdminSession, "cancel_prompt", lambda _self: withdrawn.set() if up.is_set() else None)
    monkeypatch.setattr(presentation, "end_session", lambda *_a, **_kw: up.set())
    with app_for(cat, host) as c:
        c.app.state.shutdown()
        assert up.is_set() and withdrawn.is_set()
