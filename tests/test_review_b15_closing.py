"""What fresh readers found in quitting while a RAM disk is being closed (the last looks at the fixes for the review of 90f51be): what is left open is said,
what asks for the password meanwhile is withdrawn, and what needs nothing more is closed."""

from __future__ import annotations

import contextlib
import socket
import threading
import time
from types import SimpleNamespace

import pytest

from daprivacyscanner import helper, privileged, server
from daprivacyscanner.privileged import HelperDeclined
from daprivacyscanner.tools import browser as B
from daprivacyscanner.tools import owner
from daprivacyscanner.tools import ramdisk as R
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
        assert (answer[0].status_code == 200) is access and R.mounted(host, "RAMDisk") is not access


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
