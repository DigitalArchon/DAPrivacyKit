"""The root helper never waits without a limit: a command killed at its timeout is let go of, fstrim and the password
prompt end at the app's cancel, and a request the app has given up on changes nothing more (the app's side:
test_privileged.py). Real processes stand in for programs that hang; a kill made a
no-op stands for one stuck in the kernel (a drive or a share that doesn't answer). Nothing here touches the system."""

from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import time

import pytest

from daprivacyscanner import helper

from fakes import FakeSystem

needs_sleep = pytest.mark.skipif(not shutil.which("sleep") or not shutil.which("sh"), reason="needs sh and sleep")


class NoKill:
    """Popen.kill (and terminate) that do nothing: the program stands for one stuck in the kernel."""

    def __init__(self, monkeypatch):
        self.procs: list[subprocess.Popen] = []
        monkeypatch.setattr(subprocess.Popen, "kill", lambda p: self.procs.append(p))
        monkeypatch.setattr(subprocess.Popen, "terminate", lambda p: self.procs.append(p))

    def end(self, *more):
        for p in [*self.procs, *more]:
            try:
                os.kill(p.pid, signal.SIGKILL)
                p.wait(5)
            except Exception:  # noqa: BLE001
                pass


@pytest.fixture
def cancel_for(monkeypatch):
    """The session's input with a cancel for request `rid` already in it (as the app sends one beside a request)."""
    made = []

    def make(rid):
        mine, theirs = socket.socketpair()
        made.extend((mine, theirs))
        monkeypatch.setattr(helper, "INPUT", helper._Input(theirs.fileno()))
        monkeypatch.setattr(helper, "CURRENT", rid)
        mine.sendall((json.dumps({"id": None, "action": "cancel", "args": {"id": rid}}) + "\n").encode())
    yield make
    for s in made:
        s.close()


# ------------------------------------------------------------------ commands (finding 5)

@needs_sleep
def test_a_command_killed_at_its_timeout_that_doesnt_go_isnt_waited_for(monkeypatch):
    """subprocess.run waited for the program with no limit after its kill: one stuck in the kernel wedged the helper's
    one-request loop for good, and every cancel went unanswered."""
    stuck = NoKill(monkeypatch)
    monkeypatch.setattr(helper, "COMMAND_TIMEOUT", 0.5)
    try:
        started = time.monotonic()
        code, _, err = helper._system(["sleep", "30"])
        assert code == 124 and "timed out" in err and stuck.procs
        assert time.monotonic() - started < 0.5 + helper.END_WAIT + 3
    finally:
        stuck.end()


@needs_sleep
def test_commands_still_answer_as_before():
    assert helper._system(["sh", "-c", "echo out; echo err >&2; exit 3"]) == (3, "out\n", "err\n")
    assert helper._system(["no-such-program-anywhere"])[0] == 127


@needs_sleep
def test_fstrim_ends_at_the_apps_cancel(cancel_for):
    """fstrim (up to 900 s) couldn't be cancelled: the TRIM test's or Deleted file names' Stop waited for it."""
    cancel_for(7)
    started = time.monotonic()
    with pytest.raises(helper.Stopped):
        helper._trim_command(["sleep", "30"])
    assert time.monotonic() - started < 5


@needs_sleep
def test_the_password_prompt_ends_at_the_apps_cancel(cancel_for):
    """pkcheck stood for up to CONSENT_WAIT (300 s), whatever the app did: now the app can withdraw it."""
    cancel_for(9)
    started = time.monotonic()
    with pytest.raises(helper.Stopped):
        helper._pkcheck_command(["sleep", "30"])
    assert time.monotonic() - started < 5


@needs_sleep
def test_the_traffic_monitor_that_wont_end_is_let_go_of(monkeypatch):
    monkeypatch.setattr(helper, "MONITOR_END_WAIT", 0.3)
    stuck = NoKill(monkeypatch)
    mon = helper._Monitor.__new__(helper._Monitor)
    mon.out = os.fdopen(os.memfd_create("t"), "w+b")
    mon.proc = subprocess.Popen(["sleep", "30"])
    try:
        started = time.monotonic()
        assert mon.stop() == ""
        assert time.monotonic() - started < 0.3 + helper.END_WAIT + 3
    finally:
        stuck.end(mon.proc)


@needs_sleep
def test_a_watch_that_wont_end_is_let_go_of(monkeypatch, tmp_path):
    monkeypatch.setattr(helper, "WATCH_MOUNT_DIR", str(tmp_path / "watch"))
    monkeypatch.setattr(helper, "WATCH_GONE_WAIT", 0.3)
    stuck = NoKill(monkeypatch)
    proc = subprocess.Popen(["sh", "-c", "trap '' TERM HUP; sleep 30"], stdin=subprocess.PIPE, text=True)
    monkeypatch.setitem(helper._WATCH, "proc", proc)
    try:
        started = time.monotonic()
        helper._watch_forget()
        assert time.monotonic() - started < 0.3 + helper.END_WAIT + 3 and not helper._WATCH
    finally:
        stuck.end(proc)


# ------------------------------------------------------------------ the request's deadline (finding 12)

@pytest.fixture
def root(tmp_path, monkeypatch):
    r = tmp_path / "root"
    r.mkdir()
    monkeypatch.setattr(helper, "ROOT", str(r))
    system = FakeSystem()
    monkeypatch.setattr(helper, "RUN", system)
    system.mounts(monkeypatch, r)
    return r


def ask(action, until, **args):
    return helper.handle(json.dumps({"id": 1, "action": action, "args": args, "until": until}))


def test_a_request_the_app_has_given_up_on_is_never_begun(root):
    """Queued behind a request that ran long, a change was applied after the app had said it had no answer."""
    helper.RUN.units = {"ssh.service": ["enabled", "active"]}
    reply = ask("set_service", time.monotonic() - 1, unit="ssh.service", enable=False, start=False)
    assert not reply["ok"] and reply["timed_out"] and "wasn't begun" in reply["error"]
    assert helper.RUN.units["ssh.service"] == ["enabled", "active"] and helper.RUN.calls == []


def test_no_change_is_started_that_couldnt_finish_before_the_app_stops_waiting(root):
    helper.RUN.units = {"ssh.service": ["enabled", "active"]}
    reply = ask("set_service", time.monotonic() + 5, unit="ssh.service", enable=False, start=False)
    assert not reply["ok"] and reply["timed_out"] and "wasn't run" in reply["error"]
    assert helper.RUN.units["ssh.service"] == ["enabled", "active"]
    assert not [c for c in helper.RUN.calls if c[1] in ("disable", "stop", "mask")]
    # with time enough, the same request is made as before
    assert ask("set_service", time.monotonic() + 120, unit="ssh.service", enable=False, start=False)["ok"]
    assert helper.RUN.units["ssh.service"] == ["disabled", "inactive"]


def test_a_change_cut_short_by_its_deadline_is_journalled_as_any_failure_part_way(root, monkeypatch):
    """The first command ran (slowly); the next one wasn't started: what the first changed is recorded, with its
    change id, so it can be put back."""
    monkeypatch.setattr(helper, "COMMAND_TIMEOUT", 1.0)
    monkeypatch.setattr(helper, "REPLY_MARGIN", 0.0)
    system = helper.RUN
    system.units = {"avahi-daemon.service": ["enabled", "active"]}

    def slow(argv):
        if argv[:2] == ["systemctl", "disable"]:
            time.sleep(1.2)
        return system(argv)
    slow.units, slow.calls = system.units, system.calls
    monkeypatch.setattr(helper, "RUN", slow)
    reply = ask("set_service", time.monotonic() + 2.0, unit="avahi-daemon.service", enable=False, start=False,
                mask=True)
    assert not reply["ok"] and reply["timed_out"] and reply.get("change_id")
    assert "recorded" in reply["error"] and system.units["avahi-daemon.service"][0] == "disabled"
    assert not [c for c in system.calls if c[1] == "mask"]
    journal = json.loads((root / f"var/lib/daprivacyscanner/changes/{reply['change_id']}.json").read_text())
    assert journal["state"] == "failed"


def test_long_reads_stop_once_the_app_has_stopped_waiting(monkeypatch):
    monkeypatch.setattr(helper, "DEADLINE", time.monotonic() - 1)
    with pytest.raises(helper.TooLate):
        helper._check_cancel()
    monkeypatch.setattr(helper, "DEADLINE", None)
    helper._check_cancel()


# ------------------------------------------------------------------ cancels between pieces and folders (finding 16)

def test_a_failing_drives_retries_look_for_the_apps_cancel(cancel_for, monkeypatch, tmp_path):
    """A window the drive can't read is retried in pieces, each taking seconds on a failing drive: Stop was looked for
    only once all of them had been tried."""
    import errno
    tried = []

    def preadv(fd, bufs, pos):
        tried.append(pos)
        raise OSError(errno.EIO, "I/O error")
    monkeypatch.setattr(helper.os, "preadv", preadv)
    cancel_for(3)
    with pytest.raises(helper.Stopped):
        helper._read_window(0, bytearray(16 * helper.TRIM_PIECE), 0, 16 * helper.TRIM_PIECE)
    assert len(tried) <= 2                                   # the whole window, then not every piece


def test_the_folder_walk_looks_for_the_apps_cancel(cancel_for, monkeypatch, tmp_path):
    top = tmp_path / "top"
    for i in range(3 * helper.WALK_CANCEL_EVERY):
        (top / f"d{i}").mkdir(parents=True)
    monkeypatch.setattr(helper, "ROOT", "")
    monkeypatch.setattr(helper, "BTRFS_TREE_ID", lambda fd: 5)
    monkeypatch.setattr(helper, "GENERATION", lambda fd: None)
    cancel_for(4)
    with pytest.raises(helper.Stopped):
        helper._walk_folders_as(str(top), os.getuid(), set(os.getgroups()), True, False)
    monkeypatch.setattr(helper, "INPUT", None)
    dirs, _, full, _ = helper._walk_folders_as(str(top), os.getuid(), set(os.getgroups()), True, False)
    assert len(dirs) == 3 * helper.WALK_CANCEL_EVERY + 1 and not full
