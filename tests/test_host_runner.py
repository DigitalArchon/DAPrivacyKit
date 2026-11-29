"""The command runner: a command that times out ends the call, even when something it started holds its output."""

import shutil
import time

import pytest

from daprivacyscanner.host import TIMED_OUT, SystemRunner


@pytest.mark.skipif(not shutil.which("sh") or not shutil.which("sleep"), reason="needs sh and sleep")
def test_a_timed_out_command_whose_child_holds_its_output_doesnt_hold_the_caller():
    """After the kill the runner drained the pipes with no limit: a child the command started (here a background
    sleep) kept them open, and the scan waited for it."""
    started = time.monotonic()
    r = SystemRunner().run(["sh", "-c", "sleep 30 & sleep 30"], timeout=0.5)
    assert r.returncode == TIMED_OUT
    assert time.monotonic() - started < 15


class _NoKill:
    """Popen.kill that does nothing: the child stands for one stuck in the kernel on a network share that has gone
    (a hard NFS mount, a FUSE filesystem whose program died), which no signal ends until the share answers."""

    def __init__(self, monkeypatch):
        import subprocess
        self.procs = []
        monkeypatch.setattr(subprocess.Popen, "kill", lambda p: self.procs.append(p))

    def end(self):
        import os
        import signal
        for p in self.procs:
            try:
                os.kill(p.pid, signal.SIGKILL)
                p.wait(5)
            except (OSError, Exception):  # noqa: BLE001
                pass


@pytest.mark.skipif(not shutil.which("sleep"), reason="needs sleep")
def test_a_command_killed_at_its_timeout_that_doesnt_go_isnt_waited_for(monkeypatch):
    """`with Popen(...)` waited for the program with no limit after the kill (its exit), so a command stuck on a share
    that has gone held a check, a fix or a tool for good: now it is let go END_WAIT after the kill."""
    from daprivacyscanner.host import END_WAIT
    stuck = _NoKill(monkeypatch)
    try:
        started = time.monotonic()
        r = SystemRunner().run(["sleep", "30"], timeout=0.5)
        took = time.monotonic() - started
        assert r.returncode == TIMED_OUT
        assert stuck.procs                      # it was told to end
        assert took < 0.5 + END_WAIT + 3
    finally:
        stuck.end()


@pytest.mark.skipif(not shutil.which("sleep"), reason="needs sleep")
def test_stop_ends_a_command_under_way_at_once():
    """host.run had no Stop: the scan's, the online tests' or Remove metadata's Stop waited for the command (apt-get
    update for up to 600 s, an exiftool batch for 700 s) to end by itself."""
    from daprivacyscanner.host import Stopped
    started = time.monotonic()
    with pytest.raises(Stopped):
        SystemRunner().run(["sleep", "30"], timeout=60, stop=lambda: time.monotonic() - started > 0.5)
    assert time.monotonic() - started < 5


@pytest.mark.skipif(not shutil.which("sleep"), reason="needs sleep")
def test_a_stopped_command_that_doesnt_go_isnt_waited_for(monkeypatch):
    from daprivacyscanner.host import END_WAIT, Stopped
    stuck = _NoKill(monkeypatch)
    try:
        started = time.monotonic()
        with pytest.raises(Stopped):
            SystemRunner().run(["sleep", "30"], timeout=60, stop=lambda: time.monotonic() - started > 0.3)
        assert stuck.procs
        assert time.monotonic() - started < 0.3 + END_WAIT + 3
    finally:
        stuck.end()


def test_the_hosts_stop_reaches_every_command_and_a_stopped_one_answers_nothing(tmp_path):
    from daprivacyscanner.host import FakeRunner, Host, Stopped
    runner = FakeRunner({"true": ""})
    flag = {"stop": False}
    host = Host(tmp_path, {}, runner, stop=lambda: flag["stop"])
    assert host.run("true").ok and not host.stopped()
    flag["stop"] = True
    assert host.stopped()
    with pytest.raises(Stopped):
        host.run("true")
    assert runner.calls == [("true",)]


def test_a_runner_that_takes_no_stop_still_runs_without_one(tmp_path):
    """Runners tests put in place take only argv and timeout: Host.run hands `stop` on only when there is one."""
    from daprivacyscanner.host import CommandResult, Host

    class Plain:
        def run(self, argv, timeout):
            return CommandResult(tuple(argv), 0, "ok")

        def which(self, name):
            return True
    assert Host(tmp_path, {}, Plain()).run("x").stdout == "ok"


@pytest.mark.skipif(not shutil.which("sh"), reason="needs sh")
def test_a_command_still_gives_its_output_and_status():
    r = SystemRunner().run(["sh", "-c", "echo out; echo err >&2; exit 3"], timeout=10, stop=lambda: False)
    assert (r.returncode, r.stdout, r.stderr) == (3, "out\n", "err\n")


@pytest.mark.skipif(not shutil.which("sleep"), reason="needs sleep")
def test_run_process_doesnt_wait_for_good_for_a_program_killed_at_its_timeout(monkeypatch):
    """subprocess.run(timeout=) waits for the killed program with no limit (the app's --schedule used it)."""
    import subprocess

    from daprivacyscanner.host import END_WAIT, run_process
    stuck = _NoKill(monkeypatch)
    try:
        started = time.monotonic()
        with pytest.raises(subprocess.TimeoutExpired):
            run_process(["sleep", "30"], timeout=0.5)
        assert stuck.procs and time.monotonic() - started < 0.5 + END_WAIT + 3
    finally:
        stuck.end()
    assert run_process(["sh", "-c", "exit 4"], timeout=10).returncode == 4


def test_ending_a_program_ends_what_it_started_too():
    """Remove metadata's Stop killed exiftool's sandbox (bwrap) only: the sandbox's own child, stuck in its set-up on a
    network share that had gone (an fstat of the file bound in, a killable wait), has no parent-death signal yet and a
    session of its own (--new-session), so it stayed until the share came back (lab's CachyOS VM, 2026-11-29)."""
    import os
    import subprocess

    from daprivacyscanner.host import end_process
    p = subprocess.Popen(["sh", "-c", "setsid sleep 60 & echo $!; wait"], stdout=subprocess.PIPE, text=True)
    child = int(p.stdout.readline())

    def alive(pid):
        try:
            with open(f"/proc/{pid}/stat") as f:
                return f.read().rsplit(")", 1)[1].split()[0] not in ("Z", "X")
        except OSError:
            return False
    assert alive(child)
    end_process(p)
    deadline = time.monotonic() + 5
    while alive(child) and time.monotonic() < deadline:
        time.sleep(0.05)
    try:
        assert not alive(child)
    finally:
        if alive(child):
            os.kill(child, 9)
