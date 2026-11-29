"""The never-freeze rule in the tools: Remove metadata, Try an app's prepare, the browser's set-up and the small
programs the sandboxes run. Every Stop gives control back within seconds, a program killed isn't waited for without a
limit, and nothing a stopped piece of work made is kept (the working copies of the user's files above all)."""

from __future__ import annotations

import fcntl
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tarfile
import threading
import time
from pathlib import Path

import pytest

from daprivacyscanner import history
from daprivacyscanner.host import CommandResult, FakeRunner, Host, Stopped, SystemRunner, TIMED_OUT
from daprivacyscanner.tools import kept as K
from daprivacyscanner.tools import metadata as M
from daprivacyscanner.tools import torgate, trial, xfocus

from conftest import make_host
from test_server_tools import H, app_for, host  # noqa: F401 - the fixture

SRC = Path(__file__).resolve().parents[1] / "src" / "daprivacyscanner" / "tools"


def slow_program(folder: Path, name: str, seconds: int = 30) -> None:
    """A program of that name that takes `seconds`: mat2 or exiftool on a batch of large files."""
    folder.mkdir(parents=True, exist_ok=True)
    p = folder / name
    p.write_text(f"#!/bin/sh\nexec sleep {seconds}\n")
    p.chmod(0o755)


def real_host(tmp_path: Path, bindir: Path) -> Host:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "HOME": str(home)}
    return Host(home=home, environ=env, runner=SystemRunner(env), root=Path("/"), uid=os.getuid())


def after(seconds: float):
    t0 = time.monotonic()
    return lambda: time.monotonic() - t0 > seconds


# ------------------------------------------------------------------ Remove metadata (finding 6)

@pytest.mark.skipif(not shutil.which("sleep"), reason="needs sleep")
def test_stop_ends_mat2_under_way_and_keeps_nothing_of_its_batch(tmp_path, monkeypatch):
    """Stop was looked at only between batches of 40 (a mat2 batch could take 1,500 s), and the batch's copies were
    still written after it. Now mat2 is ended at once, and nothing of its batch is kept."""
    bindir = tmp_path / "bin"
    slow_program(bindir, "mat2")
    host = real_host(tmp_path, bindir)
    monkeypatch.setattr(M, "_sandbox_state", lambda h: ("bubblewrap (bwrap) isn't installed.", True))
    pic = host.home / "a.jpg"
    pic.write_bytes(b"\xff\xd8x")
    started = time.monotonic()
    with pytest.raises(M.Stopped) as e:
        M.clean_many(host, [M.Chosen(pic)], stop=after(0.5))
    assert time.monotonic() - started < 5
    assert e.value.run is not None and e.value.run.results == []
    assert sorted(p.name for p in host.home.iterdir()) == ["a.jpg"], "no cleaned copy, no working folder left"


@pytest.mark.skipif(not shutil.which("sleep"), reason="needs sleep")
def test_stop_ends_a_reading_batch_at_once(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    slow_program(bindir, "exiftool")
    host = real_host(tmp_path, bindir)
    monkeypatch.setattr(M, "_sandbox_state", lambda h: ("bubblewrap (bwrap) isn't installed.", True))
    f = host.home / "a.pdf"
    f.write_bytes(b"%PDF")
    started = time.monotonic()
    with pytest.raises(M.Stopped):
        M.show_many(host, [f], stop=after(0.5))
    assert time.monotonic() - started < 5


def test_the_retries_after_a_failed_run_look_at_stop(tmp_path):
    """A mat2 run that fails without naming a file is followed by one run per file: those ran without looking at
    Stop, 40 of them for a batch."""
    host = make_host(tmp_path, installed=("mat2",), home_files={"a.jpg": "x", "b.jpg": "x", "c.jpg": "x"})
    M._SANDBOX.clear()
    pressed = {"stop": False}

    def mat2(argv):
        pressed["stop"] = True                      # Stop pressed while the first run was under way
        return CommandResult(tuple(argv), 1, "", "Traceback (most recent call last):\nboom\n")
    host.runner.handlers["mat2"] = mat2
    files = [M.Chosen(host.home / n) for n in ("a.jpg", "b.jpg", "c.jpg")]
    with pytest.raises(M.Stopped):
        M.clean_many(host, files, stop=lambda: pressed["stop"])
    assert len([c for c in host.runner.calls if c[0] == "mat2"]) == 1
    assert sorted(p.name for p in host.home.iterdir()) == ["a.jpg", "b.jpg", "c.jpg"]
    M._SANDBOX.clear()


def test_listing_a_folder_looks_at_stop_for_every_name(tmp_path):
    d = tmp_path / "many"
    d.mkdir()
    for i in range(50):
        (d / f"{i}.jpg").write_text("x")
    seen = {"n": 0}

    def stop():
        seen["n"] += 1
        return seen["n"] > 10
    with pytest.raises(M.Stopped):
        M.collect([d], stop=stop)
    assert M.collect([d]).files                     # without a Stop, as before


def test_a_working_copy_stops_between_its_mebibytes_and_leaves_nothing(tmp_path):
    src = tmp_path / "big.mkv"
    src.write_bytes(b"x" * (3 << 20))
    work = tmp_path / "work"
    work.mkdir()
    calls = {"n": 0}

    def stop():
        calls["n"] += 1
        return calls["n"] > 1
    st = src.stat()
    with pytest.raises(M.Stopped):
        M._working_copy(M.Chosen(src, None, (st.st_dev, st.st_ino)), work, stop=stop)
    assert not list(work.iterdir())


def test_stop_lets_go_of_a_clean_up_that_doesnt_answer(cat, host, monkeypatch):  # noqa: F811
    """A read of a share that has gone never comes back to look at Stop: the job stayed "running", and the page with
    it. Now it is let go of STOP_GRACE seconds after Stop, and what was cleaned before is listed."""
    from daprivacyscanner import server
    monkeypatch.setattr(server, "STOP_GRACE", 0.5)
    release = threading.Event()
    monkeypatch.setattr(M, "collect", lambda *a, **k: release.wait(60) and M.Selection())
    f = host.home / "Downloads/a.jpg"
    f.write_text("x")
    try:
        with app_for(cat, host) as c:
            assert c.post("/api/tools/metadata/clean", headers=H, json={"paths": [str(f)]}).status_code == 200
            time.sleep(0.2)
            c.post("/api/tools/metadata/stop", headers=H)
            started = time.monotonic()
            while time.monotonic() - started < 5:
                job = c.get("/api/tools/metadata/job", headers=H).json()["job"]
                if job["state"] != "running":
                    break
                time.sleep(0.1)
            assert job["state"] == "stopped" and time.monotonic() - started < 3
            assert job["result"]["cleaned"] == 0
    finally:
        release.set()


# ------------------------------------------------------------------ working copies left behind (finding 15)

def test_quitting_removes_the_working_copies_of_a_clean_up_under_way(tmp_path):
    """Hidden .daprivacyscanner-cleaning-* folders hold full copies of the user's files, every tag in them: quitting
    mid-clean left them there, and nothing removed them."""
    work = M._remember(Path(M.tempfile.mkdtemp(prefix=M.WORK_PREFIX, dir=tmp_path)))
    (work / "photo.jpg").write_text("GPS: 51.5, -0.1")
    assert M.remove_working_copies() >= 1
    assert not work.exists() and str(work) not in M._MADE


def test_the_next_start_removes_what_an_ended_copy_left_and_never_a_running_copys(tmp_path):
    lists = M._lists_dir()
    assert lists is not None, "the tests' runtime folder (conftest)"
    gone, running = (Path(M.tempfile.mkdtemp(prefix=M.WORK_PREFIX, dir=tmp_path)) for _ in range(2))
    not_ours = tmp_path / "Documents"
    not_ours.mkdir()
    (lists / "999999-ended.list").write_text(json.dumps(str(gone)) + "\n" + json.dumps(str(not_ours)) + "\n")
    held = lists / "999998-running.list"
    held.write_text(json.dumps(str(running)) + "\n")
    fd = os.open(held, os.O_RDWR)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)            # a copy of the app that is still running
    try:
        assert M.clear_leftovers() == 1
        assert not gone.exists() and not (lists / "999999-ended.list").exists()
        assert running.exists() and held.exists()
        assert not_ours.exists(), "only a folder of the app's own name, never another a list names"
    finally:
        os.close(fd)
        held.unlink()


def test_a_clean_up_lists_its_working_folders_while_it_runs_and_forgets_them_after(tmp_path):
    host = make_host(tmp_path, installed=("mat2",), home_files={"a.jpg": "x"})
    M._SANDBOX.clear()
    listed = []

    def mat2(argv):
        listed.append(set(M._MADE))
        Path(argv[-1]).with_name("a.cleaned.jpg").write_text("x")
        return CommandResult(tuple(argv), 0)
    host.runner.handlers["mat2"] = mat2
    run = M.clean_many(host, [M.Chosen(host.home / "a.jpg")], check_after=False)
    assert run.results[0].ok
    assert listed and any(Path(p).name.startswith(M.WORK_PREFIX) for p in listed[0])
    assert not any(p in M._MADE for p in listed[0])
    M._SANDBOX.clear()


# ------------------------------------------------------------------ the tools' sandbox probe

def test_a_probe_that_timed_out_isnt_kept_and_never_runs_a_tool_unsandboxed(tmp_path, monkeypatch):
    """A transient failure of bubblewrap's probe was kept for the session: every tool then ran unsandboxed."""
    host = make_host(tmp_path, installed=("exiftool", "bwrap"), home_files={"a.jpg": "x"})
    M._SANDBOX.clear()
    monkeypatch.setattr(M, "UNSURE_KEPT", 0.0)
    answer = {"probe": CommandResult((), TIMED_OUT, "", "timed out after 20 s")}
    seen = []

    def bwrap(argv):
        inner = list(argv)[list(argv).index("--") + 1:]
        if inner == ["/usr/bin/true"]:
            return answer["probe"]
        seen.append(inner)
        return CommandResult(tuple(argv), 0, "[]")
    host.runner.handlers["bwrap"] = bwrap
    meta = M.show(host, host.home / "a.jpg")
    assert "couldn't be checked" in meta.error
    assert not [c for c in host.runner.calls if c[0] == "exiftool"], "never run unsandboxed for it"
    answer["probe"] = CommandResult((), 0, "")
    M.show(host, host.home / "a.jpg")
    assert seen and seen[-1][0] == "exiftool", "asked again, and sandboxed once it answered"
    M._SANDBOX.clear()


# ------------------------------------------------------------------ Try an app's prepare (finding 14)

class _NoKill:
    def __init__(self, monkeypatch):
        self.procs = []
        monkeypatch.setattr(subprocess.Popen, "kill", lambda p: self.procs.append(p))

    def end(self):
        for p in self.procs:
            try:
                os.kill(p.pid, signal.SIGKILL)
                p.wait(5)
            except Exception:  # noqa: BLE001
                pass


@pytest.mark.skipif(not shutil.which("sleep"), reason="needs sleep")
def test_an_unpacker_killed_at_stop_that_doesnt_go_isnt_waited_for(monkeypatch):
    """subprocess.run(timeout=900) waited for the unpacker with no limit after its kill: one stuck reading an archive
    on a share that had gone kept Try an app, and its lock, for good. And it had no Stop."""
    from daprivacyscanner.host import END_WAIT
    stuck = _NoKill(monkeypatch)
    try:
        started = time.monotonic()
        with pytest.raises(Stopped):
            trial.unpack_run(["sleep", "30"], timeout=900, stop=after(0.3), stderr=subprocess.PIPE)
        assert stuck.procs and time.monotonic() - started < 0.3 + END_WAIT + 3
        started = time.monotonic()
        with pytest.raises(subprocess.TimeoutExpired):
            trial.unpack_run(["sleep", "30"], timeout=0.3, stderr=subprocess.PIPE)
        assert time.monotonic() - started < 0.3 + END_WAIT + 3
    finally:
        stuck.end()


def test_copying_a_file_in_stops_and_leaves_no_part(tmp_path):
    src = tmp_path / "big.AppImage"
    src.write_bytes(b"x" * (3 << 20))
    dest = tmp_path / "copy"
    calls = {"n": 0}

    def stop():
        calls["n"] += 1
        return calls["n"] > 1
    with pytest.raises(Stopped):
        trial.copy_stoppable(src, dest, stop)
    assert not dest.exists()


def _trial_host(tmp_path, monkeypatch):
    from daprivacyscanner.tools import sandbox
    root = tmp_path / "root"
    (root / "home/a/Downloads").mkdir(parents=True)
    (root / "proc/self").mkdir(parents=True)
    (root / "proc/self/mounts").write_text("/dev/sda2 / ext4 rw 0 0\n")
    host = Host(home=root / "home/a", environ={"HOME": str(root / "home/a")}, runner=FakeRunner(), root=root,
                uid=os.getuid())
    monkeypatch.setattr(trial, "places", lambda h: [{"id": "disk", "words": "On the disk", "free": 4 << 30,
                                                    "noexec": False, "folder": str(tmp_path / "trials/daprivacyscanner-trial")},
                                                   {"id": "memory", "words": "In memory", "free": 4 << 30,
                                                    "noexec": False, "folder": str(tmp_path / "rt/daprivacyscanner-trial")}])
    monkeypatch.setattr(sandbox, "program", lambda h, n: "/usr/bin/bwrap")
    return host


def test_a_prepare_stopped_under_way_removes_its_folder(tmp_path, monkeypatch):
    host = _trial_host(tmp_path, monkeypatch)
    src = host.home / "Downloads/a.tar.gz"
    src.write_bytes(b"\x1f\x8b\x08" + b"\0" * 20)
    seen = {}

    def run(argv, **kw):
        seen["stop"] = kw.get("stop")
        raise Stopped()
    with pytest.raises(Stopped):
        trial.prepare_file(host, src, "disk", run=run, stop=lambda: True)
    assert seen["stop"] is not None, "the unpacker is given the Stop"
    assert not list((tmp_path / "trials").rglob("*")) or not any(
        p.is_dir() and p.parent.name == "daprivacyscanner-trial" for p in (tmp_path / "trials").rglob("*"))


def test_preparing_has_a_stop_and_never_holds_start_stop_or_discard(cat, tmp_path, monkeypatch):
    """Prepare held trial_lock for as long as copying or unpacking took (15 minutes at most), which Start, Stop and
    Discard need too, and it had no Stop. Now its Stop gives control back within STOP_GRACE, and nothing is kept."""
    from daprivacyscanner import server
    monkeypatch.setattr(server, "STOP_GRACE", 0.5)
    host = _trial_host(tmp_path, monkeypatch)
    src = host.home / "Downloads/tool.AppImage"
    src.write_bytes(b"\x7fELF" + b"\0" * 100)
    release = threading.Event()
    made = []

    def stuck(h, path, where, stop=None, **kw):
        made.append(1)
        release.wait(60)                          # a copy from a share that has gone
        raise Stopped()
    monkeypatch.setattr(trial, "prepare_file", stuck)
    try:
        with app_for(cat, host) as c:
            answer: dict = {}
            t = threading.Thread(target=lambda: answer.update(r=c.post(
                "/api/tools/trial/prepare", headers=H, json={"path": str(src), "where": "disk"})))
            t.start()
            for _ in range(50):
                if made:
                    break
                time.sleep(0.05)
            started = time.monotonic()
            assert c.post("/api/tools/trial/stop", headers=H).status_code == 200      # not held by the prepare
            assert c.post("/api/tools/trial/prepare", headers=H, json={"path": str(src)}).status_code == 409
            assert c.post("/api/tools/trial/prepare/stop", headers=H).json() == {"stopping": True}
            t.join(10)
            assert answer["r"].json() == {"trial": None, "stopped": True}
            assert time.monotonic() - started < 4
            assert c.get("/api/tools/trial", headers=H).json()["trial"] is None
    finally:
        release.set()


@pytest.mark.skipif(sys.version_info >= (3, 14) or not shutil.which("sh"), reason="the zstd branch is for Python < 3.14")
def test_the_unpacker_doesnt_wait_for_good_on_its_decompressor(tmp_path):
    """The unpacker waited for zstd (or dpkg-deb) with no limit once it had read its output."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        info = tarfile.TarInfo("hello.txt")
        info.size = 2
        t.addfile(info, io.BytesIO(b"hi"))
    tar = tmp_path / "a.tar"
    tar.write_bytes(buf.getvalue())
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "zstd").write_text(f"#!/bin/sh\ncat '{tar}'\nexec >&-\nexec sleep 30\n")
    (bindir / "zstd").chmod(0o755)
    src = tmp_path / "a.tar.zst"
    src.write_bytes(b"\x28\xb5\x2f\xfd" + b"\0" * 16)
    out = tmp_path / "out"
    out.mkdir()
    script = trial.UNPACK.replace("WAIT = 30", "WAIT = 1")
    started = time.monotonic()
    r = subprocess.run([sys.executable, "-I", "-c", script, str(src), str(out), str(1 << 30), "1000"],
                       env={"PATH": f"{bindir}:/usr/bin:/bin"}, capture_output=True, timeout=60)
    assert time.monotonic() - started < 10, r.stderr
    assert (out / "hello.txt").read_bytes() == b"hi"


# ------------------------------------------------------------------ the browser's set-up

def test_a_stop_after_unpacking_removes_what_was_unpacked_and_keeps_nothing(cat, host, monkeypatch):  # noqa: F811
    """The set-up went on after unpacking whatever Stop said, to its presets and to keeping the download."""
    from daprivacyscanner.tools import browser as B
    from test_browser_kept import download, kept_dir, tor_net
    from test_browser_tool import good, open_ramdisk
    monkeypatch.setattr(B.platform, "machine", lambda: "x86_64")
    good(monkeypatch)
    disk = open_ramdisk(host)
    real = B.unpack

    def unpack(host, archive, b, job):
        target = real(host, archive, b, job)
        job["cancel"] = True                          # Stop pressed as it finished
        return target
    monkeypatch.setattr(B, "unpack", unpack)
    with app_for(cat, host, make_net=tor_net) as c:
        job = download(c, keep=True)
    assert job["state"] == "stopped" and "removed" in job["error"], job["error"]
    assert not (disk / "tor-browser").exists() and not kept_dir(host).exists()


def test_keeping_a_download_stops_before_it_is_put_in_place(tmp_path):
    from daprivacyscanner.tools import browser as B
    host = make_host(tmp_path)
    archive = tmp_path / "tor-browser-linux-x86_64-15.0.24.tar.xz"
    archive.write_bytes(b"x" * 100)
    archive.with_name(archive.name + ".asc").write_bytes(b"sig")
    with pytest.raises(K.KeepError, match="stopped"):
        K.keep(host, B.BROWSERS["tor"], archive, lambda h, p: {}, stop=lambda: True)
    assert not (K.folder(host) / "tor").exists() and not [p for p in K.folder(host).iterdir()]


# ------------------------------------------------------------------ the small programs the sandboxes run

def test_the_gate_lets_go_of_a_process_its_kill_doesnt_end():
    class Stuck:
        killed = False

        def poll(self):
            return None

        def terminate(self):
            pass

        def kill(self):
            self.killed = True

        def wait(self, timeout=None):
            threading.Event().wait(30 if timeout is None else timeout)
            raise subprocess.TimeoutExpired("tor", timeout or 30)
    p = Stuck()
    started = time.monotonic()
    torgate.stop(p, wait=0.2)
    assert p.killed and time.monotonic() - started < 0.2 + torgate.END_WAIT + 2


@pytest.mark.skipif(not shutil.which("sh"), reason="needs sh")
def test_the_focus_keeper_ends_a_xephyr_that_doesnt_end_when_told(tmp_path):
    """It passed SIGTERM on to Xephyr and then waited for it with no limit."""
    fake = tmp_path / "Xephyr"
    fake.write_text(f"#!/bin/sh\nexec {sys.executable} -c 'import signal, time; "
                    "signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)'\n")
    fake.chmod(0o755)
    auth = tmp_path / "auth"
    auth.write_bytes(b"")
    p = subprocess.Popen([sys.executable, "-I", str(SRC / "xfocus.py"), str(fake), ":987", "-auth", str(auth)],
                         stderr=subprocess.DEVNULL)
    try:
        time.sleep(1.0)
        p.send_signal(signal.SIGTERM)
        p.wait(xfocus.ENDING + xfocus.END_WAIT + 5)
    finally:
        if p.poll() is None:
            p.kill()
            p.wait(5)
    assert p.returncode is not None


# ------------------------------------------------------------------ History's lock

def test_historys_lock_is_waited_for_with_a_limit(tmp_path):
    """An flock with no limit: a process holding it that had stopped held every fix and revert with it."""
    d = tmp_path / "state"
    d.mkdir()
    fd = os.open(d / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    got: dict = {}

    def take():
        try:
            with history.locked(d, wait=0.5):
                got["took"] = True
        except history.Busy as e:
            got["busy"] = e
    t = threading.Thread(target=take, daemon=True)
    try:
        t.start()
        t.join(5)
        assert not t.is_alive() and "busy" in got and isinstance(got["busy"], OSError)
    finally:
        os.close(fd)
    with history.locked(d, wait=0.5):                     # free again: as before
        pass
