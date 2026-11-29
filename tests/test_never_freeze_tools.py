"""The never-freeze rule in the tools: Remove metadata, Try an app's prepare, the browser's set-up and the small
programs the sandboxes run. Every Stop gives control back within seconds, a program killed isn't waited for without a
limit, and nothing a stopped piece of work made is kept (the working copies of the user's files above all)."""

from __future__ import annotations

import fcntl
import json
import os
import shutil
import threading
import time
from pathlib import Path

import pytest

from daprivacyscanner.host import CommandResult, Host, SystemRunner, TIMED_OUT
from daprivacyscanner.tools import metadata as M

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
