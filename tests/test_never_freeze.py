"""The never-freeze rule: every wait has a limit, a Stop gives control back within seconds, and what doesn't answer
(a network share that has gone, a program that hangs) is let go of. A share is simulated: a look at a path that blocks
until the test ends, or a "remote" mount whose probe doesn't answer."""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from daprivacyscanner import remote
from daprivacyscanner.host import FakeRunner, Host, Stopped
from daprivacyscanner.server import create_app

H = {"X-Token": "t0ken"}


@pytest.fixture
def host(tmp_path):
    root = tmp_path / "root"
    home = root / "home/alice"
    (home / "Downloads").mkdir(parents=True)
    (root / "proc/self").mkdir(parents=True)
    (root / "proc/self/mounts").write_text("/dev/sda2 / ext4 rw 0 0\n")
    os.symlink("self/mounts", root / "proc/mounts")
    return Host(home=home, environ={"HOME": str(home)}, runner=FakeRunner(), root=root, uid=os.getuid())


@pytest.fixture
def hang():
    """A look that never answers until the test ends (a thread stuck on a share that has gone)."""
    release = threading.Event()
    yield lambda *a, **k: release.wait(60) and None
    release.set()


# ------------------------------------------------------------------ remote.py

def test_the_mount_table_says_which_paths_are_on_a_network_share():
    info = ("22 1 8:2 / / rw - ext4 /dev/sda2 rw\n"
            "40 22 0:50 / /mnt/nas rw - nfs4 nas:/export rw\n"
            "41 22 0:51 / /home/alice/Cloud\\040Drive rw - fuse.rclone gdrive: rw\n"
            "42 22 8:17 / /media/alice/USB rw - fuseblk /dev/sdb1 rw\n")
    assert remote.is_remote("/mnt/nas/films/a.mkv", info)
    assert remote.is_remote("/home/alice/Cloud Drive/x", info)
    assert not remote.is_remote("/media/alice/USB/x", info)          # NTFS through FUSE: a local disk
    assert not remote.is_remote("/mnt/nasty", info) and not remote.is_remote("/home/alice", info)
    assert remote.network_fs("cifs") and remote.network_fs("fuse.sshfs") and not remote.network_fs("btrfs")


def test_a_share_is_asked_by_a_process_of_its_own_ended_when_it_doesnt_answer(tmp_path, monkeypatch):
    assert remote.answers(tmp_path) and remote.answers(tmp_path / "not-there")
    slow = tmp_path / "slow-python"
    slow.write_text("#!/bin/sh\nexec sleep 30\n")
    slow.chmod(0o755)
    monkeypatch.setattr(remote.sys, "executable", str(slow))
    started = time.monotonic()
    assert remote.answers(tmp_path, timeout=0.5) is False
    assert time.monotonic() - started < 5


def test_in_time_lets_go_of_what_doesnt_answer_and_stops_at_once(hang):
    started = time.monotonic()
    with pytest.raises(remote.NoAnswer):
        remote.in_time(hang, timeout=0.3)
    with pytest.raises(Stopped):
        remote.in_time(hang, timeout=30, stop=lambda: time.monotonic() - started > 0.6)
    assert time.monotonic() - started < 3
    assert remote.in_time(lambda x: x * 2, 21, timeout=5) == 42
    with pytest.raises(KeyError):
        remote.in_time(lambda: {}["x"], timeout=5)


# ------------------------------------------------------------------ paths the user chose (finding 7)

def test_a_chosen_path_on_a_share_that_doesnt_answer_is_refused_at_once(host, monkeypatch):
    from daprivacyscanner.tools import pick
    monkeypatch.setattr(remote, "is_remote", lambda p, mountinfo=None: True)
    monkeypatch.setattr(remote, "answers", lambda p, timeout=remote.SHARE_WAIT: False)
    f = host.home / "Downloads" / "a.iso"
    f.write_bytes(b"x")
    with pytest.raises(pick.PathRefused, match="didn't answer"):
        pick.checked(str(f), host.home)
    # the choosers start in the home folder rather than on a share that has gone (the window's thread looks at it)
    (host.home / ".config").mkdir()
    (host.home / ".config/user-dirs.dirs").write_text('XDG_DOWNLOAD_DIR="$HOME/Downloads"\n')
    assert pick.downloads(host) == host.home


def test_a_look_at_a_chosen_path_never_holds_the_event_loop(host, hang, monkeypatch):
    """checked() ran on the event loop: a path on a share that had gone held every request, Stop and Quit included.
    Now it runs off the loop, for LOOK_WAIT seconds at most, and the loop goes on answering meanwhile."""
    from daprivacyscanner import server
    from daprivacyscanner.tools import pick
    monkeypatch.setattr(server, "LOOK_WAIT", 1.0)
    monkeypatch.setattr(pick, "resolved", hang)
    f = host.home / "Downloads" / "a.iso"
    f.write_bytes(b"x")
    from daprivacyscanner import catalogue
    cat = catalogue.load(Path(__file__).resolve().parents[1] / catalogue.CATALOGUE_NAME)
    with TestClient(create_app("t0ken", cat, make_host=lambda: host)) as c:
        answer: dict = {}
        t = threading.Thread(target=lambda: answer.update(
            r=c.post("/api/tools/verify", headers=H, json={"path": str(f)})))
        started = time.monotonic()
        t.start()
        time.sleep(0.2)
        other = c.get("/api/tools/metadata/job", headers=H)        # answered while the look waits
        assert other.status_code == 200 and time.monotonic() - started < 1.0
        t.join(10)
        assert answer["r"].status_code == 400 and "didn't answer" in answer["r"].json()["error"]
        assert time.monotonic() - started < 5


# ------------------------------------------------------------------ a timeout is "couldn't tell", never a pass (11)

def _through_runner(cat, check_id, scan):
    from daprivacyscanner.runner import Runner
    r = Runner(cat, scan.host, workers=1)
    return r.run_check(r.registry[check_id](cat[check_id]), scan)


def test_a_systemctl_that_doesnt_answer_is_couldnt_check_never_a_pass(cat, tmp_path):
    """systemctl_state returned "" on a timeout, and its 45 callers compared with "active": Bluetooth passed."""
    from daprivacyscanner.host import TIMED_OUT, CommandResult
    from daprivacyscanner.model import Status

    from conftest import make_host, make_scan
    host = make_host(tmp_path, env={"USER": "alice"}, files={"/sys/class/bluetooth/hci0/uevent": ""},
                     commands={"systemctl is-active bluetooth": CommandResult((), TIMED_OUT, "", "timed out after 15 s")})
    res = _through_runner(cat, "net.bluetooth", make_scan(host))
    assert res.status is Status.UNKNOWN and res.summary.startswith("Couldn't check")
    assert "systemctl is-active bluetooth didn't answer" in res.notes[0].text


def test_systemd_out_of_reach_is_couldnt_tell_and_a_missing_unit_still_reads_as_none(cat, tmp_path):
    from daprivacyscanner.checks._util import systemctl_state
    from daprivacyscanner.host import CommandResult, NoAnswer
    from daprivacyscanner.model import Status

    from conftest import make_host, make_scan
    bus = CommandResult((), 1, "", "Failed to connect to bus: Connection refused\n")
    gone = CommandResult((), 1, "", "Failed to get unit file state for whoopsie.service: No such file or directory\n")
    host = make_host(tmp_path, commands={"systemctl is-enabled whoopsie": bus, "systemctl is-enabled abrtd": gone})
    with pytest.raises(NoAnswer):
        systemctl_state(host, "is-enabled", "whoopsie")
    assert systemctl_state(host, "is-enabled", "abrtd") == ""
    # whoopsie read as off, so crash reporting passed
    assert _through_runner(cat, "tel.crash_reporters", make_scan(host)).status is Status.UNKNOWN


def test_resolvectl_that_times_out_isnt_read_as_nothing_announced(tmp_path):
    from daprivacyscanner.checks.network import resolved_links
    from daprivacyscanner.context import _llmnr_answers
    from daprivacyscanner.host import TIMED_OUT, CommandResult, NoAnswer

    from conftest import make_host
    host = make_host(tmp_path, commands={"resolvectl status": CommandResult((), TIMED_OUT, "", "timed out")})
    with pytest.raises(NoAnswer):
        resolved_links(host)
    assert _llmnr_answers(host) is None                     # the context key's part: unknown, never "doesn't answer"
    none = make_host(tmp_path / "b", commands={"resolvectl status": CommandResult((), 1, "", "Unit not found")})
    assert resolved_links(none) == {}                      # systemd-resolved not running: nothing to say


def test_the_vpn_ipv6_test_doesnt_pass_when_the_address_service_doesnt_answer(cat, tmp_path):
    from daprivacyscanner.model import Status
    from daprivacyscanner.online import FakeNet, HttpResult

    from test_online import run, vpn_host
    for v6 in (HttpResult(None, b"", "timed out"), HttpResult(503, b"")):
        fake = FakeNet(http={"https://api.ipify.org": HttpResult(200, b"203.0.113.9"), "https://api6.ipify.org": v6})
        o = run(cat, "net.vpn_ipv6_leak", vpn_host(tmp_path), fake, vpn_active=True)
        assert o.status is Status.UNKNOWN and o.summary.startswith("Couldn't tell"), o.summary
