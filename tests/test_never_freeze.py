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


def test_a_share_whose_attributes_are_still_cached_is_asked_its_server_all_the_same(tmp_path, monkeypatch):
    """A share pulled a moment before: the NFS client answers an lstat of its top from its cache (for up to a minute,
    the mount's top for as long as it is mounted), and only statvfs reaches the server, which doesn't answer. The probe
    said the share answered, and the trash check then waited in the kernel until it came back (seen on 2026-11-29)."""
    import sys
    cached = tmp_path / "cached-python"
    cached.write_text(f"#!{sys.executable}\n"
                      "import os, sys, time\n"
                      "args = sys.argv[1:]\n"
                      "i = args.index('-c')\n"
                      "os.statvfs = lambda *a: time.sleep(30)          # the server doesn't answer\n"
                      "sys.argv = ['-c'] + args[i + 2:]\n"
                      "exec(compile(args[i + 1], '<ask>', 'exec'), {'__name__': '__main__'})\n")
    cached.chmod(0o755)
    monkeypatch.setattr(remote.sys, "executable", str(cached))
    started = time.monotonic()
    assert remote.answers(tmp_path, timeout=1.0) is False
    assert remote.answers(tmp_path / "not-there", timeout=1.0) is False      # asked of the folder above it
    assert time.monotonic() - started < 8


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


def test_systemd_out_of_reach_is_told_in_newer_systemds_words_too(cat, tmp_path):
    """systemd 256 and later name the bus's scope and transport (seen with Fedora 44's systemd 259): the pattern knew
    only 255's "Failed to connect to bus", so systemd out of reach was read as no such unit, and the check passed."""
    from daprivacyscanner.checks._util import systemctl_state
    from daprivacyscanner.checks.network import resolved_links
    from daprivacyscanner.host import CommandResult, NoAnswer
    from daprivacyscanner.model import Status

    from conftest import make_host, make_scan
    system = CommandResult((), 1, "", "Failed to connect to system scope bus via local transport: No such file or "
                                      "directory\n")
    user = CommandResult((), 1, "", "Failed to connect to user scope bus via local transport: $DBUS_SESSION_BUS_ADDRESS "
                                    "and $XDG_RUNTIME_DIR not defined (consider using --machine=<user>@.host --user to "
                                    "connect to bus of other user)\n")
    host = make_host(tmp_path, env={"USER": "alice"}, files={"/sys/class/bluetooth/hci0/uevent": ""},
                     commands={"systemctl is-active bluetooth": system, "systemctl --user is-active x": user,
                               "resolvectl status": system})
    with pytest.raises(NoAnswer):
        systemctl_state(host, "is-active", "bluetooth")
    with pytest.raises(NoAnswer):
        systemctl_state(host, "is-active", "x", user=True)
    host.sys_path("/run/systemd/resolve").mkdir(parents=True)       # (without it systemd-resolved doesn't run)
    with pytest.raises(NoAnswer):
        resolved_links(host)
    assert _through_runner(cat, "net.bluetooth", make_scan(host)).status is Status.UNKNOWN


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


# ------------------------------------------------------------------ Fix…, Easy fixes and the context have limits (2)

def _stuck_registry(check_id, release):
    from daprivacyscanner.checks import load_all
    base = load_all()[check_id]

    class Stuck(base):  # type: ignore[misc, valid-type]
        def detect(self, scan):
            release.wait(60)
            return super().detect(scan)
    return {check_id: Stuck}


def test_fix_with_a_check_that_doesnt_finish_gives_control_back(cat, tmp_path, monkeypatch):
    """plan_fix ran its check with no deadline, holding the scan lock: a share that had gone held Fix… for good, and
    every scan, fix and revert after it was refused."""
    from daprivacyscanner import runner as R
    from daprivacyscanner.model import Status

    from conftest import make_host
    release = threading.Event()
    monkeypatch.setattr(R, "DEADLINE", 0.5)
    host = make_host(tmp_path)
    try:
        started = time.monotonic()
        result, plan = R.Runner(cat, host, registry=_stuck_registry("enc.trash", release)).plan_fix("enc.trash")
        assert plan is None and result.status is Status.UNKNOWN and "took too long" in result.summary
        assert time.monotonic() - started < 5
    finally:
        release.set()


def test_easy_fixes_with_a_check_that_doesnt_finish_leave_it_out(cat, tmp_path, monkeypatch):
    from daprivacyscanner import runner as R

    from test_easy import gnome_host
    release = threading.Event()
    monkeypatch.setattr(R, "DEADLINE", 0.5)
    host, _gs = gnome_host(tmp_path)
    reg = {**{k: v for k, v in R.load_all().items() if k == "auth.lockscreen_notifications"},
           **_stuck_registry("desk.recent_files", release)}
    try:
        started = time.monotonic()
        r = R.Runner(cat, host, registry=reg)
        items = r.plan_easy(["auth.lockscreen_notifications", "desk.recent_files"])
        assert [x.id for x, _ in items] == ["auth.lockscreen_notifications"]
        assert [x.id for x in r.too_late] == ["desk.recent_files"] and "took too long" in r.too_late[0].summary
        assert time.monotonic() - started < 5
    finally:
        release.set()


def test_a_context_key_that_doesnt_answer_is_unknown_and_the_rest_go_on(tmp_path, monkeypatch):
    from daprivacyscanner import context as C

    from conftest import make_host
    release = threading.Event()
    monkeypatch.setattr(C, "detect_session", lambda host: release.wait(60))
    try:
        started = time.monotonic()
        ctx = C.detect_context(make_host(tmp_path), key_deadline=0.3)
        assert ctx.values["session"].value is None and "didn't answer" in ctx.values["session"].note
        assert set(ctx.values) == set(C.CONTEXT_KEYS) and time.monotonic() - started < 5
        stop = threading.Event()
        threading.Timer(0.3, stop.set).start()
        with pytest.raises(Stopped):
            C.detect_context(make_host(tmp_path / "b"), stop=stop.is_set, key_deadline=30)
    finally:
        release.set()


def test_logind_isnt_asked_again_once_the_bus_doesnt_answer(tmp_path):
    """3 tools x 3 methods x 10 s: logind_can could take 90 s, the scan's lock held."""
    from daprivacyscanner.context import detect_hibernation
    from daprivacyscanner.host import TIMED_OUT, CommandResult

    from conftest import make_host
    asked = []
    host = make_host(tmp_path, files={"/sys/power/state": "freeze mem disk\n", "/sys/power/disk": "[platform] shutdown\n",
                                      "/proc/swaps": "Filename Type Size Used Priority\n/swapfile file 8388604 0 -2\n",
                                      "/proc/meminfo": "MemTotal: 8000000 kB\n",
                                      "/proc/cmdline": "root=/dev/sda2 resume=/dev/sda3\n"})
    for tool in ("busctl", "gdbus", "dbus-send"):
        host.runner.handlers[tool] = lambda argv: asked.append(argv) or CommandResult(argv, TIMED_OUT, "", "timed out")
    detect_hibernation(host)
    assert len(asked) == 1, asked


def _share_mounts(host, target, fstype="nfs4"):
    host.sys_path("/proc").mkdir(parents=True, exist_ok=True)
    host.sys_path("/proc/mounts").write_text(f"nas:/export {target} {fstype} rw 0 0\nproc /proc proc rw 0 0\n")


def test_a_trash_on_a_share_that_doesnt_answer_isnt_looked_in_and_is_never_a_pass(cat, tmp_path, monkeypatch):
    from daprivacyscanner.model import Status

    from conftest import detect, make_host, make_scan
    asked = []
    monkeypatch.setattr(remote, "answers", lambda p, timeout=remote.SHARE_WAIT: asked.append(str(p)) or False)
    share = tmp_path / "nas"
    (share / ".Trash-1000/files").mkdir(parents=True)
    (share / ".Trash-1000/files/photo.jpg").write_text("x")
    host = make_host(tmp_path)
    _share_mounts(host, share)
    o = detect(cat, "enc.trash", make_scan(host))
    assert asked == [str(share)] and o.status is Status.UNKNOWN
    assert any("didn't answer" in n.text for n in o.notes)
    monkeypatch.setattr(remote, "answers", lambda p, timeout=remote.SHARE_WAIT: True)       # back: looked in again
    assert detect(cat, "enc.trash", make_scan(host)).status is Status.FAIL


def test_folder_view_records_leave_a_share_that_doesnt_answer_and_stay_on_one_filesystem(cat, tmp_path, monkeypatch):
    from daprivacyscanner.checks._util import tally
    from daprivacyscanner.model import Status

    from conftest import detect, make_host, make_scan
    monkeypatch.setattr(remote, "answers", lambda p, timeout=remote.SHARE_WAIT: False)
    host = make_host(tmp_path, installed=("dolphin",))
    (host.sys_path("/mnt/nas")).mkdir(parents=True)
    _share_mounts(host, "/mnt/nas")
    o = detect(cat, "desk.folder_view_records", make_scan(host, desktop=("kde",)))
    assert o.status is Status.UNKNOWN and any("/mnt/nas didn't answer" in n.text for n in o.notes)
    # tally(one_fs=True) never goes on into another filesystem mounted inside (here: /proc, which is one)
    top = tmp_path / "top"
    (top / "a").mkdir(parents=True)
    (top / "a" / "f").write_text("x")
    assert tally(top, one_fs=True).files == 1


def test_a_fix_that_deletes_on_a_share_that_doesnt_answer_changes_nothing(tmp_path, monkeypatch):
    from daprivacyscanner.fix import DeleteFiles, FixPlan, prechecks

    from conftest import make_host
    monkeypatch.setattr(remote, "is_remote", lambda p, mountinfo=None: True)
    monkeypatch.setattr(remote, "answers", lambda p, timeout=remote.SHARE_WAIT: False)
    root = tmp_path / "share/.Trash-1000"
    (root / "files").mkdir(parents=True)
    (root / "files" / "a").write_text("x")
    plan = FixPlan("enc.trash", "Empty the trash", [DeleteFiles(root, [root / "files" / "a"], "the trash", "/mnt/nas")])
    why = prechecks(plan, make_host(tmp_path))
    assert why and "didn't answer" in why[0] and (root / "files" / "a").exists()


# ------------------------------------------------------------------ a scan has a Stop (3)

def test_a_scan_can_be_stopped_and_gives_the_lock_back(cat, tmp_path, monkeypatch):
    from daprivacyscanner.checks import load_all

    from conftest import make_host
    release = threading.Event()
    cls = load_all()["enc.trash"]
    real = cls.detect
    monkeypatch.setattr(cls, "detect", lambda self, scan: release.wait(60) and real(self, scan))
    host = make_host(tmp_path)
    try:
        with TestClient(create_app("t0ken", cat, make_host=lambda: host)) as c:
            answer: dict = {}
            t = threading.Thread(target=lambda: answer.update(r=c.post("/api/scan", headers=H)))
            t.start()
            time.sleep(1.0)
            started = time.monotonic()
            assert c.post("/api/scan/stop", headers=H).json() == {"stopping": True}
            t.join(15)
            assert answer["r"].json()["stopped"] is True and time.monotonic() - started < 8
            state = c.get("/api/state", headers=H).json()
            assert state["report"] is None                       # nothing of the stopped scan is used
            # the scan lock is free again (the stuck check's thread let go of): nothing holds it to stop
            assert c.post("/api/scan/stop", headers=H).json() == {"stopping": False}
    finally:
        release.set()


# ------------------------------------------------------------------ the online tests' Stop now (4)

def test_stop_now_ends_the_updates_tests_downloads_at_once(cat, tmp_path):
    """kern.updates_refreshed never looked at Stop: apt-get update went on for up to 600 s after "Stop now"."""
    from daprivacyscanner.host import SystemRunner
    from daprivacyscanner.online import DEFAULTS, FakeNet
    from daprivacyscanner.runner import Runner

    from conftest import make_host
    fixture = make_host(tmp_path)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "apt-get").write_text("#!/bin/sh\nexec sleep 30\n")
    (bindir / "apt-get").chmod(0o755)
    env = {"HOME": str(fixture.home), "PATH": f"{bindir}"}
    host = Host(fixture.home, env, SystemRunner(env), root=fixture.root, uid=1000)
    stop = threading.Event()
    got = {}
    started = time.monotonic()
    threading.Timer(1.0, stop.set).start()
    try:
        Runner(cat, host, net=FakeNet(), online=dict(DEFAULTS), stop=stop.is_set).scan_online(
            ["kern.updates_refreshed"], on_result=lambda cid, r, s, n: got.update({cid: r}))
    except Stopped:
        pass
    assert time.monotonic() - started < 6
    if got:                                             # the result, if one came, says it was stopped
        assert got["kern.updates_refreshed"].status.value == "unknown"


# ------------------------------------------------------------------ requests: one deadline, and Stop from the start (13)

def test_a_request_whose_name_lookup_hangs_ends_at_its_timeout_and_at_stop(monkeypatch, hang):
    import socket

    from daprivacyscanner import online
    monkeypatch.setattr(socket, "getaddrinfo", hang)
    net = online.RealNet()
    started = time.monotonic()
    r = net.http_get("https://localhost/", timeout=0.5)
    assert r.status is None and "no answer" in r.error and time.monotonic() - started < 5
    net.stop = lambda: time.monotonic() - started > 1.5
    with pytest.raises(Stopped):
        net.http_get("https://localhost/", timeout=30)
    assert time.monotonic() - started < 6
    stopped_at = time.monotonic()
    d = net.download("https://localhost/x", Path(os.devnull), stop=lambda: True, timeout=30)
    assert d.error == "stopped" and time.monotonic() - stopped_at < 3
    monkeypatch.setattr(online, "DEFAULT_TIMEOUT", 0.5)
    net.stop = None
    assert net.resolve("localhost").error.startswith("no answer")


# ------------------------------------------------------------------ quitting (9, 10)

def test_a_fix_whose_password_prompt_is_answered_after_quit_began_doesnt_start(cat, tmp_path, monkeypatch):
    """apply_fix didn't look at quitting after its prompt: the fix started, and os._exit could cut it off half-way."""
    from daprivacyscanner import helper
    from daprivacyscanner.privileged import FakePrivileged

    from conftest import make_host
    host = make_host(tmp_path, files={"/etc/yum.repos.d/fedora.repo": "[fedora]\nname=Fedora\nenabled=1\ncountme=1\n"})
    monkeypatch.setattr(helper, "ROOT", str(host.root))
    holder: dict = {}

    def start():                                # the prompt is answered as quitting begins
        holder["app"].state.jobs.quitting = True
        return FakePrivileged()
    app = holder["app"] = create_app("t0ken", cat, make_host=lambda: host, start_helper=start)
    c = TestClient(app)
    plan = c.post("/api/fix/tel.countme/plan", headers=H).json()["guide"]["steps"][0]["options"][0]["plan"]
    r = c.post("/api/fix/apply", headers=H, json={"plan_id": plan["id"]})
    assert r.status_code == 503 and "quitting" in r.json()["error"]
    assert "countme=1" in (host.root / "etc/yum.repos.d/fedora.repo").read_text()      # nothing was changed


def test_quitting_lets_go_of_a_step_that_doesnt_end_and_hurries_when_told(cat, tmp_path, monkeypatch):
    from daprivacyscanner import server
    from daprivacyscanner.tools import presentation

    from conftest import make_host
    release = threading.Event()
    monkeypatch.setattr(server, "QUIT_STEP_WAIT", 0.5)
    monkeypatch.setattr(presentation, "end_session", lambda host, owner: release.wait(60))
    app = create_app("t0ken", cat, make_host=lambda: make_host(tmp_path))
    try:
        started = time.monotonic()
        app.state.shutdown(wait=0, changes_wait=0)
        assert time.monotonic() - started < 5
    finally:
        release.set()
    # a change under way is waited for, until quitting is told to hurry (a signal while it quits)
    app2 = create_app("t0ken", cat, make_host=lambda: make_host(tmp_path / "b"))
    from daprivacyscanner.jobs import Job
    job = Job("meta", "running")
    app2.state.jobs.put("meta", job)                # a job that never ends
    threading.Timer(0.5, app2.state.hurry_quit).start()
    started = time.monotonic()
    state = app2.state.shutdown(wait=60, changes_wait=60)
    assert time.monotonic() - started < 5 and state["left"] == ["meta"]


def test_closing_the_browsers_disk_doesnt_wait_for_good_behind_the_tempoutbox(monkeypatch):
    from daprivacyscanner.tools import browser, transfer
    monkeypatch.setattr(transfer, "OUTBOX_STOP_WAIT", 0.3)
    transfer.OUTBOX_LOCK.acquire()                  # the TempOutbox busy with a file (its mat2, up to 630 s)
    try:
        started = time.monotonic()
        with pytest.raises(browser.OutboxBusy):
            with browser.outboxes_stopped():
                pass
        assert time.monotonic() - started < 3 and not transfer.STOP.is_set()
    finally:
        transfer.OUTBOX_LOCK.release()


def test_the_tempoutboxs_mat2_is_given_the_closing_stop(monkeypatch, tmp_path):
    """Its mat2 ran to its whole timeout while ~/TempBrowser waited to close: now it is handed STOP."""
    from daprivacyscanner.tools import metadata, transfer
    seen = {}

    def clean(host, path, lightweight=False, check_after=True, stop=None):
        seen["stop"] = stop
        raise metadata.Stopped("stopped")
    monkeypatch.setattr(metadata, "clean", clean)
    monkeypatch.setattr(transfer, "_stage", lambda host, prefix: (tmp_path, os.open(tmp_path, os.O_RDONLY)))
    monkeypatch.setattr(transfer, "_open_dir", lambda host, d: os.open(tmp_path, os.O_RDONLY))
    monkeypatch.setattr(transfer.ramdisk, "folder", lambda host, name: tmp_path)
    src = tmp_path / "photo.jpg"
    src.write_bytes(b"x" * 10)
    fd = os.open(src, os.O_RDONLY)
    try:
        with pytest.raises(Stopped):
            transfer._add_fd(None, "f", fd, "photo.jpg", True)
    finally:
        os.close(fd)
    assert seen["stop"] == transfer.STOP.is_set


def test_signals_while_quitting_hurry_it_then_end_the_app(monkeypatch):
    """In the window, GLib's handlers were left with its loop gone: SIGTERM and SIGINT did nothing while quitting."""
    import signal
    from types import SimpleNamespace

    from daprivacyscanner import app as A
    handlers, hurried, ended = {}, threading.Event(), []
    monkeypatch.setattr(signal, "signal", lambda sig, h: handlers.__setitem__(sig, h))
    monkeypatch.setattr(A, "exit_now", lambda code: ended.append(code))
    A.quit_signals(SimpleNamespace(state=SimpleNamespace(hurry_quit=hurried.set)))
    assert set(handlers) == {signal.SIGTERM, signal.SIGINT, signal.SIGHUP}
    handlers[signal.SIGTERM](signal.SIGTERM, None)
    assert hurried.wait(2) and not ended
    handlers[signal.SIGINT](signal.SIGINT, None)
    assert ended == [1]


def test_a_signal_after_quit_in_the_browser_hurries_quitting_at_once(cat, tmp_path):
    """--browser: Quit in the page stood at the RAM disk's password prompt; a logout's SIGTERM then only began quitting
    again (KeyboardInterrupt, finish() waiting for the quit under way), and a second signal was needed to hurry it
    (seen on the lab's CachyOS VM). Ctrl+C before any Quit still only begins quitting."""
    from types import SimpleNamespace

    from daprivacyscanner import app as A
    hurried = threading.Event()
    state = SimpleNamespace(quit_begun=threading.Event(), hurry_quit=hurried.set)
    app = SimpleNamespace(state=state)
    ended = {"by_signal": False}
    with pytest.raises(KeyboardInterrupt):
        A.signalled(app, ended)                       # nothing has begun quitting: this signal begins it
    assert not hurried.wait(0.3)
    state.quit_begun.set()                            # Quit in the page, under way
    ended = {"by_signal": False}
    with pytest.raises(KeyboardInterrupt):
        A.signalled(app, ended)
    assert hurried.wait(2)
    A.signalled(app, ended)                           # the next ones are finish()'s (quit_signals): no second raise
    # the server says when quitting begins
    from conftest import make_host
    host = make_host(tmp_path)
    real = create_app("t0ken", cat, make_host=lambda: host, on_quit=lambda: None)
    assert not real.state.quit_begun.is_set()
    real.state.shutdown(wait=0.1, changes_wait=0.1)
    assert real.state.quit_begun.is_set()


def test_a_page_that_doesnt_answer_doesnt_keep_the_window_open(monkeypatch):
    from daprivacyscanner import app as A
    release, gone = threading.Event(), threading.Event()
    monkeypatch.setattr(A.CloseGuard, "ASK_WAIT", 0.3)

    class Window:
        def run_js(self, js):
            release.wait(60)

        def destroy(self):
            gone.set()
    guard = A.CloseGuard(Window(), lambda: True, lambda: ["Viewer"])
    try:
        assert guard.closing() is False             # put off while the page asks
        assert gone.wait(5)                         # the page never answered: the window closes all the same
    finally:
        release.set()


def test_the_app_doesnt_wait_for_good_for_its_own_server(monkeypatch):
    from daprivacyscanner import app as A
    from types import SimpleNamespace
    monkeypatch.setattr(A, "SERVER_START_WAIT", 0.3)
    alive = threading.Thread(target=threading.Event().wait, args=(5,), daemon=True)
    alive.start()
    started = time.monotonic()
    with pytest.raises(SystemExit, match="didn't start"):
        A.wait_for_server(SimpleNamespace(started=False), alive)
    assert time.monotonic() - started < 3


def test_quit_in_the_browser_ends_the_app_with_a_request_still_in_hand(monkeypatch):
    """--browser: Quit in the page runs quitting, then tells the server to stop; uvicorn's graceful stop waits for every
    request still in hand, and a fix held by a share that had gone kept its request, the server's thread and so the app
    running after Quit had answered (4 minutes on the lab's CachyOS VM, until the share came back)."""
    from daprivacyscanner import app as A
    from types import SimpleNamespace
    monkeypatch.setattr(A, "SERVER_STOP_WAIT", 0.3)
    server = SimpleNamespace(should_exit=False)
    held = threading.Thread(target=threading.Event().wait, args=(30,), daemon=True)   # never stops by itself
    held.start()
    threading.Timer(0.4, lambda: setattr(server, "should_exit", True)).start()        # the page's Quit
    started = time.monotonic()
    A.serve_until_quit(server, held)
    assert time.monotonic() - started < 3 and held.is_alive()
    done = threading.Thread(target=lambda: None)
    done.start()
    A.serve_until_quit(SimpleNamespace(should_exit=False), done)    # a server that stops by itself (Ctrl+C) returns


def test_historys_reconcile_doesnt_queue_behind_a_busy_helper():
    """Applying a fix first brings History into line with the helper's record (list_changes): with the helper busy
    with another tool's request, that waited BUSY_WAIT, then the fix's own step waited it again, and the fix said the
    helper was busy only after a minute (seen on the lab's CachyOS VM)."""
    from daprivacyscanner.fix import helper_changes
    from daprivacyscanner.privileged import Privileged

    class Busy(Privileged):
        asked = 0

        def busy(self):
            return True

        def call(self, action, args, timeout=None):
            Busy.asked += 1
            time.sleep(30)

    started = time.monotonic()
    assert helper_changes(Busy()) is None and Busy.asked == 0
    assert time.monotonic() - started < 1


def test_historys_lock_held_elsewhere_is_said_plainly(cat, tmp_path, monkeypatch):
    """history.locked gives up after LOCK_WAIT: a route answered "an error it didn't expect (Busy)"."""
    from daprivacyscanner import history

    from conftest import make_host

    def busy(*a, **k):
        raise history.Busy("busy")
    from daprivacyscanner.undo import UndoLog
    monkeypatch.setattr(UndoLog, "expire_backups", busy)
    c = TestClient(create_app("t0ken", cat, make_host=lambda: make_host(tmp_path)))
    r = c.get("/api/undo", headers=H)
    assert r.status_code == 409 and "busy" in r.json()["error"] and "didn't expect" not in r.json()["error"]


def test_a_refusal_says_what_holds_the_scan_lock(cat, tmp_path, monkeypatch):
    """A scan refused while a fix was being made (held by a share that had gone) said "A scan is already running" (lab's
    CachyOS VM): every refusal now says what is under way."""
    from daprivacyscanner import server

    from conftest import make_host
    release, entered = threading.Event(), threading.Event()

    def stuck(self, *a, **k):
        entered.set()
        release.wait(30)
        raise Stopped()
    monkeypatch.setattr(server.Runner, "plan_fix", stuck)
    host = make_host(tmp_path)
    with TestClient(create_app("t0ken", cat, make_host=lambda: host)) as c:
        t = threading.Thread(target=lambda: c.post("/api/fix/enc.trash/plan", headers=H, json={}), daemon=True)
        t.start()
        try:
            assert entered.wait(10)
            r = c.post("/api/scan", headers=H, json={})
            assert r.status_code == 409 and r.json()["error"] == "A fix is being prepared: try again once it has finished."
            r = c.post("/api/easy/plan", headers=H, json={})
            assert r.status_code == 409 and r.json()["error"].startswith("A fix is being prepared")
        finally:
            release.set()
            t.join(10)
        r = c.post("/api/fix/apply", headers=H, json={"plan_id": "x"})
        assert "being" not in r.json().get("error", "")             # nothing holds it now: that refusal is the plan's
