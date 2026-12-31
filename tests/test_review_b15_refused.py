"""What fresh readers found in the fixes for findings 1, 2 and 12 of the review of 90f51be: a RAM disk whose close was refused was nobody's from then on, so
quitting left it open without a word; a file that couldn't be opened was deleted as it was; and what couldn't be counted was "0 files"."""

from __future__ import annotations

import errno
import os
import shutil
import subprocess
import threading

import pytest

from conftest import skip_if_root
from daprivacyscanner import blockdev, helper, server, trees
from daprivacyscanner.privileged import HelperDeclined
from daprivacyscanner.tools import browser as B
from daprivacyscanner.tools import owner
from daprivacyscanner.tools import ramdisk as R
from test_browser_tool import open_ramdisk
from test_review_b15_asked import shown
from test_review_b15_layouts import computer, n
from test_server_tools import H, app_for, close_disk, host, mounting  # noqa: F401 - the fixtures


# ------------------------------------------------------------------ quitting, after a close that was refused

@pytest.fixture
def quitting(host, monkeypatch):  # noqa: F811
    """What quitting does with ~/TempBrowser: (what it says, what the helper is asked, what the next start is told)."""
    def quit_now():
        calls, notes = [], []

        class Helper:
            def call(self, action, args, timeout=None):
                calls.append(action)
        monkeypatch.setattr(B, "note_left_open", lambda _host, why: notes.append(why))
        return B.close_disk(host, Helper), calls, notes
    return quit_now


def cant(monkeypatch, name="fsync", size=7, err=errno.EIO):
    real = getattr(os, name)

    def fsync(fd):
        if os.fstat(fd).st_size == size:
            raise OSError(err, os.strerror(err))
        return real(fd)
    monkeypatch.setattr(os, name, fsync)
    return lambda: monkeypatch.setattr(os, name, real)


@pytest.mark.parametrize("why", ["a file that couldn't be overwritten", "a file saved meanwhile", "no administrator access", "the helper wouldn't"])
def test_quitting_closes_what_an_earlier_close_left_open(cat, host, monkeypatch, quitting, why):  # noqa: F811
    disk = open_ramdisk(host)
    assert owner.claim(host, "TempBrowser", disk)
    mark = (disk / owner.TOKEN).read_text()
    (disk / "draft").write_bytes(b"private")

    class Refuses:
        def alive(self): return True
        def close(self): pass
        def call(self, *a, **k): raise helper_error("no")
    from daprivacyscanner.privileged import HelperError as helper_error
    from daprivacyscanner.privileged import HelperUnavailable

    def ask():
        if why == "no administrator access":
            raise HelperUnavailable("declined")
        return Refuses()
    c = app_for(cat, host, start_helper=ask)
    back = lambda: None  # noqa: E731
    if why == "a file that couldn't be overwritten":
        back = cant(monkeypatch)
    elif why == "a file saved meanwhile":
        real = trees.empty

        def empty(folder, *a):
            with open(f"/proc/self/fd/{folder}/letter.txt", "w") as f:
                f.write("saved just now")
            real(folder, *a)
        monkeypatch.setattr(trees, "empty", empty)
        back = lambda: monkeypatch.setattr(trees, "empty", real)  # noqa: E731
    assert close_disk(c, "browser").status_code in (400, 403, 409)
    back()
    assert (disk / owner.TOKEN).read_text() == mark and owner.owns(host, "TempBrowser", disk)
    (disk / "page").write_bytes(b"since")
    said, calls, notes = quitting()
    assert calls == ["ramdisk_close"] and not notes and "was closed" in said and not os.listdir(disk)


def test_whose_it_is_after_that(host, monkeypatch, tmp_path):  # noqa: F811
    """Another window's stays that window's, though this one tried to close it; nobody's is this one's."""
    disk = open_ramdisk(host)
    path = R.folder(host, "TempBrowser")
    monkeypatch.setattr(owner, "_HELD", {})
    assert owner.claim(host, "TempBrowser", path)
    theirs = (disk / owner.TOKEN).read_text()
    held, owner._HELD = owner._HELD, {}                                         # (the other window has the lock, and this one is new)
    was = B.marked_as(host, path)
    assert was[1] == theirs.strip() and was[0]
    fd = os.open(disk, os.O_RDONLY)
    try:
        owner.unmark(fd)
        B.stays_open(host, path, ("0:0/1", was[1]))                             # (another one is there by now)
        assert not (disk / owner.TOKEN).exists()
        B.stays_open(host, path, was)
        assert (disk / owner.TOKEN).read_text() == theirs and not owner.owns(host, "TempBrowser", path) and not owner.has("TempBrowser")
        for f, _ in held.values():
            os.close(f)
        owner.unmark(fd)
        B.stays_open(host, path, was)
        assert (disk / owner.TOKEN).read_text() == theirs and owner.owns(host, "TempBrowser", path)
        owner.release(host, "TempBrowser")
        owner.unmark(fd)
        assert B.marked_as(host, path) == (was[0], "")
        B.stays_open(host, path, (was[0], ""))
        assert owner.owns(host, "TempBrowser", path) and (disk / owner.TOKEN).read_text() not in ("", theirs)
        now = (disk / owner.TOKEN).read_text()
        owner.remark(fd, theirs.strip())                                        # (one is there: it stays)
        assert (disk / owner.TOKEN).read_text() == now
    finally:
        os.close(fd)
        owner.release(host, "TempBrowser")
    shutil.rmtree(disk)
    B.stays_open(host, path, was)
    assert B.marked_as(host, path) == ("", "") and not owner.has("TempBrowser")


@pytest.mark.parametrize("when, how", [("while it asks", "withdrawn"), ("while it asks", "answered"), ("while it is overwritten", None)])
def test_quitting_waits_for_a_close_that_is_under_way(cat, host, monkeypatch, when, how):  # noqa: F811
    """"Close and overwrite…" stood at its question for the password: ~/TempBrowser was nobody's then, and quitting left it open, with nothing
    said now or at the next start."""
    disk = open_ramdisk(host)
    monkeypatch.setattr(owner, "_HELD", {})
    assert owner.claim(host, "TempBrowser", disk)
    (disk / "draft").write_bytes(b"private")
    there, on, early = threading.Event(), threading.Event(), threading.Event()
    asked, closed, notes = [], [], []

    class Helper:
        def alive(self): return True
        def close(self): pass

        def call(self, action, args, timeout=None):
            closed.append(action)
            return {}

    def ask():
        asked.append(1)
        there.set()
        assert on.wait(20)
        early.wait(0.3)                                     # (quitting that doesn't wait is by then done with it)
        if how == "withdrawn":
            raise HelperDeclined("withdrawn")
        return Helper()
    overwrite = R.wipe

    def wipe(*a, **k):
        if when == "while it is overwritten" and not there.is_set():
            there.set()
            assert on.wait(20)
        return overwrite(*a, **k)
    at_quit = B.close_disk

    def close_now(*a):
        try:
            return at_quit(*a)
        finally:
            early.set()
    monkeypatch.setattr(R, "wipe", wipe)
    monkeypatch.setattr(B, "close_disk", close_now)
    monkeypatch.setattr(server.AdminSession, "cancel_prompt", lambda self: on.set())
    monkeypatch.setattr(server.AdminSession, "cancel_consent", lambda self: False)
    monkeypatch.setattr(B, "note_left_open", lambda _host, why: notes.append(why))
    with app_for(cat, host, start_helper=ask, start_closing_helper=Helper) as c:
        got = []
        t = threading.Thread(target=lambda: got.append(close_disk(c, "browser")))
        t.start()
        assert there.wait(10)
        done = c.app.state.shutdown()
        t.join(20)
    assert got and done["settled"] and not notes
    assert "ramdisk_close" in closed and not os.path.exists(disk / "draft")
    assert asked == ([1] if when == "while it asks" else [])    # its own question says why it asks as the app closes


# ------------------------------------------------------------------ a file that can't be opened

@pytest.mark.parametrize("err, stays", [(errno.EMFILE, True), (errno.ENOMEM, True), (errno.EIO, True), (errno.ETXTBSY, True), (errno.EACCES, False), (errno.EPERM, False)])
def test_one_that_cant_be_opened_isnt_deleted(cat, host, mounting, monkeypatch, err, stays):  # noqa: F811
    """It was deleted as it was, and the RAM disk unmounted. (One of root's, that the user may not write to, goes: that is said.)"""
    c = app_for(cat, host, start_helper=lambda: mounting)
    assert c.post("/api/tools/ramdisk/open", headers=H, json={"size_mb": 256, "noexec": True}).status_code == 200
    disk = host.home / "RAMDisk"
    disk.chmod(0o700)
    (disk / "draft").write_bytes(b"private")
    real = os.open

    def cannot(path, flags, *a, **k):
        if path == "draft" and flags & (os.O_RDWR | os.O_WRONLY):
            raise OSError(err, os.strerror(err))
        return real(path, flags, *a, **k)
    monkeypatch.setattr(os, "open", cannot)
    r = close_disk(c)
    assert (r.status_code == 409) is stays and r.json()["wiped"]["failed"] == ["draft"]
    if stays:
        assert (disk / "draft").read_bytes() == b"private" and f"draft ({os.strerror(err)}) couldn't be overwritten, so it was left in it" in r.json()["error"]
        monkeypatch.setattr(os, "open", real)
        assert close_disk(c).status_code == 200 and not disk.exists()


@pytest.mark.parametrize("depth", [0, 1, 3])
def test_with_few_descriptors_left(tmp_path, depth):
    """What is mounted at a file couldn't be told then: it was passed over as another's, and deleted as it was, with nothing said."""
    import resource
    disk = tmp_path / "disk"
    there = disk.joinpath(*[f"l{i}" for i in range(depth)])
    there.mkdir(parents=True)
    said = set()
    fd = os.open(disk, os.O_RDONLY)
    R.wipe(fd, name="RAMDisk")                                  # (what it imports is, before)
    limits = resource.getrlimit(resource.RLIMIT_NOFILE)
    try:
        for free in range(1, 12):
            there.mkdir(parents=True, exist_ok=True)
            (there / "draft").write_bytes(b"private")
            seen = os.open(there / "draft", os.O_RDONLY)
            mine = [os.dup(seen)]
            while mine[-1] < 200:                               # (whatever is open below that: none is free but these)
                mine.append(os.dup(seen))
            try:
                resource.setrlimit(resource.RLIMIT_NOFILE, (200, limits[1]))
                for _ in range(free):
                    os.close(mine.pop(-2))
                try:
                    w = R.wipe(fd, name="RAMDisk")
                    why, failed = w.left.why, w.failed
                except OSError as e:
                    why, failed = str(e), []
            finally:
                resource.setrlimit(resource.RLIMIT_NOFILE, limits)
                for n in mine:                                  # (these alone: a number below the folder's can have become free, by what another test left)
                    os.close(n)
            overwritten = os.pread(seen, 7, 0) == bytes(7)
            os.close(seen)
            assert overwritten or ((there / "draft").exists() and why), (free, why, failed)
            said.add(overwritten)
    finally:
        os.close(fd)
    assert said == {True, False}                                # both were seen


def test_a_program_that_runs_from_it_unseen(tmp_path):
    """One of root's (`sudo ~/RAMDisk/prog`) isn't seen by the user's own look at who uses it."""
    disk = tmp_path / "disk"
    disk.mkdir()
    shutil.copy("/bin/sleep", disk / "prog")
    (disk / "prog").chmod(0o700)
    p = subprocess.Popen([str(disk / "prog"), "30"])
    fd = os.open(disk, os.O_RDONLY)
    try:
        while os.readlink(f"/proc/{p.pid}/exe") != str(disk / "prog"):
            pass
        w = R.wipe(fd, name="RAMDisk")
        assert w.failed == ["prog"] and "prog (Text file busy) couldn't be overwritten" in w.left.why and (disk / "prog").stat().st_size
        p.kill()
        p.wait()
        w = R.wipe(fd, name="RAMDisk")
        assert (w.failed, w.left.why, os.listdir(disk)) == ([], "", [])
    finally:
        p.kill()
        p.wait()
        os.close(fd)


# ------------------------------------------------------------------ how many files

@skip_if_root
def test_what_cant_be_counted_isnt_none(cat, host):  # noqa: F811
    disk = open_ramdisk(host, name="RAMDisk")
    (disk / "in" / "deeper").mkdir(parents=True)
    for k in range(3):
        (disk / f"f{k}").write_text("x")
        (disk / "in" / f"g{k}").write_text("x")
    c = app_for(cat, host)

    def said():
        s, view = shown(c), c.get("/api/tools/ramdisk", headers=H).json()["ramdisk"]
        assert (s["files"], s["uncounted"]) == (view["files"], view["uncounted"])
        return s["files"], s["uncounted"]
    assert said() == (6, False)
    for path, mode, files in ((disk / "in" / "deeper", 0, 6), (disk / "in", 0, 3), (disk / "in", 0o600, 6), (disk / "in", 0o300, 3), (disk, 0o600, 0), (disk, 0o300, 0), (disk, 0, 0)):
        path.chmod(mode)
        try:
            assert said() == (files, True), (path, oct(mode))
        finally:
            path.chmod(0o700)
    assert said() == (6, False) and B.users_or_wipe(host, disk)[1].files == 6


# ------------------------------------------------------------------ before Linux 5.13, where a RAM disk has no id of its own

@pytest.fixture
def no_ids(cat, host, mounting, monkeypatch):  # noqa: F811
    monkeypatch.setattr(R, "which", R.device_of)
    c = app_for(cat, host, start_helper=lambda: mounting)
    assert c.post("/api/tools/ramdisk/open", headers=H, json={"size_mb": 256, "noexec": True}).status_code == 200
    disk = host.home / "RAMDisk"
    disk.chmod(0o700)
    return c, disk


def test_one_that_is_being_written_to_names_the_program(no_ids, monkeypatch):
    """What is in it is another every time it is looked at: "has changed since you were asked", for ever."""
    c, disk = no_ids
    (disk / "log").write_text("x")
    monkeypatch.setattr(B, "disk_users", lambda *a: ["tcpdump"])
    which = shown(c)["which"]
    (disk / "log").write_text("xx")
    r = c.post("/api/tools/ramdisk/close", headers=H, json={"disk": "tool", "which": which})
    assert r.status_code == 409 and r.json()["error"].startswith("Close tcpdump first") and (disk / "log").read_text() == "xx"
    monkeypatch.setattr(B, "disk_users", lambda *a: [])
    r = c.post("/api/tools/ramdisk/close", headers=H, json={"disk": "tool", "which": which})
    assert r.status_code == 409 and "has changed since you were asked" in r.json()["error"] and close_disk(c).status_code == 200


def test_nor_is_a_browser_asked_to_end_for_one_that_wasnt_meant(host, monkeypatch):  # noqa: F811
    monkeypatch.setattr(R, "which", R.device_of)
    disk = open_ramdisk(host)
    ended, users = [], [["Tor Browser"], []]
    monkeypatch.setattr(B, "end_display", lambda *a: ended.append(1))
    monkeypatch.setattr(B, "disk_users", lambda *a: users.pop(0))
    assert B.users_or_wipe(host, disk, seen="0:0=other") == (["Tor Browser"], None) and not ended
    with pytest.raises(R.Another):
        B.users_or_wipe(host, disk, seen="0:0=other")
    assert not ended


@pytest.mark.parametrize("what", ["deep", "many"])
def test_one_with_too_much_in_it_can_be_closed(no_ids, monkeypatch, what):
    c, disk = no_ids
    d = disk
    monkeypatch.setattr(helper, "DEEPEST_IN_RAMDISK" if what == "deep" else "MOST_IN_RAMDISK", 3)
    for k in range(6):
        d = d / "d" if what == "deep" else d
        d.mkdir(exist_ok=True)
        (d / f"f{k}").write_text("x")
    which = shown(c)["which"]
    assert "~" in which
    # another disk with as many files, and as much in them: the count of both was the same (the review of 43020bf)
    next(disk.rglob("f5")).rename(disk / "another")
    r = c.post("/api/tools/ramdisk/close", headers=H, json={"disk": "tool", "which": which})
    assert r.status_code == 409 and "has changed since" in r.json()["error"] and (disk / "another").exists()
    assert close_disk(c).status_code == 200


# ------------------------------------------------------------------ a drive whose encryption can't be told

@skip_if_root
@pytest.mark.parametrize("uuid, listed", [("CRYPT-LUKS2-x", "full"), ("CRYPT-VERITY-x", "none")])
def test_what_made_an_encrypted_device_is_looked_up_or_unknown(tmp_path, uuid, listed):
    """lsblk calls dm-verity "crypt" too. Where /sys can't be listed, a system only verified was said to be encrypted."""
    h = computer(tmp_path, {"sda": ["sda2"]}, [n("sda", "disk", ch=[n("sda2", fs="crypto_LUKS", ch=[n("cr", "crypt", "ext4", "/")])])],
                 "22 1 253:0 / / rw - ext4 /dev/mapper/cr rw\n24 22 0:5 / /proc rw - proc proc rw\n", dm=[("dm-0", "cr", ["sda2"])])
    (h.root / "sys/block/dm-0/dm/uuid").write_text(uuid + "\n")
    assert blockdev.assess_fde(blockdev.read_devices(h)).value == listed
    (h.root / "sys/block/dm-0/dm/uuid").chmod(0)                                                  # (that alone)
    unread = (None, "what / is on couldn't all be read, so whether all of it is encrypted can't be told")
    told = lambda: (lambda a: (a.value, a.reason))(blockdev.assess_fde(blockdev.read_devices(h)))
    assert told() == unread
    (h.root / "sys/block/dm-0/dm/uuid").chmod(0o644)
    folders = [h.root / "sys/block", h.root / "sys/class/block"]
    for f in folders:
        f.chmod(0o111)
    try:
        assert told() == unread
    finally:
        for f in folders:
            f.chmod(0o755)
