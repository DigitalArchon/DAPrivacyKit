"""What a second look at the fixes after the review of d98ddb0 found in the memory disks: files saved in one while the password
was typed were dropped as they were, and a set-up's leftovers were deleted from a folder of the user's mounted or linked at
~/TempBrowser/.downloads."""

from __future__ import annotations

import os
import threading

import pytest

from conftest import make_host
from daprivacyscanner import helper, trees
from daprivacyscanner.privileged import FakePrivileged, HelperError
from daprivacyscanner.tools import browser as B
from daprivacyscanner.tools import owner
from daprivacyscanner.tools import ramdisk as R
from fakes import mountinfo
from test_browser_tool import NOTHING, open_ramdisk
from test_ramdisk import call, root  # noqa: F401 - the fixture
from test_review_b15_ramdisk import in_a_namespace
from test_server_tools import H, app_for, host, mounting  # noqa: F401 - the fixtures

# ------------------------------------------------------------------ saved while the password is typed


def test_the_helper_unmounts_no_disk_with_something_in_it_again(root):  # noqa: F811
    top, *_ = root
    call("ramdisk_open", size_mb=512, noexec=True)
    disk = top / "home/alice/RAMDisk"
    disk.chmod(0o700)                                                   # the tmpfs's own (the fake mount makes none)
    for saved in (disk / "letter.txt", disk / "a folder"):
        saved.mkdir() if saved.suffix == "" else saved.write_text("saved just now")
        with pytest.raises(helper.Refused, match="something was saved in ~/RAMDisk after its files were overwritten"):
            call("ramdisk_close", **NOTHING)
        assert saved.exists() and helper._mounted_at("/home/alice/RAMDisk")
        saved.rmdir() if saved.is_dir() else saved.unlink()
    assert call("ramdisk_close", **NOTHING)["closed"] and not disk.exists()


def left_in(disk, name="RAMDisk") -> dict:
    """What the app says of what its overwrite left there."""
    fd = os.open(disk, os.O_RDONLY)
    try:
        left = R.left_in(fd, name)
    finally:
        os.close(fd)
    assert left.anything and not left.why
    return {"left": left.digest, "shut": [*left.shut]}


@pytest.mark.parametrize("saved", [None, "letter.txt", "made with sudo/letter.txt", "made with sudo/x", "a folder"])
def test_what_the_app_could_not_delete_never_keeps_it_open_and_hides_nothing_saved(root, saved):  # noqa: F811
    """The review of 2a4b87b: with a folder of root's left in it, the helper didn't look, and what was saved since was lost."""
    top, *_ = root
    call("ramdisk_open", size_mb=512, noexec=True)
    disk = top / "home/alice/RAMDisk"
    disk.chmod(0o700)
    (disk / "made with sudo/deep").mkdir(parents=True)
    (disk / "made with sudo/x").write_text("x")
    left = left_in(disk)
    if saved is None:
        assert call("ramdisk_close", **left)["closed"]
        return
    (disk / saved).mkdir() if saved == "a folder" else (disk / saved).write_text("y")
    with pytest.raises(helper.Refused, match="something was saved in ~/RAMDisk after its files were overwritten") as e:
        call("ramdisk_close", **left)
    assert e.value.data == {"saved": True} and (disk / saved).exists()


@pytest.mark.skipif(os.geteuid() == 0, reason="root looks into every folder")
def test_a_folder_the_app_cant_look_into_doesnt_keep_it_open(root, monkeypatch):  # noqa: F811
    top, *_ = root
    call("ramdisk_open", size_mb=512, noexec=True)
    disk = top / "home/alice/RAMDisk"
    disk.chmod(0o700)
    (disk / "root's/in it").mkdir(parents=True)
    (disk / "root's").chmod(0)
    left = left_in(disk)
    assert left["shut"] == [(disk / "root's").stat().st_ino]
    real = os.stat
    monkeypatch.setattr(os, "open", lambda path, *a, real=os.open, **k: real(path, *a, **k) if path != "root's" else pytest.fail("looked into"))
    assert real(disk / "root's") and call("ramdisk_close", **left)["closed"]
    monkeypatch.undo()
    (disk / "root's").chmod(0o700)


@pytest.mark.parametrize("args", [{"left": "x"}, {"left": 1}, {"left": "0" * 63}, {"left": "", "shut": None}, {"shut": [-1]}, {"shut": [True]},
                                  {"shut": ["1"]}, {"shut": [1 << 64]}, {"shut": [1] * 20_001}])
def test_the_helper_takes_what_was_left_as_the_app_says_it_only(root, args):  # noqa: F811
    with pytest.raises(helper.Refused, match="bad request"):
        call("ramdisk_close", **args)


def test_what_cant_be_looked_through_is_never_taken_for_what_was_left(root, monkeypatch):  # noqa: F811
    top, *_ = root
    call("ramdisk_open", size_mb=512, noexec=True)
    disk = top / "home/alice/RAMDisk"
    disk.chmod(0o700)
    deep = disk
    for _ in range(helper.DEEPEST_IN_RAMDISK + 2):
        deep = deep / "d"
    deep.mkdir(parents=True)
    fd = os.open(disk, os.O_RDONLY)
    try:
        left = R.left_in(fd, "RAMDisk")
        assert left.digest == "" and left.anything and left.why == "what is left in it couldn't be looked through (it goes too deep)"
        monkeypatch.setattr(helper, "DEEPEST_IN_RAMDISK", 1000)
        assert R.left_in(fd, "RAMDisk").digest
        monkeypatch.setattr(helper, "MOST_IN_RAMDISK", 100)
        assert R.left_in(fd, "RAMDisk").why == "what is left in it couldn't be looked through (there is too much in it)"
    finally:
        os.close(fd)
    with pytest.raises(helper.Refused, match="something was saved"):
        call("ramdisk_close", left="", shut=[])


def test_another_one_opened_there_since_is_said_to_be_one(root, monkeypatch):  # noqa: F811
    """It was said that something else than the RAM disk is mounted there, to be unmounted: their own new RAM disk."""
    call("ramdisk_open", size_mb=512, noexec=True)
    monkeypatch.setattr(helper, "_ramdisk_seen", lambda path, uid, disk=None: disk is None)
    with pytest.raises(helper.Refused, match="was closed, and another one opened there since") as e:
        call("ramdisk_close", disk="0:71/4f3a", **NOTHING)
    assert e.value.data == {"another": True}
    monkeypatch.setattr(helper, "_ramdisk_seen", lambda path, uid, disk=None: False)
    with pytest.raises(helper.Refused, match="something other than the RAM disk") as e:
        call("ramdisk_close", disk="0:71/4f3a", **NOTHING)
    assert not e.value.data


def test_the_apps_own_marks_are_nothing_saved(root, tmp_path, monkeypatch):  # noqa: F811
    """A window that shows the browser panel while the password is typed marks the emptied disk as its own."""
    top, *_ = root
    assert set(helper.RAMDISK_MARKS) == {owner.TOKEN, *B.UNINDEXED}
    call("ramdisk_open", size_mb=512, noexec=False, name="TempBrowser")
    disk = top / "home/alice/TempBrowser"
    disk.chmod(0o700)
    host = make_host(tmp_path / "window")
    assert owner.claim(host, "TempBrowser", disk)                       # what the app itself writes
    owner.release(host, "TempBrowser")
    monkeypatch.setattr(B, "root", lambda host: disk)
    B._unindexed(host)
    assert set(os.listdir(disk)) == set(helper.RAMDISK_MARKS)
    (disk / "page.html").write_text("x")
    with pytest.raises(helper.Refused, match="something was saved"):
        call("ramdisk_close", name="TempBrowser", **NOTHING)
    (disk / "page.html").unlink()
    assert call("ramdisk_close", name="TempBrowser", **NOTHING)["closed"]


@pytest.mark.parametrize("disk_name", ["TempBrowser", "RAMDisk"])
@pytest.mark.parametrize("mark, what", [
    (owner.TOKEN, "my own notes"), (owner.TOKEN, ""), (owner.TOKEN, "0" * 32 + "\nand more"), (owner.TOKEN, None), (".nomedia", None),
    (".nomedia", "an album's list"), (".trackerignore", "*.tmp\n"), (".trackerignore", None), (".nomedia", os.symlink), (".nomedia", os.mkfifo)])
def test_a_file_of_the_users_by_the_name_of_a_mark_is_kept(root, disk_name, mark, what):  # noqa: F811
    """Whatever had one of the three names went with the disk, a folder and all that was in it too."""
    top, *_ = root
    call("ramdisk_open", size_mb=512, noexec=False, name=disk_name)
    disk = top / "home/alice" / disk_name
    disk.chmod(0o700)
    if what is None:
        (disk / mark).mkdir()
    elif what is os.symlink:
        os.symlink("letter.txt", disk / mark)
    elif what is os.mkfifo:
        os.mkfifo(disk / mark)
    else:
        (disk / mark).write_text(what)
    with pytest.raises(helper.Refused, match="something was saved"):
        call("ramdisk_close", name=disk_name, **NOTHING)
    assert os.path.lexists(disk / mark) and helper._mounted_at(f"/home/alice/{disk_name}")


@pytest.mark.parametrize("mark", helper.RAMDISK_MARKS)
def test_the_ram_disk_has_no_marks_of_the_apps(root, mark):  # noqa: F811
    """The app writes them in ~/TempBrowser only."""
    top, *_ = root
    call("ramdisk_open", size_mb=512, noexec=True)
    disk = top / "home/alice/RAMDisk"
    disk.chmod(0o700)
    (disk / mark).write_text("0" * 32 + "\n" if mark == owner.TOKEN else "")
    with pytest.raises(helper.Refused, match="something was saved"):
        call("ramdisk_close", **NOTHING)


@pytest.mark.parametrize("given", ["0:71/", "0:71/xyz", "71", "0:71/4f3a/1", "0:71 ", 71, ["0:71"]])
def test_the_helper_takes_a_disks_own_name_only(root, given):  # noqa: F811
    with pytest.raises(helper.Refused, match="bad request"):
        call("ramdisk_close", disk=given)


def test_the_answer_says_so(root):  # noqa: F811
    """The app reads it from the answer, not from its words."""
    top, *_ = root
    privileged = FakePrivileged()
    privileged.call("ramdisk_open", {"name": "RAMDisk", "size_mb": 512, "noexec": True})
    disk = top / "home/alice/RAMDisk"
    disk.chmod(0o700)
    (disk / "x").write_text("x")
    with pytest.raises(HelperError) as e:
        privileged.call("ramdisk_close", {"name": "RAMDisk", **NOTHING})
    assert e.value.data == {"saved": True}


def test_what_the_overwrite_left_is_what_is_asked_for(host, monkeypatch):  # noqa: F811
    disk = open_ramdisk(host, name="RAMDisk")
    (disk / "x").write_text("x")
    w = B.users_or_wipe(host, disk)[1]
    assert not w.left.anything and R.closing(host, "RAMDisk", w.which, w.left) == {"name": "RAMDisk", **NOTHING}
    assert w.went() == "its files were overwritten and deleted"
    (disk / "x").write_text("in a folder that root made")
    monkeypatch.setattr(trees, "empty", lambda *args: None)
    w = B.users_or_wipe(host, disk)[1]
    assert w.files == 1 and w.left.anything and R.closing(host, "RAMDisk", w.which, w.left) == {"name": "RAMDisk", **left_in(disk)}
    assert w.went() == "its files were overwritten, but not all that is in it could be deleted"
    w.failed.append("x")
    assert w.went() == "its files couldn't all be overwritten and deleted"
    w.left = R.Left("0" * 64, (), False)
    assert w.went() == "its files were deleted, but couldn't all be overwritten first"


@pytest.fixture(params=["a new file", "the same file", "the same file, by its other name"])
def saving(request, monkeypatch):
    """Something is saved after a folder was gone through, before what is in it is deleted: in a file of its own, or in one that was
    overwritten already, as nano and a shell's > save (the third look at 2a4b87b's fixes: it went, and was said to be overwritten)."""
    real, times = trees.empty, []

    def empty(folder, *args):
        times.append(1)
        if len(times) == 1:
            with open(f"/proc/self/fd/{folder}/letter.txt", "w") as f:
                f.write("saved just now")
        real(folder, *args)
    monkeypatch.setattr(trees, "empty", empty)

    def before(disk):
        if request.param != "a new file":
            (disk / "letter.txt").write_text("the draft")
        if request.param.endswith("other name"):
            os.link(disk / "letter.txt", disk / "link.txt")
        return {"a new file": 0, "the same file": 1}.get(request.param, 1)
    return before


def test_a_file_saved_during_the_overwrite_is_kept(cat, host, mounting, saving):  # noqa: F811
    """It was deleted, neither overwritten nor said. Nobody is asked for a password for nothing."""
    disk, asked = host.home / "RAMDisk", []

    def ask():
        asked.append(1)
        return mounting
    c = app_for(cat, host, start_helper=ask)
    assert c.post("/api/tools/ramdisk/open", headers=H, json={"size_mb": 256, "noexec": True}).status_code == 200
    disk.chmod(0o700)
    (disk / "secret.txt").write_text("secret")
    more = saving(disk)
    assert c.post("/api/admin/drop", headers=H, json={}).status_code == 200
    r = c.post("/api/tools/ramdisk/close", headers=H, json={})
    assert r.status_code == 409 and r.json()["wiped"]["files"] == 1 + more and len(asked) == 1
    assert r.json()["error"].startswith("~/RAMDisk stays open: something was saved in it while its files were being overwritten. Take out")
    assert {p.name for p in disk.iterdir()} - {"link.txt"} == {"letter.txt"} and (disk / "letter.txt").read_text() == "saved just now"
    r = c.post("/api/tools/ramdisk/close", headers=H, json={})
    assert r.status_code == 200 and r.json()["wiped"]["files"] == 1 and not r.json()["ramdisk"]["open"]


def test_closing_one_that_another_window_opened_again_says_so(cat, host, mounting, monkeypatch):  # noqa: F811
    c = app_for(cat, host, start_helper=lambda: mounting)
    assert c.post("/api/tools/ramdisk/open", headers=H, json={"size_mb": 256, "noexec": True}).status_code == 200
    (host.home / "RAMDisk").chmod(0o700)
    monkeypatch.setattr(helper, "_ramdisk_seen", lambda path, uid, disk=None: disk is None)
    monkeypatch.setattr(R, "closing", lambda host, name, which, left: {"name": name, "disk": "0:71/4f3a", "left": left.digest})
    released: list[str] = []
    monkeypatch.setattr(owner, "release", lambda host, name: released.append(name))
    r = c.post("/api/tools/ramdisk/close", headers=H, json={})
    assert released == ["RAMDisk"]                      # the new one is that window's
    assert r.status_code == 409 and r.json()["error"].startswith("~/RAMDisk was closed by another window of the app")
    assert r.json()["error"].endswith("The new one stays open.")


def test_a_file_saved_while_the_password_is_typed_is_kept(cat, host, mounting):  # noqa: F811
    disk = host.home / "RAMDisk"
    asked = []

    def ask():
        asked.append(1)
        if len(asked) == 2:                                             # the close's, after the overwrite
            (disk / "letter.txt").write_text("saved just now")
        return mounting
    c = app_for(cat, host, start_helper=ask)
    assert c.post("/api/tools/ramdisk/open", headers=H, json={"size_mb": 256, "noexec": True}).status_code == 200
    disk.chmod(0o700)
    (disk / "secret.txt").write_text("secret")
    assert c.post("/api/admin/drop", headers=H, json={}).status_code == 200
    r = c.post("/api/tools/ramdisk/close", headers=H, json={})
    assert len(asked) == 2 and r.status_code == 409 and r.json()["wiped"]["files"] == 1
    assert r.json()["error"].startswith("~/RAMDisk stays open: something was saved in it after its files were overwritten")
    assert [p.name for p in disk.iterdir()] == ["letter.txt"] and (disk / "letter.txt").read_text() == "saved just now"
    r = c.post("/api/tools/ramdisk/close", headers=H, json={})          # asked for again, seeing it
    assert r.status_code == 200 and r.json()["wiped"]["files"] == 1 and not r.json()["ramdisk"]["open"]


class Closing:
    """The helper: it sees what is in the disk, as the real one does."""

    def __init__(self, disk):
        self.disk, self.calls = disk, []

    def call(self, action, args, timeout=None):
        self.calls.append(args)
        fd = os.open(self.disk, os.O_RDONLY)
        try:
            there = helper.whats_in(fd, True, set(args["shut"]))[0]
        finally:
            os.close(fd)
        if there != args["left"]:
            raise HelperError("something was saved in ~/TempBrowser after its files were overwritten", {"saved": True})
        return {"closed": True}


@pytest.fixture
def owned(host, monkeypatch):  # noqa: F811
    disk = open_ramdisk(host)
    assert owner.claim(host, "TempBrowser", disk)
    (disk / "page.html").write_text("visited")
    left: list[str] = []
    monkeypatch.setattr(B, "note_left_open", lambda host, why: left.append(why))
    monkeypatch.setattr(R, "holders_on_device", lambda host, path: {})
    monkeypatch.setattr(R, "users_of", lambda host, path: [])
    return host, disk, left


def test_on_quitting_what_is_saved_meanwhile_goes_as_the_rest_does(owned, monkeypatch):
    """Nobody is there to ask at a logout, and the files are to go however long the prompt stays up."""
    host, disk, left = owned  # noqa: F811
    helper_, done, left_in = Closing(disk), threading.Event(), R.left_in
    monkeypatch.setattr(R, "left_in", lambda *args: (left_in(*args), done.set())[0])

    def ask():
        assert done.wait(30)                                            # the overwrite runs while it asks: once it has looked at what is left
        (disk / "late.part").write_text("saved just now")
        return helper_
    said = B.close_disk(host, ask)
    assert said.startswith("~/TempBrowser was closed: ") and not os.listdir(disk) and not left
    assert helper_.calls == [{"name": "TempBrowser", **NOTHING}] * 2


def test_on_quitting_what_is_saved_during_the_overwrite_goes_too(owned, saving):
    host, disk, left = owned  # noqa: F811
    h, more = Closing(disk), saving(disk)
    assert B.close_disk(host, lambda: h) == f"~/TempBrowser was closed: {2 + more} files overwritten and deleted." and not os.listdir(disk)
    assert h.calls == [{"name": "TempBrowser", "left": "", "shut": []}, {"name": "TempBrowser", **NOTHING}] and not left


def test_on_quitting_what_couldnt_be_done_isnt_said_to_be(owned, monkeypatch):
    """The note for the next start said that the files were overwritten and deleted, whatever had become of them."""
    host, disk, left = owned  # noqa: F811
    monkeypatch.setattr(trees, "empty", lambda *args: None)
    said = B.close_disk(host, lambda: None)
    why = "its files were overwritten, but not all that is in it could be deleted, and it couldn't be unmounted without administrator access"
    assert said == f"~/TempBrowser stays open: {why}." and left == [why]


def test_what_is_saved_in_a_file_while_it_is_overwritten_is_kept(host, monkeypatch):  # noqa: F811
    disk, real = open_ramdisk(host, name="RAMDisk"), R._overwrite
    (disk / "x").write_text("the draft")

    def overwrite(fd, size):
        n = real(fd, size)
        (disk / "x").write_text("three hours of work")
        return n
    monkeypatch.setattr(R, "_overwrite", overwrite)
    w = B.users_or_wipe(host, disk)[1]
    assert w.left.why.startswith("something was saved in it while") and (disk / "x").read_text() == "three hours of work"


@pytest.mark.skipif(os.geteuid() == 0, reason="root looks into every folder")
def test_what_is_in_a_folder_of_roots_and_couldnt_be_overwritten_is_said(host, monkeypatch):  # noqa: F811
    """One that can be listed and not gone through (0744): what is in it was left out without a word."""
    disk = open_ramdisk(host, name="RAMDisk")
    (disk / "root's").mkdir()
    (disk / "root's/x").write_text("x")
    (disk / "root's").chmod(0o444)
    monkeypatch.setattr(trees, "chmod_entry", lambda *a: (_ for _ in ()).throw(PermissionError(1, "not permitted")))     # it is root's
    w = B.users_or_wipe(host, disk)[1]
    monkeypatch.undo()
    assert w.failed == ["root's/x"] and w.went() == "its files couldn't all be overwritten and deleted" and w.left.shut
    (disk / "root's").chmod(0o700)


@pytest.mark.skipif(os.geteuid() == 0, reason="root looks into every folder")
@pytest.mark.parametrize("mode", [0o600, 0o400, 0o500, 0o300, 0])
def test_a_disk_whose_own_folder_lost_a_right_can_be_closed(owned, mode):
    """chmod -R 600 on it: it never closed, and quitting said nothing at all."""
    host, disk, left = owned  # noqa: F811
    disk.chmod(mode)
    try:
        h = Closing(disk)
        assert B.close_disk(host, lambda: h) == "~/TempBrowser was closed: 1 file overwritten and deleted." and not left
        other = open_ramdisk(host, name="RAMDisk")
        (other / "x").write_text("x")
        other.chmod(mode)
        assert B.users_or_wipe(host, other)[1].files == 1
    finally:
        disk.chmod(0o700)
    assert not os.listdir(disk) and not os.listdir(other)


def test_quitting_says_that_a_disk_cant_be_opened(owned, monkeypatch):
    host, disk, left = owned  # noqa: F811
    monkeypatch.setattr(R, "let_in", lambda *a: (_ for _ in ()).throw(OSError(5, "Input/output error")))
    said = B.close_disk(host, lambda: pytest.fail("asked"))
    assert said.startswith("~/TempBrowser stays open: it couldn't be opened to overwrite its files (Input/output error).") and len(left) == 1
    owner.release(host, "TempBrowser")                  # one that isn't this copy's is nothing to say
    assert B.close_disk(host, lambda: pytest.fail("asked")) == "" and len(left) == 1


@pytest.mark.skipif(os.geteuid() == 0, reason="root looks into every folder")
@pytest.mark.parametrize("mark", helper.RAMDISK_MARKS)
def test_a_folder_nobody_else_can_look_into_by_a_marks_name_is_one_like_others(root, mark):  # noqa: F811
    """It "couldn't be looked through", and the disk stayed open for good."""
    from types import SimpleNamespace
    top, *_ = root
    call("ramdisk_open", size_mb=512, noexec=True, name="TempBrowser")
    disk = top / "home/alice/TempBrowser"
    disk.chmod(0o700)
    (disk / mark).mkdir(mode=0)
    left = left_in(disk, "TempBrowser")
    assert left["shut"] == [(disk / mark).stat().st_ino]
    (disk / mark).rmdir()
    # a file of root's isn't one either: the helper could read it, and the app can't
    (disk / mark).write_bytes(b"0" * 32 + b"\n" if mark == owner.TOKEN else b"")
    fd, st = os.open(disk, os.O_RDONLY), (disk / mark).stat()
    try:
        assert helper._is_mark(mark, fd, st)
        assert not helper._is_mark(mark, fd, SimpleNamespace(st_mode=st.st_mode, st_uid=st.st_uid + 1))
        assert not helper._is_mark(mark, fd, SimpleNamespace(st_mode=st.st_mode & ~0o400, st_uid=st.st_uid))
    finally:
        os.close(fd)


def test_the_helper_never_looks_into_a_disk_with_something_mounted_in_it(root, monkeypatch):  # noqa: F811
    """A share that doesn't answer, mounted in it while the password was typed, was waited for without an end, as root."""
    top, *_ = root
    call("ramdisk_open", size_mb=512, noexec=True)
    with open(top / "proc/self/mounts", "a") as f:
        f.write("alice@nas:/ /home/alice/RAMDisk/share fuse.sshfs rw 0 0\n")
    mountinfo(top)
    monkeypatch.setattr(helper, "whats_in", lambda *a: pytest.fail("looked into it"))
    with pytest.raises(helper.Refused, match=r"something else is mounted inside ~/RAMDisk \(share\): unmount it first") as e:
        call("ramdisk_close", **NOTHING)
    assert not e.value.data and helper._mounted_at("/home/alice/RAMDisk")


def test_the_answer_says_that_it_is_another_one(root, monkeypatch):  # noqa: F811
    privileged = FakePrivileged()
    privileged.call("ramdisk_open", {"name": "RAMDisk", "size_mb": 512, "noexec": True})
    monkeypatch.setattr(helper, "_ramdisk_seen", lambda path, uid, disk=None: disk is None)
    with pytest.raises(HelperError) as e:
        privileged.call("ramdisk_close", {"name": "RAMDisk", "disk": "0:71/4f3a", **NOTHING})
    assert e.value.data == {"another": True}


@pytest.mark.parametrize("first", ["raised", "one couldn't be overwritten"])
def test_on_quitting_a_second_overwrite_adds_to_the_first(owned, monkeypatch, first):
    """Where the first one ended halfway, the second went on and was taken for none: the disk stayed open, emptied."""
    host, disk, left = owned  # noqa: F811
    real, times = R.wipe, []

    def wipe(fd, **k):
        times.append(1)
        if len(times) == 1 and first == "raised":
            raise OSError(24, "Too many open files")
        w = real(fd, **k)
        if len(times) == 1:
            w.failed.append("page.html")
        return w
    monkeypatch.setattr(R, "wipe", wipe)

    class Saving(Closing):
        def call(self, action, args, timeout=None):
            if not self.calls:
                (self.disk / "late.txt").write_text("saved just now")
            return super().call(action, args)
    h = Saving(disk)
    said = B.close_disk(host, lambda: h)
    assert said == "~/TempBrowser was closed: 2 files overwritten and deleted" + (
        "." if first == "raised" else ", 1 that couldn't be overwritten gone with it.") and not left
    assert len(times) == len(h.calls) == 2 and not os.listdir(disk)


def test_on_quitting_what_is_left_isnt_said_to_be_saved(owned):
    """A folder of root's too deep to look through: "something was saved in it since" was untrue."""
    host, disk, left = owned  # noqa: F811
    monkey = pytest.MonkeyPatch()
    monkey.setattr(R, "left_in", lambda *a: R.Left(why="what is left in it couldn't be looked through (it goes too deep)"))
    try:
        said = B.close_disk(host, lambda: Closing(disk))
    finally:
        monkey.undo()
    assert "(what is left in it couldn't be looked through (it goes too deep))" in said and "was saved" not in said
    assert left and left[0].endswith("it couldn't be unmounted: what is left in it couldn't be looked through (it goes too deep)")


def test_whether_the_list_of_mounts_was_read(host):  # noqa: F811
    open_ramdisk(host)
    assert R.table_read(host)
    for f in ("mounts", "mountinfo"):
        (host.root / "proc/self" / f).unlink(missing_ok=True)
    assert not R.table_read(host)


def test_on_quitting_one_that_couldnt_be_overwritten_keeps_what_is_saved_since(owned, monkeypatch):
    host, disk, left = owned  # noqa: F811

    def wipe(disk, **k):
        raise OSError(24, "Too many open files")
    monkeypatch.setattr(R, "wipe", wipe)

    class Saving(Closing):
        def call(self, action, args, timeout=None):
            (self.disk / "late.txt").write_text("saved just now")
            return super().call(action, args)
    h = Saving(disk)
    said = B.close_disk(host, lambda: h)
    assert said.startswith("~/TempBrowser stays open: its files couldn't all be overwritten, and it couldn't be unmounted") and len(h.calls) == 1
    assert (disk / "late.txt").exists()
    assert "couldn't all be overwritten first" in B.close_disk(host, lambda: Closing(disk)) if owner.claim(host, "TempBrowser", disk) else False


def test_on_quitting_one_opened_again_since_is_left_alone(owned):
    host, disk, left = owned  # noqa: F811

    class Another(Closing):
        def call(self, action, args, timeout=None):
            raise HelperError("~/TempBrowser was closed, and another one opened there since", {"another": True})
    assert "another one opened there since" in B.close_disk(host, lambda: Another(disk)) and not left


def test_on_quitting_a_disk_that_is_written_to_on_and_on_stays_open(owned):
    host, disk, left = owned  # noqa: F811

    class Busy(Closing):
        def call(self, action, args, timeout=None):
            (self.disk / "again").write_text("x")
            return super().call(action, args)
    h = Busy(disk)
    said = B.close_disk(host, lambda: h)
    assert len(h.calls) == 3 and said.startswith("~/TempBrowser stays open: ") and "something was saved in ~/TempBrowser" in said
    assert left == ["its files were overwritten and deleted, but it couldn't be unmounted: something was saved in it since"]


def test_a_browser_started_meanwhile_is_not_emptied_under(owned, monkeypatch):
    host, disk, left = owned  # noqa: F811

    class Started(Closing):
        def call(self, action, args, timeout=None):
            (self.disk / "in use").write_text("x")
            monkeypatch.setattr(B, "disk_users", lambda host, path: ["mpv"])
            return super().call(action, args)
    h = Started(disk)
    assert B.close_disk(host, lambda: h).startswith("~/TempBrowser stays open: ")
    assert len(h.calls) == 1 and (disk / "in use").read_text() == "x" and len(left) == 1


# ------------------------------------------------------------------ what a set-up left

DOWNLOADS = """
import json, os, subprocess, sys
from pathlib import Path
from daprivacyscanner.host import FakeRunner, Host
from daprivacyscanner.tools import browser as B
top, how, uid = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])
mount = lambda *args: subprocess.run(["mount", *map(str, args)], check=True)
home, mine, stick = top / "home", top / "home/Downloads", top / "stick"
disk = home / "TempBrowser"
for folder in (disk, mine, stick, top / "run"):
    folder.mkdir(parents=True)
B.Host = Host
host = Host(home=home, environ={"HOME": str(home), "XDG_RUNTIME_DIR": str(top / "run")}, runner=FakeRunner(), uid=uid)
mount("-t", "tmpfs", "-o", "size=100m,mode=0700,uid=0,gid=0", "tmpfs", disk)
name = "tor-browser-linux-x86_64-15.0.3.tar.xz"
if how == "a link":
    os.symlink(mine, disk / B.DOWNLOADS)
else:
    (disk / B.DOWNLOADS).mkdir()
if how == "a folder mounted there":
    mount("--bind", mine, disk / B.DOWNLOADS)
there = disk / B.DOWNLOADS
for n in (name, name + ".asc", name + ".part", "letter.txt"):
    (there / n).write_text("mine")
(stick / name).write_text("another")
listing = lambda: sorted(p.name for p in there.iterdir() if p.read_text() == "mine")
got = {"removed": sorted(B.tidy_leftovers(host)), "after": listing()}
host.uid = os.getuid()                                  # as the user: the folder is theirs
import daprivacyscanner.tools.ramdisk as R
R._is_ours = lambda host, m: m.fstype == "tmpfs" and m.point == str(disk)
B.tidy(host, there / name)
got["tidied"] = listing()
B.ready = lambda host: None
try:
    B.copy_in(host, stick / name, {})
    got["copied"] = (there / name).read_text()
except B.BrowserError as e:
    got["copied"] = str(e)
class Net:
    def download(self, url, path, **k):
        path.write_text("downloaded")
        return type("R", (), {"ok": False, "status": 500, "error": ""})()
B.platform_name = lambda: next(iter(B.BROWSERS["tor"].platforms))
B.release = lambda net, b, plat: ("15.0.3", "https://dist.torproject.org/" + name, "https://dist.torproject.org/" + name + ".asc")
try:
    B.download(host, Net(), B.BROWSERS["tor"], {}, lambda: False)
except B.BrowserError as e:
    got["download"] = str(e)
got["end"] = listing()
print(json.dumps(got))
"""
NAME = "tor-browser-linux-x86_64-15.0.3.tar.xz"


@pytest.mark.parametrize("how, said", [("a folder mounted there", "Something else is mounted on “.downloads” in ~/TempBrowser"),
                                       ("a link", "~/TempBrowser/.downloads isn't a folder of yours in the RAM disk any more")])
def test_a_folder_of_the_users_at_downloads_keeps_its_files(tmp_path, how, said):
    """A Tor Browser archive they had saved in it was deleted as a set-up's own, or written over."""
    got = in_a_namespace(DOWNLOADS, tmp_path, how, os.getuid())
    mine = sorted([NAME, NAME + ".asc", NAME + ".part", "letter.txt"])
    assert got["removed"] == [] and got["after"] == got["tidied"] == got["end"] == mine
    assert got["copied"].startswith(said) and got["download"].startswith(said)


def test_what_a_set_up_left_is_removed(tmp_path):
    got = in_a_namespace(DOWNLOADS, tmp_path, "nothing", os.getuid())
    assert got["removed"] == [f".downloads/{NAME}{end}" for end in ("", ".asc", ".part")] and got["after"] == ["letter.txt"]
    assert got["copied"] == "another" and "couldn't be downloaded" in got["download"] and got["end"] == ["letter.txt"]
