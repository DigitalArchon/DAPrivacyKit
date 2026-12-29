"""What a second look at the fixes after the review of d98ddb0 found in the memory disks: files saved in one while the password
was typed were dropped as they were, and a set-up's leftovers were deleted from a folder of the user's mounted or linked at
~/TempBrowser/.downloads."""

from __future__ import annotations

import os
import time

import pytest

from conftest import make_host
from daprivacyscanner import helper, trees
from daprivacyscanner.privileged import FakePrivileged, HelperError
from daprivacyscanner.tools import browser as B
from daprivacyscanner.tools import owner
from daprivacyscanner.tools import ramdisk as R
from test_browser_tool import open_ramdisk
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
            call("ramdisk_close", emptied=True)
        assert saved.exists() and helper._mounted_at("/home/alice/RAMDisk")
        saved.rmdir() if saved.is_dir() else saved.unlink()
    assert call("ramdisk_close", emptied=True)["closed"] and not disk.exists()


def test_what_the_app_could_not_delete_never_keeps_it_open(root):  # noqa: F811
    top, *_ = root
    call("ramdisk_open", size_mb=512, noexec=True)
    disk = top / "home/alice/RAMDisk"
    disk.chmod(0o700)
    (disk / "of root's").write_text("x")
    assert call("ramdisk_close")["closed"]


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
        call("ramdisk_close", name="TempBrowser", emptied=True)
    (disk / "page.html").unlink()
    assert call("ramdisk_close", name="TempBrowser", emptied=True)["closed"]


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
        call("ramdisk_close", name=disk_name, emptied=True)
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
        call("ramdisk_close", emptied=True)


@pytest.mark.parametrize("given", ["0:71/", "0:71/xyz", "71", "0:71/4f3a/1", "0:71 ", 71, ["0:71"]])
def test_the_helper_takes_a_disks_own_name_only(root, given):  # noqa: F811
    with pytest.raises(helper.Refused, match="bad request"):
        call("ramdisk_close", disk=given)


@pytest.mark.parametrize("given", ["yes", 2, None, []])
def test_the_helper_takes_yes_or_no_only(root, given):  # noqa: F811
    with pytest.raises(helper.Refused, match="bad request"):
        call("ramdisk_close", emptied=given)


def test_the_answer_says_so(root):  # noqa: F811
    """The app reads it from the answer, not from its words."""
    top, *_ = root
    privileged = FakePrivileged()
    privileged.call("ramdisk_open", {"name": "RAMDisk", "size_mb": 512, "noexec": True})
    disk = top / "home/alice/RAMDisk"
    disk.chmod(0o700)
    (disk / "x").write_text("x")
    with pytest.raises(HelperError) as e:
        privileged.call("ramdisk_close", {"name": "RAMDisk", "emptied": True})
    assert e.value.data == {"saved": True}


def test_only_a_disk_left_empty_is_asked_for_as_one(host, monkeypatch):  # noqa: F811
    disk = open_ramdisk(host, name="RAMDisk")
    (disk / "x").write_text("x")
    w = B.users_or_wipe(host, disk)[1]
    assert w.empty and R.closing(host, "RAMDisk", w.which, w.empty) == {"name": "RAMDisk", "emptied": True}
    (disk / "x").write_text("in a folder that root made")
    monkeypatch.setattr(trees, "empty", lambda folder, dev=None: None)
    w = B.users_or_wipe(host, disk)[1]
    assert w.files == 1 and not w.empty and R.closing(host, "RAMDisk", w.which, w.empty) == {"name": "RAMDisk"}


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
        if args.get("emptied") and os.listdir(self.disk):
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


def test_on_quitting_what_is_saved_meanwhile_goes_as_the_rest_does(owned):
    """Nobody is there to ask at a logout, and the files are to go however long the prompt stays up."""
    host, disk, left = owned  # noqa: F811
    helper_ = Closing(disk)

    def ask():
        for _ in range(500):                                            # the overwrite runs while it asks
            if not os.listdir(disk):
                break
            time.sleep(0.01)
        (disk / "late.part").write_text("saved just now")
        return helper_
    said = B.close_disk(host, ask)
    assert said.startswith("~/TempBrowser was closed: ") and not os.listdir(disk) and not left
    assert helper_.calls == [{"name": "TempBrowser", "emptied": True}] * 2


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
