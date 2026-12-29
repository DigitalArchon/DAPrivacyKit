"""What the review of 90f51be found in closing a RAM disk: yes to closing an empty one overwrote the next one, opened and used while
the question was on the screen; two helpers of one protocol number asked for different things to be sure that nothing was saved
meanwhile, and each did without what it wasn't given; and an error on the way to a file's data was taken for its end."""

from __future__ import annotations

import errno
import json
import os

import pytest

from conftest import skip_if_root
from daprivacyscanner import helper, privileged
from daprivacyscanner.tools import browser as B
from daprivacyscanner.tools import owner
from daprivacyscanner.tools import ramdisk as R
from test_browser_tool import open_ramdisk
from test_ramdisk import NOTHING, call, disk_at, root  # noqa: F401 - the fixture
from test_review_b15_ramdisk import in_a_namespace
from test_server_tools import H, app_for, close_disk, host, mounting  # noqa: F401 - the fixtures

NAMES = {"tool": "RAMDisk", "browser": "TempBrowser"}


def shown(client, disk="tool") -> dict:
    return next(d for d in client.get("/api/tools/travel", headers=H).json()["ramdisks"] if d["name"] == NAMES[disk])


# ------------------------------------------------------------------ which one was asked about

ASKED = """
import json, os, subprocess, sys
from pathlib import Path
from fastapi.testclient import TestClient
from daprivacyscanner import catalogue
from daprivacyscanner.host import FakeRunner, Host
from daprivacyscanner.server import create_app
from daprivacyscanner.tools import ramdisk as R
top, name, how, uid = Path(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4])
home = top / "home"
disk = home / name
disk.mkdir(parents=True)
(top / "run").mkdir()
if how == "no id of its own":
    R.which = R.device_of
def mount():
    subprocess.run(["mount", "-t", "tmpfs", "-o", "size=4m,mode=0700,uid=0,gid=0", "tmpfs", disk], check=True)
host = Host(home=home, environ={"HOME": str(home), "XDG_RUNTIME_DIR": str(top / "run")}, runner=FakeRunner(), uid=uid)
class Helper:
    calls = []
    def alive(self): return True
    def close(self): pass
    def call(self, action, args, timeout=None):
        self.calls.append(args)
        subprocess.run(["umount", str(disk)], check=True)
        return {"closed": True}
H = {"X-Token": "t"}
page = TestClient(create_app("t", catalogue.load(), make_host=lambda: host, start_helper=Helper))
def status():
    return next(d for d in page.get("/api/tools/travel", headers=H).json()["ramdisks"] if d["name"] == name)
def close(seen):
    r = page.post("/api/tools/ramdisk/close", headers=H, json={"disk": "browser" if name == "TempBrowser" else "tool", "which": seen["which"]})
    return [r.status_code, r.json().get("error"), sorted(p.name for p in disk.iterdir()) if os.path.ismount(disk) else None]
mount()
number, seen = disk.stat().st_dev, status()
if how != "the same":                                   # closed in another window, and opened again there
    for _ in range(50):                                 # (a program beside this one can take the number that came free: once more, then)
        subprocess.run(["umount", str(disk)], check=True)
        mount()
        if disk.stat().st_dev == number:
            break
(disk / "draft.txt").write_text("the draft")
got = {"seen": [seen["open"], seen["files"]], "same number": disk.stat().st_dev == number, "first": close(seen)}
if os.path.ismount(disk):
    again = status()
    got |= {"another": again["which"] != seen["which"], "files": again["files"], "second": close(again)}
print(json.dumps(got | {"asked": len(Helper.calls)}))
"""




@pytest.mark.parametrize("name", ["RAMDisk", "TempBrowser"])
@pytest.mark.parametrize("how", ["the next one", "no id of its own"])
def test_yes_to_closing_one_never_overwrites_the_next(tmp_path, name, how):
    """The first was empty when it was shown; the second has the first's number."""
    got = in_a_namespace(ASKED, tmp_path, name, how, os.getuid())
    assert got["seen"] == [True, 0] and got["same number"]
    status, error, there = got["first"]
    assert status == 409 and there == ["draft.txt"] and error.endswith("See what is in it now, then close it. Nothing was closed.")
    assert error.startswith(f"~/{name} was closed, and another one opened there, since" if how == "the next one" else f"What is in ~/{name} has changed since")
    assert got["another"] and got["files"] == 1 and got["second"] == [200, None, None] and got["asked"] == 1


@pytest.mark.parametrize("name", ["RAMDisk", "TempBrowser"])
def test_the_one_that_was_asked_about_is_closed_with_what_was_saved_in_it_since(tmp_path, name):
    assert in_a_namespace(ASKED, tmp_path, name, "the same", os.getuid())["first"] == [200, None, None]


@pytest.mark.parametrize("which", ["", None, 1, ["8:3"], {}, True, "8:3", "8:3/0"])
@pytest.mark.parametrize("disk", NAMES)
def test_nothing_is_closed_for_an_answer_about_no_disk_that_is_there(cat, host, disk, which):  # noqa: F811
    folder = open_ramdisk(host, name=NAMES[disk])
    (folder / "draft.txt").write_text("the draft")
    c = app_for(cat, host, start_helper=lambda: pytest.fail("nobody is asked for administrator access"))
    for body in ({"disk": disk, "which": which}, {"disk": disk}):
        r = c.post("/api/tools/ramdisk/close", headers=H, json=body)
        assert r.status_code == 409 and r.json()["error"].endswith("See what is in it now, then close it. Nothing was closed.")
    assert (folder / "draft.txt").read_text() == "the draft"


def test_every_view_says_which_one_it_shows(cat, host):  # noqa: F811
    c = app_for(cat, host)
    assert shown(c)["which"] == shown(c, "browser")["which"] == ""       # closed
    tool, browser = (open_ramdisk(host, name=n) for n in NAMES.values())
    fd = os.open(tool, os.O_RDONLY)
    try:
        its = R.which(fd)
    finally:
        os.close(fd)
    get = lambda path: c.get(path, headers=H).json()["ramdisk"]["which"]
    assert its and {shown(c)["which"], shown(c, "browser")["which"], get("/api/tools"), get("/api/tools/ramdisk"), get("/api/tools/browser")} == {its}


@skip_if_root
def test_one_whose_top_folder_is_shut_is_told_apart_too(cat, host, mounting, monkeypatch):  # noqa: F811
    c = app_for(cat, host, start_helper=lambda: mounting)
    assert c.post("/api/tools/ramdisk/open", headers=H, json={"size_mb": 256, "noexec": True}).status_code == 200
    disk = host.home / "RAMDisk"
    disk.chmod(0o700)
    (disk / "x").write_text("x")
    disk.chmod(0o600)
    assert shown(c)["which"] and (shown(c)["files"], shown(c)["uncounted"]) == (0, True)
    monkeypatch.setattr(R, "which", R.device_of)                        # what is in it can't be told then
    assert shown(c)["which"] == ""
    r = close_disk(c)
    assert r.status_code == 409 and r.json()["error"].startswith("It couldn't be told which ~/RAMDisk you were asked about.")
    assert (disk / "x").exists() and shown(c)["which"] and close_disk(c).status_code == 200


def test_what_another_program_does_with_it_meanwhile_changes_nothing(host, monkeypatch):  # noqa: F811
    """Without an id of its own: read, or marked by the app itself."""
    monkeypatch.setattr(R, "which", R.device_of)
    disk = open_ramdisk(host)
    (disk / "x").write_text("x")
    before = R.status(host, "TempBrowser").which
    assert "=" in before and (disk / "x").read_text() == "x" and owner.claim(host, "TempBrowser", disk)
    try:
        assert R.status(host, "TempBrowser").which == before
        (disk / "x").write_text("y")
        assert R.status(host, "TempBrowser").which not in ("", before)
        with pytest.raises(R.Another, match="has changed since you were asked"):
            B.users_or_wipe(host, disk, seen=before)
        assert (disk / "x").read_text() == "y"
    finally:
        owner.release(host, "TempBrowser")


# ------------------------------------------------------------------ what the helper has to be told

@pytest.mark.parametrize("missing", ["disk", "left", "shut"])
def test_the_helper_unmounts_nothing_without_all_that_keeps_what_was_saved(root, missing):  # noqa: F811
    top, *_ = root
    call("ramdisk_open", size_mb=512, noexec=True)
    disk = top / "home/alice/RAMDisk"
    disk.chmod(0o700)
    args = {"name": "RAMDisk", "disk": disk_at("/home/alice/RAMDisk"), **NOTHING}
    for saved in (False, True):
        if saved:
            (disk / "late.txt").write_text("new")
        for given in ({k: v for k, v in args.items() if k != missing}, {**args, missing: None}):
            reply = helper.handle(json.dumps({"id": 1, "action": "ramdisk_close", "args": given}))
            assert not reply["ok"] and reply["error"] == "bad request" and helper._mounted_at("/home/alice/RAMDisk")
    (disk / "late.txt").unlink()
    assert helper.handle(json.dumps({"id": 1, "action": "ramdisk_close", "args": args}))["ok"]


def test_the_request_of_the_version_before_is_refused(root):  # noqa: F811
    """2a4b87b's, which said `device` and `emptied`: this helper knew neither, and unmounted it."""
    call("ramdisk_open", size_mb=512, noexec=True)
    device = disk_at("/home/alice/RAMDisk")
    reply = helper.handle(json.dumps({"id": 1, "action": "ramdisk_close", "args": {"name": "RAMDisk", "device": device, "emptied": True}}))
    assert not reply["ok"] and helper._mounted_at("/home/alice/RAMDisk")


@pytest.mark.parametrize("protocol, stale", [(33, True), (34, True), (helper.PROTOCOL, False), (helper.PROTOCOL + 1, True)])
def test_a_helper_from_the_way_to_this_release_is_out_of_date(tmp_path, monkeypatch, protocol, stale):
    """Two that ask for other things both said 34."""
    installed = tmp_path / "daprivacyscanner-helper"
    installed.write_text(f"#!/usr/bin/python3 -I\nPROTOCOL = {protocol}\n")
    monkeypatch.setattr(privileged, "installed_helper", lambda: installed)
    assert privileged.installed_helper_stale() is stale and helper.PROTOCOL > 34


# ------------------------------------------------------------------ an error isn't the end of the file

HOW = ["finding its data", "finding where that ends", "writing", "syncing", "checking"]


@pytest.fixture(params=HOW)
def failing(request, monkeypatch):
    """What an input/output error comes from, in a file that begins with "private"."""
    seek, write, sync, pread = os.lseek, os.write, os.fsync, os.pread

    def error(fd):
        if os.fstat(fd).st_size == 7 and pread(fd, 7, 0) in (b"private", bytes(7)):
            raise OSError(errno.EIO, "Input/output error")
    if request.param.startswith("finding"):
        what = os.SEEK_DATA if request.param == HOW[0] else os.SEEK_HOLE
        monkeypatch.setattr(os, "lseek", lambda fd, at, how: seek(fd, at, how) if how != what else error(fd) or seek(fd, at, how))
    elif request.param == "writing":
        monkeypatch.setattr(os, "write", lambda fd, data: write(fd, data) if data.strip(b"\0") else error(fd) or write(fd, data))
    elif request.param == "syncing":
        monkeypatch.setattr(os, "fsync", lambda fd: error(fd) or sync(fd))
    else:
        monkeypatch.setattr(os, "pread", lambda fd, n, at: error(fd) or pread(fd, n, at))
    return request.param


def test_what_an_error_kept_from_being_overwritten_isnt_deleted_or_said_to_be(cat, host, mounting, failing):  # noqa: F811
    c = app_for(cat, host, start_helper=lambda: mounting)
    assert c.post("/api/tools/ramdisk/open", headers=H, json={"size_mb": 256, "noexec": True}).status_code == 200
    disk = host.home / "RAMDisk"
    disk.chmod(0o700)
    (disk / "in").mkdir()
    (disk / "in/draft").write_bytes(b"private")
    (disk / "other").write_bytes(b"another, longer one")
    r = close_disk(c)
    assert r.status_code == 409 and r.json()["error"] == (
        "~/RAMDisk stays open: in/draft (Input/output error) couldn't be overwritten, so it was left in it (restarting the computer "
        "ends the RAM disk if that goes on). Take out what you need of it, then close it again.")
    wiped = r.json()["wiped"]
    assert (wiped["files"], wiped["failed"]) == (1, ["in/draft"]) and wiped["bytes"] == len("another, longer one")
    assert (disk / "in/draft").exists() and not (disk / "other").exists() and mounting.calls[-1][0] == "ramdisk_open"


def test_and_quitting_says_so(host, failing):  # noqa: F811
    """As the app quits there is nobody to ask: it is unmounted, and that isn't said of a file that was overwritten."""
    disk = open_ramdisk(host)
    assert owner.claim(host, "TempBrowser", disk)
    (disk / "draft").write_bytes(b"private")

    class Helper:
        calls: list = []

        def call(self, action, args, timeout=None):
            self.calls.append(args)
            assert args["left"] not in ("", NOTHING["left"])            # with the file in it, which is known
    said = B.close_disk(host, Helper)
    assert said == "~/TempBrowser was closed: 0 files overwritten and deleted, 1 that couldn't be overwritten gone with it." and len(Helper.calls) == 1


def test_many_of_them_are_named_shortly(tmp_path, monkeypatch):
    disk = tmp_path / "disk"
    disk.mkdir()
    for n in range(5):
        (disk / f"f{n}").write_text("x")

    def fail(fd):
        raise OSError(errno.EIO, "Input/output error")
    monkeypatch.setattr(os, "fsync", fail)
    fd = os.open(disk, os.O_RDONLY)
    try:
        w = R.wipe(fd, name="RAMDisk")
    finally:
        os.close(fd)
    assert len(w.failed) == 5 and w.left.why.count("(Input/output error)") == 3 and ", and 2 more couldn't be overwritten, so they were left" in w.left.why


def test_the_end_of_the_data_still_is_one(tmp_path):
    """Holes, an empty file, and one cut short while it was gone through."""
    path = tmp_path / "x"
    with open(path, "wb") as f:
        f.truncate(1 << 20)
    with open(path, "r+b") as f:
        assert R._overwrite(f.fileno(), 1 << 20) == 0 and R._all_zeros(f.fileno(), 1 << 20)
        f.write(b"x" * 5000)
        f.flush()
        assert R._overwrite(f.fileno(), 1 << 20) >= 5000 and R._all_zeros(f.fileno(), 1 << 20)
        f.truncate(0)
        assert R._overwrite(f.fileno(), 1 << 20) == 0 and R._all_zeros(f.fileno(), 1 << 20)
