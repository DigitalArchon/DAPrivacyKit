"""What the review of 7acb1d8 found in closing a RAM disk and discarding a trial: another folder or memory disk seen at the
RAM disk's folder was emptied in its place, and a file with another name outside the trial was overwritten through the name
inside. With real mounts, in a namespace of the test's own."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from conftest import make_host
from daprivacyscanner import trees
from daprivacyscanner.tools import browser as B
from daprivacyscanner.tools import ramdisk as R
from daprivacyscanner.tools import owner
from fakes import mountinfo
from test_browser_tool import open_ramdisk
from test_server_tools import H, app_for, host  # noqa: F401 - the fixture

SCRIPT = """
import json, os, subprocess, sys
from pathlib import Path
from daprivacyscanner import blockdev
from daprivacyscanner.host import FakeRunner, Host
from daprivacyscanner.tools import browser as B, owner, ramdisk as R
top, name, how, uid = Path(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4])
mount = lambda *args: subprocess.run(["mount", *map(str, args)], check=True)
OURS = "size=4m,mode=0700,uid=0,gid=0"
home, other = top / "home", top / "other"
disk = home / name
disk.mkdir(parents=True)
other.mkdir()
(top / "run").mkdir()
env = {"HOME": str(home), "XDG_RUNTIME_DIR": str(top / "run")}
host = Host(home=home, environ=env, runner=FakeRunner(), uid=uid)
if how == "in the table twice":
    mount("--bind", home, home)
    mount("--make-shared", home)
    mount("--bind", home, home)
if how != "another memory disk, no RAM disk":
    mount("-t", "tmpfs", "-o", OURS, "tmpfs", disk)
    (disk / "own.txt").write_text("of the RAM disk")
owned = name == "TempBrowser" and "no RAM disk" not in how and owner.claim(host, name, disk)

mount("-t", "tmpfs", "-o", "size=4m" if how != "one like it bound over" else OURS, "none", other)
(other / name).mkdir()
sample = other / name / "sample"
def cover():
    if how == "the home folder":                # another filesystem's folder over the home folder
        mount("--bind", other, home)
    elif how in ("another memory disk", "another memory disk, no RAM disk", "one like it bound over"):
        mount("--bind", other, disk)
    elif how in ("a folder of another", "after it was looked at", "as it closes"):
        mount("--bind", other / name, disk)
(sample if how in ("the home folder", "a folder of another", "after it was looked at", "as it closes") else other / "sample").write_text("precious")
if how == "after it was looked at":
    look = R.look
    def look_then_cover(host, path, done=[]):
        found = look(host, path)
        if not done:
            done.append(1)
            cover()
        return found
    real_open = os.open
    def open_then(path, *a, **k):               # what is seen at the folder when it is opened isn't what the table said
        if Path(path) == disk and not k:
            cover()
        return real_open(path, *a, **k)
    st = R.status(host, name)
    R.look = lambda host, path, found=R.look(host, disk): found
    os.open = open_then
elif how == "as it closes":                    # while its users are looked for, which takes seconds
    st = R.status(host, name)
    users = B.disk_users
    def users_then_cover(*args):
        cover()
        return users(*args)
    B.disk_users = users_then_cover
else:
    cover()
    st = R.status(host, name)
where = lambda: next((p.read_text() for p in (sample, other / "sample") if p.exists()), None)
got = {"entries": sum(m.point == str(disk) for m in blockdev.mount_table(host)), "open": st.open, "other": st.other,
       "blocked": st.blocked, "files": st.files, "usable": R.mounted(host, name), "ready": B.ready(host), "owned": owned}
class Helper:
    calls = []
    def call(self, action, args, timeout=None):
        self.calls.append(action)
try:
    if how != "after it was looked at" and owned:
        B.note_left_open = lambda host, why: got.update(left=why)
        got["quit"] = B.close_disk(host, Helper)
    users, w = B.users_or_wipe(host, disk)
    got["wiped"] = w.files
except OSError as e:
    got["refused"] = e.strerror
got |= {"called": Helper.calls, "sample": where(), "own": (disk / "own.txt").exists(), "home": str(home)}
print(json.dumps(got))
"""


def in_a_namespace(script: str, *args) -> dict:
    unshare = [shutil.which("unshare") or "", "-Urmpf", "--mount-proc"]
    if not unshare[0] or subprocess.run([*unshare, "true"], capture_output=True).returncode:
        pytest.skip("no mount namespace of one's own here")
    r = subprocess.run([*unshare, sys.executable, "-c", textwrap.dedent(script), *map(str, args)], capture_output=True, text=True,
                       timeout=60, env={**os.environ, "PYTHONPATH": str(Path(trees.__file__).parents[1])})
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


@pytest.mark.parametrize("name", ["TempBrowser", "RAMDisk"])
@pytest.mark.parametrize("how", ["the home folder", "another memory disk", "a folder of another"])
def test_what_hides_the_ram_disk_is_never_emptied(tmp_path, name, how):
    got = in_a_namespace(SCRIPT, tmp_path, name, how, os.getuid())
    assert got["sample"] == "precious" and got["called"] == []
    assert got["open"] and not got["usable"] and got["files"] == 0                        # none of the other's files is counted
    where = f"{got['home']}, which hides ~/{name}" if how == "the home folder" else f"~/{name}"
    assert got["blocked"] == got["refused"] == f"Something else (tmpfs) is mounted over {where}. Unmount it first."
    if name == "TempBrowser":
        assert got["ready"] == got["blocked"]
        assert got["quit"].startswith("~/TempBrowser stays open: Something else (tmpfs)")


@pytest.mark.parametrize("name", ["TempBrowser", "RAMDisk"])
def test_another_memory_disk_mounted_there_isnt_the_ram_disk(tmp_path, name):
    got = in_a_namespace(SCRIPT, tmp_path, name, "another memory disk, no RAM disk", os.getuid())
    assert got["sample"] == "precious" and not got["open"] and got["other"] == "tmpfs" and got["refused"] == f"~/{name} isn't open."


def test_one_that_looks_like_it_and_is_mounted_elsewhere_too_isnt_taken_for_it(tmp_path):
    """/run/user/UID is a tmpfs of the user's own, as private as the RAM disk, bound there by hand."""
    script = SCRIPT.replace('"another memory disk, no RAM disk"', '"one like it bound over"')
    got = in_a_namespace(script, tmp_path, "RAMDisk", "one like it bound over", os.getuid())
    assert got["sample"] == "precious" and got["open"] and not got["usable"]
    assert got["blocked"] == got["refused"] and f"is mounted on {tmp_path}/other too" in got["blocked"]


@pytest.mark.parametrize("name", ["TempBrowser", "RAMDisk"])
def test_what_is_mounted_there_after_the_table_was_read_isnt_emptied(tmp_path, name):
    got = in_a_namespace(SCRIPT, tmp_path, name, "after it was looked at", os.getuid())
    assert got["sample"] == "precious" and "isn't what the list of what is mounted says" in got["refused"]


def test_what_is_mounted_over_it_as_it_closes_isnt_unmounted_in_its_place(tmp_path):
    """The overwrite was refused, and the other disk then unmounted all the same, and its files gone with it."""
    got = in_a_namespace(SCRIPT, tmp_path, "TempBrowser", "as it closes", os.getuid())
    assert got["sample"] == "precious" and got["called"] == [] and got["quit"].startswith("~/TempBrowser stays open: Something else (tmpfs)")
    assert "mounted over it as it was closed" in got["left"]


HELPER = """
import json, os, subprocess, sys
from pathlib import Path
from daprivacyscanner import helper
top, uid = Path(sys.argv[1]), int(sys.argv[2])
mount = lambda *args: subprocess.run(["mount", *map(str, args)], check=True)
home, other = top / "home", top / "other"
disk = home / "RAMDisk"
(disk).mkdir(parents=True)
(other / "RAMDisk").mkdir(parents=True)
seen = {}
look = lambda how: seen.update({how: helper._ramdisk_seen(str(disk), uid)})
look("nothing")
mount("-t", "tmpfs", "-o", "size=4m", "none", disk)
look("another memory disk")
subprocess.run(["umount", disk], check=True)
mount("-t", "tmpfs", "-o", "size=4m,mode=0700,uid=0,gid=0", "tmpfs", disk)
look("the RAM disk")
seen["another user's"] = helper._ramdisk_seen(str(disk), uid + 1)
mount("-t", "tmpfs", "-o", "size=4m", "none", disk)
look("one over it")
subprocess.run(["umount", disk], check=True)
mount("--bind", other, home)
look("one over the home folder")
subprocess.run(["umount", home], check=True)
look("the RAM disk again")
print(json.dumps(seen))
"""


def test_the_helper_unmounts_the_ram_disk_and_nothing_else(tmp_path):
    assert in_a_namespace(HELPER, tmp_path, os.getuid()) == {
        "nothing": False, "another memory disk": False, "the RAM disk": True, "another user's": False, "one over it": False,
        "one over the home folder": False, "the RAM disk again": True}


ROOT_OVER = """
import json, os, subprocess, sys
from pathlib import Path
from daprivacyscanner.host import FakeRunner, Host
from daprivacyscanner.tools import ramdisk as R
top, uid = Path(sys.argv[1]), int(sys.argv[2])
mount = lambda *args: subprocess.run(["mount", *map(str, args)], check=True)
disk = top / "home/RAMDisk"
disk.mkdir(parents=True)
host = Host(home=top / "home", environ={}, runner=FakeRunner(), uid=uid)
mount("--rbind", "/", "/")
mount("-t", "tmpfs", "-o", "size=4m,mode=0700,uid=0,gid=0", "tmpfs", disk)
(disk / "x").write_text("x")
st = R.status(host)
with R.held(host, disk) as fd:
    w = R.wipe(fd)
print(json.dumps({"open": st.open, "blocked": st.blocked, "files": st.files, "wiped": w.files}))
"""


def test_what_is_mounted_over_the_root_hides_nothing(tmp_path):
    """Every program's / is the one it had."""
    assert in_a_namespace(ROOT_OVER, tmp_path, os.getuid()) == {"open": True, "blocked": "", "files": 1, "wiped": 1}


@pytest.mark.parametrize("name", ["TempBrowser", "RAMDisk"])
@pytest.mark.parametrize("how", ["nothing", "in the table twice"])
def test_the_ram_disk_itself_is_emptied(tmp_path, name, how):
    """Where /home is bound onto itself, shared, the kernel lists the one RAM disk under each."""
    got = in_a_namespace(SCRIPT, tmp_path, name, how, os.getuid())
    assert got["entries"] == (2 if how != "nothing" else 1) and got["open"] and got["usable"] and not got["blocked"]
    assert got["sample"] == "precious" and not got["own"]
    if name == "TempBrowser":
        assert got["quit"] == "~/TempBrowser was closed: 1 file overwritten and deleted." and got["called"] == ["ramdisk_close"]
    else:
        assert got["wiped"] == 1


def test_where_only_the_short_list_can_be_read_nothing_is_done(tmp_path):
    host = make_host(tmp_path)                                          # noqa: F811
    folder = host.home / "TempBrowser"
    folder.mkdir()
    (folder / "sample").write_text("precious")
    (host.root / "proc").mkdir()
    (host.root / "proc/mounts").write_text(f"tmpfs {folder} tmpfs rw,size=4096k,mode=700,uid=1000 0 0\n")
    st = R.status(host, "TempBrowser")
    assert st.open and not st.files and "couldn't be read in full" in st.blocked and B.ready(host) == st.blocked
    with pytest.raises(R.NotTheDisk):
        B.users_or_wipe(host, folder)
    assert (folder / "sample").read_text() == "precious"
    mountinfo(host.root, host.uid)                                      # both, as on a real system
    assert R.mounted(host, "TempBrowser") and B.users_or_wipe(host, folder)[1].files == 1


@pytest.mark.parametrize("options, ours", [
    ("rw,size=4096k,mode=700,uid=1000,gid=1000,inode64", True),
    ("rw,size=4096k,mode=700,uid=1000,gid=1000,noswap", True),
    ("rw,size=4096k,uid=1000,gid=1000", False),                         # open to everyone (mode 1777): not one the app opens
    ("rw,size=4096k,mode=700,uid=1001", False),
    ("rw,size=4096k,mode=700", False),                                  # root's
])
def test_the_ram_disk_is_told_by_how_it_is_mounted(tmp_path, options, ours):
    host = make_host(tmp_path)                                          # noqa: F811
    (host.root / "proc/self").mkdir(parents=True)
    (host.root / "proc/self/mountinfo").write_text(
        "22 1 8:2 / / rw - ext4 /dev/sda2 rw\n"
        f"90 22 0:60 / {host.home}/RAMDisk rw,nosuid,nodev,noexec shared:9 - tmpfs tmpfs {options}\n")
    st = R.status(host)
    assert st.open is ours and st.other == ("" if ours else "tmpfs")
    if ours:
        assert st.noexec and st.size == "4096k" and st.noswap is ("noswap" in options)


def test_quitting_says_why_a_hidden_disk_stays_open_and_the_page_doesnt_offer_it(cat, host, monkeypatch):  # noqa: F811
    """The disk's mark can't be read under what hides it: quitting left it open without a word."""
    (host.root / f"run/user/{host.uid}").mkdir(parents=True)
    host.environ["XDG_RUNTIME_DIR"] = f"/run/user/{host.uid}"
    disk = open_ramdisk(host)
    c = app_for(cat, host, start_helper=lambda: pytest.fail("nobody is asked for administrator access"))
    assert owner.claim(host, "TempBrowser", disk)
    try:
        with open(host.root / "proc/self/mounts", "a") as f:
            f.write("/dev/sdb1 /home/alice ext4 rw 0 0\n")
        mountinfo(host.root)
        (disk / owner.TOKEN).rename(host.home / "the RAM disk's")            # not seen while something is over it
        (disk / "sample").write_text("precious")
        blocked = "Something else (ext4) is mounted over /home/alice, which hides ~/TempBrowser. Unmount it first."
        b = B.BROWSERS["tor"]                                                # what is seen there has a browser's folder of its own
        theirs = disk / b.folder / "Browser" / B.sandbox.UPLOADS / "theirs.txt"
        theirs.parent.mkdir(parents=True)
        theirs.write_text("precious")
        (disk / b.folder / b.start).parent.mkdir(parents=True, exist_ok=True)
        (disk / b.folder / b.start).write_text("x")
        (disk / "Outbox for Tor Browser/Originals").mkdir(parents=True)
        (disk / "Outbox for Tor Browser/Originals/a").write_text("precious")
        view = c.get("/api/tools/browser", headers=H).json()
        rd = view["ramdisk"]
        assert rd["open"] and rd["blocked"] == blocked and rd["files"] == 0 and not rd["other"] and rd["outbox_files"] == []
        assert not next(x for x in view["browsers"] if x["id"] == "tor")["installed"]
        for route, body in (("upload/remove", {"name": "theirs.txt"}), ("save", {"name": "theirs.txt", "folder": str(host.home)}),
                            ("show", {"which": "uploads"}), ("outbox", {"on": False}), ("remove", {})):
            r = c.post(f"/api/tools/browser/{route}", headers=H, json={"browser": "tor", **body})
            assert r.status_code >= 400, route
        assert theirs.read_text() == "precious" and (disk / "Outbox for Tor Browser/Originals/a").exists()
        assert [d["outbox_files"] for d in c.get("/api/tools/travel", headers=H).json()["ramdisks"]] == [[], []]
        r = c.post("/api/tools/ramdisk/close", headers=H, json={"disk": "browser"})
        assert r.status_code == 409 and r.json()["error"] == f"{blocked} Nothing was closed."
        assert [d["blocked"] for d in c.get("/api/tools/travel", headers=H).json()["ramdisks"]] == ["", blocked]
        assert B.close_disk(host, lambda: pytest.fail("asked")).startswith(f"~/TempBrowser stays open: {blocked} Then close")
        assert "mounted over it" in B.take_left_open(host)["why"] and (disk / "sample").read_text() == "precious"
    finally:
        owner.release(host, "TempBrowser")


def test_a_disk_the_helper_couldnt_unmount_is_said_to_be_open(host):  # noqa: F811
    """Something was opened in it, or mounted over it, between the overwrite and the unmount: the quit said nothing, and
    left no note."""
    from daprivacyscanner.privileged import HelperError
    (host.root / f"run/user/{host.uid}").mkdir(parents=True)
    host.environ["XDG_RUNTIME_DIR"] = f"/run/user/{host.uid}"
    disk = open_ramdisk(host)
    assert owner.claim(host, "TempBrowser", disk)

    class Helper:
        def call(self, action, args, timeout=None):
            raise HelperError("something other than the RAM disk is mounted over ~/TempBrowser")
    said = B.close_disk(host, Helper)
    assert said.startswith("~/TempBrowser stays open: its files were overwritten and deleted, but it couldn't be unmounted (something other")
    assert "couldn't be unmounted" in B.take_left_open(host)["why"]


# ------------------------------------------------------------------ hard links

LINKS = """
import json, os, subprocess, sys
from pathlib import Path
from daprivacyscanner.tools import ramdisk, trial
top, where = Path(sys.argv[1]), sys.argv[2]
subprocess.run(["mount", "-t", "tmpfs", "-o", "size=4m", "none", top], check=True)
folder = top / "daprivacyscanner-trial/0a1b2c3d4e5f"
(folder / "home/sub").mkdir(parents=True)
(top / "mine").write_text("private")
(top / "mine").chmod(0o400)
os.link(top / "mine", folder / "home/linked")
if where == "one mounted over":              # another name of the same file, which isn't in the trial's folders
    (folder / "home/over").write_text("x")
    subprocess.run(["mount", "--bind", top / "mine", folder / "home/over"], check=True)
(folder / "home/a").write_text("of the trial")
os.link(folder / "home/a", folder / "home/sub/b")
keep = {n: os.open(folder / "home" / n, os.O_RDONLY) for n in ("a", "linked")}
if where in ("wiped", "one mounted over"):
    w = ramdisk.wipe(folder)
    said = {"files": w.files, "linked": w.linked, "failed": w.failed}
else:
    class Host:
        display = staticmethod(str)
    said = trial.discard(Host, trial.Trial("0a1b2c3d4e5f", folder, where, "program", "tool", "a program", state="ended"))
print(json.dumps({"said": said, "mine": (top / "mine").read_text(), "mode": oct((top / "mine").stat().st_mode & 0o777),
                  "links": (top / "mine").stat().st_nlink, "left": folder.exists() and sorted(os.listdir(folder)),
                  "a": os.read(keep["a"], 100).decode()}))
"""


@pytest.mark.parametrize("where", ["memory", "disk", "wiped", "one mounted over"])
def test_a_file_with_another_name_outside_the_trial_is_left_as_it_is(tmp_path, where):
    got = in_a_namespace(LINKS, tmp_path, where)
    assert (got["mine"], got["mode"], got["links"]) == ("private", "0o400", 1)          # its name in the trial is gone
    assert got["left"] == (["home"] if where == "one mounted over" else [] if where == "wiped" else False)
    assert got["a"] == ("of the trial" if where == "disk" else "\0" * 12)               # both its names were in the trial
    if where in ("wiped", "one mounted over"):
        assert got["said"] == {"files": 1, "linked": ["home/linked"], "failed": []}
    elif where == "memory":
        assert "home/linked" in got["said"] and "another name" in got["said"]
    else:
        assert got["said"] == ""


OVER = """
import json, os, subprocess, sys
from pathlib import Path
from daprivacyscanner.tools import ramdisk
top = Path(sys.argv[1])
subprocess.run(["mount", "-t", "tmpfs", "-o", "size=4m", "none", top], check=True)
top = top / "trial"
top.mkdir()
for name in sys.argv[2]:
    if name == "b":
        os.link(top / "a", top / "b")
    else:
        (top / name).write_text("of the user" if name == "a" else "x")
keep = os.open(top / "a", os.O_RDONLY)
subprocess.run(["mount", "--bind", top / "a", top / "c"], check=True)
w = ramdisk.wipe(top)
print(json.dumps({"files": w.files, "linked": w.linked, "failed": w.failed, "left": sorted(os.listdir(top)), "a": os.read(keep, 100).decode()}))
"""


@pytest.mark.parametrize("order", ["cab", "abc"])
def test_a_file_mounted_over_another_is_overwritten_by_its_own_names(tmp_path, order):
    """The name it was mounted at counted as one of its own: nothing was written, and nothing said."""
    assert in_a_namespace(OVER, tmp_path, order) == {"files": 1, "linked": [], "failed": [], "left": ["c"], "a": "\0" * 11}
