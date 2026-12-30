"""What the reviews of 7acb1d8 and d98ddb0 found in closing a RAM disk and discarding a trial: another folder or memory disk seen at the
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
from test_server_tools import H, app_for, close_disk, host  # noqa: F401 - the fixture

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
if how in ("a second like it", "a second like it as it closes"):    # one of its own, right on it, the same in everything but its number
    def cover():
        mount("-t", "tmpfs", "-o", OURS, "tmpfs", disk)
        (disk / "sample").write_text("precious")
    sample = disk / "sample"
elif how == "a second like it, under it":
    def cover():
        mount("-t", "tmpfs", "-o", OURS, "tmpfs", disk)
        (disk / "own.txt").write_text("of the RAM disk")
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
elif how in ("as it closes", "a second like it as it closes"):                    # while its users are looked for, which takes seconds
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
       "blocked": st.blocked, "files": st.files, "usable": R.mounted(host, name), "ready": B.ready(host), "owned": owned,
       "inside": R.mounts_inside(host, disk)}
class Helper:
    calls = []
    def call(self, action, args, timeout=None):
        self.calls.append(action)
        self.asked = args
try:
    if how != "after it was looked at" and owned:
        B.note_left_open = lambda host, why: got.update(left=why)
        helper, which = Helper(), R.which(os.open(disk, os.O_PATH))
        got["quit"] = B.close_disk(host, lambda: helper)
        got["asked"] = helper.calls == [] or helper.asked == {"name": name, "disk": which, "left": helper.asked["left"], "shut": []}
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
@pytest.mark.parametrize("how", ["a second like it", "a second like it, under it"])
def test_of_two_that_are_mounted_alike_neither_is_emptied(tmp_path, name, how):
    """The one seen was taken for the RAM disk, whichever it was: its files were overwritten and deleted."""
    got = in_a_namespace(SCRIPT, tmp_path, name, how, os.getuid())
    assert got["entries"] == 2 and got["open"] and not got["usable"] and not got["files"] and got["called"] == []
    assert got["blocked"] == got["refused"] and got["ready"] == (got["blocked"] if name == "TempBrowser" else got["ready"])
    assert "one over the other" in got["blocked"] and f"sudo umount {got['home']}/{name}" in got["blocked"]
    assert got["inside"] == [f"what is over ~/{name}"]
    assert got["own"] is (how != "a second like it") and (how != "a second like it" or got["sample"] == "precious")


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


@pytest.mark.parametrize("how, said", [("as it closes", "Something else (tmpfs)"), ("a second like it as it closes", "Two filesystems")])
def test_what_is_mounted_over_it_as_it_closes_isnt_unmounted_in_its_place(tmp_path, how, said):
    """The overwrite was refused, and the other disk then unmounted all the same, and its files gone with it."""
    got = in_a_namespace(SCRIPT, tmp_path, "TempBrowser", how, os.getuid())
    assert got["sample"] == "precious" and got["called"] == [] and got["quit"].startswith(f"~/TempBrowser stays open: {said}")
    assert "mounted over it as it was closed" in got["left"]


AGAIN = """
import json, os, subprocess, sys
from pathlib import Path
from daprivacyscanner.host import FakeRunner, Host
from daprivacyscanner.privileged import HelperError
from daprivacyscanner.tools import browser as B, owner, ramdisk as R
top, how, uid = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])
mount = lambda folder: subprocess.run(["mount", "-t", "tmpfs", "-o", "size=4m,mode=0700,uid=0,gid=0", "tmpfs", str(folder)], check=True)
home, other = top / "home", top / "other"
disk = home / "TempBrowser"
for folder in (disk, other, top / "run"):
    folder.mkdir(parents=True)
host = Host(home=home, environ={"HOME": str(home), "XDG_RUNTIME_DIR": str(top / "run")}, runner=FakeRunner(), uid=uid)
mount(disk)
(disk / "own.txt").write_text("of the RAM disk")
assert owner.claim(host, "TempBrowser", disk)
before, numbers, left = disk.stat().st_dev, [], []
B.note_left_open = lambda host, why: left.append(why)

def another():                                          # closed in another window, and opened again there
    subprocess.run(["umount", str(disk)], check=True)
    if "another number" in how:
        mount(other)                                    # it takes the number that came free
    mount(disk)
    numbers.append(disk.stat().st_dev == before)
    (disk / "letter.txt").write_text("precious")

class Helper:
    calls = []
    def call(self, action, args, timeout=None):
        self.calls.append(args)
        if len(self.calls) > 1 and not os.listdir(disk):
            return {"closed": True}
        if "opened again" in how:
            another()
        elif not (disk / "letter.txt").exists():
            (disk / "letter.txt").write_text("saved just now")
        if how.startswith("taken over"):
            (disk / owner.TOKEN).write_text("0123456789abcdef" * 2 + "\\n")
        if how == "taken over":                         # by a copy that is running: it holds the lock
            self.other = owner._try_lock(host, "0123456789abcdef" * 2)
        if how == "refused, and closed elsewhere":
            subprocess.run(["umount", str(disk)], check=True)
        raise HelperError("something was saved in ~/TempBrowser", {"saved": how != "refused, and opened again"})

if how == "before it was overwritten":
    users = B.disk_users
    B.disk_users = lambda *a: (another(), users(*a))[1]
if how == "closed elsewhere before it was overwritten":
    users = B.disk_users
    B.disk_users = lambda *a: (users(*a), subprocess.run(["umount", str(disk)], check=True))[0]
if how == "no id of its own":
    R.which = R.device_of
said = B.close_disk(host, Helper)
letter = disk / "letter.txt"
print(json.dumps({"said": said, "left": left, "letter": letter.read_text() if letter.exists() else None, "same number": numbers,
                  "calls": len(Helper.calls)}))
"""


@pytest.mark.parametrize("how, calls", [("opened again", 1), ("opened again, another number", 1), ("refused, and opened again", 1),
                                        ("before it was overwritten", 0)])
def test_the_one_opened_in_its_place_as_the_app_quits_is_left_alone(tmp_path, how, calls):
    """The kernel gives the next RAM disk the first one's numbers: it was overwritten for something saved since in the first."""
    for n in range(20):                                 # (a program beside this one can take the number that came free: once more, then)
        got = in_a_namespace(AGAIN, tmp_path / str(n), how, os.getuid())
        assert got["letter"] == "precious" and got["calls"] == calls
        assert got["said"].startswith("~/TempBrowser was closed elsewhere as the app quit, and another one opened there") and not got["left"]
        if got["same number"] == ["another number" not in how]:
            return
    pytest.fail("the numbers weren't as wanted, 20 times over")


@pytest.mark.parametrize("how, why", [("taken over", "another window of the app uses it now"),
                                      ("no id of its own", "whether it is still the same one couldn't be told")])
def test_what_may_be_another_windows_by_then_isnt_overwritten_again(tmp_path, how, why):
    got = in_a_namespace(AGAIN, tmp_path, how, os.getuid())
    assert got["letter"] == "saved just now" and got["said"].startswith("~/TempBrowser stays open: its files were overwritten and deleted")
    assert got["left"] == [f"its files were overwritten and deleted, but it couldn't be unmounted: something was saved in it since, and {why}"]


@pytest.mark.parametrize("how, calls", [("refused, and closed elsewhere", 1), ("closed elsewhere before it was overwritten", 0)])
def test_one_closed_elsewhere_isnt_said_to_stay_open(tmp_path, how, calls):
    got = in_a_namespace(AGAIN, tmp_path, how, os.getuid())
    assert (got["said"], got["left"], got["calls"]) == ("~/TempBrowser was closed elsewhere as the app quit.", [], calls)


@pytest.mark.parametrize("how", ["saved", "taken over by one that ended"])
def test_what_was_saved_in_the_same_one_since_goes_as_the_rest_did(tmp_path, how):
    got = in_a_namespace(AGAIN, tmp_path, how, os.getuid())
    assert got["letter"] is None and got["said"] == "~/TempBrowser was closed: 2 files overwritten and deleted." and got["calls"] == 2


MEANWHILE = """
import json, mmap, os, stat, subprocess, sys
from pathlib import Path
from daprivacyscanner import trees
from daprivacyscanner.tools import ramdisk as R
disk, how = Path(sys.argv[1]), sys.argv[2]
subprocess.run(["mount", "-t", "tmpfs", "-o", "size=20m,mode=0700", "tmpfs", disk], check=True)
MB = 1 << 20
with open(disk / "vault.img", "wb") as f:
    f.seek(MB)                              # a hole on either side
    f.write(b"x" * 4 * MB)
    f.truncate(8 * MB)
other = os.open(disk / "vault.img", os.O_RDWR)
memory = mmap.mmap(other, 0)
real, real_open, times = os.write, os.open, [0]
def save():                                 # by another program, once the first two of its four MB are zeros
    if how == "in memory":
        memory[MB:MB + 4] = b"MINE"
    elif how != "nothing":
        os.pwrite(other, b"\\0" * 4 if how == "zeros" else b"MINE", {"in its hole": 5, "further on": 4 * MB, "at its end": 3 * MB - 4}.get(how, MB + 5))
def write(fd, data):
    n = real(fd, data)
    times[0] += 1
    if times[0] == 2:
        save()
    return n
def cant_be_read(path, flags, *a, **k):     # one of root's that everybody can write to; and as for who isn't root, by its mode
    if path == "vault.img" and flags & os.O_RDWR and (how == "nothing" or not stat.S_IMODE(os.stat(disk / path).st_mode) & 0o400):
        raise PermissionError(13, "Permission denied")
    return real_open(path, flags, *a, **k)
def not_ours(*_):
    raise PermissionError(1, "Operation not permitted")
os.write = write
if how in ("closed to its owner", "not to be read", "one of root's"):
    os.chmod(disk / "vault.img", {"closed to its owner": 0, "not to be read": 0o200}.get(how, 0o222))
    os.open = cant_be_read
if how == "one of root's":
    trees.chmod_entry, how = not_ours, "nothing"
w = R.wipe(os.open(disk, os.O_RDONLY))
os.write, os.open = real, real_open
print(json.dumps({"there": os.listdir(disk), "went": w.went(), "why": w.left.why, "files": w.files, "failed": w.failed, "now": os.pread(other, 8 * MB, 0).strip(b"\\0").decode()}))
"""


@pytest.mark.parametrize("how", ["in place", "at its end", "in its hole", "in memory", "closed to its owner", "not to be read", "further on", "zeros", "nothing", "one of root's"])
def test_what_was_saved_in_a_file_while_it_was_being_overwritten_isnt_deleted(tmp_path, how):
    """A disk image's program saves in place, and its size stays the same: behind where the overwriting had got to, it was deleted as the
    rest was, "overwritten and deleted". (What is saved further on is overwritten, as what was saved before.)"""
    got = in_a_namespace(MEANWHILE, tmp_path, how)
    kept = how not in ("further on", "zeros", "nothing", "one of root's")
    assert (got["there"], got["now"], got["files"], got["failed"]) == ((["vault.img"], "MINE", 1, []) if kept else ([], "", 1, [])), got
    assert got["went"] == ("its files were overwritten, but not all that is in it could be deleted" if kept else "its files were overwritten and deleted")
    assert got["why"] == ("something was saved in it while its files were being overwritten" if kept else "")


HELPER = """
import json, os, subprocess, sys
from pathlib import Path
from daprivacyscanner import helper
from daprivacyscanner.tools import ramdisk as R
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
number = lambda: "{0}:{1}".format(*(f(disk.stat().st_dev) for f in (os.major, os.minor)))
def which():                                            # as the app does, through a descriptor
    fd = os.open(disk, os.O_RDONLY)
    try:
        return R.which(fd)
    finally:
        os.close(fd)
one, first = number(), which()
seen["the one overwritten"] = helper._ramdisk_seen(str(disk), uid, first)
seen["by its number alone"] = first != one and helper._ramdisk_seen(str(disk), uid, one)
subprocess.run(["umount", disk], check=True)
mount("-t", "tmpfs", "-o", "size=4m,mode=0700,uid=0,gid=0", "tmpfs", disk)
seen["the next one, of the same number"] = helper._ramdisk_seen(str(disk), uid, first)          # (or of another, where something else took that just now)
seen["the next one itself"] = helper._ramdisk_seen(str(disk), uid, which())
mount("-t", "tmpfs", "-o", "size=4m,mode=0700,uid=0,gid=0", "tmpfs", disk)
look("two alike")
seen["two alike, the upper one"] = helper._ramdisk_seen(str(disk), uid, number())
two = number()
subprocess.run(["umount", disk], check=True)
subprocess.run(["umount", disk], check=True)
mount("-t", "tmpfs", "-o", "size=4m,mode=0700,uid=0,gid=0", "tmpfs", other)     # takes the number that came free
mount("-t", "tmpfs", "-o", "size=4m,mode=0700,uid=0,gid=0", "tmpfs", disk)
subprocess.run(["umount", other], check=True)
seen["another in its place"] = number() != one and helper._ramdisk_seen(str(disk), uid, one)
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
        "the one overwritten": True, "by its number alone": True, "the next one, of the same number": False, "the next one itself": True,
        "two alike": False, "two alike, the upper one": False, "another in its place": False,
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
        assert got["asked"]                                                             # for the one it overwrote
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
        r = close_disk(c, "browser")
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


# ------------------------------------------------------------------ something mounted inside the browser's folder

INSIDE = """
import json, os, subprocess, sys
from pathlib import Path
from daprivacyscanner.host import FakeRunner, Host
from types import SimpleNamespace
from daprivacyscanner.tools import browser as B, ramdisk as R, transfer as T
top, over, whose, uid = Path(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4])
mount = lambda *args: subprocess.run(["mount", *map(str, args)], check=True)
home = top / "home"
disk = home / "TempBrowser"
disk.mkdir(parents=True)
runner = FakeRunner()
runner.which = lambda name: "/usr/bin/" + name
host = Host(home=home, environ={"HOME": str(home)}, runner=runner, uid=0)
mine = R._is_ours                                       # the mount table names the user as the system does, outside of here
R._is_ours = lambda host, m: mine(SimpleNamespace(uid=uid), m)
mount("-t", "tmpfs", "-o", "size=64m,mode=0700,uid=0,gid=0", "tmpfs", disk)
b = B.BROWSERS["tor"]
start = disk / b.folder / b.start
start.parent.mkdir(parents=True, exist_ok=True)
start.write_text("x")
T.prepare(host, b.folder)
box = T.make_outbox(host, b.name)
(box / "waiting.jpg").write_text("a photo")
(disk / b.folder / "Browser/To upload/own.txt").write_text("own")
(home / "chosen.txt").write_text("chosen")
for f in (box / "waiting.jpg", disk / b.folder / "Browser/To upload/own.txt"):
    os.utime(f, (1e9, 1e9))
before = {"ready": B.ready(host), "uploads": [u["name"] for u in T.uploads(host, b.folder)]}

place = disk / over.replace("BROWSER", b.folder)
theirs = (disk if whose == "the same disk" else top) / "somebody else's"
theirs.mkdir()
if place.is_dir():
    for path in ([start.relative_to(disk / b.folder)] if place == disk / b.folder else []):
        (theirs / path).parent.mkdir(parents=True)
        (theirs / path).write_text("x")
    below = {"Browser": ["To upload", "Downloads"], b.folder: ["Browser/To upload", "Browser/Downloads"], box.name: ["Originals", "Not cleaned"]}
    for name in ["", *below.get(place.name, [])]:
        (theirs / name).mkdir(parents=True, exist_ok=True)
        (theirs / name / "own.txt").write_text("precious")
        os.utime(theirs / name / "own.txt", (1e9, 1e9))
    mount("--bind", theirs, place)
else:
    (theirs / "file").write_text("precious")
    os.utime(theirs / "file", (1e9, 1e9))
    mount("--bind", theirs / "file", place)
tree = lambda: {str(p.relative_to(theirs)): p.read_text() for p in sorted(theirs.rglob("*")) if p.is_file()}
was, said = tree(), {}
T._LOOKS[b.folder] = {"waiting.jpg": tuple(getattr((box / "waiting.jpg").stat(), n) for n in ("st_ino", "st_size", "st_mtime_ns"))} \\
    if (box / "waiting.jpg").exists() else {}
seen = []
adding = T._add_fd
T._add_fd = lambda host, folder, sfd, name, clean, settled=None: seen.append(name) or adding(host, folder, sfd, name, False)
def ask(what, call):
    try:
        got = call()
        said[what] = "done" if got is None or isinstance(got, (Path, tuple)) else got
    except (T.TransferError, B.BrowserError) as e:
        said[what] = "refused: " + str(e)
ask("ready", lambda: B.ready(host))
ask("uploads", lambda: [u["name"] for u in T.uploads(host, b.folder)])
ask("downloads", lambda: [d.name for d in T.downloads(host, b.folder)[0]])
ask("open a download", lambda: os.close(T.open_finished(host, b.folder, "own.txt")))
ask("run the outbox", lambda: T.run_outbox(host, b.folder, b.name))
ask("add", lambda: T.add(host, b.folder, home / "chosen.txt", False)["name"])
ask("remove", lambda: T.remove_upload(host, b.folder, "own.txt"))
ask("prepare", lambda: T.prepare(host, b.folder))
ask("a folder", lambda: B._dir(host, b.folder + "/Browser/To upload"))
ask("a chosen file", lambda: os.close(T._open_chosen(host, place / "own.txt" if place.is_dir() else place)))
ask("make the outbox", lambda: T.make_outbox(host, b.name))
ask("remove the outbox", lambda: T.remove_outbox(host, b.name))
print(json.dumps({"before": before, "said": said, "theirs": tree() == was, "seen": seen}))
"""

NAMED = "Something else is mounted on “{}” in ~/TempBrowser, so what is there isn't in it. Unmount it first."
UP = "BROWSER/Browser/To upload"


@pytest.mark.parametrize("whose", ["another disk", "the same disk"])
@pytest.mark.parametrize("over, refused", [
    (UP, {"add", "remove", "prepare", "a folder"}),
    ("BROWSER/Browser/Downloads", {"open a download", "prepare"}),
    ("BROWSER/Browser", {"open a download", "add", "remove", "prepare", "a folder"}),
    ("BROWSER", {"open a download", "add", "remove", "prepare", "a folder"}),
    ("Outbox for Tor Browser", {"make the outbox", "remove the outbox"}),
    ("Outbox for Tor Browser/Originals", {"make the outbox", "remove the outbox"}),
    ("Outbox for Tor Browser/Not cleaned", {"make the outbox", "remove the outbox"}),
    (UP + "/own.txt", {"remove"}),
])
def test_what_is_mounted_inside_the_browsers_folder_is_neither_listed_nor_changed(tmp_path, over, refused, whose):
    """A folder of the user's bound over To upload was listed as the browser's, took copies that then stayed on the drive, and
    lost its files; by the same path on the same filesystem, whose number says nothing, as well."""
    got = in_a_namespace(INSIDE, tmp_path, over, whose, os.getuid())
    said, name = got["said"], over.rsplit("/", 1)[-1]
    assert got["before"] == {"ready": None, "uploads": ["own.txt"]} and got["theirs"], got
    folder = {"BROWSER": "tor-browser"}.get(name, name)
    assert said["ready"] == f"~/TempBrowser/{over.replace('BROWSER', 'tor-browser')} is mounted inside ~/TempBrowser, so what is put " \
        "there isn't in the RAM disk. Unmount it first."
    others = {k for k, v in said.items() if str(v).startswith("refused: ")}
    assert others - {"a chosen file", "open a download", "remove the outbox"} == refused - {"open a download", "remove the outbox"}
    assert refused <= others
    for what in refused if name != "own.txt" else ():
        assert said[what] == "refused: " + NAMED.format(folder), what
    in_browser = over.startswith("BROWSER") and "Downloads" not in over
    assert said["uploads"] == ([] if in_browser else ["own.txt"]) and said["downloads"] == []
    if not over.startswith("BROWSER"):                                  # nothing is cleaned that couldn't be moved away then
        assert got["seen"] == ["chosen.txt"] and said["run the outbox"] == {"cleaned": [], "not_cleaned": []}
    assert said["a chosen file"].startswith("refused: ")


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
