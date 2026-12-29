"""What the review of e5c0dfc found in deleting: something of the same disk mounted over a trial's file, or on its
folder, was overwritten or emptied before that was noticed. With real mounts, in a namespace of the test's own."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from daprivacyscanner import trees

SCRIPT = """
import json, os, subprocess, sys
from pathlib import Path
from daprivacyscanner import trees
from daprivacyscanner.tools import ramdisk, trial
top, how, where = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
mount = lambda *args: subprocess.run(["mount", *map(str, args)], check=True)
mount("-t", "tmpfs", "-o", "size=4m", "none", top)
ID = "0a1b2c3d4e5f"
base, mine = top / "daprivacyscanner-trial", top / "external"
folder = base / ID
(folder / "home/sub").mkdir(parents=True)
(folder / "home/own").write_text("of the trial")
(folder / "sample").write_text("own")
mine.mkdir()
(mine / "sample").write_text("precious")
(mine / "sample").chmod(0o400)
(mine / "sub").mkdir()
(mine / "sub/f").write_text("too")
mine.chmod(0o500)
state = lambda: [(mine / "sample").read_text(), (mine / "sub/f").read_text(), oct(mine.stat().st_mode), oct((mine / "sample").stat().st_mode)]
before = state()
if how == "a file":
    mount("--bind", mine / "sample", folder / "sample")
elif how == "a folder":
    mount("--bind", mine, folder / "home/sub")
elif how == "its own folder":
    mount("--bind", mine, folder)
elif how == "over the disk":
    mount("--bind", mine, top / "daprivacyscanner-trial")
    folder = base
if where == "leftovers":
    trial.places = lambda host: [{"id": "memory", "folder": str(base)}]
    trial.clear_leftovers(None)
    said = ""
elif where == "wiped":
    try:
        said = str(ramdisk.wipe(folder).failed)
    except OSError as e:
        said = e.strerror
else:
    t = trial.Trial(ID, folder, where, "program", "tool", "a program", state="ended")
    class Host:
        display = staticmethod(str)
    said = trial.discard(Host, t)
print(json.dumps({"same": state() == before, "said": said, "own": (folder / "home/own").exists(), "there": folder.exists()}))
"""


def mounted(tmp_path, *args) -> dict:
    unshare = shutil.which("unshare")
    if not unshare or subprocess.run([unshare, "-Urm", "true"], capture_output=True).returncode:
        pytest.skip("no mount namespace of one's own here")
    r = subprocess.run([unshare, "-Urm", sys.executable, "-c", textwrap.dedent(SCRIPT), str(tmp_path), *args], capture_output=True,
                       text=True, timeout=30, env={**os.environ, "PYTHONPATH": str(Path(trees.__file__).parents[1])})
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


@pytest.mark.parametrize("where", ["memory", "disk", "leftovers", "wiped"])
@pytest.mark.parametrize("how", ["a file", "a folder", "its own folder"])
def test_what_is_mounted_on_a_trial_is_left_as_it_is(tmp_path, how, where):
    got = mounted(tmp_path, how, where)
    assert got["same"] and got["there"]
    assert got["own"] is False                                          # the trial's own go, or are hidden by the mount
    if where != "leftovers":
        assert got["said"]


@pytest.mark.parametrize("where", ["memory", "disk", "leftovers"])
def test_a_trial_with_nothing_mounted_goes_whole(tmp_path, where):
    assert mounted(tmp_path, "nothing", where) == {"same": True, "said": "", "own": False, "there": False}


@pytest.mark.parametrize("where", ["memory", "disk"])
def test_where_the_kernel_doesnt_say_what_is_mounted_nothing_is_touched(tmp_path, monkeypatch, where):
    from daprivacyscanner.tools import trial
    folder = tmp_path / "daprivacyscanner-trial/0a1b2c3d4e5f"
    (folder / "shut").mkdir(parents=True)
    (folder / "f").write_text("x")
    (folder / "shut").chmod(0o500)
    monkeypatch.setattr(trees, "mount_id", lambda fd: -1)
    t = trial.Trial("0a1b2c3d4e5f", folder, where, "program", "tool", "a program", state="ended")

    class Host:
        display = staticmethod(str)
    assert "Not everything of the trial could be removed" in trial.discard(Host, t)
    assert (folder / "f").read_text() == "x" and (folder / "shut").stat().st_mode & 0o777 == 0o500


@pytest.mark.parametrize("name", ["RAMDisk", "TempBrowser"])
def test_what_is_mounted_over_the_ram_disk_isnt_the_ram_disk(tmp_path, name):
    """A folder of /tmp's own filesystem, in memory as well, bound over it: said to be open with nothing inside, and
    closing it emptied that folder; the RAM disk's own files stayed."""
    from conftest import make_host
    from daprivacyscanner.tools import ramdisk as R
    host = make_host(tmp_path)
    folder = host.home / name
    folder.mkdir()

    def table(*mounted):
        text = {"/proc/mounts": "", "/proc/self/mountinfo": "22 1 8:2 / / rw - ext4 /dev/sda2 rw\n"}
        for i, (root, fs) in enumerate(mounted):
            text["/proc/mounts"] += f"none {folder} {fs} rw,noexec,size=1024k 0 0\n"
            own = f"rw,mode=700,uid={host.uid}" if i == 0 else "rw"
            text["/proc/self/mountinfo"] += f"{90 + i} {89 + i if i else 22} 0:{60 + i} {root} {folder} rw - {fs} none {own}\n"
        for path, content in text.items():
            (host.root / path[1:]).parent.mkdir(parents=True, exist_ok=True)
            (host.root / path[1:]).write_text(content)
        st = R.status(host, name)
        assert R.mounted(host, name, under=True) is st.open
        assert R.mounted(host, name) is (st.open and not st.over)       # what is written there now goes into what is over it
        return st.open, st.other, R.mounts_inside(host, folder)
    assert table(("/", "tmpfs")) == (True, "", [])
    assert table(("/", "tmpfs"), ("/mine", "tmpfs")) == (True, "", [f"what is over ~/{name}"])
    assert table(("/", "tmpfs"), ("/", "ext4")) == (True, "", [f"what is over ~/{name}"])
    assert table(("/mine", "tmpfs"))[:2] == (False, "another folder")
    assert table(("/", "ext4"))[:2] == (False, "ext4")


def ram_disk(host, name, *lines):
    folder, homes = host.home / name, host.home.parent
    folder.mkdir(exist_ok=True)
    texts = {"proc/mounts": "", "proc/self/mountinfo": "22 1 8:2 / / rw - ext4 /dev/sda2 rw\n"
             f"23 22 8:2 {homes} {homes} rw - ext4 /dev/sda2 rw\n"}
    for own, parent, root, fs in lines:
        texts["proc/mounts"] += f"none {folder} {fs} rw,size=2048000k 0 0\n"
        texts["proc/self/mountinfo"] += f"{own} {parent} 0:60 {root} {folder} rw - {fs} none rw,mode=700,uid={host.uid}\n"
    for path, content in texts.items():
        (host.root / path).parent.mkdir(parents=True, exist_ok=True)
        (host.root / path).write_text(content)


def test_no_browser_is_set_up_on_a_disk_that_is_over_its_ram_disk(tmp_path):
    """A folder of the disk bound over ~/TempBrowser: the browser was said to be ready, and everything it kept went to the
    disk."""
    from conftest import make_host
    from daprivacyscanner.tools import browser as B, ramdisk as R
    host = make_host(tmp_path)
    ram_disk(host, "TempBrowser", (90, 23, "/", "tmpfs"))
    assert "is mounted" not in (B.ready(host) or "")
    ram_disk(host, "TempBrowser", (90, 23, "/", "tmpfs"), (91, 90, "/home/alice/disk", "ext4"))
    assert B.ready(host) == "Something else (ext4) is mounted over ~/TempBrowser. Unmount it first."
    st = R.status(host, "TempBrowser")
    assert st.open and st.over == "ext4" and not R.mounted(host, "TempBrowser")


def test_a_ram_disk_that_is_in_the_table_twice_is_one(tmp_path):
    """Where /home is bound onto itself, shared, the kernel lists the RAM disk under each: nothing is over it, and it could
    not be closed."""
    from conftest import make_host
    from daprivacyscanner.tools import ramdisk as R
    host = make_host(tmp_path)
    ram_disk(host, "RAMDisk", (90, 23, "/", "tmpfs"), (91, 22, "/", "tmpfs"))
    assert R.mounted(host) and R.mounts_inside(host, host.home / "RAMDisk") == [] and not R.status(host).over


def test_what_cant_be_told_from_a_mount_is_said_and_what_is_one_isnt(tmp_path, monkeypatch):
    """With no descriptor left to ask the kernel with: a folder that may be on this mount is missed, one that is on another is somebody else's."""
    for name in ("here", "unsure", "there"):
        (tmp_path / name).mkdir()
    real, where = trees.mount_id, {(tmp_path / "unsure").stat().st_ino: -1, (tmp_path / "there").stat().st_ino: 999_999}
    monkeypatch.setattr(trees, "mount_id", lambda fd: where.get(os.fstat(fd).st_ino, real(fd)))
    been = []
    missed = trees.descend(tmp_path, lambda fd, names: been.append("/".join(names)) or sorted(os.listdir(fd)))
    assert missed == ["unsure"] and been == ["", "here"]
    top = os.open(tmp_path, os.O_RDONLY)
    try:
        assert [trees.mounted_at(name, top) for name in ("here", "unsure", "there")] == [False, True, True]
        assert [trees.mounted_at(name, top, sure=True) for name in ("here", "there")] == [False, True]
        with pytest.raises(OSError):
            trees.mounted_at("unsure", top, sure=True)
    finally:
        os.close(top)
