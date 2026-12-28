"""What the review of 777a024 found in deleting: an item of the trash too deep for a descriptor a level was left in part,
its record deleted all the same, and the fix said to be done."""

from __future__ import annotations

import json
import os
import resource
import shutil
import socket
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from conftest import make_host, skip_if_root
from daprivacyscanner import fix, trees
from daprivacyscanner.fix import DeleteFiles, FixPlan, apply_plan
from daprivacyscanner.model import Status
from daprivacyscanner.undo import UndoLog
from test_fixes import redetect, run_fix
from test_review_b14_sandbox import deep


@pytest.fixture(autouse=True)
def usual_limit(tmp_path):
    """The descriptors a process usually has (a test runner can have many more), and nothing deep left for pytest."""
    old = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (1024, old[1]))
    yield
    resource.setrlimit(resource.RLIMIT_NOFILE, old)
    for p in tmp_path.iterdir():
        trees.delete(p)


def trash(tmp_path, *names):
    """A trash with an item and its record for each of `names`."""
    host = make_host(tmp_path, home_files={".local/share/Trash/files/a.txt": "x",
                                           ".local/share/Trash/info/a.txt.trashinfo": "[Trash Info]\nPath=/a.txt\n",
                                           **{f".local/share/Trash/info/{n}.trashinfo": "[Trash Info]\n" for n in names}})
    return host, host.home / ".local/share/Trash"


def held(host, log, res):
    return UndoLog.summary(log.get(res.entry_id), host)["steps"]


@pytest.mark.parametrize("depth", [48, 1100, 2220])
def test_a_trashed_folder_goes_whole_however_deep(cat, tmp_path, depth):
    host, t = trash(tmp_path, "deep")
    os.close(deep(t / "files/deep", depth))
    (t / "files/deep/near").write_text("12345")
    plan, res, log = run_fix(cat, host, "enc.trash", desktop=("kde",))
    assert f"{plan.actions[0].display_root}/deep/  (a folder, with everything in it: 2 files)" in shown(tmp_path, depth)
    assert res.ok and not res.left and [st["left"] for st in held(host, log, res)] == [0, 0]
    assert os.listdir(t / "files") == [] and os.listdir(t / "info") == []
    assert redetect(cat, host, "enc.trash").status is Status.PASS


def shown(tmp_path, depth) -> list[str]:
    """The dry run of the same trash, made again: the plan above is applied already."""
    host, t = trash(tmp_path / "again", "deep")
    os.close(deep(t / "files/deep", depth))
    (t / "files/deep/near").write_text("12345")
    a = DeleteFiles(t / "files", [t / "files/deep"], "trashed files", "~/.local/share/Trash/files", whole=True)
    assert a.size == 5 + (t / "files/deep").lstat().st_size
    return a.preview()


def test_what_couldnt_go_keeps_its_record_and_is_said(cat, tmp_path, monkeypatch):
    """The folder of another account's inside it, say: the rest goes, and the fix isn't said to be done."""
    host, t = trash(tmp_path, "album")
    (t / "files/album/sub").mkdir(parents=True)
    for n in ("sub/stuck", "sub/other", "near"):
        (t / "files/album" / n).write_text("x")
    real = os.unlink

    def unlink(path, *, dir_fd=None):
        if path == "stuck":
            raise PermissionError(13, "Operation not permitted")
        real(path, dir_fd=dir_fd)
    monkeypatch.setattr(trees.os, "unlink", unlink)
    _, res, log = run_fix(cat, host, "enc.trash", desktop=("kde",))
    assert sorted(p.name for p in (t / "files").rglob("*")) == ["album", "stuck", "sub"]
    assert os.listdir(t / "info") == ["album.trashinfo"]                      # it can still be restored; a.txt's went
    assert res.ok and res.left == ["Deleted 1 item of trashed files in ~/.local/share/Trash/files. 1 item couldn't be "
                                   "deleted completely: what is left is still there"]
    assert res.applied[1] == ("Deleted 1 file of trash records in ~/.local/share/Trash/info. 1 record kept: what it is about "
                              "is still in the trash, and can be restored")
    assert [st["left"] for st in held(host, log, res)] == [1, 0]
    # once it can be deleted, it goes with its record
    monkeypatch.undo()
    _, res, _ = run_fix(cat, host, "enc.trash", desktop=("kde",))
    assert res.ok and not res.left and os.listdir(t / "files") == os.listdir(t / "info") == []


def test_an_item_something_is_mounted_in_stays_with_its_record(cat, tmp_path, monkeypatch):
    host, t = trash(tmp_path, "vault")
    (t / "files/vault/mnt").mkdir(parents=True)
    (t / "files/vault/mnt/inside").write_text("x")
    table = tmp_path / "mounts"
    table.write_text(f"gocryptfs {t}/files/vault/mnt fuse.gocryptfs rw 0 0\n")
    monkeypatch.setattr(fix, "MOUNT_TABLE", str(table))
    _, res, _ = run_fix(cat, host, "enc.trash", desktop=("kde",))
    assert len(res.left) == 1 and (t / "files/vault/mnt/inside").exists() and os.listdir(t / "info") == ["vault.trashinfo"]


def test_records_of_items_long_gone_and_of_a_broken_link(cat, tmp_path):
    """One whose item was restored goes too. A link in the trash is there though what it points to isn't."""
    host, t = trash(tmp_path, "restored", "link")
    (t / "files/link").symlink_to("/nowhere")
    out = DeleteFiles(t / "info", sorted((t / "info").iterdir()), "trash records", "info", records_of=t / "files")
    log = UndoLog(host.home / ".local/state/daprivacyscanner")
    res = apply_plan(FixPlan("enc.trash", "t", [out]), host, log, confirmed_irreversible=True)
    assert res.ok and sorted(os.listdir(t / "info")) == ["a.txt.trashinfo", "link.trashinfo"] and "2 records kept" in res.applied[0]


@skip_if_root
def test_a_record_is_kept_while_it_cant_be_told(tmp_path):
    host, t = trash(tmp_path)
    (t / "files").chmod(0)
    try:
        assert fix._still_there(t / "files/a.txt") and not fix._still_there(t / "nothing")
    finally:
        (t / "files").chmod(0o700)


@skip_if_root
def test_read_only_and_shut_folders_in_an_item_go_with_it(cat, tmp_path):
    host, t = trash(tmp_path, "mod")
    for name, mode in (("ro", 0o555), ("shut", 0)):
        d = t / "files/mod" / name
        d.mkdir(parents=True)
        (d / "f").write_text("x")
        d.chmod(mode)
    [line] = [x for x in DeleteFiles(t / "files", [t / "files/mod"], "x", "files", whole=True).preview()]
    assert line == "files/mod/  (a folder, with everything in it: 1 file, and what couldn't be looked into)"
    _, res, _ = run_fix(cat, host, "enc.trash", desktop=("kde",))
    assert res.ok and not res.left and os.listdir(t / "files") == []


def test_a_link_deep_in_an_item_is_unlinked_never_followed(cat, tmp_path):
    host, t = trash(tmp_path, "deep")
    keep = host.home / "Documents"
    keep.mkdir()
    (keep / "taxes.pdf").write_text("x")
    os.close(deep(t / "files/deep", 40))
    bottom = Path(t / "files/deep", *["d"] * 40)
    (bottom / "docs").symlink_to(keep)
    (t / "files/deep/docs").symlink_to(keep)
    _, res, _ = run_fix(cat, host, "enc.trash", desktop=("kde",))
    assert res.ok and not res.left and os.listdir(t / "files") == [] and (keep / "taxes.pdf").exists()


def test_an_uninstalled_apps_deep_empty_folders_go_with_it(tmp_path):
    """Its files are listed one by one; the links and empty folders left were gone through with a descriptor a level."""
    host = make_host(tmp_path, home_files={"app/data": "x", "keep/f": "x"})
    app = host.home / "app"
    fd = deep(app / "cache")
    os.close(fd)
    bottom = os.open(app / "cache", os.O_RDONLY)
    for _ in range(1100):
        below = os.open("d", os.O_RDONLY, dir_fd=bottom)
        os.close(bottom)
        bottom = below
    os.unlink("secret", dir_fd=bottom)
    os.symlink(host.home / "keep", "link", dir_fd=bottom)
    os.close(bottom)
    log = UndoLog(host.home / ".local/state/daprivacyscanner")
    plan = FixPlan("x", "t", [DeleteFiles(app, [app / "data"], "data of an uninstalled app", "~/app", remove_root=True)])
    res = apply_plan(plan, host, log, confirmed_irreversible=True)
    assert res.ok and not res.left and not app.exists() and (host.home / "keep/f").exists()


def test_few_descriptors_are_open_while_it_deletes_and_counts(tmp_path, monkeypatch):
    os.close(deep(tmp_path / "top/m", 300))
    most, real = [0], os.listdir

    def listdir(at):
        most[0] = max(most[0], len(real("/proc/self/fd")))
        return real(at)
    before = len(os.listdir("/proc/self/fd"))
    monkeypatch.setattr(trees.os, "listdir", listdir)
    top = os.open(tmp_path / "top", trees.O_DIR)
    try:
        assert trees.measure(tmp_path / "top/m") == (1, 0, False)
        assert trees.delete_at(top, "m", os.fstat(top).st_dev) and real(tmp_path / "top") == []
    finally:
        os.close(top)
    assert most[0] <= before + trees.KEPT + 5


# ------------------------------------------------------------------ what is mounted inside, for real

BIND = """
import json, os, subprocess, sys
from pathlib import Path
from daprivacyscanner import trees
from daprivacyscanner.checks._util import files_under
from daprivacyscanner.fix import DeleteFiles
top = Path(sys.argv[1])
trash, album = top / "disk/alice/Trash/files", top / "disk/alice/Trash/files/album"
subprocess.run(["mount", "--bind", top / "disk/precious", album / "shown"], check=True)
if sys.argv[2] == "the item itself":
    subprocess.run(["mount", "--bind", top / "disk/precious", album], check=True)
home = top / "home/alice"                          # through a link, as the app's home is named
class Ctx:
    class host: pass
Ctx.host.home = home
if sys.argv[2] == "the table can't be matched":
    DeleteFiles._mounted_under = staticmethod(lambda path: False)
root = home / "Trash/files"
listed = [str(p) for p in files_under(home / "Trash")[0]]
measured = trees.measure(root / "album")[0]
print(json.dumps([DeleteFiles(root, [root / "album"], "x", "x", whole=True).apply(Ctx), listed, measured]))
"""


@pytest.mark.parametrize("how", ["below", "the table can't be matched", "the item itself"])
def test_a_folder_of_the_same_disk_mounted_in_an_item_is_never_emptied(tmp_path, how):
    """Its device number is the item's own, and the mount table names it by its real path: with /home a link to another
    disk's folder, the plan's path was in it nowhere, and what was mounted there was deleted with the item."""
    unshare = shutil.which("unshare")
    if not unshare or subprocess.run([unshare, "-Urm", "true"], capture_output=True).returncode:
        pytest.skip("no mount namespace of one's own here")
    for d in ("disk/precious", "disk/alice/Trash/files/album/shown", "disk/alice/Trash/files/album/more"):
        (tmp_path / d).mkdir(parents=True)
    (tmp_path / "disk/precious/taxes.pdf").write_text("x")
    (tmp_path / "disk/alice/Trash/files/album/more/f").write_text("x")
    (tmp_path / "home").symlink_to(tmp_path / "disk")
    r = subprocess.run([unshare, "-Urm", sys.executable, "-c", textwrap.dedent(BIND), str(tmp_path), how], capture_output=True, text=True,
                       timeout=30, env={**os.environ, "PYTHONPATH": str(Path(fix.__file__).parents[1])})
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "disk/precious/taxes.pdf").read_text() == "x"
    record, listed, measured = json.loads(r.stdout)
    assert record["left"] == 1 and record["deleted"] == 0
    assert not any("taxes" in p for p in listed) and measured == 1                # nor counted as what goes
    assert (tmp_path / "disk/alice/Trash/files/album/more/f").exists() is (how != "the table can't be matched")


def test_an_apps_folder_with_its_sockets_and_pipes_goes(tmp_path, monkeypatch):
    """They hold nothing, and were left with the folder, which History then said was removed."""
    host = make_host(tmp_path, home_files={"app/data": "x", "app/run/keep": "x"})
    app = host.home / "app"
    os.mkfifo(app / "pipe")
    monkeypatch.chdir(app)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind("run/socket")
    files = [app / "data", app / "run/keep"]
    out = DeleteFiles(app, files, "data of an uninstalled app", "~/app", remove_root=True).apply(fix.FixContext(host, tmp_path / "backups"))
    assert (out["left"], app.exists()) == (0, False) and "still there" not in out["text"]


@pytest.mark.parametrize("files", [["data"], []], ids=["with files", "that held none"])
def test_an_apps_folder_that_stays_is_said_to(cat, tmp_path, files):
    """Something the plan didn't list (added since, or too deep to be listed) keeps it there: said, not "removed"."""
    host = make_host(tmp_path, home_files={"app/new": "x", **{f"app/{f}": "x" for f in files}})
    app = host.home / "app"
    log = UndoLog(host.home / ".local/state/daprivacyscanner")
    plan = FixPlan("x", "t", [DeleteFiles(app, [app / f for f in files], "data of an uninstalled app", "~/app", remove_root=True)])
    res = apply_plan(plan, host, log, confirmed_irreversible=True)
    assert os.listdir(app) == ["new"] and len(res.left) == 1 and "still there" in res.left[0]
    assert [st["left"] for st in held(host, log, res)] == [1]


OVERLAY = """
    import json, os, subprocess, sys
    from pathlib import Path
    from types import SimpleNamespace
    from daprivacyscanner import trees
    from daprivacyscanner.checks._util import files_under
    from daprivacyscanner.fix import DeleteFiles
    top = Path(sys.argv[1])
    sh = lambda c: subprocess.run(c, shell=True, check=True, cwd=top)
    sh("mount -t tmpfs none cow && mkdir cow/up cow/work && mount -t overlay none -o lowerdir=$PWD/low,upperdir=$PWD/cow/up,"
       "workdir=$PWD/cow/work,userxattr live")
    home = top / "live/home/alice"
    (home / "cache/new").write_text("x")
    trash = home / "Trash/files"
    (trash / "album/sub").mkdir(parents=True)
    for p in (trash / "album/sub/f", trash / "note", trash / "bound"):
        p.write_text("x")
    os.symlink("note", trash / "link")
    sh(f"mount --bind precious/taxes.pdf {trash}/bound")
    other = os.stat(home / "cache/old/f").st_dev != os.stat(home / "cache").st_dev
    ctx = SimpleNamespace(host=SimpleNamespace(home=home))
    out = [DeleteFiles(home / "cache", files_under(home / "cache")[0], "cache", "~/cache").apply(ctx),
           DeleteFiles(trash, sorted(trash.iterdir()), "trashed files", "~/Trash", whole=True, prune=False).apply(ctx)]
    print(json.dumps([other, [[r["deleted"], r["left"]] for r in out], sorted(os.listdir(home / "cache")), sorted(os.listdir(trash))]))
"""


def test_a_live_systems_home_can_be_cleaned(tmp_path):
    """On an overlay, whose files have another device number than their folders: each was taken for something mounted
    there, and nothing in a live session could be deleted. A file mounted over one still is."""
    unshare = shutil.which("unshare")
    if not unshare or subprocess.run([unshare, "-Urm", "true"], capture_output=True).returncode:
        pytest.skip("no mount namespace of one's own here")
    for d in ("low/home/alice/cache/old", "cow", "live", "precious"):
        (tmp_path / d).mkdir(parents=True)
    (tmp_path / "low/home/alice/cache/old/f").write_text("x")
    (tmp_path / "precious/taxes.pdf").write_text("x")
    r = subprocess.run([unshare, "-Urm", sys.executable, "-c", textwrap.dedent(OVERLAY), str(tmp_path)], capture_output=True, text=True,
                       timeout=30, env={**os.environ, "PYTHONPATH": str(Path(fix.__file__).parents[1])})
    if "mount" in r.stderr and "overlay" in r.stderr:
        pytest.skip("no overlay in a namespace of one's own here")
    assert r.returncode == 0, r.stderr
    other, gone, cache, trash = json.loads(r.stdout)
    assert other and gone == [[2, 0], [3, 1]] and cache == [] and trash == ["bound"]
    assert (tmp_path / "precious/taxes.pdf").read_text() == "x"
