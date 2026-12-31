"""The review of 2026-12-28, sandboxes: folders thousands deep and folders no one may open (a wipe, a discard and closing
~/TempBrowser gave up part of the way), what /proc still said of the computer, and a trial's memory going to swap."""

from __future__ import annotations

import os
import resource
import shutil
import subprocess
from pathlib import Path

import pytest

from conftest import skip_if_root
from daprivacyscanner.fix import CopyTree, FixContext
from daprivacyscanner.tools import browser as B
from daprivacyscanner.tools import owner, ramdisk, sandbox, trial
from test_browser_tool import app_for, open_ramdisk
from test_review_tools_lifecycle import Helper, quiet
from test_server_tools import H, close_disk, host  # noqa: F401 - host is a fixture

DEPTH = 1100                                # past a process's usual 1,024 descriptors, and Python's recursion limit


@pytest.fixture(autouse=True)
def usual_limit():
    """The descriptors a process usually has (a test runner can have many more), and nothing held at the end."""
    old = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (1024, old[1]))
    yield
    resource.setrlimit(resource.RLIMIT_NOFILE, old)
    for n in list(owner._HELD):
        os.close(owner._HELD.pop(n)[0])


def deep(top: Path, depth: int = DEPTH, last: str | None = "secret") -> int:
    """Folders in folders, `depth` of them, a file at the bottom, which is held open: its descriptor."""
    top.mkdir(parents=True)
    fd = os.open(top, os.O_RDONLY)
    for _ in range(depth):
        os.mkdir("d", dir_fd=fd)
        below = os.open("d", os.O_RDONLY, dir_fd=fd)
        os.close(fd)
        fd = below
    try:
        return os.open(last, os.O_RDWR | os.O_CREAT, 0o600, dir_fd=fd)
    finally:
        os.close(fd)


def gone_and_zeroed(fd: int) -> bool:
    data = os.pread(fd, 100, 0)
    links = os.fstat(fd).st_nlink
    os.close(fd)
    return links == 0 and not data.strip(b"\0")


def test_a_wipe_reaches_the_bottom_of_a_deep_folder_and_what_is_beside_it(tmp_path):
    disk = tmp_path / "disk"
    fd = deep(disk / "m")
    os.write(fd, b"at the bottom")
    beside = []
    for n in ("a", "z"):
        (disk / n).mkdir()
        (disk / n / "f").write_text("beside it")
        beside.append(os.open(disk / n / "f", os.O_RDONLY))
    w = ramdisk.wipe(disk)
    assert w.files == 3 and not w.failed and list(disk.iterdir()) == []
    assert all(map(gone_and_zeroed, [fd, *beside]))


def test_a_wipe_keeps_few_descriptors_open(tmp_path, monkeypatch):
    os.close(deep(tmp_path / "disk", 300))
    most, real = [0], ramdisk._overwrite

    def overwrite(fd, size):
        most[0] = len(os.listdir("/proc/self/fd"))
        return real(fd, size)
    before = len(os.listdir("/proc/self/fd"))
    monkeypatch.setattr(ramdisk, "_overwrite", overwrite)
    ramdisk.wipe(tmp_path / "disk")
    assert 0 < most[0] - before < 60


def test_a_folder_moved_away_meanwhile_is_not_climbed_out_of(tmp_path):
    """`..` of a folder a program moved leads somewhere else: nothing there is touched, and the rest goes on."""
    from daprivacyscanner import trees
    top, outside = tmp_path / "top", tmp_path / "outside"
    os.close(deep(top, 40))
    (top / "zz").mkdir()
    (outside / "keep").mkdir(parents=True)
    moved, seen = [], []

    def enter(fd, names):
        if len(names) == 38 and not moved:
            here = os.readlink(f"/proc/self/fd/{fd}")
            os.rename(here, outside / "in")
            moved.append(here)
        seen.append(len(names))
        return [n for n in os.listdir(fd) if n != "secret"]
    left = []
    missed = trees.descend(top, enter, lambda fd, name: left.append(os.readlink(f"/proc/self/fd/{fd}")))
    assert moved and missed and 1 in seen
    assert not any(str(outside) == p for p in left)


def _with_shut(folder: Path) -> None:
    (folder / "home").mkdir(parents=True, exist_ok=True)
    (folder / "home/shut/in").mkdir(parents=True)
    (folder / "home/shut/in/f").write_text("x")
    (folder / "home/shut").chmod(0)
    (folder / "home/read-only").mkdir()
    (folder / "home/read-only/f").write_text("x")
    (folder / "home/read-only").chmod(0o500)


@skip_if_root
@pytest.mark.parametrize("in_memory", [False, True])
def test_a_trial_is_removed_however_the_program_left_it(tmp_path, in_memory):
    folder = tmp_path / trial.FOLDER / "0a1b2c3d4e5f"
    _with_shut(folder)
    os.close(deep(folder / "home/deep"))
    outside = tmp_path / "mine"
    outside.write_text("mine")
    (folder / "home/link").symlink_to(tmp_path)
    trial._remove(folder, in_memory)
    assert not folder.exists() and not folder.parent.exists() and outside.read_text() == "mine"


def test_a_trial_that_couldnt_be_removed_is_said(cat, host, monkeypatch, tmp_path):  # noqa: F811
    folder = tmp_path / trial.FOLDER / "0a1b2c3d4e5f"
    (folder / "home").mkdir(parents=True)
    t = trial.Trial("0a1b2c3d4e5f", folder, "disk", "program", "tool", "a Linux program")
    c = app_for(cat, host)
    monkeypatch.setattr(trial.trees, "delete", lambda p: False)
    c.app.state.trial = t
    r = c.post("/api/tools/trial/discard", headers=H).json()
    assert r["trial"] is None and "is still there" in r["left"] and "0a1b2c3d4e5f" in r["left"]
    c.app.state.trial = None
    assert c.post("/api/tools/trial/discard", headers=H).json()["left"] == ""


@skip_if_root
def test_a_boxs_program_goes_whole_with_its_revert(tmp_path, host):  # noqa: F811
    source, dest = tmp_path / "app", tmp_path / "box/app"
    dest.parent.mkdir()
    _with_shut(source)
    (source / "home/shut").chmod(0o500)
    ctx = FixContext(host, tmp_path / "backups")
    record = CopyTree(source, dest, "the program", "~/box/app").apply(ctx)
    (dest / "home/shut").chmod(0)
    os.close(deep(dest / "deep"))
    assert CopyTree.revert(record, ctx).ok and not dest.exists()
    for name in ("shut", "read-only"):              # the test's own folder, for whoever clears it away
        (source / "home" / name).chmod(0o700)


# ------------------------------------------------------------------ closing ~/TempBrowser

def _browsed(disk: Path) -> Path:
    profile = disk / "tor-browser/Browser/TorBrowser/Data/Browser/profile.default"
    for x in "abc":
        (profile / x).mkdir(parents=True)
        (profile / x / "places.sqlite").write_text("visited")
    os.close(deep(profile / "zz"))
    return profile


def test_what_a_program_left_is_counted_and_listed_however_deep_it_goes(tmp_path):
    """Python 3.11's os.walk calls itself for every level: a RecursionError where a deletion is shown, a Box's program
    compared, or a program looked through for a sandbox of its own."""
    from daprivacyscanner import trees
    from daprivacyscanner.fix import DeleteFiles
    from daprivacyscanner.tools import box, seccomp
    top = tmp_path / "cache"
    os.close(deep(top / "app"))
    (top / "app/beside").write_text("beside it")
    (top / "app/link").symlink_to(tmp_path)
    gone = DeleteFiles(top, [top / "app"], "a cache", "~/.cache", whole=True)
    assert "2 files" in gone.preview()[0] and gone.describe().startswith("Delete 1 item")
    assert len(box._listing(top)) == DEPTH + 4 and sum(1 for _ in seccomp._tree_names(str(top))) == DEPTH + 4
    fd = os.open(top, os.O_RDONLY)
    try:
        assert ramdisk._count(fd) == (3, False)
    finally:
        os.close(fd)
    seen = [here for here, dirs, _ in trees.walk(top) if not dirs.clear()]
    assert seen == [str(top)]                       # cut by the caller, as os.walk's
    trees.delete(top)                               # which pytest can't, tidying up after later runs


def test_quitting_closes_the_browsers_disk_whatever_is_in_it(host, monkeypatch):  # noqa: F811
    disk = open_ramdisk(host)
    quiet(monkeypatch)
    assert owner.claim(host, "TempBrowser", disk)
    _browsed(disk)
    helper = Helper()
    said = B.close_disk(host, lambda: helper)
    assert "was closed" in said and [a for a, _ in helper.calls] == ["ramdisk_close"] and list(disk.iterdir()) == []


def test_the_close_button_overwrites_it_all_too(cat, host, monkeypatch):  # noqa: F811
    disk = open_ramdisk(host)
    quiet(monkeypatch)
    _browsed(disk)
    close_disk(app_for(cat, host), "browser")
    assert os.listdir(disk) == [owner.TOKEN]        # still open, without administrator access: this window's again, which quitting closes


@pytest.mark.parametrize("admin", [True, False])
def test_a_disk_that_couldnt_be_overwritten_is_unmounted_or_said_to_stay(host, monkeypatch, admin):  # noqa: F811
    disk = open_ramdisk(host)
    quiet(monkeypatch)
    assert owner.claim(host, "TempBrowser", disk)
    monkeypatch.setattr(ramdisk, "wipe", lambda *a, **k: (_ for _ in ()).throw(OSError(5, "Input/output error")))
    helper = Helper()
    said = B.close_disk(host, lambda: helper if admin else None)
    assert "couldn't all be overwritten" in said and "Input/output error" in said
    assert ("was closed" in said) == admin and ("stays open" in said) != admin and bool(helper.calls) == admin


# ------------------------------------------------------------------ what /proc says, a trial's memory

needs_bwrap = pytest.mark.skipif(not shutil.which("bwrap"), reason="bubblewrap is needed")


def _sandboxed(tmp_path, script: str, masks: list[str]) -> subprocess.CompletedProcess:
    argv = ["bwrap", "--unshare-all", "--die-with-parent", "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
            "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev", *masks,
            "/bin/sh", "-c", script]
    return subprocess.run(argv, capture_output=True, text=True, timeout=20)


@needs_bwrap
def test_nothing_of_the_filesystems_disks_or_sound_cards_is_read_in_the_sandbox(tmp_path):
    ids = sandbox.identity_files(tmp_path / "ids", None)
    masks = sandbox.proc_masks(str(ids["cmdline"].parent))
    if _sandboxed(tmp_path, "true", []).returncode:
        pytest.skip("bubblewrap can't make a sandbox here")
    r = _sandboxed(tmp_path, "find /proc/fs /proc/asound /proc/bus /proc/scsi -mindepth 1 2>/dev/null; "
                             "cat /proc/diskstats /proc/bootconfig 2>/dev/null; echo end", masks)
    assert r.returncode == 0 and r.stdout == "end\n", r.stdout + r.stderr


def test_what_a_trial_can_still_read_names_the_shares_servers():
    js = (Path(__file__).parent.parent / "src/daprivacyscanner/web/app.js").read_text()
    manual = (Path(__file__).parent.parent / "docs/MANUAL.md").read_text()
    assert "names of the servers whose shares are" in js and "servers whose shares are mounted" in " ".join(manual.split())


def test_a_trials_memory_doesnt_go_on_into_swap(host):  # noqa: F811
    assert "-pMemorySwapMax=0" in trial.limits(host) and any(x.startswith("-pMemoryMax=") for x in trial.limits(host))
