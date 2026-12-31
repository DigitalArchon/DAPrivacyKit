"""The Outbox's worker, step by step: whatever its folders are on, and whenever that goes, each file ends in one place, is said to be there, and nobody waits without end (a
fresh reader of the fixes of 2026-12-30)."""
from __future__ import annotations

import errno
import os
import sys
import threading
import time
from pathlib import Path

import pytest
from conftest import make_host, make_scan
from daprivacyscanner import app, remote
from daprivacyscanner.fix import FixContext, FixPlan, MakeDir, apply_plan, remove_made_dirs, revert_entry
from daprivacyscanner.model import Status
from daprivacyscanner.tools import metadata as M
from daprivacyscanner.tools import transfer
from test_metadata_tools import fake_mat2
from test_review_b15_outbox_gone import box, commands, dead, page  # noqa: F401
from test_review_b15_shown import log_for
from test_review_b15_unit_states import check, plan_of

OLD = time.time() - 3600
skip_if_root = pytest.mark.skipif(os.geteuid() == 0, reason="root may do whatever a folder's permissions say")


def put_in(at: Path, **files: str) -> None:
    for name, text in files.items():
        (at / name.replace("_", ".")).write_text(text)
        os.utime(at / name.replace("_", "."), (OLD, OLD))


def names(d: Path) -> list[str]:
    return sorted(os.listdir(d)) if d.is_dir() else []


@pytest.fixture
def other_disk(monkeypatch, tmp_path):
    """other_disk(folder): a link to a folder on another disk, which nothing can be renamed to or from."""
    real, at = M._rename, tmp_path / "other"
    at.mkdir()

    def rename(src, dst):
        if (os.path.realpath(os.path.dirname(src)).startswith(str(at))) != (os.path.realpath(os.path.dirname(dst)).startswith(str(at))):
            raise OSError(errno.EXDEV, "Invalid cross-device link")
        return real(src, dst)
    monkeypatch.setattr(M, "_rename", rename)

    def go(d: Path) -> Path:
        (at / d.name).mkdir()
        d.symlink_to(at / d.name)
        return at / d.name
    return go


# ------------------------------------------------------------------ on another disk

@pytest.mark.parametrize("there", [(M.CLEANED,), (M.ORIGINALS,), (M.CLEANED, M.ORIGINALS), (M.CLEANED, M.ORIGINALS, M.NOT_CLEANED)])
def test_its_folders_can_be_on_another_disk(box, other_disk, there):  # noqa: F811
    """The original was renamed there, which can't be: each file "couldn't be cleaned", at every look, its clean copy in Cleaned once more."""
    for name in there:
        other_disk(box.at / name)
    put_in(box.at, pic_jpg="one", note_xyz="two")
    os.chmod(box.at / "pic.jpg", 0o640)
    for _ in range(3):
        run = M.run_outbox(box.h)
        assert not run.stayed
    assert names(box.at / M.CLEANED) == ["pic.jpg"] and (box.at / M.CLEANED / "pic.jpg").read_text() == "clean:one"
    kept = box.at / M.ORIGINALS / "pic.jpg"
    assert names(kept.parent) == ["pic.jpg"] and kept.read_text() == "one" and abs(kept.stat().st_mtime - OLD) < 1 and kept.stat().st_mode & 0o777 == 0o640
    assert names(box.at / M.NOT_CLEANED) == ["note.xyz"] and (box.at / M.NOT_CLEANED / "note.xyz").read_text() == "two"
    assert names(box.at) == sorted([M.CLEANED, M.ORIGINALS, M.NOT_CLEANED])


@pytest.mark.parametrize("name", [M.CLEANED, M.ORIGINALS])
def test_no_room_on_the_other_disk(box, other_disk, monkeypatch, name):  # noqa: F811
    """What was copied of it so far isn't left there, nor its clean copy without it."""
    other_disk(box.at / name)
    real = M._copied

    def full(src, out, pace, sync=False):
        real(src, out, pace, sync)
        if sync and "/other/" in os.readlink(f"/proc/self/fd/{out.fileno()}"):
            raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(M, "_copied", full)
    put_in(box.at, pic_jpg="one")
    run = M.run_outbox(box.h)
    assert not run.cleaned and [n for n, _ in run.not_cleaned] == ["pic.jpg"] and "No space left" in run.not_cleaned[0][1] and name in run.not_cleaned[0][1]
    assert names(box.at / M.CLEANED) == names(box.at / M.ORIGINALS) == [] and (box.at / M.NOT_CLEANED / "pic.jpg").read_text() == "one"


def test_the_copy_is_whole_before_the_original_goes(box, other_disk, monkeypatch):  # noqa: F811
    """And written out: a drive that is pulled out right after has it."""
    at, said = other_disk(box.at / M.ORIGINALS), []
    real_sync, real_unlink = os.fsync, os.unlink
    monkeypatch.setattr(os, "fsync", lambda fd: said.append("synced") or real_sync(fd))
    monkeypatch.setattr(os, "unlink", lambda p, **k: (said.append(f"gone, with {names(at)}") if Path(p).parent == box.at else None) or real_unlink(p, **k))
    put_in(box.at, pic_jpg="one")
    assert M.run_outbox(box.h).cleaned == ["pic.jpg"]
    assert said[:4] == ["synced", "synced", "synced", "gone, with ['pic.jpg']"]     # (what is cleaned; the copy; its name)


@pytest.mark.parametrize("disk", ["the same", "another"])
@pytest.mark.parametrize("how", ["replaced", "written to"])
def test_what_takes_its_place_meanwhile_is_cleaned_next(box, other_disk, monkeypatch, how, disk):  # noqa: F811
    """It was put in Originals as if it had been cleaned."""
    if disk == "another":
        other_disk(box.at / M.ORIGINALS)
    put_in(box.at, pic_jpg="one")
    real = M._ready

    def ready(src, folder, *a):
        if (box.at / "pic.jpg").read_text() == "one":
            if how == "replaced":
                (box.at / "new").write_text("two")
                os.replace(box.at / "new", box.at / "pic.jpg")
            else:
                (box.at / "pic.jpg").write_text("two")
        return real(src, folder, *a)
    monkeypatch.setattr(M, "_ready", ready)
    run = M.run_outbox(box.h, settle=0)
    assert run.skipped == ["pic.jpg"] and not run.cleaned and not names(box.at / M.CLEANED) and not names(box.at / M.ORIGINALS)
    assert M.run_outbox(box.h, settle=0).cleaned == ["pic.jpg"]
    assert (box.at / M.CLEANED / "pic.jpg").read_text() == "clean:two" and (box.at / M.ORIGINALS / "pic.jpg").read_text() == "two"


# ------------------------------------------------------------------ what goes while it works

@pytest.fixture
def goes(monkeypatch, dead):  # noqa: F811
    """goes(folder, after): nothing can be renamed into it once that many have been, and it doesn't say so."""
    real, release, count, going = M._rename, threading.Event(), {}, {}

    def rename(src, dst):
        d = os.path.dirname(dst)
        if d in going:
            count[d] = count.get(d, 0) + 1
            if count[d] > going[d]:
                dead(d, "silent")
                assert threading.current_thread() is not threading.main_thread()
                release.wait(30)
                raise OSError(errno.EIO, "gone")
        return real(src, dst)
    monkeypatch.setattr(M, "_rename", rename)
    monkeypatch.setattr(M, "STEP_WAIT", .3)
    yield lambda d, after: going.update({str(d): after})
    release.set()


@pytest.mark.parametrize("name", [M.CLEANED, M.ORIGINALS])
def test_a_share_that_goes_after_the_first_file(box, goes, name):  # noqa: F811
    """The worker had looked at it when it began, and then waited for good, and nothing was said."""
    box.put(name, "mount")
    put_in(box.at, **{f"{i}_jpg": str(i) for i in range(8)})
    goes(box.at / name, 2 if name == M.CLEANED else 1)  # (a clean copy is brought there, and then gets its name)
    at = time.monotonic()
    run = M.run_outbox(box.h)
    assert time.monotonic() - at < 5
    assert run.cleaned == ["0.jpg"] and [n for n, _ in run.not_cleaned] == [f"{i}.jpg" for i in range(1, 8)] and not run.stayed
    assert "took too long" in run.not_cleaned[0][1] and all("share that doesn't answer" in why for _, why in run.not_cleaned[1:])
    assert names(box.at / M.NOT_CLEANED) == [f"{i}.jpg" for i in range(1, 8)]
    if name == M.ORIGINALS:
        assert names(box.at / M.CLEANED) == ["0.jpg"]


def test_cleaned_goes_once_the_original_is_put_away(box, goes):  # noqa: F811
    """It is said where the original is, and that there is no clean copy of it."""
    box.put(M.CLEANED, "mount")
    put_in(box.at, **{f"{i}_jpg": str(i) for i in range(8)})
    goes(box.at / M.CLEANED, 1)
    at = time.monotonic()
    run = M.run_outbox(box.h)
    assert time.monotonic() - at < 5 and not run.cleaned and len(run.not_cleaned) == 8 and run.put_away == ["0.jpg"] and not run.stayed
    assert run.not_cleaned[0][1] == "Its clean copy couldn't be put in Cleaned (it took too long). The original is in Originals."
    assert names(box.at / M.ORIGINALS) == ["0.jpg"] and names(box.at / M.NOT_CLEANED) == [f"{i}.jpg" for i in range(1, 8)]


def test_a_clean_copy_gets_its_name_however_late(box, monkeypatch):  # noqa: F811
    """The share answers again: it stayed under its hidden name, and nothing would have cleaned that file again."""
    put_in(box.at, pic_jpg="one")
    release, real = threading.Event(), M._free_name

    def free(folder, name):
        if folder.name == M.CLEANED:
            release.wait(30)
        return real(folder, name)
    monkeypatch.setattr(M, "_free_name", free)
    monkeypatch.setattr(M, "STEP_WAIT", .3)
    assert M.run_outbox(box.h).put_away == ["pic.jpg"] and len(names(box.at / M.CLEANED)) == 1
    release.set()
    end = time.monotonic() + 5
    while names(box.at / M.CLEANED) != ["pic.jpg"] and time.monotonic() < end:
        time.sleep(.01)
    assert names(box.at / M.CLEANED) == names(box.at / M.ORIGINALS) == ["pic.jpg"]


def test_the_folder_for_what_cant_be_cleaned_goes(box, goes):  # noqa: F811
    box.put(M.NOT_CLEANED, "mount")
    put_in(box.at, **{f"{i}_xyz": str(i) for i in range(8)})
    goes(box.at / M.NOT_CLEANED, 2)
    at = time.monotonic()
    run = M.run_outbox(box.h)
    assert time.monotonic() - at < 5 and run.stayed == [f"{i}.xyz" for i in range(2, 8)] and len(run.not_cleaned) == 8
    assert [p for p in names(box.at) if p.endswith(".xyz")] == run.stayed


def test_what_was_let_go_of_starts_nothing_more(tmp_path, monkeypatch):
    """The share comes back a minute later: the original isn't taken away then, when something else has been said and done."""
    monkeypatch.setattr(M, "STEP_WAIT", .1)
    back, did = threading.Event(), []

    def work(pace):
        pace.step()
        back.wait(10)
        try:
            pace.step()
            did.append("went on")
        finally:
            did.append("ended")
    with pytest.raises(remote.NoAnswer):
        M._paced(work)
    back.set()
    end = time.monotonic() + 5
    while not did and time.monotonic() < end:
        time.sleep(.01)
    assert did == ["ended"]


def test_a_slow_step_and_a_long_job_arent_given_up(monkeypatch):
    """Each step has its time, and all of them together as long as they take."""
    monkeypatch.setattr(M, "STEP_WAIT", .2)

    def work(pace):
        for _ in range(6):
            pace.step()
            time.sleep(.1)
        pace.step(5)
        time.sleep(.3)
        return "done"
    assert M._paced(work) == "done"


@pytest.mark.parametrize("asks", ["_files_in", "_outboxes_own"])
def test_the_outboxs_own_list_is_never_waited_for(box, dead, monkeypatch, asks):  # noqa: F811
    monkeypatch.setattr(M, "outbox_itself", lambda folder: "")
    monkeypatch.setattr(M, "STEP_WAIT", .3)
    put_in(box.at, pic_jpg="one")
    dead(box.at, "silent")
    at = time.monotonic()
    if asks == "_files_in":
        with pytest.raises(remote.NoAnswer):
            M.run_outbox(box.h)
    else:
        assert M.outbox_folder_in_the_way(box.at) == (box.at, "gone", "")
    assert time.monotonic() - at < 3


def test_only_the_room_on_it_says_that_the_outbox_is_gone(box, monkeypatch):  # noqa: F811
    real = os.statvfs

    def statvfs(p):
        if str(p) == str(box.at):
            raise OSError(errno.EIO, "gone")
        return real(p)
    monkeypatch.setattr(os, "statvfs", statvfs)
    assert M.outbox_itself(box.at) == "gone"


# ------------------------------------------------------------------ what else its folders can be

@pytest.fixture
def read_only(monkeypatch):
    """read_only(path): the filesystem there can only be read."""
    where, real_vfs, real_access = set(), os.statvfs, os.access

    def statvfs(p):
        v = real_vfs(p)
        if str(p) not in where:
            return v
        return os.statvfs_result((*v[:8], v.f_flag | os.ST_RDONLY, v.f_namemax))
    monkeypatch.setattr(os, "statvfs", statvfs)
    monkeypatch.setattr(os, "access", lambda p, mode, **k: not (str(p) in where and mode & os.W_OK) and real_access(p, mode, **k))
    return lambda p: where.add(str(p))


@pytest.mark.parametrize("name", [M.CLEANED, M.ORIGINALS])
@pytest.mark.parametrize("kind, command", [("mount", "sudo umount ~/Outbox/{0}"), ("link", "unlink ~/Outbox/{0}"), ("folder", None)])
def test_a_folder_on_what_can_only_be_read(cat, box, read_only, tmp_path, name, kind, command):  # noqa: F811
    """`chmod` was the advice, which changes nothing there."""
    (tmp_path / "nas").mkdir()
    d = box.put(name, "mount" if kind == "folder" else kind)
    if kind == "folder":
        box.table.pop()
    read_only(d)
    assert M.outbox_folder_in_the_way(box.at) == (d, "readonly", "link" if kind == "link" else "folder")
    assert page(box) == "stopped" and check(cat).detect(make_scan(box.h)).status is Status.WARN
    assert commands(cat, box.h) == ([command.format(name)] if command else [])
    [blocker] = plan_of(cat, box.h).blockers
    assert "can only be read" in blocker
    put_in(box.at, pic_jpg="one")
    run = M.run_outbox(box.h)
    assert not run.cleaned and name in run.not_cleaned[0][1] and names(box.at / M.NOT_CLEANED) == ["pic.jpg"]


@pytest.mark.parametrize("mounted", [True, False])
def test_an_outbox_that_can_only_be_read(cat, box, read_only, mounted):  # noqa: F811
    if mounted:
        box.table.append((os.path.realpath(box.at), "ext4"))
    put_in(box.at, pic_jpg="one")
    read_only(box.at)
    r = check(cat).detect(make_scan(box.h))
    assert M.outbox_itself(box.at) == "readonly" and r.status is Status.WARN and "can only be read" in r.summary and "nothing is cleaned" in r.summary
    assert commands(cat, box.h) == (["sudo umount ~/Outbox"] if mounted else []) and "can only be read" in plan_of(cat, box.h).blockers[0]
    run = M.run_outbox(box.h)
    assert run.stayed == ["pic.jpg"] and run.not_cleaned[0][1].count("still in the Outbox") == 1 and (box.at / "pic.jpg").read_text() == "one"


@skip_if_root
def test_permissions_that_say_it_can_be_written_arent_changed(cat, box, monkeypatch):  # noqa: F811
    """`chattr +i`, or a disk that turned read-only for its faults: the owner may write by the permissions, and can't."""
    d = box.put(M.CLEANED, "mount")
    box.table.pop()
    real = os.access
    monkeypatch.setattr(os, "access", lambda p, mode, **k: str(p) != str(d) and real(p, mode, **k))
    assert M.outbox_folder_in_the_way(box.at).why == "readonly" and commands(cat, box.h) == []


@pytest.mark.parametrize("name", [M.CLEANED, M.ORIGINALS, M.NOT_CLEANED])
def test_a_link_back_into_the_outbox(cat, box, name):  # noqa: F811
    """What was put there was cleaned again, a pass a second for a quarter of an hour."""
    (box.at / name).symlink_to(".")
    put_in(box.at, pic_jpg="one", note_xyz="two")
    first = M.run_outbox_settled(box.h, sleep=lambda s: None)
    if name == M.NOT_CLEANED:
        assert names(box.at / M.CLEANED) == ["pic.jpg"] and first.cleaned == ["pic.jpg"] and first.stayed == ["note.xyz"] and "Not cleaned can't be used" in check(cat).detect(make_scan(box.h)).summary
        return
    assert not first.cleaned and names(box.at / M.NOT_CLEANED) == ["note.xyz", "pic.jpg"] and "leads back into the Outbox" in first.not_cleaned[0][1]
    assert commands(cat, box.h) == [f"unlink ~/Outbox/{name}"] and "again and again" in plan_of(cat, box.h).blockers[0] and page(box) == "stopped"


@pytest.mark.parametrize("name", [M.CLEANED, M.ORIGINALS, ""])
def test_a_mount_that_has_nothing_there_any_more(cat, box, dead, name):  # noqa: F811
    """(sshfs, where the folder was deleted at the other end.) It was taken for one that isn't there, which the Outbox makes, and that can't be."""
    d = box.put(name, "mount") if name else box.at
    if not name:
        box.table.append((os.path.realpath(d), "fuse.sshfs"))
    dead(d, errno.ENOENT)
    assert (M.outbox_folder_in_the_way(box.at) == (d, "gone", "folder")) if name else (M.outbox_itself(d) == "gone")
    assert commands(cat, box.h) == [f"sudo umount -l ~/Outbox/{name}".rstrip("/")] and not apply_plan(plan_of(cat, box.h), box.h, log_for(box.h)).ok


def test_another_accounts_mount_isnt_a_folder_that_can_be_used(cat, box, dead):  # noqa: F811
    d = box.put(M.CLEANED, "mount")
    dead(d, errno.EACCES)
    assert M.outbox_folder_in_the_way(box.at) == (d, "theirs", "folder") and commands(cat, box.h) == ["sudo umount ~/Outbox/Cleaned"]


def test_not_cleaned_is_looked_at_once(box, monkeypatch):  # noqa: F811
    asked, real = [], M._in_the_way
    monkeypatch.setattr(M, "_in_the_way", lambda d, *a: asked.append(d.name) or real(d, *a))
    put_in(box.at, **{f"{i}_xyz": str(i) for i in range(6)})
    assert len(M.run_outbox(box.h).not_cleaned) == 6 and asked.count(M.NOT_CLEANED) == 1


@pytest.mark.parametrize("others", [{}, {"note_xyz": "two"}])
def test_a_file_called_not_cleaned(box, others):  # noqa: F811
    """What can't be cleaned was "moved to Not cleaned", which was a file: it stayed where it was."""
    box.h.runner.handlers["mat2"] = fake_mat2(fail_on=("", ".xyz"))
    put_in(box.at, **others)
    put_in(box.at, **{M.NOT_CLEANED: "three"})
    run = M.run_outbox(box.h)
    assert not run.stayed and {n: (box.at / M.NOT_CLEANED / n).read_text() for n in names(box.at / M.NOT_CLEANED)} == {
        M.NOT_CLEANED: "three", **{n.replace("_", "."): t for n, t in others.items()}}


@pytest.mark.parametrize("name", [M.CLEANED, ""])
def test_the_new_name_is_one_that_nothing_has(cat, box, name):  # noqa: F811
    """`mv` puts it into a folder that is there, and asks before a file."""
    at = box.at / name if name else box.at
    if name:
        at.symlink_to("Nowhere")
        for taken in ("Outbox-Cleaned-old", "Outbox-Cleaned-old2"):
            (box.h.home / taken).mkdir()
    else:
        at.rmdir()
        at.write_text("x")
        (box.h.home / "Outbox-old").mkdir()
    assert commands(cat, box.h) == ["mv -i ~/Outbox/Cleaned ~/Outbox-Cleaned-old3" if name else "mv -i ~/Outbox ~/Outbox-old2"]


# ------------------------------------------------------------------ when a file has arrived

def test_a_file_dated_in_the_future_is_cleaned(box):  # noqa: F811
    """By a camera's clock, or before this one's was put right: it waited, unsaid, until then."""
    put_in(box.at, pic_jpg="one", new_jpg="two")
    os.utime(box.at / "pic.jpg", (time.time() + 86400,) * 2)
    os.utime(box.at / "new.jpg", (time.time() + .5,) * 2)
    run = M.run_outbox(box.h)
    assert run.cleaned == ["pic.jpg"] and run.skipped == ["new.jpg"]


@pytest.mark.parametrize("off", [-3600, -.5, .5, 3600])
def test_a_download_is_finished_whatever_the_clock_said(tmp_path, off):
    f, now = tmp_path / "a.pdf", time.time()
    f.write_text("x")
    os.utime(f, (now + off,) * 2)
    st = f.stat()
    assert transfer.finished(st, "a.pdf", ["a.pdf"], st.st_dev, 1 << 30, now) == (abs(off) > 2)


@pytest.fixture
def opened(tmp_path):
    """opened(pid, fd, path, flags, mount, own): a process of the user's has the file open; `own`: the mount is in its own table alone."""
    h = make_host(tmp_path / "host")
    proc = h.root / "proc"
    (proc / "self").mkdir(parents=True, exist_ok=True)

    def table(pid, mount, dev, fstype):
        (proc / pid).mkdir(exist_ok=True)
        with open(proc / pid / "mountinfo", "a") as f:
            f.write(f"{mount} 1 {dev} / /somewhere rw,relatime shared:1 - {fstype} src rw\n")

    def go(pid, fd, path, flags, mount=None):
        for d in ("fd", "fdinfo"):
            (proc / str(pid) / d).mkdir(parents=True, exist_ok=True)
        (proc / str(pid) / "fd" / str(fd)).symlink_to(path)
        if flags is not None:
            (proc / str(pid) / "fdinfo" / str(fd)).write_text(f"pos:\t0\nflags:\t0{flags:o}\n" + (f"mnt_id:\t{mount}\n" if mount else ""))
    go.host, go.table = h, table
    return go


def wanted_of(p: Path) -> set[tuple[int, int]]:
    return {(p.stat().st_dev, p.stat().st_ino)}


@pytest.mark.parametrize("whose", ["self", "7"])
def test_a_file_that_is_open_on_a_share_isnt_asked(tmp_path, opened, dead, whose):  # noqa: F811
    """Any program's, a log on a share that is gone: the worker, and the TempOutbox with the app, waited for it for good."""
    mine, log = tmp_path / "pic.jpg", tmp_path / "nas" / "log"
    log.parent.mkdir()
    for f in (mine, log):
        f.write_text("x")
    opened.table("self", 20, f"{os.major(mine.stat().st_dev)}:{os.minor(mine.stat().st_dev)}", "ext4")
    opened.table(whose, 31, "0:99", "nfs4")
    opened(7, 3, log, os.O_WRONLY, 31)
    opened(7, 4, mine, os.O_WRONLY, 20)
    want = wanted_of(mine)
    dead(opened.host.root / "proc/7/fd/3", "silent")
    assert transfer.open_for_writing(opened.host, want) == want


@pytest.mark.parametrize("flags", [os.O_RDONLY, os.O_WRONLY, os.O_RDWR | os.O_APPEND, None])
def test_who_has_it_open_for_writing(tmp_path, opened, flags):
    """(None: it can't be told, and it is left alone.)"""
    mine = tmp_path / "pic.jpg"
    mine.write_text("x")
    opened(7, 4, mine, flags, 20)
    opened.table("7", 20, "8:1", "btrfs")
    assert transfer.open_for_writing(opened.host, wanted_of(mine)) == (set() if flags == os.O_RDONLY else wanted_of(mine))


def test_where_the_outbox_is_on_a_share_its_files_are_looked_at(tmp_path, opened):
    mine = tmp_path / "pic.jpg"
    mine.write_text("x")
    opened(7, 4, mine, os.O_WRONLY, 20)
    opened.table("self", 20, f"{os.major(mine.stat().st_dev)}:{os.minor(mine.stat().st_dev)}", "nfs4")
    assert transfer.open_for_writing(opened.host, wanted_of(mine)) == wanted_of(mine)


def test_a_file_on_a_share_that_was_unmounted_in_use(tmp_path, opened, dead, monkeypatch):  # noqa: F811
    """What the guide says to do about one that is gone (`umount -l`) leaves its open files on a mount that no table has. A second for all of them."""
    for n in range(5):
        (tmp_path / f"log{n}").write_text("x")
        opened(7, n, tmp_path / f"log{n}", os.O_WRONLY, 77)
        dead(opened.host.root / f"proc/7/fd/{n}", "silent")
    mine = tmp_path / "pic.jpg"
    mine.write_text("x")
    opened(8, 1, mine, os.O_WRONLY, 78)
    at = time.monotonic()
    assert transfer.open_for_writing(opened.host, wanted_of(mine)) == wanted_of(mine) and time.monotonic() - at < 3


def test_a_search_that_never_ends_leaves_the_files_for_later(box, monkeypatch):  # noqa: F811
    release = threading.Event()
    monkeypatch.setattr(transfer, "open_for_writing", lambda h, wanted: release.wait(30))
    monkeypatch.setattr(M, "STEP_WAIT", .2)
    put_in(box.at, pic_jpg="one")
    try:
        assert M.run_outbox(box.h).skipped == ["pic.jpg"]
    finally:
        release.set()


# ------------------------------------------------------------------ what is said

def said(h) -> list[tuple[str, ...]]:
    return [tuple(c[3:]) for c in h.runner.calls if c[0] == "notify-send"]


@pytest.mark.parametrize("cleaned, moved, stayed, words", [
    (2, 1, 0, ("Outbox: 2 cleaned, in ~/Outbox/Cleaned; 1 couldn't be cleaned (moved to ~/Outbox/Not cleaned)", "The originals are in ~/Outbox/Originals.")),
    (0, 0, 3, ("Outbox: 3 couldn't be cleaned (still in ~/Outbox)", "Set up… for the Outbox, in the app, may say what is in the way.")),
    (0, 1, 0, ("Outbox: 1 couldn't be cleaned (moved to ~/Outbox/Not cleaned)",)),
    (0, 0, 0, None)])
def test_it_says_where_they_are(tmp_path, cleaned, moved, stayed, words):
    """Three files that stayed where they were "moved to Not cleaned"."""
    h = make_host(tmp_path, installed=("notify-send",))
    rest = [(f"n{i}", "why") for i in range(moved + stayed)]
    M.notify_outbox(h, M.OutboxRun(cleaned=[str(i) for i in range(cleaned)], not_cleaned=rest, stayed=[n for n, _ in rest[moved:]]))
    assert said(h) == ([words] if words else [])


@pytest.mark.parametrize("run, words", [
    (M.OutboxRun(["a"], [("b", "why"), ("c", "why")], put_away=["b"]), (
        "Outbox: 1 cleaned, in ~/Outbox/Cleaned; 1 couldn't be cleaned (moved to ~/Outbox/Not cleaned); 1 couldn't be cleaned (in ~/Outbox/Originals)",
        "The originals are in ~/Outbox/Originals.")),
    (M.OutboxRun(["a"], both=["a"]), ("Outbox: 1 cleaned, in ~/Outbox/Cleaned", "The originals are in ~/Outbox/Originals. 1 couldn't be taken out of ~/Outbox, and is still there too.")),
    (M.OutboxRun([], [("a", "why"), ("b", "why")], both=["a", "b"]), (
        "Outbox: 2 couldn't be cleaned (moved to ~/Outbox/Not cleaned)", "2 couldn't be taken out of ~/Outbox, and are still there too."))])
def test_it_says_where_else_they_are(tmp_path, run, words):
    h = make_host(tmp_path, installed=("notify-send",))
    M.notify_outbox(h, run)
    assert said(h) == [words]


def test_what_was_done_is_said_when_the_next_look_fails(box, monkeypatch, capsys):  # noqa: F811
    """Two files cleaned, then the Outbox went: "files couldn't be cleaned" was all."""
    h, real, looks = box.h, M.run_outbox, []

    def run(*a, **k):
        looks.append(1)
        if len(looks) == 3:                             # (seen, cleaned)
            raise remote.NoAnswer("the Outbox didn't answer")
        return real(*a, **k)
    monkeypatch.setattr(M, "run_outbox", run)
    monkeypatch.setattr(M.time, "sleep", lambda s: None)
    monkeypatch.setattr(M, "run_outbox_settled", lambda host, real=M.run_outbox_settled: real(host, sleep=lambda s: None))
    monkeypatch.setattr("daprivacyscanner.host.Host.local", classmethod(lambda cls: h))
    monkeypatch.setattr(sys.stderr, "isatty", lambda: False, raising=False)
    real_which = h.runner.which
    monkeypatch.setattr(h.runner, "which", lambda name: "/usr/bin/notify-send" if name == "notify-send" else real_which(name))
    put_in(box.at, a_jpg="one", b_jpg="two")
    assert app.outbox_cli() == 1
    out = capsys.readouterr()
    assert out.out == "Outbox: 2 cleaned, 0 not cleaned.\n" and "NoAnswer" in out.err and "a.jpg" not in out.out + out.err
    assert [s[0] for s in said(h)] == ["Outbox: 2 cleaned, in ~/Outbox/Cleaned", "Outbox: files couldn't be cleaned"]


@pytest.mark.parametrize("tty", [False, True])
def test_a_file_that_is_still_in_the_outbox_too_is_said_by_the_worker(box, monkeypatch, capsys, tty):  # noqa: F811
    monkeypatch.setattr(M, "run_outbox_settled", lambda host: M.OutboxRun(["a.jpg"], both=["a.jpg"]))
    monkeypatch.setattr("daprivacyscanner.host.Host.local", classmethod(lambda cls: box.h))
    monkeypatch.setattr(sys.stdout, "isatty", lambda: tty, raising=False)
    assert app.outbox_cli() == 0
    assert capsys.readouterr().out == ("cleaned: a.jpg\nstill in ~/Outbox too, it couldn't be taken out: a.jpg\n" if tty else
                                       "Outbox: 1 cleaned, 0 not cleaned. Still in ~/Outbox too: 1.\n")


@pytest.mark.parametrize("e", [errno.EACCES, errno.EIO])
def test_the_page_asks_again_where_the_outbox_says_what_is_wrong(box, dead, monkeypatch, e):  # noqa: F811
    """A share in it that is gone, and then the Outbox itself shut for a moment: "stopped" for the rest of the minute, though all was well again."""
    link = box.put(M.CLEANED, "link")
    dead(link, "silent")
    monkeypatch.setattr(remote, "SHARE_WAIT", 10.0)
    assert page(box) == "stopped"
    dead(box.at, e)
    assert page(box) == "stopped"
    dead(box.at, None)
    dead(link, None)
    link.unlink()
    assert page(box) == "on"


# ------------------------------------------------------------------ the folder that a fix made

def made(tmp_path):
    h = make_host(tmp_path)
    d = h.home / "Outbox"
    res = apply_plan(FixPlan("app.metadata_outbox", "t", [MakeDir(d, "~/Outbox", 0o700)]), h, log_for(h))
    assert res.ok
    return h, d, log_for(h).get(res.entry_id)


@pytest.mark.parametrize("how", ["silent", errno.EIO])
def test_a_share_on_a_folder_that_a_fix_made(tmp_path, dead, monkeypatch, how):  # noqa: F811
    """Each scan asks whether a fix was undone, and waited for it for good; so did Revert."""
    h, d, entry = made(tmp_path)
    monkeypatch.setattr(remote, "mounts", lambda mountinfo=None: [("/", "ext4"), (str(d), "nfs4")])
    monkeypatch.setattr(remote, "answers", lambda *a, **k: False)
    dead(d, how)
    at = time.monotonic()
    assert MakeDir.changed_back(entry["records"][0], h) is None
    if how == "silent":
        [r] = revert_entry(entry, h, log_for(h))
        assert r.ok and "doesn't answer" in r.message and "~/Outbox" in r.message.replace(str(h.home), "~")
    assert time.monotonic() - at < 5
    dead(d, None)
    assert d.is_dir()


@pytest.mark.parametrize("owned", [(), ("runs.json", "Exchange/")])
def test_reverting_waits_for_a_silent_share_once(tmp_path, dead, monkeypatch, owned):  # noqa: F811
    """Not ten seconds for the app's own files in the folder, and then ten more for the folder."""
    d = tmp_path / "made"
    record = MakeDir(d, "made", owned=owned).apply(None)
    waited = []
    monkeypatch.setattr(remote, "mounts", lambda mountinfo=None: [("/", "ext4"), (str(d), "nfs4")])
    monkeypatch.setattr(remote, "answers", lambda *a, **k: bool(waited.append("answers")))
    real = remote.in_time

    def in_time(fn, *a, **k):
        try:
            return real(fn, *a, **k)
        except remote.NoAnswer:
            waited.append(fn)
            raise
    monkeypatch.setattr(remote, "in_time", in_time)
    dead(d, "silent")
    r = MakeDir.revert(record, None)
    dead(d, None)
    assert r.ok and "was left" in r.message and "doesn't answer" in r.message
    assert len(waited) == 1 and d.is_dir()


def test_whether_a_folder_that_a_fix_made_is_there(tmp_path):
    h, d, entry = made(tmp_path)
    record = entry["records"][0]
    assert MakeDir.changed_back(record, h) is None
    d.rmdir()
    assert "no longer a folder" in MakeDir.changed_back(record, h)
    d.write_text("x")
    assert "no longer a folder" in MakeDir.changed_back(record, h)
    d.unlink()
    d.symlink_to(tmp_path)
    assert "no longer a folder" in MakeDir.changed_back(record, h)


def test_what_is_mounted_on_it_is_said(tmp_path, monkeypatch):
    d = tmp_path / "made"
    d.mkdir()

    def rmdir(p, **k):
        raise OSError(errno.EBUSY, "Device or resource busy")
    monkeypatch.setattr(os, "rmdir", rmdir)
    [note] = remove_made_dirs([str(d)])
    assert "something is mounted on it" in note and FixContext
