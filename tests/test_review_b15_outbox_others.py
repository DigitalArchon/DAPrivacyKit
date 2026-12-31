"""The Outbox's worker never deletes, replaces or hides what another program put in one of its folders, whenever it did (the review of 7da1677: a clean copy, or an original's copy,
was taken back by its name when something failed later, and by then that name could be another file's)."""
from __future__ import annotations

import errno
import io
import os
import threading
from pathlib import Path

import pytest
from daprivacyscanner import remote, report
from daprivacyscanner.tools import metadata as M
from daprivacyscanner.tools import transfer
from test_review_b15_outbox_gone import box  # noqa: F401
from test_review_b15_outbox_moves import OLD, names, put_in
from test_review_b15_outbox_originals import told
from test_review_b15_ramdisk import in_a_namespace

OTHERS = "another program's"


def everything(*tops: Path) -> dict[str, list[Path]]:
    """Where each text is that can be seen in these folders, by names that aren't hidden."""
    out: dict[str, list[Path]] = {}
    for top in tops:
        for d, folders, files in os.walk(top):
            folders[:] = [f for f in folders if not f.startswith(".")]
            for f in files:
                if not f.startswith("."):
                    out.setdefault((Path(d) / f).read_text(), []).append(Path(d) / f)
    return out


def hidden(top: Path) -> list[str]:
    return [n for _, folders, files in os.walk(top) for n in (*folders, *files) if n.startswith(M.HIDDEN)]


class Other:
    """Another program that does one thing, as the worker is about to take its nth step."""

    def __init__(self, box, how: str, folder: str, nth: int):  # noqa: F811
        self.box, self.how, self.at, self.nth, self.steps = box, how, box.at / folder / "pic.jpg", nth, 0
        self.did, self.over, self.aside = False, "", box.h.home / "aside"

    def step(self) -> None:
        self.steps += 1
        if self.steps != self.nth or not self.at.parent.is_dir():
            return
        if self.how == "writes to it" and not self.at.exists():
            return
        self.did, self.over = True, self.at.read_text() if self.at.exists() else ""
        if self.how == "writes to it":
            self.at.write_text(OTHERS)
        elif self.how == "saves it":                    # as programs do: a new file, renamed over the one that is there
            new = self.box.h.home / ".new"
            new.write_text(OTHERS)
            os.utime(new, (OLD, OLD))
            os.replace(new, self.at)
        else:                                           # what is mounted there goes, and what was under it has a file of that name
            os.rename(self.at.parent.resolve(), self.aside)
            self.at.parent.resolve().mkdir()
            self.at.write_text(OTHERS)
        os.utime(self.at, (OLD, OLD))


@pytest.fixture
def filesystem(monkeypatch, tmp_path):
    """filesystem(disks, fails): which folders are on another disk, and how putting the original away goes wrong."""
    real, real_copy, other = M._rename, M._copied, tmp_path / "other"
    other.mkdir()

    def go(at: Path, disks: tuple[str, ...], fails: str) -> None:
        for name in disks:
            (other / name).mkdir()
            (at / name).symlink_to(other / name)

        def rename(a, b):
            if len({os.path.realpath(os.path.dirname(p)).startswith(str(other)) for p in (a, b)}) == 2:
                raise OSError(errno.EXDEV, "Invalid cross-device link")
            if Path(b).parent.name == M.ORIGINALS and not Path(b).name.startswith(M.HIDDEN) and fails in ("refused", "no answer", "answer lost"):
                if fails == "answer lost":
                    real(a, b)
                raise OSError(errno.EACCES if fails == "refused" else errno.EIO, "failed")
            if fails == "can't be taken out" and Path(b).name.startswith(M.HIDDEN) and Path(a).parent == at:
                raise OSError(errno.EPERM, "Operation not permitted")
            return real(a, b)

        def copied(src, out, pace, sync=False):
            real_copy(src, out, pace, sync)
            if fails == "full" and M.ORIGINALS in os.readlink(f"/proc/self/fd/{out.fileno()}"):
                raise OSError(errno.ENOSPC, "No space left on device")
        monkeypatch.setattr(M, "_rename", rename)
        monkeypatch.setattr(M, "_copied", copied)
    return go


FAILS = [("", ()), ("", (M.ORIGINALS,)), ("", (M.CLEANED, M.ORIGINALS)), ("full", (M.ORIGINALS,)), ("full", (M.CLEANED, M.ORIGINALS)), ("refused", ()), ("refused", (M.CLEANED,)),
         ("no answer", ()), ("no answer", (M.CLEANED,)), ("answer lost", ()), ("answer lost", (M.CLEANED,)), ("can't be taken out", (M.ORIGINALS,))]


@pytest.mark.parametrize("fails, disks", FAILS)
@pytest.mark.parametrize("how, folder", [(how, folder) for how in ("saves it", "writes to it") for folder in (M.CLEANED, M.ORIGINALS, "")]
                         + [("another is mounted", M.CLEANED), ("another is mounted", M.ORIGINALS)])
def test_what_another_program_saves_is_there_afterwards(box, filesystem, monkeypatch, fails, disks, how, folder):  # noqa: F811
    """At each step of the worker's, one after the other, until it takes no more."""
    filesystem(box.at, disks, fails)
    monkeypatch.setattr(M._Pace, "step", lambda self, *a, real=M._Pace.step: (other.step(), real(self, *a))[1])
    did, nth = 0, 0
    while True:
        nth += 1
        other = Other(box, how, folder, nth)
        put_in(box.at, pic_jpg="one")
        M.run_outbox(box.h)
        there = everything(box.at, *(box.at / d for d in disks), other.aside)
        case = f"step {nth}: {there}"
        if other.did:
            did += 1
            assert OTHERS in there, case
            assert "one" in there or other.over == "one", case          # (it saved over the only one itself)
        else:
            assert "one" in there, case
        for d in (box.at, *(box.at / d for d in disks)):
            assert not hidden(d), case
        for d in ([] if other.over else [box.at / M.CLEANED]):          # nothing is there that isn't clean
            assert all((d / n).read_text().startswith("clean:") or other.did and folder == M.CLEANED for n in names(d)), case
        if other.steps < nth:
            break
        for paths in there.values():
            for p in paths:
                p.unlink(missing_ok=True)
        if other.aside.exists():
            for p in other.aside.iterdir():
                p.unlink()
            other.aside.rmdir()
    # (nothing is there to write to, where nothing is put there; and that a copy gets its name after a lost answer is the last thing done)
    assert nth > 15 and (did or (how == "writes to it" and folder and (fails in ("full", "refused", "no answer") or fails == "answer lost" and folder == M.CLEANED)))


@pytest.mark.parametrize("fails, disks", [("full", (M.ORIGINALS,)), ("refused", ()), ("no answer", ())])
def test_no_clean_copy_is_seen_before_its_original_is_put_away(box, filesystem, monkeypatch, fails, disks):  # noqa: F811
    filesystem(box.at, disks, fails)
    seen = set()
    monkeypatch.setattr(M._Pace, "step", lambda self, *a, real=M._Pace.step: (seen.update(n for n in names(box.at / M.CLEANED) if not n.startswith(".")), real(self, *a))[1])
    put_in(box.at, pic_jpg="one")
    run = M.run_outbox(box.h)
    assert not seen and not run.cleaned and told(box.at) == {M.NOT_CLEANED: {"pic.jpg": "one"}} and not hidden(box.at)


# ------------------------------------------------------------------ a copy in Originals is there, and whole, before the original goes

@pytest.mark.parametrize("how", ["another file has its name", "it isn't there", "the drive has an error"])
def test_an_original_isnt_taken_out_for_a_copy_that_has_gone(box, filesystem, monkeypatch, how):  # noqa: F811
    filesystem(box.at, (M.ORIGINALS,), "")
    put_in(box.at, pic_jpg="one")
    real, at = M._written_out, box.at / M.ORIGINALS / "pic.jpg"

    def written_out(folder):
        if folder.name == M.ORIGINALS:
            if how == "the drive has an error":
                raise OSError(errno.EIO, "Input/output error")
            at.unlink()
            if how == "another file has its name":
                at.write_text(OTHERS)
        real(folder)
    monkeypatch.setattr(M, "_written_out", written_out)
    run = M.run_outbox(box.h)
    assert not run.cleaned and told(box.at)[M.NOT_CLEANED] == {"pic.jpg": "one"} and M.CLEANED not in told(box.at)
    assert "couldn't be put in Originals" in run.not_cleaned[0][1]


def test_a_folder_that_cant_be_written_out_is_no_error(box, filesystem, monkeypatch):  # noqa: F811
    """(A filesystem that has no such thing, or a folder that can be put in and not read.)"""
    filesystem(box.at, (M.ORIGINALS,), "")
    real = os.fsync

    def fsync(fd):
        if os.path.isdir(f"/proc/self/fd/{fd}"):
            raise OSError(errno.EINVAL, "Invalid argument")
        real(fd)
    monkeypatch.setattr(os, "fsync", fsync)
    put_in(box.at, pic_jpg="one")
    assert M.run_outbox(box.h).cleaned == ["pic.jpg"] and told(box.at)[M.ORIGINALS] == {"pic.jpg": "one"}


def test_a_file_that_a_program_opened_to_write_to_stays(box, filesystem, monkeypatch):  # noqa: F811
    """What it writes once the copy is made would go with the file."""
    filesystem(box.at, (M.ORIGINALS,), "")
    put_in(box.at, pic_jpg="one")
    real, opened = M._written_out, []

    def written_out(folder):
        if folder.name == M.ORIGINALS and not opened:
            opened.append(open(box.at / "pic.jpg", "r+"))
        real(folder)
    monkeypatch.setattr(M, "_written_out", written_out)
    run = M.run_outbox(box.h)
    with opened[0] as f:
        f.write("two")
    if not run.both:
        pytest.skip("no leases on this filesystem")
    assert told(box.at) == {".": {"pic.jpg": "two"}, M.CLEANED: {"pic.jpg": "clean:one"}, M.ORIGINALS: {"pic.jpg": "one"}} and run.cleaned == ["pic.jpg"]


def test_what_a_program_writes_as_it_is_asked_about(box, filesystem, monkeypatch):  # noqa: F811
    """It had the file open, wrote to it once it had been looked at, and closed it before the question who has it open."""
    filesystem(box.at, (M.ORIGINALS,), "")
    put_in(box.at, pic_jpg="one")
    real = M._being_written

    def being_written(host, p):
        p.write_text("two")
        return real(host, p)
    monkeypatch.setattr(M, "_being_written", being_written)
    run = M.run_outbox(box.h)
    assert told(box.at) == {".": {"pic.jpg": "two"}, M.CLEANED: {"pic.jpg": "clean:one"}, M.ORIGINALS: {"pic.jpg": "one"}} and run.cleaned == ["pic.jpg"]


# ------------------------------------------------------------------ what is copied is the file that was cleaned, and all of it

@pytest.mark.parametrize("after", [1, 2, 3, 5, 8])
@pytest.mark.parametrize("fails, disks", [f for f in FAILS if f[1]] + [("", (M.NOT_CLEANED,))])
def test_an_editor_that_cant_save_and_puts_its_backup_back(box, filesystem, monkeypatch, fails, disks, after):  # noqa: F811
    """As vim and Emacs save: the file renamed to a backup, a new one written, and the backup renamed back where that fails. What was copied in between was the new one, and the look
    before the original was deleted found the right file."""
    filesystem(box.at, disks, fails)
    monkeypatch.setattr(M._Pace, "step", lambda self, *a, real=M._Pace.step: (step(), real(self, *a))[1])
    at, backup = box.at / "pic.jpg", box.at / "pic.jpg~"
    if M.NOT_CLEANED in disks:
        monkeypatch.setattr(M, "clean", lambda host, p: M.CleanResult(p, False, message="no"))

    def step():
        steps[0] += 1
        if steps[0] == nth and at.exists():
            os.rename(at, backup)
            at.write_text("half")
            os.utime(at, (OLD, OLD))
        if steps[0] == nth + after and backup.exists():
            os.rename(backup, at)
    nth = did = 0
    while True:
        nth, steps = nth + 1, [0]
        put_in(box.at, pic_jpg="one")
        M.run_outbox(box.h)
        if steps[0] < nth:
            break
        there = everything(box.at, *(box.at / d for d in disks))
        did += "half" in there or backup.exists()
        assert "one" in there and not any(hidden(d) for d in (box.at, *(box.at / d for d in disks))), f"step {nth}: {there}"
        for paths in there.values():
            for p in paths:
                p.unlink(missing_ok=True)
    assert nth > 15 and did


@pytest.mark.parametrize("when", ["as it is copied", "before it is taken away"])
def test_what_is_written_with_the_same_size_and_date(box, filesystem, monkeypatch, when):  # noqa: F811
    """(ExifTool can edit a file where it is, and keep its date.)"""
    filesystem(box.at, (M.ORIGINALS,), "")
    put_in(box.at, pic_jpg="one")
    did, name = [], "_copied" if when == "as it is copied" else "_written_out"
    real = getattr(M, name)

    def edits(first, *a, **k):
        real(first, *a, **k)
        if not did and M.ORIGINALS in (os.readlink(f"/proc/self/fd/{a[0].fileno()}") if a else first.name):
            did.append(1)
            with open(box.at / "pic.jpg", "r+") as f:
                f.write("two")
            os.utime(box.at / "pic.jpg", (OLD, OLD))
    monkeypatch.setattr(M, name, edits)
    M.run_outbox(box.h)
    assert did and told(box.at)["."] == {"pic.jpg": "two"}


@pytest.mark.parametrize("disks", [(), (M.ORIGINALS,)])
def test_one_that_is_written_anew_while_those_before_it_are_cleaned(box, filesystem, monkeypatch, disks):  # noqa: F811
    """`cp` over a file that waits, from a source that stalls: the half that was there was cleaned, and said to be. Who writes to what was asked as the pass began."""
    filesystem(box.at, disks, "")
    put_in(box.at, a_jpg="first", b_jpg="second, as it was")
    copy = []

    def clean(host, p, real=M.clean, **k):
        if p.name == "a.jpg":
            copy.append(open(box.at / "b.jpg", "w"))
            copy[0].write("half")
            copy[0].flush()
        return real(host, p, **k)
    monkeypatch.setattr(M, "clean", clean)
    run = M.run_outbox(box.h)
    with copy[0] as f:
        f.write(" and half")
    assert run.cleaned == ["a.jpg"] and run.skipped == ["b.jpg"] and told(box.at)["."] == {"b.jpg": "half and half"} and told(box.at)[M.CLEANED] == {"a.jpg": "clean:first"}


@pytest.mark.parametrize("which", ["the working copy", "the original's copy"])
def test_a_share_that_ends_a_file_early(box, filesystem, monkeypatch, which):  # noqa: F811
    filesystem(box.at, (M.ORIGINALS, M.NOT_CLEANED), "")
    put_in(box.at, pic_jpg="one, whole")

    def copied(src, out, pace, sync=False, real=M._copied):
        if (box.at.name in os.readlink(f"/proc/self/fd/{src.fileno()}")) and (M.ORIGINALS in os.readlink(f"/proc/self/fd/{out.fileno()}")) == (which != "the working copy"):
            out.write(src.read(3))
            out.flush()
        else:
            real(src, out, pace, sync)
    monkeypatch.setattr(M, "_copied", copied)
    run = M.run_outbox(box.h)
    there = told(box.at)
    assert not run.cleaned and "one, whole" in {**there.get(".", {}), **there.get(M.NOT_CLEANED, {})}.values() and M.ORIGINALS not in there and not hidden(box.at)


# ------------------------------------------------------------------ an original that has its hidden name, and a share that takes its time

@pytest.mark.parametrize("meanwhile", ["nothing", "another is saved"])
def test_a_rename_that_answers_late_hides_nothing(box, filesystem, monkeypatch, meanwhile):  # noqa: F811
    """It went through on what another program had saved there by then, and nobody looked any more: that was in a hidden file alone."""
    filesystem(box.at, (M.ORIGINALS,), "")
    monkeypatch.setattr(M, "STEP_WAIT", .3)
    put_in(box.at, pic_jpg="one")
    real, asked, release, back = M._rename, threading.Event(), threading.Event(), threading.Event()

    def rename(a, b):
        if Path(a).name == "pic.jpg" and Path(b).name.startswith(M.HIDDEN) and Path(a).parent == box.at:
            asked.set()
            release.wait(30)
        real(a, b)
        if Path(a).name.startswith(M.HIDDEN) and Path(a).parent == Path(b).parent == box.at:
            back.set()
    monkeypatch.setattr(M, "_rename", rename)
    # (the share answers nothing else either, until it answers that)
    monkeypatch.setattr(M, "_nothing_cleaned", lambda *a, real=M._nothing_cleaned: "It doesn't answer." if asked.is_set() else real(*a))
    monkeypatch.setattr(M, "_is_there", lambda p, real=M._is_there: (asked.is_set() and Path(p).parent == box.at and release.wait(30), real(p))[1])
    monkeypatch.setattr(M, "_still", lambda p, *was, real=M._still: (asked.is_set() and Path(p) == box.at / "pic.jpg" and release.wait(30), real(p, *was))[1])
    M.run_outbox(box.h)
    assert asked.is_set()
    if meanwhile != "nothing":
        (box.h.home / "new").write_text(OTHERS)
        os.replace(box.h.home / "new", box.at / "pic.jpg")
    release.set()
    assert back.wait(30) and not hidden(box.at)
    assert told(box.at) == {".": {"pic.jpg": OTHERS if meanwhile != "nothing" else "one"}, M.CLEANED: {"pic.jpg": "clean:one"}, M.ORIGINALS: {"pic.jpg": "one"}}


@pytest.mark.parametrize("name", ["pic.jpg", "no ending", "a-b - c.tar.gz", "ü" * 120 + ".jpg"])
def test_a_file_that_a_run_left_by_its_hidden_name_gets_its_own_back(box, name):  # noqa: F811
    """(The run was ended in between.) By the end of it, where it is long. What isn't a file of the worker's is left alone."""
    left = M._hidden(box.at, name)
    left.write_text("one")
    os.utime(left, (OLD, OLD))
    assert len(os.fsencode(left.name)) <= M.HIDDEN_LONGEST
    folder = box.at / f"{M.HIDDEN}work"
    folder.mkdir()
    (folder / "x").write_text("x")
    run = M.run_outbox_settled(box.h, sleep=lambda s: None)
    [at] = names(box.at / M.ORIGINALS) or names(box.at / M.NOT_CLEANED)
    assert name.endswith(at) and at.endswith(name[-10:]) and len(run.cleaned) + len(run.not_cleaned) == 1 and (at == name or len(name) > 100)
    assert (folder / "x").exists()


@pytest.mark.parametrize("no", [errno.EAGAIN, errno.EINVAL])
@pytest.mark.parametrize("writes", [False, True])
@pytest.mark.parametrize("fstype", ["ext4", "fuse.gocryptfs", "nfs4", "cifs"])
def test_who_writes_to_a_file_on_a_share(box, filesystem, monkeypatch, fstype, writes, no):  # noqa: F811
    """NFSv4 and SMB answer "try again" where the server gave them no right to say: every original stayed in the Outbox, and was cleaned once more by each run. There, and where the
    kernel has no such answer, it is what the user's programs have open that says."""
    stays = writes or no == errno.EAGAIN and fstype in ("ext4", "fuse.gocryptfs")
    asked = []
    monkeypatch.setattr(transfer, "open_for_writing", lambda host, wanted: (asked.append(1), wanted if writes and len(asked) > 1 else set())[1])
    filesystem(box.at, (M.ORIGINALS,), "")
    monkeypatch.setattr(remote, "mounts", lambda mountinfo=None: [("/", "ext4"), (os.path.realpath(box.at), fstype)])
    real = M.fcntl.fcntl

    def fcntl(fd, cmd, *a):
        if cmd == M.fcntl.F_SETLEASE:
            raise OSError(no, os.strerror(no))
        return real(fd, cmd, *a)
    monkeypatch.setattr(M.fcntl, "fcntl", fcntl)
    put_in(box.at, pic_jpg="one")
    run = M.run_outbox(box.h)
    assert run.cleaned == ["pic.jpg"] and run.both == (["pic.jpg"] if stays else []) and (box.at / "pic.jpg").exists() == stays


def test_an_outbox_whose_drive_has_gone_isnt_one_that_the_file_was_moved_out_of(box, filesystem, monkeypatch):  # noqa: F811
    """It "was cleaned", and "the originals are in Originals": it was on the drive, as it had been. (The folder under the drive leads to the same Cleaned.)"""
    filesystem(box.at, (M.CLEANED,), "")
    put_in(box.at, pic_jpg="one")
    drive, real = box.h.home / "drive", M._ready

    def ready(*a):
        copy = real(*a)
        box.at.rename(drive)
        box.at.mkdir()
        (box.at / M.CLEANED).symlink_to((drive / M.CLEANED).readlink())
        return copy
    monkeypatch.setattr(M, "_ready", ready)
    run = M.run_outbox(box.h)
    assert not run.cleaned and not run.put_away and (drive / "pic.jpg").read_text() == "one" and not hidden(box.at / M.CLEANED)


# ------------------------------------------------------------------ a clean copy that couldn't be put in its place

def test_cleaned_that_goes_as_the_copy_gets_its_name(box, filesystem, monkeypatch):  # noqa: F811
    """The rename gave an error, and the copy wasn't there: so it had been done, and it wasn't. It is put where Cleaned is now."""
    filesystem(box.at, (M.CLEANED,), "")
    real, gone = M._rename, []

    def rename(a, b):
        if Path(a).name.startswith(M.HIDDEN) and Path(b).parent.name == M.CLEANED and not gone:
            gone.append(1)
            os.rename((box.at / M.CLEANED).resolve(), box.h.home / "drive")
            (box.at / M.CLEANED).resolve().mkdir()
            raise OSError(errno.EIO, "Input/output error")
        real(a, b)
    monkeypatch.setattr(M, "_rename", rename)
    put_in(box.at, pic_jpg="one")
    run = M.run_outbox(box.h)
    assert gone and run.cleaned == ["pic.jpg"] and told(box.at) == {M.CLEANED: {"pic.jpg": "clean:one"}, M.ORIGINALS: {"pic.jpg": "one"}}


@pytest.mark.parametrize("disk", [M.CLEANED, M.ORIGINALS])
def test_a_name_that_the_disk_refuses_is_found_before_anything_is_moved(box, filesystem, monkeypatch, disk):  # noqa: F811
    """":" on FAT: the clean copy was refused its name once the original was in Originals."""
    filesystem(box.at, (disk,), "")
    real, real_mkstemp = M._rename, M.tempfile.mkstemp

    def refuses(at):
        if ":" in Path(at).name and Path(at).parent.name == disk:
            raise OSError(errno.EINVAL, "Invalid argument")

    def rename(a, b):
        if os.path.realpath(os.path.dirname(a)) == os.path.realpath(os.path.dirname(b)):    # (from another disk it is told that first)
            refuses(b)
        real(a, b)
    monkeypatch.setattr(M, "_rename", rename)
    monkeypatch.setattr(M.tempfile, "mkstemp", lambda **k: (refuses(Path(k["dir"]) / (k["prefix"] + k.get("suffix", ""))), real_mkstemp(**k))[1])
    (box.at / "at 10:30.jpg").write_text("one")
    os.utime(box.at / "at 10:30.jpg", (OLD, OLD))
    run = M.run_outbox(box.h)
    assert told(box.at) == {M.NOT_CLEANED: {"at 10:30.jpg": "one"}} and disk in run.not_cleaned[0][1] and not run.put_away


def test_a_folder_that_takes_long_to_be_written_out_has_the_copy(box, monkeypatch):  # noqa: F811
    """It "couldn't be put in Cleaned", and was there."""
    monkeypatch.setattr(M, "STEP_WAIT", .2)
    release, real = threading.Event(), M._written_out
    monkeypatch.setattr(M, "_written_out", lambda d: (d.name == M.CLEANED and release.wait(10), real(d))[1])
    put_in(box.at, pic_jpg="one")
    run = M.run_outbox(box.h)
    release.set()
    assert run.cleaned == ["pic.jpg"] and not run.not_cleaned


def test_a_clean_copy_of_what_wasnt_cleaned_is_said(box, monkeypatch):  # noqa: F811
    """Neither folder's answer came: the original is in one of them, and its clean copy in Cleaned."""
    real = M._rename

    def rename(a, b):
        if Path(b).parent.name == M.NOT_CLEANED:
            real(a, b)
        if Path(b).parent.name in (M.ORIGINALS, M.NOT_CLEANED):
            raise OSError(errno.EIO, "Input/output error")
        real(a, b)
    monkeypatch.setattr(M, "_rename", rename)
    put_in(box.at, pic_jpg="one")
    run = M.run_outbox(box.h)
    assert told(box.at) == {M.CLEANED: {"pic.jpg": "clean:one"}, M.NOT_CLEANED: {"pic.jpg": "one"}}
    assert run.not_cleaned == [("pic.jpg", "It couldn't be put in Originals (Input/output error). A clean copy of it is in Cleaned.")]


def test_a_copy_that_was_brought_there_though_the_share_said_otherwise_isnt_left(box, monkeypatch):  # noqa: F811
    real = M._rename

    def rename(a, b):
        real(a, b)
        if Path(b).name.startswith(M.HIDDEN) and Path(b).parent.name == M.CLEANED:
            raise OSError(errno.EIO, "Input/output error")
    monkeypatch.setattr(M, "_rename", rename)
    put_in(box.at, pic_jpg="one")
    M.run_outbox(box.h)
    assert not hidden(box.at) and told(box.at) == {M.NOT_CLEANED: {"pic.jpg": "one"}}


@pytest.mark.parametrize("done", [False, True])
@pytest.mark.parametrize("moved", [False, True])
def test_a_clean_copy_that_couldnt_get_its_name(box, monkeypatch, done, moved):  # noqa: F811
    """The original is in Originals by then, and that is said; not where the answer was lost, nor of a file that its user moved away meanwhile."""
    real, real_ready = M._rename, M._ready

    def ready(*a):
        if moved:
            os.rename(box.at / "pic.jpg", box.h.home / "pic.jpg")
        return real_ready(*a)
    monkeypatch.setattr(M, "_ready", ready)

    def rename(a, b):
        if a.name.startswith(M.HIDDEN) and b.parent.name == M.CLEANED:
            if done:
                real(a, b)
            raise OSError(errno.EIO, "Input/output error")
        real(a, b)
    monkeypatch.setattr(M, "_rename", rename)
    put_in(box.at, pic_jpg="one")
    run = M.run_outbox(box.h)
    where = {} if moved else {M.ORIGINALS: {"pic.jpg": "one"}}
    assert told(box.at) == where | ({M.CLEANED: {"pic.jpg": "clean:one"}} if done else {}) and run.cleaned == (["pic.jpg"] if done else []) and not run.stayed
    if done or moved:
        assert not run.not_cleaned and not run.put_away
    else:
        assert run.not_cleaned == [("pic.jpg", "Its clean copy couldn't be put in Cleaned (Input/output error). The original is in Originals.")] and run.put_away == ["pic.jpg"]


def test_one_that_got_to_originals_after_all_and_has_no_clean_copy(box, filesystem, monkeypatch):  # noqa: F811
    filesystem(box.at, (), "answer lost")
    monkeypatch.setattr(M, "_shown", lambda *a: OSError(errno.EIO, "Input/output error"))
    put_in(box.at, pic_jpg="one")
    run = M.run_outbox(box.h)
    assert run.not_cleaned == [("pic.jpg", "Its clean copy couldn't be put in Cleaned (Input/output error). The original should be in Originals.")] and run.put_away == ["pic.jpg"]


# ------------------------------------------------------------------ on real disks

DISKS = """
import json, os, subprocess, sys, threading, time
from pathlib import Path
from daprivacyscanner.host import Host, SystemRunner
from daprivacyscanner.tools import metadata as M

top, how = Path(sys.argv[1]), sys.argv[2]
home = top / "home"; box = home / "Outbox"; cleaned, originals = box / "Cleaned", box / "Originals"
for d in (cleaned, originals): d.mkdir(parents=True)
def mount(d, size): subprocess.run(["mount", "-t", "tmpfs", "-o", f"size={size}m", "tmpfs", str(d)], check=True)
def clean(host, path, **k):
    out = M.cleaned_name(path); out.write_bytes(b"clean:" + path.read_bytes()); return M.CleanResult(path, True, out, remaining=M.FileMeta(path))
M.clean = clean
mine, name = "another program's", "photo.jpg"
if how.startswith("unmounted"):
    (cleaned / name).write_text(mine); mount(cleaned, 48)
mount(originals, 9 if "full" in how else 48)
payload = os.urandom(12 << 20)
(box / name).write_bytes(payload); os.utime(box / name, (1e9, 1e9))
seen, over = [], threading.Event()
def look():
    while not over.is_set():
        there = os.listdir(cleaned)
        seen.extend(n for n in there if not n.startswith(".") and not over.is_set() and not (box / "Originals" / name).exists())
        if how.startswith("unmounted") and there and there != [name]:
            subprocess.run(["umount", "-l", str(cleaned)], check=True); return
t = threading.Thread(target=look); t.start()
env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "XDG_RUNTIME_DIR": str(top)}
run = M.run_outbox(Host(home=home, environ=env, runner=SystemRunner(env), uid=os.getuid()))
over.set(); t.join()
at = [d.name for d in (box, originals, box / "Not cleaned") if (d / name).is_file() and (d / name).read_bytes() == payload]
print(json.dumps({"cleaned": run.cleaned, "why": [w for _, w in run.not_cleaned], "at": at, "seen": seen, "in": {n: (cleaned / n).stat().st_size for n in os.listdir(cleaned)},
                  "others": (cleaned / name).is_file() and (cleaned / name).stat().st_size == len(mine)}))
"""
SIZE = (12 << 20) + len("clean:")


@pytest.mark.parametrize("how, cleaned", [("room", {"photo.jpg": SIZE}), ("full", {}), ("unmounted", {"photo.jpg": len(OTHERS), "photo (2).jpg": SIZE}),
                                          ("unmounted, full", {"photo.jpg": len(OTHERS)})])
def test_on_disks_of_their_own(tmp_path, how, cleaned):
    got = in_a_namespace(DISKS, tmp_path, how)
    assert got["at"] == (["Not cleaned"] if "full" in how else ["Originals"]) and not got["seen"] and got["in"] == cleaned
    assert got["cleaned"] == ([] if "full" in how else ["photo.jpg"]) and got["others"] == how.startswith("unmounted")
    assert ("full" not in how) or "No space left" in got["why"][0]


def test_the_worker_isnt_ended_by_one_that_opens_the_file(tmp_path):
    """A file with a second name can be opened for writing while the worker asks who writes to it: the signal that says so ends a program that doesn't expect it."""
    f, stop, n = tmp_path / "a", threading.Event(), 0
    f.write_text("x")
    os.link(f, tmp_path / "b")

    def opens():
        while not stop.is_set():
            with open(tmp_path / "b", "r+"):
                pass
    t = threading.Thread(target=opens)
    t.start()
    try:
        for _ in range(3000):
            n += M._being_written(None, f)
    finally:
        stop.set()
        t.join()
    assert not M._being_written(None, f)


# ------------------------------------------------------------------ the other places that take back what they couldn't write to its end

@pytest.mark.parametrize("what", ["a download", "a report"])
@pytest.mark.parametrize("saved", [False, True])
def test_a_copy_that_isnt_finished_takes_its_own_away(tmp_path, monkeypatch, what, saved):
    """Into a folder of the user's, by a name that others can see: a file that was saved over it meanwhile was deleted when the disk was full."""
    (tmp_path / "from").write_text("a download")
    d, at = tmp_path / "to", tmp_path / "to" / "a.txt"
    d.mkdir()

    def full(fd):
        if saved:
            (tmp_path / "new").write_text(OTHERS)
            os.replace(tmp_path / "new", at)
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(os, "fsync", full)
    src, folder = os.open(tmp_path / "from", os.O_RDONLY), os.open(d, os.O_RDONLY)
    try:
        with pytest.raises(OSError, match="No space"):
            transfer._copy(src, folder, "a.txt", 0o600) if what == "a download" else report.save(d, "a.txt", "a report")
    finally:
        os.close(src)
        os.close(folder)
    assert names(d) == (["a.txt"] if saved else []) and (not saved or at.read_text() == OTHERS)


@pytest.mark.parametrize("what", ["a download", "a report"])
@pytest.mark.parametrize("fails", ["as it is closed", "before it is begun"])
def test_a_copy_that_a_share_refuses_isnt_left(tmp_path, monkeypatch, what, fails):
    """SMB, rclone and davfs can send a file, and have it refused, only as it is closed."""
    (tmp_path / "from").write_text("a download")
    d, real, real_dup = tmp_path / "to", os.fdopen, os.dup
    d.mkdir()

    class Refused(io.BufferedWriter):
        def close(self):
            was = self.closed
            super().close()
            if not was:
                raise OSError(errno.EDQUOT, "Disk quota exceeded")

    def dup(fd):
        if str(d) in os.readlink(f"/proc/self/fd/{fd}"):
            raise OSError(errno.EMFILE, "Too many open files")
        return real_dup(fd)
    src, folder = os.open(tmp_path / "from", os.O_RDONLY), os.open(d, os.O_RDONLY)
    before = len(os.listdir("/proc/self/fd"))
    try:
        with monkeypatch.context() as m:
            if fails == "as it is closed":
                m.setattr(os, "fdopen", lambda fd, mode="r", *a, **k: Refused(io.FileIO(fd, "w")) if mode == "wb" else real(fd, mode, *a, **k))
            else:
                m.setattr(os, "dup", dup)
            with pytest.raises(OSError, match="quota|Too many"):
                transfer._copy(src, folder, "a.txt", 0o600) if what == "a download" else report.save(d, "a.txt", "a report")
        assert len(os.listdir("/proc/self/fd")) == before
    finally:
        os.close(src)
        os.close(folder)
    assert names(d) == []
