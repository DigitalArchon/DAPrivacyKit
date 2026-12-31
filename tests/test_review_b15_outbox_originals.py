"""The Outbox's worker never costs a file: an original is taken away, or renamed, only after an answer that says it can be (the look at 97227e9). A share can do what it is asked
and lose the answer, answer once a minute has passed, or not know for a moment what it has; and other programs go on saving into the folder meanwhile."""
from __future__ import annotations

import errno
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from conftest import make_scan
from daprivacyscanner import remote
from daprivacyscanner.fix import apply_plan, remove_made_dirs, revert_entry
from daprivacyscanner.model import Status
from daprivacyscanner.tools import metadata as M
from daprivacyscanner.tools import rebuild, transfer
from test_review_b15_outbox_gone import box, commands, dead  # noqa: F401
from test_review_b15_outbox_moves import OLD, made, names, opened, other_disk, put_in, wanted_of  # noqa: F401
from test_review_b15_shown import log_for
from test_review_b15_unit_states import check, guide, plan_of
from test_review_b15_verified import UNIT

SRC = Path(M.__file__).resolve().parents[2]


def told(at: Path) -> dict[str, dict[str, str]]:
    """What is in the Outbox, and in each of its folders."""
    def files(d: Path) -> dict[str, str]:
        return {n: (d / n).read_text() for n in names(d) if (d / n).is_file()}
    return {k: v for k, v in {".": files(at), **{n: files(at / n) for n in M.OWN_FOLDERS}}.items() if v}


def settled(box):  # noqa: F811
    return M.run_outbox_settled(box.h, sleep=lambda s: None)


def saved_again(at: Path, text: str = "two") -> None:
    """As a program does: a new file, renamed over the old one."""
    (at.parent / ".new").write_text(text)
    os.utime(at.parent / ".new", (OLD, OLD))
    os.replace(at.parent / ".new", at)


@pytest.fixture
def unlink(monkeypatch):
    """unlink(folder, errno, done): deleting something directly in it gives that error, whether it was done or not."""
    real, which = os.unlink, {}

    def ask(p, *a, **k):
        if (how := which.get(str(Path(p).parent))) is None or k:
            return real(p, *a, **k)
        if how[1] and os.path.lexists(p):
            real(p)
        raise OSError(how[0], os.strerror(how[0]))
    monkeypatch.setattr(os, "unlink", ask)
    return lambda d, e, done: which.update({str(d): (e, done)})


@pytest.fixture
def renamed_away(monkeypatch):
    """renamed_away(errno, done): giving an original its hidden name gives that error, whether it was done or not."""
    def go(e, done):
        real = M._rename

        def rename(a, b):
            if not (b.name.startswith(M.HIDDEN) and a.name == "pic.jpg"):
                return real(a, b)
            if done:
                real(a, b)
            raise OSError(e, os.strerror(e))
        monkeypatch.setattr(M, "_rename", rename)
    return go


# ------------------------------------------------------------------ taking the original away, once it is copied to another disk

@pytest.mark.parametrize("e", [errno.EIO, errno.ETIMEDOUT, errno.ESTALE, errno.ENOENT, errno.EACCES, errno.EBUSY])
def test_an_original_that_went_though_its_share_said_otherwise(box, other_disk, unlink, e):  # noqa: F811
    """Its copy in Originals was deleted for the error, and it was the only one: nothing was left, and nothing said."""
    other_disk(box.at / M.ORIGINALS)
    put_in(box.at, pic_jpg="one")
    unlink(box.at, e, done=True)
    run = settled(box)
    assert not run.both
    assert told(box.at) == {M.CLEANED: {"pic.jpg": "clean:one"}, M.ORIGINALS: {"pic.jpg": "one"}} and run.cleaned == ["pic.jpg"] and not run.not_cleaned


@pytest.mark.parametrize("e", [errno.EIO, errno.ETIMEDOUT, errno.ENOENT, errno.EACCES])
def test_an_original_that_got_its_hidden_name_though_its_share_said_otherwise(box, other_disk, renamed_away, e):  # noqa: F811
    other_disk(box.at / M.ORIGINALS)
    put_in(box.at, pic_jpg="one")
    renamed_away(e, True)
    run = settled(box)
    assert told(box.at) == {M.CLEANED: {"pic.jpg": "clean:one"}, M.ORIGINALS: {"pic.jpg": "one"}} and run.cleaned == ["pic.jpg"] and not run.both


@pytest.mark.parametrize("how", ["deleted", "renamed"])
@pytest.mark.parametrize("e", [errno.EIO, errno.EHOSTDOWN, errno.EACCES, errno.EPERM, errno.EROFS, errno.ETXTBSY])
def test_an_original_that_cant_be_taken_out(box, other_disk, unlink, renamed_away, how, e):  # noqa: F811
    """Its copy in Originals was taken back, by its name: whatever had that by then was deleted (the review of 7da1677). Both stay, it is said, and it is cleaned once, not at every
    look."""
    other_disk(box.at / M.ORIGINALS)
    put_in(box.at, pic_jpg="one")
    if how == "deleted":
        unlink(box.at, e, done=False)
    else:
        renamed_away(e, False)
    run = settled(box)
    assert told(box.at) == {".": {"pic.jpg": "one"}, M.CLEANED: {"pic.jpg": "clean:one"}, M.ORIGINALS: {"pic.jpg": "one"}}
    assert run.cleaned == run.both == ["pic.jpg"] and not run.not_cleaned


def test_one_that_cant_be_cleaned_nor_taken_out(box, other_disk, unlink):  # noqa: F811
    other_disk(box.at / M.NOT_CLEANED)
    put_in(box.at, note_xyz="two")
    unlink(box.at, errno.EACCES, done=False)
    run = settled(box)
    assert told(box.at) == {".": {"note.xyz": "two"}, M.NOT_CLEANED: {"note.xyz": "two"}} and [n for n, _ in run.not_cleaned] == run.both == ["note.xyz"] and not run.stayed


@pytest.mark.parametrize("when", ["while it is copied", "once it is copied"])
def test_what_is_saved_in_its_place_isnt_taken_away(box, other_disk, monkeypatch, when):  # noqa: F811
    other_disk(box.at / M.ORIGINALS)
    put_in(box.at, pic_jpg="one")
    real_copy, real_sync, pic = M._copied, os.open, box.at / "pic.jpg"

    def copied(src, out, pace, sync=False):
        real_copy(src, out, pace, sync)
        if when == "while it is copied" and sync and "other" in os.readlink(f"/proc/self/fd/{out.fileno()}") and pic.read_text() == "one":
            saved_again(pic)

    def opens(p, flags, *a, **k):
        if when == "once it is copied" and flags & os.O_DIRECTORY and str(p) == str(box.at / M.ORIGINALS) and pic.read_text() == "one":
            saved_again(pic)
        return real_sync(p, flags, *a, **k)
    monkeypatch.setattr(M, "_copied", copied)
    monkeypatch.setattr(os, "open", opens)
    first = M.run_outbox(box.h)
    assert told(box.at)["."] == {"pic.jpg": "two"} and first.skipped == (["pic.jpg"] if when == "while it is copied" else [])
    assert M.run_outbox(box.h).cleaned == ["pic.jpg"]
    assert "two" in told(box.at)[M.ORIGINALS].values() and "clean:two" in told(box.at)[M.CLEANED].values() and "." not in told(box.at)


# ------------------------------------------------------------------ names

@pytest.mark.parametrize("e", [errno.EIO, errno.EHOSTDOWN, errno.ESTALE, errno.EACCES])
@pytest.mark.parametrize("name", [M.ORIGINALS, M.CLEANED, M.NOT_CLEANED])
@pytest.mark.parametrize("can_say", [True, False])
def test_a_name_that_cant_be_looked_up_isnt_a_free_one(box, monkeypatch, name, e, can_say):  # noqa: F811
    """Last week's original of that name was replaced. (`can_say`: the filesystem can rename a file only where nothing has the name. NFS can't.)"""
    if not can_say:
        monkeypatch.setattr(rebuild, "_renameat2", lambda *a: False)
    (box.at / name).mkdir()
    file = "note.xyz" if name == M.NOT_CLEANED else "pic.jpg"
    (box.at / name / file).write_text("last week's")
    put_in(box.at, **{file.replace(".", "_"): "today's"})
    real, asked = os.lstat, []

    def lstat(p, **k):
        if str(p) == str(box.at / name / file) and not asked:
            asked.append(1)
            raise OSError(e, "gone")
        return real(p, **k)
    monkeypatch.setattr(os, "lstat", lstat)
    M.run_outbox(box.h)
    assert asked and (box.at / name / file).read_text() == "last week's"
    assert sum("today's" == t for files in told(box.at).values() for t in files.values()) == 1


@pytest.mark.parametrize("can_say", [True, False])
def test_a_name_taken_since_it_was_looked_for(box, monkeypatch, can_say):  # noqa: F811
    (box.at / M.ORIGINALS).mkdir()
    put_in(box.at, pic_jpg="one")
    real, looked = M._free_name, []

    def free(folder, name):
        at = real(folder, name)
        if folder.name == M.ORIGINALS and not looked:
            looked.append(at)
            if can_say:
                at.write_text("another program's")
        return at
    monkeypatch.setattr(M, "_free_name", free)
    if not can_say:
        monkeypatch.setattr(rebuild, "_renameat2", lambda *a: False)
    assert M.run_outbox(box.h).cleaned == ["pic.jpg"]
    assert told(box.at)[M.ORIGINALS] == ({"pic.jpg": "another program's", "pic (2).jpg": "one"} if can_say else {"pic.jpg": "one"})


# ------------------------------------------------------------------ a rename that was done, and answered with an error

@pytest.fixture
def renamed(monkeypatch):
    """renamed(folder, errno, done): putting a file there gives that error, whether it was done or not."""
    real, which = M._rename, {}

    def rename(a, b):
        if (how := which.get(b.parent.name)) is None or a.name.startswith(".daprivacyscanner"):
            return real(a, b)
        if not os.path.lexists(a):
            raise FileNotFoundError(errno.ENOENT, "No such file or directory")
        if how[1]:
            real(a, b)
        raise OSError(how[0], os.strerror(how[0]))
    monkeypatch.setattr(M, "_rename", rename)
    return lambda folder, e, done: which.update({folder: (e, done)})


@pytest.mark.parametrize("remembered", [False, True])
@pytest.mark.parametrize("e", [errno.EIO, errno.ETIMEDOUT, errno.ESTALE, errno.EHOSTDOWN, errno.ENOENT, errno.EACCES, errno.EROFS])
def test_an_original_that_was_put_away_though_its_share_said_otherwise(box, renamed, monkeypatch, e, remembered):  # noqa: F811
    """The whole Outbox on one share: its clean copy was taken out for the error, the original was in Originals as if it had been cleaned, and nothing was said. (`remembered`: the
    kernel goes on saying that it is where it was, until something is done with it.)"""
    if remembered and e in M._NOT_DONE:
        return                                          # (who says no, and is believed)
    put_in(box.at, pic_jpg="one")
    renamed(M.ORIGINALS, e, True)
    if remembered:
        pic, real, asked = box.at / "pic.jpg", os.lstat, M._rename
        was = [real(pic)]

        def rename(a, b):
            try:
                asked(a, b)
            except FileNotFoundError:
                was.clear()
                raise
        monkeypatch.setattr(M, "_rename", rename)
        monkeypatch.setattr(os, "lstat", lambda p, **k: was[0] if was and str(p) == str(pic) else real(p, **k))
    run = settled(box)
    assert told(box.at) == {M.CLEANED: {"pic.jpg": "clean:one"}, M.ORIGINALS: {"pic.jpg": "one"}} and run.cleaned == ["pic.jpg"] and not run.not_cleaned


@pytest.mark.parametrize("not_cleaned", ["shut", "leads nowhere", "is Cleaned"])
def test_one_that_is_in_originals_isnt_said_to_be_in_the_outbox(box, renamed, not_cleaned):  # noqa: F811
    """Whatever is wrong with "Not cleaned": it needn't go there."""
    d = box.at / M.NOT_CLEANED
    if not_cleaned == "shut":
        d.mkdir(0o500)
    else:
        d.symlink_to(M.CLEANED if not_cleaned == "is Cleaned" else "nowhere")
    put_in(box.at, pic_jpg="one")
    renamed(M.ORIGINALS, errno.EIO, True)
    run = settled(box)
    assert run.cleaned == ["pic.jpg"] and not run.not_cleaned and not run.stayed
    assert names(box.at / M.CLEANED) == names(box.at / M.ORIGINALS) == ["pic.jpg"]


def test_a_share_that_goes_as_it_is_asked_what_it_did(box, renamed, monkeypatch):  # noqa: F811
    """Whether a refusal is to be believed can't be told then: the clean copy stays, and it is said."""
    put_in(box.at, pic_jpg="one")
    renamed(M.ORIGINALS, errno.EACCES, True)

    def there(p, box, pace):
        raise OSError(errno.EIO, "gone")
    monkeypatch.setattr(M, "_there", there)
    run = M.run_outbox(box.h)
    assert told(box.at) == {M.CLEANED: {"pic.jpg": "clean:one"}, M.ORIGINALS: {"pic.jpg": "one"}} and [n for n in run.skipped + run.cleaned] == ["pic.jpg"]


@pytest.mark.parametrize("e", [errno.EIO, errno.ENOSPC, errno.EACCES])
@pytest.mark.parametrize("stays", [False, True])
def test_an_original_that_couldnt_be_put_away(box, renamed, e, stays):  # noqa: F811
    """One place for it, and no clean copy that nothing says is there; but where the original can't be moved anywhere, and the error doesn't say that it wasn't done, the clean copy stays."""
    put_in(box.at, pic_jpg="one")
    renamed(M.ORIGINALS, e, False)
    if stays:
        (box.at / M.NOT_CLEANED).mkdir(0o500)
    run = settled(box)
    left = {M.CLEANED: {"pic.jpg": "clean:one"}} if stays and e == errno.EIO else {}
    assert told(box.at) == {("." if stays else M.NOT_CLEANED): {"pic.jpg": "one"}, **left}
    assert not run.cleaned and run.stayed == (["pic.jpg"] if stays else []) and "couldn't be put in Originals (" in run.not_cleaned[0][1] and "too long" not in run.not_cleaned[0][1]


def test_two_errors_dont_end_it(box, renamed):  # noqa: F811
    """Each came at once: the others are tried still."""
    put_in(box.at, **{f"{i}_jpg": str(i) for i in range(4)})
    renamed(M.ORIGINALS, errno.EIO, False)
    run = settled(box)
    assert len(told(box.at)[M.NOT_CLEANED]) == 4 and all("Originals (Input/output error)" in why for _, why in run.not_cleaned)


@pytest.mark.parametrize("name", ["pic.jpg", "note.xyz"])
def test_one_that_was_moved_to_not_cleaned_isnt_said_to_be_in_the_outbox(box, renamed, name):  # noqa: F811
    put_in(box.at, **{name.replace(".", "_"): "one"})
    renamed(M.NOT_CLEANED, errno.EIO, True)
    renamed(M.ORIGINALS, errno.EIO, False)
    run = settled(box)
    assert told(box.at)[M.NOT_CLEANED] == {name: "one"} and "." not in told(box.at)
    assert [n for n, _ in run.not_cleaned] == [name] and not run.stayed and "still in the Outbox" not in run.not_cleaned[0][1]


# ------------------------------------------------------------------ what comes back late

def test_a_rename_that_took_too_long_and_went_through(box, monkeypatch):  # noqa: F811
    """The original was in Originals as if it had been cleaned, no clean copy anywhere, and nothing was said."""
    monkeypatch.setattr(M, "STEP_WAIT", .3)
    put_in(box.at, pic_jpg="one")
    real, done = M._rename, threading.Event()

    def rename(a, b):
        if b.parent.name == M.ORIGINALS:
            time.sleep(.5)
            real(a, b)
            done.set()
            return
        real(a, b)
    monkeypatch.setattr(M, "_rename", rename)
    real_nothing = M._nothing_cleaned
    monkeypatch.setattr(M, "_nothing_cleaned", lambda *a: (len(looked) and done.wait(5), looked.append(1), real_nothing(*a))[2])
    looked = []
    run = settled(box)
    assert told(box.at) == {M.CLEANED: {"pic.jpg": "clean:one"}, M.ORIGINALS: {"pic.jpg": "one"}} and run.cleaned == ["pic.jpg"] and not run.not_cleaned


@pytest.mark.parametrize("where", ["the name", "the original", "the original, once it is copied", "the original, as it goes"])
@pytest.mark.parametrize("stays", [False, True])
def test_a_look_that_comes_back_late_changes_nothing(box, other_disk, monkeypatch, where, stays):  # noqa: F811
    """The look and the change were one step: "still in the Outbox", it was told, and then went to Originals. (`stays`: nothing can be put in "Not cleaned".)"""
    monkeypatch.setattr(M, "STEP_WAIT", .3)
    put_in(box.at, pic_jpg="one")
    if stays:
        (box.at / M.NOT_CLEANED).symlink_to(".")
    release, back, looks = threading.Event(), threading.Event(), []
    nth = {"the name": 1, "the original": 1, "the original, once it is copied": 2, "the original, as it goes": 3}[where]
    if nth > 1:
        other_disk(box.at / M.ORIGINALS)
    name = "_free_name" if where == "the name" else "_still"
    real = getattr(M, name)

    def look(a, *b):
        if where != "the name" or a.name == M.ORIGINALS:
            looks.append(1)
            if len(looks) == nth:
                release.wait(10)
                try:
                    return real(a, *b)
                finally:
                    back.set()
        return real(a, *b)
    monkeypatch.setattr(M, name, look)
    run = M.run_outbox(box.h)
    then = told(box.at)
    assert not run.cleaned and [n for n, _ in run.not_cleaned] == ["pic.jpg"] and "Originals (it took too long)" in run.not_cleaned[0][1]
    assert then["." if stays else M.NOT_CLEANED] == {"pic.jpg": "one"} and (M.CLEANED in then) == stays
    if where == "the original, once it is copied":      # (its copy hasn't got its name yet, and doesn't get it)
        assert all(n.startswith(M.HIDDEN) for n in then.pop(M.ORIGINALS))
    release.set()
    assert back.wait(5)
    for _ in range(20):                                 # (the thread ends at its next step)
        time.sleep(.01)
    assert told(box.at) == then


def test_the_clean_copy_stays_where_nothing_more_can_be_told(box, monkeypatch):  # noqa: F811
    """The whole Outbox went as the original was put away: whichever way that ends, there is a clean copy, and it is said where the original was last."""
    monkeypatch.setattr(M, "STEP_WAIT", .2)
    put_in(box.at, pic_jpg="one")
    release, real = threading.Event(), M._rename

    def rename(a, b):
        if b.parent.name != M.CLEANED:
            release.wait(10)
            raise OSError(errno.EIO, "gone")
        real(a, b)
    monkeypatch.setattr(M, "_rename", rename)
    try:
        run = M.run_outbox(box.h)
        assert run.stayed == ["pic.jpg"] and "still in the Outbox" in run.not_cleaned[0][1]
        assert told(box.at) == {".": {"pic.jpg": "one"}, M.CLEANED: {"pic.jpg": "clean:one"}}
    finally:
        release.set()


def test_two_that_took_too_long_end_it(box, monkeypatch):  # noqa: F811
    """Whatever the folders say of themselves: each of the others would take as long."""
    monkeypatch.setattr(M, "STEP_WAIT", .2)
    put_in(box.at, **{f"{i}_jpg": str(i) for i in range(9)})
    release, tried = threading.Event(), []

    def one(host, folder, entry, st, held, pace):
        tried.append(entry.name)
        pace.step()
        release.wait(10)
        pace.step()
    monkeypatch.setattr(M, "_outbox_clean", one)
    try:
        run = M.run_outbox(box.h)
    finally:
        release.set()
    assert tried == ["0.jpg", "1.jpg"] and len(run.not_cleaned) == 9 and not run.stayed and "The Outbox took too long." in run.not_cleaned[-1][1]


def test_cleaning_a_file_can_take_longer_than_a_step(box, monkeypatch):  # noqa: F811
    monkeypatch.setattr(M, "STEP_WAIT", .2)
    real = M.clean
    monkeypatch.setattr(M, "clean", lambda host, path, **k: time.sleep(.5) or real(host, path, **k))
    put_in(box.at, pic_jpg="one")
    assert M.run_outbox(box.h).cleaned == ["pic.jpg"]


def test_nothing_of_a_file_is_held_once_it_is_done(box):  # noqa: F811
    put_in(box.at, **{f"{i}_jpg": str(i) for i in range(12)}, note_xyz="x")
    before = len(os.listdir("/proc/self/fd"))
    assert len(M.run_outbox(box.h).cleaned) == 12 and len(os.listdir("/proc/self/fd")) <= before + 1


def test_not_cleaned_isnt_waited_for_twice(box, monkeypatch):  # noqa: F811
    monkeypatch.setattr(M, "STEP_WAIT", .2)
    put_in(box.at, **{f"{i}_xyz": str(i) for i in range(5)})
    release, real, tried = threading.Event(), M._rename, []

    def rename(a, b):
        if b.parent.name == M.NOT_CLEANED:
            tried.append(a.name)
            release.wait(10)
            raise OSError(errno.EIO, "gone")
        real(a, b)
    monkeypatch.setattr(M, "_rename", rename)
    try:
        run = M.run_outbox(box.h)
    finally:
        release.set()
    assert tried == ["0.xyz"] and len(run.stayed) == 5 and all("doesn't answer" in why for _, why in run.not_cleaned[1:])


# ------------------------------------------------------------------ what is saved again meanwhile

@pytest.mark.parametrize("when", ["the open files are read", "Cleaned doesn't answer", "it is moved to Not cleaned"])
def test_a_file_saved_again_is_cleaned_in_the_next_pass(box, dead, monkeypatch, when):  # noqa: F811
    """It stayed in the Outbox as it was, and nothing said so: the run was over, and systemd doesn't start another for what landed while one was on."""
    file, done = ("pic.jpg" if when != "it is moved to Not cleaned" else "note.xyz"), []
    put_in(box.at, **{file.replace(".", "_"): "one"})

    def meanwhile(of, name, first):
        real = getattr(of, name)

        def run(*a):
            if first:
                r = real(*a)
            if not done:
                done.append(1)
                saved_again(box.at / file)
            return r if first else real(*a)
        monkeypatch.setattr(of, name, run)
    if when == "the open files are read":
        meanwhile(transfer, "open_for_writing", True)
    elif when == "Cleaned doesn't answer":
        dead(box.put(M.CLEANED, "mount"), "silent")
        meanwhile(M, "_nothing_cleaned", True)
    else:
        real_put = M._put
        monkeypatch.setattr(M, "_put", lambda host, src, folder, name, was, pace: (
            folder.name == M.NOT_CLEANED and not done and (done.append(1), saved_again(box.at / file)), real_put(host, src, folder, name, was, pace))[1])
    run = settled(box)
    dead(box.at / M.CLEANED, None)
    now = told(box.at)
    assert done and "." not in now
    if when == "the open files are read":
        assert run.cleaned == ["pic.jpg"] and now == {M.CLEANED: {"pic.jpg": "clean:two"}, M.ORIGINALS: {"pic.jpg": "two"}}
    else:
        assert [n for n, _ in run.not_cleaned] == [file] and now == {M.NOT_CLEANED: {file: "two"}}


def test_a_file_that_was_moved_away_is_let_go(box, monkeypatch):  # noqa: F811
    """(The user's to move: its clean copy is there, and no pass waits for it.)"""
    put_in(box.at, pic_jpg="one")
    real = M._ready

    def ready(*a):
        os.rename(box.at / "pic.jpg", box.h.home / "pic.jpg")
        return real(*a)
    monkeypatch.setattr(M, "_ready", ready)
    run = settled(box)
    assert run.cleaned == ["pic.jpg"] and not run.skipped and told(box.at) == {M.CLEANED: {"pic.jpg": "clean:one"}}


def test_a_file_that_may_be_there_still_is_looked_at_again(box, monkeypatch):  # noqa: F811
    """(Its lookup fails: that is no word on whether it was moved away.)"""
    put_in(box.at, pic_jpg="one")
    real = os.lstat
    monkeypatch.setattr(M, "_outbox_clean", lambda host, folder, entry, st, held, pace: ("gone", "", entry, st))

    def lstat(p, **k):
        if str(p) == str(box.at / "pic.jpg"):
            raise OSError(errno.EIO, "Input/output error")
        return real(p, **k)
    monkeypatch.setattr(os, "lstat", lstat)
    assert M.run_outbox(box.h).skipped == ["pic.jpg"]


def test_an_outbox_whose_files_cant_be_looked_at_says_so(box, monkeypatch):  # noqa: F811
    put_in(box.at, pic_jpg="one")
    real = os.stat

    def refused(p, **k):
        if str(p) == str(box.at / "pic.jpg") and not k.get("follow_symlinks", True):
            raise PermissionError(errno.EACCES, "Permission denied")
        return real(p, **k)
    monkeypatch.setattr(os, "stat", refused)
    with pytest.raises(PermissionError):
        M.run_outbox(box.h)


# ------------------------------------------------------------------ "Not cleaned", and two that are one

@pytest.mark.parametrize("how, command", [("shut", "chmod u+rwx ~/'Outbox/Not cleaned'"), ("loop", "unlink ~/'Outbox/Not cleaned'"), ("same", "unlink ~/'Outbox/Not cleaned'"),
                                          ("gone", "sudo umount -l ~/'Outbox/Not cleaned'"), ("theirs", "mv -i ~/'Outbox/Not cleaned' ~/'Outbox/Not cleaned-old'")])
def test_what_is_wrong_with_not_cleaned_is_said_where_the_notification_says(cat, box, dead, monkeypatch, how, command):  # noqa: F811
    """"Set up… for the Outbox, in the app, says what is in the way": it had nothing to say, and the check passed."""
    d = box.at / M.NOT_CLEANED
    if how in ("loop", "same"):
        (box.at / M.CLEANED).mkdir()
        d.symlink_to("." if how == "loop" else M.CLEANED)
    elif how == "gone":
        dead(box.put(M.NOT_CLEANED, "mount"), "silent")
    else:
        d.mkdir()
        if how == "theirs":
            real = M._refused
            monkeypatch.setattr(M, "_refused", lambda st, needs: "theirs" if real(st, needs) else "")
        os.chmod(d, 0o500)
    put_in(box.at, note_xyz="two", pic_jpg="one")
    run = M.run_outbox(box.h)
    assert run.cleaned == ["pic.jpg"] and run.stayed == ["note.xyz"] and names(box.at / M.CLEANED) == ["pic.jpg"]
    outcome = check(cat).detect(make_scan(box.h))
    assert outcome.status is Status.WARN and "Not cleaned can't be used" in outcome.summary and "are cleaned" in outcome.summary
    assert commands(cat, box.h) == [command] and any(s.title == "Put ~/Outbox/Not cleaned right" for s in guide(cat, box.h).steps)
    assert not [b for p in guide(cat, box.h).plans for b in p.blockers]     # (it does without: what can't be cleaned stays where it is)
    dead(d, None)
    if how in ("shut", "theirs"):
        os.chmod(d, 0o700)


def test_what_cant_be_cleaned_never_goes_to_cleaned_that_was_made_since(box):  # noqa: F811
    """"Not cleaned" leads to Cleaned, which the first file of the first run made: the second went there as it was."""
    (box.at / M.NOT_CLEANED).symlink_to(M.CLEANED)
    put_in(box.at, a_jpg="one", note_xyz="two")
    run = M.run_outbox(box.h)
    assert run.cleaned == ["a.jpg"] and run.stayed == ["note.xyz"] and told(box.at)["."] == {"note.xyz": "two"} and names(box.at / M.CLEANED) == ["a.jpg"]


@pytest.mark.parametrize("how, command", [("link", "unlink ~/Outbox/Cleaned"), ("mount", "sudo umount ~/Outbox/Cleaned")])
def test_clean_copies_never_go_to_not_cleaned(cat, box, monkeypatch, how, command):  # noqa: F811
    """The other way round: they were put beside what couldn't be cleaned."""
    c, n = box.at / M.CLEANED, box.at / M.NOT_CLEANED
    n.mkdir()
    (n / "old.xyz").write_text("old")
    if how == "link":
        c.symlink_to(M.NOT_CLEANED)
    else:
        c.mkdir()
        box.table.append((os.path.realpath(c), "ext4"))
        real = os.stat
        monkeypatch.setattr(os, "stat", lambda p, **k: real(n if str(p) == str(c) else p, **k))
    put_in(box.at, pic_jpg="one")
    run = M.run_outbox(box.h)
    assert not run.cleaned and "same folder" in run.not_cleaned[0][1] and names(n) == ["old.xyz"] and told(box.at)["."] == {"pic.jpg": "one"}
    outcome = check(cat).detect(make_scan(box.h))
    assert outcome.status is Status.WARN and "nothing is cleaned" in outcome.summary and commands(cat, box.h) == [command]
    assert "what isn't clean would be among the clean copies" in plan_of(cat, box.h).blockers[0]


@pytest.mark.parametrize("state", ["shut", "gone"])
def test_cleaned_elsewhere_and_not_cleaned_that_cant_be_used(box, tmp_path, dead, monkeypatch, state):  # noqa: F811
    """What is wrong with it stops nothing; and one on a share of its own isn't waited for to find out whether Cleaned leads there (the page, which waits for 2 s in all, said that
    the Outbox doesn't clean)."""
    monkeypatch.setattr(remote, "SHARE_WAIT", 3.0)
    (tmp_path / "nas").mkdir()
    (box.at / M.CLEANED).symlink_to(tmp_path / "nas")
    d = box.at / M.NOT_CLEANED
    if state == "gone":
        dead(box.put(M.NOT_CLEANED, "mount"), "silent")
    else:
        d.mkdir(0o500)
    put_in(box.at, pic_jpg="one")
    at = time.monotonic()
    assert M.outbox_folder_in_the_way(box.at) is None and M.run_outbox(box.h).cleaned == ["pic.jpg"] and time.monotonic() - at < 2.5
    dead(d, None)
    os.chmod(d, 0o700)


def test_it_can_be_set_up_without_not_cleaned(cat, box):  # noqa: F811
    (box.at / M.NOT_CLEANED).symlink_to(".")
    (box.h.home / ".config/systemd/user" / UNIT).unlink()
    plan = plan_of(cat, box.h)
    assert not plan.blockers and apply_plan(plan, box.h, log_for(box.h)).ok


@pytest.mark.parametrize("which, command", [
    ("both links", "unlink ~/Outbox/Originals"), ("Originals is a link", "unlink ~/Outbox/Originals"), ("Cleaned is a link", "unlink ~/Outbox/Cleaned"),
    ("Originals is mounted", "sudo umount ~/Outbox/Originals"), ("Cleaned is mounted", "sudo umount ~/Outbox/Cleaned")])
def test_originals_never_go_among_the_clean_copies(cat, box, tmp_path, monkeypatch, which, command):  # noqa: F811
    """Two links to one folder of a NAS: "pic.jpg" was the clean copy there, and "pic (2).jpg" the original."""
    c, o = box.at / M.CLEANED, box.at / M.ORIGINALS
    if which == "both links":
        (tmp_path / "nas").mkdir()
        c.symlink_to(tmp_path / "nas")
        o.symlink_to(tmp_path / "nas")
    elif which == "Originals is a link":
        c.mkdir()
        o.symlink_to(M.CLEANED)
    elif which == "Cleaned is a link":
        o.mkdir()
        c.symlink_to(M.ORIGINALS)
    else:                                               # (a bind mount: one folder in two places)
        c.mkdir()
        o.mkdir()
        box.table.append((os.path.realpath(o if which == "Originals is mounted" else c), "ext4"))
        real = os.stat
        monkeypatch.setattr(os, "stat", lambda p, **k: real(c if str(p) == str(o) else p, **k))
    put_in(box.at, pic_jpg="one")
    run = M.run_outbox(box.h)
    assert not run.cleaned and "same folder" in run.not_cleaned[0][1] and told(box.at) == {M.NOT_CLEANED: {"pic.jpg": "one"}}
    assert check(cat).detect(make_scan(box.h)).status is Status.WARN and commands(cat, box.h) == [command]
    assert "among the clean copies" in plan_of(cat, box.h).blockers[0]


def test_a_folder_that_can_only_be_read_by_what_its_filesystem_says(box, monkeypatch):  # noqa: F811
    """(`access` can say that it can be written to: as root, or on a share that maps accounts.)"""
    (box.at / M.CLEANED).mkdir()
    real = os.statvfs

    def statvfs(p):
        v = real(p)
        return os.statvfs_result((*v[:8], v.f_flag | os.ST_RDONLY, v.f_namemax)) if str(p) == str(box.at / M.CLEANED) else v
    monkeypatch.setattr(os, "statvfs", statvfs)
    assert M.outbox_folder_in_the_way(box.at).why == "readonly"


# ------------------------------------------------------------------ the worker's own process

def python(code: str, home: Path, timeout: float = 20) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-W", "error::DeprecationWarning:__main__", "-c", code], capture_output=True, text=True, timeout=timeout,
                          env={"PATH": os.environ["PATH"], "HOME": str(home), "PYTHONPATH": str(SRC), "LC_ALL": "C.UTF-8"})


@pytest.mark.parametrize("work, code", [("lambda: 0", 0), ("lambda: 3", 3), ("lambda: 1 / 0", 1), ("lambda: os.kill(os.getpid(), 9)", 1), ("lambda: sys.exit(4)", 1)])
def test_the_worker_says_how_it_went(tmp_path, work, code):
    r = python(f"import os, sys\nfrom daprivacyscanner.app import apart\nsys.exit(apart({work}))", tmp_path)
    assert r.returncode == code and ("ZeroDivisionError" in r.stderr) == ("1 / 0" in work)


def test_a_worker_that_cant_end_is_left_behind(tmp_path):
    """A thread of its that waits in the kernel for a share keeps its process there, killed or not, and systemd started the unit no more until the share was back."""
    at = time.monotonic()
    r = python("import os, sys, time\nfrom daprivacyscanner import app\nreal = os._exit\n"
               "os._exit = lambda code: (os.closerange(0, 3), time.sleep(6), real(code))\n"
               "sys.exit(app.apart(lambda: print('did it') or 0))", tmp_path)
    assert r.returncode == 0 and r.stdout == "did it\n" and time.monotonic() - at < 5


def test_the_unit_starts_it_so(tmp_path):
    """And before any thread is started, which a process of its own wouldn't have."""
    (tmp_path / "Outbox").mkdir()
    r = python("import os, sys, threading\nfrom daprivacyscanner import app\n"
               "real = app.apart\napp.apart = lambda work: print(threading.active_count(), work.__name__, flush=True) or real(work)\napp.main(['--outbox'])", tmp_path)
    assert (r.returncode, r.stdout, r.stderr) == (0, "1 outbox_cli\n", "")


@pytest.mark.parametrize("args, own", [("--notify --quiet --scheduled", True), ("--notify --quiet", True), ("--notify", False), ("--quiet", False), ("", False)])
def test_a_scheduled_scan_is_started_so(tmp_path, args, own):
    """What a scan let go of on a share that has gone kept its process there: no scan was made any more. (The units of the first versions have no --scheduled.) Not one from a
    terminal, where who started it ends it."""
    r = python("import os, sys, threading\nfrom daprivacyscanner import app\nme = os.getpid()\n"
               "app.scan_cli = lambda cat, *a: print(os.getpid() != me, threading.active_count(), *a) or 3\n"
               f"app.main(['--scan', *{args.split()!r}])", tmp_path)
    assert (r.returncode, r.stderr) == (3, "") and r.stdout == f"{own} 1 False {'--notify' in args} False {'--quiet' in args} False {'--scheduled' in args}\n"


# ------------------------------------------------------------------ the folder that a fix made

@pytest.mark.parametrize("e", [errno.ENOTCONN, errno.EIO, errno.EHOSTDOWN, errno.ESTALE])
def test_revert_where_what_is_mounted_there_says_that_it_is_gone(tmp_path, dead, monkeypatch, e):  # noqa: F811
    """"Transport endpoint is not connected" (sshfs, whose process has ended): Revert failed, each time."""
    h, d, entry = made(tmp_path)
    monkeypatch.setattr(remote, "mounts", lambda mountinfo=None: [("/", "ext4"), (str(d), "fuse.sshfs")])
    dead(d, e)
    [r] = revert_entry(entry, h, log_for(h))
    assert r.ok and "was left" in r.message and "doesn't answer" in r.message
    dead(d, None)
    assert d.is_dir()


def test_a_folder_that_doesnt_answer_as_it_is_removed(tmp_path, monkeypatch):
    (tmp_path / "a/b").mkdir(parents=True)
    release = threading.Event()
    monkeypatch.setattr(remote, "SHARE_WAIT", .2)
    monkeypatch.setattr(os, "rmdir", lambda p, **k: release.wait(10))
    try:
        notes = remove_made_dirs([str(tmp_path / "a"), str(tmp_path / "a/b")])
    finally:
        release.set()
    assert len(notes) == 1 and "a/b was left" in notes[0] and "doesn't answer" in notes[0]


def test_a_socket_that_is_open_isnt_a_file(tmp_path, opened, monkeypatch):  # noqa: F811
    """(Each program has many: they aren't looked at.)"""
    mine = tmp_path / "pic.jpg"
    mine.write_text("x")
    opened(7, 3, "socket:[1234]", os.O_RDWR, 9)
    opened(7, 4, mine, os.O_WRONLY, None)
    asked, real = [], os.stat
    monkeypatch.setattr(os, "stat", lambda p, **k: asked.append(str(p)) or real(p, **k))
    assert transfer.open_for_writing(opened.host, wanted_of(mine)) == wanted_of(mine) and not any(p.endswith("/fd/3") for p in asked)

