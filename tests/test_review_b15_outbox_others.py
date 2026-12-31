"""The Outbox's worker never deletes, replaces or hides what another program put in one of its folders, whenever it did (the review of 7da1677: a clean copy, or an original's copy,
was taken back by its name when something failed later, and by then that name could be another file's)."""
from __future__ import annotations

import errno
import os
import threading
from pathlib import Path

import pytest
from daprivacyscanner import report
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
        M.run_outbox_settled(box.h, sleep=lambda s: None)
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
    assert nth > 20 and (did or (how == "writes to it" and folder and fails in ("full", "refused", "no answer")))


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


# ------------------------------------------------------------------ a clean copy that couldn't be put in its place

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
    monkeypatch.setattr(M, "_shown", lambda *a: (_ for _ in ()).throw(OSError(errno.EIO, "Input/output error")))
    put_in(box.at, pic_jpg="one")
    run = M.run_outbox(box.h)
    assert run.not_cleaned == [("pic.jpg", "Its clean copy couldn't be put in Cleaned (Input/output error). The original should be in Originals.")] and run.put_away == ["pic.jpg"]


# ------------------------------------------------------------------ on real disks

DISKS = """
import json, os, subprocess, sys, threading, time
from pathlib import Path
from daprivacyscanner.host import Host, SystemRunner
from daprivacyscanner import report
from daprivacyscanner.tools import metadata as M
from daprivacyscanner.tools import transfer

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
            n += M._being_written(f)
    finally:
        stop.set()
        t.join()
    assert not M._being_written(f)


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
