"""The Outbox where a share or a drive that is gone is in it: nobody waits for one without end, and nothing that is said to put it right can cost a file (the review of
844b762). What each thing in the Outbox is, its own list says; what is mounted on one, or at the end of a link, is asked only where it can be let go of."""
from __future__ import annotations

import errno
import os
import threading
import time
from types import SimpleNamespace

import pytest
from conftest import make_scan
from daprivacyscanner import remote
from daprivacyscanner.fix import apply_plan
from daprivacyscanner.model import Status
from daprivacyscanner.tools import metadata as M
from daprivacyscanner.tools import transfer
from test_metadata_tools import fake_mat2
from test_review_b15_shown import log_for
from test_review_b15_unit_states import check, guide, plan_of
from test_review_b15_verified import UNIT, outbox

ASKED = ("stat", "lstat", "statvfs", "access", "listdir", "scandir", "mkdir")


@pytest.fixture
def dead(monkeypatch):
    """dead(path, how): what is there, and below it, never answers ("silent"), or says so itself (an errno). A link is there still: it is what it leads to that is gone.
    Asked by the thread that the test runs on, which can't let go of it, the test fails."""
    release, where, caller = threading.Event(), {}, threading.current_thread()

    def asked(name):
        real = getattr(os, name)

        def ask(p, *a, **k):
            at = os.fspath(p) if isinstance(p, (str, os.PathLike)) else ""
            for d, (how, link) in where.items():
                if at == d and not (link and (name in ("lstat", "mkdir") or not k.get("follow_symlinks", True))) or at.startswith(d + "/"):
                    assert threading.current_thread() is not caller, f"os.{name} of what is gone, where nothing can let go of it"
                    if how == "silent":
                        release.wait(30)
                    raise OSError(errno.EIO if how == "silent" else how, "gone")
            return real(p, *a, **k)
        return ask
    for name in ASKED:
        monkeypatch.setattr(os, name, asked(name))
    monkeypatch.setattr(remote, "SHARE_WAIT", 0.2)

    def go(path, how):
        path = str(path)
        where.pop(path, None)
        if how is not None:
            where[path] = how, os.path.islink(path)
    yield go
    where.clear()
    release.set()


@pytest.fixture
def box(tmp_path, cat, monkeypatch):
    h, _ = outbox(tmp_path, cat, monkeypatch, "enabled", "active")
    h.runner.handlers["mat2"] = fake_mat2()
    wants = h.home / ".config/systemd/user/default.target.wants"
    wants.mkdir(parents=True, exist_ok=True)
    if not os.path.lexists(wants / UNIT):
        (wants / UNIT).symlink_to(f"../{UNIT}")
    monkeypatch.setattr(transfer, "_WATCHES", {})
    monkeypatch.setattr(transfer, "_GONE", {})
    table = [("/", "ext4")]
    monkeypatch.setattr(remote, "mounts", lambda mountinfo=None: list(table))

    def put(name: str, how: str):
        """One of the Outbox's own folders, a share mounted on it or a link to one."""
        d = h.home / "Outbox" / name
        if how == "link":
            d.symlink_to(tmp_path / "nas")
        else:
            d.mkdir(exist_ok=True)
            table.append((os.path.realpath(d), "nfs4"))
        return d
    return SimpleNamespace(h=h, at=h.home / "Outbox", put=put, table=table)


def page(box) -> str:
    """(It gives a share two seconds.)"""
    return transfer.permanent_outbox(box.h, wait=.4)


def commands(cat, h) -> list[str]:
    return [c for s in guide(cat, h).steps for c in s.commands]


@pytest.mark.parametrize("how", ["silent", errno.EIO, errno.ESTALE])
@pytest.mark.parametrize("first, second", [("mount", None), (None, "mount"), ("mount", "mount"), ("link", None), (None, "link"), ("link", "link"), ("link", "mount"), ("mount", "link")])
def test_nobody_waits_for_a_share_that_is_gone(cat, box, dead, first, second, how):
    """The worker looked at the second one itself, once the first was known not to answer."""
    ats = [(box.put(name, kind), kind) for name, kind in ((M.CLEANED, first), (M.ORIGINALS, second)) if kind]
    (box.at / "pic.jpg").write_text("x")
    assert page(box) in ("on", "stopped")
    transfer._GONE.clear()
    for d, _ in ats:
        dead(d, how)
    at = time.monotonic()
    assert page(box) == "stopped"
    r = check(cat).detect(make_scan(box.h))
    assert r.status is Status.WARN and "nothing is cleaned" in r.summary
    d, kind = ats[0]
    assert commands(cat, box.h) == [f"unlink ~/Outbox/{d.name}" if kind == "link" else f"sudo umount -l ~/Outbox/{d.name}"]
    plan = plan_of(cat, box.h)
    assert any("doesn't answer" in b for b in plan.blockers) and not apply_plan(plan, box.h, log_for(box.h)).ok
    run = M.run_outbox(box.h, settle=0)
    assert [n for n, _ in run.not_cleaned] == ["pic.jpg"] and "doesn't answer" in run.not_cleaned[0][1] and (box.at / M.NOT_CLEANED / "pic.jpg").read_text() == "x"
    assert time.monotonic() - at < 10


@pytest.mark.parametrize("how", ["silent", errno.EIO])
@pytest.mark.parametrize("name", [M.CLEANED, M.ORIGINALS])
def test_a_file_called_as_one_of_its_folders_is_no_link_to_take_away(cat, box, dead, name, how):
    """It is a picture that waits, the only one there may be: it was said to be a link to a share that is gone, with the command that deletes it."""
    (box.at / name).write_text("the original")
    dead(box.at / name, how)                            # (whatever its disk says of the room on it)
    assert M.outbox_not_ready(box.at) == "" and check(cat).detect(make_scan(box.h)).status is Status.PASS
    assert commands(cat, box.h) == [] and not any(p.blockers for p in guide(cat, box.h).plans)
    dead(box.at / name, None)
    run = M.run_outbox(box.h, settle=0)
    assert [n for n, _ in run.not_cleaned] == [name] and (box.at / M.NOT_CLEANED / name).read_text() == "the original"


@pytest.mark.parametrize("name", [M.CLEANED, M.ORIGINALS])
def test_no_command_where_it_isnt_known_what_is_there(cat, box, monkeypatch, name):
    """A filesystem whose lists don't say what each name is has to be asked for it, and it doesn't answer."""
    (box.at / name).write_text("the original")
    real = os.scandir

    class Entry:
        def __init__(self, e):
            self.name = e.name

        def is_symlink(self):
            raise OSError(errno.EIO, "gone")

        def is_file(self, follow_symlinks=True):
            raise OSError(errno.EIO, "gone")
        is_dir = is_file

    class Entries:
        def __init__(self, path):
            with real(path) as entries:
                self.all = [Entry(e) for e in entries]

        def __enter__(self):
            return iter(self.all)

        def __exit__(self, *a):
            pass
    monkeypatch.setattr(os, "scandir", lambda p=".": Entries(p) if str(p) == str(box.at) else real(p))
    found = M.outbox_folder_in_the_way(box.at)
    assert found == (box.at / name, "gone", "")
    plan = plan_of(cat, box.h)
    assert commands(cat, box.h) == [] and any(f"~/Outbox/{name} can't be looked at" in b for b in plan.blockers) and not apply_plan(plan, box.h, log_for(box.h)).ok
    assert not M.run_outbox(box.h, settle=0).cleaned and (box.at / name).read_text() == "the original"


@pytest.mark.parametrize("name", [M.CLEANED, M.ORIGINALS])
def test_a_folder_that_doesnt_answer_and_isnt_mounted_there(cat, box, dead, name):
    """The disk itself has a fault, say: nothing to unmount, and no link to take away."""
    (box.at / name).mkdir()
    dead(box.at / name, errno.EIO)
    [blocker] = plan_of(cat, box.h).blockers
    assert commands(cat, box.h) == [] and f"~/Outbox/{name} can't be looked at" in blocker


@pytest.mark.parametrize("how, command", [("silent", "sudo umount -l ~/Outbox"), (errno.EIO, "sudo umount -l ~/Outbox"), (errno.EACCES, "sudo umount ~/Outbox")])
@pytest.mark.parametrize("aliased", [False, True])
def test_a_share_mounted_on_the_outbox_itself(cat, box, dead, tmp_path, how, command, aliased):
    """(EACCES: what another account's FUSE mount says to everyone else.)"""
    if aliased:
        (tmp_path / "alias").symlink_to(box.h.home, target_is_directory=True)
        box.h.home = tmp_path / "alias"
        box.h.environ = {**box.h.environ, "HOME": str(box.h.home)}
    at = box.h.home / "Outbox"
    really = os.path.realpath(at)
    box.table.append((really, "fuse.sshfs"))
    dead(at, how)
    dead(really, how)
    was = "gone" if how != errno.EACCES else "theirs"
    assert M.outbox_not_ready(at) == was and page(box) == "stopped"
    r = check(cat).detect(make_scan(box.h))
    assert r.status is Status.WARN and "nothing is cleaned" in r.summary and ("doesn't answer" in r.summary) == (was == "gone")
    assert commands(cat, box.h) == [command]
    if was == "gone":
        with pytest.raises(remote.NoAnswer):            # (said by the unit: it isn't the same as nothing to clean)
            M.run_outbox(box.h, settle=0)


@pytest.mark.parametrize("name", [M.CLEANED, M.ORIGINALS])
@pytest.mark.parametrize("above", ["home", "a folder above it"])
def test_a_mount_is_found_where_home_is_a_link(cat, box, dead, tmp_path, name, above):
    """The table has it by where it really is. It was taken for a link, and unlink can't remove what is mounted."""
    d = box.put(name, "mount")
    top = box.h.home if above == "home" else box.h.home.parent
    (tmp_path / "alias").symlink_to(top, target_is_directory=True)
    home = tmp_path / "alias" / box.h.home.relative_to(top)
    box.h.home, box.h.environ = home, {**box.h.environ, "HOME": str(home)}
    for p in (d, home / "Outbox" / name):
        dead(p, errno.ESTALE)
    assert commands(cat, box.h) == [f"sudo umount -l ~/Outbox/{name}"]


@pytest.mark.parametrize("how", ["silent", errno.EIO])
@pytest.mark.parametrize("kind", ["mount", "link"])
def test_where_not_even_the_folder_for_what_cant_be_cleaned_answers(cat, box, dead, kind, how):
    """The file stays where it is, and that is said; it is asked once, however many files there are."""
    box.h.runner.handlers["mat2"] = lambda *a, **k: SimpleNamespace(ok=False, returncode=1, stdout="", stderr="no", timed_out=False)
    for i in range(12):
        (box.at / f"{i}.xyz").write_text("x")
    dead(box.put(M.NOT_CLEANED, kind), how)
    at = time.monotonic()
    run = M.run_outbox(box.h, settle=0)
    assert len(run.not_cleaned) == 12 and all("still in the Outbox" in why for _, why in run.not_cleaned) and time.monotonic() - at < 4
    assert sum(1 for p in box.at.iterdir() if p.suffix == ".xyz") == 12


def test_any_other_folder_in_the_outbox_isnt_asked(box, dead):
    (box.at / "Trips").mkdir()
    dead(box.at / "Trips", "silent")
    (box.at / "pic.jpg").write_text("x")
    assert M.run_outbox(box.h, settle=0).cleaned == ["pic.jpg"]


def stopped(box, dead, monkeypatch, second=None):
    """An Outbox that the page knows a share that is gone to be in the way of."""
    assert page(box) == "on"
    link = box.put(M.CLEANED, "link")
    if second:
        dead(box.put(M.ORIGINALS, second), "silent")
    dead(link, "silent")
    monkeypatch.setattr(remote, "SHARE_WAIT", 10.0)     # (what ships: the page gives up sooner)
    assert page(box) == "stopped" and transfer._GONE[box.at][1] == (os.readlink(link), "")
    return link


@pytest.mark.parametrize("second", [None, "mount"])
def test_the_page_looks_only_at_what_the_links_say(box, dead, monkeypatch, second):
    """It looked at the second folder, which can be one that nothing answers for, to see whether the first one's link had changed."""
    link = stopped(box, dead, monkeypatch, second)
    monkeypatch.setattr(M, "outbox_not_ready", lambda *a: pytest.fail("asked again"))
    at = time.monotonic()
    assert page(box) == "stopped" and time.monotonic() - at < .25
    assert os.path.islink(link)


def test_a_link_that_goes_as_the_page_reads_it(box, dead, monkeypatch):
    """Its error reached the page."""
    link, real = stopped(box, dead, monkeypatch), os.readlink

    def readlink(p, *a, **k):
        if str(p) == str(link):
            link.unlink(missing_ok=True)
            dead(link, None)
        return real(p, *a, **k)
    monkeypatch.setattr(os, "readlink", readlink)
    assert page(box) == "on"


@pytest.mark.parametrize("e", [PermissionError(errno.EACCES, "no"), FileNotFoundError(errno.ENOENT, "no"), OSError(errno.EIO, "no")])
def test_whatever_the_filesystem_says_the_page_has_its_answer(box, monkeypatch, e):
    def fails(*a, **k):
        raise e
    monkeypatch.setattr(M, "outbox_not_ready", fails)
    assert page(box) == "stopped"


def test_the_outbox_itself_goes_while_a_share_in_it_is_waited_for(box, dead, monkeypatch):
    """Asked for its links once more, and then no more until the minute is up."""
    stopped(box, dead, monkeypatch)
    dead(box.at, "silent")
    assert page(box) == "stopped" and transfer._GONE[box.at][1] == ()
    at = time.monotonic()
    assert page(box) == "stopped" and time.monotonic() - at < .5
