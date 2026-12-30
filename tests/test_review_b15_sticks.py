"""What the readers of the fixes for the review of 43020bf found in deleting from drives (2026-12-30): a FAT or exFAT drive numbers
its files anew whenever the kernel has let go of them, so a stick nobody had touched "had changed"; a file deeper than a path can
say made cleaning refuse for good; and "Clean this, then look again" got no further on a drive with a great many files."""

from __future__ import annotations

import os
import random
import shutil
import stat
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from conftest import make_host, skip_if_root
from daprivacyscanner import trees, update
from daprivacyscanner.fix import DeleteFiles, FixContext
from daprivacyscanner.server import create_app
from daprivacyscanner.tools import handover, metadata
from test_handover import H, STICK, host  # noqa: F401


@pytest.fixture(autouse=True)
def no_sync(monkeypatch):
    monkeypatch.setattr(handover.os, "sync", lambda: None)
    trees._numbered_anew.cache_clear()


def filesystem(monkeypatch, tmp_path, fstype: str) -> None:
    """The kernel says that everything under tmp_path is on `fstype`."""
    dev = os.stat(tmp_path).st_dev
    table = tmp_path / "mountinfo"
    table.write_text("22 1 0:5 / /proc rw,relatime shared:1 - proc proc rw\n36 22 8:999 / /x rw - vfat /dev/x rw\n"
                     f"40 22 {os.major(dev)}:{os.minor(dev)} / /media/alice/STICK rw,nosuid shared:7 master:1 - {fstype} /dev/sdb1 rw\n")
    monkeypatch.setattr(trees, "MOUNTINFO", str(table))


def renumber(folder: Path) -> None:
    """Every file and folder below with another number, as FAT gives them: the same contents, size and times."""
    was = {p: p.lstat() for p in folder.rglob("*")}
    for here, dirs, files in os.walk(folder, topdown=False):
        for n in files:
            p, new = Path(here, n), Path(here, ".new")
            if p.is_symlink():
                continue
            shutil.copy2(p, new)
            st = p.lstat()
            os.utime(new, ns=(st.st_atime_ns, st.st_mtime_ns))
            os.link(p, p.with_name(".kept"))                    # its number isn't given to the next file
            os.replace(new, p)
            assert p.lstat().st_ino != st.st_ino
            os.unlink(p.with_name(".kept"))
        for n in dirs:
            p, new = Path(here, n), Path(here, ".newd")
            if p.is_symlink():
                continue
            st = was[p]
            new.mkdir(stat.S_IMODE(st.st_mode))
            for e in os.listdir(p):
                os.rename(p / e, new / e)
            os.rename(p, tmp := Path(here, ".oldd"))
            os.rename(new, p)
            os.rmdir(tmp)
            os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
            assert p.lstat().st_ino != st.st_ino


def left(top: Path) -> set[str]:
    return {str(p.relative_to(top)) for p in top.rglob("*") if not p.is_dir()}


@pytest.mark.parametrize("fstype,same", [("vfat", True), ("exfat", True), ("fuse.exfat", True), ("fuseblk", True), ("cifs", True),
                                         ("ext4", False), ("ntfs3", False), ("btrfs", False)])
def test_a_drive_that_numbers_its_files_anew_hasnt_changed(host, tmp_path, monkeypatch, fstype, same):  # noqa: F811
    top = host.root / STICK.lstrip("/")
    filesystem(monkeypatch, tmp_path, fstype)
    p = handover.plan(host, STICK)
    renumber(top)
    if same:
        assert handover.clean(host, p).deleted == p.to_dict()["files"] and handover.plan(host, STICK).groups == []
    else:                                                       # there another number is another file
        with pytest.raises(handover.Refused, match="changed"):
            handover.clean(host, p)


@pytest.mark.parametrize("how", ["written", "another"])
def test_on_such_a_drive_what_was_written_since_still_counts(host, tmp_path, monkeypatch, how):  # noqa: F811
    top = host.root / STICK.lstrip("/")
    filesystem(monkeypatch, tmp_path, "vfat")
    p = handover.plan(host, STICK)
    f = top / "Photos/.DS_Store"
    if how == "written":
        os.utime(f, ns=(0, f.stat().st_mtime_ns + 2_000_000_000))      # FAT's times are to two seconds
    else:
        f.unlink()
        f.write_text("the user's own, longer")
    before = left(top)
    with pytest.raises(handover.Refused, match="changed or replaced"):
        handover.clean(host, p)
    assert left(top) == before


def test_what_the_kernel_doesnt_say_is_taken_for_one_that_keeps_its_numbers(tmp_path, monkeypatch):
    st = os.stat(tmp_path)
    for table in ("", "nonsense\n\n1 2\n", "1 2 9999:1 / / rw - vfat x rw\n", None):
        t = tmp_path / f"t{table and len(table)}"
        if table is not None:
            t.write_text(table)
        monkeypatch.setattr(trees, "MOUNTINFO", str(t))
        assert trees.number(st) == st.st_ino


def test_the_table_is_read_once_for_thousands_of_files(tmp_path, monkeypatch):
    filesystem(monkeypatch, tmp_path, "vfat")
    reads = []
    real = Path.read_text
    monkeypatch.setattr(Path, "read_text", lambda self, *a, **k: reads.append(self) or real(self, *a, **k))
    st = os.stat(tmp_path)
    assert {trees.number(st) for _ in range(5000)} == {0} and len(reads) <= 3


def test_a_trashed_folder_on_such_a_drive_is_the_one_that_was_listed(tmp_path, monkeypatch):
    h = make_host(tmp_path)
    root = h.home / "files"
    (root / "album/deep").mkdir(parents=True)
    (root / "album/deep/a.jpg").write_text("a")
    filesystem(monkeypatch, tmp_path, "exfat")
    a = DeleteFiles(root, [root / "album"], "trash", "~/files", whole=True)
    renumber(root)
    assert a.outdated(h) == "" and a.apply(FixContext(h, tmp_path / "b"))["deleted"] == 1 and not (root / "album").exists()


def test_photos_on_a_card_are_still_the_ones_chosen(tmp_path, monkeypatch):
    card = tmp_path / "card"
    card.mkdir()
    (card / "a.jpg").write_bytes(b"jpeg")
    (tmp_path / "work").mkdir()
    (tmp_path / "work2").mkdir()
    filesystem(monkeypatch, tmp_path, "exfat")
    sel = metadata.collect([card])
    renumber(card)
    assert metadata._working_copy(sel.files[0], tmp_path / "work").read_bytes() == b"jpeg"
    filesystem(monkeypatch, tmp_path, "ext4")
    trees._numbered_anew.cache_clear()
    sel = metadata.collect([card])
    renumber(card)
    with pytest.raises(metadata.Replaced):
        metadata._working_copy(sel.files[0], tmp_path / "work2")


def test_the_app_updated_on_such_a_drive_is_still_the_one_put_there(tmp_path, monkeypatch):
    (tmp_path / "d").mkdir()
    app = tmp_path / "d/DAPrivacyKit.AppImage"
    app.write_bytes(b"app")
    filesystem(monkeypatch, tmp_path, "exfat")
    was = update._identity(os.stat(app))
    renumber(tmp_path / "d")
    assert update._identity(os.stat(app)) == was and len(was) == 4
    filesystem(monkeypatch, tmp_path, "ext4")
    trees._numbered_anew.cache_clear()
    st = os.stat(app)
    assert update._identity(st) == (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)       # as the records before it have it


# ------------------------------------------------------------------ deeper than a path can say

@pytest.fixture
def deep(host):  # noqa: F811
    """A file in the drive's trash whose path is longer than the kernel takes at once."""
    trash = host.root / STICK.lstrip("/") / ".Trash-1000/files"
    first = fd = os.open(trash, os.O_RDONLY)
    for _ in range(18):
        os.mkdir("d" * 240, dir_fd=fd)
        below = os.open("d" * 240, os.O_RDONLY, dir_fd=fd)
        if fd != first:
            os.close(fd)
        fd = below
    os.close(os.open("deep.txt", os.O_CREAT | os.O_WRONLY, dir_fd=fd))
    yield trash, fd
    os.close(fd)
    if trash.exists():
        trees.delete_at(first, "d" * 240, os.fstat(first).st_dev)
    os.close(first)


def test_a_file_deeper_than_a_path_can_say_is_cleaned(host, deep):  # noqa: F811
    trash, _fd = deep
    p = handover.plan(host, STICK)
    assert any(len(os.fsencode(f)) > 4096 for g in p.groups for f in g.files)
    done = handover.clean(host, p)
    assert done.deleted == p.to_dict()["files"] and done.skipped == 0 and not trash.exists()


def test_and_refused_when_it_changed_since(host, deep):  # noqa: F811
    _trash, fd = deep
    p = handover.plan(host, STICK)
    os.utime("deep.txt", ns=(0, 5), dir_fd=fd)
    with pytest.raises(handover.Refused, match="1 of the"):
        handover.clean(host, p)


def test_lstat_of_any_length(deep, tmp_path, monkeypatch):
    trash, fd = deep
    path = Path(trash, *["d" * 240] * 18, "deep.txt")
    want = os.stat("deep.txt", dir_fd=fd)
    assert os.path.samestat(trees.lstat(path), want) and os.path.samestat(trees.lstat(str(path)), want)
    monkeypatch.chdir(trash)
    assert os.path.samestat(trees.lstat(os.path.relpath(path, trash)), want)
    for wrong, error in ((path.with_name("other"), FileNotFoundError), (path / "x", NotADirectoryError), (tmp_path / ("n" * 300), OSError)):
        with pytest.raises(error):
            trees.lstat(wrong)
    (tmp_path / "link").symlink_to("nowhere")
    assert stat.S_ISLNK(trees.lstat(tmp_path / "link").st_mode)
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(5):
        trees.lstat(path)
    assert len(os.listdir("/proc/self/fd")) == before


def test_what_took_a_files_place_while_the_drive_was_looked_through_stays(host, monkeypatch):  # noqa: F811
    """Seen to be macOS's early in the look, replaced before the look ended: the list was of the first."""
    item = host.root / STICK.lstrip("/") / "Photos/._img.jpg"
    item.write_bytes(handover.APPLEDOUBLE_MAGIC + b"x")
    real = handover._appledouble

    def and_then(n, fd):
        r = real(n, fd)
        if n == "._img.jpg":
            item.unlink()
            item.write_text("the user's own")
        return r
    monkeypatch.setattr(handover, "_appledouble", and_then)
    p = handover.plan(host, STICK)
    monkeypatch.setattr(handover, "_appledouble", real)
    with pytest.raises(handover.Refused, match="changed or replaced"):
        handover.clean(host, p)
    assert item.read_text() == "the user's own"


# ------------------------------------------------------------------ more on it than one look takes

def fill(top: Path, tree: dict[str, str]) -> None:
    shutil.rmtree(top)
    top.mkdir()
    for f, text in tree.items():
        (top / f).parent.mkdir(parents=True, exist_ok=True)
        (top / f).write_text(text)


def names(p) -> list[str]:
    return sorted(str(f.relative_to(p.top)) for g in p.groups for f in g.files)


def test_a_look_goes_on_where_the_last_one_ended(host, monkeypatch):  # noqa: F811
    top = host.root / STICK.lstrip("/")
    fill(top, {f"Backup/{i:03}/file": "x" for i in range(30)} | {"Work/.DS_Store": "ds"})
    monkeypatch.setattr(handover, "WALK_LIMIT", 40)
    p = handover.plan(host, STICK)
    assert p.truncated and p.begun == "" and names(p) == []
    p = handover.plan(host, STICK, p.rest)
    assert not p.truncated and names(p) == ["Work/.DS_Store"] and p.begun.startswith("Backup/")
    assert p.to_dict()["begun"] == p.begun and p.to_dict()["truncated"] is False
    handover.clean(host, p)
    assert not (top / "Work/.DS_Store").exists()


BASES = ["a", "b", "Work", ".thumbnails", ".sh_thumbnails", ".Trash-1000", ".Trash", "1000", "77", "z z", "System Volume Information"]
FILES = [".DS_Store", "Thumbs.db", "photo.jpg", ".directory", "text", ".~lock.a.odt#", ".apdisk", "0", "zz"]


@pytest.mark.parametrize("seed", range(60))
@pytest.mark.parametrize("cleaning", [True, False])
def test_every_part_of_a_drive_is_come_to(host, monkeypatch, seed, cleaning):  # noqa: F811
    """Look after look, however few entries one takes: everything one whole look finds is listed once, whether each list is
    deleted before the next look or not."""
    r = random.Random(seed)
    top = host.root / STICK.lstrip("/")
    fill(top, tree(r))
    everything = handover.plan(host, STICK)
    limit = r.randint(1, 12)
    monkeypatch.setattr(handover, "WALK_LIMIT", limit)
    seen, on = [], None
    for _ in range(400):
        p = handover.plan(host, STICK, on)
        assert len(names(p)) <= limit + 2                       # the entry gone on with, and the folder it is in, are not counted
        seen += names(p)
        if cleaning:
            handover.clean(host, p)
        if p.rest is None:
            break
        on = p.rest
    else:
        raise AssertionError("it never came to the end")
    monkeypatch.setattr(handover, "WALK_LIMIT", 10_000)
    assert sorted(seen) == names(everything)
    assert names(handover.plan(host, STICK)) == ([] if cleaning else names(everything))


def tree(r: random.Random) -> dict[str, str]:
    """Files at random places; no name is both a file and a folder."""
    out: dict[str, str] = {}
    for _ in range(r.randint(1, 40)):
        out["/".join([*r.choices(BASES, k=r.randint(0, 4)), r.choice(FILES)])] = "x"
    return out


@pytest.mark.parametrize("cleaning", [True, False])
def test_a_folder_seen_in_part_is_said_to_be_and_gone_on_with(host, monkeypatch, cleaning):  # noqa: F811
    top = host.root / STICK.lstrip("/")
    trash = [f".Trash-1000/files/{i:03}" for i in range(30)]
    fill(top, dict.fromkeys(trash, "x") | {"Work/.DS_Store": "ds"})
    monkeypatch.setattr(handover, "WALK_LIMIT", 20)
    first = handover.plan(host, STICK)
    d = first.to_dict()["groups"][0]
    assert d["part"] == ".Trash-1000" and d["folders"] == [".Trash-1000"] and names(first) == trash[:len(names(first))]
    if cleaning:
        handover.clean(host, first)
        assert (top / ".Trash-1000").is_dir()
    second = handover.plan(host, STICK, first.rest)
    assert names(second) == [*trash[len(names(first)):], "Work/.DS_Store"] and second.to_dict()["groups"][0]["part"] == ""
    handover.clean(host, second)
    assert (top / ".Trash-1000").exists() is not cleaning


def test_the_page_goes_on_with_the_rest_by_the_list_it_has(host, cat, monkeypatch):  # noqa: F811
    top = host.root / STICK.lstrip("/")
    fill(top, {f"Backup/{i:03}/file": "x" for i in range(30)} | {"Backup/.DS_Store": "ds", "Work/.DS_Store": "ds"})
    monkeypatch.setattr(handover, "WALK_LIMIT", 40)
    with TestClient(create_app("t0ken", cat, make_host=lambda: host)) as c:
        def ask(**body):
            return c.post("/api/tools/handover/plan", headers=H, json={"mount": STICK} | body)
        one = ask().json()
        assert one["truncated"] and one["files"] == 1 and one["begun"] == ""
        assert c.post("/api/tools/handover/clean", headers=H, json={"plan_id": one["plan_id"], "confirm": True}).json()["deleted"] == 1
        two = ask(after=one["plan_id"]).json()                  # the list is used up; where it ended isn't
        assert not two["truncated"] and two["files"] == 1 and two["begun"].startswith("Backup/")
        for after in (two["plan_id"], "nonsense", 7, [], {}):   # one that came to the end, and none at all
            r = ask(after=after)
            assert r.status_code == 400 and "look at the drive again" in r.json()["error"]
        r = c.post("/api/tools/handover/plan", headers=H, json={"mount": "/media/alice/OLD", "after": one["plan_id"]})
        assert r.status_code == 400 and "look at the drive again" in r.json()["error"]


@skip_if_root
def test_an_ext4_drives_own_folder_isnt_a_drive_seen_in_part(host, monkeypatch):  # noqa: F811
    top = host.root / STICK.lstrip("/")
    fill(top, {"me.txt": "x", "lost+found/#12": "x", "sub/lost+found/x": "x"})
    (top / "lost+found").chmod(0)
    (top / "sub/lost+found").chmod(0)
    try:
        d = handover.plan(host, STICK).to_dict()
        assert d["lost_found"] and d["unreadable"] == ["sub/lost+found"]        # one of the user's own making is one like any other
        monkeypatch.setattr(handover, "WALK_LIMIT", 2)
        on = handover.plan(host, STICK).rest
        assert on.name == "sub" and handover.plan(host, STICK, on).to_dict()["unreadable"] == ["sub/lost+found"]
    finally:
        (top / "lost+found").chmod(0o700)
        (top / "sub/lost+found").chmod(0o700)
    d = handover.plan(host, STICK).to_dict()
    assert not d["lost_found"] and not d["unreadable"]


# ------------------------------------------------------------------ a folder deleted whole, seen in more than one look

def cut_trash(host, monkeypatch, limit: int = 20):  # noqa: F811
    """A drive whose trash is more than one look takes, with a link and empty folders at both ends of it."""
    top = host.root / STICK.lstrip("/")
    trash = [f".Trash-1000/files/{i:03}" for i in range(30)]
    fill(top, dict.fromkeys(trash, "x"))
    for n in ("000-link", "zz-link"):
        (top / ".Trash-1000/files" / n).symlink_to("/etc/passwd")
    (top / ".Trash-1000/files/zz-empty/sub").mkdir(parents=True)
    monkeypatch.setattr(handover, "WALK_LIMIT", limit)
    return top, trash


def test_what_a_look_didnt_come_to_isnt_deleted_with_what_it_did(host, monkeypatch):  # noqa: F811
    """The links and empty folders past its end went, and the folder was said to be deleted whole."""
    top, trash = cut_trash(host, monkeypatch)
    first = handover.plan(host, STICK)
    handover.clean(host, first)
    assert {"zz-link", "zz-empty", "000-link"} <= {*os.listdir(top / ".Trash-1000/files")} and (top / ".Trash-1000/files/zz-empty/sub").is_dir()
    second = handover.plan(host, STICK, first.rest)
    d = second.to_dict()["groups"][0]
    assert d["since"] == ".Trash-1000" and d["part"] == "" and first.to_dict()["groups"][0]["since"] == ""
    done = handover.clean(host, second)
    assert not (top / ".Trash-1000").exists() and done.skipped == 0 and not any("stays" in ln for ln in done.lines)


def test_gone_on_without_deleting_the_folder_stays_with_what_was_listed_before(host, monkeypatch):  # noqa: F811
    top, trash = cut_trash(host, monkeypatch)
    first = handover.plan(host, STICK)
    second = handover.plan(host, STICK, first.rest)
    done = handover.clean(host, second)
    assert done.lines[0] == f"{STICK}/.Trash-1000 stays: what was listed of it before is still in it"
    assert not any("couldn't be deleted" in ln for ln in done.lines) and done.deleted == len(names(second)) and done.skipped == 0
    assert {*os.listdir(top / ".Trash-1000/files")} == {f[-3:] for f in names(first)} | {"000-link", "zz-link", "zz-empty"}


def test_a_look_that_ends_before_a_folders_first_file_says_nothing_of_it(host, monkeypatch):  # noqa: F811
    """"Remove .Trash-1000, which holds no files": with thirty in it."""
    top, _trash = cut_trash(host, monkeypatch, limit=2)
    p = handover.plan(host, STICK)
    assert p.truncated and p.groups == [] and p.to_dict()["steps"] == [] and p.rest.within is not None
    assert handover.clean(host, p).lines == [] and len(os.listdir(top / ".Trash-1000/files")) == 33
    (top / ".Trash-1001/files").mkdir(parents=True)         # one that does hold none, all of it seen
    shutil.rmtree(top / ".Trash-1000")
    monkeypatch.setattr(handover, "WALK_LIMIT", 100)
    p = handover.plan(host, STICK)
    assert p.groups[0].folders == [".Trash-1001"] and "holds no files" in p.to_dict()["steps"][0]
    handover.clean(host, p)
    assert os.listdir(top) == []


def test_a_folder_that_takes_longer_to_list_than_a_look_is_still_gone_through(host, monkeypatch):  # noqa: F811
    """Every look ended at the same place, for good."""
    top = host.root / STICK.lstrip("/")
    fill(top, {f"Big/{i:03}": "x" for i in range(30)} | {"Work/.DS_Store": "ds", ".Trash-1000/files/a": "x"})
    now = [0.0]
    real = os.listdir

    def slow(fd):
        now[0] += 100.0                                         # any listing at all takes longer than WALK_TIME
        return real(fd)
    monkeypatch.setattr(handover.os, "listdir", slow)
    monkeypatch.setattr(handover.time, "monotonic", lambda: now.__setitem__(0, now[0] + 1.0) or now[0])
    seen, places, on = [], [], None
    for _ in range(40):
        p = handover.plan(host, STICK, on)
        seen += names(p)
        if p.rest is None:
            break
        on = p.rest
        assert p.begun not in places[1:]
        places.append(p.begun)
    assert p.rest is None and seen == [".Trash-1000/files/a", "Work/.DS_Store"]


@skip_if_root
def test_a_folder_that_isnt_known_to_be_empty_isnt_said_to_be(host, monkeypatch):  # noqa: F811
    """Windows's bin can be read, and the one account's in it not: "(the folder, with everything in it)", which "holds no files any more"."""
    top = host.root / STICK.lstrip("/")
    fill(top, {"$RECYCLE.BIN/S-1-5-21-1/secret.docx": "x", ".Trash-1001/files/a": "x"})
    shut = top / "$RECYCLE.BIN/S-1-5-21-1"
    shut.chmod(0)
    try:
        group, = handover.plan(host, STICK).to_dict()["groups"]
        assert {*group["folders"]} == {"$RECYCLE.BIN", ".Trash-1001"} and group["shut"] == ["$RECYCLE.BIN"]
        assert not any("which holds no files" in s for s in handover.plan(host, STICK).to_dict()["steps"])
        done = handover.clean(host, handover.plan(host, STICK))
        assert done.deleted == 1 and done.to_dict()["left"] == [f"{STICK}/$RECYCLE.BIN"]
    finally:
        shut.chmod(0o700)


def test_folders_that_are_still_there_are_named(host, monkeypatch):  # noqa: F811
    """"Deleted 0 files", in green, of empty folders that couldn't be removed; and the same of those that were."""
    top = host.root / STICK.lstrip("/")
    fill(top, {})
    (top / ".Trash-1001/files").mkdir(parents=True)
    p = handover.plan(host, STICK)
    (top / ".Trash-1001/files/new").write_text("x")
    done = handover.clean(host, p)
    assert (done.deleted, done.left) == (0, [f"{STICK}/.Trash-1001"]) and (top / ".Trash-1001/files/new").exists()
    (top / ".Trash-1001/files/new").unlink()
    done = handover.clean(host, handover.plan(host, STICK))
    assert (done.deleted, done.left) == (0, []) and os.listdir(top) == []


# ------------------------------------------------------------------ another drive at the same place

def lsblk_says(host, uuid: str) -> None:  # noqa: F811
    from daprivacyscanner.host import CommandResult
    argv = ("lsblk", "-ndo", "UUID", "/dev/sdb1")
    host.runner.outputs[argv] = CommandResult(argv, 0, uuid + "\n")


@pytest.mark.parametrize("other", ["uuid", "folder", "size", "none"])
def test_another_drive_put_in_meanwhile_isnt_gone_on_with_or_cleaned(host, tmp_path, monkeypatch, other):  # noqa: F811
    """A stick put in where another was taken out has the same mount point and device number, and a FAT one's top has no number: the
    look went on in it from where the first one's ended, and said "Nothing more to clean" of files it never looked at."""
    top = host.root / STICK.lstrip("/")
    if other != "folder":
        filesystem(monkeypatch, tmp_path, "vfat")
    lsblk_says(host, "1234-ABCD")
    fill(top, {".Trash-1000/files/a": "x"} | {f"Backup/{i:03}/file": "x" for i in range(30)})
    monkeypatch.setattr(handover, "WALK_LIMIT", 40)
    p = handover.plan(host, STICK)
    assert p.truncated and names(p) == [".Trash-1000/files/a"]
    if other == "uuid":
        lsblk_says(host, "5678-ABCD")
    elif other == "folder":
        os.rename(top, top.with_name("was"))
        shutil.copytree(top.with_name("was"), top)
    elif other == "size":
        real = os.statvfs
        monkeypatch.setattr(handover.os, "statvfs", lambda t: os.statvfs_result([*real(t)[:2], 1, *real(t)[3:]]))
    if other == "none":
        assert not handover.plan(host, STICK, p.rest).truncated and handover.clean(host, p).deleted == 1
        return
    with pytest.raises(handover.Refused, match="Another drive is at /media/alice/STICK"):
        handover.plan(host, STICK, p.rest)
    with pytest.raises(handover.Refused, match="changed since the list was made"):
        handover.clean(host, p)
    assert (top / ".Trash-1000/files/a").exists()
