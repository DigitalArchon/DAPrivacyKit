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
