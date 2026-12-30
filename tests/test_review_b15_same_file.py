"""The review of 9a60707, on files that are written to: one of macOS's is deleted for what is in it, so it is looked at again as it goes; and a photo is cleaned as it was when
it was chosen, or not at all."""

from __future__ import annotations

import os

import pytest
from conftest import make_host
from daprivacyscanner import trees
from daprivacyscanner.tools import handover
from daprivacyscanner.tools import metadata as M
from test_handover import STICK, host  # noqa: F401 - the fixture
from test_metadata_tools import fake_mat2
from test_review_b15_sticks import filesystem


def over(path, contents: bytes) -> None:
    """Others written into the same file, dated as it was."""
    st = path.stat()
    path.write_bytes(contents)
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert trees.stamp(path.stat()) == trees.stamp(st)


@pytest.mark.parametrize("when", ["before", "during"])
def test_one_of_macs_files_that_is_another_by_now_stays(host, monkeypatch, when):  # noqa: F811
    monkeypatch.setattr(handover.os, "sync", lambda: None)
    plan = handover.plan(host, STICK)
    item = plan.top / "Photos/._img.jpg"
    other = b"a photo".ljust(item.stat().st_size, b".")
    if when == "before":
        over(item, other)
        with pytest.raises(handover.Refused):
            handover.clean(host, plan)
    else:
        real = trees.begins
        asked = []

        def begins(path, most, dir_fd=None):
            got = real(path, most, dir_fd)
            asked.append(path)
            if len(asked) == 1:                                 # written over between the look at the list and its turn
                over(item, other)
            return got
        monkeypatch.setattr(trees, "begins", begins)
        handover.clean(host, plan)
        assert len(asked) > 1
    assert item.read_bytes() == other


def test_and_one_that_is_still_macs_goes(host, monkeypatch):  # noqa: F811
    monkeypatch.setattr(handover.os, "sync", lambda: None)
    plan = handover.plan(host, STICK)
    item = plan.top / "Photos/._img.jpg"
    handover.clean(host, plan)
    assert not item.exists() and (plan.top / "Photos/._notappledouble").exists()


def test_the_first_bytes_of_a_file_however_far_down(tmp_path):
    deep, way = os.open(tmp_path, os.O_PATH), tmp_path
    for _ in range(25):
        os.mkdir("d" * 200, dir_fd=deep)
        below = os.open("d" * 200, os.O_PATH, dir_fd=deep)
        os.close(deep)
        deep, way = below, way / ("d" * 200)
    with open("x", "wb", opener=lambda p, f: os.open(p, f, 0o600, dir_fd=deep)) as f:
        f.write(b"abcdef")
    os.symlink("x", "link", dir_fd=deep)
    os.mkfifo("pipe", dir_fd=deep)
    try:
        assert len(str(way)) > 4096 and trees.begins(way / "x", 4) == b"abcd" == trees.begins("x", 4, deep)
        assert trees.begins(way / "pipe", 4) == b""             # (nothing waits for one)
        for name in ("link", "none"):
            with pytest.raises(OSError):
                trees.begins(way / name, 4)
            with pytest.raises(OSError):
                trees.begins(name, 4, deep)
    finally:
        os.close(deep)


# ------------------------------------------------------------------ photos

def card(tmp_path, monkeypatch, kind="exfat"):
    h = make_host(tmp_path, home_files={"Card/pic.jpg": "photo", "Card/keep.jpg": "keep"})
    h.runner.handlers["mat2"] = fake_mat2()
    filesystem(monkeypatch, tmp_path, kind)
    return h, h.home / "Card/pic.jpg"


@pytest.mark.parametrize("kind", ["exfat", "ext4"])
@pytest.mark.parametrize("change", [lambda p: p.write_text("PHOTO"), lambda p: p.write_text("longer than it was"), lambda p: os.truncate(p, 2)], ids=["edited", "longer", "cut"])
def test_a_photo_edited_since_it_was_listed_isnt_cleaned(tmp_path, monkeypatch, kind, change):
    h, pic = card(tmp_path, monkeypatch, kind)
    sel = M.collect([h.home / "Card"])
    os.utime(pic, ns=(1, 1))                                    # (the clock's step can be longer than the test)
    change(pic)
    run = M.clean_many(h, sel.files, check_after=False)
    assert {r.chosen.rel: r.ok for r in run.results} == {"pic.jpg": False, "keep.jpg": True}
    assert "isn't the file that was listed any more" in next(r.message for r in run.results if not r.ok)
    assert not (h.home / "Card (cleaned)/pic.jpg").exists() and (h.home / "Card (cleaned)/keep.jpg").read_bytes() == b"clean:keep"
    # looked at again, it is cleaned as it is
    assert all(r.ok for r in M.clean_many(h, M.collect([h.home / "Card"]).files, check_after=False).results)


def test_a_photo_written_to_while_it_is_copied_isnt_cleaned(tmp_path, monkeypatch):
    h, pic = card(tmp_path, monkeypatch)
    [c] = [c for c in M.collect([h.home / "Card"]).files if c.path == pic]
    folder = tmp_path / "work"
    folder.mkdir()

    pieces = []

    def writes():
        """(asked before each piece that is copied)"""
        pieces.append(1)
        assert len(pieces) < 9, "a file that something goes on writing to is copied for ever"
        with pic.open("ab") as f:
            f.write(b"more")
        return False
    with pytest.raises(M.Replaced):
        M._working_copy(c, folder, stop=writes)
    assert not any(folder.iterdir()) and len(pieces) == 2
    assert M._working_copy(M.Chosen(pic), folder).read_bytes() == pic.read_bytes()


def test_a_photo_whose_size_isnt_told_is_copied_whole(tmp_path, monkeypatch):
    """Some filesystems of a program's (FUSE) say 0 bytes of a file whose size they don't know, and then give what is in it."""
    h = make_host(tmp_path, home_files={"pic.jpg": "x" * 5000})
    real = os.fstat
    monkeypatch.setattr(M.os, "fstat", lambda fd: os.stat_result([*real(fd)[:6], 0, *real(fd)[7:]]))
    assert M._working_copy(M.Chosen(h.home / "pic.jpg"), tmp_path).stat().st_size == 5000


def test_reading_a_photo_changes_nothing_of_that(tmp_path, monkeypatch):
    """When it was last read isn't what it is."""
    h, pic = card(tmp_path, monkeypatch)
    sel = M.collect([h.home / "Card"])
    st = pic.stat()
    os.utime(pic, ns=(st.st_atime_ns + 10**9, st.st_mtime_ns))
    assert all(r.ok for r in M.clean_many(h, sel.files, check_after=False).results)
