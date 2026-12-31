"""Remove metadata (tools/metadata.py), the Outbox (app.metadata_outbox), the right-click entries
(desk.file_manager_actions) and what app.shared_file_metadata now reads (GIMP, git)."""

from __future__ import annotations

import json
import os
import shutil
import stat
import time
from pathlib import Path

import pytest

from daprivacyscanner.host import CommandResult
from daprivacyscanner.model import Status
from daprivacyscanner.tools import integration as I
from daprivacyscanner.tools import metadata as M

from conftest import detect, ev, make_host, make_scan
from fakes import FakeUserSystemctl, mountinfo
from test_guides import apply, build, options, revert

# what `mat2 --show` prints (mat2 0.15, mat2.py __print_meta): a file, then a member of a document
MAT2_SHOW = """[+] Metadata for /home/alice/photo.jpg:
    GPSLatitude: 47 deg 36' 22.18" N
    Make: Canon
    Model: Canon EOS 80D
    Artist: Alice Smith
    DateTimeOriginal: 2026:09:01 10:00:00
    Software: GIMP 2.10.36
  [++] Metadata for word/document.xml:
      creator: Alice
"""

EXIFTOOL_JSON = json.dumps([{
    "SourceFile": "/home/alice/photo.jpg", "ExifTool:ExifToolVersion": 12.76, "System:FileName": "photo.jpg",
    "System:FileModifyDate": "2026:10:01 10:00:00+00:00", "File:FileType": "JPEG", "File:Comment": "for Bob",
    "IFD0:Make": "Canon", "IFD0:Model": "Canon EOS 80D", "ExifIFD:BodySerialNumber": "123456",
    "GPS:GPSLatitude": "47 deg 36' 22.18\" N", "XMP-dc:Creator": "Alice Smith", "Composite:GPSPosition": "47, -122",
    "IFD0:Software": "GIMP 2.10.36", "ExifIFD:DateTimeOriginal": "2026:09:01 10:00:00"}])


def test_mat2_show_is_parsed_and_grouped():
    items, supported, err = M.parse_mat2_show(MAT2_SHOW, "photo.jpg")
    assert supported and not err
    groups = {i.key: i.group for i in items}
    assert groups == {"GPSLatitude": "location", "Make": "device", "Model": "device", "Artist": "people",
                      "DateTimeOriginal": "dates", "Software": "software", "creator": "people"}
    assert [i.member for i in items if i.key == "creator"] == ["word/document.xml"]
    items, supported, err = M.parse_mat2_show("[-] /x/a.xyz's format (chemical/x-xyz) is not supported\n", "a.xyz")
    assert not items and not supported and "not supported" in err
    assert M.parse_mat2_show("  No metadata found in /x/clean.png.\n", "clean.png")[0] == []


def test_exiftool_json_leaves_out_what_describes_the_file_on_disk():
    items = M.parse_exiftool(EXIFTOOL_JSON)
    keys = {i.key: i.group for i in items}
    assert "System:FileName" not in keys and "ExifTool:ExifToolVersion" not in keys and "Composite:GPSPosition" not in keys
    assert keys["GPS:GPSLatitude"] == "location" and keys["ExifIFD:BodySerialNumber"] == "device"
    assert keys["XMP-dc:Creator"] == "people" and keys["File:Comment"] == "text"
    assert "File:FileType" not in keys


def fake_mat2(fail_on=(), calls=None):
    """mat2 that writes FILE.cleaned.EXT for each file after "--" (or says the format isn't supported), and finds
    nothing in what it cleaned."""
    def run(argv):
        if calls is not None:
            calls.append(argv)
        if argv[1] == "--list":
            return CommandResult(argv, 0, "[+] Supported formats:\n  - image/jpeg (.jpe, .jpeg, .jpg)\n"
                                          "  - application/pdf (.pdf)\n  - application/x-tar (.tar)\n")
        if argv[1] == "--show":
            shown = argv[argv.index("--") + 1:]
            if all(f.endswith(".xyz") for f in shown):
                return CommandResult(argv, 0, "".join(f"[-] {f}'s format (x) is not supported\n" for f in shown))
            if all(Path(f).read_bytes().startswith(b"clean:") for f in shown):
                return CommandResult(argv, 0, "".join(f"  No metadata found in {f}.\n" for f in shown))
            return CommandResult(argv, 0, MAT2_SHOW)
        out = []
        for t in argv[argv.index("--") + 1:]:
            target = Path(t)
            if target.suffix in fail_on:
                out.append(f"[-] {target}'s format (x) is not supported")
            else:
                M.cleaned_name(target).write_bytes(b"clean:" + target.read_bytes())
        return CommandResult(argv, 0, "".join(ln + "\n" for ln in out))
    return run


def test_clean_writes_a_copy_beside_and_never_overwrites(tmp_path):
    host = make_host(tmp_path, home_files={"photo.jpg": "img", "photo.cleaned.jpg": "mine"})
    calls = []
    host.runner.handlers["mat2"] = fake_mat2(calls=calls)
    r = M.clean(host, host.home / "photo.jpg")
    assert not r.ok and "already there" in r.message
    assert (host.home / "photo.cleaned.jpg").read_text() == "mine" and calls == []
    (host.home / "photo.cleaned.jpg").unlink()
    r = M.clean(host, host.home / "photo.jpg", lightweight=True)
    assert r.ok and r.output.name == "photo.cleaned.jpg" and (host.home / "photo.jpg").read_text() == "img"
    assert calls[0] == ("mat2", "--lightweight", "--", str(host.home / "photo.jpg"))
    assert r.remaining is not None and r.remaining.tool == "mat2"


def test_files_on_the_browsers_ram_disk_are_cleaned_from_copies_out_of_its_reach(tmp_path):
    """The owner's decision of 2026-11-05: in ~/TempBrowser's Downloads the browser's sandbox can write beside the
    file and inside the cleaned folder, so it could swap the app's working copy, or a part mat2 unpacked, for a link
    just before mat2 opened it. Those copies (and mat2's temporary files) now go in a folder of the app's at the RAM
    disk's top, which no sandbox is given; files elsewhere are cleaned beside themselves, as before."""
    host = make_host(tmp_path, home_files={"TempBrowser/tor-browser/Browser/Downloads/photo.jpg": "img",
                                           "TempBrowser/tor-browser/Browser/Downloads/pics/a.jpg": "a",
                                           "Pictures/b.jpg": "b"})
    disk = host.home / "TempBrowser"
    (host.root / "proc").mkdir(parents=True, exist_ok=True)
    (host.root / "proc/mounts").write_text(f"tmpfs {disk} tmpfs rw,nosuid,nodev,size=1048576k,mode=700 0 0\n")
    mountinfo(host.root, host.uid)
    calls = []
    host.runner.handlers["mat2"] = fake_mat2(calls=calls)
    downloads = disk / "tor-browser/Browser/Downloads"
    sel = M.collect([downloads / "photo.jpg", downloads / "pics", host.home / "Pictures/b.jpg"])
    run = M.clean_many(host, sel.files, check_after=False)
    assert all(r.ok for r in run.results)
    given = [Path(a) for argv in calls if "--" in argv and argv[1] != "--show" for a in argv[argv.index("--") + 1:]]
    staged = [p for p in given if any(a.parent == disk and a.name.startswith(".cleaning-") for a in p.parents)]
    beside = [p for p in given if p not in staged]
    assert sorted(p.name for p in staged) == ["a.jpg", "photo.jpg"]          # the browser's, at the disk's top
    assert [p.parent.parent for p in beside] == [host.home / "Pictures"]     # elsewhere: beside it, as before
    assert (downloads / "photo.cleaned.jpg").read_text() == "clean:img"
    assert (downloads / "pics (cleaned)/a.jpg").read_text() == "clean:a"
    assert not [p for p in disk.iterdir() if p.name.startswith(".cleaning-")]          # removed afterwards
    assert not [p for p in (downloads / "pics (cleaned)").iterdir() if p.name.startswith(".")]


def test_a_folder_is_walked_without_links_hidden_files_or_other_mounts(tmp_path, monkeypatch):
    d = tmp_path / "Holiday"
    for rel in ("b.jpg", "a.jpg", "Day 2/c.jpg", ".hidden.jpg", ".git/x", "film.mp4.part", "Day 2/Deeper/d.pdf"):
        (d / rel).parent.mkdir(parents=True, exist_ok=True)
        (d / rel).write_text(rel)
    os.symlink("/etc/passwd", d / "link.jpg")
    os.symlink(d / "Day 2", d / "linked folder")
    (d / "Mounted").mkdir()
    (d / "Mounted/e.jpg").write_text("e")
    monkeypatch.setattr(M, "_mount_points", lambda: {str(d / "Mounted")})
    lone = tmp_path / "lone.png"
    lone.write_text("x")
    sel = M.collect([lone, d, d / "a.jpg"])              # a.jpg twice: once
    assert [(c.rel, c.root) for c in sel.files] == [("lone.png", None), ("a.jpg", d), ("b.jpg", d), ("Day 2/c.jpg", d),
                                                    ("Day 2/Deeper/d.pdf", d)]
    assert sel.skipped == {"hidden": 2, "links": 2, "unfinished": 1, "other_disks": 1}
    assert [c.rel for c in M.collect([d], hidden=True).files] == [".hidden.jpg", "a.jpg", "b.jpg", ".git/x", "Day 2/c.jpg",
                                                                  "Day 2/Deeper/d.pdf"]
    small = M.collect([d], limit=2)
    assert len(small.files) == 2 and small.truncated


def test_many_files_are_read_in_batches_by_name(tmp_path, monkeypatch):
    monkeypatch.setattr(M, "BATCH", 2)
    host = make_host(tmp_path, home_files={"a.jpg": "a", "b.jpg": "b", "c.xyz": "c"})
    files = [host.home / n for n in ("a.jpg", "b.jpg", "c.xyz")]
    calls = []

    def exiftool(argv):
        calls.append(argv)
        out = [{"SourceFile": p, "GPS:GPSLatitude": "47 N", "IFD0:Model": "Pixel"} for p in argv[argv.index("--") + 1:]
               if not p.endswith(".xyz")]
        out += [{"SourceFile": p, "ExifTool:Error": "Unknown file type"} for p in argv[argv.index("--") + 1:] if p.endswith(".xyz")]
        return CommandResult(argv, 0, json.dumps(out))
    host.runner.handlers["exiftool"] = exiftool
    host.runner.handlers["mat2"] = fake_mat2()
    seen = []
    got = M.read_many(host, M.collect(files), progress=lambda n, p: seen.append(n))
    assert len(calls) == 2 and seen == [2, 3]
    a = got[0]
    assert a["rel"] == "a.jpg" and a["cleanable"] is True and a["count"] == 2
    assert [g["id"] for g in a["groups"]] == ["location", "device"] and a["groups"][0]["sample"][0]["value"] == "47 N"
    assert got[2]["cleanable"] is False and got[2]["error"] == "Unknown file type" and got[2]["count"] == 0
    with pytest.raises(M.Stopped):
        M.show_many(host, files, stop=lambda: True)


def test_mat2_show_of_many_files_is_split_by_file():
    out = ("[+] Metadata for /h/b.jpg:\n    Make: Canon\n  [++] Metadata for word/document.xml:\n      creator: Al\n"
           "  No metadata found in /h/a.png.\n[-] /h/c.xyz's format (chemical/x-xyz) is not supported\n"
           "[+] Metadata for /h/d.jpg:\n    Artist: Bo\n")
    got = M.parse_mat2_show_files(out, ["/h/a.png", "/h/b.jpg", "/h/c.xyz", "/h/d.jpg", "/h/e.jpg"])
    assert set(got) == {"/h/a.png", "/h/b.jpg", "/h/c.xyz", "/h/d.jpg"}       # e.jpg: read on its own
    assert [(i.key, i.member) for i in got["/h/b.jpg"][0]] == [("Make", ""), ("creator", "word/document.xml")]
    assert got["/h/a.png"] == ([], True, "") and got["/h/c.xyz"][1] is False
    assert [i.key for i in got["/h/d.jpg"][0]] == ["Artist"]


def test_a_pdfs_creator_is_its_program_and_complaints_name_the_file():
    out = json.dumps([{"SourceFile": "/h/r.pdf", "PDF:Creator": "Writer", "PDF:Author": "Al", "XMP-dc:Creator": "Bo"}])
    assert {i.key: i.group for i in M.parse_exiftool(out)} == {"PDF:Creator": "software", "PDF:Author": "people",
                                                               "XMP-dc:Creator": "people"}
    items, _, _ = M.parse_mat2_show("[+] Metadata for /h/r.pdf:\n    creator: Writer\n    dc:creator: Bo\n", "/h/r.pdf")
    assert {i.key: i.group for i in items} == {"creator": "software", "dc:creator": "people"}
    _, ok, err = M.parse_mat2_show("[-] /h/dir/n.xyz's format (x) is not supported\n", "/h/dir/n.xyz")
    assert not ok and err == "mat2 can't clean this kind of file (x)." and "/h/dir" not in err   # mat2's words, no path
    got = M.parse_mat2_show_files("[-] /h/dir/n.xyz's format (x) is not supported\n", ["/h/dir/n.xyz"])
    assert got["/h/dir/n.xyz"][2] == "mat2 can't clean this kind of file (x)."


def test_cleanable_goes_by_the_name_as_mat2_does():
    fm = {".jpg", ".jpeg", ".pdf", ".tar"}
    assert M.cleanable("IMG_1.JPG", fm) and M.cleanable("a.tar.gz", fm) and not M.cleanable("notes.xyz", fm)
    assert M.cleanable("x.jpg", None) is None


def test_a_folder_is_cleaned_into_a_new_folder_beside_it(tmp_path, monkeypatch):
    monkeypatch.setattr(M, "BATCH", 2)
    host = make_host(tmp_path, home_files={"Holiday/a.jpg": "a", "Holiday/Day 2/b.jpg": "b", "Holiday/Day 2/c.xyz": "c",
                                           "Holiday (cleaned)/mine.txt": "an earlier one", "lone.jpg": "l"})
    d = host.home / "Holiday"
    os.setxattr(d / "a.jpg", "user.xdg.origin.url", b"https://example.com/a.jpg")
    calls = []
    host.runner.handlers["mat2"] = fake_mat2(fail_on=(".xyz",), calls=calls)
    sel = M.collect([d, host.home / "lone.jpg"])
    run = M.clean_many(host, sel.files)
    out = host.home / "Holiday (cleaned 2)"                      # never into a folder already there
    assert run.outputs == {d: out}
    assert (out / "a.jpg").read_text() == "clean:a" and (out / "Day 2/b.jpg").read_text() == "clean:b"
    assert not (out / "Day 2/c.xyz").exists() and sorted(p.name for p in out.rglob("*")) == ["Day 2", "a.jpg", "b.jpg"]
    assert os.listxattr(out / "a.jpg") == []                     # the download's address isn't copied
    assert (host.home / "lone.cleaned.jpg").read_text() == "clean:l"
    assert (d / "a.jpg").read_text() == "a" and (host.home / "Holiday (cleaned)/mine.txt").exists()
    bad = [r for r in run.results if not r.ok]
    assert [r.chosen.rel for r in bad] == ["Day 2/c.xyz"] and "can't clean this kind of file" in bad[0].message
    assert all(not a.startswith(str(d) + "/") for argv in calls for a in argv[2:])   # mat2 only saw the copies
    view = run.to_dict(host)
    assert view["cleaned"] == 3 and view["failed"] == 1 and view["folders"][0]["output"] == "~/Holiday (cleaned 2)"


def test_a_folder_with_nothing_cleanable_leaves_no_empty_folder(tmp_path):
    host = make_host(tmp_path, home_files={"Notes/a.xyz": "a"})
    host.runner.handlers["mat2"] = fake_mat2(fail_on=(".xyz",))
    run = M.clean_many(host, M.collect([host.home / "Notes"]).files, check_after=False)
    assert run.outputs == {host.home / "Notes": None} and not (host.home / "Notes (cleaned)").exists()


def runs_as_mat2_does(calls):
    """mat2 as 0.13 to 0.15 run (their main: every file of the run cleaned in a process of its own, then the results):
    a file whose cleaner raises (a read-only MP3, whose copy it can't open for writing) leaves that copy, every tag in
    it, and ends the run with a traceback that names no file, exit status 1; one whose cleaner gives up (a binary PPM
    read as text) leaves what it had written, 255; one it doesn't know is complained of, 255."""
    def run(argv):
        files = [Path(f) for f in argv[argv.index("--") + 1:]]
        if argv[1] == "--show":
            return CommandResult(tuple(argv), 0, "".join(f"  No metadata found in {f}.\n" for f in files))
        calls.append(sorted(f.name for f in files))
        said, status = [], 0
        for f in files:
            if f.suffix == ".xyz":
                said.append(f"[-] {f}'s format (chemical/x-xyz) is not supported\n")
                status = status or 255
            elif f.suffix == ".mp3":
                M.cleaned_name(f).write_bytes(f.read_bytes())
                status = 1
            elif f.suffix == ".ppm":
                M.cleaned_name(f).write_bytes(b"")
                status = status or 255
            else:
                M.cleaned_name(f).write_bytes(b"clean:" + f.read_bytes())
        crash = 'Traceback (most recent call last):\n  File "/usr/bin/mat2", line 226, in main\nValueError\n'
        return CommandResult(tuple(argv), status, "".join(said), crash if status == 1 else "")
    return run


def test_a_file_mat2_fails_on_gets_no_copy_however_it_fails(tmp_path):
    """Only whether FILE.cleaned.EXT appeared counted: a crash, or a cleaner that gives up, leaves one that looks
    cleaned (mat2 0.13 on a read-only MP3: the copy with every tag; on a binary PPM: an empty one), and the page said
    "clean copies made", the Outbox put the untouched copy in Cleaned. Nothing a failed run made is kept: what mat2
    complained of failed, the rest are cleaned again, together, then one at a time."""
    host = make_host(tmp_path, home_files={"Album/a.jpg": "a", "Album/b.mp3": "tags", "Album/c.xyz": "c",
                                           "Album/d.ppm": "d", "song.mp3": "tags", "e.jpg": "e"},
                     env={"XDG_RUNTIME_DIR": str(tmp_path)})
    calls = []
    host.runner.handlers["mat2"] = runs_as_mat2_does(calls)
    sel = M.collect([host.home / "Album", host.home / "song.mp3", host.home / "e.jpg"])
    run = M.clean_many(host, sel.files)
    crashed = "mat2 stopped with an error: ValueError"
    assert {r.chosen.rel: (r.ok, r.message) for r in run.results} == {
        "song.mp3": (False, crashed), "e.jpg": (True, ""), "a.jpg": (True, ""), "b.mp3": (False, crashed),
        "c.xyz": (False, "mat2 can't clean this kind of file (chemical/x-xyz)."),
        "d.ppm": (False, "mat2 didn't make a cleaned copy.")}
    out = host.home / "Album (cleaned)"
    assert [p.name for p in out.iterdir()] == ["a.jpg"] and (out / "a.jpg").read_text() == "clean:a"
    assert sorted(p.name for p in host.home.iterdir()) == ["Album", "Album (cleaned)", "e.cleaned.jpg", "e.jpg",
                                                           "song.mp3"]
    assert calls == [["e.jpg", "song.mp3"], ["song.mp3"], ["e.jpg"], ["a.jpg", "b.mp3", "c.xyz", "d.ppm"],
                     ["a.jpg", "b.mp3", "d.ppm"], ["a.jpg"], ["b.mp3"], ["d.ppm"]]
    assert run.to_dict(host)["cleaned"] == 2
    # a file on its own, and the Outbox's
    r = M.clean(host, host.home / "song.mp3")
    assert not r.ok and r.message == crashed and not (host.home / "song.cleaned.mp3").exists()
    box = host.home / "Outbox"
    box.mkdir()
    (box / "voice.mp3").write_text("tags")
    os.utime(box / "voice.mp3", (1, 1))
    o = M.run_outbox(host)
    assert o.cleaned == [] and o.not_cleaned == [("voice.mp3", crashed)]
    assert (box / "Not cleaned/voice.mp3").read_text() == "tags" and not (box / "Cleaned").exists()


def cleans_audio_as_mat2_does(argv):
    """mat2 0.13 to 0.15 clean an MP3, OGG or FLAC (MutagenParser.remove_all) by copying it, mode and all
    (shutil.copy), and writing to the copy: a read-only one can't be opened for writing, and the run ends in a
    traceback."""
    if argv[1] == "--show":
        return CommandResult(tuple(argv), 0, f"  No metadata found in {argv[-1]}.\n")
    for f in [Path(x) for x in argv[argv.index("--") + 1:]]:
        out = M.cleaned_name(f)
        shutil.copy(f, out)
        if not out.stat().st_mode & stat.S_IWUSR:
            return CommandResult(tuple(argv), 1, "", "Traceback (most recent call last):\n  PermissionError\nValueError\n")
        out.write_text("clean")
    return CommandResult(tuple(argv), 0)


def test_a_read_only_file_is_cleaned_from_a_copy_mat2_can_write_to(tmp_path):
    """A read-only MP3 made mat2 crash, whether chosen on its own, in a folder or put in the Outbox: the copies the
    app gives mat2 are its owner's to write. The original keeps its mode."""
    host = make_host(tmp_path, home_files={"Album/a.mp3": "tags", "song.mp3": "tags", "Outbox/voice.mp3": "tags"},
                     env={"XDG_RUNTIME_DIR": str(tmp_path)})
    host.runner.handlers["mat2"] = cleans_audio_as_mat2_does
    for f in ("Album/a.mp3", "song.mp3", "Outbox/voice.mp3"):
        os.chmod(host.home / f, 0o444)
    run = M.clean_many(host, M.collect([host.home / "Album", host.home / "song.mp3"]).files, check_after=False)
    assert [(r.chosen.rel, r.ok, r.message) for r in run.results] == [("song.mp3", True, ""), ("a.mp3", True, "")]
    assert (host.home / "Album (cleaned)/a.mp3").read_text() == "clean"
    assert (host.home / "song.cleaned.mp3").read_text() == "clean"
    assert stat.S_IMODE((host.home / "song.cleaned.mp3").stat().st_mode) == 0o644
    assert stat.S_IMODE((host.home / "song.mp3").stat().st_mode) == 0o444 and (host.home / "song.mp3").read_text() == "tags"
    os.utime(host.home / "Outbox/voice.mp3", (1, 1))
    assert M.run_outbox(host).cleaned == ["voice.mp3"]
    assert (host.home / "Outbox/Cleaned/voice.mp3").read_text() == "clean"


def test_a_file_replaced_by_a_link_after_it_was_listed_isnt_cleaned(tmp_path):
    """The listing leaves links out, but a program can swap a listed file for one before its batch is copied (the
    browser, in its Downloads, at any time): the copy became a link, mat2 followed it, and the cleaned copy of what it
    pointed to went into "Downloads (cleaned)", which the browser sees. A file chosen on its own was cleaned through
    its path likewise. Each is copied from the file the listing saw; a link the user chose is still theirs."""
    host = make_host(tmp_path, home_files={"Downloads/a.jpg": "a", "Downloads/b.jpg": "b", "lone.jpg": "l",
                                           "Inbox/secret.jpg": "mine", "Documents/secret.jpg": "secret"})
    host.runner.handlers["mat2"] = fake_mat2()
    dl, secret = host.home / "Downloads", host.home / "Documents/secret.jpg"
    os.symlink(secret, host.home / "mine.jpg")
    sel = M.collect([dl, host.home / "lone.jpg", host.home / "Inbox/secret.jpg", host.home / "mine.jpg"])
    for victim in (dl / "b.jpg", host.home / "lone.jpg"):
        victim.unlink()
        os.symlink(secret, victim)
    os.rename(host.home / "Inbox", host.home / "Inbox.old")                    # a folder on the way, too
    os.symlink(host.home / "Documents", host.home / "Inbox")
    run = M.clean_many(host, sel.files, check_after=False)
    got = {r.chosen.rel: (r.ok, r.message) for r in run.results}
    assert got["a.jpg"] == (True, "") and got["mine.jpg"] == (True, "")
    assert all(not got[n][0] and "isn't the file that was listed" in got[n][1] for n in ("b.jpg", "lone.jpg", "secret.jpg"))
    assert [p.name for p in (host.home / "Downloads (cleaned)").iterdir()] == ["a.jpg"]
    assert not (host.home / "lone.cleaned.jpg").exists() and not (host.home / "Documents/secret.cleaned.jpg").exists()
    assert (host.home / "mine.cleaned.jpg").read_text() == "clean:secret"           # beside the link the user chose
    assert [p for p in host.home.rglob("*") if p.is_file() and not p.is_symlink()
            and p.read_text() == "clean:secret"] == [host.home / "mine.cleaned.jpg"]
    assert not list(host.home.rglob(M.WORK_PREFIX + "*"))


def test_what_a_cleaned_copy_still_says_is_warned_of_and_kept_out_of_the_outboxs_cleaned(tmp_path):
    """A title or comment left in a cleaned copy was listed under "mostly what any file of its kind has", folded away,
    and the Outbox didn't look at its copies at all. The warning now takes text with something in it too, and the
    Outbox keeps a copy that still says any of it out of Cleaned. What every file of its kind has doesn't count: an
    MP3 frame's copyright bit (it made every cleaned MP3 "say who made it"), a track's handler, a codec's description."""
    plain = json.dumps([{"SourceFile": "/h/a.cleaned.mp3", "MPEG:CopyrightFlag": False, "MPEG:AudioBitrate": "128 kbps"},
                        {"SourceFile": "/h/v.cleaned.mp4", "Track1:HandlerDescription": "VideoHandler",
                         "ASF:VideoCodecDescription": "Windows Media Video 9", "XMP-dc:Title": " "}])
    for f, (items, _) in M.parse_exiftool_files(plain).items():
        assert M.FileMeta(Path(f), items, "exiftool").telling() == [], f
    left = M.FileMeta(Path("/h/a.jpg"), M.parse_exiftool(json.dumps([{"SourceFile": "/h/a.jpg", "File:Comment": "call Jane",
                                                                       "Track1:HandlerDescription": "VideoHandler"}])))
    assert left.telling() == ["text"] and [g["warn"] for g in left.summary()["groups"]] == [True]
    assert [g["warn"] for g in M.FileMeta(Path("/h/b.jpg"), M.parse_exiftool(EXIFTOOL_JSON)).summary()["groups"]] == [
        True, True, True, False, False, True]                       # where, who, the device, software, dates, the comment

    host = make_host(tmp_path, home_files={"Outbox/photo.jpg": "img", "Outbox/trip.jpg": "img", "Outbox/song.mp3": "tags"},
                     env={"XDG_RUNTIME_DIR": str(tmp_path)})
    left_in = {"photo.cleaned.jpg": "    comment: call Jane\n", "trip.cleaned.jpg": "    GPSLatitude: 47 N\n    Artist: Al\n"}

    def mat2(argv):
        files = argv[argv.index("--") + 1:]
        if argv[1] == "--show":
            return CommandResult(argv, 0, "".join(f"[+] Metadata for {f}:\n{left_in[Path(f).name]}" if Path(f).name in left_in
                                                  else f"  No metadata found in {f}.\n" for f in files))
        for f in map(Path, files):
            M.cleaned_name(f).write_text("cleaned")
        return CommandResult(argv, 0)
    host.runner.handlers["mat2"] = mat2
    box = host.home / "Outbox"
    for f in box.iterdir():
        os.utime(f, (1, 1))
    run = M.run_outbox(host)
    assert run.cleaned == ["song.mp3"] and run.not_cleaned == [
        ("photo.jpg", "Its cleaned copy still says a title, comment or description: mat2 couldn't remove all of it, so "
                      "it wasn't put in Cleaned."),
        ("trip.jpg", "Its cleaned copy still says where it was made and who made it: mat2 couldn't remove all of it, so "
                     "it wasn't put in Cleaned.")]
    assert sorted(p.name for p in (box / "Not cleaned").iterdir()) == ["photo.jpg", "trip.jpg"]
    assert [p.name for p in (box / "Cleaned").iterdir()] == ["song.mp3"]


def test_stopping_keeps_what_was_cleaned(tmp_path, monkeypatch):
    monkeypatch.setattr(M, "BATCH", 1)
    host = make_host(tmp_path, home_files={"F/a.jpg": "a", "F/b.jpg": "b"})
    host.runner.handlers["mat2"] = fake_mat2()
    seen = []
    with pytest.raises(M.Stopped) as e:
        M.clean_many(host, M.collect([host.home / "F"]).files, progress=lambda n, p: seen.append(n),
                     stop=lambda: bool(seen))
    assert [r.chosen.rel for r in e.value.run.results] == ["a.jpg"]
    assert (host.home / "F (cleaned)/a.jpg").exists() and not list((host.home / "F (cleaned)").glob(".daprivacy*"))


def test_cleaned_names_follow_mat2():
    assert M.cleaned_name(Path("/a/b.tar.gz")) == Path("/a/b.cleaned.tar.gz")
    assert M.cleaned_name(Path("/a/report.pdf")) == Path("/a/report.cleaned.pdf")


def test_without_the_tools_it_says_what_to_install(tmp_path):
    host = make_host(tmp_path, files={"/etc/os-release": "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n"},
                     home_files={"a.jpg": "x"})
    assert "neither is installed" in M.show(host, host.home / "a.jpg").error
    assert not M.clean(host, host.home / "a.jpg").ok
    assert M.status(host)["exiftool"]["install"] == "sudo apt install libimage-exiftool-perl"


def test_the_outbox_cleans_moves_and_never_deletes(tmp_path):
    host = make_host(tmp_path, home_files={"Outbox/photo.jpg": "img", "Outbox/notes.xyz": "x",
                                           "Outbox/film.mp4.part": "partial", "Outbox/.hidden": "h",
                                           "Outbox/Cleaned/photo.jpg": "an earlier one"},
                     env={"XDG_RUNTIME_DIR": str(tmp_path)})
    host.runner.handlers["mat2"] = fake_mat2(fail_on=(".xyz",))
    old = time.time() - 60
    for f in ("photo.jpg", "notes.xyz"):
        os.utime(host.home / "Outbox" / f, (old, old))
    run = M.run_outbox(host)
    box = host.home / "Outbox"
    assert run.cleaned == ["photo.jpg"] and [n for n, _ in run.not_cleaned] == ["notes.xyz"]
    assert (box / "Cleaned/photo (2).jpg").read_text() == "clean:img"               # the earlier one is kept
    assert (box / "Originals/photo.jpg").read_text() == "img"
    assert (box / "Not cleaned/notes.xyz").exists()
    assert (box / "film.mp4.part").exists() and (box / ".hidden").exists()       # left for later / alone
    assert not any(p.name.endswith(".cleaned.jpg") for p in box.rglob("*"))
    # a file still being written waits for the next run
    (box / "new.jpg").write_text("new")
    assert M.run_outbox(host).skipped == ["new.jpg"]
    # without a runtime folder the working copy is made in a hidden folder inside the Outbox, never in /tmp
    host.environ = {k: v for k, v in host.environ.items() if k != "XDG_RUNTIME_DIR"}
    os.utime(box / "new.jpg", (old, old))
    seen = {}
    real = M.clean

    def watching(h, p, **kw):
        seen.setdefault("work", p.parent)
        return real(h, p, **kw)
    M.clean = watching
    try:
        assert M.run_outbox(host).cleaned == ["new.jpg"]
    finally:
        M.clean = real
    assert seen["work"].parent == box and seen["work"].name.startswith(".daprivacyscanner-outbox-")
    assert not seen["work"].exists() and (box / "Cleaned/new.jpg").exists()


def test_outbox_unit_run_waits_for_the_file_that_started_it(tmp_path):
    """systemd starts the unit the moment a file lands, and not again: a run that skipped the file as still being
    written left it there for good (seen on Mint 22.3). The unit's run stays until it has settled."""
    host = make_host(tmp_path, home_files={"Outbox/photo.jpg": "img"}, installed=("mat2",),
                     env={"XDG_RUNTIME_DIR": str(tmp_path / "run")})
    (tmp_path / "run").mkdir()
    host.runner.handlers["mat2"] = fake_mat2()
    box, naps = host.home / "Outbox", []
    old = time.time() - 60

    def nap(seconds):                                   # time passes: the file settles, and another lands meanwhile
        naps.append(seconds)
        os.utime(box / "photo.jpg", (old, old)) if (box / "photo.jpg").exists() else None
        if len(naps) == 1:
            (box / "second.jpg").write_text("img2")
            os.utime(box / "second.jpg", (old, old))
    assert M.run_outbox(host).skipped == ["photo.jpg"]                              # one pass: nothing done
    run = M.run_outbox_settled(host, sleep=nap)
    assert run.cleaned == ["photo.jpg", "second.jpg"] and not run.skipped and len(naps) >= 2
    assert (box / "Cleaned/photo.jpg").exists() and (box / "Originals/second.jpg").exists()
    # a file that never settles is left when the wait is up, not waited on for ever
    (box / "copying.jpg").write_text("x")
    run = M.run_outbox_settled(host, wait=0.0, sleep=lambda s: None)
    assert run.skipped == ["copying.jpg"] and not run.cleaned



def test_outbox_units(tmp_path):
    units = I.outbox_units(tmp_path / ".config", ["/opt/DA Privacy Kit.AppImage"])
    service, path = units.values()
    assert 'ExecStart="/opt/DA Privacy Kit.AppImage" --outbox' in service and "Type=oneshot" in service
    assert "PathChanged=%h/Outbox" in path and "WantedBy=default.target" in path
    # what a worker that can't end leaves in the unit is waited for four times this long: six minutes, with systemd's own 90 s
    assert service.endswith("\nTimeoutStopSec=2\n") and "Timeout" not in path


@pytest.fixture
def program(monkeypatch, tmp_path):
    exe = tmp_path / "bin" / "daprivacyscanner"
    exe.parent.mkdir(parents=True)
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    monkeypatch.setattr(I, "program", lambda environ: [str(exe)])
    monkeypatch.setattr(I, "unsafe_place", lambda path, uid=None: "")     # pytest's folders are in /tmp, anyone's
    return exe


def test_outbox_set_up_and_reverted(cat, tmp_path, program):
    host = make_host(tmp_path, installed=("mat2",))
    sc = FakeUserSystemctl({"daprivacyscanner-outbox.path": "disabled"})
    host.runner.handlers["systemctl"] = sc
    assert detect(cat, "app.metadata_outbox", make_scan(host)).status is Status.WARN
    g = build(cat, host, "app.metadata_outbox")
    plan = options(g)["Set it up"]
    assert [a.kind for a in plan.actions] == ["mkdir", "file", "file", "userunit"]
    log, res = apply(host, plan)
    unit_dir = host.home / ".config/systemd/user"
    assert (unit_dir / "daprivacyscanner-outbox.path").is_file() and (host.home / "Outbox").is_dir()
    assert stat.S_IMODE((host.home / "Outbox").stat().st_mode) == 0o700
    o = detect(cat, "app.metadata_outbox", make_scan(host))
    assert o.status is Status.PASS, o.summary
    revert(host, log, res)
    assert not (unit_dir / "daprivacyscanner-outbox.path").exists() and sc.units["daprivacyscanner-outbox.path"] == "disabled"


def test_outbox_install_command_only_while_mat2_is_missing(cat, tmp_path, program):
    """"Install mat2 (done)" still showed sudo apt install mat2."""
    mint = {"/etc/os-release": 'ID=linuxmint\nID_LIKE="ubuntu debian"\n'}
    host = make_host(tmp_path, files=mint, installed=("mat2",))
    host.runner.handlers["systemctl"] = FakeUserSystemctl({"daprivacyscanner-outbox.path": "disabled"})
    step = build(cat, host, "app.metadata_outbox").steps[0]
    assert step.done and not step.commands and step.text.endswith("it is installed.")
    host = make_host(tmp_path / "without", files=mint)
    host.runner.handlers["systemctl"] = FakeUserSystemctl({"daprivacyscanner-outbox.path": "disabled"})
    step = build(cat, host, "app.metadata_outbox").steps[0]
    assert not step.done and step.commands == ["sudo apt install mat2"]


def test_outbox_written_by_another_copy_is_noticed(cat, tmp_path, program):
    host = make_host(tmp_path, installed=("mat2",))
    host.runner.handlers["systemctl"] = FakeUserSystemctl({"daprivacyscanner-outbox.path": "enabled"})
    for p, text in I.outbox_units(host.home / ".config", ["/old/place/app.AppImage"]).items():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    o = detect(cat, "app.metadata_outbox", make_scan(host))
    assert o.status is Status.WARN and "another copy" in o.summary


def test_an_outbox_that_an_earlier_version_set_up_needs_no_setting_up_again(cat, tmp_path, program):
    """(Its unit has no TimeoutStopSec.) Where it is set up again for another reason, that is written."""
    host = make_host(tmp_path, installed=("mat2",))
    host.runner.handlers["systemctl"] = FakeUserSystemctl({"daprivacyscanner-outbox.path": "enabled"}, {"daprivacyscanner-outbox.path": "active"})
    (host.home / "Outbox").mkdir(mode=0o700)
    units = I.outbox_units(host.home / ".config", I.program(host.environ))
    for p, text in units.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text.replace("TimeoutStopSec=2\n", ""))
    o = detect(cat, "app.metadata_outbox", make_scan(host))
    assert o.status is Status.PASS, o.summary
    service = next(iter(units))
    service.write_text(service.read_text().replace("Nice=10", "Nice=11"))
    o = detect(cat, "app.metadata_outbox", make_scan(host))
    assert o.status is Status.WARN and "another copy or version" in o.summary
    apply(host, options(build(cat, host, "app.metadata_outbox"))["Set it up"])
    assert all(p.read_text() == text for p, text in units.items())


def test_right_click_entries_for_installed_file_managers(cat, tmp_path, program):
    host = make_host(tmp_path, installed=("nemo", "dolphin"))
    assert detect(cat, "desk.file_manager_actions", make_scan(host)).status is Status.WARN
    g = build(cat, host, "desk.file_manager_actions")
    plan = options(g)["Add them"]
    assert {a.path.name for a in plan.actions} == {"daprivacyscanner-verify.nemo_action",
                                                    "daprivacyscanner-metadata.nemo_action", "daprivacyscanner.desktop",
                                                    "daprivacyscanner-metadata.desktop"}
    log, res = apply(host, plan)
    nemo = (host.home / ".local/share/nemo/actions/daprivacyscanner-verify.nemo_action").read_text()
    assert f"Exec={program} --tool verify %F" in nemo and "Selection=s" in nemo and "Extensions=nodirs;" in nemo
    nemo = (host.home / ".local/share/nemo/actions/daprivacyscanner-metadata.nemo_action").read_text()
    assert "Extensions=any;" in nemo                                       # folders too
    dolphin = host.home / ".local/share/kio/servicemenus/daprivacyscanner.desktop"
    assert stat.S_IMODE(dolphin.stat().st_mode) == 0o755 and "MimeType=all/allfiles;" in dolphin.read_text()
    folders = (host.home / ".local/share/kio/servicemenus/daprivacyscanner-metadata.desktop").read_text()
    assert "MimeType=all/all;" in folders and "--tool metadata" in folders and "verify" not in folders
    o = detect(cat, "desk.file_manager_actions", make_scan(host))
    assert o.status is Status.PASS and ev(o) == {"Dolphin": "set up", "Nemo": "set up"}
    revert(host, log, res)
    assert not dolphin.exists()


def test_right_click_entries_need_a_file_manager(cat, tmp_path):
    assert detect(cat, "desk.file_manager_actions", make_scan(make_host(tmp_path))).status is Status.NOT_APPLICABLE


def test_nautilus_scripts_take_the_selection_without_globbing(tmp_path):
    e = [x for x in I.file_manager_entries(tmp_path, ["/usr/bin/daprivacyscanner"]) if x.manager == "Nautilus"]
    assert len(e) == 2 and all(x.mode == 0o755 for x in e)
    assert "set -f" in e[0].content and "$NAUTILUS_SCRIPT_SELECTED_FILE_PATHS" in e[0].content


# ------------------------------------------------------------------ app.shared_file_metadata

def test_gimp_exporting_photo_details_is_found_and_turned_off(cat, tmp_path):
    host = make_host(tmp_path, home_files={".config/GIMP/2.10/gimprc": "(theme \"Dark\")\n(export-metadata-xmp no)\n\n"
                                                                      "# end of gimprc\n"})
    o = detect(cat, "app.shared_file_metadata", make_scan(host))
    assert o.status is Status.FAIL and "GIMP 2.10" in o.summary
    assert ev(o)["GIMP 2.10 copies a picture's metadata into what it exports"] == "EXIF, IPTC"
    g = build(cat, host, "app.shared_file_metadata")
    log, res = apply(host, options(g)["Turn them off"])
    text = (host.home / ".config/GIMP/2.10/gimprc").read_text()
    assert "(export-metadata-exif no)" in text and "(export-metadata-iptc no)" in text and text.count("export-metadata-xmp") == 1
    assert text.rstrip().endswith("# end of gimprc") and '(theme "Dark")' in text
    assert detect(cat, "app.shared_file_metadata", make_scan(host)).status is Status.PASS
    revert(host, log, res)


def test_git_identity_is_a_note_never_the_address(cat, tmp_path):
    host = make_host(tmp_path, home_files={".gitconfig": "[user]\n\tname = Alice\n\temail = alice@example.org\n",
                                           ".config/GIMP/3.0/gimprc": "(export-metadata-exif no)\n(export-metadata-xmp no)\n"
                                                                     "(export-metadata-iptc no)\n"})
    o = detect(cat, "app.shared_file_metadata", make_scan(host))
    assert o.status is Status.PASS
    assert ev(o)["Email in your global git settings"] == "your own address"
    assert any(n.title == "Git commits carry your email address" for n in o.notes)
    assert "alice@example.org" not in json.dumps([e.to_dict() for e in o.evidence] + [n.to_dict() for n in o.notes])


def test_mat2_s_temporary_files_stay_beside_the_file(tmp_path):
    """mat2 writes a document's parts and a PDF's pages as temporary files (tempfile: TMPDIR, else /tmp, on the
    disk on Debian, Ubuntu and Mint): it gets a hidden folder of the app's own beside the file instead, on that file's
    filesystem (the RAM disk, for the browser's), which is gone afterwards."""
    host = make_host(tmp_path, home_files={"Pictures/a.jpg": "x"})
    seen = []

    def mat2(argv):
        tmp = host.runner.envs[-1].get("TMPDIR")
        seen.append(tmp)
        assert tmp and os.path.isdir(tmp) and Path(tmp).name.startswith(M.TMP_PREFIX)
        Path(argv[-1]).with_name("a.cleaned.jpg").write_text("x")
        return CommandResult(tuple(argv), 0)
    host.runner.handlers["mat2"] = mat2
    pic = host.home / "Pictures/a.jpg"
    assert M.clean(host, pic, check_after=False).ok
    assert Path(seen[0]).parent == pic.parent and not os.path.exists(seen[0])
    assert sorted(p.name for p in pic.parent.iterdir()) == ["a.cleaned.jpg", "a.jpg"]


def test_mat2_reaches_its_temporary_folder_by_a_short_name(tmp_path):
    """With Python 3.14 mat2's workers start through a socket in TMPDIR, and a socket's path holds 107 bytes: the hidden
    folder beside a file deep in the user's folders is too long ("AF_UNIX path too long", seen on CachyOS). TMPDIR is a
    link in the runtime folder to that same folder: short, and the files still land beside what is cleaned."""
    deep = "Documents/" + "/".join(["a folder with a long name"] * 5)
    run = tmp_path / "run"
    run.mkdir()
    host = make_host(tmp_path, home_files={f"{deep}/a.jpg": "x"}, env={"XDG_RUNTIME_DIR": str(run)})
    seen = {}

    def mat2(argv):
        tmp = host.runner.envs[-1]["TMPDIR"]
        seen.update(tmp=tmp, real=os.path.realpath(tmp), link=os.path.islink(tmp))
        (Path(tmp) / "part").write_text("temporary")                    # written through the link
        if "--" in argv:
            Path(argv[-1]).with_name("a.cleaned.jpg").write_text("x")
            return CommandResult(tuple(argv), 0)
        return CommandResult(tuple(argv), 1, "", "Traceback (most recent call last):\n  File x\nOSError: AF_UNIX path too long\n")
    host.runner.handlers["mat2"] = mat2
    pic = host.home / deep / "a.jpg"
    assert M.clean(host, pic, check_after=False).ok
    assert seen["link"] and Path(seen["tmp"]).parent == run and len(Path(seen["tmp"]).name) <= 12
    assert Path(seen["real"]).parent == pic.parent and Path(seen["real"]).name.startswith(M.TMP_PREFIX)
    assert not os.path.lexists(seen["tmp"]) and not os.path.exists(seen["real"]) and list(run.iterdir()) == []
    # without a runtime folder: the folder itself, as before
    host.environ = {k: v for k, v in host.environ.items() if k != "XDG_RUNTIME_DIR"}
    (pic.parent / "a.cleaned.jpg").unlink()
    assert M.clean(host, pic, check_after=False).ok and not seen["link"]
    # when mat2 itself fails, the reason is its error, not the first line of a traceback
    (pic.parent / "a.cleaned.jpg").unlink()
    host.runner.handlers["mat2"] = lambda argv: CommandResult(tuple(argv), 1, "", "Traceback (most recent call last):\n  File x\nOSError: AF_UNIX path too long\n")
    assert M.clean(host, pic, check_after=False).message == "mat2 stopped with an error: OSError: AF_UNIX path too long"


# ------------------------------------------------------------------ the readers and the cleaner in a sandbox

def _with_bwrap(tmp_path, **kw):
    """A host where bubblewrap works (its probe passes), for the tools' sandbox."""
    host = make_host(tmp_path, installed=("mat2", "exiftool", "bwrap"), **kw)
    host.runner.handlers["bwrap"] = lambda argv: CommandResult(tuple(argv), 0, "")
    M._SANDBOX.clear()
    return host


def test_the_readers_and_the_cleaner_run_in_a_sandbox(tmp_path):
    """exiftool and mat2 parse whatever the file holds, and the files they are given are the ones nobody vouches for
    (a download from the browser in memory, anything dropped in the Outbox): they run with no network, no home, the
    files read-only and only the app's own working folder writable (the review of 2026-11-12)."""
    host = _with_bwrap(tmp_path, home_files={"Pictures/a.jpg": "x"})
    seen = []
    host.runner.handlers["bwrap"] = lambda argv: seen.append(list(argv)) or CommandResult(tuple(argv), 0, "[]")
    pic = host.home / "Pictures/a.jpg"
    M.show(host, pic)
    a = next(x for x in seen if "exiftool" in x)      # after bubblewrap's own probe, before mat2's look
    assert a[0] == "bwrap" and "--unshare-all" in a and "--share-net" not in a, "no network of any kind"
    pairs = lambda flag: [(a[i + 1], a[i + 2]) for i, x in enumerate(a) if x == flag]       # noqa: E731
    assert (str(pic), str(pic)) in pairs("--ro-bind"), "the file read-only, where it is"
    assert not pairs("--bind") and ("/etc", "/etc") not in pairs("--ro-bind"), "nothing writable, not the computer's /etc"
    env = dict(pairs("--setenv"))
    assert env["HOME"] == M.TOOL_HOME and "TMPDIR" not in env and "DISPLAY" not in env
    assert a[a.index("--dir") + 1] == M.TOOL_HOME
    assert a[a.index("--") + 1:] == [*M.EXIFTOOL, "-G1:4", "--", str(pic)]
    assert M.status(host)["sandbox"] == {"available": True, "why": ""}
    M._SANDBOX.clear()


def test_the_cleaner_gets_its_working_folder_and_a_short_tmpdir_in_the_sandbox(tmp_path):
    """mat2's cleaned copies and its temporary files land where they would (its working folder, bound where it is),
    and its temporary folder is bound at a short path as well, so its workers' sockets fit in 107 bytes."""
    deep = "Documents/" + "/".join(["a folder with a long name"] * 5)
    host = _with_bwrap(tmp_path, home_files={f"{deep}/a.jpg": "x"})
    seen = []

    def bwrap(argv):
        inner = list(argv)[list(argv).index("--") + 1:]
        if inner[0] == "mat2":                      # the probe around /usr/bin/true comes first
            seen.append(list(argv))
            Path(inner[-1]).with_name("a.cleaned.jpg").write_text("x")  # mat2 writes beside the copy it was given
        return CommandResult(tuple(argv), 0, "")
    host.runner.handlers["bwrap"] = bwrap
    pic = host.home / deep / "a.jpg"
    assert M.clean(host, pic, check_after=False).ok
    a = seen[0]
    pairs = lambda flag: [(a[i + 1], a[i + 2]) for i, x in enumerate(a) if x == flag]       # noqa: E731
    env = dict(pairs("--setenv"))
    assert env["TMPDIR"] == M.TOOL_TMP and len(M.TOOL_TMP) < 20, "short, whatever the real path is"
    tmp_bind = [src for src, dst in pairs("--bind") if dst == M.TOOL_TMP]
    assert len(tmp_bind) == 1 and Path(tmp_bind[0]).name.startswith(M.TMP_PREFIX)
    work = [src for src, dst in pairs("--bind") if src == dst]
    assert work and Path(tmp_bind[0]).parent == Path(work[0]), "the temporary folder is inside the working folder"
    assert (pic.parent / "a.cleaned.jpg").exists() and not os.path.exists(tmp_bind[0])
    M._SANDBOX.clear()


def test_without_bubblewrap_the_tools_run_as_before_and_the_panel_says_so(tmp_path):
    """Never at the cost of the tool itself: where bubblewrap can't run, exiftool and mat2 run as they did, and
    the panel says they do."""
    host = make_host(tmp_path, installed=("mat2", "exiftool"), home_files={"Pictures/a.jpg": "x"})
    M._SANDBOX.clear()
    def mat2(argv):
        Path(argv[-1]).with_name("a.cleaned.jpg").write_text("x")
        return CommandResult(tuple(argv), 0)
    host.runner.handlers["mat2"] = mat2
    pic = host.home / "Pictures/a.jpg"
    assert M.clean(host, pic, check_after=False).ok
    assert host.runner.calls[-1][0] == "mat2" and host.runner.envs[-1].get("TMPDIR")
    st = M.status(host)["sandbox"]
    assert st["available"] is False and "bubblewrap" in st["why"]
    M._SANDBOX.clear()
