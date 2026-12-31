"""What the general review of 2026-12-28 found in the file tools: a cleaned copy called clean that still said where the
video was made, a drive list taken for empty, a keyring not read."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import tarfile
import zipfile
from pathlib import Path

import pytest

from conftest import make_host
from daprivacyscanner.host import CommandResult
from daprivacyscanner.tools import metadata as M
from daprivacyscanner.tools import retire as RT
from daprivacyscanner.tools import verify as V
from test_retire import host as drives  # noqa: F401 - the fixture
from test_verify import needs_gpg, put, real_host, signer  # noqa: F401 - the fixture

MORE = "[minor] The ExtractEmbedded option may find more tags in the media data"
FILM = {"ExifTool:ExifToolVersion": 12.76, "Track1:HandlerType": "Video Track", "Track1:HandlerDescription": "VideoHandler"}
# as exiftool 12.76 gives them for copies mat2 0.13.4 had cleaned, without and with -ee (a GoPro's readings, a drone's
# subtitles)
GOPRO = {**FILM, "Track2:HandlerType": "NRT Metadata", "Track2:HandlerDescription": "GoPro MET", "Track2:MetaFormat": "gpmd"}
GOPRO_EE = {"Track2:SampleTime": "0 s", "Track2:SampleDuration": "1.00 s", "Track2:DeviceName": "HERO7 Black",
            "Track2:GPSLatitude": "47 deg 23' 51.76\" N", "Track2:GPSLongitude": "8 deg 32' 44.14\" E"}
WORDS = {**FILM, "Track2:HandlerType": "Subtitle", "Track2:HandlerDescription": "SubtitleHandler", "Track2:OtherFormat": "tx3g"}


def exiftool(plain, deep=None, code=0):
    """exiftool, answering `deep` (added) where it is asked with -ee."""
    def run(argv):
        ee = "-ee" in argv
        calls.append(ee)
        out = [{"SourceFile": f, **plain, **((deep or {}) if ee else {"Track2:Warning": MORE} if deep is not None else {})}
               for f in argv[argv.index("--") + 1:]]
        return CommandResult(argv, code if ee else 0, "" if ee and code else json.dumps(out))
    calls: list = []
    return run, calls


def video(tmp_path, plain, deep=None, code=0, name="trip.mp4"):
    host = make_host(tmp_path, home_files={name: "video"})
    host.runner.handlers["exiftool"], calls = exiftool(plain, deep, code)
    return host, host.home / name, calls


# ------------------------------------------------------------------ what a video recorded along with it

@pytest.mark.parametrize("plain, deep, says", [
    (GOPRO, GOPRO_EE, ["location", "device", "readings"]),
    (WORDS, {"Track2:Text": "F/2.8, SS 206.14, ISO 150, GPS (8.5455, 47.3977, 20), D 24.12m"}, ["location"]),
    (WORDS, {"Track2:Text": "[iso: 100] [latitude: 47.397700] [longtitude: 8.545500]"}, ["location"]),
    (WORDS, {"Track2:Text": "47.39770, 8.54550 120 m"}, ["location"]),
    (WORDS, {"Track2:Text": "Previously, in 1.5 minutes, 200 people..."}, []),              # a film's words
    ({**FILM, "Track3:HandlerType": "NRT Metadata", "Track3:MetaFormat": "fdsc"}, None, ["readings"]),
    ({**FILM, "Track3:HandlerType": "Camera Metadata"}, None, ["readings"]),
    ({**FILM, "Track3:HandlerType": "Time Code", "Track4:HandlerType": "Audio Track"}, None, []),
], ids=["a GoPro", "a drone", "a newer drone", "bare coordinates", "subtitles", "one exiftool can't read", "a 360 camera", "a film"])
def test_what_a_cleaned_video_still_records(tmp_path, plain, deep, says):
    """mat2 copies a video's tracks as they are, and exiftool reads a camera's only with -ee: the copy with the whole
    route in it was called clean, in the window, in the Outbox and in what is given to the browser."""
    host, path, calls = video(tmp_path, plain, deep)
    for meta in (M.show(host, path), M.show_many(host, [path])[0]):
        assert meta.telling() == says
        assert not any("ExtractEmbedded" in i.value or "Sample" in i.key for i in meta.items)
    # a track's words that say no place are all read, not the first alone
    again = [True, True] if deep and "Track2:Text" in deep and not says else [True]
    assert calls == ([False, *again] * 2 if deep is not None else [False, False])


def test_a_track_that_couldnt_be_read_is_warned_of(tmp_path):
    host, path, _ = video(tmp_path, WORDS, {}, code=124)                      # timed out, no answer
    meta = M.show(host, path)
    assert meta.telling() == ["readings"] and [i.value for i in meta.items if i.group == "readings"] == [M.UNREAD_TRACK]
    assert M.says(["location", "readings"]) == "where it was made and readings recorded along with the video"


def test_the_outbox_keeps_a_video_with_its_route_out_of_cleaned(tmp_path):
    host, path, _ = video(tmp_path, GOPRO, GOPRO_EE, name="Outbox/trip.mp4")
    host.environ["XDG_RUNTIME_DIR"] = str(tmp_path)

    def mat2(argv):
        for f in map(Path, argv[argv.index("--") + 1:]):
            M.cleaned_name(f).write_text("copied, tracks and all")
        return CommandResult(argv, 0)
    host.runner.handlers["mat2"] = mat2
    os.utime(path, (1, 1))
    run = M.run_outbox(host)
    assert run.cleaned == [] and "readings recorded along with the video" in run.not_cleaned[0][1]
    assert [p.name for p in (host.home / "Outbox/Not cleaned").iterdir()] == ["trip.mp4"]


# ------------------------------------------------------------------ what is inside a document or an archive

ZIP = {"ZIP:ZipModifyDate": "2026:12:28 10:21:58", "ZIP:ZipFileName": "[Content_Types].xml"}
INSIDE = """[+] Metadata for {0}:
  [++] Metadata for word/document.xml:
      date_time: 2026-12-28 10:21:58
  [++] Metadata for word/media/image1.jpeg:
      Artist: Jane Doe
      GPSLatitude: 47 deg 23' 51.72" N
      date_time: 2026-12-28 10:21:58
"""


def document(tmp_path, name, plain, shown):
    host = make_host(tmp_path, home_files={name: "x"})
    if name.endswith(".tar.gz"):
        with tarfile.open(host.home / name, "w:gz") as t:
            t.addfile(tarfile.TarInfo("a.txt"))
    elif not name.endswith(".pdf"):
        with zipfile.ZipFile(host.home / name, "w") as z:
            z.writestr("a.txt", "x")
    host.runner.handlers["exiftool"], _ = exiftool(plain)
    if shown is not None:
        host.runner.handlers["mat2"] = lambda argv: CommandResult(argv, 0, shown.format(*argv[argv.index("--") + 1:]))
    return host, host.home / name


@pytest.mark.parametrize("name, dates", [("report.docx", 0), ("photos.zip", 2), ("book.epub", 0), ("old.tar.gz", 2)])
def test_a_photo_inside_a_document_is_listed(tmp_path, name, dates):
    host, path = document(tmp_path, name, ZIP, INSIDE)
    for meta in (M.show(host, path), M.show_many(host, [path])[0]):
        assert meta.telling() == ["location", "people"]
        assert {i.member for i in meta.items if i.group == "location"} == {"word/media/image1.jpeg"}
        assert sum(i.key == "date_time" for i in meta.items) == dates


def test_a_cleaned_document_is_clean(tmp_path):
    host, path = document(tmp_path, "report.cleaned.docx", ZIP, "  No metadata found in {0}.\n")
    assert M.show(host, path).telling() == [] and M.show(host, path).error == ""


def test_what_is_inside_is_said_not_to_be_read_without_mat2(tmp_path):
    host, path = document(tmp_path, "report.docx", ZIP, None)
    assert "needs mat2" in M.show(host, path).error


def test_a_document_protected_with_a_password_wasnt_read(tmp_path):
    host, path = document(tmp_path, "locked.pdf", {
        "PDF:PDFVersion": 1.7, "PDF:Encryption": "Standard V2.3 (128-bit)",
        "ExifTool:Warning": "Document is password protected (use Password option)"}, None)
    assert (M.show(host, path).error, M.show(host, path).items) == (M.LOCKED, [])
    assert M.read_many(host, M.collect([path]))[0]["error"] == M.LOCKED


@pytest.mark.parametrize("tool", ["exiftool", "mat2"])
def test_who_wrote_a_documents_comments_is_said(tmp_path, tool):
    """mat2 leaves an OpenDocument file's comments as they are, names and all, and neither it nor exiftool says so."""
    host, path = document(tmp_path, "notes.cleaned.odt", {}, "  No metadata found in {0}.\n")
    if tool == "mat2":
        del host.runner.handlers["exiftool"]
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("content.xml", "<office:text xmlns:office='urn:oasis:names:tc:opendocument:xmlns:office:1.0' "
                                  "xmlns:dc='http://purl.org/dc/elements/1.1/' "
                                  "xmlns:text='urn:oasis:names:tc:opendocument:xmlns:text:1.0'>"
                                  "<dc:creator>Someone else</dc:creator><office:annotation office:name='c'>"
                                  "<dc:creator>Jane &amp; Co</dc:creator><text:p>x</text:p></office:annotation></office:text>")
    meta = M.show(host, path)
    # a name outside of a comment or a change isn't where OpenDocument puts one: said all the same
    assert [(i.value, i.group) for i in meta.items] == [("Someone else", "people"), ("Jane & Co", "people")]
    assert meta.telling() == ["people"]
    path.write_bytes(b"PK not really")
    meta = M.show(host, path)
    assert meta.items == [] and "couldn't be read" in meta.error and "couldn't be checked" in meta.not_clean()


def test_mat2s_log_isnt_put_in_the_window():
    said = M._failure(CommandResult((), 255, "", 'WARNING: The format of "/tmp/w/a.mp4" (video/mp4) has some mandatory metadata '
                                                 "fields.\nERROR: Something went wrong during the processing of /tmp/w/a.mp4: "
                                                 "Command '['/usr/bin/ffmpeg', '-i', '/tmp/w/a.mp4']' returned non-zero.\n"))
    assert "/tmp" not in said and "one of the file's tracks" in said


# ------------------------------------------------------------------ Retire a drive

def test_no_drive_is_listed_when_what_is_on_them_couldnt_be_read(drives):  # noqa: F811
    """No answer from lsblk was taken for drives with nothing on them: the one the system runs from had no "it can't be
    erased", and typing its name gave the commands."""
    name = next(d.name for d in RT.disks(drives) if d.system)
    assert RT.blocked(RT.find(drives, name))
    real = drives.runner.run
    drives.runner.run = lambda argv, *a, **k: CommandResult(tuple(argv), 1, "", "failed") if argv[0] == "lsblk" else real(argv, *a, **k)
    for ask in (lambda: RT.disks(drives), lambda: RT.guide(drives, name, name, from_start=False)):
        with pytest.raises(RT.Refused, match="can't tell which one this system runs from"):
            ask()


# ------------------------------------------------------------------ Verify a download

@needs_gpg
def test_a_keyring_kept_in_a_database_is_read(tmp_path, signer):  # noqa: F811
    """GnuPG's keyboxd keeps public keys in public-keys.d/pubring.db (its own table, read from a real one, 2.4.4), which
    gpgv can't open: the app said the key wasn't in the keyring."""
    home, _, sign = signer
    d = put(tmp_path, notes__txt=b"x")
    sign(d / "notes.txt")
    key = V.K.dearmor((tmp_path / "signer.asc").read_bytes())
    theirs = tmp_path / "theirs"
    (theirs / "public-keys.d").mkdir(parents=True)
    db = theirs / "public-keys.d/pubring.db"
    with sqlite3.connect(db) as c:
        c.execute("CREATE TABLE pubkey (ubid BLOB NOT NULL PRIMARY KEY, type INTEGER NOT NULL, ephemeral INTEGER NOT NULL "
                  "DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0, keyblob BLOB NOT NULL)")
        c.execute("INSERT INTO pubkey (ubid, type, keyblob) VALUES (?, 1, ?)", (b"a" * 20, key))
        c.execute("INSERT INTO pubkey (ubid, type, keyblob) VALUES (?, 2, ?)", (b"b" * 20, b"an X.509 certificate"))
    c.close()
    v = V.verify(real_host(tmp_path, GNUPGHOME=str(theirs)), d / "notes.txt")
    assert v.level == "signed" and v.signatures[0].source == "keyring"
    assert sorted(p.name for p in (theirs / "public-keys.d").iterdir()) == ["pubring.db"]
    db.write_bytes(b"not a database")
    v = V.verify(real_host(tmp_path, GNUPGHOME=str(theirs)), d / "notes.txt")
    assert v.level == "unchecked" and any("keyring" in n for n in map(str, v.notes))


@pytest.mark.skipif(not (shutil.which("exiftool") and shutil.which("mat2")), reason="needs exiftool and mat2")
def test_exiftool_lists_nothing_of_a_photo_in_an_archive_and_mat2_does(tmp_path):
    """The real tools, on an archive holding a PNG with an author."""
    import struct
    import zlib

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
           + chunk(b"tEXt", b"Author\0Jane Doe") + chunk(b"IDAT", zlib.compress(b"\0\0\0\0")) + chunk(b"IEND", b""))
    host = real_host(tmp_path)
    path = tmp_path / "photos.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("holiday/a.png", png)
    meta = M.show(host, path)
    assert "people" in meta.telling() and {i.member for i in meta.items if i.group == "people"} == {"holiday/a.png"}
