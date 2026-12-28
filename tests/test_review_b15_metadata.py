"""What the review of 777a024 found about cleaned copies: a video's later subtitles never looked at for a position, and
a check that failed taken for a copy with nothing left in it, everywhere a cleaned copy is handed on."""

from __future__ import annotations

import json
import os
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

from conftest import make_host
from daprivacyscanner.host import NOT_FOUND, TOO_LONG, CommandResult, SystemRunner
from daprivacyscanner.tools import browser as B
from daprivacyscanner.tools import metadata as M
from daprivacyscanner.tools import transfer as T
from test_browser_sandbox import host, installed_tor, old, own_locks  # noqa: F401 - the fixtures
from test_review_b14_tools import MORE, WORDS

GPS = ["GPS (8.5455, 47.3977, 20)", "GPS (8.5555, 47.3977, 20)"]
FILM = ["Previously, in 1.5 minutes, 200 people...", "The GPS is dead.", "At 10.30 we go: 3.14, 2.71", "- 42?\n- 42."]


def reads(subtitles, fails="", cut=""):
    """exiftool on a video with these subtitles, as 12.76 answers each way the app asks: one value of a name with
    -G1, every one numbered with -G1:4. `fails`: its exit (1, nothing printed) or "gone"; `cut`: its own warning."""
    def run(argv):
        calls.append(argv)
        if fails == "gone":
            return CommandResult(argv, NOT_FOUND, "", "exiftool: not found")
        if fails:
            return CommandResult(argv, 1, "", "")
        files = argv[argv.index("--") + 1:]
        if "-Text" in argv:
            said = {"Track2:Text" if i == 0 else f"Track2:Copy{i}:Text": s for i, s in enumerate(subtitles)}
        elif "-ee" in argv:
            said = {**WORDS, "Track2:Text": subtitles[0]}
        else:
            said = {**WORDS, "Track2:Warning": MORE}
        said.update({"ExifTool:Warning": cut} if cut else {})
        return CommandResult(argv, 0, json.dumps([{"SourceFile": f, **said} for f in files]))
    calls: list = []
    return run, calls


def copies(argv):
    """mat2, copying a video's tracks as they are."""
    files = [Path(f) for f in argv[argv.index("--") + 1:]]
    if "--show" in argv:
        return CommandResult(argv, 0, "".join(f"  No metadata found in {f}.\n" for f in files))
    for f in files:
        M.cleaned_name(f).write_text("copied, tracks and all")
    return CommandResult(argv, 0)


def a_video(tmp_path, exiftool, name="trip.mp4"):
    host = make_host(tmp_path, home_files={name: "video"}, env={"XDG_RUNTIME_DIR": str(tmp_path)})  # noqa: F811
    host.runner.handlers.update(mat2=copies, exiftool=exiftool)
    return host, host.home / name


# ------------------------------------------------------------------ every subtitle is looked at

@pytest.mark.parametrize("subtitles, says", [
    (["Waiting for signal", *GPS], ["location"]), (["Waiting for signal"] * 400 + GPS, ["location"]),
    ([*GPS, "Waiting for signal"], ["location"]), (FILM * 50, []),
    (["Wait", "N47.3977 E8.5455 120m"], ["location"]), (["Wait", "$GPRMC,081836,A,3751.65,S,14507.36,E"], ["location"]),
    (["Wait", "[latitude: 47.397700] [longtitude: 8.545500]"], ["location"]), (["Wait", "47° 23.862' N 8° 32.73' E"], ["location"]),
])
def test_a_position_in_a_later_subtitle_is_found(tmp_path, subtitles, says):
    """exiftool's JSON holds one value of a name: the first subtitle was the only one looked at."""
    host, path = a_video(tmp_path, reads(subtitles)[0])  # noqa: F811
    for meta in (M.show(host, path), M.show_many(host, [path])[0]):
        assert (meta.telling(), meta.error) == (says, "")
        assert not any("Copy" in i.key for i in meta.items)


@pytest.mark.parametrize("words", [
    "HOME(W: 109.318642, N: 40.769371) 2017.05.22 12:00:01\nGPS(W: 109.339287, N: 40.768574, 2371.76m)",
    "HOME (8.5455, 47.3977)", "GPS(E: 8.545500, N: 47.397700, 46.0m)", "GPS: N47.3977", "N:47.397700 E:8.545500", "+47.3977+008.5455/",
    "Lat N 47.39 Lon E 8.54", "LAT: 47.3977\nLONG: 8.5455", "47.397N, 8.545E", "8,5455 E / 47,3977 N", "47.397712, 8.545512",
    "-33.856784 151.215297", "47.39° N", "47 deg 23' 51.7\" N", "Latitude: 47.39", "F/2.8, ISO 100, GPS (8.5455, 47.3977, 15), D 24.26m",
    "$GNRMC,081836", "https://maps.example/?q=47.3977,8.5455",
    "2023-05-17,17:10:54,47.397742,8.545594,120.5", "Filmed at 47.397742, 8.545594.", "GPS: 4723.862N 00832.730E", "4723.8620,N,00832.7300,E",
    "N 47 23.862 E 008 32.730", "GPS 47 23 51 N 8 32 43 E", "A,47.397742,N,8.545594,E,0.0", "x=47.397742 y=8.545594", "GPS 47.4,8.5",
    "Lat47.397742 Lon8.545594", "LAT47.3977,LON8.5455", "loc 47.397 8.545", "47.397, 8.545", "00:01:02\n47.397,8.545,12", "47,397742 8,545594"])
def test_every_way_a_position_is_written(words):
    assert M._POSITION.search(words) and M._position_in(words)


@pytest.mark.parametrize("before", [0, 1, M.PIECE - 25, M.PIECE - 8, M.PIECE + M.OVERLAP - 12, 3 * M.PIECE - 3])
def test_a_position_is_found_wherever_it_is_in_a_long_text(before):
    assert M._position_in("." * before + " N47.3977 E8.5455 " + "." * 1000)
    assert not M._position_in("." * before + " He ran 3.257 miles " + "." * 1000)


@pytest.mark.parametrize("crafted", ["1.00000" + " " * 400_000 + "x", "1" * 400_000, "N1.000 " * 60_000, "lat 1.00 " * 45_000, "4723.862N " * 40_000])
def test_a_crafted_subtitle_doesnt_hold_the_app_up(crafted):
    """The time grew with the square of its spaces (30,000 of them: 10 s), and nothing else in the app ran meanwhile."""
    assert not M._position_in(crafted)


@pytest.mark.parametrize("words", [
    "The GPS is dead.", "GPS 4 wheels", "GPS\n- 42", "Custa e 10.000 euros", "E 10.000 pessoas?", "10.000, 20.000?", "US$ 10.000 e 20.000",
    "Mam 5 lat. 10.30 rano", "At 10.30 we go: 3.14, 2.71", "1.250.000, 2.500.000", "Latitude forty-seven", "He ran 3.257 miles, 4.5 hours",
    "N 5, E 7", "Home at 10.30", "It is 30 degrees, 40' of snow", "192.168.1.10, 10.0.0.1", "Track 1.2345", "+49 151 23456789"])
def test_a_films_words_are_no_position(words):
    assert not M._POSITION.search(words)


def test_subtitles_too_long_to_read_arent_said_to_hold_none(tmp_path):
    run, _ = reads(["Waiting for signal", *GPS])
    host, path = a_video(tmp_path, lambda argv: CommandResult(argv, TOO_LONG, "", "too long") if "-Text" in argv else run(argv))  # noqa: F811
    meta = M.show(host, path)
    assert meta.telling() == ["readings"] and (("Track2", M.UNREAD_TRACK) in [(i.key, i.value) for i in meta.items])


def test_a_program_that_says_more_than_is_kept_is_ended():
    talks = [sys.executable, "-c", "import sys\nwhile True: sys.stdout.write('x' * 1000)"]
    assert SystemRunner().run(talks, timeout=20, most=100_000).returncode == TOO_LONG
    quiet = [sys.executable, "-c", "import sys; print('é' * 10); print('no', file=sys.stderr); sys.exit(3)"]
    r = SystemRunner().run(quiet, timeout=20, most=100_000)
    assert (r.returncode, r.stdout, r.stderr) == (3, "é" * 10 + "\n", "no\n")


@pytest.mark.parametrize("cut", ["End of processing at large atom (LargeFileSupport not enabled)", "Truncated 'mdat' data",
                                 "Error reading 'moov' atom"])
def test_a_file_exiftool_stopped_in_is_said_to_be_read_in_part(tmp_path, cut):
    host, path = a_video(tmp_path, reads(["a film's words"], cut=cut)[0])  # noqa: F811
    meta = M.show(host, path)
    assert "Only a part of it could be read" in meta.error and "couldn't be checked" in meta.not_clean()


def test_exiftool_is_asked_to_read_the_whole_of_a_large_file(tmp_path):
    """Before version 13 it stops at the first part of a file over 4 GB unless told not to: a long video's tracks come
    after it."""
    run, calls = reads(["Waiting for signal", *GPS])
    host, path = a_video(tmp_path, run)  # noqa: F811
    M.show(host, path)
    assert len(calls) == 3 and all(c[1:3] == ("-api", "LargeFileSupport=1") for c in calls)


# ------------------------------------------------------------------ a check that failed isn't a clean copy

BROKEN = [("1", "couldn't be checked"), ("gone", "only be read with exiftool")]


@pytest.mark.parametrize("fails, says", BROKEN)
def test_a_copy_that_couldnt_be_checked_isnt_counted_as_clean(tmp_path, fails, says):
    host, path = a_video(tmp_path, reads(GPS, fails)[0])  # noqa: F811
    if fails == "gone":
        del host.runner.handlers["exiftool"]
    run = M.clean_many(host, M.collect([path]).files).to_dict(host)
    assert (run["cleaned"], run["failed"]) == (0, 0)
    assert [r["ok"] for r in run["results"]] == [True] and says in run["results"][0]["not_clean"]
    assert path.read_text() == "video"


@pytest.mark.parametrize("fails, says", BROKEN)
def test_the_outbox_keeps_a_copy_that_couldnt_be_checked_out_of_cleaned(tmp_path, fails, says):
    host, path = a_video(tmp_path, reads(GPS, fails)[0], "Outbox/trip.mp4")  # noqa: F811
    if fails == "gone":
        del host.runner.handlers["exiftool"]
    os.utime(path, (1, 1))
    run = M.run_outbox(host)
    assert run.cleaned == [] and says in run.not_cleaned[0][1] and "wasn't put in Cleaned" in run.not_cleaned[0][1]
    assert (host.home / "Outbox/Not cleaned/trip.mp4").read_text() == "video"
    assert not list((host.home / "Outbox").rglob("*.cleaned.*"))


@pytest.mark.parametrize("subtitles, fails, added", [
    (GPS, "", False), (["Waiting for signal", *GPS], "", False), (GPS, "1", False), (GPS, "gone", False), (FILM, "", True)])
def test_nothing_unchecked_is_given_to_a_browser_as_cleaned(host, tmp_path, request, subtitles, fails, added):  # noqa: F811
    """Add with cleaning, and the browser's own Outbox: the same answer as the Outbox's."""
    installed_tor(host)
    T.prepare(host, "tor-browser")
    host.runner.handlers.update(mat2=copies, exiftool=reads(subtitles, fails)[0])
    if fails == "gone":
        del host.runner.handlers["exiftool"]
    up = T.uploads_dir(host, "tor-browser")
    film = host.home / "trip.mp4"
    film.write_text("video")
    if added:
        assert T.add(host, "tor-browser", film, clean=True)["cleaned"]
        assert [p.name for p in up.iterdir()] == ["trip.mp4"]
        (up / "trip.mp4").unlink()
    else:
        with pytest.raises(T.TransferError, match="^trip.mp4: .*so it wasn't added"):
            T.add(host, "tor-browser", film, clean=True)
        assert list(up.iterdir()) == []
    assert film.read_text() == "video"
    assert B.default_outbox(host, B.BROWSERS["tor"])
    box = host.home / "TempBrowser/Outbox for Tor Browser"
    (box / "trip.mp4").write_text("video")
    old(box / "trip.mp4")
    T.forget_recent()
    from daprivacyscanner.tools import owner
    assert owner.claim(host, "TempBrowser", host.home / "TempBrowser")
    request.addfinalizer(lambda: owner.release(host, "TempBrowser"))
    B.run_outboxes(host)
    B.run_outboxes(host)
    assert [p.name for p in up.iterdir()] == (["trip.mp4"] if added else [])
    assert (box / ("Originals" if added else "Not cleaned") / "trip.mp4").read_text() == "video"


def test_a_picture_exiftool_couldnt_read_is_checked_by_mat2(tmp_path):
    """mat2 knows every kind it cleans: a copy exiftool fails on isn't refused where mat2 can say what is in it."""
    host, path = a_video(tmp_path, reads([], "1")[0], "a.jpg")  # noqa: F811
    assert M.show(host, path).not_clean() == ""
    host.runner.handlers["mat2"] = lambda argv: CommandResult(argv, 1, "", "Traceback")
    assert "couldn't be checked" in M.show(host, path).not_clean()


def test_a_video_inside_an_archive_is_to_be_looked_at_on_its_own(tmp_path):
    host, path = a_video(tmp_path, reads([])[0], "trip.zip")  # noqa: F811
    host.runner.handlers["exiftool"] = lambda argv: CommandResult(argv, 0, json.dumps([{"SourceFile": argv[-1]}]))
    for inside, clean in (("a.jpg", True), ("a.mp4", False)):
        with zipfile.ZipFile(path, "w") as z:
            z.writestr(f"trip/{inside}", "x")
        assert (M.show(host, path).not_clean() == "") is clean
    assert "a.mp4, a video inside it" in M.show(host, path).not_clean()


@pytest.mark.parametrize("name, said", [
    ("a.tar", {"ExifTool:Warning": "Unsupported file type", "File:FileType": "TAR"}),
    ("a.tar.bz2", {"ExifTool:Warning": "Unsupported file type", "File:FileType": "BZ2"}),
    ("a.tar.xz", {"ExifTool:Error": "Unknown file type"}), ("a.tgz", {"File:FileType": "GZIP"})])
def test_an_archive_exiftool_doesnt_know_is_checked_by_mat2(tmp_path, name, said):
    """What exiftool 12.76 answers for each kind of tar: none could ever be handed on as clean."""
    host, path = a_video(tmp_path, reads([])[0], name)  # noqa: F811
    host.runner.handlers["exiftool"] = lambda argv: CommandResult(argv, int("ExifTool:Error" in said),
                                                                  json.dumps([{"SourceFile": argv[-1], **said}]))
    (tmp_path / "a.jpg").write_text("x")
    path.unlink()
    with tarfile.open(path, "w") as t:
        t.add(tmp_path / "a.jpg", "a.jpg")
    assert M.show(host, path).not_clean() == "" == M.show_many(host, [path])[0].not_clean()
    host.runner.handlers["mat2"] = lambda argv: CommandResult(argv, 1, "", "Traceback")
    assert "couldn't be checked" in M.show(host, path).not_clean()


def test_a_copy_nobody_looked_at_isnt_clean():
    assert M.CleanResult(Path("/h/a.jpg"), True, Path("/h/a.cleaned.jpg")).to_dict()["not_clean"]
    assert M.CleanResult(Path("/h/a.jpg"), False, message="no").to_dict()["not_clean"] == ""
