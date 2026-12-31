"""Remove metadata (docs/TECHNICAL.md, Tools): what a file carries besides what you see in it (where a photo
was taken, who wrote a document, which camera or computer made it, with what software, when), and a
cleaned copy made with mat2 beside it. The original is never changed.

Reading uses exiftool when it is installed (`-json`: every tag, grouped), else mat2's own list (`mat2 --show`).
exiftool alone misses two things. What a video records second by second in a track of its own (a GoPro's or a drone's
position) it only reads when asked again, with `-ee` (`_exiftool`), and mat2 copies those tracks as they are: without
it a cleaned copy that still held the whole route looked clean. And what is inside a document or an archive (a photo in
a .docx, with where it was taken) it doesn't open at all: mat2 lists that (`_inside`). Neither lists whom the comments
and changes in a document name, which mat2 often leaves: `authors.py` reads those. A cleaned copy is read again
the same way, and called clean only when that reading was complete and found nothing telling (`not_clean`): a reader
that failed, stopped part of the way or isn't installed says so (`FileMeta.error`), here, in the Outbox and before
anything goes to a browser. Cleaning is mat2 only: exiftool
can't clean every format (in a PDF its edits can be undone), mat2 can. Both are the host's programs; neither is
bundled.

mat2 (0.15, read from its source): `--show` prints "[+] Metadata for FILE:" then "    key: value"
lines (a nested file of an archive or document gets "[++] Metadata for MEMBER:" and two more spaces),
or "  No metadata found in FILE."; problems are "[-] ..." lines. Cleaning writes FILE.cleaned.EXT
beside the original (FILE.cleaned.tar.gz for a .tar.gz); a copy there counts only when the run that made
it ended well (`_mat2_each`: a crash leaves one behind). For a PDF, the normal mode redraws every
page as an image (text can no longer be selected or searched); --lightweight redraws the pages
keeping their text, and removes less.

Many files and folders (`collect`, `show_many`, `clean_many`): the user may choose files, folders or
both. A folder is walked without following links or entering other mounts, hidden files left out
unless asked, at most MAX_FILES files. Both programs take many files in one call, so they are run in
batches (perl's and python's start-up would otherwise dominate). mat2 decides what it can clean by
the file name's type (mimetypes.guess_type, libmat2/parser_factory.py), and `mat2 --list` prints those
types with their extensions: `cleanable` tells beforehand, from the name, as mat2 will. A file chosen
on its own is cleaned beside itself, as above; the files of a chosen folder go into a new folder beside
it, "NAME (cleaned)", with the same subfolders and only the cleaned copies (a file mat2 can't clean
is left out and listed, so nothing in it passes for clean). They are cleaned from copies in a hidden
working folder inside that new folder (no extended attributes copied: browsers keep a download's
address in one), so mat2 never writes into the user's folder; a file chosen on its own from a copy in
a hidden folder beside it. Each copy is read from the file the listing saw, a folder's never through
a link (`_working_copy`).

The Outbox: `run_outbox` cleans every file put in ~/Outbox into ~/Outbox/Cleaned and moves the
original to ~/Outbox/Originals (nothing is deleted); a file mat2 can't clean goes to
~/Outbox/Not cleaned. A user path unit runs it (`daprivacyscanner --outbox`) when files arrive."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import itertools
import json
import math
import os
import re
import secrets
import shutil
import signal
import stat
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Iterator, NamedTuple

from .. import trees
from ..host import CANT_RUN, CommandResult, Host, NoAnswer, Stopped as HostStopped
from . import authors

MAX_VALUE = 300
TIMEOUT = 300

# what each kind of tag gives away, first match wins (tag names, case-insensitive)
GROUPS = [
    ("location", "Where it was made", re.compile(r"gps|location|latitude|longitude|altitude|city|country|"
                                                r"sub-?location|province|state$|geo", re.I)),
    ("people", "Who made or edited it", re.compile(r"author|creator$|artist|owner|by-?line|last-?modified-?by|"
                                                  r"company|manager|contributor|publisher|rights|copyright(?!-?flag)|"
                                                  r"initials|user-?name|^user$|writer|editor|xpauthor", re.I)),
    ("device", "The camera, phone or computer", re.compile(r"^make$|model|serial|lens|camera|host-?computer|"
                                                          r"device|uniquecameramodel|bodyserial|imageuniqueid", re.I)),
    ("software", "Software that made or edited it", re.compile(r"software|producer|creatortool|creator-?tool|"
                                                              r"application|app-?version|generator|history|"
                                                              r"template|encoder|writing-?app", re.I)),
    # tracks of a video that are neither picture, sound nor words (_tracks): no tag's name tells them
    ("readings", "Recorded along with the video", re.compile(r"(?!)")),
    ("dates", "Dates and times", re.compile(r"date|time|created|modified|printed", re.I)),
    ("text", "Titles, comments and descriptions", re.compile(r"comment|description|title|subject|keyword|"
                                                            r"caption|headline|notes?$|label|instructions", re.I)),
]
GROUP_TITLES = {g: t for g, t, _ in GROUPS} | {"other": "Other"}
# exiftool groups that describe the file on disk or exiftool itself, not what the file carries
EXIFTOOL_SKIP_GROUPS = {"System", "ExifTool", "Composite"}
WARN_GROUPS = ("location", "people", "device", "readings")
# a format's own names for its parts, which every file of its kind carries (a video track's "VideoHandler", a codec's
# name; mat2 fills them in as standard data), and what a book calls its parts for a reader's menu ("Cover", "Table of
# Contents", in the <guide> of EPUB 2: mat2 leaves them): text, but nobody's title or comment
FORMAT_TEXT = re.compile(r"(handler|codec)-?description$|^(?:Package)?(?:GuideReference|ToursTour(?:Site)?)Title$", re.I)
SAYS = {"location": "where it was made", "people": "who made it", "device": "the device",
        "text": "a title, comment or description", "readings": "readings recorded along with the video"}
# what a video is made of, as exiftool names a track's kind (QuickTime.pm, HandlerType); any other holds data recorded
# along with it: a camera's or drone's position, speed and direction, a phone's motion
FILM_TRACKS = {"Video Track", "Audio Track", "Subtitle", "Subpicture", "Text", "Closed Caption", "Time Code", "Picture",
               "Hint Track", "Clock Reference", "Object Descriptor", "Scene Description"}
_TRACK_KIND = re.compile(r"^Track\d+:HandlerType$")
_TRACK_TEXT = re.compile(r"^Track\d+:Text$")
# A drone writes its position as subtitles ("GPS (8.5455, 47.3977, 20)", "HOME(W: 109.318642, N: 40.769371)",
# "[latitude: 47.39] [longtitude: 8.54]"), some cameras as N47.3977 E8.5455, +47.3977+008.5455/, degrees and minutes, a
# line of numbers alone, or a receiver's own sentences ($GPRMC; 4723.862N 00832.730E). A film's words that only speak of a
# GPS, a price ("e 10.000") or two numbers aren't one: a number counts with a pair to it and a word or letters that say
# what they are, or with four decimals and another such beside it. Nothing in it repeats without a limit
_NUMBER, _EXACT = r"[-+]?\d{1,3}[.,]\d{1,9}", r"[-+]?\d{1,3}\.\d{4,}"
_NS, _EW = (rf"(?:(?<![^\W_])[{x}]\W{{0,2}}\d{{1,3}}[.,]\d{{3,9}}\s?°?|\d{{1,3}}[.,]\d{{3,9}}\W{{0,3}}[{x}](?![^\W_]))" for x in ("NS", "EW"))
_MINUTES = r"\d{1,3}\W{1,3}\d{1,2}(?:[.,]\d{1,6}|\W{1,3}\d{1,2}(?:[.,]\d{1,6})?)"      # 47 23.862, 47 23 51
_END = r"(?![^\W\d_])"                            # of a word: a number may follow it at once ("Lat47.3977")
_POSITION = re.compile(
    rf"(?i:\b(?:GPS|HOME|geo|pos(?:ition)?|loc(?:ation)?|coord\w{{0,8}}){_END}\W{{0,4}}(?:[NSEW]\W{{0,3}})?(?:{_EXACT}|{_NUMBER}\s?[,;/ ]\s?{_NUMBER}))"
    rf"|(?i:\b(?:latitude|longt?itude){_END}\W{{0,4}}(?:[NSEW]\W{{0,3}})?{_NUMBER})"
    rf"|(?i:\blat{_END}\W{{0,4}}(?:[NS]\W{{0,3}})?{_NUMBER}.{{0,12}}?\b(?:lon|lng|long){_END}\W{{0,4}}(?:[EW]\W{{0,3}})?{_NUMBER})"
    rf"|(?i:\b(?:lat|lon|lng){_END}\W{{0,4}}(?:[NSEW]\W{{0,3}})?{_EXACT})"
    rf"|{_NS}\W{{0,4}}{_EW}|{_EW}\W{{0,4}}{_NS}"
    rf"|(?<![\d.]){_EXACT}[^\d]{{1,12}}{_EXACT}(?!\d|\.\d)|(?<![\d.,])\d{{1,3}},\d{{4,9}}[;/| ]{{1,4}}-?\d{{1,3}},\d{{4,9}}(?![\d.])"
    r"|(?:^|\n)[\d\s.,;:/|+-]{0,40}?(?<![\d.])\d{1,3}\.\d{3,9}\s{0,4}[,;/| ]\s{0,4}[-+]?\d{1,3}\.\d{3,9}[\d\s.,;:/|+-]{0,80}(?:$|\n)"
    rf"|(?<![^\W_])[NS]\W{{0,2}}{_MINUTES}\W{{0,4}}[EW]\W{{0,2}}{_MINUTES}|(?<!\d){_MINUTES}\W{{0,3}}[NS]\W{{0,3}}{_MINUTES}\W{{0,3}}[EW](?![^\W_])"
    r"|(?<!\d)\d{4}\.\d{2,9}\W{0,2}[NS]\W{0,3}\d{5}\.\d{2,9}\W{0,2}[EW](?![^\W_])"
    r"|(?<!\d)[-+]\d{2,6}\.\d{2,9}[-+]\d{3,7}\.\d{2,9}"
    r"|\d{1,3}\s?(?:°|deg)\s?\d{1,2}(?:[.,]\d{1,9})?\s?['′’]|\d{1,3}[.,]\d{2,9}\s?°\s?[NSEW]\b"
    r"|\$G[A-Z](?:RMC|GGA|GLL|GNS)\b", re.S)
PIECE, OVERLAP = 1 << 16, 1 << 9                  # of a text looked through for a position at a time: Python runs nothing else while it does
_COPY = re.compile(r":Copy\d+(?=:)")              # -G1:4 numbers a tag that comes again: "Track2:Copy1:Text"
_MORE = re.compile(r"ExtractEmbedded option may find more tags in the media data")      # exiftool's, where `-ee` finds more
# exiftool's warnings that it stopped part of the way: what comes after isn't among what it lists
_CUT_SHORT = re.compile(r"end of processing|stopped parsing|truncated|corrupt|error (?:reading|processing)|seek error|"
                        r"processing (?:aborted|only the first)|invalid (?:atom|chunk|extended)|incorrect riff", re.I)
# what exiftool is asked with every time. LargeFileSupport: without it, versions before 13 stop at the first part of a
# file larger than 4 GB, and a long video's tracks, listed after it, were never seen
EXIFTOOL = ("exiftool", "-api", "LargeFileSupport=1", "-json", "-a", "-s", "-q")
TEXT_MOST = 32 << 20                             # of a video's subtitles, read for a position; longer ones aren't read
# what exiftool says of an archive of a kind it doesn't read (.tar, .tar.bz2: a warning; .tar.xz: an error), and mat2 does
_NOT_ITS_KIND = re.compile(r"^(unsupported|unknown) file type", re.I)
_LOCKED = re.compile(r"password.protected|encrypted", re.I)
LOCKED = "It is protected with a password, so what it carries couldn't be read."
UNREAD_TRACK = "couldn't be read"
# the kinds of file that hold others, which mat2 opens (libmat2/office.py, epub.py, archive.py)
CONTAINERS = authors.KINDS
ARCHIVES = re.compile(r"\.(zip|tar|t(gz|az|z|bz2?|xz)|tar\.(gz|bz2|xz))$", re.I)
VIDEOS = re.compile(r"\.(mp4|m4v|mpg4|mov|qt|3gp|3g2|insv|360|avi|wmv|asf|mkv|webm|mts|m2ts|mpg|mpeg)$", re.I)
NO_VIDEO_READER = ("What a video records along with it (its position, a camera's readings) can only be read with exiftool, "
                   "which isn't installed.")
LISTING_TIME = 120.0                             # seconds what is in a document or an archive may take to read (authors.look)
# what to do about a name mat2 leaves, by what it is listed as (authors.py). LibreOffice saves a workbook without the
# folder Excel had written in it (tried, 24.2)
ADVICE = {authors.COMMENT: "accept its tracked changes and delete its comments", authors.CHANGE: "accept its tracked changes and "
          "delete its comments", authors.FOLDER: "save it again with LibreOffice", authors.PLACE: "change the links, fields, "
          "formulas and picture descriptions in it that name a folder of yours", authors.SCENARIO: "clear the comments of its "
          "scenarios (their Properties, in LibreOffice's Navigator)", authors.PAGE: "take the author out of the head of its pages, "
          "and out of its contents, with a program that edits books (Sigil, or Calibre's editor)"}
FOLDERS = (authors.FOLDER, authors.PLACE)
EXIFTOOL_SKIP_TAGS = {"SampleTime", "SampleDuration", "SourceFile", "FileType", "FileTypeExtension", "MIMEType",
                      "ExifByteOrder", "ImageWidth", "ImageHeight", "EncodingProcess", "BitsPerSample", "ColorComponents", "YCbCrSubSampling",
                      "CurrentIPTCDigest"}
SKIP_NAMES = re.compile(r"(^\.|\.part$|\.crdownload$|\.download$|\.tmp$|~$|\.swp$)", re.I)
OUTBOX, CLEANED, ORIGINALS, NOT_CLEANED = "Outbox", "Cleaned", "Originals", "Not cleaned"
OWN_FOLDERS = (CLEANED, ORIGINALS, NOT_CLEANED)


@dataclass
class Item:
    key: str
    value: str
    group: str
    member: str = ""               # inside an archive or document: which member


@dataclass
class FileMeta:
    path: Path
    items: list[Item] = field(default_factory=list)
    tool: str = ""                 # "exiftool" or "mat2"
    error: str = ""
    supported: bool = True         # mat2 knows the format (when mat2 read it)

    def to_dict(self) -> dict:
        groups: dict[str, list] = {}
        for it in self.items:
            groups.setdefault(it.group, []).append({"key": it.key, "value": it.value, "member": it.member})
        order = [g for g, _, _ in GROUPS] + ["other"]
        return {"path": str(self.path), "name": self.path.name, "tool": self.tool, "error": self.error,
                "supported": self.supported, "count": len(self.items),
                "groups": [{"id": g, "title": GROUP_TITLES[g], "items": groups[g]} for g in order if g in groups]}

    def telling(self) -> list[str]:
        """The groups worth a look before it is shared, in GROUPS' order: where it was made, who made it, the device,
        what a camera recorded along with the video (WARN_GROUPS), and a title, comment or description with something
        in it. What the check after cleaning warns of: the page above the rest, and the Outbox, where nobody looks, by
        not counting the copy as cleaned."""
        found = {it.group for it in self.items if it.group in WARN_GROUPS or (
            it.group == "text" and it.value.strip() and not FORMAT_TEXT.search(it.key.split(":")[-1]))}
        return [g for g, _, _ in GROUPS if g in found]

    def not_clean(self) -> str:
        """Why the cleaned copy this was read from isn't passed on as clean, or "": what it still says (`telling`), or
        that it couldn't be checked, a reader having failed, stopped part of the way or not being installed (`error`).
        The one answer for everything that hands a cleaned copy on. No full stop: the caller says what it did."""
        left = self.telling()
        if left:
            todo = list(dict.fromkeys(ADVICE[it.key] for it in self.items if it.key in ADVICE))
            folders = all(it.key in FOLDERS for it in self.items if it.group == "people")
            said = says(left, {"people": "a folder it was saved in or links to"} if folders else {})
            return f"Its cleaned copy still says {said}: mat2 couldn't remove all of it" + (
                f" ({' and '.join(todo)}, then clean it again)" if todo else "")
        if self.error:
            return "What its cleaned copy still carries couldn't be checked (" + self.error.rstrip(". ") + ")"
        return ""

    def summary(self, rel: str = "", root: Path | None = None, cleanable: bool | None = None) -> dict:
        """What the page lists for each of many files: each group's count and its first few items (the
        rest on request, `to_dict` of a `show`); `warn`, a group `telling` names."""
        groups: dict[str, list[Item]] = {}
        for it in self.items:
            groups.setdefault(it.group, []).append(it)
        order = [g for g, _, _ in GROUPS] + ["other"]
        if not self.supported:
            cleanable = False
        warn = set(self.telling())
        return {"path": str(self.path), "name": self.path.name, "rel": rel or self.path.name,
                "root": str(root) if root else None, "tool": self.tool, "error": self.error,
                "supported": self.supported, "cleanable": cleanable, "count": len(self.items),
                "groups": [{"id": g, "title": GROUP_TITLES[g], "count": len(groups[g]), "warn": g in warn,
                            "sample": [{"key": it.key, "value": it.value, "member": it.member}
                                       for it in groups[g][:SAMPLES if g in WARN_GROUPS else 2]]}
                           for g in order if g in groups]}


def group_of(key: str, member: str = "", tool: str = "exiftool") -> str:
    # a PDF's Creator is the program that made it: exiftool's PDF:Creator, mat2's bare "creator" at the top (a PDF's
    # metadata; inside a document's member it is a person, as dc:creator is)
    if key == "PDF:Creator" or (tool == "mat2" and key == "creator" and not member):
        return "software"
    bare = key.split(":")[-1]
    return next((g for g, _, rx in GROUPS if rx.search(bare)), "other")


def _short(v) -> str:
    s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
    s = "".join(ch for ch in s if ch.isprintable())
    return s if len(s) <= MAX_VALUE else s[:MAX_VALUE] + "…"


def parse_exiftool(out: str) -> list[Item]:
    """`exiftool -json -G1 -a -s` output: one object per file, keys "Group:Tag"."""
    return [it for items, _ in parse_exiftool_files(out).values() for it in items]


def parse_exiftool_files(out: str) -> dict[str, tuple[list[Item], str]]:
    """The same for many files: {SourceFile: (items, exiftool's error about it)}."""
    try:
        data = json.loads(out)
    except ValueError:
        return {}
    files: dict[str, tuple[list[Item], str]] = {}
    for obj in data if isinstance(data, list) else []:
        if not isinstance(obj, dict):
            continue
        items, short, seen = [], "", set()
        for k, v in obj.items():
            grp, _, tag = _COPY.sub("", k).rpartition(":")
            if tag == "Warning" and _CUT_SHORT.search(str(v)):
                short = short or str(v)
            if grp in EXIFTOOL_SKIP_GROUPS or tag in EXIFTOOL_SKIP_TAGS or (grp == "File" and tag.startswith("File")):
                continue
            key = f"{grp}:{tag}" if grp else tag
            if tag == "Warning" and _MORE.search(str(v)):
                continue                                                    # _exiftool reads it again
            if (key, str(v)) in seen:                                       # the same thing said twice
                continue
            seen.add((key, str(v)))
            group = group_of(key)
            if _TRACK_KIND.match(key) and v not in FILM_TRACKS:
                group = "readings"
            elif _TRACK_TEXT.match(key) and _POSITION.search(str(v)):
                group = "location"
            items.append(Item(key, _short(v), group))
        error = str(obj.get("ExifTool:Error") or obj.get("Error") or "")
        warning = str(obj.get("ExifTool:Warning") or obj.get("Warning") or "")
        if _LOCKED.search(warning):
            files[str(obj.get("SourceFile", ""))] = ([], LOCKED)              # its version and its limits are all it shows
            continue
        files[str(obj.get("SourceFile", ""))] = (items, _short(error) if error else
                                                 f"Only a part of it could be read ({_short(short)})." if short else
                                                 "" if items else _short(warning))
    return files


def _tracks_unread(out: str) -> dict[str, list[str]]:
    """The files exiftool says it would find more in when asked with `-ee`: {SourceFile: the tracks it means}."""
    try:
        data = json.loads(out)
    except ValueError:
        return {}
    found = {str(o.get("SourceFile", "")): [_COPY.sub("", k).rpartition(":")[0] for k, v in o.items()
                                            if k.endswith("Warning") and _MORE.search(str(v))]
             for o in data if isinstance(o, dict)} \
        if isinstance(data, list) else {}
    return {f: tracks for f, tracks in found.items() if tracks}


def _exiftool(host: Host, paths: list[Path], timeout: float = TIMEOUT,
              stop=None) -> tuple[CommandResult, dict[str, tuple[list[Item], str]]]:
    """exiftool on `paths`, in one run, and again with `-ee` on those of them with a track it says holds more (a
    camera's readings, a drone's subtitles): a second run, since `-ee` reads a video of gigabytes from one end to the
    other where there is nothing of the kind. One value of each tag comes back however many there are (thousands, in a
    long video): enough where the tag itself tells, but of a track's words only what they say does (`_words`). A track
    that couldn't be read then either is listed as that, among what `telling` warns of. The first run numbers a tag that
    comes again (-G1:4): JSON holds one value of a name, and the note that a track holds more was lost behind another."""
    r = run_tool(host, [*EXIFTOOL, "-G1:4", "--", *map(str, paths)], read=list(paths), timeout=timeout, stop=stop)
    got = _answered(r)
    unread = _tracks_unread(r.stdout)
    again = [p for p in paths if str(p) in unread and str(p) in got]
    if again:
        deep = run_tool(host, [*EXIFTOOL, "-G1", "-ee", "--", *map(str, again)], read=again, timeout=timeout, stop=stop)
        found, left = _answered(deep), _tracks_unread(deep.stdout)
        _words(host, [p for p in again if any(_TRACK_TEXT.match(i.key) for i in found.get(str(p), ([], ""))[0])], found,
               timeout, stop)
        for p in map(str, again):
            if p in found and p not in left:
                got[p] = found[p]
            else:
                items, error = got[p]
                got[p] = (items + [Item(t or "Track", UNREAD_TRACK, "readings") for t in unread[p]], error)
    return r, got


def _answered(r: CommandResult) -> dict[str, tuple[list[Item], str]]:
    """What exiftool said of each file; nothing when it failed without saying of which file, as its list can't be
    trusted to be whole then."""
    got = parse_exiftool_files(r.stdout)
    return got if r.ok or any(error for _, error in got.values()) else {}


def _words(host: Host, paths: list[Path], found: dict[str, tuple[list[Item], str]], timeout: float, stop=None) -> None:
    """Every subtitle of these videos looked at for a position, added to what was `found` of each: a drone's come one a
    second or more, after a "Waiting for signal", and only the first had been looked at. A track whose words couldn't
    all be read, or say more than TEXT_MOST, is listed as one that couldn't be."""
    for p in paths:
        items, error = found[str(p)]
        if any(i.group == "location" for i in items):
            continue
        r = run_tool(host, [*EXIFTOOL, "-G1:4", "-ee", "-Text", "--", str(p)], read=[p], timeout=timeout, stop=stop,
                     most=TEXT_MOST)
        try:
            data = json.loads(r.stdout) if r.ok else None
        except ValueError:
            data = None
        said = [(_COPY.sub("", k), str(v)) for k, v in data[0].items() if k != "SourceFile"] \
            if isinstance(data, list) and data and isinstance(data[0], dict) else []
        if not said:
            items = items + [Item(i.key.split(":")[0], UNREAD_TRACK, "readings") for i in items if _TRACK_TEXT.match(i.key)]
        hit = next(((k, v) for k, v in said if _TRACK_TEXT.match(k) and _position_in(v)), None)
        found[str(p)] = (items + ([Item(hit[0], _short(hit[1]), "location")] if hit else []), error)


def _position_in(text: str) -> bool:
    """Whether a text says where. In pieces, for the rest of the app to go on in between: a file can hold one of 32 MB."""
    for at in range(0, len(text), PIECE):
        end = at + PIECE + OVERLAP
        hit = _POSITION.search(text, at, end)
        # one that ends where the piece does may be cut short there: the next piece has it whole
        if hit and (hit.end() < end or end >= len(text)):
            return True
    return False


def _look_inside(path: Path, stop=None) -> authors.Inside:
    """What a document or an archive has in it, and whom its documents name (authors.py): exiftool lists neither, nor
    does mat2, which leaves many of the names in its cleaned copy."""
    def check() -> None:
        if stop is not None and stop():
            raise Stopped()
    return authors.look(path, LISTING_TIME, check)


def _mat2_shown(host: Host, paths: list[Path], stop=None) -> dict[Path, tuple[list[Item], bool, str]]:
    """What mat2 lists of each file: (items, whether it knows the format, its complaint). One it said nothing of in a
    run of several is asked about on its own, as is each of a run that failed, which can list a part of what is in one;
    one it says nothing of then either, or fails on again, couldn't be read."""
    if not paths:
        return {}
    r = run_tool(host, ["mat2", "--show", "--", *map(str, paths)], read=paths, timeout=TIMEOUT + 10 * len(paths), stop=stop)
    said = r.stdout + r.stderr
    if len(paths) == 1:
        items, supported, error = parse_mat2_show(said, str(paths[0]))
        # it exits with success whatever it finds, and complains in words: a failed run stopped part of the way
        if not _SPOKE.search(said) or not r.ok:
            error = error or "mat2 couldn't read it" + (f" ({_failure(r)})" if _failure(r) else "") + "."
        return {paths[0]: (items, supported, error)}
    shown = parse_mat2_show_files(said, [str(p) for p in paths]) if r.ok else {}
    out = {p: shown[str(p)] for p in paths if str(p) in shown}
    for p in paths:
        if p not in out:
            out.update(_mat2_shown(host, [p], stop))
    return out


def _inside(host: Host, metas: list[FileMeta], stop=None) -> None:
    """What exiftool doesn't open: the files in a document or an archive, as mat2 lists them, added to what it read of
    each (`metas`); whom the comments and changes in a document name, which neither lists (_look_inside); and a video in
    one, whose own tracks neither reads there."""
    mat2 = host.runner.which("mat2")
    seen: dict[Path, authors.Inside] = {}
    for m in metas:
        if CONTAINERS.search(m.path.name) and m.error != LOCKED:
            seen[m.path] = got = _look_inside(m.path, stop)
            m.items += [Item(what, _short(who), "other" if what == authors.PRINTER else "people", part) for what, who, part in got.people]

    def unread(m: FileMeta) -> str:
        part = seen[m.path].unread
        said = "What is inside it couldn't be read to its end" if part == m.path.name else (
            f"{_short(part)}, inside it, couldn't be read to its end, so whom it names isn't known")
        return "" if not part else said + (": unpack it, and clean what is in it." if ARCHIVES.search(m.path.name) else ".")
    # what exiftool couldn't read, mat2 may (it knows every kind it cleans): a video's tracks it can't
    failed = [m for m in metas if m.tool == "exiftool" and m.error and m.error != LOCKED
              and not CONTAINERS.search(m.path.name) and not VIDEOS.search(m.path.name)] if mat2 else []
    for p, (items, supported, said) in _mat2_shown(host, [m.path for m in failed], stop).items():
        m = next(m for m in failed if m.path == p)
        if supported and not said:
            have = {it.value for it in m.items}
            m.items, m.error = m.items + [it for it in items if it.value not in have], ""
    for m in metas:
        if m.tool == "mat2" and VIDEOS.search(m.path.name):
            m.error = m.error or NO_VIDEO_READER
    todo = [m for m in metas if CONTAINERS.search(m.path.name) and m.error != LOCKED]
    if todo and not mat2:
        for m in todo:
            m.error = m.error or unread(m) or ("What is inside it (a document's pictures, an archive's files) wasn't read: that needs "
                                  "mat2, which isn't installed.")
        return
    shown = _mat2_shown(host, [m.path for m in todo if m.tool == "exiftool"], stop)
    for m in todo:
        items, supported, said = shown.get(m.path, (m.items, m.supported, m.error))
        video = next((n for n in [*seen[m.path].names, *(it.member for it in items)] if VIDEOS.search(n)), None)
        if m.path in shown:
            have = {it.value for it in m.items}
            # the dates of a document's own parts say nothing its own date doesn't
            m.items += [it for it in items if it.member and it.value not in have
                        and not (it.key == "date_time" and not ARCHIVES.search(m.path.name))]
        if supported:
            if ARCHIVES.search(m.path.name) and _NOT_ITS_KIND.search(m.error):
                m.error = ""
            m.error = m.error or said or unread(m) or (
                f"{os.path.basename(video)}, a video inside it, may have recorded its position or a camera's readings, which "
                "can't be read in there: look at it, and clean it, on its own." if video else "")


# mat2 said something of a file, whatever it calls it (a name with control characters isn't printed as given)
_SPOKE = re.compile(r"^\s*(?:\[\++\] Metadata for |No metadata found|\[-\] )", re.M)
_SHOW_HEAD = re.compile(r"^\[(\++)\] Metadata for (.*):$")


def parse_mat2_show(out: str, filename: str) -> tuple[list[Item], bool, str]:
    """(items, whether mat2 supports the format, its complaint) from `mat2 --show FILE`."""
    items, member, error, raw = [], "", "", ""
    for line in out.splitlines():
        m = _SHOW_HEAD.match(line.strip())
        if m:
            member = "" if len(m.group(1)) == 1 else m.group(2)
            continue
        if line.startswith("[-] "):
            raw = line[4:].strip()
            error = _sentence(raw, filename)                              # in words of the app's own, without the path
            continue
        if "No metadata found" in line:
            continue
        k, sep, v = line.strip().partition(": ")
        if sep and k:
            items.append(Item(k, _short(v), group_of(k, member, "mat2"), member))
    return items, "is not supported" not in raw, error


def parse_mat2_show_files(out: str, paths: list[str]) -> dict[str, tuple[list[Item], bool, str]]:
    """`mat2 --show A B C`: {path: (items, supported, complaint)} for each of `paths` mat2 spoke of.
    mat2 names each file as it was given (in no particular order); a file whose name it couldn't print
    as given (control characters) is left out, to be read on its own."""
    known = set(paths)
    longest = sorted(paths, key=len, reverse=True)
    out_: dict[str, tuple[list[Item], bool, str]] = {}
    cur, member = None, ""
    for line in out.splitlines():
        s = line.strip()
        m = _SHOW_HEAD.match(s)
        if m:
            if len(m.group(1)) == 1:
                cur, member = (m.group(2) if m.group(2) in known else None), ""
                if cur is not None:
                    out_.setdefault(cur, ([], True, ""))
            else:
                member = m.group(2)
            continue
        if line.startswith("[-] "):
            body = line[4:].strip()
            p = next((n for n in longest if body.startswith(n) or f" {n}" in body), None)
            if p is not None:
                said = _sentence(body, p)                                    # the page shows the file's name beside it
                out_[p] = (out_.get(p, ([], True, ""))[0], "is not supported" not in body, said)
            cur = None
            continue
        if line.startswith("  No metadata found in ") and not line.startswith("   "):
            name = s[len("No metadata found in "):-1]
            if name in known:
                out_.setdefault(name, ([], True, ""))
            cur = None
            continue
        if cur is not None and "No metadata found" not in line:
            k, sep, v = s.partition(": ")
            if sep and k:
                out_[cur][0].append(Item(k, _short(v), group_of(k, member, "mat2"), member))
    return out_


def show(host: Host, path: Path, stop=None) -> FileMeta:
    """What the file carries. Reads it; changes nothing. The reader runs in a sandbox (`run_tool`): it parses
    whatever the file holds. `stop()`: as run_tool's."""
    path = Path(path)
    if host.runner.which("exiftool"):
        r, got = _exiftool(host, [path], stop=stop)
        items, error = next(iter(got.values()), ([], (r.stderr or "").strip()[:300] or "exiftool couldn't read it."))
        meta = FileMeta(path, items, "exiftool", error=error)
        _inside(host, [meta], stop)
        return meta
    if host.runner.which("mat2"):
        items, supported, error = _mat2_shown(host, [path], stop)[path]
        meta = FileMeta(path, items, "mat2", error=error, supported=supported)
        _inside(host, [meta], stop)
        return meta
    return FileMeta(path, [], "", error="Reading metadata needs exiftool or mat2, and neither is installed.")


def cleaned_name(path: Path) -> Path:
    """Where mat2 writes the cleaned copy: photo.jpg -> photo.cleaned.jpg (a .tar.gz keeps both)."""
    stem, ext = os.path.splitext(str(path))
    if stem.endswith(".tar") and len(stem) > 4:
        stem, ext = stem[:-4], ".tar" + ext
    return Path(stem + ".cleaned" + ext)


@dataclass
class CleanResult:
    path: Path
    ok: bool
    output: Path | None = None
    message: str = ""
    remaining: FileMeta | None = None

    def not_clean(self) -> str:
        return not_clean(self.remaining)

    def to_dict(self) -> dict:
        return {"path": str(self.path), "name": self.path.name, "ok": self.ok, "not_clean": self.not_clean() if self.ok else "",
                "output": str(self.output) if self.output else None,
                "output_name": self.output.name if self.output else None, "message": self.message,
                "remaining": self.remaining.to_dict() if self.remaining else None}


TMP_PREFIX = ".daprivacyscanner-mat2-"

# exiftool and mat2 parse whatever the file holds, and the files they are given are the ones nobody vouches for: a
# download from the browser in memory, anything dropped in the Outbox (cleaned without being asked), a stranger's
# photo. exiftool is perl with a long history of its own (CVE-2021-22204 ran a command from a DjVu file's metadata),
# and mat2 pulls in poppler, GdkPixbuf, mutagen and ffmpeg's libraries. So both run in a sandbox like View offline…'s
# (the review of 2026-11-12): no network, no home folder, no display, no session bus, /usr read-only, an /etc of its
# own holding only what programs read, the files to read bound read-only one by one (not their folder: nothing else
# of it is there), and only the app's own working folder writable, at a short path of its own. One sandbox per run,
# as the batches are. Where bubblewrap can't run here they run as before, and the panel and the result say so.
TOOL_HOME = "/home/user"                 # an empty folder in the sandbox: perl and python write nothing there
TOOL_TMP = "/tmp/work"                   # the working folder, bound: short, so mat2's workers' sockets fit in 107 bytes
# bubblewrap's path (or "") -> (why a tool can't be sandboxed here, or None; whether that is lasting; until when it is
# kept, monotonic). A lasting answer is kept for the session: it is asked for every batch.
_SANDBOX: dict[str, tuple[str | None, bool, float]] = {}
UNSURE_KEPT = 60.0                       # seconds a probe that couldn't tell (it timed out) is taken at its word


def _sandbox_state(host: Host) -> tuple[str | None, bool]:
    """(why exiftool and mat2 can't be run in a sandbox here, or None; whether that is lasting). A probe that timed
    out or couldn't start bubblewrap says nothing of whether a sandbox can be made: it isn't kept for the session, as
    it was (every tool then ran unsandboxed until the app was started again), and isn't a reason to run unsandboxed
    (run_tool refuses then)."""
    from . import sandbox
    key = sandbox.program(host, sandbox.BWRAP) or ""
    now = time.monotonic()
    got = _SANDBOX.get(key)
    if got is None or now >= got[2]:
        why, lasting = sandbox.probe_result(host) if key else ("bubblewrap (bwrap) isn't installed.", True)
        got = (why, lasting, float("inf") if lasting else now + UNSURE_KEPT)
        _SANDBOX[key] = got
    return got[0], got[1]


def sandbox_why(host: Host) -> str | None:
    """Why exiftool and mat2 can't be run in a sandbox here, or None."""
    return _sandbox_state(host)[0]


def sandboxed_argv(host: Host, argv: list[str], read: list[Path], write: list[Path], tmp: Path | None,
                   etc: Path) -> list[str]:
    """`argv` in the tools' sandbox. Everything is bound where it really is, so the tools name files as the app
    does and what they write lands where it would: `read` (the files to read) read-only, `write` (the app's own
    working folders) writable, and `tmp` (mat2's temporary folder, inside one of them) again at TOOL_TMP, which
    is short enough for its workers' sockets whatever the real path is. The sandbox's own /etc is written in
    `etc`. Without `tmp`, TMPDIR is the sandbox's own /tmp, in memory (mat2 --show unpacks an archive there:
    on its own it would use the computer's /tmp, on the disk)."""
    from . import sandbox
    a = [sandbox._need(host, sandbox.BWRAP), "--die-with-parent", *sandbox.namespaces(False),
         *sandbox.system(host, etc=False),
         *sandbox.app_etc(host, sandbox.identity_files(etc, None), resolv=False),
         "--perms", "0700", "--dir", TOOL_HOME]
    for folder in dict.fromkeys(str(p) for p in write):
        a += ["--bind", folder, folder]
    for path in dict.fromkeys(str(p) for p in read):
        a += ["--ro-bind", path, path]
    env = {"HOME": TOOL_HOME, "PATH": "/usr/local/bin:/usr/bin:/bin", "LC_ALL": "C", "LANG": "C"}
    if tmp is not None:
        a += ["--bind", str(tmp), TOOL_TMP]
        env["TMPDIR"] = TOOL_TMP
    for k, v in env.items():
        a += ["--setenv", k, v]
    return a + ["--chdir", TOOL_HOME, "--", *argv]


def run_tool(host: Host, argv: list[str], read: list[Path], write: list[Path] | None = None, tmp: Path | None = None,
             env: dict | None = None, timeout: float = TIMEOUT, stop=None, most: int | None = None):
    """exiftool or mat2 on files the app doesn't vouch for, in the sandbox above where it can be built; as before
    where it can't (`sandbox_why`), with `env` (mat2's TMPDIR) as its own; never unsandboxed because the probe
    couldn't tell (a failed run instead, said). The sandbox's own /etc goes in a folder in the runtime folder, else
    beside the working folder, and is removed afterwards. `stop()` true ends the tool at once (Stopped): a batch of
    40 files took up to 700 s (exiftool) or 1,500 s (mat2), and Stop waited for it. `most`: host.run's."""
    if stop is not None and stop():
        raise Stopped()
    why, lasting = _sandbox_state(host)
    try:
        if why and not lasting:
            return CommandResult(tuple(argv), CANT_RUN, "", f"Its sandbox couldn't be checked ({why}), so it wasn't "
                                                            "run: try again in a moment.")
        if why:
            return host.run(*argv, timeout=timeout, env=env or None, stop=stop, most=most)
        base = host.environ.get("XDG_RUNTIME_DIR")
        where = base if base and os.path.isdir(base) else (str(write[0]) if write else None)
        try:
            etc = Path(tempfile.mkdtemp(prefix=".daprivacyscanner-etc-", dir=where))
        except OSError:
            return host.run(*argv, timeout=timeout, env=env or None, stop=stop, most=most)
        try:
            return host.run(*sandboxed_argv(host, argv, read, write or [], tmp, etc), timeout=timeout, stop=stop,
                            most=most)
        finally:
            shutil.rmtree(etc, ignore_errors=True)
    except HostStopped as e:
        if isinstance(e, Stopped):
            raise
        raise Stopped() from None


@contextlib.contextmanager
def _tmp_beside(folder: Path, runtime: str | None = None):
    """mat2's temporary files in a hidden folder of the app's own beside what it cleans, on that file's filesystem
    (the RAM disk, for the browser's files), removed afterwards: left to itself it writes them to /tmp, on the disk on
    Debian, Ubuntu and Mint, and a document's parts (an office file's or EPUB's every member, a PDF's pages as images,
    an audio file's cover) would stay there in free space after it deletes them (mat2 0.15: archive.py, pdf.py,
    audio.py). Yields (the folder itself, the environment to add); (None, {}) where the folder can't be written to
    (mat2's own default then).

    mat2 reaches that folder by a short name, a link in `runtime` ($XDG_RUNTIME_DIR, the user's own and in memory): with
    Python 3.14 its worker processes start through a socket made in TMPDIR, and a socket's path may be 107 bytes at
    most, which a hidden folder beside a file in some folder of the user's soon exceeds (mat2 then failed with
    "AF_UNIX path too long": seen on CachyOS, Python 3.14.7, mat2 0.15). The files still land beside what is cleaned.
    In the sandbox (run_tool) the folder is bound at TOOL_TMP instead, which is short on its own; the link is for a
    run without one."""
    try:
        tmp = Path(tempfile.mkdtemp(prefix=TMP_PREFIX, dir=folder))
    except OSError:
        yield None, {}
        return
    link = None
    if runtime and os.path.isdir(runtime):
        try:
            link = Path(tempfile.mktemp(prefix="dps-", dir=runtime))      # a name only: the link is made, never a file
            os.symlink(tmp, link)
        except OSError:
            link = None
    try:
        yield tmp, {"TMPDIR": str(link or tmp)}
    finally:
        if link is not None:
            with contextlib.suppress(OSError):
                os.unlink(link)
        shutil.rmtree(tmp, ignore_errors=True)


def says(groups: list[str], instead: dict[str, str] | None = None) -> str:
    """What `FileMeta.telling` found, in words: "where it was made and who made it". `instead`: other words for a group."""
    words = [(instead or {}).get(g) or SAYS[g] for g in groups]
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1]


def not_clean(remaining: FileMeta | None) -> str:
    """FileMeta.not_clean of what was read of a cleaned copy; one that was never read isn't clean either."""
    return remaining.not_clean() if remaining is not None else "What its cleaned copy still carries wasn't checked"


def clean(host: Host, path: Path, lightweight: bool = False, check_after: bool = True, stop=None) -> CleanResult:
    """A cleaned copy beside the file, made by mat2. Never overwrites anything: refuses when the
    copy's name is taken. Its callers (the Outbox, the browser tool) give it a working copy of their
    own that its owner may write to, as `_working_copy`'s. `stop()` true ends mat2 at once (Stopped), and its copy
    isn't kept."""
    path = Path(path)
    if not host.runner.which("mat2"):
        return CleanResult(path, False, message="Cleaning needs mat2, which isn't installed.")
    out = cleaned_name(path)
    if out.exists() or out.is_symlink():
        return CleanResult(path, False, message=f"{out.name} is already there: rename or delete it first, so it "
                                                "isn't overwritten.")
    if not os.access(path.parent, os.W_OK | os.X_OK):
        return CleanResult(path, False, message=cant_write(host, path.parent))
    ok, said = _mat2_each(host, lightweight, [path], stop)[path]
    if not ok:
        return CleanResult(path, False, message=said)
    res = CleanResult(path, True, out, said)
    if check_after:
        try:
            res.remaining = show(host, out, stop)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(out)                  # stopped, or failed, before it was checked: not handed on as cleaned
            raise
    return res


# ------------------------------------------------------------------ many files and folders

MAX_FILES = 5000
BATCH = 40
SAMPLES = 3
CLEANED_FOLDER = "{name} (cleaned)"
WORK_PREFIX = ".daprivacyscanner-cleaning-"
UNFINISHED = re.compile(r"(\.part|\.crdownload|\.download|\.partial)$", re.I)


class Stopped(HostStopped):
    """The user stopped it. `run`: what a clean-up had done by then (kept, and listed). A host.Stopped: the tools'
    commands end at once (host.run's `stop`)."""
    run: "CleanRun | None" = None


class Replaced(Exception):
    """A file to clean isn't the one that was listed any more, or was written to since."""

    def __str__(self) -> str:
        return ("It isn't the file that was listed any more: something changed it, or replaced it (with a link perhaps), so it wasn't cleaned. "
                "Look at it again to clean it as it is now.")


@dataclass
class Chosen:
    """A file to read or clean: chosen on its own (root None) or found in the folder `root`."""
    path: Path
    root: Path | None = None
    ident: tuple[int, ...] | None = None     # what it was when it was listed (trees.stamp: a memory card's files have no lasting number)

    @property
    def rel(self) -> str:
        return str(self.path.relative_to(self.root)) if self.root else self.path.name


@dataclass
class Selection:
    files: list[Chosen] = field(default_factory=list)
    folders: list[Path] = field(default_factory=list)
    skipped: dict[str, int] = field(default_factory=dict)    # why -> how many (files, or folders when they are)
    truncated: bool = False                                  # MAX_FILES reached: the rest isn't listed

    def skip(self, why: str) -> None:
        self.skipped[why] = self.skipped.get(why, 0) + 1

    def to_dict(self, host: Host) -> dict:
        return {"files": len(self.files), "folders": [host.display(f) for f in self.folders],
                "skipped": dict(self.skipped), "truncated": self.truncated, "limit": MAX_FILES}


def _mount_points() -> set[str]:
    try:
        with open("/proc/self/mounts", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return set()
    return {re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), ln.split()[1]) for ln in lines if len(ln.split()) > 1}


def collect(paths: list[Path], hidden: bool = False, limit: int = MAX_FILES, stop=None) -> Selection:
    """The files to work on: each file chosen, and every file in each folder chosen and its
    subfolders (sorted, a folder's files before its subfolders), without following links or entering
    another mount, hidden names (and the app's own working folders) left out unless `hidden`,
    unfinished downloads always. The same file reached twice counts once. Stops at `limit`; `stop()` true ends it
    (Stopped), looked at for every name: a walk of 5,000 files never looked at it."""
    sel = Selection()

    def check() -> None:
        if stop is not None and stop():
            raise Stopped()
    seen: set[tuple[int, int]] = set()
    mounts = _mount_points()

    def add(p: Path, root: Path | None, st: os.stat_result) -> bool:
        if (st.st_dev, st.st_ino) in seen:
            return True
        if len(sel.files) >= limit:
            sel.truncated = True
            return False
        seen.add((st.st_dev, st.st_ino))
        sel.files.append(Chosen(p, root, trees.stamp(st)))
        return True

    def walk(d: Path, root: Path, depth: int) -> bool:
        check()
        try:
            with os.scandir(d) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            sel.skip("unreadable")
            return True
        subdirs = []
        for e in entries:
            check()
            if e.name.startswith(WORK_PREFIX) or (e.name.startswith(".") and not hidden):
                sel.skip("hidden")
                continue
            try:
                if e.is_symlink():
                    sel.skip("links")
                    continue
                st = e.stat(follow_symlinks=False)
            except OSError:
                sel.skip("unreadable")
                continue
            if stat.S_ISDIR(st.st_mode):
                subdirs.append(e)
            elif not stat.S_ISREG(st.st_mode):
                sel.skip("special")
            elif UNFINISHED.search(e.name):
                sel.skip("unfinished")
            elif not os.access(e.path, os.R_OK):
                sel.skip("unreadable")
            elif not add(Path(e.path), root, st):
                return False
        for e in subdirs:
            if os.path.realpath(e.path) in mounts:
                sel.skip("other_disks")
            elif depth >= 64:
                sel.skip("too_deep")
            elif not walk(Path(e.path), root, depth + 1):
                return False
        return True

    for p in paths:
        check()
        p = Path(p)
        try:
            st = os.stat(p)
        except OSError:
            sel.skip("unreadable")
            continue
        if stat.S_ISDIR(st.st_mode):
            sel.folders.append(p)
            if not walk(p, p, 0):
                break
        elif stat.S_ISREG(st.st_mode):
            if not add(p, None, st):
                break
        else:
            sel.skip("special")
    return sel


def mat2_formats(host: Host, stop=None) -> set[str] | None:
    """The extensions mat2 cleans (`mat2 --list`: "  - image/jpeg (.jpe, .jpeg, .jpg)"), or None when
    there is no mat2 or no list."""
    if not host.runner.which("mat2"):
        return None
    try:
        r = host.run("mat2", "--list", timeout=60, stop=stop)
    except HostStopped:
        raise Stopped() from None
    exts = {x.strip().lower() for m in re.finditer(r"\(([^)]*)\)", r.stdout) for x in m.group(1).split(",")}
    exts = {x for x in exts if x.startswith(".")}
    return exts or None


def cleanable(name: str, formats: set[str] | None) -> bool | None:
    """Whether mat2 will clean a file of this name (it goes by the name's type), None when unknown."""
    if formats is None:
        return None
    low = name.lower()
    if re.search(r"\.tar\.(gz|bz2|xz)$", low):
        return ".tar" in formats
    return os.path.splitext(low)[1] in formats


def show_many(host: Host, paths: list[Path], progress=None, stop=None) -> list[FileMeta]:
    """`show` for many files, in batches: exiftool's JSON names each file, mat2 too. A file a batch
    didn't account for is read on its own. `progress(done, path)` after each batch; `stop()` true
    ends it at once, the batch under way included (Stopped)."""
    exiftool, mat2 = host.runner.which("exiftool"), host.runner.which("mat2")
    out: list[FileMeta] = []
    for i in range(0, len(paths), BATCH):
        if stop is not None and stop():
            raise Stopped()
        batch = [Path(p) for p in paths[i:i + BATCH]]
        if exiftool:
            # one sandbox for the batch, with the batch's files read-only in it (run_tool)
            r, got = _exiftool(host, batch, TIMEOUT + 10 * len(batch), stop)
            read = {p: FileMeta(p, got[str(p)][0], "exiftool", error=got[str(p)][1]) for p in batch if str(p) in got}
            _inside(host, list(read.values()), stop)
            out += [read[p] if p in read else show(host, p, stop) for p in batch]
        elif mat2:
            read = {p: FileMeta(p, items, "mat2", error=error, supported=supported)
                    for p, (items, supported, error) in _mat2_shown(host, batch, stop).items()}
            _inside(host, list(read.values()), stop)
            out += [read[p] for p in batch]
        else:
            out += [show(host, p, stop) for p in batch]
        if progress is not None:
            progress(len(out), batch[-1])
    return out


def read_many(host: Host, sel: Selection, progress=None, stop=None) -> list[dict]:
    """Each chosen file's `summary`, in the selection's order."""
    formats = mat2_formats(host, stop)
    metas = show_many(host, [c.path for c in sel.files], progress, stop)
    return [m.summary(c.rel, c.root, cleanable(c.path.name, formats)) for c, m in zip(sel.files, metas)]


def output_folder(folder: Path) -> Path:
    """Where a folder's cleaned copies go: "NAME (cleaned)" beside it, or "NAME (cleaned 2)"… when that
    is taken: never into a folder that is already there."""
    folder = Path(folder)
    for n in range(1, 1000):
        name = CLEANED_FOLDER.format(name=folder.name) if n == 1 else f"{folder.name} (cleaned {n})"
        target = folder.parent / name
        if not (target.exists() or target.is_symlink()):
            return target
    raise OSError(f"There are too many folders named like {folder.name} (cleaned) already.")


@dataclass
class Cleaned:
    chosen: Chosen
    ok: bool
    output: Path | None = None
    message: str = ""
    remaining: FileMeta | None = None


@dataclass
class CleanRun:
    results: list[Cleaned] = field(default_factory=list)
    outputs: dict[Path, Path | None] = field(default_factory=dict)      # chosen folder -> its cleaned folder

    def to_dict(self, host: Host) -> dict:
        return {
            "results": [{"path": str(r.chosen.path), "name": r.chosen.path.name, "rel": r.chosen.rel,
                         "root": str(r.chosen.root) if r.chosen.root else None, "ok": r.ok,
                         "output": host.display(r.output) if r.output else None,
                         "output_name": r.output.name if r.output else None, "message": r.message,
                         "not_clean": not_clean(r.remaining) if r.ok else "",
                         "remaining": r.remaining.summary(r.chosen.rel) if r.remaining else None}
                        for r in self.results],
            "folders": [{"folder": host.display(f), "output": host.display(o) if o else None, "output_path": str(o) if o else None}
                        for f, o in self.outputs.items()],
            "cleaned": sum(r.ok and not not_clean(r.remaining) for r in self.results), "failed": sum(not r.ok for r in self.results)}


def _sentence(line: str, path: str) -> str:
    """One of mat2's "[-] …" lines about `path` as a sentence of the app's own. mat2's are half sentences that name
    the file (the page shows its name beside them), some lowercase and ending in a colon with nothing after it
    ("something went wrong when cleaning broken.jpg:", when the file can't be parsed)."""
    p = re.escape(path)

    def detail(rest: str) -> str:
        rest = rest.strip().rstrip(":").strip().replace(path, os.path.basename(path)).rstrip(".")
        return f" ({rest})" if rest else ""

    m = re.fullmatch(rf"something went wrong when (?:cleaning|processing) {p}:\s*(.*)", line, re.S | re.I)
    if m:
        return ("mat2 couldn't read it: it may be damaged, or not the kind of file its name says"
                + detail(m.group(1)) + ".")
    m = re.fullmatch(rf"{p}'s format \((.*)\) is not supported", line, re.S)
    if m:
        return f"mat2 can't clean this kind of file ({m.group(1)})." if m.group(1).strip() else \
            "mat2 can't clean this kind of file."
    m = re.fullmatch(rf"{p} can't be cleaned:\s*(.*)", line, re.S)
    if m:
        return "mat2 couldn't clean it" + detail(m.group(1)) + "."
    if re.fullmatch(rf"{p} doesn't exist\.", line):
        return "It is no longer there."
    if re.fullmatch(rf"{p} is not a regular file\.", line):
        return "It isn't a regular file."
    if re.fullmatch(rf"{p} is not .*\.", line, re.S):              # "is not r nor e nor a…": mat2 0.13's own slip
        return "It can't be read."
    said = line.replace(path, os.path.basename(path)).strip().rstrip(":").strip().rstrip(".")
    return (said[:1].upper() + said[1:] + ".") if said else ""


def _sentences(text: str, path: str) -> list[str]:
    """mat2's complaints about `path`, as sentences (_sentence)."""
    out = [_sentence(ln[4:].strip(), path) for ln in text.splitlines() if ln.startswith("[-] ") and path in ln]
    return [s for s in dict.fromkeys(out) if s]


def _problems(text: str, path: str) -> str:
    return " ".join(_sentences(text, path))


def cant_write(host: Host, folder: Path) -> str:
    return f"You can't write to {host.display(folder)}, where the cleaned copy would go."


def _mat2(host: Host, lightweight: bool, files: list[Path], stop=None):
    """mat2 on the app's own working copies, in the sandbox (`run_tool`): their folders are the only writable
    thing in it, so its cleaned copies and its temporary files land where they would."""
    with _tmp_beside(files[0].parent, host.environ.get("XDG_RUNTIME_DIR")) as (tmp, env):
        return run_tool(host, ["mat2", *(["--lightweight"] if lightweight else []), "--", *map(str, files)],
                        read=[], write=[f.parent for f in files], tmp=tmp, env=env,
                        timeout=TIMEOUT + 30 * len(files), stop=stop)


def _failure(r) -> str:
    """Why a run of mat2 on one file failed, when it didn't complain of it ("[-] …"). Its own log lines name the
    working copy's path and the whole ffmpeg command: the reason is said without them."""
    said = (r.stderr or r.stdout).strip()
    if re.search(r"^ERROR: .*ffmpeg", said, re.M):
        return ("mat2 couldn't clean it: ffmpeg, which it uses for videos, couldn't copy one of the file's tracks (a camera's "
                "time code or its recorded data, often).")
    said = "\n".join(ln for ln in said.splitlines() if not ln.startswith("WARNING: ")) or said
    if "Traceback (most recent call last)" in said:                 # mat2 itself failed: its last line says how
        said = "mat2 stopped with an error: " + said.splitlines()[-1].strip()
    return said[:300]


def _mat2_each(host: Host, lightweight: bool, files: list[Path], stop=None) -> dict[Path, tuple[bool, str]]:
    """mat2 on `files`, in as few runs as can be trusted: {file: (whether its cleaned copy, `cleaned_name`, is there
    and can be trusted, what mat2 said of it)}. mat2's exit status is the run's (0 only when it cleaned every file,
    each in a process of its own), and a run that failed names the file only when mat2 complained of it ("[-] …"): a
    crash (a traceback) or a cleaner that gives up silently names none, and leaves a copy that looks cleaned. mat2 0.13
    to 0.15 crash on a read-only MP3, OGG or FLAC, whose copy they can't open for writing, leaving it with every tag,
    and on a binary PPM, leaving an empty one. So nothing a failed run made is kept: the files it complained of failed,
    and the others are cleaned again, together while mat2 names a file to blame, else one at a time. `stop()` true
    ends it at once, between those runs too (Stopped): the copies a stopped run made are removed by its caller."""
    verdicts: dict[Path, tuple[bool, str]] = {}
    runs = [list(files)]
    while runs:
        if stop is not None and stop():
            raise Stopped()
        batch = runs.pop(0)
        r = _mat2(host, lightweight, batch, stop)
        text, again = r.stdout + r.stderr, []
        for f in batch:
            out, said = cleaned_name(f), _problems(text, str(f))
            if r.ok and out.is_file() and not out.is_symlink():
                verdicts[f] = (True, said)
                continue
            with contextlib.suppress(OSError):
                os.unlink(out)                                      # what a failed run left there isn't clean
            if r.ok or said or len(batch) == 1:
                verdicts[f] = (False, said or (_failure(r) if len(batch) == 1 else "")
                               or "mat2 didn't make a cleaned copy.")
            else:
                again.append(f)
        if again:
            runs += [again] if len(again) < len(batch) else [[f] for f in again]
    return verdicts


def _working_copy(c: Chosen, folder: Path, follow: bool = False, stop=None) -> Path:
    """A copy of `c`'s file in `folder`, one of the app's own, for mat2: it is never given the file itself. Read from a
    descriptor of the file the listing saw, as it was then (`Chosen.ident`), a folder's file opened without
    following a link (`follow` for one chosen on its own: a link the user chose is theirs): a program can replace a
    listed file, or a folder on the way, with a link before its batch comes (the browser, in its Downloads, at any
    time), and mat2 followed it, so the cleaned copy of whatever it pointed to went into the cleaned folder, which the
    browser sees. Contents and permissions only: no extended attributes (browsers keep a download's address in one).
    The copy is its owner's to read and write, whatever the file's mode: mat2 0.13 to 0.15 clean an MP3, OGG or FLAC
    by copying it, mode and all, and writing to that copy, and crashed on a read-only one. Replaced when it isn't
    that regular file any more, or is written to before the copy is whole. `stop()` is looked at every MiB (Stopped, the part copied removed): a video of
    gigabytes, or a file on a slow share, was copied to its end."""
    try:
        fd = os.open(c.path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | (0 if follow else os.O_NOFOLLOW))
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise Replaced() from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (c.ident is not None and trees.stamp(st) != c.ident):
            raise Replaced()
        copy = folder / c.path.name
        out = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            with open(fd, "rb", closefd=False) as src, open(out, "wb") as dst:
                while chunk := src.read(1 << 20):
                    if stop is not None and stop():
                        raise Stopped()
                    dst.write(chunk)
                    # (one that something goes on writing to would never end; some filesystems say 0 bytes of a file they don't know the size of)
                    if dst.tell() > st.st_size and os.fstat(fd).st_size != st.st_size:
                        raise Replaced()
                now = os.fstat(fd)
                if (now.st_size, now.st_mtime_ns) != (st.st_size, st.st_mtime_ns) or dst.tell() < st.st_size:
                    raise Replaced()
                os.fchmod(dst.fileno(), (stat.S_IMODE(st.st_mode) & 0o777) | stat.S_IRUSR | stat.S_IWUSR)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(copy)
            raise
    finally:
        os.close(fd)
    return copy


def _on_browser_disk(host: Host, near: Path) -> bool:
    """Whether a file or folder is on ~/TempBrowser, the browser's RAM disk, on its own filesystem: its working copies
    and mat2's temporary files then go in a folder of the app's at the disk's top, which no sandbox is given
    (_stage_for_browser; the owner's decision of 2026-11-05). Beside the file, or inside the cleaned folder, is where
    the browser's sandbox can write (its Downloads, its profile): it could swap the app's copy, or a part mat2
    unpacked, for a link just before mat2 opened it."""
    from . import ramdisk
    top = os.path.realpath(ramdisk.folder(host, ramdisk.BROWSER))
    real = os.path.realpath(near)
    if not real.startswith(top + "/") or not ramdisk.mounted(host, ramdisk.BROWSER):
        return False
    try:                                         # not another filesystem mounted inside it
        return os.stat(real if os.path.isdir(real) else os.path.dirname(real)).st_dev == os.stat(top).st_dev
    except OSError:
        return False


def _stage_for_browser(host: Host) -> Path:
    """A new folder of the app's at ~/TempBrowser's top, opened without following links (transfer._stage)."""
    from . import transfer
    path, fd = transfer._stage(host, ".cleaning-")
    os.close(fd)
    return path


def clean_many(host: Host, files: list[Chosen], lightweight: bool = False, progress=None, stop=None,
               check_after: bool = True, run: CleanRun | None = None) -> CleanRun:
    """Cleaned copies of `files`: beside each file chosen on its own (as `clean`), and for the files of
    a chosen folder, into a new folder beside it (`output_folder`) with the same subfolders. A file mat2
    can't clean gets no copy. `progress(done, path)`; `stop()` true ends it at once (Stopped, with what was
    cleaned before kept and listed in `run`): mat2 is ended, and nothing of the batch it was on is kept, its working
    copies removed. Before, Stop was looked at only between batches of 40, which took up to 1,500 s, and the batch's
    copies were written after it. `run`: the caller's own CleanRun to fill (the server lists it when it lets go of a
    clean-up that doesn't end)."""
    run = run if run is not None else CleanRun()
    if not host.runner.which("mat2"):
        run.results = [Cleaned(c, False, message="Cleaning needs mat2, which isn't installed.") for c in files]
        return run
    done = 0

    def tick(batch):
        nonlocal done
        done += len(batch)
        if progress is not None:
            progress(done, batch[-1].path)

    def check():
        if stop is not None and stop():
            raise Stopped()

    singles = [c for c in files if c.root is None]
    stage: list[Path] = []                     # the browser's RAM disk's staging folder, made at its first file there
    try:
        for i in range(0, len(singles), BATCH):
            if stop is not None and stop():
                raise _stopped(run)
            _clean_singles(host, singles[i:i + BATCH], lightweight, run, stage, stop)
            tick(singles[i:i + BATCH])
    except Stopped:
        raise _stopped(run) from None
    finally:
        for st in stage:
            _remove_working(st)

    roots: dict[Path, list[Chosen]] = {}
    for c in files:
        if c.root is not None:
            roots.setdefault(c.root, []).append(c)
    try:
        for root, mine in roots.items():
            check()
            _clean_folder(host, root, mine, lightweight, run, tick, check, stop)
    except Stopped as e:
        e.run = run
        raise

    if check_after:
        made = [(r, r.output) for r in run.results if r.ok and r.output]
        try:
            metas = show_many(host, [out for _, out in made], stop=stop)
        except Stopped:
            raise _stopped(run) from None
        for (r, _), meta in zip(made, metas):
            r.remaining = meta
    return run


def _stopped(run: CleanRun) -> Stopped:
    e = Stopped()
    e.run = run
    return e


def _clean_singles(host: Host, batch: list[Chosen], lightweight: bool, run: CleanRun, stage: list[Path],
                   stop=None) -> None:
    """A batch of files chosen on their own, each cleaned from a copy in a hidden folder of the app's (_working_copy)
    beside it, or for one on ~/TempBrowser in `stage` (_stage_for_browser, made once, kept in the list for the caller
    to remove), its cleaned copy then moved beside it. Stopped (`stop()`) before any is moved: nothing of the batch
    is kept."""
    todo = []
    for c in batch:
        out = cleaned_name(c.path)
        if out.exists() or out.is_symlink():
            run.results.append(Cleaned(c, False, message=f"{out.name} is already there: rename or delete it "
                                                         "first, so it isn't overwritten."))
        elif not os.access(c.path.parent, os.W_OK | os.X_OK):     # its copy goes beside it
            run.results.append(Cleaned(c, False, message=cant_write(host, c.path.parent)))
        else:
            todo.append(c)
    works: list[Path] = []
    copies: list[tuple[Chosen, Path | None, str]] = []
    try:
        for c in todo:
            try:
                where = c.path.parent
                if _on_browser_disk(host, c.path):
                    if not stage:
                        stage.append(_remember(_stage_for_browser(host)))
                    where = stage[0]
                works.append(_remember(Path(tempfile.mkdtemp(prefix=WORK_PREFIX, dir=where))))
                copies.append((c, _working_copy(c, works[-1], follow=True, stop=stop), ""))
            except Replaced as e:
                copies.append((c, None, str(e)))
            except OSError as e:
                copies.append((c, None, f"It couldn't be read: {e.strerror or e}."))
        made = [p for _, p, _ in copies if p is not None]
        verdicts = _mat2_each(host, lightweight, made, stop) if made else {}
        if stop is not None and stop():
            raise Stopped()                     # nothing of a batch stopped under way is moved out, or kept
        for c, copy, err in copies:
            out = cleaned_name(c.path)
            ok, said = verdicts[copy] if copy is not None else (False, err)
            if ok and (out.exists() or out.is_symlink()):            # made meanwhile: never overwritten
                ok, said = False, (f"{out.name} is already there: rename or delete it first, so it isn't "
                                   "overwritten.")
            if ok and copy is not None:                 # a verdict: there was a copy
                os.rename(cleaned_name(copy), out)
            run.results.append(Cleaned(c, True, out, said) if ok else Cleaned(c, False, message=said))
    finally:
        for w in works:
            _remove_working(w)


def _clean_folder(host: Host, root: Path, files: list[Chosen], lightweight: bool, run: CleanRun, tick, check,
                  stop=None) -> None:
    parent = root.parent
    if not os.access(parent, os.W_OK | os.X_OK):
        run.outputs[root] = None
        msg = f"You can't write to {host.display(parent)}, where the cleaned folder would go."
        run.results += [Cleaned(c, False, message=msg) for c in files]
        tick(files)
        return
    out_root = output_folder(root)
    os.mkdir(out_root, 0o777)
    run.outputs[root] = out_root
    # its working copies in a hidden folder inside the cleaned folder, or for one on ~/TempBrowser in a folder of the
    # app's at its top (_on_browser_disk), out of the browser's reach
    stage = _remember(_stage_for_browser(host)) if _on_browser_disk(host, root) else None
    work = (stage or out_root) / f"{WORK_PREFIX}{os.urandom(6).hex()}"
    os.mkdir(work, 0o700)
    if stage is None:
        _remember(work)
    try:
        for i in range(0, len(files), BATCH):
            check()
            batch = files[i:i + BATCH]
            try:
                need = sum(c.path.stat().st_size for c in batch) * 2 + (16 << 20)
            except OSError:
                need = 16 << 20
            free = os.statvfs(out_root)
            if need > free.f_bavail * free.f_frsize:
                left = files[i:]
                run.results += [Cleaned(c, False, message=f"There isn't room in {host.display(parent)} for the "
                                                          "cleaned copies.") for c in left]
                tick(left)
                return
            copies: list[tuple[Chosen, Path | None, str]] = []
            for n, c in enumerate(batch):
                slot = work / str(i + n)
                os.mkdir(slot, 0o700)
                try:
                    copies.append((c, _working_copy(c, slot, stop=stop), ""))
                except Replaced as e:
                    copies.append((c, None, str(e)))
                except OSError as e:
                    copies.append((c, None, f"It couldn't be read: {e.strerror or e}."))
            todo = [p for _, p, _ in copies if p is not None]
            verdicts = _mat2_each(host, lightweight, todo, stop) if todo else {}
            check()                             # nothing of a batch stopped under way is moved into the folder
            for c, copy, err in copies:
                if copy is None:
                    run.results.append(Cleaned(c, False, message=err))
                    continue
                cleaned = cleaned_name(copy)
                ok, said = verdicts[copy]
                if not ok:
                    run.results.append(Cleaned(c, False, message=said))
                    continue
                dest = out_root / c.rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest = _free_name(dest.parent, dest.name)
                os.rename(cleaned, dest)
                run.results.append(Cleaned(c, True, dest, said))
            for n in range(len(batch)):
                shutil.rmtree(work / str(i + n), ignore_errors=True)
            tick(batch)
    finally:
        _remove_working(stage or work)
        try:
            next(out_root.iterdir())
        except StopIteration:
            out_root.rmdir()                       # nothing could be cleaned: no empty folder left behind
            run.outputs[root] = None
        except OSError:
            pass


# ------------------------------------------------------------------ working folders left behind

# The working folders (WORK_PREFIX: beside a file chosen on its own, inside a cleaned folder; .cleaning- at
# ~/TempBrowser's top) hold full copies of the user's files with every tag still in them. Quitting mid-clean ended the
# process with them there, and nothing removed them. So each one is remembered while it exists: in memory, for quitting
# (remove_working_copies), and in a list of this copy of the app's own in the runtime folder (memory too: no record of
# the user's folders reaches the disk), locked by it while it runs, for the next start after a copy that was killed
# (clear_leftovers). A reboot empties the runtime folder: what a power cut left mid-clean is then not found.
LEFT_PREFIXES = (WORK_PREFIX, ".cleaning-")
_MADE: dict[str, Path] = {}              # path -> the folder, made by this copy and not removed yet
_MADE_LOCK = threading.Lock()
_LIST: dict[str, int] = {}              # "fd": this copy's list's descriptor (locked while it runs)
REMOVE_WAIT = 5.0                       # seconds removing them may take at quit (a share that has gone may not answer)


def _lists_dir() -> Path | None:
    runtime = os.environ.get("XDG_RUNTIME_DIR") or ""
    if not runtime.startswith("/") or not os.path.isdir(runtime):
        return None
    from ..paths import make_own_folder
    d = make_own_folder(Path(runtime) / "daprivacyscanner") / "cleaning"
    try:
        d.mkdir(mode=0o700, exist_ok=True)
        if d.is_symlink() or d.stat().st_uid != os.getuid():
            return None
    except OSError:
        return None
    return d


def _write_list() -> None:
    """This copy's list as it is now (called with _MADE_LOCK held): made and locked at the first folder."""
    if "fd" not in _LIST:
        d = _lists_dir()
        if d is None:
            return
        path = d / f"{os.getpid()}-{os.urandom(6).hex()}.list"
        try:
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return
        _LIST["fd"] = fd
    fd = _LIST["fd"]
    data = "".join(json.dumps(k) + "\n" for k in _MADE).encode()
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        os.ftruncate(fd, 0)
        os.write(fd, data)
    except OSError:
        pass


def _remember(folder: Path) -> Path:
    with _MADE_LOCK:
        _MADE[str(folder)] = folder
        _write_list()
    return folder


def _remove_working(folder: Path) -> None:
    shutil.rmtree(folder, ignore_errors=True)
    with _MADE_LOCK:
        if _MADE.pop(str(folder), None) is not None:
            _write_list()


def remove_working_copies(timeout: float = REMOVE_WAIT) -> int:
    """At quit: every working folder this copy made and hasn't removed yet (a clean-up under way, or let go of), with
    the copies in it, removed; `timeout` seconds at most in all (one on a share that has gone is left: the next start
    tries again, its list being kept then). How many were removed."""
    from ..remote import in_time

    def remove() -> int:
        n = 0
        with _MADE_LOCK:
            folders = list(_MADE.values())
        for f in folders:
            shutil.rmtree(f, ignore_errors=True)
            if not os.path.lexists(f):
                n += 1
                with _MADE_LOCK:
                    _MADE.pop(str(f), None)
                    _write_list()
        return n
    try:
        return in_time(remove, timeout=timeout, name="working-copies")
    except NoAnswer:
        return 0


def _left_folder(raw: object) -> Path | None:
    """A folder a list names, when it is one the app made: an absolute path whose name has its prefix, a real
    folder (never a link), the user's own."""
    if not isinstance(raw, str) or not raw.startswith("/") or "\0" in raw:
        return None
    p = Path(raw)
    if not p.name.startswith(LEFT_PREFIXES):
        return None
    try:
        st = os.lstat(p)
    except OSError:
        return None
    return p if stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() else None


def clear_leftovers(timeout: float = 30.0) -> int:
    """At the start: the working folders a copy of the app that has ended left (its list no longer locked: killed, or
    ended before it could remove them), removed with their lists; a running copy's are left alone. Folders on a share
    that doesn't answer are skipped (remote.reachable), and it all takes `timeout` seconds at most. How many folders
    were removed."""
    from ..remote import in_time, reachable
    d = _lists_dir()
    if d is None:
        return 0

    def clear() -> int:
        n = 0
        for lst in sorted(d.glob("*.list")):
            try:
                fd = os.open(lst, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
            except OSError:
                continue
            try:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:
                    continue                            # its copy is running (this one's own included)
                text = os.read(fd, 1 << 20).decode("utf-8", "surrogateescape")
                kept = False
                for line in text.splitlines():
                    try:
                        folder = _left_folder(json.loads(line))
                    except ValueError:
                        continue
                    if folder is None:
                        continue
                    if not reachable(folder):
                        kept = True
                        continue
                    shutil.rmtree(folder, ignore_errors=True)
                    if os.path.lexists(folder):
                        kept = True
                    else:
                        n += 1
                if not kept:
                    lst.unlink(missing_ok=True)
            finally:
                os.close(fd)
        return n
    try:
        return in_time(clear, timeout=timeout, name="working-leftovers")
    except NoAnswer:
        return 0


# ------------------------------------------------------------------ installing what it needs

PACKAGES = {"mat2": {"debian": "mat2", "fedora": "mat2", "arch": "mat2", "suse": "mat2"},
            "exiftool": {"debian": "libimage-exiftool-perl", "fedora": "perl-Image-ExifTool",
                         "arch": "perl-image-exiftool", "suse": "exiftool"}}


def install_command(host: Host, program: str) -> str | None:
    from ..checks.guides import install
    return install(SimpleNamespace(host=host), **PACKAGES[program])  # type: ignore[arg-type]  # it reads .host alone


def status(host: Host) -> dict:
    why = sandbox_why(host)
    return {**{p: {"installed": host.runner.which(p), "install": install_command(host, p)} for p in PACKAGES},
            # both tools parse what the file holds, so they run in a sandbox; the panel says when they can't
            "sandbox": {"available": not why, "why": why or ""}}


# ------------------------------------------------------------------ the Outbox

def outbox_dir(home: Path) -> Path:
    return Path(home) / OUTBOX


def _outboxes_own(folder: Path) -> dict[str, str]:
    """What the folders are that the worker makes in the Outbox, those that are there: "link", "folder", "file", "other", or "" where that can't be told. By the Outbox's
    list of them alone, which says it of each: what is mounted on one, or what a link leads to, isn't asked, and may be gone."""
    def kind(e: os.DirEntry) -> str:
        try:
            return "link" if e.is_symlink() else "file" if e.is_file(follow_symlinks=False) else "folder" if e.is_dir(follow_symlinks=False) else "other"
        except OSError:                                 # (a filesystem whose lists don't say: it was looked at itself)
            return ""
    with os.scandir(folder) as entries:
        return {e.name: kind(e) for e in entries if e.name in OWN_FOLDERS}


def _outboxes_own_in_time(folder: Path) -> dict[str, str] | None:
    """The same, or None where the Outbox itself doesn't say in SHARE_WAIT."""
    from .. import remote
    try:
        return remote.in_time(_outboxes_own, folder, timeout=remote.SHARE_WAIT, name="outbox")
    except (NoAnswer, OSError):
        return None


def outbox_links(folder: Path) -> tuple[str, ...]:
    """Where the two folders that the worker needs lead, by what the links say ("" for one that is none, or that has just gone)."""
    kinds, out = _outboxes_own(folder), []
    for name in (CLEANED, ORIGINALS):
        try:
            out.append(os.readlink(folder / name) if kinds.get(name) == "link" else "")
        except OSError:
            out.append("")
    return tuple(out)


def _refused(st: os.stat_result, needs: int) -> str:
    """Why this account can't use a folder that it is refused: "theirs" (another account's), "shut" (its permissions say so, which its owner can change), or "readonly"."""
    return "theirs" if st.st_uid != os.geteuid() else "shut" if st.st_mode & needs != needs else "readonly"


def _no_use(d: Path, kind: str, ids: dict[str, tuple[int, int]]) -> str:
    """Why nothing can be put in a folder, or what a link leads to; "" where it can. `ids`: which folder each of the Outbox's own is, of those that have been asked."""
    try:
        st, box = os.stat(d), os.stat(d.parent)
        flags = os.statvfs(d).f_flag        # (never answered from the kernel's cache, as what a share said last is once it is gone: remote.answers)
    except OSError as e:
        if e.errno not in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.EACCES):
            return "gone"                               # (a share mounted "soft" says so itself)
        if kind == "link":
            return "none"
        if e.errno == errno.EACCES:                     # (another account's FUSE mount)
            return "theirs"
        return "gone" if d.name in _outboxes_own(d.parent) else ""      # (what is mounted on it has nothing there any more; or it has just gone itself, and is made again)
    if not stat.S_ISDIR(st.st_mode):
        return "none"
    ids[d.name] = st.st_dev, st.st_ino
    if os.path.samestat(st, box):
        return "loop"
    if d.name != CLEANED and ids.get(CLEANED) == ids[d.name]:
        return "same"
    if flags & os.ST_RDONLY:
        return "readonly"
    return "" if os.access(d, os.W_OK | os.X_OK) else _refused(st, 0o300)


def _in_the_way(d: Path, kind: str | None, ids: dict[str, tuple[int, int]]) -> str:
    """Why the worker can't put anything in one of its folders, which is what `kind` says (_outboxes_own; None: not there). A file by its name isn't in the way: it was put in to
    be cleaned like any other, and is moved out first."""
    from .. import remote
    if kind not in ("link", "folder"):
        return {"other": "none", "": "gone"}.get("file" if kind is None else kind, "")
    try:
        return remote.in_time(_no_use, d, kind, ids, timeout=remote.SHARE_WAIT, name="outbox")
    except NoAnswer:
        return "gone"


class InTheWay(NamedTuple):
    at: Path
    why: str
    kind: str           # what it is, as the Outbox's own list has it (_outboxes_own): "" where that isn't known, and nothing may be said about how to remove it


def outbox_folder_in_the_way(folder: Path, names: tuple[str, ...] = (CLEANED, ORIGINALS), ids: dict[str, tuple[int, int]] | None = None) -> InTheWay | None:
    """The one that the worker can't put anything in, of the two folders it makes in the Outbox and needs for every file (`names`; it can do without "Not cleaned", which what
    can't be cleaned goes to), and why: "shut", "theirs" (another account's, that is shut), "readonly" (whatever its permissions say), "none" (no folder, or a link that leads
    to none), "loop" (it leads back to the Outbox, where what is put in it would be cleaned again), "same" (it is Cleaned, where nothing may be that isn't clean), "gone" (it
    doesn't answer in SHARE_WAIT, or says that it can't: a share or a drive that is gone, by a link or mounted there; the Outbox itself, where it is that)."""
    from ..remote import mount_point
    if (kinds := _outboxes_own_in_time(folder)) is None:
        return InTheWay(folder, "gone", "")
    ids = {} if ids is None else ids

    def leads(name: str) -> bool:
        return kinds.get(name) == "link" or name in kinds and mount_point(folder / name)
    # (one that isn't asked for, where Cleaned may lead to it: what can't be cleaned is there. Not what leads elsewhere itself, which can be a share that is gone)
    for name in (*names, *(n for n in OWN_FOLDERS if n not in names and n in kinds and not leads(n) and leads(CLEANED))):
        if why := _in_the_way(folder / name, kinds.get(name), ids):
            if why == "same" and not leads(name) and leads(CLEANED):
                name = CLEANED                          # (the link, or what is mounted, is what to take away)
            if name in names:
                return InTheWay(folder / name, why, kinds[name])
    return None


def _listed(p: Path) -> bool:
    """Whether the folder that `p` is in has it, whatever `p` itself says."""
    try:
        with os.scandir(p.parent) as entries:
            return any(e.name == p.name for e in entries)
    except OSError:
        return False


def _itself(folder: Path) -> str:
    try:
        st = os.lstat(folder)
        if stat.S_ISLNK(st.st_mode):
            return "link"
        if not stat.S_ISDIR(st.st_mode):
            return "file"
        flags = os.statvfs(folder).f_flag
    except OSError as e:
        if e.errno in (errno.ENOENT, errno.ENOTDIR):    # (what is mounted there can say that it has nothing any more)
            return "gone" if _listed(folder) else "missing"
        return "theirs" if e.errno == errno.EACCES else "gone"
    if flags & os.ST_RDONLY:
        return "readonly"
    return "" if os.access(folder, os.R_OK | os.W_OK | os.X_OK) else _refused(st, 0o700)


def outbox_itself(folder: Path) -> str:
    """Why the Outbox isn't a folder of its own that can be used: "missing", "link" (nothing is read or moved through one), "file", "shut" (its owner can't open it,
    or put anything in it), "theirs" (another account's, that can't be used), "readonly" (what is on it can only be read, whatever its permissions say), "gone" (a share or a
    drive that doesn't answer is mounted on it); "" where it is one."""
    from .. import remote
    try:
        return remote.in_time(_itself, folder, timeout=remote.SHARE_WAIT, name="outbox")
    except NoAnswer:
        return "gone"


def outbox_not_ready(folder: Path) -> str:
    """Why nothing put in the Outbox would be cleaned, for what is there: outbox_itself, or "inside" (outbox_folder_in_the_way); "" where nothing is in the way. The
    worker goes by the same, and so do the check and the guide: with a link there, files were said to be cleaned that weren't (the review of 9a60707)."""
    return outbox_itself(folder) or ("inside" if outbox_folder_in_the_way(folder) else "")


def _is_there(p: Path) -> bool:
    """Whether something has that name. An error, where it can't be told: `lexists` says False then, and an original of last week's was replaced."""
    try:
        os.lstat(p)
    except (FileNotFoundError, NotADirectoryError):
        return False
    return True


def _names(folder: Path, name: str) -> Iterator[Path]:
    """`name` in `folder`, then "name (2).ext" and so on."""
    stem, ext = os.path.splitext(name)
    yield folder / name
    for n in itertools.count(2):
        yield folder / f"{stem} ({n}){ext}"


def _free_name(folder: Path, name: str) -> Path:
    """The first of its names that nothing in `folder` has: nothing is overwritten."""
    return next(at for at in _names(folder, name) if not _is_there(at))


def _has(folder: Path, name: str, st: os.stat_result) -> bool:
    """Whether a file is in `folder` by one of its names."""
    return any(os.path.samestat(os.lstat(at), st) for at in itertools.takewhile(_is_there, _names(folder, name)))


def _rename(src: Path, at: Path) -> None:
    """`src` under a new name that nothing has: FileExistsError where something has got it since it was looked for (but on a filesystem that can't say so, as NFS)."""
    from .rebuild import RENAME_NOREPLACE, _renameat2
    here = -100                                         # (AT_FDCWD: both are whole paths)
    if not _renameat2(here, os.fspath(src), here, os.fspath(at), RENAME_NOREPLACE):
        os.rename(src, at)


# What the worker does with a file is done in steps, each of which has a time to be done in: any of the Outbox's folders can be on a share, which can go at any moment.
STEP_WAIT = 60.0                        # a step's seconds. Longer than SHARE_WAIT: nobody waits for the worker, and a disk that is busy with what was just put on it is slow
CLEAN_WAIT = 1800.0                     # those to clean a file, by programs that have limits of their own (TIMEOUT, LISTING_TIME)
SYNC_EVERY = 32 << 20                   # what is copied to another disk is written out as it goes, for each step to be a short one


class _Pace:
    """The time that the step under way has. Work that took longer is let go of (`_paced`), and starts no other step, should it come back."""

    def __init__(self) -> None:
        self._lock, self._until, self._over = threading.Lock(), time.monotonic() + STEP_WAIT, False

    def step(self, seconds: float | None = None) -> None:
        with self._lock:
            if self._over:
                raise HostStopped
            self._until = time.monotonic() + (STEP_WAIT if seconds is None else seconds)

    def over(self) -> bool:
        with self._lock:
            self._over = self._over or time.monotonic() > self._until
            return self._over


class _ToTheEnd(_Pace):
    """For what is to be ended once it has begun, though it is let go of meanwhile (`late`): its steps have their time as any, and it goes on after them."""

    def __init__(self, pace: _Pace) -> None:
        self.pace, self.late = pace, False

    def step(self, seconds: float | None = None) -> None:
        try:
            self.pace.step(seconds)
        except HostStopped:
            self.late = True


def _paced(fn, *args):
    """`fn(*args, pace)`, let go of when a step of it takes longer than it may: NoAnswer then."""
    from .. import remote
    pace = _Pace()
    try:
        return remote.in_time(fn, *args, pace, timeout=math.inf, stop=pace.over, name="outbox")
    except HostStopped:
        raise NoAnswer("a step took too long") from None


def _copied(src, out, pace: _Pace, sync: bool = False) -> None:
    left = SYNC_EVERY
    while True:
        pace.step()
        chunk = src.read(1 << 20)
        out.write(chunk)
        left -= len(chunk)
        if sync and (left <= 0 or not chunk):
            out.flush()
            pace.step()
            os.fsync(out.fileno())
            left = SYNC_EVERY
        if not chunk:
            return


def _as_it_was(now: os.stat_result, was: os.stat_result, changed: bool = False) -> bool:
    """Whether they are of the same file, with nothing written to it in between; `changed`: by its ctime too, which shows what put its size and date back, and that it was renamed."""
    return ((now.st_dev, now.st_ino, now.st_size, now.st_mtime_ns) == (was.st_dev, was.st_ino, was.st_size, was.st_mtime_ns)
            and (not changed or now.st_ctime_ns == was.st_ctime_ns))


def _still(p: Path, was: os.stat_result, changed: bool = False) -> bool:
    """Whether `p` is the file that it was, as it was."""
    try:
        return _as_it_was(os.lstat(p), was, changed)
    except FileNotFoundError:
        return False


def _named(src: Path, folder: Path, name: str, was: os.stat_result | None, pace: _Pace) -> Path | None:
    """`src` renamed into `folder`, on the same disk, by the first of its names that nothing there has; None where it isn't the file any more that it `was`. Each look is a step
    of its own: one that comes back after it was let go of isn't followed by the change."""
    for _ in range(20):
        pace.step()
        at = _free_name(folder, name)
        if was is not None:
            pace.step()
            if not _still(src, was):
                return None
        pace.step()
        try:
            _rename(src, at)
        except FileExistsError:                         # (another program's, since)
            continue
        return at
    raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST))


# what the system says of a file that it refuses to rename or to copy. Any other error can come of a share that did it, and whose answer was lost
_NOT_DONE = (errno.EPERM, errno.EACCES, errno.EROFS, errno.EBUSY, errno.ETXTBSY, errno.ENOSPC, errno.EDQUOT, errno.EFBIG, errno.ENOTDIR, errno.EEXIST, errno.ENAMETOOLONG,
             errno.EINVAL, errno.ELOOP, errno.EMLINK)
_CANT_SYNC = (errno.EINVAL, errno.ENOTSUP, errno.ENOSYS, errno.EBADF, errno.EPERM, errno.EACCES, errno.EROFS)       # what a filesystem says that can't write a folder out

# How the worker's own names begin. A name that others can see says nothing about whose file has it by the time that something goes wrong: another program can have saved over it,
# written to it, or what is mounted there can have changed, and the worker deleted what it found (the review of 7da1677). So it deletes by these names alone, which nobody else uses:
# what isn't sure to stay has no other yet, and an original is given one before it goes (_taken_away).
HIDDEN = ".daprivacyscanner-outbox-"
HIDDEN_LONGEST = 140                    # bytes: eCryptfs has names of 143 at most


def _hidden_end(name: str) -> str:
    """What a hidden name of a file ends with: "-" and its own name, or the end of it. A disk that refuses the one (":" on FAT) refuses the other, before anything was moved; and
    a file that was left with it can be given its name back (_given_back)."""
    while len(os.fsencode(name)) > HIDDEN_LONGEST - len(HIDDEN) - 17:
        name = name[1:]
    return "-" + name.lstrip(".")


def _hidden(folder: Path, name: str) -> Path:
    return folder / (HIDDEN + secrets.token_hex(8) + _hidden_end(name))


def _drop(hidden: Path, pace: _Pace | None = None) -> None:
    """One of the worker's own (HIDDEN) gone."""
    with contextlib.suppress(OSError):
        os.unlink(hidden)


class _Changed(OSError):
    """What was copied isn't the file that it was."""


def _copied_to(src: Path, folder: Path, name: str, was: os.stat_result | None, pace: _Pace) -> tuple[Path, os.stat_result]:
    """A copy of `src` in a folder on another disk, whole and written out, by a hidden name; and what it is a copy of. _Changed where that isn't the file it `was`, or was written to
    meanwhile: an editor renames a file to a backup, begins a new one by its name, and puts the backup back where that fails, so the name can have the right file before and after."""
    pace.step()
    fd, made = tempfile.mkstemp(prefix=HIDDEN, suffix=_hidden_end(name), dir=folder)
    try:
        with os.fdopen(fd, "wb") as out, os.fdopen(os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC), "rb") as f:
            read = os.fstat(f.fileno())
            if was is not None and not _as_it_was(read, was):
                raise _Changed(errno.ESTALE, "another file has its name")
            _copied(f, out, pace, sync=True)
            if not _as_it_was(os.fstat(f.fileno()), read, True):
                raise _Changed(errno.ESTALE, "it was written to as it was copied")
            if out.tell() < read.st_size:               # (a share that ended it early)
                raise OSError(errno.EIO, "it couldn't be read to its end")
        pace.step()
        with contextlib.suppress(OSError):              # (its date and permissions: not every filesystem has them)
            shutil.copystat(src, made, follow_symlinks=False)
        pace.step()
    except BaseException:
        _drop(Path(made))
        raise
    return Path(made), read


def _written_out(folder: Path) -> None:
    """The names in a folder written out, where that can be asked for."""
    try:
        top = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except PermissionError:                             # (one that can be put in, and not read)
        return
    try:
        os.fsync(top)
    except OSError as e:
        if e.errno not in _CANT_SYNC:
            raise
    finally:
        os.close(top)


_NO_WORD = ("nfs", "nfs4", "cifs", "smb3", "smbfs")     # where the kernel's "no" to a lease says nothing of who writes to the file: the server gave it no right to grant one


def _being_written(host: Host | None, p: Path) -> bool:
    """Whether a program has the file open for writing. The kernel grants a lease on it only where none has. Where its "no" says nothing (_NO_WORD), or it has no leases for the
    filesystem, what the user's programs have open is looked through instead."""
    from .. import remote
    from .transfer import open_for_writing
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        fcntl.fcntl(fd, fcntl.F_SETSIG, signal.SIGURG)  # (which does nothing, where SIGIO would end the worker: it can be opened by another name, if it has one)
        fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_RDLCK)
        fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_UNLCK)
        return False
    except OSError as e:
        if e.errno == errno.EAGAIN and remote.mount_of(os.path.realpath(p.parent))[1].lower() not in _NO_WORD:
            return True
    finally:
        os.close(fd)
    return host is None or bool(open_for_writing(host, {(st.st_dev, st.st_ino)}))


def _taken_away(host: Host | None, src: Path, was: os.stat_result, pace: _Pace) -> None:
    """The original gone from the Outbox, once a copy of it is whole where it belongs. It is given a hidden name first, for what is deleted to be what was looked at, and not what
    another program saved in its place in between. What isn't that file, as it was copied, or is being written to, gets its name back; so does one that can't be deleted. Where it
    can't be renamed it stays as it is: the copy isn't taken back, which could be somebody else's file by now. A share can rename it long after it was asked to, and by then it can be
    another's: it is looked at whenever that is, and given back; or by the next run (_given_back), where this one has ended."""
    aside, then = _hidden(src.parent, src.name), _ToTheEnd(pace)
    pace.step()
    with contextlib.suppress(OSError):                  # (refused; or done, and the answer lost)
        if not _still(src, was, True):
            return
        pace.step()
        _rename(src, aside)
    then.step()
    with contextlib.suppress(OSError):
        # who writes to it first: one that wrote and closed it after a look, and before that question, lost what it wrote. Once nobody has it, by a name that nobody knows, the look holds
        if not _being_written(host, aside) and _still(aside, was):
            then.step()
            if not then.late:
                os.unlink(aside)
                return
    with contextlib.suppress(OSError):                  # (it isn't there: never renamed, or deleted after all)
        _named(aside, src.parent, src.name, None, then)


def _given_back(folder: Path, hidden: list[str], pace: _Pace) -> list[str]:
    """The files that a run which ended before it was through left in the Outbox by a hidden name (_taken_away), by their own again: each is an original whose copy is where it
    belongs, or what another program saved in its place. What they are called now."""
    out = []
    for name in hidden:
        with contextlib.suppress(OSError):
            if at := _named(folder / name, folder, name[len(HIDDEN):].partition("-")[2] or "file", None, pace):
                out.append(at.name)
    return out


def _put(host: Host | None, src: Path, folder: Path, name: str, was: os.stat_result | None, pace: _Pace) -> Path | None:
    """`src` put in one of the Outbox's folders, made where it isn't there, by its name or the next free one: where it is now. With `was`, `src` is one of the user's: None where it
    isn't that file any more, which is left as it is. Where the folder is on another disk (by a link, or mounted there) the file is copied, and taken away here only once the
    copy is whole, written out and there by its name. It can be in both then: where it can't be taken away, or another has its name here."""
    pace.step()
    folder.mkdir(mode=0o700, exist_ok=True)
    try:
        return _named(src, folder, name, was, pace)
    except OSError as e:
        if e.errno != errno.EXDEV:
            raise
    try:
        copy, read = _copied_to(src, folder, name, was, pace)
    except _Changed:
        if was is None:
            raise
        return None
    try:
        if was is not None and not _still(src, read, True):
            return None
        pace.step()
        made = os.lstat(copy)
        at = _named(copy, folder, name, None, pace)
    finally:
        _drop(copy)
    pace.step()
    _written_out(folder)
    if was is not None and at is not None:
        pace.step()
        now = os.lstat(at)
        if not os.path.samestat(now, made) or now.st_size != made.st_size:
            raise OSError(errno.ESTALE, "its copy isn't there any more")
        _taken_away(host, src, read, pace)
    return at


def _ready(src: Path, folder: Path, name: str, pace: _Pace) -> Path:
    """A clean copy brought to the folder that it is for, by a hidden name: nobody is shown it before its original is put away (_shown), and until then it can be dropped."""
    pace.step()
    folder.mkdir(mode=0o700, exist_ok=True)
    at = _hidden(folder, name)
    pace.step()
    try:
        _rename(src, at)
        pace.step()                                     # (let go of meanwhile: nobody asks for it any more)
    except (OSError, HostStopped) as e:
        if isinstance(e, OSError) and e.errno == errno.EXDEV:
            return _copied_to(src, folder, name, None, pace)[0]
        _drop(at)                                       # (done after all)
        raise
    return at


def _named_in(copy: Path, output: Path, name: str, pace: _Pace) -> None:
    """The clean copy that is `_ready` by its own name, or the next free one; gone, where that can't be. What is mounted on the folder can have changed since, and has it: `output`,
    which it was copied from, is put there then. It gets there, however long a share takes: it is clean, and its original is put away."""
    folder, pace = copy.parent, _ToTheEnd(pace)
    pace.step()
    made = None
    try:
        made = os.lstat(copy)
        _named(copy, folder, name, None, pace)
    except OSError:
        pace.step()
        if _is_there(copy):
            _drop(copy)
            raise
        pace.step()
        if made is not None and _has(folder, name, made):       # (it was done, and the answer lost)
            return
        pace.step()
        if not _is_there(output):
            raise
        _put(None, output, folder, name, None, pace)


def _shown(copy: Path, output: Path, name: str) -> OSError | NoAnswer | None:
    """The clean copy in its place, or why it couldn't be put there."""
    try:
        _paced(_named_in, copy, output, name)
    except (OSError, NoAnswer) as e:
        return e
    with contextlib.suppress(OSError, NoAnswer):        # (it is there, whatever this says)
        _paced(lambda pace: _written_out(copy.parent))
    return None


def _which(folder: Path, pace: _Pace) -> tuple[int, int]:
    st = os.stat(folder)
    return st.st_dev, st.st_ino


def _there(p: Path, box: tuple[int, int], pace: _Pace) -> bool:
    """Whether something has that name in the Outbox, which is `box`. An error where that has gone, with the drive that it was on: the file is on it still."""
    if _is_there(p):
        return True
    if _which(p.parent, pace) != box:
        raise OSError(errno.ESTALE, "the Outbox isn't there any more")
    return False


class _Unsure(Exception):
    """The original took too long to put in Originals, which can still happen, or an error came back that doesn't say whether it is there (`why`): its clean copy is ready (`copy`)."""

    def __init__(self, copy: Path, why: Exception):
        super().__init__("it isn't known where the original is")
        self.copy, self.why = copy, why


class _NotShown(Exception):
    """The original is in Originals, and its clean copy couldn't be put in Cleaned (`why`)."""

    def __init__(self, why: Exception):
        super().__init__("the clean copy couldn't be put in place")
        self.why = why


@dataclass
class _Held:
    """What the cleaning of a file holds until the file is put away: the file, open (so that its inode is nobody else's), and the folder that it was copied into."""
    fd: int = -1
    tmp: Path | None = None

    def let_go(self, pace: _Pace) -> None:
        if self.tmp is not None:
            shutil.rmtree(self.tmp, ignore_errors=True)
        if self.fd >= 0:
            pace.step()
            os.close(self.fd)


@dataclass
class OutboxRun:
    cleaned: list[str] = field(default_factory=list)
    not_cleaned: list[tuple[str, str]] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    stayed: list[str] = field(default_factory=list)     # of those not cleaned, the ones that couldn't be moved to "Not cleaned" either
    put_away: list[str] = field(default_factory=list)   # and those that are in Originals: it was their clean copy that couldn't be put in Cleaned
    both: list[str] = field(default_factory=list)       # the ones that are where they belong, cleaned or not, and couldn't be taken out of the Outbox


class OutboxFailed(Exception):
    """A run that ended before it was through, by what it is raised from; `run` is what it had done until then."""

    def __init__(self, run: OutboxRun):
        super().__init__("the Outbox couldn't be emptied")
        self.run = run


@dataclass
class OutboxLooks:
    """What one run of the unit has seen across its passes (run_outbox_settled): each file's (inode, size, mtime)
    at the last look, and the files given up on in this run (one that couldn't even be moved aside would
    otherwise be tried again every second until the run's time is up)."""
    seen: dict[str, tuple[int, int, int]] = field(default_factory=dict)
    gave_up: set[tuple[int, int, int]] = field(default_factory=set)


ROOM_MARGIN = 64 * 1024 * 1024          # left free beyond the working copy and mat2's cleaned copy of it


def _room(folder) -> int:
    st = os.statvfs(folder)
    return st.f_bavail * st.f_frsize


def _outbox_work(host: Host, folder: Path, size: int) -> tuple[str, bool] | None:
    """(folder, in memory) for a file's working copy: the runtime folder when it has room for it and mat2's cleaned
    copy (a tmpfs, often a tenth of the memory, which a video soon exceeds), else a hidden folder inside the Outbox,
    on the disk the original is already on (the path unit ignores hidden names), never /tmp; None when neither has."""
    need = 2 * size + ROOM_MARGIN
    base = host.environ.get("XDG_RUNTIME_DIR")
    for where, memory in ((base, True), (str(folder), False)):
        if not where or not os.path.isdir(where):
            continue
        try:
            if _room(where) >= need:
                return where, memory
        except OSError:
            continue
    return None


def _problem(e: BaseException) -> str:
    """An error in words without the path it may carry (the unit's output reaches the journal)."""
    if isinstance(e, NoAnswer):
        return "it took too long"
    return (e.strerror or type(e).__name__) if isinstance(e, OSError) else type(e).__name__


def _outbox_clean(host: Host, folder: Path, entry: Path, st: os.stat_result, held: _Held, pace: _Pace) -> tuple[str, str, Path, os.stat_result]:
    """One file of the Outbox copied into a folder of its own and cleaned there (`held`: for the caller to let go of): _outbox_one's outcome and why, the clean copy, and
    what the file was. Read through one descriptor, never through a link, and judged again once it is done: a copy that stalled was cleaned half-written."""
    try:
        fd = held.fd = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except (FileNotFoundError, NotADirectoryError):
        return "gone", "", entry, st
    except OSError as e:
        if e.errno == errno.ELOOP:                       # a link now: not a file put in the Outbox
            return "gone", "", entry, st
        return "not_cleaned", f"It can't be read ({_problem(e)}).", entry, st
    first = os.fstat(fd)
    if first.st_ino != st.st_ino or not stat.S_ISREG(first.st_mode):
        return "gone", "", entry, st
    if not _as_it_was(first, st):                       # written to while the files before it were cleaned: it can be half of what it is to be
        return "settling", "", entry, first

    def unchanged() -> bool:
        return _as_it_was(os.fstat(fd), first, True)
    where = _outbox_work(host, folder, first.st_size)
    if where is None:
        return "not_cleaned", (f"There isn't room to clean it: it is {first.st_size // (1024 * 1024)} MB, and "
                               "neither the runtime folder (in memory) nor the disk the Outbox is on has room for "
                               "it and its cleaned copy."), entry, first
    base, memory = where
    pace.step()
    held.tmp = Path(tempfile.mkdtemp(prefix=HIDDEN.lstrip(".") if memory else HIDDEN, dir=base))
    work = held.tmp / entry.name
    with os.fdopen(os.dup(fd), "rb") as src, open(work, "xb") as out:
        src.seek(0)
        _copied(src, out, pace, sync=not memory)        # (on the Outbox's own disk, which can be a share: written out as it goes, not all of it as it is closed)
        short = out.tell() < first.st_size
    os.chmod(work, 0o600)                           # its owner's to write, as _working_copy's (mat2 copies the mode)
    if not unchanged():
        return "settling", "", entry, first
    if short:
        return "not_cleaned", "It couldn't be read to its end.", entry, first
    pace.step(CLEAN_WAIT)
    res = clean(host, work)
    pace.step()
    why = res.not_clean() if res.ok else ""
    if why:
        res = CleanResult(work, False, message=f"{why}, so it wasn't put in {CLEANED}.")
    if not unchanged():
        return "settling", "", entry, first
    if not (res.ok and res.output):
        return "not_cleaned", res.message, entry, first
    return "cleaned", "", Path(res.output), first


def _outbox_one(host: Host, folder: Path, entry: Path, st: os.stat_result, box: tuple[int, int]) -> tuple[str, str]:
    """One file of the Outbox: ("cleaned", ""), ("not_cleaned", why), ("settling", "") when it changed while it was
    copied or cleaned (looked at again later), or ("gone", "") when it was moved away or replaced meanwhile. Its clean
    copy is brought to Cleaned first, by a hidden name, and gets its own once the original is put away: where that
    can't be, the file isn't cleaned, and there is nothing in Cleaned to take out again. _Unsure where the original took
    too long, or an error doesn't say that it wasn't done: it can be in Originals, or on its way there."""
    held = _Held()
    try:
        outcome, why, output, first = _paced(_outbox_clean, host, folder, entry, st, held)
        if outcome != "cleaned":
            return outcome, why
        try:
            copy = _paced(_ready, output, folder / CLEANED, entry.name)
        except OSError as e:
            return "not_cleaned", f"Its clean copy couldn't be put in {CLEANED} ({_problem(e)})."
        drop = False
        try:
            at = _paced(_put, host, entry, folder / ORIGINALS, entry.name, first)
            if at is None and _paced(_there, entry, box):    # (replaced, or changed, meanwhile: what is there now is cleaned next)
                drop = True
                return "settling", ""
        except NoAnswer as e:
            raise _Unsure(copy, e) from None
        except OSError as e:
            try:
                drop = e.errno in _NOT_DONE and _paced(_there, entry, box)
            except (OSError, NoAnswer):
                pass
            if not drop:
                raise _Unsure(copy, e) from None
            return "not_cleaned", f"It couldn't be put in {ORIGINALS} ({_problem(e)})."
        finally:
            if drop:
                with contextlib.suppress(NoAnswer):
                    _paced(_drop, copy)
        if (failed := _shown(copy, output, entry.name)) is None:
            return "cleaned", ""
        if at is None:                                  # moved away meanwhile, which was the user's to do
            return "gone", ""
        raise _NotShown(failed)
    finally:
        with contextlib.suppress(OSError, NoAnswer):
            _paced(held.let_go)


def _files_in(folder: Path, pace: _Pace) -> dict[str, os.stat_result]:
    """The files put directly in the Outbox, those in its own folders' way first. As its list has them: what is mounted on a folder in it isn't asked. Those that a run left
    there by a hidden name get their own back."""
    def file(e: os.DirEntry) -> bool:
        try:
            return e.is_file(follow_symlinks=False)
        except OSError:                                 # (a filesystem whose lists don't say: it was looked at itself)
            return False
    from .. import remote
    pace.step(remote.SHARE_WAIT)
    with os.scandir(folder) as entries:
        there = [e.name for e in entries if (e.name.startswith(HIDDEN) or not SKIP_NAMES.search(e.name)) and file(e)]
    back = _given_back(folder, [n for n in there if n.startswith(HIDDEN)], pace)
    names = sorted([*(n for n in there if not n.startswith(HIDDEN)), *back], key=lambda n: (n not in OWN_FOLDERS, n))
    out = {}
    for name in names:
        pace.step(remote.SHARE_WAIT)
        try:
            out[name] = os.stat(folder / name, follow_symlinks=False)
        except PermissionError:                         # (the Outbox's own: none of them can be looked at)
            raise
        except OSError:
            continue
    return out


def _nothing_cleaned(folder: Path, state: str, ids: dict[str, tuple[int, int]]) -> str:
    """Why none of the files in the Outbox (outbox_itself said `state` of it) can be cleaned now, for each of them; "" where they can. `ids`: _no_use's."""
    if state:
        return "The Outbox is on a drive or network share that doesn't answer." if state == "gone" else "Nothing can be put in the Outbox, or taken out of it."
    if (inside := outbox_folder_in_the_way(folder, ids=ids)) is None:
        return ""
    if inside.why == "gone":
        return "A folder of the Outbox is on a drive or network share that doesn't answer."
    if inside.why == "same":
        return f"{CLEANED} is the same folder as another of the Outbox's, and what isn't clean would be among the clean copies."
    return f"It would have to go in {inside.at.name}, and " + ("that leads back into the Outbox." if inside.why == "loop" else "nothing can be put there.")


def _not_shown(e: Exception, sure: bool = True) -> str:
    return f"Its clean copy couldn't be put in {CLEANED} ({_problem(e)}). The original {'is' if sure else 'should be'} in {ORIGINALS}."


def _aside(folder: Path, pace: _Pace) -> Path | None:
    return _named(folder / NOT_CLEANED, folder, NOT_CLEANED, None, pace)


def run_outbox(host: Host, folder: Path | None = None, settle: float = 2.0,
               looks: OutboxLooks | None = None) -> OutboxRun:
    """Each file put directly in the Outbox: copied into a private temporary folder (in memory where
    there is one with room), cleaned there, the clean copy moved to Cleaned/ and the original to Originals/.
    A file mat2 can't clean goes to "Not cleaned/", and so does one whose cleaned copy still says what
    the page would warn of, or couldn't be checked for it (`not_clean`): nobody looks at Cleaned/ before sharing it;
    and so does one
    that couldn't be cleaned at all (no room, unreadable, an error), so that one file never stops the rest. A
    file counts as arrived as the TempOutbox's do: unchanged for `settle` seconds, open for writing by no program
    of the user's, unchanged while it is copied and cleaned, and, given `looks` (the unit's run), unchanged since
    the last look. Hidden files and partial downloads are left alone, files still arriving for the next pass."""
    from .. import remote
    from .transfer import open_for_writing
    folder = Path(folder) if folder else outbox_dir(host.home)
    run = OutboxRun()
    if (state := outbox_itself(folder)) not in ("", "shut", "readonly", "gone"):    # (one that can't be used, or is gone: said)
        return run
    if state == "gone":
        raise NoAnswer("the Outbox didn't answer")
    box: tuple[int, int] = _paced(_which, folder)
    ready: dict[Path, os.stat_result] = {}
    seen: dict[str, tuple[int, int, int]] = {}
    for name, st in _paced(_files_in, folder).items():
        key = (st.st_ino, st.st_size, st.st_mtime_ns)
        if looks is not None:
            if key in looks.gave_up:
                continue
            seen[name] = key
            if looks.seen.get(name) != key:
                run.skipped.append(name)
                continue
        if abs(time.time() - st.st_mtime) < settle:     # (one dated in the future: by a camera, or a clock that was put right)
            run.skipped.append(name)
            continue
        ready[folder / name] = st
    if looks is not None:
        looks.seen = seen
    if not ready:
        return run
    wanted = {(st.st_dev, st.st_ino) for st in ready.values()}
    try:
        writing = remote.in_time(open_for_writing, host, wanted, timeout=STEP_WAIT, name="outbox")
    except NoAnswer:
        writing = wanted                                # (it can't be told)
    ids: dict[str, tuple[int, int]] = {}
    in_the_way = _nothing_cleaned(folder, state, ids)
    no_place: str | None = None                         # why nothing can be put in "Not cleaned": asked once, and only where there is something to put there
    late = 0

    def again(name: str) -> None:
        """What has that name now is looked at in the next pass: another one is made only where there is something for it."""
        run.skipped.append(name)
        if looks is not None:
            looks.seen.pop(name, None)

    def still(entry: Path) -> bool:
        """Whether something has that name in the Outbox yet, or it can't be told."""
        try:
            return _paced(_there, entry, box)
        except (OSError, NoAnswer):
            return True

    def in_both(entry: Path, st: os.stat_result, key: tuple[int, int, int]) -> None:
        """A file that was put where it belongs can be in the Outbox yet: it couldn't be taken out, or a share doesn't say. Once is enough then; it is said where it is known."""
        try:
            there = _paced(lambda pace: _still(entry, st))
        except (OSError, NoAnswer):
            there = None
        if there:
            run.both.append(entry.name)
        if there is not False and looks is not None:
            looks.gave_up.add(key)

    def got_there(copy: Path, name: str) -> None:
        """The original is in Originals after all."""
        if (e := _shown(copy, copy, name)) is None:
            run.cleaned.append(name)
        else:
            run.put_away.append(name)
            run.not_cleaned.append((name, _not_shown(e, False)))

    def all_the_same(copy: Path | None, name: str) -> str:
        """A clean copy that was kept back, where the original isn't sure to be in "Not cleaned": put in Cleaned, and what is said of that."""
        return f" A clean copy of it is in {CLEANED}." if copy and _shown(copy, copy, name) is None else ""
    for entry, st in ready.items():
        name, key = entry.name, (st.st_ino, st.st_size, st.st_mtime_ns)
        if (st.st_dev, st.st_ino) in writing:
            run.skipped.append(name)
            continue
        unsure: Path | None = None                      # its clean copy (_ready), where it isn't known whether the original is in Originals
        try:
            outcome, why = ("not_cleaned", in_the_way) if in_the_way else _outbox_one(host, folder, entry, st, box)
        except Exception as e:  # noqa: BLE001 - one file's trouble (a full disk, a file moved away) never stops the rest
            cause: Exception = e
            outcome, why = "not_cleaned", f"It couldn't be cleaned ({_problem(e)})."
            if isinstance(e, _Unsure):
                unsure, cause = e.copy, e.why
                why = f"It couldn't be put in {ORIGINALS} ({_problem(cause)})."
            elif isinstance(e, _NotShown):
                outcome, cause = "put away", e.why
                why = _not_shown(cause)
            if isinstance(cause, NoAnswer):             # something has gone since: each of the others would take as long
                late += 1
                no_place, in_the_way = None, _nothing_cleaned(folder, outbox_itself(folder), ids) or ("The Outbox took too long." if late > 1 else "")
        if outcome == "settling" or outcome == "gone" and still(entry):
            again(name)
            continue
        if outcome == "gone":
            continue
        if outcome in ("cleaned", "put away"):
            (run.cleaned if outcome == "cleaned" else run.put_away).append(name)
            if outcome != "cleaned":
                run.not_cleaned.append((name, why))
            in_both(entry, st, key)
            continue
        try:
            if no_place is None:
                kinds = _outboxes_own_in_time(folder) if not state else None
                if kinds is not None and kinds.get(NOT_CLEANED) == "file":      # one that waits, by the folder's name
                    aside = _paced(_aside, folder)
                    entry, kinds = aside if name == NOT_CLEANED else entry, {}
                if kinds and CLEANED not in ids:        # (made since: "Not cleaned" can lead to it)
                    _in_the_way(folder / CLEANED, kinds.get(CLEANED), ids)
                no_place = ("it doesn't answer" if kinds is None or (at := _in_the_way(folder / NOT_CLEANED, kinds.get(NOT_CLEANED), ids)) == "gone" else
                            "nothing can be put there" if at else "")
            if no_place:
                raise OSError(errno.EIO, no_place)
            if _paced(_put, host, entry, folder / NOT_CLEANED, name, st) is None:
                if still(entry):                        # replaced, or written to, meanwhile
                    again(name)
                    all_the_same(unsure, name)          # (what it was can be in Originals)
                elif unsure:                            # it got to Originals after all
                    got_there(unsure, name)
                continue
            if unsure:                                  # (it is where what isn't cleaned goes)
                with contextlib.suppress(NoAnswer):
                    _paced(_drop, unsure)
            in_both(entry, st, key)
        except (OSError, NoAnswer) as e:
            if isinstance(e, OSError) and (unsure or not no_place) and not still(entry):        # it isn't in the Outbox any more, whatever the answer was
                if unsure and (no_place or isinstance(e, FileNotFoundError)):       # (nor was it then: it is in Originals)
                    got_there(unsure, name)
                else:
                    run.not_cleaned.append((name, why + all_the_same(unsure, name)))
                continue
            why += (f" It couldn't be moved to {NOT_CLEANED} either ({_problem(e)}), so it is" if not state else " It is") + " still in the Outbox."
            why += all_the_same(unsure, name)           # (it can get to Originals yet)
            run.stayed.append(name)
            if isinstance(e, NoAnswer):
                no_place = "it doesn't answer"
            if looks is not None:
                looks.gave_up.add(key)
        run.not_cleaned.append((name, why))
    return run


# how long one run stays for files still being written (a large copy) before leaving them for the next
OUTBOX_WAIT = 900.0


def run_outbox_settled(host: Host, folder: Path | None = None, settle: float = 2.0, wait: float = OUTBOX_WAIT,
                       sleep=time.sleep) -> OutboxRun:
    """What the Outbox's unit runs. systemd starts it the moment a file lands, when that file is younger than `settle`,
    and doesn't start it again for a folder that hasn't changed since, nor for what lands while it runs: a single pass
    left the file that started it where it was (seen on Mint 22.3, where the AppImage starts within a second). So it
    goes on, a pass a second, until one finds nothing to do and nothing still settling, or `wait` is up. OutboxFailed,
    with what was done until then, where a pass can't go on."""
    total, deadline, looks = OutboxRun(), time.monotonic() + wait, OutboxLooks()
    while True:
        try:
            run = run_outbox(host, folder, settle, looks)
        except Exception as e:  # noqa: BLE001 - said, with what the passes before did
            raise OutboxFailed(total) from e
        total.cleaned += run.cleaned
        total.not_cleaned += run.not_cleaned
        total.stayed += run.stayed
        total.put_away += run.put_away
        total.both += run.both
        total.skipped = run.skipped
        if not (run.skipped or run.cleaned or run.not_cleaned) or time.monotonic() >= deadline:
            return total
        sleep(1.0)


def notify_outbox(host: Host, run: OutboxRun) -> None:
    """A desktop notification after a run that did something: how many, never the files' names (a notification
    daemon's history can keep them on the disk, and the lock screen can show them; the folders say which)."""
    if not (run.cleaned or run.not_cleaned) or not host.runner.which("notify-send"):
        return
    parts = []
    if run.cleaned:
        parts.append(f"{len(run.cleaned)} cleaned, in ~/Outbox/{CLEANED}")
    if moved := len(run.not_cleaned) - len(run.stayed) - len(run.put_away):
        parts.append(f"{moved} couldn't be cleaned (moved to ~/Outbox/{NOT_CLEANED})")
    if run.put_away:
        parts.append(f"{len(run.put_away)} couldn't be cleaned (in ~/Outbox/{ORIGINALS})")
    if run.stayed:
        parts.append(f"{len(run.stayed)} couldn't be cleaned (still in ~/Outbox)")
    more = [f"The originals are in ~/Outbox/{ORIGINALS}."] if run.cleaned else []
    if run.both:
        more.append(f"{len(run.both)} couldn't be taken out of ~/Outbox, and {'is' if len(run.both) == 1 else 'are'} still there too.")
    if run.stayed:
        more.append("Set up… for the Outbox, in the app, may say what is in the way.")
    host.run("notify-send", "--app-name=DA Privacy Kit", "--icon=document-send",
             "Outbox: " + "; ".join(parts), *([" ".join(more)] if more else []))


def notify_outbox_failed(host: Host) -> None:
    """When a run stopped before it was through (each file's trouble is caught, so this is the Outbox itself: a
    folder that can't be read, say): said rather than left silent, nothing named."""
    if host.runner.which("notify-send"):
        host.run("notify-send", "--app-name=DA Privacy Kit", "--icon=dialog-warning", "Outbox: files couldn't be cleaned",
                 "Something stopped the Outbox before it was through: what is left in ~/Outbox wasn't cleaned. "
                 "Open the app and clean those files with Remove metadata.")
