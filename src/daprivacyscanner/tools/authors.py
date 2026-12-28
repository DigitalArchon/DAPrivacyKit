"""Who a document names, and doesn't say on its face: the authors of comments and tracked changes in OpenDocument and
Office files, the user's folder Excel saves with a workbook. exiftool lists none of these, nor does mat2, and mat2 (0.13
to 0.15) leaves many of them in its cleaned copy (tried, 2026-12-28): every comment in an OpenDocument file; in a Word one
a change of formatting, a moved text, and any change in a footnote, a header or a footer; Excel's folder and who refreshed
a pivot table.

Read here with Python's own readers, for the kinds of file mat2 opens: a document by itself, or in an archive or another
document, however it is named there. What a tag is called goes by its XML namespace, never by the prefix a file gives it
(a `dcterm:creator` is a `dc:creator` where the file says so: the review of e5c0dfc). All of it is bounded (MOST_XML,
MOST_NESTED, DEEPEST, the time given): what couldn't be read to its end is said, and a cleaned copy isn't called clean
then."""

from __future__ import annotations

import io
import lzma
import re
import tarfile
import time
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Callable
from xml.parsers import expat

MOST_XML = 64 << 20                 # of one part of a document, unpacked
MOST_NESTED = 128 << 20             # of the documents and archives inside one another, held in memory at once
DEEPEST = 6                         # archives in archives
MOST_NAMES = 200                    # of one file: enough to say it isn't clean, and to show
PIECE = 1 << 16                     # read at a time: stopping is looked at in between
SEP = " "                           # between a namespace and a name, as expat gives them: a namespace has none

DC = "http://purl.org/dc/elements/1.1/"
# the kinds of file that hold others, which mat2 opens (libmat2/office.py, epub.py, archive.py), by their names
KINDS = re.compile(r"\.(docx|xlsx|pptx|od[cfgipst]|epub|zip|tar|t[gbx]z2?|tar\.(gz|bz2|xz))$", re.I)
# what each says, as the app lists it
COMMENT, CHANGE, USER, FOLDER = "comment by", "change by", "user", "folder it was saved in"
# a user's own folder in a path: C:\Users\jane\, /home/jane/, file:///Users/jane/
USERS_FOLDER = re.compile(r"(?:^|[/\\])(?:Users|home|Documents and Settings)[/\\]+[^/\\]+", re.I)
# of Office files (the tag's name, the attribute's): who, wherever that isn't an "author" or "initials" of a tag
WHO = {("fileSharing", "userName"), ("pivotCacheDefinition", "refreshedBy"), ("scenario", "user"), ("header", "userName"),
       ("userInfo", "name"), ("cmAuthor", "name"), ("person", "displayName"), ("author", "name")}

_UNREADABLE = (OSError, ValueError, RuntimeError, EOFError, NotImplementedError, zipfile.BadZipFile, tarfile.TarError, zlib.error,
               lzma.LZMAError, expat.ExpatError, MemoryError)


@dataclass
class Inside:
    names: list[str] = field(default_factory=list)              # of every file in it, those in archives in it too
    people: list[tuple[str, str, str]] = field(default_factory=list)    # (what it is, the name, the part it is in)
    unread: str = ""                                            # the first part that couldn't be read to its end


class _Cut(Exception):
    """Too large, too deep or too long to read to the end."""


class _Reader:
    def __init__(self, seconds: float, check: Callable[[], None]):
        self.until, self.check = time.monotonic() + seconds, check
        self.held = 0
        self.out = Inside()

    def go_on(self) -> None:
        self.check()
        if time.monotonic() > self.until:
            raise _Cut()

    def add(self, what: str, who: str, part: str) -> None:
        who = who.strip()[:300]
        if who and len(self.out.people) < MOST_NAMES and (what, who, part) not in self.out.people:
            self.out.people.append((what, who, part))

    def missed(self, part: str) -> None:
        self.out.unread = self.out.unread or part

    # ---- archives, and the documents that are ones

    def any(self, f: IO[bytes], part: str, depth: int) -> None:
        """What is in the archive or document open as `f`; `part`: its name in what it is in, "" for the file itself."""
        head = f.read(4)
        f.seek(0)
        if head[:2] == b"PK":
            with zipfile.ZipFile(f) as z:
                self.zip(z, part, depth)
        else:
            with tarfile.open(fileobj=f) as t:
                self.tar(t, part, depth)

    def zip(self, z: zipfile.ZipFile, part: str, depth: int) -> None:
        there = set(z.namelist())
        odf = "content.xml" in there
        office = "[Content_Types].xml" in there
        for info in z.infolist():
            self.go_on()
            if info.is_dir():
                continue
            name = f"{part}/{info.filename}" if part else info.filename
            self.out.names.append(name)
            try:
                with z.open(info) as f:
                    # an OpenDocument file's own meta.xml is its properties, which exiftool and mat2 both read
                    if (odf or office) and info.filename.lower().endswith(".xml"):
                        if info.filename != "meta.xml" and not info.filename.startswith("docProps/"):
                            self.xml(f, name, office)
                    else:
                        self.nested(f, name, depth)
            except (*_UNREADABLE, _Cut):
                self.go_on()                    # out of time: the whole reading ends
                self.missed(name)

    def tar(self, t: tarfile.TarFile, part: str, depth: int) -> None:
        for member in t:
            self.go_on()
            if not member.isfile():
                continue
            name = f"{part}/{member.name}" if part else member.name
            self.out.names.append(name)
            f = t.extractfile(member)
            if f is not None:
                try:
                    self.nested(f, name, depth)
                except (*_UNREADABLE, _Cut):
                    self.go_on()
                    self.missed(name)

    def nested(self, f: IO[bytes], name: str, depth: int) -> None:
        """A file in an archive or a document: looked into where it is one itself, by its first bytes, whatever its name."""
        head = f.read(512)
        if not (head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00")) or head[257:262] == b"ustar"):
            if head and KINDS.search(name):
                raise _Cut()                    # named as one, and doesn't start as one does
            return
        if depth >= DEEPEST:
            raise _Cut()
        whole = io.BytesIO(head)
        whole.seek(0, io.SEEK_END)
        try:
            while piece := f.read(PIECE):
                self.go_on()
                self.held += len(piece)
                whole.write(piece)
                if self.held > MOST_NESTED:
                    raise _Cut()
            whole.seek(0)
            if head.startswith(b"PK") or head[257:262] == b"ustar" or _is_tar(whole):
                self.any(whole, name, depth + 1)
        finally:
            self.held -= whole.getbuffer().nbytes - len(head)

    # ---- one part of a document

    def xml(self, f: IO[bytes], part: str, office: bool) -> None:
        p = expat.ParserCreate(namespace_separator=SEP)
        p.buffer_text = True
        said: list[str] = []
        what = around = USER                    # an OpenDocument creator's: of the comment or the change it is in

        def text(data: str) -> None:
            if sum(map(len, said)) < 1000:
                said.append(data)

        def start(tag: str, attrs: dict[str, str]) -> None:
            nonlocal what, around
            space, _, name = tag.rpartition(SEP)
            excel = name == "author" and "spreadsheetml" in space
            if name == "annotation":
                around = COMMENT
            elif name == "change-info":
                around = CHANGE
            elif name == "creator" and space == DC or name in ("creator-initials", "sender-initials") or excel:
                what = COMMENT if excel else around
                said.clear()
                p.CharacterDataHandler = text
            if office and attrs:
                office_names(space, name, attrs)

        def office_names(space: str, name: str, attrs: dict[str, str]) -> None:
            for key, value in attrs.items():
                a = key.rpartition(SEP)[2]
                if a in ("author", "initials"):
                    self.add(CHANGE if "wordprocessingml" in space and name != "comment" else COMMENT, value, part)
                elif (name, a) in WHO:
                    self.add(USER, value, part)
                elif name == "absPath" and a == "url" and USERS_FOLDER.search(value):
                    self.add(FOLDER, value, part)

        def end(tag: str) -> None:
            nonlocal around
            if tag.rpartition(SEP)[2] in ("annotation", "change-info"):
                around = USER
            if p.CharacterDataHandler is not None:
                p.CharacterDataHandler = None
                self.add(what, "".join(said), part)

        def entity(*_args) -> None:
            raise _Cut()                        # no document of these kinds declares one: not read any further
        p.StartElementHandler, p.EndElementHandler, p.EntityDeclHandler = start, end, entity
        read = 0
        while True:
            self.go_on()
            piece = f.read(PIECE)
            if not piece and not read:
                return                          # an empty part, as LibreOffice writes some
            read += len(piece)
            if read > MOST_XML:
                raise _Cut()
            p.Parse(piece, not piece)
            if not piece:
                return


def _is_tar(f: IO[bytes]) -> bool:
    """Whether what is packed (gzip, bzip2, xz) is a tar archive; a single packed file isn't one."""
    try:
        with tarfile.open(fileobj=f):
            return True
    except tarfile.ReadError:
        return False
    finally:
        f.seek(0)


def look(path: Path, seconds: float, check: Callable[[], None] = lambda: None) -> Inside:
    """The files in the document or archive at `path`, and whom its documents name. `check` is called as it goes, and
    ends it by raising. `unread` says what couldn't be read, `path`'s own name when that is all of it."""
    r = _Reader(seconds, check)
    try:
        with open(path, "rb") as f:
            r.any(f, "", 0)
    except (*_UNREADABLE, _Cut):
        r.missed(path.name)
    return r.out
