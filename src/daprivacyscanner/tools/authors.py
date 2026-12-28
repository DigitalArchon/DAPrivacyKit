"""Who a document names, and doesn't say on its face: the authors of comments and tracked changes in OpenDocument and
Office files, the folder Excel saves a workbook in, the user's folder in a link, a field or a picture's description.
exiftool lists none of these, nor does mat2, and mat2 (0.13 to 0.15) leaves many of them in its cleaned copy (tried,
2026-12-28): every comment in an OpenDocument file; in a Word one a change of formatting, a moved text, and any change in a
footnote, a header or a footer; Excel's folder and who refreshed a pivot table; and all there is in a document that is
in another one (a workbook in a letter), its properties too.

Read here with Python's own readers, for the kinds of file mat2 opens: a document by itself, or in an archive or another
document, however it is named there. What a tag is called goes by its XML namespace, never by the prefix a file gives it
(a `dcterm:creator` is a `dc:creator` where the file says so: the review of e5c0dfc). All of it is bounded (MOST_XML,
MOST_NESTED, MOST_HEADER, DEEPEST, the time given): what couldn't be read to its end, for whatever reason, is said of that
file, and its cleaned copy isn't called clean then. What it doesn't look for: names in a document's own text, in
its macros and variables, in the comments of a book's code, in a picture or an object of another kind of program."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import re
import tarfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any, Callable
from xml.parsers import expat

MOST_XML = 512 << 20                # of one part of a document, unpacked (87 MB in a workbook of 2 million cells; about 18 MB a second)
MOST_NESTED = 512 << 20             # of the documents and archives inside one another, held in memory at once
MOST_HEADER = 1 << 20               # of one entry of a tar archive: its name, and what else it says of itself
DEEPEST = 6                         # archives in archives
MOST_NAMES = 200                    # of one file: enough to say it isn't clean, and to show
PIECE = 1 << 16                     # read at a time: stopping is looked at in between
SEP = " "                           # between a namespace and a name, as expat gives them: a namespace has none

DC = "http://purl.org/dc/elements/1.1/"
# the kinds of file that hold others, which mat2 opens (libmat2/office.py, epub.py, archive.py), by their names
KINDS = re.compile(r"\.(docx|xlsx|pptx|od[cfgipst]|epub|zip|tar|t(gz|az|z|bz2?|xz)|tar\.(gz|bz2|xz))$", re.I)
XML = (".xml", ".rels", ".rdf", ".psmdcp")  # the parts of a document that are: rels, what it links to; psmdcp, its properties
# what each says, as the app lists it
COMMENT, CHANGE, USER, FOLDER, PLACE = "comment by", "change by", "user", "folder it was saved in", "folder it names"
PRINTER = "printer it was set up for"       # listed; no reason not to call a copy clean (LibreOffice writes one in many)
# a user's own folder in a path of this computer's or of a server's, not in a web address (https://site/home/news):
# C:\Users\jane, file:///home/jane, ../../home/jane, \\server\homes\jane; or a person's own part of Microsoft's cloud, where
# Office saves too. Nothing in it repeats without a limit where another repeat follows: Python runs nothing else meanwhile
USERS_FOLDER = re.compile(r"""(?:(?<![\w/\\:.])|file:/{0,4})(?:[a-z]:)?[/\\]{1,4}(?:Users|home|Documents\ and\ Settings)[/\\]{1,4}[^/\\"'|<>]+
    |^(?:\.\.[/\\]{1,4}){1,40}(?:Users|home)[/\\]{1,4}[^/\\"'|<>]+
    |(?:(?<![\w/\\:.])\\{2,4}|file:/{2,5})[^/\\\s"']{1,255}[/\\]{1,4}(?:Users|homes?|profiles?)[/\\]{1,4}[^/\\"'|<>]+
    |https://[\w-]{1,63}-my\.sharepoint\.com/personal/[^/"'|<>]+|https://d\.docs\.live\.net/[0-9a-f]+""", re.I | re.X)
# of Office files (the tag's name, the attribute's): who, wherever that isn't an "author" or "initials" of a tag
WHO = {("fileSharing", "userName"), ("pivotCacheDefinition", "refreshedBy"), ("scenario", "user"), ("header", "userName"),
       ("userInfo", "name"), ("cmAuthor", "name"), ("person", "displayName"), ("author", "name"), ("permStart", "ed")}
# of a document's properties, where nothing else lists them (one in another document): whose name it is, in the tag's text
PROPERTIES = frozenset({"lastModifiedBy", "Manager", "Company", "initial-creator", "printed-by"})
WHOSE = re.compile(r"author|name|user|mail|owner|manager|company|\bby\b", re.I)     # a property the user made up, by its name
# a page of a book, as mat2 leaves one that is called .xml
PAGE_AUTHOR = re.compile(rb"""<meta\b(?=[^>]*\bname\s*=\s*["'](?:dc\.|dcterms\.)?(?:author|creator)["'])[^>]*\bcontent\s*=\s*["']([^"'>]+)""", re.I)
# what programs write where nobody's name is set, or Office where names were removed: nobody
NOBODY = frozenset({"author", "unknown author", "unknown", "unbekannter autor", "auteur inconnu", "autor desconocido", "autore sconosciuto",
                    "onbekende auteur", "autor desconhecido", "microsoft office user", "microsoft office", "openpyxl", "xlsxwriter",
                    "python-docx", "apache poi", "libreoffice"})
_THREAD = re.compile(r"tc=\{[0-9a-f-]+\}$", re.I)       # Excel's stand-in for the author of a threaded comment: a number


@dataclass
class Inside:
    names: list[str] = field(default_factory=list)              # of every file in it, those in archives in it too
    people: list[tuple[str, str, str]] = field(default_factory=list)    # (what it is, the name, the part it is in)
    unread: str = ""                                            # the first part that couldn't be read to its end


class _Cut(Exception):
    """Too large, too deep or too long to read to the end."""


class _Bounded:
    """What tarfile reads an archive through: never more at once than an entry's header may need (it reads a name as long as
    a file says it is, gigabytes, at once), and going forward piece by piece, so that it can be stopped."""

    def __init__(self, f: IO[bytes], go_on: Callable[[], None], packed: bool):
        self.f, self.go_on, self.packed = f, go_on, packed

    def read(self, n: int = -1) -> bytes:
        self.go_on()
        if not 0 <= n <= MOST_HEADER:
            raise _Cut()
        return self.f.read(n)

    def tell(self) -> int:
        return self.f.tell()

    def seek(self, to: int) -> int:
        if not self.packed:
            return self.f.seek(to)
        if to < self.f.tell():
            self.f.seek(0)
        while (left := to - self.f.tell()) > 0 and self.f.read(min(left, PIECE)):   # unpacked up to there, however far it is
            self.go_on()
        return self.f.tell()


def _tar(f: IO[bytes], go_on: Callable[[], None]) -> tarfile.TarFile:
    """The tar archive in `f`, unpacked as it is read where it is packed."""
    head = f.read(6)
    f.seek(0)
    whole: Any = gzip.GzipFile(fileobj=f) if head.startswith(b"\x1f\x8b") else bz2.BZ2File(f) if head.startswith(b"BZh") else \
        lzma.LZMAFile(f) if head == b"\xfd7zXZ\x00" else f
    bounded: Any = _Bounded(whole, go_on, whole is not f)
    return tarfile.open(fileobj=bounded, mode="r:")


class _Reader:
    def __init__(self, seconds: float, check: Callable[[], None]):
        self.until, self.check = time.monotonic() + seconds, check
        self.held = 0
        self.out = Inside()
        self.ending: BaseException | None = None    # what `check` raised: the one thing that ends the reading of all of it

    def go_on(self) -> None:
        try:
            self.check()
        except BaseException as e:
            self.ending = e
            raise
        if time.monotonic() > self.until:
            raise _Cut()

    def add(self, what: str, who: str, part: str) -> None:
        who = who.strip()[:300]
        if who and len(self.out.people) < MOST_NAMES and (what, who, part) not in self.out.people:
            self.out.people.append((what, who, part))

    def person(self, what: str, who: str, part: str) -> bool:
        """Lists a name; whether it is one."""
        real = bool(who.strip()) and who.strip().casefold() not in NOBODY and not _THREAD.match(who.strip())
        if real:
            self.add(what, who, part)
        return real

    def place(self, text: str, part: str) -> None:
        if ("/" in text or "\\" in text) and (found := USERS_FOLDER.search(text)):
            self.add(PLACE, found.group(0), part)

    def missed(self, part: str, why: BaseException) -> None:
        """A part that couldn't be read to its end, whatever Python's readers raised over it: said of that part, and the
        others are read. Not what ends the reading: being stopped, or out of time."""
        if why is self.ending or not isinstance(why, Exception):
            raise why
        self.go_on()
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
            with _tar(f, self.go_on) as t:
                self.tar(t, part, depth)

    def zip(self, z: zipfile.ZipFile, part: str, depth: int) -> None:
        there = set(z.namelist())
        book = "META-INF/container.xml" in there and "content.xml" not in there
        office = "[Content_Types].xml" in there
        for info in z.infolist():
            self.go_on()
            if info.is_dir():
                continue
            name = f"{part}/{info.filename}" if part else info.filename
            self.out.names.append(name)
            low = info.filename.lower()
            # its properties: exiftool and mat2 read those of a document that is the file itself, and nothing else does
            own = low == "meta.xml" or low.startswith("docprops/")
            try:
                with z.open(info) as f:
                    if (office or "content.xml" in there) and low.endswith(XML):
                        if depth or not own:
                            self.xml(f, name, office)
                    elif book and (low.endswith(".ncx") or depth and low.endswith(".opf")):
                        self.xml(f, name, False)
                    elif book and low.endswith(".xml"):
                        for author in PAGE_AUTHOR.findall(f.read(PIECE)):
                            self.person(USER, author.decode("utf-8", "replace"), name)
                    else:
                        self.nested(f, name, depth)
            except Exception as e:  # noqa: BLE001 - said of this part (missed)
                self.missed(name, e)

    def tar(self, t: tarfile.TarFile, part: str, depth: int) -> None:
        for member in t:
            self.go_on()
            if not member.isfile():
                continue
            name = f"{part}/{member.name}" if part else member.name
            self.out.names.append(name)
            try:
                f = t.extractfile(member)
                if f is not None:
                    self.nested(f, name, depth)
            except Exception as e:  # noqa: BLE001 - said of this file (missed)
                self.missed(name, e)

    def nested(self, f: IO[bytes], name: str, depth: int) -> None:
        """A file in an archive or a document: looked into where it is one itself, by its first bytes or its name."""
        head = f.read(512)
        packed = head.startswith((b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00"))
        if not (packed or head.startswith((b"PK\x03\x04", b"PK\x05\x06")) or head[257:262] == b"ustar"
                or head.strip(b"\0") and KINDS.search(name)):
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
            if not packed or KINDS.search(name) or self.is_tar(whole):
                self.any(whole, name, depth + 1)
        finally:
            self.held -= whole.getbuffer().nbytes - len(head)

    def is_tar(self, f: IO[bytes]) -> bool:
        """Whether what is packed (gzip, bzip2, xz), and isn't named as a tar archive, is one; a single packed file isn't."""
        try:
            with _tar(f, self.go_on):
                return True
        except (tarfile.TarError, OSError, EOFError, lzma.LZMAError):
            return False
        finally:
            f.seek(0)

    # ---- one part of a document

    def xml(self, f: IO[bytes], part: str, office: bool) -> None:
        p = expat.ParserCreate(namespace_separator=SEP)
        p.buffer_text = True
        around = USER                           # an OpenDocument creator's: of the comment or the change it is in
        named = True                            # whether the last creator had a name: the initials of nobody are nobody's
        said: list[str] = []
        until, done = "", None                  # the tag whose text is being read, and what to do with it
        properties = "docProps/" in part or part.endswith(("meta.xml", ".psmdcp"))
        whose = False                           # in a property the user made up that says whose something is

        def text(data: str) -> None:
            if sum(map(len, said)) < 5000:
                said.append(data)

        def read(tag: str, then: Callable[[str], object]) -> None:
            nonlocal until, done
            until, done = tag, then
            said.clear()
            p.CharacterDataHandler = text

        def start(tag: str, attrs: dict[str, str]) -> None:
            nonlocal around, named, whose
            space, _, name = tag.rpartition(SEP)
            if attrs:
                attributes(space, name, attrs)
            if until:
                return
            if name == "annotation":
                around, named = COMMENT, True
            elif name == "change-info":
                around, named = CHANGE, True
            elif name == "creator" and space == DC:
                what = around
                read(tag, lambda who: creator(what, who))
            elif name in ("creator-initials", "sender-initials"):
                if named:
                    what = around
                    read(tag, lambda who: self.person(what, who, part))
            elif name == "author" and "spreadsheetml" in space:
                read(tag, lambda who: self.person(COMMENT, who, part))
            elif name in ("instrText", "delInstrText"):         # a field's code, which isn't shown
                read(tag, lambda code: self.place(code, part))
            elif name == "docAuthor" or name == "DisplayName" and "customXml/" in part or properties and name in PROPERTIES:
                read(tag, lambda who: self.person(USER, who, part))
            elif name == "property" and properties:
                whose = bool(WHOSE.search(attrs.get("name", "")))
            elif whose and name in ("lpwstr", "lpstr", "bstr") or properties and name == "user-defined" and any(
                    k.endswith("name") and WHOSE.search(v) for k, v in attrs.items()):
                read(tag, lambda who: self.person(USER, who, part))
            elif name == "config-item" and "PrinterName" in attrs.values():
                read(tag, printer)

        def printer(name: str) -> None:
            if name.strip() != "Generic Printer":
                self.add(PRINTER, name, part)

        def creator(what: str, who: str) -> None:
            nonlocal named
            named = self.person(what, who, part)

        def attributes(space: str, name: str, attrs: dict[str, str]) -> None:
            nameless = False
            for key, value in attrs.items():
                a = key.rpartition(SEP)[2]
                if name == "absPath" and a == "url":
                    self.add(FOLDER, value, part)
                    continue
                self.place(value, part)
                if not office:
                    if name == "scenario" and a == "comment":   # "Created by NAME, on DATE"
                        self.add(COMMENT, value, part)
                elif a == "author" or (name, a) in WHO:
                    what = USER if a != "author" else CHANGE if "wordprocessingml" in space and name != "comment" else COMMENT
                    nameless = not self.person(what, value, part) or nameless
                elif name == "customWorkbookView" and a == "name" and attrs.get("personalView") in ("1", "true"):
                    self.person(USER, value, part)              # "NAME - Personal View"
            if office and not nameless:
                for key, value in attrs.items():
                    if key.rpartition(SEP)[2] == "initials":
                        self.person(CHANGE if "wordprocessingml" in space and name != "comment" else COMMENT, value, part)

        def end(tag: str) -> None:
            nonlocal around, until, whose
            name = tag.rpartition(SEP)[2]
            if name in ("annotation", "change-info"):
                around = USER
            elif name == "property":
                whose = False
            if tag == until and done is not None:
                p.CharacterDataHandler = None
                until = ""
                done("".join(said))

        def entity(*_args) -> None:
            raise _Cut()                        # no document of these kinds declares one: not read any further
        p.StartElementHandler, p.EndElementHandler, p.EntityDeclHandler = start, end, entity
        size = 0
        while True:
            self.go_on()
            piece = f.read(PIECE)
            if not piece and not size:
                return                          # an empty part, as LibreOffice writes some
            size += len(piece)
            if size > MOST_XML:
                raise _Cut()
            p.Parse(piece, not piece)
            if not piece:
                return


def look(path: Path, seconds: float, check: Callable[[], None] = lambda: None) -> Inside:
    """The files in the document or archive at `path`, and whom its documents name. `check` is called as it goes, and
    ends it by raising; nothing else is raised, whatever the file is made of. `unread` says what couldn't be read,
    `path`'s own name when that is all of it."""
    r = _Reader(seconds, check)
    try:
        with open(path, "rb") as f:
            r.any(f, "", 0)
    except Exception as e:  # noqa: BLE001 - one odd file ended the reading, and the cleaning, of a whole folder
        if e is r.ending:
            raise
        r.out.unread = r.out.unread or path.name
    return r.out
