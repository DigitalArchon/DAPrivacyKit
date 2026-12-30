"""Shared pieces for check implementations: outcome shorthands, bounded file counting, running
processes, mounts, systemd state, and where browsers keep their profiles."""

from __future__ import annotations

import contextlib
import contextvars
import errno
import json
import os
import re
import sqlite3
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Collection, Iterable

from .. import trees
from ..host import CANT_RUN, TIMED_OUT, FormatChanged, Host, NoAnswer, Unreadable, unescape_mount
from ..model import Evidence, Note, Outcome, Status
from ..paths import Base, Location, PathResolver
from ..procnames import comm

# Walking a directory stops after this many entries: a scan must stay quick on a huge home.
WALK_LIMIT = 50_000


# ------------------------------------------------------------------ outcomes

def passed(summary: str, *evidence: Evidence, notes: Iterable[Note] = (), **kw) -> Outcome:
    return Outcome(Status.PASS, summary, list(evidence), notes=list(notes), **kw)


def failed(summary: str, *evidence: Evidence, notes: Iterable[Note] = (), **kw) -> Outcome:
    return Outcome(Status.FAIL, summary, list(evidence), notes=list(notes), **kw)


def warned(summary: str, *evidence: Evidence, notes: Iterable[Note] = (), **kw) -> Outcome:
    return Outcome(Status.WARN, summary, list(evidence), notes=list(notes), **kw)


def absent(summary: str, *evidence: Evidence, notes: Iterable[Note] = ()) -> Outcome:
    """The thing the check is about isn't on this machine (no Docker, not KDE...)."""
    return Outcome(Status.NOT_APPLICABLE, summary, list(evidence), notes=list(notes))


def unknown(summary: str, *evidence: Evidence, notes: Iterable[Note] = ()) -> Outcome:
    """Couldn't be checked here: its own status, never a pass and never a finding."""
    return Outcome(Status.UNKNOWN, summary, list(evidence), notes=list(notes), partial=True)


def needs_root(what: str, *evidence: Evidence) -> Outcome:
    o = unknown(f"Partial detection: {what} needs administrator access. Scan with administrator access "
                "to check it.", *evidence)
    o.needs_admin = True
    return o


# ------------------------------------------------------------------ data on an encrypted disk

# set by the runner for checks whose modifiers use it (Check.stored_at says where their data is): each such
# modifier is one lower than the severity it would otherwise have, and the result gets ENCRYPTED_DISK_NOTE
ON_ENCRYPTED_DISK = "data_on_encrypted_disk"
ENCRYPTED_DISK_NOTE = Note(
    "info", "Severity lowered by one: this is on an encrypted disk",
    "Disk encryption keeps it safe while the computer is shut down (not asleep: a sleeping computer keeps the "
    "disk's key in memory). While the computer is on and unlocked, malware running as you, or a person who gets "
    "to use the computer, can still read it.", ("kern.suspend_keys_in_ram",))


def on_encrypted_disk(scan, *paths: str | Path) -> bool | None:
    """Whether every one of these paths is on encrypted storage, as the fde context sees it: all of them with
    full-disk encryption, those in the home folder when only it is encrypted (eCryptfs and fscrypt included,
    which the block devices don't show), each one's own filesystem where only some are encrypted. None when it
    can't be told."""
    fde = scan.context["fde"]
    if fde in (None, "none", "full") or not paths:
        return {"none": False, "full": True}.get(fde) if paths else None
    if fde == "home":
        home = str(scan.host.home).rstrip("/") + "/"
        return all((str(p).rstrip("/") + "/").startswith(home) for p in paths)
    from .encryption import storage_of
    states = [storage_of(scan, str(p)).encrypted for p in paths]
    return False if False in states else None if None in states else True


# ------------------------------------------------------------------ files

@dataclass
class Tally:
    files: int = 0
    bytes: int = 0
    truncated: bool = False
    unseen: bool = False                # a folder in it couldn't be looked into
    oldest: float | None = None     # mtime
    newest: float | None = None

    def add(self, st: os.stat_result) -> None:
        self.files += 1
        self.bytes += st.st_size
        self.oldest = st.st_mtime if self.oldest is None else min(self.oldest, st.st_mtime)
        self.newest = st.st_mtime if self.newest is None else max(self.newest, st.st_mtime)

    def __iadd__(self, other: "Tally") -> "Tally":
        self.files += other.files
        self.bytes += other.bytes
        self.truncated |= other.truncated
        self.unseen |= other.unseen
        for attr, fn in (("oldest", min), ("newest", max)):
            a, b = getattr(self, attr), getattr(other, attr)
            setattr(self, attr, b if a is None else a if b is None else fn(a, b))
        return self

    def describe(self) -> str:
        more = "+" if self.truncated else ""
        return f"{self.files}{more} file{'s' if self.files != 1 else ''}, {human_size(self.bytes)}{more}"


def tally(path: Path, limit: int = WALK_LIMIT, pattern: re.Pattern | None = None, max_depth: int = 64,
          one_fs: bool = False, but: Collection[Path] = (), beyond: re.Pattern | None = None) -> Tally:
    """Regular files under `path` (not following symlinks), optionally only names matching
    `pattern`. Stops after `limit` entries and says so. `one_fs`: never into another filesystem mounted inside (a
    drive's walk went on into a network share mounted in it). `but`: folders inside that aren't gone into, and files that aren't counted.
    `beyond`: further down than `max_depth`, only into the folders whose path from `path` on is of this kind."""
    t = Tally()
    seen = 0
    try:
        dev = path.stat().st_dev if one_fs else None
    except OSError:
        return t
    stack = [(path, 0)]
    while stack:
        d, depth = stack.pop()
        try:
            it = os.scandir(d)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except PermissionError:
            if d == path:
                _cant_open(path)
            t.unseen = True
            continue
        except OSError as err:
            if err.errno != errno.ENAMETOOLONG:         # (deeper than a path can say)
                raise
            t.unseen = True
            continue
        with it:
            for e in it:
                seen += 1
                if seen > limit:
                    t.truncated = True
                    return t
                try:
                    if e.is_dir(follow_symlinks=False):
                        if (depth < max_depth or beyond and beyond.fullmatch(os.path.relpath(e.path, path))) and Path(e.path) not in but \
                                and (dev is None or e.stat(follow_symlinks=False).st_dev == dev):
                            stack.append((Path(e.path), depth + 1))
                    elif e.is_file(follow_symlinks=False) and (pattern is None or pattern.search(e.name)) and not (but and Path(e.path) in but):
                        t.add(e.stat(follow_symlinks=False))
                except OSError:
                    continue
    return t


def human_size(n: float) -> str:
    for unit in ("bytes", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n} {unit}" if unit == "bytes" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def isdir(path: Path) -> bool:
    """Path.is_dir() that treats "permission denied" as "no" instead of raising (Python 3.14's does too). For the
    user's own files, where one in a folder of the home that is shut is noted (collecting_unread): a system folder that
    may need root is looked at with listing() or sys_children(), which say so."""
    return _is(stat.S_ISDIR, path)


def isfile(path: Path) -> bool:
    """Path.is_file(), "permission denied" read as "no" (see isdir)."""
    return _is(stat.S_ISREG, path)


def _is(kind: Callable[[int], bool], path: Path) -> bool:
    try:
        return kind(os.stat(path).st_mode)
    except PermissionError:
        _cant_open(path)
        return False
    except (OSError, ValueError):
        return False


def children(path: Path, walk: bool = False) -> list[Path]:
    """A folder's entries, sorted; [] when it is missing, not a folder, or can't be opened. For the user's own folders:
    one in the home that can't be opened is noted (collecting_unread), as one passed over on the way when `walk`: a
    folder met while walking through others, not one the check looks for. Never for a system folder (a test forbids
    children() of a sys_path in the checks): a folder only root can list isn't empty (a root-only folder of snapper
    configs isn't "no snapshots"), so those go through sys_children(), which raises Unreadable."""
    try:
        return sorted(path.iterdir())
    except (FileNotFoundError, NotADirectoryError):
        return []
    except PermissionError:
        _cant_open(path, walk)
        return []


def listing(path: Path) -> list[Path]:
    """A folder's entries, sorted; [] when it is missing or not a folder. One this process may not open raises
    Unreadable: the runner reports a system check without administrator access as couldn't check (rule 3), never as
    a folder with nothing in it."""
    try:
        return sorted(path.iterdir())
    except (FileNotFoundError, NotADirectoryError):
        return []
    except PermissionError as e:
        raise Unreadable(str(path)) from e


def listed(host: Host, path: str, suffix: str = "") -> list[Path] | None:
    """sys_children() of the names that end so, for a guide: None where the folder can't be listed, which the guide says (Path.glob takes it for an empty one)."""
    try:
        return [p for p in sys_children(host, path) if p.name.endswith(suffix)]
    except Unreadable:
        return None


def sys_children(host: Host, path: str) -> list[Path]:
    """listing() of a system folder (`path` as on the scanned machine: "/etc/snapper/configs")."""
    return listing(host.sys_path(path))


def sys_glob(host: Host, folder: str, pattern: str) -> list[Path]:
    """The entries of a system folder whose names match `pattern` (fnmatch), sorted: sys_children's rule (missing: none;
    can't be opened: Unreadable), then Path.match. For globs of one level below that folder: "*/repodata/repomd.xml"
    lists the folder, then each subfolder's, any of them unreadable raising."""
    parts = Path(pattern).parts
    found = [host.sys_path(folder)]
    for i, part in enumerate(parts):
        nxt = []
        for d in found:
            entries = listing(d) if i == 0 or d.is_dir() else []
            nxt += [e for e in entries if Path(e.name).match(part)]
        found = nxt
    return sorted(found)


def output(r) -> str | None:
    """A command's standard output when it ran and succeeded; None when it is missing or failed, never "" (which
    reads as "it said nothing": no snapshots, no updates, no keys). `r` is a host.CommandResult."""
    return r.stdout if r.ok else None


def own_dir(host: Host, path: Path) -> bool:
    """`path` is a folder, not a link to one, and the user's own (on the real system: a fixture's files are the test
    runner's): where a clean-up may start. A link there is made by whoever can write the folder it is in (a drive's
    maker, another account on a shared disk, a Flatpak app in its own ~/.var/app folder), and can point anywhere."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and (host.root != Path("/") or st.st_uid == host.uid)


def through_link(path: Path, home: Path) -> bool:
    """Whether `path` is reached through a symbolic link: anywhere from the user's home down to it (the home itself
    may be one, a home moved to another disk), or anywhere on its way for a path outside the home (a drive's
    .Trash-1000). Nothing is deleted through a link (DeleteFiles)."""
    p, h = os.path.normpath(path), os.path.normpath(home)
    if p == h or p.startswith(h.rstrip("/") + "/"):
        return os.path.realpath(p) != os.path.normpath(os.path.join(os.path.realpath(h), os.path.relpath(p, h)))
    return os.path.realpath(p) != p


# folders a clean-up passed over because they are reached through a link, while one fix's plan or guide is built
# (Check.plan_fix and plan_guide collect them for it): per thread, since checks run in a pool
_SKIPPED: contextvars.ContextVar[list[str] | None] = contextvars.ContextVar("skipped_links", default=None)


def link_note(host: Host, path: Path) -> str:
    """Why a folder reached through a link is neither counted nor cleaned, in words."""
    try:
        target = host.display(Path(os.path.realpath(path)))
    except (OSError, ValueError):
        target = "somewhere else"
    return (f"{host.display(path)} is reached through a link (to {target}), so nothing in it is counted or deleted: the "
            "app never deletes through a link, which a program or another account can point at your own files. If it "
            "is yours, clean it where it points.")


def skipped_link(host: Host, path: Path) -> None:
    """Says, in the fix being planned, that its clean-up passed over `path`: it is reached through a link."""
    got = _SKIPPED.get()
    if got is not None and (note := link_note(host, path)) not in got:
        got.append(note)


@contextlib.contextmanager
def collecting_skipped():
    """The notes skipped_link() gives while the plan is built (a list, filled as it goes)."""
    token = _SKIPPED.set([])
    try:
        yield _SKIPPED.get()
    finally:
        _SKIPPED.reset(token)


UNREAD_LABEL = "Couldn't be read"       # the evidence naming each (the runner's; not saved for an inventory)


@dataclass
class Unread:
    """What is in the user's home and couldn't be read while a check looked."""
    home: Path
    asked: list[Path] = field(default_factory=list)     # files and folders it looks for: nothing found isn't a pass
    passed: list[Path] = field(default_factory=list)    # folders met on a walk of the home (a container's database in a
    #                                                     project, another account's): said, and no more


# kept while one check looks, by Runner.run_check; per thread, as above
_UNREAD: contextvars.ContextVar[Unread | None] = contextvars.ContextVar("unread_files", default=None)


@contextlib.contextmanager
def collecting_unread(home: Path):
    """An Unread, filled as a check looks: files (read_text, read_json, read_jsonc), and folders it asked for (children,
    tally, files_under, isdir, isfile). Those deep inside one that is tallied aren't collected: other programs make them
    unreadable on purpose, as Podman does its containers'."""
    unread = Unread(home)
    token = _UNREAD.set(unread)
    try:
        yield unread
    finally:
        _UNREAD.reset(token)


def _cant_open(path: Path, walk: bool = False) -> None:
    """Notes a file or folder of the user's that can't be read (collecting_unread): by the outermost folder that is
    shut, when it is in one (whether what was asked for is in there can't be told either)."""
    got = _UNREAD.get()
    if got is None or not path.is_relative_to(got.home):
        return
    for parent in path.parents:
        if not parent.is_relative_to(got.home):
            break
        if not os.access(parent, os.X_OK):
            path = parent
    into = got.passed if walk else got.asked
    if path not in into:
        into.append(path)


def cant_read(path: Path) -> bool:
    """Whether a file is there but this account can't read it."""
    try:
        with open(path, "rb") as f:
            f.read(1)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    return False


def read_text(host: Host, path: Path) -> str | None:
    """A user file's text, or None if missing or unreadable. One in the user's home that is there and can't be read is
    noted (collecting_unread), and the check's result isn't a pass (Runner.run_check): a check needn't tell the two
    apart itself. A system file that may need root is read with host.read_sys, which raises Unreadable."""
    try:
        return host.read_file(path)
    except Unreadable:
        _cant_open(Path(path))
        return None


def format_changed_note(host: Host, e: FormatChanged) -> Note:
    where = host.display(Path(str(e.path)))
    return Note("limitation", "A file isn't in the form this check expects",
                f"{where}: {e.what}. The file may be damaged, or the program that keeps it may store "
                "this differently since this version of DA Privacy Kit was made: look for a newer "
                "version of DA Privacy Kit.")


def read_json(host: Host, path: Path):
    """A JSON file's data; None if missing, unreadable or empty. One that doesn't parse raises FormatChanged: the
    check couldn't read it, which is never a pass."""
    text = read_text(host, path)
    if text is None or not text.strip():
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError) as e:
        raise FormatChanged(path, f"it isn't valid JSON ({e})") from None


def read_jsonc(host: Host, path: Path):
    """JSON with comments and trailing commas (VS Code settings), as read_json."""
    text = read_text(host, path)
    if text is None or not text.strip():
        return None
    plain = strip_jsonc(text)
    if not plain.strip():
        return None                                     # comments alone: as an empty file, nothing is set
    try:
        return json.loads(plain)
    except (ValueError, RecursionError) as e:
        raise FormatChanged(path, f"it isn't valid JSON, even allowing comments ({e})") from None


def read_settings(host: Host, path: Path, comments: bool = False) -> dict:
    """The settings one JSON file holds, by name; {} where there is none. FormatChanged as read_json, and for JSON that is
    something else. A check that reads a file for each of several programs or profiles catches that for each: one damaged
    file says nothing of the others, whose findings it would hide."""
    data = (read_jsonc if comments else read_json)(host, path)
    if data is not None and not isinstance(data, dict):
        raise FormatChanged(path, "it isn't a list of settings")
    return data or {}


def strip_jsonc(text: str) -> str:
    return re.sub(r",(\s*[}\]])", r"\1", blank_comments(text))


def blank_comments(text: str) -> str:
    """JSON with comments, the comments turned into spaces: what is left stands where it did in `text`."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            out.append(" " * (end - i))
            i = end
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out.append(re.sub(r"[^\n]", " ", text[i:end]))
            i = end
            continue
        else:
            out.append(c)
        i += 1
    return "".join(out)


_JSON_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|[{}\[\],]', re.S)
_JSON_COLON = re.compile(r"\s*:\s*")


def jsonc_value_at(text: str, key: str) -> tuple[int, int] | None:
    """Where the value of `key`, one of a JSON-with-comments object's own keys, starts and ends in `text`: not one a
    comment names, nor another object's inside it. The last of them, which is the one that counts."""
    plain, depth, found = blank_comments(text), 0, None
    for m in _JSON_TOKEN.finditer(plain):
        t = m.group(0)
        if found is not None and found[1] < 0 and depth == 1 and t in ",}":
            found = (found[0], found[0] + len(plain[found[0]:m.start()].rstrip()))
        if t in "{[":
            depth += 1
        elif t in "}]":
            depth -= 1
        elif t[0] == '"' and depth == 1 and (colon := _JSON_COLON.match(plain, m.end())):
            try:
                if json.loads(t, strict=False) == key:
                    found = (colon.end(), -1)
            except ValueError:
                pass
    return found if found is not None and found[1] > found[0] else None


MAX_SQLITE_COPY = 256 * 1024 * 1024


def _sqlite_query(uri: str, sql: str, path: Path | None = None, rows: bool = False):
    """The query's count (the first column of its first row), or with `rows` every row. With `path`: a table or column
    the query names that the database lacks, while it has tables of its own, raises FormatChanged (an empty database,
    one its app has only just made, is just unreadable)."""
    con = sqlite3.connect(uri, uri=True, timeout=1)
    try:
        try:
            cur = con.execute(sql)
            return cur.fetchall() if rows else int(cur.fetchone()[0])
        except sqlite3.OperationalError as e:
            missing = re.match(r"no such (table|column): (\S+)", str(e))
            if path is not None and missing and con.execute("SELECT count(*) FROM sqlite_master WHERE type = 'table'").fetchone()[0]:
                raise FormatChanged(path, f"its database has no {missing.group(1)} {missing.group(2)}") from None
            raise
    finally:
        con.close()


def _memory_dir() -> str | None:
    """A folder in memory for a moment's copy of a database (never the disk: a deleted copy there could be read back)."""
    try:
        with open("/proc/self/mounts", encoding="utf-8", errors="replace") as f:
            in_memory = {w[1] for w in (line.split() for line in f) if len(w) > 2 and w[2] in ("tmpfs", "ramfs")}
    except OSError:
        return None
    for d in (os.environ.get("XDG_RUNTIME_DIR"), "/dev/shm"):
        if d and d in in_memory and os.access(d, os.W_OK):
            return d
    return None


def sqlite_count(path: Path, sql: str, optional: bool = False) -> int | None:
    """A count from an SQLite database. A live WAL is read from a verified, private RAM copy
    of the database and log. Without WAL records the main file is read as immutable. None if missing or
    unreadable; one that is there and couldn't be read is noted (_cant_open), so nothing found isn't a pass. A missing
    table or column in a populated database raises FormatChanged unless it is optional."""
    return _sqlite_read(path, sql, optional, rows=False)


def sqlite_rows(path: Path, sql: str, optional: bool = False) -> list[tuple] | None:
    """Every row a query gives, from an SQLite database opened as sqlite_count opens it."""
    return _sqlite_read(path, sql, optional, rows=True)


# what a read that saw the database change says, apart from one that couldn't read it at all
_CHANGED = object()
# the pauses between tries of a read that saw its database change (seconds; under half a second in all)
SQLITE_RETRY_PAUSES = (0.02, 0.1, 0.25)


class _Changed(OSError):
    """The database got shorter while it was copied (a checkpoint truncated the log): try again."""


def _sqlite_read(path: Path, sql: str, optional: bool, rows: bool):
    import tempfile
    from urllib.parse import quote_from_bytes

    def stamp(p: Path):
        st = p.stat()
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a regular database file")
        return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns

    def wal_stamp():
        try:
            return stamp(wal)
        except FileNotFoundError:
            return None

    def copy_bytes(src: Path, dest: Path, size: int) -> None:
        # Even if the writer appends continuously, never copy beyond the measured size.
        with os.fdopen(os.open(src, os.O_RDONLY | os.O_NONBLOCK), "rb") as f, dest.open("wb") as out:
            while size:
                chunk = f.read(min(size, 1024 * 1024))
                if not chunk:
                    raise _Changed("database changed while copying")
                out.write(chunk)
                size -= len(chunk)

    wal = path.with_name(path.name + "-wal")
    source = None if optional else path

    def attempt():
        db_before, wal_before = stamp(path), wal_stamp()
        if wal_before and wal_before[2]:
            # SQLite may create or modify a -shm even with mode=ro. Only open the copy,
            # and discard it if either original changed while the pair was copied.
            mem = _memory_dir()
            if not mem or db_before[2] + wal_before[2] > MAX_SQLITE_COPY:
                _cant_open(path)
                return None
            with tempfile.TemporaryDirectory(prefix="daprivacyscanner-db-", dir=mem) as d:
                copy = Path(d) / "db"
                try:
                    copy_bytes(path, copy, db_before[2])
                    copy_bytes(wal, copy.with_name("db-wal"), wal_before[2])
                except _Changed:
                    return _CHANGED
                if (db_before, wal_before) != (stamp(path), wal_stamp()):
                    return _CHANGED
                return _sqlite_query(copy.as_uri(), sql, source, rows)
        uri = "file:" + quote_from_bytes(os.fsencode(path)) + "?mode=ro&immutable=1"
        result = _sqlite_query(uri, sql, source, rows)
        return result if (db_before, wal_before) == (stamp(path), wal_stamp()) else _CHANGED

    # an app writing while it is read (a browser in use: its history, cookies) changes it during the copy now and
    # then; tried again a few times, briefly, before it is "couldn't read". Measured on a 100 MB database (50 reads):
    # written once a second, 42 answered with one try, all 50 with these; five times a second 33, then 37; twenty
    # times a second none either way (copying it takes longer than the gap between writes)
    for pause in (*SQLITE_RETRY_PAUSES, None):
        try:
            result = attempt()
        except (FileNotFoundError, NotADirectoryError):
            return None
        except (OSError, sqlite3.Error) as e:
            # there, and not read: its permissions, a damaged file. A table it doesn't have is an answer
            if not isinstance(e, sqlite3.OperationalError) or cant_read(path) or cant_read(wal):
                _cant_open(path)
            return None
        if result is not _CHANGED:
            return result
        if pause is None:
            break
        time.sleep(pause)
    _cant_open(path)                            # it changed each time it was read
    return None


def mode_of(path: Path) -> int | None:
    """A file's permission bits; None when it is missing or its folder can't be searched (not "no permissions")."""
    try:
        return path.stat().st_mode & 0o777
    except OSError:
        return None


# ------------------------------------------------------------------ the running system

def processes(host: Host, own: bool = False) -> set[str]:
    """Names (comm) of running processes; with `own`, only this user's (what a fix of the user's can act on: other
    accounts' copies are theirs to stop). A name is at most 15 characters: zeitgeist-daemon is "zeitgeist-daemo"."""
    out = set()
    for p in children(host.sys_path("/proc")):
        if p.name.isdigit():
            try:
                if own and host.root == Path("/") and p.stat().st_uid != host.uid:
                    continue
                out.add(comm(p))
            except OSError:
                continue
    return out


def removed_while_running(host: Host, name: str) -> bool:
    """Whether the processes called `name` run a program that has since been removed: /proc/PID/exe reads
    "PATH (deleted)" and nothing is at PATH now. Package managers remove the files and leave what runs running, a
    session's daemon until logout (KDE Connect's, tested with pacman). An upgrade leaves "(deleted)" too, with the new
    program at PATH. Only this user's processes count; False when none could be read."""
    found = False
    for p in children(host.sys_path("/proc")):
        if not p.name.isdigit():
            continue
        try:
            if host.root == Path("/") and p.stat().st_uid != host.uid:
                continue                                # another account's: its program can't be read
            if comm(p) != name:
                continue
            exe = os.readlink(p / "exe")
        except OSError:
            continue
        path, deleted = exe.removesuffix(" (deleted)"), exe.endswith(" (deleted)")
        if not deleted or not path.startswith("/") or os.path.lexists(host.sys_path(path)):
            return False
        found = True
    return found


def open_files(host: Host) -> list[tuple[str, frozenset[str]]]:
    """(process name, paths it holds) for each of this user's processes: its working directory,
    open files and mapped files, from /proc (what `fuser` reads). One pass over /proc: reading
    every process's memory map is the slow part (a browser maps thousands of files), so
    holders() asks this once per plan, not once per folder. The app's own process is left out:
    it never uses the user's folders by path, and the user couldn't close it to let a fix go ahead."""
    out = []
    me = str(os.getpid()) if host.root == Path("/") else None
    for p in children(host.sys_path("/proc")):
        if not p.name.isdigit() or p.name == me:
            continue
        try:
            if host.root == Path("/") and p.stat().st_uid != host.uid:
                continue                                # other users' processes can't be inspected anyway
            name = comm(p)
        except OSError:
            continue
        paths = set()
        for link in [p / "cwd", *children(p / "fd")]:
            try:
                paths.add(os.readlink(link))
            except OSError:
                continue
        try:
            for line in (p / "maps").read_text(errors="replace").splitlines():
                f = line.split(None, 5)
                if len(f) == 6 and f[5].startswith("/"):
                    paths.add(f[5])
        except OSError:
            pass
        out.append((name, frozenset(paths)))
    return out


def holders(scan, directory: Path) -> set[str]:
    """Names of this user's processes that have a file under `directory` open, mapped, or as
    their working directory. The reliable way to know an app is using its data folder, whatever
    its process is called: a fix must never clear a cache or history out from under a running
    app. The processes are read once per Scan (a plan is built from a fresh one)."""
    try:
        root = str(directory.resolve()).rstrip("/") + "/"
    except OSError:
        return set()
    return {name for name, paths in scan.open_files() if any(p.startswith(root) or p == root[:-1] for p in paths)}


def chromium_in_use(user_data_dir: Path) -> bool:
    """A Chromium-family browser keeps a SingletonLock symlink in its user data directory while
    it runs (it names the host and PID; only its presence is used)."""
    try:
        return (user_data_dir / "SingletonLock").is_symlink()
    except OSError:
        return False


@dataclass(frozen=True)
class Mount:
    source: str
    target: str
    fstype: str
    options: str


VIRTUAL_FS = frozenset({"proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2", "securityfs", "pstore",
                        "efivarfs", "bpf", "debugfs", "tracefs", "configfs", "fusectl", "mqueue", "hugetlbfs",
                        "autofs", "binfmt_misc", "rpc_pipefs", "nsfs", "ramfs", "squashfs", "overlay", "fuse.portal",
                        "fuse.gvfsd-fuse", "selinuxfs", "erofs"})


def mounts(host: Host) -> list[Mount]:
    out = []
    for line in (host.read_sys("/proc/mounts") or "").splitlines():
        f = line.split()
        if len(f) >= 4:
            out.append(Mount(f[0], unescape_mount(f[1]), f[2], f[3]))
    return out


PROC_HIDDEN = {"1", "2", "4", "noaccess", "invisible", "ptraceable"}     # ptraceable: only what one may trace


def proc_hidepid(host: Host) -> str | None:
    """/proc's hidepid option as mounted ("" where it has none, the kernel's 0); None when its mount can't be found."""
    proc = next((m for m in reversed(mounts(host)) if m.target == "/proc" and m.fstype == "proc"), None)
    return None if proc is None else dict(o.partition("=")[::2] for o in proc.options.split(",")).get("hidepid", "")


def proc_hides_others(host: Host) -> bool:
    """Whether /proc hides other accounts' processes: one not seen there may still run."""
    return proc_hidepid(host) in PROC_HIDDEN


def storage_mounts(host: Host) -> list[Mount]:
    """Mounted filesystems that hold files (not /proc, tmpfs, snaps...)."""
    return [m for m in mounts(host) if m.fstype not in VIRTUAL_FS]


# what systemctl says when it couldn't ask systemd (its bus didn't answer, or isn't there to answer): nothing about
# the unit, so not "inactive". systemd 256 and later name the bus: "Failed to connect to system scope bus via local
# transport: ..." (Fedora 44's 259, seen on 2026-11-29), 255 and before "Failed to connect to bus: ..."
SYSTEMD_UNREACHABLE = re.compile(r"Failed to connect to (the )?(\w+ scope )?bus|Connection timed out|"
                                 r"Transport endpoint is not connected|Message recipient disconnected|"
                                 r"Failed to (get|list) [^:]*: Connection")


# what an older systemctl says, on stderr alone, of a unit there isn't (255 answers "not-found")
NO_SUCH_UNIT = re.compile(r"No such file or directory|not loaded|not[ -]found|could not be found|does not exist", re.I)


def systemctl_state(host: Host, verb: str, unit: str, user: bool = False) -> str:
    """`systemctl [--user] is-active|is-enabled <unit>` output ("active", "enabled", "masked",
    ...), or "" if systemctl is missing (or, with an older systemd, the unit is). Raises NoAnswer when systemctl timed
    out, couldn't run, couldn't reach systemd, or says anything else in place of a state ("Access denied"): that says nothing of the
    unit, and the 45 callers comparing with "active" or "enabled" took it for off (whoopsie and abrtd off, Bluetooth passed, Avahi left out)."""
    argv = ["systemctl"] + (["--user"] if user else []) + [verb, unit]
    r = host.run(*argv)
    if r.missing:
        return ""
    first, said = (r.stdout.strip().splitlines() or [""])[0], (r.stderr or "").strip()
    if r.returncode in (TIMED_OUT, CANT_RUN) or r.returncode < 0 or not first and (
            SYSTEMD_UNREACHABLE.search(said) or said and not NO_SUCH_UNIT.search(said)) or not re.fullmatch(r"[a-z-]*", first):
        raise NoAnswer(f"systemctl {verb} {unit} didn't answer ({(r.stderr or '').strip()[:100] or 'no answer'})")
    return first


def user_unit_off(host: Host, unit: str) -> str:
    """Why a unit of the user's session that is to watch or clean up doesn't: "" where it is enabled and runs. An enabled one that failed, or was stopped, does nothing until
    the next login, and passed for one that does (the review of 43020bf, group 3); one that runs and isn't enabled does what it is to until the logout
    (user_unit_runs)."""
    enabled, active = systemctl_state(host, "is-enabled", unit, user=True), systemctl_state(host, "is-active", unit, user=True)
    if active == "active":
        return "" if enabled == "enabled" else f"{unit} runs only until you log out"
    if enabled in ("enabled", "enabled-runtime"):
        return f"{unit} doesn't run now ({active or 'in an unknown state'})"
    return f"{unit} is {enabled or 'in an unknown state'}"


def user_unit_runs(host: Host, unit: str) -> bool:
    """Whether a unit of the user's session runs now, for however long."""
    return systemctl_state(host, "is-active", unit, user=True) == "active"


def installed(host: Host, *programs: str) -> bool:
    return any(host.runner.which(p) for p in programs)


def cups_not_asked(host: Host) -> str | None:
    """Why a scan doesn't ask CUPS (cupsctl, lpstat), or None when it may: only while cups.service runs, and only this
    computer's. Through cups.socket a command starts the service when it isn't running (a scan changes nothing), and
    CUPS_SERVER or a ServerName in ~/.cups/client.conf or /etc/cups/client.conf, in that order, has it ask another
    computer (a scan reaches no network). Without systemd, which has no socket to start it, by cupsd running."""
    state = systemctl_state(host, "is-active", "cups")
    if state != "active" and not (state == "" and "cupsd" in processes(host)):
        return "CUPS isn't running (asking would start it)"
    server = host.environ.get("CUPS_SERVER", "").strip()
    for path in () if server else (host.home / ".cups/client.conf", host.sys_path("/etc/cups/client.conf")):
        try:
            named = re.findall(r"^\s*ServerName\s+(\S+)", host.read_file(path) or "", re.M | re.I)
        except Unreadable:
            return f"{host.display(path)} can't be read, so which computer CUPS would ask isn't known"
        if named:
            server = named[-1]                        # the last one in a file wins, as CUPS reads it
            break
    name = server.split("/")[0]                       # host[:port][/version=1.1]; a path is a local socket
    name = name[1:name.find("]")] if name.startswith("[") else name.split(":")[0] if name.count(":") == 1 else name
    local = not server or server.startswith("/") or name.lower() in ("localhost", "::1") or name.startswith("127.")
    return None if local else f"CUPS here asks another computer ({server[:60]})"


SYSTEM_PROGRAM_DIRS = ("/usr/sbin", "/sbin", "/usr/bin")


def system_program(host: Host, name: str) -> str:
    """How to run a program kept in a system folder the user's PATH may leave out (Debian's and openSUSE's have no
    /usr/sbin, where NetworkManager is): its full path when only that finds it, else its name (where it isn't in any
    of them, it is then not found, as `installed` says)."""
    if not host.runner.which(name):
        for d in SYSTEM_PROGRAM_DIRS:
            if host.runner.which(f"{d}/{name}"):
                return f"{d}/{name}"
    return name


def xdg_user_dir(host: Host, paths: PathResolver, name: str) -> Path | None:
    """XDG_<name>_DIR from user-dirs.dirs (e.g. "DOWNLOAD", "PICTURES"), or None."""
    text = read_text(host, paths.config_home / "user-dirs.dirs") or ""
    m = re.search(rf'^XDG_{name}_DIR="([^"]*)"', text, re.M)
    if not m:
        return None
    value = m.group(1).replace("$HOME", str(host.home))
    p = Path(value)
    return p if p.is_absolute() and p != host.home else None


def user_names(host: Host) -> tuple[str, list[str]]:
    """The user's login name and the words of their full name (GECOS), for spotting names in
    hostnames and device aliases."""
    login = host.environ.get("USER") or host.environ.get("LOGNAME") or host.home.name
    words: list[str] = []
    r = host.run("getent", "passwd", login)
    line = r.stdout if r.ok else ""
    f = line.strip().split(":")
    if len(f) >= 5:
        words = [w for w in re.split(r"[\s,]+", f[4].split(",")[0]) if len(w) >= 3]
    return login, words


# Logins and name words that name nobody (a test account's "test", a live session's "user"): a hostname that
# contains one ("BuildTestPC") doesn't identify its owner
GENERIC_NAMES = frozenset({
    "admin", "administrator", "user", "users", "test", "tester", "testing", "guest", "root", "live", "liveuser",
    "demo", "default", "owner", "home", "family", "office", "work", "student", "dev", "developer", "local", "localhost",
    "computer", "laptop", "desktop", "server", "workstation", "linux", "ubuntu", "kubuntu", "xubuntu", "mint", "fedora",
    "debian", "arch", "manjaro", "kali", "vagrant", "nobody"})
# what follows a name in a hostname made of words run together ("alicepc", "alicelaptop", "jsmithsmacbook")
_DEVICE_TAIL = re.compile(r"s?(?:pc|laptop|desktop|computer|mac|macbook|book|box|tower|workstation|notebook|thinkpad|"
                          r"server|nb|ws)?\d*")
# the words of a hostname: split at separators and where the case changes ("BuildTestPC": GPU, Test, PC)
_WORDS = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")


def mentions_name(text: str, login: str, words: list[str]) -> str | None:
    """The login or a word of the full name that `text` (a hostname, a Bluetooth alias) contains as a word of its own,
    possibly followed by a possessive s and a device word ("alice-laptop", "AlicesPC", "jsmith-pc", "alicepc"); never
    a name inside another word ("ann" in "planner"), nor a login that names nobody ("test" in "BuildTestPC")."""
    words_of = [t.lower() for part in re.split(r"[^A-Za-z0-9]+", text) for t in _WORDS.findall(part)]
    # a word may span a case change or a separator ("JSmithLaptop", "jo-anne-pc"): runs of up to three, from a word's start
    tokens = ["".join(words_of[i:i + n]) for i in range(len(words_of)) for n in (1, 2, 3) if i + n <= len(words_of)]
    for w in [login, *words]:
        name = (w or "").lower()
        if len(name) < 3 or name in GENERIC_NAMES:
            continue
        if any(t.startswith(name) and _DEVICE_TAIL.fullmatch(t[len(name):]) for t in tokens):
            return w
    return None


# ------------------------------------------------------------------ browsers

# Where each browser keeps its profiles is browsers.yaml's `profiles` (browsers.ProfileFolder): the one registry,
# which these readers go by


@dataclass(frozen=True)
class BrowserDir:
    browser: str
    root: Location              # the browser's user data directory
    ids: tuple[str, ...] = ()   # the browsers.yaml ids of the browsers that use this folder (Chromium's is shared)

    @property
    def label(self) -> str:
        how = "" if self.root.install == "native" else f", {self.root.install}"
        return f"{self.browser}{how}"


def chromium_used(p: Path) -> bool:
    """Whether a browser has run in this user data folder: it has its Local State, or a profile folder (Default,
    Profile N). Other programs make the folder too, with nothing of the browser's in it: Omarchy's packages a
    NativeMessagingHosts folder for browsers that aren't installed, and Plasma Browser Integration one under
    ~/.var/app/com.google.Chrome without Flatpak installed (seen on both)."""
    if isfile(p / "Local State"):
        return True
    return any(c.name == "Default" or c.name.startswith("Profile ") for c in children(p) if isdir(c))


def chromium_dirs(paths: PathResolver, any_folder: bool = False) -> list[BrowserDir]:
    """Each Chromium-based browser's user data folder, native, Flatpak and Snap, where the browser has run
    (chromium_used); with `any_folder`, every folder of the name (crash reports are looked for in each)."""
    from ..browsers import load
    found: dict[Path, tuple[str, Location, list[str]]] = {}       # one folder, however many browsers use it
    for f in load().folders("chromium"):
        locs = paths.config(f.config) + [loc for loc in (paths.locate(Base.CONFIG, f.config, flatpak=[f.flatpak])
                                                           if f.flatpak else []) if loc.install == "flatpak"]
        if f.snap:
            for root in paths.snap_roots(f.snap):
                p = root.path / (f.snap_dir or f.config)
                if isdir(p):
                    locs.append(Location(p, "snap", f.snap, root.revision, root.current))
        for loc in locs:
            entry = found.setdefault(loc.path, (f.name, loc, []))
            if f.browser not in entry[2]:
                entry[2].append(f.browser)
    out = [BrowserDir(name, loc, tuple(ids)) for name, loc, ids in found.values()]
    return out if any_folder else [d for d in out if chromium_used(d.root.path)]


def chromium_profiles(d: BrowserDir) -> list[Path]:
    """Profile directories ("Default", "Profile 1", ...) in a Chromium user data directory."""
    return [p for p in children(d.root.path) if (p.name == "Default" or p.name.startswith("Profile "))
            and isfile(p / "Preferences")]


# Firefox-family profile roots: the browsers' are browsers.yaml's; Thunderbird, no browser, is here: (name, native
# dot-dir, folder in ~/.config, flatpak id, snap name). Thunderbird, built with MOZ_APP_PROFILE=thunderbird, makes its
# profiles in $XDG_CONFIG_HOME/thunderbird when ~/.thunderbird isn't there (nsXREDirProvider's GetLegacyOrXDGHomePath
# and AppendProfilePath, read at Thunderbird 157 and 162)
MOZILLA_OTHERS = (("Thunderbird", ".thunderbird", "thunderbird", "org.mozilla.Thunderbird", "thunderbird"),)


@dataclass(frozen=True)
class MozProfile:
    app: str
    path: Path
    install: str

    @property
    def label(self) -> str:
        how = "" if self.install == "native" else f", {self.install}"
        return f"{self.app} profile {self.path.name}{how}"


def mozilla_profiles(host: Host, paths: PathResolver, apps: Iterable[str] | None = None) -> list[MozProfile]:
    """Profiles listed in each profiles.ini (native, Flatpak, Snap and the XDG location newer Firefox uses), and those
    of a profile group: Firefox's profile manager (browser.profiles.enabled, on by default in 157 and 162) lists only a
    group's first profile there, with StoreID=X, and the rest in "Profile Groups/X.sqlite" beside profiles.ini, table
    Profiles, `path` relative to that folder (ProfilesDatastoreService.sys.mjs, SelectableProfileService's
    getRelativeProfilePath)."""
    from ..browsers import load
    out, seen = [], set()
    folders = [(f.name, f.home, f.config, f.flatpak, f.snap) for f in load().folders("mozilla")]
    for name, dotdir, config, fp, snap in folders + list(MOZILLA_OTHERS):
        if apps is not None and name not in apps:
            continue
        roots = paths.dotdir(dotdir, flatpak=[fp] if fp else [], snap=[snap] if snap else []) if dotdir else []
        if config:
            roots += paths.config(config, flatpak=[fp] if fp else [])
        for root in roots:
            ini = read_text(host, root.path / "profiles.ini") or ""
            for m in re.finditer(r"^\[Profile\d+\]\s*$(.*?)(?=^\[|\Z)", ini, re.M | re.S):
                body = m.group(1)
                p = re.search(r"^Path=(.+)$", body, re.M)
                if not p:
                    continue
                rel = re.search(r"^IsRelative=(\d)", body, re.M)
                prof = (root.path / p.group(1).strip()) if (not rel or rel.group(1) == "1") else Path(p.group(1).strip())
                found = [prof]
                store = re.search(r"^StoreID=([A-Za-z0-9_.-]+)\s*$", body, re.M)
                if store:
                    group = sqlite_rows(root.path / "Profile Groups" / f"{store.group(1)}.sqlite",
                                        'SELECT path FROM "Profiles"', optional=True) or []
                    found += [root.path / r[0] for r in group if isinstance(r[0], str) and r[0]]
                for prof in found:
                    if isdir(prof) and prof.resolve() not in seen:
                        seen.add(prof.resolve())
                        out.append(MozProfile(name, prof, root.install))
    return out


def mozilla_cache(paths: PathResolver, p: MozProfile) -> Path:
    """A Firefox-family profile's disk cache (cache2). Firefox keeps it outside the profile, at the profile's place
    under the profiles' root mirrored into the cache folder: ~/.mozilla/firefox/X or ~/.config/mozilla/firefox/X ->
    ~/.cache/mozilla/firefox/X/cache2 (tested on Firefox 157), ~/.librewolf/X -> ~/.cache/librewolf/X/cache2. A Flatpak's
    cache folder is ~/.var/app/ID/cache, a Snap's .cache beside the dot folder. A profile outside its root (IsRelative=0)
    keeps the cache inside it. VERIFY: the forks' and the Snap's cache folders."""
    prof = p.path
    root = prof.parent
    rel = "mozilla/firefox" if root.parts[-2:] in (("mozilla", "firefox"), (".mozilla", "firefox")) else root.name.lstrip(".")
    base = paths.cache_home
    if p.install == "flatpak":
        app = next((a for a in prof.parents if a.parent == paths.flatpak_root), None)
        base = app / "cache" if app is not None else base
    elif p.install == "snap":
        home = next((a.parent for a in prof.parents if a.name.startswith(".")), None)
        base = home / ".cache" if home is not None else base
    out = base / rel / prof.name / "cache2"
    inside = prof / "cache2"
    return inside if not isdir(out) and isdir(inside) else out


_PREF = re.compile(r'^\s*user_pref\(\s*"([^"]+)"\s*,\s*(.+?)\s*\)\s*;', re.M)


# a string (kept: an address in it holds //), or a comment as Firefox's prefs parser reads them
_JS_COMMENT = re.compile(r'"(?:[^"\\\n]|\\.)*"|/\*.*?(?:\*/|\Z)|//[^\n]*|(?<![^\n])[ \t]*#[^\n]*', re.S)


def firefox_prefs(host: Host, profile: Path) -> dict:
    """prefs.js with user.js on top (user.js wins at startup)."""
    out: dict = {}
    for name in ("prefs.js", "user.js"):
        text = read_text(host, profile / name) or ""
        if name == "user.js":                   # written by people: settings they commented out aren't set
            text = _JS_COMMENT.sub(lambda m: m.group(0) if m.group(0).startswith('"') else "", text)
        for key, raw in _PREF.findall(text):
            try:
                out[key] = json.loads(raw)
            except ValueError:
                out[key] = raw
    return out


FIREFOX_POLICY_FILES = ("/etc/firefox/policies/policies.json", "/usr/lib/firefox/distribution/policies.json",
                        "/usr/lib64/firefox/distribution/policies.json", "/opt/firefox/distribution/policies.json",
                        "/usr/lib/firefox-esr/distribution/policies.json")


def firefox_policies(host: Host) -> dict:
    """The policies Firefox applies: those of /etc's file alone where it exists, whatever is in it, else those its
    distribution put beside the program (EnterprisePoliciesParent.sys.mjs, _getConfigurationFile: one file, never both).
    Merged, a policy only the distribution's file has read as in force after the app itself had made /etc's."""
    out: dict = {}
    system = FIREFOX_POLICY_FILES[0]
    for p in (system,) if os.path.lexists(host.sys_path(system)) else FIREFOX_POLICY_FILES[1:]:
        try:
            data = json.loads(host.read_sys(p) or "null")
        except (ValueError, Unreadable):
            continue
        if isinstance(data, dict) and isinstance(data.get("policies"), dict):
            out.update(data["policies"])
    return out


# Helium, built without Google's branding and leaving policy_paths.cc alone, reads Chromium's (/etc/chromium/policies:
# Chromium 159's kPolicyPath for every build that isn't Chrome or Chrome for Testing)
CHROMIUM_POLICY_DIRS = {
    "Google Chrome": "/etc/opt/chrome/policies/managed", "Chromium": "/etc/chromium/policies/managed",
    "Brave": "/etc/brave/policies/managed", "Microsoft Edge": "/etc/opt/edge/policies/managed",
    "Vivaldi": "/etc/vivaldi/policies/managed", "Helium": "/etc/chromium/policies/managed",
}


def chromium_policies(host: Host, browser: str) -> dict:
    """The policies a Chromium-family browser finds in its managed folder, as it reads them (config_dir_policy_loader.cc): every
    file there whatever its name is, comments, trailing commas and line breaks in a string allowed, and one it can't make sense
    of passed over, not the others; of a policy in several files the last one's, by their names."""
    out: dict = {}
    d = next((v for k, v in CHROMIUM_POLICY_DIRS.items() if browser.startswith(k)), None)
    if not d:
        return out
    for f in children(host.sys_path(d)):     # as the user sees it: what the browser, run as the user, can't read
        if isfile(f):
            try:
                data = json.loads(strip_jsonc((read_text(host, f) or "").removeprefix("\ufeff")), strict=False)
            except (ValueError, RecursionError):
                continue
            if isinstance(data, dict):
                out.update(data)
    return out


def dig(data, *keys, default=None):
    for k in keys:
        if not isinstance(data, dict) or k not in data:
            return default
        data = data[k]
    return data


# ------------------------------------------------------------------ thumbnails and recent files

PNG_TEXT_MAX = 64 * 1024              # what a compressed text chunk may inflate to: a path, not a bomb


def _inflate(data: bytes) -> bytes | None:
    import zlib
    try:
        d = zlib.decompressobj()
        out = d.decompress(data, PNG_TEXT_MAX)
        return None if d.unconsumed_tail else out
    except zlib.error:
        return None


def png_text(head: bytes) -> dict[str, str]:
    """The text chunks from the start of a PNG (thumbnails put Thumb::URI there, before the image data): tEXt, and
    zTXt and iTXt, compressed or not. Qt (KIO's thumbnailer: Dolphin, Gwenview) writes any text longer than 40
    characters as zTXt, so on KDE nearly every Thumb::URI is one (seen with Dolphin 26.08), and iTXt for text that
    isn't Latin-1. `head` only needs the first few KB."""
    out: dict[str, str] = {}
    if not head.startswith(b"\x89PNG\r\n\x1a\n"):
        return out
    i = 8
    while i + 8 <= len(head):
        length = int.from_bytes(head[i:i + 4], "big")
        kind = head[i + 4:i + 8]
        data = head[i + 8:i + 8 + length]
        if kind == b"IDAT" or len(data) < length:
            break
        if kind in (b"tEXt", b"zTXt", b"iTXt") and b"\0" in data:
            k, rest = data.split(b"\0", 1)
            value: bytes | None = None
            if kind == b"tEXt":
                out[k.decode("latin-1")] = rest.decode("utf-8", errors="replace")
            elif kind == b"zTXt" and rest[:1] == b"\0":                     # compression method 0: zlib
                value = _inflate(rest[1:])
                if value is not None:
                    out[k.decode("latin-1")] = value.decode("latin-1")
            elif kind == b"iTXt" and len(rest) >= 2 and rest.count(b"\0", 2) >= 2:
                flag, method = rest[0], rest[1]
                _lang, _translated, text = rest[2:].split(b"\0", 2)
                value = text if flag == 0 else _inflate(text) if method == 0 else None
                if value is not None:
                    out[k.decode("latin-1")] = value.decode("utf-8", errors="replace")
        i += 12 + length
    return out


def uri_path(uri: str) -> str | None:
    """The local path of a file:// URI."""
    from urllib.parse import unquote, urlsplit

    u = urlsplit(uri)
    return unquote(u.path) if u.scheme == "file" else None


def thumbnail_dirs(paths: PathResolver) -> list[Path]:
    return [loc.path for loc in paths.cache("thumbnails", all_flatpaks=True, all_snaps=True)]


def thumbnail_uris(paths: PathResolver, limit: int = WALK_LIMIT) -> tuple[list[str], int]:
    """The original URI of every cached thumbnail, and how many thumbnails there are."""
    entries, count = thumbnail_entries(paths, limit)
    return [u for _, u in entries], count


def thumbnail_entries(paths: PathResolver, limit: int = WALK_LIMIT) -> tuple[list[tuple[Path, str]], int]:
    """(thumbnail file, original URI) for every cached thumbnail, and how many there are."""
    uris: list[tuple[Path, str]] = []
    count = 0
    for d in thumbnail_dirs(paths):
        stack = [d]
        while stack:
            for p in children(stack.pop()):
                if count >= limit:
                    return uris, count
                if isdir(p):
                    stack.append(p)
                elif p.suffix == ".png":
                    count += 1
                    try:
                        with open(p, "rb") as f:
                            head = f.read(4096)
                            uri = png_text(head).get("Thumb::URI")
                            if uri is None and len(head) == 4096:
                                # a colour profile (iCCP, Qt writes one for a picture that has it) can come first
                                uri = png_text(head + f.read(60 * 1024)).get("Thumb::URI")
                    except OSError:
                        continue
                    if uri:
                        uris.append((p, uri))
    return uris, count


def recent_files(paths: PathResolver) -> list[Path]:
    """Every recently-used.xbel (GTK's recent files list), native and sandboxed."""
    return [loc.path for loc in paths.data("recently-used.xbel", all_flatpaks=True, all_snaps=True)]


def recent_hrefs(host: Host, xbel: Path) -> list[str]:
    from html import unescape

    return [unescape(h) for h in re.findall(r'<bookmark\s[^>]*href="([^"]+)"', read_text(host, xbel) or "")]


def files_under(root: Path, limit: int = WALK_LIMIT, pattern: re.Pattern | None = None) -> tuple[list[Path], bool]:
    """Every regular file under `root` (symlinks not followed, never into what is mounted inside, another filesystem or
    a folder of the same one: what DeleteFiles leaves alone isn't listed as deleted), for a deletion plan; and whether
    the walk stopped at `limit`."""
    out, stack = [], [root]
    try:
        dev = os.stat(root).st_dev                  # the folder scandir lists (the root as given, as before)
    except OSError:
        return [], False
    top, real = os.fspath(root), os.path.realpath(root)
    mounted = (trees.mounts_below(root) or set()) - {real}
    while stack:
        d = stack.pop()
        try:
            it = os.scandir(d)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except PermissionError:
            if d == root:
                _cant_open(root)
            continue
        with it:
            for e in it:
                try:
                    if e.is_dir(follow_symlinks=False):
                        if os.stat(e.path, follow_symlinks=False).st_dev == dev \
                                and (not mounted or real + e.path[len(top):] not in mounted):
                            stack.append(Path(e.path))
                    elif e.is_file(follow_symlinks=False) and (pattern is None or pattern.search(e.name)):
                        out.append(Path(e.path))
                        if len(out) >= limit:
                            return out, True
                except OSError:
                    continue
    return out, False
