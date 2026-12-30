"""Files in and out of the browser in the RAM disk (docs/TECHNICAL.md, Tools). The sandboxed browser sees
only its own folder, so the app moves files across, and the browser never learns where yours are:

- Uploads: a file the user chooses is copied (never moved, never linked, never reached through a link
  inside ~/TempBrowser, which the browser could have planted) into the browser's "To upload" folder,
  which the sandbox gives it read-only: it can pick the file in its own Browse… dialog, but can't change or replace anything there. Photos and documents can be cleaned of their
  metadata on the way (mat2, as Remove metadata does), so a picture uploaded through Tor doesn't
  give away where it was taken; the cleaning happens in a folder of the app's own, out of the
  browser's sight, and only the cleaned copy goes into To upload. The file's name goes with it
  (sites see it): the page says so.
- Downloads: the browser saves into its own Downloads folder, which a compromised browser could
  fill with anything: a link to ~/.ssh/id_ed25519 leads nowhere inside the sandbox but to the real
  key outside it. So the app reads the folder one name at a time without following links (every
  folder from the RAM disk down), takes regular files on the RAM disk only, each with one link,
  finished ones only (no .part, unchanged for a moment), and writes a new file where the user
  chooses, never over an existing one and never executable. Each is judged by its content
  (tools/sniff.py) before it is listed: a program named like a document is named as a program.
  The browser can still change a file after it is listed, or while it is copied (the folder is its
  own): so Save… and View offline… first copy it where no sandbox reaches (snapshot), judge that
  copy, and go on only when it is what the page showed (`check`: its size and what it is), saving or
  opening that copy, never the browser's file.
  A document or picture can be opened with View offline… (tools/viewer.py): the user's own viewer
  in a sandbox with no network, so it can't fetch anything.

- The TempOutbox: a folder per browser at the RAM disk's top, "~/TempBrowser/Outbox for Tor Browser",
  which no sandbox is given. The user copies files into it (with the file manager, like the permanent
  ~/Outbox); the app, while it runs, cleans each of metadata (as Add a file to upload… does) and puts
  the clean copy in that browser's To upload, moving the original into Originals inside it (it may be
  the user's only copy, if they moved it in) and a file mat2 can't clean into "Not cleaned", never into
  To upload. Made with the browser, on by default, unless the permanent Outbox is set up: then the page
  says to use that one and copy from ~/Outbox/Cleaned. No desktop notification (a notification
  history can keep the names on the disk): the panel lists what happened.

Both stay in the RAM disk until it is closed. Nothing is recorded."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import shutil
import stat
import threading
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .. import host as _host
from .. import trees
from ..host import Host
from . import ramdisk, sniff
from .sandbox import DOWNLOADS, UPLOADS

SETTLE = 2.0                    # seconds a download must be unchanged to count as finished
MAX_LISTED = 200
MAX_CACHED = 500


class TransferError(ValueError):
    pass


class Elsewhere(TransferError):
    """What is seen there isn't on ~/TempBrowser, or can't be told to be: something else is mounted there."""


class Changed(TransferError):
    """A download isn't what the page showed any more (it was changed after it was listed)."""


def _browser_home(host: Host, folder: str) -> Path:
    return ramdisk.folder(host, ramdisk.BROWSER) / folder / "Browser"


def uploads_dir(host: Host, folder: str) -> Path:
    return _browser_home(host, folder) / UPLOADS


def downloads_dir(host: Host, folder: str) -> Path:
    return _browser_home(host, folder) / DOWNLOADS


def prepare(host: Host, folder: str) -> None:
    """The two folders, made before the browser starts (the sandbox binds "To upload" read-only).
    Refuses when either is a link or not a folder: the browser could have put it there."""
    fd = _open_dir(host, _browser_home(host, folder))
    try:
        for name in (UPLOADS, DOWNLOADS):
            try:
                sub = _into(fd, name, create=True)
                yours = os.fstat(sub).st_uid == host.uid
                os.close(sub)
            except OSError:
                yours = False
            if not yours:
                raise TransferError(f"{name} in the browser's folder isn't a folder of yours any more. Close ~/TempBrowser "
                                    "and set the browser up again.")
    finally:
        os.close(fd)


def _disk(host: Host) -> int:
    """The browser's RAM disk, opened (ramdisk.opened). Elsewhere while something else is mounted over it: what is seen
    there isn't in it."""
    try:
        return ramdisk.opened(host, ramdisk.folder(host, ramdisk.BROWSER))
    except ramdisk.NotTheDisk as e:
        raise Elsewhere(e.strerror) from None


def _into(dir_fd: int, name: str, create: bool = False) -> int:
    """The folder `name` in the one open as `dir_fd`, on the RAM disk itself, opened (made first, with `create`, where there
    is none): never through a link, nor one that something is mounted on. A folder of the user's bound over To upload was
    listed as the browser's, copied into, and its files deleted (review of 2026-12-29). OSError, or Elsewhere."""
    if create:
        try:
            os.mkdir(name, 0o700, dir_fd=dir_fd)
        except FileExistsError:
            pass
    try:
        return trees.open_folder(name, dir_fd)
    except OSError as e:
        if e.errno != errno.EBUSY:
            raise
        raise Elsewhere(f"Something else is mounted on “{name}” in ~/{ramdisk.BROWSER}, so what is there isn't in it. Unmount it "
                        "first.") from None


def _open_dir(host: Host, path: Path) -> int:
    """`path` (under the RAM disk) opened one name at a time from the RAM disk, never through a link, nor into anything
    mounted inside it."""
    try:
        fd = _disk(host)
    except OSError as e:
        raise TransferError(f"~/{ramdisk.BROWSER} can't be opened: {e.strerror or e}.") from None
    try:
        for part in path.relative_to(ramdisk.folder(host, ramdisk.BROWSER)).parts:
            nfd = _into(fd, part)
            os.close(fd)
            fd = nfd
        return fd
    except BaseException as e:
        os.close(fd)
        if isinstance(e, OSError):
            raise TransferError(f"{path.name} in the browser's folder isn't a folder any more (or is a link).") from None
        raise


def safe_name(name: str) -> str:
    """A name to save as: no control characters or slashes, not hidden, not starting with a dash,
    at most 200 bytes."""
    name = "".join("_" if unicodedata.category(c).startswith("C") or c in "/\\" else c for c in name).strip()
    name = name.lstrip(".-") or "download"
    while len(name.encode()) > 200:
        stem, ext = os.path.splitext(name)
        name = stem[:-1] + ext if len(stem) > 1 else name[:-1]
    return name


# What each download is, remembered while it is unchanged: (device, inode, size, mtime, ctime) -> (what it is,
# digest). The ctime, which no program can set back (utime changes it too), is in the key: a picture rewritten as
# a program of the same size, its mtime put back, stayed "a PNG picture" in the list while Save… found it changed
# every time (the 2026-10-17 review).
_SEEN: dict[tuple[int, int, int, int, int], tuple[sniff.Inspection, str]] = {}
_SEEN_LOCK = threading.Lock()
# One download judged at a time, and a listing that finds another being judged doesn't wait for it: a listing is
# asked for every few seconds while the browser runs, each in a worker thread of the server's, and a file that
# took long to read (a huge or endless one) held one worker per poll until none was left, Quit's included.
_INSPECTING = threading.Lock()
BUDGET = 1.0                    # seconds a listing spends judging new downloads; the rest wait for the next one
STOP = threading.Event()        # set while ~/TempBrowser is wiped: a digest under way stops


class Stopped(TransferError):
    pass


def digest(fd: int, limit: int | None = None) -> str:
    """SHA-256 of what `fd` holds, read from the start (at most `limit` bytes: more is refused, Stopped). Stops when
    ~/TempBrowser is being closed (STOP)."""
    h = hashlib.sha256()
    offset = 0
    while chunk := os.pread(fd, 1 << 20, offset):
        h.update(chunk)
        offset += len(chunk)
        if STOP.is_set() or (limit is not None and offset > limit):
            raise Stopped("It wasn't read to its end.")
    return h.hexdigest()


def _disk_size(fd: int) -> int:
    """The bytes the RAM disk that `fd` is on can hold."""
    v = os.fstatvfs(fd)
    return v.f_blocks * v.f_frsize


def _room(fd: int) -> int:
    v = os.fstatvfs(fd)
    return v.f_bavail * v.f_frsize


def plain(st: os.stat_result, dev: int, disk: int) -> bool:
    """A plain file on the RAM disk that a finished download can be: regular, one link, on its device, no larger
    than the disk itself, and not sparse (its blocks hold its size: a file of holes, 8 EiB long, read as zeros
    for ever, and nothing a browser saves has holes)."""
    return (stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_dev == dev and st.st_size <= disk
            and st.st_blocks * 512 + (1 << 20) >= st.st_size)


def finished(st: os.stat_result, name: str, names, dev: int, disk: int, now: float) -> bool:
    """Whether the entry `name` (its lstat `st`, beside `names`) is a finished download: a plain file (above), no
    .part beside it, unchanged for SETTLE seconds (one dated in the future, by a site or before the clock was put
    right, is as finished as any)."""
    partial = name.endswith(".part") or f"{name}.part" in names
    return plain(st, dev, disk) and not partial and abs(now - st.st_mtime) >= SETTLE


def inspect(dirfd: int, name: str, disk: int | None = None,
            wait: bool = True) -> tuple[os.stat_result, sniff.Inspection, str] | None:
    """A file in the Downloads folder opened by name without following a link, what it is (tools/sniff.py)
    and its digest, remembered while it is unchanged; None if it isn't a plain file there (no larger than
    `disk` bytes), or, without `wait`, while another is being judged."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dirfd)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (disk is not None and not plain(st, st.st_dev, disk)) or not trees.same_mount(fd, dirfd):
            return None
        key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        with _SEEN_LOCK:
            got = _SEEN.get(key)
        if got is None:
            if not _INSPECTING.acquire(blocking=wait):
                return None
            try:
                got = (sniff.inspect(fd, name, st.st_size), digest(fd, st.st_size))
            except Stopped:
                return None
            finally:
                _INSPECTING.release()
            with _SEEN_LOCK:
                if len(_SEEN) >= MAX_CACHED:
                    _SEEN.clear()
                _SEEN[key] = got
        return st, *got
    finally:
        os.close(fd)


def warnings(name: str) -> list[str]:
    """What the name alone says (a file not read yet)."""
    return sniff.inspect(-1, name, 0).warnings


@dataclass
class Entry:
    name: str
    size: int
    mtime: float
    warnings: list[str]
    kind: str = "unknown"
    what: str = ""
    viewable: bool = False
    check: str = ""                     # check_of: sent back with Save… and View offline…

    def to_dict(self) -> dict:
        return {"name": self.name, "size": self.size, "mtime": self.mtime, "warnings": self.warnings,
                "kind": self.kind, "what": self.what, "viewable": self.viewable, "check": self.check}


def check_of(size: int, ins: sniff.Inspection, content: str) -> str:
    """What the page shows of a download (its size and what it is) and its content's digest, as a short
    digest: Save… and View offline… send it back, and go on only when the copy they make is the same file."""
    text = json.dumps([size, ins.kind, ins.what, sorted(ins.warnings), ins.viewable, content])
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def downloads(host: Host, folder: str) -> tuple[list[Entry], int]:
    """(finished downloads, how many other things are in the folder: links, folders, partial files, and downloads
    still being judged). Never follows a link. Each is judged by its content (tools/sniff.py), not only its name,
    for at most BUDGET seconds per listing, one at a time (inspect): the next listing goes on where this one
    stopped."""
    d = downloads_dir(host, folder)
    try:
        fd = _open_dir(host, d)
    except (TransferError, ValueError, OSError):
        return [], 0
    try:
        dev, disk, names = os.fstat(fd).st_dev, _disk_size(fd), os.listdir(fd)
        out: list[Entry] = []
        other, now = 0, time.time()
        deadline = time.monotonic() + BUDGET
        for name in sorted(names):
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except OSError:
                continue
            if not finished(st, name, names, dev, disk, now):
                other += 1
                continue
            if len(out) >= MAX_LISTED:
                continue
            got = inspect(fd, name, disk, wait=False) if time.monotonic() < deadline else None
            if got is None:
                other += 1
                continue
            ins = got[1]
            out.append(Entry(name, st.st_size, st.st_mtime, list(ins.warnings), ins.kind, ins.what, ins.viewable,
                             check_of(got[0].st_size, ins, got[2])))
        return out, other
    finally:
        os.close(fd)


def open_finished(host: Host, folder: str, name: str) -> int:
    """The finished download `name` opened without following links (every folder from the RAM disk down), as the
    listing would take it, but without judging it (the caller judges what it makes of it). Raises TransferError
    when it isn't one."""
    if not isinstance(name, str) or not name or "/" in name or name in (".", "..") or "\0" in name:
        raise TransferError("That isn't one of the browser's downloads.")
    dfd = _open_dir(host, downloads_dir(host, folder))
    try:
        dev, disk = os.fstat(dfd).st_dev, _disk_size(dfd)
        try:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            fd = None
            if finished(st, name, os.listdir(dfd), dev, disk, time.time()):
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
        except OSError:
            fd = None
        if fd is None:
            raise TransferError(f"{name} isn't a finished download in the browser's folder.")
        if not plain(os.fstat(fd), dev, disk) or not trees.same_mount(fd, dfd):
            os.close(fd)
            raise TransferError(f"{name} isn't a plain file in ~/TempBrowser.")
        return fd
    finally:
        os.close(dfd)


def _free(dirfd: int, name: str) -> str:
    stem, ext = os.path.splitext(name)
    for i in range(1, 1000):
        candidate = name if i == 1 else f"{stem} ({i}){ext}"
        try:
            os.stat(candidate, dir_fd=dirfd, follow_symlinks=False)
        except FileNotFoundError:
            return candidate
    raise TransferError(f"There are too many files named like {name} there already.")


def _copy(src_fd: int, dst_dir: int, name: str, mode: int) -> str:
    """A new file in `dst_dir` with what `src_fd` holds; never over an existing one."""
    for _ in range(5):
        target = _free(dst_dir, name)
        try:
            out = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode,
                          dir_fd=dst_dir)
        except FileExistsError:
            continue
        try:
            with os.fdopen(out, "wb") as w, os.fdopen(os.dup(src_fd), "rb") as r:
                r.seek(0)
                shutil.copyfileobj(r, w, 1024 * 1024)
                w.flush()
                os.fsync(w.fileno())
        except BaseException:
            try:
                os.unlink(target, dir_fd=dst_dir)
            except OSError:
                pass
            raise
        return target
    raise TransferError(f"{name} couldn't be given a free name there.")


@dataclass
class Snapshot:
    """A copy of a finished download in a folder of the app's own at the RAM disk's top, which no sandbox
    is given, and what that copy is."""
    folder: Path
    name: str
    size: int
    inspection: sniff.Inspection

    @property
    def path(self) -> Path:
        return self.folder / self.name

    def remove(self) -> None:
        ramdisk.wipe(self.folder)
        trees.delete(self.folder)


def _stage(host: Host, prefix: str) -> tuple[Path, int]:
    """A new folder `prefix`<random> at the RAM disk's top, opened without following links: (path, fd)."""
    bfd = _disk(host)
    try:
        name = f"{prefix}{os.urandom(6).hex()}"
        return ramdisk.folder(host, ramdisk.BROWSER) / name, _into(bfd, name, create=True)
    finally:
        os.close(bfd)


def snapshot(host: Host, folder: str, name: str, check: str | None, stage: tuple[Path, int] | None = None,
             mode: int = 0o600) -> Snapshot:
    """The finished download `name` copied out of the browser's reach (into `stage`, a folder and its fd,
    or a new .checking- folder), and judged again there. Raises Changed when that copy isn't what the page
    showed (`check`, from the listing): the browser changed it after it was listed."""
    if not isinstance(check, str) or not check:
        if not isinstance(name, str) or not name or "/" in name or name in (".", "..") or "\0" in name:
            raise TransferError("That isn't one of the browser's downloads.")
        raise TransferError("The list of downloads is out of date: refresh it and try again.")
    src = open_finished(host, folder, name)
    own = stage is None
    try:
        st = os.fstat(src)
        if st.st_size + (16 << 20) > _room(src):
            raise TransferError(f"There isn't room in ~/TempBrowser to check a copy of {name} first.")
        path, sfd = _stage(host, ".checking-") if stage is None else stage
        try:
            copied = _copy(src, sfd, safe_name(name), mode)
            cfd = os.open(copied, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=sfd)
        finally:
            if own:
                os.close(sfd)
    finally:
        os.close(src)
    try:
        size = os.fstat(cfd).st_size
        snap = Snapshot(path, copied, size, sniff.inspect(cfd, name, size))
        content = digest(cfd)
    except Stopped:
        content = None
    finally:
        os.close(cfd)
    if content is None or check_of(size, snap.inspection, content) != check:
        if own:
            snap.remove()
        else:
            (path / copied).unlink(missing_ok=True)
        if content is None:
            raise TransferError(f"{name} wasn't checked: ~/TempBrowser is being closed.")
        now = snap.inspection.what or ", ".join(snap.inspection.warnings) or "something else"
        raise Changed(f"{name} changed after it was listed (it is now {now}, {size} bytes, and not the same file), "
                      "so nothing was done with it. Look at it again in the list, which shows what it is now.")
    return snap


def save(host: Host, folder: str, name: str, dest: Path, check: str | None) -> Path:
    """Copies the finished download `name` into the folder `dest`, from a copy made out of the browser's
    reach and judged again (snapshot): only when it is what the page showed (`check`). Returns the new
    file's path."""
    from .pick import PathRefused, resolved
    try:
        real = resolved(dest, host.home)                # a folder link the browser planted isn't followed either
    except PathRefused as e:
        raise TransferError(str(e)) from None
    snap = snapshot(host, folder, name, check)
    try:
        try:
            out_dir = _open_chosen(host, real, folder=True)
        except TransferError:
            raise TransferError(f"{dest} isn't a folder you can open.") from None
        try:
            if not os.access(".", os.W_OK, dir_fd=out_dir):
                raise TransferError(f"You can't write to {dest}.")
            cfd = os.open(snap.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                target = _copy(cfd, out_dir, safe_name(name), 0o666)     # the umask applies; never executable
            finally:
                os.close(cfd)
        finally:
            os.close(out_dir)
    finally:
        snap.remove()
    return real / target


def _open_chosen(host: Host, path: Path, folder: bool = False) -> int:
    """A file (or, with `folder`, a folder) the user chose, opened without following a link the browser could have
    planted: its path is resolved one name at a time and refused when it goes through a link inside ~/TempBrowser
    (pick.resolved); a real path there is then opened one name at a time from the RAM disk, never through a link
    (the browser could plant one between the two), and a file there must be a plain one with one link, on the RAM
    disk's own device, as a finished download must. Elsewhere, links are the user's own: the real path is opened,
    never through a link at its end."""
    from .pick import PathRefused, resolved
    try:
        real = resolved(path, host.home)
    except PathRefused as e:
        raise TransferError(str(e)) from None
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | (os.O_DIRECTORY if folder else 0)
    top = Path(os.path.realpath(host.home)) / ramdisk.BROWSER
    if real != top and top not in real.parents:
        try:
            return os.open(real, flags)
        except OSError as e:
            raise TransferError(f"{path.name} can't be {'opened' if folder else 'read'}: {e.strerror or e}.") from None
    rel = real.relative_to(top).parts
    if not rel:
        if not folder:
            raise TransferError(f"{path.name} isn't a file.")
        return _open_dir(host, ramdisk.folder(host, ramdisk.BROWSER))
    dfd = _open_dir(host, ramdisk.folder(host, ramdisk.BROWSER).joinpath(*rel[:-1]))
    try:
        fd = os.open(rel[-1], flags, dir_fd=dfd)
        st, there = os.fstat(fd), trees.same_mount(fd, dfd)
    except OSError as e:
        raise TransferError(f"{path.name} can't be {'opened' if folder else 'read'} (or is a link): "
                            f"{e.strerror or e}.") from None
    finally:
        os.close(dfd)
    if not there or (not folder and (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1)):
        os.close(fd)
        raise TransferError(f"{path.name} isn't a plain file in ~/{ramdisk.BROWSER} (it has another name there too, "
                            "or isn't on it), so it isn't used.")
    return fd


def add(host: Host, folder: str, src: Path, clean: bool) -> dict:
    """Copies `src` into the browser's "To upload" folder, cleaned of metadata first when asked
    (mat2, on the copy). The original is never changed, and never reached through a link the browser
    could have planted (_open_chosen)."""
    if clean and not host.runner.which("mat2"):
        raise TransferError("Removing metadata needs mat2, which isn't installed.")
    sfd = _open_chosen(host, src)
    try:
        return _add_fd(host, folder, sfd, src.name, clean)
    except _host.Stopped:
        raise TransferError(f"{src.name} wasn't added: ~/{ramdisk.BROWSER} is being closed.") from None
    finally:
        os.close(sfd)


class StillArriving(TransferError):
    """The file changed while it was cleaned: it was still being copied in."""


def _add_fd(host: Host, folder: str, sfd: int, src_name: str, clean: bool,
            settled: Callable[[], bool] | None = None) -> dict:
    """`sfd`'s file into To upload, cleaned first with `clean`; with `settled`, asked once it is cleaned and before
    anything reaches To upload, a file that changed meanwhile goes no further (StillArriving)."""
    from . import metadata
    st = os.fstat(sfd)
    if not stat.S_ISREG(st.st_mode):
        raise TransferError(f"{src_name} isn't a file.")
    ufd = _open_dir(host, uploads_dir(host, folder))
    try:
        if st.st_size * (2 if clean else 1) + (16 << 20) > _room(ufd):
            raise TransferError(f"There isn't room for {src_name} in ~/TempBrowser.")
        name = safe_name(src_name)
        if not clean:
            return {"name": _copy(sfd, ufd, name, 0o600), "cleaned": False, "message": ""}
        # mat2 writes its cleaned copy beside the file it is given: a staging folder of the app's own,
        # at the RAM disk's top, which no sandbox is given (in To upload the browser could read the
        # original, metadata and all, while mat2 works)
        stage_path, sdir = _stage(host, ".adding-")
        try:
            try:
                _copy(sfd, sdir, name, 0o600)
            finally:
                os.close(sdir)
            # mat2 ended at once as ~/TempBrowser starts to close (STOP): closing, and quitting with it, waited for the
            # file under way, up to mat2's whole timeout (about 630 s), for the TempOutbox's lock
            res = metadata.clean(host, stage_path / name, stop=STOP.is_set)
            if settled is not None and not settled():
                raise StillArriving(f"{src_name} changed while it was cleaned.")
            if not res.ok or res.output is None:
                raise TransferError(f"{src_name} couldn't be cleaned: {res.message}")
            # what the cleaned copy still says, looked at as the Outbox does: a copy with where it was made, who
            # made it, the device or a title or comment left in it went into To upload as cleaned, and so did one that
            # couldn't be looked at
            why = res.not_clean()
            if why:
                raise TransferError(f"{src_name}: {why[:1].lower()}{why[1:]}, so it wasn't added.")
            cfd = os.open(res.output, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                final = _copy(cfd, ufd, name, 0o600)
            finally:
                os.close(cfd)
            return {"name": final, "cleaned": True, "message": res.message}
        finally:
            shutil.rmtree(stage_path, ignore_errors=True)
    finally:
        os.close(ufd)


# ------------------------------------------------------------------ the TempOutbox

OUTBOX = "Outbox for {name}"
OUTBOX_ORIGINALS, OUTBOX_NOT_CLEANED = "Originals", "Not cleaned"
RECENT = 20
_RECENT: dict[str, list[dict]] = {}         # browser folder -> what the TempOutbox did lately (this run of the app)
_RECENT_LOCK = threading.Lock()
OUTBOX_LOCK = threading.Lock()              # held while the TempOutboxes are emptied, and while ~/TempBrowser is wiped
OUTBOX_STOP_WAIT = 10.0                     # seconds closing waits for the TempOutbox to let go of it (STOP ends mat2)
WATCHED = {"on": False}                     # whether this app watches them (server.create_app's watch_outbox)


def outbox_dir(host: Host, name: str) -> Path:
    """~/TempBrowser/Outbox for NAME (a browser's name)."""
    return ramdisk.folder(host, ramdisk.BROWSER) / OUTBOX.format(name=name)


_WATCHES: dict[Path, tuple[float, bool]] = {}       # the unit's file -> when it was last asked, and whether it ran
# an Outbox that a share which doesn't answer is in the way of -> when it is looked at again, and what its folders are links to (() where that isn't known)
_GONE: dict[Path, tuple[float, tuple]] = {}


def permanent_outbox(host: Host, within: float = 5, wait: float = 2) -> str:
    """The permanent Outbox (app.metadata_outbox): "on" where its path unit is there, enabled (linked from default.target.wants) and running, so that ~/Outbox is watched,
    and that is a folder it works in; "stopped" where it is set up and doesn't clean, or that can't be told; "" where it isn't set up. The page asks often: systemctl is
    asked again after `within` seconds, and a share that a folder in it is on, once it didn't answer in `wait`, after a minute, or once the folder leads somewhere else."""
    from .. import remote
    from . import integration, metadata
    d = Path(host.environ.get("XDG_CONFIG_HOME") or host.home / ".config") / "systemd" / "user"
    unit = f"{integration.OUTBOX_UNIT}.path"
    if not (d / unit).is_file() or not os.path.lexists(d / "default.target.wants" / unit):
        return ""
    at, runs = _WATCHES.get(d / unit, (0.0, False))
    if not at or time.monotonic() - at > within:
        r = host.run("systemctl", "--user", "is-active", unit, timeout=3)
        runs = r.ok and r.stdout.strip() == "active"
        _WATCHES[d / unit] = time.monotonic(), runs
    folder = metadata.outbox_dir(host.home)

    def leads() -> tuple[str, ...]:
        try:
            return remote.in_time(metadata.outbox_links, folder, timeout=wait / 2, name="outbox")
        except OSError as e:                            # (it says what is wrong with it: it is asked again)
            return (os.strerror(e.errno or 0),)
        except remote.NoAnswer:
            return ()
    if not runs:
        return "stopped"
    until, led = _GONE.get(folder, (0.0, ()))
    if time.monotonic() < until:
        now = leads() if any(led) else led
        if not now:                                     # (the Outbox itself doesn't answer now: not asked again either)
            _GONE[folder] = until, now
        if not now or now == led:
            return "stopped"
    try:
        return "stopped" if remote.in_time(metadata.outbox_not_ready, folder, timeout=wait, name="outbox") else "on"
    except remote.NoAnswer:
        _GONE[folder] = time.monotonic() + 60, leads()
    except OSError:
        pass
    return "stopped"


def make_outbox(host: Host, name: str) -> Path:
    """The TempOutbox for the browser called `name`, with its two folders; every folder opened from the
    RAM disk without following links."""
    box = outbox_dir(host, name)
    bfd = _disk(host)
    try:
        try:
            os.mkdir(box.name, 0o700, dir_fd=bfd)
        except FileExistsError:
            pass
    finally:
        os.close(bfd)
    fd = _open_dir(host, box)
    try:
        if os.fstat(fd).st_uid != host.uid:
            raise TransferError(f"{box.name} in ~/TempBrowser isn't a folder of yours.")
        for sub in (OUTBOX_ORIGINALS, OUTBOX_NOT_CLEANED):
            os.close(_into(fd, sub, create=True))
    finally:
        os.close(fd)
    return box


def _outbox_files(fd: int) -> list[str]:
    out = []
    for n in sorted(os.listdir(fd)):
        try:
            if not n.startswith(".") and stat.S_ISREG(os.stat(n, dir_fd=fd, follow_symlinks=False).st_mode) \
                    and not trees.mounted_at(n, fd):
                out.append(n)
        except OSError:
            continue
    return out


def _partial(name: str) -> bool:
    """Named as a copy still under way (.part, .crdownload, ~…): left alone until it has its real name."""
    from .metadata import SKIP_NAMES
    return bool(SKIP_NAMES.search(name))


def _mount_ids(proc: Path) -> dict[str, tuple[str, str]]:
    """Each mount that a process sees, by its id: (the device's numbers, the filesystem's type)."""
    out: dict[str, tuple[str, str]] = {}
    try:
        lines = (proc / "mountinfo").read_text(errors="replace").splitlines()
    except OSError:
        return out
    for line in lines:
        fields = line.split(" ")
        if "-" in fields[6:-1]:
            out[fields[0]] = fields[2], fields[fields.index("-", 6) + 1]
    return out


def open_for_writing(host: Host, wanted: set[tuple[int, int]]) -> set[tuple[int, int]]:
    """Which of `wanted` (device, inode) a process of the user's has open for writing (/proc/PID/fdinfo's flags):
    a file manager copying a file in holds it so while it pauses. Only what can be one of them is looked at itself: a
    file that is open on a network share, which can be gone, isn't, where the wanted are on other devices; the mount
    table says so. One on a mount that no table has (unmounted while it was in use) is given a second."""
    from .. import remote
    from ..checks._util import children
    found: set[tuple[int, int]] = set()
    if not wanted:
        return found
    devices = {f"{os.major(dev)}:{os.minor(dev)}" for dev, _ in wanted}
    ours = _mount_ids(host.sys_path("/proc/self"))
    silent: set[str] = set()
    for p in children(host.sys_path("/proc")):
        if not p.name.isdigit():
            continue
        try:
            if host.root == Path("/") and p.stat().st_uid != host.uid:
                continue
        except OSError:
            continue
        its: dict[str, tuple[str, str]] | None = None
        for link in children(p / "fd"):
            try:
                if not os.readlink(link).startswith("/"):       # a socket, a pipe
                    continue
            except OSError:
                continue
            try:
                with open(f"{p}/fdinfo/{link.name}", "rb") as f:
                    info = f.read(4096)
                flags = int(info.split(b"flags:", 1)[1].split(None, 1)[0], 8)
            except (OSError, IndexError, ValueError):
                info, flags = b"", os.O_RDWR            # couldn't be told: taken as written to
            if not flags & (os.O_WRONLY | os.O_RDWR):
                continue
            mount = info.split(b"mnt_id:", 1)[1].split(None, 1)[0].decode() if b"mnt_id:" in info else ""
            on = ours.get(mount)
            if on is None:                              # (a sandbox's own)
                its = _mount_ids(p) if its is None else its
                on = its.get(mount)
            if mount in silent or on is not None and remote.network_fs(on[1]) and on[0] not in devices:
                continue
            try:
                st = os.stat(link) if on is not None else remote.in_time(os.stat, link, timeout=1, name="open-file")
            except remote.NoAnswer:                     # nor is it the Outbox's, which has just answered
                silent.add(mount)
                continue
            except OSError:
                continue
            if (st.st_dev, st.st_ino) in wanted:
                found.add((st.st_dev, st.st_ino))
    return found


def remove_outbox(host: Host, name: str) -> None:
    """Turns the TempOutbox off: removes its folder, refused while it holds files (an original there may be
    the user's only copy)."""
    box = outbox_dir(host, name)
    bfd = _disk(host)
    try:
        fd = _into(bfd, box.name)
    except OSError:
        os.close(bfd)
        return
    except TransferError:
        os.close(bfd)
        raise
    try:
        left = [*_outbox_files(fd)]
        for sub in (OUTBOX_ORIGINALS, OUTBOX_NOT_CLEANED):
            try:
                sfd = _into(fd, sub)
            except FileNotFoundError:
                continue
            try:
                left += [f"{sub}/{n}" for n in os.listdir(sfd)]
            finally:
                os.close(sfd)
        others = [n for n in os.listdir(fd) if n not in (OUTBOX_ORIGINALS, OUTBOX_NOT_CLEANED) and n not in left]
        if left or others:
            shown = (left + others)[:5]
            raise TransferError(f"{box.name} still holds {', '.join(shown)}{'…' if len(left + others) > 5 else ''}: "
                                "move what you want to keep out of it first.")
        for sub in (OUTBOX_ORIGINALS, OUTBOX_NOT_CLEANED):
            try:
                os.rmdir(sub, dir_fd=fd)
            except FileNotFoundError:
                pass
        os.rmdir(box.name, dir_fd=bfd)
    finally:
        os.close(fd)
        os.close(bfd)


def outbox_files(host: Host) -> list[dict]:
    """What closing ~/TempBrowser, or quitting, deletes of the TempOutboxes that may be the user's only copy of a file
    (turning one off is refused for that reason): in each, the files waiting to be cleaned, and what Originals and Not
    cleaned hold, counted for the close dialog: [{"folder": "Outbox for Tor Browser/Originals", "files": 3}, …],
    those holding nothing left out. Every folder opened from the RAM disk's top without following links."""
    out: list[dict] = []
    base = ramdisk.folder(host, ramdisk.BROWSER)
    try:
        bfd = _disk(host)
        try:
            boxes = sorted(n for n in os.listdir(bfd) if n.startswith(OUTBOX.format(name="")))
        finally:
            os.close(bfd)
    except (OSError, TransferError):
        return out
    for name in boxes:
        try:
            fd = _open_dir(host, base / name)
        except TransferError:
            continue
        try:
            waiting = sum(not _partial(n) for n in _outbox_files(fd))
            if waiting:
                out.append({"folder": name, "files": waiting, "waiting": True})
            for sub in (OUTBOX_ORIGINALS, OUTBOX_NOT_CLEANED):
                try:
                    sfd = _into(fd, sub)
                except (OSError, TransferError):
                    continue
                try:
                    files = len(os.listdir(sfd))
                finally:
                    os.close(sfd)
                if files:
                    out.append({"folder": f"{name}/{sub}", "files": files})
        finally:
            os.close(fd)
    return out


def _note(folder: str, what: str, name: str, detail: str = "") -> None:
    with _RECENT_LOCK:
        got = _RECENT.setdefault(folder, [])
        got.insert(0, {"what": what, "name": name, "detail": detail, "when": time.time()})
        del got[RECENT:]


def recent(folder: str) -> list[dict]:
    with _RECENT_LOCK:
        return list(_RECENT.get(folder, []))


def forget_recent() -> None:
    with _RECENT_LOCK:
        _RECENT.clear()
    _LOOKS.clear()


def outbox_view(host: Host, folder: str, name: str) -> dict:
    """What the panel shows of a browser's TempOutbox."""
    box = outbox_dir(host, name)
    view = {"folder": f"~/{ramdisk.BROWSER}/{box.name}", "on": False, "waiting": 0, "partial": 0, "originals": 0,
            "not_cleaned": [],
            "permanent": permanent_outbox(host), "recent": recent(folder), "watched": WATCHED["on"],
            "mat2": bool(host.runner.which("mat2"))}
    try:
        fd = _open_dir(host, box)
    except (TransferError, ValueError, OSError):
        return view
    try:
        files = _outbox_files(fd)
        view.update(on=True, waiting=sum(not _partial(n) for n in files), partial=sum(_partial(n) for n in files))
        for sub, key in ((OUTBOX_ORIGINALS, "originals"), (OUTBOX_NOT_CLEANED, "not_cleaned")):
            try:
                sfd = _into(fd, sub)
            except (OSError, TransferError):
                continue
            try:
                names = sorted(n for n in os.listdir(sfd) if not n.startswith("."))
            finally:
                os.close(sfd)
            view[key] = len(names) if key == "originals" else names[:MAX_LISTED]
    finally:
        os.close(fd)
    return view


_LOOKS: dict[str, dict[str, tuple[int, int, int]]] = {}    # browser folder -> name -> (inode, size, mtime), last look


def run_outbox(host: Host, folder: str, name: str, settle: float = SETTLE) -> dict:
    """Each file put directly in the browser's TempOutbox: cleaned of metadata into its To upload
    (`_add_fd`, as Add a file to upload… with the box ticked), the original moved into Originals; a file
    that couldn't be cleaned (a format mat2 doesn't know, no room, one that can't be read) into "Not cleaned",
    never into To upload. A file is taken once it has finished arriving: unchanged (size and mtime) since the
    last look and for `settle` seconds, and open for writing by no program of the user's; a copy in from the
    file manager that paused 5 seconds was cleaned half-way and passed on as cleaned (the 2026-10-17 review). One
    that changes while it is cleaned goes no further and waits for the next look. Hidden files, partial copies
    (.part…) and folders are left as they are. Stops after the file under way when ~/TempBrowser is being closed
    (STOP). Does nothing without mat2 (the panel says so). Returns {"cleaned": [...], "not_cleaned": [(name, why)]}."""
    done: dict = {"cleaned": [], "not_cleaned": []}
    if not host.runner.which("mat2"):
        return done
    try:
        fd = _open_dir(host, outbox_dir(host, name))
    except (TransferError, ValueError, OSError):
        return done
    try:
        try:                                            # where each goes once it is done, or it would be cleaned at every look
            for sub in (OUTBOX_ORIGINALS, OUTBOX_NOT_CLEANED):
                os.close(_into(fd, sub, create=True))
        except (OSError, TransferError):
            return done
        before, looks, ready = _LOOKS.get(folder, {}), {}, {}
        for entry in _outbox_files(fd):
            if _partial(entry):
                continue
            try:
                st = os.stat(entry, dir_fd=fd, follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            looks[entry] = (st.st_ino, st.st_size, st.st_mtime_ns)
            if before.get(entry) == looks[entry] and abs(time.time() - st.st_mtime) >= settle:
                ready[entry] = st
        _LOOKS[folder] = looks
        writing = open_for_writing(host, {(st.st_dev, st.st_ino) for st in ready.values()})
        for entry, st in ready.items():
            if STOP.is_set():
                break
            if (st.st_dev, st.st_ino) in writing:
                continue
            got, why = None, ""
            try:
                sfd = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
            except FileNotFoundError:
                continue
            except OSError as e:                        # unreadable: it would wait for ever
                sfd, why = None, f"{entry} can't be read: {e.strerror or e}"
            if sfd is not None:
                first = os.fstat(sfd)
                if first.st_ino != st.st_ino:
                    os.close(sfd)
                    continue

                def settled(sfd=sfd, first=first) -> bool:
                    now = os.fstat(sfd)
                    return (now.st_size, now.st_mtime_ns, now.st_ctime_ns) == \
                        (first.st_size, first.st_mtime_ns, first.st_ctime_ns)
                try:
                    got = _add_fd(host, folder, sfd, entry, True, settled)
                except StillArriving:
                    looks.pop(entry, None)              # looked at afresh next time
                    continue
                except _host.Stopped:                   # ~/TempBrowser is closing: the file stays where it is
                    break
                except (TransferError, OSError) as e:
                    why = str(e) if isinstance(e, TransferError) else f"{entry} couldn't be copied: {e.strerror or e}"
                finally:
                    os.close(sfd)
            sub = OUTBOX_ORIGINALS if got is not None else OUTBOX_NOT_CLEANED
            tfd = _into(fd, sub, create=True)
            try:
                os.rename(entry, _free(tfd, entry), src_dir_fd=fd, dst_dir_fd=tfd)
            finally:
                os.close(tfd)
            looks.pop(entry, None)
            if got is not None:
                done["cleaned"].append(got["name"])
                _note(folder, "cleaned", entry, got["name"])
            else:
                done["not_cleaned"].append((entry, why))
                _note(folder, "not_cleaned", entry, why)
    finally:
        os.close(fd)
    return done


def uploads(host: Host, folder: str) -> list[dict]:
    d = uploads_dir(host, folder)
    try:
        fd = _open_dir(host, d)
    except (TransferError, ValueError, OSError):
        return []
    try:
        out = []
        for name in sorted(os.listdir(fd)):
            if name.startswith("."):
                continue
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and not trees.mounted_at(name, fd):
                out.append({"name": name, "size": st.st_size})
        return out[:MAX_LISTED]
    finally:
        os.close(fd)


def remove_upload(host: Host, folder: str, name: str) -> None:
    if not isinstance(name, str) or not name or "/" in name or name.startswith(".") or "\0" in name:
        raise TransferError("That isn't one of the files to upload.")
    fd = _open_dir(host, uploads_dir(host, folder))
    try:
        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISREG(st.st_mode) or trees.mounted_at(name, fd):
            raise TransferError(f"{name} isn't a file of the browser's.")
        os.unlink(name, dir_fd=fd)
    except FileNotFoundError:
        pass
    finally:
        os.close(fd)
