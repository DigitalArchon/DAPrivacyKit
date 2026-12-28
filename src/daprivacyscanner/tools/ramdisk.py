"""The RAM disk (docs/TECHNICAL.md, Tools): ~/RAMDisk, a folder in memory opened when the user wants one and
closed from the app, which overwrites what is in it and unmounts it. The browser in memory has one of
its own, ~/TempBrowser (BROWSER), opened and closed the same way, so closing one never touches the
other; the app also closes that one when it quits.

Opening and unmounting need root (the helper's ramdisk_open and ramdisk_close). Everything else is
done here, as the user: the status, the check that no program is using it (never closing a program:
"Close X first"), and the overwrite. Overwriting is what rule 8 allows here and nowhere else on a
filesystem: a tmpfs's files live in memory pages that writing replaces in place, not on a disk that
moves writes elsewhere. It covers the contents of the files still there when it closes, on the RAM
disk's own device only, never through a link. It can't reach what was deleted or replaced while it was
open (a save that writes a new copy and renames it over the old one, as the browser's session store does
every few seconds, frees the old copy's pages as they are, unzeroed: only the kernel's init_on_free
clears freed memory), what programs hold in their own memory, copies made elsewhere (programs that read
a file, thumbnails, the clipboard), file names, or pages swapped to disk before noswap existed; the page
says so."""

from __future__ import annotations

import contextlib
import os
import re
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path

from .. import blockdev, trees
from ..host import Host, unescape_mount
from ..procnames import comm

NAME = "RAMDisk"
BROWSER = "TempBrowser"                 # the browser in memory's (tools/browser.py)
NAMES = (NAME, BROWSER)                 # the helper knows these two, and no other
DEFAULT_MB = 1024
CHUNK = 1024 * 1024
ZEROS = bytes(CHUNK)


def folder(host: Host, name: str = NAME) -> Path:
    return host.home / name


@dataclass
class Status:
    path: Path
    open: bool
    size: str = ""                  # the mount's size= option ("1024M")
    noexec: bool = True
    noswap: bool = False
    used: int = 0                   # bytes in use, and the total
    total: int = 0
    files: int = 0
    other: str = ""                 # something else is mounted there
    over: str = ""                  # it is open, and something else is mounted over it: what that is
    leftover: bool = False          # closed, and its empty folder is still there (after a reboot, or a logout)
    notes: list[str] = field(default_factory=list)
    init_on_free: bool = False      # the kernel clears freed memory: what the overwrite can't reach is cleared too

    def to_dict(self, home: Path) -> dict:
        return {"path": "~/" + self.path.name, "name": self.path.name, "full_path": str(self.path), "open": self.open, "size": self.size,
                "noexec": self.noexec, "noswap": self.noswap, "used": self.used, "total": self.total,
                "files": self.files, "other": self.other, "leftover": self.leftover, "notes": self.notes,
                "init_on_free": self.init_on_free}


def _mounts(host: Host) -> list[list[str]]:
    try:
        text = host.read_sys("/proc/mounts") or ""
    except Exception:  # noqa: BLE001 - no mount table: nothing is open
        text = ""
    # the source and the mount point as they are (a home folder's path with a space in it: never open otherwise)
    return [[unescape_mount(f[0]), unescape_mount(f[1]), *f[2:]] for f in (ln.split() for ln in text.splitlines())
            if len(f) > 3]


def _memory_mb(host: Host) -> int | None:
    m = re.search(r"^MemTotal:\s+(\d+) kB", host.read_sys("/proc/meminfo") or "", re.M)
    return int(m.group(1)) // 1024 if m else None


def max_mb(host: Host) -> int:
    mem = _memory_mb(host)
    return min(65536, mem // 2) if mem else 4096


def commands(host: Host, name: str = NAME, size_mb: int = DEFAULT_MB) -> dict[str, list[str]]:
    """What opening and closing run as root, as the commands that do the same (the helper mounts and
    unmounts through system calls, and answers with these: "ran"), for the page to show before the user
    opens or closes it. "open" with programs not allowed to run, "open_exec" with them allowed; "close"
    after every file has been overwritten and deleted as the user."""
    import pwd
    from .. import helper
    from ..fix import shell
    path = os.path.realpath(folder(host, name))
    try:
        gid = pwd.getpwuid(host.uid).pw_gid
    except KeyError:
        gid = host.uid
    noswap = helper._kernel_has_noswap()

    quiet = os.path.isdir(host.sys_path(helper.DROPIN_DIR))         # systemd's runtime folder: the helper's _dropin
    ends = host.uid if name == BROWSER else None                     # ~/TempBrowser's ends with the session

    def opening(noexec: bool) -> list[str]:
        import json
        import stat as st_
        options = ",".join(["nosuid", "nodev", *(["noexec"] if noexec else []), f"size={size_mb}M", "mode=0700",
                            f"uid={host.uid}", f"gid={gid}", *(["noswap"] if noswap else [])])
        exists = os.path.lexists(path)
        made = [] if exists else [shell(["install", "-d", "-m", "700", "-o", str(host.uid), "-g", str(gid), path])]
        try:
            mode = st_.S_IMODE(os.lstat(path).st_mode) if exists else None
        except OSError:
            mode = None
        # what to put back when it is closed, kept on the folder itself (the helper's _remember_folder); a record left
        # by an open a restart ended is kept as it is
        earlier = record(Path(path)) if exists else None
        created = not exists if earlier is None else earlier["created"]
        if earlier is not None and earlier["created"] is False:
            mode = earlier["folder_mode"]
        remember = json.dumps({"created": created, "folder_mode": None if created else mode})
        return made + [shell(["setfattr", "-n", helper.RAMDISK_XATTR, "-v", remember, path]), shell(["chmod", "500", path]),
                       *(helper.dropin_commands(path, True, ends) if quiet else []),
                       shell(["mount", "-t", "tmpfs", "-o", options, "tmpfs", path])]
    return {"open": opening(True), "open_exec": opening(False),
            "close": [shell(["umount", path]), *(helper.dropin_commands(path, False) if quiet else [])]}


def _seen(host: Host, path: Path) -> str:
    real = os.path.realpath(path)
    root = os.path.realpath(host.root)
    if root != "/" and real.startswith(root + "/"):          # a fixture tree: the path as the system sees it
        real = real[len(root):]
    return real


def _here(host: Host, path: Path) -> list[list[str]]:
    real = _seen(host, path)
    return [f for f in _mounts(host) if f[1] in (real, str(path))]


def mounts_inside(host: Host, path: Path) -> list[str]:
    """What else is mounted inside the RAM disk at `path` (a vault, a network share, a drive, a folder bound there),
    as ~/NAME/…, and what is mounted over it, from the mount table. Closing waits until it is unmounted: its files aren't
    the RAM disk's to overwrite and delete, and the RAM disk can't be unmounted around it."""
    real = _seen(host, path)
    inside = sorted({f[1] for f in _mounts(host) if f[1].startswith(real + "/")})
    return [f"~/{Path(path).name}/{m[len(real) + 1:]}" for m in inside] + (
        [f"what is over ~/{Path(path).name}"] if _over(host, path) else [])


def _over(host: Host, path: Path) -> list[str]:
    """The types of what is mounted over what was first mounted at `path`: on it, by the kernel's own parents. (Where /home
    is bound onto itself and shared, one RAM disk is in the table twice, neither on the other.)"""
    at = [m for m in blockdev.mount_table(host) if m.point in (_seen(host, path), str(path))]
    ids = {m.id for m in at}
    return [m.fstype for m in at if m.parent in ids] if at else [f[2] for f in _here(host, path)[1:]]


def _is_disk(host: Host, path: Path, here: list[list[str]]) -> bool:
    """Whether a RAM disk is mounted at `path`, under something else perhaps (mounts_inside): a tmpfs there, whole. A
    folder of another one bound there is somebody else's files, in memory too (/tmp's, say)."""
    seen = _seen(host, path)
    roots = [m.root for m in blockdev.mount_table(host) if m.point in (seen, str(path))]
    return bool(here) and here[0][2] == "tmpfs" and (not roots or roots[0] == "/")


def mounted(host: Host, name: str = NAME, under: bool = False) -> bool:
    """Whether it is open (a tmpfs there), and what is written there goes into it: not one with something else mounted
    over it, unless `under`. From the mount table alone: cheap enough to ask every few seconds."""
    path = folder(host, name)
    return _is_disk(host, path, _here(host, path)) and (under or not _over(host, path))


def status(host: Host, name: str = NAME) -> Status:
    path = folder(host, name)
    here = _here(host, path)
    st = Status(path, False)
    if here:
        if not _is_disk(host, path, here):
            st.other = here[-1][2] if here[-1][2] != "tmpfs" else "another folder"
            return st
        opts = dict((o.split("=", 1) + [""])[:2] for o in here[0][3].split(","))
        st.open, st.size, st.noexec, st.noswap = True, opts.get("size", ""), "noexec" in opts, "noswap" in opts
        st.over = next(iter(_over(host, path)[-1:]), "")
        try:
            v = os.statvfs(path)
            st.total, st.used = v.f_blocks * v.f_frsize, (v.f_blocks - v.f_bfree) * v.f_frsize
        except OSError:
            pass
        st.files = _count(path)
    else:
        try:
            st.leftover = path.is_dir() and not path.is_symlink() and not any(path.iterdir()) and left_by_app(path)
        except OSError:
            st.leftover = False
    st.notes = memory_notes(host, st)
    st.init_on_free = init_on_free(host)
    return st


def init_on_free(host: Host) -> bool:
    """Whether the kernel clears memory as it is freed: init_on_free on its command line (the last one counts, as
    the kernel reads it; kstrtobool's yes words), which reaches what the overwrite can't, the pages of files deleted
    or replaced while the RAM disk was open. A kernel built with it on by default isn't told here (the check
    kern.init_on_free reads that too): rare, and then the page says less than is true, never more."""
    try:
        cmdline = host.read_sys("/proc/cmdline") or ""
    except Exception:  # noqa: BLE001 - unreadable: not known to be on
        return False
    found = re.findall(r"(?:^|\s)init_on_free=(\S*)", cmdline)
    return bool(found) and found[-1].lower() in ("1", "y", "yes", "on")


def _count(path: Path) -> int:
    """The files in the RAM disk, as closing it overwrites and deletes them: on its own device, never in another
    filesystem mounted inside it (the close dialog counted a vault's files there among them)."""
    n = 0

    def count(fd: int, _names: list[str]) -> list[str]:
        nonlocal n
        with os.scandir(fd) as entries:
            kinds = [(e.name, e.is_dir(follow_symlinks=False)) for e in entries]
        n += sum(not folder for _, folder in kinds)
        return [name for name, folder in kinds if folder]
    try:
        trees.descend(path, count)
    except OSError:                             # not there, or closed while it was counted
        pass
    return n


def left_by_app(path: Path) -> bool:
    """Whether a closed RAM disk's folder is the one an open left behind (a restart ended the mount): it carries the
    helper's record of the open (helper.RAMDISK_XATTR), or, on a filesystem without extended attributes, the mode
    0500 the open gives it. An empty folder of the user's own is neither."""
    from ..helper import RAMDISK_XATTR
    try:
        os.getxattr(path, RAMDISK_XATTR, follow_symlinks=False)
        return True
    except OSError:
        pass
    try:
        return stat.S_IMODE(os.lstat(path).st_mode) == 0o500
    except OSError:
        return False


def record(path: Path) -> dict | None:
    """The helper's record of an open on the folder itself ({"created", "folder_mode"}), checked as the helper checks
    it (helper._record_of), or None."""
    import json
    from ..helper import RAMDISK_XATTR
    try:
        d = json.loads(os.getxattr(path, RAMDISK_XATTR, follow_symlinks=False))
    except (OSError, ValueError):
        return None
    mode = d.get("folder_mode") if isinstance(d, dict) else None
    if not isinstance(d, dict) or d.get("created") not in (True, False) or not (
            mode is None or (isinstance(mode, int) and not isinstance(mode, bool) and 0 <= mode <= 0o7777)):
        return None
    return {"created": d["created"], "folder_mode": mode}


def put_back(host: Host, name: str = NAME) -> str:
    """A closed RAM disk's folder an open left behind (a restart ended the mount, or for ~/TempBrowser the end of the
    session: status().leftover) put back as it
    was before that open, as the user (it is their folder, in their home: no administrator access): removed when the
    open made it, its mode back otherwise (0700 when nothing says what it was: a filesystem without extended
    attributes). Only an empty folder, never through a link. Returns what was done, in words; raises OSError."""
    import errno
    from ..helper import RAMDISK_XATTR
    path = folder(host, name)
    if mounted(host, name):
        raise OSError(errno.EBUSY, f"~/{name} is open")
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if st.st_uid != host.uid:
            raise OSError(errno.EPERM, f"~/{name} isn't your folder")
        if os.listdir(fd):
            raise OSError(errno.ENOTEMPTY, f"~/{name} isn't empty")
        if not left_by_app(path):
            raise OSError(errno.EINVAL, f"~/{name} isn't a folder a RAM disk left")
        rec = record(path)
        if rec is not None and rec["created"]:
            home_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.rmdir(name, dir_fd=home_fd)
            finally:
                os.close(home_fd)
            return f"~/{name} was removed: the app had made it."
        mode = (rec or {}).get("folder_mode") or 0o700
        os.fchmod(fd, mode)
        try:
            os.removexattr(fd, RAMDISK_XATTR)
        except OSError:
            pass
        return f"~/{name} is a folder of yours again (its permissions put back)."
    finally:
        os.close(fd)


def hibernation_possible(host: Host) -> bool | None:
    """Whether this computer can hibernate, as the scan's context says (context.detect_hibernation: the kernel, swap on
    a disk, systemd's sleep settings, the resume device and logind, which refuses it to users on Ubuntu): all of memory,
    a RAM disk with noswap included, would then be written to the disk. None when that couldn't be told."""
    from ..context import detect_hibernation
    live = host.root == Path("/")
    if live and _HIBERNATION and time.monotonic() - _HIBERNATION[0] < 30:   # panels ask every few seconds
        return _HIBERNATION[1]
    value: bool | None
    try:
        found = detect_hibernation(host).value
        value = found if isinstance(found, bool) else None          # it is True, False or None
    except Exception:  # noqa: BLE001 - a note, never a reason the panel fails
        value = None
    if live:
        _HIBERNATION[:] = [time.monotonic(), value]
    return value


_HIBERNATION: list = []                 # [when, answer] on the running system


def memory_notes(host: Host, st: Status) -> list[str]:
    """What the RAM disk can't protect from, on this machine."""
    notes = []
    swaps = [ln.split()[0] for ln in (host.read_sys("/proc/swaps") or "").splitlines()[1:] if ln.split()]
    disk_swap = [s for s in swaps if not s.startswith("/dev/zram")]
    if st.open and not st.noswap and disk_swap:
        notes.append("This kernel can't keep it out of swap (noswap needs Linux 6.4), and there is swap on disk "
                     f"({', '.join(disk_swap)}): under memory pressure, parts of it can be written there and stay "
                     "after it is closed.")
    hibernation = hibernation_possible(host)
    if hibernation:
        notes.append("Hibernating writes all of memory, this folder included, to the disk: close it before "
                     "hibernating, or turn hibernation off.")
    elif hibernation is None:
        notes.append("Whether this computer can hibernate couldn't be told. If it can, hibernating writes all of "
                     "memory, this folder included, to the disk: close it before hibernating.")
    if init_on_free(host):
        notes.append("The kernel clears memory as it is freed (init_on_free), so the pages of files deleted or replaced "
                     "while it is open are cleared too, not only what is left in it when it is closed.")
    return notes


# ------------------------------------------------------------------ closing

def users_of(host: Host, path: Path) -> list[str]:
    """Names of this user's programs holding a file or folder in it open, mapped or as their
    working directory (like fuser): by path, and by device, since a sandboxed program sees it
    at another path (the browser's sandbox puts it at /home/user/…) and /proc shows that one."""
    from ..checks._util import open_files
    root = os.path.realpath(path).rstrip("/") + "/"
    names = {name for name, paths in open_files(host) if any(p.startswith(root) or p == root[:-1] for p in paths)}
    return sorted(names | on_device(host, path))


def on_device(host: Host, path: Path) -> set[str]:
    """Names of this user's programs with a working directory, an open file or a mapped file on
    `path`'s filesystem (a RAM disk is a filesystem of its own)."""
    return set(holders_on_device(host, path).values())


def holders_on_device(host: Host, path: Path) -> dict[int, str]:
    """As on_device, by process: pid -> name."""
    from ..checks._util import children
    try:
        dev = os.stat(path, follow_symlinks=False).st_dev
    except OSError:
        return {}
    mapped = f"{os.major(dev):02x}:{os.minor(dev):02x}"
    me = str(os.getpid()) if host.root == Path("/") else None
    out: dict[int, str] = {}
    for p in children(host.sys_path("/proc")):
        if not p.name.isdigit() or p.name == me:
            continue
        try:
            if host.root == Path("/") and p.stat().st_uid != host.uid:
                continue
            name = comm(p)
        except OSError:
            continue
        found = False
        for link in [p / "cwd", *children(p / "fd")]:
            try:
                if os.stat(link).st_dev == dev:
                    found = True
                    break
            except OSError:
                continue
        if not found:
            try:
                found = any(len(f := ln.split(None, 5)) == 6 and f[3] == mapped and f[5].startswith("/")
                            for ln in (p / "maps").read_text(errors="replace").splitlines())
            except OSError:
                pass
        if found:
            out[int(p.name)] = name
    return out


@dataclass
class Wipe:
    files: int = 0
    bytes: int = 0
    failed: list[str] = field(default_factory=list)      # names that couldn't be overwritten


def _overwrite(fd: int, size: int) -> int:
    """Zeros over every data region of the file (holes have nothing to overwrite), in place."""
    written, pos = 0, 0
    while pos < size:
        try:
            start = os.lseek(fd, pos, os.SEEK_DATA)
        except OSError:
            break                                         # ENXIO: no more data
        end = os.lseek(fd, start, os.SEEK_HOLE)
        os.lseek(fd, start, os.SEEK_SET)
        left = end - start
        while left > 0:
            n = os.write(fd, ZEROS[:min(CHUNK, left)])
            left -= n
            written += n
        pos = end
    os.fsync(fd)
    return written


def wipe(path: Path, device: int | None = None, delete: bool = True, disk: bool = False) -> Wipe:
    """Overwrite the contents of every regular file under `path` with zeros, then delete everything
    in it. Only on the folder's own device (the RAM disk), never through a link, never in anything
    mounted inside it, nor a file mounted over one of its own, and however deep it goes (trees.descend); folders and
    files the user made unreadable or read-only are made writable first (they are the user's). `disk`: `path` is a whole
    RAM disk, where it is mounted; any other folder that something is mounted on is left as it is (OSError)."""
    root = os.open(path, trees.O_DIR) if disk else trees.open_folder(path)
    try:
        return _wipe(root, os.fstat(root).st_dev if device is None else device, delete)
    finally:
        os.close(root)


def _wipe(root: int, dev: int, delete: bool) -> Wipe:
    w = Wipe()

    def overwrite(dfd: int, names: list[str]) -> list[str]:
        below = []
        for name in os.listdir(dfd):                      # every one: a cap left the rest deleted, not overwritten
            try:
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            except OSError:
                continue
            if st.st_dev != dev:
                continue                                  # another filesystem mounted inside: not ours
            if stat.S_ISDIR(st.st_mode):
                below.append(name)
                if stat.S_IMODE(st.st_mode) & 0o700 != 0o700:
                    with contextlib.suppress(OSError):    # one that stays shut is among those not gone into
                        trees.chmod_entry(name, dfd, stat.S_IMODE(st.st_mode) | 0o700, True, dev)
                continue
            if not stat.S_ISREG(st.st_mode):
                continue                                  # links, sockets, pipes: nothing to overwrite
            try:
                if not st.st_mode & stat.S_IWUSR:
                    trees.chmod_entry(name, dfd, stat.S_IMODE(st.st_mode) | stat.S_IWUSR, False, dev)
                fd = os.open(name, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
            except OSError:
                w.failed.append("/".join([*names, name]))
                continue
            try:
                if os.fstat(fd).st_dev == dev and stat.S_ISREG(os.fstat(fd).st_mode) and trees.same_mount(fd, dfd):
                    w.bytes += _overwrite(fd, os.fstat(fd).st_size)
                    w.files += 1
            except OSError:
                w.failed.append("/".join([*names, name]))
            finally:
                os.close(fd)
        return below
    w.failed += trees.descend(".", overwrite, dev=dev, dir_fd=root)
    if delete:                                            # once all is overwritten
        trees.empty(root, dev)
    return w
