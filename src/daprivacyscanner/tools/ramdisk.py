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
import errno
import os
import re
import stat
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .. import blockdev, trees
from ..fix import shell
from ..host import Host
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
    uncounted: bool = False         # there may be more of them: a folder in it couldn't be looked into
    other: str = ""                 # something else is mounted there
    over: str = ""                  # it is open, and something else is mounted over it: what that is
    blocked: str = ""               # it is open, and can't be used or closed as it is (that, or it can't be told apart): why
    inside: str = ""                # something is mounted inside it: what, and why nothing is put in it meanwhile
    which: str = ""                 # which one it is (seen_as): what is asked of the user about it is about this one, and no other
    leftover: bool = False          # closed, and its empty folder is still there (after a reboot, or a logout)
    notes: list[str] = field(default_factory=list)
    init_on_free: bool = False      # the kernel clears freed memory: what the overwrite can't reach is cleared too

    def to_dict(self, home: Path) -> dict:
        return {"path": "~/" + self.path.name, "name": self.path.name, "full_path": str(self.path), "open": self.open, "which": self.which, "size": self.size,
                "noexec": self.noexec, "noswap": self.noswap, "used": self.used, "total": self.total,
                "files": self.files, "uncounted": self.uncounted, "other": self.other, "blocked": self.blocked, "inside": self.inside, "leftover": self.leftover, "notes": self.notes,
                "init_on_free": self.init_on_free}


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


class NotTheDisk(OSError):
    """What is seen at a RAM disk's folder isn't that RAM disk, or can't be told to be: nothing there is touched."""

    def __init__(self, why: str) -> None:
        super().__init__(errno.EBUSY, why)


@dataclass
class Look:
    """What the kernel's mount table says of a RAM disk's folder."""
    disk: blockdev.Mount | None = None      # the RAM disk, seen there or not
    other: str = ""                         # no RAM disk, and something else mounted there: what
    over: str = ""                          # what hides the RAM disk: its type
    blocked: str = ""                       # why what is seen there can't be used or closed as the RAM disk, in words


def _is_ours(host: Host, m: blockdev.Mount) -> bool:
    """Whether a mount is as the helper mounts a RAM disk: a tmpfs, whole, its top folder this user's alone (which few
    others are: /run/user/UID is). A folder of another tmpfs, or /dev/shm, bound there is somebody else's files."""
    options = m.options.split(",")
    uid = next((o[4:] for o in options if o.startswith("uid=")), "0")       # root's isn't said
    return m.fstype == "tmpfs" and m.root == "/" and "mode=700" in options and uid == str(host.uid)


def look(host: Host, path: Path) -> Look:
    """What is mounted at `path`, and whether it is what is seen there. The RAM disk stays in the table while something
    mounted over it, or over a folder above it, hides it: what is at `path` then is somebody else's, and closing emptied
    it (reviews of 2026-12-28)."""
    name = f"~/{path.name}"
    table = blockdev.mount_table(host)
    points = (_seen(host, path), str(path))
    if not table:                                         # /proc/mounts doesn't say which one is seen, nor how much of it
        there = {m.fstype: m for m in blockdev.short_table(host) if m.point in points}
        if there and "tmpfs" not in there:
            return Look(other=[*there][-1])
        return Look(there["tmpfs"], blocked="The list of what is mounted couldn't be read in full, so whether "
                    f"{name} is the RAM disk can't be told.") if there else Look()
    point = next((p for p in points if any(m.point == p for m in table)), points[0])
    at = [m for m in table if m.point == point]
    ours = [m for m in at if _is_ours(host, m)]
    if not ours:
        return Look(other="" if not at else "another folder" if at[-1].root != "/" else at[-1].fstype)
    top = blockdev.visible(table, point)
    disk = next((m for m in ours if top is not None and m.id == top.id), ours[0])
    if top is None:
        return Look(disk, blocked=f"The list of what is mounted doesn't say what is seen at {name}, so whether it is the RAM "
                    "disk can't be told.")
    if top.id != disk.id:
        where = f"~/{path.name}" if top.point == point else f"{top.point}, which hides ~/{path.name}"
        return Look(disk, over=top.fstype, blocked=f"Something else ({top.fstype}) is mounted over {where}. Unmount it first.")
    # another on it, or under it, mounted as the RAM disk is or not: which of them is the RAM disk? Closing emptied the upper
    # one, the wrong one (review of 2026-12-29). One listed twice, under two views of /home, has one device.
    more = next((m for m in reversed(at) if m.device != disk.device), None)
    if more is not None:
        return Look(disk, over=more.fstype, blocked=f"Two filesystems ({more.fstype} and {disk.fstype}) are mounted on {name}, one over "
                    "the other, so whether what is seen there is the RAM disk can't be told. Take out what you need of it, then "
                    f"unmount the upper one (sudo umount {shell([point])}).")
    # one of this user's own that is mounted somewhere else as well (/run/user/UID bound there): whose files are they?
    place = blockdev.place_of(table, disk)
    twice = next((m for m in table if m.device == disk.device and m.root == "/" and m.id != disk.id
                  and (place is None or blockdev.place_of(table, m) != place)), None)
    if twice is not None:
        return Look(disk, blocked=f"What is mounted on {name} is mounted on {twice.point} too, so whether it is the RAM disk "
                    f"can't be told. Unmount {name} or {twice.point} first.")
    return Look(disk)


def table_read(host: Host) -> bool:
    """Whether the list of what is mounted could be read: an unread one doesn't say that nothing is."""
    return bool(blockdev.mount_table(host) or blockdev.short_table(host))


def mounts_inside(host: Host, path: Path) -> list[str]:
    """What else is mounted inside the RAM disk at `path` (a vault, a network share, a drive, a folder bound there),
    as ~/NAME/…, and what is mounted over it, from the mount table. Closing waits until it is unmounted: its files aren't
    the RAM disk's to overwrite and delete, and the RAM disk can't be unmounted around it."""
    real = _seen(host, path)
    inside = sorted({m.point for m in blockdev.mount_table(host) + blockdev.short_table(host) if m.point.startswith(real + "/")})
    return [f"~/{Path(path).name}/{m[len(real) + 1:]}" for m in inside] + (
        [f"what is over ~/{Path(path).name}"] if look(host, path).over else [])


def inside_note(host: Host, path: Path) -> str:
    """Why nothing is copied into a RAM disk that has something mounted inside it, or "": the copy could end up there, on
    a drive, and stay when the RAM disk is closed."""
    inside = mounts_inside(host, path)
    one = len(inside) == 1
    return (f"{', '.join(inside)} {'is' if one else 'are'} mounted inside ~/{path.name}, so what is put there isn't in the RAM disk. "
            f"Unmount {'it' if one else 'them'} first.") if inside else ""


def mounted(host: Host, name: str = NAME, under: bool = False) -> bool:
    """Whether it is open, and what is written there goes into it: not one that something else hides, unless `under`.
    From the mount table alone: cheap enough to ask every few seconds."""
    found = look(host, folder(host, name))
    return found.disk is not None and (under or not found.blocked)


def _is_the_disk(host: Host, path: Path, fd: int) -> None:
    """Raises NotTheDisk where what is open as `fd` isn't the mount that the table says is the RAM disk at `path`."""
    found = look(host, path)
    if found.blocked or found.disk is None:
        raise NotTheDisk(found.blocked or f"~/{path.name} isn't open.")
    if host.root == Path("/"):                            # a fixture's folder is on the disk of the tests
        if str(trees.mount_id(fd)) != found.disk.id or device_of(fd) != found.disk.device:
            raise NotTheDisk(f"What is at ~/{path.name} isn't what the list of what is mounted says is there. Try again.")


NO_RIGHT_NEEDED = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def opened(host: Host, path: Path, how: int = trees.O_DIR) -> int:
    """The RAM disk at `path`, opened (the caller closes it): what is opened is the mount the table says is the RAM disk, by
    the kernel's own number for it. Raises NotTheDisk where that can't be told, and OSError. It can't be unmounted
    meanwhile."""
    fd = os.open(path, how)
    try:
        _is_the_disk(host, path, fd)
        return fd
    except BaseException:
        os.close(fd)
        raise


def let_in(host: Host, path: Path) -> None:
    """The top folder of the RAM disk at `path` given its owner's rights back (u+rwx), to close it: with one taken away
    (chmod -R 600) nothing in it could be opened, it never closed, and quitting said nothing of it. Raises as opened()."""
    fd = opened(host, path, NO_RIGHT_NEEDED)
    try:
        st = os.fstat(fd)
        if st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) & 0o700 != 0o700:
            os.chmod(f"/proc/self/fd/{fd}", stat.S_IMODE(st.st_mode) | 0o700)
    finally:
        os.close(fd)


class Another(NotTheDisk):
    """The RAM disk open there isn't the one that was meant (which): that one was closed, and another opened since."""


@contextlib.contextmanager
def held(host: Host, path: Path, only: str = "") -> Iterator[int]:
    """The same for looking for its users and then wiping what was looked at (wipe takes the descriptor). `only`: the
    one it has to be (which); Another where it is a different one."""
    let_in(host, path)
    fd = opened(host, path)
    try:
        if only and which(fd) != only:
            raise Another(f"~/{path.name} was closed, and another one opened there since.")
        yield fd
    finally:
        os.close(fd)


def device_of(folder: int | Path) -> str:
    """The number of the filesystem a folder (its descriptor) is on, as the mount table writes it (0:71)."""
    dev = os.stat(folder).st_dev
    return f"{os.major(dev)}:{os.minor(dev)}"


def which(disk: int) -> str:
    """Which RAM disk the one open as `disk` is: its number, and the id the kernel made up for it when it was mounted
    (0:71/4f3a…), which no other has. A number is given again as soon as its disk is closed, and so is the mount's: the
    next RAM disk had both of the first one's (the review of 2026-12-29). Before Linux 5.13 there is no such id, and what
    this gives is the number alone (one_of_a_kind)."""
    fsid = os.statvfs(disk).f_fsid
    return device_of(disk) + (f"/{fsid:x}" if fsid else "")


def one_of_a_kind(which: str) -> bool:
    """Whether another RAM disk can't have the same (which)."""
    return "/" in which


def seen_as(disk: int, name: str) -> str:
    """Which RAM disk the one open as `disk` is, for a question about it that is answered later: "Close and overwrite", asked of
    an empty one, was answered once another window had closed that one and opened the next, and what had been saved in it by
    then was overwritten (the review of 90f51be). As (which); where the kernel has no id for it, with what is in it too:
    the same answer then is the same files, whichever disk they are in. Where there are too many or too deep for the helper's
    way of looking (whats_in), by the app's (trees.survey), which has no such limit: how many and how much was the same of two
    disks with other files in them (the review of 43020bf). "" where its top folder can't be looked into."""
    from ..helper import RAMDISK_MARKS, _is_mark, whats_in
    it = which(disk)
    if one_of_a_kind(it):
        return it
    try:
        return f"{it}={whats_in(disk, name == BROWSER)[0]}"
    except PermissionError:
        return ""
    except OSError:
        def mark(entry: str, fd: int, st: os.stat_result) -> bool:
            return name == BROWSER and entry in RAMDISK_MARKS and _is_mark(entry, fd, st)
        return f"{it}~{trees.survey('.', disk, but=mark).sign.hex()}"


@dataclass(frozen=True)
class Left:
    """What an overwrite left in a RAM disk (helper.whats_in): nothing, mostly, or what was made in it with sudo, say."""
    digest: str = ""                                      # "": no answer is this one, and the helper unmounts nothing
    shut: tuple[int, ...] = ()
    anything: bool = True
    why: str = ""                                         # why it isn't to be closed as it is


def left_in(disk: int, name: str, met: dict[int, tuple[int, int]] | None = None, kept: dict[int, str] | None = None) -> Left:
    """The same for the RAM disk open as `disk`. `met`: all the overwrite came by, by number, each as it left it (trees.changed);
    anything else was saved in it meanwhile, in a file of its own or in one that was there. `kept`: those that an error kept it
    from overwriting, by number, with what is said of them."""
    from ..helper import whats_in
    try:
        digest, shut, numbers = whats_in(disk, name == BROWSER)
    except OSError as e:
        return Left(why=f"what is left in it couldn't be looked through ({e.strerror or type(e).__name__})")
    kept = {n: said for n, said in (kept or {}).items() if n in numbers}
    if met is not None and not {n: how for n, how in numbers.items() if n not in kept}.items() <= met.items():
        return Left(why="something was saved in it while its files were being overwritten")
    more = f", and {len(kept) - 3} more" if len(kept) > 3 else ""
    return Left(digest, tuple(shut), bool(numbers), f"{', '.join([*kept.values()][:3])}{more} couldn't be overwritten, so "
                f"{'it was' if len(kept) == 1 else 'they were'} left in it (restarting the computer ends the RAM disk if that goes "
                "on)" if kept else "")


def closing(host: Host, name: str, which: str, left: Left) -> dict:
    """What the helper is asked to unmount: the one that was overwritten (`which`), and no other that is there by then; and
    only while there is nothing in it but what the overwrite left there (`left`): what was saved in it while the password
    was typed was dropped as it was, where a folder of root's was left (the review of 2a4b87b). The helper unmounts nothing
    without all of it."""
    if host.root != Path("/"):                            # a fixture's folder is on the disk of the tests
        disk = look(host, folder(host, name)).disk
        which = disk.device if disk is not None else ""
    return {"name": name, "disk": which, "left": left.digest, "shut": [*left.shut]}


def status(host: Host, name: str = NAME) -> Status:
    path = folder(host, name)
    found = look(host, path)
    st = Status(path, False, other=found.other, over=found.over, blocked=found.blocked)
    if found.other:
        return st
    if found.disk is not None:
        opts = dict((o.split("=", 1) + [""])[:2] for o in f"{found.disk.flags},{found.disk.options}".split(","))
        st.open, st.size, st.noexec, st.noswap = True, opts.get("size", ""), "noexec" in opts, "noswap" in opts
        if not st.blocked:                                # what is seen there would be somebody else's
            with contextlib.suppress(OSError):            # closed meanwhile, say
                try:
                    fd = opened(host, path)
                except PermissionError:                   # (let_in, when it is closed)
                    fd = opened(host, path, NO_RIGHT_NEEDED)
                try:                                      # all of it of the one that is said to be there
                    v = os.statvfs(fd)
                    st.total, st.used = v.f_blocks * v.f_frsize, (v.f_blocks - v.f_bfree) * v.f_frsize
                    st.which, (st.files, st.uncounted) = seen_as(fd, name), _count(fd)
                finally:
                    os.close(fd)
    else:
        try:
            st.leftover = path.is_dir() and not path.is_symlink() and not any(path.iterdir()) and left_by_app(path)
        except OSError:
            st.leftover = False
    st.inside = inside_note(host, path) if st.open and not st.blocked else ""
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


def _count(disk: int) -> tuple[int, bool]:
    """The files in the RAM disk open as `disk`, as closing it overwrites and deletes them: on its own device, never in another
    filesystem mounted inside it (the close dialog counted a vault's files there among them). And whether there may be more: "0 files" was
    said, and asked about, of one whose top folder was shut."""
    n = 0

    def count(fd: int, _names: list[str]) -> list[str]:
        nonlocal n
        with os.scandir(fd) as entries:
            kinds = [(e.name, e.is_dir(follow_symlinks=False)) for e in entries]
        n += sum(not folder for _, folder in kinds)
        return [name for name, folder in kinds if folder]
    try:
        missed = trees.descend(".", count, dir_fd=disk)
        return n, bool(missed)
    except OSError:                             # its top folder can't be looked into, or one can be and not listed
        return n, True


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
    from ..helper import RAMDISK_XATTR
    path = folder(host, name)
    if mounted(host, name, under=True):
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
    linked: list[str] = field(default_factory=list)      # names of files left as they are: they have another name elsewhere
    which: str = ""                                       # of a whole RAM disk: the one that was emptied (which)
    left: Left = Left()                                   # of a whole one: what is still in it

    def went(self) -> str:
        """What became of its files, in words."""
        if self.failed:
            return "its files couldn't all be overwritten and deleted" if self.left.anything else \
                "its files were deleted, but couldn't all be overwritten first"
        return "its files were overwritten, but not all that is in it could be deleted" if self.left.anything else \
            "its files were overwritten and deleted"


def _data(fd: int, size: int) -> Iterator[tuple[int, int]]:
    """Where there is anything in the file, from and to (a hole has nothing in it). Only ENXIO says that there is no more: any error was
    taken for that, and a file that nothing had been written over was said to be overwritten, and checked (the review of
    90f51be)."""
    pos = 0
    while pos < size:
        try:
            start = os.lseek(fd, pos, os.SEEK_DATA)
            pos = os.lseek(fd, start, os.SEEK_HOLE)
        except OSError as e:
            if e.errno == errno.ENXIO:                    # (or cut short meanwhile)
                return
            raise
        yield start, pos


def _overwrite(fd: int, size: int) -> int:
    """Zeros over all the data in the file, in place."""
    written = 0
    for start, end in _data(fd, size):
        os.lseek(fd, start, os.SEEK_SET)
        left = end - start
        while left > 0:
            n = os.write(fd, ZEROS[:min(CHUNK, left)])
            left -= n
            written += n
    os.fsync(fd)
    return written


def _all_zeros(fd: int, size: int) -> bool:
    """Whether nothing but zeros is in the file now, holes too."""
    for start, end in _data(fd, size):
        while start < end:
            there = os.pread(fd, min(CHUNK, end - start), start)
            if there != ZEROS[:len(there)]:
                return False
            start += len(there) or end                    # (cut short meanwhile)
    return True


def wipe(folder: Path | int, device: int | None = None, delete: bool = True, name: str = NAME) -> Wipe:
    """Overwrite the contents of every regular file under `folder` with zeros, then delete everything
    in it. Only on the folder's own device (the RAM disk), never through a link, never in anything
    mounted inside it, nor a file mounted over one of its own, and however deep it goes (trees.descend); folders and
    files the user made unreadable or read-only are made writable first (they are the user's). A whole RAM disk is given
    as its descriptor (held) with its `name`, and a folder in one by its path: one that something is mounted on is left as it is
    (OSError), and so are the contents of a file that has another name outside of it (Wipe.linked: a hard link; only the
    name in the folder goes)."""
    if isinstance(folder, int):
        met: dict[int, tuple[int, int]] = {}
        kept: dict[int, str] = {}
        w = _wipe(folder, os.fstat(folder).st_dev, delete, True, met, kept)
        w.which = which(folder)
        w.left = left_in(folder, name, met, kept)         # a folder of root's in it, made with sudo, can stay
        return w
    root = trees.open_folder(folder)
    try:
        return _wipe(root, os.fstat(root).st_dev if device is None else device, delete, False)
    finally:
        os.close(root)


def _wipe(root: int, dev: int, delete: bool, whole: bool, met: dict[int, tuple[int, int]] | None = None,
          kept: dict[int, str] | None = None) -> Wipe:
    """`met` gets the number of all there is, each as it was once overwritten (trees.changed), and nothing else is deleted: what was
    saved after its folder was gone through, or in a file that had been overwritten already (as nano and a shell's > save: the
    same file), was deleted without being overwritten, and without a word. What was saved in one while it was being overwritten, behind
    where that had got to, is seen by reading it again: its time is that of the overwriting, then. Nor is one deleted that an error
    kept from being overwritten, or from being opened (a program of root's runs from it, no descriptor left): `kept` gets those, with what is
    said of each. But for one of root's that the user may not write to, which only root could overwrite."""
    w = Wipe()
    done: set[int] = set()                                # those overwritten, of a whole one: one with two names isn't twice
    # files with more than one name, by inode: how many names in all, and those met here
    links: dict[int, tuple[int, list[str]]] = {}
    inside: set[int] = set()                              # those with every name in here (the second time through)

    def stays(st: os.stat_result, e: OSError) -> None:
        if met is not None and kept is not None:
            done.add(st.st_ino)
            met[st.st_ino] = (-1, -1)
            kept[st.st_ino] = f"{w.failed[-1]} ({e.strerror or type(e).__name__})"

    def overwrite(dfd: int, name: str, names: list[str], st: os.stat_result) -> None:
        if st.st_ino in done:                             # (what was saved in it since is seen to by `met`)
            return
        try:
            if st.st_mode & 0o600 != 0o600:
                try:
                    trees.chmod_entry(name, dfd, stat.S_IMODE(st.st_mode) | 0o600, False, dev)
                except OSError:                           # (one of root's that everybody can write to)
                    if not st.st_mode & stat.S_IWUSR:
                        raise
            how = os.O_NOFOLLOW | os.O_NONBLOCK
            try:
                fd, readable = os.open(name, os.O_RDWR | how, dir_fd=dfd), True
            except PermissionError:                       # one of root's that the user can write to, and no more
                fd, readable = os.open(name, os.O_WRONLY | how, dir_fd=dfd), False
        except OSError as e:
            w.failed.append("/".join([*names, name]))
            if not isinstance(e, PermissionError):
                stays(st, e)
            return
        try:
            now = os.fstat(fd)
            if now.st_dev == dev and stat.S_ISREG(now.st_mode) and now.st_ino == st.st_ino and trees.surely_same_mount(fd, dfd):
                written = _overwrite(fd, now.st_size)
                if met is not None:
                    done.add(st.st_ino)
                    after = os.fstat(fd)                  # (first: what is saved in it from here on gives it another time)
                    as_left = after.st_size == now.st_size and (not readable or _all_zeros(fd, after.st_size))
                    met[st.st_ino] = trees.changed(after) if as_left else (-1, -1)
                w.bytes += written
                w.files += 1
        except OSError as e:
            w.failed.append("/".join([*names, name]))
            stays(st, e)
        finally:
            os.close(fd)

    def enter(dfd: int, names: list[str]) -> list[str]:
        below = []
        for name in os.listdir(dfd):                      # every one: a cap left the rest deleted, not overwritten
            try:
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            except OSError:                               # in a folder of root's that can be listed and not gone through
                w.failed.append("/".join([*names, name]))
                continue
            if st.st_dev != dev:
                continue                                  # another filesystem mounted inside: not ours
            if met is not None:
                met.setdefault(st.st_ino, trees.changed(st))
            if stat.S_ISDIR(st.st_mode):
                below.append(name)
                if stat.S_IMODE(st.st_mode) & 0o700 != 0o700:
                    with contextlib.suppress(OSError):    # one that stays shut is among those not gone into
                        trees.chmod_entry(name, dfd, stat.S_IMODE(st.st_mode) | 0o700, True, dev)
                continue
            if not stat.S_ISREG(st.st_mode):
                continue                                  # links, sockets, pipes: nothing to overwrite
            if st.st_nlink > 1 and not whole:             # its names are counted first, not a file mounted over one
                with contextlib.suppress(OSError):        # (where it can't be told, it is among those said to be left as they are)
                    if trees.mounted_at(name, dfd, sure=True):
                        continue
                links.setdefault(st.st_ino, (st.st_nlink, []))[1].append("/".join([*names, name]))
                continue
            overwrite(dfd, name, names, st)
        return below

    def again(dfd: int, names: list[str]) -> list[str]:
        below = []
        for name in os.listdir(dfd):
            try:
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            except OSError:
                continue
            if st.st_dev == dev and stat.S_ISDIR(st.st_mode):
                below.append(name)
            elif st.st_dev == dev and st.st_ino in inside and st.st_nlink == links[st.st_ino][0]:
                try:
                    if trees.mounted_at(name, dfd):       # it is mounted over another file, which this name is
                        continue
                except OSError:
                    continue
                inside.discard(st.st_ino)                 # one of its names is enough
                overwrite(dfd, name, names, st)
        return below
    w.failed += trees.descend(".", enter, dev=dev, dir_fd=root)
    for ino, (count, there) in links.items():
        if len(there) == count:
            inside.add(ino)
        else:
            w.linked += there
    if inside:
        trees.descend(".", again, dev=dev, dir_fd=root)
        w.linked += [name for ino in inside for name in links[ino][1]]      # it got another name meanwhile
    if delete:                                            # once all is overwritten
        trees.empty(root, dev, met)
    return w
