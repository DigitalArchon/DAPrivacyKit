"""A folder of the app's own and everything in it, gone through and deleted however deep it goes.

A program on trial, a browser or a Box can make a folder inside a folder thousands of times over. os.fwalk and
shutil.rmtree keep a descriptor open for every level they are in, so at about a thousand (a process's usual limit) both
gave up part of the way: ~/TempBrowser stayed open with its files as they were, and a discarded trial stayed (the review
of 2026-12-28). `descend` keeps KEPT descriptors at most: deeper than that it comes back up through "..", and only when
that is the folder it went down from.

Never through a link, and never into anything mounted inside: another filesystem (a vault, a share, a drive), or a
folder or a file of the same one shown there too (mount --bind), whose device number is the same and whose mount isn't.
That is looked at before anything of it is changed, its permissions too: a file that was mounted over one of a trial's was
overwritten, and a folder mounted on the trial's own was emptied (the review of e5c0dfc). Where the kernel doesn't say
which mount something is on, it is left alone."""

from __future__ import annotations

import contextlib
import errno
import functools
import hashlib
import os
import stat
import time
from pathlib import Path
from typing import Callable, Iterator, NamedTuple, TypeVar

KEPT = 32                                   # levels whose folder stays open on the way down
# a folder opened as itself: never through a link, so what is done in it is done there and nowhere else
O_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def chmod_entry(name: str, dir_fd: int, mode: int, folder: bool, dev: int) -> None:
    """The entry `name` in the folder `dir_fd` given `mode`, never through a link: os.chmod(name, dir_fd=…) looks the
    name up again and follows a link that was put there since it was checked (the review of 2026-11-12). Opened without
    following links (O_NOFOLLOW) and changed by its descriptor (fchmod); one the user can't read, as when a file is made
    unreadable, is opened as a path only (O_PATH, which needs no permission on it) and changed through
    /proc/self/fd, which is that descriptor's own file, never a name looked up again. Either way only when it is still a
    folder (or a regular file) on the filesystem `dev`, and nothing mounted there; else OSError."""
    kind = stat.S_ISDIR if folder else stat.S_ISREG
    flags = os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | (os.O_DIRECTORY if folder else 0)
    try:
        fd, by_path = os.open(name, os.O_RDONLY | flags, dir_fd=dir_fd), False
    except PermissionError:
        fd, by_path = os.open(name, os.O_PATH | flags, dir_fd=dir_fd), True
    try:
        st = os.fstat(fd)
        if not kind(st.st_mode) or st.st_dev != dev or not same_mount(fd, dir_fd):
            raise OSError(f"{name} isn't what it was a moment ago")
        if by_path:
            os.chmod(f"/proc/self/fd/{fd}", mode)
        else:
            os.fchmod(fd, mode)
    finally:
        os.close(fd)


def _same(fd: int, who: tuple[int, int]) -> bool:
    st = os.fstat(fd)
    return (st.st_dev, st.st_ino) == who


def mount_id(fd: int) -> int:
    """Which mount an open folder is on, as the kernel numbers them; -1 where it doesn't say."""
    try:
        with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as f:
            return next((int(ln.split()[1]) for ln in f if ln.startswith("mnt_id:")), -1)
    except (OSError, ValueError, IndexError):
        return -1


def same_mount(fd: int, other: int) -> bool:
    """Whether two open files or folders are on one mount; False where the kernel doesn't say."""
    return mount_id(fd) == mount_id(other) != -1


def surely_same_mount(fd: int, other: int) -> bool:
    """same_mount, for where "no" means that it is passed over: OSError where the kernel doesn't say (no descriptor left to ask with)."""
    ids = mount_id(fd), mount_id(other)
    if -1 in ids:
        raise OSError(errno.EIO, "what is mounted there couldn't be told")
    return ids[0] == ids[1]


def mounted_at(name: str, dir_fd: int, sure: bool = False) -> bool:
    """Whether `name` in the folder open as `dir_fd` is something mounted there, or may be (with `sure`, OSError where that can't be told);
    also one nobody may read."""
    fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        return not (surely_same_mount if sure else same_mount)(fd, dir_fd)
    finally:
        os.close(fd)


def open_folder(folder: Path | str, dir_fd: int | None = None) -> int:
    """`folder` opened as itself, never through a link; OSError when it is something mounted there, or may be."""
    name = os.path.basename(folder)
    above = os.open(os.path.dirname(folder) or ".", O_DIR & ~os.O_NOFOLLOW, dir_fd=dir_fd)
    try:
        fd = os.open(name, O_DIR, dir_fd=above)
        if not same_mount(fd, above):
            os.close(fd)
            raise OSError(errno.EBUSY, "something else is mounted there", str(folder))
        return fd
    finally:
        os.close(above)


def elsewhere(st: os.stat_result, name: str, dir_fd: int, dev: int) -> bool:
    """Whether the entry `name` (`st`: its own) of the folder open as `dir_fd`, on the filesystem `dev`, is on another.
    An overlay (a live system's home) gives its files the device number of the drive under it, never its own folders':
    a file's other number says so only where its mount is another too. Nothing in a live session could be deleted."""
    if st.st_dev == dev:
        return False
    return stat.S_ISDIR(st.st_mode) or mounted_at(name, dir_fd)


def mounts_below(path: Path | str, table: str = "/proc/self/mounts") -> set[str] | None:
    """The mount points at or below `path`, by the kernel's table, which names them by their real paths: `path` is
    looked up as that (a home reached through a link had none). None when the table can't be read."""
    from .host import unescape_mount
    try:
        text = Path(table).read_text(encoding="utf-8", errors="surrogateescape")
    except OSError:
        return None
    p = os.path.realpath(path).rstrip("/")
    points = {unescape_mount(ln.split()[1]) for ln in text.splitlines() if len(ln.split()) >= 2}
    return {t for t in points if t == p or t.startswith(p + "/")}


def descend(root: Path | str, enter: Callable[[int, list[str]], list[str]],
            leave: Callable[[int, str], None] | None = None, dev: int | None = None,
            dir_fd: int | None = None) -> list[str]:
    """Goes through `root` and the folders below it on its own mount (and filesystem `dev`), one at a time. `enter(fd,
    names)` is called in each as it is reached, `names` the way there from `root`, and answers the names of the folders
    in it to go into; `leave(fd, name)` in the folder above, once everything below `name` is done. With `dir_fd`, `root`
    is a name in the folder open as that ("." for the folder itself). Returns the folders that couldn't be gone into, or
    were moved away meanwhile."""
    fd = os.open(root, O_DIR, dir_fd=dir_fd)
    missed: list[str] = []
    # per level above: its descriptor (-1 where it was closed: KEPT), which folder it is, what is left to do in it
    above: list[tuple[int, tuple[int, int], list[str]]] = []
    names: list[str] = []
    try:
        st = os.fstat(fd)
        dev = st.st_dev if dev is None else dev
        mount = mount_id(fd)
        if mount < 0:
            raise OSError(errno.EIO, "the kernel doesn't say what is mounted there")
        who, todo = (st.st_dev, st.st_ino), list(enter(fd, names))
        while todo or above:
            if todo:
                name = todo.pop()
                try:
                    sub = os.open(name, O_DIR, dir_fd=fd)
                except OSError:
                    missed.append("/".join([*names, name]))
                    continue
                st, there = os.fstat(sub), mount_id(sub)
                if st.st_dev != dev or there != mount:
                    os.close(sub)
                    if st.st_dev == dev and there < 0:  # it may well be on this one
                        missed.append("/".join([*names, name]))
                    continue
                if len(above) < KEPT:
                    above.append((fd, who, todo))
                else:
                    above.append((-1, who, todo))
                    os.close(fd)
                fd, who = sub, (st.st_dev, st.st_ino)
                names.append(name)
                todo = list(enter(fd, names))
                continue
            up, who, todo = above.pop()
            if up < 0:
                try:
                    up = os.open("..", O_DIR, dir_fd=fd)
                    if not _same(up, who):
                        os.close(up)
                        up = -1
                except OSError:
                    pass
                if up < 0:                              # moved or deleted meanwhile: on from the nearest still open
                    missed.append("/".join(names))
                    while up < 0:
                        up, who, todo = above.pop()
                        names.pop()
                    os.close(fd)
                    fd = up
                    names.pop()
                    continue
            os.close(fd)
            fd = up
            done = names.pop()
            if leave is not None:
                leave(fd, done)
        return missed
    finally:
        os.close(fd)
        for up, _who, _todo in above:
            if up >= 0:
                os.close(up)


def walk(top: str | Path) -> Iterator[tuple[str, list[str], list[str]]]:
    """os.walk(top), to look only: folders first, links not followed, what can't be listed left out, and `dirs` the
    caller's to cut. Python 3.11's calls itself for every level, so a folder a thousand deep ended it (RecursionError);
    later ones don't."""
    todo = [os.fspath(top)]
    while todo:
        here = todo.pop()
        dirs: list[str] = []
        files: list[str] = []
        try:
            with os.scandir(here) as entries:
                for e in entries:
                    (dirs if e.is_dir() else files).append(e.name)
        except OSError:
            continue
        yield here, dirs, files
        below = [os.path.join(here, d) for d in dirs]
        todo += [p for p in reversed(below) if not os.path.islink(p)]


def _own_folder(name: str, fd: int, dev: int) -> bool | None:
    """Whether `name` in `fd` is a folder on the filesystem `dev`, made its owner's to change (u+rwx) where it isn't;
    None for one on another filesystem, or that can't be made so."""
    try:
        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if elsewhere(st, name, fd, dev):
            return None
        if not stat.S_ISDIR(st.st_mode):
            return False
        if stat.S_IMODE(st.st_mode) & 0o700 != 0o700:
            chmod_entry(name, fd, stat.S_IMODE(st.st_mode) | 0o700, True, dev)
        return True
    except OSError:
        return None


# Filesystems whose files get another number (inode) each time the kernel has let go of them and looks again. FAT and exFAT keep
# none on the drive: every file of a stick had a new one after its memory was wanted for something else, on Linux 7.0 and 7.3
# (measured 2026-12-30; size and times stayed; ext4, NTFS, Btrfs, XFS, F2FS and UDF keep theirs). A share's may be made up here
# (cifs without serverino), and a FUSE filesystem's are what its program says ("fuse…").
NUMBERED_ANEW = frozenset({"vfat", "msdos", "exfat", "cifs", "smb3"})
MOUNTINFO = "/proc/self/mountinfo"


@functools.lru_cache(maxsize=64)
def _numbered_anew(table: str, dev: int, _second: int) -> bool:
    try:
        text = Path(table).read_text(encoding="utf-8", errors="surrogateescape")
    except OSError:
        return False
    want = f"{os.major(dev)}:{os.minor(dev)}"
    for ln in text.splitlines():
        mount, _, kind = ln.partition(" - ")            # ID parent MAJOR:MINOR root point options [tags] - fstype source options
        if mount.split()[2:3] == [want] and kind:
            fstype = kind.split()[0]
            return fstype in NUMBERED_ANEW or fstype.startswith("fuse")
    return False                                        # a Btrfs subvolume's isn't in the table: its numbers stay


def number(st: os.stat_result) -> int:
    """An entry's own number, for telling later whether it is still that one; 0 where its filesystem numbers it anew meanwhile
    (NUMBERED_ANEW): a drive nobody had touched was said to have changed since it was looked at. Which filesystem it is on is
    asked of the kernel once a second at most: thousands are asked about at a time."""
    return 0 if _numbered_anew(MOUNTINFO, st.st_dev, int(time.monotonic())) else st.st_ino


def stamp(st: os.stat_result) -> tuple[int, ...]:
    """What tells an entry from one put under its name since, and from itself written to since: its filesystem, kind, number
    (where it keeps it), size and when it was last written to. (Not when the entry itself last changed: that is so when another
    name of the same file goes, and the plan deleting both of them would find the second changed.)"""
    return (st.st_dev, stat.S_IFMT(st.st_mode), number(st), st.st_size, st.st_mtime_ns)


T = TypeVar("T")


def _at(path: Path | str, look: Callable[[str, int], T]) -> T:
    """`look(name, the folder it is in, open)`, for a path however long: gone down to a folder at a time."""
    way, _, name = os.fspath(path).rpartition("/")
    flags = os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC
    fd = os.open("/" if way.startswith("/") else ".", flags)
    try:
        for n in filter(None, way.split("/")):
            below = os.open(n, flags, dir_fd=fd)
            os.close(fd)
            fd = below
        return look(name, fd)
    finally:
        os.close(fd)


def lstat(path: Path | str) -> os.stat_result:
    """os.lstat, also for a path longer than the kernel takes at once (4,096 bytes)."""
    try:
        return os.lstat(path)
    except OSError as e:
        if e.errno != errno.ENAMETOOLONG:
            raise
    return _at(path, lambda name, fd: os.stat(name, dir_fd=fd, follow_symlinks=False))


def begins(path: Path | str, most: int, dir_fd: int | None = None) -> bytes:
    """The first bytes of a file (a name in the folder open as `dir_fd`, when given), never through a link, nor waiting for what a pipe has to say."""
    def look(name: str, fd: int | None) -> bytes:
        with open(name, "rb", opener=lambda p, f: os.open(p, f | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)) as fh:
            return fh.read(most)
    try:
        return look(os.fspath(path), dir_fd)
    except OSError as e:
        if e.errno != errno.ENAMETOOLONG or dir_fd is not None:
            raise
    return _at(path, look)


class Survey(NamedTuple):
    """What is in a folder and below it, however deep."""
    files: int                  # its links aren't files
    size: int                   # the bytes of all of it
    unseen: bool                # whether some of it couldn't be looked into
    sign: bytes                 # changes when anything below is added, replaced, written to, renamed or goes (stamp)


def survey(folder: Path | str, dir_fd: int | None = None,
           but: Callable[[str, int, os.stat_result], bool] | None = None) -> Survey:
    """`folder` (a name in the folder open as `dir_fd`, when given) gone through, on its own filesystem only, as it is
    deleted. By path, what lies deeper than a path can say (4,096 bytes) was left out of the count. `but`: what is directly
    in it and isn't to count (its name, the folder open, its own stat)."""
    files = size = 0
    unseen = False
    sign = hashlib.blake2b(digest_size=16)

    def add(*what) -> None:
        sign.update(repr(what).encode("utf-8", "surrogateescape"))

    def enter(fd: int, names: list[str]) -> list[str]:
        nonlocal files, size, unseen
        below = []
        add(len(names), names[-1:])
        try:
            with os.scandir(fd) as entries:
                for e in sorted(entries, key=lambda e: e.name):
                    st = e.stat(follow_symlinks=False)
                    if but is not None and not names and but(e.name, fd, st):
                        continue
                    if e.is_dir(follow_symlinks=False):
                        below.append(e.name)
                        add(e.name, stamp(st))
                        if not os.access(e.name, os.R_OK | os.X_OK, dir_fd=fd):
                            add(st.st_ctime_ns)         # what is in it can't be seen, only that it changed
                    else:
                        files += not e.is_symlink()
                        size += st.st_size
                        add(e.name, stamp(st))
        except OSError:
            unseen = True
        return below
    try:
        missed = descend(folder, enter, dir_fd=dir_fd)
        add(missed)
        unseen = bool(missed) or unseen
    except OSError:
        unseen = True
    return Survey(files, size, unseen, sign.digest())


def measure(folder: Path) -> tuple[int, int, bool]:
    """How many files are in `folder` and below it, the bytes of all of it, and whether some of it couldn't be looked into."""
    return survey(folder)[:3]


def changed(st: os.stat_result) -> tuple[int, int]:
    """What tells whether something was saved in a file since: when it was last written to, and its size. Of a folder, nothing: it
    changes as what is in it goes. (Not when its entry last changed: that is so when another name of it goes.)"""
    return (0, 0) if stat.S_ISDIR(st.st_mode) else (st.st_mtime_ns, st.st_size)


@contextlib.contextmanager
def own_or_none(fd: int, name: str, dir_fd: int) -> Iterator[None]:
    """For a new file, open as `fd`, that is written and closed in here: gone again after an error, that of closing it too (a share can refuse what it was sent only then). Not what
    another program has put there by its name since."""
    def gone(fd: int) -> None:
        with contextlib.suppress(OSError):
            if os.path.samestat(os.fstat(fd), os.stat(name, dir_fd=dir_fd, follow_symlinks=False)):
                os.unlink(name, dir_fd=dir_fd)
    try:
        own = os.dup(fd)
    except OSError:
        gone(fd)
        os.close(fd)
        raise
    try:
        yield
    except BaseException:
        gone(own)
        raise
    finally:
        with contextlib.suppress(OSError):
            os.close(own)


def empty(folder: int, dev: int | None = None, only: dict[int, tuple[int, int]] | None = None) -> None:
    """Everything in the folder open as `folder` deleted, deepest first; what is on another filesystem mounted inside it
    stays, with the folders on the way to it. `only`: what is meant, by number (inode), each as it was then (`changed`); anything
    else stays too, and so does what was saved in since."""
    own = os.fstat(folder).st_dev if dev is None else dev

    def enter(fd: int, _names: list[str]) -> list[str]:
        below = []
        try:
            there = os.listdir(fd)
        except OSError:
            return []                                   # it stays, and is seen to
        for n in there:
            try:
                if only is not None and only.get((st := os.stat(n, dir_fd=fd, follow_symlinks=False)).st_ino) != changed(st):
                    continue
            except OSError:
                continue
            is_folder = _own_folder(n, fd, own)
            if is_folder:
                below.append(n)
            elif is_folder is False:
                try:
                    os.unlink(n, dir_fd=fd)
                except OSError:
                    pass                                # the folder around it stays, and is seen to
        return below

    def leave(fd: int, name: str) -> None:
        try:
            os.rmdir(name, dir_fd=fd)
        except OSError:
            pass
    descend(".", enter, leave, own, folder)


def delete_at(dir_fd: int, name: str, dev: int) -> bool:
    """The folder `name` in the folder open as `dir_fd`, deleted with everything in it that is on the filesystem `dev`,
    never through a link, and not one that is mounted there; read-only and unreadable folders in it too. Whether nothing
    of it is left."""
    try:
        if mounted_at(name, dir_fd) or not _own_folder(name, dir_fd, dev):
            return False
        fd = open_folder(name, dir_fd)
        try:
            empty(fd, dev)
        finally:
            os.close(fd)
        os.rmdir(name, dir_fd=dir_fd)
        return True
    except FileNotFoundError:
        return True
    except OSError:
        return False


def delete(folder: Path) -> bool:
    """`folder`, one of the app's own, deleted with everything in it, a program's read-only and unreadable folders too
    (Go's module cache, a tarball's, a program's own chmod), which stayed for good: a Box couldn't be reverted
    ("couldn't be removed completely"), nor its backup forgotten, nor a trial on the disk discarded. Whether nothing of
    it is left; a link in its place is left alone."""
    try:
        above = os.open(folder.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    try:
        st = os.stat(folder.name, dir_fd=above, follow_symlinks=False)
        return delete_at(above, folder.name, st.st_dev)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    finally:
        os.close(above)
