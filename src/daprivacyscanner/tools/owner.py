"""Which copy of the app owns what it opened (the owner's decision, 2026-10-17). Every right-click entry
("Verify download…", "Remove metadata…") starts a copy of the app of its own, and quitting one closed
~/TempBrowser under another, a download not saved yet with it (tested on the lab). So a RAM disk the app
closes when it quits belongs to the copy that opened it: only that copy closes it then, empties its
TempOutboxes, and an explicit Close… from any copy ends its ownership.

A claim is a token written into the disk itself (TOKEN, at its top, which no sandbox is given) and a lock
held on a file of that token's name in the runtime folder (flock, released by the kernel when the copy
holding it ends, however it ends). A disk closed and opened again has no token, so a copy that owned the
old one owns nothing of the new one. A token whose lock nobody holds is a disk whose owner has ended: the
next copy to show the browser panel takes it over (`claim`), never a copy quitting without having shown it."""

from __future__ import annotations

import errno
import fcntl
import os
import stat
import threading
from pathlib import Path

from ..host import Host

TOKEN = ".daprivacyscanner-owner"

_HELD: dict[str, tuple[int, str]] = {}       # disk name -> (lock's descriptor, token)
_LOCK = threading.Lock()


def _locks(host: Host) -> Path:
    # the runtime folder as the host has it (the same path on the real machine; a fixture's own tree in tests, whose
    # locks once piled up in the real /run/user/UID)
    runtime = host.environ.get("XDG_RUNTIME_DIR") or ""
    base = host.sys_path(runtime) if runtime.startswith("/") and host.sys_path(runtime).is_dir() else \
        Path(host.environ.get("XDG_CACHE_HOME") or host.home / ".cache")
    # the app's folder 0700 too (paths.make_own_folder): made on the way to this one, it got the umask's mode
    from ..paths import make_own_folder
    d = make_own_folder(base / "daprivacyscanner") / "owners"
    d.mkdir(mode=0o700, exist_ok=True)
    if d.is_symlink() or d.stat().st_uid != os.getuid():
        raise OSError(errno.EPERM, "the app's folder for its locks isn't its own")
    return d


def _token(disk: Path | int, name: str = TOKEN) -> str | None:
    """The mark of the disk mounted at a path, or open as a descriptor (which stays the same disk whatever is mounted there)."""
    how = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC        # (a pipe of that name held up the app's end)
    try:
        fd = os.open(name, how, dir_fd=disk) if isinstance(disk, int) else os.open(disk / name, how)
    except OSError:
        return None
    try:
        text = os.read(fd, 64).decode("ascii", "replace").strip() if stat.S_ISREG(os.fstat(fd).st_mode) else ""
    except OSError:
        return None
    finally:
        os.close(fd)
    return text if len(text) == 32 and all(c in "0123456789abcdef" for c in text) else None


def _try_lock(host: Host, token: str) -> int | None:
    fd = os.open(_locks(host) / f"{token}.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return fd


def _drop(host: Host, name: str) -> None:
    fd, token = _HELD.pop(name, (None, None))
    if fd is None:
        return
    try:
        (_locks(host) / f"{token}.lock").unlink(missing_ok=True)
    except OSError:
        pass
    os.close(fd)


def owns(host: Host, name: str, disk: Path | int) -> bool:
    """Whether this copy owns the disk mounted at a path now, or open as a descriptor (and not an earlier one of that name)."""
    with _LOCK:
        held = _HELD.get(name)
        return held is not None and _token(disk) == held[1]


def others(host: Host, name: str, disk: int) -> bool:
    """Whether another copy of the app that is running took over the disk open as `disk`. A mark whose copy has ended is
    nobody's."""
    return not owns(host, name, disk) and owner_running(host, disk)


def _make_room(disk: Path) -> None:
    """Something else by the mark's name: a mark that a copy ended in the middle of writing (empty) goes, and what is
    somebody's (a file, a folder, a pipe) gets another name. It kept every copy from owning the disk: none closed it when it
    quit, and none said so."""
    if _token(disk) is not None:                        # written meanwhile
        return
    aside = f"{TOKEN}-{os.urandom(4).hex()}"
    try:
        os.rename(disk / TOKEN, disk / aside)
        st = os.lstat(disk / aside)
        if _token(disk, aside) is not None:             # another copy's, written between the two: it owns the disk
            os.link(disk / aside, disk / TOKEN)
            os.unlink(disk / aside)
        elif stat.S_ISREG(st.st_mode) and st.st_size == 0:
            os.unlink(disk / aside)
    except OSError:                                     # gone meanwhile, or it can't be: seen to by who writes the mark
        pass


def _write_mark(disk: Path | int, token: str) -> None:
    """The mark written, whole at once: another copy that came by one half written took it for nobody's, and both were told that
    the disk was theirs. OSError where there is one, or no room for it."""
    folder = os.dup(disk) if isinstance(disk, int) else os.open(disk, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        out = os.open(".", os.O_WRONLY | os.O_TMPFILE | os.O_CLOEXEC, 0o600, dir_fd=folder)     # (without a name until it is)
        try:
            os.write(out, (token + "\n").encode())
            os.link(f"/proc/self/fd/{out}", TOKEN, src_dir_fd=folder, dst_dir_fd=folder, follow_symlinks=True)
        finally:
            os.close(out)
    finally:
        os.close(folder)


def claim(host: Host, name: str, path: Path) -> bool:
    """This copy owns the disk at `path` once this returns True: it did, or no live copy does (a new disk, or one
    whose owner has ended). False: another copy that is running owns it."""
    with _LOCK:
        held = _HELD.get(name)
        current = _token(path)
        if held is not None and current == held[1]:
            return True
        if held is not None:                            # ours was closed, and this is a disk opened since
            _drop(host, name)
        if current is not None:
            fd = _try_lock(host, current)
            if fd is None:
                return False                            # its owner is running
            _HELD[name] = (fd, current)
            return True
        token = os.urandom(16).hex()
        fd = _try_lock(host, token)
        if fd is None:
            return False
        _make_room(path)
        try:
            _write_mark(path, token)
        except OSError:                                 # another copy wrote one meanwhile: theirs; or the disk is full
            os.close(fd)
            (_locks(host) / f"{token}.lock").unlink(missing_ok=True)
            return False
        _HELD[name] = (fd, token)
        return True


def release(host: Host, name: str) -> None:
    """Ends this copy's ownership (the disk was closed)."""
    with _LOCK:
        _drop(host, name)


def has(name: str) -> bool:
    """Whether this copy opened a disk of that name, or took it over, and hasn't closed it (owns: whether that is the one
    seen there)."""
    with _LOCK:
        return name in _HELD


def unmark(disk: int) -> None:
    """The disk open as `disk` is being closed: its mark goes, so no copy owns it (nor a disk opened there later). What
    isn't a mark is a file like the others there."""
    if _token(disk) is None:
        return
    try:
        os.unlink(TOKEN, dir_fd=disk)
    except OSError:
        pass


def mark_of(disk: int) -> str:
    """The mark of the disk open as `disk`, or "": what remark() puts back."""
    return _token(disk) or ""


def remark(disk: int, mark: str) -> None:
    """The disk open as `disk` wasn't closed after all: the mark it had (unmark) is put back, so whoever owned it still does. Not over one
    that a copy of the app has written since."""
    if mark and _token(disk) is None:
        try:
            _write_mark(disk, mark)
        except OSError:                                 # (written meanwhile, or no room)
            pass


def owner_running(host: Host, disk: Path | int) -> bool:
    """Whether a copy of the app that is running owns the disk at that path, or open as a descriptor (this one included)."""
    current = _token(disk)
    if current is None:
        return False
    with _LOCK:
        if any(token == current for _, token in _HELD.values()):
            return True
    fd = _try_lock(host, current)
    if fd is None:
        return True
    os.close(fd)
    return False


_BUSY: dict[int, str] = {}                  # lock's descriptor -> key, for what this copy holds now


def hold(host: Host, key: str) -> int | None:
    """Work one copy of the app at a time may do (setting a browser up or starting it): the lock's descriptor
    while this copy holds it, None while another does (or this one, in another thread). let_go() ends it; so does
    the copy ending."""
    try:
        fd = os.open(_locks(host) / f"{key}.busy", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    except OSError:
        return -1                                       # no folder for locks: one copy's own checks still hold
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    with _LOCK:
        _BUSY[fd] = key
    return fd


def let_go(fd: int | None) -> None:
    if fd is not None and fd >= 0:
        with _LOCK:
            _BUSY.pop(fd, None)
        os.close(fd)


def held_here(key: str) -> bool:
    """Whether this copy holds `key` now (a set-up or a start of its own under way)."""
    with _LOCK:
        return key in _BUSY.values()
