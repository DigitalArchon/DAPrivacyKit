"""Network shares, and waiting for what may not answer (the never-freeze rule: every wait has a limit).

Which mount a path is on is read from the kernel's mount table (/proc/self/mountinfo), which never waits on a share.
A folder on a network share (NFS, SMB, or FUSE: sshfs, rclone, gvfs) is asked whether it answers by a Python of its own,
ended if it hasn't in SHARE_WAIT seconds: a thread waiting on a share that has gone can't be ended, and holds whatever
it holds (a lock, a scan, a request) for good. A share that is there answers in a fraction of a second, so one that
hasn't in 10 seconds is taken as gone.

`in_time` runs what may block on a daemon thread and waits for it a limited time (and for a Stop): what doesn't answer
is let go of, and what it returns later is dropped."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from typing import Any, Callable

from .host import NoAnswer

SHARE_WAIT = 10.0           # a share that hasn't answered in this long is gone
POLL = 0.1

# Filesystems that reach over the network, or through a program (FUSE) that may: a look at them can wait for good.
# fuseblk is a local disk through FUSE (NTFS, exFAT).
NETWORK_FS = frozenset({"nfs", "nfs4", "cifs", "smb3", "smbfs", "9p", "ceph", "glusterfs", "afs", "davfs", "ncpfs",
                        "autofs", "fuse", "lustre", "gfs2", "ocfs2", "beegfs", "orangefs", "virtiofs", "sshfs"})


def network_fs(fstype: str) -> bool:
    """Whether a filesystem type (as /proc/mounts names it) reaches over the network or through a FUSE program."""
    kind = (fstype or "").lower()
    return kind != "fuseblk" and (kind in NETWORK_FS or kind.split(".", 1)[0] in NETWORK_FS)


def _unescape(field: str) -> str:
    from .host import unescape_mount
    return unescape_mount(field)


def mounts(mountinfo: str | None = None) -> list[tuple[str, str]]:
    """(mount point, filesystem type) of each mount in a mountinfo (this process's own when none is given)."""
    if mountinfo is None:
        try:
            with open("/proc/self/mountinfo", encoding="utf-8", errors="replace") as f:
                mountinfo = f.read()
        except OSError:
            return []
    out = []
    for line in mountinfo.splitlines():
        fields = line.split(" ")
        try:
            dash = fields.index("-")
        except ValueError:
            continue
        if len(fields) > dash + 1 and dash > 4:
            out.append((_unescape(fields[4]), fields[dash + 1]))
    return out


def mount_of(path: str | os.PathLike, mountinfo: str | None = None) -> tuple[str, str]:
    """(mount point, filesystem type) of the mount `path` is on, from the table alone (nothing on the disk is read)."""
    p = os.path.normpath(os.path.abspath(str(path)))
    best, kind = "", ""
    for point, fstype in mounts(mountinfo):
        if (p == point or p.startswith(point.rstrip("/") + "/")) and len(point) >= len(best):
            best, kind = point, fstype
    return best, kind


def mount_point(path: str | os.PathLike) -> bool:
    """Whether something is mounted on `path` itself, by the table alone: that has each place by where it really is, and home, or a folder above it, can be a link. (What is
    mounted there isn't asked; the folders above are, for SHARE_WAIT at most.)"""
    above, name = os.path.split(os.path.abspath(str(path)))
    try:
        above = in_time(os.path.realpath, above, timeout=SHARE_WAIT, name="mount-point")
    except (NoAnswer, OSError):
        pass
    return os.path.join(above, name) in (at for at, _ in mounts())


def is_remote(path: str | os.PathLike, mountinfo: str | None = None) -> bool:
    """Whether `path` is on a network share (or a FUSE filesystem), by the mount table: never waits on the share."""
    return network_fs(mount_of(path, mountinfo)[1])


_ASK = """\
import json, os, sys
out = []
for p in sys.argv[1:]:
    try:
        os.lstat(p)
        out.append(True)
    except OSError:
        out.append(False)
    # an lstat can be answered from the kernel's cache, without the server: NFS keeps a folder's attributes up to a
    # minute (a mount's top for as long as it is mounted), SMB a second. statvfs is always asked of the server (NFS
    # FSSTAT, SMB QUERY_INFO, FUSE STATFS): of the path, or of the nearest folder above it that is there
    q = p
    while True:
        try:
            os.statvfs(q)
            break
        except OSError:
            up = os.path.dirname(q)
            if not up or up == q:
                break
            q = up
print(json.dumps(out))
"""


def answers(path: str | os.PathLike, timeout: float = SHARE_WAIT) -> bool:
    """Whether the filesystem `path` is on answers: a Python of its own looks at it (lstat, whether it is there or
    not, then statvfs, which the kernel never answers from its cache), and is ended if it hasn't in `timeout` seconds.
    False then: the share is taken as gone. An lstat alone was answered from the NFS client's cache for a share pulled
    a moment before (seen on the lab's CachyOS VM): the trash check then waited in the kernel until it came back."""
    from .host import end_process
    try:
        p = subprocess.Popen([sys.executable, "-I", "-S", "-c", _ASK, str(path)], stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env={})
    except OSError:
        return True                             # can't ask: as before, the caller looks itself
    try:
        out, _ = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        end_process(p)
        return False
    except BaseException:
        end_process(p)
        raise
    try:
        return isinstance(json.loads(out), list)
    except ValueError:
        return True


def reachable(path: str | os.PathLike, timeout: float = SHARE_WAIT, mountinfo: str | None = None) -> bool:
    """Whether `path` can be looked at without waiting for good: on a local filesystem always; on a network share
    when it answers within `timeout` (`answers`)."""
    return not is_remote(path, mountinfo) or answers(path, timeout)


def in_time(fn: Callable[..., Any], *args: Any, timeout: float, stop: Callable[[], bool] | None = None,
            name: str = "bounded", late: Callable[[Any], None] | None = None, **kwargs: Any) -> Any:
    """`fn(*args, **kwargs)` on a daemon thread, waited for `timeout` seconds at most: its value, or its exception
    raised here; NoAnswer once the time is up, host.Stopped as soon as `stop()` says so. Either way the thread is let
    go of (a thread can't be ended): what it returns later is dropped (handed to `late`, which closes it, if given),
    and it doesn't keep the app from quitting."""
    from .host import Stopped
    done = threading.Event()
    lock = threading.Lock()
    box: dict[str, Any] = {}

    def work() -> None:
        try:
            value, ok = fn(*args, **kwargs), True
        except BaseException as e:  # noqa: BLE001 - handed to the caller
            value, ok = e, False
        with lock:
            box["value" if ok else "error"] = value
            dropped = box.get("given_up", False)
        done.set()
        if dropped and ok and late is not None:
            try:
                late(value)
            except Exception:  # noqa: BLE001 - nobody waits for it any more
                pass

    def give_up(e: BaseException) -> BaseException:
        with lock:
            box["given_up"] = True
            value = box.get("value")
        if value is not None and late is not None:       # it came as it was given up on
            try:
                late(value)
            except Exception:  # noqa: BLE001
                pass
        return e
    threading.Thread(target=work, name=f"daprivacyscanner-{name}", daemon=True).start()
    deadline = time.monotonic() + timeout
    while not done.wait(POLL if stop is not None else max(0.0, deadline - time.monotonic())):
        if stop is not None and stop():
            raise give_up(Stopped())
        if time.monotonic() >= deadline:
            raise give_up(NoAnswer(f"no answer within {timeout:g} s"))
    if "error" in box:
        raise box["error"]
    return box.get("value")


def gone_note(where: str) -> str:
    """What a result says of a share that didn't answer."""
    return (f"{where} didn't answer within {SHARE_WAIT:g} seconds, so it was left out: a network share or a "
            "drive that has gone away (or a folder another program provides that no longer answers). Check again once "
            "it is back.")
