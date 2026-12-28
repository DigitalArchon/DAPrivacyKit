"""Which whole drives the running system is on, as the kernel says (/proc/self/mountinfo, /proc/swaps, /sys).

lsblk's list is made from /sys and udev's database and can leave a drive, a partition or a filesystem's type out while
it exits with success. Retire a drive gives commands that erase one, so it asks here too: a drive lsblk said nothing of
was taken for one with nothing on it, and the one this system runs from was then offered like any other. Nothing here
guesses: what can't be told is None, and the caller gives no commands."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

from . import blockdev
from .host import Host, Unreadable, unescape_mount
from .remote import network_fs

# filesystems with no drive under them: what is in them is in memory
IN_MEMORY = frozenset({"tmpfs", "ramfs", "rootfs", "devtmpfs"})
# where live systems keep the stick or disc they started from: Ubuntu and Mint, Debian, Fedora, Arch, Manjaro, NixOS
LIVE_MEDIA = ("/cdrom", "/run/live/medium", "/lib/live/mount/medium", "/run/initramfs/live", "/run/archiso/bootmnt",
              "/run/miso/bootmnt", "/iso")
DEEPEST = 12                                    # layers followed (a loop on a file on a loop…) before giving up


@dataclass(frozen=True)
class Mount:
    point: str
    device: str                                 # major:minor
    fstype: str
    source: str
    options: str                                # the filesystem's own (an overlay's folders)


def mount_table(host: Host) -> list[Mount]:
    """What is mounted, in the order it was (the last at a mount point is the one seen); [] when it can't be read."""
    try:
        text = host.read_sys("/proc/self/mountinfo") or ""
    except (Unreadable, OSError):
        return []
    out = []
    for line in text.splitlines():
        f = line.split(" ")
        if "-" not in f[6:]:
            continue
        rest = f[f.index("-", 6) + 1:]
        if len(rest) >= 2:
            out.append(Mount(unescape_mount(f[4]), f[2], rest[0], unescape_mount(rest[1]),
                             rest[2] if len(rest) > 2 else ""))
    return out


class Backing:
    """The drives (by their names in /sys/block) under a mount, a path, a swap area or a device."""

    def __init__(self, host: Host, devices: list[blockdev.Device]):
        self.host, self.devices = host, devices
        self.mounts = mount_table(host)
        self.btrfs = blockdev.btrfs_members(host)

    # each answer: the drives' names; empty when there is no drive under it (memory, the network); None when it
    # can't be told

    def device(self, kernel: str, depth: int = 0) -> set[str] | None:
        """Of a block device by its kernel name (sda1, dm-0, md127, loop3)."""
        if depth > DEEPEST:
            return None
        real = blockdev.sys_block(self.host, kernel)
        if real is None:
            return None
        if (real / "partition").exists():
            return {real.parent.name}
        if kernel.startswith("zram"):
            back = self._text(f"/sys/block/{kernel}/backing_dev")
            return self.node(back, depth + 1) if back.startswith("/") else set()
        if kernel.startswith("loop"):
            path = self._text(f"/sys/block/{kernel}/loop/backing_file").removesuffix(" (deleted)")
            return self.path(path, depth + 1) if path.startswith("/") else None
        try:
            under = sorted(p.name for p in (real / "slaves").iterdir())
        except FileNotFoundError:
            under = []
        except OSError:
            return None
        if not under:
            return None if kernel.startswith(("dm-", "md", "bcache")) else {kernel}
        return self._all(self.device(k, depth + 1) for k in under)

    def node(self, path: str, depth: int = 0) -> set[str] | None:
        """Of a device by its node: /dev/sda2, /dev/dm-1, /dev/mapper/NAME, a link to one in /dev/disk."""
        kernel = self.kernel_name(path)
        return self.device(kernel, depth) if kernel else None

    def kernel_name(self, path: str) -> str | None:
        name = path.removeprefix("/dev/")
        if name.startswith("mapper/"):
            wanted = name.removeprefix("mapper/")
            for k in blockdev.dm_names(self.host).items():
                if k[1] == wanted:
                    return k[0]
            return None
        if "/" in name:
            try:
                name = os.path.basename(os.readlink(self.host.sys_path(path)))
            except OSError:
                return None
        return name if blockdev.sys_block(self.host, name) is not None else None

    def path(self, path: str, depth: int = 0) -> set[str] | None:
        """Of a file or folder: of the mount it is on."""
        best: Mount | None = None
        for m in self.mounts:
            if (path == m.point or path.startswith(m.point.rstrip("/") + "/")) \
                    and (best is None or len(m.point) >= len(best.point)):
                best = m
        return self.mount(best, depth + 1) if best is not None else None

    def mount(self, m: Mount, depth: int = 0) -> set[str] | None:
        if depth > DEEPEST:
            return None
        if m.fstype in IN_MEMORY or network_fs(m.fstype):
            return set()
        if m.fstype == "btrfs":
            return self._btrfs(m, depth)
        if m.fstype == "zfs":
            return self._zfs(m, depth)
        if m.fstype == "bcachefs":
            return self._all(self.node(p, depth + 1) for p in m.source.split(":"))
        if m.fstype == "overlay":
            return self._overlay(m, depth)
        if m.device.startswith("0:"):
            return None                         # no device of its own, and not a kind known here
        try:
            kernel = self.host.sys_path(f"/sys/dev/block/{m.device}").resolve(strict=True).name
        except (OSError, RuntimeError):
            return self.node(m.source, depth + 1)
        return self.device(kernel, depth + 1)

    def _btrfs(self, m: Mount, depth: int) -> set[str] | None:
        """Of every device the filesystem is spread over: a mount names one of them."""
        kernel = self.kernel_name(m.source)
        fs = next((b for b in self.btrfs if kernel in b.kernel), None)
        if fs is None or fs.unread:
            return None
        return self._all(self.device(k, depth + 1) for k in fs.kernel)

    def _zfs(self, m: Mount, depth: int) -> set[str] | None:
        """Of the pool's devices, as zpool lists them; where it can't say, of every device that may be part of a pool:
        lsblk calls it one, or can't say what it holds. VERIFY: on a real ZFS install, zpool status as a user."""
        r = self.host.run("zpool", "status", "-LP", m.source.split("/")[0])
        nodes = re.findall(r"^\s+(/dev/\S+)\s", r.stdout, re.M) if r.ok else []
        if nodes:
            return self._all(self.node(n, depth + 1) for n in nodes)
        return {blockdev.disk_of(d).name for d in self.devices if d.fstype == "zfs_member"
                or d.fstype is None and not d.children and d.type in ("disk", "part")} or None

    def _overlay(self, m: Mount, depth: int) -> set[str] | None:
        """Of the folders an overlay is made of, where they can still be found (a live system's were named before its
        root was moved), and of every image a loop device reads: a live system's own is one of them."""
        found: set[str] = set()
        known = False
        folders = [p for o in m.options.split(",") if o.split("=")[0].rstrip("+") in ("lowerdir", "upperdir", "workdir", "datadir")
                   for p in o.partition("=")[2].split(":") if p.startswith("/")]
        images = [blockdev.loop_file(self.host, p.name) for p in blockdev.sys_blocks(self.host) if p.name.startswith("loop")]
        for p in dict.fromkeys([*folders, *(i for i in images if i)]):
            on = max((x for x in self.mounts if p == x.point or p.startswith(x.point.rstrip("/") + "/")),
                     key=lambda x: len(x.point), default=None)
            if on is None or on.point == m.point:
                continue
            got = self.mount(on, depth + 1)
            if got is not None:
                found, known = found | got, True
        return found if known else None

    @staticmethod
    def _all(parts) -> set[str] | None:
        out: set[str] = set()
        for p in parts:
            if p is None:
                return None
            out |= p
        return out

    def _text(self, path: str) -> str:
        return blockdev.sys_text(self.host, path)

    # ------------------------------------------------------------------ the running system

    def system(self, points: tuple[str, ...], home: str) -> tuple[dict[str, set[str]], list[str]]:
        """({drive: what of the running system is on it}, what couldn't be told of): the mounts at `points` and those
        the home folder is on, a live system's stick, and the swap in use. Empty, and nothing couldn't be told, where
        there is no mount table to read."""
        on: dict[str, set[str]] = {}
        doubts: list[str] = []
        last = {m.point: m for m in self.mounts if m.point in points or m.point in LIVE_MEDIA or m.point == home
                or home.startswith(m.point.rstrip("/") + "/")}
        media = False
        for point, m in last.items():
            got = self.mount(m)
            if got is None:
                doubts.append(point)
            media |= bool(got) and point in LIVE_MEDIA
            for d in got or ():
                on.setdefault(d, set()).add(point)
        if media and "/" in doubts:                     # a live system: the stick it started from is known
            doubts.remove("/")
        for name, kind in blockdev.swap_areas(self.host):
            got = self.path(name) if kind == "file" else self.node(name)
            if got is None and self.mounts:
                doubts.append(f"swap on {name}")
            for d in got or ():
                on.setdefault(d, set()).add(f"swap on {name}")
        return on, doubts


def left_out(host: Host, name: str, tree: list[blockdev.Device]) -> list[str]:
    """What /sys shows of the drive `name` that lsblk's `tree` of it doesn't: its partitions, and what is open on it or
    on them (encrypted volumes, LVM, RAID), by name. The drive itself when lsblk listed nothing of it."""
    if not tree:
        return [name]
    listed, dm = {d.name for d in tree}, blockdev.dm_names(host)
    real = blockdev.sys_block(host, name)
    if real is None:
        return []
    missing, seen = [], set()
    try:
        todo = [name, *sorted(p.name for p in real.iterdir() if (p / "partition").exists())]
    except OSError:
        return [name]
    while todo:
        kernel = todo.pop(0)
        if kernel in seen:
            continue
        seen.add(kernel)
        shown = dm.get(kernel, "") or kernel if kernel.startswith("dm-") else kernel
        if re.sub("!", "/", shown) not in listed and shown not in listed:
            missing.append(shown)
        where = blockdev.sys_block(host, kernel)
        try:
            todo += sorted(p.name for p in (where / "holders").iterdir()) if where is not None else []
        except FileNotFoundError:
            continue
        except OSError:
            missing.append(shown)
    return missing
