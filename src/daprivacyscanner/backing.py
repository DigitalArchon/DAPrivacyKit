"""Which whole drives the running system is on, and what in use is on each drive, as the kernel says
(/proc/self/mountinfo, /proc/swaps, /sys).

lsblk's list is made from /sys and udev's database and can leave a drive, a partition or a filesystem's type out while
it exits with success. Retire a drive gives commands that erase one, so it asks here too: a drive lsblk said nothing of
was taken for one with nothing on it, and the one this system runs from was then offered like any other. Nothing here
guesses: what can't be told is None, and the caller gives no commands."""

from __future__ import annotations

import errno
import os
import re
import shlex
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Iterable, Iterator

from . import blockdev
from .blockdev import Mount, mount_table
from .host import Host, Unreadable, unescape_mount
from .remote import network_fs

# filesystems with no drive under them: what is in them is in memory
IN_MEMORY = frozenset({"tmpfs", "ramfs", "rootfs", "devtmpfs"})
# and those the kernel makes up as they are read
KERNELS = frozenset({"proc", "sysfs", "cgroup", "cgroup2", "devpts", "mqueue", "hugetlbfs", "debugfs", "tracefs", "securityfs", "configfs",
                     "pstore", "bpf", "efivarfs", "binfmt_misc", "fusectl", "nsfs", "selinuxfs"})
# folders a virtual machine's host shares with it: on none of this computer's drives
FROM_THE_HOST = frozenset({"vboxsf", "vmhgfs", "prl_fs", "prl_tg", "9p", "virtiofs", "fuse.vmhgfs-fuse"})
# FUSE programs that show what is on another computer, or on no drive. Any other one may keep its files on this computer's
# drives, and many don't say where (mergerfs, encfs): Backing.vague
FUSE_ELSEWHERE = frozenset({"sshfs", "rclone", "s3fs", "gcsfuse", "goofys", "mount-s3", "davfs", "davfs2", "curlftpfs", "glusterfs",
                            "ceph", "ceph-fuse", "smbnetfs", "juicefs", "google-drive-ocamlfuse", "onedriver", "gvfsd-fuse",
                            "portal", "lxcfs"})
POOLS = frozenset({"mergerfs", "mhddfs", "unionfs", "unionfs-fuse"})    # folders shown as one, their type without "fuse." in fstab
UNIONS = frozenset({"overlay", "overlayfs", "aufs", "unionfs"})         # and the kernel's own of the kind
# where live systems keep the stick or disc they started from: Ubuntu and Mint, Debian, Fedora, Arch, Manjaro, NixOS
LIVE_MEDIA = ("/cdrom", "/run/live/medium", "/lib/live/mount/medium", "/run/initramfs/live", "/run/archiso/bootmnt",
              "/run/miso/bootmnt", "/iso")
ANYBODYS = ("/cdrom", "/iso")                    # of these, where a stick of the user's can be mounted just as well (Backing._live)
# the running system's own mount points: these, and everything below those of the second list
SYSTEM_MOUNTS = frozenset({"/", "/home", "/var", "/opt", "/root", "/tmp"})
SYSTEM_TREES = ("/boot", "/efi", "/usr", "/etc", "/nix", "/gnu", "/sysroot", "/bin", "/sbin", "/lib", "/lib64")
# filesystems that can be spread over several drives and are named by one of them: which, only the kernel says, and only
# while they are mounted (lsblk and udev can miss one)
SPREAD = frozenset({"btrfs", "bcachefs", "f2fs", "zfs_member"})
LINKED = (*sorted(SYSTEM_MOUNTS - {"/"}), *SYSTEM_TREES)       # each can be a link to where it is, as can any folder of /var and /usr
PERHAPS = ", perhaps: "                         # of what of the system may be on a drive (Backing.system), and why it isn't known
DEEPEST = 12                                    # layers followed (a loop on a file on a loop…) before giving up
DRIVES_OWN = re.compile(r"(?:sd|vd|xvd)[a-z]+\d*|nvme\d+n\d+(?:p\d+)?|mmcblk\d+(?:p\d+)?")     # what the kernel calls a drive or a partition
MOST_LINKS = 40                                 # as the kernel follows in one path
IMAGE_CRYPTTAB = "/etc/crypttab.initramfs"       # mkinitcpio's: /etc/crypttab in the image the computer starts with
A_DEVICE = "(?:UUID|LABEL|PARTUUID|PARTLABEL|ID)=|/dev/"
# what a live system's start-up command says of a device its changes are kept on: dracut's (Fedora), Arch's
KEPT_ON = re.compile(r"rd\.(?:live\.)?overlay(?:\.crypt)?=(?!none$|tmpfs\b)(.+)|cow_device=(.+)|cow_(label=.+)", re.I)
# where the kernel lists the filesystems of a kind that are mounted, by their device, wherever that is seen (Backing._unseen)
IN_USE = ("/sys/fs/ext4", "/sys/fs/xfs", "/sys/fs/f2fs", "/sys/fs/nilfs2", "/proc/fs/ntfs3")
# where a start-up system has the root it is to hand over: what it mounted is still called so in an overlay's options after that
# (NixOS's: lowerdir=/mnt-root/nix/.ro-store; dracut's and systemd's, mkinitcpio's, initramfs-tools')
BEFORE_ROOT = ("/mnt-root", "/sysroot", "/sysroot.tmp", "/new_root", "/root")
# filesystems that are on the device they are named by, and on it whole: not one that shows folders of others as one (Later.apart)
OF_A_DEVICE = frozenset({"ext2", "ext3", "ext4", "xfs", "btrfs", "bcachefs", "zfs", "f2fs", "jfs", "nilfs2", "reiserfs", "vfat", "msdos", "exfat",
                         "ntfs", "ntfs3", "ntfs-3g", "fuseblk", "hfs", "hfsplus", "ufs", "udf", "iso9660", "squashfs", "erofs", "minix", "auto", "none", ""})
# what lsblk calls a part of something that has to be started or opened first, beside encrypted volumes and members of a RAID or a group
CLOSED = ("crypto_LUKS", "BitLocker", "bcache", "stratis", "drbd", "DM_integrity", "vdo", "cs_fvault2")
# what is said of one of those that no list of mounts here has (Backing.system)
UNSEEN = "a filesystem on it is in use where the app can't see it, by what started this computer or in a container"
INSIDE = "it can be in something on this drive that isn't open"     # and of what isn't mounted, and nothing has by its name (Perhaps)
# partitions that have no filesystem by what they are: the MBR's extended ones, Microsoft's reserved one, GRUB's own (BIOS boot)
NO_FILESYSTEM = frozenset({"0x5", "0xf", "0x85", "e3c9e316-0b5c-4db8-817d-f92df00215ae", "21686148-6449-6e6f-744e-656564454649"})
OSTREES = "/run/ostree/.private/"               # made by ostree's start-up program alone, in memory (otcore.h: OTCORE_RUN_OSTREE_PRIVATE)
OSTREES_USR = ("usr", ".usr-ovl-upper", ".usr-ovl-work")       # and what its writable /usr is made of, in the folder of what is running (ostree admin unlock --hotfix)
NOTHING_KEPT = ("/dev/urandom", "/dev/random", "/dev/hwrng")   # keys that are other ones at each start: nothing is in such a volume
LVM_OWN = 16384                                 # sectors of a member LVM keeps for itself, and a part of an extent left over (8 MiB)
UNNAMED = "what this computer starts from"      # a volume the kernel's command line doesn't name
# where systemd looks for its units, the first folder before the others (systemd-analyze unit-paths)
UNITS = ("/etc/systemd/system.control", "/run/systemd/system.control", "/run/systemd/transient", "/run/systemd/generator.early",
         "/etc/systemd/system", "/etc/systemd/system.attached", "/run/systemd/system", "/run/systemd/system.attached",
         "/run/systemd/generator", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system",
         "/run/systemd/generator.late")


def system_point(point: str, homes: tuple[str, ...] = ()) -> bool:
    """Whether a mount point is one the running system (or the user's own home folder) is on."""
    if point in SYSTEM_MOUNTS or re.fullmatch(r"/var/[^/]+", point):
        return True
    if any(point == t or point.startswith(t + "/") for t in SYSTEM_TREES):
        return True
    return any(h == point or h.startswith(point.rstrip("/") + "/") for h in homes)


class Perhaps(set[str]):
    """Drives that something can be on, where nothing says that it is: it isn't there by its name, and each has something on it that isn't open."""


@dataclass
class Later:
    """A place where something is to be mounted, and isn't now; or (`by`) one that is there and doesn't say where its files are."""
    how: str                                        # the command that mounts it
    drives: list[set[str] | None] = field(default_factory=list)     # of each thing named for it; None where that can't be told
    by: str = ""                                    # the FUSE program that shows it: its files may be on any of `drives`
    apart: bool = False                             # two files in one folder of it may be on two drives (several folders shown as one)

    def add(self, *drives: set[str] | None) -> None:
        """Each once: what fstab and the unit made of it both name doubled with every folder in a folder, to gigabytes."""
        self.drives += [d for i, d in enumerate(drives) if d not in self.drives and d not in drives[:i]]

    def is_on(self, drive: str) -> bool:
        """Whether all that is named for it is on this drive."""
        return not self.by and bool(self.drives) and all(d is not None and not isinstance(d, Perhaps) and drive in d for d in self.drives)

    def may_be_on(self, drive: str, unknown: bool = True) -> bool:
        """Whether any of it is, or (`unknown`) may be."""
        return any(drive in d if d is not None else unknown for d in self.drives)


@dataclass
class Place:
    """Where a key or a header is that crypttab names."""
    device: str | None = None                       # by the kernel's name, where it is a whole device
    on: set[str] = field(default_factory=set)       # the drives it is on, by what is mounted now
    waiting: dict[str, Later] = field(default_factory=dict)     # what would have the file in it once it is mounted, or may have
    lost: bool = False                              # nothing says where it is: no such file now, no such device
    shut: bool = False                              # its path goes through a folder this user may not look into: it can be on any drive


class Backing:
    """The drives (by their names in /sys/block) under a mount, a path, a swap area or a device."""

    def __init__(self, host: Host, devices: list[blockdev.Device]):
        self.host, self.devices = host, devices
        self.mounts = mount_table(host)
        self.seen = blockdev.seen_mounts(self.mounts)
        self.spread = blockdev.spread_members(host)
        self._pools: dict[str, list[str]] = {}
        self._asking = False                    # while a vague mount is looked for (mount)
        self._guessing = False                  # a folder's path taken as it is where it can't be looked at (path)
        self._some = False                      # what can't be told is left out of an answer (_known)
        self._later: list[Mount] | None = None  # what isn't mounted now (not_mounted)
        self._names: dict[str, set[str] | None] | None = None   # what is in each of UNITS that is of a mount (_unit_names)
        self._made: list[Mount] | None = None   # what the units name (_units)
        self._by_root: dict[str, list] | None = None            # where the files crypttab names are, by the helper (_asked)
        self._found: dict[tuple[str, str, frozenset[str]], tuple[set[str] | None, dict[str, Later]]] = {}    # (_lies)
        self._walked: dict[str, tuple[str, bool, bool]] = {}
        self._closed_there: dict[str, set[str] | None] | None = None     # (_closed_drives)
        self._mounted: set[str] | None = None   # (_anywhere)
        self._shut: list[str] = []              # the folders of overlays that were reached through one this user may not look into (_overlay)
        self._whose = ""                        # the volume of whose key or header it is asked where that is (opening)

    # each answer: the drives' names; empty when there is no drive under it (memory, the network); None when it
    # can't be told

    def device(self, kernel: str, depth: int = 0) -> set[str] | None:
        """Of a block device by its kernel name (sda1, dm-0, md127, loop3)."""
        if depth > DEEPEST:
            return None
        real = blockdev.sys_block(self.host, kernel)
        if real is None:
            return None
        part = blockdev.there(real / "partition")
        if part is not False:                   # of a drive, or of a RAID or a loop device, which has drives under it
            return self.device(real.parent.name, depth + 1) if part else None
        if kernel.startswith("zram"):
            back = self._text(f"/sys/block/{kernel}/backing_dev")
            return self.node(back, depth + 1) if back.startswith("/") else set()
        if kernel.startswith("loop"):
            path = self._text(f"/sys/block/{kernel}/loop/backing_file").removesuffix(" (deleted)")
            if path.startswith("/dev/"):
                return self.node(path, depth + 1)
            return self.path(path, depth + 1, real=True) if path.startswith("/") else None
        if kernel.startswith("zd"):
            return self._of_pool(self._zvol(kernel), depth)
        if kernel.startswith(("nbd", "rbd", "ram")):
            return set()                        # over the network, or memory
        try:
            under = sorted(p.name for p in (real / "slaves").iterdir())
        except FileNotFoundError:
            under = []
        except OSError:
            return None
        if not under:                           # a drive, or a layer that doesn't name what it is on
            return None if "/virtual/block/" in str(real) or kernel.startswith(("dm-", "md", "bcache", "zd")) else {kernel}
        return self._all(self.device(k, depth + 1) for k in under)

    def node(self, path: str, depth: int = 0) -> set[str] | None:
        """Of a device by its node: /dev/sda2, /dev/dm-1, /dev/mapper/NAME, a link to one in /dev/disk."""
        kernel = blockdev.kernel_name(self.host, path)
        return self.device(kernel, depth) if kernel else None

    def on(self, path: str, without: Mount | None = None) -> Mount | None:
        """The mount a path is on, by the table (`without` one, which is on top of what is asked for)."""
        best: Mount | None = None
        for point in self._above(path):
            stack = [m for m in self.mounts if m.point == point and m is not without]
            if without is not None and point == without.point:
                stack = [m for m in stack if m.id == without.parent]
            if stack:
                best = self.seen[point] if self.seen[point] in stack else stack[-1]
                break
        return best

    @staticmethod
    def _above(path: str) -> list[str]:
        """A path and every folder above it, the nearest first."""
        p = os.path.normpath(path)
        return [p, *(str(x) for x in Path(p).parents)]

    def path(self, path: str, depth: int = 0, without: Mount | None = None, real: bool = False) -> set[str] | None:
        """Of a file or folder: of the mount it is on. `real`: a path of the kernel's own, which has no links in it."""
        where, sure = (path, True) if real else self._follow(path)
        m = self.on(where, without) if sure or self._guessing else None
        return self.mount(m, depth + 1) if m is not None else None

    def real(self, path: str) -> str:
        """A path with its links followed (/home, a link to /data/home), as far as they can be read."""
        return self._follow(path)[0]

    def _follow(self, path: str) -> tuple[str, bool]:
        return self._walk(path)[:2]

    def _walk(self, path: str) -> tuple[str, bool, bool]:
        """(a path with its links followed, whether each part of it could be looked at, whether they lead round in a circle): in a folder this user may not look into, a
        link can lead anywhere. A header reached through /root was taken for one on the system's drive, and the drive it is on
        offered for erasing (review of 2026-12-29). Not looked for on a network share, which may not answer."""
        if path not in self._walked:
            self._walked[path] = self._walk_once(path)
        return self._walked[path]

    def _walk_once(self, path: str) -> tuple[str, bool, bool]:
        done, todo, links = "/", [p for p in path.split("/") if p], 0
        while todo:
            part = todo.pop(0)
            if part in (".", ".."):
                done = os.path.dirname(done) if part == ".." else done
                continue
            here = os.path.join(done, part)
            m = self.on(done)
            if m is not None and network_fs(m.fstype):
                return os.path.join(here, *todo), True, False
            try:
                to = os.readlink(self.host.sys_path(here))
            except OSError as e:
                if e.errno not in (errno.EINVAL, errno.ENOENT, errno.ENOTDIR):      # (not a link; nothing there)
                    found = self._asked().get(path)
                    return (found[0], True, False) if found else (os.path.join(here, *todo), False, False)
                done = here
                continue
            links += 1
            if links > MOST_LINKS:
                return path, False, True
            done = "/" if to.startswith("/") else done
            todo = [p for p in to.split("/") if p] + todo
        return done, True, False

    def _asked(self) -> dict[str, list]:
        """{a file crypttab names: [where it is, whether it is there]} by the administrator helper, where that is running: it may
        look into every folder. {} where it isn't, or doesn't answer."""
        if self._by_root is None:
            self._by_root = {}
            helper = self.host.privileged
            if helper is not None:
                from .privileged import HelperError
                try:
                    self._by_root = helper.call("key_places", {}, timeout=10)["places"]
                except HelperError:
                    pass
        return self._by_root

    def mount(self, m: Mount, depth: int = 0) -> set[str] | None:
        if depth > DEEPEST:
            return None
        if m.fstype in IN_MEMORY or m.fstype in FROM_THE_HOST or m.fstype in KERNELS:
            return set()
        if m.fstype == "btrfs":
            return self._btrfs(m, depth)
        if m.fstype == "zfs":
            return self._zfs(m, depth)
        if m.fstype == "bcachefs":              # the mount names every device of it
            return self._all(self.node(p, depth + 1) for p in m.source.split(":"))
        if m.fstype == "overlay":
            return self._overlay(m, depth)
        no_device = (not m.device or m.device.startswith("0:")) and not self.vague(m)
        if no_device and m.source.startswith("/") and not m.source.startswith("/dev/") \
                and (not network_fs(m.fstype) or m.fstype.startswith("fuse")):
            # another view of a folder, which is on a mount of its own: eCryptfs, gocryptfs, bindfs
            return self.path(m.source, depth + 1, without=m)
        if self.vague(m):                       # its files are in folders of what is mounted: on any of these drives
            if self._asking:                    # (a loop device's file in it: the drives are being gathered already)
                return set()
            self._asking = True
            try:
                return self._all(self.mount(x, depth + 1) for x in self.mounts if x.fstype in ("btrfs", "bcachefs", "zfs")
                                 or x.device and not x.device.startswith("0:"))
            finally:
                self._asking = False
        if network_fs(m.fstype):
            return set()
        kernel = blockdev.device_of(self.host, m)
        return self._all([self.device(kernel, depth + 1) if kernel else None, *self._further(m, depth)])

    @staticmethod
    def program(m: Mount) -> str:
        """The FUSE program a mount is by: fuse.sshfs, sshfs#me@nas: (an fstab of old), mergerfs. "" for any other mount."""
        kind, _, name = m.fstype.partition(".")
        return m.fstype if m.fstype in POOLS else "" if kind != "fuse" else name or m.source.partition("#")[0] or kind

    @staticmethod
    def _named_in_fstab(point: str, fstype: str, source: str, options: str) -> Mount:
        """A line of fstab, or a unit, as the mount it makes: a FUSE program's can be the source gocryptfs#/data/cipher of the
        type fuse, or have the type fuse./usr/bin/gocryptfs."""
        kind, _, program = fstype.partition(".")
        if kind in ("fuse", "fuse3"):
            if not program and "#" in source:
                program, _, source = source.partition("#")
            fstype = f"fuse.{os.path.basename(program)}" if program else kind
        return Mount(point, "", fstype, source, options)

    def vague(self, m: Mount) -> bool:
        """Whether it is a FUSE program's that may keep its files on this computer's drives and doesn't say where, or in
        more folders than one: a pool of them (mergerfs), an encrypted view (encfs, cryfs)."""
        program = self.program(m)
        return bool(program) and program not in FUSE_ELSEWHERE and m.fstype not in FROM_THE_HOST \
            and not (m.source.startswith("/") and program not in POOLS)

    def _further(self, m: Mount, depth: int = 0) -> list[set[str] | None]:
        """Of the devices it writes to beside its own (an XFS's log and realtime ones, an ext4's journal)."""
        return [self.device(k, depth + 1) if k else None for k, _ in blockdev.further_devices(self.host, m)]

    def _btrfs(self, m: Mount, depth: int) -> set[str] | None:
        """Of every device the filesystem is spread over: a mount names one of them."""
        kernel = blockdev.kernel_name(self.host, m.source)
        fs = next((b for b in self.spread if kernel in b.kernel), None)
        if fs is None or fs.unread:
            return None
        return self._all(self.device(k, depth + 1) for k in fs.kernel)

    def groups(self) -> list[set[str]]:
        """The devices, by their kernel names, of each mounted filesystem that is on several of them, or may be: all it is
        on. (A ZFS pool's where zpool names them.)"""
        pools = [{k for node in self._pool(p) if (k := blockdev.kernel_name(self.host, node))}
                 for p in dict.fromkeys(m.source.split("/")[0] for m in self.mounts if m.fstype == "zfs")]
        return [g for g in (*(set(fs.kernel) for fs in self.spread), *pools) if g]

    def _pool(self, dataset: str) -> list[str]:
        """The devices of a ZFS pool, as zpool lists them; [] where it can't say. VERIFY: on a real ZFS install, zpool
        status as a user."""
        pool = dataset.split("/")[0]
        if pool not in self._pools:
            r = self.host.run("zpool", "status", "-LP", pool)
            self._pools[pool] = re.findall(r"^\s+(/dev/\S+)\s", r.stdout, re.M) if r.ok else []
        return self._pools[pool]

    def _zfs(self, m: Mount, depth: int) -> set[str] | None:
        return self._of_pool(m.source, depth)

    def _zvol(self, kernel: str) -> str:
        """The dataset that is a ZFS volume's block device (zd0), by udev's name for it, /dev/zvol/tank/swap; "" when it has none."""
        devno = self._text(f"/sys/class/block/{kernel}/dev")
        names = re.findall(r"^S:zvol/(\S+)$", self._text(f"/run/udev/data/b{devno}"), re.M) if devno else []
        return re.sub(r"\\x([0-9a-f]{2})", lambda x: chr(int(x.group(1), 16)), names[0]) if names else ""

    def _of_pool(self, dataset: str, depth: int) -> set[str] | None:
        """Of the pool's devices; where zpool can't say, of every device that may be part of a pool: lsblk calls it
        one, or can't say what it holds."""
        nodes = self._pool(dataset) if dataset else []
        if nodes:
            return self._all(self.node(n, depth + 1) for n in nodes)
        return {blockdev.disk_of(d).name for d in self.devices if d.fstype == "zfs_member"
                or d.fstype is None and not d.children and d.type in ("disk", "part")} or None

    def _known(self, m: Mount) -> set[str]:
        """What is known of the drives a mount is on, where not all can be told (mount): one layer of an overlay that couldn't be
        found hid the drive another was on, and that one was offered for erasing from a live system (review of 2026-12-29)."""
        self._some = True
        try:
            return self.mount(m) or set()
        finally:
            self._some = False

    def _overlay(self, m: Mount, depth: int, layers: tuple[str, ...] = ("lowerdir", "upperdir", "datadir")) -> set[str] | None:
        """Of the folders an overlay is made of. None when any of them can't be found: an overlay at / has folders the
        start-up system named before it moved its root, and what they were on is then not known."""
        found: set[str] = set()
        named = False
        for option in m.options.split(","):
            key, _, folders = option.partition("=")
            if key.rstrip("+") not in layers:
                continue
            for p in self._layers(key, folders):
                if m.source in ("sysext", "confext") and p.startswith(f"/run/systemd/{m.source}/"):
                    continue                    # a system extension (systemd-sysext): seen by the command that merged it
                    # only; the drive it is a file or a folder on is mounted where all see it, and is in use by that
                named = True
                nowhere = not p.startswith("/")
                if nowhere:                     # from the folder mount was run in, which nothing says (cd /mnt/big: its home was taken for the
                    nowhere = m.point != "/usr" or p not in OSTREES_USR     # system's /home): known of ostree's alone
                    p = f"/{p}"
                    if p != "/usr" and "/sysroot" in self.seen and not self._away(self.seen["/"]) and self._gone(p):
                        p = "/sysroot"          # (with composefs, / is a view of what is in there, without these)
                # (Fedora's /run/overlayfs is a link to the drive its changes are kept on.) Where a folder of root's alone is on the way (Fedora's,
                # Arch's in memory, ostree's), it is that far on what the way there leads to: taken for what the link itself is on,
                # Fedora's was in memory (review of 2026-12-29), and taken for unknown, every drive was refused for good on an Arch live system
                # (what a link there can lead to is said beside it: system, _look)
                where, sure = self._follow(p)
                if not sure and not nowhere and not p.startswith(OSTREES):
                    self._shut.append(p)
                under = self.on(where, without=m) if not nowhere else None
                # (in memory and empty: only the place its lower folder was mounted at)
                missing = under is None or under.point == m.point == "/" or \
                    under.fstype in IN_MEMORY and key != "upperdir" and self._empty(p)
                got = None if under is None or missing else self.mount(under, depth + 1)
                if got is None and self._some:
                    continue
                if got is None:
                    return None
                found |= got
        return found if named else None

    def _layers(self, key: str, folders: str) -> list[str]:
        """The folders an option of an overlay's names, as they are: a space, a comma, a backslash and a colon in one are escaped, and only
        lowerdir names several (/mnt/My Disk was found nowhere, and its drive offered). One of the start-up system's own names is
        what it is called now."""
        folders = unescape_mount(folders)
        parts = re.split(r"(?<!\\):", folders) if key in ("lowerdir", "datadir") else [folders]
        out = []
        for p in filter(None, parts):
            p = p if key.endswith("+") else re.sub(r"\\(.)", r"\1", p)
            before = next((r for r in BEFORE_ROOT if p.startswith(r + "/")), "")
            now = p.removeprefix(before)
            if before and not self._away(self.on(p)) and not self._away(self.on(now)) and self._gone(p) and not self._gone(now):
                p = now
            out.append(p)
        return out

    def _anywhere(self) -> set[str]:
        """Every drive with something mounted: what doesn't say where it is, is on one of them. (Worked out once: with forty containers it took
        17 seconds.)"""
        if self._mounted is None:
            shut, some, self._shut, self._some = self._shut, self._some, [], False
            try:
                self._mounted = self._all(self.mount(m) or set() for m in self.mounts if m.fstype != "autofs" and not self.vague(m)) or set()
            finally:
                self._shut, self._some = shut, some
        return self._mounted

    def _empty(self, folder: str) -> bool:
        try:
            return not os.listdir(self.host.sys_path(folder))
        except PermissionError:
            return False
        except OSError:
            return True

    def _all(self, parts: Iterable[set[str] | None]) -> set[str] | None:
        out: set[str] = set()
        for p in parts:
            if p is None and not self._some:
                return None
            out = Perhaps(out) if isinstance(p, Perhaps) else out
            out |= p or set()
        return out

    def _text(self, path: str) -> str:
        return blockdev.sys_text(self.host, path)

    # ------------------------------------------------------------------ the running system

    def system(self, home: str) -> tuple[dict[str, set[str]], list[str]]:
        """({drive: what of the running system is on it}, what couldn't be told of): its mount points, those the home
        folder is on, a live system's stick, the swap in use, and what is only mounted when it is asked for (/boot, on
        an automount or not mounted now)."""
        on: dict[str, set[str]] = {}
        doubts: list[str] = []

        def add(got: set[str] | None, what: str, doubt: str) -> None:
            if got is None:
                doubts.append(doubt)
            what += PERHAPS + INSIDE if isinstance(got, Perhaps) else ""
            for d in got or ():
                on.setdefault(d, set()).add(what)

        homes = self.homes(home)
        if "/" not in self.seen:
            doubts.append("what is mounted couldn't be read")
        known = False
        shut: list[tuple[str, list[str]]] = []      # (a mount point of an overlay, the folders of it only root can tell the place of)
        judged = set()                          # the mounts that are looked at here: what of them couldn't be told is said, or known otherwise
        for point, m in self.seen.items():
            if point in LIVE_MEDIA or system_point(point, homes):
                judged.add(point)
            if point in (*LIVE_MEDIA, "/sysroot"):
                known |= self.mount(m) is not None and self._live(point)
            elif not system_point(point, homes):
                continue
            if m.fstype == "autofs" and m.source.startswith("systemd-"):
                add(self._waiting(m), f"{point}, not mounted now",
                    f"{point}, which is mounted only when it is opened (open it, or run ls {point}, and try again)")
            elif m.fstype == "autofs":          # (its own maps are mostly of shares: what can't be read there says nothing of
                named = {self._key(m, point), *(self._key(m, h) for h in homes if self.on(h) is m)}     # this computer's drives)
                for got in (x for key in sorted(named) for x in self._mapped(m, key)):
                    add(got or set(), f"{point}, not mounted now", "")
            else:
                self._shut = []
                got = self.mount(m)
                shut += [(point, self._shut)] if self._shut else []
                add(got if got is not None else self._known(m), f"{point}{PERHAPS}{self.program(m)} doesn't say which drives it uses"
                    if self.vague(m) else point, "")
                if got is None:
                    doubts.append(f"what is under {point} couldn't be read")
        unseen = self._unseen()
        for kernel in unseen:
            add(self.device(kernel) or set(), f"{kernel}{PERHAPS}{UNSEEN}", "")
        root = "what is under / couldn't be read"
        if known and (root in doubts or "/" in {p for p, _ in shut}):     # a live system's stick, or ostree's own root: / is made of it
            doubts = [d for d in doubts if d != root]
            kept, asked = self._kept()
            add(kept, "what this live system keeps its changes on", f"what this live system keeps its changes on couldn't be found: start "
                f"it without “{asked}” in its start-up command" if asked else
                "what this live system keeps its changes on couldn't be told, as /proc/cmdline can't be read")
        fstab = self._fstab()
        if fstab is None:
            doubts.append("/etc/fstab, which names what isn't mounted now too, couldn't be read")
        doubts += [f"{folder}, which can name what isn't mounted now, couldn't be read" for folder, names in self._unit_names().items()
                   if names is None]
        for line in fstab or ():
            if self._place(line.point) not in self.seen and any(system_point(p, homes) for p in (line.point, self._place(line.point))):
                add(self._missing(line), f"{line.point}, not mounted now",
                    f"{line.point}, which /etc/fstab names and isn't mounted now (mount it and try again; if it isn't used any "
                    "more, take its line out of /etc/fstab)")
        for m in self._units():                 # one of systemd's own, or what it makes of fstab's line with what is added to that:
            if m.point in self.seen or not system_point(m.point, homes):        # another device in its options, say
                continue
            got = self._missing(m)
            if any(x.point == m.point and self._missing(x) == got for x in fstab or ()):
                continue                        # (as fstab has it: said)
            unit = self._unit_name(m.point)
            add(got, f"{m.point}, not mounted now",
                f"{m.point}, which systemd's {unit} names and isn't mounted now (sudo systemctl start {shlex.quote(unit)} mounts it, "
                f"then try again; if it isn't used any more, sudo systemctl mask {shlex.quote(unit)})")
        for name, kind in blockdev.swap_areas(self.host):
            add(self.path(name, real=True) if kind == "file" else self.node(name), f"swap on {name}",
                f"what the swap on {name} is on couldn't be read")
        # a link in a folder of root's alone, on the way to a layer of an overlay: to any place that is mounted (/root/ov, to /mnt/big: the drive
        # what is written to /home is kept on was offered; the last look at the fixes of 2026-12-29)
        known_ = set(on)
        for point, folders in shut:
            add(self._anywhere() - known_, f"{point}{PERHAPS}sudo realpath {' '.join(map(shlex.quote, dict.fromkeys(folders)))} says where that is", "")
        known_ = set(on)                        # (most of these links stay on the drive they are on: /bin, /var/run)
        for folder in self._elsewhere():
            real, sure, round_ = self._walk(folder)
            now, later = self._lies(folder)     # (what isn't mounted now and can't be told, the running system does without)
            at = self.on(real)
            if round_ or sure and at is not None and at.point in judged:
                now = now or set()
            elif not sure:                      # through a folder of another user's or of root's: to any place that is mounted
                now = set()
                add(self._anywhere() - known_, f"{folder}, a link to {real}{PERHAPS}sudo realpath {shlex.quote(folder)} says where that is", "")
            add(None if now is None else now - known_, f"{folder}, a link to {real}", f"what {folder}, a link to {real}, is on couldn't be read")
            for point, x in later.items():
                for got in x.drives:
                    rest = (got or set()) - known_
                    add(Perhaps(rest) if isinstance(got, Perhaps) else rest, f"{folder}, a link into {point}" + (
                        f"{PERHAPS}{x.by} doesn't say which drives it uses" if x.by else ", which isn't mounted now"), "")
        return on, doubts

    def _live(self, point: str) -> bool:
        """Whether the system runs from what is mounted at one of LIVE_MEDIA. At /cdrom and /iso it can be a stick of the user's, beside
        an installed system whose / can't be told: its drive was offered. The kernel's command line says so there (casper: Ubuntu, Mint),
        or a file on it that is in use as a device (NixOS)."""
        return point not in ANYBODYS or bool(re.search(r"\bcasper\b|\bboot=live\b", self._text("/proc/cmdline"))) or any(
            f"{point}/" in self._text(f"/sys/block/{name}/loop/backing_file") for name in self._loops())

    def _kept(self) -> tuple[set[str] | None, str]:
        """(the drives a live system keeps its changes on; what its start-up command says of that, "" where it says nothing of it and
        they are in memory), where what / is made of can't be told. None where it was started to keep them and nothing says where:
        Ubuntu's are on what its start-up system mounted at /cow, which no list of mounts has once it is running."""
        said = self._command()
        if said is None:
            return None, ""
        words = [w.replace('"', "") for w in re.findall(r'(?:[^\s"]|"[^"]*")+', said)]
        named = [(w, next(filter(None, m.groups()))) for w in words if (m := KEPT_ON.fullmatch(w))]
        last = {w: i for i, w in enumerate(words)}      # (Ubuntu's goes by the last of the two; Debian's by the other wherever it is)
        asked = [w for w, _ in named] + [w for w, no in (("persistent", last.get("nopersistent", -1)), ("persistence", len(words)))
                                         if w in last and (f"no{w}" not in last or last[w] > no)]
        root = self.seen["/"]
        self._shut = []
        upper = self._overlay(root, 0, ("upperdir",)) if root.fstype == "overlay" else None
        unsure = bool(self._shut)               # (a link there can lead to the drive they are kept on)
        out: set[str] = set()
        for _, device in named:                 # (UUID=…:/path; /dev/sdb1,fstype=…; a name in by-id can have a : of its own)
            device = re.sub("^label=", "LABEL=", device, flags=re.I)
            for x in (device, device.partition(",")[0], device.partition(":")[0]):
                out |= self.node(self.as_node(x)) or set()
        if not asked:
            return upper or set(), ""
        # with "readonly" what it kept before is only read, beneath a layer in memory: that one drive was offered (review of 2026-12-29)
        read_only = any(re.fullmatch(r"rd\.(?:live\.)?overlay\.readonly(?:=(?!0$|no$|off$).*)?", w) for w in words)
        if upper is not None and (out or not read_only and (upper or not unsure)):
            return upper | out, ""
        if "persistent" in asked:               # a volume of that name, also where the file manager shows it too
            for label in ("writable", "casper-rw"):
                kernel = blockdev.kernel_name(self.host, self.as_node(f"LABEL={label}"))
                on = self.device(kernel) if kernel else set()
                if on is None:                  # in a file on a drive its start-up system alone has mounted: another one that is
                    return None, asked[0]       # in use was taken for that, and this one offered
                out |= on
        unseen = [self.device(k) for k in self._unseen()]
        return None if None in unseen or not out | set().union(*filter(None, unseen)) else out, asked[0]

    def _unseen(self) -> list[str]:
        """The devices with a filesystem that is mounted, by the kernel's own list of those, and isn't in the table: by the start-up
        system of a live one, which kept its root to itself, or in a container."""
        seen = {blockdev.device_of(self.host, m) for m in self.mounts if m.fstype != "btrfs"}
        out = []
        for folder in IN_USE:
            try:
                out += [k for k in sorted(os.listdir(self.host.sys_path(folder))) if k not in seen and blockdev.sys_block(self.host, k)]
            except OSError:
                pass
        # a btrfs's by /sys (blockdev.btrfs_members), and one of its devices in the table; bcachefs is only known by the table
        named = [blockdev.kernel_name(self.host, x) for m in self.mounts if m.fstype in ("btrfs", "bcachefs") for x in m.source.split(":")]
        return out + [k for fs in self.spread if None not in named and not {*named} & {*fs.kernel} for k in sorted(fs.kernel)]

    def _loops(self) -> list[str]:
        try:
            return [x for x in os.listdir(self.host.sys_path("/sys/block")) if x.startswith("loop")]
        except OSError:
            return []

    def _missing(self, m: Mount) -> set[str] | None:
        """Of something the system names and that isn't mounted (_spec). What it is to be made of may not be there at all (a folder that was
        never made, bound to /tmp): the system does without, and it is where that would be. It refused every drive for good."""
        got = self._spec(m)
        if got is None and self._of_a_path(m):
            on, later = self._lies(m.source, frozenset({m.point}))
            return on if not later else None
        return got

    def _elsewhere(self) -> list[str]:
        """The folders of the running system that are links: /var moved to a larger drive, with a link left where
        it was. Only the drive with the mount point itself was the system's, and the other was offered for erasing."""
        inside = []
        for top in ("/var", "/usr"):
            try:
                inside += [f"{top}/{x}" for x in sorted(os.listdir(self.host.sys_path(top)))]
            except OSError:
                pass
        out = []
        for folder in (*LINKED, *inside):
            try:
                os.readlink(self.host.sys_path(folder))
            except OSError:
                continue
            out.append(folder)
        return out

    def homes(self, home: str) -> tuple[str, ...]:
        """The home folder as it is named and, where that goes through a link, where it is."""
        return tuple(dict.fromkeys((home, self.real(home))))

    def in_use(self) -> dict[str, list[Mount]]:
        """{drive: every mount that is on it, in the order they were mounted}: also those on a file on it, or on a
        folder of it (a loop device, an encrypted folder), and those mounted in a folder of one of these, on whatever
        drive or share they are: all have to be unmounted first."""
        out: dict[str, list[Mount]] = {}
        self._guessing = True                   # (another user's encrypted folder: named as one to unmount, wherever it is)
        try:
            for m in self.mounts:
                if m.fstype == "zfs" and not self._pool(m.source) or self.vague(m):
                    continue                    # which drives it may be on is all that is known
                for d in self.mount(m) or ():
                    out.setdefault(d, []).append(m)
        finally:
            self._guessing = False
        inside: dict[str, list[Mount]] = {}
        for m in self.mounts:
            if m.parent != m.id:
                inside.setdefault(m.parent, []).append(m)
        for d, found in out.items():
            have, todo = {m.id for m in found}, list(found)
            while todo:
                more = [m for m in inside.get(todo.pop().id, []) if m.id not in have]
                have |= {m.id for m in more}
                todo += more
            out[d] = [m for m in self.mounts if m.id in have]
        return out

    # ------------------------------------------------------------------ what isn't mounted now

    def _fstab(self) -> list[Mount] | None:
        """What /etc/fstab names; None when it is there and can't be read."""
        lines = self._lines("/etc/fstab")
        if lines is None:
            return None
        out = []
        for line in lines:
            f = line.split()
            if len(f) >= 3 and f[1].startswith("/"):
                out.append(self._named_in_fstab(os.path.normpath(unescape_mount(f[1])), f[2], unescape_mount(f[0]).replace('"', ""),
                                                unescape_mount(f[3]) if len(f) > 3 else ""))
        return out

    def _lines(self, path: str) -> list[str] | None:
        """A file's lines but its comments: none when there is no such file, None when it can't be read."""
        try:
            text = self.host.read_sys(path) or ""
        except (Unreadable, OSError):
            return None
        return [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith(("#", ";"))]

    @staticmethod
    def _unit_name(point: str) -> str:
        """The mount unit of a place, as systemd names it: /srv/my-keys is srv-my\\x2dkeys.mount."""
        return "".join(c if c.isascii() and (c.isalnum() or c in ":_.") else "-" if c == "/"
                       else "".join(f"\\x{b:02x}" for b in c.encode()) for c in point.strip("/")) + ".mount"

    def _how(self, point: str) -> str:
        """The command that mounts what is named for a place: by its line in fstab, or by its unit, which mount knows nothing of."""
        line = next((x for x in self._fstab() or () if point in (x.point, self._place(x.point))), None)
        if line:                                # (as the line has it, which can go through a link)
            return f"sudo mount {shlex.quote(line.point)}"
        return f"sudo systemctl start {shlex.quote(self._unit_name(point))}"

    def _waiting(self, m: Mount, been: frozenset[str] = frozenset()) -> set[str] | None:
        """Of what systemd's automount will mount: by its mount unit, or fstab. `been`: as _lies has it."""
        if m.point in been:
            return None
        units = self._effective(self._unit_name(m.point))
        if units:
            return self._all(self._spec(x, been) for x in units)
        line = next((x for x in self._fstab() or () if x.point == m.point), None)
        return self._spec(line, been) if line else None

    @staticmethod
    def _key(m: Mount, path: str) -> str:
        """What autofs looks for in its map when a path is opened that is on its mount `m`: the mount's own place in a direct
        map, the name of the folder in it in an indirect one. "" where that is every name: the place itself, a part of a mount."""
        options = m.options.split(",")
        return m.point if "direct" in options else "" if "indirect" not in options else \
            path.removeprefix(m.point).strip("/").partition("/")[0]

    def _mapped(self, m: Mount, key: str, been: frozenset[str] = frozenset()) -> list[set[str] | None]:
        """Of each thing a map of autofs has for a name (keys -fstype=vfat :/dev/sdb1), or for every name (""): it can name this
        computer's drives and folders beside shares. [None] for a map that isn't a list that can be read, [] when it doesn't have the name."""
        lines = self._lines(m.source) if m.source.startswith("/") else None
        if lines is None or os.access(self.host.sys_path(m.source), os.X_OK) or not lines and self._gone(m.source):
            return [None]                       # a program, a directory service
        named: dict[str, list[str]] = {}
        for line in re.sub(r"\\(?:\n|\Z)", " ", "\n".join(lines)).splitlines():
            if line.lstrip().startswith("+"):
                return [None]                   # another map with it
            entry = re.match(r"""\s*(?:"([^"]*)"|((?:\\.|[^\s\\])+))\s+(.*)""", line)
            if entry:
                named.setdefault(entry.group(1) or re.sub(r"\\(.)", r"\1", entry.group(2) or ""), []).append(entry.group(3))
        if key:                                 # (its own line stands before the one for any name)
            named = {key: named.get(key) or named.get("*") or []}
        out: list[set[str] | None] = []
        for name, entries in named.items():
            place = os.path.join(m.point, name)
            for entry_ in entries:
                kind = re.search(r"-fstype=([\w.-]+)", entry_)
                sources = re.findall(r"\s:((?:[/$]|[\w-]+\\?#|(?:UUID|LABEL|PARTUUID|PARTLABEL|ID)=)\S+)", " " + re.sub("[\"']", "", entry_))
                for source in (x if name == "*" else x.replace("&", name) for x in sources):        # (:gocryptfs\#/data/cipher too)
                    m_ = self._named_in_fstab(place, kind.group(1) if kind else "auto", source.replace("\\#", "#"), "")
                    out.append(None if place in been or "&" in source or "$" in source or self.vague(m_) else self._spec(m_, been))
                if not sources:
                    out.append(set())           # a share
        return out

    # ------------------------------------------------------------------ systemd's mount units

    def _unit_names(self) -> dict[str, set[str] | None]:
        """{each of systemd's folders: the mount units in it, and the folders of what is added to one (NAME.mount.d)}; None for one
        that is there and can't be read."""
        if self._names is None:
            self._names = {}
            for folder in UNITS:
                try:
                    there = os.listdir(self.host.sys_path(folder))
                except (FileNotFoundError, NotADirectoryError):
                    continue
                except OSError:
                    self._names[folder] = None
                    continue
                self._names[folder] = {n for n in there if n.endswith((".mount", ".mount.d")) or n == "mount.d"}
        return self._names

    def _settings(self, path: str) -> list[tuple[str, str]] | None:
        """What a unit's file, or one that adds to it, sets of the mount, in order; None when it can't be read. A line that ends in a
        backslash goes on in the next; the last one's is dropped."""
        lines = self._lines(path)
        if lines is None:
            return None
        out, section = [], ""
        for line in re.sub(r"\\(?:\n|\Z)", " ", "\n".join(lines)).splitlines():
            line = line.strip()
            if line.startswith("["):
                section = line
            elif section == "[Mount]" and "=" in line:
                k, _, v = line.partition("=")
                out.append((k.strip(), v.strip()))
        return out

    def _effective(self, unit: str) -> list[Mount]:
        """What systemd would mount by a unit: its file in the first folder that has one (none when that is empty or a link to
        /dev/null: masked), or what it makes of fstab's line, then every *.conf in the folders beside it (NAME.mount.d; those of
        each beginning of its name that ends in a dash, foo-.mount.d; mount.d), by the name of the file, the last What= standing; of two
        files of one name mount.d's is left out, wherever it is, and else the later folder's (compared with systemd 262). With one more, of no source, where a file that may say something else couldn't be read. A drive that only NAME.mount.d names had
        the one header of another's volume, and was offered for erasing (review of 2026-12-29)."""
        point = self._place_of_unit(unit)
        names = self._unit_names()
        base = next((f"{folder}/{unit}" for folder, there in names.items() if there and unit in there), "")
        beside, stem = [f"{unit}.d"], unit.removesuffix(".mount").rstrip("-")
        while "-" in stem:
            stem = stem.rpartition("-")[0]
            beside.append(f"{stem}-.mount.d")
        added: dict[str, str] = {}
        unread = any(there is None for there in names.values())
        for ds in (beside, ["mount.d"]):
            for folder, d in ((folder, d) for folder, there in names.items() for d in ds if d in (there or ())):
                try:
                    confs = [n for n in os.listdir(self.host.sys_path(f"{folder}/{d}")) if n.endswith(".conf")]
                except (FileNotFoundError, NotADirectoryError):
                    continue
                except OSError:
                    unread = True
                    continue
                for n in confs:
                    added.setdefault(n, f"{folder}/{d}/{n}")
        line = next((x for x in self._fstab() or () if x.point == point and x.fstype != "swap"), None) if not base else None
        if not base and not added:
            return []
        f = {"What": line.source, "Type": line.fstype, "Options": line.options} if line else {}
        unsure = unread
        for path in [*([base] if base else []), *(added[n] for n in sorted(added))]:
            settings = self._settings(path)
            if settings is None:
                unsure = True
                continue
            if path == base and not settings and not self._text(base):
                return []
            for k, v in settings:
                f[k] = v
                if k == "What":
                    unsure = unread             # whatever the ones before it say
        out = []
        if source := f.get("What", ""):
            known = "%" not in source.replace("%%", "")     # (%i, %h…: by systemd's own rules)
            out.append(self._named_in_fstab(point, f.get("Type", ""), source.strip('"').replace("%%", "%") if known else "", f.get("Options", "")))
        return out + ([Mount(point, "", "", "")] if unsure else [])

    def _units(self) -> list[Mount]:
        """What systemd's mount units name, mounted now or not."""
        if self._made is not None:
            return self._made
        units = {n.removesuffix(".d") for there in self._unit_names().values() for n in there or () if n not in ("mount.d",)}
        if any("mount.d" in (there or ()) for there in self._unit_names().values()):     # added to every one: to fstab's lines too
            units |= {self._unit_name(m.point) for m in self._fstab() or () if m.fstype != "swap"}
        self._made = [m for unit in sorted(units) if not unit.endswith("-.mount") for m in self._effective(unit)]
        return self._made

    @staticmethod
    def _place_of_unit(unit: str) -> str:
        """The place a mount unit is for, by its name (srv-my\\x2dkeys.mount is /srv/my-keys): systemd takes no other."""
        out = b"".join(bytes([int(x[2:], 16)]) if x.startswith("\\x") else b"/" if x == "-" else x.encode(errors="surrogateescape")
                       for x in re.findall(r"\\x[0-9a-fA-F]{2}|.", unit.removesuffix(".mount"), re.S))
        return "/" + out.decode(errors="surrogateescape").strip("/")

    def _spec(self, m: Mount, been: frozenset[str] = frozenset()) -> set[str] | None:
        """Of a filesystem named as fstab does (UUID=…, a device, a share), and not mounted now. None for one that may be on
        more drives than the one it is named by (SPREAD), or whose type isn't known: once it is mounted the kernel says."""
        if not m.source:                        # a unit that couldn't be read (_effective)
            return None
        key, source = m.source.partition("=")[0], self.as_node(m.source)
        if self._of_a_path(m):                  # another folder, or a file with a filesystem in it: that may not be mounted either
            on, later = self._file(m.source, been | {m.point})
            return self._all([on, *(None if x.by else d for x in later.values() for d in x.drives)])
        if not source.startswith("/dev/"):      # a share, memory, a ZFS dataset
            return self.mount(Mount(m.point, "", m.fstype, source)) if m.fstype != "none" else self.path(source)
        kernel = blockdev.kernel_name(self.host, source)
        if kernel is None and m.fstype in SPREAD and key not in ("UUID", "LABEL"):
            return None                         # that one device isn't there: others of its filesystem may be
        # what its options name beside it is a part of it wherever it is itself: closed, or not there (review of 2026-12-29); one
        # that isn't connected either is on none of these drives, unless the filesystem is here: its other part is too, then, by
        # another name (/dev/sdd1 is sdb1 today)
        beside = [self._named_device(node, been | {m.point}) for node in blockdev.named_beside(m)]
        further = [*(None if kernel and (not got or isinstance(got, Perhaps)) else got for got in beside),
                   *(self.device(k) if k else None for k, _ in blockdev.further_devices(self.host, replace(m, options="")))]
        if kernel is None:
            if not source.startswith("/dev/disk/") and not DRIVES_OWN.fullmatch(source.removeprefix("/dev/")) and m.fstype in ("", "auto", "none"):
                return None
            return self._all([self._named_device(source, been | {m.point}), *further])
        fs = next((b for b in self.spread if kernel in b.kernel and not b.unread), None)
        if fs:                                  # mounted elsewhere
            return self._all([*(self.device(k) for k in fs.kernel), *further])
        kind = self._kind(kernel)
        if not kind or {kind, m.fstype} & SPREAD:
            return None
        return self._all([self.device(kernel), *further])

    def _named_device(self, node: str, been: frozenset[str] = frozenset()) -> set[str] | None:
        """Of a device by a name it is given, which may not be there: on none then, where that can be told."""
        if kernel := blockdev.kernel_name(self.host, node):
            return self.device(kernel)
        if node.startswith("/dev/disk/"):
            # udev names every drive there is: one it has no such name for isn't connected, or is in something that isn't open
            # (no folder at all for a kind of name none of them has: /dev/disk/by-label)
            closed = self._closed_drives() if self._listed(os.path.dirname(node), "/dev/disk") else None
            return Perhaps(closed) if closed else closed
        name = node.removeprefix("/dev/")
        if DRIVES_OWN.fullmatch(name):          # (/dev/sdstore/keys is a volume of the group sdstore)
            return set() if self._listed("/sys/class/block") else None
        return self._closed(name.removeprefix("mapper/"), been)

    def _place(self, point: str) -> str:
        """Where a mount point that is named is, with the links on the way followed, as mount and systemd do; as it is named where they
        can't be."""
        real, sure = self._follow(point)
        return real if sure else point

    def _of_a_path(self, m: Mount) -> bool:
        """Whether what is to be mounted is a file or a folder (a bind mount, an image, a view of a folder)."""
        return m.source.startswith("/") and not m.source.startswith("/dev/") and m.fstype not in IN_MEMORY | FROM_THE_HOST \
            and not self.vague(m) and (not network_fs(m.fstype) or m.fstype.startswith("fuse"))

    def _lies(self, path: str, been: frozenset[str] = frozenset()) -> tuple[set[str] | None, dict[str, Later]]:
        """(the drives a file is on by what is mounted now, None where that can't be told; what isn't mounted and has it in it once
        it is, or doesn't say where it has it). What is to be mounted there can itself lie on a drive that isn't mounted: that one is
        named then, as it comes first. All that is named for one place counts: two sticks that take turns at /keys, by fstab and by a
        unit. `been`: the places it was come from, which aren't mounted yet when this is looked for."""
        key = path, self._whose, been
        if key not in self._found:              # (each asked for once: a long row of folders in folders took twice as long with every one)
            self._found[key] = self._look(path, been) if len(been) < MOST_LINKS else (None, {})
        return self._found[key]

    def _file(self, path: str, been: frozenset[str] = frozenset()) -> tuple[set[str] | None, dict[str, Later]]:
        """The same for a file, or a folder, that something is to be on: None where it isn't there now either, and nothing that is named
        would have it. A drive that is mounted by hand has it then, not the one with the place where that is done."""
        on, later = self._lies(path, been)
        real, sure = self._follow(path)
        return (None if sure and not later and not self._away(self.on(real)) and self._gone(real) else on), later

    @staticmethod
    def _away(m: Mount | None) -> bool:
        """Whether what is on it isn't looked at: a share may not answer."""
        return m is not None and (m.fstype == "autofs" or network_fs(m.fstype))

    def _look(self, path: str, been: frozenset[str]) -> tuple[set[str] | None, dict[str, Later]]:
        real, sure = self._follow(path)
        here = self.on(real)
        later: dict[str, Later] = {}
        for m in self.not_mounted():
            if m.point not in been and any(m.point in self._above(p) for p in (path, real)) and (
                    here is None or here.fstype == "autofs" or len(m.point) > len(here.point)):
                on, first = self._file(m.source, been | {m.point}) if self._of_a_path(m) else (
                    None if self.vague(m) else self._spec(m, been), {})
                for point, x in first.items():
                    later.setdefault(point, Later(x.how, by=x.by)).add(*x.drives)
                    later[point].apart |= x.apart
                if not first:
                    later.setdefault(m.point, Later(self._how(m.point))).add(on)
                    # (also where a unit that couldn't be read may say anything, a type that isn't known, and a folder of one of these)
                    of = self.on(self.real(m.source)) if self._of_a_path(m) else None
                    later[m.point].apart |= self.vague(m) or m.fstype in UNIONS or not m.source or (on is None or isinstance(on, Perhaps)) \
                        and m.fstype not in OF_A_DEVICE \
                        or of is not None and (of.fstype in UNIONS or self.vague(of))
        if here is None or not sure:
            return None, later
        if here.fstype == "autofs":
            if here.point not in later:
                systemds, key = here.source.startswith("systemd-"), self._key(here, real)
                got = [self._waiting(here, been)] if systemds else self._mapped(here, key, been)
                if not got:                     # nothing will be mounted there: its map has no such name
                    return None, later
                later[os.path.join(here.point, key) if key and not systemds else here.point] = Later(
                    f"ls {shlex.quote(os.path.dirname(real))}", got, apart=not systemds and None in got)    # (a pool, for all that is known)
            return set(), later
        if self.vague(here):                    # in folders of what is mounted, of which it says nothing
            later[here.point] = Later("", [self.mount(here)], self.program(here), True)
            return set(), later
        self._shut = []
        at = self.mount(here)
        if self._shut and not self._gone(real):     # an overlay, a folder of which may be a link to any of these: the file may be there
            later[here.point] = Later("", [self._anywhere()], "an overlay", True)
            return set(), later
        if network_fs(here.fstype):             # not looked at: it may not answer. A view of a folder is where that is
            if here.fstype.startswith("fuse") and here.source.startswith("/") and here.point not in been and here.point not in self._above(here.source):
                on, further = self._lies(here.source, been | {here.point})
                return on, further | later
            return at, later
        return set() if later and self._gone(real) else at, later

    @staticmethod
    def as_node(source: str) -> str:
        """UUID=… and the like as udev's link in /dev/disk; anything else as it is. UUID="…" too, as blkid prints it and systemd takes it."""
        key, _, value = source.partition("=")
        if len(value) > 1 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        folder = {"UUID": "by-uuid", "LABEL": "by-label", "PARTUUID": "by-partuuid", "PARTLABEL": "by-partlabel",
                  "ID": "by-id"}.get(key)
        return source if not folder else f"/dev/disk/{folder}/" + "".join(
            c if c.isalnum() or c in "#+-.:=@_" else f"\\x{ord(c):02x}" if ord(c) < 128 else c for c in value)

    def _kind(self, kernel: str) -> str:
        """The type of the filesystem on a device, as lsblk says; "" when it doesn't."""
        name = self._text(f"/sys/block/{kernel}/dm/name") if kernel.startswith("dm-") else kernel
        return next((d.fstype for d in self.devices if d.name == name and d.fstype), "")

    def _listed(self, folder: str, otherwise: str = "") -> bool:
        """Whether a folder is there with something in it; or, where there is none of that name, the one it would be in."""
        try:
            return bool(os.listdir(self.host.sys_path(folder)))
        except FileNotFoundError:
            return bool(otherwise) and self._listed(otherwise)
        except OSError:
            return False

    def _any_closed(self) -> bool:
        return self._closed_drives() != set()

    def _closed_drives(self) -> set[str] | None:
        """The drives with something a filesystem can be inside of unseen: an encrypted volume that isn't open (one whose header is kept
        apart, VeraCrypt's and dm-crypt's plain ones have no type, whether crypttab names them or not), a part of a RAID, a cache or a pool that
        isn't started, or an LVM group with room for a volume that isn't active. Not the volume whose own key or header is looked for
        (`opening`). None where the drive of one can't be told."""
        if self._closed_there is None:
            open_ = set(blockdev.dm_names(self.host).values())
            lines = self.volumes()[0]
            nothing = {self.volume_is(f) for _, f in lines if "".join(f[2:3]) in NOTHING_KEPT}
            there = {blockdev.kernel_name(self.host, d.path) or d.name for d in self.devices
                     if (d.fstype in CLOSED or (d.fstype or "").endswith("_member")) and not d.children or d.fstype == "LVM2_member" and self._has_room(d)
                     or d.fstype is None and not d.children and not d.mountpoints and self._may_be_closed(d)
                     and (blockdev.kernel_name(self.host, d.path) or d.name) not in nothing}       # (one with a type is what it says, whatever an old line of swap calls it)
            self._closed_there = {kernel: self.device(kernel) for kernel in there}
            # (where a volume's file is can be asked for by way of this one again: what is found of it so far is enough then, as each of these
            # drives counts in the end; what was found meanwhile isn't kept)
            whose, found, self._whose, self._found = self._whose, self._found, "", {}
            try:
                for _, f in lines:
                    volume = self.volume_is(f)
                    if f[0] in open_ or "".join(f[2:3]) in NOTHING_KEPT:
                        continue
                    if volume.startswith("/") and not volume.startswith("/dev/"):
                        self._closed_there[volume] = self._closed_file(volume)
                    elif self._not_in_use(volume):
                        self._closed_there[volume] = self.device(volume)
            finally:
                self._whose, self._found = whose, found
        return self._all(on for volume, on in self._closed_there.items() if volume != self._whose)

    def _may_be_closed(self, d: blockdev.Device) -> bool:
        """Whether a device of no type can be a volume whose header is kept apart, or a plain one: not a drive with a list of partitions and none
        in it, nor a partition that is there for something else."""
        kernel = blockdev.kernel_name(self.host, d.path) or d.name
        return d.type != "rom" and self._not_in_use(kernel) and (
            blockdev.udev_property(self.host, kernel, "ID_PART_ENTRY_TYPE") not in NO_FILESYSTEM if d.type == "part" else
            not blockdev.udev_property(self.host, kernel, "ID_PART_TABLE_TYPE"))

    def _closed_file(self, path: str) -> set[str] | None:
        """Of an encrypted volume in a file: on none where it isn't there any more (the line is an old one). In a view of a folder (gocryptfs,
        bindfs), and on what isn't mounted now, it is where that is; it was taken for one on a share."""
        on, later = self._lies(path)
        real, sure = self._follow(path)
        if not sure:                            # through a folder of root's alone
            return Perhaps(self._anywhere())
        if not later and not self._away(self.on(real)) and self._gone(real):
            return set()
        return self._all([on, *(d for x in later.values() for d in x.drives)])

    def volume_is(self, f: list[str]) -> str:
        """What a line of crypttab is about, however it names it: a device by the kernel's name, or a file (a link on a share isn't
        looked at: it may not answer)."""
        node = self.as_node(f[1])
        node = self.real(node) if node.startswith("/") and not node.startswith("/dev/") else node
        return node if node.startswith("/") and not node.startswith("/dev/") else blockdev.kernel_name(self.host, node) or node

    def opening(self, lines: list[tuple[str, list[str]]]) -> Iterator[tuple[str, list[str]]]:
        """Each of those (volumes), one after the other, to ask what it is opened with, which isn't inside of itself (_any_closed)."""
        try:
            for said, f in lines:
                self._whose = self.volume_is(f)
                yield said, f
        finally:
            self._whose = ""

    def _not_in_use(self, volume: str) -> bool:
        """Whether a volume that is a device (volume_is) is here, and nothing is open on it, nor on it as it is (the line is an old one)."""
        kernel = blockdev.kernel_name(self.host, volume)
        if not kernel or self._kind(kernel) not in ("", "crypto_LUKS"):
            return False
        try:
            return not os.listdir(self.host.sys_path(f"/sys/class/block/{kernel}/holders"))
        except OSError:
            return True

    def _has_room(self, d: blockdev.Device) -> bool:
        """Whether a member of an LVM group has room for a volume that isn't active, which only root can list: more than what the
        active ones on it take. One spread over several, or a pool's (which can have any number of volumes), may."""
        kernel = blockdev.kernel_name(self.host, d.path) or d.name
        size, used = self._text(f"/sys/class/block/{kernel}/size"), 0
        try:
            on = os.listdir(self.host.sys_path(f"/sys/class/block/{kernel}/holders"))
            for k in on:
                name, sectors = self._text(f"/sys/block/{k}/dm/name"), self._text(f"/sys/block/{k}/size")
                if len(os.listdir(self.host.sys_path(f"/sys/block/{k}/slaves"))) > 1 or re.search("_(?:tdata|tmeta|vdata)(?:_|$)", name):
                    return True
                used += int(sectors)
            return int(size) - used > LVM_OWN
        except (OSError, ValueError):
            return True

    def place(self, text: str) -> Place:
        """Where the key (crypttab's third field) or the header (its header=) it names is: a device, a file, or a file on
        a device that isn't mounted. A file's path says where it is only once all that is on the way there is mounted: one on a
        drive that isn't was taken for the system's own (the review of 7acb1d8)."""
        device, path = self._named(text)
        if device in (*NOTHING_KEPT, "/dev/null") or not device and not path.startswith("/"):
            return Place()                          # another key at each start (swap), or none
        if device:
            node = self.as_node(device)
            kernel, on = blockdev.kernel_name(self.host, node), self.node(node)
            # (udev names every drive there is: one it has no such name for isn't connected)
            absent = node.startswith("/dev/disk/") and self._listed(os.path.dirname(node), "/dev/disk") and not self._any_closed()
            return Place(None if path else kernel, on or set(), lost=on is None and not absent)
        on, waiting = self._lies(path)
        real, sure = self._follow(path)
        if not sure:
            return Place(waiting=waiting, shut=True)
        return Place(on=on or set(), waiting=waiting, lost=on is None or not self._away(self.on(real)) and not waiting and self._gone(real))

    def _gone(self, path: str) -> bool:
        said = next((there for where, there in (self._by_root or {}).values() if where == path), None)
        if said is not None:                        # in a folder only the helper may look into
            return not said
        try:
            os.lstat(self.host.sys_path(path))
        except (FileNotFoundError, NotADirectoryError):
            return True
        except OSError:
            pass                                    # in a folder of root's alone: it may well be there
        return False

    def not_mounted(self) -> list[Mount]:
        """What /etc/fstab and systemd's mount units name that isn't mounted now (or is only waited for): all of it, also what
        is named for one place."""
        if self._later is not None:
            return self._later
        lines = [*(m for m in self._fstab() or () if m.fstype != "swap"), *self._units()]
        there = {p for p, m in self.seen.items() if m.fstype != "autofs"}
        # (each where it is: /alias/header is mounted on /data's, where /alias is a link to that)
        self._later = list(dict.fromkeys(m for m in (replace(m, point=self._place(m.point)) for m in lines) if m.point not in there))
        return self._later

    @staticmethod
    def _named(text: str) -> tuple[str, str]:
        """(the device, the file) crypttab names for a key or a header: /root/key, /dev/sdb1, /key:UUID=… (systemd's: a file on
        a device it mounts for that) or /dev/disk/by-id/usb-X-0:0-part1:/key (Debian's passdev). A device by its UUID=… alone is
        the kernel's command line's (_cmdline)."""
        if re.match("(?:UUID|LABEL|PARTUUID|PARTLABEL|ID)=", text):
            return text, ""
        if text.startswith("/dev/"):
            device, _, path = text.partition(":/")
            return device, path and "/" + path
        m = re.fullmatch(r"(/.*?):((?:UUID|LABEL|PARTUUID|PARTLABEL|ID)=.+|/dev/.+)", text)
        return (m.group(2), m.group(1)) if m else ("", text)

    def crypttab(self) -> list[list[str]] | None:
        """The fields of each line: the volume's name, its device, its key file, its options. None when it is there and
        can't be read (root's alone on some systems)."""
        lines = self._lines("/etc/crypttab")
        return None if lines is None else [f for f in (ln.split() for ln in lines) if len(f) >= 2]

    def volumes(self) -> tuple[list[tuple[str, list[str]]], list[str]]:
        """([(what says so, the fields of a line as crypttab has them)], the files among these that can't be read) of every volume that
        is said to be opened with something: /etc/crypttab, the one mkinitcpio puts in the start-up image instead, and the kernel's
        command line. A key or a header that is only named by its path in the last two is in that image, and left out (dracut without
        systemd looks for such a key on every drive there is: which had it, nothing says)."""
        out, shut = [], []
        lines = self.crypttab()
        if lines is None:
            shut.append("/etc/crypttab")
        out += [("/etc/crypttab", f) for f in lines or ()]
        image = self._lines(IMAGE_CRYPTTAB)
        if image is None:
            shut.append(IMAGE_CRYPTTAB)
        if self._command() is None:
            shut.append("/proc/cmdline")
        for said, fields in [*((IMAGE_CRYPTTAB, f) for f in (ln.split() for ln in image or ()) if len(f) >= 2),
                             *(("the kernel's command line", f) for f in self._cmdline())]:
            name, device, key, options = [*fields, "", ""][:4]
            headers = [o for o in options.split(",") if o.startswith("header=") and self._named(o.removeprefix("header="))[0]]
            out.append((said, [name, device, key if self._named(key)[0] else "none", ",".join(headers)]))
        return out, shut

    def _command(self) -> str | None:
        """The kernel's command line; None when it can't be read."""
        try:
            return self.host.read_sys("/proc/cmdline") or ""
        except (Unreadable, OSError):
            return None

    def _cmdline(self) -> list[list[str]]:
        """What the kernel's command line says of the volumes that are opened as the computer starts, as lines of crypttab: rd.luks.*
        (systemd's, and dracut's, which can name the volume last), cryptdevice= and cryptkey= (mkinitcpio's encrypt hook), and cryptopts=
        (Debian's). The key of what the system starts from is often on a stick that is named here alone."""
        text = self._command() or ""
        said = [w.replace('"', "").partition("=")[::2] for w in re.findall(r'(?:[^\s"]|"[^"]*")+', text)]
        found: dict[str, list[str]] = {}        # by the volume's number; "" for any of them
        more: list[tuple[list[str], str]] = []  # what else a volume is opened with: dracut tries each key it is given

        def of(number: str) -> list[str]:
            return found.setdefault(number, [f"luks-{number}" if number else UNNAMED, f"UUID={number}" if number else "", "none", ""])
        for key, value in said:
            key = key.removeprefix("rd.")
            number, _, rest = value.partition("=") if re.match(r"[0-9a-fA-F-]+=", value) else ("", "", value)
            if key == "luks.name" and number:
                of(number)[0] = rest
            elif key == "luks.data" and number:
                of(number)[1] = rest
            elif key == "luks.options":
                of(number)[3] += f",{rest}"
            elif key == "luks.key":
                parts = re.fullmatch(rf"(/[^:]*:(?:{A_DEVICE}).*?):((?:{A_DEVICE}).*)", rest)
                volume = of(number) if parts is None else found.setdefault(parts.group(2), [UNNAMED, parts.group(2), "none", ""])
                more += [(volume, volume[2])] if volume[2] != "none" else []
                volume[2] = parts.group(1) if parts else rest
        numbers = {v.removeprefix("luks-") for k, v in said if k.removeprefix("rd.") == "luks.uuid"} | {k for k in found if k and "=" not in k}
        if "" in found and len(numbers) == 1:   # a key for any of them, and there is one
            found[""][1] = f"UUID={next(iter(numbers))}"
        out = [*found.values(), *([volume[0], volume[1], key, ""] for volume, key in more)]
        for key, value in said:
            parts_ = [p.replace("\\:", ":") for p in re.split(r"(?<!\\):", value)]
            if key == "cryptkey" and len(parts_) == 3 and parts_[0] != "rootfs":
                device, kind, place = parts_        # (where it is on the device, and how long; or its filesystem, and the file)
                root = next((v for k, v in said if k == "cryptdevice"), "")
                whose = [p.replace("\\:", ":") for p in re.split(r"(?<!\\):", root)]
                out.append([whose[1] if len(whose) > 1 else UNNAMED, whose[0], device if kind.isdigit() else f"/{place.lstrip('/')}:{device}", ""])
            elif key == "cryptopts":
                given = dict(o.partition("=")[::2] for o in value.split(","))
                out.append([given.get("target") or UNNAMED, given.get("source", ""), given.get("key") or "none",
                            f"header={given['header']}" if given.get("header") else ""])
        return out

    def volume(self, device: str) -> set[str] | None:
        """Of the device crypttab names for a volume, whatever is said to be on it; of the file, where it names one. A file that isn't
        there now can't be told of, whatever would have it in it: its header would go with the drive it is said to be on."""
        node = self.as_node(device)
        if node.startswith("/") and not node.startswith("/dev/"):
            on, later = self._file(node)
            return None if later else on
        return self.node(node) if node else None

    def waits(self, device: str) -> dict[str, Later]:
        """What isn't mounted now and is to have the file in it that crypttab names for a volume."""
        node = self.as_node(device)
        return self._lies(node)[1] if node.startswith("/") and not node.startswith("/dev/") else {}

    def beside(self, device: str, text: str) -> bool:
        """Whether the volume that is a file and what opens it (`text`: a key, a header) are to be in one folder that isn't there until
        something is mounted: whichever drive has it then has both. Not in two folders of one place: another drive can be mounted on
        the one below; nor where something is to be mounted on either file itself (a bind mount of one file, of another drive's:
        that one was offered, review of 2026-12-29), nor in a folder that is several shown as one (`Later.apart`). (Refused, such a drive was offered once it was mounted, and refused again after.)"""
        (on, file), volume = self._named(text), self.as_node(device)
        waiting = self.waits(device)
        if on or not waiting or any(x.by or x.apart for x in waiting.values()) or self._lies(file)[1] != waiting:
            return False
        both = [(volume, file), (self.real(volume), self.real(file))]
        places = {m.point for m in self.not_mounted()}
        return all(os.path.dirname(v) == os.path.dirname(f) and not places & {v, f} for v, f in both)

    def _closed(self, name: str, been: frozenset[str] = frozenset()) -> set[str] | None:
        """Of an encrypted volume that isn't open now, by /etc/crypttab. For a filesystem known to be on one device: what
        is in the volume isn't known, and it may be one of several (_spec)."""
        for _, f in self.volumes()[0]:
            if f[0] == name and f[1] and not f[1].startswith("/dev/mapper/" + name):
                return self._spec(Mount("", "", "", f[1]), been)
        return None


def left_out(host: Host, name: str, tree: list[blockdev.Device]) -> list[str]:
    """What /sys shows of the drive `name` that lsblk's `tree` of it doesn't: its partitions, and what is open on it or
    on them (encrypted volumes, LVM, RAID and its partitions), by name. The drive itself when lsblk listed nothing of
    it."""
    if not tree:
        return [name]
    listed, dm = {d.name for d in tree}, blockdev.dm_names(host)
    missing: list[str] = []
    seen: set[str] = set()
    todo = [name]
    while todo:
        kernel = todo.pop(0)
        if kernel in seen:
            continue
        seen.add(kernel)
        shown = dm.get(kernel, "") or kernel if kernel.startswith("dm-") else kernel
        if re.sub("!", "/", shown) not in listed and shown not in listed:
            missing.append(shown)
        where = blockdev.sys_block(host, kernel)
        if where is None:
            continue
        try:
            for p in sorted(where.iterdir()):
                part = blockdev.there(p / "partition")
                if part is None:
                    missing.append(p.name)
                elif part:
                    todo.append(p.name)
            todo += sorted(p.name for p in (where / "holders").iterdir())
        except FileNotFoundError:
            continue
        except OSError:
            missing.append(shown)
    return list(dict.fromkeys(missing))
