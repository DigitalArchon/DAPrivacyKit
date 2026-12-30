"""Block devices from `lsblk -J`, with what each sits on top of: shared by the fde context key
and the encryption checks."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .host import Host, Unreadable, unescape_mount

COLUMNS = "NAME,TYPE,FSTYPE,MOUNTPOINTS,RM,HOTPLUG,TRAN,LABEL"
# util-linux before 2.37 has only MOUNTPOINT (one per device)
COLUMNS_OLD = "NAME,TYPE,FSTYPE,MOUNTPOINT,RM,HOTPLUG,TRAN,LABEL"
# for the partitions nothing uses (enc.unmounted_unencrypted): sizes in bytes (-b), what kind of partition, which
# filesystem (the devices of one btrfs share its UUID)
COLUMNS_PARTITIONS = COLUMNS + ",SIZE,PARTTYPE,UUID"
# Transports of drives that are plugged in from outside. SATA ports report HOTPLUG when the firmware
# allows hot-swapping, which many desktops and laptops do for their internal drives: not removable.
EXTERNAL_TRANSPORTS = frozenset({"usb", "ieee1394"})
INTERNAL_HOTPLUG = frozenset({"sata", "ata"})
# what installer and boot sticks carry: their drive is for booting, not for files
BOOT_STICK_LABELS = frozenset({"VTOYEFI", "Ventoy"})

# not user data: the boot partitions and the EFI system partition
BOOT_MOUNTS = frozenset({"/boot", "/boot/efi", "/efi"})
# read-only images (snaps, live media) hold no user data
IMAGE_FSTYPES = frozenset({"squashfs", "erofs", "iso9660", "udf"})
# filesystems that can encrypt without dm-crypt (ZFS roots don't show up in lsblk at all).
# VERIFY: how an encrypted bcachefs root appears in lsblk.
NATIVE_ENCRYPTION_FSTYPES = frozenset({"bcachefs", "zfs_member"})
# lsblk calls every device-mapper device whose DM UUID starts with CRYPT- "crypt" (its type is the prefix): dm-verity
# (veritysetup: CRYPT-VERITY-), standalone dm-integrity (CRYPT-INTEGRITY-) and the integrity layer under LUKS2's
# authenticated encryption (CRYPT-SUBDEV-) check what is stored, and encrypt nothing
NOT_ENCRYPTING_DM = ("CRYPT-VERITY-", "CRYPT-INTEGRITY-", "CRYPT-SUBDEV-")
# partitions that hold no one's data, whatever they are mounted as: the EFI system partition (an ESP mounted outside
# /boot/efi and /efi), the extended boot partition, BIOS boot, Microsoft's reserved and recovery partitions, and MBR's ESP
NOT_DATA_PARTTYPES = frozenset({"c12a7328-f81f-11d2-ba4b-00a0c93ec93b", "bc13c2ff-59e6-4262-a352-b275fd6f7172",
                                "21686148-6449-6e6f-744e-656564454649", "e3c9e316-0b5c-4db8-817d-f92df00215ae",
                                "de94bba4-06d1-4d40-a16a-bfd50179d6ac", "0xef"})
# mount points of system images, not data: Pop!_OS's recovery partition (vfat, the installer)
NOT_DATA_MOUNTS = {"/recovery": "vfat"}


@dataclass
class Device:
    name: str
    type: str                        # disk, part, crypt, lvm, raid1, loop, rom, ...
    fstype: str | None
    mountpoints: list[str]
    removable: bool                  # RM, an external transport, or HOTPLUG (not SATA's), here or on a parent
    parent: "Device | None" = field(default=None, repr=False)
    transport: str | None = None     # TRAN of the disk it is on: usb, sata, nvme...
    label: str | None = None
    children: list["Device"] = field(default_factory=list, repr=False)
    size: int | None = None          # bytes; with parttype and uuid, only in a listing that asked for them
    parttype: str | None = None      # the partition type's GUID, or 0x.. on an MBR disk
    uuid: str | None = None
    dm_uuid: str | None = None       # a device-mapper device's DM UUID (read_devices, from /sys/block/dm-N/dm/uuid)
    backing_file: str | None = None  # a loop device's file (read_devices, from /sys/block/loopN/loop/backing_file)
    # what it holds is spread over several devices (a btrfs's, an LVM volume's or a RAID's), and some are encrypted and
    # some not; or some of them couldn't be read or named, so whether all are isn't known (read_devices)
    partly_plain: bool = False
    unsure: bool = False

    @property
    def encrypting(self) -> bool:
        """This device is a dm-crypt mapping that encrypts (not dm-verity or dm-integrity, which lsblk also calls
        crypt)."""
        return self.type == "crypt" and not (self.dm_uuid or "").upper().startswith(NOT_ENCRYPTING_DM)

    @property
    def encrypted(self) -> bool:
        """This device is, or sits on top of, a dm-crypt mapping that encrypts; not where the filesystem on it also
        writes to a device that doesn't, or may (`unsure`)."""
        return self.on_crypt and not self.partly_plain and not self.unsure

    @property
    def on_crypt(self) -> bool:
        """The same of this device alone, whatever others its filesystem is on."""
        d: Device | None = self
        while d is not None:
            if d.encrypting:
                return True
            d = d.parent
        return False

    @property
    def path(self) -> str:
        """The device node. lsblk names device-mapper devices (crypt, LVM) by their mapper name."""
        if self.dm_uuid or self.type in ("crypt", "lvm", "mpath") or self.type.startswith("dm"):    # (a partition of an
            # LVM volume or of a multipath drive is one too, which lsblk calls "part")
            return f"/dev/mapper/{self.name}"
        return f"/dev/{self.name}"

    @property
    def is_image(self) -> bool:
        return self.fstype in IMAGE_FSTYPES or self.type == "rom"


def _flag(v) -> bool:
    if isinstance(v, str):
        return v.strip() in ("1", "true")
    return bool(v)


def parse_lsblk(text: str) -> list[Device]:
    """Every device in `lsblk -J` output, parents before children. A device shared by several
    parents (an LVM volume spanning two PVs, RAID) appears once per parent."""
    data = json.loads(text)
    out: list[Device] = []

    def walk(node: dict, parent: Device | None):
        mps = node.get("mountpoints")
        if mps is None:
            mps = [node.get("mountpoint")]
        tran = (node.get("tran") or "").lower() or (parent.transport if parent else None)
        hotplug = _flag(node.get("hotplug")) and tran not in INTERNAL_HOTPLUG
        dev = Device(
            name=node.get("name", "?"), type=(node.get("type") or "").lower(), fstype=node.get("fstype") or None,
            mountpoints=[m for m in mps if m],
            removable=_flag(node.get("rm")) or tran in EXTERNAL_TRANSPORTS or hotplug or bool(parent and parent.removable),
            parent=parent, transport=tran or None, label=node.get("label") or None,
            size=node["size"] if isinstance(node.get("size"), int) else None,
            parttype=(node.get("parttype") or "").lower() or None, uuid=node.get("uuid") or None,
        )
        if parent:
            parent.children.append(dev)
        out.append(dev)
        for child in node.get("children") or []:
            walk(child, dev)

    for top in data.get("blockdevices") or []:
        walk(top, None)
    return out


class LsblkError(RuntimeError):
    pass


def read_devices(host: Host) -> list[Device]:
    r = host.run("lsblk", "-J", "-o", COLUMNS)
    if not r.ok and not r.missing:
        r = host.run("lsblk", "-J", "-o", COLUMNS_OLD)
    if r.missing:
        raise LsblkError("lsblk is not installed")
    if not r.ok:
        raise LsblkError(f"lsblk failed: {r.stderr.strip()[:200]}")
    try:
        devices = parse_lsblk(r.stdout)
    except (ValueError, AttributeError) as e:
        raise LsblkError(f"could not parse lsblk output: {e}") from e
    add_mount_points(host, devices)
    add_sysfs_facts(host, devices)
    return devices


@dataclass(frozen=True)
class Mount:
    """One line of the kernel's mount table."""
    point: str
    device: str                                 # major:minor
    fstype: str
    source: str
    options: str = ""                           # the filesystem's own (an overlay's folders)
    id: str = ""
    parent: str = ""                            # the mount it is on
    root: str = "/"                             # the folder of the filesystem that is seen there (another one: a bind mount)
    flags: str = ""                             # the mount's own options (noexec)


def mount_table(host: Host) -> list[Mount]:
    """What is mounted (/proc/self/mountinfo), in the order it was; [] when it can't be read."""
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
                             rest[2] if len(rest) > 2 else "", f[0], f[1], unescape_mount(f[3]), f[5]))
    return out


def short_table(host: Host) -> list[Mount]:
    """The same from /proc/mounts, which says less of each (not its number, its parent or its root): for what a listing
    leaves out, never for what a mount is."""
    try:
        text = host.read_sys("/proc/mounts") or ""
    except (Unreadable, OSError):
        return []
    lines = [ln.split() for ln in text.splitlines()]
    return [Mount(unescape_mount(f[1]), "", f[2], unescape_mount(f[0]), f[3]) for f in lines if len(f) > 3]


def visible(mounts: list[Mount], path: str) -> Mount | None:
    """The mount a path is in, gone to folder by folder as the kernel does. A mount stays in the table while another over
    a folder above it hides it: the one at `path` isn't what is seen there then. What is mounted over / itself is seen by
    nobody: every program's / is the one it had. None where the table doesn't say."""
    ids = {m.id for m in mounts}
    here = next((m for m in mounts if m.point == "/" and (m.parent not in ids or m.parent == m.id)), None)
    on: dict[tuple[str, str], Mount] = {}
    for m in mounts:
        if m.parent != m.id:
            on[(m.parent, m.point)] = m
    been = set()
    for point in reversed([path, *map(str, Path(path).parents)]):
        while here is not None and (up := on.get((here.id, point))) is not None and up.id not in been \
                and (point != "/" or here.fstype == "rootfs"):
            been.add(up.id)
            here = up
    return here


def place_of(mounts: list[Mount], m: Mount) -> tuple[str, str] | None:
    """Where `m` is mounted: the filesystem it is on, and the folder of that filesystem. One mount that the kernel lists
    again under every view of the folders above it (a /home bound onto itself) has one place. None for the first of all."""
    above = next((p for p in mounts if p.id == m.parent and p.id != m.id), None)
    base = above.point.rstrip("/") if above is not None else ""
    if above is None or not (m.point + "/").startswith(base + "/"):
        return None
    return above.device, above.root.rstrip("/") + m.point[len(base):] or "/"


def seen_mounts(mounts: list[Mount]) -> dict[str, Mount]:
    """{mount point: the mount seen there}: where several are on top of each other (a filesystem on the automount that
    waits for it), the one no other is on, by the kernel's own parents."""
    at: dict[str, list[Mount]] = {}
    for m in mounts:
        at.setdefault(m.point, []).append(m)
    out = {}
    for point, stack in at.items():
        under = {m.parent for m in stack}
        out[point] = next((m for m in reversed(stack) if m.id not in under), stack[-1])
    return out


def kernel_name(host: Host, node: str) -> str | None:
    """The kernel's name (sda2, dm-1) of a device by its node: /dev/sda2, /dev/dm-1, /dev/mapper/NAME, a link to one in
    /dev/disk, or one of a udev rule's own (SYMLINK+="usbkey": /dev/usbkey, a stick with a key was offered for erasing without a
    word of it). None where /sys has none by it."""
    for _ in range(5):                          # (a rule's own can lead to one in /dev/disk)
        name = node.removeprefix("/dev/")
        if name.startswith("mapper/"):
            wanted = name.removeprefix("mapper/")
            return next((k for k, v in dm_names(host).items() if v == wanted), None)
        if "/" not in name and sys_block(host, name) is not None:
            return name
        if not node.startswith("/"):
            return None
        try:
            node = os.path.normpath(os.path.join(os.path.dirname(node), os.readlink(host.sys_path(node))))
        except (OSError, ValueError):
            return None
    return None


def device_of(host: Host, m: Mount) -> str | None:
    """The kernel's name of the block device a mount is on (of a btrfs, the one the mount names)."""
    if re.fullmatch(r"\d+:\d+", m.device) and not m.device.startswith("0:"):
        try:
            return host.sys_path(f"/sys/dev/block/{m.device}").resolve(strict=True).name
        except (OSError, RuntimeError):
            pass
    return kernel_name(host, m.source) if m.source.startswith("/dev/") else None


def all_mounts(host: Host) -> dict[str, Mount]:
    """{mount point: the mount seen there}, from both of the kernel's tables: /proc/self/mountinfo, and /proc/mounts for
    what it has none of (one of them may not be readable: a plain /home was then left out of the encryption checks)."""
    return {**{m.point: m for m in short_table(host)}, **seen_mounts(mount_table(host))}


def add_mount_points(host: Host, devices: list[Device]) -> None:
    """The mount points lsblk listed for no device, from the kernel's mount tables, which it reads too: it can leave them
    null and still exit with success, and a plain /home then went unnoticed beside an encrypted /."""
    shown = {mp for d in devices for mp in d.mountpoints}
    by_name: dict[str, list[Device]] = {}
    for d in devices:
        by_name.setdefault(d.name, []).append(d)
    for point, m in all_mounts(host).items():
        if point in shown:
            continue
        kernel = device_of(host, m)
        name = block_text(host, kernel, "dm/name") if kernel and kernel.startswith("dm-") else kernel
        if name not in by_name and m.source.startswith("/dev/") and (named := find(devices, host, m.source)):
            name = named.name
        for d in by_name.get(name or "", []):
            d.mountpoints.append(point)
            d.fstype = d.fstype or m.fstype


def sys_text(host: Host, path: str) -> str:
    try:
        return (host.read_file(host.sys_path(path)) or "").strip()
    except Exception:  # noqa: BLE001 - sysfs and udev's database are readable; anything else is just not known
        return ""


def there(p: Path) -> bool | None:
    """Whether something is there; None where that can't be told, as in a folder that may not be looked into. Path.exists() ends the
    whole scan over one, and from Python 3.14 on says that nothing is there."""
    try:
        os.stat(p)
        return True
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return None


def _shut(host: Host, kernel: str) -> bool:
    """Whether /sys's folder of a device may not be looked at, or for."""
    return sys_block(host, kernel) is None and None in {there(host.sys_path(f"{base}/{kernel}")) for base in ("/sys/class/block", "/sys/block")}


# the kernel's two lists of the block devices: the whole ones, and those with the partitions
BLOCK_LISTS = ("/sys/block", "/sys/class/block")


def block_text(host: Host, kernel: str, what: str) -> str:
    """What /sys says of a block device ("dm/name", "loop/backing_file"), by whichever of its two lists it is in."""
    return next((t for base in BLOCK_LISTS if (t := sys_text(host, f"{base}/{kernel}/{what}"))), "")


def _dm_uuid(host: Host, kernel: str) -> str | None:
    """What device-mapper says made a layer (CRYPT-LUKS2-…, LVM-…); "" where it says nothing, None where that can't be read."""
    said: str | None = ""
    for base in BLOCK_LISTS:
        path = host.sys_path(f"{base}/{kernel}/dm/uuid")
        try:
            text = (host.read_file(path) or "").strip() if there(path) is not None else None
        except (Unreadable, OSError):
            text = None
        if text:
            return text
        said = None if text is None else said
    return said


def udev_property(host: Host, kernel: str, key: str) -> str:
    """One property of a block device from udev's database (readable without root); "" when it has none."""
    devno = sys_text(host, f"/sys/class/block/{kernel}/dev")
    lines = sys_text(host, f"/run/udev/data/b{devno}").splitlines() if re.fullmatch(r"\d+:\d+", devno) else []
    return next((ln.removeprefix(f"E:{key}=").strip() for ln in lines if ln.startswith(f"E:{key}=")), "")


def sys_blocks(host: Host) -> list[Path] | None:
    """Every whole block device's folder in /sys, dm-0 and loop0 included. None where they can't be listed: that was taken for
    there being none, and what a volume has beside it that only /sys shows (a snapshot, on another drive) was never asked for (the
    review of 90f51be). Both lists are read, and one that the first hasn't got counts by the second (which has the partitions too): with
    /sys/block missing, empty or short of one, a volume with a snapshot on a plain drive passed for encrypted (the review of 43020bf, R7)."""
    lists: list[dict[str, Path] | None] = []
    for base in BLOCK_LISTS:
        try:
            lists.append({p.name: p for p in host.sys_path(base).iterdir()})
        except FileNotFoundError:
            lists.append({})
        except OSError:
            lists.append(None)
    whole, every = lists
    if whole is None and not every or every is None and not whole:
        return None
    found = dict(whole or {})
    for name, p in (every or {}).items():
        if name not in found:
            part = there(p / "partition")
            if part is None:
                return None
            if not part:
                found[name] = p
    return [found[name] for name in sorted(found)]


def sys_block(host: Host, kernel: str) -> Path | None:
    """The folder in /sys of a block device by its kernel name (sda, sda1, dm-0), where there is one."""
    if not kernel or "/" in kernel or kernel.startswith("."):
        return None
    for base in ("/sys/class/block", "/sys/block"):
        p = host.sys_path(f"{base}/{kernel}")
        if there(p):
            return p.resolve()
    return None


def dm_names(host: Host) -> dict[str, str]:
    """dm-0 -> the name lsblk and /dev/mapper know it by ("" when it couldn't be read); none of them where /sys can't be listed
    (sys_blocks)."""
    return {p.name: block_text(host, p.name, "dm/name") for p in sys_blocks(host) or () if p.name.startswith("dm-")}


def loop_file(host: Host, name: str) -> str | None:
    """The file a loop device reads."""
    return block_text(host, name, "loop/backing_file").removesuffix(" (deleted)") or None


def swap_areas(host: Host) -> list[tuple[str, str]]:
    """(its device or file, "partition" or "file") of each swap area in use."""
    out = []
    for line in sys_text(host, "/proc/swaps").splitlines()[1:]:
        f = line.split()
        if f:
            out.append((unescape_mount(f[0]), f[1] if len(f) > 1 else "partition"))
    return out


def add_sysfs_facts(host: Host, devices: list[Device]) -> None:
    """What lsblk's columns leave out, from /sys and udev's database (both readable without root): each
    device-mapper device's DM UUID (dm-verity and dm-integrity are "crypt" to lsblk), each loop device's backing file,
    and a mounted partition's type (ID_PART_ENTRY_TYPE) where the listing didn't ask for it."""
    by_name: dict[str, list[Device]] = {}
    for d in devices:
        by_name.setdefault(d.name, []).append(d)
    blocks = sys_blocks(host)
    for b in (p.name for p in blocks) if blocks is not None else [x for x in by_name if x.startswith("loop")]:
        if b.startswith("dm-"):
            name, uuid = block_text(host, b, "dm/name"), _dm_uuid(host, b)
            for d in by_name.get(name, []):
                d.dm_uuid = uuid or None
                d.unsure |= uuid is None and d.type == "crypt"      # (dm-verity's and dm-integrity's are that to lsblk too)
        elif b.startswith("loop"):
            for d in by_name.get(b, []):
                d.backing_file = loop_file(host, b)
    for d in devices:
        if d.type == "part" and d.parttype is None and d.mountpoints:
            devno = sys_text(host, f"/sys/class/block/{d.name}/dev")
            udev = sys_text(host, f"/run/udev/data/b{devno}") if devno else ""
            m = next((ln[len("E:ID_PART_ENTRY_TYPE="):] for ln in udev.splitlines()
                      if ln.startswith("E:ID_PART_ENTRY_TYPE=")), None)
            d.parttype = m.lower() if m else None
    # listed once under each device it is on: an LVM volume or a RAID over an encrypted drive and a plain one; and one
    # of those devices may be missing from the list, which only the kernel's own (its `slaves`) shows
    mapped = dm_names(host)
    kernel = {name: k for k, name in mapped.items() if name}
    # (lsblk has their names from /sys: one that isn't found there by its name is one that can't be looked at, not one with nothing beside it)
    for d in devices:
        d.unsure |= d.type == "crypt" and d.name not in kernel
    for name, same in by_name.items():
        if same[0].encrypting or same[0].type in ("disk", "part") or not any(d.on_crypt for d in same):
            continue
        missing = _not_listed_under(host, kernel.get(name, name), {d.parent.name for d in same if d.parent})
        if name not in kernel and sys_block(host, name) is None:
            missing.add(None)
        if not all(d.on_crypt for d in same) or False in missing:
            for d in same:
                d.partly_plain = True
        elif None in missing:
            for d in same:
                d.unsure = True
    # and a volume with a snapshot: what is written to it goes on with the volume, and what it had there before to the snapshot's own area
    for name, same in by_name.items():
        if same[0].type not in ("lvm", "dm") or not any(d.on_crypt for d in same):
            continue
        copies = _copied_to(host, kernel[name]) if name in kernel else {None}
        # what lsblk shows of it counts too: /sys can keep one of these to itself
        layers = {d.parent.name for d in same if d.parent and d.parent.name.endswith("-real")}
        snapshots = {x.name for layer in layers for d in by_name[layer] for x in d.children} - {name}
        copies |= {all(d.on_crypt for d in by_name[area]) for s in snapshots for area in {d.parent.name for d in by_name[s] if d.parent} - layers}
        for d in same if copies - {True} else ():
            d.partly_plain |= False in copies
            d.unsure |= False not in copies
    for d in devices:                           # and what is on such a device, unless it is encrypted again there
        if d.parent is not None and not d.encrypting:
            d.partly_plain |= d.parent.partly_plain
            d.unsure |= d.parent.unsure
    groups = spread_members(host)
    for fs in groups:
        members = [d for n in fs.names for d in by_name.get(n, [])]
        if any(d.encrypted for d in members) and not all(d.encrypted for d in members):
            for d in members:
                d.partly_plain = True
        elif fs.unread or any(n not in by_name for n in fs.names):
            for d in members:
                d.unsure = True
    # and one that keeps its journal, or a part of its files, on a device of its own (XFS, ext4)
    mounts = all_mounts(host)
    for d in devices:                                           # one that lsblk alone knows of: an ext4's journal is told all the same
        for point in d.mountpoints if d.fstype else ():
            if point.startswith("/") and point not in mounts:
                mounts[point] = Mount(point, "", d.fstype or "", d.path)
    for mount in mounts.values():
        told = {all(d.encrypted for d in by_name[name]) if name in by_name else encrypts(host, k) if k else None
                for k, name in further_devices(host, mount)}
        for d in devices if told - {True} else ():
            if mount.point in d.mountpoints and d.on_crypt:         # (one that isn't encrypted itself is no part of that)
                d.partly_plain |= False in told
                d.unsure |= False not in told
    # a mounted btrfs the kernel's list has none of (it couldn't be read, or isn't there): on which others it is, isn't known
    known = {n for fs in groups for n in fs.names}
    if any(d.mountpoints and d.name not in known for d in devices):
        kinds = {point: m.fstype for point, m in mounts.items()}
        for d in devices:
            if d.name not in known and any("btrfs" in (d.fstype or "", kinds.get(p, "" if d.fstype else "btrfs"))
                                           for p in d.mountpoints if p.startswith("/")):
                d.unsure = True


# mount options that name a further device of the filesystem's: XFS's journal and its files' own device, reiserfs's journal, ext4's
OWN_DEVICES = ("logdev", "rtdev", "jdev", "journal_path")


def named_beside(m: Mount) -> list[str]:
    """The nodes of the further devices a mount's options name (OWN_DEVICES)."""
    return [node for key, _, node in (o.partition("=") for o in m.options.split(",")) if key in OWN_DEVICES and node.startswith("/")]


def further_devices(host: Host, m: Mount) -> list[tuple[str | None, str]]:
    """(the kernel's name, lsblk's) of each device a filesystem writes to beside the one it is named by: those its options
    name, and an ext4's journal kept apart, which the kernel knows of one that is mounted. (None, "") for one that can't be told,
    or found by its name."""
    kernel = [kernel_name(host, node) for node in named_beside(m)]
    if m.fstype in ("ext3", "ext4") and (own := device_of(host, m)) and (m.device or there(host.sys_path(f"/sys/fs/ext4/{own}")) is not False):
        kernel += _journal_apart(host, own)
    return [(k, (block_text(host, k, "dm/name") if k.startswith("dm-") else k) if k else "") for k in kernel]


def _journal_apart(host: Host, own: str) -> list[str | None]:
    """The device the ext4 on `own` keeps its journal on, where that is another one. The kernel lists the journals in use:
    sda3-8 for one within the filesystem on sda3, sdb1 for a device of its own. Whose that is only the name of its thread says
    (jbd2/sdb1), of which older kernels keep 15 letters, and which is hidden with others' processes (hidepid)."""
    thread = sys_text(host, f"/sys/fs/ext4/{own}/journal_task")
    if thread == "<none>":                      # it has no journal
        return []
    said = sys_text(host, f"/proc/{thread}/comm") if thread.isdigit() else ""
    try:
        used = [p.name for p in host.sys_path("/proc/fs/jbd2").iterdir()]
    except FileNotFoundError:
        used = []
    except OSError:                             # the thread's name says it alone, unless it may be cut short
        used = [] if said.startswith("jbd2/") and len(said) != 15 else [""]
    if any(re.fullmatch(re.escape(own) + r"-\d+", name) for name in used) or said.startswith(f"jbd2/{own}-"):
        return []
    if used == [""]:
        return [None]
    # (a mapped device's own name ends as those within a filesystem do: dm-1)
    apart = [name for name in used if re.fullmatch(r"dm-\d+", name) or not re.search(r"-\d+$", name)]
    if said.startswith("jbd2/"):
        name = said[5:]
        if len(said) == 15:                     # all of it, or cut short: f"jbd2/{own}-" too
            could = [x for x in apart if x.startswith(name)]
            if not could and f"{own}-".startswith(name):
                return []
            return [could[0] if len(could) == 1 and sys_block(host, could[0]) else None]
        return [name if sys_block(host, name) else None]
    # none of those within a filesystem is its own. One with a thread has a journal, wherever: also where /proc shows neither the
    # thread's name nor the list (hidepid, subset=pid), or a list it isn't in; so may one the kernel says nothing of its thread
    if not apart and not thread and there(host.sys_path(f"/sys/fs/ext4/{own}")) is False:
        return []
    return [apart[0] if len(apart) == 1 and thread.isdigit() and sys_block(host, apart[0]) else None]


def _not_listed_under(host: Host, kernel: str, listed: set[str]) -> set[bool | None]:
    """Whether each device the kernel has a device on (its `slaves` in /sys), and lsblk's list doesn't, encrypts what is
    written to it: True, False, None where that can't be told. Empty when lsblk listed them all."""
    real = sys_block(host, kernel)
    if real is None:
        return {None} if _shut(host, kernel) else set()
    try:
        under = sorted(p.name for p in (real / "slaves").iterdir())
    except FileNotFoundError:
        return set()
    except OSError:
        return {None}
    names = {k: block_text(host, k, "dm/name") if k.startswith("dm-") else k for k in under}
    return {encrypts(host, k) for k, name in names.items() if name not in listed}


def _copied_to(host: Host, kernel: str) -> set[bool | None]:
    """Whether each area that takes a copy of what a volume held before it was written to encrypts it (None: can't be told): the
    volume's snapshots', which are on the same layer (NAME-real) as it is, and on an area of their own (NAME-cow) that can be on
    another drive. Nothing under the volume itself shows them. One of these folders that couldn't be read was taken for an empty
    one, and both checks passed (review of 2026-12-29)."""
    out: set[bool | None] = set()

    def links(k: str, folder: str) -> list[str]:
        real = sys_block(host, k)
        if real is None and _shut(host, k):
            out.add(None)
        try:
            return sorted(p.name for p in (real / folder).iterdir()) if real else []
        except FileNotFoundError:
            return []
        except OSError:
            out.add(None)
            return []
    for real in links(kernel, "slaves"):
        if not real.startswith("dm-"):
            continue
        # (LVM's own number for the layer ends as its name does)
        said = [x for x in (block_text(host, real, f"dm/{what}") for what in ("name", "uuid")) if x]
        if not said:
            out.add(None)
        if not any(x.endswith("-real") for x in said):
            continue
        for snapshot in links(real, "holders"):
            out |= {encrypts(host, area) for area in links(snapshot, "slaves") if area != real}
    return out


def encrypts(host: Host, kernel: str, depth: int = 0) -> bool | None:
    """Whether what is written to a block device (by its kernel name) is encrypted on its way to the drive, from /sys
    alone; None when that can't be told."""
    real = sys_block(host, kernel)
    if real is None or depth > 12:
        return None
    uuid = _dm_uuid(host, kernel) if kernel.startswith("dm-") else ""
    if uuid is None:
        return None
    if uuid.upper().startswith("CRYPT-") and not uuid.upper().startswith(NOT_ENCRYPTING_DM):
        return True
    part = there(real / "partition")
    if part is not False:
        return encrypts(host, real.parent.name, depth + 1) if part else None
    try:
        under = sorted(p.name for p in (real / "slaves").iterdir())
    except FileNotFoundError:
        under = []
    except OSError:
        return None
    if not under:                               # a drive; a loop's file, or a layer that names nothing, isn't known
        return None if kernel.startswith(("dm-", "md", "loop", "bcache", "zd")) else False
    got = {encrypts(host, k, depth + 1) for k in under}
    return False if False in got else None if None in got else True


@dataclass(frozen=True)
class Members:
    """The devices of one mounted filesystem that can be spread over several (btrfs, bcachefs)."""
    kernel: frozenset[str] = frozenset()        # as the kernel names them: sda1, dm-0
    names: frozenset[str] = frozenset()         # as lsblk does: sda1, luks-root
    unread: bool = False                        # they couldn't be listed, or one of them couldn't be named


def spread_members(host: Host) -> list[Members]:
    """The devices of every mounted filesystem that can be on several: a btrfs's by /sys (btrfs_members), a bcachefs's by
    the mount table, which names them all (/dev/sda1:/dev/sdb1)."""
    out = btrfs_members(host)
    for source in dict.fromkeys(m.source for m in mount_table(host) if m.fstype == "bcachefs"):
        # (a stick that was pulled out while it was mounted is still named: by the name it had, as a btrfs's is in /sys)
        kernel = [kernel_name(host, node) or (gone.group(1) if (gone := re.fullmatch(r"/dev/([^/]+)", node)) else None)
                  for node in source.split(":")]
        out.append(_members(host, [k for k in kernel if k], None in kernel))
    return out


def _members(host: Host, kernel: list[str], unread: bool = False) -> Members:
    named = {k: block_text(host, k, "dm/name") if k.startswith("dm-") else k for k in kernel}
    return Members(frozenset(kernel), frozenset(n for n in named.values() if n), unread or not all(named.values()) or not kernel)


def btrfs_members(host: Host) -> list[Members]:
    """The devices of every mounted btrfs (/sys/fs/btrfs/<uuid>/devices). lsblk shows a filesystem spread over several
    drives as mounted on one of them only; the others hold it just as much."""
    out: list[Members] = []
    try:
        filesystems = list(host.sys_path("/sys/fs/btrfs").iterdir())
    except FileNotFoundError:
        return out                                          # its btrfs isn't loaded, if none is mounted (add_sysfs_facts)
    except OSError:
        return [Members(unread=True)]
    for fs in filesystems:
        try:
            kernel = [x.name for x in (fs / "devices").iterdir()]
        except (FileNotFoundError, NotADirectoryError):
            continue                                        # /sys/fs/btrfs/features
        except OSError:
            out.append(Members(unread=True))
            continue
        out.append(_members(host, kernel))
    return out


def read_partitions(host: Host) -> list[Device]:
    """The same listing with each device's size, partition type and filesystem UUID."""
    r = host.run("lsblk", "-J", "-b", "-o", COLUMNS_PARTITIONS)
    if r.missing:
        raise LsblkError("lsblk is not installed")
    if not r.ok:
        raise LsblkError(f"lsblk failed: {r.stderr.strip()[:200]}")
    try:
        devices = parse_lsblk(r.stdout)
    except (ValueError, AttributeError) as e:
        raise LsblkError(f"could not parse lsblk output: {e}") from e
    add_mount_points(host, devices)
    return devices


def disk_of(d: Device) -> Device:
    while d.parent is not None:
        d = d.parent
    return d


def descendants(d: Device) -> list[Device]:
    return [x for c in d.children for x in [c, *descendants(c)]]


def boot_stick(d: Device) -> bool:
    """The drive holds an installer or boot image (a hybrid ISO, Ventoy): it is for booting."""
    disk = disk_of(d)
    return any(x.is_image or x.label in BOOT_STICK_LABELS for x in [disk, *descendants(disk)])


def luks_devices(devices: list[Device]) -> list[Device]:
    """The LUKS containers behind every open dm-crypt mapping (what `cryptsetup luksDump` reads)."""
    out: dict[str, Device] = {}
    for d in devices:
        if d.type == "crypt" and d.parent is not None and d.parent.fstype == "crypto_LUKS":
            out.setdefault(d.parent.path, d.parent)
    return list(out.values())


def find(devices: list[Device], host: Host, node: str) -> Device | None:
    """The lsblk device for a device node as the kernel names it in /proc/swaps or
    /sys/power/resume: /dev/sda2, /dev/dm-1 (looked up in /sys/block), /dev/mapper/name."""
    name = node.removeprefix("/dev/").removeprefix("mapper/")
    if name.startswith("dm-"):
        try:
            name = block_text(host, name, "dm/name") or name
        except Exception:  # noqa: BLE001 - unreadable sysfs: keep the kernel name
            pass
    return next((d for d in devices if d.name == name), None)


def holding(devices: list[Device], path: str) -> Device | None:
    """The device whose mounted filesystem contains `path` (longest mountpoint wins)."""
    best, best_len = None, -1
    for mp, d in mounted(devices):
        if (path == mp or path.startswith(mp.rstrip("/") + "/")) and len(mp) > best_len:
            best, best_len = d, len(mp)
    return best


def mounted(devices: list[Device]) -> list[tuple[str, Device]]:
    """(mountpoint, device) for every mounted filesystem, swap excluded."""
    return [(mp, d) for d in devices for mp in d.mountpoints if mp.startswith("/")]


@dataclass
class FdeAssessment:
    value: str | None                       # 'none' | 'partial' | 'full', None if it can't be told
    root: Device | None = None
    unencrypted: list[str] = field(default_factory=list)   # mountpoints holding data, not encrypted
    reason: str = ""
    mixed_root: bool = False                 # 'partial' because / itself is only partly encrypted
    unsure: list[str] = field(default_factory=list)        # mountpoints holding data, of which that can't be told


def holds_data(devices: list[Device], d: Device, mp: str) -> bool:
    """Whether a mounted filesystem holds anyone's data: not a boot or EFI system partition (by where it is mounted or
    by its partition type, an ESP mounted elsewhere included), a recovery partition, a removable drive or a read-only
    image; a loop device's data is where its file is, and counts only when that isn't encrypted (Waydroid's ext4
    image on the encrypted root is as encrypted as the root)."""
    if mp in BOOT_MOUNTS or d.removable or d.is_image or mp.startswith("/sysroot/ostree/"):
        return False
    if (d.parttype or "") in NOT_DATA_PARTTYPES or NOT_DATA_MOUNTS.get(mp) == d.fstype:
        return False
    if d.type == "loop" and d.backing_file:
        host_fs = holding(devices, d.backing_file)
        return host_fs is None or host_fs is d or not host_fs.encrypted
    return True


def plain_data_mounts(devices: list[Device]) -> list[str]:
    """The mounted filesystems holding data that aren't encrypted."""
    return sorted({mp for mp, d in mounted(devices) if not d.encrypted and not (d.unsure and d.on_crypt) and holds_data(devices, d, mp)})


def unsure_data_mounts(devices: list[Device]) -> list[str]:
    """Those spread over several devices of which some couldn't be read: whether all are encrypted isn't known."""
    return sorted({mp for mp, d in mounted(devices) if d.unsure and d.on_crypt and holds_data(devices, d, mp)})


def assess_fde(devices: list[Device]) -> FdeAssessment:
    """'none' if / is not on dm-crypt; 'partial' if / is but another fixed, mounted data
    filesystem isn't (boot partitions, removable drives and read-only images don't count), or
    / is one btrfs over several devices and only some of them are; 'full' otherwise. None when / isn't a
    block device lsblk knows (a container, ZFS or bcachefs native encryption): the app can't tell, so it
    doesn't guess."""
    mounts = mounted(devices)
    # ostree systems (Fedora Silverblue, Kinoite, Bazzite...) mount the real root at /sysroot; / is a composefs overlay
    roots = [d for mp, d in mounts if mp == "/"] or [d for mp, d in mounts if mp == "/sysroot"]
    if not roots:
        return FdeAssessment(None, reason="/ is not on a block device lsblk reports (container, ZFS, or similar)")
    root = roots[0]
    if not root.encrypted and root.fstype in NATIVE_ENCRYPTION_FSTYPES:
        return FdeAssessment(None, root, reason=f"/ is {root.fstype}, whose own encryption lsblk can't see")
    plain = plain_data_mounts(devices)
    if root.partly_plain:
        return FdeAssessment("partial", root, plain, "/ is spread over several devices, and not all of them are encrypted",
                             mixed_root=True)
    if root.unsure and root.on_crypt:
        return FdeAssessment(None, root, plain, "what / is on couldn't all be read, so whether all of it is encrypted can't be told")
    if not root.encrypted:
        return FdeAssessment("none", root, ["/"], "/ is not on an encrypted (dm-crypt) device")
    if plain:
        return FdeAssessment("partial", root, plain, "/ is encrypted; some other mounted filesystems are not")
    unsure = unsure_data_mounts(devices)
    if unsure:
        return FdeAssessment(None, root, [], f"/ is encrypted, but what {', '.join(unsure)} is on couldn't all be read, so "
                                             "whether all of it is encrypted can't be told", unsure=unsure)
    return FdeAssessment("full", root, [], "/ and every other fixed data filesystem are encrypted")
