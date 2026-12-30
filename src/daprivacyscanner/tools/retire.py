"""Retire a drive (docs/TECHNICAL.md, Tools): erasing a whole drive before it is sold, given away or thrown out.
Commands only, for the user to run: the app erases nothing itself, and shows the commands only once
the user has typed the drive's name.

What works depends on the drive, and the guide says so plainly:

- A hard disk (rotational, and known to be one): one full overwrite works, apart from sectors the
  drive has remapped; ATA Secure Erase reaches those too. Rule 8's exception: overwriting is offered
  for hard disks and nothing else. Drive-managed SMR disks hide a translation layer, so even an
  overwrite may leave old copies: they don't say so, and the guide names the models known to be SMR.
- An SSD or NVMe drive: the firmware's own erase (ATA Secure Erase or Sanitize, NVMe sanitize or
  format) can be used, but never as proof: published tests (Wei et al., FAST 2011, and later ones)
  found drives that left data behind. Crypto-erase is the honest strong option for a drive that was
  encrypted from the start (`cryptsetup erase` destroys the keyslots). Physical destruction for one
  that held secrets and wasn't.
- USB sticks and SD cards: there is no reliable erase.
- A virtual disk: erasing it from inside says nothing about where the host keeps it.

Refused for a drive that holds the running system (/, /boot, /home, swap in use), as lsblk lists it and as the
kernel's own mount table and /sys say (backing.py): lsblk can leave a drive or a part of one out and still exit
with success. No commands either for a drive it didn't list whole, and none for any when which drives the system
runs from can't be told. What the app read is not the last word: every command that erases runs only after `wipefs -n`,
which opens the drive as its only user and changes nothing, and which the kernel refuses while anything on the drive is
in use (a mount, swap, an open LUKS volume, LVM, RAID, any drive of a btrfs: checked on Fedora 45 with simulated drives).

A drive with something mounted gets unmounting as its first step, with what the kernel says is on it: also a mount on a
file or a folder of it, or in one. A RAID and a volume group start again by themselves as soon as a command has opened a
drive for writing (udev), so their mark is taken off the drive before the rest. What is on this drive and on others too
(a mirror, a volume group) is said first, and its encryption keys are never destroyed: they are the others' as well. A
volume group with volumes on other drives, the system's perhaps, stays as it is but for this drive, which is taken out of
it (lvremove, vgreduce: vgchange -an turns off nothing while one of its volumes is in use; checked on Fedora 45). ATA's "frozen" security state, enhanced erase and
Sanitize, and NVMe's sanitize and format capabilities come from the helper's erase_facts (identify data, read-only)
when the user grants administrator access."""

from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass, field

from .. import blockdev
from ..backing import Backing, INSIDE, PERHAPS, UNSEEN, Place, left_out, system_point
from ..blockdev import Mount
from ..guide import Guide, Step
from ..host import Host, Unreadable

VIRTUAL_VENDORS = ("QEMU", "VBOX", "VMware", "Msft", "Xen", "Red Hat")
# Hard disks their makers list as drive-managed SMR (they don't say so themselves). VERIFY against the
# makers' current lists (WD, Seagate and Toshiba published theirs in 2020) before adding to it.
DM_SMR = re.compile(r"WD(20|30|40|60)EFAX|WD(20|40|60)EZAZ|WD(10|20)SPZX|ST(2000|4000|5000|6000|8000)DM00[4-8]|"
                    r"ST(1000|2000)LM0(48|49)|ST(2000|4000|5000)LM0(07|15|24)|HDWD(220|240|260)|DT02ABA", re.I)

KIND_TITLE = {"hdd": "Hard disk", "ssd": "SSD", "nvme": "NVMe SSD", "flash": "USB stick or card reader",
              "card": "SD card", "emmc": "Built-in flash (eMMC)", "usb-disk": "External USB disk",
              "virtual": "Virtual disk", "unknown": "Drive"}


class Refused(Exception):
    pass


@dataclass
class Disk:
    name: str
    model: str = ""
    serial: str = ""
    size: int = 0
    transport: str = ""
    rotational: bool | None = None
    removable: bool = False
    zoned: str = "none"
    kind: str = "unknown"
    system: list[str] = field(default_factory=list)       # what of the running system it holds
    mounted: list[str] = field(default_factory=list)      # other mount points on it
    open_crypt: list[str] = field(default_factory=list)   # LUKS volumes on it that are open
    volume_groups: list[str] = field(default_factory=list)  # LVM volume groups active on it
    luks: list[str] = field(default_factory=list)         # partitions (or the disk) that are LUKS
    plain: list[str] = field(default_factory=list)        # partitions with a filesystem that isn't encrypted
    smr: bool = False                                     # known drive-managed SMR model
    wwn: str = ""                                         # its World Wide Name, where udev knows one
    by_id: str = ""                                       # its lasting name, /dev/disk/by-id/…, where it has one
    parts_by_id: dict[str, str] = field(default_factory=dict)   # its partitions' (/dev/sdb1 -> /dev/disk/by-id/…-part1)
    unread: str = ""                                      # why what is on it isn't all known: no commands then
    tree: list[blockdev.Device] = field(default_factory=list, repr=False)       # what lsblk listed of it
    mounts: list[Mount] = field(default_factory=list, repr=False)    # every mount on it, as the kernel says, in order
    siblings: list["Disk"] = field(default_factory=list, repr=False)     # NVMe: the other namespaces of the same drive
    also_on: dict[str, list[str]] = field(default_factory=dict)          # what is on it and on other drives too: those drives
    maybe_shared: dict[str, list[str]] = field(default_factory=dict)     # what may be: the commands that say so (_ASK_WHOSE)
    needed: list[str] = field(default_factory=list)       # what other encrypted volumes may need of it: a key, a header (_needed)
    crypttab_shut: list[str] = field(default_factory=list)  # /etc/crypttab, or the start-up image's, can only be read by root
    keys_shut: list[str] = field(default_factory=list)    # files crypttab names that only root can say the place of
    keys_apart: dict[str, str] = field(default_factory=dict)             # an open encrypted volume's device whose header lsblk
    # doesn't show there: that volume (its keys are kept apart, or what is on it couldn't be read)
    groups: dict[str, "Group"] = field(default_factory=dict, repr=False)    # its volume groups that are on others too

    @property
    def path(self) -> str:
        return f"/dev/{self.name}"

    @property
    def dev(self) -> str:
        """What the commands name it by: its /dev/disk/by-id name, which no other drive takes when this one is
        unplugged, after a suspend or a restart (sdb is whichever drive came second), else its /dev name."""
        return self.by_id or self.path

    def stable(self, part: str) -> str:
        return self.parts_by_id.get(part, part)

    @property
    def controller(self) -> str:
        """NVMe: the device sanitize is sent to. nvme-cli takes a namespace's block device for the controller's
        commands too, so its by-id name where it has one; else the controller's, /dev/nvme0 for nvme0n1."""
        if self.kind != "nvme":
            return self.dev
        return self.by_id or "/dev/" + re.sub(r"n\d+$", "", self.name)

    def to_dict(self) -> dict:
        return {"name": self.name, "path": self.path, "model": self.model, "serial": self.serial, "size": self.size,
                "transport": self.transport, "rotational": self.rotational, "removable": self.removable,
                "zoned": self.zoned, "kind": self.kind, "kind_title": KIND_TITLE[self.kind], "system": self.system,
                "mounted": self.mounted, "open_crypt": self.open_crypt, "volume_groups": self.volume_groups,
                "luks": self.luks, "plain": self.plain, "smr": self.smr, "blocked": blocked(self), "wwn": self.wwn,
                "by_id": self.by_id, "identity": identity(self), "keys_shut": self.keys_shut}


def blocked(d: Disk) -> str:
    unseen = [s.partition(PERHAPS)[0] for s in d.system if s.endswith(PERHAPS + UNSEEN)]
    if unseen and len(unseen) == len(d.system):     # (nothing the user could unmount)
        return (f"A filesystem on this drive ({', '.join(unseen)}) is in use where the app can't see it: in a container or a sandboxed app, or "
                "by what started this computer. Close those, or restart the computer, and choose the drive again. If it is still in use "
                "after that, the running system needs it: erase it from another computer, or from a live USB.")
    inside = [s.partition(PERHAPS)[0] for s in d.system if s.endswith(PERHAPS + INSIDE)]
    if inside and all(PERHAPS in s for s in d.system):      # (nor unmount)
        away = list(dict.fromkeys(m.group(1) if (m := re.search(r", a link into (.+), which isn't mounted now$", s)) else s.partition(",")[0] for s in inside))
        return (f"This drive may hold a part of the running system ({', '.join(d.system)}): an encrypted volume, a RAID or a volume group, say. "
                f"If there is one, open it, or mount {_listed(away)}, and choose the drive again.{_not_active(d)} If there is none, or the computer does without "
                f"{'it' if len(away) == 1 else 'them'}, take the line of {_listed(away)} out of /etc/fstab (or the unit out of systemd's).")
    if d.system and all(PERHAPS in s for s in d.system):
        points = " ".join(f"sudo umount {shlex.quote(p)};" for p in d.mounted).rstrip(";")
        return (f"This drive may hold a part of the running system ({', '.join(d.system)}). If it doesn't, unmount it"
                + (f" ({points})" if points else "") + " and choose it again: the system uses nothing on a drive that isn't mounted.")
    if d.system:
        return (f"This drive holds the running system ({', '.join(d.system)}): it can't be erased while the computer "
                "runs from it. Erase it from another computer, or from a live USB.")
    return d.unread


def _not_active(d: Disk) -> str:
    """How to see whether something is in a volume of LVM's that isn't active, which only root can list, where that can be on the drive."""
    return (" (LVM's volumes on it, also those that aren't active: sudo lvs -a -o +devices lists them, and sudo vgchange -ay starts them all.)"
            if any(x.fstype == "LVM2_member" for x in d.tree) else "")


def _sys(host: Host, path: str) -> str:
    try:
        return (host.read_sys(path) or "").strip()
    except Unreadable:
        return ""


def _udev(host: Host, name: str, key: str) -> str:
    """One property of the device from udev's database (readable without root)."""
    devno = blockdev.block_text(host, name, "dev")
    if re.fullmatch(r"\d+:\d+", devno):
        m = re.search(rf"^E:{key}=(.+)$", _sys(host, f"/run/udev/data/b{devno}"), re.M)
        if m:
            return m.group(1).strip()
    return ""


def _serial(host: Host, name: str) -> str:
    """From udev's database, or the NVMe controller's own file."""
    return _udev(host, name, "ID_SERIAL_SHORT") or blockdev.block_text(host, name, "device/serial")


BY_ID = "/dev/disk/by-id"
BUSES = ("ata-", "nvme-", "scsi-", "usb-", "mmc-", "virtio-", "ieee1394-", "memstick-")


def by_id_names(host: Host) -> dict[str, list[str]]:
    """Device name -> its names in /dev/disk/by-id (udev's links, which follow the drive, not the order it came in)."""
    out: dict[str, list[str]] = {}
    try:
        entries = sorted(host.sys_path(BY_ID).iterdir())
    except OSError:
        return out
    for e in entries:
        try:
            target = os.readlink(e)
        except OSError:
            continue
        out.setdefault(os.path.basename(target), []).append(e.name)
    return out


def _lasting(names: list[str], serial: str) -> str:
    """The by-id name to show: one naming its bus, model and serial (ata-Samsung_SSD_870_EVO_1TB_S6PN…) before a
    World Wide Name or an EUI, which say nothing a person can check against the label."""
    whole = [n for n in names if not re.search(r"-part\d+$", n)]

    def rank(n: str) -> tuple:
        return (0 if serial and serial in n and n.startswith(BUSES) and ".eui" not in n else
                1 if n.startswith(BUSES) and not n.startswith(("nvme-eui.", "nvme-nvme.")) else 2, n)
    return min(whole, key=rank) if whole else ""


def _kind(host: Host, d: Disk, vendor: str) -> str:
    if d.name.startswith(("vd", "xvd")) or d.transport == "virtio" or vendor.startswith(VIRTUAL_VENDORS) \
            or d.model.startswith(("QEMU", "VBOX", "VMware Virtual", "Virtual disk")):
        return "virtual"
    if d.name.startswith("mmcblk"):
        return "card" if blockdev.block_text(host, d.name, "device/type") == "SD" else "emmc"
    if d.name.startswith("nvme"):
        return "nvme"
    if d.transport == "usb":
        if d.removable:
            return "flash"
        return "usb-disk" if d.rotational is not False else "ssd"
    if d.rotational is True:
        return "hdd"
    if d.rotational is False:
        return "ssd"
    return "unknown"


def spread_mounts(host: Host, devices: list[blockdev.Device]) -> dict[str, list[str]]:
    """Device name (as lsblk names it) -> the mount points of the filesystem it belongs to, for every device of a
    mounted btrfs or bcachefs (blockdev.spread_members); [] where none of its devices is listed with one."""
    out: dict[str, list[str]] = {}
    for fs in blockdev.spread_members(host):
        mps = sorted({mp for d in devices if d.name in fs.names for mp in d.mountpoints if mp.startswith("/")})
        for n in fs.names:
            out[n] = mps
    return out


def _system(host: Host, where: Backing) -> dict[str, set[str]]:
    """{drive: what of the running system is on it}, from the kernel's mount table and /sys. Refused when which
    drives those are can't be told: the commands could then be for one of them."""
    def refuse(why: str) -> Refused:
        return Refused(f"Which drives this system runs from couldn't be told ({why}), so the app gives no commands to "
                       "erase any: try again.")
    if any(fs.unread for fs in where.spread):
        raise refuse("the drives one of its filesystems is spread over couldn't all be read")
    on, doubts = where.system(str(host.home))
    if doubts:
        raise refuse("; ".join(doubts))
    return on


# what can be spread over several drives, and what says which: no unprivileged command does while it isn't in use. (A ZFS
# pool in use is in zpool's status, one that isn't in what it could import.)
_ASK_WHOSE = {"btrfs": ["sudo btrfs filesystem show {}"], "bcachefs": ["sudo bcachefs show-super {}"],
              "zfs_member": ["sudo zpool status -LP", "sudo zpool import"], "linux_raid_member": ["sudo mdadm --examine {}"],
              "bcache": ["sudo bcache-super-show {}"], "jbd": ["sudo dumpe2fs -h {}", "lsblk -o PATH,UUID,MOUNTPOINTS"],
              "xfs_external_log": ["grep -rs logdev= /etc/fstab /etc/systemd/system /proc/self/mounts", "lsblk -o PATH,FSTYPE,UUID,MOUNTPOINTS"]}
# what only helps a filesystem that is on another drive: its step's title, and how to tell
_HELPS = {
    "jbd": ("See whose journal it holds", (
        "is made to hold the journal of an ext4 filesystem on another drive: what was written to that one last. If the first command shows "
        "\"Journal users\", that filesystem still needs it (the second lists each one by that number). Unmount it, give it a journal of its "
        "own (sudo e2fsck -f DEVICE, sudo tune2fs -O ^has_journal DEVICE, sudo tune2fs -j DEVICE), and mount it again before you go on.")),
    "xfs_external_log": ("See whose journal it holds", (
        "is made to hold the journal of an XFS filesystem on another drive: what was written to that one last, and it can't be mounted "
        "without it. The first command shows where that filesystem is named (logdev= names this one). Mount it and copy what you want to "
        "keep from it, or, once it is unmounted, give it another partition of the same size for its journal (sudo xfs_repair -L -l "
        "NEW-PARTITION DEVICE, and that partition after logdev=) before you go on.")),
    "bcache": ("See what it is a cache for", (
        "is a part of bcache: a cache for other drives, or a drive that has one. If the command says \"cache device\", what was written to "
        "those drives last may be on this one only: with all of them connected, detach it from each (echo 1 | sudo tee "
        "/sys/block/bcache0/bcache/detach) and wait until its state there is \"no cache\". If it says \"backing device\", what is on "
        "this drive can be read whole only together with its cache: copy what you want to keep first."))}


@dataclass
class Group:
    """An LVM volume group with volumes on other drives beside this one."""
    volumes: list[str]                          # those on this drive, as lvremove takes them (group/volume)
    parts: list[str]                            # what of this drive it is on, by lsblk's names


def _spread(d: Disk, host: Host, devices: list[blockdev.Device], where: Backing) -> None:
    """What of the drive's layers is on other drives too (`also_on`), and its volume groups that are on others
    (`groups`), from /sys. One with a volume that is partly here and partly elsewhere, beside volumes that are only
    elsewhere, can't be taken apart by commands the app knows: said, and none given (`unread`)."""
    kernel = {name: k for k, name in blockdev.dm_names(host).items()}
    listed = {top.name: {x.name for x in blockdev.descendants(top)} for top in devices if top.type == "disk" and top.parent is None}

    def others(name: str) -> list[str] | None:
        """The other drives a layer is on, by /sys and by lsblk, which lists it under each; None when that can't be told."""
        k = kernel.get(name, name)
        on = where.device(k)
        if on is None and blockdev.sys_block(host, k) is not None:
            return None                         # (one /sys has no more was closed a moment ago)
        return sorted(((on or set()) | {top for top, layers in listed.items() if name in layers}) - {d.name})
    for x in d.tree[1:]:                        # each by itself: a partition of a RAID is on all its drives as the RAID is
        on = others(x.name)
        if on is None or x.fstype == "crypto_LUKS" and blockdev.sys_block(host, kernel.get(x.name, x.name)) is None:
            d.unread = d.unread or (f"Which drives {x.name}, on this drive, is on couldn't be read, so the app gives no "
                                    "commands to erase it: try again.")
        elif on:
            d.also_on[x.name] = on
    known: set[str] = set()
    for pool in where.groups():
        known |= pool
        elsewhere = sorted(set().union(*(where.device(k) or set() for k in pool)) - {d.name})
        for x in d.tree:
            if elsewhere and kernel.get(x.name, x.name) in pool:
                d.also_on.setdefault(x.name, elsewhere)
    d.maybe_shared = {x.name: [c.format(shlex.quote(d.stable(x.path))) for c in _ASK_WHOSE[x.fstype]] for x in d.tree
                      if x.fstype in _ASK_WHOSE and not x.children and x.name not in d.also_on and kernel.get(x.name, x.name) not in known}
    d.unread = d.unread or _keys_of_another(d, host, devices, where)
    if not d.unread:
        _needed(d, host, devices, where)
    volumes = {x.name for x in devices if x.type == "lvm"}
    for group in sorted({volume_group(x.name) for x in d.tree if x.type == "lvm"}):
        here = [x.name for x in d.tree if x.type == "lvm" and volume_group(x.name) == group]
        if not any(volume_group(v) == group and v not in here for v in volumes):
            continue                            # all of it is closed here, whatever it is on
        shared = [v for v in here if v in d.also_on]
        if shared:
            first = next((v for v in shared if _visible(host, kernel.get(v, v))), shared[0])
            v = logical_volume(first)
            # (the deepest physical volume it is on: LVM's own layers, a mirror's or a cache's, are between them)
            part = d.stable(next((x for x in reversed(d.tree) if x.fstype == "LVM2_member" and any(
                y.name == first for y in blockdev.descendants(x))), d.tree[0]).path)
            raid = next((x for x in d.tree if _raid(x) and any(y.name == first for y in blockdev.descendants(x))), None)
            d.unread = d.unread or (
                f"The volume {v} is on this drive and on {_listed(d.also_on[first])}, in a volume group with others in use, "
                "so the app gives no commands to erase this drive yet. " + (
                    f"Take this drive out of the RAID first (sudo mdadm {raid.path} --fail {raid.parent.path} --remove "
                    f"{raid.parent.path}: a mirror goes on without it)" if raid and raid.parent else
                    f"Move what is here to the group's other drives (sudo pvmove {part}), or take this drive out of a mirror (sudo "
                    f"lvconvert -m0 {v} {part}) or a cache (sudo lvconvert --uncache {v})") + ", then choose the drive again.")
            continue
        visible = [v for v in reversed(here) if _visible(host, kernel.get(v, v))]       # the others are LVM's own, under one of these
        parts = [x.name for x in d.tree if x.fstype == "LVM2_member" and any(
            y.type == "lvm" and volume_group(y.name) == group for y in blockdev.descendants(x))]
        d.groups[group] = Group([logical_volume(v) for v in dict.fromkeys(visible)], list(dict.fromkeys(parts)))


def _visible(host: Host, kernel: str) -> bool:
    """Whether a volume of LVM's is one its commands take, not a layer of its own (a mirror's leg, a pool's data)."""
    return bool(re.fullmatch(r"(LVM-\w{64})?(-pool)?|LVM-\w{0,63}", blockdev.block_text(host, kernel, "dm/uuid")))


_OPEN_LUKS = re.compile(r"CRYPT-LUKS\d-([0-9a-f]{32})-", re.I)


def _headers_apart(host: Host, devices: list[blockdev.Device]) -> dict[str, str]:
    """The number of each open LUKS volume that isn't on what holds its header, by lsblk -> its name. (The number is its
    header's, wherever that is.)"""
    opened = {}
    for name, k in ((name, k) for k, name in blockdev.dm_names(host).items() if name):
        number = _OPEN_LUKS.match(blockdev.block_text(host, k, "dm/uuid"))
        if number and not any(x.fstype == "crypto_LUKS" and any(y.name == name for y in blockdev.descendants(x)) for x in devices):
            opened[number.group(1).lower()] = name
    return opened


def _luks_number(host: Host, kernel: str) -> str:
    """The number in the LUKS header on a device, by udev; "" when it doesn't say."""
    return blockdev.udev_property(host, kernel, "ID_FS_UUID").replace("-", "").lower()


def _needed(d: Disk, host: Host, devices: list[blockdev.Device], where: Backing) -> None:
    """What encrypted volumes on other drives may need of this one, as far as it is known (`needed`): a key file
    /etc/crypttab names, the header of an open volume that is nowhere to be seen; and whether crypttab can't be read."""
    lines, d.crypttab_shut = where.volumes()
    empty = len(d.tree) == 1 and not d.tree[0].fstype       # nothing on it that has a name: a key can be, as it is, and nothing shows that
    told: set[tuple[str, ...]] = set()
    for said, f in where.opening(lines):
        on = where.volume(f[1])
        if on and on <= {d.name}:
            continue                            # all of it is on this drive
        whose = f"{f[0]}, an encrypted volume{_apart(on, d)}, is opened with a "
        which = where.volume_is(f)
        if not empty:                           # (a header has a name, and a blank drive nothing that has one)
            for option in _header_options(f):
                if where.place(option).lost and (which, option) not in told:
                    told.add((which, option))
                    d.needed.append(f"{whose}header kept apart from it, which holds its keys and couldn't be found ({option}, in {said}). Look "
                                    "for it on this drive, and copy it to another one if it is there.")
        for named in ("".join(f[2:3]), *_key_files(f)):
            if (which, named) in told or not which and any(k[1:] == (named,) for k in told):
                continue                            # by crypttab and by the kernel's command line
            told.add((which, named))
            key = where.place(named) if named and not where.beside(f[1], named) else Place()
            if d.name in key.on:
                d.needed.append(f"{whose}key on this drive ({said} names it: {named}). Copy that key to another drive and change that, "
                                "or make sure that its passphrase opens it.")
            elif empty:
                continue                            # no file is on it
            elif waiting := [p for p, later in key.waiting.items() if later.may_be_on(d.name)]:
                first = key.waiting[waiting[0]]
                d.needed.append(f"{whose}key in {named} ({said} names it), and " + (
                    f"{waiting[0]} is a folder {first.by} makes of others, without saying on which drives they are: this may be one. Copy that "
                    "key to another drive and change that, or make sure that its passphrase opens the volume." if first.by else
                    f"{waiting[0]}, which isn't mounted now, {'is' if first.is_on(d.name) else 'may be'} on this drive. Mount it ({first.how}), and "
                    "if the key is there, copy it to another drive and change that, or make sure that its passphrase opens the volume."
                    + ("" if first.is_on(d.name) else _not_active(d))))
            elif key.shut:
                d.keys_shut.append(named)
                d.needed.append(f"{whose}key in {named} ({said} names it), and only the administrator can tell where that is: a link there "
                                "can lead to this drive. If it does, copy the key to another drive and change that, or make sure that its "
                                "passphrase opens the volume.")
            elif key.lost:
                d.needed.append(f"{whose}key that couldn't be found ({named}, in {said}). If it is on this drive, copy it to another one, or "
                                "make sure that its passphrase opens the volume.")
    if empty:
        return
    kernel = {name: k for k, name in blockdev.dm_names(host).items()}
    for m, part in _parts_apart(d, host, where):
        d.needed.append(f"The filesystem on {m.source} ({m.point}) keeps a part of its files, or its journal, on {part}, on this drive (its mount "
                        "options say so): without it, that filesystem can't be used. Copy what you want to keep from it first.")
    known = {_luks_number(host, kernel.get(x.name, x.name)) for x in devices if x.fstype == "crypto_LUKS"}
    for number, volume in _headers_apart(host, devices).items():
        on = where.device(kernel[volume])
        if number not in known and not (on and on <= {d.name}):
            d.needed.append(f"{volume}, an open encrypted volume{f' on {_listed(sorted(on))}' if on else ''}, has its keys (its LUKS header) "
                            "kept apart from it, and nothing says where. If they are in a file on this drive, copy that to another one.")


def _parts_apart(d: Disk, host: Host, where: Backing) -> list[tuple[Mount, str]]:
    """(a filesystem that is on another drive, mounted now or named to be; the device on this drive) for each that an option of
    its own says keeps a part here (rtdev=, logdev=): nothing on this drive may show that, lsblk having no name for it."""
    mine = {x.name: x for x in d.tree}
    out: list[tuple[Mount, str]] = []
    for m in [*where.mounts, *where.not_mounted()]:
        if not m.source or not any(f"{o}=" in m.options for o in blockdev.OWN_DEVICES):
            continue                            # nothing apart
        of = where.volume(m.source)
        if of and of <= {d.name}:
            continue                            # all of it here
        for _, name in blockdev.further_devices(host, m):
            if name in mine and mine[name].fstype not in _HELPS and not any((x.source, on) == (m.source, name) for x, on in out):
                out.append((m, name))           # (once, wherever it is mounted)
    return out


def _keys_of_another(d: Disk, host: Host, devices: list[blockdev.Device], where: Backing) -> str:
    """Why the drive can't be erased: it holds the keys of an encrypted volume that is on another one (a detached LUKS
    header, on a stick that starts the computer say), or may. An open volume's own number is its header's, wherever
    that is; a closed one's header is where /etc/crypttab says."""
    kernel = {name: k for k, name in blockdev.dm_names(host).items() if name}
    luks = [x for x in d.tree if x.fstype == "crypto_LUKS"]

    def keeps(x: str, volume: str, on: set[str] | None, line: str = "") -> str:
        if on and on <= {d.name}:               # (no drive at all is another place: a share)
            return ""                           # all of it is on this drive
        return (f"{x}, on this drive, holds the encryption keys of {volume} (a detached LUKS header), an encrypted volume{_apart(on, d)}: without them, what is there can never be opened "
                "again, so the app gives no commands to erase this drive. Move the header to another drive first, open the volume with "
                f"it there, and delete the one here.{line}")
    opened = _headers_apart(host, devices)
    for x in luks:
        own = _luks_number(host, kernel.get(x.name, x.name))
        volume = opened.get(own, "") if own else ""
        why = keeps(x.name, volume, where.device(kernel[volume])) if volume else ""
        if not own and opened and not x.children:
            why = (f"An encrypted volume that is open ({_listed(sorted(opened.values()))}) has its keys kept apart from it, and whether "
                   f"{x.name}, on this drive, is where couldn't be read, so the app gives no commands to erase it: try again.")
        if why:
            return why
    mine = {kernel.get(x.name, x.name): x for x in d.tree}
    for said, f in where.opening(where.volumes()[0]):
        for option in _header_options(f):
            if where.beside(f[1], option):
                continue                        # they go together
            place = where.place(option)
            part = mine.get(place.device or "")
            if part and part.fstype not in (None, "", "crypto_LUKS"):
                continue                        # there is something else there now: the line is an old one
            volume_on = where.volume(f[1])
            holds = len(d.tree) > 1 or bool(d.tree and d.tree[0].fstype)
            if place.shut and holds and not (volume_on and volume_on <= {d.name}):
                d.keys_shut.append(option)
                return (f"The encryption keys of {f[0]} (its LUKS header), an encrypted volume"
                        f"{_apart(volume_on, d)}, are in {option} ({said} says so), and "
                        + ("where that is couldn't be told" if host.privileged else "only the administrator can tell where that is")
                        + ": a link there can lead to this drive. Without them, that volume can never be opened again, so the app gives no "
                        "commands to erase this drive yet. " + (
                            f"Say in that line where the header really is (sudo realpath {shlex.quote(option)})" if host.privileged else
                            "Choose “Look where they are”, which reads that and changes nothing") + ". (If the volume isn't used any more, take "
                        f"it out of {said} instead.)")
            for point, later in place.waiting.items():
                if later.may_be_on(d.name, unknown=holds) \
                        and not (volume_on and volume_on <= {d.name}):
                    where_it_is = (f"{point} is a folder {later.by} makes of others, without saying on which drives they are: this may be one"
                                   if later.by else f"{point}, which isn't mounted now, {'is' if later.is_on(d.name) else 'may be'} on this drive")
                    first = ("Copy the header to a folder on another drive, say so in that line" if later.by else f"Mount it ({later.how})")
                    return (f"The encryption keys of {f[0]} (its LUKS header), an encrypted volume"
                            f"{_apart(volume_on, d)}, are in {option} ({said} says so), and "
                            f"{where_it_is}. Without them, that volume can never be opened again, so the app gives no commands to erase this "
                            f"drive yet. {first}, and choose the drive again.{'' if later.by or later.is_on(d.name) else _not_active(d)} (If the volume isn't used any more, take it out of "
                            f"{said} instead.)")
            if part or d.name in place.on and not place.lost:       # (lost: _needed says so)
                wait = next(((p, x.how) for p, x in where.waits(f[1]).items() if x.may_be_on(d.name) and not x.by), None)
                why = keeps(part.name if part else d.name, f[0], volume_on,
                            (f" If the volume is on this drive too, mount {wait[0]}, which it is to be in and which isn't mounted now "
                             f"({wait[1]}), and choose the drive again." if wait else "") +
                            f" ({said} says so" + (f", in the line that starts with {f[0]}" if said.startswith("/") else f", of {f[0]}")
                            + ": change that once the header has moved, or take it out if the volume isn't used any more, and choose the "
                            "drive again.)")
                if why:
                    return why
    return ""


def _apart(on: set[str] | None, d: Disk) -> str:
    """Where an encrypted volume is that needs something of this drive, after "an encrypted volume"."""
    if on is None:
        return " that may be on another drive"
    return f" on {_listed(sorted(on - {d.name}))}" if on - {d.name} else " that isn't on a drive of this computer now"


def _header_options(f: list[str]) -> list[str]:
    """What a line of crypttab (its fields) says of a header kept apart: a device, or a file."""
    return [o.removeprefix("header=") for o in (f[3] if len(f) > 3 else "").split(",") if o.startswith("header=")]


def _key_files(f: list[str]) -> list[str]:
    """What it says of VeraCrypt's key files, which its volume needs beside the passphrase."""
    return [o.removeprefix("tcrypt-keyfile=") for o in (f[3] if len(f) > 3 else "").split(",") if o.startswith("tcrypt-keyfile=")]


def _listed(names: list[str]) -> str:
    return names[0] if len(names) == 1 else f"{', '.join(names[:-1])} and {names[-1]}"


def logical_volume(dm_name: str) -> str:
    """A volume of LVM's as its commands name it, group/volume, from its device-mapper name ("vg-my--data")."""
    group = re.match(r"^(?:[^-]|--)+", dm_name)
    volume = dm_name[group.end() + 1:] if group else ""
    return f"{volume_group(dm_name)}/{volume.replace('--', '-')}"


def volume_group(dm_name: str) -> str:
    """The volume group of an LVM device-mapper name ("vg-lv"; a dash in either is doubled)."""
    m = re.match(r"^((?:[^-]|--)+)-(?!-)", dm_name)
    return (m.group(1) if m else dm_name).replace("--", "-")


def _tree(devices: list[blockdev.Device], name: str) -> list[blockdev.Device]:
    top = next((x for x in devices if x.name == name and x.type == "disk"), None)
    return [top, *blockdev.descendants(top)] if top else []


def _devices(host: Host) -> list[blockdev.Device]:
    """What is on every drive, as lsblk says. Refused when it doesn't: with no answer taken for empty drives, the one
    this system runs from was listed as any other, and the commands to erase it were given."""
    try:
        return blockdev.read_devices(host)
    except blockdev.LsblkError as e:
        raise Refused("What is on each drive couldn't be read (lsblk gave no answer), so the app can't tell which one "
                      f"this system runs from, and gives no commands to erase any: try again. {e}".rstrip()) from None


def disks(host: Host) -> list[Disk]:
    """Every whole drive (not loop, RAM, zram or optical devices), with what is on it. Refused when that can't be
    read (_devices)."""
    devices = _devices(host)
    where = Backing(host, devices)
    system = _system(host, where)
    in_use = where.in_use()
    swaps = {found.name for s, _ in blockdev.swap_areas(host) if (found := blockdev.find(devices, host, s))}
    spread = spread_mounts(host, devices)
    ids = by_id_names(host)
    homes = where.homes(str(host.home))
    out: list[Disk] = []
    blocks = blockdev.sys_blocks(host)
    if blocks is None:
        raise Refused("Which drives there are couldn't be read, so the app gives no commands to erase any: try again.")
    for name in (p.name for p in blocks):
        # not drives: virtual (bcache's and DRBD's too, which lsblk calls disks) and optical devices, eMMC's boot and RPMB
        # areas (parts of the chip, listed apart), and an NVMe namespace's per-controller paths under native multipath
        if re.match(r"^(loop|ram|zram|dm-|md|sr|fd|nbd)", name) or re.match(r"^mmcblk\d+(boot\d+|rpmb)$", name) \
                or re.match(r"^nvme\d+c\d+n\d+$", name):
            continue
        base = next((f"{b}/{name}" for b in blockdev.BLOCK_LISTS if blockdev.there(host.sys_path(f"{b}/{name}"))), f"/sys/block/{name}")
        real = str(host.sys_path(base).resolve())
        if "/virtual/block/" in real:
            continue
        sectors = _sys(host, f"{base}/size")
        rota = _sys(host, f"{base}/queue/rotational")
        vendor = _sys(host, f"{base}/device/vendor")
        d = Disk(name, model=_sys(host, f"{base}/device/model"), serial=_serial(host, name),
                 size=int(sectors) * 512 if sectors.isdigit() else 0,
                 transport="usb" if "/usb" in real else "nvme" if name.startswith("nvme") else
                 "virtio" if name.startswith("vd") else "mmc" if name.startswith("mmcblk") else
                 "sata" if vendor == "ATA" else "scsi",
                 rotational={"0": False, "1": True}.get(rota), removable=_sys(host, f"{base}/removable") == "1",
                 zoned=_sys(host, f"{base}/queue/zoned") or "none")
        d.kind = _kind(host, d, vendor)
        d.smr = d.zoned != "none" or bool(DM_SMR.search(d.model))
        d.wwn = _udev(host, name, "ID_WWN")
        lasting = _lasting(ids.get(name, []), d.serial)
        d.by_id = f"{BY_ID}/{lasting}" if lasting else ""
        d.tree = tree = _tree(devices, name)
        d.system = sorted(system.get(name, ()))
        d.unread = _unread(host, d, spread)
        if lasting:
            for x in tree[1:]:
                part = next((n for n in ids.get(x.name, []) if n.startswith(lasting + "-part")), None)
                if part:
                    d.parts_by_id[x.path] = f"{BY_ID}/{part}"
        for x in tree:
            # a member of a mounted btrfs is one whatever type lsblk gives it (none, where udev had no answer yet)
            for mp in set(x.mountpoints) | set(spread.get(x.name, [])):
                if system_point(mp, homes):
                    d.system.append(mp)
                elif mp.startswith("/"):
                    d.mounted.append(mp)
            if x.name in swaps and f"swap on {x.path}" not in d.system:
                d.system.append(f"swap on {x.path}")
            if x.type == "crypt" and not _integrity(x):
                d.open_crypt.append(x.name)
                # (BitLocker and VeraCrypt keep their keys with what they encrypt, plain dm-crypt has none)
                if (x.dm_uuid or "").startswith("CRYPT-LUKS") and (up := _header_side(x)) is not None and up.fstype != "crypto_LUKS":
                    d.keys_apart[up.name] = x.name
            if x.type == "lvm":
                d.volume_groups.append(volume_group(x.name))
            if x.fstype == "crypto_LUKS":
                d.luks.append(x.path)
            elif x.fstype and x.fstype not in ("swap",) and x.type in ("part", "disk") \
                    and not (x.parent and x.parent.fstype == "crypto_LUKS"):
                d.plain.append(x.path)
        if not d.system:                        # and what the kernel says is mounted from it (backing.in_use)
            d.mounts = in_use.get(name, [])
            d.mounted += [m.point for m in d.mounts]
        d.system, d.mounted = sorted(set(d.system)), sorted(set(d.mounted))
        d.open_crypt, d.volume_groups = sorted(set(d.open_crypt)), sorted(set(d.volume_groups))
        if not d.system and not d.unread:
            _spread(d, host, devices, where)
        out.append(d)
    for d in out:
        twice = [x.name for x in out if d.wwn and d.serial and identity(x) == identity(d)]
        if len(twice) > 1:                      # each shows only what is in use by its own name
            on = sorted({s for x in out if x.name in twice for s in x.system})
            d.system = on if not d.system else d.system
            through = next((x.name for x in d.tree if x.type == "mpath"), "")
            d.unread = d.unread or (f"{_listed(twice)} are the same drive, connected by more than one path (one serial number, one "
                                    "World Wide Name), and what uses it by one name can't be seen by the other, so the app gives no "
                                    "commands to erase it. " + (f"Unmount what is on {through}, take that apart (sudo multipath -f "
                                    f"{shlex.quote(through)}), then c" if through else "C") + "onnect the drive by one path only, and choose it again.")
        if d.kind == "nvme":
            d.siblings = [x for x in out if x is not d and re.sub(r"n\d+$", "", x.name) == re.sub(r"n\d+$", "", d.name)]
    return out


def _integrity(x: blockdev.Device) -> bool:
    """The layer under LUKS2's authenticated encryption (`safe_dif` under `safe`), opened and closed with it."""
    return (x.dm_uuid or "").startswith("CRYPT-SUBDEV")


def _header_side(x: blockdev.Device) -> blockdev.Device | None:
    """What an open encrypted volume is on, where its header is unless that is kept apart."""
    up = x.parent
    while up is not None and _integrity(up):
        up = up.parent
    return up


def _unread(host: Host, d: Disk, spread: dict[str, list[str]]) -> str:
    """Why what is on the drive isn't all known, or ""."""
    if not d.tree and not d.size:
        return "There is nothing in it now: no card, disc or stick."
    missing = left_out(host, d.name, d.tree)
    if missing:
        what = "it" if missing == [d.name] else f"{', '.join(missing)}, which {'is' if len(missing) == 1 else 'are'} on it"
        return (f"What is on this drive couldn't all be read (lsblk didn't list {what}), so the app gives no commands to "
                "erase it: try again.")
    untold = next((x.name for x in d.tree if _kind_missing(x)), "")
    if untold:
        return (f"What kind of volume {untold}, on this drive, is couldn't be read (lsblk doesn't say), so the app gives no commands "
                "to erase it: try again.")
    layer = next((x for x in d.tree[1:] if x.type == "disk"), None)
    if layer:
        return (f"What is on this drive is used through {layer.name}" + (", made by bcache" if layer.name.startswith("bcache") else "")
                + ", a layer the app has no commands for, so it gives none to erase the drive. Take that apart first ("
                + ("detach its cache, then stop it" if layer.name.startswith("bcache") else "what made it says how")
                + "), then choose the drive again.")
    unseen = [x.name for x in d.tree if x.name in spread and not spread[x.name]]
    if unseen:
        return (f"{', '.join(unseen)}, on this drive, is part of a filesystem that is in use, and where it is mounted "
                "couldn't be read, so the app gives no commands to erase it: try again.")
    return ""


def _kind_missing(x: blockdev.Device) -> bool:
    """Whether lsblk shows a volume group or a RAID on a device and doesn't say that it is part of one (no type, or
    another's, where udev had no answer yet): the commands to take it apart go by that. (Of an encrypted volume it may
    never say so: its header can be kept apart, Disk.keys_apart.)"""
    on_it = [c for c in x.children if c.type != "part"]
    return (x.type != "lvm" and x.fstype != "LVM2_member" and any(c.type == "lvm" for c in on_it)
            or not (x.fstype or "").endswith("raid_member") and any(_raid(c) for c in on_it))


def find(host: Host, name: str) -> Disk:
    d = next((x for x in disks(host) if x.name == name), None)
    if d is None:
        raise Refused("That drive isn't connected now.")
    return d


def identity(d: Disk) -> list:
    """What tells a drive from another given its name later (sdb is whichever drive came second): its model, serial,
    size and World Wide Name. What a drive said about erasing (erase_facts) is kept with this, and used for that drive
    only; the page sends it back with the request for the commands, which are refused for another drive."""
    return [d.model, d.serial, d.size, d.wwn]


def same_drive(d: Disk, expected) -> None:
    """Refuses when the drive by that name now isn't the one the page listed (`expected`: its identity then)."""
    if expected is not None and list(expected) != identity(d):
        raise Refused(f"The drive called {d.name} now isn't the one that was listed (its model, serial or size differ): "
                      "drives get other names when one is plugged in or out, after a suspend or a restart. Close this "
                      "and choose the drive again.")


# ------------------------------------------------------------------ the guide

def _size(n: int) -> str:
    for unit, div in (("TB", 1e12), ("GB", 1e9), ("MB", 1e6)):
        if n >= div:
            return f"{n / div:.1f} {unit}"
    return f"{n} bytes"


def guide(host: Host, name: str, typed: str, kind: str | None = None, from_start: bool = False,
          facts: dict | None = None, expected: list | None = None) -> Guide:
    """The steps for this drive, with its exact device in every command (its /dev/disk/by-id name where it has one).
    `typed`: what the user typed (must be the drive's name). `kind`: the user's answer for an external disk the app
    can't tell ("hdd" or "ssd"). `from_start`: the user says everything on it was encrypted from its first use.
    `facts`: the helper's erase_facts for it, when read (with the `identity` of the drive they came from, `drive`).
    `expected`: the identity of the drive the page listed under that name: refused when it is another one now."""
    d = find(host, name)
    same_drive(d, expected)
    if facts and "drive" in facts and facts["drive"] != identity(d):
        facts = None                         # another drive's, which had this name then: its frozen state, its erases
    if blocked(d):
        raise Refused(blocked(d))
    if typed.strip().removeprefix("/dev/") != d.name:
        raise Refused(f"Type the drive's name, {d.name}, to show the commands.")
    kind = kind if d.kind == "usb-disk" and kind in ("hdd", "ssd") else d.kind
    who = " ".join(x for x in (d.model, f"serial {d.serial}" if d.serial else "", _size(d.size)) if x)
    named = (f"The commands name it {d.by_id}, its lasting name, which stays with this drive whatever /dev name it has "
             "(sdb, nvme1n1 change when drives are plugged in or out, after a suspend or a restart), and dd is told "
             "never to create a file of that name if the drive has gone." if d.by_id else
             f"This drive has no lasting name in {BY_ID}, so the commands name it {d.path}, which another drive can have "
             "once this one is unplugged, after a suspend or a restart: check it is still this drive (the first step) "
             "before each command, and again after anything is plugged in or out.")
    g = Guide("tool.retire", f"Erase {d.path}", advice=True,
              intro=f"Every command below erases {d.path} ({who}). Run them yourself, in a terminal, in order; the "
                    "app erases nothing. Check the model and serial against the label on the drive before you start. "
                    + named + " Each one first asks whether anything on the drive is in use (wipefs -n, which changes "
                    "nothing): if it says \"Device or resource busy\", the rest isn't run and nothing is erased. Close what "
                    "uses the drive, then choose it here again.")
    g.steps.append(Step("Check it is this drive", f"It should say {who or d.name}. If it says anything else, or nothing, "
                        "stop: close this and choose the drive again.",
                        commands=[f"lsblk -d -o PATH,MODEL,SERIAL,SIZE {d.dev}"]))
    if d.also_on:
        on = sorted({x for names in d.also_on.values() for x in names})
        g.steps.append(Step("Copy what you want to keep: part of it is on other drives", (
            f"What is in {_listed(sorted(d.also_on))} is on this drive and on {_listed(on)} together. A mirror goes on without "
            f"this drive (it may have to be started by hand the first time); anything else spread over them can't be used "
            "any more, on any of them, once this drive is taken out.")))
    if d.needed or d.crypttab_shut:
        g.steps.append(Step("Keep the keys other drives need", " ".join([*d.needed, *([
            f"{_listed(d.crypttab_shut)}, which says what encrypted volumes are opened with, can be read only by the administrator here. If a line of it "
            "names this drive or a partition of it (the second command lists their names) as the place of a key, in its third column, or "
            "after header=, copy that to another drive first, and change the line. The same for an encrypted volume in a file on this drive, in its "
            "second column."] if d.crypttab_shut else []),
            "Without its key or its header an encrypted volume can never be opened again."]),
            commands=[f"sudo cat {' '.join(d.crypttab_shut)}", f"lsblk -o PATH,UUID,LABEL,PARTUUID,PARTLABEL {d.dev}"] if d.crypttab_shut else
            [f'sudo findmnt -no SOURCE,TARGET -T "$(sudo realpath {shlex.quote(p)})"     # what {p} is on'
             for p in dict.fromkeys(d.keys_shut)]))
    helps = {x.name: x.fstype for x in d.tree if x.name in d.maybe_shared and x.fstype in _HELPS}
    for part, made_for in helps.items():        # (not `kind`: the drive's own chooses how it is erased, below)
        g.steps.append(Step(_HELPS[made_for][0], f"{part}, on this drive, {_HELPS[made_for][1]}", commands=d.maybe_shared[part]))
    spread = {name: said for name, said in d.maybe_shared.items() if name not in helps}
    if spread:
        g.steps.append(Step("See whether other drives have a part of it", (
            f"{_listed(sorted(spread))}, on this drive, is of a kind that can be spread over several drives, and which "
            "ones couldn't be read. If this names other drives, or counts more than one (\"Total devices 2\", \"Raid Devices : 2\"), "
            "what is on them may not be usable once this one is erased: open it first, and copy what you want to keep."),
            commands=list(dict.fromkeys(c for said in spread.values() for c in said))))
    alone = _unused_parts(d)
    if alone:                                   # before what it is in is closed
        g.steps.append(alone)
    first, later = _unmount_commands(d)
    if kind == "virtual":                       # nothing is erased from inside: all of it closed here
        first, later = first + later, []
    if first:
        raids = [x.name for x in d.tree if _raid(x) or x.type == "mpath"]
        used = ", ".join(dict.fromkeys([*d.mounted, *d.open_crypt, *d.volume_groups, *raids]))
        removed = [v for x in d.groups.values() for v in x.volumes if any(c.startswith("sudo lvremove") and v in c for c in first)]
        g.steps.append(Step("Unmount it", f"Parts of it are in use ({used}): unmount them first, and close what is open "
                            "on it, in this order." + (f" {_REMOVES}" if removed else ""), commands=first))
    if facts and facts.get("ata", {}) and facts["ata"].get("frozen"):
        g.steps.append(Step("Unfreeze it", "The drive's security commands are frozen: most computers freeze them at "
                            "start-up. Suspending and waking the computer usually unfreezes them; then read what the "
                            "drive says again here.", commands=["systemctl suspend"],
                            side_effects=["After waking, a drive (a USB one most of all) can come back under another "
                                          "/dev name: close this, choose the drive again, read what it says and show "
                                          "the commands again before running any of them."]))
    crypto = _crypto_erase(d, from_start)
    freed = [*_keys_left(d), *_forget(d, later)]
    if kind == "virtual":
        g.steps.append(Step("Delete it on the host", "This is a virtual disk: whatever erases it from inside, the "
                            "host may keep copies (snapshots, the image file's old blocks). Delete the disk image on "
                            "the host, and rely on the host's own disk encryption for what was freed."))
        return g
    if kind == "hdd":
        if crypto:
            g.steps.append(crypto)
        g.steps += [*freed, *_hdd_steps(d, facts)]
    elif kind in ("ssd", "nvme", "emmc"):
        if crypto:
            g.steps.append(crypto)
        g.steps += [*freed, *_flash_firmware_steps(d, kind, facts)]
        g.steps.append(_destroy(d, encrypted=bool(crypto)))
    else:                                       # USB sticks, SD cards, an external disk it can't tell, unknown
        g.steps.append(Step("There is no reliable erase", (
            "USB sticks and memory cards keep spare blocks their controller manages out of sight, and they take no "
            "erase command the computer can check. Deleting or overwriting what you can reach isn't proof." if
            kind in ("flash", "card") else
            "The app can't tell whether this is a hard disk or an SSD (through USB the drive often doesn't say). If "
            "you know it is a hard disk (it spins), say so above for the overwrite. Until then, treat it as flash."
            if d.kind == "usb-disk" else
            "The app can't tell what kind of drive this is: the computer doesn't say whether it is a hard disk or "
            "flash. Treat it as flash: no erase can be checked.")))
        if crypto:
            g.steps.append(crypto)
        g.steps += [*freed, _destroy(d, encrypted=bool(crypto))]
    return g


def _raid(x: blockdev.Device) -> bool:
    """A Linux software RAID (lsblk's type is its level: raid1, linear), not one of its partitions."""
    return re.match(r"md[\d_]", x.name) is not None and x.type != "part"


def _unmount_commands(d: Disk) -> tuple[list[str], list[str]]:
    """What is on the drive, closed from the top down: every mounted filesystem (on a partition, the
    whole disk, an encrypted volume or LVM inside it), what is mounted from a file or a folder on it, and the mount
    points a btrfs spread over this and another drive is mounted on, the last mounted first; then the layers under
    them, the deepest first: the volume group before the encrypted volume it is on (LVM on LUKS), the encrypted volume
    before the volume group it is on (LUKS on LVM: vgchange refuses while it is open).

    Second list: what may only be closed once the keys of an encrypted volume on it are destroyed (the volume group, or
    the RAID, that volume is on: `cryptsetup erase` needs it there)."""
    tree = d.tree
    when = {m.point: i for i, m in enumerate(d.mounts)}
    jobs = []
    for x in reversed(tree):
        points = [p for p in x.mountpoints if p.startswith("/")]
        # (udisksctl unmounts one of a device's mount points, whichever it finds first)
        jobs += [(when.get(p, -1), f"udisksctl unmount -b {x.path}" if len(points) == 1 else f"sudo umount {shlex.quote(p)}")
                 for p in points]
    shown = {m for x in tree for m in x.mountpoints}
    kinds = {m.point: m for m in d.mounts}
    for mp in d.mounted:
        if mp not in shown:
            m = kinds.get(mp)
            jobs.append((when.get(mp, -1), f"sudo zpool export {shlex.quote(m.source.split('/')[0])}" if m and m.fstype == "zfs"
                         else f"sudo umount {shlex.quote(mp)}"))
    cmds = [c for _, c in sorted(jobs, key=lambda j: -j[0])]
    under_keys = set()                          # the layers an encrypted volume is on, whose keys are destroyed
    for x in tree:
        if (x.fstype == "crypto_LUKS" or x.name in d.keys_apart) and x.name not in d.also_on:
            up: blockdev.Device | None = x
            while up is not None:
                under_keys.add(volume_group(up.name) if up.type == "lvm" else up.name)
                up = up.parent
    # reversed, the tree has every device after all those on top of it; a volume group goes where the last of its
    # volumes comes (lsblk lists a volume, and what is on it, under each drive of its group)
    later: list[str] = []
    layers = list(reversed(tree))
    last = {volume_group(x.name): i for i, x in enumerate(layers) if x.type == "lvm"}
    for i, x in enumerate(layers):
        group = volume_group(x.name) if x.type == "lvm" else ""
        if x.type == "crypt" and _integrity(x):
            continue                            # closed with the volume on it
        if x.type == "crypt":
            (later if x.name in under_keys else cmds).append(f"sudo cryptsetup close {shlex.quote(x.name)}")
        elif group and last[group] == i:
            (later if group in under_keys else cmds).extend(_leave(d, group))
        elif _raid(x):
            (later if x.name in under_keys else cmds).append(f"sudo mdadm --stop /dev/{x.name}")
        elif x.type == "mpath":
            (later if x.name in under_keys else cmds).append(f"sudo multipath -f {shlex.quote(x.name)}")
    return list(dict.fromkeys(cmds)), list(dict.fromkeys(later))


_REMOVES = ("lvremove asks before it deletes a volume with all that is in it: copy what you want to keep first. vgreduce then "
            "takes this drive out of the volume group, which goes on with its other drives.")


def _leave(d: Disk, group: str) -> list[str]:
    """A volume group closed; or, where it has volumes on other drives too, this drive taken out of it."""
    shared = d.groups.get(group)
    if shared is None:
        return [f"sudo vgchange -an {shlex.quote(group)}"]
    parts = [d.stable(x.path) for x in d.tree if x.name in shared.parts]
    return [f"sudo lvremove {' '.join(shlex.quote(v) for v in shared.volumes)}",
            f"sudo vgreduce {shlex.quote(group)} {' '.join(shlex.quote(p) for p in dict.fromkeys(parts))}"]


def _unused_parts(d: Disk) -> Step | None:
    """What of the drive is part of a volume group with none of its volumes there, or none that is active; in an open
    encrypted volume too. Which group that is, the system's perhaps, only root can ask."""
    parts = [d.stable(x.path) for x in d.tree if x.fstype == "LVM2_member" and not blockdev.descendants(x) and x.name not in d.also_on]
    if not parts:
        return None
    return Step("Take it out of its volume group", (
        "This drive is set up for LVM, and may be part of a volume group of this computer's. The first command says "
        "which, if any, and how much of it is used; the next takes the drive out of it. If that says \"still in use\", stop: a "
        "volume of the group is on this drive (sudo lvs -a -o +devices lists them); copy it, remove it with lvremove, and "
        "choose the drive again. If it says the group has no other drive (\"final physical volume\"), or names no "
        "group, go on."), commands=[c for p in dict.fromkeys(parts) for c in (
            f"sudo pvs -o pv_name,vg_name,pv_size,pv_used {shlex.quote(p)}",
            f"sudo vgreduce $(sudo pvs --noheadings -o vg_name {shlex.quote(p)}) {shlex.quote(p)}")])


def _keys_left(d: Disk) -> list[Step]:
    """Said of an encrypted volume that is on other drives too: the commands leave its keys alone."""
    shared = {p: d.also_on[x.name] for x in d.tree for p in [x.path] if x.fstype == "crypto_LUKS" and x.name in d.also_on}
    apart = {d.stable(x.path): d.keys_apart[x.name] for x in d.tree if x.name in d.keys_apart and x.name not in d.also_on}
    return [Step("See where its encryption keys are", (
        f"{volume} is encrypted, and nothing says that its keys (its LUKS header) are on this drive with it. If the command answers "
        "TYPE=\"crypto_LUKS\", they are, and destroying them makes what is on the drive unreadable wherever the drive keeps it. "
        "If it doesn't, they are kept apart, in the file or on the drive this volume is opened with: only what holds the header "
        "can still open what is left here, so destroy that too, unless it is still used."), commands=[f"sudo blkid -p {shlex.quote(p)}"],
        side_effects=[f"Where they are on this drive: `{_idle(p)}sudo cryptsetup erase {shlex.quote(p)}` destroys them."])
            for p, volume in apart.items()] + [Step("Its encryption keys are left as they are", (
        f"{p} is encrypted, and is on {_listed(on)} too: destroying its keys would make what is there unreadable as well, so "
        "no command here does. What is on this drive stays encrypted, and opens with its passphrase, until it is erased "
        "below."), side_effects=[f"Only if {_listed([d.name, *on])} are all to be erased: `sudo cryptsetup erase {p}`, before "
                                 "this drive is taken out, destroys the keys for all of them at once."])
            for p, on in shared.items()]


def _forget(d: Disk, later: list[str]) -> list[Step]:
    """The steps that take this drive's part of a RAID or a volume group off it, after closing what is still open."""
    members = [x for x in d.tree if (x.fstype or "").endswith("_member") and x.type in ("disk", "part")
               and x.fstype not in ("mpath_member", "zfs_member") and not (x.parent and _raid(x.parent))]
    if not members and not later:
        return []
    alone = all(x.fstype == "LVM2_member" and not blockdev.descendants(x) for x in members) and not later   # _unused_parts
    removes = any(c.startswith("sudo lvremove") for c in later)
    return [Step("Take LVM's mark off it" if alone else "Take it out of its RAID or volume group", (
        "Linux starts a RAID or a volume group again by itself as soon as a command has opened the drive, and this drive "
        "would be in use again. This takes off the mark it finds them by, on this drive only."
        + (f" {_REMOVES}" if removes else "")),
        commands=[*later, *(f"sudo wipefs -a {shlex.quote(d.stable(x.path))}" for x in members)],
        side_effects=[] if d.also_on or d.groups or alone else [
            "What is spread over this drive and others (a RAID without spare copies, a volume group) can't be "
            "used without this drive any more: copy what you want to keep first."])]


def _idle(*devices: str) -> str:
    """The start of every command that erases: goes on only while nothing uses the drive (see the top of this file)."""
    return f"sudo wipefs -qna {' '.join(shlex.quote(x) for x in devices)} && "


def _q(path: str) -> str:
    return shlex.quote(path)


def _crypto_erase(d: Disk, from_start: bool) -> Step | None:
    luks = [x.path for x in d.tree if x.path in d.luks and x.name not in d.also_on]      # its own alone (_keys_left)
    if not luks:
        return None
    cmds = [f"{_idle(d.stable(p))}sudo cryptsetup erase {shlex.quote(d.stable(p))}" for p in dict.fromkeys(luks)] + \
        [f"sudo cryptsetup luksDump {shlex.quote(d.stable(p))}" for p in dict.fromkeys(luks)]
    text = ("Destroy the encryption keys: without them, what is on the drive is unreadable, wherever the drive keeps "
            "it. `cryptsetup erase` asks you to type YES, then removes every keyslot; luksDump afterwards should list "
            "none.")
    effects = ["A header backup (cryptsetup luksHeaderBackup) or a recovery key saved elsewhere would still open it "
               "with the old passphrase: delete those too."]
    if not from_start:
        effects.append("This protects only what was written after the drive was encrypted: if it held the same data "
                       "unencrypted before, copies may remain in places only the drive can see.")
    if d.plain:
        effects.append(f"{', '.join(d.plain)} {'isn' if len(d.plain) == 1 else 'aren'}'t encrypted: this doesn't "
                       "cover them.")
    return Step("Destroy the keys (crypto-erase)" + (" — the strong option here" if from_start and not d.plain else ""),
                text, commands=cmds, side_effects=effects)


def _hdd_steps(d: Disk, facts: dict | None) -> list[Step]:
    steps = []
    ata = (facts or {}).get("ata") or {}
    if d.smr:
        steps.append(Step("A drive-managed SMR disk", (
            "This disk shingles its tracks and moves data through a cache of its own (its model is listed as SMR, or "
            "it says it is zoned), so an overwrite may not reach every old copy. ATA Secure Erase, which the drive "
            "carries out on all of itself, is the better choice; for a disk that held secrets, destroy it.")))
    if ata.get("supported") and not ata.get("frozen") and d.transport != "usb":
        enhanced = ata.get("enhanced")
        mins = ata.get("enhanced_minutes" if enhanced else "erase_minutes")
        verb = "--security-erase-enhanced" if enhanced else "--security-erase"
        steps.append(Step("ATA Secure Erase (reaches remapped sectors too)", (
            "The disk erases itself, including sectors it has set aside after errors, which no overwrite reaches. It "
            "first needs a temporary password (Eins below; any word works), which the erase removes again."
            + (f" The drive estimates {mins} minutes." if mins else "")),
            commands=[f"{_idle(d.dev)}sudo hdparm --user-master u --security-set-pass Eins {_q(d.dev)}",
                      f"{_idle(d.dev)}sudo hdparm --user-master u {verb} Eins {_q(d.dev)}"],
            side_effects=["Don't interrupt it, or unplug the drive, until it finishes: an interrupted erase can leave the "
                          f"drive locked with that password (sudo hdparm --user-master u --security-disable Eins {_q(d.dev)} "
                          "unlocks it)."]))
    steps.append(Step("Overwrite it once with zeros", (
        "One full pass is enough on a hard disk: data overwritten on its platters can't be read back. It takes "
        "hours on a large disk (about 2 to 3 hours per TB). It doesn't reach sectors the drive has remapped after "
        "errors; ATA Secure Erase does."),
        commands=[f"{_idle(d.dev)}sudo dd if=/dev/zero of={_q(d.dev)} bs=16M oflag=direct conv=nocreat status=progress",
                  f"sudo cmp {_q(d.dev)} /dev/zero"],
        side_effects=["dd ends with \"No space left on device\": that is the end of the disk, as expected.",
                      "conv=nocreat: if the drive has gone (unplugged, or named otherwise now), dd stops with \"No such "
                      "file or directory\" rather than writing a file of that name in /dev.",
                      f"cmp checks the result: \"EOF on {_q(d.dev)}\" means every byte is zero; \"differ\" means it isn't."]))
    return steps


def _flash_firmware_steps(d: Disk, kind: str, facts: dict | None) -> list[Step]:
    caveat = ("The drive's firmware does this: the app (and you) can't check that it really erased everything. "
              "Published tests found drives whose erase left data behind, so treat it as a clean-up, not proof.")
    if kind == "nvme":
        nv = (facts or {}).get("nvme") or {}
        san = nv.get("sanitize") or {}
        cmds = []
        others = ", ".join(x.name for x in d.siblings)
        kept = next((x for x in d.siblings if blocked(x)), None)
        if kept:
            return [Step("The drive's own erase isn't offered (NVMe)", (
                f"This drive is divided into several ({d.name}, {others}), and on many drives its own erase commands clear "
                f"all of them. {kept.name} can't be erased now: {blocked(kept)}"))]
        idle = _idle(d.dev, *(x.dev for x in d.siblings))
        if san.get("crypto"):
            cmds.append(f"{idle}sudo nvme sanitize {_q(d.controller)} --sanact=4")
        if san.get("block"):
            cmds.append(f"{idle}sudo nvme sanitize {_q(d.controller)} --sanact=2")
        if cmds:
            cmds.append(f"sudo nvme sanitize-log {_q(d.controller)}")
        fmt = f"{idle}sudo nvme format {_q(d.dev)} --ses={'2' if nv.get('format_crypto') else '1'}"
        return [Step("The drive's own erase (NVMe)", (
            ("Sanitize erases every part of the drive, including blocks it keeps out of sight; sanitize-log shows its "
             "progress. Format with secure erase is the older command." if cmds else
             "Format with secure erase (--ses=2 erases the drive's key where it encrypts, 1 erases user data).")
            + ("" if facts else " Read what the drive says (above) to see which kinds it supports.")),
            commands=cmds + [fmt], side_effects=[caveat, "Needs nvme-cli (the nvme command)."]
            + (["Sanitize is the controller's: it erases every namespace on it, not only this one (nvme-cli takes the "
                "namespace's name for the controller's commands)."] if cmds else [])
            + ([f"This drive is divided into several ({d.name}, {others}): on many drives both commands "
                f"erase all of them, so all must be out of use. Choose {others} here too first, and see what its steps say to keep."]
               if d.siblings else []) + [f"{x.name}: {why}" for x in d.siblings for why in x.needed])]
    if kind == "emmc":
        return [Step("The drive's own erase (eMMC)", "blkdiscard's secure mode asks the chip to erase every block.",
                     commands=[f"{_idle(d.dev)}sudo blkdiscard --secure {_q(d.dev)}"], side_effects=[caveat])]
    ata = (facts or {}).get("ata") or {}
    san = ata.get("sanitize") or {}
    cmds = []
    if san.get("crypto"):
        cmds.append(f"{_idle(d.dev)}sudo hdparm --yes-i-know-what-i-am-doing --sanitize-crypto-scramble {_q(d.dev)}")
    if san.get("block"):
        cmds.append(f"{_idle(d.dev)}sudo hdparm --yes-i-know-what-i-am-doing --sanitize-block-erase {_q(d.dev)}")
    if cmds:
        cmds.append(f"sudo hdparm --sanitize-status {_q(d.dev)}")
    if not facts or ata.get("supported"):
        verb = "--security-erase-enhanced" if ata.get("enhanced") else "--security-erase"
        cmds += [f"{_idle(d.dev)}sudo hdparm --user-master u --security-set-pass Eins {_q(d.dev)}",
                 f"{_idle(d.dev)}sudo hdparm --user-master u {verb} Eins {_q(d.dev)}"]
    if not cmds:
        return [Step("The drive's own erase (SATA SSD)", (
            "This drive says it has neither Sanitize nor ATA Secure Erase, so there is no erase it can be asked to do. "
            "Use the encryption keys step above if it was encrypted; otherwise see the last step."))]
    effects = [caveat]
    if ata.get("frozen"):
        effects.append("It is frozen now: unfreeze it first (the step above).")
    if d.transport == "usb":
        effects.append("Through a USB adapter these commands often fail, or leave the drive locked: connect it to a "
                       "SATA port inside a computer if you can.")
    return [Step("The drive's own erase (SATA SSD)", (
        "Sanitize (where the drive has it) or ATA Secure Erase asks the drive to erase all of itself, including blocks "
        "it keeps out of sight. Secure Erase first needs a temporary password (Eins; any word works), which it removes."
        + ("" if facts else " Read what the drive says (above) to see which it supports.")),
        commands=cmds, side_effects=effects)]


def _destroy(d: Disk, encrypted: bool) -> Step:
    return Step("If it held secrets", (
        ("If anything on it was ever stored unencrypted and must never be read, destroy the drive: drill through it "
         "or have it shredded. For an SSD or card, the memory chips are what must be broken.") if not encrypted else
        ("Encrypted from the start and its keys destroyed, it can be passed on. If you aren't sure everything on it "
         "was always encrypted, destroy it instead: drill through the memory chips, or have it shredded.")))
