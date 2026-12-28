"""Which drives the running system is on, layout by layout: what lsblk says, the kernel's mount table and /sys of each,
as the second review of the drives' fixes built them. Retire a drive never gives commands for a drive of the system, or
for any while that can't be told, and gives them for the others; every command that erases first asks the kernel whether
the drive is in use. And the two encryption checks on the same computers."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from conftest import make_host, skip_if_root
from daprivacyscanner import blockdev
from daprivacyscanner.backing import Backing, system_point
from daprivacyscanner.host import CommandResult
from daprivacyscanner.model import Status
from daprivacyscanner.runner import Runner
from daprivacyscanner.tools import retire as RT

LSBLK = ("lsblk", "-J", "-o", blockdev.COLUMNS)


def n(name, type_="part", fs=None, mp=None, ch=(), tran="sata", rm=False):
    return {"name": name, "type": type_, "fstype": fs, "mountpoints": mp if isinstance(mp, list) else [mp], "rm": rm,
            "hotplug": False, "tran": tran, "label": None, "children": list(ch)}


def computer(tmp, disks, tree, mountinfo, swaps="", dm=(), md=(), loops=None, usb=(), files=None):
    """disks {sda: [sda1]}; dm [(dm-0, name, [what it is on])]; md [(md126, [what it is on], [its partitions])]; loops
    {loop0: its file}."""
    tmp.mkdir(exist_ok=True)
    h = make_host(tmp, files={"/proc/swaps": "Filename Type Size Used Priority\n" + swaps, "/proc/mounts": "", **(files or {})})
    mountinfo = mountinfo.replace("HOME", str(h.home))
    table = [ln for ln in mountinfo.splitlines() if " - " in ln]
    proc = h.root / "proc/self"
    proc.mkdir(parents=True, exist_ok=True)
    (proc / "mountinfo").write_text(mountinfo)
    (h.root / "proc/mounts").write_text("".join(
        f"{ln.split(' - ')[1].split()[1]} {ln.split()[4]} {ln.split(' - ')[1].split()[0]} rw 0 0\n" for ln in table))
    h.runner.outputs[LSBLK] = CommandResult(LSBLK, 0, json.dumps({"blockdevices": tree}))
    h.runner.installed.add("lsblk")
    block, every = h.root / "sys/block", h.root / "sys/class/block"
    block.mkdir(parents=True, exist_ok=True)
    every.mkdir(parents=True)

    def device(name, bus, parts=()):
        real = h.root / "sys/devices" / bus / "block" / name
        for s in ("queue", "device", "holders", "slaves"):
            (real / s).mkdir(parents=True)
        for f, text in {"queue/rotational": "1", "removable": "0", "size": "7814037168", "device/vendor": "ATA",
                        "device/model": f"Model {name}"}.items():
            (real / f).write_text(text + "\n")
        for folder in (block, every):
            os.symlink(real, folder / name)
        for p in parts:
            (real / p / "holders").mkdir(parents=True)
            (real / p / "partition").write_text("1\n")
            os.symlink(real / p, every / p)
        return real

    def on(name, real, slaves):
        for s in slaves:
            os.symlink(every / s, real / "slaves" / s)
            os.symlink(real, every / s / "holders" / name)
    for i, (name, parts) in enumerate(disks.items()):
        device(name, "usb1" if name in usb else f"ata{i}", parts)
    for name, file in (loops or {}).items():
        real = device(name, "virtual")
        (real / "loop").mkdir()
        (real / "loop/backing_file").write_text(file + "\n")
    for name, slaves, parts in md:
        on(name, device(name, "virtual", parts), slaves)
    for kernel, name, slaves in dm:
        real = device(kernel, "virtual")
        (real / "dm").mkdir()
        (real / "dm/name").write_text(name + "\n")
        (real / "dm/uuid").write_text("LVM-x\n" if name.startswith("vg") else "CRYPT-LUKS2-x\n")
        on(kernel, real, slaves)
    return h


ROOT = ("22 1 8:2 / / rw shared:1 - ext4 /dev/sda2 rw\n23 22 8:1 / /boot/efi rw - vfat /dev/sda1 rw\n"
        "24 22 0:5 / /proc rw - proc proc rw\n")
DISKS = {"sda": ["sda1", "sda2"], "sdb": ["sdb1"]}
SYSTEM = n("sda", "disk", ch=[n("sda1", fs="vfat", mp="/boot/efi"), n("sda2", fs="ext4", mp="/")])
SPARE = n("sdb", "disk", ch=[n("sdb1", fs="ext4")])
DATA = n("sdb", "disk", ch=[n("sdb1", fs="ext4", mp="/data")])
ON_DATA = ROOT + "90 22 8:17 / /data rw - ext4 /dev/sdb1 rw\n"


def offered(h) -> set[str]:
    """The drives the commands to erase are given for."""
    out = set()
    for name in sorted(p.name for p in (h.root / "sys/block").iterdir() if p.name.startswith("sd")):
        try:
            commands = [c for s in RT.guide(h, name, name, kind="hdd").steps for c in s.commands]
        except RT.Refused:
            continue
        assert any(c.startswith(f"sudo wipefs -qna /dev/{name} && sudo dd ") for c in commands)
        out.add(name)
    return out


def test_an_ordinary_computer(tmp_path):
    h = computer(tmp_path, DISKS, [SYSTEM, SPARE], ROOT)
    assert offered(h) == {"sdb"}
    assert {d.name: d.system for d in RT.disks(h)} == {"sda": ["/", "/boot/efi"], "sdb": []}


# ------------------------------------------------------------------ a RAID with partitions

def raid(*children, disks=("sda", "sdb")):
    return [n(d, "disk", ch=[n("md126", "raid1", ch=children)]) for d in disks]


@pytest.mark.parametrize("shown", ["/", None], ids=["lsblk says where", "lsblk doesn't"])
def test_the_partition_of_a_raid_is_on_every_drive_of_it(tmp_path, shown):
    """The drive under md126p1 was said to be "md126", which is none: both were offered."""
    h = computer(tmp_path, {"sda": [], "sdb": []}, raid(n("md126p1", fs="ext4", mp=shown)),
                 "22 1 259:0 / / rw - ext4 /dev/md126p1 rw\n", md=[("md126", ["sda", "sdb"], ["md126p1"])])
    assert offered(h) == set() and all(d.system == ["/"] for d in RT.disks(h))


def test_a_partition_of_a_raid_lsblk_left_out(tmp_path):
    h = computer(tmp_path, {"sda": [], "sdb": []}, raid(), "22 1 0:28 / / rw - tmpfs tmpfs rw\n",
                 md=[("md126", ["sda", "sdb"], ["md126p2"])], dm=[("dm-0", "cr", ["md126p2"])])
    assert all("didn't list md126p2, cr" in RT.blocked(d) for d in RT.disks(h)) and offered(h) == set()
    h = computer(tmp_path / "root", {"sda": [], "sdb": []}, raid(), "22 1 253:0 / / rw - ext4 /dev/mapper/cr rw\n",
                 md=[("md126", ["sda", "sdb"], ["md126p2"])], dm=[("dm-0", "cr", ["md126p2"])])
    assert all(d.system == ["/"] for d in RT.disks(h))


def test_a_swap_file_on_a_raid(tmp_path):
    h = computer(tmp_path, {**DISKS, "sdb": [], "sdc": []},
                 [SYSTEM, *raid(n("md126p1", fs="ext4", mp="/data"), disks=("sdb", "sdc"))],
                 ROOT + "90 22 259:0 / /data rw - ext4 /dev/md126p1 rw\n", swaps="/data/swapfile file 100 0 -2\n",
                 md=[("md126", ["sdb", "sdc"], ["md126p1"])])
    assert offered(h) == set() and RT.find(h, "sdc").system == ["swap on /data/swapfile"]


# ------------------------------------------------------------------ what is mounted only when it is asked for

IDLE = ROOT.replace("23 22 8:1 / /boot/efi rw - vfat /dev/sda1 rw\n", "") + "30 22 0:33 / /boot rw - autofs systemd-1 rw,fd=50\n"
UNIT = "/run/systemd/generator/boot.mount"


@pytest.mark.parametrize("files, link", [
    ({UNIT: "[Mount]\nWhat=/dev/sdb1\nWhere=/boot\nType=ext4\n"}, ""),
    ({UNIT: "[Mount]\nWhat=/dev/disk/by-uuid/AB%%2D12\nWhere=/boot\n"}, "by-uuid/AB%2D12"),
    ({"/etc/fstab": "# boot\nUUID=AB-12 /boot vfat noauto,x-systemd.automount 0 2\n"}, "by-uuid/AB-12"),
    ({"/etc/fstab": 'LABEL="My\\040Boot" /boot vfat noauto 0 2\n'}, "by-label/My\\x20Boot")],
    ids=["its unit", "its unit, by UUID", "fstab, by UUID", "fstab, by label"])
@pytest.mark.parametrize("table", [IDLE, IDLE[:IDLE.index("30 22")]], ids=["an automount", "not mounted"])
def test_boot_that_isnt_mounted_now(tmp_path, files, link, table):
    """/boot on a drive of its own, which systemd mounts when it is opened: it was on "no drive", and that drive had
    commands. The kernel holds nothing on it then, so nothing else would have stopped them."""
    h = computer(tmp_path, DISKS, [SYSTEM, SPARE], table, files=files)
    if link:
        (h.root / "dev/disk" / link).parent.mkdir(parents=True)
        os.symlink("../../sdb1", h.root / "dev/disk" / link)
    if table == IDLE or "/etc/fstab" in files:
        assert offered(h) == set() and "/boot, not mounted now" in RT.blocked(RT.find(h, "sdb"))
    else:
        assert offered(h) == {"sdb"}                         # only a unit nothing uses


def test_an_automount_that_cant_be_told_of(tmp_path):
    h = computer(tmp_path, DISKS, [SYSTEM, SPARE], IDLE)
    with pytest.raises(RT.Refused, match="/boot, which is mounted only when it is opened .*ls /boot"):
        RT.disks(h)
    # an encrypted volume that isn't open now: by /etc/crypttab
    h = computer(tmp_path / "crypt", DISKS, [SYSTEM, SPARE], IDLE,
                 files={"/etc/fstab": "/dev/mapper/cryptboot /boot ext4 noauto 0 2\n", "/etc/crypttab": "cryptboot /dev/sdb1 none\n"})
    assert offered(h) == set() and RT.find(h, "sdb").system == ["/boot, not mounted now"]


def test_a_boot_drive_that_isnt_connected(tmp_path):
    """/boot on a stick kept apart: its UUID is none of the drives connected now, and they keep their commands."""
    files = {"/etc/fstab": "UUID=AB-12 /boot vfat noauto 0 2\n/dev/sdq1 /boot/efi vfat noauto 0 2\nnas:/x /opt nfs noauto 0 0\n"}
    h = computer(tmp_path, DISKS, [SYSTEM, SPARE], ROOT, files=files)
    (h.root / "dev/disk/by-uuid").mkdir(parents=True)
    os.symlink("../../sda2", h.root / "dev/disk/by-uuid/CD-34")
    assert offered(h) == {"sdb"}
    # unless something on them is closed, which it may be in
    h = computer(tmp_path / "closed", DISKS, [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="crypto_LUKS")])], ROOT, files=files)
    (h.root / "dev/disk/by-uuid").mkdir(parents=True)
    os.symlink("../../sda2", h.root / "dev/disk/by-uuid/CD-34")
    with pytest.raises(RT.Refused, match="/etc/fstab names and isn't mounted now"):
        RT.disks(h)


# ------------------------------------------------------------------ where the home folder is

def test_a_home_reached_through_a_link(tmp_path):
    """/home, a link to /data/home: the drive on /data was offered, as one with a data folder."""
    h = computer(tmp_path, DISKS, [SYSTEM, DATA], ON_DATA)
    (h.root / "data/home/alice").mkdir(parents=True)
    os.symlink("/data/home", h.root / "home")
    h.home = Path("/home/alice")
    assert offered(h) == set() and RT.find(h, "sdb").system == ["/data"]


@pytest.mark.parametrize("line, on", [
    ("80 22 0:52 / HOME rw - ecryptfs /home/.ecryptfs/alice/.Private rw,ecryptfs_cipher=aes\n", "sda"),
    ("80 22 0:52 / HOME rw - ecryptfs HOME/.Private rw,ecryptfs_cipher=aes\n", "sda"),
    ("80 22 0:60 / HOME rw - fuse.gocryptfs /data/alice.cipher rw\n", "sdb"),
    ("80 22 0:44 / /home rw - vboxsf home rw\n", ""), ("80 22 0:44 / /home rw - nfs4 srv:/home rw\n", "")],
    ids=["eCryptfs", "eCryptfs in the home folder", "gocryptfs on the other drive", "the host's folder", "a share"])
def test_a_home_on_another_view_of_a_folder(tmp_path, line, on):
    """An encrypted home folder is on the drive its files are on; one the virtual machine's host shares, on none. For
    each of them no drive had commands, or (gocryptfs) the one under it had."""
    h = computer(tmp_path, DISKS, [SYSTEM, DATA], ON_DATA + line)
    d = {x.name: x.system for x in RT.disks(h)}
    assert (str(h.home) in d.get(on, []) or not on), d
    assert offered(h) == (set() if on == "sdb" else {"sdb"})


# ------------------------------------------------------------------ an overlay at /

def test_a_live_system_is_on_its_stick(tmp_path):
    stick = n("sdb", "disk", fs="iso9660", tran="usb", rm=True, ch=[
        n("sdb1", fs="iso9660", mp="/cdrom"), n("sdb4", fs="ext4", mp=["/var/log", "/var/crash"])])
    h = computer(tmp_path, {"sda": ["sda1", "sda2"], "sdb": ["sdb1", "sdb4"]},
                 [n("sda", "disk", ch=[n("sda1", fs="vfat"), n("sda2", fs="ext4")]), stick],
                 "22 1 0:30 / / rw - overlay /cow rw,lowerdir=/minimal.standard.live.squashfs:/minimal.squashfs,upperdir=/cow/upper,"
                 "workdir=/cow/work\n30 22 8:17 / /cdrom ro - iso9660 /dev/sdb1 ro\n31 22 8:20 / /var/log rw - ext4 /dev/sdb4 rw\n",
                 loops={"loop0": "/cdrom/casper/minimal.squashfs"}, usb=("sdb",))
    assert offered(h) == {"sda"} and "/cdrom" in RT.find(h, "sdb").system


@pytest.mark.parametrize("private", ["shut", "gone"])
@skip_if_root
def test_an_image_based_system_is_on_the_drive_of_its_sysroot(tmp_path, private):
    h = computer(tmp_path, DISKS, [
        n("sda", "disk", ch=[n("sda1", fs="vfat", mp="/boot/efi"), n("sda2", fs="btrfs", mp=["/var", "/sysroot", "/etc", "/var/home"])]),
        SPARE], "22 1 0:30 / / ro - overlay composefs ro,lowerdir=/run/ostree/.private/cfsroot-lower::/sysroot/ostree/repo/objects,"
        "redirect_dir=on\n23 22 0:31 /root /sysroot ro - btrfs /dev/sda2 rw\n25 22 0:31 /var /var rw - btrfs /dev/sda2 rw\n"
        "26 22 0:20 / /run rw - tmpfs tmpfs rw\n27 22 8:1 / /boot/efi rw - vfat /dev/sda1 rw\n")
    (h.root / "sys/fs/btrfs/u/devices/sda2").mkdir(parents=True)
    folder = h.root / "run/ostree/.private"
    if private == "shut":
        (folder / "cfsroot-lower").mkdir(parents=True)
        folder.chmod(0)
    try:
        assert offered(h) == {"sdb"} and "/sysroot" in RT.find(h, "sda").system
    finally:
        if private == "shut":
            folder.chmod(0o700)


@pytest.mark.parametrize("options", ["lowerdir=/lower,upperdir=/rw/upper,workdir=/rw/work", "lowerdir=/run/ro,upperdir=/run/rw", ""])
def test_an_overlay_whose_folders_cant_be_found(tmp_path, options):
    """The start-up system named them before it moved its root. An ISO from another drive, mounted, was taken for the
    system's own image: / was then "on" that drive, and the one it is on had commands."""
    h = computer(tmp_path, DISKS, [n("sda", "disk", ch=[n("sda1", fs="vfat"), n("sda2", fs="ext4")]), DATA,
                                   n("loop0", "loop", "iso9660", "/mnt/iso")],
                 f"22 1 0:30 / / rw - overlay overlay rw,{options}\n26 22 0:20 / /run rw - tmpfs tmpfs rw\n"
                 "90 22 8:17 / /data rw - ext4 /dev/sdb1 rw\n92 22 7:0 / /mnt/iso ro - iso9660 /dev/loop0 ro\n",
                 loops={"loop0": "/data/some.iso"})
    (h.root / "run/ro").mkdir(parents=True)                  # the place its lower folder was mounted at
    with pytest.raises(RT.Refused, match="what is under / couldn't be read"):
        RT.disks(h)


def test_an_overlay_whose_folders_are_there(tmp_path):
    """overlayroot keeps them where they can be seen; ostree's writable /usr names its lower folder from where it is."""
    h = computer(tmp_path, DISKS, [n("sda", "disk", ch=[n("sda1", fs="vfat"), n("sda2", fs="ext4", mp="/media/root-ro")]), SPARE],
                 "22 1 0:30 / / rw - overlay overlayroot rw,lowerdir=/media/root-ro,upperdir=/media/root-rw/overlay\n"
                 "23 22 8:2 / /media/root-ro ro - ext4 /dev/sda2 ro\n24 22 0:29 / /media/root-rw rw - tmpfs tmpfs rw\n")
    assert offered(h) == {"sdb"} and RT.find(h, "sda").system == ["/"]
    h = computer(tmp_path / "usr", DISKS, [SYSTEM, SPARE],
                 ROOT + "60 22 0:55 / /usr rw - overlay overlay rw,lowerdir=usr,upperdir=/var/tmp/x/upper,workdir=/var/tmp/x/work\n")
    assert offered(h) == {"sdb"} and RT.find(h, "sda").system == ["/", "/boot/efi", "/usr"]


# ------------------------------------------------------------------ everything else

def test_the_systems_own_mount_points():
    system = ("/", "/boot", "/boot/EFI", "/boot/esp", "/efi", "/usr", "/usr/local", "/nix", "/nix/store", "/var", "/var/log",
              "/etc", "/opt", "/home", "/home/alice", "/data")
    data = ("/mnt/x", "/media/alice/Backup", "/run/media/alice/Backup", "/srv", "/bootleg", "/var/lib/libvirt/images", "/opt/games")
    homes = ("/home/alice", "/data/alice")
    assert [p for p in system if not system_point(p, homes)] == [] and [p for p in data if system_point(p, homes)] == []


def test_boot_and_nix_on_another_drive(tmp_path):
    h = computer(tmp_path, {"sda": ["sda1"], "sdb": ["sdb1"], "sdc": ["sdc1"]}, [
        n("sda", "disk", ch=[n("sda1", fs="vfat", mp="/boot/EFI")]), n("sdb", "disk", ch=[n("sdb1", fs="ext4", mp=["/nix", "/nix/store"])]),
        n("sdc", "disk", ch=[n("sdc1", fs="ext4")])],
        "22 1 0:28 / / rw - tmpfs tmpfs rw\n23 22 8:1 / /boot/EFI rw - vfat /dev/sda1 rw\n24 22 8:17 / /nix rw - ext4 /dev/sdb1 rw\n")
    assert offered(h) == {"sdc"}


def test_a_btrfs_stick_pulled_out_while_it_was_mounted(tmp_path):
    """The kernel keeps its filesystem, on a device that is gone: every drive was refused until a restart."""
    h = computer(tmp_path, DISKS, [SYSTEM, SPARE], ROOT + "70 22 0:44 / /media/alice/Stick rw - btrfs /dev/sdc1 rw\n")
    gone = h.root / "sys/fs/btrfs/cccc/devices"
    gone.mkdir(parents=True)
    os.symlink("/nonexistent/sdc1", gone / "sdc1")
    assert offered(h) == {"sdb"}


def test_what_is_mounted_from_a_file_on_the_drive_goes_first(tmp_path):
    """An image on /data mounted at /mnt/iso, a folder of it shown elsewhere, and a loop device straight on a partition
    (whose mount the kernel doesn't count as a use of it): in reverse of the order they were mounted in."""
    h = computer(tmp_path, {**DISKS, "sdb": ["sdb1", "sdb2"]}, [
        SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="ext4", mp="/data"), n("sdb2", fs="ext4")]),
        n("loop0", "loop", "iso9660", "/mnt/iso")],
        ON_DATA + "91 90 0:61 / /data/plain rw - fuse.gocryptfs /data/cipher rw\n92 22 7:0 / /mnt/iso ro - iso9660 /dev/loop0 ro\n"
        "93 22 7:1 / /mnt/raw rw - ext4 /dev/loop1 rw\n94 22 0:62 / /mnt/share rw - nfs4 srv:/x rw\n",
        loops={"loop0": "/data/some.iso", "loop1": "/dev/sdb2"})
    d = RT.find(h, "sdb")
    assert d.mounted == ["/data", "/data/plain", "/mnt/iso", "/mnt/raw"] and not RT.find(h, "sda").mounted
    for i, minor in enumerate(("7:0", "7:1")):
        folder = h.root / "sys/dev/block"
        folder.mkdir(parents=True, exist_ok=True)
        os.symlink(h.root / f"sys/class/block/loop{i}", folder / minor)
    step = RT.guide(h, "sdb", "sdb", kind="hdd").steps[1]
    assert step.commands == ["sudo umount /mnt/raw", "sudo umount /mnt/iso", "sudo umount /data/plain", "udisksctl unmount -b /dev/sdb1"]


def test_a_raid_and_a_volume_group_are_closed_and_stay_closed(tmp_path):
    """Neither was mentioned (the overwrite went under a running RAID), or came back with the next command: udev starts
    both again when a command has had the drive open for writing (seen on Fedora 45)."""
    lv = n("vg-data", "lvm", "ext4", "/data")
    h = computer(tmp_path, {**DISKS, "sdb": ["sdb1", "sdb2"], "sdc": ["sdc1"]}, [
        SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="linux_raid_member", ch=[n("md0", "raid1", "LVM2_member", ch=[lv])]), n("sdb2", fs="swap")]),
        n("sdc", "disk", ch=[n("sdc1", fs="linux_raid_member", ch=[n("md0", "raid1", "LVM2_member", ch=[lv])])])],
        ROOT + "90 22 253:0 / /data rw - ext4 /dev/mapper/vg-data rw\n", md=[("md0", ["sdb1", "sdc1"], [])], dm=[("dm-0", "vg-data", ["md0"])])
    steps = RT.guide(h, "sdb", "sdb", kind="hdd").steps
    assert steps.pop(1).text.startswith("What is in md0 and vg-data is on this drive and on sdc together. A mirror goes on")
    assert steps[1].commands == ["udisksctl unmount -b /dev/mapper/vg-data", "sudo vgchange -an vg", "sudo mdadm --stop /dev/md0"]
    assert steps[2].title == "Take it out of its RAID or volume group" and steps[2].commands == ["sudo wipefs -a /dev/sdb1"]
    assert steps[3].commands[0].startswith("sudo wipefs -qna /dev/sdb && sudo dd ")


def test_every_command_that_erases_asks_first(tmp_path):
    """Whatever kind of drive, and whatever it says it can do: nothing that erases runs unless the drive is out of use."""
    d = RT.Disk("sdb", kind="ssd", luks=["/dev/sdb1"], tree=[blockdev.Device("sdb", "disk", None, [], False),
                                                             blockdev.Device("sdb1", "part", "crypto_LUKS", [], False)])
    ata = {"supported": True, "enhanced": True, "sanitize": {"crypto": True, "block": True}}
    nvme = {"format": True, "format_crypto": True, "sanitize": {"crypto": True, "block": True}}
    commands = [c for s in [RT._crypto_erase(d, True), *RT._hdd_steps(d, {"ata": ata}), *RT._flash_firmware_steps(d, "ssd", {"ata": ata}),
                            *RT._flash_firmware_steps(d, "nvme", {"nvme": nvme}), *RT._flash_firmware_steps(d, "emmc", None)] for c in s.commands]
    reads = ("sudo cryptsetup luksDump ", "sudo cmp ", "sudo nvme sanitize-log ", "sudo hdparm --sanitize-status ")
    erases = [c for c in commands if not c.startswith(reads)]
    assert len(erases) == 12 and all(c.startswith("sudo wipefs -qna /dev/sdb") and " && sudo " in c for c in erases)


def test_an_nvme_drive_divided_into_several(tmp_path):
    """Sanitize, and on many drives format, clears every namespace: also the one the system is on."""
    h = computer(tmp_path, {"nvme0n1": ["nvme0n1p1"], "nvme0n2": ["nvme0n2p1"], "nvme1n1": [], "nvme1n2": []}, [
        n("nvme0n1", "disk", ch=[n("nvme0n1p1", fs="ext4", mp="/")]), n("nvme0n2", "disk", ch=[n("nvme0n2p1", fs="ext4")]),
        n("nvme1n1", "disk"), n("nvme1n2", "disk")], "22 1 259:1 / / rw - ext4 /dev/nvme0n1p1 rw\n")
    step = next(s for s in RT.guide(h, "nvme0n2", "nvme0n2").steps if "own erase" in s.title)
    assert not step.commands and "nvme0n1 can't be erased now" in step.text and "holds the running system" in step.text
    step = next(s for s in RT.guide(h, "nvme1n1", "nvme1n1").steps if "own erase" in s.title)
    assert step.commands == ["sudo wipefs -qna /dev/nvme1n1 /dev/nvme1n2 && sudo nvme format /dev/nvme1n1 --ses=1"]
    assert any("nvme1n1, nvme1n2" in e for e in step.side_effects)


def test_a_links_end_isnt_looked_for_on_a_share(tmp_path, monkeypatch):
    h = computer(tmp_path, DISKS, [SYSTEM, SPARE], ROOT + "80 22 0:44 / /home rw - nfs4 srv:/home rw\n")
    asked = []
    monkeypatch.setattr(os, "readlink", lambda p: asked.append(str(p)) or (_ for _ in ()).throw(OSError()))
    assert Backing(h, []).real("/home/alice/x") == "/home/alice/x"
    assert asked == [str(h.root / "home")]


# ------------------------------------------------------------------ is the root encrypted?

LUKS = [("dm-0", "cr", ["sda2"])]
CRYPT_ROOT = ROOT.replace("/dev/sda2", "/dev/mapper/cr")
ENCRYPTED = n("sda", "disk", ch=[n("sda1", fs="vfat", mp="/boot/efi"), n("sda2", fs="crypto_LUKS", ch=[n("cr", "crypt", "ext4", "/")])])
LV = n("vg-root", "lvm", "ext4", "/")
PV = n("sda", "disk", ch=[n("sda1", fs="vfat", mp="/boot/efi"), n("sda2", fs="crypto_LUKS", ch=[n("cr", "crypt", "LVM2_member", ch=[LV])])])
LVM_ROOT = ROOT.replace("/dev/sda2", "/dev/mapper/vg-root")


def checks(cat, h):
    res = Runner(cat, h).scan(only=["enc.fde_missing", "enc.partial_fde"]).results
    return res["enc.fde_missing"].status, res["enc.partial_fde"].status


@pytest.mark.parametrize("tree, under, dm, wanted", [
    ([PV], ["dm-0"], (), (Status.PASS, Status.PASS)),
    ([PV, n("sdb", "disk", ch=[n("sdb1", fs="LVM2_member", ch=[LV])])], ["dm-0", "sdb1"], (), (Status.FAIL, Status.FAIL)),
    ([PV], ["dm-0", "sdb1"], (), (Status.FAIL, Status.FAIL)),
    ([PV, n("sdb", "disk")], ["dm-0", "sdb1"], (), (Status.FAIL, Status.FAIL)),
    ([PV], ["dm-0", "dm-2"], [("dm-2", "cr2", ["sdb1"])], (Status.PASS, Status.PASS)),
    ([PV], ["dm-0", "loop0"], (), (Status.UNKNOWN, Status.UNKNOWN))],
    ids=["one drive", "lsblk lists both", "the plain drive left out", "its partition left out", "an encrypted one left out",
         "one that can't be told of"])
def test_a_volume_partly_on_a_drive_lsblk_left_out(cat, tmp_path, tree, under, dm, wanted):
    """/ on a volume over an encrypted partition and a plain one lsblk didn't list: both checks passed."""
    h = computer(tmp_path, DISKS, tree, LVM_ROOT, loops={"loop0": "/x"}, dm=[*LUKS, *dm, ("dm-1", "vg-root", under)])
    assert checks(cat, h) == wanted


def test_an_encrypted_volume_on_a_partly_plain_one_is_encrypted(cat, tmp_path):
    """LUKS on LVM: what is under the encryption doesn't matter; what is on it does."""
    h = computer(tmp_path, DISKS, [n("sda", "disk", ch=[n("sda2", fs="crypto_LUKS", ch=[n("cr", "crypt", "LVM2_member", ch=[
        n("vg-a", "lvm", "crypto_LUKS", ch=[n("cr2", "crypt", "ext4", "/")])])])])], ROOT.replace("/dev/sda2", "/dev/mapper/cr2"),
        dm=[*LUKS, ("dm-1", "vg-a", ["dm-0", "sdb1"]), ("dm-2", "cr2", ["dm-1"])])
    assert checks(cat, h) == (Status.PASS, Status.PASS)


@pytest.mark.parametrize("sdb, wanted", [
    ([n("sdb", "disk", ch=[n("sdb1", fs="ext4", mp="/home")])], (Status.PASS, Status.FAIL)),
    ([n("sdb", "disk", ch=[n("sdb1", fs="ext4")])], (Status.PASS, Status.FAIL)),
    ([n("sdb", "disk", ch=[n("sdb1")])], (Status.PASS, Status.FAIL)),
    ([], (Status.UNKNOWN, Status.UNKNOWN))],
    ids=["lsblk says where it is mounted", "lsblk doesn't", "nor what it is", "lsblk left it out"])
def test_a_plain_home_lsblk_shows_no_mount_point_for(cat, tmp_path, sdb, wanted):
    """The kernel's mount table says /home is on sdb1, which lsblk listed as mounted nowhere: "every other filesystem is
    encrypted"."""
    h = computer(tmp_path, DISKS, [ENCRYPTED, *sdb], CRYPT_ROOT + "90 22 8:17 / /home rw - ext4 /dev/sdb1 rw\n", dm=LUKS)
    assert checks(cat, h) == wanted


def test_the_mount_seen_is_the_one_on_top():
    M = blockdev.Mount
    auto, boot = M("/boot", "0:33", "autofs", "systemd-1", "", "30", "22"), M("/boot", "8:17", "vfat", "/dev/sdb1", "", "40", "30")
    for order in ([auto, boot], [boot, auto]):              # newer kernels list them by another number than the order
        assert blockdev.seen_mounts(order) == {"/boot": boot}


# ------------------------------------------------------------------ what is on this drive and on others too

THREE = {**DISKS, "sdc": ["sdc1"]}


def steps(h, name="sdb", **kw):
    return {s.title: s for s in RT.guide(h, name, name, **{"kind": "hdd", **kw}).steps}


def every(found) -> list[str]:
    return [c for s in found.values() for c in s.commands]


def over_two(of, layer):
    """sdb1 and sdc1, each part of `layer`."""
    return [SYSTEM, *(n(d, "disk", ch=[n(f"{d}1", fs=of, ch=[layer])]) for d in ("sdb", "sdc"))]


@pytest.mark.parametrize("layout", ["a mirror", "a volume over both"])
def test_the_keys_of_what_another_drive_holds_too_are_left_alone(tmp_path, layout):
    """Retiring one disk of an encrypted mirror destroyed the keys, and with them everything on the other."""
    safe = n("safe", "crypt", "ext4", "/data")
    if layout == "a mirror":
        h = computer(tmp_path, THREE, over_two("linux_raid_member", n("md0", "raid1", "crypto_LUKS", ch=[safe])),
                     ROOT + "90 22 253:0 / /data rw - ext4 /dev/mapper/safe rw\n", md=[("md0", ["sdb1", "sdc1"], [])], dm=[("dm-0", "safe", ["md0"])])
    else:
        h = computer(tmp_path, THREE, over_two("LVM2_member", n("vgd-secret", "lvm", "crypto_LUKS", ch=[safe])),
                     ROOT + "90 22 253:1 / /data rw - ext4 /dev/mapper/safe rw\n",
                     dm=[("dm-0", "vgd-secret", ["sdb1", "sdc1"]), ("dm-1", "safe", ["dm-0"])])
    for kind in ("hdd", "ssd"):
        found = steps(h, kind=kind, from_start=True)
        assert not any("cryptsetup erase" in c for c in every(found)) and not any("Destroy the keys" in t for t in found)
        said = found["Its encryption keys are left as they are"]
        assert "is on sdc too" in said.text and "Only if sdb and sdc are all to be erased" in said.side_effects[0]
        titles = list(found)
        assert titles.index("Copy what you want to keep: part of it is on other drives") < titles.index("Unmount it")
        assert every(found)[1:5] == ["udisksctl unmount -b /dev/mapper/safe", "sudo cryptsetup close safe",
                                     "sudo mdadm --stop /dev/md0" if layout == "a mirror" else "sudo vgchange -an vgd", "sudo wipefs -a /dev/sdb1"]


def test_an_encrypted_part_of_a_mirrored_group_keeps_its_own_keys_step(tmp_path):
    """What is on this drive alone is crypto-erased as before, though something else on it is on another drive too."""
    h = computer(tmp_path, {**DISKS, "sdb": ["sdb1", "sdb2"], "sdc": ["sdc1"]}, [
        SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="linux_raid_member", ch=[n("md0", "raid1", "crypto_LUKS")]), n("sdb2", fs="crypto_LUKS")]),
        n("sdc", "disk", ch=[n("sdc1", fs="linux_raid_member", ch=[n("md0", "raid1", "crypto_LUKS")])])], ROOT, md=[("md0", ["sdb1", "sdc1"], [])])
    found = steps(h)
    assert [c for c in every(found) if "cryptsetup" in c] == ["sudo wipefs -qna /dev/sdb2 && sudo cryptsetup erase /dev/sdb2", "sudo cryptsetup luksDump /dev/sdb2"]
    assert "/dev/md0 is encrypted" in found["Its encryption keys are left as they are"].text


ON_LVM = ROOT.replace("8:2 / / ", "253:0 / / ").replace("/dev/sda2", "/dev/mapper/vg0-root")


def group(*here, other=None):
    """The volume group vg0 on sda2, or on `other`, and on sdb1, which holds `here`."""
    other = other or ("sda", n("vg0-root", "lvm", "ext4", "/"))
    first = SYSTEM if other[0] != "sda" else n("sda", "disk", ch=[n("sda1", fs="vfat", mp="/boot/efi"), n("sda2", fs="LVM2_member", ch=[other[1]])])
    more = [] if other[0] == "sda" else [n(other[0], "disk", ch=[n(other[0] + "1", fs="LVM2_member", ch=[other[1]])])]
    return [first, n("sdb", "disk", ch=[n("sdb1", fs="LVM2_member", ch=here)]), *more]


def test_a_drive_of_the_systems_volume_group_is_taken_out_of_it(tmp_path):
    """vgchange -an turns off nothing while the system uses the group: no command after it could ever run."""
    h = computer(tmp_path, DISKS, group(n("vg0-my--data", "lvm", "ext4", "/data"), n("vg0-old", "lvm", "ext4")),
                 ON_LVM + "90 22 253:1 / /data rw - ext4 /dev/mapper/vg0-my--data rw\n",
                 dm=[("dm-0", "vg0-root", ["sda2"]), ("dm-1", "vg0-my--data", ["sdb1"]), ("dm-2", "vg0-old", ["sdb1"])])
    assert offered(h) == {"sdb"}
    found = steps(h)
    assert found["Unmount it"].commands == ["udisksctl unmount -b /dev/mapper/vg0-my--data", "sudo lvremove vg0/old vg0/my-data",
                                            "sudo vgreduce vg0 /dev/sdb1"]
    assert "asks before it deletes" in found["Unmount it"].text and not any("vgchange" in c for c in every(found))
    assert found["Take it out of its RAID or volume group"].commands == ["sudo wipefs -a /dev/sdb1"]


def test_a_volume_group_with_a_volume_in_use_on_another_drive(tmp_path):
    """Not the system's: the other drive's volume, mounted, was named nowhere, and kept the group in use."""
    h = computer(tmp_path, THREE, group(n("vg0-a", "lvm", "ext4", "/a"), other=("sdc", n("vg0-b", "lvm", "ext4", "/b"))),
                 ROOT + "90 22 253:0 / /a rw - ext4 /dev/mapper/vg0-a rw\n91 22 253:1 / /b rw - ext4 /dev/mapper/vg0-b rw\n",
                 dm=[("dm-0", "vg0-a", ["sdb1"]), ("dm-1", "vg0-b", ["sdc1"])])
    assert steps(h)["Unmount it"].commands == ["udisksctl unmount -b /dev/mapper/vg0-a", "sudo lvremove vg0/a", "sudo vgreduce vg0 /dev/sdb1"]
    assert steps(h, "sdc")["Unmount it"].commands == ["udisksctl unmount -b /dev/mapper/vg0-b", "sudo lvremove vg0/b", "sudo vgreduce vg0 /dev/sdc1"]


def test_an_encrypted_volume_of_a_shared_group_loses_its_keys_before_it_is_removed(tmp_path):
    h = computer(tmp_path, DISKS, group(n("vg0-secret", "lvm", "crypto_LUKS", ch=[n("safe", "crypt", "ext4", "/data")])),
                 ON_LVM + "90 22 253:2 / /data rw - ext4 /dev/mapper/safe rw\n",
                 dm=[("dm-0", "vg0-root", ["sda2"]), ("dm-1", "vg0-secret", ["sdb1"]), ("dm-2", "safe", ["dm-1"])])
    assert every(steps(h))[1:8] == [
        "udisksctl unmount -b /dev/mapper/safe", "sudo cryptsetup close safe",
        "sudo wipefs -qna /dev/mapper/vg0-secret && sudo cryptsetup erase /dev/mapper/vg0-secret", "sudo cryptsetup luksDump /dev/mapper/vg0-secret",
        "sudo lvremove vg0/secret", "sudo vgreduce vg0 /dev/sdb1", "sudo wipefs -a /dev/sdb1"]


def test_lvms_own_layers_arent_named_as_volumes(tmp_path):
    """A pool of thin volumes and a snapshot: what lsblk lists between them and the drive is LVM's, by its uuid."""
    ident = "x" * 32
    layers = {"vg0-pool_tdata": "-tdata", "vg0-pool-tpool": "-tpool", "vg0-pool": "-pool", "vg0-thin": "", "vg0-old-real": "-real", "vg0-old": "",
              "vg0-snap-cow": "-cow", "vg0-snap": ""}
    snap = n("vg0-snap", "lvm", "ext4")
    h = computer(tmp_path, DISKS, group(
        n("vg0-pool_tdata", "lvm", ch=[n("vg0-pool-tpool", "lvm", ch=[n("vg0-pool", "lvm"), n("vg0-thin", "lvm", "ext4")])]),
        n("vg0-old-real", "lvm", ch=[n("vg0-old", "lvm", "ext4"), snap]), n("vg0-snap-cow", "lvm", ch=[snap])), ON_LVM,
        dm=[("dm-0", "vg0-root", ["sda2"]), *((f"dm-{i}", name, ["sdb1"]) for i, name in enumerate(layers, 1))])
    for i, (name, suffix) in enumerate(layers.items(), 1):
        (h.root / f"sys/block/dm-{i}/dm/uuid").write_text(f"LVM-{ident}{name.replace('-', '_'):y<32}{suffix}\n")
    assert steps(h)["Unmount it"].commands[0] == "sudo lvremove vg0/snap vg0/old vg0/thin vg0/pool"


def test_a_volume_on_this_drive_and_another_of_a_group_in_use(tmp_path):
    """A mirror, a cache or a volume that goes on on the next drive: which it is, and what to do, isn't the app's to say."""
    both = n("vg0-big", "lvm", "ext4", "/big")
    h = computer(tmp_path, THREE, [*group(both, other=("sdc", both)), ], ROOT + "90 22 253:0 / /big rw - ext4 /dev/mapper/vg0-big rw\n",
                 dm=[("dm-0", "vg0-big", ["sdb1", "sdc1"])])
    assert steps(h)["Unmount it"].commands == ["udisksctl unmount -b /dev/mapper/vg0-big", "sudo vgchange -an vg0"]     # all of the group
    two = group(both, other=("sdc", both))
    two[-1]["children"][0]["children"].append(n("vg0-c", "lvm", "ext4", "/c"))
    h = computer(tmp_path / "c", THREE, two, ROOT + "90 22 253:0 / /big rw - ext4 /dev/mapper/vg0-big rw\n",
                 dm=[("dm-0", "vg0-big", ["sdb1", "sdc1"]), ("dm-1", "vg0-c", ["sdc1"])])
    said = RT.blocked(RT.find(h, "sdb"))
    assert "vg0/big is on this drive and on sdc" in said and "sudo pvmove /dev/sdb1" in said and "lvconvert -m0 vg0/big /dev/sdb1" in said
    assert offered(h) == {"sdc"}                      # which every volume of the group is on: closed whole


def test_a_part_of_a_volume_group_nothing_is_on(tmp_path):
    """Which group, only root can ask: wiped without a word, the system's own was left with a drive missing."""
    found = steps(computer(tmp_path, DISKS, group(), ON_LVM, dm=[("dm-0", "vg0-root", ["sda2"])]))
    assert found["Take it out of its volume group"].commands == [
        "sudo pvs -o pv_name,vg_name,pv_size,pv_used /dev/sdb1", "sudo vgreduce $(sudo pvs --noheadings -o vg_name /dev/sdb1) /dev/sdb1"]
    assert "still in use" in found["Take it out of its volume group"].text and found["Take LVM's mark off it"].commands == ["sudo wipefs -a /dev/sdb1"]


def test_an_unused_part_of_a_group_in_an_encrypted_volume(tmp_path):
    """Taken out of the group before the volume is closed under it."""
    tree = group()
    tree[1]["children"] = [n("sdb1", fs="crypto_LUKS", ch=[n("cr2", "crypt", "LVM2_member")])]
    h = computer(tmp_path, DISKS, tree, ON_LVM, dm=[("dm-0", "vg0-root", ["sda2"]), ("dm-1", "cr2", ["sdb1"])])
    assert [c for c in every(steps(h))[1:] if not c.startswith(("sudo wipefs", "sudo cmp"))] == [
        "sudo pvs -o pv_name,vg_name,pv_size,pv_used /dev/mapper/cr2",
        "sudo vgreduce $(sudo pvs --noheadings -o vg_name /dev/mapper/cr2) /dev/mapper/cr2", "sudo cryptsetup close cr2",
        "sudo cryptsetup luksDump /dev/sdb1"]


def test_a_group_in_use_with_a_part_on_a_mirror(tmp_path):
    """The system's group, with a volume on a RAID of two other drives: one of them is taken out of the RAID."""
    raid = n("md0", "raid1", "LVM2_member", ch=[n("vg0-data", "lvm", "ext4", "/data")])
    h = computer(tmp_path, THREE, [group()[0], *over_two("linux_raid_member", raid)[1:]], ON_LVM + "90 22 253:1 / /data rw - ext4 /dev/mapper/vg0-data rw\n",
                 md=[("md0", ["sdb1", "sdc1"], [])], dm=[("dm-0", "vg0-root", ["sda2"]), ("dm-1", "vg0-data", ["md0"])])
    assert "sudo mdadm /dev/md0 --fail /dev/sdb1 --remove /dev/sdb1: a mirror goes on" in RT.blocked(RT.find(h, "sdb")) and offered(h) == set()


def test_what_is_mounted_in_a_folder_of_the_drive_goes_first(tmp_path):
    """Another drive's filesystem, and a share in that: the drive's own couldn't be unmounted, and nothing said why."""
    h = computer(tmp_path, THREE, [SYSTEM, DATA, n("sdc", "disk", ch=[n("sdc1", fs="ext4", mp="/data/photos")])],
                 ON_DATA + "91 90 8:33 / /data/photos rw - ext4 /dev/sdc1 rw\n92 91 0:62 / /data/photos/nas rw - nfs4 srv:/x rw\n")
    assert steps(h)["Unmount it"].commands == ["sudo umount /data/photos/nas", "sudo umount /data/photos", "udisksctl unmount -b /dev/sdb1"]
    assert offered(h) == {"sdb", "sdc"}


def test_a_btrfs_over_two_drives_says_so(tmp_path):
    h = computer(tmp_path, THREE, [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="btrfs", mp="/data")]), n("sdc", "disk", ch=[n("sdc1", fs="btrfs")])],
                 ROOT + "90 22 0:50 / /data rw - btrfs /dev/sdb1 rw\n")
    devices = h.root / "sys/fs/btrfs/5b1e7a52-0000-4000-8000-000000000000/devices"
    devices.mkdir(parents=True)
    for part in ("sdb1", "sdc1"):
        os.symlink(h.root / "sys/class/block" / part, devices / part)
    for name, other in (("sdb", "sdc"), ("sdc", "sdb")):
        found = steps(h, name)
        assert f"is on this drive and on {other} together" in found["Copy what you want to keep: part of it is on other drives"].text
        assert len(found["Unmount it"].commands) == 1


def test_a_system_extension_doesnt_keep_every_drive_from_being_retired(tmp_path):
    """systemd-sysext's overlay on /usr, as Fedora 45 writes it: its extensions' folders are seen by the command that
    merged them alone, and every drive was refused for as long as one was."""
    line = ("60 22 0:99 / /usr ro,nodev,relatime shared:1447 - overlay {} ro,seclabel,lowerdir=/run/systemd/{}/meta/usr:"
            "/run/systemd/{}/extensions/tools/usr:{},redirect_dir=on\n")
    run = "26 22 0:20 / /run rw - tmpfs tmpfs rw\n"
    assert offered(computer(tmp_path, DISKS, [SYSTEM, SPARE], ROOT + run + line.format("sysext", "sysext", "sysext", "/usr"))) == {"sdb"}
    # any other overlay whose folders can't be found, or one with nothing else to go by
    for i, bad in enumerate((line.format("overlay", "sysext", "sysext", "/usr"), line.format("sysext", "sysext", "sysext", "/run/systemd/sysext/usr"))):
        with pytest.raises(RT.Refused, match="under /usr"):
            RT.disks(computer(tmp_path / str(i), DISKS, [SYSTEM, SPARE], ROOT + run + bad))


# ------------------------------------------------------------------ the review of e5c0dfc

@pytest.mark.parametrize("kind", ["hdd", "ssd"])
@pytest.mark.parametrize("table, by", [("", ""), ("90 22 253:0 / /data rw - ext4 /dev/mapper/safe rw\n", "open")], ids=["closed", "in use"])
def test_the_keys_on_a_partition_of_a_mirror_are_left_alone(tmp_path, kind, table, by):
    """Only the RAID itself was looked up: the encrypted partition on it counted as this drive's own, and the first drive's
    commands destroyed the keys of both copies."""
    inner = n("md0p1", "part", "crypto_LUKS", ch=[n("safe", "crypt", "ext4", "/data")] if by else ())
    h = computer(tmp_path, THREE, over_two("linux_raid_member", n("md0", "raid1", ch=[inner])), ROOT + table,
                 md=[("md0", ["sdb1", "sdc1"], ["md0p1"])], dm=[("dm-0", "safe", ["md0p1"])] if by else ())
    for name, other in (("sdb", "sdc"), ("sdc", "sdb")):
        found = steps(h, name, kind=kind, from_start=True)
        assert not any("cryptsetup erase" in c for c in every(found)) and not any("Destroy the keys" in t for t in found)
        said = found["Its encryption keys are left as they are"]
        assert "/dev/md0p1 is encrypted" in said.text and f"is on {other} too" in said.text
        assert f"What is in {'md0, md0p1 and safe' if by else 'md0 and md0p1'} is on this drive and on {other} together" in \
            found["Copy what you want to keep: part of it is on other drives"].text


def test_the_keys_on_a_partition_of_a_mirror_that_cant_be_read(tmp_path):
    raid = n("md0", "raid1", ch=[n("md0p1", "part", "crypto_LUKS")])
    h = computer(tmp_path, THREE, over_two("linux_raid_member", raid), ROOT, md=[("md0", ["sdb1", "sdc1"], [])])
    assert offered(h) == set() and "Which drives md0p1, on this drive, is on couldn't be read" in RT.blocked(RT.find(h, "sdb"))


PAIR = [SYSTEM, *(n(d, "disk", ch=[n(f"{d}1", fs="btrfs")]) for d in ("sdb", "sdc"))]
AUTO = "UUID=5b1e /boot btrfs noauto,x-systemd.automount 0 0\n"


@pytest.mark.parametrize("files", [
    {"/etc/fstab": AUTO}, {"/etc/fstab": AUTO.replace("UUID=5b1e", "/dev/sdb1")}, {"/etc/fstab": AUTO.replace("UUID=5b1e", "/dev/sdq1")},
    {UNIT: "[Mount]\nWhat=/dev/disk/by-uuid/5b1e\nWhere=/boot\nType=btrfs\n", "/etc/fstab": AUTO},
    {"/etc/fstab": AUTO.replace("btrfs", "auto")}], ids=["by UUID", "by device", "by one that is gone", "its unit", "no type given"])
@pytest.mark.parametrize("table", [IDLE, IDLE[:IDLE.index("30 22")]], ids=["an automount", "not mounted"])
def test_boot_on_two_drives_that_isnt_mounted_now(tmp_path, files, table):
    """udev's name for it is on one of its drives: the other had commands. Which others there are, the kernel only says
    of a mounted one."""
    h = computer(tmp_path, THREE, PAIR, table, files=files)
    (h.root / "dev/disk/by-uuid").mkdir(parents=True)
    os.symlink("../../sdb1", h.root / "dev/disk/by-uuid/5b1e")
    with pytest.raises(RT.Refused, match="/boot, which .*try again"):
        RT.disks(h)
    # opened, as it says to: both are the system's
    (h.root / "proc/self/mountinfo").write_text(table + "31 22 0:50 / /boot rw - btrfs /dev/sdb1 rw\n")
    devices = h.root / "sys/fs/btrfs/5b1e7a52-0000-4000-8000-000000000000/devices"
    devices.mkdir(parents=True)
    for part in ("sdb1", "sdc1"):
        os.symlink(h.root / "sys/class/block" / part, devices / part)
    assert {d.name for d in RT.disks(h) if "/boot" in d.system} == {"sdb", "sdc"} and offered(h) == set()


@skip_if_root
def test_a_table_that_cant_be_read_isnt_an_empty_one(tmp_path):
    files = {"/etc/fstab": "/dev/sdb1 /boot ext4 noauto 0 2\n"}
    h = computer(tmp_path, DISKS, [SYSTEM, SPARE], ROOT, files=files)
    assert offered(h) == set() and RT.find(h, "sdb").system == ["/boot, not mounted now"]
    (h.root / "etc/fstab").chmod(0)
    try:
        with pytest.raises(RT.Refused, match="/etc/fstab.*couldn't be read"):
            RT.disks(h)
    finally:
        (h.root / "etc/fstab").chmod(0o644)
    for i, table in enumerate(("", "24 22 0:5 / /proc rw - proc proc rw\n")):
        with pytest.raises(RT.Refused, match="what is mounted couldn't be read"):
            RT.disks(computer(tmp_path / str(i), DISKS, [SYSTEM, SPARE], table, files=files))


@pytest.mark.parametrize("fs, asks", [("btrfs", "sudo btrfs filesystem show /dev/sdb1"), ("linux_raid_member", "sudo mdadm --examine /dev/sdb1"),
                                      ("zfs_member", "sudo zpool status -LP; sudo zpool import"),
                                      ("bcache", "sudo bcache-super-show /dev/sdb1"), ("jbd", "sudo dumpe2fs -h /dev/sdb1; lsblk -o PATH,UUID,MOUNTPOINTS"), ("ext4", "")])
def test_what_may_be_on_other_drives_too_is_said(tmp_path, fs, asks):
    found = steps(computer(tmp_path, DISKS, [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs=fs)])], ROOT))
    title = {"jbd": "See whose journal it holds", "bcache": "See what it is a cache for"}
    step = found.pop(title.get(fs, "See whether other drives have a part of it"), None)
    assert (step.commands if step else []) == (asks.split("; ") if asks else [])
    assert not any(t.startswith("See wh") for t in found)


@pytest.mark.parametrize("fs", [None, "", "ext4"])
def test_a_volume_groups_part_lsblk_gives_no_type_for(tmp_path, fs):
    """udev had no answer yet: the whole list failed (StopIteration), drives with nothing of the group on them too."""
    both = n("vg0-big", "lvm", "ext4", "/big")
    tree = [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs=fs, ch=[both])]),
            n("sdc", "disk", ch=[n("sdc1", fs="LVM2_member", ch=[both, n("vg0-c", "lvm", "ext4")])]), n("sdd", "disk", ch=[n("sdd1", fs="ext4")])]
    h = computer(tmp_path, {**THREE, "sdd": ["sdd1"]}, tree, ROOT + "90 22 253:0 / /big rw - ext4 /dev/mapper/vg0-big rw\n",
                 dm=[("dm-0", "vg0-big", ["sdb1", "sdc1"]), ("dm-1", "vg0-c", ["sdc1"])])
    assert offered(h) == {"sdc", "sdd"}                      # all of the group in use is on sdc: closed there
    assert "What kind of volume sdb1, on this drive, is couldn't be read" in RT.blocked(RT.find(h, "sdb"))


@pytest.mark.parametrize("gone", ["its devices", "its folder", "all of them", "shut"])
def test_a_mounted_btrfs_the_kernel_lists_no_drives_of(cat, tmp_path, gone):
    """The mount table says there is one: an encrypted drive and a plain one of the same filesystem passed both checks."""
    crypt = n("sdb", "disk", ch=[n("sdb1", fs="crypto_LUKS", ch=[n("safe", "crypt", "btrfs", "/")])])
    h = computer(tmp_path, THREE, [n("sda", "disk", ch=[n("sda1", fs="vfat", mp="/boot/efi")]), crypt, n("sdc", "disk", ch=[n("sdc1", fs="btrfs")])],
                 "22 1 0:40 / / rw shared:1 - btrfs /dev/mapper/safe rw\n23 22 8:1 / /boot/efi rw - vfat /dev/sda1 rw\n",
                 dm=[("dm-0", "safe", ["sdb1"])])
    fs = h.root / "sys/fs/btrfs/5b1e7a52-0000-4000-8000-000000000000"
    devices = fs / "devices"
    devices.mkdir(parents=True)
    os.symlink(h.root / "sys/class/block/dm-0", devices / "dm-0")
    os.symlink(h.root / "sys/class/block/sdc1", devices / "sdc1")
    assert Status.PASS not in checks(cat, h)
    if gone == "shut":
        if os.geteuid() == 0:
            pytest.skip("root can read every folder")
        devices.chmod(0)
    else:
        os.unlink(devices / "dm-0")
        os.unlink(devices / "sdc1")
        devices.rmdir()
        if gone != "its devices":
            fs.rmdir()
        if gone == "all of them":
            fs.parent.rmdir()
    try:
        assert set(checks(cat, h)) == {Status.UNKNOWN}
    finally:
        if gone == "shut":
            devices.chmod(0o755)
