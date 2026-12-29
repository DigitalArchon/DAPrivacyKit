"""What the review of 2a4b87b found around drives: the one a live system writes to, a file bound over another in the folder of a volume
and its header, what a systemd drop-in adds to fstab's line, and a snapshot that /sys doesn't show whole."""

from __future__ import annotations

import os
import re

import pytest

from conftest import skip_if_root
from daprivacyscanner.model import Status
from daprivacyscanner.tools import retire as RT
from test_review_b15_drives import both
from test_review_b15_keys import named
from test_review_b15_layouts import DISKS, ROOT, SPARE, SYSTEM, computer, n, offered
from test_review_b15_places import LIVE, OTHER, RUN, THREE, merged

# ------------------------------------------------------------------ a volume and its header in one folder

VAULT_IN_DATA = "vault /data/vault.img none luks,header=/data/hdr\n"
IDLE = "/dev/sdb1 /data ext4 noauto 0 0\n/dev/sdc1 /store ext4 noauto 0 0\n"


@pytest.mark.parametrize("bound, keeps", [("hdr", "sdc"), ("vault.img", "sdb")])
def test_a_file_that_another_is_bound_over_is_on_the_others_drive(tmp_path, bound, keeps):
    """Both in one folder by name, the volume and its header were taken to be on one drive: the one with the header was offered."""
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, OTHER], ROOT, files={
        "/etc/fstab": IDLE + f"/store/{bound} /data/{bound} none bind,noauto 0 0\n", "/etc/crypttab": VAULT_IN_DATA})
    assert keeps not in offered(h) and "encryption keys of vault" in RT.blocked(RT.find(h, keeps))


@pytest.mark.parametrize("bound", ["hdr", "vault.img", "both"])
def test_the_same_by_a_unit_or_with_both_bound_one_by_one(tmp_path, bound):
    files = {"/etc/fstab": IDLE, "/etc/crypttab": VAULT_IN_DATA}
    for name in ("hdr", "vault.img") if bound == "both" else (bound,):
        files[f"/etc/systemd/system/data-{name}.mount"] = f"[Mount]\nWhat=/store/{name}\nWhere=/data/{name}\nType=none\nOptions=bind\n"
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, OTHER], ROOT, files=files)
    assert ("sdb" if bound == "vault.img" else "sdc") not in offered(h)


def test_a_header_that_is_a_link_out_of_the_folder_isnt_beside_the_volume(tmp_path):
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, OTHER], ROOT, files={"/etc/fstab": IDLE, "/etc/crypttab": VAULT_IN_DATA})
    (h.root / "data").mkdir()
    os.symlink("/store/hdr", h.root / "data/hdr")                       # in the folder /data is to be mounted on
    assert "sdc" not in offered(h)


def test_each_name_in_a_folder_of_an_automounters_is_a_mount_of_its_own(tmp_path):
    table = ROOT + "50 22 0:45 / /misc rw - autofs /etc/auto.misc rw,fd=7,indirect\n"
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, OTHER], table, files={
        "/etc/auto.misc": "vault -fstype=ext4 :/dev/sdb1\nhdr -fstype=ext4 :/dev/sdc1\n", "/etc/crypttab": "vault /misc/vault none luks,header=/misc/hdr\n"})
    assert "sdc" not in offered(h)


# ------------------------------------------------------------------ the drive a live system writes to

STICK_AT = {name: f"30 22 8:17 / {medium} ro - iso9660 /dev/sdb1 ro\n" for name, (_, medium) in LIVE.items()}
SAID = {"Ubuntu": "BOOT_IMAGE=/casper/vmlinuz boot=casper persistent --- quiet splash", "Debian": "BOOT_IMAGE=/live/vmlinuz boot=live persistence",
        "Fedora": "BOOT_IMAGE=/images/vmlinuz root=live:CDLABEL=F44 rd.live.image rd.live.overlay=UUID=AB-12"}


def live(tmp_path, name, said="", upper="", more="", files=None):
    """A live system from the stick sdb, beside sda, which has an ext4 on it."""
    root, medium = LIVE[name]
    root = re.sub("upperdir=[^,\n]*", f"upperdir={upper}", root) if upper else root
    tree = [n("sda", "disk", ch=[n("sda1", fs="ext4")]), n("sdb", "disk", tran="usb", rm=True, ch=[n("sdb1", fs="iso9660", mp=medium)]), OTHER]
    files = {"/proc/cmdline": (said or SAID[name].split(" persist")[0].split(" rd.live.ov")[0]) + "\n", **(files or {})}
    return merged(computer(tmp_path, {"sda": ["sda1"], "sdb": ["sdb1"], "sdc": ["sdc1"]}, tree, files=files, mountinfo=root + STICK_AT[name] + more, usb=("sdb",)))


@pytest.mark.parametrize("name, upper", [("Ubuntu", "/cow/upper"), ("Debian", "/run/live/persistence/sda1/rw"), ("Fedora", "/run/initramfs/overlayfs/x")])
@pytest.mark.parametrize("said", [True, False])
def test_the_drive_a_live_system_writes_to_is_never_offered(tmp_path, name, upper, said):
    """The layer it is on was known, and forgotten with the one that couldn't be found."""
    h = live(tmp_path, name, SAID[name] if said else "", upper, f"31 22 8:1 / {os.path.dirname(upper)} rw - ext4 /dev/sda1 rw\n")
    assert offered(h) == {"sdc"} and "/" in RT.find(h, "sda").system


def test_the_link_dracut_makes_to_it_is_followed(tmp_path):
    h = live(tmp_path, "Fedora", SAID["Fedora"], more="31 22 8:1 / /run/initramfs/overlayfs rw - ext4 /dev/sda1 rw\n")
    os.symlink("/run/initramfs/overlayfs/LiveOS/overlay-x", h.root / "run/overlayfs")
    assert offered(h) == {"sdc"} and "/" in RT.find(h, "sda").system


@pytest.mark.parametrize("name", LIVE)
def test_with_what_it_writes_in_memory_both_drives_are_offered(tmp_path, name):
    h = live(tmp_path, name, upper={"Ubuntu": "/cow/upper"}.get(name, ""), more="31 22 0:44 / /cow rw - tmpfs tmpfs rw\n")
    assert offered(h) == {"sda", "sdc"}


def test_what_ubuntu_keeps_its_changes_on_is_in_no_list_of_mounts(tmp_path):
    """/cow is mounted by its start-up system, and isn't there once that has handed over: the kernel still says which filesystems are in use."""
    h = live(tmp_path, "Ubuntu", SAID["Ubuntu"])
    with pytest.raises(RT.Refused, match="what this live system keeps its changes on couldn't be found: start it without “persistent” in"):
        RT.disks(h)
    (h.root / "sys/fs/ext4/features").mkdir(parents=True)
    (h.root / "sys/fs/ext4/sda1").mkdir()
    assert offered(h) == {"sdc"}
    assert RT.find(h, "sda").system == ["sda1, perhaps: a filesystem on it is in use where the app can't see it, by what started this computer or in a container"]
    # in a file on a drive that nothing shows either
    (h.root / "sys/fs/ext4/loop3").mkdir()
    (h.root / "sys/block/loop3/loop").mkdir(parents=True)
    (h.root / "sys/block/loop3/loop/backing_file").write_text("/writable-backing/writable\n")
    with pytest.raises(RT.Refused, match="persistent"):
        RT.disks(h)


@pytest.mark.parametrize("name, said", [("Ubuntu", "boot=casper persistent nopersistent"), ("Debian", "boot=live persistence nopersistence"),
                                        ("Fedora", "rd.live.image rd.live.overlay=none"), ("Fedora", "rd.live.image rd.live.overlay.size=8192"),
                                        ("Fedora", "rd.live.image rd.overlay=tmpfs:size=4G"), ("Fedora", "rd.live.image rd.overlay")])
def test_a_command_that_keeps_nothing_leaves_the_other_drives_to_be_erased(tmp_path, name, said):
    assert offered(live(tmp_path, name, said)) == {"sda", "sdc"}


@pytest.mark.parametrize("name, said, missing", [
    ("Fedora", "rd.live.image rd.live.overlay=UUID=AB-12", False), ("Fedora", "rd.live.image rd.live.overlay=UUID=AB-12:/LiveOS/o", False),
    ("Fedora", "rd.live.image rd.live.overlay=/dev/sda1:auto", False), ("Fedora", 'rd.live.image rd.overlay="LABEL=persist"', False),
    ("Fedora", "rd.live.image rd.overlay.crypt=LABEL=persist,fstype=ext3", False), ("Fedora", "rd.live.image rd.live.overlay=UUID=FF-FF:auto", True)])
def test_the_device_the_command_names_for_it(tmp_path, name, said, missing):
    """A snapshot of the device mapper: its file was let go of by its place (umount -l), and / says nothing of it."""
    h = live(tmp_path, name, said, upper="/gone/upper")
    named(h, by_uuid={"AB-12": "sda1"}, by_label={"persist": "sda1"})
    if missing:
        with pytest.raises(RT.Refused, match="keeps its changes on couldn't be found"):
            RT.disks(h)
    else:
        assert offered(h) == {"sdc"} and RT.find(h, "sda").system == ["what this live system keeps its changes on"]


def test_archs_own_words_for_it(tmp_path):
    root = "22 1 0:30 / / rw - overlay airootfs rw,lowerdir=/gone/airootfs,upperdir=/run/archiso/cowspace/x/upperdir\n" + RUN
    tree = [n("sda", "disk", ch=[n("sda1", fs="ext4")]), n("sdb", "disk", tran="usb", rm=True, ch=[n("sdb1", fs="iso9660")]), OTHER]
    table = root + "30 22 8:17 / /run/archiso/bootmnt ro - iso9660 /dev/sdb1 ro\n"
    for i, (more, said, can) in enumerate((
            ("31 22 8:1 / /run/archiso/cowspace rw - ext4 /dev/sda1 rw\n", "cow_label=persist", {"sdc"}),
            ("31 22 0:44 / /run/archiso/cowspace rw - tmpfs cowspace rw\n", "", {"sda", "sdc"}))):
        h = merged(computer(tmp_path / str(i), {"sda": ["sda1"], "sdb": ["sdb1"], "sdc": ["sdc1"]}, tree, table + more, usb=("sdb",),
                            files={"/proc/cmdline": f"archisobasedir=arch {said}\n"}))
        assert offered(h) == can
    h = merged(computer(tmp_path / "gone", {"sda": ["sda1"], "sdb": ["sdb1"], "sdc": ["sdc1"]}, tree, table.replace("/run/archiso/cowspace/x", "/gone"),
                        usb=("sdb",), files={"/proc/cmdline": "cow_label=persist\n"}))
    named(h, by_label={"persist": "sda1"})
    assert offered(h) == {"sdc"}


def test_a_filesystem_in_use_in_a_container_keeps_its_drive(tmp_path):
    """`dd` writes over one that is mounted elsewhere all the same."""
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, OTHER], ROOT)
    for name in ("features", "sda2", "sdc1"):
        (h.root / "sys/fs/ext4" / name).mkdir(parents=True)
        (h.root / "sys/fs/ext4" / name / "journal_task").write_text("<none>\n")
    assert offered(h) == {"sdb"} and "may hold a part of the running system (sdc1, perhaps: " in RT.blocked(RT.find(h, "sdc"))
    h = computer(tmp_path / "btrfs", THREE, [SYSTEM, SPARE, n("sdc", "disk", ch=[n("sdc1", fs="btrfs")])], ROOT)
    where = h.root / "sys/fs/btrfs/0c5e1a2b-0000-4000-8000-0000000000aa/devices"
    where.mkdir(parents=True)
    os.symlink(h.root / "sys/class/block/sdc1", where / "sdc1")
    assert offered(h) == {"sdb"}


@pytest.mark.parametrize("option", ["rtdev", "logdev"])
@pytest.mark.parametrize("where", ["home.mount.d/extra.conf", "mount.d/extra.conf"])
def test_what_a_drop_in_adds_to_fstabs_line_counts(tmp_path, option, where):
    """The unit made of fstab's line, with another device in its options: taken for the line itself, and that device's drive offered."""
    line = "/dev/sdc1 /home xfs noauto 0 0\n"
    unit = {"/run/systemd/generator/home.mount": "[Mount]\nWhere=/home\nWhat=/dev/sdc1\nType=xfs\nOptions=noauto\n"}
    tree = [SYSTEM, SPARE, n("sdc", "disk", ch=[n("sdc1", fs="xfs")])]
    h = computer(tmp_path, THREE, tree, ROOT, files={"/etc/fstab": line, **unit})
    assert offered(h) == {"sdb"}
    h = computer(tmp_path / "more", THREE, tree, ROOT, files={
        "/etc/fstab": line, **unit, f"/etc/systemd/system/{where}": f"[Mount]\nOptions={option}=/dev/sdb1\n"})
    assert offered(h) == set() and RT.find(h, "sdb").system == ["/home, not mounted now"]
    h = computer(tmp_path / "fstab", THREE, tree, ROOT, files={"/etc/fstab": line.replace("noauto", f"noauto,{option}=/dev/sdb1")})
    assert offered(h) == set()


def test_what_the_options_name_counts_though_the_drive_itself_isnt_connected(tmp_path):
    h = computer(tmp_path, DISKS, [SYSTEM, SPARE], ROOT, files={"/etc/fstab": "UUID=FF-FF /home xfs noauto,rtdev=/dev/sdb1 0 0\n"})
    named(h, by_uuid={"AB-12": "sdb1"})
    assert offered(h) == set()


def test_a_line_that_cant_be_told_is_said_once(tmp_path):
    """By fstab, not by the unit made of it too."""
    h = computer(tmp_path, DISKS, [SYSTEM, SPARE], ROOT, files={
        "/etc/fstab": "/dev/mapper/gone /home ext4 noauto 0 0\n", "/run/systemd/generator/home.mount": "[Mount]\nWhat=/dev/mapper/gone\nType=ext4\n"})
    with pytest.raises(RT.Refused) as e:
        RT.disks(h)
    assert str(e.value).count("/home, which") == 1


# ------------------------------------------------------------------ an encrypted volume's snapshot

def snapshot(tmp_path, area, lsblk=True, extra=()):
    under = [n("vg-snap-cow", "lvm", ch=[n("vg-snap", "lvm", "ext4")])] if lsblk else []
    lv = [n("vg-root-real", "lvm", ch=[n("vg-root", "lvm", "ext4", "/"), *([n("vg-snap", "lvm", "ext4")] if lsblk else [])])]
    tree = [n("sda", "disk", ch=[n("sda1", fs="crypto_LUKS", ch=[n("cr", "crypt", "LVM2_member", ch=lv + (under if area == "dm-0" else []))])]),
            n("sdb", "disk", ch=[n("sdb1", fs="LVM2_member", ch=under if area == "sdb1" else [])])]
    return computer(tmp_path, {"sda": ["sda1"], "sdb": ["sdb1"]}, tree, "22 1 253:2 / / rw - ext4 /dev/mapper/vg-root rw\n",
                    dm=[("dm-0", "cr", ["sda1"]), ("dm-1", "vg-root-real", ["dm-0"]), ("dm-2", "vg-root", ["dm-1"]), ("dm-3", "vg-snap-cow", [area]),
                        ("dm-4", "vg-snap", ["dm-1", "dm-3"]), *extra])


SHUT = ("dm-1/holders", "dm-4/slaves", "dm-1/dm/name", "dm-2/slaves", "dm-2/dm/name")


@skip_if_root
@pytest.mark.parametrize("lsblk", [True, False])
@pytest.mark.parametrize("area", ["sdb1", "dm-0"])
@pytest.mark.parametrize("shut", [*SHUT, ""])
def test_a_snapshot_the_kernel_doesnt_show_whole_is_no_pass(cat, tmp_path, area, shut, lsblk):
    """One of these that couldn't be read was an empty one: both checks passed. lsblk may show the snapshot all the same."""
    h = snapshot(tmp_path, area, lsblk)
    where = h.root / "sys/class/block" / shut
    if shut:
        where = where.resolve()
        mode = where.stat().st_mode
        where.chmod(0)
    try:
        got = both(cat, h)
    finally:
        if shut:
            where.chmod(mode)
    statuses = {got[c].status for c in ("enc.fde_missing", "enc.partial_fde")}
    if area == "sdb1":
        assert Status.PASS not in statuses and (lsblk or not shut) <= (got["enc.fde_missing"].status is Status.FAIL)
    else:
        assert statuses <= {Status.PASS, Status.UNKNOWN} and (Status.UNKNOWN in statuses) <= bool(shut)
        assert shut or got["enc.fde_missing"].status is Status.PASS
