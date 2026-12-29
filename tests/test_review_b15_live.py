"""What the review of 2a4b87b found around drives: the one a live system writes to, a file bound over another in the folder of a volume
and its header, what a systemd drop-in adds to fstab's line, and a snapshot that /sys doesn't show whole."""

from __future__ import annotations

import os
import pathlib
import re
from pathlib import Path

import pytest

from conftest import skip_if_root
from daprivacyscanner import blockdev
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


TWO = ROOT + "90 22 8:17 / /mnt/a rw - ext4 /dev/sdb1 rw\n91 22 8:33 / /mnt/b rw - ext4 /dev/sdc1 rw\n"
TWO_FSTAB = "/dev/sdb1 /mnt/a ext4 defaults 0 0\n/dev/sdc1 /mnt/b ext4 defaults 0 0\n"
OF_BOTH = {"mergerfs": "/mnt/a:/mnt/b /data fuse.mergerfs noauto 0 0\n", "mergerfs, its other type": "/mnt/a:/mnt/b /data mergerfs noauto 0 0\n",
           "overlay": "overlay /data overlay noauto,lowerdir=/mnt/a,upperdir=/mnt/b/u,workdir=/mnt/b/w 0 0\n",
           "a folder of it": "/mnt/a:/mnt/b /pool fuse.mergerfs noauto 0 0\n/pool/x /data none bind,noauto 0 0\n",
           "aufs": "none /data aufs noauto,br=/mnt/a:/mnt/b 0 0\n"}


@pytest.mark.parametrize("how", OF_BOTH)
@pytest.mark.parametrize("idle", [False, True])
def test_a_folder_that_is_several_shown_as_one_has_its_files_on_any_of_their_drives(tmp_path, how, idle):
    """The review of the fixes: the volume and its header in one folder of a pool that isn't mounted now, one on each drive, and the one
    with the header was offered for erasing. Whether the folders it is made of are mounted now, or not either."""
    tree = [SYSTEM, *(n(d, "disk", ch=[n(d + "1", fs="ext4", mp=None if idle else m)]) for d, m in (("sdb", "/mnt/a"), ("sdc", "/mnt/b")))]
    h = computer(tmp_path, THREE, tree, ROOT if idle else TWO, files={"/etc/fstab": TWO_FSTAB + OF_BOTH[how], "/etc/crypttab": VAULT_IN_DATA})
    assert offered(h) == set()
    for drive in ("sdb", "sdc"):
        assert "encryption keys of vault" in RT.blocked(RT.find(h, drive))


@pytest.mark.parametrize("bound, keeps", [("hdr", "sdc"), ("vault.img", "sdb")])
@pytest.mark.parametrize("named_in", ["fstab", "crypttab"])
def test_a_file_bound_over_another_through_a_link(tmp_path, bound, keeps, named_in):
    """/alias is a link to /data: what is mounted on /alias/hdr is seen at /data/hdr."""
    line, tab = f"/store/{bound} /alias/{bound} none bind,noauto 0 0\n", VAULT_IN_DATA
    if named_in == "crypttab":
        line, tab = line.replace("/alias", "/data"), tab.replace("/data", "/alias")
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, OTHER], ROOT, files={"/etc/fstab": IDLE + line, "/etc/crypttab": tab})
    os.symlink("/data", h.root / "alias")
    assert keeps not in offered(h)


def test_a_place_named_through_a_link_is_told_as_fstab_has_it(tmp_path):
    """And what is mounted there already isn't said not to be."""
    files = {"/etc/fstab": "/dev/sdb1 /alias/keys ext4 noauto 0 0\n", "/etc/crypttab": "vault /dev/sdc1 none luks,header=/srv/keys/hdr\n"}
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, OTHER], ROOT, files=files)
    os.symlink("/srv", h.root / "alias")
    assert offered(h) == {"sdc"} and "sudo mount /alias/keys" in RT.blocked(RT.find(h, "sdb"))
    h = computer(tmp_path / "home", THREE, [SYSTEM, SPARE, OTHER], ROOT + "90 22 8:17 / /srv/home rw - ext4 /dev/sdb1 rw\n", files={
        "/etc/fstab": "/dev/mapper/gone /alias/home ext4 noauto 0 0\n"})
    os.symlink("/srv", h.root / "alias")
    os.symlink("/srv/home", h.root / "home")
    assert offered(h) == {"sdc"}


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


READ_ONLY = "rd.live.image rd.live.overlay=UUID=AB-12:/LiveOS/overlay.img rd.live.overlay.readonly"


@pytest.mark.parametrize("said, can", [(READ_ONLY, {"sdc"}), (READ_ONLY.replace("AB-12", "FF-FF"), None), (READ_ONLY + "=0", {"sdc"}),
                                       (READ_ONLY.replace("AB-12", "FF-FF") + "=0", {"sda", "sdc"}), (READ_ONLY.replace("live.over", "over"), {"sdc"})])
def test_what_is_kept_and_only_read_is_on_the_named_device_too(tmp_path, said, can):
    """dracut's "readonly": what was kept before is a layer beneath one in memory, and the drive it is on was offered."""
    h = live(tmp_path, "Fedora", said, more="31 22 0:44 / /run/overlayfs rw - tmpfs tmpfs rw\n", upper="/run/overlayfs")
    named(h, by_uuid={"AB-12": "sda1"})
    if can is None:
        with pytest.raises(RT.Refused, match="keeps its changes on couldn't be found"):
            RT.disks(h)
    else:
        assert offered(h) == can


@skip_if_root
def test_a_layer_in_a_folder_of_roots_alone_isnt_in_memory(tmp_path):
    """LiveOS on the drive is root's alone: the link to it was taken for a folder of /run, and the drive offered."""
    h = live(tmp_path, "Fedora", SAID["Fedora"], more="31 22 8:1 / /run/initramfs/overlayfs rw - ext4 /dev/sda1 rw\n")
    os.symlink("/run/initramfs/overlayfs/LiveOS/overlay-x", h.root / "run/overlayfs")
    (h.root / "run/initramfs/overlayfs/LiveOS/overlay-x").mkdir(parents=True)
    (h.root / "run/initramfs/overlayfs/LiveOS").chmod(0)
    try:
        named(h, by_uuid={"AB-12": "sda1"})
        assert offered(h) == {"sdc"}
        (h.root / "dev/disk/by-uuid/AB-12").unlink()                    # by the way there alone
        assert offered(h) == {"sdc"}
    finally:
        (h.root / "run/initramfs/overlayfs/LiveOS").chmod(0o755)


def test_of_ubuntus_two_words_the_last_counts(tmp_path):
    with pytest.raises(RT.Refused, match="without “persistent”"):
        RT.disks(live(tmp_path / "a", "Ubuntu", "boot=casper nopersistent persistent"))
    assert offered(live(tmp_path / "b", "Ubuntu", "boot=casper persistent nopersistent")) == {"sda", "sdc"}
    assert offered(live(tmp_path / "c", "Debian", "boot=live nopersistence persistence")) == {"sda", "sdc"}


@pytest.mark.parametrize("label", ["writable", "casper-rw"])
def test_ubuntus_own_volume_for_it_opened_in_the_file_manager_too(tmp_path, label):
    """Every drive was refused then: it is in the list of mounts, so no longer one that nothing shows."""
    h = live(tmp_path, "Ubuntu", SAID["Ubuntu"], more=f"60 22 8:1 / /media/ubuntu/{label} rw - ext4 /dev/sda1 rw\n")
    (h.root / "sys/fs/ext4/sda1").mkdir(parents=True)
    named(h, by_label={label: "sda1"})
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
    assert offered(h) == {"sdb"} and RT.blocked(RT.find(h, "sdc")).startswith("A filesystem on this drive (sdc1) is in use where the app can't see it")
    assert "restart the computer" in RT.blocked(RT.find(h, "sdc")) and "umount" not in RT.blocked(RT.find(h, "sdc"))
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


XFS = "xfs noauto,nofail,logdev={} 0 0\n"


@pytest.mark.parametrize("main, tab", [("/dev/sdz1", ""), ("/dev/disk/by-uuid/FF-FF", ""), ("/dev/mapper/store", "store /dev/sdc1 none luks\n"), ("/dev/sdc1", "")])
def test_an_xfs_log_counts_wherever_the_rest_of_it_is(tmp_path, main, tab):
    """Closed, or not connected: the drive with the log alone was offered on some of these ways."""
    kind = "crypto_LUKS" if tab else "xfs"
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, n("sdc", "disk", ch=[n("sdc1", fs=kind)])], ROOT, files={
        "/etc/fstab": f"{main} /home " + XFS.format("/dev/sdb1"), "/etc/crypttab": tab})
    named(h, by_uuid={"AB-12": "sdb1"})
    assert offered(h) == (set() if "sdc1" in main + tab else {"sdc"}) and RT.find(h, "sdb").system == ["/home, not mounted now"]


@pytest.mark.parametrize("log", ["/dev/disk/by-id/usb-gone-part2", "/dev/sdz2", "/dev/mapper/log"])
def test_an_xfs_that_isnt_connected_with_its_log_refuses_nothing(tmp_path, log):
    """The archive drive's log is on the archive drive: every drive was refused while that was away."""
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, OTHER], ROOT, files={"/etc/fstab": "UUID=FF-FF /opt " + XFS.format(log)})
    named(h, by_uuid={"AB-12": "sdb1"}, by_id={"ata-x-part1": "sdb1"})
    if "mapper" in log:                                                 # (nothing says what that is on)
        with pytest.raises(RT.Refused, match="/opt, which /etc/fstab names"):
            RT.disks(h)
    else:
        assert offered(h) == {"sdb", "sdc"}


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


@skip_if_root
@pytest.mark.parametrize("exists", ["as it is", "as Python 3.14 has it"])
@pytest.mark.parametrize("lsblk", [True, False])
@pytest.mark.parametrize("area", ["sdb1", "dm-0"])
def test_nothing_of_the_kernels_that_cant_be_read_ends_the_scan_or_changes_its_answer(cat, tmp_path, monkeypatch, area, lsblk, exists):
    """Any one file or folder of /sys: a folder of a device's that may not be looked into ended the check with an error, and what made
    a layer, unread, made that one a plain one."""
    if exists != "as it is":
        monkeypatch.setattr(pathlib.Path, "exists", lambda self, **k: os.path.exists(self))
    h = snapshot(tmp_path, area, lsblk)
    paths = [Path(top) / x for top, folders, files in os.walk(h.root / "sys") for x in (*folders, *files)]
    for path in [p for p in paths if not p.is_symlink()] + [h.root / "sys"]:
        mode = path.stat().st_mode
        for shut in (0, 0o111) if path.is_dir() else (0,):      # (or a folder that can't be listed, with all that is in it there by name)
            path.chmod(shut)
            try:
                got = {both(cat, h)[c].status for c in ("enc.fde_missing", "enc.partial_fde")}
            finally:
                path.chmod(mode)
            assert not got & {Status.ERROR, Status.PASS if area == "sdb1" else Status.FAIL}, (path, oct(shut))


@skip_if_root
@pytest.mark.parametrize("lsblk", [True, False])
@pytest.mark.parametrize("area", ["sdb1", "dm-0"])
@pytest.mark.parametrize("both_lists", [False, True])
def test_the_kernels_list_of_drives_that_cant_be_read(cat, tmp_path, area, lsblk, both_lists):
    """/sys/block's was taken for an empty one: no volume had a snapshot, and both checks passed; and Retire a drive had no drive at all. The other
    list, /sys/class/block, has the same; without that one either, nothing is passed, and no drive is offered or said not to be there."""
    h = snapshot(tmp_path, area, lsblk)
    folders = [h.root / "sys/block", *([h.root / "sys/class/block"] if both_lists else [])]
    before, drives = {k: r.status for k, r in both(cat, h).items()}, {d.name: RT.blocked(d) for d in RT.disks(h)}
    for f in folders:
        f.chmod(0o111)
    try:
        after = {k: r.status for k, r in both(cat, h).items()}
        assert blockdev.dm_names(h) == ({} if both_lists else {"dm-0": "cr", "dm-1": "vg-root-real", "dm-2": "vg-root", "dm-3": "vg-snap-cow", "dm-4": "vg-snap"})
        if both_lists:
            assert not {*after.values()} & {Status.PASS, Status.ERROR}
            with pytest.raises(RT.Refused, match="couldn't be (read|told).*so the app gives no commands to erase any: try again"):
                RT.disks(h)
        else:
            assert after == before and {d.name: RT.blocked(d) for d in RT.disks(h)} == drives
    finally:
        for f in folders:
            f.chmod(0o755)


@skip_if_root
def test_no_drive_is_shown_where_the_kernels_list_cant_be_read(tmp_path):
    """"No drives", though what the system is on was told."""
    h = computer(tmp_path, DISKS, [SYSTEM, SPARE], ROOT)
    folders = [h.root / "sys/block", h.root / "sys/class/block"]
    try:
        for f in folders:
            f.chmod(0o111)
        with pytest.raises(RT.Refused, match="Which drives there are couldn't be read"):
            RT.disks(h)
    finally:
        for f in folders:
            f.chmod(0o755)
    assert offered(h) == {"sdb"}


@skip_if_root
def test_a_part_of_the_other_list_that_cant_be_told_from_a_drive(tmp_path, monkeypatch):
    """(a partition there has a file that says so: one that can't be asked for that isn't a drive, nor nothing)"""
    h = snapshot(tmp_path, "sdb1")
    (h.root / "sys/block").chmod(0o111)
    try:
        assert [p.name for p in blockdev.sys_blocks(h)] == ["dm-0", "dm-1", "dm-2", "dm-3", "dm-4", "sda", "sdb"]
        real = blockdev.there
        monkeypatch.setattr(blockdev, "there", lambda p: None if "sdb1" in str(p) else real(p))
        assert blockdev.sys_blocks(h) is None
    finally:
        (h.root / "sys/block").chmod(0o755)
