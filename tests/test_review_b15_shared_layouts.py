"""Retire a drive where more than the drive is at stake: filesystems, keys and layers on other drives too, in the layouts the
fourth look at its fixes built. On the computers of test_review_b15_layouts."""

from __future__ import annotations

import os

import pytest

from daprivacyscanner.host import CommandResult
from daprivacyscanner.model import Status
from daprivacyscanner.tools import retire as RT
from test_review_b15_layouts import (CRYPT_ROOT, DATA, DISKS, IDLE, ON_DATA, ROOT, SPARE, SYSTEM, THREE, UNIT,
                                     checks, computer, every, n, offered, steps)

NUMBER = "0123456789abcdef0123456789abcdef"


def dm_uuid(h, kernel, uuid):
    (h.root / f"sys/block/{kernel}/dm/uuid").write_text(uuid + "\n")


def udev(h, part, major, **found):
    real = (h.root / "sys/class/block" / part).resolve()
    (real / "dev").write_text(major + "\n")
    data = h.root / "run/udev/data"
    data.mkdir(parents=True, exist_ok=True)
    (data / f"b{major}").write_text("".join(f"E:{k}={v}\n" for k, v in found.items()))


@pytest.mark.parametrize("files", [
    {"/etc/fstab": "/dev/mapper/cryptboot /boot auto noauto,x-systemd.automount 0 0\n"},
    {"/etc/fstab": "/dev/mapper/cryptboot /boot auto noauto 0 0\n", UNIT: "[Mount]\nWhat=/dev/mapper/cryptboot\nWhere=/boot\n"}],
    ids=["fstab", "a unit with no type"])
def test_what_a_closed_volume_holds_isnt_known(tmp_path, files):
    """/boot, a btrfs over two encrypted volumes, both closed: the second's keys were offered for erasing."""
    files["/etc/crypttab"] = "cryptboot /dev/sdb1 none noauto\ncryptboot2 /dev/sdc1 none noauto\n"
    tree = [SYSTEM, *(n(d, "disk", ch=[n(f"{d}1", fs="crypto_LUKS")]) for d in ("sdb", "sdc"))]
    with pytest.raises(RT.Refused, match="/boot, which"):
        RT.disks(computer(tmp_path, THREE, tree, IDLE, files=files))
    # a type that is on one device alone: that one's drive is the system's, the other isn't
    files = {k: v.replace(" auto ", " ext4 ").replace("Where=/boot\n", "Where=/boot\nType=ext4\n") for k, v in files.items()}
    assert offered(computer(tmp_path / "ext4", THREE, tree, IDLE, files=files)) == {"sdc"}


# ------------------------------------------------------------------ keys kept apart from what they open

def stick(tmp_path, files=None, on="sda2", tree=None):
    tree = tree or [n("sda", "disk", ch=[n("sda1", fs="vfat", mp="/boot/efi"), n("sda2", ch=[n("cr", "crypt", "ext4", "/")])]),
                    n("sdb", "disk", ch=[n("sdb1", fs="crypto_LUKS")])]
    h = computer(tmp_path, DISKS, tree, CRYPT_ROOT.replace("8:2 / /", "253:0 / /"), dm=[("dm-0", "cr", [on])], files=files)
    dm_uuid(h, "dm-0", f"CRYPT-LUKS2-{NUMBER}-cr")
    return h


def test_the_header_of_another_drives_volume_is_kept(tmp_path):
    """/ on sda2, its LUKS header on the stick: `cryptsetup erase /dev/sdb1` would have ended the running system."""
    h = stick(tmp_path)
    with pytest.raises(RT.Refused, match="kept apart.* couldn't be read"):      # udev says nothing of sdb1
        steps(h)
    udev(h, "sdb1", "8:17", ID_FS_TYPE="crypto_LUKS", ID_FS_UUID="01234567-89ab-cdef-0123-456789abcdef")
    with pytest.raises(RT.Refused, match=r"sdb1.* holds the encryption keys of cr .* an encrypted volume on sda:"):
        steps(h)
    udev(h, "sdb1", "8:17", ID_FS_TYPE="crypto_LUKS", ID_FS_UUID="ffffffff-89ab-cdef-0123-456789abcdef")
    assert "sudo wipefs -qna /dev/sdb1 && sudo cryptsetup erase /dev/sdb1" in every(steps(h))      # another volume's


@pytest.mark.parametrize("option, kept", [("luks,header=/dev/sdb1", True), ("header=/luks.img:/dev/sdb1,discard", True),
                                          ("luks,header=/data/luks.img", True), ("luks", False)])
def test_the_header_of_a_volume_that_isnt_open(tmp_path, option, kept):
    files = {"/etc/crypttab": f"# <name> <device> <key> <options>\nvault /dev/sdc1 none {option}\n", "/data/luks.img": "x"}
    tree = [SYSTEM, DATA if "/data" in option else n("sdb", "disk", ch=[n("sdb1", fs="crypto_LUKS")]), n("sdc", "disk", ch=[n("sdc1")])]
    h = computer(tmp_path, THREE, tree, ON_DATA if "/data" in option else ROOT, files=files)
    assert ("holds the encryption keys of vault" in RT.blocked(RT.find(h, "sdb"))) is kept
    assert RT.blocked(RT.find(h, "sdc")) == ""              # what they open can go


def test_a_header_beside_what_it_opens_goes_with_it(tmp_path):
    tree = [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="crypto_LUKS"), n("sdb2", ch=[n("safe", "crypt", "ext4", "/data")])])]
    h = computer(tmp_path, {**DISKS, "sdb": ["sdb1", "sdb2"]}, tree, ROOT + "90 22 253:0 / /data rw - ext4 /dev/mapper/safe rw\n",
                 dm=[("dm-0", "safe", ["sdb2"])], files={"/etc/crypttab": "safe /dev/sdb2 none header=/dev/sdb1\n"})
    dm_uuid(h, "dm-0", f"CRYPT-LUKS2-{NUMBER}-safe")
    udev(h, "sdb1", "8:17", ID_FS_UUID="01234567-89ab-cdef-0123-456789abcdef")
    said = every(steps(h))
    assert "sudo cryptsetup close safe" in said and "sudo wipefs -qna /dev/sdb1 && sudo cryptsetup erase /dev/sdb1" in said


def test_an_open_volume_whose_header_isnt_shown_there(tmp_path):
    """Refused, to be tried again, for good: lsblk never shows a type where the header is kept apart."""
    tree = [SYSTEM, n("sdb", "disk", ch=[n("sdb1", ch=[n("safe", "crypt", "ext4", "/data")])])]
    h = computer(tmp_path, DISKS, tree, ROOT + "90 22 253:0 / /data rw - ext4 /dev/mapper/safe rw\n", dm=[("dm-0", "safe", ["sdb1"])])
    dm_uuid(h, "dm-0", f"CRYPT-LUKS2-{NUMBER}-safe")
    found = steps(h)
    where = found["See where its encryption keys are"]
    assert where.commands == ["sudo blkid -p /dev/sdb1"] and "safe is encrypted" in where.text
    assert list(found).index("Unmount it") < list(found).index("See where its encryption keys are")
    assert not any("cryptsetup erase" in c for c in every(found))


def test_authenticated_encryption_is_two_layers_closed_as_one(tmp_path):
    safe = n("safe_dif", "crypt", ch=[n("safe", "crypt", "ext4", "/data")])
    h = computer(tmp_path, DISKS, [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="crypto_LUKS", ch=[safe])])],
                 ROOT + "90 22 253:1 / /data rw - ext4 /dev/mapper/safe rw\n", dm=[("dm-0", "safe_dif", ["sdb1"]), ("dm-1", "safe", ["dm-0"])])
    dm_uuid(h, "dm-0", f"CRYPT-SUBDEV-{NUMBER}-safe_dif")
    dm_uuid(h, "dm-1", f"CRYPT-LUKS2-{NUMBER}-safe")
    found = steps(h)
    assert found["Unmount it"].commands == ["udisksctl unmount -b /dev/mapper/safe", "sudo cryptsetup close safe"]
    assert "sudo wipefs -qna /dev/sdb1 && sudo cryptsetup erase /dev/sdb1" in every(found) and RT.find(h, "sdb").open_crypt == ["safe"]


# ------------------------------------------------------------------ folders shown as one, and views of a folder

TWO_MOUNTED = ROOT + "90 22 8:17 / /mnt/disk1 rw - ext4 /dev/sdb1 rw\n91 22 0:44 / /mnt/disk2 rw - btrfs /dev/sdc1 rw\n"


def pool(tmp_path, line, fstab="", table=TWO_MOUNTED):
    tree = [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="ext4", mp="/mnt/disk1")]), n("sdc", "disk", ch=[n("sdc1", fs="btrfs", mp="/mnt/disk2")]),
            n("sdd", "disk", ch=[n("sdd1", fs="ext4")])]
    h = computer(tmp_path, {**THREE, "sdd": ["sdd1"]}, tree, table + line, files={"/etc/fstab": fstab})
    devices = h.root / "sys/fs/btrfs/5b1e7a52-0000-4000-8000-000000000000/devices"
    devices.mkdir(parents=True)
    os.symlink(h.root / "sys/class/block/sdc1", devices / "sdc1")
    return h


@pytest.mark.parametrize("line", ["95 22 0:70 / /home rw - fuse.mergerfs disk1:disk2 rw\n", "95 22 0:70 / /home rw - fuse.mergerfs /mnt/disk1:/mnt/disk2 rw\n",
                                  "95 22 0:70 / HOME rw - fuse.encfs encfs rw\n", "95 22 0:70 / HOME rw - fuse.cryfs cryfs@/mnt/disk1/alice rw\n"])
def test_a_home_on_a_program_that_doesnt_say_where_its_files_are(tmp_path, line):
    """Taken for a share, on no drive: the drive under it could be erased."""
    h = pool(tmp_path, line)
    assert offered(h) == {"sdd"}                            # nothing of it is mounted: none of its folders can be in use
    program = line.split("fuse.")[1].split()[0]
    assert f"perhaps: {program} doesn't say which drives it uses" in RT.blocked(RT.find(h, "sdb"))


def test_a_pool_that_is_only_in_fstab(tmp_path):
    h = pool(tmp_path, "", fstab="/mnt/disk1:/mnt/disk2 /home mergerfs noauto,allow_other 0 0\n")
    assert offered(h) == {"sdd"}


@pytest.mark.parametrize("line", ["95 22 0:70 / /home rw - fuse.sshfs me@nas:/home rw\n", "95 22 0:70 / /home rw - fuse.rclone cloud:home rw\n",
                                  "95 22 0:70 / /home rw - nfs4 nas:/home rw\n", "95 22 0:70 / /srv/all rw - fuse.mergerfs disk1:disk2 rw\n"])
def test_a_share_is_on_no_drive_and_a_pool_elsewhere_isnt_the_systems(tmp_path, line):
    h = pool(tmp_path, line)
    assert offered(h) == {"sdb", "sdc", "sdd"}
    assert not any("/srv/all" in c or "/home" in c for c in every(steps(h)))


# ------------------------------------------------------------------ bcache

def bcache(tmp_path, *on, table=ROOT, files=None, top=None):
    made = n("bcache0", "disk", *(top or ("ext4",)))
    tree = [SYSTEM, *(n(d, "disk", ch=[n(f"{d}1", fs="bcache", ch=[made] if d in on else [])]) for d in ("sdb", "sdc"))]
    return computer(tmp_path, THREE, tree, table, md=[("bcache0", [f"{d}1" for d in on], [])], files=files)


def test_bcache_is_no_drive_and_is_taken_apart_first(tmp_path):
    """`wipefs -a /dev/bcache0`, to take the cache's drive out, took the mark off what the other drive holds; and bcache0
    itself was listed as a drive, with commands though /opt is on it."""
    h = bcache(tmp_path, "sdb", "sdc", files={"/etc/fstab": "/dev/bcache0 /opt ext4 noauto 0 2\n"})
    assert {d.name for d in RT.disks(h)} == {"sda", "sdb", "sdc"} and offered(h) == set()
    assert RT.find(h, "sdc").system == ["/opt, not mounted now"]
    h = bcache(tmp_path / "idle", "sdb", "sdc")
    assert offered(h) == set() and "through bcache0, made by bcache" in RT.blocked(RT.find(h, "sdc"))
    h = bcache(tmp_path / "stopped")
    step = steps(h)["See what it is a cache for"]
    assert step.commands == ["sudo bcache-super-show /dev/sdb1"] and "detach it from each" in step.text


# ------------------------------------------------------------------ filesystems over two drives

def test_a_pool_in_use_names_its_other_drives(tmp_path):
    """`zpool import` lists only pools that aren't in use: it named nothing, and the next steps erased one of them."""
    tree = [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="zfs_member")]), n("sdc", "disk", ch=[n("sdc1", fs="zfs_member")])]
    h = computer(tmp_path, THREE, tree, ROOT + "90 22 0:50 / /data rw - zfs tank/data rw\n")
    c = ("zpool", "status", "-LP", "tank")
    h.runner.installed.add("zpool")
    h.runner.outputs[c] = CommandResult(c, 0, "  pool: tank\nconfig:\n\n\tNAME         STATE\n\ttank         ONLINE\n"
                                              "\t  /dev/sdb1  ONLINE       0     0     0\n\t  /dev/sdc1  ONLINE       0     0     0\n")
    found = steps(h)
    assert RT.find(h, "sdb").also_on == {"sdb1": ["sdc"]} and "See whether other drives have a part of it" not in found
    assert "Copy what you want to keep: part of it is on other drives" in found and "sudo zpool export tank" in every(found)


def test_a_bcachefs_names_every_device_it_is_on(cat, tmp_path):
    tree = [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="bcachefs", mp="/data")]), n("sdc", "disk", ch=[n("sdc1", fs="bcachefs")])]
    h = computer(tmp_path, THREE, tree, ROOT + "90 22 0:50 / /data rw - bcachefs /dev/sdb1:/dev/sdc1 rw\n")
    for one, other in (("sdb", "sdc"), ("sdc", "sdb")):
        d = RT.find(h, one)
        assert d.also_on == {f"{one}1": [other]} and d.mounted == ["/data"] and d.maybe_shared == {}
    # half of it encrypted: both checks passed (it can encrypt by itself too, which lsblk doesn't show, so / is unknown)
    half = [n("sdb", "disk", ch=[n("sdb1", fs="crypto_LUKS", ch=[n("safe", "crypt", "bcachefs", "MP")])]), n("sdc", "disk", ch=[n("sdc1", fs="bcachefs")])]

    def on(folder, point, top, table, dm):
        two = [{**half[0], "children": [n("sdb1", fs="crypto_LUKS", ch=[n("safe", "crypt", "bcachefs", point)])]}, half[1]]
        return computer(tmp_path / folder, THREE, [top, *two], table, dm=dm)
    h = on("root", "/", n("sda", "disk", ch=[n("sda1", fs="vfat", mp="/boot/efi")]),
           "22 1 0:40 / / rw shared:1 - bcachefs /dev/mapper/safe:/dev/sdc1 rw\n23 22 8:1 / /boot/efi rw - vfat /dev/sda1 rw\n",
           [("dm-0", "safe", ["sdb1"])])
    assert Status.PASS not in checks(cat, h)
    top = n("sda", "disk", ch=[n("sda1", fs="vfat", mp="/boot/efi"), n("sda2", fs="crypto_LUKS", ch=[n("cr", "crypt", "ext4", "/")])])
    h = on("home", "/home", top, CRYPT_ROOT + "90 22 0:41 / /home rw - bcachefs /dev/mapper/safe:/dev/sdc1 rw\n",
           [("dm-0", "cr", ["sda2"]), ("dm-1", "safe", ["sdb1"])])
    assert Status.FAIL in checks(cat, h)


@pytest.mark.parametrize("kind", ["a mirror", "a cache"])
def test_the_physical_volume_is_named_not_lvms_own_layer(tmp_path, kind):
    """`pvmove /dev/mapper/vg0-big_rmeta_0`: a mirror's leg, which is no physical volume."""
    big = n("vg0-big", "lvm", "ext4", "/big")
    legs = [["vg0-big_rmeta_0", "vg0-big_rimage_0"], ["vg0-big_rmeta_1", "vg0-big_rimage_1"]] if kind == "a mirror" else \
        [["vg0-big_corig"], ["vg0-fast_cpool_cdata", "vg0-fast_cpool_cmeta"]]
    here, there = ([n(x, "lvm", ch=[big]) for x in leg] for leg in legs)
    dm = [(x, d) for d, leg in zip(("sdb1", "sdc1"), legs) for x in leg]
    tree = [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="LVM2_member", ch=here)]),
            n("sdc", "disk", ch=[n("sdc1", fs="LVM2_member", ch=[*there, n("vg0-c", "lvm", "ext4", "/c")])])]
    h = computer(tmp_path, THREE, tree, ROOT + f"90 22 253:{len(dm)} / /big rw - ext4 /dev/mapper/vg0-big rw\n",
                 dm=[*((f"dm-{i}", x, [d]) for i, (x, d) in enumerate(dm)), (f"dm-{len(dm)}", "vg0-big", [f"dm-{i}" for i in range(len(dm))]),
                     (f"dm-{len(dm) + 1}", "vg0-c", ["sdc1"])])
    for i in range(len(dm)):
        dm_uuid(h, f"dm-{i}", "LVM-" + "a" * 64 + "-real")
    said = RT.blocked(RT.find(h, "sdb"))
    assert "The volume vg0/big is on this drive and on sdc" in said and "(sudo pvmove /dev/sdb1)" in said
    assert "(sudo lvconvert -m0 vg0/big /dev/sdb1)" in said and "mapper" not in said


# ------------------------------------------------------------------ one drive, two names

def test_one_drive_by_two_paths(tmp_path):
    """/ in use by the name sda, and by sdb, the same drive, nothing seen of it: its commands were given."""
    tree = [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="vfat"), n("sdb2", fs="ext4")]), n("sdc", "disk", ch=[n("sdc1", fs="ext4")])]
    h = computer(tmp_path, {"sda": ["sda1", "sda2"], "sdb": ["sdb1", "sdb2"], "sdc": ["sdc1"]}, tree, ROOT)
    for i, d in enumerate(("sda", "sdb", "sdc")):
        udev(h, d, f"8:{16 * i}", ID_SERIAL_SHORT="ZC1ABCDE", ID_WWN="0x5000c500aaaaaaaa")
        (h.root / f"sys/block/{d}/device/model").write_text("ST4000NM\n")
    assert offered(h) == set() and RT.find(h, "sdb").system == ["/", "/boot/efi"]
    udev(h, "sdc", "8:32", ID_SERIAL_SHORT="ZC1ZZZZZ", ID_WWN="0x5000c500bbbbbbbb")
    assert offered(h) == {"sdc"}
    for i, d in enumerate(("sda", "sdb", "sdc")):           # adapters that give every drive the same number and no name
        udev(h, d, f"8:{16 * i}", ID_SERIAL_SHORT="000000000000")
    assert offered(h) == {"sdb", "sdc"}
    udev(h, "sdc", "8:32", ID_SERIAL_SHORT="ZC1ABCDE", ID_WWN="0x5000c500aaaaaaaa")
    udev(h, "sdb", "8:16", ID_SERIAL_SHORT="ZC1ABCDE", ID_WWN="0x5000c500aaaaaaaa")
    assert "sdb and sdc are the same drive, connected by more than one path" in RT.blocked(RT.find(h, "sdc"))


def test_a_name_no_connected_drive_has_and_no_drive_has_such_a_name(tmp_path):
    """fstab names a stick by a label, no drive that is connected has one, so there is no /dev/disk/by-label: every drive was refused."""
    h = computer(tmp_path, DISKS, [SYSTEM, SPARE], ROOT, files={"/etc/fstab": "LABEL=Backup /var/backups ext4 noauto,nofail 0 2\n"})
    with pytest.raises(RT.Refused, match="take its line out of /etc/fstab"):    # no names at all: udev hasn't answered
        RT.disks(h)
    (h.root / "dev/disk/by-uuid").mkdir(parents=True)
    os.symlink("../../sda1", h.root / "dev/disk/by-uuid/AB-1")
    assert offered(h) == {"sdb"}


def test_a_partition_of_a_volume_is_named_as_it_is(tmp_path):
    """An encrypted partition in a disk image kept on an LVM volume: /dev/vgx-img1 is no device's name."""
    tree = [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="LVM2_member", ch=[n("vgx-img", "lvm", ch=[n("vgx-img1", "part", "crypto_LUKS")])])])]
    h = computer(tmp_path, DISKS, tree, ROOT, dm=[("dm-0", "vgx-img", ["sdb1"]), ("dm-1", "vgx-img1", ["dm-0"])])
    assert "sudo wipefs -qna /dev/mapper/vgx-img1 && sudo cryptsetup erase /dev/mapper/vgx-img1" in every(steps(h))
