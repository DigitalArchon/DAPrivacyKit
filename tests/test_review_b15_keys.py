"""Retire a drive where other drives' encrypted volumes need something of it (a key file, a header), or where what is said of
it was wrong: what the third look at the fixes of the follow-up review found. On the computers of test_review_b15_layouts."""

from __future__ import annotations

import os

import pytest

from daprivacyscanner.tools import retire as RT
from test_review_b15_layouts import DATA, DISKS, ON_DATA, ON_LVM, ROOT, SPARE, SYSTEM, THREE, computer, every, n, offered, steps
from test_review_b15_shared_layouts import NUMBER, dm_uuid, udev

KEYS = "Keep the keys other drives need"
STICK = n("sdb", "disk", ch=[n("sdb1", fs="vfat")], tran="usb", rm=True)
VAULT = n("sdc", "disk", ch=[n("sdc1", fs="crypto_LUKS")])


def named(h, **links):
    """/dev's own names of partitions: {the folder's: {name: kernel name}}."""
    for folder, names in links.items():
        d = h.root / "dev/disk" / folder.replace("_", "-")
        d.mkdir(parents=True, exist_ok=True)
        for name, part in names.items():
            os.symlink(f"../../{part}", d / name)


# ------------------------------------------------------------------ /etc/crypttab

@pytest.mark.skipif(os.geteuid() == 0, reason="root reads any file")
@pytest.mark.parametrize("shut", [False, True])
def test_a_crypttab_only_root_can_read_isnt_an_empty_one(tmp_path, shut):
    """0600, as Fedora's installer makes it: the stick with the only header of a closed volume was offered for erasing, and
    nothing was said."""
    tree = [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="crypto_LUKS")], tran="usb", rm=True), n("sdc", "disk", ch=[n("sdc1")])]
    h = computer(tmp_path, THREE, tree, ROOT, files={"/etc/crypttab": "vault /dev/sdc1 none luks,header=/dev/sdb1\n"}, usb=("sdb",))
    (h.root / "etc/crypttab").chmod(0 if shut else 0o644)
    try:
        if not shut:
            with pytest.raises(RT.Refused, match="holds the encryption keys of vault.*line that starts with vault"):
                steps(h)
            return
        found = steps(h)
        assert found[KEYS].commands == ["sudo cat /etc/crypttab", "lsblk -o PATH,UUID,LABEL,PARTUUID,PARTLABEL /dev/sdb"]
        assert "read only by the administrator" in found[KEYS].text
        assert list(found).index(KEYS) < min(i for i, s in enumerate(found.values()) if any("erase" in c for c in s.commands))
    finally:
        (h.root / "etc/crypttab").chmod(0o644)


def test_a_drive_with_nothing_on_it_is_asked_about_too(tmp_path):
    """It can be a key as it is, with no filesystem on it (the second look at the fixes of d98ddb0's review)."""
    h = computer(tmp_path, {**DISKS, "sdb": []}, [SYSTEM, n("sdb", "disk")], ROOT, files={"/etc/crypttab": "a /dev/sda3 none luks\n"})
    assert KEYS not in steps(h)
    (h.root / "etc/crypttab").chmod(0)
    try:
        assert KEYS in steps(h)
    finally:
        (h.root / "etc/crypttab").chmod(0o644)


@pytest.mark.parametrize("line, kept", [
    ("vault UUID=AAAA /vault.key:UUID=AB-12 luks,keyfile-timeout=10s", True),
    ("vault /dev/sdc1 /dev/disk/by-uuid/AB-12:/vault.key luks,keyscript=/lib/cryptsetup/scripts/passdev", True),
    ("vault /dev/sdc1 /dev/disk/by-id/usb-Maker_X-0:0-part1:/keys/vault.key:5 luks,keyscript=passdev", True),
    ("vault /dev/sdc1 /dev/sdb1 luks,keyfile-size=4096", True),
    ("vault /dev/sdc1 none luks", False), ("vault /dev/sdc1", False), ("vault /dev/sdc1 /etc/keys/vault.key luks", False),
    ("swap /dev/sdc1 /dev/urandom swap", False), ("vault /dev/sdb1 /dev/sdb1 luks", False)])      # all of it goes with the drive
def test_a_key_file_on_the_drive(tmp_path, line, kept):
    """The stick that opens the computer's other drives was offered for erasing without a word of it."""
    h = computer(tmp_path, THREE, [SYSTEM, STICK, VAULT], ROOT, files={"/etc/crypttab": line + "\n", "/etc/keys/vault.key": "k"}, usb=("sdb",))
    named(h, by_uuid={"AB-12": "sdb1", "AAAA": "sdc1"}, by_id={"usb-Maker_X-0:0-part1": "sdb1"})
    found = steps(h)
    assert (KEYS in found) is kept
    if kept:
        assert "vault, an encrypted volume on sdc, is opened with a key on this drive" in found[KEYS].text
        assert line.split()[2] in found[KEYS].text and found[KEYS].commands == []
    assert KEYS not in steps(h, "sdc") and RT.blocked(RT.find(h, "sdc")) == ""


def test_a_key_file_on_a_mounted_drive(tmp_path):
    h = computer(tmp_path, THREE, [SYSTEM, DATA, VAULT], ON_DATA, files={"/etc/crypttab": "vault /dev/sdc1 /data/keys/vault luks\n"})
    assert "opened with a key on this drive" in steps(h)[KEYS].text


def test_a_header_on_a_device_whose_name_has_a_colon(tmp_path):
    """/dev/disk/by-id/usb-…-0:0-part1 was cut at its colon: the drive with the header was offered for erasing."""
    name = "/dev/disk/by-id/usb-Maker_X-0:0-part1"
    tree = [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="crypto_LUKS")]), n("sdc", "disk", ch=[n("sdc1")])]
    h = computer(tmp_path, THREE, tree, ROOT, files={"/etc/crypttab": f"vault /dev/sdc1 none luks,header={name}\n"})
    named(h, by_id={"usb-Maker_X-0:0-part1": "sdb1"})
    with pytest.raises(RT.Refused, match="holds the encryption keys of vault"):
        steps(h)


def test_an_old_line_of_crypttab_doesnt_stop_it(tmp_path):
    """The header was moved and something else is there now, or the volume's drive is long gone: nothing could be done but
    to be told to move a header that isn't there."""
    tree = [SYSTEM, SPARE, n("sdc", "disk", ch=[n("sdc1")])]
    for i, device in enumerate(("/dev/sdc1", "UUID=dead-beef")):
        h = computer(tmp_path / str(i), THREE, tree, ROOT, files={"/etc/crypttab": f"vault {device} none luks,header=/dev/sdb1\n"})
        assert "sudo umount /dev/sdb1" not in every(steps(h)) and "sdb" in offered(h)


def test_an_open_volume_whose_header_is_nowhere_to_be_seen(tmp_path):
    """Opened by hand, with the header in a file on the drive: only its owner can say so, and wasn't asked."""
    tree = [SYSTEM, DATA, n("sdc", "disk", ch=[n("sdc1", ch=[n("vault", "crypt", "ext4", "/vault")])])]
    h = computer(tmp_path, THREE, tree, ON_DATA + "91 22 253:0 / /vault rw - ext4 /dev/mapper/vault rw\n", dm=[("dm-0", "vault", ["sdc1"])])
    dm_uuid(h, "dm-0", f"CRYPT-LUKS2-{NUMBER}-vault")
    text = steps(h)[KEYS].text
    assert "vault, an open encrypted volume on sdc, has its keys (its LUKS header) kept apart from it" in text
    assert KEYS not in steps(h, "sdc")                      # that drive's own: its step says where to look


# ------------------------------------------------------------------ what other encryption, and keys kept apart, are

@pytest.mark.parametrize("name, uuid, fs", [("bitlk-49", f"CRYPT-BITLK-{NUMBER}-bitlk-49", "BitLocker"),
                                            ("scratch", "CRYPT-PLAIN-scratch", None), ("tcrypt-49", "CRYPT-TCRYPT-tcrypt-49", None)])
def test_only_luks_keeps_its_keys_in_a_header_apart(tmp_path, name, uuid, fs):
    """A BitLocker drive's keys were said to be on another one."""
    tree = [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs=fs, ch=[n(name, "crypt", "ntfs", "/media/alice/Win")])])]
    h = computer(tmp_path, DISKS, tree, ROOT + f"90 22 253:0 / /media/alice/Win rw - fuseblk /dev/mapper/{name} rw\n", dm=[("dm-0", name, ["sdb1"])])
    dm_uuid(h, "dm-0", uuid)
    found = steps(h)
    assert "See where its encryption keys are" not in found and KEYS not in found
    assert any("cryptsetup close" in c for c in found["Unmount it"].commands)


def test_the_volume_is_there_until_its_keys_were_looked_for(tmp_path):
    """`sudo blkid -p` on a volume of a group the step before had closed."""
    tree = [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="LVM2_member", ch=[n("vgd-secret", "lvm", None, ch=[n("safe", "crypt", "ext4", "/data")])])])]
    h = computer(tmp_path, DISKS, tree, ROOT + "90 22 253:1 / /data rw - ext4 /dev/mapper/safe rw\n",
                 dm=[("dm-0", "vgd-secret", ["sdb1"]), ("dm-1", "safe", ["dm-0"])])
    dm_uuid(h, "dm-1", f"CRYPT-LUKS2-{NUMBER}-safe")
    all_ = every(steps(h))
    asks = next(i for i, c in enumerate(all_) if c.startswith("sudo blkid -p"))
    assert all_.index("sudo cryptsetup close safe") < asks < next(i for i, c in enumerate(all_) if "vgchange -an" in c)


# ------------------------------------------------------------------ messages that say how to go on

def test_a_multipath_drive_is_taken_apart(tmp_path):
    """"Set up multipath … and try again", where it was set up."""
    top = n("mpatha", "mpath", ch=[n("mpatha-part1", "part", "ext4")])
    tree = [SYSTEM, *(n(d, "disk", "mpath_member", ch=[top]) for d in ("sdb", "sdc"))]
    h = computer(tmp_path, {**DISKS, "sdb": [], "sdc": []}, tree, ROOT, dm=[("dm-0", "mpatha", ["sdb", "sdc"]), ("dm-1", "mpatha-part1", ["dm-0"])])
    for i, d in ((1, "sdb"), (2, "sdc")):
        udev(h, d, f"8:{16 * i}", ID_SERIAL_SHORT="ZC1ABCDE", ID_WWN="0x5000c500aaaaaaaa")
        (h.root / f"sys/block/{d}/device/model").write_text("ST4000NM\n")
    for d in ("sdb", "sdc"):
        with pytest.raises(RT.Refused, match=r"sudo multipath -f mpatha\), then connect the drive by one path only"):
            steps(h, d)
    # one path left, and the map still there
    h = computer(tmp_path / "one", {**DISKS, "sdb": []}, tree[:2], ROOT, dm=[("dm-0", "mpatha", ["sdb"]), ("dm-1", "mpatha-part1", ["dm-0"])])
    assert "sudo multipath -f mpatha" in steps(h)["Unmount it"].commands


def test_what_may_be_the_systems_can_be_unmounted(tmp_path):
    """A stick, with a home on cryfs: "it can't be erased while the computer runs from it"."""
    stick = [n("sdc", "disk", ch=[n("sdc1", fs="vfat", mp=mp)], tran="usb", rm=True) for mp in ("/media/alice/My stick", None)]
    tree = [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="ext4", mp="/mnt/disk1")])]
    table = ROOT + "90 22 8:17 / /mnt/disk1 rw - ext4 /dev/sdb1 rw\n95 22 0:70 / HOME rw - fuse.cryfs cryfs@/mnt/disk1/alice rw\n"
    h = computer(tmp_path, THREE, [*tree, stick[0]], table + "91 22 8:33 / /media/alice/My\\040stick rw - vfat /dev/sdc1 rw\n", usb=("sdc",))
    said = RT.blocked(RT.find(h, "sdc"))
    assert "may hold a part of the running system" in said and "(sudo umount '/media/alice/My stick')" in said and "live USB" not in said
    h = computer(tmp_path / "then", THREE, [*tree, stick[1]], table, usb=("sdc",))
    assert RT.blocked(RT.find(h, "sdc")) == ""


@pytest.mark.parametrize("fs", ["bcachefs", "btrfs"])
def test_a_stick_that_was_pulled_out_while_mounted(tmp_path, fs):
    """A bcachefs one is still in the mount table, by a name that is gone: every drive was refused until a restart."""
    h = computer(tmp_path, DISKS, [SYSTEM, SPARE], ROOT + f"70 22 0:44 / /media/alice/Stick rw - {fs} /dev/sdc1 rw\n")
    if fs == "btrfs":
        devices = h.root / "sys/fs/btrfs/cccc/devices"
        devices.mkdir(parents=True)
        os.symlink("/nonexistent/sdc1", devices / "sdc1")
    assert offered(h) == {"sdb"}


def test_a_closed_group_of_the_systems_with_a_header_kept_apart(tmp_path):
    """The volume of a group the system is in too: removed only after it was looked where its keys are."""
    tree = [n("sda", "disk", ch=[n("sda1", fs="vfat", mp="/boot/efi"), n("sda2", fs="LVM2_member", ch=[n("vg0-root", "lvm", "ext4", "/")])]),
            n("sdb", "disk", ch=[n("sdb1", fs="LVM2_member", ch=[n("vg0-secret", "lvm", None, ch=[n("safe", "crypt", "ext4", "/data")])])])]
    h = computer(tmp_path, DISKS, tree, ON_LVM + "90 22 253:2 / /data rw - ext4 /dev/mapper/safe rw\n",
                 dm=[("dm-0", "vg0-root", ["sda2"]), ("dm-1", "vg0-secret", ["sdb1"]), ("dm-2", "safe", ["dm-1"])])
    dm_uuid(h, "dm-2", f"CRYPT-LUKS2-{NUMBER}-safe")
    all_ = every(steps(h))
    asks = next(i for i, c in enumerate(all_) if c.startswith("sudo blkid -p"))
    assert asks < next(i for i, c in enumerate(all_) if "lvremove" in c)
