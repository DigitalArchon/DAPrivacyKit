"""What the third look at the fixes after the review of 2a4b87b found around drives: devices by names that weren't followed (a udev
rule's own, a UUID in quotes, a folder with a space in it), filesystems inside of what isn't open, and live systems on which every drive was
refused."""

from __future__ import annotations

import os

import pytest

from conftest import skip_if_root
from daprivacyscanner import blockdev
from daprivacyscanner.backing import Backing, left_out
from daprivacyscanner.tools import retire as RT
from test_review_b15_keys import KEYS, STICK, VAULT, named
from test_review_b15_layouts import DISKS, ROOT, SPARE, SYSTEM, computer, n, offered
from test_review_b15_places import LIVE, OTHER, RUN, THREE, merged

BLANK = n("sdb", "disk", tran="usb", rm=True)
APART = n("sdc", "disk", ch=[n("sdc1")])                        # a volume whose header is kept apart: lsblk has no type for it


def said_of_keys(h, drive="sdb") -> str:
    return next((s.text for s in RT.guide(h, drive, drive, kind="hdd").steps if s.title == KEYS), "")


# ------------------------------------------------------------------ names

@pytest.mark.parametrize("to", ["sdb", "disk/by-id/usb-X"])
@pytest.mark.parametrize("line, cmdline", [("vault /dev/sdc1 /dev/usbkey luks,keyfile-size=4096\n", ""),
                                           ("", "cryptdevice=/dev/sdc1:cr cryptkey=/dev/usbkey:0:4096")])
def test_a_key_stick_by_a_udev_rules_own_name(tmp_path, line, cmdline, to):
    """SYMLINK+="usbkey": the stick was offered, without a word of the key on it."""
    h = computer(tmp_path, {**THREE, "sdb": []}, [SYSTEM, BLANK, VAULT], ROOT, usb=("sdb",), files={"/etc/crypttab": line, "/proc/cmdline": cmdline + "\n"})
    named(h, by_id={"usb-X": "sdb"})
    assert said_of_keys(h) == ""
    os.symlink(to, h.root / "dev/usbkey")
    assert "is opened with a key on this drive" in said_of_keys(h)


def test_a_header_by_a_udev_rules_own_name(tmp_path):
    h = computer(tmp_path, THREE, [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="crypto_LUKS")]), APART], ROOT, files={
        "/etc/crypttab": "vault /dev/sdc1 none luks,header=/dev/usbkey1\n"})
    (h.root / "dev").mkdir(exist_ok=True)
    os.symlink("sdb1", h.root / "dev/usbkey1")
    assert "sdb" not in offered(h) and "holds the encryption keys of vault" in RT.blocked(RT.find(h, "sdb"))


def test_a_name_that_leads_nowhere_or_round(tmp_path):
    h = computer(tmp_path, DISKS, [SYSTEM, SPARE], ROOT)
    (h.root / "dev").mkdir(exist_ok=True)
    for name, to in (("a", "b"), ("b", "a"), ("null0", "null"), ("out", "/etc/passwd")):
        os.symlink(to, h.root / "dev" / name)
        assert blockdev.kernel_name(h, f"/dev/{name}") is None
    assert blockdev.kernel_name(h, "/dev/sdb1") == blockdev.kernel_name(h, "sdb1") == "sdb1" and blockdev.kernel_name(h, "sdz1") is None


@pytest.mark.parametrize("quote", ['"', "'"])
def test_a_uuid_in_quotes(tmp_path, quote):
    """As blkid prints them, and systemd takes them: "not connected", and the drive with the only header was offered."""
    uuid = f"UUID={quote}AB-12{quote}"
    for i, (crypttab, fstab) in enumerate(((f"vault /dev/sdc1 none luks,header=/hdr:{uuid}\n", ""), ("", f"{uuid} /home ext4 noauto 0 0\n"))):
        h = computer(tmp_path / str(i), THREE, [SYSTEM, STICK if crypttab else SPARE, APART], ROOT, files={"/etc/crypttab": crypttab, "/etc/fstab": fstab})
        named(h, by_uuid={"AB-12": "sdb1"})
        assert "sdb" not in offered(h)
    assert Backing.as_node("LABEL='") == "/dev/disk/by-label/\\x27" and Backing.as_node("LABEL=\"a'") == "/dev/disk/by-label/\\x22a\\x27"


@pytest.mark.parametrize("options, folder", [
    ("lowerdir=/home,upperdir=/mnt/My\\040Disk/u,workdir=/mnt/My\\040Disk/w", "/mnt/My\\040Disk"),
    ("lowerdir=/mnt/a\\134:b/l:/home,upperdir=/var/u,workdir=/var/w", "/mnt/a:b"), ("lowerdir=/home,upperdir=/mnt/a:b/u,workdir=/mnt/a:b/w", "/mnt/a:b"),
    ("lowerdir+=/mnt/a:b/l,lowerdir+=/home,upperdir=/var/u", "/mnt/a:b"), ("lowerdir=/home,upperdir=/mnt/a\\134\\054b/u", "/mnt/a,b")])
def test_a_folder_of_an_overlay_with_a_space_or_a_colon_in_its_name(tmp_path, options, folder):
    """Escaped in the kernel's table (tried with 7.0's): /mnt/My was on the system's drive, and the one with the files offered."""
    table = ROOT + f"90 22 8:17 / {folder} rw - ext4 /dev/sdb1 rw\n91 22 0:60 / /home rw - overlay overlay rw,{options}\n"
    h = computer(tmp_path, THREE, [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="ext4", mp=folder.replace("\\040", " "))]), OTHER], table)
    assert offered(h) == {"sdc"} and "/home" in RT.find(h, "sdb").system


# ------------------------------------------------------------------ inside of what isn't open

HOME = "UUID=INNER /home ext4 noauto,nofail 0 0\n"


@pytest.mark.parametrize("fs, tab", [("bcache", ""), ("stratis", ""), ("BitLocker", ""), ("drbd", ""), ("linux_raid_member", ""), ("crypto_LUKS", ""),
                                     (None, "vault /dev/sdc1 none luks,noauto,header=/etc/hdr\n"), (None, "vault UUID=\"V\" none luks\n"),
                                     (None, "vault /srv/vault.img none luks\n")])
def test_home_inside_of_what_isnt_open_is_never_taken_for_one_that_isnt_connected(tmp_path, fs, tab):
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, n("sdc", "disk", ch=[n("sdc1", fs=fs)])], ROOT, files={
        "/etc/fstab": HOME, "/etc/crypttab": tab, "/etc/hdr": "x", "/srv/vault.img": "x"})
    named(h, by_uuid={"ROOT": "sda2", "V": "sdc1"})
    with pytest.raises(RT.Refused, match="/home, which /etc/fstab names and isn't mounted now"):
        RT.disks(h)


@pytest.mark.parametrize("tab", ["", "swap /dev/sdc1 /dev/urandom swap\n", "gone /dev/sdz1 none luks\n", "old /dev/sdb1 none luks\n", "gone UUID=GONE\n"])
def test_and_one_that_isnt_connected_refuses_nothing(tmp_path, tab):
    """Swap with another key at each start holds nothing, a volume that isn't here either is on no drive, and sdb1 is plain now."""
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, APART], ROOT, files={"/etc/fstab": HOME, "/etc/crypttab": tab})
    named(h, by_uuid={"ROOT": "sda2"})
    assert offered(h) == {"sdb", "sdc"}


def test_a_volume_that_is_open_by_another_name_holds_nothing_unseen(tmp_path):
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, APART], ROOT, dm=[("dm-0", "luks-1", ["sdc1"])], files={
        "/etc/fstab": HOME, "/etc/crypttab": "vault /dev/sdc1 none luks,header=/etc/hdr\n"})
    named(h, by_uuid={"ROOT": "sda2"})
    assert "sdb" in offered(h)
    h = computer(tmp_path / "file", THREE, [SYSTEM, SPARE, OTHER], ROOT, dm=[("dm-0", "vault", ["loop0"])], loops={"loop0": "/srv/vault.img"}, files={
        "/etc/fstab": HOME, "/etc/crypttab": "vault /srv/vault.img none luks\n", "/srv/vault.img": "x"})
    named(h, by_uuid={"ROOT": "sda2"})
    assert "sdb" in offered(h)


def test_what_is_asked_for_one_volume_isnt_answered_for_the_next(tmp_path):
    """/keys can be inside of vault for all but vault itself, whichever is asked about first."""
    for i, names in enumerate((("old", "vault"), ("vault", "old"))):
        h = computer(tmp_path / str(i), THREE, [SYSTEM, SPARE, APART], ROOT, files={"/etc/fstab": "UUID=INNER /keys ext4 noauto 0 0\n", "/etc/crypttab": "".join(
            f"{x} /dev/{'sdc1' if x == 'vault' else 'sdb1'} /keys/k luks\n" for x in names)})
        named(h, by_uuid={"ROOT": "sda2"})
        where = Backing(h, blockdev.read_devices(h))
        found = {f[0]: where._lies("/keys/k")[1]["/keys"].drives for _, f in where.opening(where.volumes()[0])}
        assert found == {"old": [None], "vault": [set()]}


def test_a_header_isnt_inside_of_its_own_volume_but_can_be_inside_of_another(tmp_path):
    for i, (more, there) in enumerate((("", False), ("keys /dev/sda3 none luks,header=/etc/hdr\n", True))):
        h = computer(tmp_path / str(i), {**THREE, "sda": ["sda1", "sda2", "sda3"]}, [SYSTEM, SPARE, APART], ROOT, files={
            "/etc/crypttab": more + "vault /dev/sdc1 none luks,header=/hdr:UUID=INNER\n", "/etc/hdr": "x"})
        named(h, by_uuid={"ROOT": "sda2"})
        assert ("header kept apart from it, which holds its keys and couldn't be found (/hdr:UUID=INNER" in said_of_keys(h)) is there


@pytest.mark.parametrize("sectors, pool, can", [(7814037168 - 10_000, "", True), (7814037168 - 100_000, "", False), (7814037168 - 10_000, "_tdata", False), (None, "", False)])
def test_a_volume_of_a_group_that_isnt_active(tmp_path, sectors, pool, can):
    """Only root can list those: the group's other volume was open, and /home "not connected". Not where the open ones fill it."""
    tree = [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="LVM2_member", ch=[n("vg-a" + pool, "lvm", "ext4")])]), OTHER]
    h = computer(tmp_path, THREE, tree, ROOT, files={"/etc/fstab": HOME}, dm=[("dm-0", "vg-a" + pool, ["sdb1"])])
    named(h, by_uuid={"ROOT": "sda2"})
    (h.root / "sys/class/block/sdb1/size").write_text("7814037168\n")
    (h.root / "sys/block/dm-0/size").write_text("" if sectors is None else f"{sectors}\n")
    if can:
        assert offered(h) == {"sdb", "sdc"}
    else:
        with pytest.raises(RT.Refused, match="/home, which"):
            RT.disks(h)


def test_a_volume_on_two_members_says_of_neither_how_full_it_is(tmp_path):
    """As large as one of them, and half of it on each: both have room for one that isn't active."""
    lv = n("vg-a", "lvm", "ext4")
    tree = [SYSTEM, *(n(d, "disk", ch=[n(d + "1", fs="LVM2_member", ch=[lv])]) for d in ("sdb", "sdc"))]
    h = computer(tmp_path, THREE, tree, ROOT, files={"/etc/fstab": HOME}, dm=[("dm-0", "vg-a", ["sdb1", "sdc1"])])
    named(h, by_uuid={"ROOT": "sda2"})
    for where in ("sys/class/block/sdb1/size", "sys/class/block/sdc1/size", "sys/block/dm-0/size"):
        (h.root / where).write_text("7814037168\n")
    with pytest.raises(RT.Refused, match="/home, which"):
        RT.disks(h)


# ------------------------------------------------------------------ live systems

ARCH = ("22 1 0:30 / / rw - overlay airootfs rw,lowerdir=/run/archiso/airootfs,upperdir=/run/archiso/cowspace/x/upperdir,workdir=/run/archiso/cowspace/x/workdir\n"
        + RUN + "40 26 0:41 / /run/archiso/copytoram rw - tmpfs copytoram rw\n41 26 0:42 / /run/archiso/cowspace rw - tmpfs cowspace rw\n"
        "42 26 7:0 / /run/archiso/airootfs ro - squashfs /dev/loop0 ro\n")
LIVE_TREE = [n("sda", "disk", ch=[n("sda1", fs="ext4")]), n("sdb", "disk", tran="usb", rm=True, ch=[n("sdb1", fs="iso9660")]), OTHER]
ONE_EACH = {"sda": ["sda1"], "sdb": ["sdb1"], "sdc": ["sdc1"]}


@skip_if_root
def test_an_arch_live_system_in_memory_refuses_no_drive(tmp_path):
    """Copied to memory, as it does by itself with enough of it; its writable layer is in a folder of root's alone, in memory too."""
    h = merged(computer(tmp_path, ONE_EACH, LIVE_TREE, ARCH, usb=("sdb",), loops={"loop0": "/run/archiso/copytoram/airootfs.sfs"},
                        files={"/proc/cmdline": "archisobasedir=arch archisolabel=X\n"}))
    (h.root / "run/archiso/cowspace/x/upperdir").mkdir(parents=True)
    (h.root / "run/archiso/airootfs/usr").mkdir(parents=True)
    (h.root / "run/archiso/cowspace/x").chmod(0)
    try:
        assert offered(h) == {"sda", "sdb", "sdc"}
    finally:
        (h.root / "run/archiso/cowspace/x").chmod(0o755)


@skip_if_root
def test_an_unlocked_ostree_keeps_its_own_drive_alone(tmp_path):
    table = ("22 1 8:2 /ostree/deploy/f/deploy/x.0 / rw - ext4 /dev/sda2 rw\n" + RUN + "30 22 8:2 / /sysroot ro - ext4 /dev/sda2 ro\n"
             "31 22 8:2 /ostree/deploy/f/var /var rw - ext4 /dev/sda2 rw\n33 22 8:1 / /boot rw - ext4 /dev/sda1 rw\n"
             "34 22 0:60 / /usr rw - overlay overlay rw,lowerdir=usr,upperdir=/var/tmp/ostree-unlock-ovl.A/upper,workdir=/var/tmp/ostree-unlock-ovl.A/work\n")
    tree = [n("sda", "disk", ch=[n("sda1", fs="ext4", mp="/boot"), n("sda2", fs="ext4", mp=["/", "/sysroot"])]), SPARE]
    h = merged(computer(tmp_path, DISKS, tree, table))
    (h.root / "var/tmp/ostree-unlock-ovl.A/upper").mkdir(parents=True)
    (h.root / "var/tmp/ostree-unlock-ovl.A").chmod(0)
    try:
        assert offered(h) == {"sdb"}
    finally:
        (h.root / "var/tmp/ostree-unlock-ovl.A").chmod(0o755)


@pytest.mark.parametrize("before", ["", "/mnt-root", "/sysroot"])
def test_a_nixos_live_system_refuses_its_own_stick_alone(tmp_path, before):
    """Its start-up script names the layers by where the root was then (stage-1-init.sh): every drive was refused."""
    table = ("22 1 0:20 / / rw - tmpfs tmpfs rw\n30 22 8:17 / /iso ro - iso9660 /dev/sdb1 ro\n31 22 7:0 / /nix/.ro-store ro - squashfs /dev/loop0 ro\n"
             "32 22 0:31 / /nix/.rw-store rw - tmpfs tmpfs rw\n33 22 0:32 / /nix/store rw - overlay overlay rw,"
             "lowerdir={0}/nix/.ro-store,upperdir={0}/nix/.rw-store/store,workdir={0}/nix/.rw-store/work\n").format(before)
    h = computer(tmp_path, ONE_EACH, LIVE_TREE, table, loops={"loop0": "/iso/nix-store.squashfs"}, usb=("sdb",))
    for folder in ("nix/.ro-store/x", "nix/.rw-store/store"):
        (h.root / folder).mkdir(parents=True)
    assert offered(h) == {"sda", "sdc"}
    if before:                                                  # one that is there by that name is that one
        (h.root / before[1:] / "nix/.ro-store").mkdir(parents=True)
        with pytest.raises(RT.Refused, match="/nix/store"):
            RT.disks(h)


def test_what_ubuntu_keeps_in_a_file_is_on_no_other_drive_that_is_in_use(tmp_path):
    """Its file's loop device is known, and what that is on isn't: a filesystem in use in a container was taken for that."""
    root, medium = LIVE["Ubuntu"]
    table = root + f"30 22 8:17 / {medium} ro - iso9660 /dev/sdb1 ro\n60 22 7:3 / /media/ubuntu/writable rw - ext4 /dev/loop3 rw\n"
    h = merged(computer(tmp_path, ONE_EACH, LIVE_TREE, table, loops={"loop3": "/writable-backing/writable"}, usb=("sdb",),
                        files={"/proc/cmdline": "boot=casper persistent\n"}))
    named(h, by_label={"writable": "loop3"})
    for name in ("loop3", "sdc1"):
        (h.root / "sys/fs/ext4" / name).mkdir(parents=True)
    with pytest.raises(RT.Refused, match="keeps its changes on couldn't be found: start it without “persistent”"):
        RT.disks(h)


@skip_if_root
def test_a_command_line_that_cant_be_read_isnt_an_empty_one(tmp_path):
    h = computer(tmp_path / "keys", THREE, [SYSTEM, STICK, VAULT], ROOT, usb=("sdb",), files={
        "/proc/cmdline": "cryptdevice=/dev/sdc1:cr cryptkey=/dev/sdb1:vfat:/key\n"})
    assert "the kernel's command line names it" in said_of_keys(h)
    (h.root / "proc/cmdline").chmod(0)
    assert said_of_keys(h).startswith("/proc/cmdline, which says what encrypted volumes are opened with, can be read only by the administrator")
    root, medium = LIVE["Debian"]
    h = merged(computer(tmp_path / "live", ONE_EACH, LIVE_TREE, root + f"30 22 8:17 / {medium} ro - iso9660 /dev/sdb1 ro\n", usb=("sdb",),
                        files={"/proc/cmdline": "boot=live persistence\n"}))
    (h.root / "proc/cmdline").chmod(0)
    with pytest.raises(RT.Refused, match="keeps its changes on couldn't be told, as /proc/cmdline can't be read"):
        RT.disks(h)


def test_archs_changes_on_the_device_it_names(tmp_path):
    table = ARCH.replace("/run/archiso/cowspace/x", "/gone").replace("40 26 0:41 / /run/archiso/copytoram rw - tmpfs copytoram rw\n",
                                                                     "43 26 8:17 / /run/archiso/bootmnt ro - iso9660 /dev/sdb1 ro\n")
    h = merged(computer(tmp_path, ONE_EACH, LIVE_TREE, table, usb=("sdb",), loops={"loop0": "/run/archiso/bootmnt/a.sfs"},
                        files={"/proc/cmdline": "cow_device=/dev/sda1\n"}))
    assert offered(h) == {"sdc"}


# ------------------------------------------------------------------ what a volume needs beside its passphrase

def test_a_veracrypt_volumes_key_files(tmp_path):
    """It opens with the passphrase and all of them: the stick with one was offered without a word."""
    table = ROOT + "90 22 8:17 / /mnt/stick rw - vfat /dev/sdb1 rw\n"
    stick = n("sdb", "disk", ch=[n("sdb1", fs="vfat", mp="/mnt/stick")], tran="usb", rm=True)
    line = "vault /dev/sdc1 none tcrypt,tcrypt-veracrypt,tcrypt-keyfile=/etc/k0,tcrypt-keyfile=/mnt/stick/k1\n"
    h = computer(tmp_path, THREE, [SYSTEM, stick, APART], table, usb=("sdb",), files={"/etc/crypttab": line, "/mnt/stick/k1": "x", "/etc/k0": "x"})
    text = said_of_keys(h)
    assert "key on this drive (/etc/crypttab names it: /mnt/stick/k1)" in text and "/etc/k0" not in text


def test_the_helper_says_where_those_are_too(tmp_path, monkeypatch):
    from daprivacyscanner import helper
    for name, text in (("etc/crypttab", "vault /dev/sdc1 none tcrypt,tcrypt-keyfile=/root/k,header=/root/h\n"), ("srv/k", "x"),
                       ("proc/self/mountinfo", "22 1 8:2 / / rw - ext4 /dev/sda2 rw\n")):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    (tmp_path / "root").mkdir()
    os.symlink("/srv/k", tmp_path / "root/k")
    monkeypatch.setattr(helper, "ROOT", str(tmp_path))
    assert helper.key_places({}) == {"places": {"/root/k": ["/srv/k", True], "/root/h": ["/root/h", False]}}


XFS = n("sdc", "disk", ch=[n("sdc1", fs="xfs")])


@pytest.mark.parametrize("option", ["rtdev=/dev/sdd1", "rtdev=/dev/disk/by-id/ata-gone-part1", "logdev=/dev/sdd1"])
def test_a_part_of_a_filesystem_that_is_here_is_here_too(tmp_path, option):
    """sdd1 is what sdb1 was called when the line was written: lsblk has no type for it, and its drive was offered."""
    h = computer(tmp_path, THREE, [SYSTEM, n("sdb", "disk", ch=[n("sdb1")]), XFS], ROOT, files={"/etc/fstab": f"UUID=MAIN /home xfs noauto,{option} 0 0\n"})
    named(h, by_uuid={"ROOT": "sda2", "MAIN": "sdc1"}, by_id={"ata-x-part1": "sdb1"})
    with pytest.raises(RT.Refused, match="/home, which /etc/fstab names"):
        RT.disks(h)


# ------------------------------------------------------------------ several folders shown as one

TWO = ROOT + "90 22 8:17 / /mnt/a rw - ext4 /dev/sdb1 rw\n91 22 8:33 / /mnt/b rw - ext4 /dev/sdc1 rw\n"
MOUNTED = [SYSTEM, *(n(d, "disk", ch=[n(d + "1", fs="ext4", mp=m)]) for d, m in (("sdb", "/mnt/a"), ("sdc", "/mnt/b")))]
AUTOFS = "50 22 0:45 / /misc rw - autofs /etc/auto.misc rw,fd=7,indirect\n"


@pytest.mark.parametrize("folder, table, files", [
    ("/data", "92 22 0:60 / /ov rw - overlay overlay rw,lowerdir=/mnt/a,upperdir=/mnt/b/u,workdir=/mnt/b/w\n", {"/etc/fstab": "/ov/x /data none bind,noauto 0 0\n"}),
    ("/misc/pool", AUTOFS, {"/etc/auto.misc": "pool -fstype=fuse.mergerfs,allow_other :/mnt/a\\:/mnt/b\n"}),
    ("/misc/pool", AUTOFS, {"/etc/auto.misc": "pool -fstype=fuse :mergerfs\\#/mnt/a\\:/mnt/b\n"}),
    ("/data", "", {"/etc/fstab": "pool /data policyfs noauto 0 0\n"}), ("/data", "", {"/etc/systemd/system/data.mount": None})])
def test_a_volume_and_its_header_in_a_folder_that_may_be_several(tmp_path, folder, table, files):
    h = computer(tmp_path, THREE, MOUNTED, TWO + table, files={**{k: v or "" for k, v in files.items()},
                                                               "/etc/crypttab": f"vault {folder}/vault.img none luks,header={folder}/hdr\n"})
    if None in files.values():                                  # (a unit that can't be read may name anything)
        if os.geteuid() == 0:
            pytest.skip("root reads any file")
        (h.root / "etc/systemd/system/data.mount").chmod(0)
    assert offered(h) == set()


def test_a_volume_and_its_header_that_links_part_arent_in_one_folder(tmp_path):
    """Both in /data by name, which isn't mounted now: what each of them is a link to, in the folder that is there, parts them."""
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, OTHER], ROOT, files={
        "/etc/fstab": "/dev/sdb1 /data ext4 noauto 0 0\n", "/etc/crypttab": "vault /data/v/vault.img none luks,header=/data/h/hdr\n"})
    (h.root / "data/real").mkdir(parents=True)
    for name in ("v", "h"):
        os.symlink("real", h.root / "data" / name)
    where = Backing(h, blockdev.read_devices(h))
    assert not where.beside("/data/v/vault.img", "/data/h/hdr")
    h2 = computer(tmp_path / "2", THREE, [SYSTEM, SPARE, OTHER], ROOT, files={"/etc/fstab": "/dev/sdb1 /data ext4 noauto 0 0\n"})
    (h2.root / "data/a").mkdir(parents=True)
    os.symlink("a/hdr", h2.root / "data/hdr")
    where = Backing(h2, blockdev.read_devices(h2))
    assert where.beside("/data/vault.img", "/data/other") and not where.beside("/data/vault.img", "/data/hdr")


# ------------------------------------------------------------------ in use, and not seen

@pytest.mark.parametrize("folder", ["sys/fs/ext4", "sys/fs/xfs", "sys/fs/f2fs", "sys/fs/nilfs2", "proc/fs/ntfs3"])
def test_the_kernels_own_list_of_each_kind_in_use(tmp_path, folder):
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, OTHER], ROOT)
    (h.root / folder / "sdc1").mkdir(parents=True)
    assert Backing(h, blockdev.read_devices(h))._unseen() == ["sdc1"] and offered(h) == {"sdb"}


def test_a_btrfs_in_use_that_no_list_of_mounts_has(tmp_path):
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, n("sdc", "disk", ch=[n("sdc1", fs="btrfs")])], ROOT)
    where = h.root / "sys/fs/btrfs/0c5e1a2b-0000-4000-8000-0000000000aa/devices"
    where.mkdir(parents=True)
    os.symlink(h.root / "sys/class/block/sdc1", where / "sdc1")
    assert Backing(h, blockdev.read_devices(h))._unseen() == ["sdc1"]
    (h.root / "proc/self/mountinfo").write_text(ROOT + "90 22 0:50 / /b rw - btrfs /dev/sdc1 rw\n")
    assert Backing(h, blockdev.read_devices(h))._unseen() == []


def test_a_filesystem_mounted_elsewhere_too_counts_with_its_further_devices(tmp_path):
    """A btrfs on two drives that is mounted at /srv, named for /home with a log of its own on a third."""
    disks = {**THREE, "sdd": ["sdd1"]}
    h = computer(tmp_path, disks, [SYSTEM, SPARE, OTHER, n("sdd", "disk", ch=[n("sdd1", fs="btrfs", mp="/srv")])],
                 ROOT + "90 22 0:50 / /srv rw - btrfs /dev/sdd1 rw\n", files={"/etc/fstab": "UUID=MANY /home btrfs noauto,logdev=/dev/sdb1 0 0\n"})
    where = h.root / "sys/fs/btrfs/0c5e1a2b-0000-4000-8000-0000000000aa/devices"
    where.mkdir(parents=True)
    os.symlink(h.root / "sys/class/block/sdd1", where / "sdd1")
    named(h, by_uuid={"MANY": "sdd1"})
    assert Backing(h, blockdev.read_devices(h)).system(str(h.home))[0].get("sdb") == {"/home, not mounted now"}


def test_a_partition_that_cant_be_looked_at_is_neither_one_nor_a_drive(tmp_path, monkeypatch):
    h = computer(tmp_path, DISKS, [SYSTEM, SPARE], ROOT)
    where, real = Backing(h, blockdev.read_devices(h)), blockdev.there
    tree = RT._tree(where.devices, "sdb")
    assert where.device("sdb1") == {"sdb"} and left_out(h, "sdb", tree) == []
    monkeypatch.setattr(blockdev, "there", lambda p: None if p.parent.name == "sdb1" else real(p))
    assert where.device("sdb1") is None and left_out(h, "sdb", tree) == ["sdb1"]
