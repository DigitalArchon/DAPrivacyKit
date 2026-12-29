"""What the third look at the fixes after the review of 2a4b87b found around drives: devices by names that weren't followed (a udev
rule's own, a UUID in quotes, a folder with a space in it), filesystems inside of what isn't open, and live systems on which every drive was
refused."""

from __future__ import annotations

import os

import pytest

from conftest import skip_if_root
from daprivacyscanner import blockdev
from daprivacyscanner.backing import Backing, Later, Perhaps, left_out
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


def may_hold(h, *drives) -> bool:
    """Whether each of these is refused for what may be in something closed on it, and says what to do; and no other but the system's."""
    said = {d.name: RT.blocked(d) for d in RT.disks(h)}
    return {k for k, v in said.items() if "may hold a part of the running system" in v} == {*drives} and all(
        "that isn't open" in said[d] and "If there is one, open it, or mount /" in said[d] and "umount" not in said[d] for d in drives)


@pytest.mark.parametrize("fs, tab", [("bcache", ""), ("stratis", ""), ("BitLocker", ""), ("drbd", ""), ("DM_integrity", ""), ("vdo", ""), ("linux_raid_member", ""), ("crypto_LUKS", ""),
                                     (None, "vault /dev/sdc1 none luks,noauto,header=/etc/hdr\n"), (None, "vault UUID=\"V\" none luks\n"),
                                     (None, "vault /srv/vault.img none luks\n")])
def test_home_inside_of_what_isnt_open_is_never_taken_for_one_that_isnt_connected(tmp_path, fs, tab):
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, n("sdc", "disk", ch=[n("sdc1", fs=fs)])], ROOT, files={
        "/etc/fstab": HOME, "/etc/crypttab": tab, "/etc/hdr": "x", "/srv/vault.img": "x"})
    named(h, by_uuid={"ROOT": "sda2", "V": "sdc1"})
    # (a volume in a file is on the drive that has the file: the system's, here)
    assert "/home, not mounted now" in str(RT.find(h, "sda").system) if "vault.img" in tab else may_hold(h, "sdc")
    assert "sdb" in offered(h)


@pytest.mark.parametrize("tab", ["", "swap /dev/sdc1 /dev/urandom swap\n", "gone /dev/sdz1 none luks\n", "old /dev/sdb1 none luks\n", "gone UUID=GONE\n"])
def test_and_one_that_isnt_connected_refuses_nothing(tmp_path, tab):
    """Swap with another key at each start holds nothing while it is open, a volume that isn't here either is on no drive, and sdb1 is plain now."""
    swap = n("sdc", "disk", ch=[n("sdc1", ch=[n("swap", "crypt", "swap", "[SWAP]")])])
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, swap if tab.startswith("swap") else OTHER], ROOT, files={"/etc/fstab": HOME, "/etc/crypttab": tab},
                 dm=[("dm-0", "swap", ["sdc1"])] if tab.startswith("swap") else [])
    named(h, by_uuid={"ROOT": "sda2"})
    assert Backing(h, blockdev.read_devices(h))._closed_drives() == set() and offered(h) == {"sdb", "sdc"}


def test_a_volume_that_is_open_by_another_name_holds_nothing_unseen(tmp_path):
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, APART], ROOT, dm=[("dm-0", "luks-1", ["sdc1"])], files={
        "/etc/fstab": HOME, "/etc/crypttab": "vault /dev/sdc1 none luks,header=/etc/hdr\n"})
    named(h, by_uuid={"ROOT": "sda2"})
    assert Backing(h, blockdev.read_devices(h))._closed_drives() == set() and "sdb" in offered(h)
    h = computer(tmp_path / "file", THREE, [SYSTEM, SPARE, OTHER], ROOT, dm=[("dm-0", "vault", ["loop0"])], loops={"loop0": "/srv/vault.img"}, files={
        "/etc/fstab": HOME, "/etc/crypttab": "vault /srv/vault.img none luks\n", "/srv/vault.img": "x"})
    named(h, by_uuid={"ROOT": "sda2"})
    assert Backing(h, blockdev.read_devices(h))._closed_drives() == set() and "sdb" in offered(h)


def test_what_is_asked_for_one_volume_isnt_answered_for_the_next(tmp_path):
    """/keys can be inside of vault for all but vault itself, whichever is asked about first."""
    for i, names in enumerate((("old", "vault"), ("vault", "old"))):
        h = computer(tmp_path / str(i), THREE, [SYSTEM, SPARE, APART], ROOT, files={"/etc/fstab": "UUID=INNER /keys ext4 noauto 0 0\n", "/etc/crypttab": "".join(
            f"{x} /dev/{'sdc1' if x == 'vault' else 'sdb1'} /keys/k luks\n" for x in names)})
        named(h, by_uuid={"ROOT": "sda2"})
        where = Backing(h, blockdev.read_devices(h))
        found = {f[0]: where._lies("/keys/k")[1]["/keys"].drives for _, f in where.opening(where.volumes()[0])}
        assert found == {"old": [{"sdc"}], "vault": [set()]} and isinstance(found["old"][0], Perhaps)


def test_a_header_isnt_inside_of_its_own_volume_but_can_be_inside_of_another(tmp_path):
    for i, (more, there) in enumerate((("", False), ("keys /dev/sda3 none luks,header=/etc/hdr\n", True))):
        h = computer(tmp_path / str(i), {**THREE, "sda": ["sda1", "sda2", "sda3"]}, [SYSTEM, SPARE, APART], ROOT, files={
            "/etc/crypttab": more + "vault /dev/sdc1 none luks,header=/hdr:UUID=INNER\n", "/etc/hdr": "x"})
        named(h, by_uuid={"ROOT": "sda2"})
        assert ("header kept apart from it, which holds its keys and couldn't be found (/hdr:UUID=INNER" in said_of_keys(h)) is there


HOW_LVM = "sudo lvs -a -o +devices lists them, and sudo vgchange -ay starts them all"


@pytest.mark.parametrize("sectors", [7814037168 - 10_000, 7814037168 - 100_000, 7814037168, None])
def test_a_volume_of_a_group_that_isnt_active(tmp_path, sectors):
    """Only root can list those: the group's other volume was open, and /home "not connected". One full but for 5 MiB can have a small one all
    the same (LVM keeps 1 MiB for itself, and a key fits in the 4 left), so how large the open ones are says nothing."""
    tree = [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="LVM2_member", ch=[n("vg-a", "lvm", "ext4")])]), OTHER]
    h = computer(tmp_path, THREE, tree, ROOT, files={"/etc/fstab": HOME}, dm=[("dm-0", "vg-a", ["sdb1"])])
    named(h, by_uuid={"ROOT": "sda2"})
    (h.root / "sys/class/block/sdb1/size").write_text("7814037168\n")
    (h.root / "sys/block/dm-0/size").write_text("" if sectors is None else f"{sectors}\n")
    assert may_hold(h, "sdb") and offered(h) == {"sdc"} and HOW_LVM in RT.blocked(RT.find(h, "sdb"))
    (h.root / "etc/fstab").write_text("")       # (nothing that is named is missing)
    assert offered(h) == {"sdb", "sdc"}


@pytest.mark.parametrize("what", ["key", "header"])
def test_a_key_in_a_small_volume_that_isnt_active(tmp_path, what):
    """A group of 1029 MiB with one of 1024 open: another of 4 had the header of vault, and sdb was offered with nothing said."""
    vg = n("sdb", "disk", ch=[n("sdb1", fs="LVM2_member", ch=[n("vg-a", "lvm", "ext4")])])
    h = computer(tmp_path, THREE, [SYSTEM, vg, n("sdc", "disk", ch=[n("sdc1", fs="crypto_LUKS")]) if what == "key" else APART], ROOT, dm=[("dm-0", "vg-a", ["sdb1"])], files={
        "/etc/fstab": "UUID=KEYS /keys ext4 noauto 0 0\n", "/etc/crypttab": f"vault /dev/sdc1 {'/keys/k luks,noauto' if what == 'key' else 'none luks,noauto,header=/keys/hdr'}\n"})
    named(h, by_uuid={"ROOT": "sda2"})
    (h.root / "sys/class/block/sdb1/size").write_text("2107392\n")
    (h.root / "sys/block/dm-0/size").write_text("2097152\n")
    said = RT.blocked(RT.find(h, "sdb")) if what == "header" else said_of_keys(h)
    assert "/keys, which isn't mounted now, may be on this drive" in said and HOW_LVM in said


def test_how_to_list_lvms_volumes_is_said_of_a_drive_that_has_one_alone(tmp_path):
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, n("sdc", "disk", ch=[n("sdc1", fs="crypto_LUKS")])], ROOT, files={"/etc/fstab": HOME})
    named(h, by_uuid={"ROOT": "sda2"})
    assert may_hold(h, "sdc") and "lvs" not in RT.blocked(RT.find(h, "sdc"))


THIN = {"raid": ["vg-pool_tdata_rimage_0", "vg-pool_tdata_rmeta_0", "vg-pool_tmeta_rimage_0"], "cached": ["vg-pool_tdata_corig", "vg-pool_tmeta"], "plain": ["vg-a", "vg-b"]}


@pytest.mark.parametrize("kind", THIN)
def test_a_thin_pool_of_any_make_can_have_a_volume_that_isnt_active(tmp_path, kind):
    """In a full group, on a RAID of LVM's: its devices' names go on after "_tdata", and both drives were offered."""
    names = THIN[kind]
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, n("sdc", "disk", ch=[n("sdc1", fs="LVM2_member", ch=[n(x, "lvm", "ext4") for x in names])])], ROOT,
                 files={"/etc/fstab": HOME}, dm=[(f"dm-{i}", x, ["sdc1"]) for i, x in enumerate(names)])
    named(h, by_uuid={"ROOT": "sda2"})
    (h.root / "sys/class/block/sdc1/size").write_text("7814037168\n")
    for i, _ in enumerate(names):
        (h.root / f"sys/block/dm-{i}/size").write_text(f"{8192 if i else 7814037168 - 8192 * len(names)}\n")
    assert may_hold(h, "sdc") and offered(h) == {"sdb"}


def test_a_group_with_room_on_the_systems_drive_refuses_no_other(tmp_path):
    """Ubuntu Server's own layout, and a backup drive or a stick with a header that isn't connected: neither can be in a plain ext4."""
    lvm = n("sda", "disk", ch=[n("sda1", fs="vfat", mp="/boot/efi"), n("sda2", fs="LVM2_member", ch=[n("vg-root", "lvm", "ext4", "/")])])
    table = "22 1 253:0 / / rw - ext4 /dev/mapper/vg-root rw\n23 22 8:1 / /boot/efi rw - vfat /dev/sda1 rw\n"
    for i, files in enumerate(({"/etc/fstab": "UUID=AWAY /var/backups ext4 nofail 0 2\n"},
                               {"/etc/fstab": "UUID=AWAY /keys vfat noauto 0 0\n", "/etc/crypttab": "vault PARTUUID=GONE none luks,noauto,header=/keys/hdr\n"})):
        h = computer(tmp_path / str(i), THREE, [lvm, SPARE, OTHER], table, files=files, dm=[("dm-0", "vg-root", ["sda2"])])
        named(h, by_uuid={"ROOT": "sda2"})
        (h.root / "sys/class/block/sda2/size").write_text("7814037168\n")
        (h.root / "sys/block/dm-0/size").write_text("209715200\n")
        assert Backing(h, blockdev.read_devices(h))._closed_drives() == {"sda"} and offered(h) == {"sdb", "sdc"}


@skip_if_root
def test_a_crypttab_that_cant_be_read_may_name_a_volume_that_shows_as_nothing(tmp_path):
    """As Fedora's installer leaves it: /home was in sdc1, whose header is in /etc/hdr, and sdc was offered."""
    tree = [SYSTEM, SPARE, APART, n("sdd", "disk", ch=[n("sdd1", fs="ntfs"), n("sdd2")])]
    h = computer(tmp_path, {**THREE, "sdd": ["sdd1", "sdd2"]}, tree, ROOT, files={"/etc/fstab": HOME, "/etc/crypttab": "vault /dev/sdc1 none luks,header=/etc/hdr\n"})
    named(h, by_uuid={"ROOT": "sda2"})
    (h.root / "sys/class/block/sdd2/dev").write_text("8:50\n")               # Windows has one of its own there, with no filesystem
    (h.root / "run/udev/data").mkdir(parents=True, exist_ok=True)
    (h.root / "run/udev/data/b8:50").write_text("E:ID_PART_ENTRY_TYPE=e3c9e316-0b5c-4db8-817d-f92df00215ae\n")
    assert may_hold(h, "sdc")
    (h.root / "etc/crypttab").chmod(0)
    assert may_hold(h, "sdc") and offered(h) == {"sdb", "sdd"}


def test_a_volume_in_a_file_on_a_share_isnt_looked_at(tmp_path, monkeypatch):
    """A share may not answer; and what is in it is on no drive of this computer."""
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, OTHER], ROOT + "95 22 0:70 / /mnt/nas rw - cifs //nas/x rw\n", files={
        "/etc/fstab": HOME, "/etc/crypttab": "vault /mnt/nas/vault.img none luks,noauto\n", "/mnt/nas/vault.img": "x"})
    named(h, by_uuid={"ROOT": "sda2"})
    seen = []

    def watched(real):
        def looked(p, *a, **k):
            seen.extend([p] if "mnt/nas/" in str(p) else [])
            return real(p, *a, **k)
        return looked
    for name in ("lstat", "readlink", "stat"):
        monkeypatch.setattr(os, name, watched(getattr(os, name)))
    assert offered(h) == {"sdb", "sdc"} and seen == []


VIEWS = {"a folder": "", "gocryptfs": "95 22 0:70 / /srv/x rw - fuse.gocryptfs /mnt/big/cipher rw\n", "bindfs": "95 22 0:70 / /srv/x rw - fuse.bindfs /mnt/big rw\n",
         "a pool": "95 22 0:70 / /srv/x rw - fuse.mergerfs big:d2 rw\n", "encfs": "95 22 0:70 / /srv/x rw - fuse.encfs encfs rw\n",
         "an automount": "95 22 0:70 / /mnt/big rw - autofs systemd-1 rw,fd=50,direct\n", "not mounted": "", "through a folder of root's": ""}


@skip_if_root
@pytest.mark.parametrize("how", VIEWS)
def test_a_closed_volume_in_a_file_is_where_what_shows_the_file_keeps_it(tmp_path, how):
    """In a view of a folder of sdb, or on sdb1 once that is mounted: it was taken for one on a share, and sdb offered with /home in it."""
    away = how in ("an automount", "not mounted")
    file = "/mnt/big/vault.img" if away or how == "a folder" else "/root/ov/vault.img" if "root" in how else "/srv/x/vault.img"
    swap = n("sdd1", ch=[n("swap", "crypt", "swap", "[SWAP]")])
    tree = [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="ext4", mp=None if away else "/mnt/big")]), OTHER]
    for i, (fstab, crypttab) in enumerate(((HOME, ""), ("UUID=INNER /keys ext4 noauto 0 0\n", "other /dev/sdd1 none luks,noauto,header=/keys/hdr\n"))):
        h = computer(tmp_path / str(i), {**THREE, "sdd": ["sdd1"]}, [*tree, n("sdd", "disk", ch=[n("sdd1") if i else swap])], (ROOT if away else ON_BIG) + VIEWS[how],
                     dm=[] if i else [("dm-0", "swap", ["sdd1"])], files={
            "/etc/crypttab": f"swap /dev/sdd1 /dev/urandom swap\nvault {file} none luks,noauto\n{crypttab}", **({} if away else {file: "x"}),
            "/etc/fstab": fstab + (f"UUID=BIG /mnt/big ext4 noauto{',x-systemd.automount' if 'auto' in how else ''} 0 0\n" if away else "")})
        named(h, by_uuid={"ROOT": "sda2", "BIG": "sdb1"})
        (h.root / "mnt/big/cipher").mkdir(parents=True, exist_ok=True)
        (h.root / "root").mkdir(exist_ok=True)
        (h.root / "root").chmod(0)
        try:
            if i:
                assert "/keys, which isn't mounted now, may be on this drive" in RT.blocked(RT.find(h, "sdb")) and "sdc" in offered(h)
            else:
                assert may_hold(h, "sdb") and offered(h) == {"sdc", "sdd"}
        finally:
            (h.root / "root").chmod(0o755)


def test_two_volumes_each_in_a_file_in_the_other_end_nowhere(tmp_path):
    """One's file is on what may be inside of the other, whose file is on sdb; and one on what may be inside of itself."""
    h = computer(tmp_path, THREE, [SYSTEM, BIG, OTHER], ON_BIG, files={
        "/etc/fstab": HOME + "UUID=GONE /mnt/a ext4 noauto 0 0\n", "/mnt/big/b.img": "x", "/etc/crypttab": "a /mnt/a/a.img none luks\nb /mnt/big/b.img none luks\nc /mnt/a/c.img none luks\n"})
    named(h, by_uuid={"ROOT": "sda2"})
    assert may_hold(h, "sdb") and offered(h) == {"sdc"}


@pytest.mark.parametrize("what, closed", [("a partition", True), ("a drive", True), ("an empty list of partitions", False), ("something open on it", False), ("nothing missing", False)])
def test_what_has_no_type_may_be_a_closed_volume_that_nothing_names(tmp_path, what, closed):
    """VeraCrypt's, dm-crypt's plain ones and one whose header is kept apart show as nothing, and crypttab needn't have them: sdc was offered, with
    /home in it, unless crypttab couldn't be read. Where nothing that is named is missing, there is nothing it could have in it."""
    whole = what in ("a drive", "an empty list of partitions")
    h = computer(tmp_path, {**THREE, "sdc": [] if whole else ["sdc1"]}, [SYSTEM, SPARE, n("sdc", "disk", ch=[] if whole else [n("sdc1")])], ROOT, files={
        "/etc/fstab": HOME if closed or whole or "open" in what else "", "/etc/crypttab": "# none\n"}, dm=[("dm-0", "by-hand", ["sdc1"])] if "open" in what else [])
    named(h, by_uuid={"ROOT": "sda2"})
    if whole:
        (h.root / "sys/class/block/sdc/dev").write_text("8:32\n")
        (h.root / "run/udev/data").mkdir(parents=True, exist_ok=True)
        (h.root / "run/udev/data/b8:32").write_text("E:ID_SERIAL=x\n" + ("" if closed else "E:ID_PART_TABLE_TYPE=gpt\n"))
    assert Backing(h, blockdev.read_devices(h))._closed_drives() == ({"sdc"} if closed or what == "nothing missing" else set())
    assert may_hold(h, "sdc") is closed and offered(h) == ({"sdb"} if closed or "open" in what else {"sdb", "sdc"})


@pytest.mark.parametrize("fs", ["crypto_LUKS", "LVM2_member", "linux_raid_member", "BitLocker", "bcache", None])
@pytest.mark.parametrize("missing", ["home", "keys"])
def test_an_old_line_of_swap_hides_no_volume(tmp_path, fs, missing):
    """/dev/sdc1 was swap once and is a closed volume now: "nothing is in it", so sdc was offered with /home, or another volume's header, in it.
    One of no type as well (VeraCrypt's, or one whose header is kept apart): the line says what would be done with it, not what it is."""
    h = computer(tmp_path, {**THREE, "sdd": ["sdd1"]}, [SYSTEM, SPARE, n("sdc", "disk", ch=[n("sdc1", fs=fs)]), n("sdd", "disk", ch=[n("sdd1", fs="ext4" if missing == "home" else None)])], ROOT, files={
        "/etc/fstab": HOME if missing == "home" else "UUID=GONE /keys ext4 noauto,nofail 0 0\n",
        "/etc/crypttab": "cryptswap /dev/sdc1 /dev/urandom swap\n" + ("vault /dev/sdd1 none luks,noauto,header=/keys/hdr\n" if missing == "keys" else "")})
    named(h, by_uuid={"ROOT": "sda2"})
    assert "sdc" in (Backing(h, blockdev.read_devices(h))._closed_drives() or ())
    if missing == "home":
        assert may_hold(h, "sdc") and "sdc" not in offered(h)
    else:                                       # (said beside the commands, or it is refused)
        said = RT.find(h, "sdc")
        assert RT.blocked(said) or said.needed


def test_a_volume_whose_file_is_gone_is_nowhere(tmp_path):
    """An old line of crypttab: the drive its file was on was refused for good."""
    for i, there in enumerate((True, False)):
        h = computer(tmp_path / str(i), THREE, [SYSTEM, BIG, OTHER], ON_BIG, files={
            "/etc/fstab": HOME, "/etc/crypttab": "old /mnt/big/old.img none luks,noauto\n", **({"/mnt/big/old.img": "x"} if there else {"/mnt/big/other": "x"})})
        named(h, by_uuid={"ROOT": "sda2"})
        assert may_hold(h, *(["sdb"] if there else [])) and offered(h) == ({"sdc"} if there else {"sdb", "sdc"})


def test_what_is_mounted_is_no_closed_volume_whatever_lsblk_says_of_it(tmp_path):
    """udev had no answer yet, or none for lsblk: no type, and a filesystem that is in use."""
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, n("sdc", "disk", ch=[n("sdc1", mp="/mnt/x")])], ROOT + "90 22 8:33 / /mnt/x rw - ext4 /dev/sdc1 rw\n", files={"/etc/fstab": HOME})
    named(h, by_uuid={"ROOT": "sda2"})
    assert Backing(h, blockdev.read_devices(h))._closed_drives() == set()


def test_an_image_that_is_in_what_may_be_in_an_image(tmp_path):
    """/home is in /mnt/a/a.img, and /mnt/a, which isn't here, may be in b.img on sdb. What was found of a.img before b.img was known isn't all there is."""
    h = computer(tmp_path, THREE, [SYSTEM, BIG, OTHER], ON_BIG, files={
        "/etc/fstab": "UUID=GONE /mnt/a ext4 noauto 0 0\n/mnt/a/a.img /home ext4 loop,noauto 0 0\n", "/mnt/big/b.img": "x",
        "/etc/crypttab": "a /mnt/a/a.img none luks\nb /mnt/big/b.img none luks\n"})
    named(h, by_uuid={"ROOT": "sda2"})
    assert "sdb" not in offered(h) and "sdc" in offered(h)


def test_two_that_arent_mounted_are_two(tmp_path):
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, n("sdc", "disk", ch=[n("sdc1", fs="crypto_LUKS")])], ROOT, files={"/etc/fstab": HOME + "UUID=GONE /opt ext4 noauto 0 0\n"})
    named(h, by_uuid={"ROOT": "sda2"})
    said = RT.blocked(RT.find(h, "sdc"))
    assert "mount /home and /opt, and choose" in said and "the computer does without them, take the line of /home and /opt out of /etc/fstab" in said


def test_what_to_mount_is_what_isnt_mounted(tmp_path):
    """/opt is a link into /mnt/ssd, which isn't here: "mount /opt, or take its line out of /etc/fstab", which has none for it."""
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, n("sdc", "disk", ch=[n("sdc1", fs="crypto_LUKS")])], ROOT, files={"/etc/fstab": "UUID=SSD /mnt/ssd ext4 nofail 0 2\n"})
    named(h, by_uuid={"ROOT": "sda2"})
    os.symlink("/mnt/ssd/opt", h.root / "opt")
    said = RT.blocked(RT.find(h, "sdc"))
    assert "open it, or mount /mnt/ssd, and" in said and "take the line of /mnt/ssd out of /etc/fstab" in said and offered(h) == {"sdb"}


def test_a_volume_named_by_a_link_to_its_device(tmp_path):
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, APART], ROOT, files={"/etc/fstab": HOME, "/etc/crypttab": "vault /srv/vol none luks,header=/etc/hdr\n", "/srv/x": ""})
    named(h, by_uuid={"ROOT": "sda2"})
    os.symlink("/dev/sdc1", h.root / "srv/vol")
    assert may_hold(h, "sdc") and Backing(h, blockdev.read_devices(h)).volume_is(["vault", "/srv/vol"]) == "sdc1"


def test_a_folder_that_only_may_be_on_a_drive(tmp_path):
    """Named by a UUID nothing has, and sdc has a volume that isn't open: a pool by a type nobody knows, and where /var/www leads."""
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, n("sdc", "disk", ch=[n("sdc1", fs="crypto_LUKS")])], ROOT, files={
        "/etc/fstab": "UUID=INNER /data policyfs noauto 0 0\nUUID=OTHER /pages ext4 noauto 0 0\n"})
    named(h, by_uuid={"ROOT": "sda2"})
    where = Backing(h, blockdev.read_devices(h))
    assert where._lies("/data/x")[1]["/data"].apart and not where._lies("/pages/x")[1]["/pages"].apart
    (h.root / "var").mkdir(exist_ok=True)
    os.symlink("/pages/www", h.root / "var/www")
    assert offered(h) == {"sdb"} and "/var/www, a link into /pages, which isn't mounted now, perhaps: it can be in something" in RT.blocked(RT.find(h, "sdc"))


def test_what_may_be_on_a_drive_isnt_on_it():
    """All of a header's places being on the volume's own drive says that they go together: one that only may be there doesn't."""
    assert Later("", [{"sdc"}]).is_on("sdc") and not Later("", [Perhaps({"sdc"})]).is_on("sdc") and Later("", [Perhaps({"sdc"})]).may_be_on("sdc", unknown=False)
    assert not Later("", [Perhaps({"sdc"})]).may_be_on("sdb")


def test_the_log_of_a_filesystem_that_is_here_isnt_only_in_what_is_closed(tmp_path):
    """The filesystem is on sdc1, its log by a name that isn't there: sdb1 can be that as well as something in the volume on sdc."""
    h = computer(tmp_path, {**THREE, "sdd": ["sdd1"]}, [SYSTEM, n("sdb", "disk", ch=[n("sdb1")]), XFS, n("sdd", "disk", ch=[n("sdd1", fs="crypto_LUKS")])], ROOT,
                 files={"/etc/fstab": "UUID=MAIN /home xfs noauto,logdev=/dev/disk/by-partuuid/GONE 0 0\n"})
    named(h, by_uuid={"ROOT": "sda2", "MAIN": "sdc1"}, by_partuuid={"X": "sdb1"})
    with pytest.raises(RT.Refused, match="/home, which /etc/fstab names"):
        RT.disks(h)


# ------------------------------------------------------------------ an overlay, a folder of which only root can tell the place of

BIG = n("sdb", "disk", ch=[n("sdb1", fs="ext4", mp="/mnt/big")])
ON_BIG = ROOT + "90 22 8:17 / /mnt/big rw - ext4 /dev/sdb1 rw\n"


@skip_if_root
@pytest.mark.parametrize("point, shut, up", [("/home", "root", "/root/ov/upper"), ("/opt", "run/x", "/run/x/ov/upper"), ("/etc", "root", "/root/mnt/big/etc/upper")])
def test_a_layer_through_a_folder_of_roots_alone_may_be_on_any_mounted_drive(tmp_path, point, shut, up):
    """/root/ov is a link to /mnt/big: what is written to /home is kept there, and that drive was offered. (Or /root was the root then: ${rootmnt} of
    initramfs-tools.) The kernel's table has the path as it was given."""
    h = computer(tmp_path, THREE, [SYSTEM, BIG, OTHER], ON_BIG + "26 22 0:20 / /run rw - tmpfs tmpfs rw\n"
                 f"91 22 0:60 / {point} rw - overlay overlay rw,lowerdir={'/root/etc' if point == '/etc' else point},upperdir={up},workdir={up[:-5]}work\n")
    (h.root / shut).mkdir(parents=True, exist_ok=True)
    os.symlink("/mnt/big", h.root / shut / "ov")
    (h.root / shut).chmod(0)
    try:
        assert offered(h) == {"sdc"}
        said = RT.blocked(RT.find(h, "sdb"))
        both = "/root/etc " if point == "/etc" else ""
        assert f"may hold a part of the running system ({point}, perhaps: sudo realpath {both}{up} says where that is)" in said and "sudo umount /mnt/big" in said
    finally:
        (h.root / shut).chmod(0o755)


@skip_if_root
def test_what_opens_a_volume_can_be_behind_one_too(tmp_path):
    """/keys is an overlay like that, and not of the system: the header is on what it says or on any mounted drive."""
    h = computer(tmp_path, {**THREE, "sdd": ["sdd1"]}, [SYSTEM, BIG, OTHER, n("sdd", "disk", ch=[n("sdd1")])], ON_BIG + "91 22 0:60 / /keys rw - overlay overlay rw,lowerdir=/srv,upperdir=/root/ov,workdir=/root/w\n",
                 files={"/etc/crypttab": "vault /dev/sdd1 none luks,header=/keys/hdr\n", "/keys/hdr": "x", "/srv/hdr": "x"})
    (h.root / "root").mkdir()
    (h.root / "root").chmod(0)
    try:
        assert "sdb" not in offered(h) and "/keys is a folder an overlay makes of others" in RT.blocked(RT.find(h, "sdb")) and "sdc" in offered(h)
    finally:
        (h.root / "root").chmod(0o755)


@skip_if_root
def test_ostrees_own_folder_is_in_memory_and_has_no_links(tmp_path):
    """Silverblue's / with composefs: nobody but its start-up program puts anything there, and a drive that is mounted keeps its commands."""
    table = ("22 1 0:35 / / ro - overlay composefs ro,lowerdir=/run/ostree/.private/cfsroot-lower::/sysroot/ostree/repo/objects,redirect_dir=on\n" + RUN +
             "30 22 8:2 / /sysroot rw - ext4 /dev/sda2 rw\n31 22 8:2 /ostree/x/etc /etc rw - ext4 /dev/sda2 rw\n32 22 8:2 /ostree/x/var /var rw - ext4 /dev/sda2 rw\n"
             "90 22 8:17 / /mnt/big rw - ext4 /dev/sdb1 rw\n")
    h = computer(tmp_path, THREE, [n("sda", "disk", ch=[n("sda1", fs="ext4"), n("sda2", fs="ext4", mp=["/sysroot", "/etc", "/var"])]), BIG, OTHER], table)
    (h.root / "run/ostree/.private/cfsroot-lower/x").mkdir(parents=True)
    (h.root / "sysroot/ostree/repo/objects").mkdir(parents=True)
    (h.root / "run/ostree/.private").chmod(0)
    try:
        assert offered(h) == {"sdb", "sdc"}
    finally:
        (h.root / "run/ostree/.private").chmod(0o755)


def test_a_folder_of_an_overlay_by_a_relative_name(tmp_path):
    """cd /mnt/big; mount -t overlay -o …upperdir=u… /home: the kernel says "u", which was taken for /u, on the system's drive."""
    line = "91 22 0:60 / {} rw - overlay overlay rw,lowerdir={},upperdir={},workdir=w\n"
    h = computer(tmp_path / "u", THREE, [SYSTEM, BIG, OTHER], ON_BIG + line.format("/home", "/home", "u"))
    with pytest.raises(RT.Refused, match="what is under /home couldn't be read"):
        RT.disks(h)
    # (names that are there on the system's drive too; and ostree's own, but for another folder, and another than its own for /usr)
    for i, (point, name) in enumerate((("/home", "home"), ("/home", "srv"), ("/home", "usr"), ("/home", ".usr-ovl-upper"), ("/usr", "srv"))):
        h = computer(tmp_path / str(i), THREE, [SYSTEM, BIG, OTHER], ON_BIG + line.format(point, point, name))
        for folder in ("home", "srv", "usr", ".usr-ovl-upper"):
            (h.root / folder).mkdir(exist_ok=True)
        with pytest.raises(RT.Refused, match=f"what is under {point} couldn't be read"):
            RT.disks(h)
    h = computer(tmp_path / "o", THREE, [SYSTEM, BIG, OTHER], ON_BIG + line.format("/usr", "usr", ".usr-ovl-upper"))      # ostree's hotfix
    (h.root / ".usr-ovl-upper").mkdir()
    assert offered(h) == {"sdb", "sdc"}


@pytest.mark.parametrize("lower", ["usr", "/sysroot.tmp/usr"])
def test_ostrees_writable_usr_where_its_root_is_a_view(tmp_path, lower):
    """With composefs its folders are in /sysroot, and not in /: "what is under /usr couldn't be read", for every drive. (After a restart it is made by
    ostree-prepare-root, by the name the root has then.)"""
    table = ("22 1 0:35 / / ro - overlay composefs ro,lowerdir=/run/ostree/.private/cfsroot-lower::/sysroot/ostree/repo/objects,redirect_dir=on\n" + RUN +
             "30 22 8:2 / /sysroot rw - ext4 /dev/sda2 rw\n31 22 8:2 /ostree/x/etc /etc rw - ext4 /dev/sda2 rw\n32 22 8:2 /ostree/x/var /var rw - ext4 /dev/sda2 rw\n"
             "90 22 8:17 / /mnt/big rw - ext4 /dev/sdb1 rw\n"
             f"91 22 0:60 / /usr rw - overlay overlay rw,lowerdir={lower},upperdir=.usr-ovl-upper,workdir=.usr-ovl-work\n")
    h = computer(tmp_path, THREE, [n("sda", "disk", ch=[n("sda1", fs="ext4"), n("sda2", fs="ext4", mp=["/sysroot", "/etc", "/var"])]), BIG, OTHER], table)
    for folder in ("run/ostree/.private/cfsroot-lower/x", "sysroot/ostree/repo/objects", "usr"):
        (h.root / folder).mkdir(parents=True, exist_ok=True)
    assert offered(h) == {"sdb", "sdc"} and "/usr" in RT.find(h, "sda").system


@skip_if_root
def test_a_layer_only_root_can_tell_the_place_of_beside_many_containers(tmp_path, monkeypatch):
    """Where each of forty containers has its layers was asked for again with each link in /usr and /var: 17 seconds for the list of drives. And the
    command that says where the one layer is named all of theirs."""
    docker = "".join(f"{100 + i} 22 0:{70 + i} / /var/lib/docker/overlay2/{i}/merged rw - overlay overlay rw,lowerdir=/var/lib/docker/overlay2/l/A{i},"
                     f"upperdir=/var/lib/docker/overlay2/{i}/diff,workdir=/var/lib/docker/overlay2/{i}/work\n" for i in range(5))
    h = computer(tmp_path, THREE, [SYSTEM, BIG, OTHER], ON_BIG + "91 22 0:60 / /home rw - overlay overlay rw,lowerdir=/home,upperdir=/root/ov/u,workdir=/root/ov/w\n" + docker)
    for folder in ("root", "usr/share", "var/lib/docker"):
        (h.root / folder).mkdir(parents=True, exist_ok=True)
    for i in range(6):
        os.symlink("share", h.root / f"usr/l{i}")
    asked, real = [], Backing._overlay
    monkeypatch.setattr(Backing, "_overlay", lambda self, m, *a, **k: asked.append(m.point) or real(self, m, *a, **k))
    for folder in ("root", "var/lib/docker"):
        (h.root / folder).chmod(0)
    try:
        said = RT.blocked(RT.find(h, "sdb"))
        assert "(/home, perhaps: sudo realpath /root/ov/u says where that is)" in said
        for i in range(6):                              # (six more to any place that is mounted)
            os.symlink(f"/root/there/{i}", h.root / f"usr/to{i}")
        asked.clear()
        said = RT.blocked(RT.find(h, "sdb"))
        assert "sudo realpath /root/ov/u says" in said and "docker" not in said and asked.count("/var/lib/docker/overlay2/3/merged") <= 2
    finally:
        for folder in ("root", "var/lib/docker"):
            (h.root / folder).chmod(0o755)


@skip_if_root
@pytest.mark.parametrize("line, said", [("vault /dev/sdd1 none luks,noauto,header=/etc/keys/hdr\n", "couldn't be found (/etc/keys/hdr"), ("vault /dev/sdd1 /etc/keys/k luks,noauto\n", "couldn't be found (/etc/keys/k")])
def test_a_key_that_isnt_there_is_said_beside_such_a_layer_too(tmp_path, line, said):
    """The file isn't in the overlay, so in none of its folders: that was left out, and an unmounted drive that may have it was offered without a word."""
    h = computer(tmp_path, {**THREE, "sdd": ["sdd1"]}, [SYSTEM, BIG, OTHER, n("sdd", "disk", ch=[n("sdd1", fs="crypto_LUKS")])], ON_BIG +
                 "91 22 0:60 / /etc rw - overlay overlay rw,lowerdir=/etc,upperdir=/root/ov,workdir=/root/w\n", files={"/etc/crypttab": line})
    (h.root / "root").mkdir()
    (h.root / "root").chmod(0)
    try:
        assert said in said_of_keys(h, "sdc")
    finally:
        (h.root / "root").chmod(0o755)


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


@skip_if_root
def test_a_live_system_started_to_keep_its_changes_and_where_only_root_can_tell(tmp_path):
    """The folder they are written to is reached through one in memory that may not be looked into: that isn't "in memory"."""
    def live(cmdline, folder):
        h = merged(computer(tmp_path / folder, ONE_EACH, LIVE_TREE, "22 1 0:30 / / rw - overlay LiveOS_rootfs rw,lowerdir=/run/rootfsbase,upperdir=/run/shut/up,workdir=/run/shut/w\n"
                                 + RUN + "30 26 8:17 / /run/initramfs/live ro - iso9660 /dev/sdb1 ro\n31 26 7:0 / /run/rootfsbase ro - squashfs /dev/loop0 ro\n", usb=("sdb",),
                                 loops={"loop0": "/run/initramfs/live/LiveOS/squashfs.img"}, files={"/proc/cmdline": cmdline}))
        (h.root / "run/shut").mkdir(parents=True)
        (h.root / "run/shut").chmod(0)
        return h
    try:
        with pytest.raises(RT.Refused, match="keeps its changes on couldn't be found: start it without “rd.live.overlay=LABEL=gone”"):
            RT.disks(live("rd.live.image rd.live.overlay=LABEL=gone\n", "kept"))
        assert offered(live("rd.live.image\n", "memory")) == {"sda", "sdc"}
    finally:
        for folder in ("kept", "memory"):
            if (tmp_path / folder / "root/run/shut").exists():
                (tmp_path / folder / "root/run/shut").chmod(0o755)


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
