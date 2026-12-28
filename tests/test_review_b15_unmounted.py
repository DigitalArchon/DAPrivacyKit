"""Retire a drive where another drive's encrypted volume keeps its key, or its only header, in a file on a drive that isn't
mounted now: /etc/crypttab's path was taken for the system's own disk, and the drive was offered for erasing without a word
(the review of 7acb1d8)."""

from __future__ import annotations

import pytest

from conftest import skip_if_root
from daprivacyscanner.tools import retire as RT
from test_review_b15_keys import KEYS, STICK, VAULT, named
from test_review_b15_layouts import ON_DATA, ROOT, SPARE, SYSTEM, THREE, computer, n, offered, steps

CLOSED = n("sdc", "disk", ch=[n("sdc1")])                       # its header is kept apart: nothing says what it is
HEADER, KEY = "vault /dev/sdc1 none luks,header=/keys/file\n", "vault /dev/sdc1 /keys/file luks\n"
MOUNTED = ROOT + "90 22 8:17 / /keys rw - ext4 /dev/sdb1 rw\n"
AUTOMOUNT = ROOT + "90 22 0:61 / /keys rw - autofs systemd-1 rw,direct\n"
UNIT = "[Unit]\nDescription=Keys\n[Mount]\nWhat=/dev/disk/by-uuid/AB-12\nWhere=/keys\nType=ext4\n"
WAITING = {
    "in fstab": {"/etc/fstab": "/dev/sdb1 /keys ext4 noauto 0 0\n"}, "by UUID": {"/etc/fstab": "UUID=AB-12 /keys ext4 noauto 0 0\n"},
    "a stick's": {"/etc/fstab": "/dev/sdb1 /keys vfat noauto,user 0 0\n"}, "of a kind lsblk says": {"/etc/fstab": "/dev/sdb1 /keys auto noauto 0 0\n"},
    "a unit": {"/etc/systemd/system/keys.mount": UNIT}}


def machine(tmp_path, crypttab, files, second=SPARE, table=ROOT, **kw):
    h = computer(tmp_path, THREE, [SYSTEM, second, CLOSED], table, files={"/etc/crypttab": crypttab, **files}, **kw)
    named(h, by_uuid={"AB-12": "sdb1", "OTHER": "sda1"})
    return h


@pytest.mark.parametrize("files", WAITING.values(), ids=WAITING)
@pytest.mark.parametrize("table", [ROOT, AUTOMOUNT], ids=["not mounted", "mounted once it is opened"])
def test_a_header_on_a_drive_that_isnt_mounted(tmp_path, files, table):
    h = machine(tmp_path, HEADER, files, STICK if "vfat" in str(files) else SPARE, table, usb=("sdb",))
    with pytest.raises(RT.Refused, match=r"keys of vault .*on sdc, are in /keys/file.*/keys, which isn't mounted now, is on this drive.*sudo mount /keys"):
        steps(h)
    assert offered(h) == {"sdc"}
    (h.root / "proc/self/mountinfo").write_text(MOUNTED)                        # mounted, as it says to
    with pytest.raises(RT.Refused, match="holds the encryption keys of vault"):
        steps(h)


@pytest.mark.parametrize("files", WAITING.values(), ids=WAITING)
def test_a_key_on_a_drive_that_isnt_mounted(tmp_path, files):
    h = machine(tmp_path, KEY, files)
    text = steps(h)[KEYS].text
    assert "key in /keys/file" in text and "/keys, which isn't mounted now, is on this drive. Mount it (sudo mount /keys)" in text
    assert KEYS not in steps(h, "sdc")
    (h.root / "proc/self/mountinfo").write_text(MOUNTED)
    assert "is opened with a key on this drive" in steps(h)[KEYS].text


@pytest.mark.parametrize("line", ["UUID=GONE /keys btrfs noauto 0 0\n", "/dev/sdb1 /keys btrfs noauto 0 0\n"], ids=["not connected", "one of several"])
def test_what_is_to_be_mounted_there_isnt_known(tmp_path, line):
    """A btrfs can be on more drives than the one it is named by: any of them may have the file."""
    second = n("sdb", "disk", ch=[n("sdb1", fs="btrfs")])
    h = machine(tmp_path, HEADER, {"/etc/fstab": line}, second)
    if "GONE" in line:                                          # another computer's, or a stick that isn't here
        assert offered(h) == {"sdb", "sdc"}
        return
    with pytest.raises(RT.Refused, match="/keys, which isn't mounted now, may be on this drive"):
        steps(h)
    h = machine(tmp_path / "key", KEY, {"/etc/fstab": line}, second)
    assert "may be on this drive" in steps(h)[KEYS].text


def test_one_that_is_elsewhere_doesnt_stop_it(tmp_path):
    """On the system's own drive, on a mount further down, over the network, or on a stick that isn't plugged in."""
    h = machine(tmp_path / "own", HEADER, {"/etc/fstab": "/dev/sda1 /keys vfat noauto 0 0\n"})
    assert offered(h) == {"sdb", "sdc"} and KEYS not in steps(h)
    h = machine(tmp_path / "away", "vault /dev/sdc1 /file:LABEL=KEYS luks\n", {})
    assert offered(h) == {"sdb", "sdc"} and KEYS not in steps(h)
    there = {"/etc/crypttab": HEADER, "/keys/file": "header"}
    h = machine(tmp_path / "root", HEADER, there)
    assert offered(h) == {"sdb", "sdc"} and KEYS not in steps(h)
    share = machine(tmp_path / "share", HEADER, {"/etc/fstab": "nas:/keys /keys nfs noauto 0 0\n"})
    assert offered(share) == {"sdb", "sdc"} and KEYS not in steps(share)
    deeper = ROOT + "91 22 8:2 /k /keys rw - ext4 /dev/sda2 rw\n"                 # what is mounted at /keys is the system's
    h = machine(tmp_path / "deeper", HEADER, {"/etc/fstab": "/dev/sdb1 /k ext4 noauto 0 0\n", "/keys/file": "header"}, table=deeper)
    assert offered(h) == {"sdb", "sdc"}


@pytest.mark.parametrize("line, says", [(HEADER, "header kept apart from it, which holds its keys and couldn't be found (/keys/file"),
                                        (KEY, "key that couldn't be found (/keys/file"),
                                        ("vault /dev/sdc1 none header=/media/jane/KEYS/file\n", "(/media/jane/KEYS/file"),
                                        ("vault /dev/sdc1 /file:/dev/sdq1 luks\n", "(/file:/dev/sdq1")])
def test_a_file_nothing_says_the_place_of(tmp_path, line, says):
    """A stick the desktop mounts when it is plugged in is in no table, nor is one that was mounted by hand."""
    h = machine(tmp_path, line, {})
    assert says in steps(h)[KEYS].text and offered(h) == {"sdb", "sdc"}
    assert KEYS not in steps(h, "sdc")                          # that drive's own volume goes with it
    empty = computer(tmp_path / "empty", {**THREE, "sdb": []}, [SYSTEM, n("sdb", "disk"), CLOSED], ROOT, files={"/etc/crypttab": line})
    assert KEYS not in steps(empty)


@skip_if_root
def test_a_file_in_a_folder_of_roots_is_there(tmp_path):
    h = machine(tmp_path, "vault /dev/sdc1 /etc/keys/vault.key luks\n", {"/etc/keys/vault.key": "k"})
    (h.root / "etc/keys").chmod(0)
    try:
        assert KEYS not in steps(h)
    finally:
        (h.root / "etc/keys").chmod(0o755)


def test_the_first_folders_unit_stands_for_the_others(tmp_path):
    h = machine(tmp_path, HEADER, {"/etc/systemd/system/keys.mount": UNIT.replace("AB-12", "OTHER"), "/usr/lib/systemd/system/keys.mount": UNIT})
    assert "sdb" in offered(h)


def test_a_mounted_drive_is_as_before(tmp_path):
    h = computer(tmp_path, THREE, [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="ext4", mp="/data")]), VAULT], ON_DATA,
                 files={"/etc/crypttab": "vault /dev/sdc1 none header=/data/luks.img\n", "/etc/fstab": "/dev/sdb1 /data ext4 defaults 0 2\n"})
    with pytest.raises(RT.Refused, match="holds the encryption keys of vault"):
        steps(h)


LOCAL = "/dev/sdb1 /keys ext4 noauto 0 0\n"
OTHERS = "UUID=OTHERSTICK /keys vfat noauto 0 0\n"
TWO = {"another stick's line first": {"/etc/fstab": OTHERS + LOCAL}, "and last": {"/etc/fstab": LOCAL + OTHERS},
       "a unit beside it": {"/etc/fstab": OTHERS, "/etc/systemd/system/keys.mount": UNIT}}
ON_ANOTHER = {
    "a folder of a drive": "/dev/sdb1 /data ext4 noauto 0 0\n/data/keys /keys none bind,noauto 0 0\n",
    "its line first": "/data/keys /keys none bind,noauto 0 0\n/dev/sdb1 /data ext4 noauto 0 0\n",
    "an image on a drive": "/dev/sdb1 /data ext4 noauto 0 0\n/data/keys.img /keys ext4 loop,noauto 0 0\n",
    "a folder of a folder": "/dev/sdb1 /data ext4 noauto 0 0\n/data/a /b none bind,noauto 0 0\n/b/keys /keys none bind,noauto 0 0\n"}


@pytest.mark.parametrize("files", TWO.values(), ids=TWO)
@pytest.mark.parametrize("table", [ROOT, AUTOMOUNT], ids=["not mounted", "mounted once it is opened"])
def test_every_drive_named_for_one_place_counts(tmp_path, files, table):
    """Two sticks that take turns: only the first was looked at, and the other offered for erasing without a word."""
    h = machine(tmp_path / "header", HEADER, files, table=table)
    with pytest.raises(RT.Refused, match="/keys, which isn't mounted now, may be on this drive"):
        steps(h)
    assert "/keys, which isn't mounted now, may be on this drive" in steps(machine(tmp_path / "key", KEY, files, table=table))[KEYS].text


@pytest.mark.parametrize("fstab", ON_ANOTHER.values(), ids=ON_ANOTHER)
def test_what_is_to_be_mounted_lies_on_a_drive_that_isnt(tmp_path, fstab):
    """The first of them to mount is the one to name."""
    h = machine(tmp_path / "header", HEADER, {"/etc/fstab": fstab})
    with pytest.raises(RT.Refused, match=r"/data, which isn't mounted now, is on this drive.*Mount it \(sudo mount /data\)"):
        steps(h)
    assert offered(h) == {"sdc"}
    text = steps(machine(tmp_path / "key", KEY, {"/etc/fstab": fstab}))[KEYS].text
    assert "/data, which isn't mounted now, is on this drive. Mount it (sudo mount /data)" in text
    (h.root / "proc/self/mountinfo").write_text(MOUNTED.replace("/keys", "/data"))
    with pytest.raises(RT.Refused, match=r"Mount it \(sudo mount /(keys|b)\)"):
        steps(h)


def test_a_folder_bound_onto_itself_or_in_a_ring_ends(tmp_path):
    h = machine(tmp_path, HEADER, {"/etc/fstab": "/keys /keys none bind 0 0\n/keys/a /b none bind 0 0\n/b/c /keys none bind 0 0\n"})
    assert offered(h) == {"sdb", "sdc"}


def test_the_home_folder_on_a_drive_that_isnt_mounted_is_of_the_system(tmp_path):
    h = computer(tmp_path, THREE, [SYSTEM, SPARE], ROOT, files={"/etc/fstab": "/data/home /home none bind,noauto 0 0\n/dev/sdb1 /data ext4 noauto 0 0\n"})
    assert RT.find(h, "sdb").system == ["/home, not mounted now"] and offered(h) == set()


@pytest.mark.parametrize("text, says", [
    ("keys -fstype=vfat :/dev/sdb1\n", "is on"), ("nas -rw nas:/x\nkeys  -fstype=auto,rw  :/dev/disk/by-uuid/AB-12\n", "is on"), ("* :/dev/&\n", "may be on"),
    ("+auto.master\n", "may be on"), (None, "may be on"), ("nas -rw nas:/x\n", ""), ("keys :/dev/sda1\n", "")],
    ids=["a drive", "by UUID", "any", "another map", "no such file", "shares alone", "the system's"])
def test_automounts_own_maps_can_name_a_drive(tmp_path, text, says):
    map_ = {} if text is None else {"/etc/auto.misc": text}
    table = ROOT + "90 22 0:61 / /misc rw - autofs /etc/auto.misc rw,fd=6,indirect\n"
    h = machine(tmp_path / "header", HEADER.replace("/keys", "/misc/keys"), map_, table=table)
    key = steps(machine(tmp_path / "key", KEY.replace("/keys", "/misc/keys"), map_, table=table))
    if not says:
        assert offered(h) == {"sdb", "sdc"} and KEYS not in key
        return
    with pytest.raises(RT.Refused, match=rf"/misc, which isn't mounted now, {says} this drive.*Mount it \(ls /misc/keys\)"):
        steps(h)
    assert f"/misc, which isn't mounted now, {says} this drive. Mount it (ls /misc/keys)" in key[KEYS].text


def test_a_home_on_automount_doesnt_stop_every_drive(tmp_path):
    """Its map, in a directory service or a file that isn't there, is of shares."""
    h = computer(tmp_path, THREE, [SYSTEM, SPARE], ROOT + "90 22 0:61 / /home rw - autofs auto.home rw,fd=6,indirect\n")
    assert offered(h) == {"sdb"}


def test_a_file_isnt_where_it_isnt(tmp_path):
    """On the drive mounted above the place of another that isn't here: it was said to hold the keys."""
    h = computer(tmp_path, THREE, [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="ext4", mp="/data")]), CLOSED], ON_DATA, files={
        "/etc/crypttab": HEADER.replace("/keys", "/data/keys"), "/etc/fstab": "/dev/sdq1 /data/keys vfat noauto 0 0\n"})
    assert offered(h) == {"sdb", "sdc"}
