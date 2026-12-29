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


def mounts_it(files):
    """What mounts it: mount knows nothing of a place that only a unit names."""
    return "sudo mount /keys" if "/etc/fstab" in files else "sudo systemctl start keys.mount"


def machine(tmp_path, crypttab, files, second=SPARE, table=ROOT, **kw):
    h = computer(tmp_path, THREE, [SYSTEM, second, CLOSED], table, files={"/etc/crypttab": crypttab, **files}, **kw)
    named(h, by_uuid={"AB-12": "sdb1", "OTHER": "sda1"})
    return h


@pytest.mark.parametrize("files", WAITING.values(), ids=WAITING)
@pytest.mark.parametrize("table", [ROOT, AUTOMOUNT], ids=["not mounted", "mounted once it is opened"])
def test_a_header_on_a_drive_that_isnt_mounted(tmp_path, files, table):
    h = machine(tmp_path, HEADER, files, STICK if "vfat" in str(files) else SPARE, table, usb=("sdb",))
    with pytest.raises(RT.Refused, match=r"keys of vault .*on sdc, are in /keys/file.*/keys, which isn't mounted now, is on this drive.*Mount it \(" + mounts_it(files)):
        steps(h)
    assert offered(h) == {"sdc"}
    (h.root / "proc/self/mountinfo").write_text(MOUNTED)                        # mounted, as it says to
    assert "header kept apart from it, which holds its keys and couldn't be found (/keys/file" in steps(h)[KEYS].text and offered(h) == {"sdb", "sdc"}
    (h.root / "keys").mkdir(exist_ok=True)
    (h.root / "keys/file").write_text("x")                                      # and it is there
    with pytest.raises(RT.Refused, match="holds the encryption keys of vault"):
        steps(h)


@pytest.mark.parametrize("files", WAITING.values(), ids=WAITING)
def test_a_key_on_a_drive_that_isnt_mounted(tmp_path, files):
    h = machine(tmp_path, KEY, files)
    text = steps(h)[KEYS].text
    assert "key in /keys/file" in text and f"/keys, which isn't mounted now, is on this drive. Mount it ({mounts_it(files)})" in text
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
def test_a_file_in_a_folder_of_roots_may_be_a_link_to_any_drive(tmp_path):
    """It was said to be there, on the system's own drive (the review of d98ddb0; more in test_review_b15_units.py)."""
    h = machine(tmp_path, "vault /dev/sdc1 /etc/keys/vault.key luks\n", {"/etc/keys/vault.key": "k"})
    assert KEYS not in steps(h)
    (h.root / "etc/keys").chmod(0)
    try:
        text = steps(h)[KEYS].text
        assert "key in /etc/keys/vault.key" in text and "only the administrator can tell where that is" in text and "couldn't be found" not in text
    finally:
        (h.root / "etc/keys").chmod(0o755)


def test_the_first_folders_unit_stands_for_the_others(tmp_path):
    h = machine(tmp_path, HEADER, {"/etc/systemd/system/keys.mount": UNIT.replace("AB-12", "OTHER"), "/usr/lib/systemd/system/keys.mount": UNIT})
    assert "sdb" in offered(h)


def test_a_mounted_drive_is_as_before(tmp_path):
    h = computer(tmp_path, THREE, [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="ext4", mp="/data")]), VAULT], ON_DATA,
                 files={"/etc/crypttab": "vault /dev/sdc1 none header=/data/luks.img\n", "/etc/fstab": "/dev/sdb1 /data ext4 defaults 0 2\n",
                        "/data/luks.img": "x"})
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
    ring = {"/etc/fstab": "/keys /keys none bind 0 0\n/keys/a /b none bind 0 0\n/b/c /keys none bind 0 0\n"}
    assert offered(machine(tmp_path, HEADER, {**ring, "/keys/a/x": "", "/b/c/x": ""})) == {"sdb", "sdc"}
    assert offered(machine(tmp_path / "gone", HEADER, ring)) == {"sdc"}     # of folders that aren't there: what would be /keys, nothing says


def test_the_home_folder_on_a_drive_that_isnt_mounted_is_of_the_system(tmp_path):
    h = computer(tmp_path, THREE, [SYSTEM, SPARE], ROOT, files={"/etc/fstab": "/data/home /home none bind,noauto 0 0\n/dev/sdb1 /data ext4 noauto 0 0\n"})
    assert RT.find(h, "sdb").system == ["/home, not mounted now"] and offered(h) == set()


MISC, DIRECT = (ROOT + f"90 22 0:61 / {on} rw,fd=6,timeout=300,{kind}\n" for on, kind in
                (("/misc rw - autofs /etc/auto.misc", "indirect"), ("/keys rw - autofs /etc/auto.direct", "direct")))
STOCK = "cd\t\t-fstype=iso9660,ro,nosuid,nodev\t:/dev/cdrom\n#boot -fstype=ext2 :/dev/hda1\n"    # auto.misc as it is installed


@pytest.mark.parametrize("text, says", [
    ("keys -fstype=vfat :/dev/sdb1\n", "is on"), ("nas -rw nas:/x\nkeys  -fstype=auto,rw  :/dev/disk/by-uuid/AB-12\n", "is on"), ("* :/dev/&\n", "on none"),
    ("+auto.master\n", "may be on"), (None, "may be on"), ("nas -rw nas:/x\n", "nowhere"), ("keys :/dev/sda1\n", ""), ("keys -rw nas:/x\n", ""),
    (STOCK + "keys :/dev/sdb1\n", "is on"), (STOCK, "nowhere"), ("other :/dev/sdb1\nkeys :/dev/sda1\n", ""), ("* :/dev/sdb1\nkeys nas:/x\n", ""),
    ("other nas:/x\n* -fstype=ext4 :/dev/sdb1\n", "is on"), ("keys -fstype=vfat :UUID=AB-12\n", "is on"), ('"keys" -fstype=vfat ":UUID=AB-12"\n', "is on"),
    ("keys -fstype=vfat \\\n   :/dev/sdb1\n", "is on"), ("keys /a nas:/x /file :/dev/sdb1\n", "is on"), ("keys :$HOME/x\n", "may be on"),
    ("d :/dev/sdb1\nkeys -fstype=bind :/misc/d/keys\n", "is on"), ("keys :/misc/d/x\nd :/misc/keys/x\n", "may be on")],
    ids=["a drive", "by UUID", "any, by its name", "another map", "no such file", "shares alone", "the system's", "a share", "beside the disc", "the disc alone",
         "another name's", "its own before any", "any", "UUID=", "quoted", "on two lines", "of several parts", "a variable", "a folder of another", "a ring"])
def test_automounts_own_maps_can_name_a_drive(tmp_path, text, says):
    """By the line of the name that is opened alone: one for a disc made every drive one that may have the keys."""
    map_ = {} if text is None else {"/etc/auto.misc": text}
    h = machine(tmp_path / "header", HEADER.replace("/keys", "/misc/keys"), map_, table=MISC)
    key = steps(machine(tmp_path / "key", KEY.replace("/keys", "/misc/keys"), map_, table=MISC))
    if says in ("", "nowhere", "on none"):
        assert offered(h) == {"sdb", "sdc"} or says == "on none" and "sdc" in offered(h)
        assert says == "on none" or (KEYS in key) == (says == "nowhere") and "isn't mounted" not in str(key)
        return
    with pytest.raises(RT.Refused, match=rf"/misc/keys, which isn't mounted now, {says} this drive.*Mount it \(ls /misc/(d|keys)\)"):
        steps(h)
    assert f"/misc/keys, which isn't mounted now, {says} this drive. Mount it (ls /misc/" in key[KEYS].text


@pytest.mark.parametrize("text, on", [("/keys -fstype=vfat :/dev/sdb1\n/backup :/dev/sdd1\n", {"sdb"}), ("/backup :/dev/sdb1\n/keys nas:/keys\n", set()),
                                      ("/keys -fstype=bind :/data/keys\n/data :/dev/sdb1\n", {"sdb"})], ids=["its own line", "another's", "a folder of another"])
def test_a_direct_map_names_each_place_by_itself(tmp_path, text, on):
    """The last one never came to an end (RecursionError)."""
    h = machine(tmp_path, HEADER, {"/etc/auto.direct": text}, table=DIRECT + "91 22 0:62 / /data rw - autofs /etc/auto.direct rw,fd=6,direct\n")
    assert {"sdb", "sdc"} - offered(h) == on


def test_the_systems_automounts_are_their_own_lines(tmp_path):
    """/usr/local from a share, by the map that has another drive's folder in it too: that drive was said to hold the running system."""
    table = ROOT + "90 22 0:61 / /usr/local rw - autofs /etc/auto.direct rw,fd=6,direct\n91 22 0:62 / /backup rw - autofs /etc/auto.direct rw,fd=6,direct\n"
    h = machine(tmp_path / "share", "", {"/etc/auto.direct": "/usr/local nas:/usr/local\n/backup :/dev/sdb1\n"}, table=table)
    assert offered(h) == {"sdb", "sdc"}
    h = machine(tmp_path / "drive", "", {"/etc/auto.direct": "/usr/local :/dev/sdb1\n/backup nas:/x\n"}, table=table)
    assert offered(h) == {"sdc"} and RT.find(h, "sdb").system == ["/usr/local, not mounted now"]


@pytest.mark.parametrize("text, on", [("* -fstype=bind :/srv/home/&\nshared :/dev/sdb1\n", {"sdb"}), ("* :/dev/sdb1\n", {"sdb"}), ("* nas:/home/&\n", set()),
                                      ("me :/dev/$X\nshared -fstype=bind :/home/jane/shared\nbob :/dev/sdb1\n", {"sdb"})])
def test_a_map_for_home_is_looked_through_whole(tmp_path, text, on):
    """What can't be told of one line hid the others'."""
    table = ROOT + "90 22 0:61 / /home rw - autofs /etc/auto.home rw,fd=6,indirect\n"
    assert {"sdb", "sdc"} - offered(machine(tmp_path, "", {"/etc/auto.home": text}, table=table)) == on


RINGS = {"an image in the home it is": ("home /home/home.img none luks,noauto\n", {"/etc/fstab": "/dev/mapper/home /home ext4 noauto 0 0\n", "/home/home.img": "x"}, ROOT),
         "two automounts": (HEADER, {"/etc/systemd/system/keys.mount": "[Mount]\nWhat=/b/x\nWhere=/keys\n", "/etc/systemd/system/b.mount": "[Mount]\nWhat=/keys/x\nWhere=/b\n"},
                            AUTOMOUNT + "91 22 0:62 / /b rw - autofs systemd-1 rw,direct\n")}


@pytest.mark.parametrize("crypttab, files, table", RINGS.values(), ids=RINGS)
def test_what_leads_back_to_itself_ends(tmp_path, crypttab, files, table):
    h = machine(tmp_path, crypttab, files, table=table)
    assert ("sdb" in offered(h)) == (table is ROOT)             # (nothing says where the ring of two is)


def test_a_long_row_of_folders_in_folders_is_looked_through_once(tmp_path):
    """Each took twice as long as the one before: 11 of them, named in fstab and by the units made of it, minutes."""
    files = {"/etc/fstab": "/dev/sdb1 /m0 ext4 noauto 0 0\n" + "".join(f"/m{i}/x /m{i + 1} none bind,noauto 0 0\n" for i in range(30))}
    files |= {f"/run/systemd/generator/m{i + 1}.mount": f"[Mount]\nWhat=/m{i}/x\nWhere=/m{i + 1}\nOptions=bind\n" for i in range(30)}
    with pytest.raises(RT.Refused, match=r"/m0, which isn't mounted now, is on this drive.*sudo mount /m0"):
        steps(machine(tmp_path, HEADER.replace("/keys", "/m30"), files))


# ------------------------------------------------------------------ shown by a FUSE program

D1, D2 = "90 22 8:17 / /mnt/d1 rw - ext4 /dev/sdb1 rw\n", "91 22 8:33 / /mnt/d2 rw - ext4 /dev/sdc1 rw\n"
OPEN = n("sdc", "disk", ch=[n("sdc1", fs="ext4", mp="/mnt/d2")])
VIEWS = {"gocryptfs": "fuse.gocryptfs /mnt/d1/cipher", "bindfs": "fuse.bindfs /mnt/d1/keys", "ecryptfs": "ecryptfs /mnt/d1/keys"}
FAR = "vault /dev/disk/by-id/usb-X none luks,header=/keys/file\n"


@pytest.mark.parametrize("kind", VIEWS.values(), ids=VIEWS)
def test_a_view_of_a_folder_is_on_the_drive_that_is_on(tmp_path, kind):
    """What a FUSE program shows was taken for a share, and the drive under it offered for erasing without a word."""
    table = ROOT + D1 + f"95 22 0:70 / /keys rw - {kind} rw,user_id=0\n"
    h = machine(tmp_path / "header", HEADER, {"/keys/file": "header"}, table=table)
    with pytest.raises(RT.Refused, match="holds the encryption keys of vault"):
        steps(h)
    assert offered(h) == {"sdc"}
    assert "is opened with a key on this drive" in steps(machine(tmp_path / "key", KEY, {"/keys/file": "k"}, table=table))[KEYS].text


@pytest.mark.parametrize("kind", ["fuse.mergerfs d1:d2", "fuse.mergerfs /mnt/d1", "fuse.encfs encfs"])
def test_a_folder_that_doesnt_say_where_its_files_are(tmp_path, kind):
    table = ROOT + D1 + f"95 22 0:70 / /keys rw - {kind} rw,user_id=0\n"
    by = kind[5:].split()[0]
    h = machine(tmp_path / "header", HEADER, {"/keys/file": "header"}, table=table)
    with pytest.raises(RT.Refused, match=rf"/keys is a folder {by} makes of others.*this may be one\. Without.*yet\. Copy the header to a folder on another drive, "
                       "say so in that line, and choose"):
        steps(h)
    assert offered(h) == {"sdc"}                                # that isn't mounted, so none of it is there
    text = steps(machine(tmp_path / "key", KEY, {"/keys/file": "k"}, table=table))[KEYS].text
    assert f"/keys is a folder {by} makes of others, without saying on which drives they are: this may be one. Copy that key" in text
    (h.root / "etc/crypttab").write_text(HEADER.replace("/keys/file", "/root/file"))    # as it says to
    (h.root / "root").mkdir()
    (h.root / "root/file").write_text("header")
    assert "sdb" in offered(h)


@pytest.mark.parametrize("over", [False, True], ids=["another folder", "the folder itself"])
def test_a_view_of_a_folder_in_a_pool(tmp_path, over):
    """Every drive that is mounted was said to hold the keys."""
    table = ROOT + D1 + "95 22 0:70 / /pool rw - fuse.mergerfs d1:d2 rw\n"
    h = machine(tmp_path, HEADER, {}, table=table + "96 22 0:71 / /keys rw - fuse.bindfs /pool/k rw\n")
    with pytest.raises(RT.Refused, match="/pool is a folder mergerfs makes of others"):
        steps(h)
    if over:                                                    # a view mounted over what it shows, on the drive
        (h.root / "proc/self/mountinfo").write_text(ROOT + D1.replace("/mnt/d1", "/keys") + "96 90 0:71 / /keys rw - fuse.bindfs /keys rw\n")
        with pytest.raises(RT.Refused, match="holds the encryption keys of vault"):
            steps(h)


@pytest.mark.parametrize("kind", ["fuse.sshfs me@nas:/keys", "fuse.rclone cloud:keys", "nfs4 nas:/keys", "cifs //nas/keys"])
def test_a_share_is_on_none_of_the_drives(tmp_path, kind):
    h = machine(tmp_path, HEADER, {}, table=ROOT + D1 + f"95 22 0:70 / /keys rw - {kind} rw\n")
    assert offered(h) == {"sdb", "sdc"} and KEYS not in steps(h)


POOL = "/dev/sdb1 /mnt/d1 ext4 noauto 0 0\nUUID=GONE /mnt/d2 ext4 noauto 0 0\n"


@pytest.mark.parametrize("line", ["gocryptfs#/mnt/d1/cipher /keys fuse noauto 0 0\n", "/mnt/d1/cipher /keys fuse./usr/bin/gocryptfs noauto 0 0\n",
                                  "/mnt/d1/keys /keys fuse3.bindfs noauto 0 0\n", "encfs#/mnt/d1/cipher /keys fuse noauto 0 0\n"])
def test_a_view_that_isnt_mounted_is_named_by_its_folder(tmp_path, line):
    with pytest.raises(RT.Refused, match=r"/mnt/d1, which isn't mounted now, is on this drive.*sudo mount /mnt/d1\)"):
        steps(machine(tmp_path, HEADER, {"/etc/fstab": POOL + line}))


@pytest.mark.parametrize("line", ["/mnt/d1:/mnt/d2 /keys fuse.mergerfs noauto 0 0\n", "/mnt/d* /keys mergerfs noauto 0 0\n", "mergerfs#/mnt/d* /keys fuse noauto 0 0\n"])
def test_a_pool_that_isnt_mounted_may_be_on_any(tmp_path, line):
    with pytest.raises(RT.Refused, match=r"/keys, which isn't mounted now, may be on this drive.*sudo mount /keys\)"):
        steps(machine(tmp_path, HEADER, {"/etc/fstab": POOL + line}))


@pytest.mark.parametrize("text, says", [("keys -fstype=fuse :gocryptfs\\#/mnt/d1/cipher\n", "is on"), (
    "keys -fstype=fuse.bindfs :/mnt/d1/k\n", "is on"), ("keys -fstype=fuse.mergerfs :/mnt/d1:/mnt/d2\n", "may be on"),
    ("keys -fstype=fuse,rw :sshfs\\#me@nas\\:/keys\n", "")], ids=["an old line", "a view", "a pool", "a share"])
def test_a_fuse_program_autofs_starts(tmp_path, text, says):
    h = machine(tmp_path, HEADER.replace("/keys", "/misc/keys"), {"/etc/auto.misc": text, "/etc/fstab": POOL}, table=MISC)
    if not says:
        assert offered(h) == {"sdb", "sdc"}
        return
    with pytest.raises(RT.Refused, match=f"/misc/keys, which isn't mounted now, {says} this drive"):
        steps(h)


def test_a_units_label_is_the_name_of_udevs_link(tmp_path):
    """Which has the letters \\x20 in it for a space."""
    h = machine(tmp_path, HEADER, {"/etc/systemd/system/keys.mount": UNIT.replace("by-uuid/AB-12", "by-label/MY\\x20KEYS")})
    (h.root / "dev/disk/by-label").mkdir(parents=True)
    (h.root / "dev/disk/by-label/MY\\x20KEYS").symlink_to("../../sdb1")
    with pytest.raises(RT.Refused, match="/keys, which isn't mounted now, is on this drive"):
        steps(h)


def test_a_unit_can_name_one_as_fstab_did(tmp_path):
    """As systemd writes the unit it makes of such a line."""
    h = machine(tmp_path, HEADER, {"/etc/fstab": POOL, "/run/systemd/system/keys.mount": "[Mount]\nWhat=gocryptfs#/mnt/d1/cipher\nWhere=/keys\nType=fuse\n"})
    with pytest.raises(RT.Refused, match="/mnt/d1, which isn't mounted now, is on this drive"):
        steps(h)


def test_a_share_of_an_old_line_isnt_on_a_drive(tmp_path):
    assert offered(machine(tmp_path, HEADER, {"/etc/fstab": "sshfs#me@nas:/keys /keys fuse noauto 0 0\n"})) == {"sdb", "sdc"}


def test_a_home_on_automount_doesnt_stop_every_drive(tmp_path):
    """Its map, in a directory service or a file that isn't there, is of shares."""
    h = computer(tmp_path, THREE, [SYSTEM, SPARE], ROOT + "90 22 0:61 / /home rw - autofs auto.home rw,fd=6,indirect\n")
    assert offered(h) == {"sdb"}


def test_a_file_isnt_where_it_isnt(tmp_path):
    """On the drive mounted above the place of another that isn't here: it was said to hold the keys."""
    h = computer(tmp_path, THREE, [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="ext4", mp="/data")]), CLOSED], ON_DATA, files={
        "/etc/crypttab": HEADER.replace("/keys", "/data/keys"), "/etc/fstab": "/dev/sdq1 /data/keys vfat noauto 0 0\n"})
    assert offered(h) == {"sdb", "sdc"}
