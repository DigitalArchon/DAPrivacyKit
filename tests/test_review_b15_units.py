"""Retire a drive where only systemd's own mount units say what a drive is for, with what is added to them beside their file
(NAME.mount.d), and where a key or a header of another drive's volume is reached through a folder of root's: the drive was
offered for erasing without a word (the review of d98ddb0)."""

from __future__ import annotations

import os

import pytest
from fastapi.testclient import TestClient

from conftest import skip_if_root
from daprivacyscanner import helper
from daprivacyscanner.backing import UNITS, Backing
from daprivacyscanner.privileged import FakePrivileged
from daprivacyscanner.server import create_app
from daprivacyscanner.tools import retire as RT
from test_review_b15_keys import KEYS, named
from test_review_b15_layouts import DISKS, IDLE, ROOT, SPARE, SYSTEM, computer, offered, steps
from test_review_b15_unmounted import AUTOMOUNT, HEADER, KEY, MOUNTED, machine

ETC = "/etc/systemd/system"
BARE = ROOT.replace("23 22 8:1 / /boot/efi rw - vfat /dev/sda1 rw\n", "")
H = {"X-Token": "t0ken"}


def unit(what, where, kind="ext4"):
    return f"[Unit]\nDescription=x\n[Mount]\nWhat={what}\nWhere={where}\nType={kind}\n[Install]\nWantedBy=local-fs.target\n"


# ------------------------------------------------------------------ a part of the system that isn't mounted now

@pytest.mark.parametrize("where, name", [("/boot", "boot.mount"), ("/home", "home.mount"), ("/boot/efi", "boot-efi.mount"), ("/var/log", "var-log.mount")])
@pytest.mark.parametrize("folder", [ETC, "/usr/lib/systemd/system", "/run/systemd/generator"])
def test_a_part_of_the_system_only_a_unit_names(tmp_path, where, name, folder):
    h = computer(tmp_path, DISKS, [SYSTEM, SPARE], BARE, files={f"{folder}/{name}": unit("/dev/disk/by-uuid/AB-12", where)})
    named(h, by_uuid={"AB-12": "sdb1"})
    (h.root / ETC[1:] / "local-fs.target.wants").mkdir(parents=True)
    os.symlink(f"../{name}", h.root / ETC[1:] / f"local-fs.target.wants/{name}")
    with pytest.raises(RT.Refused, match=f"holds the running system .{where}, not mounted now"):
        steps(h)
    assert RT.find(h, "sdb").system == [f"{where}, not mounted now"] and offered(h) == set()


def test_a_unit_for_something_else_stops_nothing(tmp_path):
    """A disc of the user's own, memory, a unit that is masked, one that the same line of fstab made."""
    files = {f"{ETC}/data.mount": unit("/dev/sdb1", "/data"), "/usr/lib/systemd/system/tmp.mount": unit("tmpfs", "/tmp", "tmpfs"),
             "/usr/lib/systemd/system/home.mount": unit("/dev/sdb1", "/home"), f"{ETC}/home.mount": "",
             "/etc/fstab": "UUID=CD-34 /boot ext4 noauto 0 2\n", "/run/systemd/generator/boot.mount": unit("/dev/disk/by-uuid/CD-34", "/boot"),
             f"{ETC}/opt.mount": unit("nas:/opt", "/opt", "nfs"), f"{ETC}/root.mount": unit("/dev/disk/by-uuid/GONE", "/root")}
    h = computer(tmp_path, DISKS, [SYSTEM, SPARE], BARE, files=files)
    named(h, by_uuid={"CD-34": "sda1", "AB-12": "sdb1"})
    assert offered(h) == {"sdb"} and RT.find(h, "sdb").system == []
    (h.root / ETC[1:] / "home.mount").unlink()
    os.symlink("/dev/null", h.root / ETC[1:] / "home.mount")                        # masked, as systemctl does it
    assert offered(h) == {"sdb"}
    (h.root / ETC[1:] / "home.mount").unlink()
    assert offered(h) == set()


@skip_if_root
@pytest.mark.parametrize("shut", ["the unit", "what is added to it", "the folder of that", "the folder of units"])
def test_a_unit_that_cant_be_read_is_never_taken_for_none(tmp_path, shut):
    files = {f"{ETC}/home.mount": unit("/dev/sda1", "/home"), f"{ETC}/home.mount.d/a.conf": "[Mount]\nOptions=noatime\n"}
    h = computer(tmp_path, DISKS, [SYSTEM, SPARE], BARE, files=files)
    assert offered(h) == {"sdb"}
    path = h.root / ETC[1:] / {"the unit": "home.mount", "what is added to it": "home.mount.d/a.conf", "the folder of that": "home.mount.d"}.get(shut, "")
    mode = path.stat().st_mode & 0o777
    path.chmod(0)
    try:
        with pytest.raises(RT.Refused, match="/etc/systemd/system, which can name" if shut == "the folder of units" else
                           "/home, which systemd's home.mount names and isn't mounted now .sudo systemctl start home.mount"):
            RT.disks(h)
    finally:
        path.chmod(mode)


# ------------------------------------------------------------------ what is added to a unit

def test_the_folders_are_systemds_in_its_order():
    """systemd-analyze unit-paths (255), and /lib where /usr isn't merged."""
    assert [u for u in UNITS if u != "/lib/systemd/system"] == [
        "/etc/systemd/system.control", "/run/systemd/system.control", "/run/systemd/transient", "/run/systemd/generator.early", "/etc/systemd/system",
        "/etc/systemd/system.attached", "/run/systemd/system", "/run/systemd/system.attached", "/run/systemd/generator",
        "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/run/systemd/generator.late"]


OURS, OTHER = unit("/dev/sdb1", "/keys"), unit("/dev/sda2", "/keys")
SDB, SDA = "[Mount]\nWhat=/dev/sdb1\n", "[Mount]\nWhat=/dev/sda2\n"
KEYS_D = f"{ETC}/keys.mount.d"
ON_SDB = {
    "added to the unit": {f"{ETC}/keys.mount": OTHER, f"{KEYS_D}/local.conf": SDB},
    "added to fstab's line": {"/etc/fstab": "/dev/sda2 /keys ext4 noauto 0 0\n", f"{KEYS_D}/local.conf": SDB},
    "added to one of the distribution's": {"/usr/lib/systemd/system/keys.mount": OTHER, f"{KEYS_D}/local.conf": SDB},
    "for a time, by systemctl edit": {f"{ETC}/keys.mount": OTHER, "/run/systemd/system.control/keys.mount.d/50-x.conf": SDB},
    "the last by its name": {f"{ETC}/keys.mount": OTHER, f"{KEYS_D}/90-b.conf": SDB, "/run/systemd/system/keys.mount.d/10-a.conf": SDA},
    "of two of one name, the first folder's": {f"{ETC}/keys.mount": OTHER, f"{KEYS_D}/a.conf": SDB, "/usr/lib/systemd/system/keys.mount.d/a.conf": SDA},
    "its own before one of the same name for every mount": {f"{ETC}/keys.mount": OTHER, "/usr/lib/systemd/system/keys.mount.d/a.conf": SDB,
                                                            f"{ETC}/mount.d/a.conf": SDA},
    "a backslash at the very end": {f"{ETC}/keys.mount": OTHER, f"{KEYS_D}/a.conf": "[Mount]\nWhat=/dev/sdb1\\"},
    "and at the end of its last line": {f"{ETC}/keys.mount": OTHER, f"{KEYS_D}/a.conf": "[Mount]\nWhat=/dev/sdb1\\\n"},
    "for every mount": {f"{ETC}/keys.mount": OTHER, f"{ETC}/mount.d/x.conf": SDB},
    "for every mount, fstab's too": {"/etc/fstab": "/dev/sda2 /keys ext4 noauto 0 0\n", f"{ETC}/mount.d/x.conf": SDB},
    "set twice": {f"{ETC}/keys.mount": OTHER.replace("What=/dev/sda2", "What=/dev/sda2\nWhat=\nWhat = /dev/sdb1")},
    "over two lines": {f"{ETC}/keys.mount": OTHER.replace("What=/dev/sda2", "What=\\\n   /dev/sdb1")},
    "of another section": {f"{ETC}/keys.mount": OURS + "[X-Old]\nWhat=/dev/sda2\n"},
    "with no Where=": {f"{ETC}/keys.mount": "[Mount]\nWhat=/dev/sdb1\n"},
    "one that only adds": {f"{ETC}/keys.mount": OURS, f"{KEYS_D}/a.conf": "[Mount]\nOptions=ro\n", f"{KEYS_D}/b.conf": "[Unit]\nWhat=/dev/sda2\n",
                           f"{KEYS_D}/c.conf~": SDA}}
ELSEWHERE = {
    "moved off it": {f"{ETC}/keys.mount": OURS, f"{KEYS_D}/local.conf": SDA},
    "masked": {f"{ETC}/keys.mount": "", "/usr/lib/systemd/system/keys.mount": OURS, f"{KEYS_D}/local.conf": SDB},
    "of two of one name, the first folder's": {f"{ETC}/keys.mount": OTHER, f"{KEYS_D}/a.conf": SDA, "/usr/lib/systemd/system/keys.mount.d/a.conf": SDB},
    "its own before one of the same name for every mount": {f"{ETC}/keys.mount": OTHER, "/usr/lib/systemd/system/keys.mount.d/a.conf": SDA,
                                                            f"{ETC}/mount.d/a.conf": SDB},
    "for another place": {f"{ETC}/keys.mount": OTHER, f"{ETC}/keys-two.mount.d/a.conf": SDB, f"{ETC}/keys-.mount.d/a.conf": SDB}}


@pytest.mark.parametrize("files", ON_SDB.values(), ids=ON_SDB)
@pytest.mark.parametrize("table", [ROOT, AUTOMOUNT], ids=["not mounted", "mounted once it is opened"])
def test_the_only_header_on_a_drive_that_is_named_beside_the_unit(tmp_path, files, table):
    h = machine(tmp_path / "header", HEADER, files, table=table)
    with pytest.raises(RT.Refused, match="/keys, which isn't mounted now, (is|may be) on this drive"):
        steps(h)
    assert offered(h) == {"sdc"}
    assert "/keys, which isn't mounted now," in steps(machine(tmp_path / "key", KEY, files, table=table))[KEYS].text


@pytest.mark.parametrize("files", ELSEWHERE.values(), ids=ELSEWHERE)
def test_a_drive_the_unit_no_longer_names_has_its_commands(tmp_path, files):
    h = machine(tmp_path, HEADER, {**files, "/keys/file": "header"})
    assert offered(h) == {"sdb", "sdc"} and KEYS not in steps(h)


@pytest.mark.parametrize("files", [{f"{ETC}/keys.mount": unit("/dev/%i", "/keys")}, {f"{ETC}/keys.mount": OTHER, f"{KEYS_D}/a.conf": "[Mount]\nWhat=%h/x\n"}],
                         ids=["the unit's", "one added to it"])
def test_what_only_systemd_can_work_out_may_be_on_any(tmp_path, files):
    with pytest.raises(RT.Refused, match="/keys, which isn't mounted now, may be on this drive"):
        steps(machine(tmp_path, HEADER, files))


def test_a_place_with_a_dash_and_one_deeper(tmp_path):
    """srv-my\\x2dkeys.mount is /srv/my-keys; srv-.mount.d is for all that is in /srv."""
    header = HEADER.replace("/keys", "/srv/my-keys")
    for i, d in enumerate(("srv-my\\x2dkeys.mount.d", "srv-.mount.d")):
        h = machine(tmp_path / str(i), header, {f"{ETC}/srv-my\\x2dkeys.mount": unit("/dev/sda2", "/srv/my-keys"), f"{ETC}/{d}/a.conf": SDB})
        with pytest.raises(RT.Refused, match=r"/srv/my-keys, which isn't mounted now, is on this drive.*srv-my.x2dkeys.mount"):
            steps(h)


@skip_if_root
@pytest.mark.parametrize("shut", ["keys.mount", "keys.mount.d/a.conf", "keys.mount.d"])
def test_what_is_added_and_cant_be_read_may_name_any_drive(tmp_path, shut):
    files = {f"{ETC}/keys.mount": OTHER, f"{KEYS_D}/a.conf": "[Mount]\nOptions=ro\n"}
    for crypttab in (HEADER, KEY):
        h = machine(tmp_path / crypttab.split()[2].strip("/").replace("/", "-"), crypttab, files)
        path = h.root / ETC[1:] / shut
        path.chmod(0)
        try:
            if crypttab == KEY:
                assert "/keys, which isn't mounted now, may be on this drive" in steps(h)[KEYS].text
                continue
            with pytest.raises(RT.Refused, match="/keys, which isn't mounted now, may be on this drive"):
                steps(h)
        finally:
            path.chmod(0o755)


# ------------------------------------------------------------------ through a folder of root's

ROOTS = {"header": "vault /dev/sdc1 none luks,header=/root/header\n", "key": "vault /dev/sdc1 /root/header luks\n"}
FSTAB = {"/etc/fstab": "/dev/sdb1 /keys ext4 noauto 0 0\n"}


def private(tmp_path, what, to="../keys/file", table=ROOT, there=True):
    h = machine(tmp_path, ROOTS[what], FSTAB, table=table)
    (h.root / "root").mkdir()
    (h.root / "keys").mkdir()
    if table == MOUNTED and there:
        (h.root / "keys/file").write_text("header")
    if to:
        os.symlink(to, h.root / "root/header")
    else:
        (h.root / "root/header").write_text("header")
    return h


@pytest.fixture
def by_root(monkeypatch):
    """The helper on that computer: as root, it looks into every folder."""
    def running(h):
        monkeypatch.setattr(helper, "ROOT", str(h.root))

        class Root(FakePrivileged):
            def call(self, *a, **k):
                (h.root / "root").chmod(0o700)
                try:
                    return super().call(*a, **k)
                finally:
                    (h.root / "root").chmod(0)
        return Root()
    return running


@skip_if_root
@pytest.mark.parametrize("table", [ROOT, MOUNTED], ids=["not mounted", "mounted"])
def test_a_header_reached_through_a_folder_of_roots(tmp_path, table, by_root):
    """It was taken for a file on the system's own drive: the guide said to unmount /keys and to erase the drive."""
    h = private(tmp_path, "header", table=table)
    (h.root / "root").chmod(0)
    try:
        with pytest.raises(RT.Refused, match=r"are in /root/header .*only the administrator can tell where that is.*“Look where they are”"):
            steps(h)
        assert offered(h) == {"sdc"} and RT.find(h, "sdb").keys_shut == ["/root/header"]
        h.privileged = by_root(h)
        with pytest.raises(RT.Refused, match="holds the encryption keys of vault" if table == MOUNTED else "/keys, which isn't mounted now, is on this drive"):
            steps(h)
        assert offered(h) == {"sdc"}
    finally:
        (h.root / "root").chmod(0o755)
    h.privileged = None
    with pytest.raises(RT.Refused, match="keys of vault"):                 # and where the folder can be looked into, as before
        steps(h)


@skip_if_root
def test_a_header_that_is_in_the_folder_of_roots_itself_leaves_the_others_theirs(tmp_path, by_root):
    h = private(tmp_path, "header", to="")
    (h.root / "root").chmod(0)
    try:
        assert offered(h) == {"sdc"}
        h.privileged = by_root(h)
        assert offered(h) == {"sdb", "sdc"} and KEYS not in steps(h) and RT.find(h, "sdb").keys_shut == []
        h.privileged = type("Gone", (FakePrivileged,), {"call": lambda *a, **k: (_ for _ in ()).throw(helper_error())})()
        with pytest.raises(RT.Refused, match=r"where that is couldn't be told.*sudo realpath /root/header"):
            steps(h)
    finally:
        (h.root / "root").chmod(0o755)


def helper_error():
    from daprivacyscanner.privileged import HelperError
    return HelperError("it has exited")


@skip_if_root
def test_a_key_reached_through_a_folder_of_roots(tmp_path, by_root):
    h = private(tmp_path, "key")
    (h.root / "root").chmod(0)
    try:
        step = steps(h)[KEYS]
        assert "key in /root/header" in step.text and "only the administrator can tell where that is" in step.text
        assert step.commands == ['sudo findmnt -no SOURCE,TARGET -T "$(sudo realpath /root/header)"     # what /root/header is on']
        assert KEYS not in steps(h, "sdc")                                 # that drive's own volume goes with it
        h.privileged = by_root(h)
        assert "/keys, which isn't mounted now, is on this drive" in steps(h)[KEYS].text
    finally:
        (h.root / "root").chmod(0o755)


@skip_if_root
def test_the_page_looks_where_they_are(cat, tmp_path, by_root):
    h = private(tmp_path, "header", to="")
    (h.root / "root").chmod(0)
    try:
        priv = by_root(h)
        c = TestClient(create_app("t0ken", cat, make_host=lambda: h, start_helper=lambda: priv))
        d = c.get("/api/tools/retire", headers=H).json()
        assert [x["keys_shut"] for x in d["drives"] if x["name"] == "sdb"] == [["/root/header"]] and not d["admin_active"] and priv.calls == []
        d = c.post("/api/tools/retire/keys", headers=H).json()
        assert d["admin_active"] and not any(x["keys_shut"] for x in d["drives"]) and priv.calls == [("key_places", "{}")]
        assert not next(x["blocked"] for x in d["drives"] if x["name"] == "sdb")
        r = c.post("/api/tools/retire/guide", headers=H, json={"disk": "sdb", "typed": "sdb"})
        assert r.status_code == 200 and r.json()["guide"]["steps"]
    finally:
        (h.root / "root").chmod(0o755)


@skip_if_root
def test_a_loop_devices_file_is_where_the_kernel_says(tmp_path):
    """Its path has no links in it: a folder of root's on the way (a virtual machine's images) makes nothing of it unknown."""
    h = computer(tmp_path, DISKS, [SYSTEM, SPARE], ROOT + "90 22 7:0 / /opt rw - ext4 /dev/loop0 rw\n", loops={"loop0": "/root/opt.img"},
                 files={"/root/opt.img": "x"})
    (h.root / "root").chmod(0)
    try:
        assert Backing(h, []).path("/opt") == {"sda"} and offered(h) == {"sdb"}
    finally:
        (h.root / "root").chmod(0o755)


# ------------------------------------------------------------------ the helper's part

@pytest.fixture
def places(tmp_path, monkeypatch):
    def ask(crypttab, files=(), links=(), table=ROOT):
        for f in files:
            (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / f).write_text("x")
        for f, to in dict(links).items():
            (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
            os.symlink(to, tmp_path / f)
        for f, text in {"etc/crypttab": crypttab, "proc/self/mountinfo": table}.items():
            if text is not None:
                (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
                (tmp_path / f).write_text(text)
        monkeypatch.setattr(helper, "ROOT", str(tmp_path))
        return FakePrivileged().call("key_places", {"path": "/etc/shadow"})["places"]
    return ask


def test_the_helper_says_where_the_files_of_crypttab_are_and_no_others(places):
    crypttab = ("# a /dev/sdc1 /root/old luks\nvault /dev/sdc1 /root/key luks,header=/root/header\nb UUID=1 none luks\nc /dev/sdd1 /dev/urandom swap\n"
                "d /dev/sde1 /root/ring\ne /dev/sdf1 /root/gone/key\nf /dev/sdg1 /root/dangling header=/dev/sdb1\ng\n")
    assert places(crypttab, ["keys/file", "root/key"], {"root/header": "../keys/file", "root/ring": "ring", "root/dangling": "/keys/none"}) == {
        "/root/key": ["/root/key", True], "/root/header": ["/keys/file", True], "/root/ring": ["/root/ring", False],
        "/root/gone/key": ["/root/gone/key", False], "/root/dangling": ["/keys/none", False]}


@pytest.mark.parametrize("kind", ["nfs4", "autofs", "fuse.sshfs", "fuse.encfs", "fuse"])
def test_the_helper_never_looks_where_it_could_wait(tmp_path, places, kind):
    (tmp_path / "net").mkdir()
    table = ROOT + f"90 22 0:61 / /net rw - {kind} nas:/x rw\n"
    assert places("a /dev/sdc1 /net/key\nb /dev/sdc2 /root/key\nc /dev/sdc3 /root/own\n", ["root/own"], {"root/key": "/net/x/key"}, table) == {"/root/own": ["/root/own", True]}


def test_no_crypttab_names_nothing(places):
    assert places(None) == {}


def test_what_is_waited_for_is_what_the_unit_becomes(tmp_path):
    """/boot on an automount, its unit moved to another drive by a file beside it."""
    files = {"/run/systemd/generator/boot.mount": unit("/dev/sda1", "/boot"), f"{ETC}/boot.mount.d/x.conf": SDB}
    h = computer(tmp_path, DISKS, [SYSTEM, SPARE], IDLE, files=files)
    assert offered(h) == set() and RT.find(h, "sdb").system == ["/boot, not mounted now"]
