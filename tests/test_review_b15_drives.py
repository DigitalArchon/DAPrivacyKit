"""What the review of 777a024 found about the drives the running system is on: a drive lsblk left out, or a member of
its filesystem that couldn't be read or named, taken for one with nothing of the system on it, or for an encrypted one."""

from __future__ import annotations

import json

import pytest

from conftest import ev, make_host, skip_if_root
from daprivacyscanner import blockdev
from daprivacyscanner.checks import load_all
from daprivacyscanner.checks.guides import advice
from daprivacyscanner.host import CommandResult
from daprivacyscanner.model import Status
from daprivacyscanner.runner import Runner
from daprivacyscanner.tools import retire as RT
from test_retire import LSBLK, TREE
from test_retire import host as drives  # noqa: F401 - the fixture
from test_review_b14_system import part, two_drives

FDE = ("lsblk", "-J", "-o", blockdev.COLUMNS)
MOUNTINFO = ("22 1 8:2 / / rw,relatime shared:1 - ext4 {root} rw\n23 22 259:1 / /boot/efi rw - vfat /dev/nvme0n1p1 rw\n"
             "24 22 0:5 / /proc rw - proc proc rw\n")


def lsblk(host, answer, code=0):
    text = answer if isinstance(answer, str) else json.dumps(answer)
    for key in (LSBLK, FDE):
        host.runner.outputs[key] = CommandResult(key, code, text)
    host.runner.installed.add("lsblk")



# ------------------------------------------------------------------ Retire a drive

@pytest.mark.parametrize("answer", [
    {"blockdevices": [d for d in TREE["blockdevices"] if d["name"] != "nvme0n1"]}, {"blockdevices": []}, {}, "[]"],
    ids=["the system's drive left out", "no drives", "an empty object", "a list"])
def test_a_drive_lsblk_left_out_is_never_offered(drives, answer):  # noqa: F811
    """lsblk succeeded and said nothing of the drive this system runs from: it was offered as one with nothing on it,
    and typing its name gave the commands that erase it."""
    known = RT.identity(RT.find(drives, "nvme0n1"))
    lsblk(drives, answer)
    with pytest.raises(RT.Refused, match="couldn't be told|gave no answer"):
        RT.guide(drives, "nvme0n1", "nvme0n1", known)
    with pytest.raises(RT.Refused):
        RT.guide(drives, "sda", "sda")                       # no other either: it may be the one


def test_another_drive_lsblk_left_out_has_no_commands(drives):  # noqa: F811
    """Where the system is found, a drive lsblk didn't list is still one the app knows nothing of."""
    lsblk(drives, {"blockdevices": [d for d in TREE["blockdevices"] if d["name"] != "sda"]})
    d = {x.name: x for x in RT.disks(drives)}
    assert "didn't list it" in RT.blocked(d["sda"]) and not RT.blocked(d["sdb"])
    with pytest.raises(RT.Refused, match="lsblk didn't list it"):
        RT.guide(drives, "sda", "sda")


def sysfs(host, *parts, dm=()):
    """The partitions of the drives in /sys/block (as the kernel shows them), and what is open on them."""
    for name in parts:
        disk = name.rstrip("0123456789").rstrip("p") if name.startswith("nvme") else name.rstrip("0123456789")
        real = (host.root / "sys/block" / disk).resolve() / name
        real.mkdir()
        (real / "partition").write_text("1\n")
        (real / "holders").mkdir()
        base = host.root / "sys/class/block"
        base.mkdir(parents=True, exist_ok=True)
        (base / name).symlink_to(real)
    for kernel, name, under in dm:
        real = host.root / "sys/devices/virtual/block" / kernel
        (real / "slaves").mkdir(parents=True)
        (real / "dm").mkdir()
        (real / "dm/name").write_text(name + "\n")
        (host.root / "sys/block" / kernel).symlink_to(real)
        (host.root / "sys/class/block" / kernel).symlink_to(real)
        for u in under:
            (real / "slaves" / u).symlink_to(host.root / "sys/class/block" / u)
            (host.root / "sys/class/block" / u / "holders" / kernel).symlink_to(real)


@pytest.mark.parametrize("gone, says", [("sda1", "sda1, which is on it"), ("backup", "backup, which is on it")])
def test_a_partition_or_a_volume_lsblk_left_out_has_no_commands(drives, gone, says):  # noqa: F811
    sysfs(drives, "sda1", "sdb1", "sdb2", dm=[("dm-1", "backup", ["sdb1"])])
    assert not any(d.unread for d in RT.disks(drives))
    tree = json.loads(json.dumps(TREE))
    for d in tree["blockdevices"]:
        d["children"] = [c for c in d["children"] if c["name"] != gone]
        for c in d["children"]:
            c["children"] = [x for x in c["children"] if x["name"] != gone]
    lsblk(drives, tree)
    d = {x.name: x for x in RT.disks(drives)}
    on = "sda" if gone == "sda1" else "sdb"
    assert says in RT.blocked(d[on]) and [n for n, x in d.items() if x.unread] == [on]


def test_the_kernels_own_mount_table_says_where_the_system_is(drives):  # noqa: F811
    """/proc/self/mountinfo and /sys name the drive under / whatever lsblk says is mounted on it: LUKS on a partition
    here, whose mount lsblk doesn't show (mount points of null, as where udev had no answer)."""
    sysfs(drives, "nvme0n1p1", "nvme0n1p2", "nvme1n1p1", "sde1", dm=[("dm-0", "luks-root", ["nvme0n1p2"])])
    drives.sys_path("/proc/self").mkdir(parents=True, exist_ok=True)
    drives.sys_path("/proc/self/mountinfo").write_text(MOUNTINFO.format(root="/dev/mapper/luks-root"))
    tree = json.loads(json.dumps(TREE))
    tree["blockdevices"][0]["children"][1]["children"][0]["mountpoints"] = [None]
    lsblk(drives, tree)
    d = {x.name: x for x in RT.disks(drives)}
    assert d["nvme0n1"].system == ["/", "/boot/efi"] and "running system" in RT.blocked(d["nvme0n1"])
    assert [n for n, x in d.items() if x.system] == ["nvme0n1", "sde"]
    # the device under / isn't one /sys can name: no drive has commands
    drives.sys_path("/proc/self/mountinfo").write_text(MOUNTINFO.format(root="/dev/mapper/other"))
    with pytest.raises(RT.Refused, match="what is under / couldn't be read"):
        RT.disks(drives)


@pytest.fixture
def spread(tmp_path):
    """/ on an encrypted partition of one hard disk and a plain one of another: test_review_b14_system.two_drives."""
    host = two_drives(tmp_path)
    tree = json.loads(host.runner.outputs[FDE].stdout)
    for name in ("nvme0n1", "sda"):
        (host.sys_path("/sys/block") / name / "queue").mkdir(parents=True)
        (host.sys_path("/sys/block") / name / "queue/rotational").write_text("1\n")
        (host.sys_path("/sys/block") / name / "size").write_text("7814037168\n")
    lsblk(host, tree)
    host.tree = tree
    host.members = host.sys_path("/sys/fs/btrfs/aaaa-bbbb/devices")
    return host


def test_a_member_of_the_systems_filesystem_is_one_whatever_type_lsblk_gives_it(spread):
    assert all("running system" in RT.blocked(d) for d in RT.disks(spread))
    spread.tree["blockdevices"][1]["children"][0]["fstype"] = None              # udev had no answer yet
    lsblk(spread, spread.tree)
    assert all("running system" in RT.blocked(d) for d in RT.disks(spread))
    with pytest.raises(RT.Refused, match="running system"):
        RT.guide(spread, "sda", "sda")


@skip_if_root
def test_members_that_cant_be_read_leave_no_commands(spread):
    spread.members.chmod(0)
    try:
        with pytest.raises(RT.Refused, match="couldn't all be read"):
            RT.guide(spread, "sda", "sda")
    finally:
        spread.members.chmod(0o755)
    name = spread.sys_path("/sys/block/dm-0/dm/name")
    name.chmod(0)
    try:
        with pytest.raises(RT.Refused, match="couldn't all be read"):
            RT.guide(spread, "sda", "sda")
    finally:
        name.chmod(0o644)
    assert RT.disks(spread)


def test_a_member_lsblk_didnt_list_leaves_no_commands(spread):
    spread.tree["blockdevices"][1]["children"] = []
    lsblk(spread, spread.tree)
    with pytest.raises(RT.Refused, match="didn't list sda1"):
        RT.guide(spread, "sda", "sda")


# ------------------------------------------------------------------ is the root encrypted?

def both(cat, host):
    """The two public results, as a scan gives them."""
    return Runner(cat, host).scan(only=["enc.fde_missing", "enc.partial_fde"]).results


def test_a_partly_encrypted_root_isnt_an_encrypted_one(cat, tmp_path):
    """enc.fde_missing passed ("The root filesystem is encrypted.") with / among what its own evidence lists as not."""
    got = both(cat, two_drives(tmp_path))
    missing, partial = got["enc.fde_missing"], got["enc.partial_fde"]
    assert missing.status is Status.FAIL and "Only part of the root filesystem is encrypted" in missing.summary
    assert partial.status is Status.FAIL
    for r in (missing, partial):
        assert [e.value for e in r.evidence if e.label == "Not encrypted"] == ["/", "/home"], r.id


@skip_if_root
@pytest.mark.parametrize("what", ["the members' folder", "a member's name", "a member left out"])
def test_a_member_that_couldnt_be_read_isnt_an_encrypted_one(cat, tmp_path, what):
    host = two_drives(tmp_path)
    shut = {"the members' folder": "/sys/fs/btrfs/aaaa-bbbb/devices", "a member's name": "/sys/block/dm-0/dm/name"}.get(what)
    if shut is None:
        tree = json.loads(host.runner.outputs[FDE].stdout)
        tree["blockdevices"][1]["children"] = []
        lsblk(host, tree)
    else:
        host.sys_path(shut).chmod(0)
    try:
        got = both(cat, host)
    finally:
        if shut:
            host.sys_path(shut).chmod(0o755)
    assert {i: r.status for i, r in got.items()} == {"enc.fde_missing": Status.UNKNOWN, "enc.partial_fde": Status.UNKNOWN}


def test_two_encrypted_members_are_an_encrypted_root(cat, tmp_path):
    got = both(cat, two_drives(tmp_path, second="luks"))
    assert {r.status for r in got.values()} == {Status.PASS}


def test_a_plain_data_drive_beside_an_encrypted_root_is_the_other_checks_alone(cat, tmp_path):
    """What the two tell apart: / whole on an encrypted drive, /data on one that isn't."""
    host = make_host(tmp_path)
    lsblk(host, {"blockdevices": [
        part("sda", None, type="disk", children=[part("sda2", "crypto_LUKS", children=[part("cr", "ext4", ["/"], type="crypt")])]),
        part("sdb", None, type="disk", children=[part("sdb1", "ext4", ["/data"])])]})
    got = both(cat, host)
    assert (got["enc.fde_missing"].status, got["enc.partial_fde"].status) == (Status.PASS, Status.FAIL)


@pytest.mark.parametrize("plain, status", [(True, Status.FAIL), (False, Status.PASS)])
def test_a_volume_over_an_encrypted_and_a_plain_drive(cat, tmp_path, plain, status):
    """LVM (or RAID) lists the volume once under each device it is on: the encrypted one's answer was taken for both."""
    root = part("vg-root", "ext4", ["/"], type="lvm")
    other = part("sdb1", "LVM2_member", children=[root]) if plain else \
        part("sdb1", "crypto_LUKS", children=[part("cr2", "LVM2_member", type="crypt", children=[root])])
    host = make_host(tmp_path)
    lsblk(host, {"blockdevices": [
        part("sda", None, type="disk", children=[
            part("sda2", "crypto_LUKS", children=[part("cr", "LVM2_member", type="crypt", children=[root])])]),
        part("sdb", None, type="disk", children=[other])]})
    assert both(cat, host)["enc.fde_missing"].status is status


def test_a_mounted_drive_lsblk_left_out_is_said_not_to_be_known(cat, tmp_path):
    host = make_host(tmp_path, files={"/proc/mounts": "/dev/mapper/cr / ext4 rw 0 0\n/dev/sdb1 /data ext4 rw 0 0\n"})
    lsblk(host, {"blockdevices": [part("sda", None, type="disk", children=[
        part("sda2", "crypto_LUKS", children=[part("cr", "ext4", ["/"], type="crypt")])])]})
    got = both(cat, host)
    assert {r.status for r in got.values()} == {Status.UNKNOWN}
    assert ev(got["enc.partial_fde"])["Its encryption couldn't be read"] == "/data (/dev/sdb1)"


def test_what_to_do_about_a_partly_encrypted_root_names_the_plain_device(cat, tmp_path):
    run = Runner(cat, two_drives(tmp_path))
    scan = run._scan(run._context())
    check = load_all()["enc.fde_missing"](cat["enc.fde_missing"])
    commands = [c for s in advice.fde_missing(check, scan, check.detect(scan)).steps for c in s.commands]
    assert "sudo btrfs device remove /dev/sda1 /" in commands
