"""What the review of 7acb1d8 found in the two encryption checks: a pass that said every fixed, mounted data filesystem is
encrypted beside a plain device of one (an XFS's, an ext4's journal), a plain /home only one of the kernel's two mount
tables had, and one that couldn't be told under a root with encryption of its own."""

from __future__ import annotations

import os

import pytest

from daprivacyscanner.host import CommandResult
from daprivacyscanner.model import Status
from daprivacyscanner.tools import retire as RT
from test_review_b15_drives import both
from test_review_b15_layouts import computer, n, offered, steps

DISKS = {"sda": ["sda1"], "sdb": ["sdb1"]}
CR = [("dm-0", "cr", ["sda1"])]
PASS, FAIL, UNKNOWN = Status.PASS, Status.FAIL, Status.UNKNOWN


def drives(root_fs="ext4", second=None, root="/"):
    return [n("sda", "disk", ch=[n("sda1", fs="crypto_LUKS", ch=[n("cr", "crypt", root_fs, root)])]),
            second or n("sdb", "disk", ch=[n("sdb1", fs="xfs_external_log")])]


def said(cat, h):
    got = both(cat, h)
    return got["enc.fde_missing"].status, got["enc.partial_fde"].status


# ------------------------------------------------------------------ a filesystem with a further device

@pytest.mark.parametrize("option", ["rtdev", "logdev"])
@pytest.mark.parametrize("node", ["/dev/sdb1", "/dev/disk/by-id/ata-x-part1"])
def test_an_xfs_with_a_plain_device_beside_an_encrypted_one(cat, tmp_path, option, node):
    h = computer(tmp_path, DISKS, drives("xfs"), f"22 1 253:0 / / rw - xfs /dev/mapper/cr rw,attr2,{option}={node},noquota\n", dm=CR)
    (h.root / "dev/disk/by-id").mkdir(parents=True)
    os.symlink("../../sdb1", h.root / "dev/disk/by-id/ata-x-part1")
    assert said(cat, h) == (FAIL, FAIL) and offered(h) == set()
    assert "Only part of the root filesystem is encrypted" in both(cat, h)["enc.fde_missing"].summary


@pytest.mark.parametrize("under, status", [("crypto_LUKS", PASS), ("gone", UNKNOWN)])
def test_its_device_encrypted_too_or_not_to_be_found(cat, tmp_path, under, status):
    second = n("sdb", "disk", ch=[n("sdb1", fs="crypto_LUKS", ch=[n("log", "crypt", "xfs_external_log")])])
    h = computer(tmp_path, DISKS, drives("xfs", second), "22 1 253:0 / / rw - xfs /dev/mapper/cr rw,logdev=/dev/mapper/log\n",
                 dm=CR + ([("dm-1", "log", ["sdb1"])] if under != "gone" else []))
    assert said(cat, h) == (status, status)


def test_a_data_filesystem_with_one_leaves_the_root_encrypted(cat, tmp_path):
    tree = drives(second=n("sdb", "disk", ch=[n("sdb1", fs="crypto_LUKS", ch=[n("data", "crypt", "xfs", "/data")])]))
    tree.append(n("sdc", "disk", ch=[n("sdc1")]))
    h = computer(tmp_path, {**DISKS, "sdc": ["sdc1"]}, tree, "22 1 253:0 / / rw - ext4 /dev/mapper/cr rw\n"
                 "40 22 253:1 / /data rw - xfs /dev/mapper/data rw,rtdev=/dev/sdc1\n", dm=[*CR, ("dm-1", "data", ["sdb1"])])
    assert said(cat, h) == (PASS, FAIL)
    assert [e.value for e in both(cat, h)["enc.partial_fde"].evidence if e.label == "Not encrypted"] == ["/data"]


def journal(h, own, comm=None, listed=()):
    """What the kernel says of the ext4 on `own`: its journal's thread, and the journals in use."""
    if comm:
        (h.root / f"sys/fs/ext4/{own}").mkdir(parents=True)
        (h.root / f"sys/fs/ext4/{own}/journal_task").write_text("292\n")
        (h.root / "proc/292").mkdir()
        (h.root / "proc/292/comm").write_text(comm + "\n")
    for name in listed:
        (h.root / "proc/fs/jbd2" / name).mkdir(parents=True)


@pytest.mark.parametrize("comm, listed, status", [
    ("jbd2/dm-0-8", (), PASS), ("jbd2/sdb1", (), FAIL), ("jbd2/nvme0n1p12", (), UNKNOWN), (None, ("dm-0-8",), PASS), (None, ("sdb1",), UNKNOWN),
    ("jbd2/dm-0-8", ("sdb1",), PASS), (None, (), PASS), (None, ("dm-0-8", "sdb1"), PASS), (None, ("sda9-8",), PASS), (None, ("dm-7",), UNKNOWN),
    ("jbd2/dm-0-8", ("dm-0-8", "sdb1"), PASS), ("jbd2/nvme0n1p12", ("nvme0n1p12", "nvme0n1p123"), UNKNOWN)],
    ids=["within it", "on a plain partition", "its name cut short", "threads hidden, within it", "threads hidden, apart", "another's", "not said",
         "threads hidden, another's apart", "threads hidden, others' within", "threads hidden, one that isn't there", "both seen", "one of two"])
def test_an_ext4s_journal_on_another_device(cat, tmp_path, comm, listed, status):
    """What was written last to an encrypted filesystem, its files' names among it, on a plain one."""
    h = computer(tmp_path, DISKS, drives(second=n("sdb", "disk", ch=[n("sdb1", fs="jbd")])), "22 1 253:0 / / rw - ext4 /dev/mapper/cr rw\n", dm=CR)
    journal(h, "dm-0", comm, listed)
    assert said(cat, h) == (status, status)
    if status is FAIL:
        assert RT.find(h, "sdb").system == ["/"] and offered(h) == set()


@pytest.mark.parametrize("own, comm, apart", [("sda12", "jbd2/sda1", ["sda1"]), ("nvme0n1p2", "jbd2/nvme0n1p2-", []), ("nvme0n1p12", "jbd2/nvme0n1p12", []),
                                              ("nvme0n1p12", "jbd2/nvme1n1p12", [None]), ("sda1", "jbd2/sda1-8", [])])
def test_whose_journal_a_thread_is_for(tmp_path, own, comm, apart):
    from daprivacyscanner import blockdev
    h = computer(tmp_path, DISKS, drives(), "22 1 253:0 / / rw - ext4 /dev/mapper/cr rw\n", dm=CR)
    journal(h, own, comm)
    assert blockdev._journal_apart(h, own) == apart


@pytest.mark.parametrize("comm, apart", [("jbd2/dm-0-8", []), ("jbd2/sdb1", ["sdb1"]), ("jbd2/nvme0n1p12", [None]), (None, [None])])
def test_whose_journal_where_the_kernels_list_cant_be_read(tmp_path, monkeypatch, comm, apart):
    """The name of its thread says it alone, where that is whole."""
    from daprivacyscanner import blockdev
    h = computer(tmp_path, DISKS, drives(), "22 1 253:0 / / rw - ext4 /dev/mapper/cr rw\n", dm=CR)
    journal(h, "dm-0", comm)
    (h.root / "proc/fs").mkdir(parents=True, exist_ok=True)
    os.symlink("jbd2", h.root / "proc/fs/jbd2")                 # a folder that can't be listed, whoever asks
    assert blockdev._journal_apart(h, "dm-0") == apart


@pytest.mark.parametrize("line, on", [("/dev/sdb1 /opt ext4 noauto 0 0\n", ["/opt, not mounted now"]),
                                      ("/dev/sda2 /opt ext4 noauto,journal_path=/dev/sdb1 0 0\n", ["/opt, not mounted now"])])
def test_one_that_isnt_mounted_isnt_given_anothers_journal(tmp_path, line, on):
    """The journal of the one at /srv was taken for its own, or for one nobody can tell: no drive was offered any more."""
    tree = [n("sda", "disk", ch=[n("sda1", fs="ext4", mp="/"), n("sda2", fs="ext4")]), n("sdb", "disk", ch=[n("sdb1", fs="ext4")]),
            n("sdc", "disk", ch=[n("sdc1", fs="jbd")]), n("sdd", "disk", ch=[n("sdd1", fs="ext4", mp="/srv")])]
    h = computer(tmp_path, {"sda": ["sda1", "sda2"], "sdb": ["sdb1"], "sdc": ["sdc1"], "sdd": ["sdd1"]}, tree,
                 "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n23 22 8:49 / /srv rw - ext4 /dev/sdd1 rw\n", files={"/etc/fstab": line})
    journal(h, "sdd1", "jbd2/sdc1", ["sdc1", "sda1-8"])
    assert RT.find(h, "sdb").system == on and "See whose journal it holds" in steps(h, "sdc")


# ------------------------------------------------------------------ the kernel's two tables

@pytest.mark.parametrize("table", ["both", "/proc/mounts alone", "mountinfo without it"])
@pytest.mark.parametrize("node", ["/dev/sdb1", "/dev/disk/by-uuid/5b1e"])
def test_a_plain_home_one_of_the_tables_has(cat, tmp_path, table, node):
    """lsblk listed its partition and not where it is mounted; found by its name, it was left out."""
    root, home = "22 1 253:0 / / rw - ext4 /dev/mapper/cr rw\n", f"40 22 8:17 / /home rw - ext4 {node} rw\n"
    h = computer(tmp_path, DISKS, drives(second=n("sdb", "disk", ch=[n("sdb1", fs="ext4")])), root + home, dm=CR)
    (h.root / "dev/disk/by-uuid").mkdir(parents=True)
    os.symlink("../../sdb1", h.root / "dev/disk/by-uuid/5b1e")
    info = h.root / "proc/self/mountinfo"
    if table == "/proc/mounts alone":
        info.unlink()
    elif table != "both":
        info.write_text(root)
    assert said(cat, h) == (PASS, FAIL)
    assert "/home" in [e.value for e in both(cat, h)["enc.partial_fde"].evidence]


def test_one_mounted_where_nothing_shows_its_device(cat, tmp_path):
    h = computer(tmp_path, DISKS, drives(second=n("sdb", "disk")), "22 1 253:0 / / rw - ext4 /dev/mapper/cr rw\n"
                 "40 22 8:33 / /home rw - ext4 /dev/sdq1 rw\n", dm=CR)
    assert said(cat, h) == (UNKNOWN, UNKNOWN)


def test_a_mounted_partition_isnt_one_nothing_uses(cat, tmp_path):
    from daprivacyscanner import blockdev
    tree = [n("sda", "disk", ch=[n("sda1", fs="ext4")]), n("sdb", "disk", ch=[n("sdb1", fs="ext4")])]
    h = computer(tmp_path, DISKS, tree, "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
    key = ("lsblk", "-J", "-b", "-o", blockdev.COLUMNS_PARTITIONS)
    h.runner.outputs[key] = CommandResult(key, 0, h.runner.outputs[("lsblk", "-J", "-o", blockdev.COLUMNS)].stdout)
    assert {d.name: d.mountpoints for d in blockdev.read_partitions(h) if d.type == "part"} == {"sda1": ["/"], "sdb1": []}


# ------------------------------------------------------------------ a root with encryption of its own

HOME = "40 22 0:41 / /home rw - btrfs /dev/mapper/hm rw\n"


def native(tmp_path, answer, members, second_plain=True, extra=""):
    """/ on ZFS, /home on a btrfs with one encrypted device and one that isn't, which the kernel may not say."""
    tree = [n("sda", "disk", ch=[n("sda1", fs="zfs_member")]),
            n("sdb", "disk", ch=[n("sdb1", fs="crypto_LUKS", ch=[n("hm", "crypt", "btrfs", "/home")])]), n("sdc", "disk", ch=[n("sdc1", fs="btrfs")])]
    h = computer(tmp_path, {**DISKS, "sdc": ["sdc1"]}, tree, "22 1 0:30 / / rw - zfs rpool/ROOT rw\n" + HOME + extra, dm=[("dm-0", "hm", ["sdb1"])])
    for pool, said_ in ({"rpool/ROOT": answer} | ({"tank/data": "off"} if extra else {})).items():
        key = ("zfs", "get", "-H", "-o", "value", "encryption", pool)
        h.runner.outputs[key] = CommandResult(key, 0, said_ + "\n")
    h.runner.installed.add("zfs")
    if members:
        folder = h.root / "sys/fs/btrfs/aaaa/devices"
        folder.mkdir(parents=True)
        for k in members:
            os.symlink(h.root / "sys/class/block" / k, folder / k)
    return h


@pytest.mark.parametrize("answer, members, status", [
    ("aes-256-gcm", ("dm-0", "sdc1"), (PASS, FAIL)), ("aes-256-gcm", (), (UNKNOWN, UNKNOWN)), ("aes-256-gcm", ("dm-0",), (PASS, PASS)),
    ("off", (), (FAIL, Status.NOT_APPLICABLE)), ("-", (), (UNKNOWN, UNKNOWN))],
    ids=["one is plain", "which there are isn't said", "all of it is encrypted", "the root isn't", "the root's isn't said"])
def test_what_couldnt_be_told_beside_an_encrypted_zfs_root(cat, tmp_path, answer, members, status):
    h = native(tmp_path, answer, members)
    assert said(cat, h) == status
    if status == (UNKNOWN, UNKNOWN) and answer != "-":
        assert "/home" in both(cat, h)["enc.partial_fde"].summary


@pytest.mark.parametrize("root", ["zfs", "luks"])
def test_a_plain_one_is_said_whatever_else_couldnt_be_told(cat, tmp_path, root):
    """A ZFS dataset that isn't encrypted, beside a btrfs nobody could tell of: that one is known."""
    extra = "41 22 0:50 / /data rw - zfs tank/data rw\n"
    h = native(tmp_path, "aes-256-gcm", (), extra=extra)
    if root == "luks":
        tree = drives(second=n("sdb", "disk", ch=[n("sdb1", fs="crypto_LUKS", ch=[n("hm", "crypt", "btrfs", "/home")])]))
        h2 = computer(tmp_path / "luks", DISKS, tree, "22 1 253:0 / / rw - ext4 /dev/mapper/cr rw\n" + HOME + extra, dm=[*CR, ("dm-1", "hm", ["sdb1"])])
        h2.runner.outputs.update({k: v for k, v in h.runner.outputs.items() if k[0] == "zfs"})
        h = h2
    assert said(cat, h) == (PASS, FAIL)
    assert [e.value for e in both(cat, h)["enc.partial_fde"].evidence if e.label == "Not encrypted"] == ["/data"]


def lvm():
    return drives(second=n("sdb", "disk", ch=[n("sdb1", fs="LVM2_member", ch=[n("vg-j", "lvm", "jbd")])]))


@pytest.mark.parametrize("task, comm, used, status", [
    ("292", None, ("dm-1",), FAIL), ("", None, ("dm-1",), UNKNOWN), ("292", "jbd2/dm-1", ("dm-1",), FAIL), ("292", None, ("dm-1", "dm-1-8"), FAIL),
    ("292", None, ("dm-0-8", "dm-1"), PASS), ("<none>", None, ("dm-1",), PASS), ("292", None, ("dm-1", "sdb1"), UNKNOWN)],
    ids=["hidden", "nothing said", "seen", "hidden, and others within", "within it", "it has none", "one of two"])
def test_a_journal_on_a_volume_whose_name_ends_in_a_number(cat, tmp_path, task, comm, used, status):
    """dm-1 was taken for a journal within a filesystem on "dm" where others' processes are hidden, and an ext4 without a
    journal for one that can't be told (Fedora, 2026-12-28)."""
    h = computer(tmp_path, DISKS, lvm(), "22 1 253:0 / / rw - ext4 /dev/mapper/cr rw\n", dm=[*CR, ("dm-1", "vg-j", ["sdb1"])])
    journal(h, "dm-0", comm, used)
    (h.root / "sys/fs/ext4/dm-0").mkdir(parents=True, exist_ok=True)
    (h.root / "sys/fs/ext4/dm-0/journal_task").write_text(task + "\n")
    assert said(cat, h) == (status, status)


@pytest.mark.parametrize("mounts", [True, False])
@pytest.mark.parametrize("task, comm, used, status", [
    ("292", None, None, UNKNOWN), ("292", None, (), UNKNOWN), ("292", None, ("sda9-8",), UNKNOWN), ("292", "kworker/0:1", None, UNKNOWN),
    ("292", "", ("sda9-8",), UNKNOWN), (None, None, None, UNKNOWN), (None, None, ("sda9-8",), UNKNOWN), (None, None, ("dm-0-8",), PASS),
    ("<none>", None, None, PASS), ("<none>", None, ("sda9-8",), PASS), ("292", "jbd2/dm-0-8", None, PASS), ("292", None, ("dm-0-8",), PASS),
    ("292", "jbd2/sdb1", None, FAIL), ("292", None, ("sdb1", "sda9-8"), FAIL)])
def test_a_journal_that_is_somewhere_isnt_taken_for_none(cat, tmp_path, task, comm, used, status, mounts):
    """Where /proc shows neither the name of its thread nor the list of journals (hidepid, subset=pid), or a list it isn't in,
    both checks passed with it on a plain partition (the review of d98ddb0)."""
    h = computer(tmp_path, DISKS, drives(second=n("sdb", "disk", ch=[n("sdb1", fs="jbd")])), "22 1 253:0 / / rw - ext4 /dev/mapper/cr rw\n",
                 dm=CR)
    if not mounts:
        for f in ("proc/mounts", "proc/self/mountinfo", "proc/self/mounts"):
            (h.root / f).unlink(missing_ok=True)
    (h.root / "sys/fs/ext4/dm-0").mkdir(parents=True)
    if task is not None:
        (h.root / "sys/fs/ext4/dm-0/journal_task").write_text(task + "\n")
    if comm is not None:
        (h.root / "proc/292").mkdir()
        (h.root / "proc/292/comm").write_text(comm + "\n")
    if used is not None:
        (h.root / "proc/fs/jbd2").mkdir(parents=True)
    for name in used or ():
        (h.root / "proc/fs/jbd2" / name).mkdir()
    assert said(cat, h) == (status, status)


@pytest.mark.parametrize("comm, used", [("jbd2/nvme0n1p12", ("nvme0n1p12", "sda1-8")), ("jbd2/nvme0n1p12", ("nvme0n1p12",)), ("jbd2/nvme0n1p12-longer", ())])
def test_a_long_name_is_made_out(tmp_path, comm, used):
    disks = {**DISKS, "nvme0n1": ["nvme0n1p12", "nvme0n1p12-longer"]}
    h = computer(tmp_path, disks, [], "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
    journal(h, "sda1", comm, [u for u in used if u != "sda1-8"])
    from daprivacyscanner import blockdev
    assert [k for k, _ in blockdev.further_devices(h, blockdev.all_mounts(h)["/"])] == [comm[5:]]


@pytest.mark.parametrize("kind, options, comm", [("xfs", "rw,logdev=/dev/sdb1", None), ("ext4", "rw", "jbd2/sdb1")])
def test_a_plain_root_with_a_further_device_isnt_partly_encrypted(cat, tmp_path, kind, options, comm):
    """Nothing of it is: "Only part of the root filesystem is encrypted" was said of a computer without encryption."""
    tree = [n("sda", "disk", ch=[n("sda1", fs=kind, mp="/")]), n("sdb", "disk", ch=[n("sdb1", fs="jbd")])]
    h = computer(tmp_path, DISKS, tree, f"22 1 8:1 / / rw - {kind} /dev/sda1 {options}\n")
    if comm:
        journal(h, "sda1", comm)
    got = both(cat, h)
    assert got["enc.fde_missing"].status is FAIL and "The root filesystem is not encrypted" in got["enc.fde_missing"].summary
    assert got["enc.partial_fde"].status is Status.NOT_APPLICABLE
