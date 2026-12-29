"""What the second look at the fixes of d98ddb0's review found around drives: keys named where nothing looked (a stick with no
filesystem, the kernel's command line), folders of the system that are links to another drive, and layers whose drives weren't
found or were taken for missing ones."""

from __future__ import annotations

import os
import shutil

import pytest

from conftest import skip_if_root
from daprivacyscanner.backing import Backing
from daprivacyscanner.blockdev import read_devices
from daprivacyscanner.host import CommandResult
from daprivacyscanner.model import Status
from daprivacyscanner.tools import retire as RT
from test_review_b15_drives import both
from test_review_b15_keys import KEYS, STICK, VAULT, named
from test_review_b15_layouts import DATA, DISKS, ON_DATA, ROOT, SPARE, SYSTEM, computer, n, offered, steps
from test_review_b15_unmounted import CLOSED

THREE = {**DISKS, "sdc": ["sdc1"]}
BARE = n("sdb", "disk", tran="usb", rm=True)
R = "0c5e1a2b-0000-4000-8000-0000000000aa"
ENCRYPTED = n("sda", "disk", ch=[n("sda1", fs="vfat", mp="/boot/efi"), n("sda2", fs="crypto_LUKS", ch=[n("cr", "crypt", "ext4", "/")])])
ON_CR = "22 1 253:0 / / rw - ext4 /dev/mapper/cr rw\n23 22 8:1 / /boot/efi rw - vfat /dev/sda1 rw\n"
OTHER = n("sdc", "disk", ch=[n("sdc1", fs="ext4")])


def keys(h, drive="sdb") -> str:
    """What the step about keys says of a drive; "" without one."""
    return next((s.text for s in RT.guide(h, drive, drive, kind="hdd").steps if s.title == KEYS), "")


# ------------------------------------------------------------------ a key where nothing looked

@pytest.mark.parametrize("tab, needs", [("vault /dev/sdc1 /dev/sdb luks,keyfile-size=4096\n", True),
                                        ("vault /dev/sdc1 /dev/disk/by-id/usb-X luks,keyfile-offset=512\n", True),
                                        ("vault /dev/sdc1 /root/key luks\n", False), ("vault /dev/sdc1 /gone/key luks\n", False),
                                        ("vault /dev/sdc1 none luks\n", False), ("vault /dev/sdb /dev/sdb luks\n", False)])
def test_a_stick_with_no_filesystem_can_be_a_key_itself(tmp_path, tab, needs):
    """"Nothing on it" was said of the key of another drive, and the commands to erase it given with no word."""
    h = computer(tmp_path, {**THREE, "sdb": []}, [SYSTEM, BARE, VAULT], ROOT, files={"/etc/crypttab": tab, "/root/key": "k"}, usb=("sdb",))
    (h.root / "dev/disk/by-id").mkdir(parents=True)
    os.symlink("../../sdb", h.root / "dev/disk/by-id/usb-X")
    assert ("is opened with a key on this drive (/etc/crypttab names it: " in keys(h)) is needs and bool(keys(h)) is needs


@skip_if_root
def test_a_crypttab_only_root_can_read_may_name_a_stick_with_no_filesystem(tmp_path):
    h = computer(tmp_path, {**THREE, "sdb": []}, [SYSTEM, BARE, VAULT], ROOT, files={"/etc/crypttab": "vault /dev/sdc1 /dev/sdb luks\n"}, usb=("sdb",))
    (h.root / "etc/crypttab").chmod(0)
    step = next(s for s in RT.guide(h, "sdb", "sdb").steps if s.title == KEYS)
    assert "read only by the administrator" in step.text and step.commands[0] == "sudo cat /etc/crypttab"
    (h.root / "etc/crypttab.initramfs").write_text("cr UUID=R /key:UUID=AB-12 luks\n")
    (h.root / "etc/crypttab.initramfs").chmod(0)
    step = next(s for s in RT.guide(h, "sdb", "sdb").steps if s.title == KEYS)
    assert step.commands[0] == "sudo cat /etc/crypttab /etc/crypttab.initramfs"


LINE = "the kernel's command line"


def started(tmp_path, cmdline="", image="", tab=None, bare=False):
    """A computer that starts from sda's encrypted volume, with a stick (sdb) and another drive."""
    files = {"/proc/cmdline": f"BOOT_IMAGE=/vmlinuz root=/dev/mapper/cr rw {cmdline} quiet\n", "/etc/fstab": "/dev/mapper/cr / ext4 defaults 0 1\n",
             **({"/etc/crypttab.initramfs": image} if image else {}), **({"/etc/crypttab": tab} if tab else {})}
    h = computer(tmp_path, {**THREE, **({"sdb": []} if bare else {})}, [ENCRYPTED, BARE if bare else STICK, OTHER], ON_CR, dm=[("dm-0", "cr", ["sda2"])],
                 usb=("sdb",), files=files)
    named(h, by_uuid={R: "sda2", "0c5e1a2b-0000-4000-8000-0000000000bb": "sdc1", **({} if bare else {"AB-12": "sdb1"})}, by_label={} if bare else {"KEYS": "sdb1"})
    return h


@pytest.mark.parametrize("cmdline, whose", [
    (f"cryptdevice=UUID={R}:cr cryptkey=UUID=AB-12:vfat:/key", "cr, an encrypted volume on sda"),
    (f"cryptdevice=UUID={R}:cr:allow-discards cryptkey=/dev/sdb1:vfat:key", "cr, an encrypted volume on sda"),
    (f"cryptdevice=UUID={R}:cr cryptkey=/dev/disk/by-label/KEYS:512:4096", "cr, an encrypted volume on sda"),
    ("cryptkey=LABEL=KEYS:ext4:/key", "what this computer starts from, an encrypted volume on another drive"),
    (f"rd.luks.name={R}=cr rd.luks.key={R}=/key:UUID=AB-12", "cr, an encrypted volume on sda"),
    (f"rd.luks.uuid={R} luks.key={R}=/dev/sdb1", f"luks-{R}, an encrypted volume on sda"),
    (f"rd.luks.uuid=luks-{R} rd.luks.key=/key:LABEL=KEYS", "what this computer starts from, an encrypted volume on sda"),
    (f'rd.luks.key="/a key:/dev/sdb1" rd.luks.name={R}=cr', "what this computer starts from, an encrypted volume on sda"),
    (f"rd.luks.key=/key:UUID=AB-12:UUID={R}", "what this computer starts from, an encrypted volume on sda"),
    (f"cryptopts=target=cr,source=UUID={R},key=/dev/disk/by-label/KEYS:/key,keyscript=/lib/cryptsetup/scripts/passdev", "cr, an encrypted volume on sda"),
])
def test_the_key_of_the_system_is_named_on_the_kernels_command_line(tmp_path, cmdline, whose):
    """/etc/crypttab says nothing of it: with the stick erased, the computer didn't start any more."""
    h = started(tmp_path, cmdline)
    assert f"{whose}, is opened with a key on this drive ({LINE} names it: " in keys(h) and not keys(h, "sdc")


@pytest.mark.parametrize("cmdline", [
    f"cryptdevice=UUID={R}:cr cryptkey=rootfs:/key", f"rd.luks.key={R}=/etc/key", "rd.luks.key=/key", "cryptkey=", "cryptkey=x:y", "rd.luks.key",
    f"rd.luks.options={R}=discard,tpm2-device=auto", f"cryptdevice=UUID={R}:cr", "cryptopts=", "cryptopts=target=cr", "note=rd.luks.key=/key:UUID=AB-12"])
def test_a_command_line_that_names_no_key_on_a_drive(tmp_path, cmdline):
    h = started(tmp_path, cmdline)
    assert offered(h) == {"sdb", "sdc"} and not keys(h) and not keys(h, "sdc")


def test_a_key_named_twice_is_told_once(tmp_path):
    line = f"cr UUID={R} /key:UUID=AB-12 luks\n"
    h = started(tmp_path, f"rd.luks.name={R}=cr rd.luks.key={R}=/key:UUID=AB-12", image=line, tab=line)
    assert keys(h).count("is opened with a key on this drive") == 1 and "(/etc/crypttab names it" in keys(h)
    h = started(tmp_path / "2", image=line + f"home UUID={R} /etc/key luks,header=/hdr\n")
    assert "(/etc/crypttab.initramfs names it: /key:UUID=AB-12)" in keys(h) and "home" not in keys(h)
    h = started(tmp_path / "3", f"cryptdevice=UUID={R}:cr cryptkey=/dev/sdb:0:4096", bare=True)
    assert f"key on this drive ({LINE} names it: /dev/sdb)" in keys(h)


@pytest.mark.parametrize("cmdline", [f"rd.luks.options={R}=header=/hdr:UUID=AB-12", f"rd.luks.options={R}=discard,header=/dev/sdb1",
                                     f"rd.luks.data={R}=/dev/sda2 rd.luks.options={R}=header=/hdr:LABEL=KEYS", f"cryptopts=target=cr,source=UUID={R},header=/dev/sdb1"])
def test_a_header_named_on_the_kernels_command_line_keeps_its_drive(tmp_path, cmdline):
    h = started(tmp_path, cmdline)
    if "/dev/sdb1" in cmdline:
        h.runner.outputs.clear()
        h = computer(tmp_path / "2", THREE, [ENCRYPTED, n("sdb", "disk", ch=[n("sdb1")]), OTHER], ON_CR, dm=[("dm-0", "cr", ["sda2"])],
                     files={"/proc/cmdline": cmdline + "\n"})
        named(h, by_uuid={R: "sda2"})
    why = {d.name: RT.blocked(d) for d in RT.disks(h)}
    assert "holds the encryption keys of" in why["sdb"] and f"({LINE} says so, of " in why["sdb"] and not why["sdc"]


# ------------------------------------------------------------------ folders that are links

@pytest.mark.parametrize("folder", ["/var", "/opt", "/usr/local", "/var/lib", "/root"])
def test_a_folder_of_the_system_that_is_a_link_to_another_drive(tmp_path, folder):
    """The usual way to move /var to a larger drive: that one was offered for erasing."""
    h = computer(tmp_path, DISKS, [SYSTEM, DATA], ON_DATA)
    there, link = h.root / "data/moved", h.root / folder.lstrip("/")
    there.mkdir(parents=True)
    if link.exists():
        shutil.rmtree(link)
    link.parent.mkdir(exist_ok=True)
    os.symlink("/data/moved", link)
    os.symlink("moved", h.root / "data/again")
    assert offered(h) == set()
    assert {d.name: d.system for d in RT.disks(h)} == {"sda": ["/", "/boot/efi"], "sdb": [f"{folder}, a link to /data/moved"]}


def test_a_link_to_what_isnt_mounted_now(tmp_path):
    h = computer(tmp_path, DISKS, [SYSTEM, SPARE], ROOT, files={"/etc/fstab": "/dev/sdb1 /data ext4 noauto 0 0\n"})
    os.symlink("/data/opt", h.root / "opt")
    assert offered(h) == set()
    assert next(d.system for d in RT.disks(h) if d.name == "sdb") == ["/opt, a link into /data, which isn't mounted now"]


def test_a_link_that_leads_nowhere_else_changes_nothing(tmp_path):
    """/bin, /var/run and /var/lock are links on every computer; one that is broken, or into memory or a share, is on no drive."""
    h = computer(tmp_path, DISKS, [SYSTEM, DATA], ON_DATA + "91 22 0:70 / /run rw - tmpfs tmpfs rw\n92 22 0:71 / /nas rw - nfs4 nas:/x rw\n")
    for folder in ("run", "var", "usr"):
        (h.root / folder).mkdir(exist_ok=True)
    for link, to in {"bin": "usr/bin", "lib64": "usr/lib64", "var/run": "/run", "var/lock": "/run/lock", "var/old": "/gone/away", "opt": "/nas/opt"}.items():
        os.symlink(to, h.root / link)
    assert offered(h) == {"sdb"}
    assert {d.name: d.system for d in RT.disks(h)} == {"sda": ["/", "/boot/efi"], "sdb": []}


# ------------------------------------------------------------------ whose drive a layer is on

@pytest.mark.parametrize("group", ["sdstore", "store", "vdata", "nvme", "sda", "mmcblk"])
def test_a_volume_group_is_no_missing_drive_by_its_name(tmp_path, group):
    """/dev/sdstore/keys was "a drive that isn't connected": a header there was nowhere, and its drive offered."""
    h = computer(tmp_path, THREE, [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs="LVM2_member")]), CLOSED], ROOT, files={
        "/etc/crypttab": "vault /dev/sdc1 none luks,header=/keys/file\n", "/etc/fstab": f"/dev/{group}/keys /keys ext4 noauto 0 0\n"})
    assert offered(h) == {"sdc"} and "may be on this drive" in next(RT.blocked(d) for d in RT.disks(h) if d.name == "sdb")
    for name in ("sdq1", "sdaa", "nvme3n1p2", "mmcblk0p1", "vdb", "xvda1"):          # and one that isn't connected still is none
        h = computer(tmp_path / name, THREE, [SYSTEM, SPARE, CLOSED], ROOT, files={
            "/etc/crypttab": "vault /dev/sdc1 none luks,header=/keys/file\n", "/etc/fstab": f"/dev/{name} /keys ext4 noauto 0 0\n"})
        assert "sdb" in offered(h), name


def test_an_encrypted_volume_in_a_file(tmp_path):
    """Its own drive was "another drive", and its key, beside it, told as needed of this one."""
    files = {"/etc/crypttab": "vault /data/vault.img /data/key luks,header=/data/hdr\n", "/data/key": "x", "/data/vault.img": "x", "/data/hdr": "x"}
    h = computer(tmp_path, DISKS, [SYSTEM, DATA], ON_DATA, files=files)
    assert offered(h) == {"sdb"} and not keys(h)
    h = computer(tmp_path / "2", DISKS, [SYSTEM, DATA], ON_DATA, files={**files, "/etc/crypttab": "vault /home/vault.img /data/key luks\n"})
    assert "vault, an encrypted volume on sda, is opened with a key on this drive" in keys(h)


@pytest.mark.parametrize("udev, pool", [("S:zvol/tank/swap\n", True), ("S:zvol/tank/swap\n", False), ("", False)])
def test_swap_on_a_zfs_volume_is_on_its_pools_drives(tmp_path, udev, pool):
    """Its drives couldn't be told, and so nothing could be erased, on a computer whose system is elsewhere."""
    h = computer(tmp_path, THREE, [SYSTEM, SPARE, n("sdc", "disk", ch=[n("sdc1", fs="zfs_member")])], ROOT, swaps="/dev/zd0 partition 1 0 -2\n")
    real = h.root / "sys/devices/virtual/block/zd0"
    real.mkdir(parents=True)
    (real / "dev").write_text("230:0\n")
    for folder in ("sys/block", "sys/class/block"):
        os.symlink(real, h.root / folder / "zd0")
    (h.root / "run/udev/data").mkdir(parents=True)
    (h.root / "run/udev/data/b230:0").write_text(udev)
    if pool:
        h.runner.outputs[("zpool", "status", "-LP", "tank")] = CommandResult((), 0, "config:\n\n\ttank  ONLINE\n\t  /dev/sdc1  ONLINE  0 0 0\n", "")
        h.runner.installed.add("zpool")
    assert offered(h) == {"sdb"}
    assert next(d.system for d in RT.disks(h) if d.name == "sdc") == ["swap on /dev/zd0"]
    assert Backing(h, read_devices(h))._zvol("zd0") == ("tank/swap" if udev else "")


# ------------------------------------------------------------------ a filesystem's parts

@pytest.mark.parametrize("fs, title", [("xfs_external_log", "See whose journal it holds"), ("jbd", "See whose journal it holds"),
                                       ("bcache", "See what it is a cache for")])
def test_a_part_that_only_helps_another_drive_has_its_advice_and_the_drive_its_erase(tmp_path, fs, title):
    """The journal of an XFS was erased with no word; and with the advice for the others, a hard disk was "of a kind the app can't
    tell", with no commands to erase it."""
    h = computer(tmp_path, THREE, [SYSTEM, n("sdb", "disk", ch=[n("sdb1", fs=fs)]), OTHER], ROOT)
    assert "sdb" in offered(h) and title in steps(h)


def test_a_filesystems_own_device_that_nothing_shows(tmp_path):
    """An XFS's realtime device has no type, and what is on it can't be told but by the options of the filesystem."""
    line = "/dev/sdc1 /films xfs {}rtdev=/dev/sdb1 0 0\n"
    tree = [SYSTEM, n("sdb", "disk", ch=[n("sdb1")]), n("sdc", "disk", ch=[n("sdc1", fs="xfs")])]
    h = computer(tmp_path, THREE, tree, ROOT, files={"/etc/fstab": line.format("noauto,")})
    assert "The filesystem on /dev/sdc1 (/films) keeps a part of its files, or its journal, on sdb1, on this drive" in keys(h) and not keys(h, "sdc")
    h = computer(tmp_path / "2", THREE, tree, ROOT + "90 22 8:33 / /films rw - xfs /dev/sdc1 rw,rtdev=/dev/sdb1\n", files={"/etc/fstab": line.format("")})
    assert keys(h).count("/films") == 1
    h = computer(tmp_path / "3", {**DISKS, "sdb": ["sdb1", "sdb2"]}, [SYSTEM, n("sdb", "disk", ch=[n("sdb1"), n("sdb2", fs="xfs")])], ROOT,
                 files={"/etc/fstab": "/dev/sdb2 /films xfs noauto,rtdev=/dev/sdb1 0 0\n"})
    assert not keys(h)                                                      # all of it is on this one


def test_the_other_part_of_an_nvme_drive_is_erased_with_it(tmp_path):
    """Its own erase clears both, and what the other one keeps for another drive was said only of that one."""
    nvme = lambda i: n(f"nvme0n{i}", "disk", ch=[n(f"nvme0n{i}p1", fs="ext4")], tran="nvme")           # noqa: E731
    h = computer(tmp_path, {**{f"nvme0n{i}": [f"nvme0n{i}p1"] for i in (1, 2)}, "sda": ["sda1", "sda2"], "sdc": ["sdc1"]},
                 [SYSTEM, nvme(1), nvme(2), VAULT], ROOT, files={"/etc/crypttab": "vault /dev/sdc1 /key:UUID=N2 luks\n"})
    named(h, by_uuid={"N2": "nvme0n2p1"})
    step = next(s for s in RT.guide(h, "nvme0n1", "nvme0n1").steps if "own erase" in s.title)
    said = " ".join(step.side_effects)
    assert "Choose nvme0n2 here too first" in said and "nvme0n2: vault, an encrypted volume on sdc, is opened with a key on this drive" in said


@pytest.mark.parametrize("area, status", [("sdb1", Status.FAIL), ("dm-0", Status.PASS)])
def test_a_snapshot_whose_own_area_isnt_encrypted(cat, tmp_path, area, status):
    """What is overwritten on the volume is copied there first, as long as it has the snapshot."""
    under = [n("vg-snap-cow", "lvm", ch=[n("vg-snap", "lvm", "ext4")])]
    lv = [n("vg-root-real", "lvm", ch=[n("vg-root", "lvm", "ext4", "/"), n("vg-snap", "lvm", "ext4")])]
    tree = [n("sda", "disk", ch=[n("sda1", fs="crypto_LUKS", ch=[n("cr", "crypt", "LVM2_member", ch=lv + (under if area == "dm-0" else []))])]),
            n("sdb", "disk", ch=[n("sdb1", fs="LVM2_member", ch=under if area == "sdb1" else [])])]
    h = computer(tmp_path, {"sda": ["sda1"], "sdb": ["sdb1"]}, tree, "22 1 253:2 / / rw - ext4 /dev/mapper/vg-root rw\n",
                 dm=[("dm-0", "cr", ["sda1"]), ("dm-1", "vg-root-real", ["dm-0"]), ("dm-2", "vg-root", ["dm-1"]), ("dm-3", "vg-snap-cow", [area]),
                     ("dm-4", "vg-snap", ["dm-1", "dm-3"])])
    got = both(cat, h)
    assert got["enc.fde_missing"].status is status, got["enc.fde_missing"].summary
