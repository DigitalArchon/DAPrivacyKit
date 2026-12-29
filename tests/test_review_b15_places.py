"""What the second look at the fixes of d98ddb0's review found around drives: keys named where nothing looked (a stick with no
filesystem, the kernel's command line), folders of the system that are links to another drive, and layers whose drives weren't
found or were taken for missing ones."""

from __future__ import annotations

import json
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
from test_review_b15_layouts import LSBLK, DATA, DISKS, ON_DATA, ROOT, SPARE, SYSTEM, computer, n, offered, steps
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
    ("cryptkey=LABEL=KEYS:ext4:/key", "what this computer starts from, an encrypted volume that may be on another drive"),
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


def test_each_key_on_the_kernels_command_line_counts(tmp_path):
    """dracut tries every one of them: only the last was looked for."""
    h = started(tmp_path, f"rd.luks.uuid={R} rd.luks.key=/k:UUID=AB-12 rd.luks.key=/k2:LABEL=OTHER")
    assert "(the kernel's command line names it: /k:UUID=AB-12)" in keys(h)
    h = started(tmp_path / "2", f"rd.luks.key={R}=/k:UUID=AB-12 rd.luks.key={R}=/k:UUID=FF-FF")
    assert "(the kernel's command line names it: /k:UUID=AB-12)" in keys(h)


@pytest.mark.parametrize("tab", [None, f"cr UUID={R} none luks\n"])
def test_a_header_that_cant_be_found_is_said_beside_crypttabs_line(tmp_path, tab):
    """The volume had been told of already, by its line in crypttab, which says nothing of the header."""
    h = started(tmp_path, f"rd.luks.options={R}=header=/hdr:UUID=NO-NE", tab=tab)
    tree = [ENCRYPTED, STICK, n("sdc", "disk", ch=[n("sdc1", fs="crypto_LUKS")])]       # (something closed: what has no name may be on that)
    h.runner.outputs[LSBLK] = CommandResult(LSBLK, 0, json.dumps({"blockdevices": tree}))
    assert keys(h).count("header kept apart from it, which holds its keys and couldn't be found (/hdr:UUID=NO-NE, ") == 1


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


RUN = "26 22 0:20 / /run rw - tmpfs tmpfs rw\n"
LIVE = {
    "Ubuntu": ("22 1 0:30 / / rw - overlay /cow rw,lowerdir=/minimal.squashfs,upperdir=/cow/upper,workdir=/cow/work\n" + RUN, "/cdrom"),
    "Debian": ("22 1 0:30 / / rw - overlay overlay rw,lowerdir=/run/live/rootfs/filesystem.squashfs/,upperdir=/run/live/overlay/rw\n" + RUN, "/run/live/medium"),
    "Fedora": ("22 1 0:30 / / rw - overlay LiveOS_rootfs rw,lowerdir=/run/rootfsbase,upperdir=/run/overlayfs\n" + RUN, "/run/initramfs/live")}


def merged(h, **more):
    """The links every system has at its top: /bin into /usr, /var/run into /run."""
    for folder in ("usr/bin", "usr/lib", "usr/sbin", "run", "var"):
        (h.root / folder).mkdir(parents=True, exist_ok=True)
    for link, to in {"bin": "usr/bin", "lib": "usr/lib", "sbin": "usr/sbin", "var/run": "/run", "var/lock": "/run/lock", **more}.items():
        os.symlink(to, h.root / link)
    return h


@pytest.mark.parametrize("root, medium", LIVE.values(), ids=LIVE)
def test_from_a_live_system_a_drive_can_be_erased(tmp_path, root, medium):
    """What / is made of there can't be told, and is on the stick it started from: /bin, a link on it, was a new doubt about every drive.
    A live system is what the app itself says to use for the drive that a computer runs from."""
    tree = [n("sda", "disk", ch=[n("sda1", fs="ntfs")]), n("sdb", "disk", tran="usb", rm=True, ch=[n("sdb1", fs="iso9660", mp=medium)])]
    said = {"/proc/cmdline": "BOOT_IMAGE=/casper/vmlinuz --- quiet splash\n"} if medium == "/cdrom" else {}
    h = merged(computer(tmp_path, {"sda": ["sda1"], "sdb": ["sdb1"]}, tree, files=said, mountinfo=root + f"30 22 8:17 / {medium} ro - iso9660 /dev/sdb1 ro\n", usb=("sdb",)))
    assert offered(h) == {"sda"} and RT.find(h, "sdb").system == [medium]


@pytest.mark.parametrize("at", ["/cdrom", "/iso"])
def test_a_stick_mounted_there_makes_no_live_system(tmp_path, at):
    """An installed system whose / is an overlay that can't be told: its own drive was offered once a stick was mounted at /cdrom."""
    tree = [n("sda", "disk", ch=[n("sda1", fs="vfat"), n("sda2", fs="ext4")]), n("sdb", "disk", tran="usb", rm=True, ch=[n("sdb1", fs="iso9660", mp=at)])]
    table = f"22 1 0:30 / / rw - overlay overlay rw,lowerdir=/lower,upperdir=/upper/upper\n{RUN}30 22 8:17 / {at} ro - iso9660 /dev/sdb1 ro\n"
    h = merged(computer(tmp_path, DISKS, tree, table, usb=("sdb",), files={"/proc/cmdline": "BOOT_IMAGE=/boot/vmlinuz root=UUID=AB-12 overlayroot=tmpfs\n"}))
    with pytest.raises(RT.Refused):
        RT.disks(h)
    (h.root / "sys/block/loop0/loop").mkdir(parents=True)               # NixOS: / is made of a file on it
    (h.root / "sys/block/loop0/loop/backing_file").write_text(f"{at}/nix-store.squashfs\n")
    assert offered(h) == {"sda"}


def test_a_folder_for_the_system_that_was_never_made(tmp_path):
    """Its line in fstab, which mounts nothing, refused every drive, and "mount it" can't be done."""
    h = computer(tmp_path, DISKS, [SYSTEM, SPARE], ROOT, files={"/etc/fstab": "/srv/tmp /tmp none bind,nofail 0 0\n"})
    assert offered(h) == {"sdb"} and RT.find(h, "sda").system
    h = computer(tmp_path / "2", DISKS, [SYSTEM, SPARE], ROOT, files={"/etc/fstab": "/data/tmp /tmp none bind,nofail 0 0\n/dev/sdb1 /data ext4 noauto 0 0\n"})
    assert offered(h) == set()                                          # on a drive that isn't mounted: that is told


def test_a_link_to_what_the_kernel_makes_up_is_on_no_drive(tmp_path):
    made_up = "40 22 0:22 / /proc rw - proc proc rw\n41 22 0:23 / /sys rw - sysfs sysfs rw\n42 41 0:24 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n"
    h = merged(computer(tmp_path, DISKS, [SYSTEM, SPARE], ROOT + made_up), **{"var/x": "/proc/self/mounts", "var/y": "/sys/fs/cgroup"})
    assert offered(h) == {"sdb"}


@skip_if_root
def test_links_into_a_shut_folder_beside_many_pools_take_no_time(tmp_path):
    """Each asked again of every mount, and each pool of every other: 16 seconds."""
    from time import monotonic
    table = ROOT + "".join(f"{3000 + i} 22 0:{2000 + i} / /pool/{i} rw - fuse.mergerfs a:b rw\n" for i in range(30)) + "".join(
        f"{4000 + i} 22 8:17 / /m/{i} rw - ext4 /dev/sdb1 rw\n" for i in range(100))
    h = merged(computer(tmp_path, DISKS, [SYSTEM, DATA], table), **{f"var/l{i}": f"/root/x{i}" for i in range(5)})
    (h.root / "root").mkdir()
    (h.root / "root").chmod(0)
    try:
        start = monotonic()
        assert offered(h) == set() and monotonic() - start < 5
    finally:
        (h.root / "root").chmod(0o755)


def test_a_volume_and_what_opens_it_on_one_drive_that_isnt_mounted(tmp_path):
    """Refused, then offered once it was mounted, and refused again after: whichever drive /data is on has both."""
    fstab = {"/etc/fstab": "/dev/sdb1 /data ext4 noauto 0 0\n"}
    for i, line in enumerate(("vault /data/vault.img none luks,header=/data/hdr\n", "vault /data/vault.img /data/key luks\n")):
        h = computer(tmp_path / str(i), DISKS, [SYSTEM, SPARE], ROOT, files={**fstab, "/etc/crypttab": line})
        assert offered(h) == {"sdb"} and not RT.find(h, "sdb").needed
        h = computer(tmp_path / f"{i}-mounted", DISKS, [SYSTEM, DATA], ON_DATA, files={
            **fstab, "/etc/crypttab": line, "/data/vault.img": "x", "/data/hdr": "x", "/data/key": "x"})
        assert offered(h) == {"sdb"} and not RT.find(h, "sdb").needed
    h = computer(tmp_path / "below", DISKS, [SYSTEM, SPARE], ROOT, files={**fstab, "/etc/crypttab": "vault /data/usb/vault.img none luks,header=/data/hdr\n"})
    assert offered(h) == set()                                          # another drive can be mounted at /data/usb once /data is
    # not where each is on one of its own, nor in a pool, which may have them on two
    for i, (more, table) in enumerate((("/dev/sdc1 /data/x ext4 noauto 0 0\n", ROOT), ("", ROOT + "95 22 0:70 / /data rw - fuse.mergerfs a:b rw\n"))):
        h = computer(tmp_path / f"two-{i}", THREE, [SYSTEM, SPARE, n("sdc", "disk", ch=[n("sdc1", fs="ext4")])], table, files={
            "/etc/fstab": fstab["/etc/fstab"] * (not i) + more, "/etc/crypttab": "vault /data/x/vault.img none luks,header=/data/hdr\n"})
        assert ("sdb" not in offered(h)) is (i == 0)
    # the header named by its drive, which can't be told to be the same: what to do is said
    h = computer(tmp_path / "by-uuid", DISKS, [SYSTEM, SPARE], ROOT, files={**fstab, "/etc/crypttab": "vault /data/vault.img none luks,header=/hdr:UUID=AB-12\n"})
    named(h, by_uuid={"AB-12": "sdb1"})
    assert "If the volume is on this drive too, mount /data, which it is to be in and which isn't mounted now (sudo mount /data), and choose the drive again." in RT.blocked(
        RT.find(h, "sdb"))


def test_a_header_that_isnt_where_it_is_said_to_be_isnt_held_by_that_drive(tmp_path):
    """Another drive, mounted by hand at /data/usb, had both: sdb was said to hold the keys, with neither file there."""
    h = computer(tmp_path, DISKS, [SYSTEM, DATA], ON_DATA, files={"/etc/crypttab": "vault /data/usb/vault.img none luks,header=/data/usb/hdr\n", "/data/usb/x": ""})
    assert offered(h) == {"sdb"} and "couldn't be found (/data/usb/hdr, in /etc/crypttab)" in keys(h)


def test_from_a_system_that_is_an_image_a_drive_can_be_erased(tmp_path):
    """Fedora Silverblue and the like: / is an overlay of /sysroot's."""
    tree = [n("sda", "disk", ch=[n("sda1", fs="vfat", mp="/boot/efi"), n("sda2", fs="ext4", mp=["/var", "/sysroot"])]), SPARE]
    h = merged(computer(tmp_path, DISKS, tree, "22 1 0:30 / / ro - overlay composefs ro,lowerdir=/run/ostree/.private/cfsroot-lower::/sysroot/ostree/repo/objects\n"
                        "23 22 8:2 /root /sysroot ro - ext4 /dev/sda2 rw\n25 22 8:2 /var /var rw - ext4 /dev/sda2 rw\n27 22 8:1 / /boot/efi rw - vfat /dev/sda1 rw\n" + RUN),
               opt="var/opt", root="var/roothome", **{"usr/local": "../var/usrlocal"})
    assert offered(h) == {"sdb"}


@skip_if_root
@pytest.mark.parametrize("shut", ["home/bob", "root"])
def test_a_link_into_a_folder_this_user_may_not_look_into(tmp_path, shut):
    """/var/www in another user's home: no drive could be erased, and trying again helped nothing. The system uses what is mounted."""
    mounted = ROOT + "90 22 8:17 / /media/al/S rw - ext4 /dev/sdb1 rw\n"
    for i, (table, drive) in enumerate([(ROOT, SPARE), (mounted, n("sdb", "disk", ch=[n("sdb1", fs="ext4", mp="/media/al/S")]))]):
        h = merged(computer(tmp_path / str(i), DISKS, [SYSTEM, drive], table), **{"var/www": f"/{shut}/www"})
        (h.root / shut / "www").mkdir(parents=True)
        assert offered(h) == {"sdb"}
        (h.root / shut).chmod(0)
        try:
            why = RT.blocked(RT.find(h, "sdb"))
            assert offered(h) == ({"sdb"} if drive is SPARE else set())
        finally:
            (h.root / shut).chmod(0o755)
        assert why == ("" if drive is SPARE else "This drive may hold a part of the running system (/var/www, a link to "
                       f"/{shut}/www, perhaps: sudo realpath /var/www says where that is). If it doesn't, unmount it (sudo umount /media/al/S) and choose "
                       "it again: the system uses nothing on a drive that isn't mounted.")


def test_a_link_that_leads_round_in_a_circle_is_nowhere(tmp_path):
    h = merged(computer(tmp_path, DISKS, [SYSTEM, SPARE], ROOT), **{"var/x": "x", "var/a": "b", "var/b": "a"})
    assert offered(h) == {"sdb"}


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
    h = computer(tmp_path / "2", DISKS, [SYSTEM, DATA], ON_DATA, files={**files, "/etc/crypttab": "vault /home/vault.img /data/key luks\n",
                                                                           "/home/vault.img": "x"})
    assert "vault, an encrypted volume on sda, is opened with a key on this drive" in keys(h)


ON_NAS = "95 22 0:70 / /nas rw - {} rw\n"


@pytest.mark.parametrize("table, fstab", [
    (ON_NAS.format("nfs4 nas:/x"), ""), ("", "nas:/x /nas nfs noauto 0 0\n"), (ON_NAS.format("fuse.sshfs me@nas:/"), ""),
    (ON_NAS.format("autofs systemd-1"), "nas:/x /nas nfs noauto,x-systemd.automount 0 0\n"), ("", "")],
    ids=["mounted", "in fstab", "by sshfs", "an automount", "by hand, not now"])
@pytest.mark.parametrize("header", ["/data/hdr", "/dev/sdb1"])
def test_the_header_here_of_a_volume_on_a_share(tmp_path, table, fstab, header):
    """On no drive of this computer was taken for all of it on this drive: the one header there is was offered for erasing."""
    files = {"/etc/crypttab": f"vault /nas/vault.img none luks,header={header}\n", "/etc/fstab": fstab, "/data/hdr": "x"}
    luks = n("sdb", "disk", ch=[n("sdb1", fs="crypto_LUKS")])
    h = computer(tmp_path, DISKS, [SYSTEM, DATA if "data" in header else luks], (ON_DATA if "data" in header else ROOT) + table, files=files)
    assert offered(h) == set() and "holds the encryption keys of vault" in RT.blocked(RT.find(h, "sdb"))


def test_a_volume_in_a_file_that_isnt_there_now(tmp_path):
    """Another drive is mounted at /data/usb by hand: its file was said to be on the one with that folder."""
    files = {"/etc/crypttab": "vault /data/usb/vault.img none luks,header=/data/hdr\n", "/data/hdr": "x", "/data/key": "x", "/data/usb/other": "x"}
    h = computer(tmp_path, DISKS, [SYSTEM, DATA], ON_DATA, files=files)
    assert offered(h) == set() and "an encrypted volume that may be on another drive" in RT.blocked(RT.find(h, "sdb"))
    h = computer(tmp_path / "key", DISKS, [SYSTEM, DATA], ON_DATA, files={**files, "/etc/crypttab": "vault /data/usb/vault.img /data/key luks\n"})
    assert "vault, an encrypted volume that may be on another drive, is opened with a key on this drive" in keys(h)


def test_a_header_in_a_file_that_isnt_there_now(tmp_path):
    """And what is to be mounted from a file on that drive may be on any."""
    h = computer(tmp_path, THREE, [SYSTEM, DATA, CLOSED], ON_DATA, files={
        "/etc/crypttab": "vault /dev/sdc1 none luks,header=/keys/hdr\n", "/etc/fstab": "/data/usb/keys.img /keys ext4 loop,noauto 0 0\n"})
    assert offered(h) == {"sdc"} and "/keys, which isn't mounted now, may be on this drive" in RT.blocked(RT.find(h, "sdb"))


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
    twice = "".join(f"9{i} 22 8:33 / {p} rw - xfs /dev/sdc1 rw,rtdev=/dev/sdb1\n" for i, p in enumerate(("/films", "/srv/films")))
    assert keys(computer(tmp_path / "4", THREE, tree, ROOT + twice)).count("The filesystem on") == 1       # mounted in two places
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
