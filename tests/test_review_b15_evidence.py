"""The review of 43020bf, group 4: what couldn't be read isn't nothing. For each source a check stands on: something in it,
nothing in it, not there at all, an answer that never came, one that was refused, and one the app doesn't know."""

from __future__ import annotations

import pytest

from conftest import make_host, make_scan, skip_if_root
from daprivacyscanner import blockdev
from daprivacyscanner.checks import guides
from daprivacyscanner.context import AUTOLOGIN_SOURCES, _Reader, detect_autologin
from daprivacyscanner.host import TIMED_OUT, CommandResult
from daprivacyscanner.network import SS_ARGS
from daprivacyscanner.runner import Runner

ZFS = ("zfs", "list", "-H", "-t", "snapshot", "-o", "name")
CRONTAB = ("crontab", "-l")
TIMEOUT, DENIED = (TIMED_OUT, "", "timed out"), (1, "", "Permission denied")


def result(cat, h, key):
    return Runner(cat, h).scan(only=[key]).results[key]


def said(r) -> str:
    return " ".join([r.summary, *(f"{n.title} {n.text}" for n in r.notes)])


# ------------------------------------------------------------------ what listens

VNC = "tcp LISTEN 0 5 0.0.0.0:5901 0.0.0.0:*\n"
WEB = "tcp LISTEN 0 5 0.0.0.0:8080 0.0.0.0:*\n"


@pytest.mark.parametrize("answer, status", [
    ((0, VNC, ""), "fail"), ((0, WEB, ""), "pass"), ((0, "", ""), "pass"), (TIMEOUT, "unknown"), (DENIED, "unknown"), (None, "unknown"),
    ((0, "Usage: ss [ OPTIONS ]\n", ""), "unknown")])
def test_what_listens(tmp_path, cat, answer, status):
    h = make_host(tmp_path, commands={} if answer is None else {SS_ARGS: CommandResult(SS_ARGS, *answer)})
    r = result(cat, h, "auth.remote_desktop")
    assert r.status.value == status, r
    assert ("couldn't be listed" in said(r)) is (status == "unknown")


def test_a_server_that_runs_is_one_though_ports_cant_be_listed(tmp_path, cat):
    h = make_host(tmp_path, files={"/proc/7/comm": "x11vnc\n"}, commands={SS_ARGS: CommandResult(SS_ARGS, *TIMEOUT)})
    r = result(cat, h, "auth.remote_desktop")
    assert r.status.value == "fail" and "Listening ports couldn't be listed" in said(r)


# ------------------------------------------------------------------ snapshots

@pytest.mark.parametrize("answer, status", [
    ((0, "tank/home@old\n", ""), "fail"), ((0, "", "no datasets available\n"), "pass"), (None, "pass"),
    ((1, "", "The ZFS modules are not loaded.\nTry running 'modprobe zfs' as root to load them.\n"), "pass"),
    ((1, "", "The ZFS modules cannot be auto-loaded.\n"), "unknown"), (TIMEOUT, "unknown"),
    ((1, "", "Permission denied the ZFS utilities must be run as root.\n"), "unknown"), ((0, "what\n", ""), "unknown")])
def test_zfs_snapshots(tmp_path, cat, answer, status):
    h = make_host(tmp_path, commands={} if answer is None else {ZFS: CommandResult(ZFS, *answer)})
    r = result(cat, h, "enc.snapshots_retain_deleted")
    assert r.status.value == status, r


TIMESHIFT = '{"btrfs_mode": "true", "schedule_boot": "true", "count_boot": "2", "include_btrfs_home_for_backup": "false"}'


@pytest.mark.parametrize("settings, status", [
    (TIMESHIFT, "pass"), ('{"btrfs_mode": "false"}', "pass"), ("", "pass"), (None, "pass"), ('{"btrfs_mode": "tr', "unknown"), ("[1]", "unknown")])
def test_timeshifts_settings(tmp_path, cat, settings, status):
    h = make_host(tmp_path, files={} if settings is None else {"/etc/timeshift/timeshift.json": settings})
    r = result(cat, h, "enc.snapshots_retain_deleted")
    assert r.status.value == status, r


@pytest.mark.parametrize("snapper, status", [
    ('SUBVOLUME="/"\nNUMBER_LIMIT="50"\n', "fail"),             # what is known counts, and it is said that there may be more
    ('SUBVOLUME="/"\nNUMBER_LIMIT="5"\nNUMBER_LIMIT_IMPORTANT="5"\nTIMELINE_CREATE="no"\n', "unknown")])
def test_snapshots_known_beside_others_that_arent(tmp_path, cat, snapper, status):
    h = make_host(tmp_path, files={"/etc/snapper/configs/root": snapper}, commands={ZFS: CommandResult(ZFS, *TIMEOUT)})
    r = result(cat, h, "enc.snapshots_retain_deleted")
    assert r.status.value == status and "zfs couldn't list its snapshots" in said(r), r


@skip_if_root
def test_timeshifts_settings_shut(tmp_path, cat):
    h = make_host(tmp_path, files={"/etc/timeshift/timeshift.json": TIMESHIFT})
    h.sys_path("/etc/timeshift/timeshift.json").chmod(0)
    assert result(cat, h, "enc.snapshots_retain_deleted").status.value == "unknown"


# ------------------------------------------------------------------ the crontab

@pytest.mark.parametrize("answer, status, read", [
    ((0, "@reboot x\n", ""), "warn", True), ((0, "# nothing\n", ""), "pass", True), ((1, "", "no crontab for alice\n"), "pass", True), (None, "pass", True),
    (TIMEOUT, "unknown", False), ((1, "", "You (alice) are not allowed to use this program (crontab)\n"), "unknown", False)])
def test_the_crontab(tmp_path, cat, answer, status, read):
    h = make_host(tmp_path, commands={} if answer is None else {CRONTAB: CommandResult(CRONTAB, *answer)})
    r = result(cat, h, "app.login_items")
    assert r.status.value == status and ("crontab couldn't be read" in said(r)) is not read, r


def test_your_own_programs_are_said_though_the_crontab_isnt_read(tmp_path, cat):
    h = make_host(tmp_path, home_files={".config/autostart/x.desktop": "[Desktop Entry]\nType=Application\nName=X\nExec=x\n"},
                  commands={CRONTAB: CommandResult(CRONTAB, *TIMEOUT)})
    r = result(cat, h, "app.login_items")
    assert r.status.value == "warn" and "crontab couldn't be read" in said(r) and r.items == ["~/.config/autostart/x.desktop"]


# ------------------------------------------------------------------ units

@pytest.mark.parametrize("silent, status, text", [
    ((), "warn", "2 services contact"), (("apt-daily.timer",), "warn", "Some couldn't be asked about"),
    (("apt-daily.timer", "fwupd-refresh.timer"), "unknown", "isn't known")])
def test_background_callers(tmp_path, cat, silent, status, text):
    h = make_host(tmp_path)

    def systemctl(a):
        if a[-1] in silent:
            return CommandResult(a, 1, "", f"Failed to get unit file state for {a[-1]}: Access denied")
        return CommandResult(a, 0, "enabled\n") if a[-1] in ("apt-daily.timer", "fwupd-refresh.timer") else CommandResult(a, 4, "not-found\n")
    h.runner.handlers["systemctl"] = systemctl
    r = result(cat, h, "tel.background_callers")
    assert r.status.value == status and text in said(r), r


# ------------------------------------------------------------------ whether somebody is logged in by itself

SDDM, LIGHTDM = "[Autologin]\nUser=alice\n", "[Seat:*]\nautologin-user=alice\n"
GETTY = "[Service]\nExecStart=\nExecStart=-/sbin/agetty --autologin alice --noclear %I\n"
FOLDERS = {"sddm": ("/etc/sddm.conf.d", "a.conf", SDDM), "sddm, its own": ("/usr/lib/sddm/sddm.conf.d", "a.conf", SDDM),
           "plasmalogin": ("/etc/plasmalogin.conf.d", "a.conf", SDDM), "plasmalogin, its own": ("/usr/lib/plasmalogin/plasmalogin.conf.d", "a.conf", SDDM),
           "lightdm": ("/etc/lightdm/lightdm.conf.d", "a.conf", LIGHTDM), "lightdm, its own": ("/usr/share/lightdm/lightdm.conf.d", "a.conf", LIGHTDM),
           "lightdm, local": ("/usr/local/share/lightdm/lightdm.conf.d", "a.conf", LIGHTDM), "lightdm, xdg": ("/etc/xdg/lightdm/lightdm.conf.d", "a.conf", LIGHTDM),
           "getty": ("/etc/systemd/system/getty@tty1.service.d", "a.conf", GETTY), "autovt": ("/etc/systemd/system/autovt@tty2.service.d", "a.conf", GETTY),
           "serial": ("/etc/systemd/system/serial-getty@ttyS0.service.d", "a.conf", GETTY)}


@skip_if_root
@pytest.mark.parametrize("mode", [0, 0o444], ids=["shut", "listed alone"])
@pytest.mark.parametrize("which", FOLDERS)
def test_a_folder_of_settings_that_cant_be_looked_into(tmp_path, which, mode):
    folder, name, text = FOLDERS[which]
    h = make_host(tmp_path, files={f"{folder}/{name}": text})
    assert detect_autologin(h).value is True
    where = h.sys_path(folder)
    where.chmod(mode)
    try:
        c = detect_autologin(h)
        assert c.value is None and c.needs_admin and any(folder in str(e.value) for e in c.evidence), c
    finally:
        where.chmod(0o700)
    (where / name).unlink()
    assert detect_autologin(h).value is False               # an empty one
    where.rmdir()
    assert detect_autologin(h).value is False               # none


@skip_if_root
def test_units_that_start_a_session_by_themselves(tmp_path):
    h = make_host(tmp_path, files={"/usr/lib/systemd/system/kiosk.service": "[Service]\nPAMName=login\nUser=alice\n",
                                   "/etc/systemd/system/multi-user.target.wants/kiosk.service": ""})
    assert detect_autologin(h).value is True
    for folder in ("/etc/systemd/system/multi-user.target.wants", "/etc/systemd/system"):
        h.sys_path(folder).chmod(0)
        try:
            assert detect_autologin(h).value is None
        finally:
            h.sys_path(folder).chmod(0o700)


def test_a_file_in_place_of_a_folder_and_a_folder_in_place_of_a_file(tmp_path):
    h = make_host(tmp_path, files={"/etc/sddm.conf.d": "x", "/etc/lightdm/lightdm.conf.d/a.conf/b": "x"})
    r = _Reader(h)
    assert [e for f in AUTOLOGIN_SOURCES.values() for e in f(r)] == [] and r.unreadable == []


# ------------------------------------------------------------------ the states it can sleep in

@pytest.mark.parametrize("state, status", [("disk\n", "pass"), ("\n", "pass"), (None, "unknown"), ("whatever\n", "unknown")])
def test_what_says_whether_it_can_suspend(tmp_path, cat, state, status):
    h = make_host(tmp_path, files={} if state is None else {"/sys/power/state": state})
    assert result(cat, h, "kern.suspend_keys_in_ram").status.value == status


def test_one_that_can_suspend(tmp_path, cat):
    h = make_host(tmp_path, files={"/sys/power/state": "freeze mem disk\n"})
    assert result(cat, h, "kern.suspend_keys_in_ram").status.value in ("fail", "warn")


# ------------------------------------------------------------------ the kernel's two lists of devices

def two(tmp_path, block=(), klass=()):
    h = make_host(tmp_path)
    for base, names in (("block", block), ("class/block", klass)):
        if names is None:
            continue
        (h.root / "sys" / base).mkdir(parents=True)
        for n in names:
            d = h.root / "sys" / base / n
            d.mkdir()
            if n.startswith("dm-"):
                (d / "dm").mkdir()
                (d / "dm/name").write_text(f"name of {n}\n")
                (d / "dm/uuid").write_text(f"LVM-{n}\n")
            elif n == "sda1":
                (d / "partition").write_text("1\n")
    return h


@pytest.mark.parametrize("block, klass, found", [
    (("sda", "dm-0"), ("sda", "sda1", "dm-0"), ["dm-0", "sda"]),
    (None, ("sda", "sda1", "dm-0"), ["dm-0", "sda"]), ((), ("sda", "sda1", "dm-0"), ["dm-0", "sda"]),
    (("sda",), ("sda", "sda1", "dm-0"), ["dm-0", "sda"]), (("sda", "dm-0"), None, ["dm-0", "sda"]), (None, None, [])])
def test_either_list_of_devices_will_do(tmp_path, block, klass, found):
    h = two(tmp_path, block, klass)
    assert [p.name for p in blockdev.sys_blocks(h)] == found
    assert blockdev.dm_names(h) == ({"dm-0": "name of dm-0"} if "dm-0" in found else {})
    assert blockdev._dm_uuid(h, "dm-0") == ("LVM-dm-0" if "dm-0" in found else "")


@skip_if_root
@pytest.mark.parametrize("shut, block, klass, found", [
    ("block", ("sda",), ("sda", "sda1"), ["sda"]), ("class/block", ("sda",), ("sda", "sda1"), ["sda"]),
    ("block", ("sda",), None, None), ("class/block", None, ("sda",), None), ("class/block", (), ("sda",), None)])
def test_a_list_of_devices_that_may_not_be_read(tmp_path, shut, block, klass, found):
    h = two(tmp_path, block, klass)
    folder = h.root / "sys" / shut
    folder.chmod(0)
    try:
        got = blockdev.sys_blocks(h)
        assert (got if got is None else [p.name for p in got]) == found
    finally:
        folder.chmod(0o700)


@pytest.mark.parametrize("maxb, status", [("2147483648\n", "pass"), ("0\n", "pass"), (None, "unknown"), ("no\n", "unknown")])
def test_whether_trim_goes_through_is_read_not_assumed(tmp_path, cat, maxb, status):
    import json
    listing = json.dumps({"blockdevices": [{"name": "sda", "type": "disk", "fstype": None, "mountpoints": [None], "children": [
        {"name": "sda2", "type": "part", "fstype": "crypto_LUKS", "mountpoints": [None], "children": [
            {"name": "cr", "type": "crypt", "fstype": "ext4", "mountpoints": ["/"]}]}]}]})
    h = make_host(tmp_path, commands={("lsblk", "-J", "-o", blockdev.COLUMNS): listing}, installed=("lsblk",))
    if maxb is not None:
        (h.root / "sys/block/dm-0/queue").mkdir()
        (h.root / "sys/block/dm-0/queue/discard_max_bytes").write_text(maxb)
    r = result(cat, h, "enc.trim_through_luks")
    assert r.status.value == status, r


# ------------------------------------------------------------------ folders of settings a guide looks into

@skip_if_root
def test_a_guide_doesnt_take_a_folder_it_cant_list_for_an_empty_one(tmp_path):
    from daprivacyscanner.checks.guides import advice
    h = make_host(tmp_path, files={"/etc/default/grub": 'GRUB_CMDLINE_LINUX_DEFAULT="quiet"\n', "/etc/default/grub.d/50.cfg": 'GRUB_CMDLINE_LINUX_DEFAULT="x"\n',
                                   guides.ZRAM_GENERATOR: "", "/etc/systemd/zram-generator.conf.d/a.conf": "[zram0]\n"})
    scan = make_scan(h)
    assert "50.cfg" in advice._grub_steps(scan, "a", "a=1")[0] and guides._zram_state(scan)[0] == "configured"
    for folder in ("/etc/default/grub.d", "/etc/systemd/zram-generator.conf.d"):
        h.sys_path(folder).chmod(0)
    try:
        assert "can't be looked into" in advice._grub_steps(scan, "a", "a=1")[0]
        assert guides._zram_state(scan) == ("configured", ["/etc/systemd/zram-generator.conf.d"])      # never written over what may be somebody's
    finally:
        for folder in ("/etc/default/grub.d", "/etc/systemd/zram-generator.conf.d"):
            h.sys_path(folder).chmod(0o700)
