"""The review of 9a60707, on a shared report: a drive's name goes wherever it is mounted, by what is known to be mounted there, now or when the report was made; and the system's own
folders, and those nobody mounted anything at, stay readable."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import make_host
from daprivacyscanner import report
from daprivacyscanner.checks.guides import expiry_line, tmpfiles_path
from daprivacyscanner.remote import gone_note
from test_review_b15_disclosed import partial, shared

NAME = "PrivateClient"
LABELS = [NAME, "Taxes, PrivateClient", "Jones (PrivateClient) & Co", "PrivateClient's things", "2024 PrivateClient"]


def computer(tmp_path, *points, fstab="", kind="cifs"):
    escaped = [p.replace(" ", "\\040") for p in points]
    return make_host(tmp_path, files={"/proc/mounts": "".join(f"//nas/x {p} {kind} rw 0 0\n" for p in escaped), "/etc/fstab": fstab})


@pytest.mark.parametrize("label", LABELS)
@pytest.mark.parametrize("top, shown", [("/srv/archive", "/srv/[drive]"), ("/data", "/[drive]"), ("", "/[drive]"), ("/opt", "/opt/[drive]"), ("/home/shared", "/home/[drive]")])
def test_a_drive_goes_wherever_it_is(tmp_path, label, top, shown):
    where = f"{top}/{label}"
    red = report.Redactor(computer(tmp_path, where))
    assert red.text(f"{where} isn't encrypted") == f"{shown} isn't encrypted" and red.text(f"On '{where}': 3 items") == f"On '{shown}': 3 items"
    for s in (where, f"/usr/bin, {where}", f"--file={where}"):
        assert red.value(s) == s.replace(where, shown)
    path = {"kind": "path", "label": "In", "value": f"{where}/Jones, Zed/x (1).pdf"}
    assert red.evidence(path)["value"] == f"{shown}/[redacted]" and red.evidence({**path, "value": f"{where}/.Trash-1000/files"})["value"] == f"{shown}/.Trash-1000/files"
    assert red.evidence({"kind": "value", "label": f"Files in {where}/Jones", "value": 3})["label"] == f"Files in {shown}/[redacted]"


def test_one_of_the_list_that_isnt_mounted_goes_too(tmp_path):
    red = report.Redactor(computer(tmp_path, fstab=f"//nas/y /srv/archive/{NAME}/ cifs noauto 0 0\nUUID=1-2 none swap sw 0 0\n# /srv/data x ext4 0 0\n"))
    assert red.text(f"cp ~/x /srv/archive/{NAME}/y") == "cp ~/[redacted] /srv/[drive]/[redacted]" and red.value("/srv/data") == "/srv/data"


@pytest.mark.parametrize("label", LABELS)
def test_one_that_was_there_when_the_report_was_made(cat, tmp_path, label):
    """Unplugged since, and in no list: the report itself says it is a drive."""
    where = f"/srv/archive/{label}"
    host, raw = partial(cat, tmp_path, where)
    raw["results"]["enc.x"] = {"id": "enc.x", "status": "fail", "effective_severity": 5, "base_severity": 5, "severity_reason": "", "is_finding": True, "kind": "finding",
                               "summary": f"{where} isn't encrypted.", "evidence": [], "notes": [], "error": ""}
    out = shared(cat, host, raw)
    assert all(NAME in s for s in shared(cat, host, raw, redact=False)) and not any(NAME in s for s in out) and all("/srv/[drive] isn't encrypted" in s for s in out)
    # and so do a stick, and a share that didn't answer
    empty = make_host(tmp_path / "2")
    for said in ({"evidence": [{"kind": "path", "label": "sdb1 is mounted at", "value": where}]},
                 {"notes": [{"kind": "limitation", "title": "A network share didn't answer", "text": gone_note(where), "related": []}]}):
        raw = {"results": {"enc.x": {"id": "enc.x", "status": "fail", "summary": f"In {where}/Jones: 3 items", "evidence": [], "notes": [], **said}}}
        red = report.Redactor(empty).report(raw)["results"]["enc.x"]
        assert NAME not in json.dumps(red) and red["summary"].startswith("In /srv/[drive]/"), red


def test_history_names_the_top_of_one_by_its_trash(cat, tmp_path):
    where = f"/data/{NAME} & Son"
    entries = [{"id": "e1", "check_id": "enc.trash", "title": "Empty the trash", "applied": 1.0, "state": "applied", "records": [
        {"kind": "delete", "label": "the trash", "root": f"{where}/.Trash-1000/files", "deleted": 3, "text": f"Deleted 3 items (1.2 MB) of the trash in {where}/.Trash-1000/files"}]}]
    for fmt in ("text", "json"):
        out = report.export_all(None, cat, entries, {}, fmt, make_host(tmp_path / fmt), True)
        assert NAME not in out and "Son" not in out and "of the trash in /[drive]/.Trash-1000/files" in out


def test_history_goes_by_the_drives_of_the_report(cat, tmp_path):
    where = f"/srv/archive/{NAME}"
    host, raw = partial(cat, tmp_path, where)
    entries = [{"id": "e1", "check_id": "enc.x", "title": "It", "applied": 1.0, "state": "applied", "records": [
        {"kind": "file", "path": f"{where}/Jones, Zed/x", "display": f"{where}/Jones, Zed/x", "backup": None, "mode": None, "after_sha": "x", "text": f"Change {where}/Jones, Zed/x"}]}]
    for out in shared(cat, host, raw, entries):
        assert NAME not in out and "Zed" not in out


SYSTEMS = ["/", "/home", "/boot/efi", "/var", "/var/log", "/var/lib/docker", "/var/lib/docker/overlay2/x/merged", "/var/tmp", "/tmp", "/usr/local", "/etc/ssl", "/run/user/1000/doc",
           "/srv", "/opt", "/mnt", "/media", "/media/cdrom", "/root", "/snap/core/1", "/.snapshots", "/nix/store", "/sys/fs/cgroup", "/proc/sys/fs/binfmt_misc", "/lib64", "/efi", "/swap"]


def test_the_systems_own_stay_readable(tmp_path):
    red = report.Redactor(computer(tmp_path, *SYSTEMS))
    for p in SYSTEMS:
        assert red.text(f"{p} is encrypted") == f"{p} is encrypted" and red.value(p) == p
        assert red.evidence({"kind": "path", "label": "Not encrypted", "value": p})["value"] == p
    raw = {"results": {}, "context": {"values": {"fde": {"value": "partial", "note": "", "evidence": [{"kind": "path", "label": "Not encrypted", "value": p} for p in SYSTEMS]}}}}
    assert [e["value"] for e in report.Redactor(make_host(tmp_path / "2")).report(raw)["context"]["values"]["fde"]["evidence"]] == SYSTEMS


def test_what_only_has_its_name_in_it_stays_readable(tmp_path):
    red = report.Redactor(computer(tmp_path, "/data"))
    for s in ("/usr/share/data/x", "/srv/data", "/database/x", "~/.config/data", "/etc/data.conf", "/srv/keep"):
        assert red.text(f"What {s} holds") == f"What {s} holds" and red.value(s) == s
    assert red.text("/data is full, and /data/Jones is too. On /data: 3") == "/[drive] is full, and /[drive]/[redacted] is too. On /[drive]: 3"


def test_home_is_home_whatever_it_is_on(tmp_path):
    """/srv/homes is a volume of its own, or home itself is."""
    home = make_host(tmp_path).home
    for points in ((home.parent,), (home,), (home.parent, home)):
        red = report.Redactor(computer(tmp_path, *map(str, points)))
        for p in (f"{home}/.config/x/y", "~/.config/x/y"):
            assert red.text(f"{p} is") == "~/.config/x/y is" and red.value(p) == red.evidence({"kind": "path", "label": "x", "value": p})["value"] == "~/.config/x/y"
        assert red.text(f"{home}/Jones/x is") == "~/[redacted] is"
        assert (red.text(f"{home.parent}/other is") == f"{home.parent}/other is") is (home.parent not in points)


def test_a_vault_opened_in_a_programs_folder(tmp_path):
    """Cryptomator's, under ~/.local/share: its folders say which program it is, and the last one what the user called it."""
    h = make_host(tmp_path)
    vaults = f"{h.home}/.local/share/Cryptomator/mnt"
    record = f"cryptomator {vaults}/{NAME} fuse.cryptomator rw 0 0\nportal {h.home}/.cache/doc fuse.portal rw 0 0\ntmpfs {h.home}/.cache/mozilla tmpfs rw 0 0\n"
    red = report.Redactor(make_host(tmp_path, files={"/proc/mounts": record}))
    for p in (f"{vaults}/{NAME}", f"{vaults}/{NAME}/x/y"):
        assert red.text(f"{p} is open") == "~/.local/share/Cryptomator/mnt/[redacted] is open"
        assert red.evidence({"kind": "path", "label": "x", "value": p})["value"] == "~/.local/share/Cryptomator/mnt/[redacted]"
    assert red.value("~/.local/share/Cryptomator/mnt") == "~/.local/share/Cryptomator/mnt"
    for p in ("~/.cache/doc/x", "~/.cache/mozilla/x"):
        assert red.value(p) == p


# ------------------------------------------------------------------ what a fresh look at that found

def elsewhere(tmp_path, home: bool, mounted: bool):
    """A computer whose ~/Documents, or whole home, is a link onto a disk at DATA; and a folder in it of an awkward name."""
    data = tmp_path.resolve() / "data"
    real = data / "homes/alice" if home else data / "docs"
    (real / "Taxes, PrivateClient & Co").mkdir(parents=True)
    h = make_host(tmp_path / "c", files={"/proc/mounts": f"/dev/sdb1 {data} ext4 rw 0 0\n" if mounted else "", "/etc/fstab": ""})
    at = h.home if home else h.home / "Documents"
    if at.exists():
        at.rmdir()
    at.parent.mkdir(parents=True, exist_ok=True)
    at.symlink_to(real)
    return report.Redactor(h), real


@pytest.mark.parametrize("home", [True, False])
@pytest.mark.parametrize("mounted", [True, False])
def test_what_is_home_is_home_by_the_way_through_a_drive(tmp_path, home, mounted):
    """The Trash is a link to a folder in it, say. What is there is looked up by its whole name, which nothing on a drive is."""
    red, real = elsewhere(tmp_path, home, mounted)
    p = f"{real}/Taxes, PrivateClient & Co"
    assert red.text(f"~/.local/share/Trash is a link (to {p}), so nothing in it") == "~/.local/share/Trash is a link (to ~/[redacted]), so nothing in it"
    assert red.value(p) == red.evidence({"kind": "path", "label": "In", "value": p})["value"] == "~/[redacted]" and red.text(f"rm '{p}/x'") == "rm '~/[redacted]'"
    if home:
        for said in (red.text(f"{real}/.config/kdeglobals is read"), red.value(f"{real}/.config/kdeglobals") + " is read"):
            assert said == "~/.config/kdeglobals is read"
    elif mounted:
        assert red.text(f"{real.parent}/other/x is there").endswith("/[drive]/[redacted] is there")


@pytest.mark.parametrize("name", ["Fotos [PrivateClient]", "100% PrivateClient", "PrivateClient {old}", "PrivateClient", 'My "PrivateClient"', "PrivateClient\\x*?"])
def test_a_drive_in_a_line_of_the_apps_own_rule(cat, tmp_path, name):
    """There a name is written so that systemd reads it as it is."""
    where = f"/data/{name}/Screenshots"
    line = expiry_line(tmpfiles_path(where), 30)
    record = {"kind": "file", "path": "/home/alice/x.conf", "display": "~/.config/x.conf", "backup": None, "mode": None, "after_sha": "x", "text": f"Delete everything in {where}",
              "lines": [f"+ {line}"]}
    entries = [{"id": "e1", "check_id": "desk.screenshots", "title": "It", "applied": 1.0, "state": "applied", "records": [record]}]
    h = make_host(tmp_path, files={"/proc/mounts": "/dev/sdb1 /data/{} ext4 rw 0 0\n".format(name.replace("\\", "\\134").replace(" ", "\\040")), "/etc/fstab": ""})
    out = report.export_all(None, cat, entries, {}, "text", h, True)
    assert NAME not in out and "/[drive]/[redacted]" in out and "- - - cmM:30d" in out


@pytest.mark.parametrize("label", ["Taxes, PrivateClient", NAME, "Jones (PrivateClient)"])
@pytest.mark.parametrize("open_now", [True, False])
def test_a_vault_that_didnt_answer(tmp_path, label, open_now):
    vault = f"{make_host(tmp_path).home}/.local/share/Cryptomator/mnt/{label}"
    h = make_host(tmp_path, files={"/proc/mounts": f"x {vault} fuse.cryptomator rw 0 0\n".replace(label, label.replace(" ", "\\040")) if open_now else "", "/etc/fstab": ""})
    raw = {"results": {"enc.x": {"id": "enc.x", "status": "unknown", "summary": "", "evidence": [], "notes": [
        {"kind": "limitation", "title": "A network share didn't answer", "text": gone_note(h.display(Path(vault))), "related": []}]}}}
    assert report.Redactor(h).report(raw)["results"]["enc.x"]["notes"][0]["text"] == gone_note("~/.local/share/Cryptomator/mnt/[redacted]")


def test_a_folder_shared_with_the_host_that_is_gone_by_now(tmp_path):
    shared_with = [{"kind": "path", "label": "Folder shared with the host", "value": f"{top}/{NAME}"} for top in ("/srv", "/home/bob")]
    raw = {"results": {}, "context": {"values": {"virtualization": {"value": "kvm", "note": "", "evidence": shared_with}}}}
    assert NAME not in json.dumps(report.Redactor(make_host(tmp_path)).report(raw))


def test_the_mount_table_is_split_at_spaces_and_tabs_alone(tmp_path):
    names = [f"Private{c}Client" for c in "\u00a0\u3000\u0085\u2028"]
    red = report.Redactor(make_host(tmp_path, files={"/proc/mounts": "".join(f"/dev/sdb1 /srv/archive/{n} ext4 rw 0 0\n" for n in names), "/etc/fstab": f"\t//nas/x  \t/data/{NAME}\tcifs\n"}))
    for p in [*(f"/srv/archive/{n}" for n in names), f"/data/{NAME}"]:
        assert "Client" not in red.text(f"{p} isn't encrypted") and "Client" not in red.value(p), p


def test_a_folder_that_begins_as_one_of_the_systems_does(tmp_path):
    points = [f"/library/{NAME}", f"/libraries/{NAME}"]
    red = report.Redactor(computer(tmp_path, *points, "/lib64", "/libexec", "/lib/x"))
    assert [red.text(f"{p}/x is") for p in points] == ["/[drive]/[redacted] is"] * 2
    for p in ("/lib64", "/libexec/y", "/lib/x"):
        assert red.text(f"{p} is") == f"{p} is"


def test_the_name_a_volume_is_opened_under(tmp_path):
    """/dev/mapper/NAME, where somebody chose it: what an installer or a program calls one says nothing of anybody."""
    own = ["luks-0a1b2c3d-1111-2222-3333-444455556666", "vgmint-root", "ubuntu--vg-ubuntu--lv", "cryptroot", "veracrypt1", "backup_2", "fedora-home"]
    h = make_host(tmp_path, files={"/etc/crypttab": f"# <name>\n{NAME} UUID=1-2 none luks\ncryptswap /dev/sda3 /dev/urandom swap\n",
                                   **{f"/sys/class/block/dm-{i}/dm/name": n + "\n" for i, n in enumerate([*own, "Smith_disk"])}})
    red = report.Redactor(h)
    assert red.value(f"rsync on encrypted {NAME}") == "rsync on encrypted [redacted]" and red.text("Its header (/dev/mapper/Smith_disk) is") == "Its header (/dev/mapper/[redacted]) is"
    for n in own[1:]:
        assert red.text(f"{n} is open, and swap on cryptswap") == f"{n} is open, and swap on cryptswap"


@pytest.mark.parametrize("name", ["sda3_crypt", "sdab_crypt", "nvme0n1p3_crypt", "vda5_crypt", "rl-root", "almalinux-home", "luksroot", "md0_crypt"])
def test_an_installers_name_for_a_volume_stays(tmp_path, name):
    red = report.Redactor(make_host(tmp_path, files={"/etc/crypttab": f"{name} UUID=1-2 none luks\n"}))
    assert red.text(f"swap on {name}, /dev/mapper/{name}") == f"swap on {name}, /dev/mapper/{name}"


@pytest.mark.parametrize("name", ["private", "docker", "windows", "network", "open"])
def test_a_volume_called_by_a_word_of_the_apps(tmp_path, name):
    """"Firefox keeps a [redacted] browsing window's…": it goes where a volume is what is named, in every way the checks have, and the word stays elsewhere."""
    red = report.Redactor(make_host(tmp_path, files={"/etc/crypttab": f"{name} UUID=1-2 none luks\nJones UUID=1-3 none luks\n"}))
    for s in ("Private browsing is off, and private windows open in the same network as docker's", "/var/lib/docker/overlay2", "Docker: 3 containers", "It is open (network)"):
        assert red.text(s) == red.value(s) == s
    for s in ("/dev/mapper/{} is open", "rsync on encrypted {}", "what the swap on {} is on couldn't be read", "btrfs on unencrypted {} (Timeshift doesn't encrypt)", "zram writing back to /dev/dm-0, encrypted ({})", "{}, not encrypted",
              "{} (ext4), encrypted", "{} (TPM2, no PIN)", "{} is mounted at", "{} keyslot 3", "{}", "{}: its key file is on unencrypted storage", "Couldn't read the LUKS header of {}",
              "TRIM is passed through {}, which is the usual, acceptable trade-off.", "TRIM is passed through sda3_crypt, {}, {}, which is", "Weak key derivation on luks-1, {}.",
              "TRIM stops at {}", "Whether TRIM passes through luks-1, {} couldn't be read from /sys.",
              "sudo cryptsetup --allow-discards refresh {}", "Allow TRIM through {} (LUKS1)", "/etc/cryptsetup-keys.d/{}.key", "luks-header-{}.img"):
        assert red.text(s.replace("{}", name)) == red.value(s.replace("{}", name)) == s.replace("{}", "[redacted]"), s
    assert red.text("Jones and jones") == "[redacted] and [redacted]"                   # (a word of nobody else's, wherever it is)


def test_every_way_the_checks_name_a_volume_is_known(cat, tmp_path):
    """The same computer, its volume called by a word of the app's and by one of nobody's: a shared report has to say the same of both."""
    from conftest import make_scan, sample
    from daprivacyscanner import blockdev
    from daprivacyscanner import context as ctx
    from daprivacyscanner.checks import load_all
    from daprivacyscanner.privileged import HelperError
    from test_review_detection import ROOT_LUKS, FakeHelper

    class Shut(FakeHelper):
        def luks_dump(self, device):
            raise HelperError("no such device")
    slot = {"id": 0, "pbkdf": "pbkdf2"}
    helpers = [None, Shut(), FakeHelper({"version": 1, "tokens": [], "keyslots": [slot]}), FakeHelper({"version": 2, "tokens": [{"id": 0, "type": "systemd-tpm2", "keyslots": [1]}], "keyslots": [slot]})]
    told = {}
    for name in ("private", "Qqzz"):
        said = told[name] = []
        for n, crypt in enumerate(("none luks", "/etc/keys/x.key luks", "none luks,try-empty-password", "none luks,tpm2-device=auto")):
            for i, helper in enumerate(helpers):
                h = make_host(tmp_path / f"{name}{i}{n}", files={
                    "/etc/crypttab": f"{name} UUID=1-2 {crypt}\n", "/sys/class/block/dm-0/dm/name": name + "\n", "/sys/block/dm-0/dm/name": name + "\n",
                    "/sys/block/dm-0/queue/discard_max_bytes": "4294966784\n", "/proc/swaps": f"Filename Type Size Used Priority\n/dev/mapper/{name} partition 1000 0 -2\n",
                    "/proc/mounts": f"/dev/mapper/{name} / btrfs rw 0 0\n/dev/mapper/{name} /home btrfs rw 0 0\n"})
                h.privileged = helper
                devices = blockdev.parse_lsblk(sample("lsblk/fedora-40-btrfs-luks.json").replace(ROOT_LUKS, name))
                red = report.Redactor(h)
                found = [ctx.detect_tpm_unlock_no_pin(h, devices), ctx.detect_fde(devices, host=h)]
                for key, check in load_all().items():
                    if key.startswith("enc."):
                        try:
                            found.append(check(cat[key]).detect(make_scan(h, devices=devices)))
                        except (KeyError, OSError, AttributeError):         # (what this computer hasn't)
                            continue
                raw = [s for o in found for s in (getattr(o, "summary", ""), *(str(v) for e in o.evidence for v in (e.label, e.value)))]
                assert any(name in s for s in raw)
                said += [red.value(s) for s in raw]
    assert not any("Qqzz" in s for s in told["Qqzz"])
    assert [(a, b) for a, b in zip(told["private"], told["Qqzz"], strict=True) if a != b] == []


@pytest.mark.parametrize("luks, lvm", [("no-discards", False), ("discards", False), ("no-discards", True)])
def test_every_way_the_trim_checks_name_a_volume_is_known(cat, tmp_path, luks, lvm):
    """The same for what they say of the layers under a filesystem."""
    from daprivacyscanner.storage import Layer, stop_reason
    from test_trim_guide import CHECK, detect, host_for
    from test_trimtest import make_storage
    told = {}
    for name in ("private", "Qqzz"):
        r = tmp_path / name
        (r / "home/alice").mkdir(parents=True)
        make_storage(r, luks=luks)
        named = [p for p in r.rglob("dm/name") if not p.parent.parent.is_symlink()]
        assert named
        for p in named:
            p.write_text(name + "\n")
        h = host_for(r)
        o = detect(cat, h, fde="full")[2]
        assert cat[CHECK]
        raw = [o.summary, *(str(v) for e in o.evidence for v in (e.label, e.value)), *(n.text for n in o.notes),
               *(f"/: TRIM doesn't reach the drive ({stop_reason(Layer('dm-0', kind, name, 0), [])})" for kind in ("crypt", "lvm", "dm"))]
        assert any(name in s for s in raw)
        red = report.Redactor(h)
        told[name] = [red.value(s) for s in raw]
    assert told["private"] == told["Qqzz"] and not any("Qqzz" in s for s in told["Qqzz"])


@pytest.mark.parametrize("name", ["vdberg", "vdberg_crypt", "vdberg-root", "sdjones", "hdsmith", "sda3jones"])
def test_somebodys_name_that_begins_as_a_disks_does(tmp_path, name):
    red = report.Redactor(make_host(tmp_path, files={"/etc/crypttab": f"{name} UUID=1-2 none luks\n"}))
    assert red.text(f"/dev/mapper/{name} is open") == "/dev/mapper/[redacted] is open"


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize("top, shown", [("/mnt/Backup", "/mnt/[drive]"), ("/mnt/Backup (old)", "/mnt/[drive]"), ("/srv/archive/Jones [2]", "/srv/[drive]"), ("/data", "/[drive]"),
                                        ("/mnt/Backup\\", "/mnt/[drive]"), ("/mnt/The Joneses'", "/mnt/[drive]"), ("/mnt/Backup, 100%", "/mnt/[drive]"), ("/mnt/Backup 2 &", "/mnt/[drive]")])
def test_a_copy_of_home_on_a_drive_is_the_drives(cat, tmp_path, fmt, top, shown):
    """As rsync makes one: home was put as "~" in the middle of the path, which was then no path that the report knows, and the sentence ended at the name's comma."""
    h = computer(tmp_path, top)
    p = f"{top}{h.home}/Letters/Divorce, Jones & Co.pdf"
    entries = [{"id": "e1", "check_id": "enc.x", "title": "It", "applied": 1.0, "state": "applied", "records": [
        {"kind": "file", "path": p, "display": p, "backup": None, "mode": None, "after_sha": "x", "text": f"Change {p}"}]}]
    raw = {"started": 1.0, "context": {}, "results": {"enc.x": {"id": "enc.x", "status": "fail", "effective_severity": 5, "base_severity": 5, "severity_reason": "", "is_finding": True,
           "kind": "finding", "error": "", "summary": f"{p} can be read by every account.", "evidence": [{"kind": "path", "label": "File", "value": p}], "notes": []}}}
    for out in (report.export(raw, cat, fmt, h, True), report.export_all(None, cat, entries, {}, fmt, h, True)):
        assert not any(w in out for w in ("Jones", "Divorce", "Letters")) and f"{shown}/[redacted]" in out, out


def test_a_copy_of_home_in_a_programs_folder(tmp_path):
    red = report.Redactor(make_host(tmp_path))
    p = f"{red.home}/.local/share/backup{red.home}/Letters/Jones.pdf"
    assert red.text(f"{p} is") == "~/.local/share/backup/[redacted] is" and red.evidence({"kind": "path", "label": "In", "value": p})["value"] == "~/.local/share/backup/[redacted]"
    # and home itself where a path starts, whatever is before that
    for before in ("", "'", "(", "+", "file://", "--bind=", "x:", "nas:"):
        assert red.text(f"{before}{red.home}/.config/x").startswith(f"{before}~/.config/x"), before


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize("before", ["", "„", "»", "«", "‹", "*", "•", "–", "—", "…", "→", "?", "$", "^", "[1]", "(a)", "{x}", "100%", "（", "：", "“", "’", "\u200b", "+", "@", "=-", "EnvironmentFile=-", "file://",
                                    "sftp://nas", "/timeshift/snapshots/2026-12-01_10-00-01/localhost", "/opt/backup", "/srv/backup (old)", "/proc/12/root", "nas:", "backup"])
def test_home_and_every_copy_of_it(cat, tmp_path, fmt, before):
    """What is below it is as private wherever it is, and by whatever another computer or a backup calls the folders above it: in a note of the user's, a change of History's and evidence."""
    h = make_host(tmp_path)
    p = f"{before}{h.home}/Divorce Jones/letter to B, Smith (2).odt"
    shown = f"Kept: {before}{h.home}/Divorce Jones/letter.odt is needed"
    evidence = [{"kind": "path", "label": "In", "value": p}] if before[:1] in ("", "/") else []
    raw = {"started": 1.0, "context": {}, "results": {"enc.root": {"id": "enc.root", "status": "fail", "effective_severity": 5, "base_severity": 5, "severity_reason": "", "is_finding": True, "kind": "finding",
           "error": "", "summary": f"{p} can be read by every account." if evidence else "x", "evidence": evidence, "notes": []}}}
    entries = [{"id": "e1", "check_id": "enc.x", "title": "It", "applied": 1.0, "state": "applied", "records": [
        {"kind": "file", "path": p, "display": p, "backup": None, "mode": None, "after_sha": "x", "text": f"Change {p}"}]}] if evidence else []
    out = report.export_all(raw, cat, entries, {"enc.root": {"note": shown, "at": 1.0, "severity": 5}}, fmt, h, True)
    assert not any(w in out for w in ("Jones", "Divorce", "letter", "Smith")), out
    assert "[redacted] is needed" in out and str(h.home) not in out


@pytest.mark.parametrize("top", ["HOME", "~", "HOME/.local/share/x", "HOME/.config/x", "/opt", "/mnt"])
@pytest.mark.parametrize("folder", ["Old laptop (Jones)", "Backup [Jones]", "Jones 100%", "Jones!", "Jones who?", "Jones & Co (2)", "Jones…", "Jones 'n' Co", "The Joneses'"])
@pytest.mark.parametrize("how", ["summary", "item", "value", "label"])
def test_an_old_home_put_whole_into_a_folder(tmp_path, top, folder, how):
    """Its folder's name went only up to the mark it ends in, home being a path's start after that. At /opt what the folder is called stays (nothing says that it is a drive's or the user's)."""
    h = make_host(tmp_path)
    p = f"{top.replace('HOME', str(h.home))}/{folder}{h.home}/Divorce/letter.odt"
    r = {"id": "enc.x", "status": "fail", "summary": "x", "evidence": [], "notes": []}
    r.update({"summary": {"summary": f"{p} can be read by every account."}, "item": {"items": [p]}, "value": {"evidence": [{"kind": "value", "label": "Files", "value": p}]},
              "label": {"evidence": [{"kind": "value", "label": p, "value": "3"}]}}[how])
    out = json.dumps(report.Redactor(h).report({"results": {"enc.x": r}}), ensure_ascii=False)
    assert "Divorce" not in out and "letter" not in out and ("Jones" not in out or top == "/opt"), out


@pytest.mark.parametrize("s, end", [("rm -r -- '{}/.cache/x' && echo done", "/.cache/x' && echo done"), ('"{}/.ssh/id_ed25519" can be read by every account.', '/.ssh/id_ed25519" can be read by every account.'),
                                    ("'{}/a.txt' was changed since the scan", "/[redacted]' was changed since the scan"), ("Run 'x', then chmod 700 '{}/a.txt' then log out", "/[redacted]' then log out"),
                                    ("Jones' folder {}/a.txt is there", "/[redacted] is there")])
@pytest.mark.parametrize("folder", ["/srv/backup", "/srv/old backup"])
def test_what_follows_a_quoted_copy_of_home_stays(tmp_path, folder, s, end):
    h = make_host(tmp_path)
    assert report.Redactor(h).text(s.format(folder + str(h.home))).endswith(end)


@pytest.mark.parametrize("at", ["{home}/.local/share/x/Old files (2)", "/mnt/Backup/.config/x/Old files (2)", "/timeshift/localhost{home}/.config/x/Old files (2)"])
def test_what_comes_after_a_path_that_is_known(tmp_path, at):
    """Redacted whole first, it was then taken for one that goes on up to the next path's bracket, and what was left of that was no path any more."""
    h = make_host(tmp_path)
    p, q = at.format(home=h.home), f"{h.home}/Pictures/Divorce (Jones)/a.jpg"
    red = report.Redactor(h)
    red.add_paths({"results": {"x": {"evidence": [{"kind": "path", "label": "In", "value": p}]}}})
    for quote in ("'", '"', "“"):
        told = red.text(f"What is in {p} is kept. {quote}{q}{'”' if quote == '“' else quote} isn't")
        assert "[redacted] is kept. " + quote + "~/[redacted]" in told and "Jones" not in told, told


def test_a_drive_mounted_in_a_copy_of_home(tmp_path):
    """It is that drive, in a list of what couldn't be read too."""
    h = make_host(tmp_path)
    at = f"/srv/backup{h.home}/Jones"
    raw = {"results": {"enc.x": {"id": "enc.x", "status": "fail", "summary": f"{at}: not read", "items": [f"{at}: not read"], "notes": [], "evidence": [
        {"kind": "path", "label": "Not encrypted", "value": at}, {"kind": "value", "label": f"{at}: not read", "value": "3"}]}}}
    r = report.Redactor(h).report(raw)["results"]["enc.x"]
    assert r["summary"] == r["items"][0] == r["evidence"][1]["label"] == "/srv/[drive]: not read" and r["evidence"][0]["value"] == "/srv/[drive]"


@pytest.mark.parametrize("home", ["/", "//", "/root", "/home"])
def test_a_home_that_is_no_accounts_own(cat, tmp_path, home):
    """An account of a service's can have "/": the export never ended."""
    h = make_host(tmp_path)
    h.home, h.environ = Path(home), {**h.environ, "HOME": home}
    red = report.Redactor(h)
    for s in ("/etc/ssh/sshd_config is open", "In /var/lib/x, 3 items", "rm -r '/srv/a b'", "/", "//", "", "~/", "'"):
        assert red.text(s) == s, s
    raw = {"results": {"enc.root": {"id": "enc.root", "status": "fail", "summary": "/etc/x is open", "evidence": [{"kind": "path", "label": "In", "value": "/etc/x"}], "notes": []}}}
    assert "/etc/x is open" in report.export_all(raw, cat, [], {}, "json", h, True)


def test_what_programs_have_in_a_copy_of_home_stays_readable(tmp_path):
    """As in home itself; and one that begins like home isn't it."""
    red = report.Redactor(make_host(tmp_path))
    at = f"/timeshift/localhost{red.home}"
    told = red.text(f'{at}/.config/app/x.conf and "{at}/.config/My things/a b" and {at}/Letters/Jones.pdf is there')
    here = told[:told.index("/.config")]
    assert told == f'{here}/.config/app/x.conf and "{here}/.config/[redacted]" and {here}/[redacted] is there' and here.endswith("/home/[redacted]")
    assert red.text(f"/usr/share{red.home}smith/x is") == f"/usr/share{red.home}smith/x is"


@pytest.mark.parametrize("before", ["", "/timeshift/snapshots/2026-12-01/localhost", "sftp://nas", "/srv/backup", "/proc/12/root", "EnvironmentFile=-", "…"])
def test_a_login_of_two_letters_goes_from_a_copy_too(tmp_path, before):
    """It is looked for in no words, being too short, but in the folders that are called by a login."""
    h = make_host(tmp_path, files={"/etc/passwd": "jo:x:1000:1000::/home/jo:/bin/bash\nbo:x:1001:1001::/home/bo:/bin/bash\n"})
    h.home, h.environ = Path("/home/jo"), {**h.environ, "HOME": "/home/jo", "USER": "jo", "LOGNAME": "jo"}
    red = report.Redactor(h)
    for name in ("jo", "bo"):
        p = f"{before}/home/{name}/.config/x"
        for out in (red.text(f"{p} is"), red.value(p), red.evidence({"kind": "path", "label": "In", "value": p})["value"]):
            assert f"/{name}/" not in out and "/.config/x" in out, out


@pytest.mark.parametrize("folder", [".cache", ".config", ".local", ".var/app", ".local/share/Steam"])
def test_a_programs_folder_on_a_filesystem_of_its_own(tmp_path, folder):
    """That it isn't encrypted is said of it, as of every filesystem that isn't: it is no vault of the user's for that, and what is in it stays readable."""
    h = make_host(tmp_path)
    raw = {"context": {"values": {"fde": {"value": "none", "note": "", "evidence": [{"kind": "path", "label": "Not encrypted", "value": f"{h.home}/{folder}"}]}}},
           "results": {"desk.x": {"id": "desk.x", "status": "fail", "summary": f"Thumbnails are kept in {h.home}/{folder}/thumbnails", "evidence": [
               {"kind": "path", "label": "In", "value": f"{h.home}/{folder}/thumbnails/normal"}], "notes": []}}}
    r = report.Redactor(h).report(raw)["results"]["desk.x"]
    assert r["summary"] == f"Thumbnails are kept in ~/{folder}/thumbnails" and r["evidence"][0]["value"] == f"~/{folder}/thumbnails/normal"


def test_a_drive_that_was_mounted_in_a_hidden_folder(tmp_path):
    """Known by the report alone, once it is unplugged."""
    h = make_host(tmp_path)
    v = f"{h.home}/.vaults/Jones"
    raw = {"results": {"enc.x": {"id": "enc.x", "status": "fail", "summary": f"{v} isn't encrypted", "evidence": [{"kind": "path", "label": "sdb1 is mounted at", "value": v}], "notes": []}}}
    r = report.Redactor(h).report(raw)["results"]["enc.x"]
    assert r["summary"] == "~/.vaults/[redacted] isn't encrypted" and r["evidence"][0]["value"] == "~/.vaults/[redacted]"


def test_a_long_history_doesnt_take_long(tmp_path, monkeypatch):
    """The paths it names were put into one pattern again for every text: a minute for some thousand of them."""
    made = []
    any_of = report._any_of
    monkeypatch.setattr(report, "_any_of", lambda paths: (made.append(1), any_of(paths))[1])
    red = report.Redactor(computer(tmp_path, "/tank"))
    red.add_drives(f"/tank/Jones {i}/x" for i in range(500))
    red.add_homes(f"{red.home}/Jones {i}/x" for i in range(500))
    begun = len(made)
    for i in range(500):
        assert red.text(f"In /tank/Jones {i}/x and ~/Jones {i}/x") == "In /[drive]/[redacted] and ~/[redacted]"
    assert len(made) == begun <= 3
