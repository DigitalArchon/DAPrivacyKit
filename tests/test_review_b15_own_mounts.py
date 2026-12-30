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
