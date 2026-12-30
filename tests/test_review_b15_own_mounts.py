"""The review of 9a60707, on a shared report: a drive's name goes wherever it is mounted, by what is known to be mounted there, now or when the report was made; and the system's own
folders, and those nobody mounted anything at, stay readable."""

from __future__ import annotations

import json

import pytest
from conftest import make_host
from daprivacyscanner import report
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
