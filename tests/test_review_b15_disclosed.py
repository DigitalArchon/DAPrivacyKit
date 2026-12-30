"""The review of 43020bf, on what a shared report and a cleaned copy still said: a drive's label past its first comma, a company's domain that ends as a country's
shared ones do, and an address in the attribute that microdata has it in for that element."""

from __future__ import annotations

import json
import os

import pytest
from conftest import detect, ev, make_host, make_scan
from daprivacyscanner import context, report, server
from daprivacyscanner.checks import network as N
from daprivacyscanner.checks.guides import expiry_line, tmpfiles_path
from daprivacyscanner import fix as F
from daprivacyscanner.history import LastReport
from daprivacyscanner.model import Status
from daprivacyscanner.paths import PathResolver
from daprivacyscanner.remote import gone_note
from daprivacyscanner.runner import Runner
from daprivacyscanner.tools import metadata as M
from daprivacyscanner.tools import transfer as T
from fastapi.testclient import TestClient
from test_browser_sandbox import host, installed_tor, old, own_locks  # noqa: F401 - the fixtures
from test_context import devices
from test_online import H
from test_review_b15_authors import tools
from test_review_b15_books import book, page
from test_review_b15_lookups import CHECKS, STUB, domains, resolving, said
from test_review_b15_mail import MAIL, found

# ------------------------------------------------------------------ a drive's label, whatever is in it

LABELS = ["Backup,PrivateClient", "Backup, PrivateClient", "Backup (PrivateClient)", "Backup: PrivateClient", "backup privateclient's things", "a; privateclient",
          "(privateclient) old", "Fotos 2024, privateclient & co.", "x] [privateclient", "privateclient", "Taxes\tPrivateClient", 'the "privateclient" one', "a%privateclient\\040"]
PLACES = ["/mnt/{}", "/media/alice/{}", "/run/media/alice/{}", "/media/{}"]


def partial(cat, tmp_path, where):
    """A real scan's report, of a computer with a drive there that isn't encrypted."""
    host = make_host(tmp_path)                                          # noqa: F811
    shown = devices("debian-12-partial.json")
    for d in shown:
        d.mountpoints = [where if m == "/srv/data" else m for m in d.mountpoints]
    raw = Runner(cat, host).scan(only=[]).to_dict()
    raw["context"]["values"]["fde"] = context.detect_fde(shown).to_dict()
    return host, raw


def shared(cat, host, raw, entries=(), redact=True):                    # noqa: F811
    """Every way a report leaves the app, as the bytes that are saved."""
    return [f(fmt) for fmt in ("text", "json") for f in (lambda fmt: report.export(raw, cat, fmt, host, redact),
                                                         lambda fmt: report.export_all(raw, cat, list(entries), {}, fmt, host, redact))]


@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize("label", LABELS)
def test_a_drives_label_goes_whole(cat, tmp_path, label, place):
    """The reader of sentences ended it at its first comma, bracket, colon or word in small letters."""
    where = place.format(label)
    host, raw = partial(cat, tmp_path, where)                           # noqa: F811
    assert any(where in json.loads(x)["report"]["context"]["values"]["fde"]["evidence"][-1]["value"] for x in shared(cat, host, raw, redact=False) if x.startswith("{"))
    # told of in every other field too, as the sentences do that name it
    raw["results"]["enc.trim_off"] = {
        "id": "enc.trim_off", "status": "fail", "effective_severity": 5, "base_severity": 5, "severity_reason": f"{where}: base", "is_finding": True, "kind": "finding",
        "summary": f"{where}: TRIM never runs (no discard), and {where} is not encrypted.", "error": f"at {where}!", "no_fix": f"not on {where}",
        "evidence": [{"kind": "value", "label": where, "value": "never trimmed"}, {"kind": "value", "label": "Where", "value": f"{where}: no"}],
        "notes": [{"kind": "risk", "title": f"{where} isn't trimmed", "text": f"What is on {where}, and in {where}/x, stays.", "related": []}], "items": [where, f"{where}/x"]}
    raw["context"]["values"]["fde"]["notes"] = [{"kind": "info", "title": f"On {where}", "text": f"It is {where}.", "related": []}]
    raw["context"]["values"]["fde"]["note"] = f"whether {where} is couldn't be told"
    raw["changes"] = {"new_items": {"enc.trim_off": [where]}}
    raw["undone"] = [{"check_id": "enc.trim_off", "title": f"Trim {where}", "severity": 5, "applied": 1, "undone_since": 2, "changed_back": [f"{where} in /etc/fstab"]}]
    entries = [{"id": "e1", "check_id": "enc.trim_off", "title": f"Trim {where}", "applied": 1.0, "state": "applied",
                "records": [{"kind": "delete", "path": f"{where}/.Trash-1000", "text": f"Delete {where}/.Trash-1000"}]}]
    last = LastReport(PathResolver(host.home, host.environ))
    last.save(raw)
    for kept in (raw, last.load()):
        for out in shared(cat, host, kept, entries):
            assert "privateclient" not in out.lower(), [x for x in out.splitlines() if "privateclient" in x.lower()]
            assert "[drive]" in out


def test_and_what_isnt_one_stays(cat, tmp_path):
    host = make_host(tmp_path, files={"/proc/mounts": "/dev/sr0 /media/cdrom iso9660 ro 0 0\n/dev/sdb1 /mnt/My\\040old\\040disk ext4 rw 0 0\n",       # noqa: F811
                                      "/etc/fstab": "# /dev/sdz1 /mnt/never ext4\nUUID=1 /mnt/tax-2024,jones ext4 noauto 0 0\n"})
    red = report.Redactor(host)
    assert red.text("/media/cdrom and /mnt/My old disk/x are read, /mnt/tax-2024,jones not") == "/media/cdrom and /mnt/[drive]/[redacted] are read, /mnt/[drive] not"
    assert red.text("/mnt/a, /mnt/b and /mnt/c: 3 of them") == "/mnt/[drive], /mnt/[drive] and /mnt/[drive]: 3 of them"
    assert red.text("on /mnt/Tax 2024 is something") == "on /mnt/[drive] is something" and red.value("/mnt/a (b), /mnt/c") == "/mnt/[drive], /mnt/[drive]"
    assert red.value("/srv/data") == "/srv/data" and red.value("/mnt") == "/mnt"
    # below it, the names somebody gave go as they do under home, and what a program made is said
    for below, left in (("/Jones, Bob/taxes", "/[redacted]"), ("/.Trash-1000", "/.Trash-1000"), ("/.Trash-1000/files/Bob's", "/.Trash-1000/files/[redacted]")):
        assert red.evidence({"kind": "path", "label": "In", "value": f"/mnt/x (y){below}"})["value"] == f"/mnt/[drive]{left}"


def nas(tmp_path, *points, fstab=""):
    return make_host(tmp_path, files={"/proc/mounts": "".join(f"//nas/x {p.replace(' ', chr(92) + '040')} cifs rw 0 0\n" for p in points), "/etc/fstab": fstab})      # noqa: F811


def test_a_share_in_a_folder_of_them_goes_whole(cat, tmp_path):
    """/mnt/nas/PrivateClient: its first folder went, and its own name stayed, in every sentence that told of it."""
    where = "/mnt/nas/PrivateClient"
    host = nas(tmp_path, where, "/mnt/nas", "/media/Disks", "/media/Disks/PrivateClient", fstab=f"//nas/y {where} Two/ cifs 0 0\n//nas/y /mnt/disks/2/PrivateClient/ cifs 0 0\n")
    red = report.Redactor(host)
    for words, left in ((f"whether {where} is couldn't be told", "whether /mnt/[drive] is couldn't be told"),
                       (f"the trash in {where}/.Trash-1000/files", "the trash in /mnt/[drive]/.Trash-1000/files"),
                       ("/mnt/disks/2/PrivateClient: 3 items", "/mnt/[drive]: 3 items"),
                       ("In /media/Disks/PrivateClient and /media/Disks", "In /media/[redacted]/[drive] and /media/[drive]")):
        assert red.text(words) == left
    assert red.evidence({"kind": "path", "label": "In", "value": where})["value"] == "/mnt/[drive]"
    assert red.evidence({"kind": "path", "label": "In", "value": where + "/Jones/x"})["value"] == "/mnt/[drive]/[redacted]"
    # emptied since, and not mounted any more: History's record has the path from start to end, its sentence is the same one
    (tmp_path / "gone").mkdir()
    gone = nas(tmp_path / "gone")
    entries = [{"id": "e1", "check_id": "enc.trash", "title": "Empty the trash", "applied": 1.0, "state": "applied", "records": [
        {"kind": "delete", "label": "the trash", "root": f"{where} & Son/.Trash-1000/files", "deleted": 3, "text": f"Deleted 3 items (1.2 MB) of the trash in {where} & Son/.Trash-1000/files"}]}]
    for fmt in ("text", "json"):
        out = report.export_all(None, cat, entries, {}, fmt, gone, True)
        assert "PrivateClient" not in out and "Son" not in out and "of the trash in /mnt/[drive]/.Trash-1000/files" in out      # (a drive's top, by its trash)


def test_another_drives_name_that_begins_the_same_goes_whole(tmp_path):
    red = report.Redactor(nas(tmp_path, "/media/alice/Backup", "/mnt/backup"))
    for words, left in (("The other, /media/alice/Backup PrivateClient 2024, is in the safe", "The other, /media/[redacted]/[drive], is in the safe"),
                       ("the copy on /mnt/backup-privateclient is encrypted", "the copy on /mnt/[drive] is encrypted"),
                       ("/mnt/backup.privateclient/x is", "/mnt/[drive]/[redacted] is"), ("in /mnt/backup2 PrivateClient", "in /mnt/[drive]"),
                       ("see /media/alice/Backup (PrivateClient)/x", "see /media/[redacted]/[drive]/[redacted]"),
                       # and what a sentence says of the drive itself stays
                       ("/mnt/backup (ext4) isn't encrypted", "/mnt/[drive] (ext4) isn't encrypted"), ("/mnt/backup: 3 items", "/mnt/[drive]: 3 items"),
                       ("/mnt/other (ext4) isn't encrypted", "/mnt/[drive] isn't encrypted"), ("(exfat, at /mnt/other)", "(exfat, at /mnt/[drive])")):
        assert red.text(words) == left


def test_the_names_below_a_drive_go_in_a_sentence_as_under_home(tmp_path):
    red = report.Redactor(nas(tmp_path, "/media/alice/Backup"))
    for words, left in (("Unencrypted Déjà Dup volumes in /media/alice/Backup/Jones family", "Unencrypted Déjà Dup volumes in /media/[redacted]/[drive]/[redacted]"),
                       ("'/media/alice/Backup/Jones, Bob' and /mnt/x/Jones on /dev/sdb1", "'/media/[redacted]/[drive]/[redacted]' and /mnt/[drive]/[redacted] on /dev/sdb1"),
                       ("Files in /mnt/x/.Trash-1000/files/jones.pdf are", "Files in /mnt/[drive]/.Trash-1000/files/[redacted] are"),
                       ("/mnt/x/ and /mnt/x/.config/app/x.db", "/mnt/[drive]/ and /mnt/[drive]/.config/app/x.db"),
                       # (two of them and nothing else: the second was taken for a folder on the first)
                       ("/mnt/x and /mnt/Jones", "/mnt/[drive] and /mnt/[drive]"), ("/mnt/x Y/Bob to /mnt/Jones 2", "/mnt/[drive]/[redacted] to /mnt/[drive]")):
        assert red.text(words) == left
        assert red.text(left.replace("[redacted]/[drive]", "alice/[drive]")) == left        # (told twice, as a saved report's can be)
    # a path the report names is known from start to end, whatever words are in it
    red.add_drives(["/mnt/x/What Jones has and owes: 3"])
    assert red.text("It is in /mnt/x/What Jones has and owes: 3, and stays.") == "It is in /mnt/[drive]/[redacted], and stays."


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads it all the same")
def test_an_fstab_that_only_root_reads_stops_no_export(cat, tmp_path):
    """It can hold a share's password, and be closed to everybody else for that: every redacted export was an error."""
    host = nas(tmp_path, "/mnt/nas/PrivateClient", fstab="//nas/x /mnt/other cifs password=x 0 0\n")
    host.sys_path("/etc/fstab").chmod(0)
    with TestClient(server.create_app("t", cat, make_host=lambda: host)) as c:
        c.post("/api/scan", headers=H).raise_for_status()
        r = c.get("/api/export?redact=1", headers=H)
        assert r.status_code == 200 and "(redacted)" in r.text
    assert report.Redactor(host).text("/mnt/nas/PrivateClient") == "/mnt/[drive]"


def test_a_drive_that_cant_be_told_of_is_said_by_itself():
    """Its mount point was in one value with the device it is on, which no reader could take apart again."""
    shown = devices("debian-12-partial.json")
    got = context.detect_fde([d for d in shown if d.mountpoints != ["/srv/data"]]).to_dict()
    assert all(e["kind"] == "path" for e in got["evidence"] if "couldn't be read" in e["label"])


# ------------------------------------------------------------------ whose a domain is

@pytest.mark.parametrize("domain, everybodys", [("com", True), ("de", True), ("co.uk", True), ("com.au", True), ("go.jp", True), ("ac.at", True), ("org.nz", True), ("gob.mx", True),
                                                ("or.kr", True), ("ne.jp", True), ("go.de", False), ("go.fi", False), ("co.de", False), ("ac.de", False), ("or.uk", False),
                                                ("gov.de", False), ("edu.de", False), ("ne.uk", False), ("acme.de", False), ("ai.de", False), ("co", True), ("acme", False), ("co.uk.acme", False)])
def test_whose_an_ending_is(domain, everybodys):
    """Every go.CC was taken for one that a country's sites share: go.de is a company's, and stayed in a report that is shared."""
    assert N.anybodys_sites(domain) is everybodys and N.somebodys(domain) is not everybodys


@pytest.mark.parametrize("domain", ["go.de", "go.fi", "co.de", "ac.fi"])
def test_a_companys_two_words_go_from_what_is_shared(cat, tmp_path, domain):
    host = resolving(tmp_path, STUB, domains("~" + domain))             # noqa: F811
    raw = Runner(cat, host).scan(only=[*CHECKS]).to_dict()
    last = LastReport(PathResolver(host.home, host.environ))
    last.save(raw)
    assert all(domain in x for x in shared(cat, host, raw, redact=False))
    for kept in (raw, last.load()):
        assert not any(domain in x for x in shared(cat, host, kept))
    # a domain one may know: the lookups under it go elsewhere, not everybody's
    assert said(cat, host)[0].status is Status.WARN


@pytest.mark.parametrize("domain", ["com", "co.uk"])
def test_and_what_everybody_has_stays_and_is_a_leak(cat, tmp_path, domain):
    host = resolving(tmp_path, STUB, domains("~" + domain))             # noqa: F811
    raw = Runner(cat, host).scan(only=[*CHECKS]).to_dict()
    assert all(f"under {domain}" in x or domain in x for x in shared(cat, host, raw))
    assert said(cat, host)[0].status is Status.FAIL


# ------------------------------------------------------------------ microdata, by the element it is on (HTML, 5.2.4)

VALUES = {"meta": "content", "audio": "src", "embed": "src", "iframe": "src", "img": "src", "source": "src", "track": "src", "video": "src", "a": "href", "area": "href",
          "link": "href", "object": "data", "data": "value", "meter": "value"}


def said_by(element, attribute, prop="url", value=MAIL):
    return page("", f'<div itemscope="" itemtype="https://schema.org/Book"><div itemprop="publisher" itemscope=""><{element} itemprop="{prop}" {attribute}="{value}">x</{element}></div></div>')


@pytest.mark.parametrize("element, attribute", VALUES.items())
def test_an_address_is_found_where_that_element_has_it(tmp_path, element, attribute):
    assert found(tmp_path, said_by(element, attribute), "intro.xhtml") == ([MAIL], "")
    company = said_by(element, attribute).replace('itemprop="publisher" itemscope=""', 'itemprop="publisher" itemscope="" itemtype="https://schema.org/Organization"')
    assert found(tmp_path, company, "intro.xhtml") == ([], "")
    assert found(tmp_path, said_by(element, attribute, value="https://longbooks.example/about"), "intro.xhtml") == ([], "")


@pytest.mark.parametrize("text, who", [
    ('<data itemprop="author" content="Unknown" value="Jane Doe">x</data>', "Jane Doe"), ('<data itemprop="author" value="Jane Doe"/>', "Jane Doe"),
    ('<object itemprop="author" data="mailto:jane@example.org">x</object>', "mailto:jane@example.org"),
    ('<p itemprop="publisher" itemscope=""><data itemprop="sameAs" value="@jane@social.example"/></p>', "@jane@social.example"),
    ('<div rel="publisher"><object data="mailto:jane@example.org">x</object></div>', "mailto:jane@example.org"),
    ('<ol><li itemprop="position" value="3">x</li></ol>', None), ('<p itemprop="publisher" itemscope=""><meter itemprop="rating" value="4">4 of 5</meter></p>', None),
    ('<p itemprop="publisher" itemscope=""><object itemprop="logo" data="logo@2x.png">x</object></p>', None),
    ('<object data="https://social.example/@jane/embed.svg">x</object>', None)])
def test_what_else_is_in_those(tmp_path, text, who):
    assert found(tmp_path, page("", text), "intro.xhtml") == ([who] if who else [], "")


WAYS = {"data": (said_by("data", "value"), False), "object": (said_by("object", "data"), False), "a link": (said_by("a", "href"), False),
        "only a word": (page("", '<p itemprop="publisher">Long Books</p>'), True)}


@pytest.mark.parametrize("how", WAYS)
def test_no_cleaned_copy_with_one_is_called_clean(host, how):           # noqa: F811
    """Remove metadata, the Outbox and what is staged for a browser: the same file, and the same answer."""
    text, clean = WAYS[how]
    installed_tor(host)
    T.prepare(host, "tor-browser")
    tools(host)
    for folder in ("Outbox", "papers"):
        (host.home / folder).mkdir(exist_ok=True)
        (host.home / folder / "a.epub").write_bytes(book(text, "OPS/intro.xhtml"))
    old(host.home / "Outbox/a.epub")
    run = M.clean_many(host, M.collect([host.home / "papers"]).files).to_dict(host)
    out = M.run_outbox(host)
    assert (run["cleaned"], len(out.cleaned), len(out.not_cleaned)) == ((1, 1, 0) if clean else (0, 0, 1))
    if clean:
        assert T.add(host, "tor-browser", host.home / "papers/a.epub", clean=True)["cleaned"]
    else:
        with pytest.raises(T.TransferError, match="so it wasn't added"):
            T.add(host, "tor-browser", host.home / "papers/a.epub", clean=True)
        assert list(T.uploads_dir(host, "tor-browser").iterdir()) == []


def test_the_removable_drives_own_words(cat, tmp_path):
    from test_checks_encryption import FEDORA
    o = detect(cat, "enc.removable_unencrypted", make_scan(make_host(tmp_path), devices=FEDORA))
    assert ev(o)["Not encrypted"] == "sda1 (vfat)" and [e.kind for e in o.evidence if e.label == "sda1 is mounted at"] == ["path"]


# ------------------------------------------------------------------ what a sentence says beside a drive stays, and the drive's label doesn't

@pytest.mark.parametrize("words, left", [
    ("Kept on /mnt/backup. Nothing on it is encrypted yet.", "Kept on /mnt/[drive]. Nothing on it is encrypted yet."),      # (it said "on it is encrypted")
    ("/mnt/backup - Not encrypted, on purpose", "/mnt/[drive] - Not encrypted, on purpose"),
    ("sudo umount /mnt/backup && sudo rm x", "sudo umount /mnt/[drive] && sudo rm x"), ("umount /mnt/backup --lazy", "umount /mnt/[drive] --lazy"),
    ("Use '/mnt/backup' only", "Use '/mnt/[drive]' only"), ('on "/mnt/backup" Not', 'on "/mnt/[drive]" Not'), ("/mnt/backup's trash", "/mnt/[drive]'s trash"),
    ("Is /mnt/backup NOT encrypted?", "Is /mnt/[drive] NOT encrypted?"), ("on /mnt/backup. No. 2 is", "on /mnt/[drive]. No. 2 is"), ("/mnt/backup…", "/mnt/[drive]…"),
    ("It is on /mnt/backup.", "It is on /mnt/[drive]."), ("/mnt/backup holds a/b things", "/mnt/[drive] holds a/b things"),
    # another one's label that begins the same
    ("on /mnt/backup Jones 2024. Not here", "on /mnt/[drive]. Not here"), ("in /mnt/backup jones/x", "in /mnt/[drive]/[redacted]"), ("/mnt/backup-jones, too", "/mnt/[drive], too"),
    ("/mnt/backup J. Jones is", "/mnt/[drive] is")])
def test_what_is_said_of_a_drive_that_is_known_stays(tmp_path, words, left):
    assert report.Redactor(nas(tmp_path, "/mnt/backup")).text(words) == left


@pytest.mark.parametrize("words, left", [
    # a "/" after it: the words before are its label's, whatever they start with
    ("volumes in /media/alice/my backup/jones family", "volumes in /media/[redacted]/[drive]/[redacted]"), ("/mnt/client files/jones tax", "/mnt/[drive]/[redacted]"),
    # a sentence's word ends it, no other
    ("/media/alice/my share didn't answer", "/media/[redacted]/[drive] didn't answer"), ("/mnt/acme tax holds a/b", "/mnt/[drive] holds a/b"), ("/mnt/usb and a/b", "/mnt/[drive]/[redacted]"),
    ("/mnt/acme audit and /mnt/jones tax", "/mnt/[drive] and /mnt/[drive]"), ("/mnt/acme audit is", "/mnt/[drive] is"), ("on /mnt/usb now", "on /mnt/[drive] now"),
    # nor does a full stop in it
    ("/mnt/St. Mary's School is", "/mnt/[drive] is"), ("on /mnt/J. Jones", "on /mnt/[drive]"), ("on /mnt/usb. Nothing is", "on /mnt/[drive]. Nothing is"),
    ("on /mnt/usb stick. See a/b", "on /mnt/[drive]. See a/b"), ("on /mnt/usb.", "on /mnt/[drive]."), ("on /mnt/disk.old", "on /mnt/[drive]"), ("on /mnt/usb!", "on /mnt/[drive]!"),
    ("on /mnt/usb - not encrypted", "on /mnt/[drive] - not encrypted"), ("mount /dev/sdb1 /mnt/usb && ls", "mount /dev/sdb1 /mnt/[drive] && ls"),
    ("umount /mnt/My Disk --lazy", "umount /mnt/[drive] --lazy"), ("(on '/mnt/Jones, Bob and the tax' now)", "(on '/mnt/[drive]' now)"),
    ("the '/mnt/x y/a, b' one", "the '/mnt/[drive]/[redacted]' one"), ("on /mnt/a  b", "on /mnt/[drive]  b"), ("on /mnt/a\nb", "on /mnt/[drive]\nb"),
    # and one that is all there is, with no verb in it, is a mount point
    ("/mnt/Taxes and the house", "/mnt/[drive]")])
def test_a_drive_that_isnt_known_goes_with_all_of_its_label(tmp_path, words, left):
    assert report.Redactor(nas(tmp_path)).text(words) == left


def test_a_list_of_paths_and_what_is_in_one_are_paths_from_start_to_end(tmp_path):
    """The names in them were cut at a comma or a bracket: "[redacted], Bob & co"."""
    red = report.Redactor(nas(tmp_path, "/media/alice/Backup"))
    for words, left in (("Unencrypted Déjà Dup volumes in /media/alice/Backup/Jones, Bob & co", "Unencrypted Déjà Dup volumes in /media/[redacted]/[drive]/[redacted]"),
                       ("Entries in /mnt/other one/Jones (Acme)", "Entries in /mnt/[drive]/[redacted]"),
                       ("/media/alice/Backup/Jones: taxes, /media/alice/Backup/It's Bob, ~/x, /mnt/a b", "/media/[redacted]/[drive]/[redacted], /media/[redacted]/[drive]/[redacted], ~/[redacted], /mnt/[drive]"),
                       ("removable drives, /mnt/client files/jones, tax, /srv/x", "removable drives, /mnt/[drive]/[redacted], /srv/x"),
                       ("/mnt/x (ext4), /mnt/y", "/mnt/[drive], /mnt/[drive]"), ("3 items, 5 MB", "3 items, 5 MB")):
        assert red.evidence({"kind": "count", "label": words, "value": 3})["label"] == left
        assert " in " in words or red.evidence({"kind": "value", "label": "Also", "value": words})["value"] == left
    # what the app adds after a path stays, and so does a sentence that goes on after one
    for words, left in (("/media/alice/Backup/a, b (3 files) and 2 more", "/media/[redacted]/[drive]/[redacted] (3 files) and 2 more"),
                       ("30 days in /mnt/Shots/a; 7 days in /mnt/Shots/b", "30 days in /mnt/[drive]/[redacted]; 7 days in /mnt/[drive]/[redacted]"),
                       ("/srv/x, /mnt/Bob and Al", "/srv/x, /mnt/[drive]")):
        assert red.evidence({"kind": "value", "label": "Also", "value": words})["value"] == left


def a_change(record, check_id="enc.trash"):
    return {"id": "e1", "check_id": check_id, "title": "It", "applied": 1.0, "state": "applied", "records": [record]}


@pytest.mark.parametrize("where", ["/media/alice/Backup", "/media/alice/Bob's Jones disk", "/media/alice/O'Brien and Jones"])
@pytest.mark.parametrize("mounted", [True, False])
def test_what_a_change_says_after_a_path_is_exported(cat, tmp_path, where, mounted):
    """"1 item changed or replaced since the list was made: left as it is" was gone from the export, with the whole sentence after the first path."""
    import types
    files = tmp_path / "files"
    files.mkdir()
    for n in "abc":
        (files / n).write_text(n)
    a = F.DeleteFiles(files, sorted(files.iterdir()), "trashed files", f"{where}/.Trash-1000/files", whole=True)
    (files / "b").unlink()
    (files / "b").write_text("another by its name")
    host = nas(tmp_path / "h", *([where] if mounted else []))
    text = report.export_all(None, cat, [a_change(a.apply(types.SimpleNamespace(host=host)))], {}, "text", host, redact=True)
    assert "Deleted 2 items of trashed files in /media/[redacted]/[drive]/.Trash-1000/files. 1 item changed or replaced since the list was made: left as it is" in text
    assert "Jones" not in text and "Brien" not in text


@pytest.mark.parametrize("name", ["Bob's Jones disk", "O'Brien Jones", "Jones' \"old\" disk", "Jones"])
@pytest.mark.parametrize("home", [False, True])
def test_a_command_quotes_a_name_with_an_apostrophe_in_pieces(cat, tmp_path, name, home):
    """shlex.quote: 'Bob'"'"'s Jones disk'. What was quoted ended at the first of them, and "s Jones disk/dotfiles" was in what is shared."""
    top = str(tmp_path / "home/alice") if home else "/media/alice"
    for i, mounted in enumerate([[], [f"{top}/{name}"]]):
        host = nas(tmp_path / f"h{i}", *([] if home else mounted))
        path = f"{host.home}/{name}/Jones tax/netrc" if home else f"{top}/{name}/Jones tax/netrc"
        record = {"kind": "chmod", "path": path, "display": path, "before": 0o644, "after": 0o600, "text": f"{path}: mode 644 → 600"}
        text = report.export_all(None, cat, [a_change(record, "auth.plaintext_credentials")], {}, "text", host, redact=True)
        assert "chmod 600 '" in text and "Jones" not in text and "Brien" not in text and "disk" not in text and "netrc" not in text, text
        said = report.Redactor(host).text(f"Couldn't open {path!r} just now: No such file")
        assert "Jones" not in said and "disk" not in said and said.endswith(" just now: No such file"), said


@pytest.mark.parametrize("label", ["Smith and Jones", "Mt. Jones school", "Jones Inc. Backup", "Photos of the Jones", "Jones"])
def test_a_share_that_has_gone_is_named_by_a_note_alone(cat, tmp_path, label):
    """Unmounted since the scan, and not in fstab: only the note's words have it."""
    host = nas(tmp_path)
    note = {"kind": "limitation", "title": "A network share didn't answer", "text": gone_note(f"/mnt/{label}"), "related": []}
    results = {"enc.trash": {"status": "pass", "summary": f"The trash is empty, but for /mnt/{label}.", "effective_severity": 0, "evidence": [
        {"kind": "count", "label": f"Unencrypted Déjà Dup volumes in /mnt/{label} two", "value": 3}], "notes": [note]}}
    red = report.Redactor(host).report({"results": results})["results"]["enc.trash"]
    assert "Jones" not in json.dumps(red) and "school" not in json.dumps(red) and red["notes"][0]["text"].startswith("/mnt/[drive] didn't answer within 10 seconds, so it was left out")
    assert red["summary"] == "The trash is empty, but for /mnt/[drive]."
    # and where nothing else has it, a name goes on over a small word
    assert "Jones" not in report.Redactor(host).text(f"Look on /mnt/{label} for it")


def test_an_odd_text_doesnt_take_long():
    """A path of twenty thousand folders took twelve seconds: each name in it had the whole of it read again."""
    import time
    red = report.Redactor.__new__(report.Redactor)
    start = time.monotonic()
    for n in (5_000, 40_000):
        red.path("~/" + ".a/" * n)
    for s in ("/mnt/" + "(" * 40_000, "/mnt/" + "(a" * 20_000, "/mnt/a " * 8_000, "/mnt/" + "a, b " * 10_000, "/mnt/" + "a " * 30_000, "/mnt/" + "'" * 40_000, "'/mnt/" * 8_000):
        red.drives, red._on_drives, red._drives = None, set(), set()
        red._drives_in(s)
    assert time.monotonic() - start < 5


# ------------------------------------------------------------------ any name there can be, in every shape a change or a check gives it

def test_no_name_is_left_in_part_whatever_is_in_it(cat, tmp_path):
    """Names with commas, brackets, quotes, backslashes and small words in them, as paths, in sentences, in lists, in lines of a file and in commands (quoted once,
    and twice). Found that way: a name cut at a comma in the rule's text, at an apostrophe in a command, at a bracket after "~/'"."""
    import random

    between = [", ", " (", ") ", ")", "'", "'s ", '"', "; ", " - ", " and ", ". ", " in ", " is ", "\\", "[", "] ", ": ", ":", " ", " ", "", "|", "&", " the ", "=", " --x=", "%", "$", " (3 files)", "é", "\\'"]
    host = nas(tmp_path, "/mnt/known")
    (tmp_path / "away").mkdir()
    (host.home / "Pictures").symlink_to(tmp_path / "away")

    def name(r):
        s = "Zq" + r.choice("abcd")
        for _ in range(r.randint(0, 4)):
            s += r.choice(between) + r.choice(["Zq", "zq"]) + r.choice("abcd")
        return s + r.choice(["", "", "", ")", "'", ".", " (3 files)", "\\"])
    for seed in range(150):
        r = random.Random(seed)
        p, q = (r.choice([str(host.home), "/mnt/known", "/mnt/" + name(r), "/run/media/alice/" + name(r), str(tmp_path / "away")]) + "/" + "/".join(name(r) for _ in range(r.randint(1, 3)))
                for _ in range(2))
        one, other = host.display(p := type(host.home)(p)), str(q)
        records = [{"kind": "file", "path": str(p), "display": one, "backup": None, "mode": None, "after_sha": "x", "text": f"Delete everything in {one} once it is 30 days old ({one})",
                    "lines": [f"+ {expiry_line(tmpfiles_path(p), 30)}"], "dirs": [other, str(p.parent)]},
                   {"kind": "filecmd", "path": str(p), "display": one, "backup": None, "mode": None, "after_sha": "1", "argv": ["cp", str(p), f"--to={other}"], "dirs": [], "lines": [],
                    "ran": [F.shell(["cp", one, other]), F.shell(["sh", "-c", F.shell(["cp", str(p), other])])], "text": f"narrow ({one})"},
                   {"kind": "gsettings", "schema": "a.b", "key": "c", "before": repr([str(p), "/srv/keep", other]), "after": "@as []", "was_default": False, "ran": [], "text": "It"}]
        entry = {"id": "e1", "check_id": "desk.screenshots", "title": "It", "applied": 1.0, "state": "failed", "error": f"{F.shell(['x', one])} failed: no", "failed_step": F.shell(["chmod", "600", one, "end"]), "records": records}
        raw = {"results": {"desk.screenshots": {"id": "desk.screenshots", "status": "warn", "summary": "s", "error": "", "items": [one, other], "evidence": [
            {"kind": "path", "label": "The rule empties", "value": one}, {"kind": "path", "label": "The rule empties", "value": other},
            {"kind": "value", "label": f"Files in {one}", "value": f"30 days in {one}; 90 days in {other} (a rule of this app's, daily)"}],
            "notes": [{"title": "t", "text": f"What is in {one} is kept. {other!r} isn't"}]}}}
        out = [json.dumps(report.Redactor(host).report(raw), ensure_ascii=False), *(report.export_all(None, cat, [entry], {}, fmt, host, redact=True) for fmt in ("text", "json"))]
        for text in out:
            at = text.lower().find("zq")
            assert at < 0, (seed, one, other, text[max(0, at - 100):at + 60])
        assert "chmod 600 " in out[1] and " end)" in out[1] and "once it is 30 days old" in out[1] and "/srv/keep" in out[1]


def test_a_command_with_a_list_in_it_is_shared_whole(cat, tmp_path):
    """The GNOME indexer's undo ended at the first folder: what else it puts back was gone."""
    host = nas(tmp_path)
    before = f"['&DESKTOP', '{host.home}/Work', '&MUSIC', '&PICTURES']"
    entry = a_change({"kind": "gsettings", "schema": "a.b", "key": "folders", "before": before, "after": "@as []", "was_default": False, "ran": [], "text": "It"}, "desk.file_indexing")
    line, = [x for x in report.export_all(None, cat, [entry], {}, "text", host, redact=True).splitlines() if "undo by hand" in x]
    assert line.endswith(F.shell(["gsettings", "set", "a.b", "folders", "['&DESKTOP', '~/[redacted]', '&MUSIC', '&PICTURES']"]))


def test_a_name_that_ends_in_a_backslash_takes_nothing_with_it(tmp_path):
    red = report.Redactor(nas(tmp_path))
    for p in ("/mnt/Jones\\", f"{red.home}/Jones\\"):
        assert red.text(f"{p!r} is readable by 3 accounts").endswith("]' is readable by 3 accounts")


def test_a_long_run_of_quotes_takes_no_time(tmp_path):
    import time
    red = report.Redactor(nas(tmp_path, "/mnt/a"))
    for text in ("'/mnt/a\\" * 8000, "'/mnt/a'\"'\"'" * 8000, '"/mnt/a\\"' * 8000, "/mnt/a, b" * 8000):
        t = time.monotonic()
        red.text(text)
        assert time.monotonic() - t < 3


def test_folders_of_the_users_that_arent_under_home_are_private_too(tmp_path):
    """~/Documents a link to /data/docs, or Downloads set to be /data/down."""
    host = nas(tmp_path)
    (tmp_path / "data/docs").mkdir(parents=True)
    (host.home / "Documents").symlink_to(tmp_path / "data/docs")
    (host.home / "Music").symlink_to("/usr")                            # (and not the system's own, whatever links to it)
    (host.home / ".config").mkdir()
    (host.home / ".config/user-dirs.dirs").write_text(f'XDG_DOWNLOAD_DIR="{tmp_path}/data/down"\n')
    red = report.Redactor(host)
    assert red.text(f"Found in {tmp_path}/data/docs/Jones, Zed/x and {tmp_path}/data/down/Jones is open") == "Found in ~/[redacted] and ~/[redacted] is open"
    assert red.text(f"{tmp_path}/data/docs2/x, /usr/share/x").endswith("/data/docs2/x, /usr/share/x")


ODD = ["Taxes (Jones)", "Jones, Zed", "[Jones] Taxes", "{Jones} Taxes", "Smith & Jones", "Taxes - Jones", "Jones Dr. Zed", "(Zed) Jones; Taxes"]


@pytest.mark.parametrize("name", ODD)
def test_a_folders_name_goes_whole_from_what_the_checks_say(cat, tmp_path, name):
    """"Trash folder: ~/[redacted], Zed/Trash": in a sentence a name ended at its bracket or comma. The names there are on the disk say where it does."""
    host = make_host(tmp_path, home_files={f"{name}/Trash/files/x": "x", f"{name}/Trash/info/x": "x", f"{name}/bashrc": "x", f"{name}/bin/tool": "x"},
                     files={"/etc/passwd": "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n", "/etc/group": "alice:x:1000:\n"})
    (host.home / ".local/share").mkdir(parents=True, exist_ok=True)
    (host.home / ".local/share/Trash").symlink_to(host.home / name / "Trash")
    (host.home / ".bashrc").symlink_to(host.home / name / "bashrc")
    (host.home / name / "bin").chmod(0o777)
    (host.home / name / "bashrc").chmod(0o666)
    host.environ["PATH"] = f"{host.home}/{name}/bin:/usr/bin"
    raw = Runner(cat, host).scan(only=["enc.trash", "auth.startup_files_writable"]).to_dict()
    raw["results"]["made.up"] = {**raw["results"]["enc.trash"], "id": "made.up", "items": [],
                                 "summary": f"Backups in ~/{name}/old aren't encrypted, and ~/{name} is open to others.",
                                 "notes": [{"title": f"What is in ~/{name}", "text": f"Kept in ~/{name} (3 files), for good."}],
                                 "evidence": [{"kind": "count", "label": f"Files in ~/{name}", "value": "3"}]}
    plain = json.dumps(raw, ensure_ascii=False)
    assert plain.count(name) >= 6
    red = report.Redactor(host).report(json.loads(plain))
    text = json.dumps(red["results"], ensure_ascii=False)
    for word in ("Jones", "Zed", "Taxes", "Smith"):
        assert word not in text, text[max(0, text.find(word) - 160):text.find(word) + 60]
    made = red["results"]["made.up"]
    assert made["summary"] == "Backups in ~/[redacted] aren't encrypted, and ~/[redacted] is open to others."
    assert made["notes"][0]["text"] == "Kept in ~/[redacted] (3 files), for good." and made["evidence"][0]["label"] == "Files in ~/[redacted]"


@pytest.mark.parametrize("name", [*ODD, "100% Jones"])
def test_a_screenshots_folders_name_goes_whole_from_history(cat, tmp_path, name):
    """Its rule has the brackets escaped twice: that line wasn't known for the same path, and the name stayed in part, also once the folder is gone."""
    host = nas(tmp_path)
    field = tmpfiles_path(host.home / name / "Shots")
    assert field
    own = "/.config/user-tmpfiles.d/60-daprivacyscanner-screenshots.conf"
    entry = a_change({"kind": "file", "path": f"{host.home}{own}", "display": f"~{own}", "backup": None, "mode": None, "after_sha": "x", "dirs": [],
                      "text": f"Delete everything in ~/{name}/Shots once it is 30 days old", "lines": [f"+ {expiry_line(field, 30)}"]}, "desk.screenshots")
    for there in (False, True):
        if there:
            (host.home / name / "Shots").mkdir(parents=True)
        for fmt in ("text", "json"):
            out = report.export_all(None, cat, [entry], {}, fmt, host, redact=True)
            left = [x for x in out.splitlines() if any(w in x for w in ("Jones", "Zed", "Taxes", "Smith"))]
            assert not left and "once it is 30 days old" in out, left


def test_an_export_asks_nothing_of_a_share(cat, tmp_path, monkeypatch):
    """~/Pictures a link to a folder of a NAS that has gone: a shared export waited for it, for good. The disk's own names are looked at, never a share's."""
    mounts = "/dev/sda1 / ext4 rw 0 0\nnas:/x /mnt/nas nfs4 rw,hard 0 0\nnas:/y /srv/it cifs rw 0 0\n"
    host = make_host(tmp_path, home_files={"Jones, Zed/x": "x"}, files={"/proc/mounts": mounts})
    for link, to in (("Pictures", "/mnt/nas/Pictures"), ("Way", "Round/it"), ("Round", "/srv"), ("Loop", "Loop")):
        (host.home / link).symlink_to(to)
    asked = []

    def watched(name):
        real = getattr(os, name)

        def call(path, *a, **k):
            if isinstance(path, (str, os.PathLike)) and str(path).startswith(("/mnt/nas", "/srv/it", *(f"{host.home}/{n}/" for n in ("Pictures", "Way", "Round/it")))):
                asked.append((name, str(path)))
            return real(path, *a, **k)
        monkeypatch.setattr(os, name, call)
    for name in ("lstat", "stat", "readlink", "scandir", "listdir"):
        watched(name)
    said = "In ~/Pictures/Jones Shots/a.png, ~/Way/Zed/b.png, ~/Loop/Zed and ~/Jones, Zed/x now."
    raw = {"results": {"desk.bluetooth": {"id": "desk.bluetooth", "status": "pass", "error": "", "evidence": [], "summary": said, "notes": [],
                                       "effective_severity": 0, "base_severity": 3, "severity_reason": "", "is_finding": False, "kind": "finding"}}}
    for fmt in ("text", "json"):
        out = report.export(raw, cat, fmt, host, True)
        assert "In ~/[redacted], ~/[redacted], ~/[redacted] and ~/[redacted] now." in out, out
    disk = report._Disk(host)
    assert disk.real(f"{host.home}/Way/b") == ("/srv/it/b", False) and not disk.there(f"{host.home}/Pictures/x")
    assert not disk.there("/mnt/nas/Pictures") and disk.names("/srv/it") == {} and disk.there(f"{host.home}/Jones, Zed/x")
    assert not asked
    # what home itself is on is looked at, share or not: nothing of the app goes without it
    at_home = make_host(tmp_path / "h", home_files={"a/b": "x"}, files={"/proc/mounts": f"nas:/home {tmp_path}/h nfs4 rw 0 0\n"})
    assert report._Disk(at_home).there(f"{at_home.home}/a/b")


def test_a_folder_elsewhere_and_one_of_its_name_at_home(tmp_path):
    """Pictures set to /data/Pictures, and an old ~/Pictures still there: "~/[redacted], John holiday.png is readable"."""
    host = make_host(tmp_path, home_files={"Pictures/old.png": "x", ".config/user-dirs.dirs": f'XDG_PICTURES_DIR="{tmp_path}/data/Pictures"\n'})
    (tmp_path / "data/Pictures").mkdir(parents=True)
    (tmp_path / "data/Pictures/Smith, John holiday.png").write_text("x")
    red = report.Redactor(host)
    assert red.text(f"{tmp_path}/data/Pictures/Smith, John holiday.png is readable by others.") == "~/[redacted] is readable by others."
    assert red.text("~/Pictures/old.png and ~/Pictures are readable") == "~/[redacted] and ~/[redacted] are readable"


def test_what_is_in_brackets_after_a_folder_that_is_there_stays(tmp_path):
    red = report.Redactor(make_host(tmp_path, home_files={"Work/x": "x"}))
    assert red.text("~/Work (read/write) isn't private.") == "~/[redacted] (read/write) isn't private."
    assert red.text("~/Work (Jones)/Zed is open.") == "~/[redacted] is open."


def test_a_computers_name_as_a_volume_group_has_it(tmp_path):
    """An installer names the volume group after the computer: "jones--pc--vg-root" is /dev/mapper's way to write jones-pc-vg, root."""
    red = report.Redactor(make_host(tmp_path, files={"/proc/sys/kernel/hostname": "jones-pc.acme.example\n"}))
    for s in ("jones--pc--vg-root", "jones-pc-vg", "jones-pc.local", "jones-pc.acme.example"):
        assert "jones" not in red.text(f"The swap is on {s}, encrypted.").lower(), red.text(s)
    # (but not a word that everybody has)
    common = report.Redactor(make_host(tmp_path / "2", files={"/proc/sys/kernel/hostname": "localhost.localdomain\n"}))
    assert common.text("Only localhost is asked") == "Only localhost is asked"
