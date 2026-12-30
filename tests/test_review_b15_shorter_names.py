"""A shared report where only the start of a name is known, or there on the disk, and where a name is one of the Redactor's own marks (the review of 844b762)."""
from __future__ import annotations

import json

import pytest
from conftest import make_host
from daprivacyscanner import report

FOLDERS = ("Documents/Work", "Documents/Trip, May", "Documents/[redacted]/Jones", "Documents/[redacted] Jones", "[redacted]/Jones", "[profile]/Jones", ".config/x/[redacted]/Jones", ".config/x/work", ".ssh")


@pytest.fixture
def h(tmp_path):
    h = make_host(tmp_path, files={"/proc/mounts": "/dev/sdc1 /mnt/usb ext4 rw 0 0\n/dev/sdd1 /mnt/Jones\\040[drive]\\040x ext4 rw 0 0\n"})
    for d in FOLDERS:
        (h.home / d).mkdir(parents=True)
    return h


def told(h, s: str, known=()) -> list[str]:
    """What is shared of a sentence, as a note and as a value, with the paths `known` in the report."""
    red = report.Redactor(h)
    red.add_paths({"results": {"x": {"evidence": [{"kind": "path", "label": "In", "value": k} for k in known]}}})
    return [red.text(s), red.value(s)]


CLOSE = {"“": "”", "‘": "’"}
COPIES = ("/timeshift/snapshots/2026-12-29/localhost{home}", "sftp://nas{home}", "/mnt/usb{home}")
AFTER = ("Jones.pdf", "old Jones.pdf", "2024 Jones.pdf", "Jones", "Jones Family", "and Jones.pdf", "for the Joneses", "2024 Jones", "A. Jones.tar.gz")


@pytest.mark.parametrize("after", AFTER)
@pytest.mark.parametrize("known", [False, True])
@pytest.mark.parametrize("top", ["{home}", "~", "/mnt/usb", *COPIES])
def test_a_longer_name_than_the_one_there_is(h, top, known, after):
    """There is a "Work" here, or the report names one: "Work Jones.pdf" in a note, which is gone, or in an older copy, was shared but for its "Work"."""
    p = f"{top.format(home=h.home)}/Documents/Work"
    for out in told(h, f"What is in {p} {after} is private.", [p] if known else []):
        assert "Jones" not in out and "Work" not in out and out.startswith("What is in ") and out.endswith("[redacted] is private."), out


@pytest.mark.parametrize("after", ["old jones", "jones"])
@pytest.mark.parametrize("top", COPIES)
def test_a_copy_has_names_that_home_hasnt(h, top, after):
    """What is there in home says nothing of where one ends in another place."""
    for out in told(h, f"What is in {top.format(home=h.home)}/Documents/Work {after} is private."):
        assert "jones" not in out and out.endswith("[redacted] is private."), out


@pytest.mark.parametrize("top, known", [("{home}", False), ("{home}", True), ("/mnt/usb", True)])         # (nothing says where a name that isn't known ends on a drive)
@pytest.mark.parametrize("rest", [" is private.", " holds 3 files: a.txt, b.txt.", " then open notes.txt.", " and open notes.txt", " to notes.txt.", ". Jones has it.", ", Jones has it", " (Jones has it)", ": Jones.",
                                  " The rest is Jones's.", " Nothing else is.", " It is Jones's", " --keep Jones.pdf", " && rm Jones.pdf", " > Jones.txt", "", ".", " - as Jones said", " can be read by Jones.pdf", " in Firefox and Jones", " on PATH (Jones)", " to Trash", " from Jones", " with LibreOffice", " e.g. for Jones", " i.e. Jones"])
def test_the_sentence_goes_on_after_a_path(h, top, known, rest):
    p = f"{top.format(home=h.home)}/Documents/Work"
    for out in told(h, f"What is in {p}{rest}", [p] if known else []):
        assert out.endswith("[redacted]" + rest), out


@pytest.mark.parametrize("known", [False, True])
@pytest.mark.parametrize("top", ["{home}", "/mnt/usb", "/timeshift/localhost{home}"])
@pytest.mark.parametrize("after", [" Jones.pdf", " jones/a.pdf", " Jones", " (Jones).pdf", " (Jones) (2).pdf", "  Jones.pdf", "\u00a0Jones.pdf", " in Jones.pdf"])
def test_a_longer_name_than_one_with_a_comma(h, top, known, after):
    """Known, or there, it is taken out whole, and what is guessed of a longer one can't be less: "Trip, May" went, and then only up to its comma."""
    if not known and (top == "/mnt/usb" or "(" in after):
        known = True                                    # (nothing says there that the comma is the name's)
    p = f"{top.format(home=h.home)}/Documents/Trip, May"
    for out in told(h, f"What is in {p}{after} is private.", [p] if known else []):
        assert "ones" not in out and "May" not in out and out.endswith("[redacted] is private."), out


@pytest.mark.parametrize("known", [False, True])
@pytest.mark.parametrize("second, before, quote", [(top, *b) for top in ("{home}", "~", "/timeshift/localhost{home}", "sftp://nas{home}", "/mnt/usb") for b in (
    ("DEST=", "'"), ("Foo=", '"'), ("", "'"), ("K=/x --y=", "'"), ("Then ", "“"), ("Then ", "‘"), *([("'My Copy: ", "'"), ("'Old Copy at ", "'")] if len(top) > 8 else []))])
def test_another_path_after_one_that_is_known(h, known, second, before, quote):
    """The start of the next one, with the quote it is in, was taken for more of the name before it: what comes after a comma in it was shared."""
    own = "" if before.startswith("'") else quote
    first = f"{h.home}/Documents/Work"
    s = f"rsync -a {first} {before}{own}{second.format(home=h.home)}/Letters, Jones and Co{CLOSE.get(quote, quote)} done"
    for out in told(h, s, [first] if known else []):
        assert "Jones" not in out and "Letters" not in out and f" {before}{own}" in out and out.endswith(CLOSE.get(quote, quote) + " done"), out


@pytest.mark.parametrize("after", ["Old jones", "Letters to jones", "Copy of jones", "Scan of the jones house", "Smith jones/x.pdf", "jones"])
@pytest.mark.parametrize("top", ["/mnt/usb", "/timeshift/localhost{home}"])
def test_a_programs_folder_that_is_known_marks_no_end(h, top, after):
    """Nothing in it is taken out, so nothing shows where it ended: more words after it go with it, as before."""
    p = f"{top.format(home=h.home)}/.config/x/work"
    for out in told(h, f"In {p} {after} is private.", [p]):
        assert "jones" not in out and out.endswith("/.config/x/[redacted] is private."), out


@pytest.mark.parametrize("s", ["Firefox keeps ~/.config/x/work in KDE and Plasma", "It is in ~/.config/x/work e.g. for colours", "ssh-copy-id -i ~/.ssh/id_ed25519.pub YOU@THIS-COMPUTER"])
@pytest.mark.parametrize("known", [False, True])
def test_a_programs_path_stays_with_what_is_said_of_it(h, s, known):
    (h.home / ".ssh/id_ed25519.pub").write_text("")
    assert told(h, s, [s.split("~", 1)[1].split(" ")[0].join(["~", ""])] if known else []) == [s, s]


def test_a_command_goes_on_after_a_copy_of_home(h):
    for out in told(h, f"cp -a /timeshift/localhost{h.home}/Documents/Work && rm x"):
        assert out.endswith("[redacted] && rm x")


@pytest.mark.parametrize("name", ["{home}/Documents/Zeta/[redacted][drive]Jones", "{home}/Documents/Zeta/(a)(b)Jones", "{home}/Documents/Letters (Jones).pdf", "“{home}/Letters, Jones”", "‘~/Letters, Jones’",
                                  "/srv/[drive]/Jones/letter.pdf", "/[drive]/Jones/letter.pdf", "/data/[drive]/Jones"])
def test_marks_and_brackets_in_a_name_nobody_knows(h, name):
    for out in told(h, f"Kept in {name.format(home=h.home)} is a file"):
        assert "Jones" not in out and out.endswith((" is a file")), out


@pytest.mark.parametrize("name", ["Zq's \"[drive]\"", "Zq\\[redacted]", "Zq [profile]"])
@pytest.mark.parametrize("label", ["Name", "Hostname"])
def test_a_computers_name_with_a_mark_in_it(h, name, label):
    r = report.Redactor(h).report({"results": {"x": {"summary": f"The name {name!r} is announced.", "evidence": [{"kind": "value", "label": label, "value": name}]}}})
    assert "Zq" not in json.dumps(r), r


@pytest.mark.parametrize("quote", ["", "'", '"'])
@pytest.mark.parametrize("path", ["{home}/Documents/[redacted]/Jones/letter.pdf", "{home}/[redacted]/Jones/letter.pdf", "~/[profile]/Jones/letter.pdf", "{home}/.config/x/[redacted]/Jones/letter.pdf",
                                  "{home}/Documents/[redacted] Jones/letter.pdf", "{home}/Documents/[redacted]/Jones and Co/letter.pdf", "/mnt/usb/[redacted]/Jones/letter.pdf", "/mnt/usb/[profile]/Jones/letter.pdf",
                                  "/mnt/[drive]/Jones/letter.pdf", "/mnt/[drive] Jones/letter.pdf", "/run/media/jo/[drive]/Jones/letter.pdf", "/mnt/Jones [drive] x/letter.pdf",
                                  "/timeshift/localhost{home}/[redacted]/Jones/letter.pdf", "/timeshift/localhost{home}/Documents/[redacted]/Jones/letter.pdf", "/timeshift/localhost{home}/[profile] Jones/letter.pdf",
                                  "/opt/[redacted]{home}/Jones/letter.pdf", "{home}/.local/share/x/[drive]{home}/Jones/letter.pdf"])
def test_a_folder_called_as_what_stands_for_one(cat, h, path, quote):
    """What was in it was taken to come after what the app had taken out."""
    p = path.format(home=h.home)
    s = f"Copy in {quote}{p}{quote} is private."
    for out in [*told(h, s), *told(h, s, [p]), *told(h, s, [p.rpartition("/")[0]])]:
        assert "Jones" not in out and "letter" not in out and out.startswith("Copy in " + quote) and out.endswith(quote + " is private."), out
    r = {"id": "enc.root", "status": "fail", "summary": s, "is_finding": True, "effective_severity": 7, "items": [p], "notes": [{"title": "t", "text": s}],
         "evidence": [{"kind": "path", "label": "In", "value": p}, {"kind": "value", "label": f"Files in {p}", "value": p}]}
    entry = {"id": "e1", "check_id": "enc.root", "title": "t", "applied": 1.0, "state": "applied", "records": [
        {"kind": "file", "path": p, "display": p, "backup": None, "mode": None, "after_sha": "x", "text": f"Write {p}", "lines": [], "dirs": [p.rpartition("/")[0]]}]}
    accepted = {"enc.root": {"severity": 7, "note": s}}
    for fmt in ("text", "json"):
        for out in (report.export({"results": {"enc.root": r}}, cat, fmt, h, True, accepted), report.export_all({"results": {"enc.root": r}}, cat, [entry], accepted, fmt, h, True)):
            assert "Jones" not in out and "letter" not in out and "\ufdd0" not in out and "ufdd0" not in out, out


@pytest.mark.parametrize("s", ["The value is [redacted].", "[drive]", "[profile] and [redacted]", "It says [redacted] Jones", "/usr/share/[redacted]/x is open", "a[drive]b"])
def test_a_text_keeps_the_marks_it_has(h, s):
    assert told(h, s) == [s, s]


def test_what_is_shared_can_be_shared_again(h):
    """A report that was redacted once, in a note say."""
    red = report.Redactor(h)
    for s in (f"In {h.home}/Documents/Work is a file", "In /mnt/usb/Documents/a.txt is a file", f"In {h.home}/.config/x/Jones and Co/a.txt is a file", f"In '/timeshift/localhost{h.home}/Jones/a' is a file"):
        once = red.text(s)
        assert "[redacted]" in once and red.text(once) == once == json.loads(json.dumps(once))


def test_the_same_redactor_afterwards(h):
    """An error on the way leaves nothing behind that changes the next text."""
    red = report.Redactor(h)
    with pytest.raises(KeyError):
        red.result({"evidence": [{"value": "x"}]})
    assert red.text(f"In {h.home}/[redacted]/Jones is a file") == "In ~/[redacted] is a file"
