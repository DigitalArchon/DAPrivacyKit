"""A shared report where only the start of a name is known, or there on the disk, and where a name is one of the Redactor's own marks (the review of 844b762)."""
from __future__ import annotations

import json
import re
import time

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


# ------------------------------------------------------------------ what the second look at this found

TOPS = ("{home}/Documents", "/mnt/usb", "/mnt/usb/.config/x", "/timeshift/localhost{home}/Documents")
LONG = "Letters, a rather long name that goes on and on for more than eighty characters, by Jones"


@pytest.mark.parametrize("after", ["copied, 3/4 done", "copied once (/mnt/usb/b)", "once `/mnt/usb/b`", "read/write", "kept 24/7", "and/or not"])
@pytest.mark.parametrize("name", ["What is Jones", 'The "Jones" papers', "Letters, names Jones", "Jones, who may ask", LONG])
@pytest.mark.parametrize("top", TOPS)
def test_a_path_that_the_report_names_goes_whole_whatever_comes_next(h, top, name, after):
    """A "/" further on made it a longer one that nothing knew the end of, and the half of it was shared."""
    p = f"{top.format(home=h.home)}/{name}"
    out = report.Redactor(h)
    out.add_paths({"results": {"x": {"evidence": [{"kind": "path", "label": "In", "value": p}]}}})
    said = out.text(f"The folder {p} {after}")
    assert "Jones" not in said and "Letters" not in said and "ask" not in said, said
    assert said.endswith(f"[redacted] {after}" if "usb" not in after else "[redacted]" + after[-1]) and ("once" in said) == ("once" in after), said


@pytest.mark.parametrize("before", ["'", "DEST='", "dest='", "--to='", "Then '", "&& cp '", "; cp '"])
@pytest.mark.parametrize("first", ["/timeshift/localhost{home}/Documents/Work", "sftp://nas{home}/Gone", "/timeshift/localhost{home}/Gone"])
@pytest.mark.parametrize("second", ["/timeshift/localhost{home}", "sftp://nas{home}", "~"])
def test_the_next_path_isnt_the_end_of_this_one(h, first, before, second):
    """With the quote that opens before it, which then closed nothing."""
    out = told(h, f"rsync -a {first} {before}{second}/Letters, Jones and Co'".replace("{home}", str(h.home)))
    assert all("Jones" not in o and "Co" not in o and o.count("[redacted]") >= 2 and o.endswith("[redacted]'") for o in out), out


@pytest.mark.parametrize("quote", ["'", '"'])
@pytest.mark.parametrize("before", ["The ‘90s are in ", "The 5“ disk “A is in ", "He wrote “see ", "He said ‘see ", "The 5' board, “see ", "It's 'bout "])
def test_the_quote_that_is_really_open(h, before, quote):
    out = report.Redactor(h).text(f"{before}{quote}/timeshift/localhost{h.home}/Letters, Jones and Co{quote} now")
    assert "Jones" not in out and "Co" not in out and out.startswith(before + quote) and out.endswith(f"[redacted]{quote} now"), out


@pytest.mark.parametrize("top", ["{home}/Documents", "/mnt/usb", "sftp://nas{home}"])
@pytest.mark.parametrize("name", ["The Smiths’ Jones", "The Boys’ Letters to Jones", "Jones’s things", "Smith’ Jones"])
def test_an_apostrophe_isnt_the_end_of_a_quote(h, top, name):
    if name == "Smith’ Jones" and top.endswith("Documents"):
        (h.home / "Documents" / name).mkdir()               # (as one that is there it goes whole too)
    elif name == "Smith’ Jones":
        name = "The Joneses’ Jones"
    out = report.Redactor(h).text(f"Copy in ‘{top.format(home=h.home)}/{name}’ now. See ‘this’ too")
    assert "Jones" not in out and out.endswith("[redacted]’ now. See ‘this’ too"), out


@pytest.mark.parametrize("name", ["Work.old Jones.pdf", ".work Jones.pdf", "Work.old Smith Jones.pdf", "Letters to Jones.pdf", "Letters from Jones.pdf", "Letters Smith to Jones.pdf",
                                  "Letters or Jones.pdf", "Letters as Jones.pdf", "Work in Jones.pdf", "Work to the Joneses.pdf"])
def test_what_comes_before_the_files_ending_is_its_name(h, name):
    for known in ("Work.old", ".work"):
        (h.home / "Documents" / known).mkdir()
    for out in told(h, f"In {h.home}/Documents/{name} is"):
        assert out == "In ~/[redacted] is", out


@pytest.mark.parametrize("says", ["to Trash", "from Firefox", "read/write", "Firefox and Thunderbird", "copied to Backup"])
def test_what_the_sentence_says_of_a_file_stays(h, says):
    (h.home / "Documents/Work.old").mkdir()
    assert report.Redactor(h).text(f"In {h.home}/Documents/Work.old {says}") == f"In ~/[redacted] {says}"


@pytest.mark.parametrize("line", ["“a ", "‘a ", "‘a’s ", "'a ", "“a ‘b 'c \"d "])
def test_a_line_full_of_quotes_takes_no_time(h, line):
    red = report.Redactor(h)
    s = line * (48_000 // len(line)) + f"\n/timeshift/localhost{h.home}/Other/Jones"
    at = time.process_time()
    assert red.text(s).endswith("/[redacted]") and time.process_time() - at < 1


def test_one_very_long_word_takes_no_time(h):
    red = report.Redactor(h)
    at = time.process_time()
    red.text(f"In {h.home}/Documents/Work ." + "a" * 32_000 + "_ is")
    red.text(f"In {h.home}/Documents/Gone." + "a" * 32_000 + "_ is")
    assert time.process_time() - at < 1


@pytest.mark.parametrize("quotes", ["«»", "‹›", "„“", "„”", "‚‘", "“”", "‘’", "[]", "()", " —", " –", " ›"])
@pytest.mark.parametrize("name", ["What is Jones", "Work and Jones", "Letters, names Jones", "Smith - Jones.pdf"])
@pytest.mark.parametrize("top", ["{home}/Documents", "/mnt/usb", "/mnt/usb/.Trash-1000/files", "sftp://nas{home}"])
def test_in_any_kind_of_quotes(h, top, name, quotes):
    """«…» weren't known to end a path that the report itself names, and the half of it was shared."""
    p = f"{top.format(home=h.home)}/{name}"
    for out in told(h, f"In {quotes[0]}{p}{quotes[1]} now", [p]):
        assert "ones" not in out and (out.endswith(f"[redacted]{quotes[1]} now") or quotes[0] == " " and "sftp" in top), out
    if quotes[1] in "»›“”‘’" and quotes[0] != " ":          # (and one that it doesn't name goes up to its quote)
        for out in told(h, f"In {quotes[0]}{p}{quotes[1]} now"):
            assert "ones" not in out and out.endswith(f"[redacted]{quotes[1]} now"), out


APOSTROPHE = "'s"


@pytest.mark.parametrize("more", ["/will.pdf", "/Smith, Zed/will.pdf", "-old", ".bak", APOSTROPHE, "_2", " 2024.pdf"])
@pytest.mark.parametrize("name", ['The "Jones" papers', "Letters, names Jones", "Will: Jones", "Old [Jones]", "Taxes; Jones", "Jones, who may ask"])
@pytest.mark.parametrize("top", ["{home}/Documents", "/mnt/usb", "sftp://nas{home}", "/timeshift/localhost{home}/Documents", "/mnt/usb{home}"])
def test_what_is_in_a_folder_that_the_report_names(h, top, name, more):
    """Or is called as it is, and more: that the report names the folder said nothing of where its name ends, once something else came right after it."""
    p = f"{top.format(home=h.home)}/{name}"
    for out in told(h, f"In {p}{more} is all", [p]):
        said = out.rpartition("/")[2]
        assert "ones" not in out and said == f"[redacted]{more if more == APOSTROPHE else ''} is all", out


def test_a_name_that_only_begins_as_one_that_the_report_names(h):
    for out in told(h, "In /mnt/usb/Workshop of Jones is all, and /mnt/usb/Work.", ["/mnt/usb/Work"]):
        assert out == "In /mnt/[drive]/[redacted] is all, and /mnt/[drive]/[redacted].", out


# ------------------------------------------------------------------ the look at 4e4ad04

TWO = [("Letters", "Letters to Jones"), ("Bob", "Bob's letters"), ("Work", "Work with Jones"), ("Photos", "Photos in Rome, Jones"), ("Trip", "Trip, Jones"), ("Taxes", "Taxes (Jones)"),
       ("2023", "2023–2024 Jones"), ("Smith", "Smith - Jones"), ("Downloads", "Downloads from Jones")]


@pytest.mark.parametrize("ending", ["", "/will.pdf", ".pdf", "/Smith, Zed/will.pdf"])
@pytest.mark.parametrize("short, long", TWO)
@pytest.mark.parametrize("top", ["{home}/Documents", "~", "/mnt/usb", "sftp://nas{home}", "/timeshift/localhost{home}/Documents"])
def test_two_that_the_report_names_and_one_begins_as_the_other(h, top, short, long, ending):
    """The shorter one was taken out, and the rest of the longer one stayed: that "Letters" was known made it worse than if neither was."""
    top = top.format(home=h.home)
    for out in told(h, f"Couldn't read {top}/{long}{ending}, so it was left.", [f"{top}/{short}", f"{top}/{long}"]):
        assert out.endswith("[redacted], so it was left.") and not any(w in out for w in (short, "Jones", "letters", "will", "Zed")), out


@pytest.mark.parametrize("ending", ["", "/will.pdf"])
@pytest.mark.parametrize("short, long", TWO)
def test_one_that_the_report_names_and_a_longer_one_that_is_there(h, short, long, ending):
    """(`runner._passed_over`: "Nothing in it was looked at: ~/Downloads from Jones.")"""
    (h.home / "Documents" / long).mkdir()
    for out in told(h, f"Nothing in it was looked at: ~/Documents/{long}{ending}.", [f"{h.home}/Documents/{short}"]):
        assert out == "Nothing in it was looked at: ~/[redacted].", out


@pytest.mark.parametrize("rest", ["–2024 Jones.pdf", "—Jones", "•Jones", "…Jones", "!Jones", "?Jones", "、田中.pdf", "：田中", ",Jones.pdf", ";Jones", ":Jones", "’Jones", "'Jones", "'s letters.pdf", "’s Jones", " - Jones.pdf",
                                  " – Jones", " (Jones).pdf", " (Jones).tar.gz", " 田中", " Élodie", " élodie.pdf", " 'Jones'.pdf"])
@pytest.mark.parametrize("known", [False, True])
@pytest.mark.parametrize("top", ["{home}/Documents", "/mnt/usb", "/timeshift/localhost{home}/Documents"])
def test_a_mark_in_the_middle_of_a_name(h, top, known, rest):
    """"~/[redacted]–2024 Jones.pdf": a dash ends a name in a sentence, and doesn't where a letter or a digit comes right after it."""
    top = top.format(home=h.home)
    if not known:
        if top != f"{h.home}/Documents":
            return                                      # (nothing says where it would end)
        (h.home / "Documents/2023").mkdir()
    for out in told(h, f"Couldn't read {top}/2023{rest}. Try again", [f"{top}/2023"] if known else []):
        assert "2023" not in out and out.endswith("[redacted]. Try again") if rest != " 'Jones'.pdf" else "2023" not in out, out


@pytest.mark.parametrize("rest", ["'s permissions have changed", ": Input/output error", ": I/O error", ":12: not a setting", ", 3/4 of it", " – not read", " — it is gone", " - as Jones said", "… and 3 more", "! Nothing is left", " (Jones). Try again",
                                  ":ro", ", and more", "; nothing else"])
@pytest.mark.parametrize("known", [False, True])
def test_and_one_that_the_sentence_goes_on_after(h, known, rest):
    (h.home / "Documents/2023").mkdir()
    for out in told(h, f"Couldn't read ~/Documents/2023{rest}", [f"{h.home}/Documents/2023"] if known else []):
        assert out == f"Couldn't read ~/[redacted]{rest}", out


@pytest.mark.parametrize("said, want", [
    ("cp /mnt/usb/Smith,Jones.pdf /mnt/usb/b", "cp /mnt/[drive]/[redacted] /mnt/[drive]/[redacted]"),
    ("mv ~/Documents/Smith:Jones ~/Documents/Smith;", "mv ~/[redacted] ~/[redacted];"),
    ("See file://{home}/Documents/Letters,%20Jones.pdf, or ask", "See file://~/[redacted], or ask"),
    ("lowerdir=~/a,upperdir=~/Jones,workdir=/x", "lowerdir=~/[redacted],upperdir=~/[redacted],workdir=/x"),
    ("--filesystem=~/Boxes/Jones:ro --own-name=x", "--filesystem=~/[redacted]:ro --own-name=x"),
    ("~/Notes/a.txt:12: no such thing", "~/[redacted]:12: no such thing"),
    ("~/Jones,~/Smith;~/x:~/y", "~/[redacted],~/[redacted];~/[redacted]:~/[redacted]"),
    ("Couldn't read /mnt/usb, Jones/will.pdf", "Couldn't read /mnt/[drive]/[redacted]"),
    ("On /mnt/usb, not in the safe; /mnt/usb, Encrypted", "On /mnt/[drive], not in the safe; /mnt/[drive], Encrypted")])
def test_a_separator_with_no_space_after_it(h, said, want):
    """A shell needs no quotes for "Smith,Jones.pdf", so that is how a command has it."""
    assert told(h, said.replace("{home}", str(h.home)))[0] == want


@pytest.mark.parametrize("before, after", [("b'", "'"), (">'", "'"), ("—“", "”"), ("-'", "'"), (";'", "'")])
@pytest.mark.parametrize("top", ["/timeshift/localhost{home}", "sftp://nas{home}"])
def test_a_quote_that_opens_right_after_a_mark(h, top, before, after):
    """(As Python shows a name in bytes, b'…'.)"""
    [out, _] = told(h, f"Error: {before}{top.format(home=h.home)}/Letters, Jones{after} not found")
    assert "Letters" not in out and "Jones" not in out and out.endswith(f"[redacted]{after} not found"), out


def test_a_quote_that_closes_after_a_b_opens_none(h):
    at = f"/timeshift/localhost{h.home}/Documents"
    for q in "\"'":
        out = told(h, f"{q}{at}/Trip b{q} and {at}/Letters/Jones.pdf is there")[0]
        assert re.search(rf"\[redacted\]{q} and /timeshift/localhost/\S+/\[redacted\]/\[redacted\] is there\Z", out), out


def after_home(h, out):
    """Without the tests' own folder, whose name can have anything in it, and is itself taken for a computer's number."""
    return out.rpartition("/home/")[2]


FRACTIONS = ["Jones, CD 1/02 Smith.mp3", "The Joneses, Season 1/01 - Smith.mkv", "Rome, 5/12/Jones.jpg", "Smith (Live) 1/02 Jones.mp3", "Tax, part 1/2 Jones.pdf", "Jones, CD 1/02 the last song.mp3",
             "Jones, CD 2/11 Smith", "Jones; 3/4 Smith/x.pdf", "Jones, 24/12.pdf", "Jones, Disc 1/02-Smith.mp3", "Jones, vol 3/10 élodie", "Jones CD 1/02 Smith.mp3", "Jones CD 1/02 the last song.mp3", "Jones CD 1/the last song",
             "Rome, 5/12 Smith", "Rome, 5/12 - Smith", "Rome, 5/12-Smith", "Rome, 5/12 the last song.mp3", "Jones part 1/02 the last song.mp3", "Jones part 1/02 - the last song",
             "Rome, 5/12 old/Jones", "Rome, 5/12 old/Jones.jpg", "Rome, 5/12–Jones.jpg", "Rome, 5/12'Jones.jpg", "Rome, 5/12+Jones.jpg", "Rome, 5/12. Jones.mp3", "Rome, 5/12. the last song.mp3"]


@pytest.mark.parametrize("name", FRACTIONS)
@pytest.mark.parametrize("top", ["~/Music", "/mnt/usb/Music", "/timeshift/localhost{home}/Music"])
@pytest.mark.parametrize("known", ["nothing", "its first word", "the drive", "its first word is there"])
def test_a_folder_whose_name_ends_in_a_number(h, top, name, known):
    """An album's disc, a season, a day: "1/02" was taken for "3/4 of it", and the name was cut at its comma or bracket."""
    top = top.format(home=h.home)
    first = re.match(r"\w+", name).group(0)
    paths = {"its first word": [f"{top}/{first}"], "the drive": ["/mnt/usb/x"]}.get(known, [])
    if known == "its first word is there":
        (h.home / "Music" / first).mkdir(parents=True)
    if known == "nothing" and "," not in name and ";" not in name and "(" not in name or first not in ("Jones", "The", "Smith") and "word" in known:
        return
    for out in told(h, f"Couldn't read {top}/{name}: Permission denied", paths):
        assert out.endswith("[redacted]: Permission denied") and not re.search(r"Jones|Smith|song|Live|Rome|CD|Season|\d/\d", after_home(h, out)), out


@pytest.mark.parametrize("name", ["02. Smith.mp3", "02 - the last song.mp3", "11. the last song.mp3", "11 - the last song.mp3", "02. Smith", "02 - Smith", "07. Jones, Smith/x.mp3", "101. Song for Jones (Live).mp3"])
@pytest.mark.parametrize("top", ["~/Music/Work", "/mnt/usb/Music/Work", "/timeshift/localhost{home}/Music/Work"])
@pytest.mark.parametrize("known", [False, True])
def test_a_track_of_a_disc(h, top, name, known):
    """"~/[redacted]. Smith.mp3": the full stop after a track's number isn't a sentence's, nor the dash."""
    top = top.format(home=h.home)
    for out in told(h, f"Couldn't read {top}/{name}: Permission denied", [top] if known else []):
        assert out.endswith("[redacted]: Permission denied") and not re.search(r"Jones|Smith|song|Song|Live|Music", after_home(h, out)), out
    for out in told(h, f"Couldn't read {top}/{name}.", [top] if known else []):
        assert out.endswith("[redacted].") and not re.search(r"Jones|Smith|song|Song|Live|Music", after_home(h, out)), out


@pytest.mark.parametrize("rest", [". Nothing else is.", " - not encrypted", ". Then open it", " - as it says", "."])
def test_and_a_number_that_a_sentence_ends_with(h, rest):
    for top in ("~/Pictures", "/timeshift/localhost" + str(h.home)):
        for out in told(h, f"What is in {top}/2023/12{rest}"):
            assert out.endswith("[redacted]" + rest), out


@pytest.mark.parametrize("rest", [", 3/4 done", ", 24/7", " 3/4 done", ", 3/4 of it.", " (3/4 of it)", ", 12/13 done, and more", " was copied 3/4 of the way", "; 1/2 is left"])
def test_and_a_fraction_that_is_the_sentences(h, rest):
    for known in ([], [f"{h.home}/Documents/Work"]):
        for out in told(h, f"Read ~/Documents/Work{rest}", known):
            assert out == f"Read ~/[redacted]{rest}", out


@pytest.mark.parametrize("mark", [":Z", ",nofail", ";ls", "–see", ".defaults", "’x", ":Z and more"])
def test_a_name_that_is_there_with_a_separator_in_it_and_a_mark_after_it(h, mark):
    """"~/[redacted], Jones:Z": a ":" with a letter after it doesn't end a name, so the one that is there wasn't found, and its own comma ended it."""
    (h.home / "Documents/Letters, Jones").mkdir()
    for known in ([], [f"{h.home}/Documents/Letters"]):
        for out in told(h, f"Mounted ~/Documents/Letters, Jones{mark}", known):
            assert out == "Mounted ~/[redacted]", out


def test_a_name_that_is_there_ends_no_word_of_a_sentence(h):
    (h.home / "Documents/Trip, m").mkdir()
    (h.home / "Documents/Trip").mkdir()
    for out in told(h, "Look in ~/Documents/Trip, more is there"):
        assert out == "Look in ~/[redacted], more is there", out


def test_a_line_of_words_with_slashes_takes_little_time(h):
    at = time.process_time()
    told(h, "In ~/x" + " A/b" * 4000)
    assert time.process_time() - at < 8


def test_a_line_of_dashes_takes_no_time(h):
    at = time.process_time()
    told(h, "In ~/Documents/Gone " + "-" * 100_000)
    assert time.process_time() - at < 2
