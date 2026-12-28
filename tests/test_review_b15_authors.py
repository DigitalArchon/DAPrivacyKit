"""What the review of e5c0dfc found in cleaned documents: who wrote their comments, which mat2 leaves and nothing lists, was
read by a tag's usual prefix, and in a document by itself only; and a listing of mat2's that failed part of the way was
taken for all there is."""

from __future__ import annotations

import io
import json
import os
import shutil
import tarfile
import zipfile
from pathlib import Path

import pytest

from conftest import make_host
from daprivacyscanner.host import CommandResult
from daprivacyscanner.tools import authors
from daprivacyscanner.tools import browser as B
from daprivacyscanner.tools import metadata as M
from daprivacyscanner.tools import transfer as T
from test_browser_sandbox import host, installed_tor, old, own_locks  # noqa: F401 - the fixtures

WHO = "Private Reviewer"
OFFICE, TEXT = "urn:oasis:names:tc:opendocument:xmlns:office:1.0", "urn:oasis:names:tc:opendocument:xmlns:text:1.0"
DC, META = "http://purl.org/dc/elements/1.1/", "urn:oasis:names:tc:opendocument:xmlns:meta:1.0"
WORD = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
SHEET = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
SHOW = "http://schemas.openxmlformats.org/presentationml/2006/main"


def packed(files, comp=zipfile.ZIP_DEFLATED) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", comp) as z:
        for name, text in files.items():
            z.writestr(name, text)
    return b.getvalue()


def tarred(name, data, mode="w") -> bytes:
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode=mode) as t:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
    return b.getvalue()


def odf(body="", o="office", d="dc", t="text", part="content.xml") -> bytes:
    """An OpenDocument file with these prefixes; `body` is written with {o}, {d}, {t}."""
    root = f'<{o}:document-content xmlns:{o}="{OFFICE}" xmlns:{d}="{DC}" xmlns:{t}="{TEXT}" xmlns:meta="{META}">'
    text = f"<?xml version='1.0' encoding='UTF-8'?>{root}<{o}:body>{body.format(o=o, d=d, t=t)}</{o}:body></{o}:document-content>"
    return packed({"mimetype": "application/vnd.oasis.opendocument.text", "content.xml": "<x/>", part: text})


COMMENTED = "<{o}:annotation><{d}:creator>" + WHO + "</{d}:creator><{t}:p>hi</{t}:p></{o}:annotation>"
TRACKED = ("<{t}:tracked-changes><{t}:changed-region><{t}:insertion><{o}:change-info><{d}:creator>" + WHO +
           "</{d}:creator></{o}:change-info></{t}:insertion></{t}:changed-region></{t}:tracked-changes>")


def ooxml(part, text) -> bytes:
    return packed({"[Content_Types].xml": "<Types/>", "docProps/core.xml": "<x author='its own, which exiftool lists'/>", part: text})


def word(part, body, w="w") -> bytes:
    return ooxml(part, f'<{w}:x xmlns:{w}="{WORD}">{body.format(w=w, who=WHO)}</{w}:x>')


DOCUMENTS = {
    "a comment.odt": (odf(COMMENTED), "comment by"),
    "another prefix.odt": (odf(COMMENTED, "O", "dcterm", "T"), "comment by"),
    "in a footer.ods": (odf(COMMENTED, part="styles.xml"), "comment by"),
    "initials.odp": (odf("<{o}:annotation><meta:creator-initials>" + WHO + "</meta:creator-initials></{o}:annotation>"), "comment by"),
    "a change.odt": (odf(TRACKED), "change by"),
    "a change, another prefix.odt": (odf(TRACKED, "a", "b", "c"), "change by"),
    "utf-16.odt": (packed({"content.xml": f"<a:annotation xmlns:a='{OFFICE}' xmlns:b='{DC}'><b:creator>{WHO}</b:creator></a:annotation>".encode("utf-16")}),
                   "comment by"),
    "a comment.docx": (word("word/comments.xml", "<{w}:comment {w}:author='{who}'/>"), "comment by"),
    "formatting.docx": (word("word/document.xml", "<{w}:rPrChange {w}:id='3' {w}:author='{who}'/>"), "change by"),
    "a footnote.docx": (word("word/footnotes.xml", "<{w}:ins {w}:author='{who}'/>", "q"), "change by"),
    "a comment.xlsx": (ooxml("xl/comments1.xml", f'<comments xmlns="{SHEET}"><authors><author>{WHO}</author></authors></comments>'), "comment by"),
    "a person.xlsx": (ooxml("xl/persons/person.xml", f"<personList><person displayName='{WHO}' id='1'/></personList>"), "user"),
    "a folder.xlsx": (ooxml("xl/workbook.xml", f"<workbook xmlns='{SHEET}'><x15ac:absPath xmlns:x15ac='urn:x' url='C:\\Users\\{WHO}\\Desktop\\'/></workbook>"),
                      "folder it was saved in"),
    "an author.pptx": (ooxml("ppt/commentAuthors.xml", f"<p:cmAuthorLst xmlns:p='{SHOW}'><p:cmAuthor name='{WHO}' id='0'/></p:cmAuthorLst>"), "user"),
}
CLEAN = {
    "plain.odt": odf("<{t}:p>nobody</{t}:p>"),
    "an empty part.odt": packed({"content.xml": "<x/>", "Configurations2/accelerator/current.xml": ""}),
    "plain.docx": word("word/document.xml", "<{w}:p>by {who}, the text says</{w}:p>"),
    "a shared folder.xlsx": ooxml("xl/workbook.xml", "<workbook><absPath url='D:\\Reports\\'/></workbook>"),
    "letters.zip": packed({"a.txt": "<author>x</author>", "b/": "", "log.gz": b"\x1f\x8b" + b"\0" * 30, "app.xml": "<not closed"}),
    "one.tar": tarred("a.jpg", b"x"),
}


def look(tmp_path, name, data, **kw) -> authors.Inside:
    path = tmp_path / name
    path.write_bytes(data)
    return authors.look(path, kw.pop("seconds", 20), **kw)


# ------------------------------------------------------------------ the reader

@pytest.mark.parametrize("name", DOCUMENTS)
def test_who_a_document_names_is_read_whatever_its_prefixes(tmp_path, name):
    data, what = DOCUMENTS[name]
    got = look(tmp_path, name, data)
    assert [(w, WHO in who) for w, who, _ in got.people] == [(what, True)] and got.unread == ""


@pytest.mark.parametrize("wrap", [
    lambda n, d: ("x.zip", packed({f"docs/{n}": d})), lambda n, d: ("x.zip", packed({f"docs/{n}": d}, zipfile.ZIP_LZMA)),
    lambda n, d: ("x.tar", tarred(n, d)), lambda n, d: ("x.tar.gz", tarred(n, d, "w:gz")), lambda n, d: ("x.tbz2", tarred(n, d, "w:bz2")),
    lambda n, d: ("x.tar.xz", tarred(n, d, "w:xz")), lambda n, d: ("x.zip", packed({"in.zip": packed({"in.tar.gz": tarred(n, d, "w:gz")})})),
    lambda n, d: ("x.zip", packed({"no-name-for-it": d})), lambda n, d: ("x.docx", ooxml("word/embeddings/sheet.xlsx", d))],
    ids=["zip", "zip, lzma", "tar", "tar.gz", "tbz2", "tar.xz", "nested", "by its first bytes", "in a document"])
@pytest.mark.parametrize("name", ["another prefix.odt", "a footnote.docx", "a comment.xlsx"])
def test_and_wherever_it_is(tmp_path, wrap, name):
    data, what = DOCUMENTS[name]
    got = look(tmp_path, *wrap(name, data))
    assert [(w, WHO in who) for w, who, _ in got.people] == [(what, True)] and got.unread == ""
    assert any(part.endswith(".xml") and "/" in part for _, _, part in got.people)


@pytest.mark.parametrize("name", CLEAN)
def test_a_document_that_names_nobody(tmp_path, name):
    got = look(tmp_path, name, CLEAN[name])
    assert (got.people, got.unread) == ([], "")


BOMB = f"<!DOCTYPE x [<!ENTITY a '{WHO}'>]><x>&a;</x>"


@pytest.mark.parametrize("name, data, part", [
    ("cut.odt", odf(COMMENTED)[:-40], "cut.odt"), ("not.odt", b"nothing", "not.odt"), ("not.tar.gz", b"\x1f\x8bno", "not.tar.gz"),
    ("bad.odt", packed({"content.xml": "<a><b></a>"}), "content.xml"), ("entity.odt", packed({"content.xml": BOMB}), "content.xml"),
    ("a.zip", packed({"in.odt": b"not one"}), "in.odt"), ("a.zip", packed({"d/in.odt": odf(COMMENTED)[:-40]}), "d/in.odt")])
def test_what_couldnt_be_read_to_its_end_is_said(tmp_path, name, data, part):
    assert look(tmp_path, name, data).unread == part


def test_a_protected_document_wasnt_read(tmp_path):
    data = bytearray(packed({"content.xml": "<x/>"}, zipfile.ZIP_STORED))
    for sig, at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        data[data.index(sig) + at] |= 1                      # the "encrypted" flag
    assert look(tmp_path, "a.odt", bytes(data)).unread == "content.xml"


def test_its_limits(tmp_path, monkeypatch):
    long = odf("<{t}:p>" + "x" * 200_000 + "</{t}:p>" + COMMENTED)
    monkeypatch.setattr(authors, "MOST_XML", 150_000)
    assert look(tmp_path, "long.odt", long).unread == "content.xml"
    monkeypatch.setattr(authors, "MOST_XML", 1 << 20)
    assert look(tmp_path, "long.odt", long).people
    data = DOCUMENTS["a comment.odt"][0]
    for _ in range(authors.DEEPEST):
        data = packed({"in.zip": data})
    assert look(tmp_path, "deep.zip", data).people and look(tmp_path, "deeper.zip", packed({"in.zip": data})).unread
    monkeypatch.setattr(authors, "MOST_NESTED", 1000)
    big = packed({"in.zip": packed({"a.bin": os.urandom(5000)})})
    assert look(tmp_path, "big.zip", big).unread == "in.zip"
    assert look(tmp_path, "late.odt", long, seconds=-1).unread == "late.odt"
    many = odf("".join(f"<{{o}}:annotation><{{d}}:creator>P{i}</{{d}}:creator></{{o}}:annotation>" for i in range(1000)))
    assert len(look(tmp_path, "many.odt", many).people) == authors.MOST_NAMES


@pytest.mark.parametrize("data", [odf(COMMENTED), tarred("a.odt", odf(COMMENTED), "w:gz"), packed({"a.odt": odf("<{t}:p>" + "x" * 300_000 + "</{t}:p>")})])
def test_it_ends_when_it_is_stopped(tmp_path, data):
    class Stop(Exception):
        pass
    path, asked = tmp_path / "a", []
    path.write_bytes(data)

    def check(at):
        asked.append(1)
        if len(asked) == at:
            raise Stop()
    authors.look(path, 20, lambda: check(0))
    every = len(asked)
    assert every >= 3
    for at in range(1, every + 1):
        asked.clear()
        with pytest.raises(Stop):
            authors.look(path, 20, lambda at=at: check(at))


# ------------------------------------------------------------------ where a cleaned copy is handed on

def tools(h, exiftool=True):
    """mat2 as it is with comments: a copy that keeps them, of which it lists nothing; nor does exiftool."""
    def mat2(argv):
        files = [Path(f) for f in argv[argv.index("--") + 1:]]
        if "--show" in argv:
            return CommandResult(argv, 0, "".join(f"  No metadata found in {f}.\n" for f in files))
        for f in files:
            shutil.copyfile(f, M.cleaned_name(f))
        return CommandResult(argv, 0)
    h.runner.handlers["mat2"] = mat2
    if exiftool:
        h.runner.handlers["exiftool"] = lambda argv: CommandResult(argv, 0, json.dumps([{"SourceFile": f} for f in argv[argv.index("--") + 1:]]))


CASES = [("letter.odt", DOCUMENTS["another prefix.odt"][0], False), ("letter.odt", DOCUMENTS["a change, another prefix.odt"][0], False),
         ("all.zip", packed({"letter.odt": DOCUMENTS["a comment.odt"][0]}), False), ("all.tar.gz", tarred("a.docx", DOCUMENTS["formatting.docx"][0], "w:gz"), False),
         ("all.zip", packed({"in.zip": packed({"a.odt": DOCUMENTS["a comment.odt"][0]})}), False), ("all.zip", packed({"a.odt": b"PK\x03\x04"}), False),
         ("letter.odt", CLEAN["plain.odt"], True), ("all.zip", packed({"a.odt": CLEAN["plain.odt"], "a.docx": CLEAN["plain.docx"]}), True)]
IDS = ["another prefix", "a change", "in a zip", "in a tar.gz", "nested", "unreadable in a zip", "nobody's", "nobody's, in a zip"]


@pytest.mark.parametrize("exiftool", [True, False], ids=["exiftool", "mat2 alone"])
@pytest.mark.parametrize("name, data, clean", CASES, ids=IDS)
def test_a_copy_that_names_somebody_isnt_called_clean(tmp_path, name, data, clean, exiftool):
    h = make_host(tmp_path, home_files={"Outbox/x": "", "papers/x": ""}, env={"XDG_RUNTIME_DIR": str(tmp_path)})
    tools(h, exiftool)
    for folder in ("Outbox", "papers"):
        (h.home / folder / "x").unlink()
        (h.home / folder / name).write_bytes(data)
    os.utime(h.home / "Outbox" / name, (1, 1))
    run = M.clean_many(h, M.collect([h.home / "papers"]).files).to_dict(h)
    out = M.run_outbox(h)
    assert (run["cleaned"], len(out.cleaned), len(out.not_cleaned)) == ((1, 1, 0) if clean else (0, 0, 1))
    if not clean:
        said = run["results"][0]["not_clean"]
        assert ("still says who made it" in said and "delete its comments, then clean it again" in said) or "couldn't be read to its end" in said


@pytest.mark.parametrize("name, data, clean", CASES, ids=IDS)
def test_nor_is_it_given_to_a_browser(host, request, name, data, clean):  # noqa: F811
    installed_tor(host)
    T.prepare(host, "tor-browser")
    tools(host)
    up, mine = T.uploads_dir(host, "tor-browser"), host.home / name
    mine.write_bytes(data)
    if clean:
        assert T.add(host, "tor-browser", mine, clean=True)["cleaned"]
        (up / name).unlink()
    else:
        with pytest.raises(T.TransferError, match="so it wasn't added"):
            T.add(host, "tor-browser", mine, clean=True)
        assert list(up.iterdir()) == []
    assert B.default_outbox(host, B.BROWSERS["tor"])
    box = host.home / "TempBrowser/Outbox for Tor Browser"
    (box / name).write_bytes(data)
    old(box / name)
    T.forget_recent()
    from daprivacyscanner.tools import owner
    assert owner.claim(host, "TempBrowser", host.home / "TempBrowser")
    request.addfinalizer(lambda: owner.release(host, "TempBrowser"))
    B.run_outboxes(host)
    B.run_outboxes(host)
    assert [p.name for p in up.iterdir()] == ([name] if clean else [])
    assert (box / ("Originals" if clean else "Not cleaned") / name).read_bytes() == data


# ------------------------------------------------------------------ mat2's own listing, cut short

def pictures(tmp_path, bad, exiftool):
    """Pictures mat2 lists; of `bad` ones it prints the first line and fails ("reader failed"), alone or with others."""
    h = make_host(tmp_path, home_files={"papers/a.jpg": "a", "papers/b.jpg": "b", "papers/c.jpg": "c"}, env={"XDG_RUNTIME_DIR": str(tmp_path)})
    asked = []

    def mat2(argv):
        files = [Path(f) for f in argv[argv.index("--") + 1:]]
        if "--show" not in argv:
            for f in files:
                shutil.copyfile(f, M.cleaned_name(f))
            return CommandResult(argv, 0)
        asked.append([f.name for f in files])
        out = ""
        for f in files:
            if f.name.startswith(bad):
                return CommandResult(argv, 1, out + f"[+] Metadata for {f}:\n", "reader failed")
            out += f"  No metadata found in {f}.\n"
        return CommandResult(argv, 0, out)
    h.runner.handlers["mat2"] = mat2
    if exiftool:
        h.runner.handlers["exiftool"] = lambda argv: CommandResult(argv, 1, "", "exiftool failed")
    return h, asked


@pytest.mark.parametrize("exiftool", [False, True], ids=["mat2 alone", "exiftool fails too"])
@pytest.mark.parametrize("bad", [("b",), ("a", "c"), ("none",)], ids=["the second", "the first and last", "none"])
def test_a_listing_that_failed_part_of_the_way_isnt_an_empty_one(tmp_path, bad, exiftool):
    h, asked = pictures(tmp_path, bad, exiftool)
    names, why = ["a.jpg", "b.jpg", "c.jpg"], "exiftool failed" if exiftool else "reader failed"
    paths = [h.home / "papers" / n for n in names]
    for metas in (M.show_many(h, paths), [M.show(h, p) for p in paths]):
        assert [bool(m.not_clean()) for m in metas] == [n.startswith(bad) for n in names]
        assert all("couldn't be checked" in m.not_clean() and why in m.error for m in metas if m.not_clean())
    if not exiftool:                                    # each of a failed run by itself
        assert asked[0] == names and asked[1:4] == [["a.jpg"], ["b.jpg"], ["c.jpg"]] and len(asked) == (4 if bad == ("none",) else 7)
    run = M.clean_many(h, M.collect([h.home / "papers"]).files).to_dict(h)
    assert run["cleaned"] == sum(not n.startswith(bad) for n in names)
    assert all(f.read_text() == f.name[0] for f in paths)


@pytest.mark.parametrize("exiftool", [False, True], ids=["mat2 alone", "exiftool fails too"])
def test_nor_is_its_copy_handed_on(host, exiftool):  # noqa: F811
    installed_tor(host)
    T.prepare(host, "tor-browser")
    fake, _ = pictures(host.home.parent / "other", ("a",), exiftool)
    host.runner.handlers.update(fake.runner.handlers)
    if not exiftool:
        host.runner.handlers.pop("exiftool", None)
    box = host.home / "Outbox"
    box.mkdir()
    for name in ("a.jpg", "b.jpg"):
        (host.home / name).write_text("x")
        (box / name).write_text("x")
        os.utime(box / name, (1, 1))
    with pytest.raises(T.TransferError, match=r"couldn't be checked \((mat2 couldn't read it \(reader|exiftool) failed.*so it wasn't added"):
        T.add(host, "tor-browser", host.home / "a.jpg", clean=True)
    assert T.add(host, "tor-browser", host.home / "b.jpg", clean=True)["cleaned"]
    run = M.run_outbox(host)
    assert run.cleaned == ["b.jpg"] and [n for n, _ in run.not_cleaned] == ["a.jpg"]
