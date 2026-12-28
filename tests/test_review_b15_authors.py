"""What the review of e5c0dfc found in cleaned documents: who wrote their comments, which mat2 leaves and nothing lists, was
read by a tag's usual prefix, and in a document by itself only; and a listing of mat2's that failed part of the way was
taken for all there is."""

from __future__ import annotations

import gzip
import io
import json
import os
import shutil
import struct
import tarfile
import time
import tracemalloc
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
DRAWN = "urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0"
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
    return packed({"[Content_Types].xml": "<Types/>", "docProps/app.xml": "<Properties><Application>a program</Application></Properties>", part: text})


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
    "a shared folder.xlsx": (ooxml("xl/workbook.xml", f"<workbook><absPath url='D:\\{WHO}&apos;s reports\\'/></workbook>"), "folder it was saved in"),
    "a view of one's own.xlsx": (ooxml("xl/workbook.xml", f"<workbook><customWorkbookView name='{WHO} - Personal View' personalView='1'/></workbook>"), "user"),
    "who may edit.docx": (word("word/document.xml", "<{w}:permStart {w}:id='1' {w}:ed='OFFICE\\{who}'/>"), "user"),
    "a mail merge.docx": (word("word/settings.xml", "<{w}:connectString {w}:val='User ID=Admin;Data Source=C:\\Users\\{who}\\list.xlsx;Mode=Read'/>"), "folder it names"),
    "a field.docx": (word("word/document.xml", "<{w}:instrText> INCLUDETEXT \"C:\\\\Users\\\\{who}\\\\part.docx\" </{w}:instrText>"), "folder it names"),
    "a linked picture.docx": (ooxml("word/_rels/document.xml.rels", f"<Relationships><Relationship Target='file:///C:\\Users\\{WHO}\\logo.png'/></Relationships>"),
                              "folder it names"),
    "a picture's description.pptx": (ooxml("ppt/slides/slide1.xml", f"<p:cNvPr xmlns:p='{SHOW}' descr='/Users/{WHO}/Pictures/photo.jpg'/>"), "folder it names"),
    "a linked section.odt": (odf("<{t}:section-source href='../../home/" + WHO + "/part.odt'/>"), "folder it names"),
    "a server's.odt": (odf("<{t}:section-source href='\\\\server\\homes\\" + WHO + "\\part.odt'/>"), "folder it names"),
    "a cloud's.docx": (ooxml("word/_rels/document.xml.rels", f"<R Target='https://acme-my.sharepoint.com/personal/{WHO}/Documents/x.xlsx'/>"), "folder it names"),
    "a scenario.ods": (odf("<{t}:scenario comment='Created by " + WHO + ", on 12/28/2026'/>"), "scenario by"),
    "a scenario in German.ods": (odf("<{t}:scenario comment='Erstellt von " + WHO + ", am 28.12.2026, 21:04:05'/>"), "scenario by"),
    "a field in pieces.docx": (word("word/document.xml", "<{w}:fldChar {w}:fldCharType='begin'/><{w}:instrText> INCLUDETEXT \"C:\\\\Us</{w}:instrText>"
                                    "<{w}:instrText>ers\\\\{who}\\\\part.docx\" </{w}:instrText><{w}:fldChar {w}:fldCharType='separate'/>"), "folder it names"),
    "a field in pieces, not ended.docx": (word("word/document.xml", "<{w}:instrText>\"/ho</{w}:instrText><{w}:instrText>me/{who}/a\"</{w}:instrText>"), "folder it names"),
    "a formula.xlsx": (ooxml("xl/worksheets/sheet1.xml", f'<c xmlns="{SHEET}"><f>HYPERLINK("file:///home/{WHO}/x.ods","open")</f></c>'), "folder it names"),
    "a name for cells.xlsx": (ooxml("xl/workbook.xml", f"<workbook><definedName name='a'>'C:\\Users\\{WHO}\\[x.xlsx]Sheet1'!A1</definedName></workbook>"), "folder it names"),
    "a picture's description.odt": (packed({"content.xml": f"<f xmlns:s='{DRAWN}'><s:desc>C:\\Users\\{WHO}\\a.png</s:desc></f>"}), "folder it names"),
    "a description.odt": (packed({"content.xml": "<x/>", "manifest.rdf": f"<R xmlns:dc='{DC}'><dc:creator>{WHO}</dc:creator></R>"}), "user"),
    "its properties elsewhere.docx": (ooxml("package/services/metadata/core-properties/8f1c.psmdcp", f"<c xmlns:dc='{DC}'><dc:creator>{WHO}</dc:creator></c>"), "user"),
    "a book.epub": (packed({"META-INF/container.xml": "<x/>", "toc.ncx": f"<ncx><docAuthor><text>{WHO}</text></docAuthor></ncx>"}), "user"),
    "a book's page.epub": (packed({"META-INF/container.xml": "<x/>", "a.xml": f"<html><head><meta name='author' content='{WHO}'><p></html>"}), "user"),
    "an author.pptx": (ooxml("ppt/commentAuthors.xml", f"<p:cmAuthorLst xmlns:p='{SHOW}'><p:cmAuthor name='{WHO}' id='0'/></p:cmAuthorLst>"), "user"),
}
CLEAN = {
    "plain.odt": odf("<{t}:p>nobody</{t}:p>"),
    "an empty part.odt": packed({"content.xml": "<x/>", "Configurations2/accelerator/current.xml": ""}),
    "plain.docx": word("word/document.xml", "<{w}:p>by {who}, the text says</{w}:p>"),
    "a link.docx": ooxml("word/_rels/document.xml.rels", "<R Target='https://example.org/home/news'/>"),
    "a link, further on.docx": ooxml("word/_rels/document.xml.rels", "<x><R Target='https://a.example.org/#/home/overview'/><R Target='http://b.example.org/login?next=/home/news'/></x>"),
    "a web page's formula.xlsx": ooxml("xl/worksheets/sheet1.xml", '<c><f>HYPERLINK("https://example.org/?a=/home/news","open")</f><f>SUM(A1:B2)/2</f></c>'),
    "a sample picture.docx": word("word/document.xml", "<{w}:d descr='C:\\Users\\Public\\Pictures\\Koala.jpg'/><{w}:d descr='/Users/Shared/a.png'/>"),
    "its own pictures.pptx": ooxml("ppt/slides/_rels/slide1.xml.rels", "<x><R Target='../media/image1.png'/><R Target='/ppt/media/image1.png'/></x>"),
    "a scenario in one's own words.ods": odf("<{t}:scenario comment='Best case, 5 % growth'/><{t}:scenario comment='Created by , on 12/28/2026'/>"),
    "a scenario in one's own words.xlsx": ooxml("xl/worksheets/sheet1.xml", "<x><scenario name='a' comment='Best case, 5 % growth'/></x>"),
    "a citation.docx": word("word/document.xml", '<{w}:instrText>ADDIN ZOTERO_ITEM "uris":["http://zotero.org/users/123/items/A"],"u":"http:\\/\\/zotero.org\\/users\\/123"</{w}:instrText>'
                            .replace('{w}', '\0').replace('{', '{{').replace('}', '}}').replace('\0', '{w}')),
    "where names were removed.docx": word("word/comments.xml", "<{w}:comment {w}:author='Author' {w}:initials='A'/><{w}:ins {w}:author='Unknown Author'/>"),
    "a program's.xlsx": ooxml("xl/comments1.xml", f'<comments xmlns="{SHEET}"><authors><author>openpyxl</author><author>tc={{A1B2-0}}</author></authors></comments>'),
    "nobody's.odt": odf(COMMENTED.replace(WHO, "Unknown Author").replace("<{t}:p>", "<meta:creator-initials>UA</meta:creator-initials><{t}:p>")),
    "a printer's, of any kind.odt": packed({"content.xml": "<x/>", "settings.xml": "<c><config-item name='PrinterName'>Generic Printer</config-item></c>"}),
    "letters.zip": packed({"a.txt": "<author>x</author>", "b/": "", "log.gz": b"\x1f\x8b" + b"\0" * 30, "app.xml": "<not closed"}),
    "one.tar": tarred("a.jpg", b"x"),
    "an empty one.zip": packed({"in.tar": b"\0" * 10240}),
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


def properties(name, text) -> bytes:
    """A workbook with these properties, in a letter: nothing but this reader lists them, and mat2 leaves them."""
    return ooxml("word/embeddings/sheet.xlsx", packed({"[Content_Types].xml": "<Types/>", name: text}))


@pytest.mark.parametrize("name, text", [
    ("docProps/core.xml", f"<c xmlns:q='{DC}'><q:creator>openpyxl</q:creator><lastModifiedBy>{WHO}</lastModifiedBy></c>"),
    ("docProps/core.xml", f"<c><creator xmlns='{DC}' lang='en'>{WHO}\n</creator></c>".encode("utf-16")),
    ("docProps/app.xml", f"<Properties><Application>Excel</Application><Manager>{WHO}</Manager><Company></Company></Properties>"),
    ("docProps/custom.xml", f"<Properties><property name='Checked by'><lpwstr>{WHO}</lpwstr></property><property name='Pages'><lpwstr>7</lpwstr></property></Properties>"),
    ("customXml/item1.xml", f"<p><SharedWithUsers><UserInfo><DisplayName>{WHO}</DisplayName><AccountId>7</AccountId></UserInfo></SharedWithUsers></p>")])
def test_the_properties_of_a_document_in_another(tmp_path, name, text):
    got = look(tmp_path, "letter.docx", properties(name, text))
    assert got.people == [("user", WHO, f"word/embeddings/sheet.xlsx/{name}")] and got.unread == ""


def test_a_label_isnt_a_name(tmp_path):
    """Microsoft's sensitivity labels are properties: their own name, "General", was listed as a user."""
    def props(**named):
        return "<Properties>" + "".join(f"<property name='{k}'><lpwstr>{v}</lpwstr></property>" for k, v in named.items()) + "</Properties>"
    label = {"MSIP_Label_0a1b_Name": "General", "MSIP_Label_0a1b_SiteId": "7", "Project name": "Alpha", "Filename": "a.xlsx"}
    assert look(tmp_path, "a.docx", properties("docProps/custom.xml", props(**label))).people == []
    owned = look(tmp_path, "b.docx", properties("docProps/custom.xml", props(**label, MSIP_Label_0a1b_Owner=WHO)))
    assert [who for _, who, _ in owned.people] == [WHO]


@pytest.mark.parametrize("path, found", [
    (r"Macintosh HD:Users:jane:Desktop:photo.png", ":Users:jane"), (r"C:\DOCUME~1\jane\LOCALS~1\Temp\a.jpg", r"C:\DOCUME~1\jane"),
    (r"file:///C:\Documents%20and%20Settings\jane\a.xls", r"file:///C:\Documents and Settings\jane"),
    ("../../../C:/Documents%20and%20Settings/jane/a.xls", "../../../C:/Documents and Settings/jane"),
    ("../../media/jane/STICK/report.ods", "../../media/jane/STICK/"), ("file:///run/media/jane/STICK/a.ods", "file:///run/media/jane/STICK/"),
    (r"\\fs01\users$\jane\a.xlsx", r"\\fs01\users$\jane"), (r"file:///\\fs01\users$\jane\a.xlsx", r"file:///\\fs01\users$\jane"),
    (r"\\wsl.localhost\Ubuntu\home\jane\a", r"\\wsl.localhost\Ubuntu\home\jane"), (r"\\?\C:\Users\jane\a", r"\\?\C:\Users\jane"),
    ("/var/home/jane/a", "/var/home/jane"), ("/Volumes/Macintosh HD/Users/jane/a", "/Volumes/Macintosh HD/Users/jane"),
    ("smb://server/homes/jane/a", "smb://server/homes/jane"), ("sftp://jane:secret@nas/a", "sftp://jane:…@nas"),
    ("file:///run/user/1000/gvfs/smb-share:server=nas,user=jane/a", "/gvfs/smb-share:server=nas,user=jane"),
    ("ms-excel:ofe|u|https://acme-my.sharepoint.com/personal/jane/a.xlsx", "https://acme-my.sharepoint.com/personal/jane"),
    (r"see https://example.org/home/x and C:\Users\jane\a", r"C:\Users\jane"),
    ("x" * (authors.PIECE - 9) + r" C:\Users\jane\a", r"C:\Users\jane"), ("x" * (authors.PIECE + 2037) + r" C:\Users\Public\a", None),
    ("file:///srv/www/home/index.html", None), ("file:///data/homes/jane/a", "file:///data/homes/jane"),
    ("file://server/share/home/jane/a", "file://server/share/home/jane"), (r"C:\Users\Public", None), ("https://example.org/a?b=C:/x", None), ("mailto:jane@example.org", None), ("ftp://ftp.example.org/users.txt", None)], ids=lambda v: str(v)[-40:])
def test_how_a_users_folder_is_written(tmp_path, path, found):
    value = path.replace("&", "&amp;").replace("|", "&#124;")
    got = look(tmp_path, "a.docx", ooxml("word/_rels/document.xml.rels", f"<R Target='{value}'/>"))
    assert [(what, who) for what, who, _ in got.people] == ([(authors.PLACE, found)] if found else []) and not got.unread


def test_a_folder_isnt_called_a_person(tmp_path):
    """"Its cleaned copy still says who made it", of a workbook saved in D:\\Reports."""
    def meta(*items):
        return M.FileMeta(tmp_path / "a.xlsx", [M.Item(key, "x", "people") for key in items]).not_clean()
    assert "still says a folder it was saved in or links to: " in meta(authors.FOLDER) and "with LibreOffice" in meta(authors.FOLDER)
    assert "a folder it was saved in or links to" in meta(authors.PLACE, authors.FOLDER)
    assert "still says who made it" in meta(authors.FOLDER, authors.USER)
    assert "Navigator" in meta(authors.SCENARIO) and "tracked changes" not in meta(authors.SCENARIO)


def test_a_printer_is_listed_and_no_reason_to_refuse_a_copy(tmp_path):
    data = packed({"content.xml": "<x/>", "settings.xml": "<c><config-item name='PrinterName'>Jane's HP</config-item></c>"})
    h = make_host(tmp_path, home_files={"papers/a.odt": ""}, env={"XDG_RUNTIME_DIR": str(tmp_path)})
    tools(h)
    (h.home / "papers/a.odt").write_bytes(data)
    meta = M.show(h, h.home / "papers/a.odt")
    assert [(i.key, i.value, i.group) for i in meta.items] == [(authors.PRINTER, "Jane's HP", "other")] and meta.not_clean() == ""


BOMB = f"<!DOCTYPE x [<!ENTITY a '{WHO}'>]><x>&a;</x>"


@pytest.mark.parametrize("name, data, part", [
    ("cut.odt", odf(COMMENTED)[:-40], "cut.odt"), ("not.odt", b"nothing", "not.odt"), ("not.tar.gz", b"\x1f\x8bno", "not.tar.gz"),
    ("bad.odt", packed({"content.xml": "<a><b></a>"}), "content.xml"), ("entity.odt", packed({"content.xml": BOMB}), "content.xml"),
    ("encoded.odt", packed({"content.xml": "<?xml version='1.0' encoding='x-unknown'?><x/>"}), "content.xml"),
    ("encoded.odt", packed({"content.xml": "<?xml version='1.0' encoding='hex'?><x/>"}), "content.xml"),
    ("a.zip", packed({"in.odt": b"not one"}), "in.odt"), ("a.zip", packed({"d/in.odt": odf(COMMENTED)[:-40]}), "d/in.odt")])
def test_what_couldnt_be_read_to_its_end_is_said(tmp_path, name, data, part):
    assert look(tmp_path, name, data).unread == part


def test_a_protected_document_wasnt_read(tmp_path):
    data = bytearray(packed({"content.xml": "<x/>"}, zipfile.ZIP_STORED))
    for sig, at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        data[data.index(sig) + at] |= 1                      # the "encrypted" flag
    assert look(tmp_path, "a.odt", bytes(data)).unread == "content.xml"


def header(size: int, kind: bytes = tarfile.REGTYPE) -> bytes:
    """An entry of a tar archive that says it is this large."""
    info = tarfile.TarInfo("a.odt")
    info.size, info.type = size, kind
    return info.tobuf(tarfile.GNU_FORMAT)


@pytest.mark.parametrize("data, seconds", [
    (gzip.compress(header(64 << 20, tarfile.GNUTYPE_LONGNAME) + bytes(64 << 20)), 20),      # a name of 64 MB, all of it read at once
    (header(1 << 62) + bytes(512), 20), (header(-1) + bytes(1024), 20),
    (gzip.compress(header(200 << 20) + bytes(200 << 20)), 0.05)])                           # all unpacked before the next entry is known
def test_an_odd_archive_takes_neither_memory_nor_time(tmp_path, data, seconds):
    tracemalloc.start()
    began = time.monotonic()
    got = look(tmp_path, "a.tar.gz", data, seconds=seconds)
    most, took = tracemalloc.get_traced_memory()[1], time.monotonic() - began
    tracemalloc.stop()
    assert got.unread and most < 24 << 20 and took < 10


def many_said(n: int) -> bytes:
    """A zip archive whose list names one small file `n` times."""
    whole = packed({"a": b""})
    listed, end = whole.index(b"PK\x01\x02"), whole.index(b"PK\x05\x06")
    entry = whole[listed:end]
    return whole[:listed] + entry * n + b"PK\x05\x06" + struct.pack("<4H2LH", 0, 0, 0, 0, len(entry) * n, listed, 0)


def part_of(text: bytes) -> bytes:
    return ooxml("word/document.xml", b"<x>" + text + b"</x>")


@pytest.mark.parametrize("make", [
    lambda: part_of(b"<a>" * 1_000_000), lambda: part_of(b"<a b='/" + b"x" * (40 << 20) + b"'/>"), lambda: part_of(b"<!--" + b"x" * (40 << 20) + b"-->"),
    lambda: part_of(b"".join(b"<a%d/>" % i for i in range(300_000))), lambda: part_of(b"".join(b"<a xmlns:b%d='u'/>" % i for i in range(300_000))),
    lambda: ooxml("word/document.xml", b"<!DOCTYPE x [<!ATTLIST a b CDATA '" + b"/a" * (1 << 20) + b"'>]><x>" + b"<a/>" * 100_000 + b"</x>"),
    lambda: packed({"in.zip": many_said(500_000)})],
    ids=["tags in tags", "a long value", "a long comment", "many names", "many prefixes", "a value for each", "a long list of files"])
def test_a_small_file_that_unpacks_to_much_takes_little(tmp_path, make):
    """300 KB held every other thread of the app for 20 seconds, Stop's too, or took 4 GB of memory."""
    data = make()
    assert len(data) < 3 << 20
    longest, last = 0.0, time.monotonic()

    def check():
        nonlocal longest, last
        now = time.monotonic()
        longest, last = max(longest, now - last), now
    tracemalloc.start()
    got = look(tmp_path, "a.zip", data, check=check)
    most = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert got.unread and most < 100 << 20 and longest < 5


def test_a_page_of_unfinished_tags_takes_no_time():
    began = time.monotonic()
    for text in (b"<meta " * 11_000, b"<meta name=" * 6_000, b"<meta name='author' " * 3_300, b"<meta" + b" name = 'author'" * 4_000):
        authors.PAGE_AUTHOR.findall(text)
    assert time.monotonic() - began < 2


def test_a_long_value_is_looked_through_in_pieces(tmp_path):
    """So that Stop is heard: nothing else runs while a pattern is searched for."""
    asked = 0

    def check():
        nonlocal asked
        asked += 1
    got = look(tmp_path, "a.docx", part_of(b"<a b='" + b"x" * (4 << 20) + b" /home/jane/a'/>"), check=check)
    assert [who for _, who, _ in got.people] == ["/home/jane"] and asked > 100


def test_a_formula_too_long_to_read_is_said_to_be(tmp_path):
    long = b"<f>" + b"A1+" * 600_000 + b"'/home/jane/[a.xlsx]b'!A1</f>"
    assert look(tmp_path, "a.xlsx", part_of(long)).unread == "word/document.xml"
    math = b"<m:f xmlns:m='http://schemas.openxmlformats.org/officeDocument/2006/math'><m:t>" + b"1 " * 600_000 + b"</m:t></m:f>"
    assert look(tmp_path, "a.docx", part_of(math)).unread == ""


def test_an_archive_of_very_many_files_is_read_only_so_far(tmp_path, monkeypatch):
    monkeypatch.setattr(authors, "MOST_FILES", 50)
    many = {f"{i}.txt": "x" for i in range(60)}
    assert look(tmp_path, "a.zip", packed({"b.odt": odf(COMMENTED), **many})).unread
    assert not look(tmp_path, "b.zip", packed(dict(list(many.items())[:50]))).unread
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as t:
        for i in range(60):
            t.addfile(tarfile.TarInfo(f"{i}.txt"), io.BytesIO())
    assert look(tmp_path, "a.tar", data.getvalue()).unread


def test_entries_with_long_names_are_all_read(tmp_path):
    """What an entry's header may take is counted for each: many of them, each within it, are an ordinary archive."""
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as t:
        for i in range(40):
            t.addfile(tarfile.TarInfo(f"{i}" + "/abcdefgh" * 6000 + ".txt"), io.BytesIO())
        info = tarfile.TarInfo("last.odt")
        info.size = len(odf(COMMENTED))
        t.addfile(info, io.BytesIO(odf(COMMENTED)))
    got = look(tmp_path, "a.tar", data.getvalue())
    assert not got.unread and [who for _, who, _ in got.people] == [WHO]


def test_what_goes_wrong_in_one_part_leaves_the_others_read(tmp_path):
    odd = packed({"content.xml": "<?xml version='1.0' encoding='x-unknown'?><x/>"})
    got = look(tmp_path, "a.zip", packed({"odd.odt": odd, "a.odt": odf(COMMENTED)}))
    assert got.unread == "odd.odt/content.xml" and [who for _, who, _ in got.people] == [WHO]


def test_a_very_long_path_takes_no_time():
    began = time.monotonic()
    for text in ("file:" + "/" * 300_000, "../" * 100_000 + "home", "\\\\" + "a" * 300_000, "/home/" * 50_000 + "/"):
        authors.USERS_FOLDER.search(text)
    assert time.monotonic() - began < 5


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


def test_one_odd_file_doesnt_stop_a_folder(tmp_path):
    """Its encoding's name, which Python doesn't know, ended the whole run, with nothing said of any file."""
    h = make_host(tmp_path, home_files={"papers/x": ""}, env={"XDG_RUNTIME_DIR": str(tmp_path)})
    tools(h)
    (h.home / "papers/x").unlink()
    (h.home / "papers/a.odt").write_bytes(packed({"content.xml": "<?xml version='1.0' encoding='x-unknown'?><x/>"}))
    (h.home / "papers/b.odt").write_bytes(CLEAN["plain.odt"])
    run = M.clean_many(h, M.collect([h.home / "papers"]).files).to_dict(h)
    assert run["cleaned"] == 1 and [bool(r["not_clean"]) for r in run["results"]] == [True, False]


def test_a_copy_isnt_left_when_checking_it_fails(tmp_path, monkeypatch):
    h = make_host(tmp_path, home_files={"papers/a.odt": "x"}, env={"XDG_RUNTIME_DIR": str(tmp_path)})
    tools(h)

    def fails(*_args):
        raise ValueError("odd")
    monkeypatch.setattr(M, "show", fails)
    with pytest.raises(ValueError):
        M.clean(h, h.home / "papers/a.odt")
    assert [p.name for p in (h.home / "papers").iterdir()] == ["a.odt"]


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
