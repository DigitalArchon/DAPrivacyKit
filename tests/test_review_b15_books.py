"""What the review of 7acb1d8 found in cleaned books: the author in the head of a page was looked for in its first 64 KB, by a
pattern over its bytes. mat2 leaves the pages called .xml as they are, and in the others what isn't a <meta>."""

from __future__ import annotations

import os

import pytest

from conftest import make_host
from daprivacyscanner.tools import authors
from daprivacyscanner.tools import metadata as M
from daprivacyscanner.tools import transfer as T
from test_browser_sandbox import host, installed_tor, old, own_locks  # noqa: F401 - the fixtures
from test_review_b15_authors import DC, WHO, look, packed, tools

BOX = '<?xml version="1.0"?><container xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles/></container>'
OPF = '<package xmlns="http://www.idpf.org/2007/opf"><metadata><dc:creator xmlns:dc="%s">%s</dc:creator></metadata></package>'
META = f'<meta name="author" content="{WHO}" />'


def page(head="", body="<p>x</p>", decl='<?xml version="1.0" encoding="utf-8"?>', kind="<!DOCTYPE html>") -> str:
    return f'{decl}{kind}<html xmlns="http://www.w3.org/1999/xhtml"><head><title>t</title>{head}</head><body>{body}</body></html>'


def book(text: str | bytes, name="OPS/pages/intro.xml", **more) -> bytes:
    return packed({"mimetype": "application/epub+zip", "META-INF/container.xml": BOX, "content.opf": OPF % (DC, ""), name: text, **more})


NAMED = {
    "plain": page(META), "utf-16": page(META, decl='<?xml version="1.0" encoding="utf-16"?>').encode("utf-16"),
    "utf-16, unsaid": page(META, decl="").encode("utf-16"), "latin": page(META, decl='<?xml version="1.0" encoding="windows-1252"?>').encode("cp1252"),
    "far down": page("<style>" + "a" * 70_000 + "</style>" + META), "very far down": page("<style>" + "a" * 5_000_000 + "</style>" + META),
    "a numeric reference": page(META.replace("author", "auth&#111;r")), "and in hexadecimal": page(META.replace("author", "&#x61;uthor")),
    "in the name": page(META.replace(" Rev", "&#32;Rev")), "capitals": page(f'<META NAME="AUTHOR" CONTENT="{WHO}" />'),
    "the other way round": page(f"<meta content='{WHO}' name='author'/>"), "over lines": page(META.replace(" ", "\n\t", 2)),
    "a > before it": page(f'<meta data-x="a>b" name="author" content="{WHO}"/>'), "in the body": page("", f"{META}<p>x</p>"),
    **{n: page(f'<meta name="{n}" content="{WHO}"/>') for n in (
        "DC.creator", "dc:Creator", "DCTERMS.creator", "dc.contributor", "citation_author", "web_author", "article:author")},
    "a property": page(f'<meta property="dcterms:creator" content="{WHO}"/>'), "microdata": page(f'<meta itemprop="author" content="{WHO}"/>'),
    "its text": page(f'<meta property="dcterms:creator">{WHO}</meta>'), "with a prefix": page().replace("<title>", f"<h:meta xmlns:h='x' name='author' content='{WHO}'/><title>"),
    "a link": page(f'<link rel="author" title="{WHO}" href="about.xhtml"/>'), "a link with others": page(f'<link rel="Author me" href="x" title="{WHO}"/>'),
    "a link by mail": page(f'<link rev="made" href="mailto:{WHO.replace(" ", ".")}@example.org"/>'.replace(WHO.replace(" ", "."), WHO)),
    "Dublin Core": page(f'<metadata><d:creator xmlns:d="{DC}">{WHO}</d:creator></metadata>'),
    "its terms": page(f'<metadata><d:creator xmlns:d="http://purl.org/dc/terms/">{WHO}</d:creator></metadata>'),
    "a drawing's": page("", f'<svg xmlns="http://www.w3.org/2000/svg"><metadata><c:Work xmlns:c="http://creativecommons.org/ns#" xmlns:d="{DC}">'
                            f"<d:creator><c:Agent><d:title>{WHO}</d:title></c:Agent></d:creator></c:Work></metadata></svg>"),
    "a space HTML declares": page(META, "<p>&nbsp;x&mdash;</p>"), "and before it": page(f'<meta name="x" content="&copy;"/>{META}'),
    "a contributor": page(f'<metadata><d:contributor xmlns:d="{DC}">{WHO}</d:contributor></metadata>'),
    "a contributor in its terms": page(f'<metadata><d:contributor xmlns:d="http://purl.org/dc/terms/">{WHO}</d:contributor></metadata>'),
    "a link to their page": page(f'<link rel="author" href="https://example.org/{WHO}"/>'), "without the scheme": page(f'<link rel="author" href="//example.org/{WHO}"/>'),
    "standing alone": page(META, "<p>&nbsp;x&mdash;</p>", decl="<?xml version='1.0' encoding='utf-8' standalone='yes'?>"),
    "standing alone, with a mark": b"\xef\xbb\xbf" + page(META, "<p>&nbsp;</p>", decl='<?xml version="1.0" standalone="yes"?>').encode(),
    "with spaces of its own": page(META, "<p>&nbsp;&dash;</p>", kind='<!DOCTYPE html [<!ENTITY nbsp "&#160;"><!ENTITY dash " \u2013 ">]>'),
    "schema.org": page("", f'<div itemprop="author" itemscope="" itemtype="http://schema.org/Person"><p><meta itemprop="name" content="{WHO}"/></p></div>'),
    "XHTML 1.1": page(META, "<p>&nbsp;</p>", kind='<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.1//EN" "http://www.w3.org/TR/xhtml11/DTD/xhtml11.dtd">')}
NOBODYS = {
    "no author": page('<meta name="viewport" content="width=600, user-scalable=no"/><meta charset="utf-8"/><link rel="stylesheet" title="By hand" href="a.css"/>'),
    "a program": page('<meta name="generator" content="Sigil 2.0"/><meta name="author" content=""/><meta name="author" content="Unknown"/>'),
    "a page about the author": page('<link rel="author" href="about.xhtml"/>', f"<p>by {WHO}</p>"),
    "what it is about, and its publisher": page(
        '<meta itemprop="author" content=""/><meta itemprop="name" content="The Long Road"/><p itemprop="publisher"><meta itemprop="name" content="Long Books"/></p>'
        '<p itemprop="author"><b/></p><meta itemprop="name" content="A road"/><meta name="authoring-tool" content="Pages"/>'
                             '<meta name="calibre:user_metadata:#genre" content="{}"/>'),
    "a program that contributed": page(f'<metadata><d:contributor xmlns:d="{DC}">calibre (8.1.0) [https://calibre-ebook.com]</d:contributor></metadata>'),
    "only the opf's": page("<style>author</style>")}
LINKS = ["/home/news", "/home/news/2026/a.html", "../home/chapter2.xhtml", "../../home/a/b.xhtml", "/Users/list", "../Users/a.xhtml", "/media/a/b/c.jpg",
         "chapter2.xhtml#home/a/b", "https://example.org/home/jane/", "?next=/home/news", "url(/home/theme/a.png)", "../media/set/a/b.png", "/home/support/downloads/guide.pdf",
         "../home/city/library/index.xhtml", "%2Fhome%2Fnews", "/home/a.png 1x, /home/b/c.png 2x", "x" * 65_500 + " /home/news/a.html", "#a=/home/news&amp;b=/media/a/b/c"]
FOLDERS = ["file:///home/jane/a.png", r"C:\Users\jane\a.png", "C:/Users/jane/a.png", "file:///C:/Users/jane/a.png", r"\\server\homes\jane\a.png", "smb://jane@server/a",
           "/home/jane/Pictures/a.png", "../../home/jane/Documents/a.png", "/Users/jane/Library/Fonts/a.ttf", "/home/jane/.cache/a.png", "file:///home/j%C3%A4ne/a.png",
           "/run/media/jane/USB/a.png", "/run/user/1000/gvfs/smb-share:server=nas,share=jane/a.png", "/var/home/jane/a.png", "/Volumes/Mac/Users/jane/a.png",
           "https://contoso-my.sharepoint.com/personal/jane_doe_contoso_com/Documents/a.docx", "https://d.docs.live.net/0123456789abcdef/a.docx",
           "/home/news /home/jane/Pictures/a.png", "%2Fhome%2Fjane%2FDocuments%2Fa.png", "x" * 65_500 + " /home/jane/Documents/a.png", "/home/news " * 9000 + "C:/Users/jane/a"]


@pytest.mark.parametrize("ext", ["xml", "xhtml", "html", "htm", "xht"])
@pytest.mark.parametrize("name", NAMED)
def test_the_author_in_a_page_is_read_however_it_is_written(tmp_path, name, ext):
    got = look(tmp_path, "a.epub", book(NAMED[name], f"OPS/pages/intro.{ext}"))
    assert [(what, WHO in who) for what, who, _ in got.people] == [(authors.PAGE, True)] and got.unread == ""


@pytest.mark.parametrize("name", NOBODYS)
def test_a_page_that_names_nobody(tmp_path, name):
    got = look(tmp_path, "a.epub", book(NOBODYS[name]))
    assert (got.people, got.unread) == ([], "")


@pytest.mark.parametrize("bad", [
    "<html><head>" + META + "<p></html>", "<html>", "not one", b"\xff\xfe<", page(META).encode("utf-16")[:-9],
    "<a>" * 5000,
    *(page(META, kind=f"<!DOCTYPE html [{x}]>") for x in (
        "<!ENTITY a 'longer'>", f"<!ENTITY me '{WHO}'>", "<!ENTITY a 'b'><!ENTITY c '&a;&a;'>", "<!ENTITY a '&#38;b;'>", "<!ENTITY a '<b/>'>",
        "<!ENTITY a SYSTEM 'file:///etc/passwd'>", "<!ENTITY % a 'b'>", "<!ATTLIST p a CDATA 'b'>", "".join(f"<!ENTITY a{n} 'b'>" for n in range(2001))))], ids=range(15))
def test_a_page_that_couldnt_be_read_to_its_end_is_said(tmp_path, bad):
    assert look(tmp_path, "a.epub", book(bad)).unread == "OPS/pages/intro.xml"


@pytest.mark.parametrize("ext", ["xhtml", "ncx"])
@pytest.mark.parametrize("attribute", ["href", "src", "data-next", "onclick", "style", "alt", "title", "absref", "content"])
@pytest.mark.parametrize("to", [*LINKS, *FOLDERS], ids=lambda t: t[-60:])
def test_a_link_in_a_page_isnt_a_folder_of_somebodys(tmp_path, to, attribute, ext):
    """Any link to a part of a site called home was, and the book's cleaned copy was held back for it."""
    if to in LINKS and attribute in ("alt", "title", "absref", "content"):    # no link there (Inkscape's absref, a <meta name="source">):
        to, folder = "/home/jane/book/a.png", True                          # what has the form of a user's folder is one
    else:
        folder = to in FOLDERS
    got = look(tmp_path, "a.epub", book(page("", f'<p><a {attribute}="{to}">x</a></p>'), f"OPS/a.{ext}"))
    assert ([what for what, _, _ in got.people], got.unread) == ([authors.PLACE] if folder else [], "")


@pytest.mark.parametrize("character", ["\U0001f600", "b", "\u2014"])
@pytest.mark.parametrize("name", ["a", "nbsp"])
def test_a_page_is_never_more_than_there_is_in_it(tmp_path, monkeypatch, character, name):
    """17 KB of a book became 1.6 GB, and no other thread of the app ran for 10 seconds: a name of one letter, declared to
    stand for 20 characters, and a pattern over a whole attribute."""
    longest, long_enough = [], len(name) + 2 >= len(character.encode())
    place = authors._Reader.place
    monkeypatch.setattr(authors._Reader, "place", lambda self, text, *a: longest.append(len(text.encode())) or place(self, text, *a))
    for of, read in ((character, long_enough), (character * 20, False)):
        text = page("", f'<p x="{f"&{name};" * 100_000}"/>', kind=f'<!DOCTYPE html [<!ENTITY {name} "{of}">]>')
        got = look(tmp_path, "a.epub", book(text))
        assert (got.unread == "") is read
        assert max(longest, default=0) <= len(text)


@pytest.mark.parametrize("attribute", ["href", "alt"])
@pytest.mark.parametrize("piece", ["/home/", "c:", "\\", "file:/a/a", "../", "/home/a/", "%2F", "/media/"])
def test_a_long_link_is_read_a_piece_at_a_time(tmp_path, piece, attribute):
    """And the other threads run in between."""
    import threading
    import time
    data = book(page("", f'<p {attribute}="{piece * (6_000_000 // len(piece))}"/>'))
    gaps, done = [], threading.Event()

    def beat():
        last = time.monotonic()
        while not done.wait(0.002):
            now = time.monotonic()
            gaps.append(now - last)
            last = now
    t = threading.Thread(target=beat)
    t.start()
    try:
        assert look(tmp_path, "a.epub", data).unread == ""
    finally:
        done.set()
        t.join()
    assert max(gaps) < 0.8                                                  # 0.05 s here; a busy computer takes longer


@pytest.mark.parametrize("name, data", [
    ("no container.epub", packed({"mimetype": "application/epub+zip", "OPS/pages/a.xml": page(META)})),
    ("with a content.xml.epub", book(page(META), **{"content.xml": "<x/>"})),
    ("with an Office file's list.epub", book(page(META), **{"[Content_Types].xml": "<x/>"})),
    ("in one.zip", packed({"books/a.epub": book(page(META))})),
    ("in one, by no such name.zip", packed({"a": book(page(META))}))], ids=lambda v: v if isinstance(v, str) else "")
def test_what_counts_as_a_book(tmp_path, name, data):
    got = look(tmp_path, name, data)
    assert [who for _, who, _ in got.people] == [WHO] and not got.unread


def test_its_properties_are_read_where_nothing_else_does(tmp_path):
    """exiftool and mat2 read those of a book by itself."""
    data = book(page(), **{"content.opf": OPF % (DC, WHO)})
    assert look(tmp_path, "a.epub", data).people == []
    assert [who for _, who, _ in look(tmp_path, "a.zip", packed({"a.epub": data})).people] == [WHO]


CASES = {"utf-16": False, "far down": False, "a numeric reference": False, "a link": False, "no author": True, "a program": True}


@pytest.mark.parametrize("name, clean", CASES.items(), ids=CASES)
def test_a_copy_of_a_book_that_names_somebody_isnt_called_clean(tmp_path, name, clean):
    h = make_host(tmp_path, home_files={"Outbox/x": "", "papers/x": ""}, env={"XDG_RUNTIME_DIR": str(tmp_path)})
    tools(h)
    for folder in ("Outbox", "papers"):
        (h.home / folder / "x").unlink()
        (h.home / folder / "a.epub").write_bytes(book({**NAMED, **NOBODYS}[name]))
    os.utime(h.home / "Outbox/a.epub", (1, 1))
    run = M.clean_many(h, M.collect([h.home / "papers"]).files).to_dict(h)
    out = M.run_outbox(h)
    assert (run["cleaned"], len(out.cleaned), len(out.not_cleaned)) == ((1, 1, 0) if clean else (0, 0, 1))
    if not clean:
        said = run["results"][0]["not_clean"]
        assert "still says who made it" in said and "take the author out of the head of its pages" in said and "comments" not in said


@pytest.mark.parametrize("name, clean", CASES.items(), ids=CASES)
def test_nor_is_it_given_to_a_browser(host, name, clean):  # noqa: F811
    installed_tor(host)
    T.prepare(host, "tor-browser")
    tools(host)
    mine = host.home / "a.epub"
    mine.write_bytes(book({**NAMED, **NOBODYS}[name]))
    if clean:
        assert T.add(host, "tor-browser", mine, clean=True)["cleaned"]
    else:
        with pytest.raises(T.TransferError, match="so it wasn't added"):
            T.add(host, "tor-browser", mine, clean=True)
        assert list(T.uploads_dir(host, "tor-browser").iterdir()) == []
