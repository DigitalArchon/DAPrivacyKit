"""What the review of 7acb1d8 found in cleaned books: the author in the head of a page was looked for in its first 64 KB, by a
pattern over its bytes. mat2 leaves the pages called .xml as they are, and in the others what isn't a <meta>. And of d98ddb0:
the data a page carries for search engines (JSON-LD) names its author too."""

from __future__ import annotations

import json
import os
import re
from typing import Any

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


def ld(data, kind="application/ld+json", around="%s") -> str:
    """A page with data for programs in its head."""
    text = data if isinstance(data, str) else json.dumps(data)
    return page(f'<script type="{kind}">{around % text.replace("&", "&amp;").replace("<", "&lt;")}</script>')


ORG = "https://schema.org"
PERSON = {"@type": "Person", "name": WHO}
DATA = {n: ld({"@context": ORG, "@type": "Book", "name": "The Long Road", **more}) for n, more in {
    "the review's": {"author": PERSON}, "a name": {"author": WHO}, "of several": {"author": [{"@type": "Person", "name": ""}, PERSON]},
    "in a list": {"author": {"@list": [WHO]}}, "in a language": {"author": {"@value": WHO, "@language": "en"}},
    "in languages": {"creator": {"name": {"en": WHO, "de": WHO}}}, "an address": {"author": {"@type": "Person", "name": "", "email": f"mailto:{WHO}@example.org"}},
    "a page of theirs": {"author": {"@id": f"https://example.org/{WHO}"}}, "in parts": {"contributor": {"givenName": "", "familyName": WHO}},
    "unknown, with an address": {"author": {"name": "Unknown", "email": f"{WHO}@example.org"}}, "a translator": {"translator": WHO},
    "who published it themselves": {"publisher": PERSON}, "deep in it": {"hasPart": [{"@type": "Chapter", "isPartOf": {"x": [[{"author": WHO}]]}}]},
    "the owner": {"copyrightHolder": {"@type": "Organization", "legalName": WHO}}, "who reviewed it": {"reviewedBy": WHO},
    "the whole address": {"http://schema.org/author": WHO}, "and with a prefix": {"schema:author": WHO}, "and a number sign": {"http://example.org/ns#creator": WHO},
}.items()} | {
    **{f"who published it, elsewhere in it, {n}": ld({"@context": [ORG, {"foaf": "http://xmlns.com/foaf/0.1/", "s": "http://schema.org/"}], "@graph": [
        {"@type": "Book", "publisher": who}, *nodes]}) for n, (who, *nodes) in {
            "the review's": ({"@id": "#p"}, {"@id": "#p", "name": WHO}), "an agent": ({"@id": "#p"}, {"@id": "#p", "@type": "foaf:Agent", "name": WHO}),
            "a person": ({"@id": "#p"}, {"@id": "#p", "@type": "s:Person", "name": WHO}), "one of two": ([{"@id": "#o"}, {"@id": "#p"}], {
                "@id": "#o", "@type": "Organization", "name": "Long Books"}, {"@id": "#p", "name": WHO}),
            "a person with a brand": ({"@id": "#p"}, {"@id": "#p", "@type": ["Person", "Organization"], "name": WHO})}.items()},
    "somewhere else in it": ld({"@context": ORG, "@graph": [{"@type": "Book", "author": {"@id": "#a"}}, {"@id": "#a", "@type": "Organization", "name": WHO}]}),
    "of a word of its own": ld({"@context": [ORG, {"w": "schema:author"}], "w": WHO}),
    "of one that stands for another": ld({"@context": {"s": "http://schema.org/", "w": {"@id": "v"}, "v": "s:author"}, "w": WHO}),
    "of a prefix cut in two": ld({"@context": {"s": "http://schema.org/auth"}, "s:or": WHO}),
    "a type of its own": ld({"@context": {"P": "http://schema.org/Person", "is": "@type"}, "editor": {"is": "P", "name": WHO}}),
    "a list of things": ld([{"@context": ORG, "@type": "WebPage"}, {"@context": "http://schema.org/", "author": WHO}]),
    "other data": ld({"page": {"meta": {"authorName": WHO}}}, "application/json"), "no kind of its own": ld({"author": WHO}, "Application/LD+JSON; charset=utf-8"),
    **{f"in a piece of its own {n}": ld({"author": WHO}, around=around) for n, around in enumerate((
        "\n//<![CDATA[\n%s\n//]]>\n", "/*<![CDATA[*/%s/*]]>*/", "<![CDATA[%s]]>", "\n//&lt;![CDATA[\n%s\n//]]&gt;\n", "/*&lt;![CDATA[*/%s/*]]&gt;*/"))},
    "hidden from old browsers": ld({"author": WHO}, around="<!--\n%s\n-->"), "in the body of it": page("", ld({"author": WHO}).split("title>")[2].split("</head")[0]),
    "after one that names nobody": ld({"name": "x"}).replace("</head>", ld({"author": WHO}).split("title>")[2].split("</head")[0] + "</head>")}
NAMED = {
    **DATA, "a content that isn't shown": page("", f'<span property="dc:creator" content="{WHO}">J.</span>'),
    "a link's": page(f'<link property="dc:creator" content="{WHO}" href="a.xhtml"/>'),
    "a person's, in RDFa": page("", f'<div property="schema:author" typeof="Person"><meta property="schema:name" content="{WHO}"/></div>'),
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
    "whose the rights are": page(f'<link rel="copyright" title="© 2026 {WHO}" href="c.xhtml"/>'), "by whom": page(f'<link rel="copyright" title="Copyright by {WHO}"/>'),
    "whose the rights are, by mail": page(f'<link rel="copyright" title="Copyright" href="mailto:{WHO}@example.org"/>'),
    "a page about them, elsewhere": page(f'<link rel="author" title="About the author" href="https://example.org/{WHO}"/>'),
    "both of a link": page(f'<link rel="copyright author" title="{WHO}" href="c.xhtml"/>'),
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
    "data that names nobody": ld({"@context": [ORG, {"n": "schema:name", "x": None}], "@type": ["Book", "Thing"], "n": "By hand", "author": {
        "@type": "Person", "name": "Unknown"}, "creator": [], "contributor": None, "publisher": {"@type": "Organization", "name": "Long Books"}, "x": [1, 2.5, True]}),
    **{f"a company that published it, {n}": ld({"@context": ORG, "@graph": [{"@type": "Book", "publisher": who}, *nodes]}) for n, (who, *nodes) in {
        "elsewhere": ({"@id": "#p"}, {"@id": "#p", "@type": "Organization", "name": "Long Books"}), "in two parts": (
            {"@id": "#p"}, {"@id": "#p", "name": "Long Books"}, {"@id": "#p", "@type": ["Brand", "NewsMediaOrganization"]}),
        "not in it": ({"@id": "https://example.org/#organization"},), "of both": (
            [{"@id": "#p"}, {"@type": "Library", "name": "The Library"}], {"@id": "#p", "@type": "Corporation", "name": "Long Books"})}.items()},
    "and whom it is about": ld({"@context": ORG, "about": {"@type": "Person", "name": "Napoleon"}, "character": [{"@type": "Person", "name": "Emma"}]}),
    "no data": ld("") + "", "code": page('<script>var author = "x";</script><script type="text/javascript">/* {"author": "x"} */</script>'),
    "other data that names nobody": ld("@prefix s: &lt;http://schema.org/> .".replace("&lt;", "<"), "text/turtle"),
    "a content of another kind": page("", '<span property="schema:datePublished" content="2026-12-28">today</span>'),
    "no author": page('<meta name="viewport" content="width=600, user-scalable=no"/><meta charset="utf-8"/><link rel="stylesheet" title="By hand" href="a.css"/>'),
    "a program": page('<meta name="generator" content="Sigil 2.0"/><meta name="author" content=""/><meta name="author" content="Unknown"/>'),
    "a page about the author": page('<link rel="author" href="about.xhtml"/>', f"<p>by {WHO}</p>"),
    # (as Sphinx writes them in every page of a book it makes)
    "a page about the rights": page('<link rel="copyright" title="Copyright" href="copyright.xhtml"/>'),
    "that page in another language": page('<link rel="copyright" title="Urheberrecht" href="#"/>'),
    "a page about the book": page('<link rel="author" title="About these documents" href="about.xhtml"/><link rel="author" title="Authors" href="a.xhtml"/>'),
    "a licence": page('<link rel="copyright" href="https://creativecommons.org/licenses/by/4.0/"/>'),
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


@pytest.mark.parametrize("data", [
    '{"author": ', "{author: 'x'}", '{"author": "x"} {}', '{"author": "x", "author": ""}', "[" * 100_000, "[" * 201 + "]" * 201, '{"n": "%s"}' % ("x" * (authors.MOST_TEXT + 200_000)),
    {"@context": "https://example.org/words.jsonld", "w": WHO}, {"@context": {"@import": "https://example.org/words.jsonld"}, "w": WHO},
    {"@context": {"w": {"@id": "schema:author", "@container": "@index"}}, "w": {WHO: {}}}, {"@context": [{"w": "a"}, {"w": "schema:author"}], "w": ""},
    {"@context": {"a": "b", "b": "a"}, "a": ""}], ids=range(12))
def test_data_in_a_page_that_cant_be_told_is_said(tmp_path, data):
    """Never fetched, and the rest of the page is read; what is too long ends the reading of it."""
    text = ld(data).replace("</head>", META + "</head>")
    got = look(tmp_path, "a.epub", book(text))
    assert got.unread == "OPS/pages/intro.xml"
    assert [who for _, who, _ in got.people] == ([] if len(text) > authors.MOST_TEXT else [WHO])


def lds(*pieces) -> str:
    """A page with several pieces of such data, each in a <script> of its own."""
    return page("".join(re.findall("<script.*?</script>", "".join(map(ld, pieces)), re.S)))


COMPANY, SOMEBODY = {"@type": "Organization", "name": "Long Books"}, {"name": WHO}
EX = [ORG, {"ex": "https://example.org/#"}]
# (who it says published the book, what else is in the page): the name of that publisher is COMPANY's or SOMEBODY's
REFERS: dict[str, Any] = {
    "in another script": lambda who: lds({"@context": ORG, "@type": "Book", "publisher": {"@id": "#p"}}, {"@context": ORG, "@id": "#p", **who}),
    "in one before it": lambda who: lds({"@context": ORG, "@id": "#p", **who}, {"@context": ORG, "@type": "Book", "publisher": {"@id": "#p"}}),
    "a whole address in another script": lambda who: lds({"@context": ORG, "publisher": {"@id": "https://example.org/#p"}}, {"@id": "https://example.org/#p", **who}),
    "a prefix, and the whole": lambda who: ld({"@context": EX, "@graph": [{"publisher": {"@id": "ex:p"}}, {"@id": "https://example.org/#p", **who}]}),
    "the whole, and a prefix": lambda who: ld({"@context": EX, "@graph": [{"publisher": {"@id": "https://example.org/#p"}}, {"@id": "ex:p", **who}]}),
    "id for @id": lambda who: ld({"@context": ORG, "@graph": [{"publisher": {"id": "#p"}}, {"id": "#p", **who}]}),
    "@id for id": lambda who: ld({"@context": ORG, "@graph": [{"publisher": {"@id": "#p"}}, {"id": "#p", **who}]}),
    "a word of its own for @id": lambda who: ld({"@context": [ORG, {"nr": "@id"}], "@graph": [{"publisher": {"nr": "#p"}}, {"@id": "#p", **who}]}),
    "in data of its own words": lambda who: ld({"publisher": {"id": "#p"}, "x": [{"id": "#p", "type": who.get("@type"), "name": who["name"]}]}),
    "@base": lambda who: ld({"@context": [ORG, {"@base": "https://example.org/"}], "@graph": [{"publisher": {"@id": "#p"}}, {"@id": "https://example.org/#p", **who}]}),
    "@base in one of two": lambda who: lds({"@context": [ORG, {"@base": "https://example.org/a/"}], "publisher": {"@id": "p"}}, {"@id": "https://example.org/a/p", **who}),
    "the page's own address": lambda who: ld([{"publisher": {"@id": "https://example.org/a.html#p"}}, {"@id": "#p", **who}]),
    **{f"an address with a / behind it: {a} {b}": lambda who, a=a, b=b: ld([{"publisher": {"@id": a}}, {"@id": b, **who}]) for a, b in (
        ("https://example.org/author/jane/", "/author/jane/"), ("https://example.org/author/jane/", "author/jane"), ("https://example.org/author/jane", "/author/jane/"),
        ("http://example.org/author/jane", "https://example.org/author/jane/"), ("https://example.org/", "/"), ("https://example.org", "./"))},
    **{f"one of the page's own: {a} {b}": lambda who, a=a, b=b: ld([{"publisher": {"@id": a}}, {"@id": b, **who}]) for a, b in (
        ("/", "./"), ("/people/1", "people/1"), ("./people/1/", "../people/1"), ("https://example.org/a.html?p=1", "?p=1"), ("https://example.org/b/a.html#me", "#me"))},
    "another site's, and the page's own": lambda who: ld([{"publisher": {"@id": "https://example.org/#p"}}, {"@id": "https://example.org/#p", **who}, {
        "@id": "#p", **(COMPANY if who == SOMEBODY else SOMEBODY)}]),
    "a part of an address": lambda who: ld([{"publisher": {"@id": "https://example.org/p"}}, {"@id": "/p", **who}]),
    "a plain address": lambda who: ld({"@context": [ORG, {"publisher": {"@id": "schema:publisher", "@type": "@id"}}], "@graph": [{"publisher": "#p"}, {"@id": "#p", **who}]}),
    "in a list of one": lambda who: ld([{"@context": ORG, "publisher": {"@list": [{"@id": "#p"}]}}, {"@id": "#p", **who}]),
    "with its type there": lambda who: ld([{"@context": ORG, "publisher": {"@id": "#p", "name": who["name"]}}, {"@id": "#p", "@type": who.get("@type", "Thing")}]),
    "the other way around": lambda who: ld({"@context": ORG, **who, "@reverse": {"publisher": {"@type": "Book", "name": "The Long Road"}}}),
    "a word for the other way around": lambda who: ld({"@context": [ORG, {"published": {"@reverse": "schema:publisher"}}], **who, "published": [{"name": "The Long Road"}]}),
    "the other way around, by reference": lambda who: lds({"@context": ORG, "@id": "#p", "@reverse": {"publisher": {"@id": "#book"}}}, {"@id": "#p", **who}),
    "a number": lambda who: ld({"publisher": {"id": 5}, "x": [{"id": 5, "type": who.get("@type"), "name": who["name"]}]}, "application/json"),
    "a number alone": lambda who: ld({"publisher": 5, "x": [{"id": 5, "type": who.get("@type"), "name": who["name"]}]}, "application/json"),
    "several": lambda who: ld({"@context": ORG, "publishers": [who, COMPANY]}), "http for https": lambda who: ld([
        {"publisher": {"@id": "http://example.org/#p"}}, {"@id": "https://example.org/#p", **who}]),
    "the longest part of an address there is": lambda who: ld([{"publisher": {"@id": "https://example.org/people/1"}}, {"@id": "/people/1", **who}, {
        "@id": "../companies/1", **(COMPANY if who == SOMEBODY else SOMEBODY)}, {"@id": "1", "@type": "Thing"}]),
    **{f"a relative address: {to}": lambda who, to=to: ld([{"publisher": {"@id": f"https://example.org/{to.lstrip('./')}"}}, {"@id": to, **who}])
       for to in ("people/1", "./people/1", "../people/1", "a.b/jane.html#me", "a/../people/1")},
    "one after a company": lambda who: page("", f'<p rel="dc:publisher"><b typeof="foaf:Organization"><meta property="foaf:name" content="Long Books"/></b>'
                                            f'<b {"typeof" if "@type" in who else "title"}="foaf:Organization"><meta property="foaf:name" content="{who["name"]}"/></b></p>'),
    "one with a picture": lambda who: page("", f'<p rel="dc:publisher"><b typeof="foaf:{who.get("@type", "Agent")}"><i property="foaf:logo" typeof="foaf:Image"></i>'
                                           f'<meta property="foaf:name" content="{who["name"]}"/></b></p>'),
    "one after somebody without a name": lambda who: page("", f'<p rel="dc:publisher"><b typeof="foaf:Person"></b><b typeof="foaf:{who.get("@type", "Agent")}">'
                                                          f'<i about="#p"><meta property="foaf:name" content="{who["name"]}"/></i></b></p>'),
    "a company's, in microdata": lambda who: page("", '<p itemprop="publisher" itemscope="" itemtype="https://schema.org/Organization"><meta itemprop="name" content="Long Books"/>'
                                                  f'<i itemprop="publisher" itemscope="" {"itemtype" if "@type" in who else "title"}="https://schema.org/Organization"><meta itemprop="name" content="{who["name"]}"/></i></p>'),
    **{f"a company's, in a rel, by {by}": lambda who, by=by: page("", '<p rel="dc:publisher"><b typeof="foaf:Organization"><meta property="foaf:name" content="Long Books"/>'
       f'<i {by}="dc:publisher" {"typeof" if "@type" in who or by == "property" else "title"}="foaf:{who.get("@type", "Agent")}"><u><meta property="foaf:name" content="{who["name"]}"/></u></i></b></p>')
       for by in ("property", "rel")},
    "one after a company's": lambda who: page("", '<p rel="dc:publisher"><b typeof="foaf:Organization"><i property="dc:publisher" typeof="foaf:Agent"/><meta property="foaf:name" content="Long Books"/></b>'
                                              f'<b typeof="foaf:{who.get("@type", "Agent")}"><meta property="foaf:name" content="{who["name"]}"/></b></p>'),
    **{f"a rel with {at}": lambda who, at=at: page("", f'<a rel="dc:publisher" {at}><b typeof="foaf:{who.get("@type", "Agent")}"><meta property="foaf:name" content="{who["name"]}"/></b></a>')
       for at in ('href="#p"', 'href="https://example.org/"', 'resource="#p"')},
    "in microdata": lambda who: page("", f'<p itemprop="publisher" itemscope="" {"itemtype" if "@type" in who else "title"}="https://schema.org/Organization">'
                                     f'<b><meta itemprop="name" content="{who["name"]}"/></b></p><i itemprop="offers"><meta itemprop="name" content="An offer"/></i>'),
    "in RDFa": lambda who: page("", f'<p property="schema:publisher" typeof="foaf:{who.get("@type", "Agent")}"><meta property="foaf:name" content="{who["name"]}"/></p>'),
    "in RDFa, by a rel": lambda who: page("", f'<p rel="dc:publisher"><b typeof="foaf:{who.get("@type", "Agent")}"><meta property="foaf:name" content="{who["name"]}"/>'
                                          "</b></p>"),
    "one of a piece's own": lambda who: ld({"@graph": [{"publisher": {"@id": "_:p"}}, {"@id": "_:p", **who}]}),
}


@pytest.mark.parametrize("how", REFERS)
def test_a_publisher_is_found_however_a_page_refers_to_it(tmp_path, how):
    """The review of 2a4b87b: one that wasn't found was taken for a company, and the page for one that names nobody."""
    got = look(tmp_path, "a.epub", book(REFERS[how](SOMEBODY)))
    assert ([who for _, who, _ in got.people], got.unread) == ([WHO], "")
    got = look(tmp_path, "a.epub", book(REFERS[how](COMPANY)))
    assert ([who for _, who, _ in got.people], got.unread) == ([], "")


@pytest.mark.parametrize("pieces", [
    [{"publisher": {"@id": "#p"}}], [{"publisher": {"@id": "_:p"}}, {"@id": "_:p", **COMPANY}], [{"publisher": {"@id": "p"}}],
    [{"publisher": {"@id": "#p"}}, {"@id": "https://example.org/#p", **COMPANY}], [{"@context": ORG, "publisher": [{"id": "#p"}, COMPANY]}],
    [{"publisher": COMPANY}, '{"x": '], [{"x": {"@context": {"@base": "https://example.org/"}}, "publisher": COMPANY}],
    [{"@id": "#p", "@reverse": {"publisher": {}}}]], ids=range(8))
def test_a_publisher_that_should_be_in_the_page_and_isnt_is_said(tmp_path, pieces):
    got = look(tmp_path, "a.epub", book(lds(*pieces)))
    assert (got.people, got.unread) == ([], "OPS/pages/intro.xml")


@pytest.mark.parametrize("who", ["author", "publisher"])
@pytest.mark.parametrize("there", [
    '<b itemprop="WHO" itemscope="" itemref="a p"></b>THERE', 'THERE<b property="schema:WHO" resource="#p"/>', '<a rel="schema:WHO" href="https://example.org/a.html#p">x</a>THERE',
    '<b property="schema:WHO" typeof="Agent" resource="[_:p]"/>THERE', '<link property="schema:WHO" resource="#p"/>THERE', 'THERE<link itemprop="WHO" href="#p"/>',
    '<a itemprop="WHO" href="https://example.org/a.html#p">x</a>THERE', '<link itemprop="WHO" href="#q"/><div itemscope="" itemid="#q">THERE</div>',
    '<b property="schema:WHO" resource="#p"/><div property="schema:about" resource="#q">THERE</div>',
    '<b itemprop="WHO" itemscope="" itemid="#p"/><i itemprop="about" itemscope="" itemid="#p"><meta itemprop="name" content="NAME"/></i>',
    '<ul rel="schema:WHO"><li>x</li><li resource="#p">J.</li></ul>THERE', 'THERE<p rel="schema:WHO"><a href="#p">J.</a></p>', '<link rel="WHO" href="#p"/>THERE', 'THERE<link rel="dc:WHO" resource="#p"/>',
    '<b property="schema:WHO" resource="https://example.org/people/7"/><i about="/people/7/">THERE</i>', '<b property="schema:WHO" resource="ex:j%C3%A9"/><i id="j\u00e9">THERE</i>',
    '<b property="schema:WHO" resource="#p"/><i property="schema:about" resource="#p"><meta property="schema:legalName" content="NAME"/></i>'], ids=range(17))
def test_who_made_a_page_told_about_in_another_place_of_it_is_said(tmp_path, who, there):
    """In microdata and RDFa: what refers to what isn't followed, but the page isn't called one that names nobody."""
    said = '<p id="p" about="_:p"><i><meta itemprop="name" content="%s"/></i></p>'
    got = look(tmp_path, "a.epub", book(page("", there.replace("WHO", who).replace("THERE", said % WHO).replace("NAME", WHO))))
    assert got.unread == "OPS/pages/intro.xml" and not any(WHO in x for _, x, _ in got.people)
    others = [said.replace("<p ", '<p typeof="Organization" ') % "Long Books", '<p id="q"><meta itemprop="name" content="The Long Road"/></p>',
              '<div itemscope="" itemtype="https://schema.org/Organization"><p id="p"><meta itemprop="name" content="Long Books"/></p></div>'][:2 if "itemref" in there else 3]
    if re.search("#q|NAME|<i id|<i about", there):  # (said in the very place that is a company's)
        there, others = re.sub('(="(?:#[pq]|/people/7/|j\u00e9)")>(THERE|<meta)', r'\1 typeof="Organization">\2', there), ['<meta itemprop="name" content="Long Books"/>']
    for other in others:
        at = there.replace("WHO", who).replace("THERE", other).replace("NAME", "Long Books")
        assert look(tmp_path, "a.epub", book(page("", at))).unread == "", at


@pytest.mark.parametrize("text, unread", [
    ('<b typeof="Organization"><i about="#p">THERE</i></b>', True), ('<b itemscope="" itemtype="https://schema.org/Organization"><i itemscope="" id="p">THERE</i></b>', True),
    ('<b itemprop="author" itemscope="" itemref="j"/><b itemscope="" itemtype="https://schema.org/Organization"><i id="j">THERE</i></b>', True),
    ('<b itemprop="author" itemscope="" itemref="j"/><b id="j" itemscope="" itemtype="https://schema.org/Organization">THERE</b>', False),
    ('<b itemprop="author" itemscope="" itemref="j"/><b itemscope="" itemtype="https://schema.org/Organization"><i id="j"/>THERE</b>', False),
    ('<a rel="foaf:knows" href="#p">THERE</a>', True), ('<a href="#p">THERE</a>', False), ('<a rel="foaf:knows" href="#q">THERE</a>', False), ('<i id="a/p">THERE</i>', True), ('<i about="#a%2Fp">THERE</i>', True),
    ('<b typeof="Organization"/><i id="p">THERE</i>', True), ('<b typeof="Organization"><i id="p">THERE</i></b>', False), ('<i id="q">THERE</i>', False),
    ('<ul rel="schema:author"><li resource="#p"/></ul><i about="#q">THERE</i>', False), ('<a rel="schema:author" rev="next" href="#p"/><i id="q">THERE</i>', False)])
def test_whose_the_name_in_a_place_is(tmp_path, text, unread):
    """A company's, in the tag that says it is one: not that of another thing told about in there, nor of what comes behind."""
    text = '<b property="schema:author" resource="#p"/>' + text.replace("THERE", f'<meta property="name" itemprop="name" content="{WHO}"/>')
    got = look(tmp_path, "a.epub", book(page("", text)))
    assert (got.people, got.unread) == ([], "OPS/pages/intro.xml" if unread else "")


@pytest.mark.parametrize("name", ["name", "givenName", "alternateName"])
def test_who_is_said_to_have_made_what_isnt_in_it_is_said(tmp_path, name):
    """rev="author": the one this is said in made what it leads to. rev="made", of a page's author, is another word, and names them."""
    at = f'<p about="#jane"><meta property="{name}" content="{WHO}"/><link rev="WORD" href="#book"/></p>'
    got = look(tmp_path, "a.epub", book(page("", at.replace("WORD", "schema:author"))))
    assert got.unread == "OPS/pages/intro.xml" or [x for _, x, _ in got.people] == [WHO]
    assert look(tmp_path, "a.epub", book(page("", '<p about="#p"><link rev="author" href="#book"/></p>'))).unread == ""
    got = look(tmp_path, "a.epub", book(page("", at.replace("WORD", "schema:author").replace('about="#jane"', 'typeof="foaf:Agent"'))))      # (of somebody without an address)
    assert got.unread == "OPS/pages/intro.xml" or [x for _, x, _ in got.people] == [WHO]
    assert look(tmp_path, "a.epub", book(page('<link rev="made" href="https://example.org/"/>', f'<p id="x"><meta property="name" content="{WHO}"/></p>'))).unread == ""


def test_the_other_name_of_who_made_it_is_theirs(tmp_path):
    for tag in ('property="schema:author" typeof="foaf:Agent"', 'itemprop="publisher" itemscope=""'):
        got = look(tmp_path, "a.epub", book(page("", f'<p {tag}><meta {tag.partition("=")[0]}="alternateName" content="{WHO}"/></p>')))
        assert ([x for _, x, _ in got.people], got.unread) == ([WHO], "")


def test_one_tag_that_refers_to_one_place_over_and_over_ends_too(tmp_path, monkeypatch):
    """14 MB of itemref="a a a …": Stop waited ten seconds, as only different places were counted."""
    counted, place = 0, authors._place

    def counting(to):
        nonlocal counted
        counted += 1
        return place(to)
    monkeypatch.setattr(authors, "MOST_PLACES", 1000)
    monkeypatch.setattr(authors, "_place", counting)
    for many, unread in ((1000, ""), (100_000, "OPS/pages/intro.xml")):
        assert look(tmp_path, "a.epub", book(page("", f'<b itemprop="author" itemscope="" itemref="{"a " * many}"/>'))).unread == unread and counted <= 5000


def test_one_tag_that_refers_to_millions_isnt_read_to_its_end(tmp_path, monkeypatch):
    """A 15 MB itemref= was split into all its numbers before they were counted: 555 MB."""
    import tracemalloc
    monkeypatch.setattr(authors, "MOST_PLACES", 1000)
    text = book(page("", f'<b itemprop="author" itemscope="" itemref="{" ".join(map(str, range(300_000)))}"/>'))
    (tmp_path / "b.epub").write_bytes(text)
    tracemalloc.start()
    got = authors.look(tmp_path / "b.epub", 60)
    most = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert got.unread == "OPS/pages/intro.xml" and most < 22 << 20         # (42 MB)


@pytest.mark.parametrize("tag", ['<a id="%s" property="name" content="x"/>', '<a rel="author" href="#%s"/>', '<b typeof="Organization"><a id="%s"><i property="name" content="x"/></a></b>'])
def test_what_refers_to_what_in_a_long_page_is_held_in_bounds(tmp_path, monkeypatch, tag):
    """Millions of places in a page were kept by their whole names: 1 GB for one of 240 MB, which is 2 MB in a file."""
    import tracemalloc
    at_most = 4000
    monkeypatch.setattr(authors, "MOST_PLACES", at_most)
    for many, unread in ((at_most, ""), (at_most + 1, "OPS/pages/intro.xml")):
        (tmp_path / "b.epub").write_bytes(book(page("", "".join(tag % f"{n}{'a' * 4000}\U0001f600" for n in range(many)))))
        tracemalloc.start()
        got = authors.look(tmp_path / "b.epub", 60)
        most = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        assert (got.people, got.unread) == ([], unread) and most < 20 << 20         # (64 MB; about 1 MB of it is the places)


@pytest.mark.parametrize("who, unread", [("author", "OPS/pages/intro.xml"), ("publisher", "")])
def test_a_pages_link_to_who_made_it_is_followed_and_not_to_its_site(tmp_path, who, unread):
    """<link rel="publisher"> in a page's head is what a site puts in every page, for itself."""
    got = look(tmp_path, "a.epub", book(page(f'<link rel="{who}" href="https://example.org/#p"/>', f'<p id="p"><i property="schema:name" content="{WHO}"/></p>')))
    assert ([x for _, x, _ in got.people if WHO in x], got.unread) == ([], unread)


def test_a_link_to_its_publisher(tmp_path):
    for link, name in ((f'title="{WHO}" href="https://example.org/"', [WHO]), (f'href="mailto:{WHO}@example.org"', [f"mailto:{WHO}@example.org"]),
                       ('title="About us" href="https://example.org/"', [])):
        assert [x for _, x, _ in look(tmp_path, "a.epub", book(page(f'<link rel="publisher" {link}/>'))).people] == name


def test_a_whole_address_that_names_nobody_is_looked_for_in_the_page_itself_too(tmp_path):
    for kind, names in (("Thing", ["https://example.org/p", WHO]), ("Organization", [WHO])):          # (that /p is that company isn't sure)
        got = look(tmp_path, "a.epub", book(ld([{"publisher": {"@id": "https://example.org/p"}}, {"@id": "https://example.org/p", "@type": kind}, {"@id": "/p", "name": WHO}])))
        assert ([who for _, who, _ in got.people], got.unread) == (names, "")


@pytest.mark.parametrize("where, his, hers", [
    ("https://janeroe.example/", "https://janeroe.example/", "https://janeroe.example"), ("https://janeroe.example", "https://janeroe.example", "https://janeroe.example/"),
    ("/people/1", "/people/1", "people/1"), ("/", "/", "./"), ("/#me", "/#me", "#me"), ("../jane", "../jane", "jane"), ("https://example.org/#me", "https://example.org/#me", "#me")])
@pytest.mark.parametrize("kind", ["WebSite", "Agent", None])
@pytest.mark.parametrize("inline", [False, True])
def test_a_company_under_an_address_written_another_way_says_nothing_of_who_published_it(tmp_path, where, his, hers, kind, inline):
    """The last look at the fixes of 2026-12-29: https://jane.example/ is hers and https://jane.example a company's, taken for one: nobody, and nothing said."""
    who = {"name": WHO, **({"@type": kind} if kind else {})}
    company = {"@id": hers, "@type": "Organization", "name": "Long Books"}
    at = [{"publisher": {"@id": where, **who}}, company] if inline else [{"publisher": {"@id": where}}, {"@id": his, **who}, company]
    got = look(tmp_path, "a.epub", book(ld(at)))
    assert ([x for _, x, _ in got.people], got.unread) == ([WHO], "")


def test_the_same_address_with_http_and_https_is_a_companys_all_the_same(tmp_path):
    got = look(tmp_path, "a.epub", book(ld([{"publisher": {"@id": "http://long.example/", "name": "Long Books"}}, {"@id": "https://long.example/", "@type": "Organization"}])))
    assert (got.people, got.unread) == ([], "")


def test_whose_book_it_is_the_other_way_around(tmp_path):
    for piece in ({"name": WHO, "@reverse": {"author": {"@id": "#book"}}}, {"@context": {"wrote": {"@reverse": "schema:author"}}, "name": WHO, "wrote": "#book"},
                  {"publisher": {"@id": f"https://orcid.org/{WHO}"}}):
        got = look(tmp_path, "a.epub", book(ld(piece)))
        assert [WHO in who for _, who, _ in got.people] == [True] and got.unread == ""


def test_things_with_the_same_number_arent_the_same_thing(tmp_path):
    """An @id is one thing's; a plain "id" in data of its own words can be a shop's and a user's."""
    got = look(tmp_path, "a.epub", book(ld({"publisher": {"id": "5"}, "shops": [{"id": "5", "type": "Store", "name": "S"}], "users": [{"id": "5", "name": WHO}]})))
    assert [who for _, who, _ in got.people] == [WHO]


def test_more_of_such_data_than_is_held_is_said(tmp_path):
    much = [{"x": "y" * (authors.MOST_TEXT - 20)}] * 4
    got = look(tmp_path, "a.epub", book(lds({"author": WHO}, *much, {"author": WHO + "2"})))
    assert ([who for _, who, _ in got.people], got.unread) == ([WHO], "OPS/pages/intro.xml")


@pytest.mark.parametrize("kind", ["text/turtle", "application/n-triples", "text/n3", "application/trig", "application/rdf+xml"])
def test_other_ways_to_write_such_data_are_no_clean_page(tmp_path, kind):
    got = look(tmp_path, "a.epub", book(ld(f'[] <http://schema.org/author> "{WHO}" .', kind)))
    assert (got.people, got.unread) == ([], "OPS/pages/intro.xml")


@pytest.mark.parametrize("words", [{"@base": "https://example.org/" + "a" * 900_000}, {"@base": "https://example.org/" + "a/" * 2000}, {"x": "https://example.org/" + "a" * 4000}])
def test_short_addresses_that_stand_for_long_ones_arent_all_written_out(tmp_path, words):
    """The third look at 2a4b87b's fixes: 15,000 of them behind a @base of 600 KB took all the memory there was."""
    pre, made = "x:" if "x" in words else "", 0
    whole = authors._Linked.address

    def counted(self, value):
        nonlocal made
        made += len(whole(self, value))
        return whole(self, value)
    with pytest.MonkeyPatch.context() as m:
        m.setattr(authors._Linked, "address", counted)
        got = look(tmp_path, "a.epub", book(ld({"@context": words, "@graph": [{"@id": f"{pre}{n}", "name": "x"} for n in range(15_000)], "author": WHO})))
    assert got.unread == "OPS/pages/intro.xml" and made < 20_000_000


@pytest.mark.parametrize("to", [*LINKS[:-1], *FOLDERS], ids=lambda t: t[-60:])
def test_a_folder_of_somebodys_in_the_data_of_a_page(tmp_path, to):
    got = look(tmp_path, "a.epub", book(ld({"@context": ORG, "url": [{"x": to}]})))
    assert ([what for what, _, _ in got.people], got.unread) == ([authors.PLACE] if to in FOLDERS else [], "")


@pytest.mark.parametrize("data", [
    {"author": [WHO + str(n) for n in range(60_000)]}, {str(n): {"author": n, "@id": "x"} for n in range(25_000)},
    '{"author": ' * 199 + "[%s]" % ",".join(["1"] * 400_000) + "}" * 199, {"@context": {str(n): f"x:{n + 1}" for n in range(40_000)}, "1": "x"},
    [{"publisher": {"@id": "#p", "name": ""}, "author": {"@id": "#p"}, "@id": "#p"} for _ in range(14_000)],
    [{"@id": "#p", "@reverse": {"publisher": {}, "author": 1}, "name": str(n)} for n in range(14_000)]], ids=range(6))
def test_much_data_in_a_page_is_read_within_its_time(tmp_path, data):
    import time
    start = time.monotonic()
    got = look(tmp_path, "a.epub", book(ld(data)), seconds=3)
    assert time.monotonic() - start < 6 and len(got.people) <= authors.MOST_NAMES


@pytest.mark.parametrize("publisher", [{"@id": "https://example.org/#p", **COMPANY}, {"@id": "https://example.org/#p"}], ids=["in full", "a reference"])
def test_thousands_of_works_of_one_publisher_are_read_whole(tmp_path, publisher):
    """Each time it was named, all that is said of it was looked at again: 4,000 took 16 seconds."""
    works = [{"n": n, "publisher": publisher} for n in range(5_000)] + [{"@id": "#p", **COMPANY}] * 5_000
    got = look(tmp_path, "a.epub", book(ld(works)), seconds=5)
    assert (got.people, got.unread) == ([], "")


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
        gaps.append(time.monotonic() - last)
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


CASES = {"utf-16": False, "far down": False, "a numeric reference": False, "a link": False, "the review's": False, "somewhere else in it": False,
         "data that names nobody": True, "no author": True, "a program": True}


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
