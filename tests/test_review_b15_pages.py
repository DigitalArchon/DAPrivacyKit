"""What the second look at the fixes to d98ddb0 found in cleaned books and Office files: who made a page is said in more ways than
an "author" (a link in Dublin Core's words, an editor, a colorist, created_by), data that names somebody else counted, one long
word took the time of the whole app, and the menu of an ordinary book was taken for a title of its owner's."""

from __future__ import annotations

import threading
import time

import pytest

from conftest import make_host
from daprivacyscanner.tools import authors
from daprivacyscanner.tools import metadata as M
from test_review_b15_authors import DC, WHO, look, packed, tools
from test_review_b15_books import BOX, META, ORG, book, ld, page

AT = f"https://people.example/{WHO}"
FOLDER = r"C:\Users\jane\a.png"
MADE = {
    "a link in Dublin Core's words": page(f'<link rel="DCTERMS.creator" href="{AT}"/>'), "with a prefix": page(f'<link rel="dc:creator" href="{AT}"/>'),
    "a link of microdata": page("", f'<div itemscope=""><link itemprop="author" href="{AT}"/></div>'), "of RDFa": page(f'<link property="schema:author" href="{AT}"/>'),
    "a link to their own": page(f'<link rel="me" href="{AT}"/>'), "a resource": page("", f'<div property="schema:author" resource="{AT}"></div>'),
    "an itemid": page("", f'<div itemprop="author" itemscope="" itemtype="https://schema.org/Person" itemid="{AT}"></div>'),
    "a value": page("", f'<data itemprop="author" value="{WHO}">J.</data>'), "Word's changes": page("", f'<ins cite="mailto:{WHO.replace(" ", "%20")}">x</ins>'),
    "inside whoever made it": page("", f'<div rel="schema:author"><span property="schema:name" content="{WHO}">J</span></div>'),
    "a part of their name": page("", f'<div property="schema:author"><span property="schema:familyName" content="{WHO}">J</span></div>'),
    "a person": page("", f'<div vocab="https://schema.org/" typeof="Person"><span property="name" content="{WHO}">J</span></div>'),
    "their site": page("", f'<div itemprop="author"><link itemprop="url" href="{AT}"/></div>'),
    **{f"a content: {w}": page("", f'<span property="{w}" content="{WHO}">x</span>') for w in (
        "schema:translator", "schema:editor", "schema:illustrator", "schema:copyrightHolder", "cc:attributionName", "foaf:maker", "schema:publisher")},
    **{f"a meta: {w}": page(f'<meta name="{w}" content="{WHO}"/>') for w in ("changedby", "created_by", "DC.rightsHolder", "copyright", "Last-Modified-By")},
    **{f"the rights in a picture: {w}": page("", f'<svg xmlns="http://www.w3.org/2000/svg"><metadata><c:Work xmlns:c="http://creativecommons.org/ns#" xmlns:d="{DC}">'
       f"<d:{w}><c:Agent><d:title>{WHO}</d:title></c:Agent></d:{w}></c:Work></metadata></svg>") for w in ("rights", "publisher")},
    "a page of Word's": page(f'<xml xmlns:o="urn:schemas-microsoft-com:office:office"><o:DocumentProperties><o:LastAuthor>{WHO}</o:LastAuthor></o:DocumentProperties></xml>'),
    **{f"data: {w}": ld({"@context": [ORG, "https://www.w3.org/ns/pub-context"], "@type": "Book", w: WHO}) for w in (
        "artist", "colorist", "inker", "letterer", "penciler", "creditText", "copyrightNotice", "rightsHolder", "publisher", "producer", "composer",
        "photographer", "writer", "sdPublisher", "readBy", "created_by", "modified_by", "publishedBy", "dc:creator", "coauthors")},
    "data of the library's": ld({"@context": {"marcrel": "http://id.loc.gov/vocabulary/relators/"}, "marcrel:aut": WHO}),
    "data of friends": ld({"@context": {"foaf": "http://xmlns.com/foaf/0.1/"}, "foaf:maker": {"foaf:name": WHO}}),
    "an account": ld({"displayName": WHO, "email": ""}, "application/json"), "a user": ld({"user": {"name": WHO}}, "application/json"),
    "somebody the data says is one": ld({"@context": ORG, "x": {"additionalType": "https://schema.org/Person", "name": WHO}}),
    "a number, and nothing else": ld({"@context": ORG, "author": {"@id": f"#{WHO}"}})}
PERSON = {"@type": "Person", "name": WHO}
# names the patterns before found, and the ones after them had lost (the third look): a number, a language or an s behind it, somebody in
# front of it, a word that begins as a program's does, what is in a dict or beside what only somebody has
IN_DATA = {
    **{w: {w: WHO} for w in ("userNames", "fullNames", "firstName1", "full_name_en", "userDisplayName", "user_display_name", "contributorTypesetter",
                             "contributorProgrammer", "DC.contributor.typesetter", "DC.creator.personalName", "indexedBy", "lastModifiedByDisplayName")},
    **{w: {w: f"{WHO}@example.org"} for w in ("mailto", "emailTo", "contactEmail2", "foaf:mbox")}, "emails": {"emails": [f"{WHO}@example.org"]},
    "a value": {"email": {"@value": f"{WHO}@example.org"}}, "not for robots": {"email": f"{WHO} at example dot org"}, "a picture of them": {"displayName": WHO, "photo": "x"},
    "no linked data": {"references": [{"lastEditedBy": WHO}], "subject": {"x": 1}}, "about, elsewhere": {"subject": {"author": WHO}}}
MADE |= {
    "their page, whatever it is asked for": page(f'<link rel="author" href="{AT}?action=history"/>'),
    **{f"plain data: {n}": ld(x, "application/json") for n, x in IN_DATA.items()},
    **{f"a name in parts: {w}": page("", f'<span property="{w}" content="{WHO}">x</span>') for w in (
        "author.name", "article:author:name", "DC.creator.personalName", "creator/name", "http://purl.org/dc/terms/creator.personalName", "x:userDisplayName")},
    **{f"a mail address: {w}": page(f'<meta property="{w}">{WHO}@example.org</meta><meta property="{w}">none</meta>') for w in ("schema:email", "foaf:mbox")},
    **{f"a publisher who may be one: {w}": ld({"@context": {"dct": "http://purl.org/dc/terms/"}, "dct:publisher": {"@type": w, "name": WHO}}) for w in (
        "foaf:Agent", "vcard:Individual", "Thing", "Person ", "")}, "a publisher of a program's": ld({"publisher": {"type": "user", "name": WHO}}, "application/json"),
    **{f"somebody of a kind: {w}": ld({"type": w, "firstName": WHO, "email": f"{WHO}@example.org"}, "application/json") for w in (
        "librarian", "UniversityStudent", "LibraryUser", "institutional", "institution_user", "group", "store", "brand")},
    "a publisher who is a person": ld({"@context": ORG, "publisher": {"@type": ["Person", "Organization"], "name": WHO}})}
ELSE = {
    "whom it is about, in parts": {"about": {**PERSON, "givenName": WHO, "familyName": WHO, "email": "a@example.org"}},
    "what it is about, by somebody": {"about": {"@type": "Book", "author": PERSON}}, "what it cites": {"citation": [{"@type": "Book", "author": PERSON}, "Darwin, C."]},
    "how it is sorted": {"options": {"sortBy": "date", "group_by": "category", "sorted by": "x", "stackBy": "y"}}, "a program": {"creatorTool": "Adobe InDesign 19"},
    "a question": {"fields": [{"displayName": "Question 1", "emailLabel": "E-mail"}]}, "a company": {"publisher": {
        "@type": "Organization", "name": "Long Books", "legalName": "Long Books Ltd", "email": "info@example.org"}},
    "a company said elsewhere": {"publisher": {"@id": "#o"}, "x": {"@id": "#o", "@type": "NewsMediaOrganization", "name": "Long Books"}},
    **{f"a publisher: {w}": {"publisher": {"@type": w, "name": "Long Books", "legalName": "Long Books Ltd"}} for w in ("CollegeOrUniversity", "Brand", "Library", "BookStore")},
    **{f"rights of everybody's: {w}": {"copyrightNotice": w} for w in ("CC BY 4.0", "cc-by-nc-sa 3.0 Unported", "Creative Commons Attribution-ShareAlike 4.0 International License",
                                                                       "Public domain", "All rights reserved.", "https://creativecommons.org/licenses/by/4.0/")},
    **{f"rights of everybody's, more: {w}": {"copyrightNotice": w} for w in ("CC BY-SA 3.0 US", "CC BY 4.0 DEED", "Creative Commons Attribution 4.0 International (CC BY 4.0)")},
    "whom it cites, further in": {"props": {"ld": {"@type": "Book", "about": PERSON, "character": PERSON, "citation": [{"@type": "Book", "author": PERSON}]}}},
    "words on a page": {"emailHelp": "We look at it at once. Thanks.", "displayName": "Quiz 1", "picture": "q.png", "openName": "x"},
    "another program": {"creatorApplication": "Adobe InDesign 19", "creatorToolUrl": "https://example.org/x"},
    "a program, by name": {"creator tool name": "Adobe InDesign 19", "creatorAppName": "x", "contributor type": "y"},
    "no address": {"emailLabel": "E-mail", "mailto": "", "emails": [{"label": "E-mail"}, 3]},
    "who certified it": {"certifiedBy": "Benetech", "a11y:certifiedBy": "Benetech"}, "nobody, with a number": {"author": {"@id": "#author", "name": "Unknown"}},
    "when it was": {"authored": "2024-01-02", "contributorType": "x", "e-mail": "none"}}
NOBODY = {**{f"data: {n}": ld({"@context": ORG, "@type": "Book", **data}) for n, data in ELSE.items()},
          "what it is about": page("", f'<div itemprop="about"><meta itemprop="author" content="{WHO}"/><p itemprop="editor" itemid="{AT}"/></div>'),
          "its subject": page('<meta name="DC.subject" content="Gardening"/><link rel="stylesheet next me2" href="a.css" title="x"/>'),
          "a resource of its own": page("", '<div property="schema:author" resource="#author"/><p itemprop="author" itemid="about.xhtml"/>'),
          "a page of who wrote in it": page('<link rel="mw:contributor" href="//en.wikipedia.org/wiki/Special:History/X"/>'
                                            '<link rel="dc:contributor" href="https://wiki.example/index.php?title=X&amp;action=history"/>'),
          "whom it is about, in no list of words": ld({"@type": "Book", "about": PERSON, "character": [PERSON]}),
          "the same in a program's data": ld({"props": {"pageProps": {"ld": {"@context": ORG, "@type": "Book", "about": PERSON}}}}, "application/json"),
          "a legal notice": page('<link rel="copyright" href="legal.xhtml" title="Legal Notice"/>'),
          "a cited page": page("", f'<ins cite="https://example.org/{WHO}">x</ins><q cite="mailto:x">x</q>')}


@pytest.mark.parametrize("ext", ["xhtml", "xhtm", "shtml", "xml"])
@pytest.mark.parametrize("name", MADE)
def test_who_made_a_page_however_that_is_said(tmp_path, name, ext):
    got = look(tmp_path, "a.epub", book(MADE[name], f"OPS/a.{ext}"))
    assert got.people and {(what, WHO in who) for what, who, _ in got.people} == {(authors.PAGE, True)} and got.unread == ""


@pytest.mark.parametrize("name", NOBODY)
def test_who_didnt_make_it_isnt_said(tmp_path, name):
    got = look(tmp_path, "a.epub", book(NOBODY[name], "OPS/a.xhtml"))
    assert (got.people, got.unread) == ([], "")


def test_data_that_cant_be_read_is_said(tmp_path):
    assert look(tmp_path, "a.epub", book(ld("author: x", "application/ld+yaml"))).unread == "OPS/pages/intro.xml"


WORDS = "x" * 27_000
LONG = {
    "words of words": ld({"@context": {**{f"a{n}": f"a{n + 1}:{WORDS}" for n in range(18)}, "a18": "http://e/"}, **{f"a0:{n}": 0 for n in range(45_000)}}, "application/json"),
    "many keys": ld({"x": {f"k{n}": 0 for n in range(80_000)}}, "application/json"),
    "many names": ld({f"{n}:displayName": "x" for n in range(30_000)}, "application/json"), "an address?": ld({"email": "at " * 300_000}, "application/json"),
    **{f"a long {a}": page(f'<{tag} {a}="{"useruser" * 1_800_000}" content="x"/>') for a, tag in (
        ("property", "p"), ("name", "meta"), ("rel", "link"), ("type", "script"), ("itemtype", "p"))},
    "a long rel of many": page(f'<link rel="{"ab " * 5_000_000}" href="x"/>'), "a long name": page(f'<meta name="author" content="{" " * 9_000_000}{"x" * 6_000_000}"/>')}


@pytest.mark.parametrize("name", LONG)
def test_one_long_word_doesnt_stop_the_app(tmp_path, name):
    """The rest of the app runs in between, and Stop is looked at: 53 seconds went by of the 5 allowed."""
    data, gaps, done, asked = book(LONG[name]), [], threading.Event(), [time.monotonic()]

    def beat():
        last = time.monotonic()
        while not done.wait(0.002):
            now = time.monotonic()
            gaps.append(now - last)
            last = now
        gaps.append(time.monotonic() - last)            # (the last one, and the only one where it was over at once)
    t = threading.Thread(target=beat)
    t.start()
    try:
        f = tmp_path / "a.epub"
        f.write_bytes(data)
        got = authors.look(f, 20, lambda: asked.append(time.monotonic()))
    finally:
        done.set()
        t.join()
    assert max(gaps) < 0.8 and max(b - a for a, b in zip(asked, asked[1:], strict=False)) < 3
    assert got.people == ([(authors.PAGE, "x" * 300, "OPS/pages/intro.xml")] if name == "a long name" else [])


def test_a_folder_in_a_style(tmp_path):
    face = '@font-face{font-family:x;src:url("%s")}'
    folder, site = face % "file:///C:/Users/jane/Fonts/x.ttf", face % "/home/theme/x.ttf"
    for around in ("%s", "a{b:c}\n" * 40_000 + "%s", "%s" + "a" * 200_000):
        got = [look(tmp_path, "a.epub", book(page(f"<style>{around % x}</style>" + META), **{"OPS/a.css": around % x})) for x in (folder, site)]
        assert [(what, where) for what, _, where in got[0].people if what == authors.PLACE] == [
            (authors.PLACE, "OPS/pages/intro.xml"), (authors.PLACE, "OPS/a.css")] and got[0].unread == ""
        assert [who for _, who, _ in got[1].people] == [WHO] and got[1].unread == ""


@pytest.mark.parametrize("inside", [f'<meta property="dcterms:creator">{WHO}</meta>', f'<meta name="author" content="{WHO}"/>'])
def test_a_collection_in_a_book_has_properties_of_its_own(tmp_path, inside):
    """mat2 empties the book's, which exiftool lists."""
    opf = f'<package xmlns="http://www.idpf.org/2007/opf"><metadata>{inside}</metadata>%s<guide><reference title="{WHO}"/></guide></package>'
    of = f"<collection role='preview'><metadata>{inside}</metadata></collection>"
    parts = {"mimetype": "application/epub+zip", "META-INF/container.xml": BOX}
    assert look(tmp_path, "a.epub", packed({**parts, "a.opf": opf % ""})).people == []
    assert look(tmp_path, "a.epub", packed({**parts, "a.opf": opf % of})).people == [(authors.PAGE, WHO, "a.opf")]


OFFICE = {"xl/drawings/vmlDrawing1.vml": f'<xml xmlns:v="urn:schemas-microsoft-com:vml"><v:shape alt="{FOLDER}"/><br></xml>',
          "xl/tables/table1.xml": f'<table xmlns="x"><calculatedColumnFormula>HYPERLINK("{FOLDER}")</calculatedColumnFormula></table>'}


@pytest.mark.parametrize("part", OFFICE)
def test_more_places_office_writes_a_folder_in(tmp_path, part):
    listed = {"[Content_Types].xml": "<Types/>"}
    assert [(what, where) for what, _, where in look(tmp_path, "a.xlsx", packed({**listed, part: OFFICE[part]})).people] == [(authors.PLACE, part)]
    without = look(tmp_path, "a.xlsx", packed({**listed, part: OFFICE[part].replace(FOLDER, "https://example.org/home/a")}))
    assert (without.people, without.unread) == ([], "")


def test_what_a_file_in_another_and_an_opendocument_one_say(tmp_path):
    app = '<Properties xmlns="x"><HyperlinkBase>file:///C:/Users/jane/</HyperlinkBase></Properties>'
    inner = packed({"[Content_Types].xml": "<Types/>", "docProps/app.xml": app})
    outer = look(tmp_path, "a.docx", packed({"[Content_Types].xml": "<Types/>", "word/embeddings/a.xlsx": inner}))
    assert [(what, where) for what, _, where in outer.people] == [(authors.PLACE, "word/embeddings/a.xlsx/docProps/app.xml")]
    settings = ('<s xmlns:c="x"><c:config-item c:name="ColorTableURL">%s</c:config-item><c:config-item c:name="PrinterName">HP</c:config-item></s>')
    signed = '<c xmlns:l="x"><l:signatureline l:suggested-signer-name="J" l:suggested-signer-email="jane@example.org"/></c>'
    got = look(tmp_path, "a.odt", packed({"mimetype": "x", "content.xml": signed, "settings.xml": settings % "file:///home/jane/.config/x"}))
    assert [(what, who[:16]) for what, who, _ in got.people] == [(authors.USER, "jane@example.org"), (authors.PLACE, "file:///home/jan"), (authors.PRINTER, "HP")]
    assert [what for what, _, _ in look(tmp_path, "a.odt", packed({"content.xml": "<a/>", "settings.xml": settings % "$(user)/config/x"})).people] == [authors.PRINTER]


@pytest.mark.parametrize("key, text", [("XML:GuideReferenceTitle", False), ("XML-opf:PackageGuideReferenceTitle", False), ("XML-dc:Title", True)])
def test_what_a_book_calls_its_parts_is_no_title_of_somebodys(tmp_path, key, text):
    """Any book in the older form with a "Cover" in its guide was held back, with nothing to be done about it."""
    item = M.Item(key, "Cover", M.group_of(key))
    assert item.group == "text" and M.FileMeta(tmp_path / "a.epub", [item]).telling() == (["text"] if text else [])


def test_and_its_cleaned_copy_is_called_clean(tmp_path):
    h = make_host(tmp_path, home_files={"papers/x": ""}, env={"XDG_RUNTIME_DIR": str(tmp_path)})
    tools(h)
    (h.home / "papers/x").unlink()
    (h.home / "papers/a.epub").write_bytes(book(NOBODY["data: a company"], "OPS/a.xhtml"))
    assert M.clean_many(h, M.collect([h.home / "papers"]).files).to_dict(h)["cleaned"] == 1
