"""What fresh readers found in the fix for finding 11 of the review of 90f51be: addresses of who published a book that were still passed over, and pictures, versions
and names with an "@" in them that were taken for one."""

from __future__ import annotations

import pytest

from daprivacyscanner.tools import authors
from test_review_b15_mail import COMPANY, MAIL, found, ld, lds, page

DC = 'xmlns:dc="http://purl.org/dc/elements/1.1/"'
RDF = 'xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"'
TEL = "tel:+61255501234"
UNREAD = object()                                       # it is said that the page couldn't all be told


def published(inside, attrs=""):
    return page(f"<dc:publisher {DC} {RDF}{attrs}>{inside}</dc:publisher>")


@pytest.mark.parametrize("book, who", [
    # a <link>'s own address, by telephone and the like too
    (page(f'<link rel="publisher" href="{TEL}"/>'), TEL), (page(f'<link rel="author" href="{TEL}"/>'), TEL), (page(f'<link property="schema:publisher" href="{TEL}"/>'), TEL),
    (page(f'<link itemprop="publisher" href="{TEL}"/>'), TEL), (page('<link rel="publisher" href="sip:61255501234"/>'), "sip:61255501234"),
    (page(f'<link rel="dc.publisher" href="{MAIL}"/>'), MAIL), (page('<link rel="publisher" href="https://longbooks.example/"/>'), None),
    # rel= around it
    (page("", f'<p rel="dc:publisher"><a href="{MAIL}">write to us</a></p>'), MAIL), (page("", f'<ul rel="dc:publisher"><li><a href="{MAIL}">write</a></li></ul>'), MAIL),
    (page("", '<p rel="dc:publisher"><a href="https://longbooks.example/">Long Books</a></p>'), None),
    # described in another place
    (page("", f'<p itemprop="publisher" itemscope="" itemref="who"></p><p id="who"><link itemprop="url" href="{MAIL}"/></p>'), UNREAD),
    (page("", f'<i property="schema:publisher" resource="#p"/><p about="#p"><link property="foaf:mbox" href="{MAIL}"/></p>'), UNREAD),
    (page("", f'<i property="schema:author" resource="#p"/><p about="#p"><i rel="foaf:mbox" resource="{MAIL}"/></p>'), UNREAD),
    (page("", f'<i property="schema:publisher" resource="#p"/><p about="#other"><link property="foaf:mbox" href="{MAIL}"/></p>'), None),
    (page("", f'<i property="schema:publisher" resource="#p"/><p about="#p" typeof="schema:Organization"><link property="foaf:mbox" href="{MAIL}"/></p>'), None),
    (page("", '<i property="schema:publisher" resource="#p"/><p about="#p"><link property="foaf:page" href="https://longbooks.example/"/></p>'), None),
    (page("", f'<p about="{MAIL}"><a rev="dc:publisher" href="#book">x</a></p>'), UNREAD), (page("", f'<p about="{MAIL}"><a rev="dc:source" href="#book">x</a></p>'), None),
    # somebody, by the address itself
    (page("", f'<div typeof="schema:Person" about="{MAIL}"/>'), MAIL), (page("", f'<div typeof="schema:Organization" about="{MAIL}"/>'), None),
    (page("", f'<i property="schema:publisher" resource="{MAIL}"/><p about="{MAIL}" typeof="schema:Organization"/><p about="{MAIL}" typeof="schema:Person"/>'), MAIL),
    (page("", f'<i property="schema:publisher" resource="{MAIL}"/><p about="{MAIL}" typeof="schema:Organization"/>'), None),
    (lds({"publisher": {"@id": MAIL}}, {"@id": MAIL, **COMPANY}), None),
    # other ways to reach somebody
    *((ld({"publisher": {"@id": x}}), x) for x in ("skype:jane.smith", "callto:+61255501234", "facetime:jane@example.org", "facetime-audio:+61255501234", "https://wa.me/61255501234",
                                                  "https://t.me/janesmith", "https://mastodon.example/@jane", "sgnl://signal.me/#p/+61255501234")),
    (ld({"publisher": {"@id": "https://longbooks.example/about"}}), None)])
def test_an_address_of_who_published_it(tmp_path, book, who):
    names, unread = found(tmp_path, book)
    assert (names, bool(unread)) == ([who] if isinstance(who, str) else [], who is UNREAD)


@pytest.mark.parametrize("book, names", [
    (published(MAIL), [MAIL]), (published(f"{MAIL}<br/>"), [MAIL]), (published(f"<b>Long Books</b> {MAIL}"), [MAIL]), (published(f"<b>Long Books</b><i>{MAIL}</i>, Sydney"), [MAIL]),
    (published("Long Books, jane@example.org<br/>Sydney"), ["Long Books, jane@example.org"]), (published("jane<!-- x -->@example.org"), ["jane@example.org"]),
    (published("Long Books<br/>Sydney"), []), (published("Books@Work Press"), []), (published("Books @ Work"), []), (published(""), []),
    (published("", f' rdf:resource="{MAIL}"'), [MAIL]), (published(f'<Agent xmlns="http://creativecommons.org/ns#" rdf:about="{MAIL}"/>'), [MAIL]),
    (published("", ' rdf:resource="https://longbooks.example/"'), []),
    # and what is in it is read as it is anywhere, with what comes after that
    (published(f"<dc:creator>Jane Doe</dc:creator> {MAIL}"), ["Jane Doe", MAIL]), (published(f'<meta name="author" content="Jane Doe"/>{MAIL}'), ["Jane Doe", MAIL]),
    (published(f"<dc:publisher>Long Books</dc:publisher>{MAIL}"), [MAIL]),
    # not what comes after it
    (page(f"<dc:publisher {DC}>Long Books</dc:publisher>", f"<p>{MAIL}</p>"), [])])
def test_the_text_of_dc_publisher(tmp_path, book, names):
    """The text up to the first tag in it, or after the last, was dropped, and a dc:creator in it with it."""
    assert found(tmp_path, book) == (names, "")


@pytest.mark.parametrize("body", [
    '<a rel="publisher" href="https://longbooks.example/"><img src="../images/logo@2x.png" alt="Long Books"/></a>', '<a rel="author" href="about.xhtml"><img src="../images/me@2x.webp" alt=""/></a>',
    '<div itemprop="publisher" itemscope=""><img itemprop="logo" src="logo@2x.png"/><b itemprop="name">Long Books</b></div>',
    '<div itemprop="author" itemscope="" itemtype="https://schema.org/Person"><img itemprop="image" src="face@3x.jpg"/><meta itemprop="description" content="Meet us @ the fair"/></div>',
    '<div rel="dc:publisher"><img src="https://cdn.example/gh/longbooks/site@1.2/logo.svg"/></div>', '<div rel="dc:publisher"><img src="https://cdn.example/npm/@longbooks/logo.svg"/></div>'])
def test_not_every_at_sign_is_an_address(tmp_path, body):
    assert found(tmp_path, page("", body)) == ([], "")


@pytest.mark.parametrize("text, reaches", [
    ("jane@example.org", True), ("Long Books <jane.doe+books@mail.example.co.uk>", True), ("jürgen@müller.example", True), ("a@xn--mller-kva.example", True), ("a@example.xn--p1ai", True), ("MAILTO:x", True),
    (" tel:1", True), ("https://jane@host.example/", True), ("jane@localhost", False), ("@jane", False), ("logo@2x.PNG", False), ("a@b.css?v=1", False), ("pkg@1.2.3", False), ("telephone: 1", False), ("", False),
    ("https://mastodon.example/@jane", False), ("a hotel: 5", False)])
def test_what_reaches_somebody(text, reaches):
    assert bool(authors._REACHES.search(text)) is reaches


def test_many_at_signs_take_no_time():
    import time
    began = time.monotonic()
    for text in ("a" * 5000 + "@", "a@" * 2500, "a@" + "b." * 2500, "a.b-" * 1250):
        authors._REACHES.search(text)
        authors._ACCOUNT.search(text)
    assert time.monotonic() - began < 1
