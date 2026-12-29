"""Finding 11 of the review of 90f51be: a mail address as the publisher of a book, in what a page says to programs alone, was taken for
a company's page and stayed in both cleaned copies."""

from __future__ import annotations

import pytest

from daprivacyscanner.tools import authors
from test_review_b15_authors import look
from test_review_b15_books import ORG, book, ld, lds, page

MAIL = "mailto:private.reviewer@example.org"
COMPANY = {"@type": "Organization", "name": "Long Books"}
SCHEMA = 'vocab="https://schema.org/"'


def found(tmp_path, text, name="OPS/pages/intro.xml"):
    got = look(tmp_path, "a.epub", book(text, name))
    return [who for _, who, _ in got.people], got.unread


SAID = {
    "the review's, JSON-LD": ld({"@context": ORG, "@type": "Book", "publisher": {"@id": MAIL}}),
    "the review's, RDFa": page("", f'<div {SCHEMA} typeof="Book"><span property="publisher" resource="{MAIL}"/></div>'),
    "id for @id": ld({"publisher": {"id": MAIL}}), "a text": ld({"publisher": MAIL}), "in a list": ld({"publisher": [COMPANY, {"@list": [{"@id": MAIL}]}]}),
    "a word for an address": ld({"@context": [ORG, {"publisher": {"@id": "schema:publisher", "@type": "@id"}}], "publisher": MAIL}),
    "described without a name": lds({"publisher": {"@id": MAIL}}, {"@id": MAIL, "@type": "Agent"}),
    "described as another": lds({"publisher": {"@id": MAIL}}, {"@id": "mailto:info@example.org", **COMPANY}),
    "the other way around": ld({"@context": ORG, "@id": MAIL, "@reverse": {"publisher": {"@id": "#book"}}}),
    "microdata": page("", f'<p itemprop="publisher" itemscope="" itemid="{MAIL}"></p>'),
    "microdata, what is in it": page("", f'<p itemprop="publisher" itemscope=""><link itemprop="url" href="{MAIL}"/></p>'),
    "microdata, a value in it": page("", f'<p itemprop="publisher" itemscope=""><meta itemprop="sameAs" content="{MAIL}"/></p>'),
    "a rel": page("", f'<p rel="dc:publisher" resource="{MAIL}">x</p>'), "a rel around it": page("", f'<p rel="dc:publisher"><i resource="{MAIL}"/></p>'),
    "a rel around it, about it": page("", f'<p rel="dc:publisher"><i about="{MAIL}" typeof="foaf:Agent"/></p>'),
    "a rel of who wrote it": page("", f'<p rel="dc:creator"><i resource="{MAIL}"/></p>'),
    "a link that says so": page("", f'<a rel="publisher" href="{MAIL}">write to us</a>'), "one with a property": page("", f'<a property="schema:publisher" href="{MAIL}"/>'),
    "one of who wrote it": page("", f'<a rel="author" href="{MAIL}">by mail</a>'),
    "a link in the head": page(f'<link rel="publisher" resource="{MAIL}"/>'), "an href where none belongs": page("", f'<span property="schema:publisher" href="{MAIL}"/>'),
    "beside a company of another address": page("", f'<span property="schema:publisher" resource="{MAIL}"/><p about="mailto:info@example.org" typeof="schema:Organization"/>'),
    **{f"an element, {n}": page(f'<dc:publisher xmlns:dc="http://purl.org/dc/elements/1.1/">{x}</dc:publisher>') for n, x in {
        "plain": MAIL, "in a list": f"<bag><li>Long Books</li><li>{MAIL}</li></bag>", "in an agent's": f"<Agent/><b>{MAIL}</b>"}.items()},
}


@pytest.mark.parametrize("how", SAID)
def test_a_publishers_mail_address_is_whose(tmp_path, how):
    assert found(tmp_path, SAID[how]) == ([MAIL], "")
    assert found(tmp_path, SAID[how], "OPS/pages/intro.xhtml") == ([MAIL], "")


@pytest.mark.parametrize("address", ["acct:jane@example.org", "tel:+61255501234", "xmpp:jane@example.org", "https://social.example/@jane", "MAILTO:jane@example.org",
                                     "mailto:jane%40example.org"])
def test_other_addresses_that_reach_somebody(tmp_path, address):
    assert found(tmp_path, ld({"publisher": {"@id": address}})) == ([address], "")
    assert found(tmp_path, page("", f'<i property="schema:publisher" resource="{address}"/>')) == ([address], "")


CLEAR = {
    "a company's": ld({"@context": ORG, "publisher": {"@id": MAIL, **COMPANY}}), "a company's, in another place": lds({"publisher": {"@id": MAIL}}, {"@id": MAIL, **COMPANY}),
    "a company's, RDFa": page("", f'<p property="schema:publisher" resource="{MAIL}" typeof="schema:Organization"/>'),
    "a company's, RDFa, after it": page("", f'<i property="schema:publisher" resource="{MAIL}"/><p about="{MAIL}" typeof="schema:Organization"/>'),
    "a company's, RDFa, before it": page("", f'<p about="{MAIL}" typeof="schema:Organization"/><i property="schema:publisher" resource="{MAIL}"/>'),
    "a company's, in a rel": page("", f'<p rel="dc:publisher"><i resource="{MAIL}" typeof="foaf:Organization"/></p>'),
    "a company's, microdata": page("", f'<p itemprop="publisher" itemscope="" itemtype="{ORG}/Organization"><link itemprop="url" href="{MAIL}"/></p>'),
    "a page about it": ld({"publisher": {"@id": "https://example.org/books"}}), "a page about it, RDFa": page("", '<i property="schema:publisher" resource="https://example.org/books"/>'),
    "a link like any other": page("", f'<p>Write to <a href="{MAIL}">the shop</a>.</p>'), "beside a publisher": page("", f'<p><b property="schema:publisher">Long Books</b> <a href="{MAIL}">mail</a></p>'),
    "whom it is about": page("", f'<p property="schema:about" resource="{MAIL}"/>'), "no publisher": ld({"@context": ORG, "@type": "Book", "name": "The Long Road"}),
    "a name": page('<dc:publisher xmlns:dc="http://purl.org/dc/elements/1.1/">Long Books</dc:publisher>'),
}


@pytest.mark.parametrize("how", CLEAR)
def test_what_is_a_companys_or_an_ordinary_link_is_left_alone(tmp_path, how):
    assert found(tmp_path, CLEAR[how]) == ([], "")


def test_a_page_of_nothing_but_such_addresses_isnt_kept_in_memory(tmp_path):
    many = "".join(f'<i property="schema:publisher" resource="mailto:a{n}@example.org"/>' for n in range(authors.MOST_REACHED + 1))
    assert found(tmp_path, page("", many)) == ([], "OPS/pages/intro.xml")


def test_both_cleaned_copies_are_told_to_hold_it(tmp_path):
    """The two copies the review opened again: what is asked of each is authors.look."""
    for how in ("the review's, JSON-LD", "the review's, RDFa"):
        got = look(tmp_path, "book.epub", book(SAID[how], "intro.xhtml"))
        assert [who for _, who, _ in got.people] == [MAIL]
