"""What fresh readers found in the fix for finding 11 of the review of 90f51be: addresses of who published a book that were still passed over, and pictures, versions
and names with an "@" in them that were taken for one."""

from __future__ import annotations

import pytest

from daprivacyscanner.tools import authors
from test_review_b15_books import book as in_a_book
from test_review_b15_mail import COMPANY, MAIL, found, ld, lds, page

DC = 'xmlns:dc="http://purl.org/dc/elements/1.1/"'
RDF = 'xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"'
FOAF = 'xmlns="http://xmlns.com/foaf/0.1/"'
TEL = "tel:+61255501234"
ACCOUNT = "https://mastodon.example/@jane"
ORCID = "https://orcid.org/0000-0002-1825-0097"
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
    (page("", f'<p typeof="schema:Person" about="{MAIL}"/><i property="schema:publisher" resource="{MAIL}"/><p about="{MAIL}" typeof="schema:Organization"/>'), MAIL),
    # known where it is said, so that the page isn't held back for what else is said there: in who made it, in who published it, and a company's by its address
    (page("", f'<i property="schema:publisher" resource="#p"/><p about="#p" property="schema:author"><link property="foaf:mbox" href="{MAIL}"/></p>'), MAIL),
    (page("", f'<i property="schema:publisher" resource="#p"/><p itemprop="publisher" itemscope="" itemid="#p"><link itemprop="email" href="{MAIL}"/></p>'), MAIL),
    (page("", f'<p about="{MAIL}" typeof="schema:Organization"><a rev="dc:publisher" href="#book">x</a></p>'), None),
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
    # an account's page, and what a mail address seldom looks like
    (published(ACCOUNT), [ACCOUNT]), (published("Long Books https://wa.me/61255501234"), ["Long Books https://wa.me/61255501234"]), (published("jane@localhost"), ["jane@localhost"]),
    (published('"jane doe"@example.org'), ['"jane doe"@example.org']), (published("jane@[192.0.2.1]"), ["jane@[192.0.2.1]"]),
    # said to be a company's: the address, what is in it, and the words
    (published(f'<Organization {FOAF} rdf:about="{MAIL}"/>'), []), (published(f'<Organization {FOAF}><mbox rdf:resource="{MAIL}"/><name>Long Books, {MAIL}</name></Organization>'), []),
    (published(f'<b typeof="schema:Organization">Long Books, {MAIL}</b>'), []), (published(f'<i typeof="foaf:Organization" resource="{MAIL}"/>'), []),
    # and what isn't: somebody in one, what is after it, and somebody's in between
    (published(f'<Organization {FOAF}><member><Person rdf:about="{MAIL}"/></member></Organization>'), [MAIL]), (published(f"<Organization {FOAF}/>{MAIL}"), [MAIL]),
    (published(f'<Organization {FOAF}><member><Person>{MAIL}</Person></member></Organization>'), [MAIL]), (published(f'<Person {FOAF}><mbox rdf:resource="{MAIL}"/></Person>'), [MAIL]),
    (published(f'<Organization {FOAF}><b>x</b></Organization><b rdf:resource="{MAIL}"/>'), [MAIL]),
    # among other words, without the address's beginning, or to a page that only a person has
    *((published(x), [x]) for x in ("Long Books, tel:+61255501234", "Contact: skype:jane.smith", "Telegram: t.me/janesmith", "Telegram:https://t.me/janesmith", "[https://t.me/jane]", "wa.me/61255501234",
                                    "https://www.wa.me/61255501234", "https://telegram.me/jane", "https://www.linkedin.com/in/jane-smith", "https://bsky.app/profile/jane.example", ORCID, "ORCID orcid.org/0000-0002-1825-0097")),
    *((published(x), []) for x in ("A hotel:5 Main Street", "Books, tel: no", "https://www.linkedin.com/company/long-books", "https://example.org/wa.me", "Books of t.me", "https://not.me/jane", "https://at.me/jane")),
    # and somebody of a company, whatever the tag around says
    *((published(f'<Organization {FOAF}><{x} rdf:resource="{MAIL}"/></Organization>'), [MAIL]) for x in ("member", "employee", "founder", "maker")), (published(f'<Organization {FOAF}><member>{MAIL}</member></Organization>'), [MAIL]),
    (published(f'<Organization {FOAF}><member rdf:resource="https://longbooks.example/"/><mbox rdf:resource="{MAIL}"/></Organization>'), []),
    # a name in it with a tag in the middle
    (published('<meta name="author">Jane <b>Q.</b> Doe</meta>'), ["Jane Q. Doe"]),
    # not what comes after it
    (page(f"<dc:publisher {DC}>Long Books</dc:publisher>", f"<p>{MAIL}</p>"), [])])
def test_the_text_of_dc_publisher(tmp_path, book, names):
    """The text up to the first tag in it, or after the last, was dropped, and a dc:creator in it with it."""
    assert found(tmp_path, book) == (names, "")


@pytest.mark.parametrize("element", ["source", "title", "relation", "description"])
def test_another_element_that_says_where_it_is_from_is_no_publisher(tmp_path, element):
    assert found(tmp_path, page(f"<dc:{element} {DC}>Letters to {MAIL}</dc:{element}>")) == ([], "")


def test_the_text_of_dc_publisher_is_read_whole_or_said_not_to_be(tmp_path):
    """An address after the first 5,000 characters of it was passed over in silence."""
    names, unread = found(tmp_path, published("x " * 2400 + MAIL + " y" * 40))
    assert [MAIL in x and len(x) < 200 for x in names] == [True] and not unread             # (it is shown with what is around it)
    for much in ("x" * 5001 + f" {MAIL}", "<!-- -->".join("x" * 5002) + MAIL):
        assert found(tmp_path, published(much)) == ([], "OPS/pages/intro.xml")


@pytest.mark.parametrize("whose", ["publisher", "author"])
@pytest.mark.parametrize("tag, to", [("meta", ACCOUNT), ("meta", "https://wa.me/61255501234"), ("link", ACCOUNT), ("meta", "mastodon.example/@jane"), ("meta", f"{ACCOUNT} https://wa.me/61255501234"),
                                     ("meta", "Telegram: https://t.me/jane"), ("meta", ORCID), ("link", ORCID), ("link", "https://www.youtube.com/@care.less"), ("meta", "https://mastodon.example/%40jane"),
                                     ("link", "https://www.youtube.com/@%E5%B1%B1%E7%94%B0")])
def test_an_account_is_somebodys_however_it_is_written(tmp_path, whose, tag, to):
    assert found(tmp_path, page("", f'<p itemprop="{whose}" itemscope=""><{tag} itemprop="sameAs" {"href" if tag == "link" else "content"}="{to}"/></p>')) == ([to], "")


@pytest.mark.parametrize("body", [
    *(f'<div itemprop="publisher" itemscope=""><img src="{x}"/></div>' for x in ("logo@2x.min.png", "logo@2x.jxl", "logo@2x.heic", "logo@2x.apng", "logo@2x.jfif", "icons@v2.sprite.svg")),
    *(f'<div itemprop="publisher" itemscope=""><link itemprop="logo" href="{x}"/></div>' for x in (
        "https://cdn.example/bootstrap@5.x.min.css", "https://cdn.example/npm/@longbooks/logo.svg", "https://www.google.com/maps/place/Long+Books/@-33.8688,151.2093,17z", "https://www.google.com/maps/@33,151,17z",
        "https://cdn.example/npm/%40longbooks/logo.svg?v=1")),
    '<div itemprop="publisher" itemscope=""><meta itemprop="description" content="Books, see https://cdn.example/@books or not"/></div>',
    '<div itemprop="publisher" itemscope=""><meta itemprop="description" content="See also https://cdn.example/@books"/></div>',
    '<a rel="publisher" href="https://longbooks.example/"><img src="../images/logo@2x.png" alt="Long Books"/></a>', '<a rel="author" href="about.xhtml"><img src="../images/me@2x.webp" alt=""/></a>',
    '<div itemprop="publisher" itemscope=""><img itemprop="logo" src="logo@2x.png"/><b itemprop="name">Long Books</b></div>',
    '<div itemprop="author" itemscope="" itemtype="https://schema.org/Person"><img itemprop="image" src="face@3x.jpg"/><meta itemprop="description" content="Meet us @ the fair"/></div>',
    '<div rel="dc:publisher"><img src="https://cdn.example/gh/longbooks/site@1.2/logo.svg"/></div>', '<div rel="dc:publisher"><img src="https://cdn.example/npm/@longbooks/logo.svg"/></div>'])
def test_not_every_at_sign_is_an_address(tmp_path, body):
    assert found(tmp_path, page("", body)) == ([], "")


@pytest.mark.parametrize("text, reaches", [
    ("jane@example.org", True), ("Long Books <jane.doe+books@mail.example.co.uk>", True), ("jürgen@müller.example", True), ("a@xn--mller-kva.example", True), ("a@example.xn--p1ai", True), ("MAILTO:x", True),
    (" tel:1", True), ("https://jane@host.example/", True), ("jane@localhost", True), ("jane@localhosts", False), ("jane@[2001:db8::1]", True), ('"jane doe"@example.org', True), ("@jane", False), ("logo@2x.PNG", False), ("a@b.css?v=1", False), ("pkg@1.2.3", False), ("telephone: 1", False), ("", False), ("logo@2x.min.png", False),
    ("jane@example.org.", True), ("jane@example.org, or", True), ("jane@example.org/x", True),
    ("https://mastodon.example/@jane", False), ("a hotel: 5", False)])
def test_what_reaches_somebody(text, reaches):
    assert bool(authors._REACHES.search(text)) is reaches


@pytest.mark.parametrize("address, account", [
    ("https://mastodon.example/@jane", True), ("//wa.me/61255501234", True), ("Books (https://t.me/jane)", True), ("https://example.org/@jane/story.html", True), ("https://example.org/@jane/me.png", True),
    ("https://www.google.com/maps/@-33.86,151.2,17z", False), ("https://example.org/maps/@33.86,151.2,17z", False), ("https://cdn.example/npm/@books/a/logo.svg", False),
    ("https://example.org/wa.me/", False), ("https://example.org/", False), ("https://example.org/@33.jane", True), ("https://example.org/@jane?x=a.js", True), ("https://example.org/@", False),
    # a name that ends like a file's, and a story's: a package's file has a path after the name, and ends so
    ("https://www.youtube.com/@care.less", True), ("https://www.tiktok.com/@jane.map/video/1", True), ("https://medium.com/@jane/learning-three.js-in-a-week", True), ("https://example.org/@jane.js?tab=1", True),
    ("https://cdn.example/npm/@books/a/logo.svg?v=1", False), ("see (https://cdn.example/npm/@books/a.css)", False), ("https://cdn.example/@books/a.css/x", True), ("https://cdn.example/npm/@books/a.css/x", False), ("https://cdn.example/@books%2Fa/logo.svg", False),
    ("https://example.org/%40jane", True), ("https://example.org/@%6Aane", True), ("https://goo.gl/maps/@-33.8688,+151.2,17z", False), ("https://example.org/@33,jane", True),
    ("https://orcid.org/0000-0002-1825-0097", True), ("https://orcid.org/", False), ("https://uk.linkedin.com/in/jane", True), ("https://t.me/", False)])
def test_what_is_an_account(address, account):
    assert authors._reaches(address) is account


def test_many_at_signs_take_no_time():
    import time
    began = time.monotonic()
    for text in ("a" * 5000 + "@", "a@" * 2500, "a@" + "b." * 2500, "a.b-" * 1250, '"' * 5000, '"a' * 2500, "/@a." * 1250, "/@" + "a" * 5000, "//" * 2500, ("/@a/" + "a.css." * 48) * 17,
                 "/@a/b." * 830, " tel:" * 1000, " tel: " * 830, " ab-cd:" * 700, " www." * 1000, "//au.linkedin.com/in" * 250,
                 " tel" * 1250, " tel no.: " * 500, " +1 / 2 / 3" * 450, " tel 978-1-2-3-4-5" * 270, "tel/fax/" * 620, " mobile 97" * 500, " +" + "1 " * 2499):
        authors._REACHES.search(text)
        authors._ACCOUNT.search(text)
        authors._HANDLE.search(text)
    assert time.monotonic() - began < 1


# ------------------------------------------------------------------ what the next readers found

@pytest.mark.parametrize("words", [
    "Mastodon https://mastodon.social/@jane", "Telegram https://t.me/janesmith", "https://t.me/janesmith | https://wa.me/61255501234", "https://t.me/janesmith (Telegram)", f"ORCID {ORCID}", f"{ACCOUNT} | https://social.example/@jane"])
@pytest.mark.parametrize("whose", ["publisher", "author"])
def test_what_an_account_is_for_beside_it_hides_nothing(tmp_path, whose, words):
    assert found(tmp_path, page("", f'<p itemprop="{whose}" itemscope=""><meta itemprop="sameAs" content="{words}"/></p>')) == ([words], "")


@pytest.mark.parametrize("inside, who", [
    ("jane@<wbr/>example.org", "jane@example.org"), ("jane<b>@</b>example.org", "jane@example.org"), ("<i>jane</i>@<i>example</i>.org", "jane@example.org"), ("https://t.me/<wbr/>janesmith", "https://t.me/janesmith"),
    ("Long Books<br/>jane@<wbr/>example.org", "Long Booksjane@example.org")])
def test_an_address_with_a_tag_in_it_is_one(tmp_path, inside, who):
    assert found(tmp_path, published(inside)) == ([who], "")


@pytest.mark.parametrize("book, names", [
    (published(f'jane@<Organization {FOAF}>x</Organization>example.org'), []),            # not over what is a company's, nor from one publisher to the next
    (page(f"<dc:publisher {DC}>jane@</dc:publisher><dc:publisher {DC}>example.org</dc:publisher>"), []),
    (page(f"<dc:publisher {DC}>jane@<b/></dc:publisher><dc:publisher {DC}>x<b/>example.org</dc:publisher>"), [])])
def test_and_what_isnt_beside_it_makes_none(tmp_path, book, names):
    assert found(tmp_path, book) == (names, "")


NUMBER = "+61 2 5550 1234"


@pytest.mark.parametrize("whose", ["publisher", "author"])
@pytest.mark.parametrize("kind", ["telephone", "faxNumber", "phone"])
def test_a_telephone_number_is_known_by_what_it_is_called(tmp_path, whose, kind):
    assert found(tmp_path, page("", f'<p itemprop="{whose}" itemscope=""><meta itemprop="{kind}" content="{NUMBER}"/></p>')) == ([NUMBER], "")
    assert found(tmp_path, page("", f'<p itemprop="{whose}" itemscope="" itemtype="https://schema.org/Organization"><meta itemprop="{kind}" content="{NUMBER}"/></p>'))[0] == ([] if whose == "publisher" else [NUMBER])


def test_and_one_that_nobody_is_said_to_have_isnt_anybodys(tmp_path):
    assert found(tmp_path, page("", f'<p><meta itemprop="telephone" content="{NUMBER}"/></p>')) == ([], "")


@pytest.mark.parametrize("text", [
    NUMBER, f"Long Books, Tel: {NUMBER}", "Long Books tel. (02) 5550 1234", f"Long Books, {NUMBER}", "Phone:tel:+61255501234", "Long Books|tel:+61255501234", "\u201ctel:+61255501234\u201d", "smsto:+61255501234", "mms:+61255501234", "fax:+61255501234",
    "ORCID: 0000-0002-1825-0097", "orcid:0000-0002-1825-009X", "urn:orcid:0000-0002-1825-0097", "https://web.whatsapp.com/send?phone=61255501234", "https://api.whatsapp.com/send/?text=x&phone=61255501234", "https://janesmith.t.me", "https://web.telegram.org/k/#@jane",
    "https://m.linkedin.com/in/jane", "https://t.me:443/jane", "https://signal.me/#p/+61255501234", "jane (at) example (dot) org", "jane [at] example.org", "jane%40example.org", "jane\uff20example.org", "jane@example.\u092d\u093e\u0930\u0924", "ju\u0308rgen@mu\u0308ller.example",
    "jane@\u200bexample.org", "jane@exam\u00adple.org", "jane@example.org.2026", "jane@example.org_",
    # a telephone number in other countries' words and ways (the last readers)
    "Tel.: 089/12345678", "T\u00e9l. : 01 23 45 67 89", "T\u00e9l.\u00a0: 01\u00a023\u00a045\u00a067\u00a089", "Telefon 089 12345678", "Tel\u00e9fono: 912 345 678", "Telefonnummer: 089 12345678", "Telefax 089/12345678",
    "Tel./Fax: 089/12345678", "Mob: 0412 345 678", "Tel (mobile): 0412 345 678", "Handy 0171 2345678", "Phone number: 555-123-4567", "Telephone no.: 020 7946 0123", "Phone: 555\u2011123\u20114567", "Tel: 555\u2013123\u20134567",
    "+1\u00a0555\u2011123\u20114567", "+49 (0)89/12345678", "+49 89 / 12345678", "Long Books,+61 2 5550 1234", "Long Books;+61255501234", "Long Books/+61255501234", "mobile: 978-555-0123"])
def test_however_it_is_written(tmp_path, text):
    names, unread = found(tmp_path, published(text.replace("&", "&amp;")))
    assert names == [text] and not unread and authors._reaches(text)


@pytest.mark.parametrize("text", [
    "Long Books, tel: no", "ISBN 978-0-306-40615-7", "ISNI 0000 0001 2150 9000", "0000-0002-1825-0097", "Books + 12 more", "https://wa.me/?text=Read", "https://t.me/share/url?url=https://longbooks.example/", "https://api.whatsapp.com/send?text=Read", "https://www.t.me", "brand@1.0.0-next.beta/logo",
    "https://www.google.com/maps/place/Long+Books/@-33.8688%2C151.2093%2C17z", "https://www.google.com/maps/%40-33.8688%2C151.2093%2C17z", "https://cdn.jsdelivr.net/npm/@longbooks/brand/logo.png", "https://unpkg.com/@longbooks/theme@1.0.0/package.json",
    "https://www.npmjs.com/package/@longbooks/brand", "logo@2x.psd", "logo@2x.ai", "logo@1.5x.ai", "book@v2.epub", "https://cdn.example/books@1.2.tgz", "Chapter 12.5 at (page) 3",
    "ISBN epub: 978-0-306-40615-7, mobile: 978-0-306-40616-4", "ISBN (mobile) 9780306406164", "Tel Aviv, 1948: a novel", "iPhone 15, 2026", "Mobile Books 2026", "Cell, 2026", "The Handy Book, 2nd", "Hotel 1234567", "https://longbooks.example/mobile.20260101120000.css", "Books \u2013 2020/2026"])
def test_and_what_reaches_nobody(tmp_path, text):
    assert found(tmp_path, published(text)) == ([], "") and not authors._reaches(text)


def test_a_company_in_ais_own_country_can_be_written_to():
    assert authors._reaches("jane@example.ai") and authors._reaches("jane@163.com") and authors._reaches("jane@2x.example")


@pytest.mark.parametrize("value, unread", [("x " * 2500 + MAIL, True), ("x " * 2400 + MAIL, False), ("x " * 5000, False), ("x " * 2495 + "jane@example.org", True)])
def test_what_is_too_long_to_look_at_is_said_not_to_be_read(tmp_path, value, unread):
    names, missed = found(tmp_path, page("", f'<p itemprop="publisher" itemscope=""><meta itemprop="sameAs" content="{value}"/></p>'))
    assert bool(missed) is unread and bool(names) is (not unread and MAIL in value)


def test_a_picture_in_the_page_itself_is_as_long_as_it_is(tmp_path):
    picture = "data:image/svg+xml;utf8," + "a" * 5000 + "xmlns=http://www.w3.org/2000/svg"
    assert found(tmp_path, page("", f'<div itemprop="publisher" itemscope=""><img src="{picture}"/></div>')) == ([], "")


@pytest.mark.parametrize("tag, somebodys", [
    *((x, True) for x in ("manager", "translator", "contactPerson", "representative", "alumni", "secretary", "ceo", "chairwoman", "coFounder", "chief-editor",
                             "editorInChief", "cofounder", "copyeditor", "subeditor", "vicePresident", "webmaster", "spokesperson", "narrator", "designer", "proofreader", "writer")),
    *((x, False) for x in ("memberOf", "directory", "editorialOffice", "editorialAddress", "authority", "headquarters", "customerService", "readership", "designOffice", "masterplan"))])
def test_who_is_somebody_of_a_company_by_what_the_tag_is_called(tmp_path, tag, somebodys):
    assert found(tmp_path, published(f'<Organization {FOAF}><{tag} rdf:resource="{MAIL}"/></Organization>')) == ([MAIL] if somebodys else [], "")


@pytest.mark.parametrize("inside, names", [
    (f'<b typeof="schema:Organization">Long Books <i property="schema:founder" resource="{MAIL}"/></b>', [MAIL]), (f'<b typeof="schema:Organization">Long Books <i rel="schema:employee" resource="{MAIL}"/></b>', [MAIL]),
    (f'<b typeof="schema:Organization">Long Books <i property="schema:email" resource="{MAIL}"/></b>', []), (f'<b typeof="schema:Person schema:Organization">Jane Doe, {MAIL}</b>', [f"Jane Doe, {MAIL}"])])
def test_and_by_what_it_says_of_itself(tmp_path, inside, names):
    assert found(tmp_path, published(inside)) == (names, "")


# ------------------------------------------------------------------ what the last readers found

OWN = "info@longbooks.example"
THEIRS = "jane@example.org"


def company(**more):
    return ld({"@context": "https://schema.org", "@type": "Book", "publisher": {**COMPANY, **more}})


@pytest.mark.parametrize("book, names", [
    # how a company is reached is its own, wherever that is said of it
    (company(email=OWN), []), (company(contactPoint={"@type": "ContactPoint", "contactType": "customer service", "email": OWN, "telephone": NUMBER}), []),
    (company(contactPoint=[{"@type": "ContactPoint", "email": OWN}, {"email": OWN}]), []), (company(address={"@type": "PostalAddress", "email": OWN, "streetAddress": "5 Main St"}), []),
    (company(location={"@type": "Place", "address": {"@type": "PostalAddress", "email": OWN}}), []),
    # but not somebody's whom it names there, or who is somebody of it
    (company(contactPoint={"@type": "ContactPoint", "name": "Jane Doe", "email": THEIRS}), [THEIRS]), (company(contactPoint={"@type": "Person", "email": THEIRS}), [THEIRS]),
    (company(employee={"email": THEIRS}), [THEIRS]), (company(address={"employee": {"email": THEIRS}}), [THEIRS]),
    (ld({"@context": "https://schema.org", "@type": "Book", "contactPoint": {"@type": "ContactPoint", "email": THEIRS}}), [THEIRS]),
    (ld({"@context": "https://schema.org", "@type": "Person", "contactPoint": {"@type": "ContactPoint", "email": THEIRS}}), [THEIRS]),
    # and in the page's own tags
    *((page("", f'<div {whose}><meta {says}="{x}email" content="{OWN}"/></div>'), []) for says, x, whose in (
        ("itemprop", "", 'itemprop="publisher" itemscope="" itemtype="https://schema.org/Organization"'), ("property", "schema:", 'property="schema:publisher" typeof="schema:Organization"'))),
    (page("", f'<div itemprop="publisher" itemscope="" itemtype="https://schema.org/Organization"><p itemprop="employee" itemscope=""><meta itemprop="email" content="{THEIRS}"/></p></div>'), [THEIRS]),
    (page("", f'<div itemprop="publisher" itemscope="" itemtype="https://schema.org/Organization"></div><p itemscope=""><meta itemprop="email" content="{THEIRS}"/></p>'), [THEIRS]),
    (page("", f'<div itemprop="author" itemscope="" itemtype="https://schema.org/Person"><meta itemprop="email" content="{THEIRS}"/></div>'), [THEIRS])])
def test_a_companys_own_address_is_nobodys(tmp_path, book, names):
    assert found(tmp_path, book) == (names, "")


def test_a_diagrams_program_isnt_somebody(tmp_path):
    """Matplotlib writes itself into each, as who made it."""
    def drawn(by):
        return page("", f'<svg xmlns="http://www.w3.org/2000/svg"><metadata><rdf:RDF {DC} xmlns:cc="http://creativecommons.org/ns#" {RDF}><cc:Work><dc:creator><cc:Agent><dc:title>{by}</dc:title></cc:Agent></dc:creator>'
                        "</cc:Work></rdf:RDF></metadata></svg>")
    assert found(tmp_path, drawn("Matplotlib v3.8.0, https://matplotlib.org/")) == ([], "")
    assert found(tmp_path, drawn("Jane Doe")) == (["Jane Doe"], "")


@pytest.mark.parametrize("letters", ["a" * 300 + "a<b/>" * 13000, "@" + "a@<b/>" * 13000, "\ufdfa<b/>" * 9300])
def test_a_tag_at_every_letter_doesnt_keep_stop_waiting(tmp_path, letters):
    """Each was looked at with the 300 characters before it: half a minute, in which nobody looked at Stop or at the time it may take."""
    looks = [0]

    def check():
        looks[0] += 1
    p = tmp_path / "a.epub"
    p.write_bytes(in_a_book(published(letters)))
    authors.look(p, 60, check)
    assert looks[0] > 9000


# ------------------------------------------------------------------ what the last one of all found (2026-12-30)

@pytest.mark.parametrize("text", [
    # a long dash is between words, or between numbers
    *(f"Long Books{dash}{x}" for dash in "\u2014\u2013\u2015" for x in ("Tel: 555-123-4567", "phone 020 7946 0123", "mailto:jane", "skype:jane.doe", "t.me/janesmith", "wa.me/61255501234", "orcid.org/0000-0002-1825-0097", "jane@example.org")),
    "Tel: 555\u2013123\u20134567", "Tel \u2013 020 7946 0123", "+44 (0)20\u20137946\u20130123", "ORCID \u2013 0000\u20130002\u20131825\u20130097",
    # and other words for a telephone, and for its number
    "Tel. No.: 020 7946 0123", "Tel. Nr. 089 123456", "Telefon-Nr.: 089 123456", "Phone #: 555-123-4567", "Telephone (UK): 020 7946 0123", "Tel - 020 7946 0123", "Fon: 089 123456", "Celular: 555 123 4567",
    "Cellulare: 347 123 4567", "T\u00e9l\u00e9copie : 01 23 45 67 89", "Telnr 089 123456", "Tel: 2019-2020", "Tel 55 12 34", "Cell 555-123-4567", "Mobile no. 0400 123 456", "Ph 02 9999 1234", "Mob. 0400123456",
    "Mobile: 44 (7700) 900123", "Cell 86 (0755) 1234 5678", "Mob: 0 (7911) 123456", "Mobile: 1712-1834 56", "Ph: 1300-1234", "Ph. 23 45 67", "Mobile: 1920-1933",
    # one that an editor made a dash of
    "jane@long\u2013books.example", "jane.doe@private\u2014press.example.org", "jane@long\u2014books.example\u2014Tel: 1",
    # ... and one that ends there, or is none
    "jane.doe@longbooks.example\u2014rights and permissions", "jane.doe@longbooks.example\u2013Jane Doe", "jane@longbooks.example\u20140400 123 456", "Write to jane@longbooks.example\u2014or call",
    "Books@Work\u2014Tel: 555-123-4567", "Follow @longbooks\u2014Tel: 555 123 4567", "Long@Books\u2014+44 20 7946 0123", "@longbooks\u2014mailto:jane", "Books@Tel\u2014020 7946 0123",
    "Ph: 44 (1923) 123456", "Mobile: 123 456", "Mobil: (0170) - 1234567", "Mobil (0170) - 1234567", "Ph: 1.800 555 1234", "Ph: 10.21 11 44", "Mobile 2012 345 678", "Ph 7.123.456.789", "Mobil: (0170) / 12 34 56", "Mobile: +49 (0) - 170 - 1234567", "Ph: 44 (1923) 123-456", "Mobile: 55 (2012) 1234-5678", "Phone\u20140400 123 456", "Room 12\u2014Tel: 555-123-4567"])
def test_a_long_dash_and_other_words_for_a_telephone(tmp_path, text):
    assert found(tmp_path, published(text)) == ([text], "") and found(tmp_path, page("", f'<div itemprop="publisher" itemscope=""><meta itemprop="sameAs" content="{text}"/></div>')) == ([text], "")


@pytest.mark.parametrize("text", ["Cell 2019/2020", "Cell 176 (2019) 1-20", "Cell 181(2020) 1-20", "The Mob 1920-1933", "The Mob 1920\u20131933", "Mob 1920 - 1933", "Handy 2020 / 2021", "Mobile 2019-2020", "pH 7.4 (25)", "Cell 1\u201320",
                                  "phone\u20142 pages", "Books\u20142019\u20132020", "Volume 12\u20141234567", "Mobile 2019-20", "Mol. Cell. 35 (2009) 523-9",
                                  "pH: 7.4 (25)", "pH: 5.5 - 6.5", "pH 7.4 ( 6.8 ) - 7.2 (25)", "pH: 7.4 ( 6.8 ) - 7.2 (25)", "pH 10.25 ( 6.8 ) - 7.2 (25)", "The Mob (1920) - 1933", "The Mob (1920) \u2013 1933", "The Mob 1920 \u2013 1933", "Mobile 2019 \u2013 2020", "Handy 2020 \u2013 2021", "Mobil (1862 \u2013 1918)", "Cell (2010) - 2015", "Mobile (2019) - 2020 edition", "Cell: 176 (2019) 1-20", "Cell: 35 (2009), 523\u20139", "Mobile: (    )    -", "Phone: (    )    -", "Books@Work\u2014a novel"])
def test_a_journal_and_its_years_are_no_telephone(tmp_path, text):
    assert found(tmp_path, published(text)) == ([], "")


@pytest.mark.parametrize("point, names", [
    *(({"@type": "ContactPoint", key: "Jane Doe", "email": THEIRS}, [THEIRS]) for key in ("contactPerson", "addressee", "Vorname", "attention", "name", "description", "identifier")),
    ({"@type": ["ContactPoint", "Person"], "email": THEIRS}, [THEIRS]),
    ({"@type": "ContactPoint", "identifier": "https://orcid.org/0000-0002-1825-0097", "email": THEIRS}, [THEIRS]),
    ({"@type": "ContactPoint", "givenName": "Jane", "email": THEIRS}, ["Jane", THEIRS]),
    ({"@type": "PostalAddress", "streetAddress": "5 Main St", "addressLocality": "Sydney", "addressRegion": "NSW", "postalCode": "2000", "addressCountry": "AU", "email": OWN, "faxNumber": NUMBER}, []), ({"@type": "ContactPoint", "mobile": NUMBER, "potentialAction": {"@type": "Action"}, "email": OWN}, []),
    ({"@type": "ContactPoint", "contactType": "sales", "areaServed": "AU", "availableLanguage": ["en"], "hoursAvailable": {"@type": "OpeningHoursSpecification"}, "url": "https://longbooks.example/", "telephone": NUMBER, "email": OWN}, [])])
def test_a_companys_contact_point_names_nobody_or_somebody(tmp_path, point, names):
    """`contactPerson` is a name as `name` is, and any key that isn't known may have one."""
    assert found(tmp_path, company(contactPoint=point)) == (names, "")


def test_what_a_page_says_of_itself_isnt_said_of_the_company_it_is_about(tmp_path):
    """<html itemscope itemtype="…/LocalBusiness"> and a <meta name="email">, which is the page's."""
    email = f'<meta name="email" content="{THEIRS}"/>'
    about = page(email).replace("<html", '<html itemscope="" itemtype="https://schema.org/LocalBusiness"', 1)
    assert about != page(email) and found(tmp_path, about) == found(tmp_path, page(email)) == ([THEIRS], "")
    for said in ('itemprop="email"', 'itemprop="email" name="email"', 'property="schema:email" name="email"'):
        assert found(tmp_path, about.replace('name="email"', said)) == ([], "")


# ... and conditions no test noticed the lack of

@pytest.mark.parametrize("book, names", [
    (page("", f'<p typeof="schema:Person schema:Organization"><meta property="schema:email" content="{THEIRS}"/></p>'), [THEIRS]),
    # a picture that is in the page, or somewhere with an account's name in its address
    (page("", f'<div itemprop="publisher" itemscope=""><img itemprop="image" src="data:image/svg+xml;utf8,{"a" * 5000}xmlns=http://www.w3.org/2000/svg"/></div>'), []),
    (page("", '<div itemprop="publisher" itemscope=""><img itemprop="image" src="https://mastodon.example/@longbooks/avatar"/></div>'), []),
    (page("", '<div itemprop="publisher" itemscope=""><meta itemprop="telephone" content="5550 1234"/></div>'), ["5550 1234"]),
    # who made what a book is about, and what a program calls "references"
    (ld({"@context": "https://schema.org", "@type": "Book", "about": {"@type": "Book", "isPartOf": {"@type": "Series", "author": {"name": "Jane Doe"}}}}), []),
    (page("", '<script type="application/json">{"references": [{"author": "Jane Doe"}]}</script>'), ["Jane Doe"])])
def test_what_no_test_noticed(tmp_path, book, names):
    assert found(tmp_path, book) == (names, "")
