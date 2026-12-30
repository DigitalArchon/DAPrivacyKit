"""Who a document names, and doesn't say on its face: the authors of comments and tracked changes in OpenDocument and
Office files, the folder Excel saves a workbook in, the user's folder in a link, a field, a formula or a picture's description.
exiftool lists none of these, nor does mat2, and mat2 (0.13 to 0.15) leaves many of them in its cleaned copy (tried,
2026-12-28): every comment in an OpenDocument file; in a Word one a change of formatting, a moved text, and any change in a
footnote, a header or a footer; Excel's folder and who refreshed a pivot table; the author in the head of a book's page
(all of it in a page called .xml; in the others whatever isn't a <meta>: a <link>, and what a page says for search engines, in its
tags or as JSON-LD: the review of d98ddb0); and all there is in a document that is in another
one (a workbook in a letter), its properties too.

Read here with Python's own readers, for the kinds of file mat2 opens: a document by itself, or in an archive or another
document, however it is named there. What a tag is called goes by its XML namespace, never by the prefix a file gives it
(a `dcterm:creator` is a `dc:creator` where the file says so: the review of e5c0dfc). All of it is bounded (the MOST_…
below, DEEPEST, the time given), for a file of 100 KB can unpack to a tag of 500 MB or a million of them in one another: what couldn't be read to its end, for whatever reason, is said of that
file, and its cleaned copy isn't called clean then. What it doesn't look for: names in a document's own text, in
its macros and variables, in the comments of a book's code, in its links to what may be a part of a site (/home/jane/x.png), in who is to
sign it (a signature line shows that), in a web page put into a Word file, in a picture or an object of another kind of program."""

from __future__ import annotations

import bz2
import codecs
import gzip
import html
import io
import lzma
import re
import tarfile
import time
import unicodedata
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any, Callable, Iterator
from urllib.parse import unquote, urljoin
from xml.parsers import expat

from .. import untrusted

MOST_XML = 512 << 20                # of one part of a document, unpacked (87 MB in a workbook of 2 million cells; about 18 MB a second)
MOST_NESTED = 512 << 20             # of the documents and archives inside one another, held in memory at once
MOST_HEADER = 1 << 20               # of one entry of a tar archive: its name, and what else it says of itself
DEEPEST = 6                         # archives in archives
MOST_FILES = 200_000                # in an archive, and those in it
MOST_LISTING = 16 << 20             # of the lists of files of zip archives, taken together (about 120,000 files): Python makes 10 times that of it
MOST_TAG = 16 << 20                 # of one tag with all it says (a drawing's outline, a picture in one): expat reads it whole
MOST_DEEP = 2000                    # tags in one another
MOST_KINDS = 50_000                 # of tags and attributes, by name, in one part: Python and expat keep each
MOST_CALLED = 5000                  # of what something is called (property="…"): longer, and it is no such thing
MOST_TEXT = 1 << 20                 # of a formula, a field's code or a description; of a name, 5,000 are read
MOST_DATA = 4 << 20                 # of the data for programs in one page, held until all of it is there
MOST_PLACES = 200_000               # in one page that a maker is told about in, or a name is: a number is kept of each (32 bytes)
MOST_REACHED = 1000                 # mail addresses in one page, of who made or published it
MOST_NAMES = 200                    # of one file: enough to say it isn't clean, and to show
PIECE = 1 << 16                     # read at a time: stopping is looked at in between
SEP = " "                           # between a namespace and a name, as expat gives them: a namespace has none

DC, TERMS = "http://purl.org/dc/elements/1.1/", "http://purl.org/dc/terms/"
# the kinds of file that hold others, which mat2 opens (libmat2/office.py, epub.py, archive.py), by their names
KINDS = re.compile(r"\.(docx|xlsx|pptx|od[cfgipst]|epub|zip|tar|t(gz|az|z|bz2?|xz)|tar\.(gz|bz2|xz))$", re.I)
XML = (".xml", ".rels", ".rdf", ".psmdcp")  # the parts of a document that are: rels, what it links to; psmdcp, its properties
PAGES = (".xml", ".xhtml", ".xhtm", ".xht", ".html", ".htm", ".shtml", ".ncx")     # of a book: its pages, which are XML too, and its contents
# what each says, as the app lists it
COMMENT, CHANGE, USER, FOLDER, PLACE = "comment by", "change by", "user", "folder it was saved in", "folder it names"
SCENARIO, PAGE = "scenario by", "author in its pages"
PRINTER = "printer it was set up for"       # listed; no reason not to call a copy clean (LibreOffice writes one in many)
# a user's own folder in a path of this computer's or of a server's: C:\Users\jane, its short name of Windows XP's
# (C:\DOCUME~1\jane), file:///home/jane, ../../home/jane, a stick of theirs (/media/jane/STICK, /run/media/jane/STICK),
# \\server\homes\jane, \\server\users$\jane, smb://jane@server, a share as GNOME mounts it, "Macintosh HD:Users:jane:…" as Office for
# Mac wrote it until 2011. Not Public and the others that are nobody's, and nothing in a web address (_WEB): https://site/home/news.
# Nothing in it repeats without a limit where another repeat follows: Python runs nothing else meanwhile
_IN, _NAME = r"[/\\]{1,4}", r"""[^/\\"'|<>]+"""
_NOBODYS = r"""(?!(?:Public|Shared|Default|Default\ User|All\ Users)(?:[/\\"'|<>]|$))"""
USERS_FOLDER = re.compile(rf"""(?:(?<![\w/\\:.])|file:/{{0,4}}|\\\\\?\\)(?:[a-z]:)?{_IN}(?:var{_IN}|Volumes{_IN}[^/\\"'|<>]{{1,255}}{_IN})?
            (?:Users|home|Documents\ and\ Settings|DOCUME~\d){_IN}{_NOBODYS}{_NAME}
    |^(?:\.\.{_IN}){{1,40}}(?:[a-z]:{_IN}|var{_IN})?(?:Users|home|Documents\ and\ Settings|DOCUME~\d){_IN}{_NOBODYS}{_NAME}
    |(?:(?<![\w/\\:.])|file:/{{0,4}}){_IN}(?:run{_IN})?media{_IN}{_NAME}{_IN}{_NAME}{_IN}
    |^(?:\.\.{_IN}){{2,40}}(?:run{_IN})?media{_IN}{_NAME}{_IN}{_NAME}{_IN}
    |(?:(?<![\w/\\:.])\\{{2,4}}|file:(?://|/{{4,5}}|/{{0,3}}\\{{2,4}})(?![/\\])|(?:smb|sftp|ssh|nfs|afp|fish|davs?|ftps?)://)[^/\\\s"']{{1,255}}{_IN}
            (?:[^/\\"'|<>]{{1,255}}{_IN})?(?:Users|homes?|profiles?)\$?{_IN}{_NOBODYS}{_NAME}
    |file:///[^/\\\s"']{{1,255}}/(?:Users|homes?|profiles?)/{_NOBODYS}{_NAME}
    |(?:smb|sftp|ssh|afp|fish|davs?|ftps?)://[^/@\s"'|<>]{{1,255}}@[^/\s"'|<>]+|/gvfs/[a-z-]{{1,20}}:[^/"'|<>]+
    |:Users:(?!Shared:)[^:/\\"'|<>]+""", re.I | re.X)
# a person's own part of Microsoft's cloud, where Office saves too; and any other address of the web
_CLOUD = re.compile(r"""https://[\w-]{1,63}-my\.sharepoint\.com/personal/[^/"'|<>]+|https://d\.docs\.live\.net/[0-9a-f]+""", re.I)
_WEB = re.compile(r"""\bhttps?:(?:\\?/){2}[^\s"'<>|]*""", re.I)
_PASSWORD = re.compile(r"(://[^/@:]*:)[^/@]*@")
_OVERLAP = 1 << 11
# what LibreOffice writes with a scenario, in the language it is used in: "Created by NAME, on 12/28/2026"
_MADE_BY = re.compile(r"(.{1,300}?\S), \S{1,20} \d{1,4}(?:[./-] ?|\D )\d{1,2}(?:[./-] ?|\D )\d{1,4}")
# of Office files (the tag's name, the attribute's): who, wherever that isn't an "author" or "initials" of a tag
WHO = {("fileSharing", "userName"), ("pivotCacheDefinition", "refreshedBy"), ("scenario", "user"), ("header", "userName"),
       ("userInfo", "name"), ("cmAuthor", "name"), ("person", "displayName"), ("author", "name"), ("permStart", "ed"),
       ("protectedRange", "securityDescriptor")}
_SIGNER = frozenset({"suggestedsigneremail", "suggested-signer-email"})     # of a signature line: it shows their name, not this
# of a document's properties, where nothing else lists them (one in another document): whose name it is, in the tag's text
PROPERTIES = frozenset({"lastModifiedBy", "Manager", "Company", "initial-creator", "printed-by"})
# a property the user made up, by its name; not the name of a file, or of a label (Microsoft's MSIP_Label_…_Name: "General")
WHOSE = re.compile(r"author|user|mail|owner|manager|company|\bby\b|^name$|(?:full|first|last|sur|nick|display|client|customer|person)[ _-]?name", re.I)
FORMULAS = frozenset({"f", "definedName", "formula", "formula1", "formula2", "calculatedColumnFormula", "totalsRowFormula",
                      "HyperlinkBase"})     # Excel's, in a tag's text; and what the links of a file are taken to start with
SVG = "urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0"        # an OpenDocument picture's title and description
# who made a page, or its book, by what a <meta> of it, a tag or a key of its data is called (author, DC.creator, citation_author,
# schema:editor, givenName, created_by), written as words (_words). Not a program (authoring-tool, creatorTool), nor the name of what the
# page is about (itemprop="name"), nor how something is sorted. A publisher is one where it isn't said to be a company. What is left out is
# left out as a whole word (contributorTypesetter is somebody), and only where nobody's name was ever found under it
_MADE_IT = re.compile(r"""author(?!ing|i[tzs]|ed\b)|(?:creator|contributor)(?!\ ?(?:tool|software|app(?:lication)?|program|type)s?(?:\ (?:name|version|id|url|uri|link))?$)|owner|manager|company|editors?$
    |translator|illustrator|narrator|maintainer|byline|artist|colou?rist|\binker|letterer|pencill?er|composer|lyricist|photographer|\bwriter|\bmaker$
    |copyright(?:\ ?(?:holder|notice|owner))?$|rights\ ?holder|credit\ ?(?:text|line)|accountable\ ?person|attribut(?:ed\ ?to|ion\ ?name)|reply\ to$|^user$
    |^(?:aut|cre|edt|trl|nrt|cph)$|(?:chang|creat|modifi|edit|writt?|review|publish)\w{0,3}by\b
    |^(?!(?:a11y\ )?certified\ by$|.*\b(?:sort|group|order|filter|stack|index(?!ed)|split|search|partition|aggregat|multipl|divid|scal|step|increment
        |offset|shift|rotat|power|generat|follow|limit|describ|label)\w*\ by\b).*\bby\b""", re.I | re.X)
_PUBLISHED = re.compile(r"publishers?(?:\ name)?$", re.I)
_PRODUCED = re.compile(r"\bproducer$|\bdirector$", re.I)         # elsewhere than in data in the words of schema.org, a program
_OF_A_PERSON = re.compile(r"""(?:(?:user|full|first|last|sur|nick|given|family|middle|additional|real|legal|\bpen|maiden)\ ?
    |(?:user|person|people|member|account|profile|customer|client|contact)\ ?display\ ?)names?(?:\ ?\d{1,3}|\ (?!id)[a-z]{2})?$""", re.I | re.X)
# an address, by whatever has "mail" in its name (emails, mailto, contactEmail1), where what is said there is one
_MAIL, _ADDRESS = re.compile(r"mail|\bmbox\b", re.I), re.compile(
    r"@|[\w.+-][ ([{]{1,3}at[ )\]}]{1,3}[\w-]{1,60}(?:\.|[ ([{]{1,3}dot[ )\]}]{1,3})[a-z]{2,24}\b", re.I)
_DISPLAYED = re.compile("^display ?name$", re.I)                    # somebody's, or anything's: theirs, beside what only somebody has
_NAMED = re.compile("^(?:alternat(?:e|ive) )?name$", re.I)          # whoever, or whatever, the tag around is about
_SOMEBODYS = re.compile(r"mail(?: ?address(?:es)?)?$|photo|avatar|log ?in$|^user(?: ?id)?$|^profile|birth|phone$|^gender$", re.I)
# whose rights: everybody's, or nobody says whose
_LICENCE = re.compile(r"cc[ -]?(?:0|by|pd)(?:[ -](?:nc|nd|sa)){0,3}(?:[ -]?\d\.\d)?(?: (?:international|unported|deed|licen[cs]e|[a-z]{2})){0,2}|public domain"
                      r"|creative commons(?:[ -](?:attribution|non-?commercial|no-?deriv\w{1,8}|share-?alike|zero|\d\.\d|international|unported|deed|licen[cs]e)){0,9}(?: \(cc[ -]by[\w .-]{0,20}\))?"
                      r"|all rights reserved\.?|https?://creativecommons\.org/\S{1,200}", re.I)
# what a page's <link> calls the page it leads to, and no name: Sphinx puts <link rel="copyright" title="Copyright"> in every page
_ABOUT = re.compile(r"(?:about(?: (?:the|this|these|our|us|me|authors?)\b.*)?|(?:the )?(?:authors?|contributors?|credits|copyright))$", re.I)
_RIGHTS = re.compile(r"©|\(c\)|\b\d{4}\b|\bby\b", re.I)
_SPLIT, _NO_WORD = re.compile(r"(?<=[a-z0-9])(?=[A-Z])"), re.compile(r"[\W_]+")


def _words(called: str) -> str:
    """givenName, created_by, DC.creator: given Name, created by, DC creator."""
    if len(called) > MOST_CALLED:
        raise _Cut()
    return _NO_WORD.sub(" ", _SPLIT.sub(" ", called)).strip()


def _last(called: str) -> str:
    """What it is called in the end: author, of http://schema.org/author, schema:author or DC.author."""
    return re.split("[/#:.]", called.rstrip("/#"))[-1]


def _place(to: str) -> int:
    """What a place in a page is called where another refers to it, by the end of it alone, as the same one can be written in many ways: p, of
    id="p", about="#p", resource="https://example.org/a.html#p" or "ex:p"; 1, of /people/1/. A number made of it, as only whether two are the
    same is asked, and a page can have millions, long ones."""
    return hash(re.split("[/#:]", unquote(to.strip()[:MOST_CALLED]).strip("[]").rstrip("/#"))[-1])


def _whole(called: str) -> str:
    """All it is called but the address of its list of words, for a name that says whose in front: article:author:name, author.name."""
    return re.split("[/#]", called.rstrip("/#"))[-1] if "://" in called else called


# a page links to its book's other parts, and to parts of a site: /home/news, ../home/chapter2.xhtml. In its links (LINKS, data-…, on…)
# those are no folder of somebody's, unless there is one in it that a home folder has: /home/jane/Pictures/
LINKS = frozenset({"href", "src", "srcset", "cite", "action", "formaction", "poster", "data", "background", "longdesc", "profile", "codebase",
                   "manifest", "about", "resource", "style"})
_OF_A_SITE = re.compile(r"""(?<![\w/\\:.])(?:(?:\.\./){1,40}|/)(?:home|Users|media)/(?![^/\s"'|<>]{1,255}/(?-i:Desktop|Documents|Downloads|Pictures|Music|Videos
            |Movies|Library|Dropbox|OneDrive|\.\w{1,40})/)[^\s"'|<>,;)]*""", re.I | re.X)
# the data a page carries for programs in a <script> (JSON-LD, mostly in the words of https://schema.org); and whom or what a page or
# such data tells about, not who made it: a book's author isn't who made the page that cites it
_DATA = re.compile("json", re.I)
_SUBJECT = frozenset({"about", "mentions", "character", "subject", "citation", "cites", "references", "isBasedOn"})
_ORGANIZATION = re.compile(r"organi[sz]ation$|corporation$|business$|company$", re.I)
# and what a publisher that is no person can be as well; anything else (an Agent, a user) may be one
_NO_PERSON = re.compile(r"universit(?:y|ies)$|institut(?:e|ion)$|librar(?:y|ies)$|college$|school$|museum$|association$|^ngo$|^brand$|store$|shop$"
                        r"|agency$|group$|club$|office$|" + _ORGANIZATION.pattern, re.I)
# somebody of a company's, by what a tag in what is said of it is called (_words)
_OF_IT = re.compile(r"\b(?:co|copy|sub|vice|web)?(?:members?|employees?|founders?|makers?|masters?|creators?|contributors?|authors?|editors?|writers?|designers?|narrators?|(?:proof)?readers?|directors?|staff"
                    r"|owners?|(?:chair|spokes)(?:m[ae]n|wom[ae]n|persons?|people)?|presidents?|secretary|persons?|people|ceo|chiefs?|heads?|partners?|treasurers?|coordinators?|leaders?|officers?|administrators?"
                    r"|proprietors?|principals?|managers?|translators?|illustrators?|photographers?|representatives?|alumn(?:i|us|a))(?: in chief| at large)?$", re.I)
# where a company is, and how it is reached: what is said there with nobody's name is the company's own (https://schema.org/ContactPoint)
_ITS_OWN = re.compile(r"^(?:contact ?points?|(?:postal ?)?address|location)$", re.I)
# ... by what is said there and names nobody. Anything else may ("contactPerson", "addressee")
_SAYS_WHERE = re.compile(r"""^(?:type|id|context|language|value|additional\ type|contact\ (?:type|option)|e-?\ ?mail(?:\ address)?|(?:tele)?phone(?:\ number)?|fax(?:\ ?number)?|url|same\ as|area\ served
    |available\ language|(?:opening\ )?hours(?:\ available)?|opening\ hours\ specification|product\ supported|potential\ action|mobile|(?:street|extended)\ address|address(?:\ (?:locality|region|country))?|(?:postal|post|zip)\ ?code
    |post\ office\ box\ number|locality|region|country|city|state|street|geo|latitude|longitude|has\ map|logo|image)$""", re.I | re.X)
_PHONE = re.compile(r"\b(?:tele)?phone(?: ?number)?$|\bfax(?: ?number)?$|\bmobile$", re.I)
_TRIPLES = re.compile(r"turtle|yaml|\bn3\b|n-triples|n-quads|\btrig\b|\brdf\b", re.I)     # other ways to write such data, which aren't read
_IN_TRIPLES = re.compile("author|creator|contributor|editor|translator|illustrator|publisher|copyright|person|mail|maker|name", re.I)
SUBJECTS = frozenset(map(str.lower, _SUBJECT))
# lists of words somewhere on the web, never fetched: of these it is known that an author is called so in them
_KNOWN_WORDS = re.compile(r"(?:(?:https?:)?//)?(?:(?:[\w-]{1,30}\.)?schema\.org(?:[/#].*)?|www\.w3\.org/ns/(?:(?:pub|wp)-context|anno\.jsonld)"
                          r"|readium\.org/webpub-manifest/context\.jsonld)", re.I | re.S)
_ABSOLUTE = re.compile(r"(?!_:)[a-z][a-z0-9+.-]*:", re.I)      # an address on its own; any other is of the page it is in
_SITE = re.compile(r"[a-z][a-z0-9+.-]*://[^/?#]*", re.I)           # a whole site's
_UP = re.compile(r"^(?:(?:\.{0,2}/)+|\.{1,2}$)")                  # what one of the page's own site may start with, or be: ../, /, .
# what the name of a file in a page or a site ends in, and no mail address
_CODE = r"(?:css|scss|less|m?js|map|wasm|svgz?|woff2?|[ot]tf|eot)\b"
_FILES = (r"(?:a?png|jpe?g|jfif|jxl|gif|webp|avif|hei[cf]|bmp|ico|tiff?|psd|eps|tga|json|xml|x?html?|pdf|epub|txt|tgz|mp[34]|m4[av]|og[agv]|wav|webm)\b|" + _CODE)
_SCHEMES = r"(?:mailto|acct|xmpp|sips?|im|matrix|tel|fax|sms(?:to)?|mms(?:to)?|skype|callto|facetime(?:-audio)?|whatsapp|viber|tg|sgnl):"
# what comes between a word for a telephone and its number: "Tel. No.: ", "Telefon-Nr. ", "Phone #: ", "Telephone (UK): ", "Tel - ". Not one of a book's 13 digits, "mobile: 978-…"
_NUMBER = r"""(?:\.?[\s-]?(?:numbers?|nummer|nr|num|no)\b|\b(?:\s?\#|\s?\([^()\d]{1,20}\))?)[\s:.)\u2014]{0,4}(?:-\s{1,2})?(?!97[89](?:[\s-]?\d){10}(?!\d))"""
# one that reaches somebody, by mail, telephone or an account of theirs, and no page about them; not every "@" is in one: logo@2x.min.png is a
# picture for a sharp screen, site@1.2 a version, "Books@Work" a name. (Looked for in _plain text. After other words a scheme has what it is for
# right behind it, but for a telephone number. Who a mail address is of is looked for from its @ back: from each letter on, 4,000 of them took 5 ms.)
_REACHES = re.compile(r"""^\s*""" + _SCHEMES + r"""|(?<![\w./+-])""" + _SCHEMES + r"""(?=\S)
    |(?:(?<![\w./+-])|(?<=\btel/)|(?<=\btel\./)|(?<=\bfax/)|(?<=phone/))
    (?:(?:tel(?:e(?:ph|f)on[eo]?|efoon|efax|ecopie)?|tlf|phone|fax|movil|fon|celular|cellulare)""" + _NUMBER + r"""(?=(?:[\s()./+-]{0,9}\d){4})
    # (a journal called Cell, a mob of 1920-1933, an acid's pH: a number as long as one's own, and no volume with its year and pages. Without a colon, no years either)
    |(?!cell\W{1,3}\d{1,3}\s?\((?:1[5-9]|20)\d\d\)[\s,:]{0,2}\d{1,5}\s?-\s?\d{1,5}\b(?![\s-]{0,2}\d)|ph\W{1,3}(?:\d|1[0-4])\.\d\d?(?![\d.]|\s\d))(?:ph|mob(?:ile?)?|cell|handy)""" + _NUMBER + r"""(?=(?:[\s()./+-]{0,5}\d){6})(?:(?<=:)|(?<=:\s)
    |(?!\(?(?:1[5-9]|20)\d\d\)?(?:\s?[/-]\s?(?:(?:1[5-9]|20)\d\d|\d\d)|\s{1,3}(?:1[5-9]|20)\d\d)\b(?![\s-]{0,2}\d)|\d{1,3}\s?\((?:1[5-9]|20)\d\d\))))\+?[(\d][\d\s()./-]{6,}
    |(?:^|[\s:("',;/\u2014])\+\d{1,3}[\s()./-]{0,3}(?:\d[\s()./-]{0,3}){6,13}(?!\d)
    |(?:(?<=[\w.+%-])|(?<=[^"\n]"))(?:@|%40|\s?[([{]\s?at\s?[)\]}]\s?)(?!v?\d+\.(?:\d|x\b)|\d(?:\.\d)?x\.(?:ai|mov|zip)\b)
    (?:localhost\b|\[[\da-f.:]{3,45}\]|(?:[\w\u2014-]{1,63}(?:\.|\s?[([{]\s?dot\s?[)\]}]\s?)){1,8}(?!""" + _FILES + r""")
    (?:xn--[\w-]{1,59}|[^\W\d_]{2,24})(?![^\W_]|-\w|\.[^\W\d_]))""", re.I | re.X)
_NOT_ASCII = re.compile(r"[^\x00-\x7f]+")
_DASHES = "\u2010\u2011\u2012\u2212"
# between two numbers as those are, else between words: "Long Books—Tel: 555-123-4567". Behind an @ it can be either (jane@long—books.example, jane@example.org—Tel: …), and stays
_LONG_DASHES = "\u2013\u2014\u2015"
_IN_ADDRESS = re.compile(r"(?:@|%40)[^\s@%]*$")
_MAY_REACH = re.compile(r"[@:/%\d(\[{]|\.me\b", re.I)               # one of which is in all of these, and in those below: quick to look for
# an account's page, by the @ before its name (https://mastodon.example/@jane): not a place on a map (/@-33.86,151.2,17z), nor a file of a package's,
# by where it is (https://unpkg.com/@name/logo.png) or by its end, behind a path after the name (/@name/logo.svg)
_HANDLE = re.compile(r"""(?<!/npm)(?<!/package)(?<!unpkg\.com)(?<!skypack\.dev)(?<!esm\.sh)/(?:@|%40)(?![-+]?\d{1,3}(?:\.\d+)?(?:,|%2C)[-+]?\d
    |[^\s/?\#]{1,100}/[^\s?\#]{0,300}\.""" + _CODE + r"""(?![^\s?\#"')>\]]))[\w.%-]""", re.I | re.X)
# and by where it is: a telephone number or a name to write to, or a page that only a person has
_ACCOUNT = re.compile(r"""(?:(?<![\w./@-])|(?<=//))(?:
    (?:www\.)?(?:wa|t|m|signal|telegram)\.me(?::\d{1,5})?/(?!share\b)[\w+%\#-]|(?!www\.)[\w-]{4,32}\.t\.me\b|web\.telegram\.org/[^\s\#]{0,300}\#@?[\w-]
    |(?:(?:www|web|api)\.)?whatsapp\.com(?::\d{1,5})?/send/?\?(?:[^\s\#]{0,300}&(?:amp;)?)?phone=[+%\d]
    |(?:www\.)?orcid\.org(?::\d{1,5})?/[\w%-]|(?:www\.)?bsky\.app/profile/[\w%-]|(?:[\w-]{1,20}\.)?linkedin\.com(?::\d{1,5})?/in/[\w%-])
    |\borcid\W{0,3}(?:id\W{0,3})?\d{4}-\d{4}-\d{4}-\d{3}[\dx]\b""", re.I | re.X)
# what such data may be wrapped in, from the outside in: the marks that hid it from old browsers or make a piece of it that isn't read as
# XML, and those around these that make a comment of them (//, /**/). mat2 writes <![CDATA[ as text
_HIDDEN = (("//", "//"), ("/*", "*/"), ("<!--", "-->"), ("//", "//"), ("<![CDATA[", "]]>"), ("*/", "/*"), ("//", "//"))
MOST_ENTITIES = 2000                # that a page declares itself (HTML has 253)
_STANDALONE = re.compile(rb"""^((?:\xef\xbb\xbf)?<\?xml[^>]{1,200}?standalone\s*=\s*)(["'])yes\2""")
# what programs write where nobody's name is set, or Office where names were removed: nobody
NOBODY = frozenset({"author", "unknown author", "unknown", "unbekannter autor", "auteur inconnu", "autor desconocido", "autore sconosciuto",
                    "onbekende auteur", "autor desconhecido", "microsoft office user", "microsoft office", "openpyxl", "xlsxwriter",
                    "python-docx", "apache poi", "libreoffice"})
_THREAD = re.compile(r"tc=\{[0-9a-f-]+\}$", re.I)       # Excel's stand-in for the author of a threaded comment: a number


@dataclass
class Inside:
    names: list[str] = field(default_factory=list)              # of every file in it, those in archives in it too
    people: list[tuple[str, str, str]] = field(default_factory=list)    # (what it is, the name, the part it is in)
    unread: str = ""                                            # the first part that couldn't be read to its end


class _Cut(Exception):
    """Too large, too deep or too long to read to the end."""


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """One object of a page's data: with the same key twice, all but the last would be left out."""
    if len(found := dict(pairs)) < len(pairs):
        raise _Cut()
    return found


class _Styles:
    """The folders in a book's CSS, or in what is no XML though it looks like it, as it comes, a piece at a time."""

    def __init__(self, reader: "_Reader", part: str, link: bool = True):
        self.reader, self.part, self.link, self.left = reader, part, link, ""

    def add(self, text: str) -> None:
        self.left += text
        if len(self.left) >= PIECE:
            cut = max(map(self.left.rfind, ")};>\n")) + 1 or len(self.left)
            self.look(self.left[:cut])
            self.left = self.left[cut:]

    def look(self, text: str) -> None:
        self.reader.go_on()
        self.reader.place(text if self.link else html.unescape(text), self.part, self.link)

    def end(self) -> None:
        self.look(self.left)


def _unhidden(text: str) -> str:
    """A page's data without what may be around it to hide it."""
    text = text.strip()
    for mark, its_end in _HIDDEN if text[:1] in ("/", "<") else ():
        text = text.removeprefix(mark).removesuffix(its_end).strip()
    return text


class _Linked:
    """One piece of the data a page carries for programs, and what its own words and addresses stand for (JSON-LD). Raises where
    that can't be told."""

    def __init__(self, data: Any, number: int, go_on: Callable[[], None], size: int = MOST_TEXT):
        self.data, self.number, self.go_on = data, number, go_on
        self.room = 16 * size + 10_000          # for its addresses written out: each can be 5,000 long, for one of 5 in the data
        self._whole: dict[str, str] = {}
        self.words: dict[str, str] = {}         # what the data itself says a key of its own stands for: {"w": "schema:author"}
        self.back: set[str] = set()             # those said the other way around: {"wrote": {"@reverse": "schema:author"}}
        self.base = ""                          # what its addresses start with, where it says so
        self._known: dict[str, str] = {}
        self._asked = 0
        for item in self.everything():
            for words_of in _listed(item.get("@context")) if isinstance(item, dict) else ():
                if isinstance(words_of, str):
                    if not _KNOWN_WORDS.fullmatch(words_of.strip()):
                        raise _Cut()                    # it says elsewhere what its words mean
                    self._stands_for("id", "@id")       # as all of the known ones have it
                    self._stands_for("type", "@type")
                for key, means in words_of.items() if isinstance(words_of, dict) else ():
                    if key == "@import" or isinstance(means, dict) and not {*_listed(means.get("@container"))} <= {
                            None, "@list", "@set", "@language"}:
                        raise _Cut()                    # (or keys that are no words, but names)
                    if key == "@base" and means:
                        if item is not data or not isinstance(means, str) or self.base not in ("", means) or len(means) > MOST_CALLED:
                            raise _Cut()                # (for a part of it alone, or longer than an address is)
                        self.base = means
                    if isinstance(means, dict):
                        if isinstance(means.get("@reverse"), str):
                            self.back.add(key)
                        means = means.get("@id") or means.get("@reverse")
                    if isinstance(means, str) and key[:1] != "@":
                        self._stands_for(key, means)

    def _stands_for(self, key: str, means: str) -> None:
        if self.words.setdefault(key, means) != means:
            raise _Cut()

    def everything(self) -> Iterator[Any]:
        todo, n = [self.data], 0
        while todo:
            n += 1
            if n % 1000 == 0:
                self.go_on()
            yield (item := todo.pop())
            todo.extend(reversed(item.values() if isinstance(item, dict) else item if isinstance(item, list) else ()))

    def word(self, key: str) -> str:
        """What a key or a type is called in the end: author, of http://schema.org/author, schema:author or {"w": "schema:author"}."""
        self._asked += 1
        if self._asked % 1000 == 0:
            self.go_on()
        if (known := self._known.get(key)) is not None:
            return known
        means = key
        for _ in range(20):
            before, colon, after = means.partition(":")
            if self.words.get(means, means) != means:
                means = self.words[means]
            elif colon and before in self.words and not after.startswith("//"):
                means = self.words[before] + after
            else:
                self._known[key] = means = re.split("[/#:]", means[-300:].rstrip("/#"))[-1]
                return means
            if len(means) > MOST_CALLED:
                break
        raise _Cut()

    def types(self, item: dict[str, Any]) -> list[str]:
        return [self.word(x) for key in item if self.word(key) in ("@type", "type", "additionalType") for x in _listed(item[key])
                if isinstance(x, str)]

    def address(self, value: str, as_written: bool = False) -> str:
        """The whole of an address: https://example.org/#p, of ex:p with {"ex": "https://example.org/#"} or of #p with that @base. One
        of the page itself stays #p; a number of this piece's own (_:p) isn't another piece's. http is taken for https, and /jane/ for
        /jane, unless `as_written`: the same page."""
        if (whole := self._whole.get(value)) is None:
            whole = re.sub(r"^http:", "https:", self._address(value.strip()), flags=re.I)
            self.room -= len(whole)
            if self.room < 0:
                raise _Cut()
            self._whole[value] = whole
        return whole if as_written else whole.rstrip("/") or whole

    def _address(self, value: str) -> str:
        for _ in range(20):
            before, colon, after = value.partition(":")
            if len(value) > MOST_CALLED:
                break
            if colon and before == "_":
                return f"_:{self.number}:{after}"
            if not colon or before not in self.words or after.startswith("//"):
                return value if not self.base or _ABSOLUTE.match(value) else urljoin(self.base, value)
            value = self.words[before] + after
        raise _Cut()

    def addresses(self, item: Any, sure: bool = False) -> list[str]:
        """What a thing goes by. `sure`: by an @id, no number called id in data in words of its own ({"id": 5})."""
        return [self.address(str(x)) for key, x in item.items() if (isinstance(x, str) and x.strip() or type(x) is int)
                and self.word(key) in (("@id",) if sure else ("@id", "id"))] if isinstance(item, dict) else []

    def called(self, item: Any) -> str:
        """The @id something has, as it is written there: two that are written the same are the same thing for sure."""
        return next((self.address(x, True) for key, x in item.items() if isinstance(x, str) and self.word(key) == "@id"), "") if isinstance(item, dict) else ""

    def says(self, item: Any) -> bool:
        """Whether something is said of a thing in this place, besides its address and what it made."""
        return isinstance(item, dict) and len(item) > 1 and any(
            key not in self.back and self.word(key) not in ("@id", "id", "@reverse") for key in item if key != "@context")

    def refers(self, one: Any) -> str:
        """The address, where that is all that is said of somebody; else nothing."""
        if isinstance(one, str):                # {"publisher": "#p"}, where it says that its publishers are addresses
            return self.address(one) if len(one) < MOST_CALLED and not re.search(r"\s", one.strip()) and re.match(r"#|[\w-]*:", one.strip()) else ""
        if type(one) is int:                    # {"publisher": 5}, where {"id": 5} is somebody
            return self.address(str(one))
        if isinstance(one, dict) and {self.word(key) for key in one if key != "@context"} in ({"@id"}, {"id"}):
            return next(iter(self.addresses(one)), "")
        return ""

    def each(self, who: Any) -> list[Any]:
        """One or a list of them, also as {"@list": […]}."""
        return [y for x in _listed(who) for y in (_listed([*x.values()][0]) if isinstance(x, dict) and [*map(self.word, x)] in (["@list"], ["@set"])
                                                  else [x])]


class _Bounded:
    """What tarfile reads an archive through: no more for an entry's header than one may need (it reads a name as long as
    a file says it is, gigabytes, at once or, since 2026, in pieces it puts together), and going forward piece by piece, so
    that it can be stopped."""

    def __init__(self, f: IO[bytes], go_on: Callable[[], None], packed: bool):
        self.f, self.go_on, self.packed = f, go_on, packed
        self.left = MOST_HEADER                 # of the entry that comes next (_Reader.tar)

    def read(self, n: int = -1) -> bytes:
        self.go_on()
        self.left -= n
        if n < 0 or self.left < 0:
            raise _Cut()
        return self.f.read(n)

    def tell(self) -> int:
        return self.f.tell()

    def seek(self, to: int) -> int:
        if not self.packed:
            return self.f.seek(to)
        if to < self.f.tell():
            self.f.seek(0)
        while (left := to - self.f.tell()) > 0 and self.f.read(min(left, PIECE)):   # unpacked up to there, however far it is
            self.go_on()
        return self.f.tell()


class _Listed:
    """What zipfile reads an archive through: its list of files comes in one piece, as long as the archive says it is, and
    becomes ten times that in memory. `left`: what may be read at once until it is there, then None."""

    def __init__(self, f: IO[bytes], left: int):
        self.f, self.read_in_all = f, 0
        self.left: int | None = left
        self.seek, self.tell = f.seek, f.tell

    def read(self, n: int = -1) -> bytes:
        if self.left is None:
            return self.f.read(n)
        got = self.f.read(self.left + 1 if n is None or n < 0 else min(n, self.left + 1))
        if len(got) > self.left:
            raise _Cut()
        self.read_in_all += len(got)
        return got

    def seekable(self) -> bool:
        return True


def _listed(x: Any) -> list[Any]:
    return x if isinstance(x, list) else [x]


def _tar(f: IO[bytes], go_on: Callable[[], None]) -> tarfile.TarFile:
    """The tar archive in `f`, unpacked as it is read where it is packed."""
    head = f.read(6)
    f.seek(0)
    whole: Any = gzip.GzipFile(fileobj=f) if head.startswith(b"\x1f\x8b") else bz2.BZ2File(f) if head.startswith(b"BZh") else \
        lzma.LZMAFile(f) if head == b"\xfd7zXZ\x00" else f
    bounded: Any = _Bounded(whole, go_on, whole is not f)
    return tarfile.open(fileobj=bounded, mode="r:")


class _Reader:
    def __init__(self, seconds: float, check: Callable[[], None], top: str = ""):
        self.until, self.check, self.top = time.monotonic() + seconds, check, top       # the name of the file itself
        self.held = self.listed = 0
        self.out = Inside()
        self.ending: BaseException | None = None    # what `check` raised: the one thing that ends the reading of all of it

    def go_on(self) -> None:
        try:
            self.check()
        except BaseException as e:
            self.ending = e
            raise
        if time.monotonic() > self.until:
            raise _Cut()

    def add(self, what: str, who: str, part: str) -> None:
        who = who.strip()[:300]
        if who and len(self.out.people) < MOST_NAMES and (what, who, part) not in self.out.people:
            self.out.people.append((what, who, part))

    def person(self, what: str, who: str, part: str) -> bool:
        """Lists a name; whether it is one."""
        who = who.strip()[:300]
        real = bool(who) and who.casefold() not in NOBODY and not _THREAD.match(who) and not _LICENCE.fullmatch(who) \
            and not who.startswith(("calibre (", "Matplotlib v"))   # the program a book was made with, as its contributor; or a diagram in it
        if real:
            self.add(what, who, part)
        return real

    def place(self, text: str, part: str, link: bool = False) -> None:
        """Lists the first folder of a user's that `text`, a link or a formula say, names. `link`: of a page (LINKS)."""
        if not any(x in text for x in ("/", "\\", ":Users:", "%2", "%5")):        # (%2F is a / too)
            return
        for at in range(0, len(text), PIECE):       # a piece at a time, a little of the next with it
            if at:
                self.go_on()
            piece = text[at:at + PIECE + _OVERLAP]
            found = _CLOUD.search(piece)
            if not found:
                if "://" in piece or ":\\/" in piece:
                    piece = _WEB.sub(" ", piece)
                piece = unquote(piece) if "%" in piece else piece
                found = USERS_FOLDER.search(_OF_A_SITE.sub(" ", piece) if link else piece)
            if found and (found.end() < len(found.string) or at + PIECE + _OVERLAP >= len(text)):     # else whole in the next piece
                self.add(PLACE, _PASSWORD.sub(r"\1…@", found.group(0)), part)
                return

    def name(self, name: str) -> None:
        if len(self.out.names) >= MOST_FILES:
            raise _Cut()
        self.out.names.append(name)

    def missed(self, part: str, why: BaseException) -> None:
        """A part that couldn't be read to its end, whatever Python's readers raised over it: said of that part, and the
        others are read. Not what ends the reading: being stopped, or out of time."""
        if why is self.ending or not isinstance(why, Exception):
            raise why
        self.go_on()
        self.out.unread = self.out.unread or part

    # ---- archives, and the documents that are ones

    def any(self, f: IO[bytes], part: str, depth: int) -> None:
        """What is in the archive or document open as `f`; `part`: its name in what it is in, "" for the file itself."""
        head = f.read(4)
        f.seek(0)
        if head[:2] == b"PK":
            listed: Any = _Listed(f, MOST_LISTING - self.listed)
            with zipfile.ZipFile(listed) as z:
                self.listed += listed.read_in_all
                listed.left = None
                self.zip(z, part, depth)
        else:
            with _tar(f, self.go_on) as t:
                self.tar(t, part, depth)

    def zip(self, z: zipfile.ZipFile, part: str, depth: int) -> None:
        there = set(z.namelist())
        # as mat2 goes by its name, a reader of books by its container
        book = "META-INF/container.xml" in there or (part or self.top).lower().endswith(".epub")
        office = "[Content_Types].xml" in there
        for info in z.infolist():
            self.go_on()
            if info.is_dir():
                continue
            name = f"{part}/{info.filename}" if part else info.filename
            self.name(name)
            low = info.filename.lower()
            # its properties: exiftool and mat2 read those of a document that is the file itself, and nothing else does
            own = low == "meta.xml" or low.startswith("docprops/")
            try:
                with z.open(info) as f:
                    if book and low.endswith((*PAGES, ".opf")):
                        self.xml(f, name, office, page=True, only="collection" if low.endswith(".opf") and not depth else "")
                    elif book and low.endswith(".css") or office and low.endswith(".vml"):
                        self.text(f, _Styles(self, name, low.endswith(".css")))
                    elif (office or "content.xml" in there) and low.endswith(XML):
                        if depth or not own:
                            self.xml(f, name, office)
                    else:
                        self.nested(f, name, depth)
            except Exception as e:  # noqa: BLE001 - said of this part (missed)
                self.missed(name, e)

    def tar(self, t: tarfile.TarFile, part: str, depth: int) -> None:
        bounded: Any = t.fileobj
        seen: list[Any] = getattr(t, "members", [])
        while True:
            self.go_on()
            bounded.left = MOST_HEADER
            member = t.next()
            seen.clear()                        # it keeps every entry it has seen
            if member is None:
                return
            if not member.isfile():
                continue
            name = f"{part}/{member.name}" if part else member.name
            self.name(name)
            try:
                f = t.extractfile(member)
                if f is not None:
                    bounded.left = member.size + MOST_HEADER    # its contents: read a piece at a time (nested)
                    self.nested(f, name, depth)
            except Exception as e:  # noqa: BLE001 - said of this file (missed)
                self.missed(name, e)

    def nested(self, f: IO[bytes], name: str, depth: int) -> None:
        """A file in an archive or a document: looked into where it is one itself, by its first bytes or its name."""
        head = f.read(512)
        packed = head.startswith((b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00"))
        if not (packed or head.startswith((b"PK\x03\x04", b"PK\x05\x06")) or head[257:262] == b"ustar"
                or head.strip(b"\0") and KINDS.search(name)):
            return
        if depth >= DEEPEST:
            raise _Cut()
        whole = io.BytesIO(head)
        whole.seek(0, io.SEEK_END)
        try:
            while piece := f.read(PIECE):
                self.go_on()
                self.held += len(piece)
                whole.write(piece)
                if self.held > MOST_NESTED:
                    raise _Cut()
            whole.seek(0)
            if not packed or KINDS.search(name) or self.is_tar(whole):
                self.any(whole, name, depth + 1)
        finally:
            self.held -= whole.getbuffer().nbytes - len(head)

    def is_tar(self, f: IO[bytes]) -> bool:
        """Whether what is packed (gzip, bzip2, xz), and isn't named as a tar archive, is one; a single packed file isn't."""
        try:
            with _tar(f, self.go_on):
                return True
        except (tarfile.TarError, OSError, EOFError, lzma.LZMAError):
            return False
        finally:
            f.seek(0)

    # ---- one part of a document

    def text(self, f: IO[bytes], styles: _Styles) -> None:
        """A style sheet; or a drawing of Excel's, which is XML but for a <br> here and there."""
        decoder, size = codecs.getincrementaldecoder("utf-8")("replace"), 0
        while piece := f.read(PIECE):
            size += len(piece)
            if size > MOST_XML:
                raise _Cut()
            styles.add(decoder.decode(piece))
        styles.end()

    def data(self, texts: list[str], part: str) -> None:
        """Lists who made a page, or its book, by the data it carries for programs: `texts`, each a piece in a <script> of its own,
        read together, for one may say no more of its publisher than the name (@id) they have in another. What can't be told is
        said of the part."""
        pieces: list[_Linked] = []
        said: dict[str, list[tuple[Any, _Linked]]] = {}     # what is said of the things with an address or a number, in any of them
        near: dict[str, dict[str, list[tuple[Any, _Linked]]]] = {}  # of those with none but a part of an address, by its end
        for n, text in enumerate(texts):
            try:
                if text := _unhidden(text):
                    piece = _Linked(untrusted.loads(text, _once), n, self.go_on, len(text))
                    for item in piece.everything():
                        for address in piece.addresses(item) if piece.says(item) else ():
                            said.setdefault(address, []).append((item, piece))
                            if not _ABSOLUTE.match(address):
                                end = _UP.sub("", address, count=1)
                                near.setdefault(end.rpartition("/")[2], {}).setdefault(end, []).append((item, piece))
                    pieces.append(piece)
            except Exception as e:  # noqa: BLE001 - said of this part; the others are read
                self.missed(part, e)
        followed: set[tuple[bool, str]] = set()         # (once each: thousands may name the same one)

        def known(address: str) -> list[tuple[Any, _Linked]]:
            """What is said of it anywhere in the page; for a whole address that names nobody, also under the end of it alone, as this page may
            be there: the longest there is, as /people/1 is somebody else than /companies/1. Of one of the page's own, /people/1 is people/1."""
            if not _ABSOLUTE.match(address):
                end = _UP.sub("", address, count=1)
                return near.get(end.rpartition("/")[2], {}).get(end, [])
            there = said.get(address, [])
            if any("name" in piece.word(key).lower() for item, piece in there for key in item):
                return there
            if _SITE.fullmatch(address):                # (the page's own, where it is "/" there)
                return [*there, *near.get("", {}).get("", [])]
            for end in (address.rpartition("/")[2], *(mark + x for mark in "#?" if (x := address.partition(mark)[2]))):
                ends = near.get(end, {})
                if longest := max((x for x in ends if x[:1] in ("#", "?") or address.endswith("/" + x)), key=len, default=""):
                    return [*there, *ends[longest]]
            return there

        def one_of(parts: list[tuple[Any, _Linked]]) -> None:
            """Somebody of whom more is said in several places: by the number (#p) only where none of them names them."""
            if not any([someone(item, piece, False, False) for item, piece in parts]):
                for item, piece in parts:
                    someone(item, piece, False)

        def someone(who: Any, of: _Linked, look_up: bool = True, by_number: bool = True) -> bool:
            found = False
            for one in of.each(who):
                self.go_on()
                if look_up and (address := of.refers(one)):
                    if (False, address) in followed:
                        continue
                    if there := known(address):
                        followed.add((False, address))
                        one_of(there)
                        continue
                names: list[str] = []
                rest: list[str] = []                    # an address, whatever is there where there is no name
                numbers: list[str] = []                 # what the data itself calls them by (#author), where there is nothing else
                todo = [(one, isinstance(one, str))]
                while todo:
                    item, named = todo.pop()
                    self.go_on()
                    if isinstance(item, str):
                        (names if named else rest).append(item)
                    elif isinstance(item, list):
                        todo.extend((x, named) for x in reversed(item))
                    elif isinstance(item, dict):
                        for key, x in reversed(item.items()):
                            if (called := of.word(key)) in ("@id", "id") and isinstance(x, str) and x.startswith(("#", "_:")):
                                numbers.append(x)
                            elif called not in ("@type", "type", "additionalType", "@context", "@language", "@direction", "@reverse") \
                                    and key not in of.back:
                                todo.append((x, named or "name" in called.lower()))
                found = any(self.person(PAGE, x, part) for x in [x for x in (*names, *rest) if x.strip()] or (numbers if by_number else ())) or found
            return found

        def published(who: Any, of: _Linked) -> None:
            """A company's name is the publisher's, not a person's: all but what is said to be something else than a person, there or
            in another place under the same @id. A reference to a page elsewhere names nobody, but a mail address does (the review of
            90f51be); one to what should be in here and isn't can't be told."""
            for one in of.each(who):
                self.go_on()
                address = of.refers(one)
                sure = [] if address else of.addresses(one, sure=True)
                if any((True, x) in followed for x in (address, *sure) if x):       # (all that is said of it was looked at)
                    continue
                followed.update((True, x) for x in (address, *sure))
                there = known(address) if address else []
                if address and not there and isinstance(one, (dict, int)):
                    if _reaches(address):
                        someone(one, of, False)
                    elif not _ABSOLUTE.match(address):
                        self.missed(part, _Cut())
                    continue
                there = there or [(one, of), *(x for address in sure for x in known(address) if x[0] is not one)]
                # a plain "id" is a number that things of two kinds may have; an @id is always the same thing, where it is written the same: a
                # company at https://jane.example says nothing of who is at https://jane.example/ (the last look at the fixes of 2026-12-29)
                same: dict[Any, list[tuple[Any, _Linked]]] = {}
                for n, (item, piece) in enumerate(there):
                    same.setdefault(piece.called(item) or n, []).append((item, piece))
                for items in same.values():
                    kinds = [x for item, piece in items if isinstance(item, dict) for x in piece.types(item)]
                    if any(x.lower() == "person" for x in kinds) or not any(_NO_PERSON.search(x) for x in kinds):
                        if len(items) > 1:
                            one_of(items)
                        else:
                            someone(*items[0], not address)

        def makers(item: dict[str, Any], called: dict[str, str], linked: bool, of: _Linked, its: bool) -> bool:
            """Those `item` itself names as who made something, or is about. `linked`: it is linked data. `its`: it says how a company is reached.
            Whether it is a company, or such a part of what is said of one."""
            self.go_on()
            kinds = of.types(item)
            its = its and not any(x.lower() == "person" for x in kinds) and all(_SAYS_WHERE.search(x) for x in map(_words, called.values()))
            company = its or any(_ORGANIZATION.search(x) for x in kinds)
            of_one = company or any(_NO_PERSON.search(x) for x in kinds)        # (with a legal name, which people have none of)
            if any(x.lower() == "person" for x in kinds):
                someone(item, of, False)
            # said the other way around: whose book it is, in {"name": …, "@reverse": {"author": {"@id": the book}}}
            back = [name for key, name in called.items() if key in of.back] + [
                of.word(key) for key, name in called.items() if name == "@reverse" for x in _listed(item[key]) if isinstance(x, dict) for key in x]
            if back:
                they = {key: x for key, x in item.items() if key in called and key not in of.back and called[key] != "@reverse"}
                for name in {*map(_words, back)}:
                    if _MADE_IT.search(name) or _PRODUCED.search(name):
                        someone(they, of)
                    elif _PUBLISHED.search(name):
                        published(they, of)
            spelled = {key: _words(name) for key, name in called.items() if key not in of.back and name != "@reverse"}
            somebodys = any(_OF_A_PERSON.search(x) or _SOMEBODYS.search(x) for x in spelled.values())   # (once: there can be many keys)
            for key, name in spelled.items():
                if _MADE_IT.search(name) or linked and _PRODUCED.search(name):
                    someone(item[key], of)
                elif _PUBLISHED.search(name):
                    published(item[key], of)
                elif company or of_one and name.lower() in ("legal name", "legalname"):
                    continue
                elif _OF_A_PERSON.search(name) or somebodys and _DISPLAYED.search(name):
                    someone(item[key], of)
                elif _MAIL.search(name):                # {"email": {"@value": …}} too
                    someone([y for x in _listed(item[key]) for y in (x.values() if isinstance(x, dict) else [x])
                             if isinstance(y, str) and _ADDRESS.search(y[:MOST_CALLED])], of)
            return company

        def read(of: _Linked) -> None:
            todo: list[tuple[Any, bool, bool, bool]] = [(of.data, True, False, False)]
            while todo:
                item, made, linked, its = todo.pop()
                if isinstance(item, str):
                    self.place(item, part, True)
                elif isinstance(item, list):
                    todo.extend((x, made, linked, its) for x in reversed(item))
                elif isinstance(item, dict):
                    called = {key: of.word(key) for key in item if key != "@context"}
                    linked = linked or any(key[:1] == "@" for key in item)     # (elsewhere "references", say, is a word like others)
                    company = made and makers(item, called, linked, of, its)
                    for key, name in reversed(called.items()):
                        within = item[key]
                        if name == "@reverse":          # (what is in it isn't said of it, but of `item`)
                            within = [x for y in _listed(within) for x in (y.values() if isinstance(y, dict) else [y])]
                        todo.append((within, made and not (linked and name in _SUBJECT), linked, company and bool(_ITS_OWN.search(_words(name)))))

        for piece in pieces:
            try:
                read(piece)
            except Exception as e:  # noqa: BLE001 - said of this part; the others are read
                self.missed(part, e)

    def xml(self, f: IO[bytes], part: str, office: bool, page: bool = False, only: str = "") -> None:
        linked: list[str] = []                  # the data for programs in a page, read once all of it is there
        try:
            self._xml(f, part, office, page, only, linked)
        except Exception as why:
            if why is not self.ending:
                self.data(linked, part)
            raise
        self.data(linked, part)

    def _xml(self, f: IO[bytes], part: str, office: bool, page: bool, only: str, linked: list[str]) -> None:
        """Lists whom one part names. `page`: it is a book's. `only`: what is in a tag of that name."""
        p = expat.ParserCreate(namespace_separator=SEP)
        p.buffer_text = True
        if page:
            p.UseForeignDTD(True)               # a space it calls &nbsp;, which HTML declares and it doesn't, doesn't end it
        whom = PAGE if page else USER
        around = whom                           # an OpenDocument creator's: of the comment or the change it is in
        named = True                            # whether the last creator had a name: the initials of nobody are nobody's
        said: list[str] = []
        done: Callable[[str], object] | None = None     # what to do with the text that is being read
        until = most = 0                        # how deep the tag is whose text that is, and how much more of it is read
        whole = False                           # whether more than that is a part that couldn't be read, or is no name anyway
        code: list[str] = []                    # of a Word field: it can be in several pieces
        deep = 0
        properties = "docProps/" in part or part.endswith(("meta.xml", ".psmdcp"))
        whose = False                           # in a property the user made up that says whose something is
        maker = subject = 0                     # how deep the part of a page is that is about who made it (itemprop="author"), or about whom it is
        # and in who published it: how deep; whether what is named there may be a person; and whether what they are is still to be said, by each
        # of the things in it that says so (rel="publisher" around them). A company can have a publisher too: the last is where it is now
        issuers: list[tuple[int, bool, bool]] = []
        hanging = 0                             # how deep a rel= is that says so of whatever has an address in it (<ul rel="author">)
        turned = False                          # whether something is said to be by the one it is said in (rev="author")
        places: list[tuple[int, int]] = []      # the tags around with a name others can refer to (id, about, resource), how deep each is
        things: list[tuple[int, bool]] = []     # the tags around that are about something of their own, and whether that is a company
        referred: set[int] = set()              # by whom who made or published it is said to be told about in another place
        ids: list[tuple[int, int]] = []         # those of them by id= alone
        hidden: set[int] = set()                # the places with a name in them that isn't shown
        unseen = False                          # whether there is such a name at all
        in_companies: set[int] = set()          # and those with a company's (by id=)
        whole_of: set[int] = set()              # the places that are said to be a part of who made it, with all that is in them (itemref=)
        agent = 0                               # and who has the rights in a picture in it (Creative Commons' Agent)
        issued = 0                              # and an element that says who published it (dc:publisher)
        issuing: list[str] = []                 # the text in it, from one tag to the next
        before = plain_before = ""              # and the end of what came before that, with no address in it (as it is, and _plain)
        kinds: list[tuple[int, bool]] = []      # what is in it that says of which kind it is (<Organization>): how deep, and whether it is no person
        reached: dict[str, bool] = {}           # the mail addresses and the like of who made or published it, by reference (resource=); a person's?
        companies: set[str] = set()             # and those said to be a company's, here or in another place
        within = 0 if only else -1              # and the tag that is `only` looked into

        def text(data: str) -> None:
            nonlocal most
            if most > 0:
                said.append(data)
                most -= len(data)
            elif whole:
                raise _Cut()

        def style() -> None:
            nonlocal until, done
            styles = _Styles(self, part)
            until, done = deep, lambda _said: styles.end()
            said.clear()
            p.CharacterDataHandler = styles.add

        def read(then: Callable[[str], object], at_most: int = 5000) -> None:
            nonlocal until, done, most, whole
            until, done, most, whole = deep, then, at_most, at_most == MOST_TEXT
            said.clear()
            p.CharacterDataHandler = text

        def start(tag: str, attrs: dict[str, str]) -> None:
            nonlocal around, named, whose, deep, agent, within, issued
            space, _, name = tag.rpartition(SEP)
            deep += 1
            if deep > MOST_DEEP:
                raise _Cut()
            if not within:
                within = deep if name == only else 0
                return
            issued_so_far()
            if attrs:
                attributes(space, name, attrs)
            if page and (attrs or name.lower() == "script"):
                in_page(name.lower(), {key.rpartition(SEP)[2].lower(): value for key, value in attrs.items()})
            if until:
                return
            if name == "publisher" and space in (DC, TERMS):
                issued = issued or deep
            if issued:                          # (a company's name, but whose is a mail address?)
                p.CharacterDataHandler = issuer
                its = {key.rpartition(SEP)[2]: value for key, value in attrs.items()}
                a = [_words(_last(x)) for x in (name if name[:1].isupper() else "", *its.get("typeof", "")[:MOST_CALLED].split()) if x]
                if a:                               # (who is a company of their own is a person)
                    kinds.append((deep, any(map(_NO_PERSON.search, a)) and "person" not in map(str.lower, a)))
                elif any(_OF_IT.search(_words(_last(x))) for x in (name, *(y for k in ("property", "itemprop", "rel") for y in its.get(k, "")[:MOST_CALLED].split()))):
                    kinds.append((deep, False))     # (somebody of the company around it)
                if a and kinds[-1][1]:
                    companies.update(_reaching(its, "resource", "about", "href"))
                    if len(companies) > MOST_REACHED:
                        raise _Cut()
                elif not (kinds and kinds[-1][1]):
                    reach(its, "resource", "about", "href")
            if name == "annotation":
                around, named = COMMENT, True
            elif name == "change-info":
                around, named = CHANGE, True
            elif name == "creator" and space in (DC, TERMS):
                what = around
                read(lambda who: creator(what, who))
            elif name == "contributor" and space in (DC, TERMS):
                read(lambda who: self.person(whom, who, part))
            elif name in ("creator-initials", "sender-initials"):
                if named:
                    what = around
                    read(lambda who: self.person(what, who, part))
            elif name == "author" and "spreadsheetml" in space:
                read(lambda who: self.person(COMMENT, who, part))
            elif name in ("instrText", "delInstrText"):         # a field's code, which isn't shown
                read(field, MOST_TEXT)
            elif name == "fldChar" and code:
                field_ends()
            elif office and name in FORMULAS and "/math" not in space or name in ("title", "desc") and space == SVG:
                read(lambda said: self.place(said, part), MOST_TEXT)
            elif name == "docAuthor" or name == "DisplayName" and "customXml/" in part or properties and name in PROPERTIES:
                read(lambda who: self.person(whom, who, part))
            elif name == "property" and properties:
                whose = says_whose(attrs.get("name", ""))
            elif whose and name in ("lpwstr", "lpstr", "bstr") or properties and name == "user-defined" and any(
                    k.endswith("name") and says_whose(v) for k, v in attrs.items()):
                read(lambda who: self.person(USER, who, part))
            elif name == "config-item":
                read(printer if "PrinterName" in attrs.values() else lambda said: self.place(said, part))
            elif not page:
                return
            elif name.lower() == "style":
                style()
            elif name == "Agent" and re.search(r"creativecommons\.org/ns|web\.resource\.org/cc", space):
                agent = agent or deep
            elif agent and name == "title" and space in (DC, TERMS) or space == "urn:schemas-microsoft-com:office:office" and name in (
                    "Author", "LastAuthor", "Manager", "Company"):          # (a page Word made)
                read(lambda who: self.person(whom, who, part))

        def issuer(data: str) -> None:
            issuing.append(data)
            if len(issuing) > 5000 or len(data) > 5000:
                raise _Cut()

        def issued_so_far() -> None:
            """What was said since the last tag in an element for who published it: where that is an address, it is somebody's, but where it is
            said to be of a company. One with a tag in the middle is one as well (jane@<wbr/>example.org)."""
            nonlocal before, plain_before
            if issuing:
                self.go_on()                    # (a page can have a tag at every letter)
                who = "".join(issuing)
                issuing.clear()
                if len(who) > 5000:
                    raise _Cut()
                if kinds and kinds[-1][1]:
                    before = plain_before = ""
                    return
                plainly = _plain(who)
                for text, plain in ((who, plainly), (before + who, plain_before + plainly)) if before else ((who, plainly),):
                    if it := _found(plain):
                        self.person(whom, text if len(text) < 200 else plain[max(0, it.start() - 80):it.end() + 60], part)     # (it is shown cut short)
                        before = plain_before = ""
                        return
                before, plain_before = (before + who)[-300:], (plain_before + plainly)[-300:]

        def in_page(name: str, said: dict[str, str]) -> None:
            """A <meta>, a <link> or data for programs in a book's page, or in its contents and properties (<meta property="…">
            WHO</meta>), and whatever else a tag says that isn't shown. Code isn't looked at."""
            nonlocal maker, subject, hanging, turned, unseen
            around_it = len(places)
            places.extend((deep, _place(said[k])) for k in ("id", "about", "resource", "itemid", *(("href", "src") if "rel" in said else ())) if said.get(k))
            if said.get("id"):
                ids.append((deep, _place(said["id"])))
            if hanging and not (things and things[-1][0] > hanging):       # (the first in it: what is in that one is said of that one)
                refer(said, "about", "resource", "href", "src", "data")
                reach(said, "about", "resource", "href", "src", "data")
            unseen = unseen or "typeof" not in said and bool(_reaching(said, "about"))      # (whose book it is can be said there: rev="publisher")
            if {"typeof", "itemtype", "itemscope", "about", "resource", "itemid"} & said.keys():
                things.append((deep, False))
            kind = said.get("type", "")[:MOST_CALLED] if name == "script" else ""
            if (_DATA.search(kind) or _TRIPLES.search(kind)) and not until:
                read(lambda data: carried(data, bool(_DATA.search(kind))), MOST_TEXT)
                p.CommentHandler = text                 # hidden from old browsers
            says = {k: said[k] for k in ("itemprop", "property", "rel", "rev", "typeof", "itemtype", *(("name", "http-equiv") if name == "meta"
                    or "content" in said else ())) if k in said}
            if not says and "cite" not in said:
                return
            called = [_words(v) for k, v in says.items() if k in ("name", "http-equiv")]
            whole = [*called]                       # and with all that is in front
            for k in says.keys() - {"name", "http-equiv"}:
                if len(says[k]) > MOST_CALLED:
                    raise _Cut()
                called += [("a " if k in ("typeof", "itemtype") else "") + _words(_last(x)) for x in says[k].split()]
                whole += [_words(_whole(x)) for x in says[k].split() if k in ("itemprop", "property")]
            # (what a property says is in "content", and for microdata in another by the element: a <data>'s is in "value", an <object>'s in "data")
            says_so = [x for x in (said.get("content", ""), said.get("value", "") if name == "data" else "") if x.strip()]
            no_person = any(_NO_PERSON.search(x[2:]) for x in called if x.startswith("a ")) and "a Person" not in called
            if no_person:
                del places[around_it:]
                while ids and ids[-1][0] == deep:
                    ids.pop()
                things[-1] = deep, True
                companies.update(_reaching(said, "about", "resource", "itemid", "href", "src"))
                if len(companies) > MOST_REACHED:
                    raise _Cut()
            if not subject and any(x.replace(" ", "").lower() in SUBJECTS for x in called):
                subject = deep
            if subject:                             # (who made it can be whom it is about, and be told about there)
                if says_so and any(_NAMED.search(x) or _OF_A_PERSON.search(x) or _DISPLAYED.search(x) for x in called):
                    named_in()
                return
            person = "a Person" in called
            made = person or any(_MADE_IT.search(x) for x in (*called, *whole) if not x.startswith("a "))
            published = not made and any(_PUBLISHED.search(x) for x in called)
            typed = "itemscope" in said or "typeof" in said
            if issuers and issuers[-1][2] and "typeof" in said:
                issuers.append((deep, not no_person, False))
            in_issuer = bool(issuers) and issuers[-1][1]
            names = made or any(_PUBLISHED.search(x) or _OF_A_PERSON.search(x) or _DISPLAYED.search(x) or (maker or in_issuer)
                                and (_NAMED.search(x) or _PHONE.search(x)) for x in called)
            if made or published and not no_person:
                for n, x in enumerate(re.finditer(r"\S+", said.get("itemref", ""))):       # (one at a time: a tag can have millions)
                    if n >= MOST_PLACES:
                        raise _Cut()
                    refer({"id": x[0]}, "id")
                    whole_of.add(_place(x[0]))
                if {"property", "itemprop"} & said.keys() or "rel" in said and (made or name != "link"):
                    refer(said, "resource", "href", "itemid")
                elif "rel" in said:                 # a page's <link rel="publisher"> is the site's, where it isn't to a place in the page
                    refer({k: said[k] for k in ("resource", "href") if said.get(k, "").strip().startswith("#")}, "resource", "href")
                turned = turned or any(_MADE_IT.search(x) or _PUBLISHED.search(x) for y in said.get("rev", "").split() for x in [_words(_last(y))])
            elif not names and says_so and any(map(_NAMED.search, called)):
                named_in()
            elif not (names or maker or in_issuer) and {"property", "itemprop", "rel"} & said.keys() and _reaching(said, "resource", "href", "itemid", "content", "data", "value"):
                named_in()                      # (whoever the place it is in is about: named in another one, by its number)
            # (a company's own is no person's, as in linked data. A <meta name="email"> is said of the page)
            if names or any(map(_MAIL.search, whole)) and not (things and things[-1][1] and not (name == "meta" and "name" in says and not {"itemprop", "property"} & says.keys())):
                def they(who: str) -> None:         # by mail: where it is an address
                    if names or _ADDRESS.search(who):
                        self.person(PAGE, who, part)
                for who in says_so:
                    they(who)
                if name == "meta" and not until:
                    read(they)
            if name == "link" and (made or {"made", "me", *(("url", "same as", "email") if maker else ())} & {x.lower() for x in called}):
                title, to = said.get("title", "")[:MOST_CALLED].strip(), elsewhere(said.get("href", ""))
                if any(_MADE_IT.search(x) and x.lower() != "copyright" for x in called) or not made:
                    self.person(PAGE, "" if _ABOUT.match(title) else title, part) or self.person(PAGE, to, part)
                else:                                   # whose rights: in words that say so; else a licence, or a page about them
                    self.person(PAGE, title if _RIGHTS.search(title) else to if _reaches(to) else "", part)
            elif name == "link" and published:          # (its address is a company's as likely as not)
                title = said.get("title", "")[:MOST_CALLED].strip()
                if not self.person(PAGE, "" if _ABOUT.match(title) else title, part):
                    reach(said, "href")
            elif made:
                self.person(PAGE, elsewhere(said.get("resource", "")) or elsewhere(said.get("itemid", "")), part)
            if made or published and not no_person or maker or in_issuer:       # (a <link>'s href was looked at)
                if person:
                    reach(said, "about", "resource", "itemid", person=True)
                reach(said, "resource", "itemid", "src", "data", "content", "value", *(() if name == "link" and (made or published) else ("href",)))
            if name in ("ins", "del") and said.get("cite", "").lower().startswith("mailto:"):       # a change Word followed
                self.person(PAGE, unquote(said["cite"][:300])[7:], part)
            if made and not maker:
                maker = deep
            if published and not no_person:         # who may be a person: more is said of them in this tag
                if not in_issuer and (typed or "rel" in said):
                    issuers.append((deep, True, not typed))
            if "rel" in said and (made or published and not no_person) and not hanging:
                hanging = deep

        def reach(said: dict[str, str], *by: str, person: bool = False) -> None:
            """Whom an address in `said` reaches: listed at the end, as another place can say that it is a company's (not where it is said to be a `person`'s)."""
            reached.update({who: person or reached.get(who, False) for who in _reaching(said, *by)})
            if len(reached) > MOST_REACHED:
                raise _Cut()

        def refer(said: dict[str, str], *by: str) -> None:
            """Who made or published it is told about in the place `said` has the address of."""
            for k in by:
                if said.get(k):
                    referred.add(_place(said[k]))
                    if len(referred) > MOST_PLACES:
                        raise _Cut()

        def named_in() -> None:
            """A name that isn't shown is in the places it is now in: somebody's, where who made the page is said to be told about in one of them.
            Not a company's, but where a part of its tag is said to be about somebody else as well (itemref="…")."""
            nonlocal unseen
            if things and things[-1][1]:
                in_companies.update(x for _, x in ids)
                ids.clear()
                if len(in_companies) > MOST_PLACES:
                    raise _Cut()
                return
            unseen = True
            hidden.update(x for _, x in places)
            places.clear()
            if len(hidden) > MOST_PLACES:
                raise _Cut()

        def elsewhere(to: str) -> str:
            """An address that is somebody's own page or mail; not a page of the book or the site, nor a wiki's of who wrote in it."""
            to = to[:MOST_CALLED]
            return to if _reaches(to) or re.match(r"\s*(?:https?:)?//(?!\S*?(?:/Special:History/|/index\.php\?\S*?\baction=history\b))", to, re.I) else ""

        def carried(data: str, read_here: bool) -> None:
            try:
                if read_here:
                    linked.append(data)
                    if sum(map(len, linked)) > MOST_DATA:
                        linked.pop()
                        raise _Cut()
                elif _IN_TRIPLES.search(data):
                    raise _Cut()
            except Exception as e:  # noqa: BLE001 - said of this part, which is read on
                self.missed(part, e)

        def says_whose(name: str) -> bool:
            return bool(WHOSE.search(name.rpartition("_")[2] if name.startswith("MSIP_Label_") else name)) and not (
                name.startswith("MSIP_Label_") and name.endswith("_Name"))

        def field(piece: str) -> None:
            code.append(piece)
            if len(code) > 1000 or len(piece) > PIECE:
                field_ends()

        def field_ends() -> None:
            self.place("".join(code), part)
            code.clear()

        def printer(name: str) -> None:
            if name.strip() != "Generic Printer":
                self.add(PRINTER, name, part)

        def creator(what: str, who: str) -> None:
            nonlocal named
            named = self.person(what, who, part)

        def attributes(space: str, name: str, attrs: dict[str, str]) -> None:
            nameless = False
            for key, value in attrs.items():
                a = key.rpartition(SEP)[2]
                if name == "absPath" and a == "url":
                    self.add(FOLDER, value, part)
                    continue
                self.place(value, part, page and (a.lower() in LINKS or a.lower().startswith(("data-", "on"))))
                if a in _SIGNER:
                    self.person(USER, value, part)
                elif name == "scenario" and a == "comment" and (made := _MADE_BY.match(value)):
                    self.add(SCENARIO, made.group(1), part)
                elif not office:
                    continue
                elif a == "author" or (name, a) in WHO:
                    what = USER if a != "author" else CHANGE if "wordprocessingml" in space and name != "comment" else COMMENT
                    nameless = not self.person(what, value, part) or nameless
                elif name == "customWorkbookView" and a == "name" and attrs.get("personalView") in ("1", "true"):
                    self.person(USER, value, part)              # "NAME - Personal View"
            if office and not nameless:
                for key, value in attrs.items():
                    if key.rpartition(SEP)[2] == "initials":
                        self.person(CHANGE if "wordprocessingml" in space and name != "comment" else COMMENT, value, part)

        def end(tag: str) -> None:
            nonlocal around, until, whose, deep, maker, subject, hanging, agent, within, issued, before, plain_before
            issued_so_far()
            of_one = issued
            deep -= 1
            maker, subject, hanging, agent, issued = (0 if deep < x else x for x in (maker, subject, hanging, agent, issued))
            for those in (places, ids, things, issuers, kinds):
                while those and those[-1][0] > deep:
                    those.pop()
            within = 0 if deep < within else within
            name = tag.rpartition(SEP)[2]
            if name in ("annotation", "change-info"):
                around = whom
            elif name == "property":
                whose = False
            if until and deep < until and done is not None:
                p.CharacterDataHandler = p.CommentHandler = None
                until = 0
                done("".join(said))
            if of_one and not until:            # (what was read in it was read to its end)
                p.CharacterDataHandler = issuer if issued else None
                if not issued:
                    before = plain_before = ""

        entities = 0

        def entity(name: str, parameter: int, value: str | None, *_elsewhere) -> None:
            nonlocal entities
            entities += 1
            # no document of these kinds declares any, but a page of a book its spaces and dashes: not read any further. One longer
            # than what it stands in for (&nbsp;) would make more of a page than there is in it
            if not page or parameter or value is None or len(value.encode()) > len(name.encode()) + 2 or set("&<%") & set(value) \
                    or entities > MOST_ENTITIES:
                raise _Cut()

        def attlist(*_args) -> None:
            raise _Cut()                        # (an attribute's default is there again in each tag)

        def prefix(name: str | None, _uri: str | None) -> None:
            prefixes.add(name or "")
            if len(prefixes) > MOST_KINDS:
                raise _Cut()
        prefixes: set[str] = set()
        p.StartElementHandler, p.EndElementHandler, p.StartNamespaceDeclHandler = start, end, prefix
        p.EntityDeclHandler, p.AttlistDeclHandler = entity, attlist
        size = 0
        while True:
            self.go_on()
            piece = f.read(PIECE)
            if not piece and not size:
                return                          # an empty part, as LibreOffice writes some
            if page and not size:               # one that says it stands alone has to declare its &nbsp; itself
                piece = _STANDALONE.sub(rb"\1\2no\2", piece)
            size += len(piece)
            if size > MOST_XML:
                raise _Cut()
            p.Parse(piece, not piece)
            if not piece:
                field_ends()
                for who in reached:
                    if who not in companies or reached[who]:
                        self.person(whom, who, part)
                if referred & hidden or turned and unseen or whole_of & in_companies:
                    raise _Cut()                # (told by what refers to what: said, not followed)
                return
            if size - p.CurrentByteIndex > MOST_TAG or len(p.intern) > MOST_KINDS:
                raise _Cut()


def _plain(text: str) -> str:
    """As the patterns for addresses want it: no accents or other marks on letters, nor what isn't seen (a soft hyphen, a space of no width), and one
    kind of dash, but for a long one that may be in a mail address (_LONG_DASHES)."""
    return text if text.isascii() else _NOT_ASCII.sub(_plainer, unicodedata.normalize("NFKD", text))


def _plainer(letters: re.Match[str]) -> str:
    """(Those alone are looked at one by one: an address of 4,000 letters can have one of them)"""
    text, at = letters.string, letters.start()

    def long(n: int) -> str:
        return "-" if text[max(0, n - 1):n].isdigit() and text[n + 1:n + 2].isdigit() else "\u2014" if _IN_ADDRESS.search(text, max(0, n - 255), n) else " "
    return "".join("-" if x in _DASHES else long(n) if x in _LONG_DASHES else x for n, x in enumerate(letters[0], at) if unicodedata.category(x) not in ("Mn", "Mc", "Me", "Cf"))


def _found(plain: str) -> re.Match[str] | None:
    """The first of what is there to reach somebody by, or an account of theirs."""
    return (_REACHES.search(plain) or _ACCOUNT.search(plain) or _HANDLE.search(plain)) if _MAY_REACH.search(plain) else None


def _reaches(address: str) -> bool:
    """Whether an address reaches somebody, or an account of theirs."""
    return bool(_found(_plain(address)))


def _reaching(said: dict[str, str], *by: str) -> list[str]:
    """The addresses among a tag's that reach somebody. A picture's, or any text, has "@" in it for other reasons: "/@" in a text counts only where all of
    it is addresses, and what they are for ("Mastodon https://…/@jane"). What is too long to look at to its end is said not to be read, where there may be one."""
    out = []
    for k in by:
        if not (x := said.get(k, "")):
            continue
        if len(x) > MOST_CALLED and not x.startswith("data:") and any(mark in x[MOST_CALLED - 100:] for mark in ("@", "%40", ":")):
            raise _Cut()
        x = x[:MOST_CALLED]
        plain = _plain(x)
        if _REACHES.search(plain) or k not in ("src", "data") and (_ACCOUNT.search(plain) or _HANDLE.search(plain) and (
                k not in ("content", "value") or all(set("/@:") & set(word) or not re.search(r"\w", word) for word in re.sub(r"^\s*\w+(?=\s)", "", x).split()))):
            out.append(x.strip())
    return out


def look(path: Path, seconds: float, check: Callable[[], None] = lambda: None) -> Inside:
    """The files in the document or archive at `path`, and whom its documents name. `check` is called as it goes, and
    ends it by raising; nothing else is raised, whatever the file is made of. `unread` says what couldn't be read,
    `path`'s own name when that is all of it."""
    r = _Reader(seconds, check, path.name)
    try:
        with open(path, "rb") as f:
            r.any(f, "", 0)
    except Exception as e:  # noqa: BLE001 - one odd file ended the reading, and the cleaning, of a whole folder
        if e is r.ending:
            raise
        r.out.unread = r.out.unread or path.name
    return r.out
