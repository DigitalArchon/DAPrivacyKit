"""Which sites a Chromium policy's list takes in, and whether the browser goes by it (br.site_permissions, location):
against what Chromium 159 answered, the review of 2026-12-28's cases, and the option that blocks location."""

from __future__ import annotations

import json

import pytest

from daprivacyscanner.checks.browser import (ALLOW, BLOCK, CHROMIUM_ASK, EVERY_SITE, SitePattern, _patterns, _rule,
                                             _site_reading)
from daprivacyscanner.model import Status

from conftest import detect, ev, make_host, make_scan, sample
from test_checks_telemetry_browser import chrome
from test_guides import apply, build, options, revert, rooted, system  # noqa: F401 - the fixture

CHECK = "br.site_permissions"
CORP = "/etc/opt/chrome/policies/managed/corp.json"
LISTS = {"blocked": "GeolocationBlockedForUrls", "allowed": "PreciseGeolocationAllowedForUrls",
         "default": "DefaultGeolocationSetting"}
REAL = json.loads(sample("chromium/location-policies-159.json"))
A, B = "https://a.example:443", "https://b.example:443"
OPTION = "Block location requests: Google Chrome, for every user (policy)"


def policies(case):
    return {name: case[k] for k, name in LISTS.items() if k in case}


def browser(tmp_path, policy, *sites, version="159.0.0.0", root=".config/google-chrome", file=CORP, defaults=None):
    """A host whose Chrome (or another) remembers `sites` as allowed the location, under a policy."""
    host = make_host(tmp_path, files={file: json.dumps(policy)} if policy else {})
    prof = chrome(host.home, root=root, prefs={"profile": {
        "default_content_setting_values": defaults or {},
        "content_settings": {"exceptions": {"geolocation": {f"{s},*": {"setting": 1} for s in sites}}}}})
    if version:
        (prof.parent / "Last Version").write_text(version)
    return host


def location(outcome, label="Google Chrome, Default"):
    return ev(outcome)[label].split("; ")[2]


# ------------------------------------------------------------------ what a pattern takes in, against the real browser

@pytest.mark.parametrize("case", REAL["cases"], ids=lambda c: json.dumps(policies(c)) + str(c.get("remembered", "")))
def test_each_site_is_judged_as_chromium_answered(cat, tmp_path, case):
    policy, remembered = policies(case), case.get("remembered", REAL["remembered"])
    rules = {EVERY_SITE: case["default"]} if "default" in case else {}
    rules |= dict.fromkeys(_patterns(case.get("allowed")), ALLOW) | dict.fromkeys(_patterns(case.get("blocked")), BLOCK)
    own = {SitePattern.read(s) for s in remembered}
    said = ""
    for site in REAL["sites"]:
        page = SitePattern.read(site if site[-1].isdigit() else site + ":443")
        rule = _rule(rules, page)
        said += {None: "G" if any(o.covers(page) for o in own) else "P",
                 ALLOW: "G", BLOCK: "D", CHROMIUM_ASK: "P"}[rules[rule] if rule else None]
    assert said == case["answers"]
    # and the check: a site that has it without asking is a finding, one no list names among them ("every site")
    o = detect(cat, CHECK, make_scan(browser(tmp_path, policy, *remembered)))
    assert o.status is (Status.FAIL if "G" in said else Status.PASS)
    assert o.findings == {"site_default_allow": said[-1] == "G"}
    assert "example" not in o.summary + str(o.evidence) + str(o.notes)


@pytest.mark.parametrize("text", ["", "https://", "ftp://a.example", "https://*.a.example", "a.*", "https://a.example:x",
                                  "https://a.example:44*", "[*.]127.0.0.1", "[*.].a.example", "chrome-extension://*",
                                  "chrome-extension://abc:443", "file://host/x", "https://./", "https://a .example", ":443"])
def test_what_chromium_ignores_is_no_pattern(text):
    assert SitePattern.read(text) is None


@pytest.mark.parametrize("pattern, site, takes_in", [
    ("[::1]:8080", "http://[::1]:8080", True), ("[::1]:8080", "http://[::1]:8081", False),
    ("*", "chrome-extension://abc/", True), ("*:443", "chrome-extension://abc/", False),
    ("*", "file:///tmp/a.example", True), ("[*.]example", "file:///tmp/a.example", False),
    ("file:///*", "file:///tmp/a.html", True), ("a.example", "[*.]a.example", False),
    ("[*.]example", "[*.]a.example", True), ("[*.]a.example", "https://evila.example:443", False),
    ("https://a.example", "a.example", False), ("https://b\u00fccher.example", "https://xn--bcher-kva.example:443", True),
    # Python would read this name as "fass": another's, which it must not block
    ("https://fa\u00df.example", "https://fass.example:443", False)])
def test_a_pattern_takes_in_only_what_it_names(pattern, site, takes_in):
    assert SitePattern.read(pattern).covers(SitePattern.read(site)) is takes_in


# ------------------------------------------------------------------ 1: a rule for some of the sites isn't one for all

@pytest.mark.parametrize("blocked, site, status", [
    (None, "http://127.0.0.1:41234", Status.FAIL),
    ("http://127.0.0.1:41234", "http://127.0.0.1:41234", Status.PASS),
    ("http://127.0.0.1", "http://127.0.0.1:41234", Status.PASS),
    ("http://127.0.0.1:80", "http://127.0.0.1:41234", Status.FAIL),
    ("https://*", "http://127.0.0.1:41234", Status.FAIL),
    ("https://a.example:443", "https://a.example:8443", Status.FAIL),
    ("a.example:443", "https://a.example:443", Status.PASS)])
def test_a_rule_blocks_only_the_ports_and_schemes_it_names(cat, tmp_path, blocked, site, status):
    o = detect(cat, CHECK, make_scan(browser(tmp_path, {"GeolocationBlockedForUrls": [blocked]} if blocked else {}, site)))
    assert o.status is status
    # only a rule for every site there is says that new requests are blocked
    assert "new requests blocked" not in location(o)


def test_blocking_a_port_leaves_the_rest_of_what_a_policy_allows(cat, tmp_path):
    """The two were taken from each other as if they were one site, and the other ports went uncounted."""
    host = browser(tmp_path, {"PreciseGeolocationAllowedForUrls": ["https://a.example"],
                              "GeolocationBlockedForUrls": ["https://a.example:443"]}, A)
    o = detect(cat, CHECK, make_scan(host))
    assert o.status is Status.FAIL and o.summary.startswith("1 permission ")
    assert location(o) == ("location: 2 sites (1 by a policy), only 1 of which can use it now (a policy blocks the "
                           "others)")


def test_the_camera_and_microphone_lists_are_patterns_too(cat, tmp_path):
    host = make_host(tmp_path, files={CORP: json.dumps({
        "VideoCaptureAllowed": False, "VideoCaptureAllowedUrls": ["https://a.example:443", "*", "https://*.no.example"],
        "AudioCaptureAllowedUrls": ["https://*"]})})
    chrome(host.home, prefs={"profile": {"content_settings": {"exceptions": {"media_stream_camera": {
        f"{A},*": {"setting": 1}, "https://a.example:8443,*": {"setting": 1}}}}}})
    o = detect(cat, CHECK, make_scan(host))
    camera, microphone, _ = ev(o)["Google Chrome, Default"].split("; ")
    assert camera == ("camera: 2 sites (1 by a policy), only 1 of which can use it now (a policy blocks the others), new "
                      "requests blocked")
    # every https site is every site there is for these: a page needs https to ask
    assert microphone == "microphone: 1 site (by a policy), and every other site without asking"
    assert o.findings == {"site_default_allow": True}


def test_a_list_that_blocks_every_site_isnt_said_to_ask(cat, tmp_path):
    o = detect(cat, CHECK, make_scan(browser(tmp_path, {"DefaultGeolocationSetting": 3, "GeolocationBlockedForUrls": ["*"]}, A)))
    assert o.status is Status.PASS
    assert location(o) == "location: 1 site, which can't use it now (a policy blocks it), new requests blocked"


# ------------------------------------------------------------------ 3: only a browser that knows the lists goes by them

BRAVE = {"root": ".config/BraveSoftware/Brave-Browser", "file": "/etc/brave/policies/managed/corp.json"}


@pytest.mark.parametrize("version, where, status", [
    ("143.0.0.0", {}, Status.FAIL), ("144.0.0.0", {}, Status.PASS), ("", {}, Status.UNKNOWN),
    ("not a version", {}, Status.UNKNOWN), ("159.1.90.0", BRAVE, Status.UNKNOWN)])     # Brave numbers its own releases
def test_a_blocked_list_counts_from_the_version_that_has_it(cat, tmp_path, version, where, status):
    host = browser(tmp_path, {"GeolocationBlockedForUrls": ["*"]}, A, version=version, **where)
    o = detect(cat, CHECK, make_scan(host))
    label = next(e for e in ev(o))
    assert o.status is status and o.partial is (status is Status.UNKNOWN)
    if status is Status.UNKNOWN:
        assert "couldn't be told" in location(o, label) and "can't use it" not in location(o, label)
        assert label in o.summary and any("couldn't be judged" in n.title and label in n.text for n in o.notes)
        assert not any("can't be used now" in n.title for n in o.notes)


@pytest.mark.parametrize("version", ["143.0.0.0", "", "159.0.0.0"])
def test_the_older_default_applies_whatever_the_version(cat, tmp_path, version):
    for value, status in ((2, Status.PASS), (3, Status.PASS), (1, Status.FAIL)):
        host = browser(tmp_path / str(value), {"DefaultGeolocationSetting": value}, A, version=version)
        assert detect(cat, CHECK, make_scan(host)).status is status


@pytest.mark.parametrize("policy, defaults, sites, by_version", [
    # what an allowed list gives is a finding only where the browser goes by it
    ({"PreciseGeolocationAllowedForUrls": ["https://b.example"]}, {}, [], (Status.PASS, Status.UNKNOWN, Status.FAIL)),
    ({"PreciseGeolocationAllowedForUrls": ["*"]}, {}, [], (Status.PASS, Status.UNKNOWN, Status.FAIL)),
    # sites remembered that no list names: a finding whichever it is
    ({"GeolocationBlockedForUrls": ["b.example"]}, {}, [A, B], (Status.FAIL, Status.FAIL, Status.FAIL)),
    # a profile open to every site, and a list that would close it
    ({"GeolocationBlockedForUrls": ["*"]}, {"geolocation": 1}, [], (Status.FAIL, Status.UNKNOWN, Status.PASS)),
    # nothing the lists would change
    ({"GeolocationBlockedForUrls": ["*"]}, {}, [], (Status.PASS, Status.PASS, Status.PASS))])
def test_not_knowing_the_version_matters_only_where_it_changes_the_answer(cat, tmp_path, policy, defaults, sites, by_version):
    for version, status in zip(("143.0.0.0", "", "144.0.0.0"), by_version, strict=True):
        o = detect(cat, CHECK, make_scan(browser(tmp_path / (version or "none"), policy, *sites, version=version,
                                                 defaults=defaults)))
        assert o.status is status, version
        assert "example" not in o.summary + str(o.evidence) + str(o.notes)
        if sites and not version:       # one is certain, the other may be blocked
            assert o.summary.startswith("1 permission ") and o.partial


# ------------------------------------------------------------------ 2: what "Block location requests" promises

@pytest.mark.parametrize("allowed", [[], ["https://maps.example"]])
def test_blocking_location_says_what_it_leaves_and_the_rescan_agrees(cat, tmp_path, system, monkeypatch, allowed):  # noqa: F811
    host = browser(tmp_path, {"PreciseGeolocationAllowedForUrls": allowed} if allowed else {}, A)
    rooted(host, system, monkeypatch)
    plan = options(build(cat, host, CHECK))[OPTION]
    preview = plan.dry_run()
    assert "No site can" not in preview and "those you allowed before included" in preview
    assert "Sites that another policy on this computer allows your location still can" in preview
    assert "example" not in preview
    log, res = apply(host, plan)
    o = detect(cat, CHECK, make_scan(host))
    if allowed:
        assert o.status is Status.FAIL and o.summary.startswith("1 permission ") and "set by a policy" in o.summary
        assert location(o) == ("location: 2 sites (1 by a policy), only 1 of which can use it now (a policy blocks the "
                               "others), new requests blocked")
    else:
        assert o.status is Status.PASS
    assert "example" not in o.summary + str(o.evidence) + str(o.notes)
    revert(host, log, res)
    assert detect(cat, CHECK, make_scan(host)).status is Status.FAIL


@pytest.mark.parametrize("everyone", ["*", "https://*"])
def test_blocking_location_isnt_offered_where_a_policy_allows_every_site(cat, tmp_path, system, monkeypatch, everyone):  # noqa: F811
    """The default is only for sites no list names: it would have changed nothing, and promised to."""
    host = browser(tmp_path, {"PreciseGeolocationAllowedForUrls": [everyone]}, A)
    rooted(host, system, monkeypatch)
    g = build(cat, host, CHECK)
    assert OPTION not in options(g)
    text = next(s.text for s in g.steps if "stop sites from asking" in s.title)
    assert "a policy on this computer allows every site your location" in text and "Google Chrome" in text
    # Chrome's own setting allowing every site is another matter: the policy is over it
    host = browser(tmp_path / "own", {}, A, defaults={"geolocation": 1})
    rooted(host, system, monkeypatch)
    log, res = apply(host, options(build(cat, host, CHECK))[OPTION])
    assert detect(cat, CHECK, make_scan(host)).status is Status.PASS
    revert(host, log, res)


def test_a_reading_without_the_lists_is_what_an_older_browser_has():
    policy = {"GeolocationBlockedForUrls": ["*"], "PreciseGeolocationAllowedForUrls": [B]}
    own = {SitePattern.read(A)}
    new, old = (_site_reading("location", policy, own, 0, lists) for lists in (True, False))
    assert (new.count, new.usable, new.managed, new.default) == (2, 1, 1, BLOCK)
    assert (old.count, old.usable, old.managed, old.default) == (1, 1, 0, 0)


@pytest.mark.parametrize("policy, by_version", [
    ({"GeolocationBlockedForUrls": ["*"]}, {"159.0.0.0": Status.PASS, "144.0.0.0": Status.PASS, "143.0.0.0": Status.UNKNOWN, None: Status.UNKNOWN}),
    ({"DefaultGeolocationSetting": BLOCK}, dict.fromkeys(("159.0.0.0", "143.0.0.0", None), Status.PASS)),
    ({"DefaultGeolocationSetting": BLOCK, "GeolocationBlockedForUrls": ["*"]}, dict.fromkeys(("159.0.0.0", "143.0.0.0", None), Status.PASS)),
    ({}, dict.fromkeys(("159.0.0.0", "143.0.0.0", None), Status.UNKNOWN))])
@pytest.mark.parametrize("what", ["setting", "default"])
def test_what_cant_be_read_is_decided_only_by_a_policy_the_browser_goes_by(cat, tmp_path, policy, by_version, what):
    """The list of sites refused the location came with Chromium 144: for 143, and for one whose version isn't known, a list of all
    sites made a pass of what the browser remembers and the app can't read (the review of 2a4b87b)."""
    for n, (version, status) in enumerate(by_version.items()):
        host = browser(tmp_path / str(n), policy, A, version=version, defaults={"geolocation": "1"} if what == "default" else None)
        prefs = host.home / ".config/google-chrome/Default/Preferences"
        data = json.loads(prefs.read_text())
        kept = data["profile"]["content_settings"]["exceptions"]["geolocation"]
        if what == "setting":
            kept[f"{A},*"]["setting"] = "1"
        else:
            kept.clear()
        prefs.write_text(json.dumps(data))
        o = detect(cat, CHECK, make_scan(host))
        assert o.status is status, (version, o.summary)
        assert ("couldn't be told" in location(o)) is (status is Status.UNKNOWN)
