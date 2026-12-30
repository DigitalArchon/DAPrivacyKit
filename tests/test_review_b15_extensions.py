"""What the review of 777a024 found in the check of browser extensions: one whose manifest couldn't be read counted as
one with no access. And that of d98ddb0: fields that aren't as the browser writes them turned a finding off, or ended the check."""

from __future__ import annotations

import json

import pytest

from conftest import detect, ev, make_host, make_scan, skip_if_root
from daprivacyscanner.checks import load_all
from daprivacyscanner.model import Status
from daprivacyscanner.runner import Runner
from test_checks_telemetry_browser import chrome, firefox
from test_guides import build

ID, OTHER = "a" * 32, "b" * 32
BROAD = {"name": "Bypass", "host_permissions": ["*://*/*"]}
QUIET = {"name": "Quiet"}


def installed(home, manifest=BROAD, ext_id=ID, unpacked=False, version="1.0_0", **settings):
    prof = chrome(home)
    folder = home / "Downloads/bypass" if unpacked else prof / "Extensions" / ext_id / version
    folder.mkdir(parents=True)
    (folder / "manifest.json").write_text(manifest if isinstance(manifest, str) else json.dumps(
        {"version": "1", "manifest_version": 3, **manifest}))
    f = prof / "Secure Preferences"
    data = json.loads(f.read_text()) if f.exists() else {"extensions": {"settings": {}}}
    data["extensions"]["settings"][ext_id] = {"location": 4 if unpacked else 1, "path": str(folder) if unpacked else
                                              f"{ext_id}/{version}", **settings}
    if "path" in settings and settings["path"] is None:
        del data["extensions"]["settings"][ext_id]["path"]
    f.write_text(json.dumps(data))
    return folder


def look(cat, host):
    """The check alone, and as a scan runs it."""
    alone = detect(cat, "br.extensions_broad", make_scan(host))
    scanned = Runner(cat, host).run_check(load_all()["br.extensions_broad"](cat["br.extensions_broad"]), make_scan(host))
    assert alone.status is scanned.status
    return alone


@skip_if_root
@pytest.mark.parametrize("unpacked", [False, True], ids=["installed", "unpacked"])
@pytest.mark.parametrize("shut", ["the manifest", "its folder", "the folder above"])
def test_a_manifest_that_cant_be_read_isnt_one_without_access(cat, tmp_path, unpacked, shut):
    host = make_host(tmp_path)
    folder = installed(host.home, unpacked=unpacked)
    assert look(cat, host).status is Status.FAIL
    p = {"the manifest": folder / "manifest.json", "its folder": folder, "the folder above": folder.parent}[shut]
    p.chmod(0)
    try:
        out = look(cat, host)
    finally:
        p.chmod(0o755)
    assert out.status is Status.UNKNOWN and "what 1 extension may read" in out.summary
    assert list(ev(out).values()) == ["Google Chrome, Default: couldn't be told"]


@skip_if_root
def test_the_folder_of_all_of_them_shut_leaves_them_unknown(cat, tmp_path):
    host = make_host(tmp_path)
    folder = installed(host.home)
    folder.parent.parent.chmod(0)
    try:
        assert look(cat, host).status is Status.UNKNOWN
    finally:
        folder.parent.parent.chmod(0o755)


@pytest.mark.parametrize("text", ["", "{", "[]", "null", "{}", '"<all_urls>"', "[" * 100_000, *(json.dumps(
    {"name": "Bypass", "version": "1", "manifest_version": 3, **odd}) for odd in (
        {"name": None}, {"name": ""}, {"name": ["Bypass"]}, {"version": None}, {"version": 1}, {"manifest_version": "3"},
        {"manifest_version": None}, {"manifest_version": True}, {"host_permissions": "*://*/*"}, {"host_permissions": None},
        {"host_permissions": {"*://*/*": True}}, {"host_permissions": [["*://*/*"]]}, {"permissions": "<all_urls>"},
        {"permissions": [7]}, {"content_scripts": {"matches": ["*://*/*"]}}, {"content_scripts": ["*://*/*"]},
        {"content_scripts": [{"matches": "*://*/*"}]}, {"content_scripts": [{"js": ["a.js"]}]},
        {"content_scripts": [{"matches": [["*://*/*"]]}]},
        {"host_permissions": [{"site": "<all_urls>"}]}, {"host_permissions": ["https://example.org/*", None]}))])
def test_a_manifest_that_isnt_one_isnt_one_without_access(cat, tmp_path, text):
    host = make_host(tmp_path)
    installed(host.home, text)
    assert look(cat, host).status is Status.UNKNOWN


def test_a_manifest_with_comments_is_read(cat, tmp_path):
    host = make_host(tmp_path)
    installed(host.home, '{\n// what it does\n"name": "Bypass", "version": "1", "manifest_version": 3, "host_permissions": ["<all_urls>"]}', unpacked=True)
    assert look(cat, host).status is Status.FAIL


@skip_if_root
@pytest.mark.parametrize("settings, status", [
    ({"active_permissions": {"api": ["tabs"], "explicit_host": ["https://example.org/*"]}}, Status.PASS),
    ({"active_permissions": {"api": [], "manifest_permissions": []}}, Status.PASS),
    ({"active_permissions": {"api": [], "scriptable_host": ["*://*/*"]}}, Status.FAIL),
    ({"withholding_permissions": True}, Status.PASS), ({"disable_reasons": [1]}, Status.PASS),
    *(({"active_permissions": record}, Status.UNKNOWN) for record in (
        {}, None, {"explicit_host": None}, {"api": "broken"}, {"api": None}, {"api": [], "manifest_permissions": {}}, {"api": [], "scriptable_host": None}))])
def test_the_browsers_own_record_stands_for_a_manifest_that_cant_be_read(cat, tmp_path, settings, status):
    host = make_host(tmp_path)
    m = installed(host.home, **settings) / "manifest.json"
    m.chmod(0)
    try:
        assert look(cat, host).status is status
    finally:
        m.chmod(0o644)


@pytest.mark.parametrize("unpacked", [False, True], ids=["installed", "unpacked"])
def test_one_that_is_gone_is_only_still_listed(cat, tmp_path, unpacked):
    host = make_host(tmp_path)
    folder = installed(host.home, unpacked=unpacked)
    (folder / "manifest.json").unlink()
    assert look(cat, host).status is Status.PASS
    folder.rmdir()
    assert look(cat, host).status is Status.PASS


@skip_if_root
def test_what_others_do_is_still_found(cat, tmp_path):
    host = make_host(tmp_path)
    installed(host.home, ext_id=OTHER)
    m = installed(host.home, QUIET) / "manifest.json"
    m.chmod(0)
    try:
        out = look(cat, host)
    finally:
        m.chmod(0o644)
    assert out.status is Status.FAIL and out.partial and set(ev(out)) == {"Bypass", ID}


def test_the_version_in_use_is_the_one_read(cat, tmp_path):
    """An older version's folder, or a newer one not yet in use, can be beside it."""
    host = make_host(tmp_path)
    installed(host.home, QUIET, version="1.9_0")
    installed(host.home, version="1.10_0")                       # after it, in the settings: the one in use
    assert look(cat, host).status is Status.FAIL


@pytest.mark.parametrize("left", [["1.0_0"], ["0.9_0", "1.0_0"]])
@pytest.mark.parametrize("newer, older, status", [(BROAD, QUIET, Status.FAIL), (QUIET, BROAD, Status.PASS)])
def test_the_folder_in_use_is_read_not_an_older_one_of_the_same_id(cat, tmp_path, left, newer, older, status):
    """An extension from the store, and the same one loaded unpacked since, whose folder the settings name: the store's
    copy, still in the profile, was the one read (the review of e5c0dfc)."""
    host = make_host(tmp_path)
    for version in left:
        installed(host.home, older, version=version)
    installed(host.home, newer, unpacked=True)
    out = look(cat, host)
    assert out.status is status and set(ev(out)) == ({"Bypass"} if status is Status.FAIL else set())


@pytest.mark.parametrize("path, settings, status", [
    ("/nowhere/bypass", {}, Status.UNKNOWN), (f"{ID}/2.0_0", {}, Status.UNKNOWN),
    ("/nowhere/bypass", {"active_permissions": {"api": [], "explicit_host": ["*://*/*"]}}, Status.FAIL),
    ("/nowhere/bypass", {"active_permissions": {"api": ["tabs"]}}, Status.PASS),
    ("", {}, Status.PASS), (None, {}, Status.PASS), (7, {}, Status.UNKNOWN), ([], {}, Status.UNKNOWN),
    (7, {"active_permissions": {"api": [], "explicit_host": ["*://*/*"]}}, Status.FAIL), (7, {"active_permissions": {"api": ["tabs"]}}, Status.PASS)])
def test_a_folder_in_use_that_is_gone_isnt_an_older_one(cat, tmp_path, path, settings, status):
    host = make_host(tmp_path)
    installed(host.home, QUIET, path=path, **settings)
    assert look(cat, host).status is status


@skip_if_root
def test_a_folder_in_use_that_cant_be_opened_isnt_an_older_one(cat, tmp_path):
    host = make_host(tmp_path)
    installed(host.home, QUIET)
    folder = installed(host.home, unpacked=True)
    folder.chmod(0)
    try:
        assert look(cat, host).status is Status.UNKNOWN
    finally:
        folder.chmod(0o755)


VERSIONS = [["9.0_0", "10.0_0"], ["10.0_0", "9.0_0"], ["1.9.9_0", "1.10_0"], ["2.0_0", "2.0_1"], ["1_0", "2_0", "10_0"]]


@pytest.mark.parametrize("path", [None, "", 7])
@pytest.mark.parametrize("versions", VERSIONS, ids="-".join)
@pytest.mark.parametrize("one", [BROAD, QUIET], ids=["the last can", "the last can't"])
def test_several_versions_and_none_named_as_the_one_in_use(cat, tmp_path, path, versions, one):
    """Which is in use isn't known: when they don't agree, neither is what it may read. The last by name was taken for it,
    9.0 after 10.0 (the review of 7acb1d8)."""
    host = make_host(tmp_path)
    other = QUIET if one is BROAD else BROAD
    for v in versions[:-1]:
        installed(host.home, other, version=v)
    installed(host.home, one, version=versions[-1], path=path)
    out = look(cat, host)
    assert out.status is Status.UNKNOWN and "several versions that differ" in out.summary
    assert list(ev(out).values()) == ["Google Chrome, Default: couldn't be told"]


@pytest.mark.parametrize("versions", VERSIONS, ids="-".join)
@pytest.mark.parametrize("each, status", [(BROAD, Status.FAIL), (QUIET, Status.PASS)])
def test_versions_that_agree_are_as_one(cat, tmp_path, versions, each, status):
    host = make_host(tmp_path)
    for v in versions:
        installed(host.home, {**each, "name": f"Name {v}"}, version=v, path=None)
    out = look(cat, host)
    newest = {"1.9.9_0": "1.10_0"}.get(versions[0], versions[-1] if versions[0] != "10.0_0" else "10.0_0")
    assert out.status is status and set(ev(out)) == ({f"Name {newest}"} if status is Status.FAIL else set())


@pytest.mark.parametrize("odd", ["{}", "", "{"])
@pytest.mark.parametrize("broken", ["9.0_0", "10.0_0"])
def test_one_version_that_cant_be_read_leaves_it_unknown(cat, tmp_path, odd, broken):
    host = make_host(tmp_path)
    for v in ("9.0_0", "10.0_0"):
        installed(host.home, odd if v == broken else QUIET, version=v, path=None)
    assert look(cat, host).status is Status.UNKNOWN


@pytest.mark.parametrize("settings, status", [
    ({"active_permissions": {"api": ["tabs"]}}, Status.PASS),
    ({"active_permissions": {"api": [], "explicit_host": ["<all_urls>"]}}, Status.FAIL),
    ({"withholding_permissions": True}, Status.PASS),
    ({"withholding_permissions": True, "runtime_granted_permissions": {"explicit_host": ["*://*/*"]}}, Status.FAIL),
    # a record that isn't as the browser writes it says nothing
    ({"active_permissions": {"api": [], "explicit_host": "*://*/*"}}, Status.UNKNOWN),
    ({"active_permissions": {"api": [], "scriptable_host": {"*://*/*": 1}}}, Status.UNKNOWN),
    ({"active_permissions": ["*://*/*"]}, Status.UNKNOWN),
    ({"withholding_permissions": True, "runtime_granted_permissions": {"explicit_host": "*://*/*"}}, Status.UNKNOWN),
    ({"withholding_permissions": True, "runtime_granted_permissions": "*://*/*"}, Status.UNKNOWN),
    ({"withholding_permissions": True, "runtime_granted_permissions": {"hosts": ["<all_urls>"]}}, Status.UNKNOWN),
    ({"withholding_permissions": True, "runtime_granted_permissions": {"hosts": ["https://a.example/*"]}}, Status.UNKNOWN),
    ({"withholding_permissions": True, "runtime_granted_permissions": {"api": [], "manifest_permissions": [], "hosts": ["<all_urls>"]}}, Status.UNKNOWN),
    ({"withholding_permissions": True, "runtime_granted_permissions": {"api": [], "manifest_permissions": []}}, Status.PASS),
    ({"withholding_permissions": True, "runtime_granted_permissions": {"api": [], "explicit_host": ["https://a.example/*"], "later": [1]}}, Status.PASS),
    ({"withholding_permissions": True, "runtime_granted_permissions": {}}, Status.PASS),
    ({"active_permissions": {"api": ["tabs"], "hosts": "<all_urls>"}}, Status.UNKNOWN),
    # and what is known of it beside that still counts
    ({"active_permissions": {"api": [], "explicit_host": ["<all_urls>"], "scriptable_host": 7}}, Status.FAIL),
    ({"active_permissions": {"api": [], "explicit_host": [7, "<all_urls>"]}}, Status.FAIL),
    ({"withholding_permissions": True, "runtime_granted_permissions": {"explicit_host": "x", "scriptable_host": ["*://*/*"]}}, Status.FAIL)])
def test_the_browsers_own_record_decides_between_versions(cat, tmp_path, settings, status):
    host = make_host(tmp_path)
    installed(host.home, BROAD, version="9.0_0")
    installed(host.home, QUIET, version="10.0_0", path=None, **settings)
    assert look(cat, host).status is status


@pytest.mark.parametrize("record, status", [
    ({}, Status.PASS), (None, Status.UNKNOWN), ({"api": "broken"}, Status.UNKNOWN), ({"api": ["tabs"], "manifest_permissions": []}, Status.PASS),
    ({"api": [], "explicit_host": "<all_urls>"}, Status.UNKNOWN), ({"api": [], "scriptable_host": {"<all_urls>": 1}}, Status.UNKNOWN),
    ({"api": [], "explicit_host": [["<all_urls>"]]}, Status.UNKNOWN), (["<all_urls>"], Status.UNKNOWN), ("<all_urls>", Status.UNKNOWN),
    ({"hosts": ["<all_urls>"]}, Status.UNKNOWN), ({"api": [], "explicit_host": 7, "scriptable_host": ["<all_urls>"]}, Status.FAIL)])
@pytest.mark.parametrize("wide", [False, True])
def test_a_record_that_isnt_as_the_browser_writes_it_isnt_none(cat, tmp_path, record, status, wide):
    """The manifest alone was asked then, and one that asks for no site passed, whatever it was granted since."""
    host = make_host(tmp_path)
    installed(host.home, BROAD if wide else QUIET, active_permissions=record)
    assert look(cat, host).status is (Status.FAIL if wide else status)


def test_an_extension_that_may_or_may_not_is_in_the_guide(cat, tmp_path):
    host = make_host(tmp_path)
    installed(host.home, ext_id=OTHER)
    installed(host.home, "{}")
    out = look(cat, host)
    assert out.status is Status.FAIL and out.partial
    text = json.dumps(build(cat, host, "br.extensions_broad").to_dict())
    assert "Bypass" in text and ID in text and "couldn't be told" in text


def test_the_blocker_is_still_known_by_its_id_whatever_its_manifest_holds(cat, tmp_path):
    from daprivacyscanner.browsers import UBO_LITE
    from daprivacyscanner.checks.browser import _browsers, broad_extensions
    host = make_host(tmp_path)
    installed(host.home, "{}", ext_id=UBO_LITE)
    firefox_, chromium = _browsers(make_scan(host))
    assert [e.id for e in broad_extensions(make_scan(host), firefox_, chromium, every=True)] == [UBO_LITE]


@pytest.mark.parametrize("locale", [None, 7, ["en"], "../../../..", "xx"])
@pytest.mark.parametrize("messages", ["[]", "null", '{"n": "Bypass"}', '{"n": {"message": 7}}', '{"n": {"message": "Bypass"}}'])
def test_a_name_that_is_kept_oddly(cat, tmp_path, locale, messages):
    host = make_host(tmp_path)
    folder = installed(host.home, {**BROAD, "name": "__MSG_n__", "default_locale": locale})
    (folder / "_locales/en").mkdir(parents=True)
    (folder / "_locales/en/messages.json").write_text(messages)
    out = look(cat, host)
    assert out.status is Status.FAIL and len(ev(out)) == 1


# in place of what the browser writes there: another kind of value, or the right one written as another
ODD_VALUES = [None, "", "0", "false", "true", 1.0, [], ["1"], [True], {}, {"0": 1}, "\0", "\ud800"]
FITS = {"disable_reasons": [[]], "path": ["", "0", "false", "true", "\0", "\ud800"]}


@pytest.mark.parametrize("field", ["location", "state", "disable_reasons", "withholding_permissions"])
@pytest.mark.parametrize("odd", ODD_VALUES, ids=repr)
@pytest.mark.parametrize("has", [BROAD, QUIET], ids=["broad", "quiet"])
def test_a_field_that_isnt_as_chrome_writes_it_turns_nothing_off(cat, tmp_path, field, odd, has):
    """"withholding_permissions": "false" hid one that reads every site, and "location": {} the findings of every browser."""
    host = make_host(tmp_path)
    installed(host.home, ext_id=OTHER, manifest={**BROAD, "name": "Known"})
    installed(host.home, has, **{field: odd})
    firefox(host.home, extensions=[{"id": "a@example.org", "defaultLocale": {"name": "Theirs"}, **WIDE}])
    out = look(cat, host)
    fits = odd in FITS.get(field, [])
    assert out.status is Status.FAIL and out.partial is (not fits)
    assert ev(out) == {"Known": "Google Chrome, Default", "Theirs": ev(out)["Theirs"]} | ({} if has is QUIET else {
        "Bypass": "Google Chrome, Default" + ("" if fits else ": couldn't be told")}) | (
        {} if fits else {"Google Chrome, Default": "its list of extensions couldn't be read"})


def test_one_that_is_off_for_sure_isnt_doubted(cat, tmp_path):
    host = make_host(tmp_path)
    installed(host.home, location={}, state=0)
    firefox(host.home, extensions=[{**WIDE, "id": "a", "location": {}, "active": False}, {**WIDE, "id": "b", "signedState": "x", "type": "theme"}])
    assert look(cat, host).status is Status.PASS


def test_one_whose_folder_isnt_said_is_listed(cat, tmp_path):
    """Loaded unpacked, there is no other trace of it."""
    host = make_host(tmp_path)
    installed(host.home, unpacked=True, path=["/x"])
    out = look(cat, host)
    assert out.status is Status.UNKNOWN and ev(out) == {ID: "Google Chrome, Default: couldn't be told"}


ALL = ["<all_urls>"]


@pytest.mark.parametrize("field", ["type", "active", "location", "signedState", "id", "path"])
@pytest.mark.parametrize("odd", [*ODD_VALUES, 7, "gone"], ids=repr)
@pytest.mark.parametrize("has", [ALL, []], ids=["wide", "narrow"])
def test_a_field_that_isnt_as_firefox_writes_it_turns_nothing_off(cat, tmp_path, field, odd, has):
    host = make_host(tmp_path)
    installed(host.home)
    addon = {**WIDE, "id": "a@example.org", "defaultLocale": {"name": "Theirs"}, "userPermissions": {"origins": has}, field: odd}
    if odd == "gone":
        del addon[field]
    firefox(host.home, extensions=[{**WIDE, "id": "b@example.org", "defaultLocale": {"name": "Known"}}, addon])
    out = look(cat, host)
    text = isinstance(odd, str)
    fits = {"type": text and odd != "gone", "active": False, "location": text, "signedState": odd in (None, 7) and not isinstance(odd, bool) or odd == "gone",
            "id": text, "path": text or odd is None}[field]
    off = field == "type" and fits                                          # it says that it is something else
    assert out.status is Status.FAIL and out.partial is (not fits) and {"Bypass", "Known"} <= set(ev(out))
    assert ("Theirs" in ev(out)) is (has is ALL and not off)
    if "Theirs" in ev(out):
        assert ev(out)["Theirs"].endswith("couldn't be told") is (not fits)


@pytest.mark.parametrize("kept", ["preferences", "a manifest's words", "add-ons", "grants"])
def test_a_file_that_nests_without_end_is_only_one_that_cant_be_read(cat, tmp_path, kept):
    host = make_host(tmp_path)
    folder = installed(host.home, {**BROAD, "name": "__MSG_n__", "default_locale": "en"} if kept == "a manifest's words" else BROAD)
    prof = firefox(host.home, extensions=[{**WIDE, "id": "b@example.org", "defaultLocale": {"name": "Known"}}])
    (folder / "_locales/en").mkdir(parents=True)
    f = {"preferences": folder.parents[2] / "Preferences", "a manifest's words": folder / "_locales/en/messages.json",
         "add-ons": prof / "extensions.json", "grants": prof / "extension-preferences.json"}[kept]
    f.write_text("[" * 200_000)
    out = look(cat, host)
    assert out.status is Status.FAIL and out.partial is (kept in ("preferences", "add-ons"))

@pytest.mark.parametrize("addon, granted, status", [
    ({"userPermissions": {"origins": ALL}}, None, Status.FAIL),
    ({"userPermissions": {"origins": "<all_urls>"}}, None, Status.UNKNOWN),
    ({"userPermissions": "<all_urls>"}, None, Status.UNKNOWN),
    ({"userPermissions": None}, None, Status.PASS),
    ({"optionalPermissions": {"origins": "<all_urls>"}}, None, Status.UNKNOWN),
    ({"userPermissions": {"origins": ALL}, "optionalPermissions": {"origins": "x"}}, None, Status.FAIL),
    ({"userPermissions": {"origins": [7, *ALL]}}, None, Status.FAIL), ({"userPermissions": {"origins": [7]}}, None, Status.UNKNOWN),
    ({"userPermissions": {"origins": "x"}, "optionalPermissions": {"origins": ALL}}, {"origins": ALL}, Status.FAIL),
    ({"userPermissions": {"origins": ALL}}, "{", Status.FAIL), ({"optionalPermissions": {"origins": ALL}}, "{", Status.UNKNOWN),
    ({"optionalPermissions": {"origins": ["https://example.org/*"]}}, "{", Status.PASS),
    ({"optionalPermissions": {"origins": ALL}, "requestedPermissions": {"origins": ALL}}, "[]", Status.UNKNOWN),
    ({"optionalPermissions": {"origins": ALL}, "requestedPermissions": {"origins": "<all_urls>"}}, None, Status.UNKNOWN),
    ({"optionalPermissions": {"origins": ALL}, "requestedPermissions": {"origins": ALL}}, None, Status.FAIL),
    ({"optionalPermissions": {"origins": ALL}}, {}, Status.PASS),
    ({"optionalPermissions": {"origins": ALL}}, {"origins": ALL}, Status.FAIL),
    ({"optionalPermissions": {"origins": ALL}}, {"origins": "<all_urls>"}, Status.UNKNOWN),
    ({"optionalPermissions": {"origins": ALL}}, "<all_urls>", Status.UNKNOWN)])
def test_a_firefox_add_on_whose_sites_arent_a_list(cat, tmp_path, addon, granted, status):
    host = make_host(tmp_path)
    prof = firefox(host.home, extensions=[{"id": "a@example.org", "type": "extension", "active": True,
                                           "location": "app-profile", "defaultLocale": {"name": "Bypass"}, **addon}])
    if granted is not None:
        (prof / "extension-preferences.json").write_text(granted if granted in ("{", "[]") else json.dumps({"a@example.org": granted}))
    out = look(cat, host)
    assert out.status is status and ("Bypass" in ev(out)) == (status is not Status.PASS)


@pytest.mark.parametrize("kept", [[], 0, "", {}, {"addons": None}, {"addons": {}}, {"addons": "none"}, {"addons": ["a@example.org"]}])
def test_a_firefox_list_of_add_ons_that_isnt_one(cat, tmp_path, kept):
    host = make_host(tmp_path)
    prof = firefox(host.home)
    (prof / "extensions.json").write_text(json.dumps(kept))
    out = Runner(cat, host).run_check(load_all()["br.extensions_broad"](cat["br.extensions_broad"]), make_scan(host))
    assert out.status is Status.UNKNOWN


WIDE = {"type": "extension", "active": True, "location": "app-profile", "userPermissions": {"origins": ALL}}
ODD = {"no list": '{"addons": {}}', "no JSON": "{", "one that is none": json.dumps({"addons": ["x", {"id": "a", "defaultLocale": {"name": "Theirs"}, **WIDE}]})}


def opened(cat, host, check_id):
    """The guide, also of a check that couldn't tell."""
    check, scan = load_all()[check_id](cat[check_id]), make_scan(host)
    return check.plan_guide(scan, check.detect(scan))


@pytest.mark.parametrize("kept", ODD.values(), ids=ODD)
@pytest.mark.parametrize("chrome_has", ["a wide one", "a narrow one", "none"])
def test_a_profile_whose_list_is_odd_doesnt_hide_what_others_have(cat, tmp_path, kept, chrome_has):
    """One Firefox list the check couldn't read, and what Chrome's extension may do was no longer said (the look at the fixes of
    2026-12-28)."""
    host = make_host(tmp_path)
    (firefox(host.home) / "extensions.json").write_text(kept)
    if chrome_has != "none":
        installed(host.home, BROAD if chrome_has == "a wide one" else QUIET)
    out = look(cat, host)
    found = {name for name, there in (("Bypass", chrome_has == "a wide one"), ("Theirs", "Theirs" in kept)) if there}
    assert out.status is (Status.FAIL if found else Status.UNKNOWN) and out.partial
    odd = [k for k, v in ev(out).items() if v == "its list of extensions couldn't be read"]
    assert len(odd) == 1 and set(ev(out)) == found | set(odd)
    assert any("extensions.json" in n.text for n in out.notes)
    guide = (build if found else opened)(cat, host, "br.extensions_broad")
    assert [s.title for s in guide.steps][-1] == "Look in the browser itself" and odd[0] in guide.steps[-1].text


@pytest.mark.parametrize("data", ["{", "[]", '{"extensions": []}', '{"extensions": {"settings": "x"}}', '{"extensions": {"settings": {"a": 7}}}'])
def test_a_chrome_profile_whose_settings_are_odd(cat, tmp_path, data):
    host = make_host(tmp_path)
    firefox(host.home, extensions=[{"id": "a@example.org", "defaultLocale": {"name": "Theirs"}, **WIDE}])
    (chrome(host.home) / "Secure Preferences").write_text(data)
    out = look(cat, host)
    assert out.status is Status.FAIL and out.partial
    assert ev(out)["Google Chrome, Default"] == "its list of extensions couldn't be read"


def settings_of(host, **more):
    """The Chrome profile's Secure Preferences, with other entries beside those there."""
    f = host.home / ".config/google-chrome/Default/Secure Preferences"
    data = json.loads(f.read_text())
    data["extensions"]["settings"].update(more)
    f.write_text(json.dumps(data))
    return f


@pytest.mark.parametrize("odd", ["an entry", "the other file", "the other file, no JSON"])
@pytest.mark.parametrize("has, status", [(BROAD, Status.FAIL), (QUIET, Status.UNKNOWN)])
def test_what_is_known_of_an_odd_chrome_profile_still_counts(cat, tmp_path, odd, has, status):
    """An entry that is none beside it, or one of the two files, hid an extension that reads every site."""
    host = make_host(tmp_path)
    installed(host.home, has)
    f = settings_of(host, **{"c" * 32: None} if odd == "an entry" else {})
    if odd != "an entry":
        prefs = f.with_name("Preferences")
        prefs.write_text(f.read_text())
        f.write_text('{"extensions": {"settings": []}}' if odd == "the other file" else "{")
    out = look(cat, host)
    assert out.status is status and out.partial and ev(out).pop("Google Chrome, Default") == "its list of extensions couldn't be read"
    assert ("Bypass" in ev(out)) is (has is BROAD)


def test_one_whose_settings_werent_read_may_be_turned_off(cat, tmp_path):
    host = make_host(tmp_path)
    installed(host.home)
    installed(host.home, QUIET, ext_id=OTHER)
    (host.home / ".config/google-chrome/Default/Secure Preferences").write_text("{")
    out = look(cat, host)
    assert out.status is Status.UNKNOWN and ev(out) == {
        "Bypass": "Google Chrome, Default: couldn't be told", "Google Chrome, Default": "its list of extensions couldn't be read"}


@pytest.mark.parametrize("theirs", ["{", '{"extensions": {"settings": []}}', '{"extensions": {"settings": {"a": 7}}}'])
@pytest.mark.parametrize("default, status, said", [
    ("firefox", Status.FAIL, "Firefox has no ad blocker"), ("google-chrome", Status.UNKNOWN, "Couldn't tell whether Google Chrome"),
    (None, Status.FAIL, "Firefox has no ad blocker")])
def test_one_browsers_odd_list_doesnt_hide_that_another_has_no_blocker(cat, tmp_path, theirs, default, status, said):
    host = make_host(tmp_path, installed=("firefox", "google-chrome"), files={f"/usr/share/applications/{b}.desktop": (
        f"[Desktop Entry]\nType=Application\nName={n}\nExec={b} %u\nMimeType=x-scheme-handler/https;x-scheme-handler/http;\n")
        for b, n in (("firefox", "Firefox"), ("google-chrome", "Google Chrome"))}, **{"home_files": {
            ".config/mimeapps.list": f"[Default Applications]\nx-scheme-handler/https={default}.desktop\nx-scheme-handler/http={default}.desktop\n"}}
        if default else {})
    firefox(host.home, extensions=[])
    (chrome(host.home) / "Secure Preferences").write_text(theirs)
    out = detect(cat, "br.content_blocking", make_scan(host))
    assert out.status is status and said in out.summary, out.summary
    assert ev(out)["Google Chrome, Default"] == "its list of extensions couldn't be read"
    if default != "firefox":
        assert out.partial
    titles = [s.title for s in opened(cat, host, "br.content_blocking").steps]
    assert "Firefox: add uBlock Origin" in titles and "Look in the browser itself" in titles and "Nothing to add" not in titles


def test_a_blocker_that_is_known_is_one_beside_an_odd_entry(cat, tmp_path):
    from daprivacyscanner.browsers import UBO_LITE, load
    from daprivacyscanner.checks.browser import LIST_UNREAD, blocking_status
    host = make_host(tmp_path)
    installed(host.home, QUIET, ext_id=UBO_LITE)
    settings_of(host, **{"c" * 32: 7})
    chrome_ = next(b for b in load() if b.id == "chrome")
    assert blocking_status(make_scan(host), chrome_, []) == [("Google Chrome, Default", "uBlock Origin Lite")]
    (host.home / ".config/google-chrome/Default/Secure Preferences").write_text("{")
    assert blocking_status(make_scan(host), chrome_, []) == [("Google Chrome, Default", LIST_UNREAD)]      # turned off, for all that is known


@pytest.mark.parametrize("has", ["one with a record", "another"])
def test_a_vpns_extension_is_found_beside_an_odd_profile(cat, tmp_path, has):
    from daprivacyscanner.vpn import load, rate
    low = next(x for p in load() if rate(p).concern for x in p.extensions if len(x) == 32)
    host = make_host(tmp_path)
    (firefox(host.home) / "extensions.json").write_text("{")
    installed(host.home, QUIET, ext_id=low if has == "one with a record" else OTHER)
    out = detect(cat, "br.vpn_extensions", make_scan(host))
    assert out.status is (Status.FAIL if has == "one with a record" else Status.UNKNOWN) and "its list of extensions couldn't be read" in ev(out).values()
    assert out.partial and (has == "one with a record" or "Couldn't read the list of extensions" in out.summary)
    assert "Look in the browser itself" in [s.title for s in opened(cat, host, "br.vpn_extensions").steps]
