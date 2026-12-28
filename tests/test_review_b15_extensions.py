"""What the review of 777a024 found in the check of browser extensions: one whose manifest couldn't be read counted as
one with no access."""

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
        {"content_scripts": [{"matches": [["*://*/*"]]}]}))])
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
    ({"active_permissions": {}}, Status.UNKNOWN)])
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
    ("", {}, Status.PASS), (None, {}, Status.PASS), (7, {}, Status.PASS)])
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
    ({"withholding_permissions": True, "runtime_granted_permissions": "*://*/*"}, Status.UNKNOWN)])
def test_the_browsers_own_record_decides_between_versions(cat, tmp_path, settings, status):
    host = make_host(tmp_path)
    installed(host.home, BROAD, version="9.0_0")
    installed(host.home, QUIET, version="10.0_0", path=None, **settings)
    assert look(cat, host).status is status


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


ALL = ["<all_urls>"]


@pytest.mark.parametrize("addon, granted, status", [
    ({"userPermissions": {"origins": ALL}}, None, Status.FAIL),
    ({"userPermissions": {"origins": "<all_urls>"}}, None, Status.UNKNOWN),
    ({"userPermissions": "<all_urls>"}, None, Status.UNKNOWN),
    ({"userPermissions": None}, None, Status.PASS),
    ({"optionalPermissions": {"origins": "<all_urls>"}}, None, Status.UNKNOWN),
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
        (prof / "extension-preferences.json").write_text(json.dumps({"a@example.org": granted}))
    out = look(cat, host)
    assert out.status is status and ("Bypass" in ev(out)) == (status is not Status.PASS)


@pytest.mark.parametrize("kept", [[], 0, "", {}, {"addons": None}, {"addons": {}}, {"addons": "none"}, {"addons": ["a@example.org"]}])
def test_a_firefox_list_of_add_ons_that_isnt_one(cat, tmp_path, kept):
    host = make_host(tmp_path)
    prof = firefox(host.home)
    (prof / "extensions.json").write_text(json.dumps(kept))
    out = Runner(cat, host).run_check(load_all()["br.extensions_broad"](cat["br.extensions_broad"]), make_scan(host))
    assert out.status is Status.UNKNOWN
