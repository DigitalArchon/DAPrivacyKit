"""What the review of 777a024 found in the check of browser extensions: one whose manifest couldn't be read counted as
one with no access."""

from __future__ import annotations

import json

import pytest

from conftest import detect, ev, make_host, make_scan, skip_if_root
from daprivacyscanner.checks import load_all
from daprivacyscanner.model import Status
from daprivacyscanner.runner import Runner
from test_checks_telemetry_browser import chrome

ID, OTHER = "a" * 32, "b" * 32
BROAD = {"name": "Bypass", "manifest_version": 3, "host_permissions": ["*://*/*"]}


def installed(home, manifest=BROAD, ext_id=ID, unpacked=False, version="1.0_0", **settings):
    prof = chrome(home)
    folder = home / "Downloads/bypass" if unpacked else prof / "Extensions" / ext_id / version
    folder.mkdir(parents=True)
    (folder / "manifest.json").write_text(manifest if isinstance(manifest, str) else json.dumps(manifest))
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
    assert list(ev(out).values()) == ["Google Chrome, Default: couldn't be read"]


@skip_if_root
def test_the_folder_of_all_of_them_shut_leaves_them_unknown(cat, tmp_path):
    host = make_host(tmp_path)
    folder = installed(host.home)
    folder.parent.parent.chmod(0)
    try:
        assert look(cat, host).status is Status.UNKNOWN
    finally:
        folder.parent.parent.chmod(0o755)


@pytest.mark.parametrize("text", ["", "{", "[]"])
def test_a_manifest_that_isnt_one_isnt_one_without_access(cat, tmp_path, text):
    host = make_host(tmp_path)
    installed(host.home, text)
    assert look(cat, host).status is Status.UNKNOWN


def test_a_manifest_with_comments_is_read(cat, tmp_path):
    host = make_host(tmp_path)
    installed(host.home, '{\n// what it does\n"name": "Bypass", "host_permissions": ["<all_urls>"]}', unpacked=True)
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
    m = installed(host.home, {"name": "Quiet"}) / "manifest.json"
    m.chmod(0)
    try:
        out = look(cat, host)
    finally:
        m.chmod(0o644)
    assert out.status is Status.FAIL and out.partial and set(ev(out)) == {"Bypass", ID}


def test_the_version_in_use_is_the_one_read(cat, tmp_path):
    """An older version's folder, or a newer one not yet in use, can be beside it."""
    host = make_host(tmp_path)
    installed(host.home, {"name": "Quiet"}, version="1.9_0")
    installed(host.home, version="1.10_0")                       # after it, in the settings: the one in use
    assert look(cat, host).status is Status.FAIL


@pytest.mark.parametrize("left", [["1.0_0"], ["0.9_0", "1.0_0"]])
@pytest.mark.parametrize("newer, older, status", [(BROAD, {"name": "Quiet"}, Status.FAIL), ({"name": "Quiet"}, BROAD, Status.PASS)])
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
    installed(host.home, {"name": "Quiet"}, path=path, **settings)
    assert look(cat, host).status is status


@skip_if_root
def test_a_folder_in_use_that_cant_be_opened_isnt_an_older_one(cat, tmp_path):
    host = make_host(tmp_path)
    installed(host.home, {"name": "Quiet"})
    folder = installed(host.home, unpacked=True)
    folder.chmod(0)
    try:
        assert look(cat, host).status is Status.UNKNOWN
    finally:
        folder.chmod(0o755)
