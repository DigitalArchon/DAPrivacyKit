"""What the second look at the fixes to d98ddb0 found in the browser checks: one damaged file of one browser's ended a check for all of
them, and a setting that isn't as the browser writes it (a newer version's, or a damaged one) passed for one that isn't set."""

from __future__ import annotations

import json

import pytest

from conftest import detect, ev, make_host, make_scan
from daprivacyscanner.checks.browser import sync_states
from daprivacyscanner.model import Status
from daprivacyscanner.runner import Runner
from test_checks_telemetry_browser import chrome, firefox

BRAVE, CHROME = ".config/BraveSoftware/Brave-Browser", ".config/google-chrome"
FOUND = '\n'.join(('user_pref("browser.contentblocking.category", "standard");', 'user_pref("media.peerconnection.ice.obfuscate_host_addresses", false);',
                   'user_pref("permissions.default.camera", 1);', 'user_pref("browser.urlbar.suggest.quicksuggest.sponsored", true);'))
# what each finds in that Firefox profile (nothing, of its account)
CHECKS = {"br.history_retention": Status.FAIL, "br.tracking_protection": Status.FAIL, "br.webrtc": Status.FAIL, "br.https_only": Status.FAIL,
          "br.site_permissions": Status.FAIL, "br.ad_features": Status.FAIL, "br.account_sync": Status.UNKNOWN}


def nest(path, value):
    for k in reversed(path.split("|")):
        value = {k: value}
    return value


def run(cat, host, check):
    from daprivacyscanner.checks import load_all
    return Runner(cat, host).run_check(load_all()[check](cat[check]), make_scan(host))


@pytest.mark.parametrize("text", ['{"profile": {"exit_type": "Nor', "[1]", '"x"', "\0" * 4096, "[" * 100_000], ids=range(5))
@pytest.mark.parametrize("check", CHECKS)
def test_one_damaged_profile_hides_nothing_of_another(cat, tmp_path, check, text):
    host = make_host(tmp_path)
    firefox(host.home, FOUND)
    (chrome(host.home) / "Preferences").write_text(text)
    r = run(cat, host, check)
    assert r.status is CHECKS[check] and not r.error
    assert "couldn't be told" in " ".join(str(e.value) for e in r.evidence if e.label == "Google Chrome, Default")
    assert any("isn't in the form" in n.title and "Preferences" in n.text for n in r.notes)
    if r.status is Status.FAIL:                             # and its steps are there still
        from daprivacyscanner.checks import load_all
        check = load_all()[check](cat[check])
        scan = make_scan(host)
        assert check.plan_guide(scan, check.detect(scan)).steps


EVERY = {"https://a.example:443,*": {"setting": 1}}
# (check, a setting, a value that is a finding or none, others that aren't what the browser writes)
SETTINGS = [
    ("br.site_permissions", "profile|content_settings|exceptions|media_stream_camera|https://a.example:443,*", {"setting": 1}, [{"setting": "1"}, {"setting": [1]},
                                                                                                                               {"setting": None}, 1, "x", None]),
    ("br.site_permissions", "profile|content_settings|exceptions|media_stream_camera", EVERY, ["x", ["https://a.example:443,*"], None]),
    ("br.site_permissions", "profile|content_settings|exceptions", {"geolocation": EVERY}, ["x", [1], None]),
    ("br.site_permissions", "profile|content_settings", {"exceptions": {"media_stream_mic": EVERY}}, ["x", [1], None]),
    ("br.site_permissions", "profile", {"default_content_setting_values": {"geolocation": 1}}, ["x", [1], None]),
    ("br.site_permissions", "profile|default_content_setting_values|geolocation", 1, ["1", [1], True, None, {"a": 1}]),
    ("br.account_sync", "account_info", [{"account_id": "1"}], [{"0": {"email": "x"}}, "x", {}, None]),
    ("br.account_sync", "sync", {"requested": True, "has_setup_completed": True}, ["x", [1], None]),
    ("br.account_sync", "google|services|consented_to_sync", True, ["true", 1, [True]]),
    ("br.account_sync", "google|services", {"consented_to_sync": True, "account_id": "123"}, ["x", [1]]),
    ("br.ad_features", "url_keyed_anonymized_data_collection|enabled", True, ["true", 1, [True], None]),
    ("br.ad_features", "privacy_sandbox|m1", {"topics_enabled": True}, ["x", [1], None]),
    ("br.ad_features", "privacy_sandbox", {"m1": {"topics_enabled": True}}, ["x", [1]]),
    ("br.webrtc", "webrtc|ip_handling_policy", "default_public_and_private_interfaces", [["default"], {"a": 1}, 3, None]),
    ("br.webrtc", "webrtc", {"ip_handling_policy": "default_public_and_private_interfaces"}, ["x", [1]]),
    ("br.tracking_protection", "profile|cookie_controls_mode", 0, ["0", [0], True, "1", None]),
    ("br.tracking_protection", "profile|block_third_party_cookies", False, ["true", 1]),
    ("br.https_only", "https_only_mode_enabled", False, ["false", [1], 0, None]), ("br.https_only", "https_first_balanced_mode_enabled", False, ["false", 0])]
BRAVES = [
    ("br.tracking_protection", "profile|cookie_controls_mode", 0, ["0", [0], None]), ("br.ad_features", "search|suggest_enabled", True, ["true", 1, None]),
    ("br.https_only", "profile|default_content_setting_values|httpsUpgrades", 1, ["2", [2]]),
    ("br.https_only", "profile|content_settings|exceptions|httpsUpgrades|*,*|setting", 1, ["2", None]),
    ("br.history_retention", "browser|clear_data|browsing_history_on_exit", False, ["true", 1, None])]


@pytest.mark.parametrize("root, check, path, found, odd", [(CHROME, *x) for x in SETTINGS] + [(BRAVE, *x) for x in BRAVES],
                         ids=lambda v: v if isinstance(v, str) and "|" in v else "")
def test_a_setting_that_isnt_as_the_browser_writes_it_is_no_pass(cat, tmp_path, root, check, path, found, odd):
    for n, value in enumerate((found, *odd)):
        host = make_host(tmp_path / str(n))
        prof = chrome(host.home, nest(path, value), root=root)
        (prof.parent / "Last Version").write_text("159.0.1.1")
        r = run(cat, host, check)
        assert (r.status, r.error or "") == (Status.FAIL if value is found else Status.UNKNOWN, ""), value
        if value is not found:
            note = next(n for n in r.notes if "isn't in the form" in n.title)
            assert "Preferences: " in note.text and "a.example" not in note.text


def test_nor_does_it_hide_what_else_is_there(cat, tmp_path):
    host = make_host(tmp_path)
    chrome(host.home, {"profile": {"content_settings": {"exceptions": {"media_stream_camera": {**EVERY, "https://b.example:443,*": {"setting": "1"}}, "geolocation": 3}}},
                       "search": {"suggest_enabled": "x"}, "url_keyed_anonymized_data_collection": {"enabled": True}, "sync": {"requested": True, "has_setup_completed": 1}})
    scan = make_scan(host)
    r = detect(cat, "br.site_permissions", scan)
    assert r.status is Status.FAIL and r.partial and r.summary.startswith("1 permission")
    r = detect(cat, "br.ad_features", scan)
    assert r.status is Status.FAIL and r.partial and "couldn't tell: search suggestions" in ev(r)["Google Chrome, Default"]
    r = detect(cat, "br.account_sync", scan)
    assert r.status is Status.FAIL


ON = {"p3a": {"enabled": True}, "stats": {"reporting_enabled": True}}


@pytest.mark.parametrize("state, status, says", [
    ({"user_experience_metrics": {"reporting_enabled": "x"}, "brave": ON}, Status.FAIL, "P3A analytics, daily usage ping on; couldn't tell (usage statistics"),
    ({"user_experience_metrics": {"reporting_enabled": False}, "brave": {**ON, "p3a": {"enabled": "x"}}}, Status.FAIL, "daily usage ping on; couldn't tell (P3A"),
    ({"user_experience_metrics": {"reporting_enabled": True}, "brave": "x"}, Status.FAIL, "usage statistics and crash reports on; couldn't tell (P3A analytics, daily usage ping: "),
    ({"brave": {"p3a": {"enabled": 1}, "stats": {"reporting_enabled": 1}}}, Status.UNKNOWN, "couldn't tell (P3A analytics, daily usage ping: "),
    ({"brave": {"p3a": [1], "stats": {"reporting_enabled": False}}}, Status.UNKNOWN, "couldn't tell (P3A analytics: "),
    ({"brave": {"p3a": {"enabled": False}, "stats": {"reporting_enabled": False}}}, Status.PASS, "off"),
    ({"brave": {"p3a": {"enabled": False}}}, Status.FAIL, "daily usage ping on"), ([1], Status.UNKNOWN, "couldn't tell (usage statistics and crash reports, P3A")])
def test_one_odd_setting_of_braves_hides_no_other(cat, tmp_path, state, status, says):
    """What reads as on was said to be unknown, after another that couldn't be told; and 1, which is no True, was taken for off."""
    host = make_host(tmp_path)
    chrome(host.home, {}, {}, root=BRAVE).parent.joinpath("Local State").write_text(json.dumps(state))
    r = run(cat, host, "tel.browser_telemetry")
    assert r.status is status and ev(r)["Brave"].startswith(says) and r.partial is ("couldn't" in says)


def test_a_telemetry_finding_beside_a_browser_that_couldnt_be_read_is_partial(cat, tmp_path):
    host = make_host(tmp_path)
    chrome(host.home, {}, {"user_experience_metrics": {"reporting_enabled": True}}, root=".config/chromium")
    chrome(host.home).parent.joinpath("Local State").write_text("[1]")
    r = run(cat, host, "tel.browser_telemetry")
    assert r.status is Status.FAIL and r.partial


def test_a_policy_that_turns_it_off_leaves_nothing_unread(cat, tmp_path):
    host = make_host(tmp_path, files={"/etc/opt/chrome/policies/managed/it.json": '{"MetricsReportingEnabled": false}'})
    chrome(host.home, {}, {"user_experience_metrics": {"reporting_enabled": True}}, root=".config/chromium")
    chrome(host.home).parent.joinpath("Local State").write_text("[1]")
    r = run(cat, host, "tel.browser_telemetry")
    assert r.status is Status.FAIL and not r.partial and ev(r)["Google Chrome"] == "off"


@pytest.mark.parametrize("prefs", [{"sync": {"requested": "x"}}, {"google": {"services": {"account_id": "1", "consented_to_sync": "x"}}}])
def test_whether_it_syncs_isnt_known_and_what_is_kept_is(cat, tmp_path, prefs):
    host = make_host(tmp_path)
    chrome(host.home, {"account_info": [{"x": 1}], **prefs})
    r = run(cat, host, "br.account_sync")
    said = ev(r)["Google Chrome, Default"]
    assert r.status is Status.FAIL and r.partial and "sync off" not in said and "are kept in the Google Account" in said


COOKIES = {"browser": {"clear_data": {"browsing_history_on_exit": True, "cookies_on_exit": "x"}}}


@pytest.mark.parametrize("prefs, policy, status", [
    (COOKIES, {}, Status.UNKNOWN), (nest("profile|default_content_setting_values|cookies", "x") | nest("browser|clear_data|browsing_history_on_exit", True), {}, Status.UNKNOWN),
    (nest("profile|default_content_setting_values|cookies", "x") | nest("browser|clear_data|browsing_history_on_exit", True), {"DefaultCookiesSetting": 1}, Status.PASS),
    (nest("browser|clear_data|browsing_history_on_exit", True), {}, Status.PASS), (COOKIES, {"DefaultCookiesSetting": 4}, Status.PASS)])
def test_history_is_cleared_and_of_cookies_nothing_is_known(cat, tmp_path, prefs, policy, status):
    host = make_host(tmp_path, files={"/etc/brave/policies/managed/it.json": json.dumps(policy)})
    chrome(host.home, prefs, root=BRAVE)
    r = run(cat, host, "br.history_retention")
    said = ev(r)["Brave, Default"]
    assert r.status is status and ("couldn't be told" in said) is ("couldn't be told" in r.summary) is (status is Status.UNKNOWN)
    assert ("cookies and site data kept" in said) is (status is Status.PASS and 4 not in policy.values())


def test_third_party_cookies_are_blocked_by_one_setting_and_the_other_is_odd(cat, tmp_path):
    for n, prefs in enumerate(({"block_third_party_cookies": True, "cookie_controls_mode": "x"}, {"block_third_party_cookies": "x", "cookie_controls_mode": 1})):
        host = make_host(tmp_path / str(n))
        chrome(host.home, {"profile": prefs})
        r = run(cat, host, "br.tracking_protection")
        assert r.status is Status.UNKNOWN and any("isn't in the form" in n.title for n in r.notes)


def test_a_policy_that_decides_leaves_nothing_untold(cat, tmp_path):
    policy = {"DefaultMediaStreamSetting": 2, "DefaultGeolocationSetting": 2, "BlockThirdPartyCookies": True, "HttpsOnlyMode": "force_enabled",
              "WebRtcIPHandling": "disable_non_proxied_udp"}
    host = make_host(tmp_path, files={"/etc/opt/chrome/policies/managed/it.json": json.dumps(policy)})
    (chrome(host.home) / "Preferences").write_text("[1]")
    for check in ("br.site_permissions", "br.tracking_protection", "br.https_only", "br.webrtc"):
        assert run(cat, host, check).status is Status.PASS, check


@pytest.mark.parametrize("text", ['{"BlockThirdPartyCookies": true,\n}\n', '// managed\n{"BlockThirdPartyCookies": /* yes */ true}', '\ufeff{"BlockThirdPartyCookies": true, "x": "a\nb"}'])
@pytest.mark.parametrize("name", ["it.json", "it.json.bak", "policy"])
def test_a_policy_file_is_read_as_the_browser_reads_it(cat, tmp_path, text, name):
    """config_dir_policy_loader.cc: any name; comments and trailing commas; one that can't be parsed is passed over."""
    host = make_host(tmp_path, files={f"/etc/opt/chrome/policies/managed/{name}": text, "/etc/opt/chrome/policies/managed/z.json": '{"BlockThirdPartyCookies": ',
                                      "/etc/opt/chrome/policies/managed/y.json": "[1]"})
    chrome(host.home)
    r = run(cat, host, "br.tracking_protection")
    assert r.status is Status.PASS and "(a policy)" in ev(r)["Google Chrome, Default"]
    firefox(host.home, FOUND)
    for check in ("br.tracking_protection", "br.webrtc", "br.https_only", "br.site_permissions", "br.ad_features", "br.extensions_broad"):
        assert run(cat, host, check).status is not Status.UNKNOWN, check


@pytest.mark.parametrize("prefs, status", [
    ({"search": {"suggest_enabled": True}}, Status.FAIL), ({"search": {"suggest_enabled": False}}, Status.PASS), ({}, Status.PASS),
    # brought over from Chrome: Brave has none of these
    ({"privacy_sandbox": {"m1": {"topics_enabled": True}}, "safebrowsing": {"enhanced": True}, "url_keyed_anonymized_data_collection": {"enabled": True}}, Status.PASS)])
def test_braves_search_suggestions_are_looked_at(cat, tmp_path, prefs, status):
    host = make_host(tmp_path)
    chrome(host.home, prefs, root=BRAVE)
    scan = make_scan(host)
    r = detect(cat, "br.ad_features", scan)
    assert r.status is status and "Brave, Default" in ev(r)
    if status is Status.FAIL:
        from daprivacyscanner.checks import load_all
        step = load_all()["br.ad_features"](cat["br.ad_features"]).plan_guide(scan, r).steps[1]
        assert "In Brave: " in step.text and [o.plan.actions[0].args["settings"] for o in step.options] == [{"SearchSuggestEnabled": False}]


@pytest.mark.parametrize("prefs, root, state", [
    ({"account_info": [{"x": 1}], "google": {"services": {"account_id": ""}}}, CHROME, "off"), ({"account_info": [{"x": 1}]}, CHROME, "account"),
    ({"account_info": [{"x": 1}], "google": {"services": {"account_id": "123"}}}, CHROME, "account"),
    ({"account_info": [{"x": 1}], "google": {"services": {"account_id": ""}}}, ".config/microsoft-edge", "signed_in"),
    ({"account_info": [{"x": 1}], "google": {"services": {"account_id": 5}}}, CHROME, "untold"),
    # it syncs, whatever would be kept in the account without that; and how a sync is encrypted is no matter where there is none
    ({"account_info": [{"x": 1}], "sync": {"requested": True, "selected_types_per_account": 3}}, CHROME, "readable"),
    ({"account_info": [{"x": 1}], "sync": {"cached_passphrase_type": "4"}}, CHROME, "account"),
    ({"account_info": [{"x": 1}], "sync": {"selected_types_per_account": 3}}, CHROME, "untold"),
    ({"sync": {"requested": True, "cached_passphrase_type": "4"}}, CHROME, "untold"), ({"sync": {"requested": True, "cached_passphrase_type": 4}, "account_info": 1}, CHROME, "passphrase"),
    ({"helium": {"private_sync": {"configuration": [1]}}}, ".config/net.imput.helium", "untold")])
def test_which_account_a_browser_is_signed_in_to(tmp_path, prefs, root, state):
    """An account Chrome only knows of is a website's (primary_account_manager.cc): nothing is kept in it."""
    host = make_host(tmp_path)
    chrome(host.home, prefs, root=root)
    assert [s.state for s in sync_states(make_scan(host))] == [state]


@pytest.mark.parametrize("text", ["", "null", " \n", None])
@pytest.mark.parametrize("check", ["br.extensions_broad", "br.vpn_extensions"])
def test_a_list_of_add_ons_that_is_gone_is_no_empty_one(cat, tmp_path, check, text):
    host = make_host(tmp_path)
    prof = firefox(host.home)
    if text is not None:
        (prof / "extensions.json").write_text(text)
    assert detect(cat, check, make_scan(host)).status is Status.PASS
    (prof / "extensions").mkdir()
    (prof / "extensions/a@b.xpi").write_text("x")
    assert detect(cat, check, make_scan(host)).status is Status.UNKNOWN


def test_every_setting_a_check_asks_for_has_a_form():
    from daprivacyscanner.checks import browser as b
    asked = {*b.SYNC_PREFS, *b.HTTPS_PREFS[True], *b.HTTPS_PREFS[False], *(k for k, _, _ in b.CHROMIUM_AD_PREFS)}
    assert asked <= set(b.PREFS_FORM)


# ---- the other checks that read one file for each of several programs

@pytest.mark.parametrize("text", ['{"a": ', "[1]"])
def test_one_programs_damaged_settings_hide_nothing_of_anothers(cat, tmp_path, text):
    host = make_host(tmp_path, home_files={
        ".config/google-chrome/Local State": text, ".config/chromium/Local State": '{"user_experience_metrics": {"reporting_enabled": true}}',
        ".config/chromium/Default/Preferences": "{}", ".config/google-chrome/Default/Preferences": "{}",
        ".config/Code/User/settings.json": text, ".config/Code - Insiders/User/settings.json": "{}",
        ".config/Signal/config.json": text, ".var/app/org.signal.Signal/config/Signal/config.json": '{"key": "00"}'})
    for check, name in (("tel.browser_telemetry", "Chromium"), ("tel.devtools", "VS Code"), ("app.messengers_mail", "Signal")):
        r = run(cat, host, check)
        assert r.status is Status.FAIL and name in r.summary and not r.error, check
        assert any("isn't in the form" in n.title for n in r.notes), check
    for folder in (".config/chromium/Local State", ".config/Code - Insiders/User/settings.json", ".var/app/org.signal.Signal/config/Signal/config.json"):
        (host.home / folder).unlink()
    (host.home / ".config/Code - Insiders/User").rmdir()
    (host.home / ".var/app/org.signal.Signal/config/Signal").rmdir()
    for check in ("tel.browser_telemetry", "tel.devtools", "app.messengers_mail"):
        assert run(cat, host, check).status is Status.UNKNOWN, check


def test_a_fix_leaves_a_damaged_settings_file_alone(cat, tmp_path):
    from daprivacyscanner.checks import load_all
    host = make_host(tmp_path, home_files={".config/Code/User/settings.json": '{"a": ', ".config/Code - Insiders/User/settings.json": "{}"})
    check, scan = load_all()["tel.devtools"](cat["tel.devtools"]), make_scan(host)
    plan = check.plan_fix(scan, check.detect(scan))
    assert [str(a.path.relative_to(host.home)) for a in plan.actions] == [".config/Code - Insiders/User/settings.json"]


@pytest.mark.parametrize("text", ['{"logins": ', '{"logins": {"0": 1}}', "[1]"])
def test_one_damaged_list_of_passwords(cat, tmp_path, monkeypatch, text):
    from daprivacyscanner.checks import auth
    monkeypatch.setattr(auth, "has_primary_password", lambda scan, profile: False)
    host = make_host(tmp_path)
    (firefox(host.home) / "logins.json").write_text(text)
    assert run(cat, host, "auth.firefox_no_primary_password").status is Status.UNKNOWN
    (firefox(host.home, root=".librewolf") / "logins.json").write_text('{"logins": [{}]}')
    r = run(cat, host, "auth.firefox_no_primary_password")
    assert r.status is Status.FAIL and "LibreWolf" in r.summary and "Firefox" not in r.summary.replace("LibreWolf", "")


@pytest.mark.parametrize("text", ['[{"encryption_mode": ', '{"encryption_mode": "none"}'])
def test_a_damaged_list_of_backups(tmp_path, text):
    from daprivacyscanner.checks.encryption import other_backups
    host = make_host(tmp_path, home_files={".config/pika-backup/config.json": text, ".config/backintime/config": "profile1.snapshots.mode=ssh\n"})
    assert [(tool, state) for tool, state, _ in other_backups(make_scan(host))] == [("Back In Time", "bad"), ("Pika Backup", "unsure")]
