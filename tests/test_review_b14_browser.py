"""What the general review of 2026-12-28 found in the browser and app checks: settings read from a file the browser
doesn't use, a policy's or a default's part left out, and a database that couldn't be read taken for an empty one."""

from __future__ import annotations

import json
import sqlite3

import pytest

from conftest import detect, ev, make_host, make_scan, skip_if_root
from daprivacyscanner import ini
from daprivacyscanner.checks import load_all
from daprivacyscanner.checks._util import firefox_policies, firefox_prefs
from daprivacyscanner.host import CommandResult
from daprivacyscanner.model import Status
from daprivacyscanner.runner import Runner
from test_checks_telemetry_browser import chrome, firefox, pref

METRICS = {"user_experience_metrics": {"reporting_enabled": True}}
FLATPAK_CHROME = ".var/app/com.google.Chrome/config/google-chrome"
DESKTOP = "[Desktop Entry]\nType=Application\nName={}\nExec=x\nCategories=WebBrowser;\n"
CHROME_POLICY, FIREFOX_POLICY = "/etc/opt/chrome/policies/managed/x.json", "/etc/firefox/policies/policies.json"
DISTRIBUTION = "/usr/lib/firefox/distribution/policies.json"


def run_check(cat, cid, host, **ctx):
    return Runner(cat, host).run_check(load_all()[cid](cat[cid]), make_scan(host, **ctx))


def look(cat, cid, host, **ctx):
    return detect(cat, cid, make_scan(host, **ctx))


# ------------------------------------------------------------------ telemetry

def test_a_policy_a_flatpak_doesnt_read_doesnt_turn_its_statistics_off(cat, tmp_path):
    host = make_host(tmp_path, files={CHROME_POLICY: '{"MetricsReportingEnabled": false}'})
    chrome(host.home, local_state=METRICS)
    assert look(cat, "tel.browser_telemetry", host).status is Status.PASS
    chrome(host.home, root=FLATPAK_CHROME, local_state=METRICS)
    assert look(cat, "tel.browser_telemetry", host).status is Status.FAIL


@pytest.mark.parametrize("name, config", [("edge-beta", "microsoft-edge-beta"), ("edge-dev", "microsoft-edge-dev")])
def test_edges_beta_and_dev_are_checked(cat, tmp_path, name, config):
    host = make_host(tmp_path, files={f"/usr/share/applications/microsoft-{name}.desktop": DESKTOP.format("Microsoft Edge")})
    chrome(host.home, root=f".config/{config}", local_state=METRICS)
    assert look(cat, "tel.browser_telemetry", host).status is Status.FAIL


def test_a_browser_the_app_doesnt_know_isnt_left_out_of_a_pass(cat, tmp_path):
    host = make_host(tmp_path, files={"/usr/share/applications/google-chrome-canary.desktop":
                                      DESKTOP.format("Google Chrome (canary)")})
    chrome(host.home, local_state={})
    out = look(cat, "tel.browser_telemetry", host)
    assert out.partial or out.status is Status.UNKNOWN
    assert any("canary" in n.title + n.text for n in out.notes)


def test_an_edition_whose_default_isnt_known_isnt_off(cat, tmp_path):
    host = make_host(tmp_path)
    chrome(host.home, root=".config/BraveSoftware/Brave-Browser-Nightly", local_state={})
    out = look(cat, "tel.browser_telemetry", host)
    assert out.status is Status.UNKNOWN and "couldn't tell" in ev(out)["Brave Nightly"]


@pytest.mark.parametrize("state, on", [("masked", False), ("not-found", False), ("masked-runtime", False),
                                       ("disabled", False), ("enabled", True), ("", True)])
def test_apport_masked_or_removed_collects_nothing(cat, tmp_path, state, on):
    host = make_host(tmp_path, files={"/etc/default/apport": "enabled=1\n"}, installed=["systemctl"], commands={
        ("systemctl", "is-enabled", "apport"): CommandResult((), 0 if on else 1, f"{state}\n"),
        ("systemctl", "is-enabled", "whoopsie"): CommandResult((), 1, "not-found\n"),
        ("systemctl", "is-enabled", "abrtd"): CommandResult((), 1, "not-found\n")})
    assert ev(look(cat, "tel.crash_reporters", host))["apport"] == ("on" if on else "off")


@pytest.mark.parametrize("line, status", [
    ("deb mirror://mirrors.ubuntu.com/mirrors.txt noble main\n", Status.FAIL),
    ("deb mirror+https://mirrors.example/list noble main\n", Status.PASS),
    ("deb mirror+file:/etc/apt/mirrors.txt noble main\n", Status.PASS)])
def test_a_list_of_mirrors_fetched_over_http_counts(cat, tmp_path, line, status):
    assert look(cat, "tel.http_repos", make_host(tmp_path, files={"/etc/apt/sources.list": line})).status is status


# ------------------------------------------------------------------ Firefox's settings and policies

def test_firefox_reads_one_policy_file_never_both(tmp_path):
    """With a file in /etc, its distribution's isn't read: merged, what only that one sets read as in force."""
    both = {DISTRIBUTION: '{"policies": {"DisableTelemetry": true}}', FIREFOX_POLICY: '{"policies": {"HttpsOnlyMode": "enabled"}}'}
    assert firefox_policies(make_host(tmp_path / "a", files=both)) == {"HttpsOnlyMode": "enabled"}
    assert firefox_policies(make_host(tmp_path / "b", files={DISTRIBUTION: both[DISTRIBUTION]})) == {"DisableTelemetry": True}
    assert firefox_policies(make_host(tmp_path / "c", files={**both, FIREFOX_POLICY: ""})) == {}


def test_a_setting_commented_out_in_user_js_isnt_set(tmp_path):
    host = make_host(tmp_path)
    prof = firefox(host.home, prefs=pref("a.kept", 1))
    (prof / "user.js").write_text(
        '/* off for now:\nuser_pref("a.block", true);\n*/\n//user_pref("a.line", true);\n# user_pref("a.hash", true);\n'
        'user_pref("a.address", "https://example.org/*x"); // why\nuser_pref("a.after", "#1"); /* end */\n')
    assert firefox_prefs(host, prof) == {"a.kept": 1, "a.address": "https://example.org/*x", "a.after": "#1"}


@pytest.mark.parametrize("policy, own, on", [("enabled", None, True), ("enabled", False, False), ("force_enabled", False, True),
                                             ("disallowed", True, False), ("allowed", True, True), (None, None, False)])
def test_what_an_https_only_policy_locks(cat, tmp_path, policy, own, on):
    host = make_host(tmp_path, files={FIREFOX_POLICY: json.dumps({"policies": {"HttpsOnlyMode": policy}})} if policy else {})
    firefox(host.home, prefs="" if own is None else pref("dom.security.https_only_mode", own))
    assert (look(cat, "br.https_only", host).status is Status.PASS) is on


def test_history_that_isnt_kept_doesnt_need_clearing(cat, tmp_path):
    host = make_host(tmp_path)
    firefox(host.home, prefs=pref("places.history.enabled", False))
    out = look(cat, "br.history_retention", host)
    assert out.status is Status.PASS and any("history not kept" in str(v) for v in ev(out).values())


# ------------------------------------------------------------------ Chromium's settings, policies and extensions

@pytest.mark.parametrize("root, policy, mode, blocked", [
    (".config/google-chrome", False, 1, False), (".config/google-chrome", True, 0, True),
    (".config/google-chrome", None, 1, True), (".config/BraveSoftware/Brave-Browser", None, 0, False),
    (".config/BraveSoftware/Brave-Browser", None, None, True)])
def test_who_decides_on_third_party_cookies(cat, tmp_path, root, policy, mode, blocked):
    host = make_host(tmp_path, files={} if policy is None else {CHROME_POLICY: json.dumps({"BlockThirdPartyCookies": policy})})
    chrome(host.home, root=root, prefs={"profile": {} if mode is None else {"cookie_controls_mode": mode}})
    out = look(cat, "br.tracking_protection", host)
    assert (out.status is Status.PASS) is blocked


def extension(host, folder, manifest, **settings):
    folder.mkdir(parents=True)
    (folder / "manifest.json").write_text(json.dumps({"name": "Bypass", "manifest_version": 3, "version": "1", **manifest}))
    prof = chrome(host.home)
    (prof / "Secure Preferences").write_text(json.dumps({"extensions": {"settings": {"a" * 32: {
        "path": str(folder), **settings}}}}))
    return folder


@pytest.mark.parametrize("settings, counted", [({"location": 4}, True), ({"location": 8}, True), ({"location": 5}, False),
                                               ({"location": 4, "disable_reasons": [1]}, False)])
def test_an_unpacked_extension_counts(cat, tmp_path, settings, counted):
    host = make_host(tmp_path)
    folder = extension(host, host.home / "Downloads/bypass", {"host_permissions": ["*://*/*"]}, **settings)
    out = look(cat, "br.extensions_broad", host)
    assert (out.status is Status.PASS) is (not counted)
    (folder / "manifest.json").unlink()                         # still listed; it doesn't run
    assert look(cat, "br.extensions_broad", host).status is Status.PASS


def test_access_an_extension_asked_for_later_counts(cat, tmp_path):
    host = make_host(tmp_path)
    where = host.home / ".config/google-chrome/Default/Extensions" / ("a" * 32) / "1.0_0"
    extension(host, where, {"optional_host_permissions": ["<all_urls>"]}, location=1,
              active_permissions={"explicit_host": ["<all_urls>"], "scriptable_host": []})
    assert look(cat, "br.extensions_broad", host).status is not Status.PASS


def test_a_policy_that_turns_a_feature_on_is_on(cat, tmp_path):
    host = make_host(tmp_path, files={CHROME_POLICY: json.dumps({"SearchSuggestEnabled": True, "SafeBrowsingProtectionLevel": 2})})
    chrome(host.home, prefs={"search": {"suggest_enabled": False}})
    said = json.dumps([(e.label, str(e.value)) for e in look(cat, "br.ad_features", host).evidence])
    assert said.count("by a policy") == 2


@skip_if_root
def test_a_profile_that_cant_be_opened_isnt_left_out_of_a_pass(cat, tmp_path):
    host = make_host(tmp_path)
    chrome(host.home)
    shut = chrome(host.home, root=".config/chromium")
    shut.chmod(0)
    try:
        assert run_check(cat, "br.site_permissions", host).status is Status.UNKNOWN
    finally:
        shut.chmod(0o755)


# ------------------------------------------------------------------ apps and the desktop

def database(home, path, *tables):
    db = home / path
    db.parent.mkdir(parents=True)
    with sqlite3.connect(db) as c:
        for t in tables:
            c.execute(f"create table {t}(x)")
            c.execute(f"insert into {t} values(1)")
    c.close()
    return db


@skip_if_root
@pytest.mark.parametrize("cid, path, tables, ctx", [
    ("app.media_players", ".local/share/haruna/haruna.db", ("recent_files", "playback_position"), {}),
    ("desk.kde_activities", ".local/share/kactivitymanagerd/resources/database", ("ResourceEvent", "ResourceScoreCache"),
     {"desktop": ("kde",), "plasma_major": 6})])
@pytest.mark.parametrize("damage", ["no permission", "not a database"])
def test_a_database_that_couldnt_be_read_isnt_an_empty_one(cat, tmp_path, cid, path, tables, ctx, damage):
    host = make_host(tmp_path, home_files={".config/haruna/haruna.conf": "[General]\n"})
    db = database(host.home, path, *tables)
    assert run_check(cat, cid, host, **ctx).status in (Status.FAIL, Status.WARN)
    if damage == "no permission":
        db.chmod(0)
    else:
        db.write_bytes(b"not a database, though it is as long as one" * 200)
    assert run_check(cat, cid, host, **ctx).status is Status.UNKNOWN


@pytest.mark.parametrize("value, status", [("@Invalid()", Status.PASS), ("", Status.PASS), ("file:///a.mkv", Status.FAIL)])
def test_vlcs_empty_list_is_empty(cat, tmp_path, value, status):
    host = make_host(tmp_path, home_files={".config/vlc/vlc-qt-interface.conf": f"[RecentsMRL]\nlist={value}\n",
                                           ".config/vlc/vlcrc": "[qt]\nqt-recentplay=0\n"})
    out = look(cat, "app.media_players", host)
    assert ev(out)["VLC recent media"] == (1 if status is Status.FAIL else 0)


@pytest.mark.parametrize("system, expected", [
    ("[General]\nloginMode[$i]=restorePreviousLogout\n", "restorePreviousLogout"),
    ("[General][$i]\nloginMode=restorePreviousLogout\n", "restorePreviousLogout"),
    ("[$i]\n[General]\nloginMode=restorePreviousLogout\n", "restorePreviousLogout"),
    ("[General]\nloginMode[$e]=restorePreviousLogout\n", "emptySession"),
    ("[General]\nloginMode=restorePreviousLogout\n", "emptySession"), ("", "emptySession")])
def test_a_setting_kde_locks_isnt_the_users(cat, tmp_path, system, expected):
    host = make_host(tmp_path, files={"/etc/xdg/ksmserverrc": system},
                     home_files={".config/ksmserverrc": "[General]\nloginMode=emptySession\n"})
    scan = make_scan(host, desktop=("kde",), plasma_major=6)
    assert scan.kde.get("ksmserverrc", "General", "loginMode") == expected


def test_what_a_kde_file_locks():
    text = "[$i]\n[A][$i]\nx=1\n[B][C]\ny[$ei]=2\nz[$e]=3\n# w[$i]=4\n"
    assert ini.kde_locks(text) == (True, {("A",)}, {(("B", "C"), "y")})
    assert ini.kde_locks("[A]\nx=1\n") == (False, set(), set())
