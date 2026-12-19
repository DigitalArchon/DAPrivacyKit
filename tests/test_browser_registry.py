"""browsers.yaml as the one registry of browser profile folders, each browser's defaults, and the settings checks
reading every browser it lists (Zen, Waterfox, Floorp, Helium, ungoogled-chromium, Cromite...) or saying which they
didn't."""

import json

import pytest

from daprivacyscanner import browsers
from daprivacyscanner.checks._util import chromium_dirs, mozilla_profiles
from daprivacyscanner.model import Status

from conftest import detect, ev, make_host, make_scan
from test_browsers import entry, machine
from test_checks_telemetry_browser import chrome, firefox, pref

PROFILE_CHECKS = ("br.extensions_broad", "br.history_retention", "br.tracking_protection", "br.disk_cache", "br.webrtc",
                  "br.https_only", "br.site_permissions", "br.account_sync", "br.ad_features", "br.vpn_extensions")


# ------------------------------------------------------------------ the data


def test_every_browser_has_a_reader_or_says_why_not():
    data = browsers.load()
    for b in data:
        assert b.folders or b.unchecked, b.id
        assert (b.family in browsers.FAMILIES) == bool(b.folders), b.id
    assert {b.id for b in data if b.unchecked} == {"tor_browser", "mullvad_browser"}
    raw = __import__("yaml").safe_load(browsers.default_path().read_text())
    for b in raw["browsers"]:
        b.pop("profiles", None)
        with pytest.raises(browsers.DataError, match="every browser says where its profiles are"):
            browsers.parse({"schema_version": 1, "browsers": [b]})
        break


@pytest.mark.parametrize("bid", [b.id for b in browsers.load() if b.folders])
def test_every_folder_the_registry_lists_is_read(tmp_path, bid):
    """Made where the registry says, a profile of each browser is found by the readers the checks use, natively and in
    its Flatpak."""
    b = browsers.load()[bid]
    for f in b.folders:
        for flatpak in (False, True):
            host = make_host(tmp_path / f"{f.name}-{flatpak}")
            base = host.home / ".var/app" / f.flatpak if flatpak else host.home
            if flatpak and not f.flatpak:
                continue
            if f.family == "chromium":
                folder = base / ("config" if flatpak else ".config") / f.config
                chrome(host.home, root=str(folder.relative_to(host.home)))
                found = [(d.root.install, d.ids) for d in chromium_dirs(make_scan(host).paths)]
                assert any(i == ("flatpak" if flatpak else "native") and bid in ids for i, ids in found), (f, found)
            else:
                rel = f.home or f".config/{f.config}"
                if flatpak:
                    rel = f.home or f"config/{f.config}"
                firefox(base, root=rel)
                apps = [p.app for p in mozilla_profiles(host, make_scan(host).paths, browsers.family_names("mozilla"))]
                assert apps == [f.name], (f, apps)


def test_defaults_inherit_and_unknown_is_never_upstreams():
    data = browsers.load()
    assert data.default("librewolf", "browser.cache.disk.enable") is False
    assert data.default("zen", "browser.cache.disk.enable") is True             # verified: Zen inherits Firefox's
    assert data.default("waterfox", "network.trr.mode") == 2
    assert data.default("chrome", "history_days") == 90
    assert data.default("edge", "search.suggest_enabled") is browsers.UNKNOWN   # no table: never Chromium's assumed


# ------------------------------------------------------------------ the forks are read


def test_a_zen_user_is_judged_on_zen_not_told_no_profiles(cat, tmp_path):
    """The browsers the app recommends: their profiles are read by every settings check (they were all "No browser
    profiles were found")."""
    host = make_host(tmp_path)
    firefox(host.home, root=".zen", prefs=pref("browser.contentblocking.category", "strict"))
    scan = make_scan(host)
    for check in PROFILE_CHECKS:
        o = detect(cat, check, scan)
        assert o.status is not Status.NOT_APPLICABLE, (check, o.summary)
        assert any(k.startswith("Zen profile") for k in ev(o)) or check in ("br.extensions_broad", "br.vpn_extensions"), \
            (check, ev(o))
    o = detect(cat, "br.tracking_protection", scan)
    assert o.status is Status.PASS and ev(o)["Zen profile abcd.default-release"] == "Enhanced Tracking Protection: strict"


def test_zen_in_its_xdg_folder_and_its_flatpak(cat, tmp_path):
    host = make_host(tmp_path)
    firefox(host.home, root=".config/zen", name="a.Default (release)")
    firefox(host.home / ".var/app/app.zen_browser.zen", root=".zen", name="b.default")
    labels = set(ev(detect(cat, "br.disk_cache", make_scan(host))))
    assert {"Zen profile a.Default (release)", "Zen profile b.default, flatpak"} <= labels


def test_librewolf_is_judged_by_its_own_defaults(cat, tmp_path):
    """LibreWolf ships with the disk cache off (librewolf.cfg), so a profile that doesn't set it keeps no cache on the
    disk; its history is kept (it clears cookies, not history, as it closes)."""
    host = make_host(tmp_path)
    firefox(host.home, root=".librewolf", prefs=pref("privacy.sanitize.clearOnShutdown.hasMigratedToNewPrefs3", True))
    scan = make_scan(host)
    o = detect(cat, "br.disk_cache", scan)
    assert o.status is Status.PASS, (o.summary, ev(o))
    assert "disk cache off" in ev(o)["LibreWolf profile abcd.default-release"]
    assert ev(detect(cat, "br.history_retention", scan))["LibreWolf profile abcd.default-release"] == "kept until you clear it"
    assert detect(cat, "br.https_only", scan).status is Status.PASS


def test_firefox_policies_are_not_applied_to_its_flatpak_or_librewolf(cat, tmp_path):
    host = make_host(tmp_path, files={"/etc/firefox/policies/policies.json": json.dumps(
        {"policies": {"HttpsOnlyMode": "force_enabled", "SanitizeOnShutdown": True}})})
    firefox(host.home / ".var/app/org.mozilla.firefox", root=".mozilla/firefox")
    o = detect(cat, "br.https_only", make_scan(host))
    assert o.status is Status.FAIL and ev(o)["Firefox profile abcd.default-release, flatpak"] == "HTTPS-Only Mode off"
    host2 = make_host(tmp_path / "native", files={"/etc/firefox/policies/policies.json": json.dumps(
        {"policies": {"HttpsOnlyMode": "force_enabled"}})})
    firefox(host2.home)
    assert detect(cat, "br.https_only", make_scan(host2)).status is Status.PASS


@pytest.mark.parametrize("policies, version, said", [
    # Firefox 158's ClearOnShutdown locks the prefs and wins over SanitizeOnShutdown
    ({"ClearOnShutdown": True}, "162.0.1", "cleared when it closes"),
    ({"ClearOnShutdown": False, "SanitizeOnShutdown": True}, "162.0.1", "kept until you clear it"),
    ({"ClearOnShutdown": {"BrowsingHistoryAndDownloads": True}}, "162.0.1", "cleared when it closes"),
    ({"ClearOnShutdown": {"CookiesAndStorage": True}}, "162.0.1", "cleared when it closes"),  # history: the profile's own, on
    # ESR 153 doesn't know it: SanitizeOnShutdown, or the profile, decides
    ({"ClearOnShutdown": True}, "153.9.0esr", "kept until you clear it"),
    ({"ClearOnShutdown": False, "SanitizeOnShutdown": True}, "153.9.0esr", "cleared when it closes"),
    # the version unknown: the answer where both agree, else couldn't tell
    ({"ClearOnShutdown": True, "SanitizeOnShutdown": True}, None, "cleared when it closes"),
    ({"ClearOnShutdown": True}, None, None),
])
def test_firefox_clear_on_shutdown_policy_by_version(cat, tmp_path, policies, version, said):
    host = make_host(tmp_path, files={"/etc/firefox/policies/policies.json": json.dumps({"policies": policies})})
    prof = firefox(host.home, prefs=pref("privacy.sanitize.clearOnShutdown.hasMigratedToNewPrefs3", True))
    if version:
        (prof / "compatibility.ini").write_text(f"[Compatibility]\nLastVersion={version}_20261208000000/20261208000000\n")
    got = ev(detect(cat, "br.history_retention", make_scan(host))).get("Firefox profile abcd.default-release")
    assert (got == said) if said else "couldn't tell" in str(got).lower() or "not known" in str(got).lower(), got


def test_the_guide_offers_no_pref_a_clear_on_shutdown_policy_locks(cat, tmp_path):
    from test_guides import build
    host = make_host(tmp_path, files={"/etc/firefox/policies/policies.json": json.dumps(
        {"policies": {"ClearOnShutdown": False}})})
    prof = firefox(host.home, prefs=pref("privacy.sanitize.clearOnShutdown.hasMigratedToNewPrefs3", True))
    (prof / "compatibility.ini").write_text("[Compatibility]\nLastVersion=162.0.1_20261208000000/20261208000000\n")
    g = build(cat, host, "br.history_retention")
    titles = [s.title for s in g.steps]
    assert "Set by a policy" in titles and not next(s for s in g.steps if s.title == "Firefox").options
    (prof / "compatibility.ini").write_text("[Compatibility]\nLastVersion=153.9.0esr_20261208000000/20261208000000\n")
    g = build(cat, host, "br.history_retention")                   # ESR 153 ignores it: its prefs decide
    assert "Set by a policy" not in [s.title for s in g.steps] and next(s for s in g.steps if s.title == "Firefox").options


def test_partial_firefox_policy_leaves_history_configurable(cat, tmp_path):
    from test_guides import apply, build, revert
    host = make_host(tmp_path, files={"/etc/firefox/policies/policies.json": json.dumps(
        {"policies": {"ClearOnShutdown": {"CookiesAndStorage": True}}})})
    key = "privacy.clearOnShutdown_v2.browsingHistoryAndDownloads"
    prof = firefox(host.home, prefs=pref("privacy.sanitize.clearOnShutdown.hasMigratedToNewPrefs3", True) + pref(key, False))
    (prof / "compatibility.ini").write_text("[Compatibility]\nLastVersion=162.0.1\n")
    g = build(cat, host, "br.history_retention")
    [option] = next(s for s in g.steps if s.title == "Firefox").options
    assert [a.key for a in option.plan.actions] == [key] and "logged in" not in option.label
    log, res = apply(host, option.plan)
    assert detect(cat, "br.history_retention", make_scan(host)).status is Status.PASS
    revert(host, log, res)
    assert detect(cat, "br.history_retention", make_scan(host)).status is Status.FAIL


def test_partial_firefox_policy_with_unknown_version_offers_a_change_for_both_versions(cat, tmp_path):
    from test_guides import apply, build
    host = make_host(tmp_path, files={"/etc/firefox/policies/policies.json": json.dumps(
        {"policies": {"ClearOnShutdown": {"CookiesAndStorage": True}}})})
    firefox(host.home, prefs=pref("privacy.clearOnShutdown.history", False))
    g = build(cat, host, "br.history_retention")
    [choice] = next(s for s in g.steps if s.title == "Firefox").options
    assert {a.key for a in choice.plan.actions} == {"privacy.clearOnShutdown.history", "privacy.sanitize.sanitizeOnShutdown"}
    apply(host, choice.plan)
    assert detect(cat, "br.history_retention", make_scan(host)).status is Status.PASS


def test_chrome_history_exit_category_and_deletion_policy(cat, tmp_path):
    from test_guides import build
    path = "/etc/opt/chrome/policies/managed/company.json"
    host = make_host(tmp_path, files={path: json.dumps({"ClearBrowsingDataOnExitList": ["cached_images_and_files"]})})
    (chrome(host.home).parent / "Last Version").write_text("159.0.0.0")
    def options():
        step = next(s for s in build(cat, host, "br.history_retention").steps if s.title == "Chromium-based browsers")
        return [o.plan.actions[0].args["settings"] for o in step.options]
    assert detect(cat, "br.history_retention", make_scan(host)).status is Status.FAIL
    [clear] = [settings for settings in options() if "ClearBrowsingDataOnExitList" in settings]
    assert "browsing_history" in clear["ClearBrowsingDataOnExitList"] and "SyncDisabled" not in clear
    host.sys_path(path).write_text(json.dumps({**clear, "AllowDeletingBrowserHistory": False}))
    assert detect(cat, "br.history_retention", make_scan(host)).status is Status.FAIL
    assert not any("ClearBrowsingDataOnExitList" in settings for settings in options())
    host.sys_path(path).write_text(json.dumps(clear))
    assert detect(cat, "br.history_retention", make_scan(host)).status is Status.PASS


@pytest.mark.parametrize("root, policy_dir, version, sync_off", [
    (".config/google-chrome", "/etc/opt/chrome/policies/managed", "159.0.8154.112", False),
    # Chromium's own code stops syncing what it clears, as Chrome's does: judged by its version too
    (".config/chromium", "/etc/chromium/policies/managed", "159.0.8154.112", False),
    (".config/google-chrome", "/etc/opt/chrome/policies/managed", "110.0.5481.77", True),      # before 115
    # Brave numbers its own releases: only with sync off does the check know the list is applied
    (".config/BraveSoftware/Brave-Browser", "/etc/brave/policies/managed", "1.101.67", True),
], ids=["chrome-159", "chromium-159", "chrome-110", "brave"])
def test_the_guides_clear_on_exit_policy_is_one_the_check_then_accepts(cat, tmp_path, root, policy_dir, version, sync_off):
    """After the review of 2026-12-19 the guide offered Chromium (and Brave, Edge, Vivaldi) the list without
    SyncDisabled, while the check judged only Chrome by its version: applied, Chromium 159 scanned as couldn't tell."""
    from test_guides import build
    host = make_host(tmp_path)
    (chrome(host.home, root=root).parent / "Last Version").write_text(version)
    step = next(s for s in build(cat, host, "br.history_retention").steps if s.title == "Chromium-based browsers")
    [settings] = [o.plan.actions[0].args["settings"] for o in step.options
                  if "ClearBrowsingDataOnExitList" in o.plan.actions[0].args["settings"]]
    assert ("SyncDisabled" in settings) is sync_off
    host.sys_path(f"{policy_dir}/daprivacyscanner.json").parent.mkdir(parents=True, exist_ok=True)
    host.sys_path(f"{policy_dir}/daprivacyscanner.json").write_text(json.dumps(settings))
    o = detect(cat, "br.history_retention", make_scan(host))
    assert o.status is Status.PASS, ev(o)


def test_a_firefox_profile_groups_other_profiles_are_read(tmp_path):
    """Firefox's profile manager lists only a group's first profile in profiles.ini (StoreID=); the rest are in
    "Profile Groups/<StoreID>.sqlite", paths relative to the profiles' root."""
    import sqlite3
    host = make_host(tmp_path)
    root = host.home / ".config/mozilla/firefox"
    for name in ("Profiles/a.default-release", "Profiles/b.Work"):
        (root / name).mkdir(parents=True)
    (root / "profiles.ini").write_text("[Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles/a.default-release\n"
                                       "StoreID=4d3f9a2c\n")
    (root / "Profile Groups").mkdir()
    con = sqlite3.connect(root / "Profile Groups/4d3f9a2c.sqlite")
    con.execute('CREATE TABLE "Profiles" (id INTEGER NOT NULL, path TEXT NOT NULL UNIQUE, name TEXT NOT NULL, '
                'avatar TEXT NOT NULL, themeId TEXT NOT NULL, themeFg TEXT NOT NULL, themeBg TEXT NOT NULL, PRIMARY KEY(id))')
    con.executemany('INSERT INTO "Profiles" VALUES (?, ?, ?, "", "", "", "")',
                    [(1, "Profiles/a.default-release", "Original"), (2, "Profiles/b.Work", "Work"),
                     (3, "Profiles/c.Gone", "Deleted since")])
    con.commit()
    con.close()
    found = sorted(p.path.name for p in mozilla_profiles(host, make_scan(host).paths, ("Firefox",)))
    assert found == ["a.default-release", "b.Work"]                      # each once; one no longer there left out


def test_helium_and_ungoogled_chromiums_flatpak_are_read(cat, tmp_path):
    host = make_host(tmp_path)
    chrome(host.home, root=".config/net.imput.helium")
    chrome(host.home, root=".var/app/io.github.ungoogled_software.ungoogled_chromium/config/chromium")
    o = detect(cat, "br.webrtc", make_scan(host))
    assert ev(o)["Helium, Default"] == "default_public_interface_only"
    assert ev(o)["ungoogled-chromium, flatpak, Default"] == "disable_non_proxied_udp"


def test_cromite_in_chromiums_folder_goes_by_what_is_installed(cat, tmp_path):
    """Chromium, ungoogled-chromium and Cromite share ~/.config/chromium: with only Cromite installed, its defaults
    (strict HTTPS) are the ones in force; with Chromium too, a default they don't share can't be told."""
    host = machine(tmp_path, files={"/usr/share/applications/cromite.desktop": entry("Cromite")})
    prof = chrome(host.home, root=".config/chromium")
    (prof.parent / "Last Version").write_text("153.0.8010.37")
    o = detect(cat, "br.https_only", make_scan(host))
    assert o.status is Status.PASS and ev(o)["Chromium, Default"].startswith("Always use secure connections: on")
    (host.root / "usr/share/applications/chromium.desktop").write_text(entry("Chromium"))
    assert detect(cat, "br.https_only", make_scan(host)).status is Status.UNKNOWN


# ------------------------------------------------------------------ what isn't read is said


def test_an_installed_browser_the_app_doesnt_know_is_named_never_silent(cat, tmp_path):
    host = machine(tmp_path, files={"/usr/share/applications/org.kde.falkon.desktop": entry("Falkon")})
    o = detect(cat, "br.https_only", make_scan(host))
    assert o.status is Status.UNKNOWN and "Falkon" in o.summary
    firefox(host.home, prefs=pref("dom.security.https_only_mode", True))
    o = detect(cat, "br.https_only", make_scan(host))
    assert o.status is Status.PASS and o.partial
    assert any(n.title.startswith("Not checked") and "Falkon" in n.text for n in o.notes)


def test_an_installed_browser_not_used_yet_is_said(cat, tmp_path):
    host = machine(tmp_path, files={"/usr/share/applications/zen.desktop": entry("Zen")})
    firefox(host.home, prefs=pref("dom.security.https_only_mode", True))
    o = detect(cat, "br.https_only", make_scan(host))
    note = next(n for n in o.notes if n.title == "Not used yet")
    assert "Zen (~/.zen, ~/.config/zen)" in note.text and not o.partial


def test_tor_browser_is_said_not_read(cat, tmp_path):
    host = machine(tmp_path, files={"/usr/share/applications/torbrowser.desktop": entry("Tor Browser")})
    o = detect(cat, "br.disk_cache", make_scan(host))
    assert o.status is Status.NOT_APPLICABLE and any(n.title == "Tor Browser isn't read" for n in o.notes)


# ------------------------------------------------------------------ the facts


@pytest.mark.parametrize("version, prefs, status", [
    ("157.0.8103.78", {}, Status.PASS),          # on for public sites by default from 157
    ("155.0.8059.39", {}, Status.UNKNOWN),       # Google's field trials: on for some people
    ("150.0.1", {}, Status.FAIL),
    ("157.0.8103.78", {"https_first_balanced_mode_enabled": False}, Status.FAIL),   # turned off
    (None, {}, Status.UNKNOWN),                  # which version ran can't be read
], ids=["157", "trial", "old", "turned-off", "no-version"])
def test_chrome_https_by_default(cat, tmp_path, version, prefs, status):
    host = make_host(tmp_path)
    prof = chrome(host.home, prefs=prefs)
    if version:
        (prof.parent / "Last Version").write_text(version)
    assert detect(cat, "br.https_only", make_scan(host)).status is status


def test_edge_https_without_a_setting_is_unknown_not_upstreams(cat, tmp_path):
    host = make_host(tmp_path)
    prof = chrome(host.home, root=".config/microsoft-edge")
    (prof.parent / "Last Version").write_text("157.0.1")
    assert detect(cat, "br.https_only", make_scan(host)).status is Status.UNKNOWN


# Chromium's stored key for the fixture Gaia ID 10001.
ACCOUNT_10001 = "5EMWkRehhPkRhrQBEzsgvmcMfAiW+YhgdeXZuB6dB2s="


@pytest.mark.parametrize("prefs, state", [
    ({"sync": {"has_setup_completed": True, "cached_passphrase_type": 2}}, "readable"),       # keystore: Google holds it
    ({"sync": {"has_setup_completed": True, "cached_passphrase_type": 4}}, "passphrase"),     # custom
    ({"sync": {"has_setup_completed": True, "cached_passphrase_type": 3}}, "passphrase"),     # frozen implicit
    ({"sync": {"has_setup_completed": True, "passphrase_type": 2}}, "readable"),              # no such pref
    ({"sync": {"has_setup_completed": True, "encryption_bootstrap_token": "x"}}, "readable"),  # obsolete, any kind
    ({"account_info": [{"x": 1}]}, "account"),                # signed in without sync: passwords etc. in the account
    # as Chromium writes them: each type's pref name as a literal key (SetAccountKeyedPrefDictEntry)
    ({"google": {"services": {"account_id": "10001"}}, "sync": {"selected_types_per_account": {ACCOUNT_10001: {
        "sync.passwords": False, "sync.autofill": False, "sync.payments": False}}}}, "off"),
    ({"google": {"services": {"account_id": "10001"}}, "sync": {"selected_types_per_account": {
        ACCOUNT_10001: {"sync.passwords": False}}}}, "account"),
], ids=["keystore", "custom", "frozen", "old-pref", "old-token", "signed-in", "account-types-off", "one-type-off"])
def test_chrome_sync_states(tmp_path, prefs, state):
    from daprivacyscanner.checks.browser import sync_states
    host = make_host(tmp_path)
    chrome(host.home, prefs=prefs)
    assert [s.state for s in sync_states(make_scan(host))] == [state]


def test_chrome_account_storage_uses_only_the_primary_account(cat, tmp_path):
    import base64
    import hashlib
    host = make_host(tmp_path)
    keys = [base64.b64encode(hashlib.sha256(n.encode()).digest()).decode() for n in ("10001", "10002")]
    prefs = {"account_info": [{"gaia": "10001"}, {"gaia": "10002"}], "sync": {"selected_types_per_account": {
        keys[0]: {"sync.passwords": False}, keys[1]: {"sync.autofill": False, "sync.payments": False}}}}
    chrome(host.home, prefs)
    assert detect(cat, "br.account_sync", make_scan(host)).status is Status.UNKNOWN
    prefs["google"] = {"services": {"account_id": "10001"}}
    chrome(host.home, prefs)
    result = detect(cat, "br.account_sync", make_scan(host))
    assert result.status is Status.FAIL and "addresses, payment methods" in result.evidence[0].value
    assert "10001" not in repr(result.evidence)


def test_helium_delete_on_exit_and_private_sync(cat, tmp_path):
    """Helium 0.22.5's Delete on exit has Brave's pref names; its private sync (0.23's page) is an end-to-end
    encrypted vault, said as such and never by its provider or name."""
    host = make_host(tmp_path)
    prof = chrome(host.home, root=".config/net.imput.helium", prefs={"browser": {"clear_data": {
        "browsing_history_on_exit": True, "cookies_on_exit": True}}, "helium": {"private_sync": {"configuration": {
            "version": 1, "provider_id": "vault.example", "vault_name": "Alice's laptop"}}}})
    scan = make_scan(host)
    assert ev(detect(cat, "br.history_retention", scan))["Helium, Default"] == \
        "history, cookies and site data cleared when it closes"
    from daprivacyscanner.checks.browser import sync_states
    assert [s.state for s in sync_states(scan)] == ["e2e"]
    o = detect(cat, "br.account_sync", scan)
    assert "vault.example" not in str(o.evidence) and "Alice" not in str(o.evidence)
    # where a policy forbids deleting history, Helium keeps it at exit too
    (host.root / "etc/chromium/policies/managed").mkdir(parents=True)
    (host.root / "etc/chromium/policies/managed/p.json").write_text('{"AllowDeletingBrowserHistory": false}')
    assert "history kept" in ev(detect(cat, "br.history_retention", make_scan(host)))["Helium, Default"]
    (prof / "Preferences").write_text("{}")                       # set up neither: as before
    assert [s.state for s in sync_states(make_scan(host))] == ["off"]


def test_brave_origins_p3a_is_off_by_default(cat, tmp_path):
    """Brave Origin registers P3A off (p3a_service.cc, !IS_BRAVE_ORIGIN_BRANDED): unset reads as off there, not as
    unconfirmed; its usage ping's default stays unconfirmed."""
    host = make_host(tmp_path)
    chrome(host.home, root=".config/BraveSoftware/Brave-Origin", local_state={})
    e = ev(detect(cat, "tel.browser_telemetry", make_scan(host)))
    assert "Brave Origin P3A analytics" not in e and e["Brave Origin daily usage ping"].startswith("browser default")


def test_chrome_signed_in_without_sync_is_a_problem_and_edge_unknown(cat, tmp_path):
    host = make_host(tmp_path)
    chrome(host.home, prefs={"account_info": [{"x": 1}]})
    o = detect(cat, "br.account_sync", make_scan(host))
    assert o.status is Status.FAIL and "kept in the Google Account" in ev(o)["Google Chrome, Default"]
    host = make_host(tmp_path / "edge")
    chrome(host.home, prefs={"account_info": [{"x": 1}]}, root=".config/microsoft-edge")
    assert detect(cat, "br.account_sync", make_scan(host)).status is Status.UNKNOWN


def test_make_searches_better_counts_and_suggest_online_is_a_default(cat, tmp_path):
    host = make_host(tmp_path)
    chrome(host.home, prefs={"url_keyed_anonymized_data_collection": {"enabled": True}, "search": {"suggest_enabled": False}})
    o = detect(cat, "br.ad_features", make_scan(host))
    assert o.status is Status.FAIL and "the address of every page you visit" in ev(o)["Google Chrome, Default"]
    host = make_host(tmp_path / "ff")
    firefox(host.home, prefs=pref("browser.search.suggest.enabled", False))
    o = detect(cat, "br.ad_features", make_scan(host))
    assert o.status is Status.PASS and "sent to Mozilla for suggestions (browser default in some countries)" in \
        ev(o)["Firefox profile abcd.default-release"]
    host = make_host(tmp_path / "zen")
    firefox(host.home, root=".zen")
    o = detect(cat, "br.ad_features", make_scan(host))      # Zen ships search suggestions and Suggest off
    assert o.status is Status.PASS and "search suggestions" not in ev(o)["Zen profile abcd.default-release"]


def test_history_brave_clears_on_exit_and_chromium_keeps_90_days(cat, tmp_path):
    host = make_host(tmp_path)
    chrome(host.home, root=".config/BraveSoftware/Brave-Browser", prefs={"browser": {"clear_data": {
        "browsing_history_on_exit": True, "cookies_on_exit": True}}})
    o = detect(cat, "br.history_retention", make_scan(host))
    assert o.status is Status.PASS and ev(o)["Brave, Default"].startswith("history, cookies and site data cleared")
    chrome(host.home)
    o = detect(cat, "br.history_retention", make_scan(host))
    assert o.status is Status.FAIL and ev(o)["Google Chrome, Default"] == \
        "history kept for 90 days, cookies and site data until they expire"
    assert "kept indefinitely" not in o.summary


@pytest.mark.parametrize("ext_id, name, status", [
    ("adguardadblocker@adguard.com", "AdGuard AdBlocker", Status.PASS),
    ("firefox@ghostery.com", "Ghostery Tracker & Ad Blocker", Status.PASS),
    ("{d10d0bf8-f5b5-c8b4-a8b2-2b3a1b6b0cc0}", "Adblock Plus - free ad blocker", Status.WARN),
    ("x@y", "Some Other Helper", Status.FAIL),
])
def test_other_blockers_are_named_not_called_none(cat, tmp_path, ext_id, name, status):
    host = machine(tmp_path, default="firefox.desktop", files={"/usr/share/applications/firefox.desktop": entry("Firefox")})
    firefox(host.home, extensions=[{"id": ext_id, "type": "extension", "active": True, "location": "app-profile",
                                    "defaultLocale": {"name": name}, "userPermissions": {"origins": ["<all_urls>"]}}])
    o = detect(cat, "br.content_blocking", make_scan(host))
    assert o.status is status, o.summary
    assert "blocks no ads" not in o.summary
