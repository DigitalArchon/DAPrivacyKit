"""Telemetry and phone-home (tel.*)."""

from __future__ import annotations

import fnmatch
import posixpath
import re
import tomllib
import urllib.parse
from pathlib import Path
from typing import Any

from .. import ini
from ..host import FormatChanged, NoAnswer, Unreadable
from ..model import Evidence, Note, Outcome
from . import Check, Scan, register
from ._dnf import ADDRESSES, dnf_settings
from ._util import (absent, children, chromium_dirs, chromium_profiles, failed, firefox_prefs,
                    format_changed_note, installed, mozilla_profiles, passed, read_settings, read_text, sqlite_count, systemctl_state,
                    unknown, warned)


def toml_flag(text: str | None, key: str) -> bool | None:
    """A top-level true or false of a TOML file as its program reads it (Go's toml: by the key's name, else whatever its
    case): False when the file or the key isn't there, None when it isn't TOML or the value isn't a boolean, which the
    program refuses."""
    if text is None:
        return False
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError):
        return None
    value = data.get(key, next((v for k, v in data.items() if k.casefold() == key), False))
    return value if isinstance(value, bool) else None


def ubuntu_insights(scan: Scan) -> tuple[bool | None, str]:
    """(whether Ubuntu Insights sends a report about this computer, None when that couldn't be told; how, in words),
    from its consent files (one per source; the platform's is linux) and the opt-out for every account, which decides
    over them (internal/consent and internal/systemconfig, read at 1.0.1)."""
    host = scan.host
    try:
        opted_out = toml_flag(host.read_sys("/etc/ubuntu-insights/system-config.toml"), "system_opt_out")
    except Unreadable:
        opted_out = None
    if opted_out:
        return False, "off for every account (system opt-out)"
    consents: dict[str, bool | None] = {}
    for f in children(scan.paths.config_home / "ubuntu-insights"):
        if f.name.endswith("-consent.toml"):
            try:
                consents[f.name.removesuffix("-consent.toml")] = toml_flag(host.read_file(f), "consent_state")
            except Unreadable:
                consents[f.name.removesuffix("-consent.toml")] = None
    given = sorted(k for k, v in consents.items() if v)
    unsure = sorted(k for k, v in consents.items() if v is None)
    if given and opted_out is False:
        return True, f"consent given ({', '.join(given)})"
    if given:
        return None, f"consent given ({', '.join(given)}); whether every account is opted out couldn't be read"
    if unsure:
        return None, f"couldn't be told: its consent file isn't readable, or not as the app knows it ({', '.join(unsure)})"
    return False, "no consent given: it sends nothing about this computer, only that it has none"


@register
class CrashReporters(Check):
    id = "tel.crash_reporters"

    def detect(self, scan: Scan) -> Outcome:
        host = scan.host
        on, ev = [], []
        apport = host.read_sys("/etc/default/apport")
        if apport is not None:
            # masked, or removed with its settings left behind, it collects nothing
            enabled = re.search(r"^enabled\s*=\s*1", apport, re.M) and systemctl_state(host, "is-enabled", "apport") \
                not in ("disabled", "masked", "masked-runtime", "not-found")
            ev.append(Evidence.val("apport", "on" if enabled else "off"))
            if enabled:
                on.append("apport")
        if systemctl_state(host, "is-enabled", "whoopsie") == "enabled":
            on.append("whoopsie (uploads Ubuntu crash reports)")
            ev.append(Evidence.val("whoopsie", "enabled"))
        if systemctl_state(host, "is-enabled", "abrtd") == "enabled":
            conf = ini.parse(host.read_sys("/etc/abrt/abrt.conf") or "")
            auto = ini.truthy(ini.get(conf, (), "AutoreportingEnabled"))
            on.append("ABRT" + (" (reports automatically)" if auto else ""))
            ev.append(Evidence.val("ABRT", "enabled, " + ("reports automatically" if auto else "asks before reporting")))
        popcon = host.read_sys("/etc/popularity-contest.conf")
        if popcon and re.search(r'^PARTICIPATE\s*=\s*"?yes', popcon, re.M):
            on.append("popularity-contest")
            ev.append(Evidence.val("popularity-contest", "participating"))
        # Arch's pkgstats: its package links its timer into timers.target.wants (static: it can't be disabled, only
        # masked), and it sends the list of installed packages and the mirror (pkgstats submit --dump-json, tested)
        if host.sys_path("/usr/lib/systemd/system/pkgstats.timer").exists() and \
                systemctl_state(host, "is-enabled", "pkgstats.timer") not in ("masked", "masked-runtime"):
            on.append("pkgstats (sends the packages you have installed)")
            ev.append(Evidence.val("pkgstats", "on: sends the list of installed packages every week"))
        # Ubuntu's motd-news fetches news from motd.ubuntu.com, sending the release, kernel, processor, uptime and cloud
        # in its request; Mint ships the script empty
        motd = host.read_sys("/etc/default/motd-news") or ""
        script = host.read_sys("/etc/update-motd.d/50-motd-news") or ""
        if re.search(r"^\s*ENABLED\s*=\s*1\s*$", motd, re.M) and \
                len([ln for ln in script.splitlines() if ln.strip() and not ln.startswith("#")]) > 1:
            on.append("motd-news (sends details of this computer to Ubuntu)")
            ev.append(Evidence.val("motd-news", "on"))
        # Ubuntu Insights (ubuntu-report's successor; Ubuntu 26.04 ships 0.9.3 with user timers that collect a report
        # about this computer and upload it): sent only with consent; without it only that there is none
        unsure = False
        insights = installed(host, "ubuntu-insights") or \
            host.sys_path("/usr/lib/systemd/user/ubuntu-insights-upload.timer").exists()
        if insights:
            sends, how = ubuntu_insights(scan)
            unsure = sends is None
            ev.append(Evidence.val("Ubuntu Insights", how))
            if sends:
                on.append("Ubuntu Insights (sends a report about this computer to Ubuntu)")
        notes = []
        if scan.context.desktop.is_kde:
            notes.append(Note("info", "KDE's own reporting", "DrKonqi asks before sending a crash report; Plasma's "
                              "user feedback has its own check.", ("tel.kde_feedback",)))
        if unsure:
            notes.append(Note("limitation", "Whether Ubuntu Insights reports couldn't be told",
                              "Its settings couldn't be read, or aren't as the app knows them. ubuntu-insights consent says "
                              "whether it has your consent, and ubuntu-insights consent -s false takes it back."))
        if on:
            return failed(f"Crash or usage reporting is on: {', '.join(on)}.", *ev, notes=notes, partial=unsure)
        if unsure:
            return unknown("Whether Ubuntu Insights may send a report about this computer couldn't be told; none of the "
                           "others the app knows is reporting.", *ev, notes=notes)
        return passed("None of the crash reporters and usage surveys the app knows is reporting.", *ev, notes=notes)


def wifi_adapters(scan: Scan) -> bool | None:
    """Whether this computer has a Wi-Fi adapter (a network interface with a wireless or phy80211 entry in /sys);
    None when /sys/class/net can't be read."""
    net = scan.host.sys_path("/sys/class/net")
    if not net.is_dir():
        return None
    return any((d / "wireless").exists() or (d / "phy80211").exists() for d in children(net))


GEOCLUE_IP_SOURCE = (2, 8)      # the [ip] source of its own, on by default (before: part of the Wi-Fi source's lookup)


def geoclue_online(scan: Scan, conf: dict) -> tuple[list[str], bool]:
    """(the sources that ask an online service, in words; whether one's state couldn't be told) from GeoClue's merged
    settings: [wifi] (nearby networks, and before 2.8 the address too), [3g] (mobile network cells, sent to the same
    service, with a modem), and from 2.8 [ip] (the address: ichnaea, gmaps or reallyfreegeoip). A source enabled with
    no url uses the one its build was made with (BeaconDB since 2.8; none in 2.7.2, which then turns them off in the
    file it ships)."""
    on, unsure = [], False
    host_of = lambda u: re.sub(r"^\w+://([^/]+).*", r"\1", u)  # noqa: E731
    url = ini.get(conf, "wifi", "url") or ""
    if ini.truthy(ini.get(conf, "wifi", "enable")):
        on.append("Wi-Fi networks nearby" + (f", via {host_of(url)}" if url else ""))
    if ini.truthy(ini.get(conf, "3g", "enable")):
        on.append("mobile network cells (with a mobile broadband modem)")
    if ("ip",) in conf:
        if ini.truthy(ini.get(conf, "ip", "enable")):
            method = (ini.get(conf, "ip", "method") or "ichnaea").strip()
            on.append(f"this computer's address ({ {'gmaps': 'Google', 'reallyfreegeoip': 'reallyfreegeoip.org'}.get(method, method) })")
    else:
        inst = scan.installed_apps().get("geoclue")
        # from 2.8 a missing [ip] section is the source's own default, which the file shipped doesn't say
        unsure = inst is None or inst.version[:2] >= GEOCLUE_IP_SOURCE
    return on, unsure


@register
class Location(Check):
    id = "tel.location"

    def detect(self, scan: Scan) -> Outcome:
        host = scan.host
        ev: list[Evidence] = []
        online: list[str] = []
        unsure = False
        conf_text = host.read_sys("/etc/geoclue/geoclue.conf")
        if conf_text is not None:
            # GeoClue 2.7+ reads conf.d after it, in name order, later files winning
            layers = [ini.parse(conf_text)]
            for p in children(host.sys_path("/etc/geoclue/conf.d")):
                text = host.read_sys(f"/etc/geoclue/conf.d/{p.name}") if p.suffix == ".conf" else None
                if text:
                    layers.append(ini.parse(text))
            conf = ini.merge(*layers)
            online, unsure = geoclue_online(scan, conf)
            ev.append(Evidence.val("GeoClue's online lookups", "; ".join(online) if online else
                                   "the address lookup couldn't be told ([ip] isn't in its settings)" if unsure else
                                   "off (Wi-Fi, address and mobile network sources)"))
        # the Wi-Fi networks and mobile cells place the computer to the street; the address lookup alone gives apps
        # a rough location (the town), from what every website sees anyway, as the remedy says of the fix
        precise = [s for s in online if not s.startswith("this computer's address")]
        by_address = [s for s in online if s.startswith("this computer's address")]
        # what the lookup sends: GeoClue asks with the Wi-Fi networks it sees, and the service always has the address
        # the request comes from; with no Wi-Fi adapter that address is all (it looks the location up by it)
        adapters = wifi_adapters(scan)
        what = ("nearby Wi-Fi networks and this computer's internet address" if adapters is not False else
                "this computer's internet address (it has no Wi-Fi adapter, so no networks)")
        if precise and not any(s.startswith("Wi-Fi") for s in precise):
            what = "the mobile network cells nearby and this computer's internet address"
        if scan.context.desktop.is_gnome:
            on = scan.gnome.gsettings("org.gnome.system.location", "enabled")
            if on is None:
                return unknown("Couldn't read GNOME's location setting.", *ev)
            ev.insert(0, Evidence.val("GNOME location services", on))
            if on:
                return failed(f"Location services are on: apps that ask send {what} to an online lookup service.", *ev)
            return passed("Location services are off.", *ev)
        if conf_text is None:
            return absent("GeoClue (location services) isn't installed.")
        if precise:
            return warned(f"Apps can ask GeoClue for your location, which sends {what} to an online lookup service. "
                          "This desktop has no central switch for it.", *ev)
        if by_address:
            service = by_address[0].split("(")[-1].rstrip(")")
            return passed("GeoClue's Wi-Fi and mobile network lookups are off: apps get no more than a rough location, "
                          "from your internet address.", *ev, notes=[Note(
                              "risk", "Its address lookup is on",
                              f"GeoClue still looks this computer's internet address up ({service}) for apps that ask: "
                              "that gives them a rough location, the town, and tells the lookup service your address, "
                              "as any website you visit sees it. [ip] enable=false in GeoClue's settings turns it off "
                              "too.")])
        if unsure:
            return passed("GeoClue's Wi-Fi and mobile network lookups are off.", *ev, notes=[Note(
                "limitation", "Its address lookup", "Whether GeoClue looks this computer's internet address up online "
                "(a rough location) isn't known: its settings have no [ip] section, the address source of GeoClue 2.8 "
                "and later.")])
        return passed("GeoClue's online lookups are off: Wi-Fi networks, this computer's address and mobile network "
                      "cells.", *ev)


def mozilla_telemetry_apps() -> tuple[str, ...]:
    """The Firefox-family browsers the checks read (browsers.yaml's registry), and Thunderbird."""
    from ..browsers import family_names
    return (*family_names("mozilla"), "Thunderbird")


def mozilla_telemetry_on(app: str, prefs: dict, policies: dict, unsure: list[str] | None = None) -> dict[str, str]:
    """{the pref that turns it off: what it is} for each kind of telemetry on in a Firefox-family profile (the guide
    sets those prefs to false, and only those). Each browser as it ships (browsers.yaml defaults: LibreWolf, Zen,
    Waterfox and Floorp have telemetry and studies off); Thunderbird with them on. `policies` are those its browser
    obeys (Firefox's native install and Snap: ff_policies). A default the app doesn't know goes in `unsure`."""
    from ..browsers import UNKNOWN, load
    data = load()
    b = data.by_folder(app)

    def value(key):
        if key in prefs:
            return prefs[key]
        return data.default(b.id, key) if b is not None else True

    # Thunderbird runs no studies
    policy = policies if app != "Thunderbird" else {}
    out = {}
    checks = [("datareporting.healthreport.uploadEnabled", "telemetry", "DisableTelemetry")]
    if app != "Thunderbird":
        checks.append(("app.shield.optoutstudies.enabled", "studies", "DisableFirefoxStudies"))
    if app == "Firefox":
        # the daily usage ping, a separate switch (on by default in Firefox 157, greprefs.js; the DisableTelemetry
        # policy locks it off too, its Policies.sys.mjs). The forks' builds send no ping of Mozilla's: Zen keeps the
        # pref, with telemetry locked off
        checks.append(("datareporting.usage.uploadEnabled", "the daily usage ping", "DisableTelemetry"))
    for key, what, policy_name in checks:
        if policy.get(policy_name):
            continue
        v = value(key)
        if v is True:
            out[key] = what
        elif v is UNKNOWN and unsure is not None:
            unsure.append(what)
    return out


def _in_local_state(file: Path, state: dict | None, *keys: str) -> bool | None:
    """What a Chromium-family browser's Local State says of a setting: on, off, or None where it says nothing. FormatChanged for
    anything else, and for a file that isn't one (`state` None): that is said of this setting alone, and hides no other."""
    at: Any = state
    for n, key in enumerate(keys, 1):
        if state is not None and key not in at:
            return None
        if state is None or not isinstance(at[key], bool if n == len(keys) else dict):
            raise FormatChanged(file, f"{'.'.join(keys)} isn't kept as this version knows it")
        at = at[key]
    return at


@register
class BrowserTelemetry(Check):
    id = "tel.browser_telemetry"

    def detect(self, scan: Scan) -> Outcome:
        from .browser import chromium_policy, coverage, ff_policies
        host, ev, on, unsure = scan.host, [], [], []
        firefox = mozilla_profiles(host, scan.paths, mozilla_telemetry_apps())
        chromium = [(d, chromium_profiles(d)) for d in chromium_dirs(scan.paths)]
        # an installed browser the app doesn't know, or one not used yet, is said, as the profile checks do
        notes, unread, _ = coverage(scan, firefox, chromium)
        changed = False                                     # a setting of any of them that couldn't be told
        for p in firefox:
            open_question: list[str] = []
            what = list(mozilla_telemetry_on(p.app, firefox_prefs(host, p.path), ff_policies(scan, p),
                                             open_question).values())
            ev.append(Evidence.val(p.label, ", ".join(what) + " on" if what else "off" if not open_question else
                                   f"couldn't tell ({', '.join(open_question)}: its default isn't known)"))
            if what:
                on.append(p.app)
            elif open_question:
                unsure.append(p.label)
        for d, _ in chromium:
            policy = chromium_policy(scan, d)               # a Flatpak or Snap doesn't read /etc's
            what, not_known, odd = [], [], None
            try:
                state = read_settings(host, d.root.path / "Local State")
            except FormatChanged as e:
                state, odd = {}, e
            unread_all, local = odd is not None, d.root.path / "Local State"
            reports = "usage statistics and crash reports"
            if policy.get("MetricsReportingEnabled") is not False:
                try:
                    if _in_local_state(local, None if unread_all else state, "user_experience_metrics", "reporting_enabled"):
                        what.append(reports)
                except FormatChanged as e:
                    not_known.append(reports)
                    odd = odd or e
            if d.browser.startswith("Brave"):
                # both are on unless turned off in Brave Browser, or by its policy (which the guide offers): the policy
                # wins over the profile's own switch. Brave Origin's P3A is off by default (p3a_service.cc registers
                # kP3AEnabled as !IS_BRAVE_ORIGIN_BRANDED, 1.101): a profile that never set it reads as off there.
                for label, keys, name in (("P3A analytics", ("p3a", "enabled"), "BraveP3AEnabled"),
                                          ("daily usage ping", ("stats", "reporting_enabled"), "BraveStatsPingEnabled")):
                    if policy.get(name) is False:
                        continue
                    try:
                        v = _in_local_state(local, None if unread_all else state, "brave", *keys)
                    except FormatChanged as e:
                        not_known.append(label)
                        odd = odd or e
                        continue
                    if v is True or (v is None and d.browser == "Brave"):
                        what.append(label)
                    elif v is None and name == "BraveP3AEnabled" and d.browser.startswith("Brave Origin"):
                        pass                                          # off by default in Brave Origin
                    elif v is None:
                        not_known.append(label)
                        ev.append(Evidence.val(f"{d.label} {label}", "browser default (not confirmed for this edition)"))
            why = "its settings aren't kept as this version knows them" if odd else "its default isn't known"
            untold = f"couldn't tell ({', '.join(not_known)}: {why})"
            ev.append(Evidence.val(d.label, "; ".join([", ".join(what) + " on", *([untold] if odd else [])]) if what else
                                   "off" if not not_known else untold))
            if odd:
                changed |= bool(not_known)                  # (nothing is where a policy decides it all)
                notes.append(format_changed_note(host, odd))
            if what:
                on.append(d.browser)
            elif not_known:
                unsure.append(d.label)
        if not ev:
            return absent("No Firefox or Chromium-based browser profiles were found.", notes=notes) if not unread else \
                unknown("Couldn't check the installed browser: the app doesn't know where it keeps its settings.",
                        notes=notes)
        if on:
            return failed(f"Browser telemetry is on: {', '.join(sorted(set(on)))}.", *ev, notes=notes, partial=unread or changed)
        if unsure:
            return unknown(f"Couldn't tell whether {', '.join(unsure)} send{'s' if len(unsure) == 1 else ''} "
                           "telemetry.", *ev, notes=notes)
        return passed("Browser telemetry is off.", *ev, notes=notes, partial=unread)


# ------------------------------------------------------------------ developer tools

VSCODE_DIRS = ("Code/User", "Code - Insiders/User", "Code - OSS/User")
# program -> (variable, what it is, the value that opts out)
TELEMETRY_OPT_OUTS = {
    "dotnet": ("DOTNET_CLI_TELEMETRY_OPTOUT", ".NET SDK", "1"),
    "brew": ("HOMEBREW_NO_ANALYTICS", "Homebrew", "1"),
    "pwsh": ("POWERSHELL_TELEMETRY_OPTOUT", "PowerShell", "1"),
    "next": ("NEXT_TELEMETRY_DISABLED", "Next.js", "1"),
    "terraform": ("CHECKPOINT_DISABLE", "Terraform (HashiCorp checkpoint)", "1"),
    "vault": ("CHECKPOINT_DISABLE", "Vault (HashiCorp checkpoint)", "1"),
    "packer": ("CHECKPOINT_DISABLE", "Packer (HashiCorp checkpoint)", "1"),
    "az": ("AZURE_CORE_COLLECT_TELEMETRY", "Azure CLI", "0"),
    "sam": ("SAM_CLI_TELEMETRY", "AWS SAM CLI", "0"),
    "gatsby": ("GATSBY_TELEMETRY_DISABLED", "Gatsby", "1"),
    "nuxt": ("NUXT_TELEMETRY_DISABLED", "Nuxt", "1"),
    "nuxi": ("NUXT_TELEMETRY_DISABLED", "Nuxt", "1"),
    "astro": ("ASTRO_TELEMETRY_DISABLED", "Astro", "1"),
    "stripe": ("STRIPE_CLI_TELEMETRY_OPTOUT", "Stripe CLI", "1"),
    "ng": ("NG_CLI_ANALYTICS", "Angular CLI", "false"),
}
JETBRAINS_DIR = "JetBrains"
COPILOT = re.compile(r"^github\.copilot(-chat)?-", re.I)


def devtool_present(host, prog: str) -> bool:
    """Whether a developer tool whose telemetry an opt-out covers is here. dotnet is also the runtime's host alone
    (dotnet-host, which Pinta pulls in: Omarchy), which sends nothing: the telemetry is the SDK's, so it counts only
    with an SDK (`dotnet --list-sdks` lists none there)."""
    if not installed(host, prog):
        return False
    if prog == "dotnet":
        r = host.run("dotnet", "--list-sdks")
        return r.ok and bool(r.stdout.strip())
    return True


def opted_out(env: dict[str, str], var: str, value: str) -> bool:
    v = env.get(var, "").strip().lower()
    return v == value or (value == "1" and v in ("true", "yes"))


def jetbrains_stats(scan: Scan) -> list[tuple[str, bool | None]]:
    """(product directory, usage statistics allowed) for each JetBrains IDE configuration.
    VERIFY: the layout of options/usage.statistics.xml."""
    out: list[tuple[str, bool | None]] = []
    for loc in scan.paths.config(JETBRAINS_DIR, all_flatpaks=True):
        for product in children(loc.path):
            f = product / "options" / "usage.statistics.xml"
            text = read_text(scan.host, f)
            if text is None:
                if (product / "options").is_dir():
                    out.append((product.name, None))
                continue
            m = re.search(r'name="allowed"\s+value="(true|false)"', text)
            out.append((product.name, None if not m else m.group(1) == "true"))
    return out


# Since VS Code 1.116 Copilot Chat ships inside it (resources/app/extensions/copilot; its release notes: "GitHub Copilot
# is now built-in"), so it is there without any extension in ~/.vscode/extensions. Microsoft's builds, where they install:
# the .deb and .rpm, the AUR's visual-studio-code-bin, the Snap, the Flatpak (its extra data). VSCodium takes it out.
COPILOT_BUILTIN = ("/usr/share/code", "/usr/share/code-insiders", "/opt/visual-studio-code",
                   "/snap/code/current/usr/share/code")
COPILOT_BUILTIN_FLATPAK = "com.visualstudio.code/current/active/files/extra/vscode"


def copilot_installed(scan: Scan) -> str:
    """"extension" (GitHub Copilot installed in a profile's extensions), "built in" (a VS Code that carries it, 1.116 and
    later), or "" for neither."""
    for loc in scan.paths.dotdir(".vscode", flatpak=["com.visualstudio.code"], snap=["code"]) \
            + scan.paths.dotdir(".vscode-oss") + scan.paths.dotdir(".vscodium"):
        if any(COPILOT.match(p.name) for p in children(loc.path / "extensions")):
            return "extension"
    installs = [scan.host.sys_path(d) for d in COPILOT_BUILTIN]
    installs += [apps / COPILOT_BUILTIN_FLATPAK for apps in (scan.host.sys_path("/var/lib/flatpak/app"),
                                                             scan.paths.data_home / "flatpak/app")]
    if any((d / "resources/app/extensions/copilot/package.json").is_file() for d in installs):
        return "built in"
    return ""
_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Z_][A-Z0-9_]*)\s*=\s*['\"]?([^'\"\s#]*)", re.M)


def configured_env(scan: Scan) -> dict[str, str]:
    """Environment variables set for the session or in the usual places a user sets them: the user's own session, never
    this process's, in which the seal has set opt-outs of its own (Host.user_environ)."""
    out = dict(scan.host.user_environ())
    files = [p for p in children(scan.paths.config_home / "environment.d") if p.suffix == ".conf"]
    files += [scan.host.home / f for f in (".profile", ".bashrc", ".bash_profile", ".zshrc", ".zshenv")]
    for f in files:
        for k, v in _ENV_LINE.findall(read_text(scan.host, f) or ""):
            out.setdefault(k, v)
    return out


@register
class Devtools(Check):
    id = "tel.devtools"

    def detect(self, scan: Scan) -> Outcome:
        host, ev, on, ai_off = scan.host, [], [], []
        odd: list[FormatChanged] = []
        for rel in VSCODE_DIRS:
            for loc in scan.paths.config(rel, flatpak=["com.visualstudio.code"], snap=["code"]):
                try:
                    settings = read_settings(host, loc.path / "settings.json", comments=True)
                except FormatChanged as e:
                    odd.append(e)
                    ai_off.append(False)
                    ev.append(Evidence.val(f"VS Code telemetry ({host.display(loc.path)})", "couldn't be told: its settings couldn't be read"))
                    continue
                ai_off.append(settings.get("chat.disableAIFeatures") is True)
                level = settings.get("telemetry.telemetryLevel")
                level = level if isinstance(level, str) else None       # VS Code takes no other for a level
                if level is None and settings.get("telemetry.enableTelemetry") is False:
                    level = "off"
                ev.append(Evidence.val(f"VS Code telemetry ({host.display(loc.path)})", level or "all (default)"))
                if level != "off":
                    on.append("VS Code")
        env = configured_env(scan)
        for prog, (var, label, value) in TELEMETRY_OPT_OUTS.items():
            if devtool_present(host, prog):
                out = opted_out(env, var, value)
                ev.append(Evidence.val(label, f"{var}={value} {'set' if out else 'not set'}"))
                if not out:
                    on.append(label)
        for product, allowed in jetbrains_stats(scan):
            ev.append(Evidence.val(f"JetBrains {product} usage statistics",
                                   "off" if allowed is False else "on" if allowed else "not decided (asked at first run)"))
            if allowed:
                on.append(f"JetBrains {product}")
        if env.get("DO_NOT_TRACK") == "1":
            ev.append(Evidence.val("DO_NOT_TRACK", "1"))
        notes = []
        copilot = copilot_installed(scan)
        if copilot and ai_off and all(ai_off):
            ev.append(Evidence.val("GitHub Copilot", f"{copilot}, turned off (chat.disableAIFeatures)"))
        elif copilot:
            ev.append(Evidence.val("GitHub Copilot", "built into VS Code" if copilot == "built in" else "installed"))
            notes.append(Note("info", "An AI assistant sends your code to its service",
                              ("GitHub Copilot is part of VS Code since version 1.116, with no extension to install. "
                               if copilot == "built in" else "") +
                              "Once you sign in to it with a GitHub account, it sends the code around the cursor, and "
                              "with chat whole files, to GitHub's servers as you work. To keep it from ever doing so, "
                              "turn on Disable AI Features in VS Code's settings (\"chat.disableAIFeatures\": true); or "
                              "keep it disabled in projects whose code shouldn't leave the machine (its status bar menu, "
                              "per workspace)."))
        if not ev:
            return absent("No developer tools with telemetry were found.")
        notes += [format_changed_note(host, e) for e in odd[:5]]
        if on:
            return failed(f"Developer tools send telemetry: {', '.join(dict.fromkeys(on))}.", *ev, notes=notes, partial=bool(odd))
        if odd:
            return unknown("Couldn't tell whether VS Code sends telemetry: its settings couldn't be read.", *ev, notes=notes)
        return passed("The developer tools the app knows have their telemetry off.", *ev, notes=notes)


# ------------------------------------------------------------------ package repositories

def dnf_addresses(scan: Scan, unread: list[str]) -> tuple[list[str], list[tuple[str, str, str, str]]]:
    """DNF's repository files, and where its enabled repositories are fetched from: (the file that sets it, the
    repository's id, baseurl | mirrorlist | metalink, the address or addresses), overrides applied."""
    conf = dnf_settings(scan)
    unread += conf.unread
    return conf.files, [(s.path, repo.id, key, s.value) for repo in conf.repositories.values() if repo.enabled
                        for key in ADDRESSES if (s := repo.settings.get(key)) is not None and s.value]


def _repo_files(scan: Scan, unread: list[str] | None = None) -> list[tuple[str, str]]:
    """(path, text) of package repository definitions: DNF's hold only the addresses in use, each in the file that sets
    it. `unread` is given those that couldn't be read."""
    host = scan.host
    out: list[tuple[str, str]] = []
    unread = [] if unread is None else unread

    def read(path: str) -> str | None:
        try:
            return host.read_sys(path)
        except Unreadable:
            unread.append(path)
            return None

    files, addresses = dnf_addresses(scan, unread)
    texts = dict.fromkeys(files, "")
    for path, repo, key, value in addresses:
        texts[path] = texts.get(path, "") + f"[{repo}]\n{key}={value}\n"
    out += texts.items()
    for d, suffixes in (("/etc/apt/sources.list.d", (".list", ".sources")), ("/etc/zypp/repos.d", (".repo",))):
        for f in children(host.sys_path(d)):
            if f.suffix in suffixes:
                out.append((f"{d}/{f.name}", read(f"{d}/{f.name}") or ""))
    # pacman.conf too: a repository can name its Server = there, without a mirrorlist
    for name in ("/etc/apt/sources.list", "/etc/pacman.d/mirrorlist", "/etc/pacman.conf"):
        text = read(name)
        if text is not None:
            out.append((name, text))
    # and the other mirror lists its sections include: CachyOS's cachyos-*-mirrorlist, chaotic-mirrorlist,
    # EndeavourOS's endeavouros-mirrorlist (a commented-out section's Include is commented out with it)
    pacman = next((text for name, text in out if name == "/etc/pacman.conf"), "")
    for name in _pacman_includes(host, pacman):
        text = read(name) if all(name != p for p, _ in out) else None
        if text is not None:
            out.append((name, text))
    return out


def _pacman_includes(host, text: str) -> list[str]:
    """The files pacman.conf's Include lines name in /etc/pacman.d, a glob's matches there in their order, as pacman
    reads them."""
    out = []
    for m in re.finditer(r"^[ \t]*Include[ \t]*=[ \t]*(\S+)", text, re.M):
        path = posixpath.normpath(m.group(1))
        if not path.startswith("/etc/pacman.d/"):
            continue
        if any(c in path for c in "*?["):
            folder, pattern = posixpath.split(path)
            out += [f"{folder}/{f.name}" for f in children(host.sys_path(folder))
                    if fnmatch.fnmatchcase(f.name, pattern)]
        else:
            out.append(path)
    return list(dict.fromkeys(out))


# the lines that name a mirror: apt's one-line deb entries, deb822's URIs: (several addresses on one line; [ \t] only,
# since \s crossed into the next lines and found only a file's last address: Ubuntu's ubuntu.sources has two), dnf's and
# zypper's baseurl=, pacman's Server =
_SOURCE_LINE = re.compile(r"^[ \t]*(?:deb(?:-src)?(?:[ \t]+\[[^\]\n]*\])?[ \t]+(?P<one>\S+)|URIs:[ \t]*(?P<many>[^\n]*)"
                          r"|baseurl[ \t]*=[ \t]*(?P<base>[^\n]*)|Server[ \t]*=[ \t]*(?P<server>\S+))", re.M | re.I)
# apt's mirror:// fetches its list of mirrors over plain HTTP (apt-transport-mirror(1)); mirror+https:// doesn't
_HTTP_HOST = re.compile(r"(?:\bhttp|(?<![\w+])mirror)://([^\s/]+)", re.I)
# mirrors with no HTTPS at all (port 443 refused or timing out): never offered a switch to https
NO_HTTPS = frozenset({"packages.linuxmint.com"})


_OFF = r"(?:0|no|false|off|without|disable)"         # what apt's StringToBool and dnf read as off


def _parts_in_use(text: str) -> list[str]:
    """The parts of a repository file in use: a deb822 stanza with "Enabled: no" (or false, off), or a dnf or zypper
    section with enabled=0 (or false, no), is never contacted, and is left out. A deb822 field folded onto the lines
    after it (each starting with a space) is joined back, so its second address is found too."""
    if re.search(r"^\s*\[", text, re.M):                     # sections: dnf's and zypper's .repo, pacman.conf
        return [p for p in re.split(r"(?m)^(?=\s*\[)", text)
                if not re.search(rf"^\s*enabled\s*=\s*{_OFF}\s*$", p, re.M | re.I)]
    stanzas = re.split(r"\n[ \t]*\n", text)
    if re.search(r"^[A-Za-z-]+:", text, re.M):                # deb822: continuation lines joined to their field
        stanzas = [re.sub(r"\n[ \t]+(?=\S)", " ", st) for st in stanzas]
    return [st for st in stanzas if not re.search(rf"^Enabled:[ \t]*{_OFF}[ \t]*$", st, re.M | re.I)]


def http_hosts(text: str) -> list[str]:
    """The hosts of every plain-HTTP mirror a repository file names (comments and disabled sources left out). An onion
    service's is no plain HTTP (apt's tor+http://….onion, Debian's onion mirrors): Tor encrypts it end to end."""
    out = []
    for part in _parts_in_use(text):
        for m in _SOURCE_LINE.finditer(part):
            out += [h for h in _HTTP_HOST.findall(" ".join(v for v in m.groupdict().values() if v))
                    if not h.rsplit("@", 1)[-1].split(":")[0].lower().rstrip(".").endswith(".onion")]
    return out


# dnf's and zypper's lists of mirrors: fetched over HTTPS, a metalink or mirrorlist still hands out plain-HTTP mirrors
# unless it is asked for HTTPS ones only (MirrorManager's protocol=https: Fedora's own metalink lists 43 plain-HTTP
# mirrors of 120 without it, none with it, 2026-11-12); dnf downloads from those it is given
_MIRROR_LIST = re.compile(r"^[ \t]*(metalink|mirrorlist)[ \t]*=[ \t]*(\S+)", re.M | re.I)


def mirror_lists_unsure(text: str) -> list[str]:
    """The hosts of the HTTPS metalink and mirrorlist lines (repositories in use) that don't ask for HTTPS mirrors
    only (no protocol=https among their parameters): the mirrors they hand out may be plain HTTP. One fetched over
    plain HTTP itself is http_hosts'."""
    out = []
    for part in _parts_in_use(text):
        for m in _MIRROR_LIST.finditer(part):
            url = m.group(2)
            if not url.lower().startswith("https://"):
                continue
            params = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            protocols = [p.lower() for v in params.get("protocol", []) for p in v.split(",")]
            if not protocols or any(p != "https" for p in protocols):
                out.append(urllib.parse.urlsplit(url).hostname or url)
    return out


@register
class HttpRepos(Check):
    id = "tel.http_repos"

    def detect(self, scan: Scan) -> Outcome:
        unread: list[str] = []
        files = _repo_files(scan, unread)
        if not files and not unread:
            return absent("No apt, dnf, zypper or pacman repositories were found.")
        hosts: dict[str, list[str]] = {}
        lists: dict[str, list[str]] = {}
        for path, text in files:
            for host in http_hosts(text) + [h for h in _mirror_list_http(text)]:
                hosts.setdefault(host, []).append(path)
            for host in mirror_lists_unsure(text):
                lists.setdefault(host, []).append(path)
        ev = [Evidence.val(h, ", ".join(sorted(set(p)))[:200]) for h, p in sorted(hosts.items())]
        ev += [Evidence.val(f"Mirror list from {h} (HTTP mirrors not ruled out)", ", ".join(sorted(set(p)))[:200])
               for h, p in sorted(lists.items())]
        if hosts:
            return failed(f"{len(hosts)} package mirror{'s are' if len(hosts) > 1 else ' is'} used over plain HTTP, so "
                          "the network can see which packages you install.", *ev, partial=bool(unread))
        if lists:
            n = sum(len(set(p)) for p in lists.values())
            return warned(f"Packages may come over plain HTTP: {n} repository file{'s' if n > 1 else ''} take mirrors "
                          "from a list that doesn't ask for HTTPS ones only, and such lists hand out plain-HTTP mirrors "
                          "too.", *ev, partial=bool(unread), notes=[Note("info", "Asking for HTTPS mirrors only",
                                                   "Fedora's and RPM Fusion's mirror lists hand out HTTPS mirrors only "
                                                   "when asked: &protocol=https at the end of the metalink= line. How "
                                                   "to… gives the command for each file.")])
        if unread:
            return unknown("Some package repository files couldn't be read, so whether all of them use HTTPS couldn't be "
                           "told.", *(Evidence.path("Couldn't be read", p) for p in unread[:5]))
        return passed("Package repositories, and the mirror lists they take mirrors from, are used over HTTPS.",
                      Evidence.count("Repository files", len(files)))


def _mirror_list_http(text: str) -> list[str]:
    """The hosts of metalink and mirrorlist lines fetched over plain HTTP themselves."""
    return [h for part in _parts_in_use(text) for m in _MIRROR_LIST.finditer(part)
            if m.group(2).lower().startswith("http://") for h in _HTTP_HOST.findall(m.group(2))]


@register
class Countme(Check):
    id = "tel.countme"

    def detect(self, scan: Scan) -> Outcome:
        conf = dnf_settings(scan)
        if not conf.files and not conf.unread:
            return absent("DNF isn't used on this system.")
        counting = []
        for repo in conf.repositories.values():
            countme = conf.effective(repo, "countme")
            if repo.enabled and countme is not None and ini.truthy(countme.value):
                counting.append(repo.id)
        if counting:
            return failed(f"DNF's weekly anonymous counter is on for {len(counting)} repositor"
                          f"{'ies' if len(counting) > 1 else 'y'}.", *(Evidence.val("countme=1", r) for r in counting[:10]),
                          partial=bool(conf.unread))
        if conf.unread:
            return unknown("Some of DNF's settings couldn't be read, so whether its weekly counter is on couldn't be told.",
                           *(Evidence.path("Couldn't be read", p) for p in conf.unread[:5]))
        return passed("DNF's countme is off.")


# ------------------------------------------------------------------ KDE user feedback

# KUserFeedback::Provider::TelemetryMode (kuserfeedback/provider.h), which Plasma's User Feedback page writes as is;
# Plasma's default is NoTelemetry. Tested on Plasma 6.7.5: 16 shows "Basic system information", 0 "Disabled".
NO_TELEMETRY = 0
FEEDBACK_LEVELS = {16: "basic system information", 32: "basic system information and usage statistics",
                   48: "detailed system information and basic usage statistics",
                   64: "detailed system information and usage statistics"}


@register
class KdeFeedback(Check):
    id = "tel.kde_feedback"

    def detect(self, scan: Scan) -> Outcome:
        rc = scan.paths.config_home / "PlasmaUserFeedback"
        if not scan.context.desktop.is_kde and not rc.is_file():
            return absent("Not a KDE Plasma session.")
        level = scan.kde.get("PlasmaUserFeedback", "Global", "FeedbackLevel")
        n = int(level) if level and level.strip().isdigit() else NO_TELEMETRY
        ev = [Evidence.val("FeedbackLevel", level if level else "not set (disabled)")]
        if n > NO_TELEMETRY:
            return failed(f"Plasma sends {FEEDBACK_LEVELS.get(n, 'usage and system statistics')} to KDE.", *ev)
        return passed("Plasma's user feedback is off.", *ev)


# ------------------------------------------------------------------ what leaves the machine by design

# (label, base, rel, flatpak id). MEGAsync keeps its data one folder further down than XDG says: its
# loadDataPath() adds "data/" to the data folder (~/.local/share/data/Mega Limited/MEGAsync, and in its Flatpak
# ~/.var/app/nz.mega.MEGAsync/data/data/...), in every version read (5.2.1, 6.6.2, 7.0.1)
SYNC_CLIENTS = (
    ("Nextcloud", "config", "Nextcloud", "com.nextcloud.desktopclient.nextcloud"),
    ("ownCloud", "config", "ownCloud", "com.owncloud.desktopclient"),
    ("Dropbox", "home", ".dropbox", "com.dropbox.Client"),
    ("Insync", "config", "Insync", None),
    ("MEGAsync", "data", "data/Mega Limited", "nz.mega.MEGAsync"),
    ("OneDrive (abraunegg)", "config", "onedrive", None),
    ("Google Drive (GNOME Online Accounts)", None, None, None),
)


@register
class CloudSync(Check):
    id = "tel.cloud_sync"

    def detect(self, scan: Scan) -> Outcome:
        from ..paths import Base
        host, ev, found = scan.host, [], []
        goa = ini.parse(read_text(host, scan.paths.config_home / "goa-1.0" / "accounts.conf") or "")
        providers: dict[str, int] = {}
        for group, keys in goa.items():
            if group and group[0].startswith("Account ") and keys.get("Provider"):
                providers[keys["Provider"]] = providers.get(keys["Provider"], 0) + 1
        if providers:
            found.append("GNOME Online Accounts")
            ev.append(Evidence.val("GNOME Online Accounts", ", ".join(f"{p} ({n})" for p, n in sorted(providers.items()))))
        kde = sqlite_count(scan.paths.config_home / "libaccounts-glib" / "accounts.db", "SELECT count(*) FROM Accounts")
        if kde:
            found.append("KDE online accounts")
            ev.append(Evidence.count("KDE online accounts", kde))
        for label, base, rel, fp in SYNC_CLIENTS:
            if base is None or rel is None:     # one with no folder of its own (both None)
                continue
            kind = {"config": Base.CONFIG, "data": Base.DATA, "home": Base.HOME}[base]
            for loc in scan.paths.locate(kind, rel, flatpak=[fp] if fp else []):
                found.append(label)
                ev.append(Evidence.val(label, "set up" + ("" if loc.install == "native" else f" ({loc.install})")))
        rclone = read_text(host, scan.paths.config_home / "rclone" / "rclone.conf") or ""
        remotes = len(re.findall(r"^\[[^\]]+\]", rclone, re.M))
        if remotes:
            found.append("rclone")
            ev.append(Evidence.count("rclone remotes", remotes))
        note = Note("info", "What this means",
                    "Each of these copies calendars, contacts, mail or whole folders to a provider, who can read "
                    "them unless the client encrypts end to end (Nextcloud's E2E folders, MEGA, rclone crypt). "
                    "It is a choice, not a fault; this lists it so it can be weighed.")
        if found:
            return warned(f"Data is synced to online services by {', '.join(dict.fromkeys(found))}.", *ev, notes=[note])
        return passed("No online accounts or sync clients were found.", notes=[note])


# (unit, how it counts as on, what it does, a user unit): what it does, not how often, which each distribution sets
# in its timer and changes between releases (Fedora 44's dnf-makecache.timer: OnUnitInactiveSec=3h, not hourly)
BACKGROUND_UNITS = (
    ("fwupd-refresh.timer", "is-enabled", "fwupd: fetches firmware metadata from LVFS (fwupd.org)", False),
    ("snapd.service", "is-active", "snapd: checks the Snap Store for updates several times a day", False),
    ("apt-daily.timer", "is-enabled", "apt: downloads package lists from the mirrors", False),
    ("dnf-makecache.timer", "is-enabled", "dnf: refreshes repository metadata from the mirrors", False),
    ("packagekit.service", "is-enabled", "PackageKit: refreshes package metadata for the software centre", False),
    # Arch and CachyOS, all on by default (seen on CachyOS and Omarchy): the keyring timer is static, linked in by its
    # package, so it counts while active; Arch-Update's is the user's own
    ("archlinux-keyring-wkd-sync.timer", "is-active",
     "archlinux-keyring: refreshes the packagers' signing keys from archlinux.org", False),
    ("cachyos-rate-mirrors.timer", "is-enabled", "cachyos-rate-mirrors: contacts every mirror to rank them by speed",
     False),
    ("arch-update.timer", "is-enabled", "Arch-Update: checks the mirrors (and the AUR and Flatpak, where used) for "
                                        "updates", True),
)


@register
class BackgroundCallers(Check):
    id = "tel.background_callers"

    def detect(self, scan: Scan) -> Outcome:
        host, ev = scan.host, []
        unread: dict[str, NoAnswer] = {}

        def is_so(verb: str, unit: str, user: bool = False) -> bool:
            try:
                return systemctl_state(host, verb, unit, user=user) in ("enabled", "active")
            except NoAnswer as e:                       # (the others are asked all the same: what is found counts)
                unread[unit] = e
                return False
        for unit, verb, text, user in BACKGROUND_UNITS:
            if is_so(verb, unit, user):
                ev.append(Evidence.val(text.split(":")[0], text.split(": ", 1)[1]))
        if is_so("is-active", "systemd-timesyncd"):
            conf = host.read_sys("/etc/systemd/timesyncd.conf") or ""
            m = re.search(r"^\s*NTP\s*=\s*(\S.*)$", conf, re.M)
            ev.append(Evidence.val("systemd-timesyncd: asks time servers", (m.group(1).strip()[:150] if m else
                                   "the distribution's default pool (from /usr/lib/systemd/timesyncd.conf)")))
        elif is_so("is-active", "chronyd") or is_so("is-active", "chrony"):
            conf = host.read_sys("/etc/chrony.conf") or host.read_sys("/etc/chrony/chrony.conf") or ""
            servers = re.findall(r"^\s*(?:pool|server)\s+(\S+)", conf, re.M)
            ev.append(Evidence.val("chrony: asks time servers", ", ".join(servers[:4]) or "the distribution's default"))
        note = Note("info", "Regular, ordinary contact",
                    "None of this sends anything about you beyond your address, and each has a job: firmware and "
                    "package updates, and the clock. They are listed so that what the machine does on its own "
                    "is known, not because they should be off.")
        notes = [note] if not unread else [Note("limitation", "Some couldn't be asked about", f"systemctl didn't say whether these run: {', '.join(unread)}."), note]
        if ev:
            n = len(ev)
            return warned(f"{n} service{'s contact' if n > 1 else ' contacts'} servers in the background on a schedule.",
                          *ev, notes=notes, partial=bool(unread))
        if unread:
            return unknown(f"Whether background services contact servers on a schedule isn't known: {next(iter(unread.values()))}.", notes=notes)
        return passed("None of the background services the app knows contacts servers on a schedule.", notes=[note])