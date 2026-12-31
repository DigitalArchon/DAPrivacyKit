"""Browsers (br.*). Firefox-family profiles come from profiles.ini, Chromium-family ones from each
browser's user data directory, native, Flatpak and Snap alike."""

from __future__ import annotations

import html
import os
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Collection, Literal, Mapping

from ..host import FormatChanged, Unreadable
from ..model import Evidence, Note, Outcome, Status
from . import Check, Scan, register
from ._util import (BrowserDir, MozProfile, Tally, absent, cant_read, children, chromium_dirs, chromium_policies,
                    chromium_profiles, dig, failed, firefox_policies, format_changed_note, firefox_prefs, isdir, isfile, listing, mozilla_cache,
                    mozilla_profiles, passed, read_json, read_settings, read_text, recent_files, recent_hrefs, strip_jsonc, tally,
                    thumbnail_uris, unknown, uri_path, warned, xdg_user_dir)

# Firefox's own add-ons; user-installed ones are in "app-profile". Firefox 1xx keeps its built-in
# ones in "app-builtin-addons" and updates some into the profile, signed by Mozilla as privileged or
# system add-ons (signedState 3 and 4).
BUILTIN_LOCATIONS = frozenset({"app-builtin", "app-builtin-addons", "app-system-defaults", "app-system-addons",
                               "app-temporary"})
MOZILLA_SIGNED = frozenset({3, 4})
# installed for every account, by a package (or, app-system-user, for all of one account's profiles)
SYSTEM_LOCATIONS = frozenset({"app-system-share", "app-system-local", "app-global", "app-system-user"})
# Chromium's ManifestLocation: component extensions are the browser's own; policy ones can't be removed
CHROMIUM_BUILTIN = frozenset({5, 10})
CHROMIUM_POLICY = frozenset({7, 9})
BROAD = re.compile(r"^(<all_urls>|(\*|https?|wss?)://\*/.*)$")

if TYPE_CHECKING:
    from ..browsers import Browser
    from ..vpn import Provider


def _browsers(scan: Scan) -> tuple[list[MozProfile], list[tuple[BrowserDir, list[Path]]]]:
    """Every Firefox-family profile and Chromium-family user data folder of the browsers in browsers.yaml's registry
    (Firefox, LibreWolf, Waterfox, Zen, Floorp; Chrome, Chromium, Brave, Edge, Vivaldi, Opera, Helium...)."""
    from ..browsers import family_names
    firefox = mozilla_profiles(scan.host, scan.paths, family_names("mozilla"))
    chromium = [(d, chromium_profiles(d)) for d in chromium_dirs(scan.paths)]
    return firefox, [(d, p) for d, p in chromium if p]


# ------------------------------------------------------------------ what the checks read, and each browser's defaults

def _browser_of(p: MozProfile | BrowserDir) -> Browser | None:
    """The browsers.yaml entry of a profile (by its folder's name), or None (Thunderbird)."""
    from ..browsers import load
    return load().by_folder(p.app if isinstance(p, MozProfile) else p.browser)


def ff_value(p: MozProfile, prefs: dict, key: str):
    """A Firefox-family pref as the profile has it: its own prefs.js/user.js value, else what this browser ships
    (browsers.yaml `defaults`, a fork's own then Firefox's where it inherits them), else browsers.UNKNOWN."""
    from ..browsers import UNKNOWN, load
    if key in prefs:
        return prefs[key]
    b = _browser_of(p)
    return load().default(b.id, key) if b else UNKNOWN


def chromium_default(d: BrowserDir, key: str, installed: set[str] | None = None):
    """What the browser using a Chromium-family folder ships a setting as (browsers.yaml `defaults`), or UNKNOWN.
    A folder several browsers share (~/.config/chromium: Chromium, ungoogled-chromium, Cromite) goes by the one
    installed here, when only one of them is; with several, a default they don't agree on is UNKNOWN."""
    from ..browsers import UNKNOWN, load
    data = load()
    ids = list(d.ids) or [b.id for b in [_browser_of(d)] if b]
    if installed is not None and len(ids) > 1:
        ids = [i for i in ids if i in installed] or ids
    values = [data.default(i, key) for i in ids]
    if not values or any(v is UNKNOWN for v in values) or any(v != values[0] for v in values):
        return UNKNOWN
    return values[0]


def ff_policies(scan: Scan, p: MozProfile) -> dict:
    """The policies a Firefox-family profile's browser obeys: /etc/firefox's and the install's own policies.json are
    Firefox's, read by its native install and its Snap; never its Flatpak's, nor LibreWolf's or another fork's."""
    return firefox_policies(scan.host) if p.app == "Firefox" and p.install in ("native", "snap") else {}


def chromium_policy(scan: Scan, d: BrowserDir) -> dict:
    """The managed policies a Chromium-family browser obeys: /etc's, for a native install only (a Flatpak or Snap
    doesn't read them)."""
    return chromium_policies(scan.host, d.browser) if d.root.install == "native" else {}


def chromium_version(d: BrowserDir) -> tuple[int, ...] | None:
    """The version that last ran in a Chromium-family user data folder: its `Last Version` file."""
    from ..appversions import parse_version
    text = read_text_quiet(d.root.path / "Last Version")
    return parse_version(text) if text else None


def read_text_quiet(p: Path) -> str | None:
    try:
        return p.read_text(encoding="utf-8", errors="replace")[:200]
    except OSError:
        return None


def installed_ids(scan: Scan) -> set[str]:
    """The browsers.yaml ids of the browsers installed here."""
    from ..vpn import DataError
    try:
        return {f.browser.id for f in installed_browsers(scan) if f.browser is not None}
    except DataError:
        return set()


def coverage(scan: Scan, firefox: list[MozProfile], chromium) -> tuple[list[Note], bool, list[str]]:
    """What the profile checks didn't read: (notes, whether a browser here wasn't checked at all, the names of the
    installed browsers the app has no reader for). An installed browser the app doesn't know, or one with no reader,
    is never passed over in silence; one whose profiles weren't where they go hasn't been used yet, or keeps them
    elsewhere."""
    from ..vpn import DataError
    try:
        found = installed_browsers(scan)
    except DataError:
        return [], False, []
    read = {b.id for b in (_browser_of(p) for p in firefox) if b} | {i for d, _ in chromium for i in d.ids}
    unknown_names, by_design, unused = [], [], []
    for f in found:
        b = f.browser
        if b is None:
            unknown_names.append(f.name)
        elif b.unchecked:
            by_design.append((b.name, b.unchecked))
        elif b.id not in read:
            where = ", ".join(dict.fromkeys(
                "~/" + p for fo in b.folders for p in (fo.home, fo.config and f".config/{fo.config}") if p))
            unused.append(f"{b.name} ({where})" if where else b.name)
    notes = []
    if unknown_names:
        notes.append(Note("limitation", "Not checked: a browser the app doesn't know",
                          f"{', '.join(dict.fromkeys(unknown_names))}: the app doesn't know where "
                          f"{'this browser keeps' if len(unknown_names) == 1 else 'these browsers keep'} its settings, so "
                          "they aren't part of this result. Check the same setting in its own settings page."))
    if unused:
        notes.append(Note("info", "Not used yet",
                          f"{'; '.join(dict.fromkeys(unused))}: installed, but no profile was found where it keeps "
                          "them. It hasn't been opened yet, or keeps them somewhere this version of the app doesn't "
                          "look: once you use it, scan again."))
    for name, why in dict.fromkeys(by_design):
        notes.append(Note("info", f"{name} isn't read", why))
    return notes, bool(unknown_names), unknown_names


class ProfileCheck(Check):
    """A check of every browser profile's settings: `judge` sees the profiles read; what wasn't (an installed browser
    the app doesn't know, one not used yet) is said in a note, never in silence, and a pass then doesn't stand for
    a browser it didn't read. A profile whose settings are there and can't be read isn't judged at all: read as empty,
    it was one with every setting at its default (an allowed site passed over, a finding made up)."""
    # the files of a profile `judge` reads, in a Firefox-family one and a Chromium-family one
    firefox_files: tuple[str, ...] = ("prefs.js", "user.js")
    chromium_files: tuple[str, ...] = ("Preferences",)

    def detect(self, scan: Scan) -> Outcome:
        firefox, chromium = _browsers(scan)
        notes, unread, names = coverage(scan, firefox, chromium)
        shut = [p for p in firefox if any(cant_read(p.path / f) for f in self.firefox_files)]
        shut_dirs = {prof: d for d, profiles in chromium for prof in profiles
                     if any(cant_read(prof / f) for f in self.chromium_files)}
        if shut or shut_dirs:
            labels = [p.label for p in shut] + [f"{d.label}, {prof.name}" for prof, d in shut_dirs.items()]
            readable = [(d, [p for p in profiles if p not in shut_dirs]) for d, profiles in chromium]
            return self._without(scan, [p for p in firefox if p not in shut], [x for x in readable if x[1]], labels, notes)
        if not firefox and not chromium:
            if unread:
                return unknown(f"Couldn't check {', '.join(dict.fromkeys(names))}: the app doesn't know where "
                               f"{'it keeps' if len(names) == 1 else 'they keep'} {'its' if len(names) == 1 else 'their'} "
                               "settings.", notes=notes)
            return absent("No browser profiles were found.", notes=notes)
        out = self.judge(scan, firefox, chromium)
        out.notes = [*out.notes, *notes]
        out.partial = out.partial or unread
        return out

    def _without(self, scan: Scan, firefox, chromium, labels: list[str], notes: list[Note]) -> Outcome:
        """The verdict on the profiles that could be read, when others (`labels`) couldn't: what was found in them
        stays, and nothing found there isn't a pass."""
        which = f"{', '.join(labels[:5])}{' and more' if len(labels) > 5 else ''}"
        limit = Note("limitation", "A browser profile couldn't be read",
                     f"{which}: the profile's settings are there, but this account isn't allowed to read them, so "
                     "nothing here is about them. Their owner or permissions were changed (by a command run with sudo, or "
                     "a copy from a backup).")
        ev = [Evidence.val(label, "couldn't be read") for label in labels[:20]]
        if not firefox and not chromium:
            return unknown(f"Couldn't read the settings of {which}.", *ev, notes=[limit, *notes])
        out = self.judge(scan, firefox, chromium)
        if out.status not in (Status.FAIL, Status.WARN):
            out = Outcome(Status.UNKNOWN, f"Couldn't read the settings of {which}. In the others: {out.summary}",
                          out.evidence, dict.fromkeys(out.findings), notes=out.notes)
        out.evidence = [*ev, *out.evidence]
        out.notes = [*out.notes, limit, *notes]
        out.partial = True
        return out

    def judge(self, scan: Scan, firefox, chromium) -> Outcome:
        raise NotImplementedError


def default_unknown(label: str, what: str) -> Evidence:
    return Evidence.val(label, f"couldn't tell: {what} isn't set in the profile, and the app doesn't know this "
                               "browser's default")


@dataclass
class CrashDumps:
    label: str                  # "Google Chrome", "Firefox", "Slack (Electron)"
    app: str                    # what to close: "Firefox", the browser's name, the app's folder name
    root: Path                  # the folder deleted from, and checked for programs holding it
    files: list[Path]
    kind: str                   # "chromium", "mozilla" or "electron"


MOZILLA_DUMPS = re.compile(r"\.(dmp|extra|memory\.json\.gz)$")


def crash_dumps(scan: Scan) -> list[CrashDumps]:
    """Crash dumps waiting on the disk: Chromium browsers' Crashpad reports (Crash Reports/{pending,completed,new,
    attachments}), Firefox and Thunderbird's (Crash Reports/pending beside the profiles, and each profile's minidumps:
    a minidump of the process's memory and its notes; tested on Firefox 157), and Electron apps' Crashpad folders."""
    from ._util import files_under
    out = []
    for d in chromium_dirs(scan.paths, any_folder=True):
        files = []
        for sub in ("pending", "completed", "new", "attachments"):       # not Crashpad's own settings.dat
            files += files_under(d.root.path / "Crash Reports" / sub)[0]
        if files:
            out.append(CrashDumps(d.label, d.browser, d.root.path / "Crash Reports", files, "chromium"))
    from ..browsers import family_names
    roots: dict[Path, MozProfile] = {}
    for p in mozilla_profiles(scan.host, scan.paths, (*family_names("mozilla"), "Thunderbird")):
        roots.setdefault(p.path.parent, p)
        files = files_under(p.path / "minidumps", pattern=MOZILLA_DUMPS)[0]
        if files:
            out.append(CrashDumps(p.label, p.app, p.path / "minidumps", files, "mozilla"))
    for root, p in roots.items():
        files = files_under(root / "Crash Reports" / "pending", pattern=MOZILLA_DUMPS)[0]
        if files:
            how = "" if p.install == "native" else f", {p.install}"
            out.append(CrashDumps(f"{p.app}{how}", p.app, root / "Crash Reports" / "pending", files, "mozilla"))
    from .apps import BROWSER_DIRS
    apps = [(a, a.name) for a in children(scan.paths.config_home)]
    for fp in scan.paths.flatpak_apps():
        apps += [(a, fp) for a in children(scan.paths.flatpak_root / fp / "config")]
    for a, owner in apps:
        if a.name in BROWSER_DIRS or not isdir(a / "Crashpad") or not (isdir(a / "GPUCache") or isdir(a / "Code Cache")):
            continue
        files = []
        for sub in ("pending", "completed", "new", "attachments"):
            files += files_under(a / "Crashpad" / sub)[0]
        if files:
            out.append(CrashDumps(f"{a.name} (Electron)", owner, a / "Crashpad", files, "electron"))
    return out


@register
class CrashpadDumps(Check):
    id = "br.crashpad_dumps"

    def detect(self, scan: Scan) -> Outcome:
        found = crash_dumps(scan)
        if not found and not chromium_dirs(scan.paths) and not mozilla_profiles(scan.host, scan.paths):
            return absent("No browser or Electron app was found.")
        ev, total = [], 0
        for c in found:
            t = Tally()
            for f in c.files:
                try:
                    t.add(f.stat())
                except OSError:
                    continue
            total += t.files
            ev.append(Evidence.val(c.label, t.describe()))
        # VERIFY (catalogue): measure write volume before making any claim about SSD wear
        if total:
            return failed(f"{total} crash dump file{'s are' if total > 1 else ' is'} on disk.", *ev)
        return passed("No browser or app crash dumps on disk.")


def _chromium_ext_name(ext_dir: Path, manifest: dict) -> str:
    name = str(manifest.get("name") or ext_dir.parent.name)
    m = re.fullmatch(r"__MSG_(\w+)__", name)
    if m:
        locale = manifest.get("default_locale")
        for loc in (locale if isinstance(locale, str) and re.fullmatch(r"\w+", locale) else "en", "en", "en_US"):
            msgs = read_json_quiet(ext_dir / "_locales" / loc / "messages.json")
            for k, v in (msgs.items() if isinstance(msgs, dict) else ()):
                if k.lower() == m.group(1).lower() and isinstance(v, dict):
                    return str(v.get("message") or name)
    return name


def read_json_quiet(p: Path):
    import json
    try:
        return json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError):
        return None


@register
class ExtensionsBroad(ProfileCheck):
    id = "br.extensions_broad"
    firefox_files = ("extensions.json",)
    chromium_files = ("Preferences", "Secure Preferences")

    def judge(self, scan: Scan, firefox, chromium) -> Outcome:
        pending: list[Extension] = []
        unread: list[Extension] = []
        odd: list[tuple[str, FormatChanged]] = []
        broad = broad_extensions(scan, firefox, chromium, pending=pending, unread=unread, odd=odd)
        ev = [Evidence.val(e.name[:120], e.where) for e in broad[:30]]
        ev += [Evidence.val(e.name[:120], f"{e.where}: couldn't be told") for e in unread[:30]]
        ev += _odd_evidence(odd)
        notes = pending_note(pending) + _odd_notes(scan, odd)
        if broad:
            return failed(f"{len(broad)} extension{'s' if len(broad) > 1 else ''} can read and change every site you "
                          "visit.", *ev, notes=notes, partial=bool(unread or odd))
        if unread or odd:
            n = len(unread)
            return unknown(" ".join([*([_odd_said(odd)] if odd else []), *([
                f"Couldn't tell what {n} extension{'s' if n > 1 else ''} may read: what says so (its manifest.json, or the "
                "browser's own list) couldn't be read, or there are several versions that differ."] if unread else []),
                "No other has access to all sites."]), *ev, notes=notes)
        return passed("No extension has access to all sites.", notes=notes)


def _odd_said(odd: list[tuple[str, FormatChanged]]) -> str:
    labels = list(dict.fromkeys(label for label, _ in odd))
    return (f"Couldn't read the list of extensions of {', '.join(labels[:5])}{' and more' if len(labels) > 5 else ''}: it isn't in "
            "the form this check expects.")


def _odd_evidence(odd: list[tuple[str, FormatChanged]]) -> list[Evidence]:
    return [Evidence.val(label, LIST_UNREAD) for label, _ in odd[:20]]


def _odd_notes(scan: Scan, odd: list[tuple[str, FormatChanged]]) -> list[Note]:
    return [format_changed_note(scan.host, e) for _, e in odd[:5]]


@dataclass(frozen=True)
class Extension:
    name: str
    id: str
    where: str           # "Firefox profile abc.default" / "Google Chrome, Default"
    browser: str         # "Firefox" or the Chromium-based browser's name
    install: str         # native, flatpak or snap: only native (and Snap Firefox) installs read /etc policies
    profile: Path | None = None
    file: Path | None = None     # Firefox: its .xpi in the profile (deleted while Firefox is closed, it is removed)
    mv3: bool = False            # Manifest V3: Firefox lets its access to all sites be turned off
    managed: bool = False        # installed by a policy: the browser won't remove it
    system: str = ""             # Firefox: installed outside the profile, for every account (where)


def _is_int(x) -> bool:
    return type(x) is int


# the fields that decide whether an extension counts (turned off, the browser's own, held to some sites, where it is), as each
# browser writes them
CHROMIUM_FORM: dict[str, Callable[[Any], bool]] = {
    "location": _is_int, "state": _is_int, "path": lambda x: isinstance(x, str), "withholding_permissions": lambda x: isinstance(x, bool),
    "disable_reasons": lambda x: _is_int(x) or isinstance(x, list) and all(map(_is_int, x))}      # a bit mask, or a list in newer versions
FIREFOX_FORM: dict[str, Callable[[Any], bool]] = {
    "type": lambda x: isinstance(x, str), "active": lambda x: isinstance(x, bool), "location": lambda x: isinstance(x, str),
    "signedState": lambda x: x is None or _is_int(x), "id": lambda x: isinstance(x, str), "path": lambda x: x is None or isinstance(x, str)}


def _shaped(entry: dict, form: dict[str, Callable[[Any], bool]], always: tuple[str, ...] = ()) -> tuple[dict, set[str]]:
    """An entry of a browser's list without the fields that aren't as it writes them, and which those are (of `always`, one that
    isn't there too): what they would say isn't known then, nor that there is nothing to say."""
    bad = {k for k, fits in form.items() if (k in entry or k in always) and not fits(entry.get(k))}
    return {k: v for k, v in entry.items() if k not in bad}, bad


# what the checks read of a Chromium-family profile's Preferences, as Chromium writes it. It takes a value of another kind for one
# that isn't there and goes by its default (pref_value_store.cc, GetValueFromStoreWithType); but such a value is what a version
# that keeps the setting differently leaves, too, and then neither its default nor anything else is known
_on_off = lambda x: isinstance(x, bool)  # noqa: E731
_table = lambda x: isinstance(x, dict)  # noqa: E731
_text = lambda x: isinstance(x, str)  # noqa: E731
_DEFAULTS, _EXCEPTIONS = "profile.default_content_setting_values.", "profile.content_settings.exceptions."
PREFS_FORM: dict[str, Callable[[Any], bool]] = {
    **{f"browser.clear_data.{k}_on_exit": _on_off for k in ("browsing_history", "cookies")},
    **{_DEFAULTS + k: _is_int for k in ("cookies", "httpsUpgrades", "media_stream_camera", "media_stream_mic", "geolocation")},
    **{_EXCEPTIONS + k: _table for k in ("media_stream_camera", "media_stream_mic", "geolocation")},
    _EXCEPTIONS + "httpsUpgrades.*,*.setting": _is_int,
    "profile.cookie_controls_mode": _is_int, "profile.block_third_party_cookies": _on_off, "webrtc.ip_handling_policy": _text,
    "https_only_mode_enabled": _on_off, "https_first_balanced_mode_enabled": _on_off,
    "account_info": lambda x: isinstance(x, list), "google.services.account_id": _text, "google.services.consented_to_sync": _on_off,
    "sync.has_setup_completed": _on_off, "sync.requested": _on_off, "sync.cached_passphrase_type": _is_int,
    "sync.encryption_bootstrap_token_per_account": _table, "sync.selected_types_per_account": _table,
    "helium.private_sync.configuration": _table,
    "privacy_sandbox.m1.topics_enabled": _on_off, "privacy_sandbox.m1.fledge_enabled": _on_off,
    "privacy_sandbox.m1.ad_measurement_enabled": _on_off, "url_keyed_anonymized_data_collection.enabled": _on_off,
    "search.suggest_enabled": _on_off, "safebrowsing.enhanced": _on_off}
NOT_TOLD = "couldn't be told: its settings aren't kept as this version of the app knows them"


def chromium_prefs(scan: Scan, d: BrowserDir, prof: Path, *keys: str,
                   odd: list[tuple[str, FormatChanged]] | None = None) -> tuple[dict, set[str]]:
    """A Chromium-family profile's Preferences, and which of `keys` (PREFS_FORM) can't be told from them: left out of what is
    returned, so that nothing counts for them, but no "nothing is set" either. All of them where the file isn't one: that is
    said of this profile, and what is found in the others stays. `odd` collects them, with the profile's name."""
    odd = [] if odd is None else odd
    file, label = prof / "Preferences", f"{d.label}, {prof.name}"
    try:
        prefs = read_settings(scan.host, file)
    except FormatChanged as e:
        odd.append((label, e))
        return {}, set(keys)
    bad: list[tuple[str, dict, str]] = []
    for key in keys:
        at, names = prefs, key.split(".")
        for n, name in enumerate(names, 1):
            if name not in at:
                break
            if not (PREFS_FORM[key](at[name]) if n == len(names) else isinstance(at[name], dict)):
                bad.append((key, at, name))
                break
            at = at[name]
    for _, at, name in bad:
        at.pop(name, None)
    if bad:
        it = ("is", "it") if len(bad) == 1 else ("are", "them")
        odd.append((label, FormatChanged(file, f"{', '.join(k for k, _, _ in bad[:3])} {it[0]}n't kept as this version knows {it[1]}")))
    return prefs, {k for k, _, _ in bad}


def _sites(data, *keys) -> tuple[list[str], bool]:
    """The names in a list kept under those keys, and whether that is all of it: something else there (one address in place
    of a list of them, null) is no "nothing", which is a key that isn't there; and what else is known still counts."""
    for k in keys:
        if not isinstance(data, dict):
            return [], False
        if k not in data:
            return [], True
        data = data[k]
    if not isinstance(data, list):
        return [], False
    names = [x for x in data if isinstance(x, str)]
    return names, len(names) == len(data)


def _every(sites: list[str]) -> bool:
    return any(BROAD.match(x) for x in sites)


def _firefox_wide(a: dict, granted) -> bool | None:
    """Whether a Firefox add-on may read every site: by its required origins, and optional ones it was granted (MV3 host
    permissions are optional, granted at install and revocable, kept in extension-preferences.json: `granted`). None where
    that isn't written as Firefox writes it, and what is known of it doesn't say so already."""
    a = {k: v for k, v in a.items() if v is not None}       # null, for an add-on that asks for nothing
    required, whole = _sites(a, "userPermissions", "origins")
    optional, told = _sites(a, "optionalPermissions", "origins")
    if _every(optional) or not told:
        # no record of grants: Firefox grants them at install
        more, known = _sites(a, "requestedPermissions", "origins") if granted is None else _sites(granted, str(a.get("id", "")), "origins")
        required, whole = required + more, whole and told and known
    return True if _every(required) else False if whole else None


def _chromium_settings(scan: Scan, prof: Path) -> tuple[dict, dict[str, set[str]], FormatChanged | None]:
    """extensions.settings from Preferences and Secure Preferences, merged; which fields of whose aren't as Chromium writes them
    (CHROMIUM_FORM; they are left out); and what of the two couldn't be read at all."""
    out: dict = {}
    doubts: dict[str, set[str]] = {}
    odd = None
    for name in ("Preferences", "Secure Preferences"):
        try:
            data = read_json(scan.host, prof / name)
        except FormatChanged as e:
            odd = odd or e
            continue
        for k in ("extensions", "settings"):
            data = data.get(k) if isinstance(data, dict) else data
        if data is None:
            continue
        kept = data if isinstance(data, dict) else {}
        if not isinstance(data, dict) or not all(isinstance(v, dict) for v in kept.values()):
            odd = odd or FormatChanged(prof / name, "its extensions aren't kept as this version knows them")
        for k, v in kept.items():
            if isinstance(v, dict):
                v, bad = _shaped(v, CHROMIUM_FORM)
                out.setdefault(k, {}).update(v)
                if bad:
                    doubts.setdefault(k, set()).update(bad)
    return out, doubts, odd


def _gone(p: Path) -> bool:
    """Whether a file isn't there; one that can't be looked at (a folder on the way is shut) may be."""
    try:
        os.stat(p)
    except (FileNotFoundError, NotADirectoryError):
        return True
    except (OSError, ValueError):
        return False
    return False


def _version(folder: Path) -> list[int]:
    return [int(n) for n in re.findall(r"\d+", folder.name)]


def _chromium_ext_folders(prof: Path, settings: dict, doubts: dict[str, set[str]]) -> list[tuple[str, list[Path] | None]]:
    """(id, the folders its manifest may be in, the newest last) of each extension of a profile: the ones installed into it, and
    those loaded unpacked (developer mode, or --load-extension), which stay where they are. The settings name the folder in use:
    under the profile's Extensions, or anywhere by its whole path. A folder of the same id in Extensions can be left
    from before (the store's copy of an extension now loaded unpacked, an older version: the review of e5c0dfc), so those are
    looked at only where the settings name none, and then every one: which of them is in use isn't known. None for a folder that
    can't be looked into, that isn't said as Chromium does (`doubts`), or that is gone while others of its id are there; one that is gone, with nothing else of it, is still
    listed in the settings and doesn't run."""
    inside: dict[str, list[Path] | None] = {}
    for ext in children(prof / "Extensions"):
        try:
            inside[ext.name] = sorted((v for v in listing(ext) if not _gone(v / "manifest.json")), key=_version)
        except Unreadable:
            inside[ext.name] = None
    out: list[tuple[str, list[Path] | None]] = []
    for ext_id in dict.fromkeys([*inside, *settings]):
        st = settings.get(ext_id, {})
        path, versions = st.get("path"), inside.get(ext_id, [])
        if path:
            if ext_id not in inside and st.get("location") in CHROMIUM_BUILTIN:
                continue
            folder = prof / "Extensions" / path                 # a whole path stays as it is
            if not _gone(folder / "manifest.json"):
                out.append((ext_id, [folder]))
            elif versions or versions is None:
                out.append((ext_id, None))
        elif versions or versions is None or "path" in doubts.get(ext_id, ()):
            out.append((ext_id, versions or None))
    return out


def _chromium_manifest(folder: Path) -> dict | None:
    """An extension's manifest.json, which may hold // comments; None when it can't be read, or isn't one Chromium would
    load: a name, a version, the format it is written in, and lists where it says which sites it may read."""
    from ..untrusted import loads
    try:
        text = (folder / "manifest.json").read_text(encoding="utf-8-sig")
        try:
            m = loads(text)
        except ValueError:
            m = loads(strip_jsonc(text))
    except (OSError, ValueError):
        return None
    if not (isinstance(m, dict) and all(isinstance(m.get(k), str) and m[k] for k in ("name", "version"))
            and type(m.get("manifest_version")) is int):
        return None
    lists = [m.get("permissions", []), m.get("host_permissions", []), m.get("content_scripts", [])]
    # (a permission can be {"usbDevices": […]}; a host is only ever a name)
    if not all(isinstance(x, list) for x in lists) or not all(isinstance(x, (str, dict)) for x in lists[0]) \
            or not all(isinstance(x, str) for x in lists[1]):
        return None
    scripts = [c.get("matches") if isinstance(c, dict) else None for c in lists[2]]
    return m if all(isinstance(x, list) and all(isinstance(y, str) for y in x) for x in scripts) else None


def _manifest_sites(m: dict) -> list[str]:
    """The sites a manifest (_chromium_manifest) asks for."""
    return [x for x in [*m.get("permissions", []), *m.get("host_permissions", []),
                        *(y for c in m.get("content_scripts", []) for y in c["matches"])] if isinstance(x, str)]


def _recorded_sites(record) -> tuple[list[str], bool]:
    """The sites in a record of the browser's own of what an extension may do, and whether that is all of it (_sites). It isn't in one
    that isn't as the browser writes it: "api" and "manifest_permissions" in each, lists too, and the sites where there are any; nor
    in one that names every site somewhere else."""
    (hosts, a), (scripts, b) = _sites(record, "explicit_host"), _sites(record, "scriptable_host")
    written = {"api", "manifest_permissions", "explicit_host", "scriptable_host"}
    return hosts + scripts, a and b and all(isinstance(record.get(k, []), list) for k in written) and (not record or not written.isdisjoint(
        record)) and not any(_every([x for x in (v if isinstance(v, list) else [v]) if isinstance(x, str)]) for k, v in record.items() if k not in written)


def _chromium_wide(st: dict, manifests: list[dict | None]) -> bool | None:
    """Whether an extension may read every site: `manifests`, that of the folder in use, or of each it may be, and the
    browser's own record of what it may do now, its manifest's with what was granted since. None when it can't be told: a manifest that
    can't be read, or several that don't agree, and no such record; or a record that isn't as the browser writes it."""
    if st.get("withholding_permissions"):                 # site access set to "on click" or chosen sites
        granted, whole = _recorded_sites(st.get("runtime_granted_permissions", {}))
        return True if _every(granted) else False if whole else None
    record = st.get("active_permissions", {})
    active, whole = _recorded_sites(record)
    if _every(active):                                    # and what it asked for later and was given (optional_host_permissions)
        return True
    asked = {None if m is None else _every(_manifest_sites(m)) for m in manifests} or {None}
    if asked == {True}:
        return True
    return False if whole and (record or asked == {False}) else None


def _chromium_disabled(st: dict) -> bool:
    reasons = st.get("disable_reasons")
    return st.get("state") == 0 or bool(reasons) and reasons != [0]


def _removed_from_profile(p: MozProfile, a: dict) -> bool:
    """An add-on of the profile's own whose file is gone (deleted while Firefox was closed, as the guide does):
    Firefox drops it from extensions.json only at its next start. Judged by the file extensions.json names when it
    is in this profile, else by the profile's extensions folder (an add-on is its .xpi there, or a folder)."""
    if a.get("location") != "app-profile":
        return False
    folder = p.path / "extensions"
    path = a.get("path")
    if isinstance(path, str) and path.startswith("/"):
        f = Path(path)
        try:
            ours = f.parent.resolve() == folder.resolve()
        except (OSError, ValueError, RuntimeError):        # a path that can't be one, or links in a circle
            return False
        return ours and not os.path.lexists(f)
    aid = str(a.get("id", ""))
    return bool(aid) and "/" not in aid and isdir(folder) and not os.path.lexists(folder / f"{aid}.xpi") \
        and not os.path.lexists(folder / aid)


def _firefox_blocked(scan: Scan) -> set[str]:
    """Add-on ids Firefox's policies block (ExtensionSettings, installation_mode blocked, as the guide writes): Firefox
    removes them from every profile when it next starts."""
    settings = firefox_policies(scan.host).get("ExtensionSettings")
    return {k for k, v in settings.items() if isinstance(v, dict) and v.get("installation_mode") == "blocked"} \
        if isinstance(settings, dict) else set()


def broad_extensions(scan: Scan, firefox, chromium, every: bool = False, pending: list[Extension] | None = None,
                     unread: list[Extension] | None = None, odd: list[tuple[str, FormatChanged]] | None = None) -> list[Extension]:
    """Enabled extensions that can read and change every site (with `every`, all enabled extensions,
    whatever their site access). Those already removed, which the browser still lists until it next starts (an add-on
    deleted from a Firefox profile, one a policy blocks), aren't counted: they go in `pending`. Those that may or may not
    (_chromium_wide, _firefox_wide) go in `unread`, and the profiles whose list of extensions isn't in the form it should be in `odd`,
    so that one of them doesn't hide what is found in the others; without `odd`, FormatChanged. One entry in it that isn't is both:
    whether that extension is on, or the browser's own, isn't known (_shaped)."""
    def not_read(label: str, e: FormatChanged) -> None:
        if odd is None:
            raise e
        odd.append((label, e))
    out = []
    blocked_ff = _firefox_blocked(scan) if firefox else set()
    for p in firefox:
        try:
            data = read_json(scan.host, p.path / "extensions.json")
        except FormatChanged as err:
            not_read(p.label, err)
            continue
        if data is None and any(f.suffix == ".xpi" for f in children(p.path / "extensions")):
            not_read(p.label, FormatChanged(p.path / "extensions.json", "it is empty or gone, and there are add-ons in the profile"))
            continue
        addons = [] if data is None else data.get("addons") if isinstance(data, dict) else None
        if not isinstance(addons, list) or not all(isinstance(a, dict) for a in addons):
            not_read(p.label, FormatChanged(p.path / "extensions.json", "its add-ons aren't a list of them"))
            addons = [a for a in addons if isinstance(a, dict)] if isinstance(addons, list) else []
        try:
            granted = read_json(scan.host, p.path / "extension-preferences.json")
        except FormatChanged:                             # asked only of the add-ons it would decide for
            granted = "?"
        # Firefox reads the policies in /etc (native installs, and the Snap); LibreWolf has its own
        reads_policy = bool(ff_policies(scan, p))
        said = False
        for a in addons:
            a, bad = _shaped(a, FIREFOX_FORM, always=("type", "active"))
            if a.get("type", "extension") != "extension" or not a.get("active", True) or a.get("location") in BUILTIN_LOCATIONS \
                    or a.get("signedState") in MOZILLA_SIGNED:
                continue
            wide = every or _firefox_wide(a, granted)
            if bad:
                wide = None if wide else wide
                if not said:
                    not_read(p.label, FormatChanged(p.path / "extensions.json", f"an add-on's {', '.join(sorted(bad))} isn't kept as this version knows it"))
                said = True
            if wide or wide is None:
                aid = str(a.get("id", ""))
                xpi = p.path / "extensions" / f"{aid}.xpi"
                e = Extension(
                    str(dig(a, "defaultLocale", "name", default=aid or "?")), aid, p.label, p.app, p.install, p.path,
                    xpi if a.get("location") == "app-profile" and "/" not in aid and xpi.is_file() else None,
                    a.get("manifestVersion") == 3,
                    system=str(a.get("path") or a.get("location")) if a.get("location") in SYSTEM_LOCATIONS else "")
                if _removed_from_profile(p, a) or (reads_policy and aid in blocked_ff):
                    if pending is not None:
                        pending.append(e)
                    continue
                if wide:
                    out.append(e)
                elif unread is not None:
                    unread.append(e)
    for d, profiles in chromium:
        policy = chromium_policy(scan, d)
        blocklist = policy.get("ExtensionInstallBlocklist")
        blocklist = {x for x in blocklist if isinstance(x, str)} if isinstance(blocklist, list) else set()
        for prof in profiles:
            settings, doubts, part_read = _chromium_settings(scan, prof)
            if part_read is not None:
                not_read(f"{d.label}, {prof.name}", part_read)
            said = part_read is not None
            for ext_id, folders in _chromium_ext_folders(prof, settings, doubts):
                st = settings.get(ext_id, {})
                if st.get("location") in CHROMIUM_BUILTIN or _chromium_disabled(st):
                    continue
                manifests = [_chromium_manifest(f) for f in folders or []]
                bad = doubts.get(ext_id, set())
                # where it is isn't known: those there may be another's, and only the browser's own record of it counts
                wide = every or _chromium_wide(st, [*manifests, None] if "path" in bad else manifests)
                bad = bad - {"path"}
                if bad and not said:
                    not_read(f"{d.label}, {prof.name}", FormatChanged(
                        prof / "Secure Preferences", f"an extension's {', '.join(sorted(bad))} isn't kept as this version knows it"))
                    said = True
                if bad or part_read is not None and ext_id not in settings:      # turned off, or limited, for all that is known
                    wide = None if wide else wide
                if wide or wide is None:
                    # called what the newest that can be read calls itself; else by its folder, where the user keeps it
                    read = next(((f, m) for f, m in zip(reversed(folders or []), reversed(manifests)) if m is not None), None)
                    name = _chromium_ext_name(*read) if read else \
                        ext_id if not folders or folders[-1].is_relative_to(prof) else folders[-1].name
                    e = Extension(name, ext_id, f"{d.label}, {prof.name}",
                                  d.browser, d.root.install, prof, mv3=read is not None and read[1]["manifest_version"] == 3,
                                  managed=st.get("location") in CHROMIUM_POLICY)
                    if ext_id in blocklist and not e.managed:     # the browser removes it as it loads the policy
                        if pending is not None:
                            pending.append(e)
                        continue
                    if wide:
                        out.append(e)
                    elif unread is not None:
                        unread.append(e)
    return out


def pending_note(pending: list[Extension]) -> list[Note]:
    """What was removed but is still listed by its browser, until the browser next starts."""
    if not pending:
        return []
    names = "; ".join(dict.fromkeys(f"{e.name[:60]} ({e.where})" for e in pending[:10]))
    return [Note("info", "Removed, until the browser next starts",
                 f"{names}: removed from the profile, or blocked by a policy, so not counted. The browser still lists "
                 "it until it next starts, and then forgets it.")]


def vpn_extensions(scan: Scan, firefox, chromium, pending: list[Extension] | None = None,
                   odd: list[tuple[str, FormatChanged]] | None = None) -> list[tuple[Extension, Provider]]:
    """Enabled extensions of VPN providers in vpn-providers.yaml: (extension, provider). Those removed but still listed
    until the browser starts go in `pending`; `odd` as broad_extensions has it."""
    from ..vpn import load
    by_id = {x: p for p in load() for x in p.extensions}
    gone: list[Extension] = []
    found = [(e, by_id[e.id]) for e in broad_extensions(scan, firefox, chromium, every=True, pending=gone, odd=odd)
             if e.id in by_id]
    if pending is not None:
        pending += [e for e in gone if e.id in by_id]
    return found


@register
class VpnExtensions(ProfileCheck):
    id = "br.vpn_extensions"
    firefox_files = ("extensions.json",)
    chromium_files = ("Preferences", "Secure Preferences")

    def judge(self, scan: Scan, firefox, chromium) -> Outcome:
        from ..vpn import DataError, rate
        from .network import cite
        pending: list[Extension] = []
        odd: list[tuple[str, FormatChanged]] = []
        try:
            found = vpn_extensions(scan, firefox, chromium, pending, odd)
        except DataError as err:
            return unknown(f"The app's list of VPN providers couldn't be read: {err}")
        ev, notes, bad, findings = _odd_evidence(odd), pending_note(pending) + _odd_notes(scan, odd), [], {
            "vpn_avoid": False, "vpn_closed_client": False, "vpn_ownership_concerns": False}
        if not found:
            none = "No VPN extension from a provider the app knows of is installed"
            return unknown(f"{_odd_said(odd)} {none} in the others.", *ev, notes=notes) if odd else passed(f"{none}.", notes=notes)
        for e, p in found:
            r = rate(p)
            ev.append(Evidence.val(f"{e.name[:80]} ({e.where})"[:150], f"{p.name}: {r.label}"))
            if r.concern:
                bad.append(e)
                findings = {k: v or r.findings()[k] for k, v in findings.items()}
                notes.append(Note("risk", f"{e.name[:80]}: {r.label}", " ".join(cite(f) for f in r.reasons)))
        if bad:
            return failed(f"{len(bad)} VPN extension{'s' if len(bad) > 1 else ''} from providers with a record of harm "
                          "or that can't be checked: " + ", ".join(dict.fromkeys(e.name[:60] for e in bad)) + ".",
                          *ev, notes=notes, findings=findings, partial=bool(odd))
        if odd:
            return unknown(f"{_odd_said(odd)} The VPN extensions in the others come from providers rated well.", *ev, notes=notes)
        return passed("The VPN extensions installed come from providers rated well.", *ev, findings=findings,
                      notes=notes)


def ff_history_pref(prefs: dict) -> str:
    """The pref that says whether Firefox clears history as it closes (with privacy.sanitize.sanitizeOnShutdown on),
    each true by default: privacy.clearOnShutdown_v2.browsingHistoryAndDownloads, which its shutdown sanitizer reads
    (Sanitizer.sys.mjs, sanitizeOnShutdown), once maybeMigratePrefs("clearOnShutdown") has run (hasMigratedToNewPrefs3);
    until then the one that migration copies into it: historyFormDataAndDownloads after the earlier migration
    (hasMigratedToNewPrefs2), else the old dialog's privacy.clearOnShutdown.history. Reading either of the others
    as well, left at its default, took a profile whose "Browsing history" is unticked (as "Delete cookies and site data
    when Firefox is closed" leaves it, privacy.mjs: resetCleaningPrefs) for one that clears it."""
    if prefs.get("privacy.sanitize.clearOnShutdown.hasMigratedToNewPrefs3") is True:
        return "privacy.clearOnShutdown_v2.browsingHistoryAndDownloads"
    if prefs.get("privacy.sanitize.clearOnShutdown.hasMigratedToNewPrefs2") is True:
        return "privacy.clearOnShutdown_v2.historyFormDataAndDownloads"
    return "privacy.clearOnShutdown.history"


# Firefox 158's ClearOnShutdown policy (Policies.sys.mjs): true or false sets and locks privacy.sanitize.sanitizeOnShutdown
# and every privacy.clearOnShutdown_v2 pref; an object locks sanitizeOnShutdown on and the categories it names
# (BrowsingHistoryAndDownloads for history), leaving the rest to the profile; with it set, SanitizeOnShutdown is ignored.
# Older releases (ESR 153 included) don't know it, and go by SanitizeOnShutdown.
CLEAR_ON_SHUTDOWN_FROM = 158
_FF_LAST_VERSION = re.compile(r"^\s*LastVersion\s*=\s*(\d+)\.", re.M)


def ff_major(host, p: MozProfile) -> int | None:
    """The major version that last ran a Firefox-family profile: compatibility.ini's LastVersion."""
    m = _FF_LAST_VERSION.search(read_text(host, p.path / "compatibility.ini") or "")
    return int(m.group(1)) if m else None


def ff_clear_on_shutdown_decides(policies: dict, major: int | None) -> bool | None:
    """Whether the ClearOnShutdown policy is what this Firefox goes by: None when it is set and the version that last
    ran the profile isn't known."""
    if policies.get("ClearOnShutdown") is None:
        return False
    return None if major is None else major >= CLEAR_ON_SHUTDOWN_FROM


def _ff_clears_history(prefs: dict, policies: dict, p: MozProfile | None = None,
                       major: int | None = None) -> bool | None:
    """Whether a Firefox-family profile clears its history as it closes; None when a default it rests on isn't known
    for this browser, or a policy decides and it can't be told which (ClearOnShutdown with the version unknown, where
    the two answers differ). Without a profile, Firefox's own defaults."""
    from ..browsers import UNKNOWN, load
    get = (lambda k: ff_value(p, prefs, k)) if p is not None else \
        (lambda k: prefs[k] if k in prefs else load().default("firefox", k))  # noqa: E731
    autostart = get("browser.privatebrowsing.autostart")
    if autostart is True:
        return True

    def by_sanitize() -> bool | None:
        sanitize = policies.get("SanitizeOnShutdown")
        if sanitize is True or (isinstance(sanitize, dict) and sanitize.get("History")):
            return True
        on = get("privacy.sanitize.sanitizeOnShutdown")
        if on is True:
            history = get(ff_history_pref(prefs))
            return None if history is UNKNOWN else history is True
        return None if UNKNOWN in (on, autostart) else False

    def by_clear() -> bool | None:
        clear = policies["ClearOnShutdown"]
        if isinstance(clear, bool):
            return clear
        if isinstance(clear, dict) and isinstance(clear.get("BrowsingHistoryAndDownloads"), bool):
            return clear["BrowsingHistoryAndDownloads"]
        history = get(ff_history_pref(prefs))             # sanitizeOnShutdown locked on, history left to the profile
        return None if history is UNKNOWN else history is True

    decides = ff_clear_on_shutdown_decides(policies, major)
    if decides is None:
        a, b = by_clear(), by_sanitize()
        return a if a == b else None
    return by_clear() if decides else by_sanitize()


# Brave's own "Clear browsing data on exit" (brave://settings/clearBrowserData, On exit), all off by default (brave-core
# chromium_src/components/browsing_data/core/pref_names.h); Helium's "Delete browsing data, Delete on exit" (0.22.5 and
# later, patches/helium/core/clear-data-on-exit.patch) has the same names, its cookies_on_exit clearing cookies and
# other site data, history only where AllowDeletingBrowserHistory allows (true by default)
BRAVE_ON_EXIT = "browser.clear_data.{}_on_exit"
ON_EXIT_BROWSERS = {"brave", "brave_origin", "helium"}        # browsers.yaml ids


# ClearBrowsingDataOnExitList, from 89; from 115 it stops syncing the data types it clears (with sync on, it had
# cleared nothing before: SyncDisabled was needed). That is Chromium's own code (components/browsing_data/core/
# browsing_data_policies_utils.cc, no branding switch), so every build of it does so; judged by the version for the
# browsers whose Last Version is Chromium's own: Chrome's channels, Chromium's folder (which ungoogled-chromium and
# Cromite share) and Helium. Brave, Edge, Opera, Vivaldi and Yandex number their own releases, and their own code may
# differ: there only SyncDisabled tells.
CHROMIUM_NUMBERED = frozenset({"chrome", "chromium", "ungoogled_chromium", "cromite", "helium"})


def policy_version(d: BrowserDir) -> tuple[int, ...] | None:
    """The Chromium version that says which policies this folder's browser applies, and how; None where it can't."""
    return chromium_version(d) if CHROMIUM_NUMBERED & set(d.ids) else None


def exit_prefs(d: BrowserDir) -> list[str]:
    """What of a profile's Preferences says what it clears as it closes."""
    return [*([BRAVE_ON_EXIT.format(k) for k in ("browsing_history", "cookies")] if ON_EXIT_BROWSERS.intersection(d.ids) else []),
            _DEFAULTS + "cookies"]


def chromium_exit_history(d: BrowserDir, prefs: dict, policy: dict) -> tuple[bool | None, bool, bool]:
    """History cleared at exit, history cleared by policy, and cookies cleared at exit."""
    categories = policy.get("ClearBrowsingDataOnExitList")
    categories = categories if isinstance(categories, list) else []
    browser_exit_prefs = bool(ON_EXIT_BROWSERS.intersection(d.ids))

    def enabled(key: str) -> bool:
        return browser_exit_prefs and dig(prefs, *BRAVE_ON_EXIT.format(key).split(".")) is True

    effective: bool | None = True if policy.get("SyncDisabled") is True else None
    if categories and (version := policy_version(d)):
        effective = version[0] >= 115 or (version[0] >= 89 and effective is True)
    default_cookies = policy.get("DefaultCookiesSetting", dig(prefs, "profile", "default_content_setting_values", "cookies"))
    cookies = (enabled("cookies") or default_cookies == 4 or
               (effective is True and "cookies_and_other_site_data" in categories))
    if policy.get("AllowDeletingBrowserHistory") is False:
        return False, False, cookies
    if "browsing_history" in categories:
        if effective:
            return True, True, cookies
        if effective is None and not enabled("browsing_history"):
            return None, False, cookies
    return enabled("browsing_history"), False, cookies


@register
class HistoryRetention(ProfileCheck):
    id = "br.history_retention"

    def judge(self, scan: Scan, firefox, chromium) -> Outcome:
        ev, keeping, unsure, half = [], [], [], []
        odd: list[tuple[str, FormatChanged]] = []
        installed = installed_ids(scan) if chromium else set()
        for p in firefox:
            prefs = firefox_prefs(scan.host, p.path)
            clears = _ff_clears_history(prefs, ff_policies(scan, p), p, ff_major(scan.host, p))
            if clears is not True and prefs.get("places.history.enabled") is False:
                # "Remember browsing and download history" unticked: there is none to clear
                ev.append(Evidence.val(p.label, "history not kept (turned off), cookies and site data until they expire"))
                continue
            if clears is None:
                ev.append(default_unknown(p.label, "whether it clears history as it closes"))
                unsure.append(p.label)
                continue
            ev.append(Evidence.val(p.label, "cleared when it closes" if clears else "kept until you clear it"))
            if not clears:
                keeping.append(p.label)
        for d, profiles in chromium:
            policy = chromium_policy(scan, d)
            days = chromium_default(d, "history_days", installed)
            kept = f"kept for {days} days" if isinstance(days, int) else "kept (for how long, the browser decides)"
            for prof in profiles:
                prefs, untold = chromium_prefs(scan, d, prof, *exit_prefs(d), odd=odd)
                clears, by_policy, cookies = chromium_exit_history(d, prefs, policy)
                if untold - {_DEFAULTS + "cookies"} and not clears and policy.get("AllowDeletingBrowserHistory") is not False:
                    ev.append(Evidence.val(f"{d.label}, {prof.name}", NOT_TOLD))
                    unsure.append(f"{d.label}, {prof.name}")
                    continue
                if clears is None:
                    ev.append(Evidence.val(f"{d.label}, {prof.name}", "the policy lists browsing history, but whether "
                                           "this browser applies it with sync enabled is unknown"))
                    unsure.append(f"{d.label}, {prof.name}")
                    continue
                # whether cookies go too, where that isn't known (a policy for them says it, whatever the profile does)
                by_profile = untold - ({_DEFAULTS + "cookies"} if isinstance(policy.get("DefaultCookiesSetting"), int) else set())
                cookies_untold = not cookies and any(k.endswith((".cookies", ".cookies_on_exit")) for k in by_profile)
                if by_policy:
                    state = "cleared when it closes (policy)" + (f"; whether that is so for cookies {NOT_TOLD}" if cookies_untold else "")
                elif clears and cookies:
                    state = "history, cookies and site data cleared when it closes"
                elif clears and cookies_untold:
                    state = f"history cleared when it closes; whether it clears cookies {NOT_TOLD}"
                elif clears:
                    state = "history cleared when it closes, cookies and site data kept"
                elif cookies:
                    state = f"cookies cleared when it closes{' (policy)' if policy.get('DefaultCookiesSetting') == 4 else ''}, history {kept}"
                elif cookies_untold:
                    state = f"history {kept}; whether it clears cookies {NOT_TOLD}"
                else:
                    state = f"history {kept}, cookies and site data until they expire"
                ev.append(Evidence.val(f"{d.label}, {prof.name}", state))
                if not clears:
                    keeping.append(f"{d.label}, {prof.name}")
                elif cookies_untold:
                    half.append(f"{d.label}, {prof.name}")
        notes = _odd_notes(scan, odd)
        notes += [Note("info", "How long it is kept",
                      "Firefox-based browsers keep history until you clear it; Chromium-based ones delete what is older "
                      "than 90 days (Chromium's own rule), and keep cookies until each expires.")] \
            if chromium and keeping else []
        if keeping:
            return failed(f"Browsing history and site data are kept on the disk in {len(keeping)} profile"
                          f"{'s' if len(keeping) > 1 else ''}.", *ev, notes=notes, partial=bool(odd))
        if unsure:
            return unknown(f"Couldn't tell whether {', '.join(unsure)} clear{'s' if len(unsure) == 1 else ''} history "
                           "as it closes.", *ev, notes=notes)
        if half:
            return unknown(f"Browsers clear history when they close. Whether {', '.join(half)} clear{'s' if len(half) == 1 else ''} "
                           "cookies and site data too couldn't be told.", *ev, notes=notes)
        return passed("Browsers clear history when they close.", *ev, notes=notes)


@register
class TrackingProtection(ProfileCheck):
    id = "br.tracking_protection"

    def judge(self, scan: Scan, firefox, chromium) -> Outcome:
        from ..browsers import UNKNOWN
        ev, weak, custom, unsure = [], [], [], []
        odd: list[tuple[str, FormatChanged]] = []
        for p in firefox:
            cat = ff_value(p, firefox_prefs(scan.host, p.path), "browser.contentblocking.category")
            if cat is UNKNOWN:
                ev.append(default_unknown(p.label, "Enhanced Tracking Protection"))
                unsure.append(p.label)
                continue
            ev.append(Evidence.val(p.label, f"Enhanced Tracking Protection: {cat}"))
            if cat == "custom":
                custom.append(p.label)
            elif cat != "strict":
                weak.append(p.label)
        for d, profiles in chromium:
            policy = chromium_policy(scan, d)
            for prof in profiles:
                forced, brave = policy.get("BlockThirdPartyCookies"), d.browser.startswith("Brave")
                prefs, untold = ({}, set()) if isinstance(forced, bool) else chromium_prefs(
                    scan, d, prof, "profile.cookie_controls_mode", *([] if brave else ["profile.block_third_party_cookies"]), odd=odd)
                mode = dig(prefs, "profile", "cookie_controls_mode")
                if isinstance(forced, bool):            # the policy decides either way: the profile's own is not used
                    blocked = forced
                elif brave:                             # blocks them as it ships; 0 is "Allow all cookies" chosen there
                    blocked = mode != 0
                else:
                    blocked = dig(prefs, "profile", "block_third_party_cookies") is True or mode == 1
                if untold:                              # (whichever of the two it is, what the browser does isn't known)
                    ev.append(Evidence.val(f"{d.label}, {prof.name}", NOT_TOLD))
                    unsure.append(f"{d.label}, {prof.name}")
                    continue
                ev.append(Evidence.val(f"{d.label}, {prof.name}", ("third-party cookies blocked" if blocked
                                       else "third-party cookies allowed")
                                       + (" (a policy)" if isinstance(forced, bool) else "")))
                if not blocked:
                    weak.append(f"{d.label}, {prof.name}")
        notes = _odd_notes(scan, odd)
        if weak:
            return failed(f"Tracking protection is at its weaker default in {len(weak)} profile"
                          f"{'s' if len(weak) > 1 else ''}.", *ev, notes=notes, partial=bool(odd))
        if custom:
            return warned("Firefox uses custom tracking protection settings.", *ev, notes=notes, partial=bool(odd))
        if unsure:
            return unknown(f"Couldn't tell how strict tracking protection is in {', '.join(unsure)}.", *ev, notes=notes)
        return passed("Tracking protection is strict.", *ev, notes=notes)


@register
class PrivateDownloadLeak(Check):
    id = "br.private_download_leak"

    def detect(self, scan: Scan) -> Outcome:
        host = scan.host
        downloads = xdg_user_dir(host, scan.paths, "DOWNLOAD") or host.home / "Downloads"
        if not isdir(downloads):
            return absent("There is no Downloads folder.")
        prefix = str(downloads).rstrip("/") + "/"
        recent = sum(1 for x in recent_files(scan.paths) for h in recent_hrefs(host, x)
                     if (uri_path(html.unescape(h)) or "").startswith(prefix))
        uris, _ = thumbnail_uris(scan.paths)
        thumbs = sum(1 for u in uris if (uri_path(u) or "").startswith(prefix))
        ev = [Evidence.path("Downloads folder", host.display(downloads)),
              Evidence.count("Downloads in the recent files list", recent),
              Evidence.count("Thumbnails of downloads", thumbs)]
        # KDE's own records: each app's list of what it opened (Gwenview, Okular, Kate…), and the activity manager's
        from .apps import kde_activity_count, kde_recent_paths
        apps = sum(1 for p in kde_recent_paths(scan) if p.startswith(prefix))
        activity = kde_activity_count(scan, prefix) or 0
        related: tuple[str, ...] = ("desk.recent_files", "desk.thumbnails", "desk.indexers")
        if apps:
            ev.append(Evidence.count("Downloads in KDE apps' lists of what they opened", apps))
            related += ("app.kde_recent_files",)
        if activity:
            ev.append(Evidence.count("Downloads in KDE's activity history", activity))
            related += ("desk.kde_activities",)
        note = Note("info", "Private windows don't cover the rest of the system",
                    "A browser forgets a private window's downloads, but opening one leaves its name in the recent "
                    "files list, a thumbnail of it, and possibly an entry in the search index"
                    + (", and KDE apps and KDE's activity history note it too." if scan.context.desktop.is_kde or apps
                       or activity else "."), related)
        if recent or thumbs or apps or activity:
            return failed("Files in Downloads are recorded outside the browser.", *ev, notes=[note])
        return passed("Files in Downloads aren't recorded in the recent files list or thumbnails.", *ev, notes=[note])


@register
class DiskCache(ProfileCheck):
    id = "br.disk_cache"
    chromium_files = ()                 # no setting of theirs is read

    def judge(self, scan: Scan, firefox, chromium) -> Outcome:
        from ..browsers import UNKNOWN
        # profile-sync-daemon isn't counted: it keeps profiles in memory for speed but writes them back to the
        # disk regularly, and caches (in ~/.cache) aren't part of the profiles it moves
        ev, on_disk, left, unsure = [], [], [], []
        for p in firefox:
            prefs = firefox_prefs(scan.host, p.path)
            cache = ff_value(p, prefs, "browser.cache.disk.enable")
            level = ff_value(p, prefs, "browser.sessionstore.privacy_level")
            level = "unknown" if level is UNKNOWN else level
            if cache is UNKNOWN:
                ev.append(default_unknown(p.label, "the disk cache"))
                unsure.append(p.label)
                continue
            old = tally(mozilla_cache(scan.paths, p), limit=20_000) if not cache else Tally()
            ev.append(Evidence.val(p.label, f"disk cache {'on' if cache else 'off'}"
                                   + (f", but the old one is still there ({old.describe()})" if old.files else "")
                                   + f", session store privacy level {level}"))
            if cache:
                on_disk.append(p.label)
            elif old.files:
                left.append(p.label)
        for d, _ in chromium:
            ev.append(Evidence.val(d.label, "disk cache on (no setting)"))
            on_disk.append(d.label)
        notes = [Note("info", "The session store is written whatever the settings",
                      "Firefox saves the open tabs, with each tab's history, to the profile's sessionstore-backups "
                      "every few seconds; no setting stops it (tested on Firefox 157, resume_from_crash off included). "
                      "Privacy level 2 keeps form contents and cookies out of it. Private windows are never saved in it.",
                      ("br.history_retention",))] if firefox else []
        if on_disk:
            return failed(f"Browser caches and session data are written to disk in {len(on_disk)} browser profile"
                          f"{'s' if len(on_disk) > 1 else ''}.", *ev, notes=notes)
        if left:
            return failed(f"The cache is kept in memory now, but the old one is still on the disk in {', '.join(left)}.",
                          *ev, notes=notes)
        if unsure:
            return unknown(f"Couldn't tell whether {', '.join(unsure)} keep{'s' if len(unsure) == 1 else ''} a cache on "
                           "the disk.", *ev, notes=notes)
        return passed("Browser caches are kept in memory; the session store is still written to the profile.", *ev,
                      notes=notes)


# Chromium's WebRTC IP handling policies (webrtc_ip_handling_policy.h): "default" uses every interface but shows a
# website no local address (an mDNS name instead) until it is allowed the camera or microphone; the last two keep to
# the default route, without its local address. default_public_and_private_interfaces shows that local address.
SAFE_WEBRTC = {"default", "default_public_interface_only", "disable_non_proxied_udp"}
SHOWS_LOCAL = "default_public_and_private_interfaces"
WEBRTC_WORDS = {"default": "local addresses hidden from websites (the default)",
                "default_public_interface_only": "limited to the default route",
                "disable_non_proxied_udp": "limited to the proxy or the default route",
                SHOWS_LOCAL: "shows websites this computer's local address"}


WEBRTC_KEEPS_TO_PROXY = "media.peerconnection.ice.proxy_only_if_behind_proxy"


def proxy_by_hand(prefs: dict) -> bool:
    """Whether a proxy is set by hand in a Firefox-family profile."""
    return prefs.get("network.proxy.type") == 1 and any(prefs.get(f"network.proxy.{k}") for k in ("socks", "http"))


def firefox_webrtc(p: MozProfile, prefs: dict) -> tuple[bool | None, str]:
    """(whether WebRTC keeps local addresses and the proxy's way in a Firefox-family profile, in words); None when a
    default it rests on isn't known. Firefox shows a website mDNS names instead of local addresses
    (media.peerconnection.ice.obfuscate_host_addresses, on by default), and only the default route's until it is
    allowed the camera or microphone (PeerConnectionImpl.cpp); a proxy set by hand is gone round by its UDP unless
    proxy_only_if_behind_proxy keeps it to the proxy."""
    from ..browsers import UNKNOWN
    get = lambda k: ff_value(p, prefs, k)  # noqa: E731
    if get("media.peerconnection.enabled") is False:
        return True, "WebRTC off"
    behind = get(WEBRTC_KEEPS_TO_PROXY)
    if proxy_by_hand(prefs) and behind is not True:
        return (None, "a proxy is set, and whether WebRTC keeps to it couldn't be told") if behind is UNKNOWN else \
            (False, "goes around the proxy you set: websites can see your own address")
    if get("media.peerconnection.ice.default_address_only") is True:
        return True, "limited to the default route"
    hidden = get("media.peerconnection.ice.obfuscate_host_addresses")
    if hidden is UNKNOWN:
        return None, "couldn't tell whether local addresses are hidden from websites (its default isn't known)"
    return (True, "local addresses hidden from websites (the default)") if hidden else \
        (False, "shows websites this computer's local addresses")


@register
class Webrtc(ProfileCheck):
    id = "br.webrtc"

    def judge(self, scan: Scan, firefox, chromium) -> Outcome:
        from ..browsers import UNKNOWN
        ev, exposed, unsure = [], [], []
        odd: list[tuple[str, FormatChanged]] = []
        for p in firefox:
            ok, text = firefox_webrtc(p, firefox_prefs(scan.host, p.path))
            ev.append(Evidence.val(p.label, text))
            if ok is False:
                exposed.append(p.label)
            elif ok is None:
                unsure.append(p.label)
        installed = installed_ids(scan) if chromium else set()
        for d, profiles in chromium:
            policy = chromium_policy(scan, d).get("WebRtcIPHandling")
            for prof in profiles:
                label = f"{d.label}, {prof.name}"
                value = policy if isinstance(policy, str) and policy else None
                if value is None:
                    prefs, untold = chromium_prefs(scan, d, prof, "webrtc.ip_handling_policy", odd=odd)
                    if untold:
                        ev.append(Evidence.val(label, NOT_TOLD))
                        unsure.append(label)
                        continue
                    value = dig(prefs, "webrtc", "ip_handling_policy") or chromium_default(d, "webrtc.ip_handling_policy", installed)
                if value is UNKNOWN:
                    # every policy but one keeps local addresses from websites, and that one is never a default: what
                    # isn't set is the browser's own, which is said as it is
                    ev.append(Evidence.val(label, "not set: the browser's own default"))
                    continue
                ev.append(Evidence.val(label, value))
                if value == SHOWS_LOCAL:
                    exposed.append(label)
                elif value not in SAFE_WEBRTC:
                    unsure.append(label)
        notes = [*_odd_notes(scan, odd), Note("info", "What websites still see",
                      "A site you allow to use the camera or microphone sees this computer's local addresses, as a call "
                      "needs them. Every site sees the public address your traffic leaves from: the VPN's, when a VPN "
                      "carries all your traffic.", ("net.vpn_leaks",))]
        if exposed:
            return failed(f"WebRTC shows websites your local address, or goes around your proxy, in {', '.join(exposed)}.",
                          *ev, notes=notes, partial=bool(odd))
        if unsure:
            return unknown(f"Couldn't tell what WebRTC shows websites in {', '.join(unsure)}.", *ev, notes=notes)
        return passed("No browser profile is set to show websites your local addresses.", *ev, notes=notes)


# ------------------------------------------------------------------ HTTPS-Only Mode

HTTPS_ONLY_PREF = "dom.security.https_only_mode"
# Brave's own setting (Shields, "Upgrade connections to HTTPS"), a content setting's default: 2 Strict (asks first),
# 1 Disabled, and no entry at all for Standard (its default: falls back to HTTP). Set through brave://settings/shields
# on Brave 1.97 (Chromium 155) and read back: profile.default_content_setting_values.httpsUpgrades. Chromium's own
# page writes https_only_mode_enabled (seen on Chromium 153, with https_first_balanced_mode_enabled beside it).
BRAVE_HTTPS_STRICT = 2
HTTPS_PREFS = {True: (_DEFAULTS + "httpsUpgrades", _EXCEPTIONS + "httpsUpgrades.*,*.setting"),       # by whether it is Brave
               False: ("https_only_mode_enabled", "https_first_balanced_mode_enabled")}


def firefox_https_only(prefs: dict, app: str | MozProfile, policy) -> tuple[bool | None, str]:
    """(asks before an unencrypted page, in words; None when this browser's default isn't known). LibreWolf ships with
    it on (its policies.json); Firefox and the other forks with it off."""
    from ..browsers import UNKNOWN, load
    # Policies.sys.mjs: force_enabled and disallowed lock it; enabled only changes the default, which the profile's own
    # setting still wins over
    if policy == "force_enabled" or (policy == "enabled" and HTTPS_ONLY_PREF not in prefs):
        return True, "HTTPS-Only Mode on (a policy)"
    if policy == "disallowed":
        return False, "HTTPS-Only Mode off (a policy)"
    if isinstance(app, MozProfile):
        value = ff_value(app, prefs, HTTPS_ONLY_PREF)
    else:
        b = load().by_folder(app)
        value = prefs[HTTPS_ONLY_PREF] if HTTPS_ONLY_PREF in prefs else load().default(b.id, HTTPS_ONLY_PREF) if b \
            else UNKNOWN
    if value is True:
        return True, "HTTPS-Only Mode on" + ("" if HTTPS_ONLY_PREF in prefs else " (as the browser ships)")
    if prefs.get(HTTPS_ONLY_PREF + "_pbm") is True:
        return False, "HTTPS-Only Mode in private windows only"
    if value is UNKNOWN:
        return None, "couldn't tell: not set in the profile, and the app doesn't know this browser's default"
    return False, "HTTPS-Only Mode off"


def chromium_https_default(d: BrowserDir, installed: set[str] | None = None) -> tuple[bool | None, str]:
    """What "Always use secure connections" is in a Chromium-family profile that hasn't set it: the browser's default
    (browsers.yaml https_upgrades), by the version that last ran there (its Last Version). Chrome 157 and Chromium 157
    turn it on for public sites by default (kHttpsFirstBalancedModeAutoEnable), without writing it into Preferences;
    Chrome 154 to 156 had it on for some people through Google's field trials."""
    from ..browsers import UNKNOWN
    table = chromium_default(d, "https_upgrades", installed)
    if table is UNKNOWN or not isinstance(table, dict):
        return None, "Always use secure connections: not set, and the app doesn't know this browser's default"
    mode = table.get("mode")
    on = "on" if mode == "strict" else "on for public sites"
    if "from" not in table:
        return mode in ("strict", "balanced"), f"Always use secure connections: {on} (as the browser ships)"
    version = chromium_version(d)
    if version is None:
        return None, "Always use secure connections: not set, and which version last ran here couldn't be read"
    major = version[0]
    if major >= table["from"]:
        return True, f"Always use secure connections: {on} (the default from version {table['from']})"
    if "trial_from" in table and major >= table["trial_from"]:
        return None, (f"Always use secure connections: not set; in version {major} its maker turns it on for some "
                      "people and not others")
    return False, "Always use secure connections: off"


def chromium_https_only(browser: str | BrowserDir, prefs: dict, policy,
                        installed: set[str] | None = None) -> tuple[bool | None, str]:
    d = browser if isinstance(browser, BrowserDir) else None
    name = browser.browser if isinstance(browser, BrowserDir) else browser
    if name.startswith("Brave"):
        setting = dig(prefs, "profile", "default_content_setting_values", "httpsUpgrades")
        if setting is None:               # where its source suggests an every-site rule would be; not seen written
            setting = dig(prefs, "profile", "content_settings", "exceptions", "httpsUpgrades", "*,*", "setting")
        if setting == BRAVE_HTTPS_STRICT:
            return True, "Upgrade connections to HTTPS: Strict"
        return False, "Upgrade connections to HTTPS: " + ("off" if setting == 1 else "Standard (falls back to HTTP)")
    if policy in ("force_enabled", "force_balanced_enabled"):
        return True, "Always use secure connections: on (a policy)"
    if policy == "disallowed":
        return False, "Always use secure connections: off (a policy)"
    strict, balanced = prefs.get("https_only_mode_enabled"), prefs.get("https_first_balanced_mode_enabled")
    if strict is True:
        return True, "Always use secure connections: on"
    if balanced is True:
        return True, "Always use secure connections: on for public sites"
    if strict is False or balanced is False or d is None:
        return False, "Always use secure connections: off"
    return chromium_https_default(d, installed)


@register
class HttpsOnly(ProfileCheck):
    id = "br.https_only"

    def judge(self, scan: Scan, firefox, chromium) -> Outcome:
        ev, silent, unsure = [], [], []
        odd: list[tuple[str, FormatChanged]] = []
        for p in firefox:
            ok, text = firefox_https_only(firefox_prefs(scan.host, p.path), p, ff_policies(scan, p).get("HttpsOnlyMode"))
            ev.append(Evidence.val(p.label, text))
            if ok is False:
                silent.append(p.label)
            elif ok is None:
                unsure.append(p.label)
        installed = installed_ids(scan) if chromium else set()
        for d, profiles in chromium:
            policy = chromium_policy(scan, d).get("HttpsOnlyMode")
            for prof in profiles:
                brave = d.browser.startswith("Brave")
                decided = not brave and policy in ("force_enabled", "force_balanced_enabled", "disallowed")
                prefs, untold = ({}, set()) if decided else chromium_prefs(scan, d, prof, *HTTPS_PREFS[brave], odd=odd)
                ok, text = chromium_https_only(d, prefs, policy, installed)
                if untold and not (ok and (brave or any(prefs.get(k) is True for k in HTTPS_PREFS[False]))):
                    ok, text = None, NOT_TOLD           # its default isn't what counts either
                ev.append(Evidence.val(f"{d.label}, {prof.name}", text))
                if ok is False:
                    silent.append(f"{d.label}, {prof.name}")
                elif ok is None:
                    unsure.append(f"{d.label}, {prof.name}")
        if silent:
            n = len(silent)
            return failed(f"{n} browser profile{'s open' if n > 1 else ' opens'} unencrypted pages without asking "
                          "first.", *ev, notes=_odd_notes(scan, odd), partial=bool(odd))
        if unsure:
            return unknown(f"Couldn't tell whether {', '.join(unsure)} ask{'s' if len(unsure) == 1 else ''} before "
                           "opening an unencrypted page.", *ev, notes=_odd_notes(scan, odd))
        return passed("Every browser profile asks before opening an unencrypted page.", *ev)


# ------------------------------------------------------------------ sites allowed the camera, microphone or location

SITE_PERMISSIONS = (("camera", "camera", "media_stream_camera", "Camera"),
                    ("microphone", "microphone", "media_stream_mic", "Microphone"),
                    ("location", "geo", "geolocation", "Location"))
# Firefox's permissions.default.* and Chromium's default content settings: 1 allows every site
ALLOW, BLOCK = 1, 2
CHROMIUM_ASK = 3                # Chromium's own number for asking, as its policies give it


@dataclass(frozen=True)
class SitePerms:
    """What a browser profile lets websites have, by "camera", "microphone" and "location"."""
    counts: Mapping[str, int | None]        # sites allowed it, a policy's included; None: couldn't be read
    defaults: Mapping[str, int]             # for every other site: 0 ask, ALLOW, BLOCK
    managed: Mapping[str, int]              # of `counts`, those a policy on this computer allows
    usable: Mapping[str, int | None]        # of `counts`, those that can use it as the policies stand
    asks: frozenset[str] = frozenset()      # those for which a policy has every other site ask, remembered or not
    unsure: frozenset[str] = frozenset()    # those a policy lists sites for, where whether the browser follows it would
    #                                         change the answer and couldn't be told: `usable` is the fewest it can be
    listed_all: frozenset[str] = frozenset()    # those a policy's list allows every site, whatever the default is
    untold: frozenset[str] = frozenset()    # those of which something in the profile isn't kept as this version knows it: at
    #                                         least `counts` sites are allowed it

    @property
    def held_back(self) -> int:
        """Permissions the profile remembers that a policy on this computer keeps from working."""
        return sum(n - k for name, n in self.counts.items()
                   if n is not None and (k := self.usable[name]) is not None and name not in self.unsure)


def _site(origin: str) -> str:
    """A site as Firefox names it, in its database ("https://a.example^userContextId=2") or in a policy
    ("https://a.example:443/"), in one form, so that the same one named twice counts once. Firefox's name one origin
    each, so a default port says nothing; Chromium's are patterns, where it does (SitePattern)."""
    s = origin.split("^")[0].strip().lower()
    scheme, sep, rest = s.partition("://")
    if not sep:
        return s
    return f"{scheme}://" + rest.split("/")[0].removesuffix({"https": ":443", "http": ":80"}.get(scheme, ""))


def _policy_sites(value) -> set[str]:
    return {_site(v) for v in value if isinstance(v, str) and v.strip()} if isinstance(value, list) else set()


# schemes whose sites have no port, and which Chromium's patterns take only with a name (kNonWildcardDomainNonPortSchemes)
PORTLESS = ("chrome-extension", "chrome-search", "chrome", "chrome-untrusted", "devtools", "isolated-app")


@dataclass(frozen=True)
class SitePattern:
    """The sites a rule of Chromium's is for, in its policies and in what its profiles remember alike
    (content_settings_pattern.cc): a scheme, a host and a port, "" being any. A port that is given is that one only,
    a default one too: "https://a.example:443" says nothing of a.example's port 8443."""
    scheme: str = ""
    host: str = ""                  # a file's path, for file://
    port: str = ""
    under: bool = False             # "[*.]": the host and every name under it

    @classmethod
    def read(cls, text: str) -> SitePattern | None:
        """None for one that Chromium ignores as no pattern ("https://*.a.example": a "*" is the whole host)."""
        scheme, sep, rest = text.partition("://")
        scheme, rest = (scheme.lower(), rest) if sep else ("", text)
        if scheme == "*":
            scheme = ""
        if re.search(r"\s", text):
            return None
        if scheme == "file":
            return cls(scheme, "" if rest == "/*" else rest) if re.fullmatch(r"/[^*]+|/\*", rest) else None
        m = re.fullmatch(r"(\[[^\]]*\][^:/]*|[^:/]*)(?::(\*|[0-9]*))?(/.*)?", rest)
        if m is None or not m[1] or scheme not in ("", "http", "https", *PORTLESS):
            return None
        under = m[1].startswith("[*.]")
        host, port = m[1].removeprefix("[*.]").lower().rstrip("."), "" if m[2] in (None, "*") else m[2]
        if m[1] in ("*", "[*.]"):
            host = ""
        elif not host:
            return None
        if "*" in host or (under and re.search(r"^[.\[]|(^|\.)([0-9]+|0x[0-9a-f]*)$", host)) or \
                (scheme in PORTLESS and (not host or under or m[2])):
            return None
        return cls(scheme, _ascii_host(host), port, under and bool(host))

    def covers(self, other: SitePattern) -> bool:
        """Whether every site of the other's is one of this one's."""
        if self.scheme not in ("", other.scheme) or self.port not in ("", other.port):
            return False
        if self.host in ("", other.host):
            return not self.host or self.under or not other.under
        return self.under and "/" not in other.host and other.host.endswith("." + self.host)

    @property
    def rank(self) -> tuple:
        """Of several that cover a site, Chromium goes by the one whose host says the most, then the port, then the
        scheme, whichever of its lists it is in (ContentSettingsPattern::Compare)."""
        return bool(self.host) and not self.under, len(self.host), bool(self.port), bool(self.scheme)


EVERY_SITE = SitePattern()
# What stands for the web at large: a rule that covers it is one for any site there is (these permissions are only for
# https pages and this computer's own), though it need not be one for http://localhost
ANY_HTTPS = SitePattern("https", "", "443")


def _ascii_host(host: str) -> str:
    """The name as Chromium keeps it ("xn--bcher-kva.example"); as given where Python's older rules would make another
    name of it, which then matches nothing."""
    if host.isascii():
        return host
    try:
        name = host.encode("idna").decode("ascii")
        return name if name.encode("ascii").decode("idna") == host else host
    except UnicodeError:
        return host


def _patterns(value) -> set[SitePattern]:
    """The patterns of a policy's list, less those Chromium ignores. It trims each, and one may end in ",*" (on whichever
    page it is)."""
    return {p for v in value if isinstance(v, str) and (p := SitePattern.read(v.strip().removesuffix(",*").rstrip()))} \
        if isinstance(value, list) else set()


def _rule(rules: Mapping[SitePattern, int], site: SitePattern) -> SitePattern | None:
    """The rule that decides for a site, None where none does."""
    return max((r for r in rules if r.covers(site)), key=lambda r: r.rank, default=None)


def firefox_site_permissions(scan: Scan, p: MozProfile) -> SitePerms:
    """The sites a Firefox-family profile allows each permission: remembered for good, or until a date not yet passed
    (permissions.sqlite, read-only), and those the Permissions policy allows, which Firefox keeps out of the profile
    (EXPIRE_POLICY). Its BlockNewRequests sets the default, over the profile's own only when Locked
    (Policies.sys.mjs). A site it blocks can't use one remembered: Firefox drops that at its next start
    (PermissionManager.cpp)."""
    import time
    from ._util import sqlite_rows
    now_ms = int(time.time() * 1000)
    prefs = firefox_prefs(scan.host, p.path)
    policy = ff_policies(scan, p).get("Permissions")
    db = p.path / "permissions.sqlite"
    rows: list[tuple] | None
    try:
        db.stat()
    except FileNotFoundError:
        rows = []   # the profile has never remembered a permission
    except OSError:
        rows = None
    else:
        rows = sqlite_rows(db, "SELECT type, origin FROM moz_perms WHERE type IN ('camera','microphone','geo') "
                               f"AND permission = 1 AND (expireType = 0 OR (expireType = 2 AND expireTime > {now_ms}))")
    counts: dict[str, int | None] = {}
    usable: dict[str, int | None] = {}
    defaults, managed = {}, {}
    for name, ff, _, label in SITE_PERMISSIONS:
        rule = policy.get(label) if isinstance(policy, dict) else None
        rule = rule if isinstance(rule, dict) else {}
        allowed = _policy_sites(rule.get("Allow"))
        blocked = _policy_sites(rule.get("Block"))
        own = [_site(str(origin)) for kind, origin in rows or [] if kind == ff]
        works = [s for s in own if s in allowed or s not in blocked]
        counts[name] = len(own) + len(allowed - set(own)) if rows is not None else None
        usable[name] = len(works) + len(allowed - set(own)) if rows is not None else None
        managed[name] = len(allowed)
        value = prefs.get(f"permissions.default.{ff}")
        if rule.get("BlockNewRequests") is True and (value is None or rule.get("Locked") is True):
            value = BLOCK
        defaults[name] = value if value in (ALLOW, BLOCK) else 0
    return SitePerms(counts, defaults, managed, usable)


# Chromium's policies for each (its policy_definitions): the sites allowed it without a prompt, those refused it, the
# switch that refuses it to every site not allowed, and the default for every site (DefaultMediaStreamSetting is the old
# one for the camera and microphone). Its source (2026-12-28): the switch comes before anything the profile remembers
# (media_stream_device_permissions.cc), and so does a default set by policy, whichever it is: "any user defined
# exceptions (patterns) for this type are ignored" (content_settings_policy_provider.cc). Asked of Chromium 159 for a site
# its profile remembered, under each of them: denied, or prompt where the policy is to ask, and still remembered.
CHROMIUM_SITE_POLICIES = {
    "camera": ("VideoCaptureAllowedUrls", "", "VideoCaptureAllowed", "DefaultMediaStreamSetting"),
    "microphone": ("AudioCaptureAllowedUrls", "", "AudioCaptureAllowed", "DefaultMediaStreamSetting"),
    "location": ("PreciseGeolocationAllowedForUrls", "GeolocationBlockedForUrls", "", "DefaultGeolocationSetting")}
LOCATION_LISTS_FROM = 144       # the version its two lists for location came with (supported_on); the default is as old as 10


@dataclass(frozen=True)
class _Reading:
    """One permission in one profile, as the policies stand."""
    count: int
    usable: int | None          # None: what the profile remembers couldn't be read, and would count
    managed: int
    default: int
    asks: bool
    listed_all: bool


def _site_reading(name: str, policy: dict, own: set[SitePattern] | None, preset: int, lists: bool) -> _Reading:
    """The sites a profile remembers (`own`, None unread) and its default, under the policies: with their lists of sites,
    or as a browser that doesn't know those would have it."""
    urls, refused, switch, default = CHROMIUM_SITE_POLICIES[name]
    ruled = policy.get(default) if policy.get(default) in (ALLOW, BLOCK, CHROMIUM_ASK) else None
    allowed, blocked = (_patterns(policy.get(urls)), _patterns(policy.get(refused))) if lists else (set(), set())
    if name != "location":
        allowed.discard(EVERY_SITE)                     # the capture policies don't take it: it allows nothing
        ruled = BLOCK if policy.get(switch) is False else None if ruled == ALLOW else ruled      # they have no such value
    rules = {EVERY_SITE: ruled} if ruled is not None else {}
    listed = dict.fromkeys(allowed, ALLOW) | dict.fromkeys(blocked, BLOCK)      # in both lists, it is refused: that one
    rules |= listed                                                             # is applied last
    managed = {p for p, v in listed.items() if v == ALLOW}
    extra, works = 0, 0                                 # of the profile's own, those no policy names as allowed too
    for site in own or ():
        by = _rule(rules, site)
        if by in managed and by.host and not by.under:
            continue
        extra += 1
        # what the profile remembers counts only where no policy decides for the site
        works += by is None or rules[by] == ALLOW
    web = _rule(rules, ANY_HTTPS)
    web_default, rest = preset if web is None else rules[web], rules.get(EVERY_SITE, preset)
    return _Reading(extra + len(managed),
                    works + len(managed) if own is not None or EVERY_SITE in rules else None, len(managed),
                    ALLOW if web_default == ALLOW else BLOCK if web_default == rest == BLOCK else 0,
                    rules.get(EVERY_SITE) == CHROMIUM_ASK, web in managed)


def chromium_site_permissions(scan: Scan, d: BrowserDir, prof: Path, odd: list[tuple[str, FormatChanged]] | None = None) -> SitePerms:
    """The sites a Chromium-family profile allows each permission: its Preferences', and those the policies of this
    computer allow without asking, whatever the profile says; and how many of them the policies let use it."""
    unread = cant_read(prof / "Preferences")
    bad: list[tuple[str, FormatChanged]] = []
    prefs, not_told = ({}, set()) if unread else chromium_prefs(
        scan, d, prof, *(base + key for _, _, key, _ in SITE_PERMISSIONS for base in (_DEFAULTS, _EXCEPTIONS)), odd=bad)
    exceptions = dig(prefs, "profile", "content_settings", "exceptions", default={})
    policy = chromium_policy(scan, d)
    version = policy_version(d)
    readings: dict[str, _Reading] = {}
    unsure, untold = set(), set()
    for name, _, key, _ in SITE_PERMISSIONS:
        by_lists = [True] if name != "location" else [True, False] if version is None else [version[0] >= LOCATION_LISTS_FROM]
        sites = exceptions.get(key) or {}
        strange = [k for k, v in sites.items() if not isinstance(v, dict) or "setting" in v and not _is_int(v["setting"])]
        own = None if unread else {             # one in a form the app doesn't know still counts
            SitePattern.read(k.split(",")[0]) or SitePattern(host=k)
            for k, v in sites.items() if k not in strange and v.get("setting") == ALLOW}
        if (strange or not_told & {_DEFAULTS + key, _EXCEPTIONS + key}) and any(_site_reading(name, policy, None, 0, x).usable is None for x in by_lists):
            untold.add(name)                    # and no policy this browser goes by, or may, says it for every site
        if strange:
            bad.append((f"{d.label}, {prof.name}", FormatChanged(prof / "Preferences", f"what it remembers of a site's {name} "
                                                                 "isn't kept as this version knows it")))
        preset = dig(prefs, "profile", "default_content_setting_values", key, default=0)
        r = _site_reading(name, policy, own, preset, by_lists[0])
        if len(by_lists) > 1:
            # shown as if it didn't go by the lists, and sure only of what holds either way
            known, r = r, _site_reading(name, policy, own, preset, False)
            if known.usable is not None and r.usable is not None and \
                    (known.usable, known.default == ALLOW) != (r.usable, r.default == ALLOW):
                unsure.add(name)
                r = replace(r, usable=min(r.usable, known.usable),
                            default=r.default if known.default == ALLOW or r.default != ALLOW else 0)
        readings[name] = r
    if odd is not None:
        odd += bad[:1]
    return SitePerms({k: None if unread else r.count for k, r in readings.items()},
                     {k: r.default for k, r in readings.items()}, {k: r.managed for k, r in readings.items()},
                     {k: r.usable for k, r in readings.items()},
                     frozenset(k for k, r in readings.items() if r.asks), frozenset(unsure),
                     frozenset(k for k, r in readings.items() if r.listed_all), frozenset(untold))


def _permission_summary(perms: SitePerms) -> str:
    parts = []
    for name, *_ in SITE_PERMISSIONS:
        n, by_policy = perms.counts.get(name), perms.managed.get(name)
        part = f"{name}: {'?' if n is None else n} site{'' if n == 1 else 's'}"
        if by_policy:
            part += f" ({'' if by_policy == n else f'{by_policy} '}by a policy)"
        if name in perms.untold:
            part += ", and what else is kept of it couldn't be told"
        k = perms.usable.get(name)
        if name in perms.unsure:
            part += ", but a policy also lists sites for it, and whether this browser goes by that list couldn't be told"
        elif n is not None and k is not None and k < n:
            which = "which can't" if n == 1 else f"{f'only {k}' if k else 'none'} of which can"
            whom = "it" if n == 1 else "the others" if k else "them"
            part += f", {which} use it " + (f"without asking now (a policy has {whom} ask each time)" if name in perms.asks
                                            else f"now (a policy blocks {whom})")
        if perms.defaults.get(name) == ALLOW:
            part += ", and every other site without asking"
        elif perms.defaults.get(name) == BLOCK:
            part += ", new requests blocked"
        parts.append(part)
    return "; ".join(parts)


MANAGED_SITES = ("A policy file on this computer allows them (in /etc/firefox/policies, or the managed folder of the "
                 "browser's own in /etc), for every account, so the browser's own list can't take them away: only "
                 "whoever looks after the file can. about:policies (Firefox) and chrome://policy show what it sets.")


@register
class SitePermissions(ProfileCheck):
    id = "br.site_permissions"

    def judge(self, scan: Scan, firefox, chromium) -> Outcome:
        ev, allowed, managed, held, everyone, unread, unsure, untold = [], 0, 0, 0, [], [], [], []
        odd: list[tuple[str, FormatChanged]] = []
        rows = [(p.label, firefox_site_permissions(scan, p)) for p in firefox]
        rows += [(f"{d.label}, {prof.name}", chromium_site_permissions(scan, d, prof, odd))
                 for d, profiles in chromium for prof in profiles]
        for label, perms in rows:
            ev.append(Evidence.val(label, _permission_summary(perms)))
            by_policy = sum(perms.managed.values())
            # a database that couldn't be read leaves the policy's, which are known
            allowed += sum(perms.managed[k] if n is None else n for k, n in perms.usable.items())
            managed += by_policy
            held += perms.held_back
            if ALLOW in perms.defaults.values():
                everyone.append(label)
            if None in perms.counts.values():
                unread.append(label)
            if perms.unsure:
                unsure.append(label)
            if perms.untold:
                untold.append(label)
        notes = _odd_notes(scan, odd)
        if unread:
            notes.append(Note("limitation", "Saved permissions couldn't be read",
                              f"{', '.join(unread)}: the sites the profile remembers couldn't be read (permissions.sqlite "
                              "in a Firefox profile), so they aren't counted."))
        if unsure:
            notes.append(Note("limitation", "A policy's sites for location couldn't be judged",
                              f"{', '.join(unsure)}: a policy on this computer lists sites that may or may not use your "
                              f"location. Browsers built on Chromium {LOCATION_LISTS_FROM} or later go by such a list, and "
                              "which one this is built on couldn't be told from its files. The browser's own page "
                              "chrome://policy shows it: a policy it doesn't know is marked as unknown there."))
        if managed:
            notes.append(Note("info", f"{managed} set by a policy", MANAGED_SITES))
        it, they = ("it", "it works") if held == 1 else ("them", "they work")
        if held:
            notes.append(Note("info", f"{held} remembered permission{'s' if held > 1 else ''} can't be used now",
                              f"A policy on this computer blocks {it}, or has the site ask each time. The browser still "
                              f"remembers {it}: {they} again if the policy goes, and the list is a record of sites you "
                              f"used. The browser's settings page for each permission is where to remove {it}, if the policy "
                              "leaves that open."))
        findings = {"site_default_allow": bool(everyone)}
        if everyone:
            return failed(f"Every website can use the camera, microphone or location without asking in "
                          f"{', '.join(everyone)}.", *ev, findings=findings, notes=notes, partial=bool(unread or unsure or untold))
        if allowed:
            are = "are" if allowed > 1 else "is"
            how = f"{are} remembered" if not managed else f"{are} set by a policy on this computer" if managed == allowed \
                else f"{are} remembered, {managed} of them set by a policy on this computer"
            return failed(f"{allowed} permission{'s' if allowed > 1 else ''} for websites to use your camera, microphone "
                          f"or location {how}." + (f" {held} more can't be used while a policy stands." if held else ""),
                          *ev, findings=findings, notes=notes, partial=bool(unread or unsure or untold))
        if unread:
            return unknown("Couldn't check all saved camera, microphone and location permissions.", *ev, notes=notes)
        if untold:
            return unknown(f"Couldn't tell which websites can use your camera, microphone or location in {', '.join(untold)}: its "
                           "settings aren't in the form this check expects.", *ev, notes=notes)
        if unsure:
            return unknown(f"Couldn't tell which websites can use your location without asking in {', '.join(unsure)}: a "
                           "policy lists some, and whether the browser goes by it isn't known.", *ev, notes=notes)
        return passed("No website is allowed to use your camera, microphone or location without asking" + (
            f": the {f'{held} permissions' if held > 1 else 'one permission'} a browser remembers can't be used while a "
            "policy on this computer stands." if held else "."), *ev, findings=findings, notes=notes)


# ------------------------------------------------------------------ accounts and ad features

# Chromium browsers whose own sync is end-to-end encrypted whatever the user sets: Brave's (keys from the sync
# chain's code) and Vivaldi's (its encryption password)
E2E_SYNC_BROWSERS = ("Brave", "Vivaldi")


@dataclass
class SyncState:
    label: str          # "Firefox profile abcd.default-release", "Google Chrome, Default"
    browser: str        # "Firefox", "Google Chrome", "Brave"...
    # "readable", "passphrase", "e2e", "account" (signed in without sync: Chrome keeps passwords, addresses and payment
    # methods in the account), "signed_in" (signed in, sync not set up, what it keeps there not known), "untold" (its
    # settings aren't kept as this version knows them) or "off"
    state: str
    detail: str = ""


# sync.cached_passphrase_type: the proto's PassphraseType (components/sync/protocol/nigori_specifics.proto), which
# Chromium caches there: 1 implicit and 2 keystore (Google holds the key: it can read what is synced), 3 frozen implicit
# and 4 custom (a passphrase of the user's: end to end, IsExplicitPassphrase), 5 trusted vault (keys kept on the user's
# devices: Google calls it on-device encryption)
SYNC_PASSPHRASE = "cached_passphrase_type"
E2E_PASSPHRASES = (3, 4)
TRUSTED_VAULT = 5
# signed in without turning sync on, Chrome keeps these in the Google Account unless turned off for it (Chromium's
# IsTypeSelectedByDefaultInTransportMode: passwords, payments, addresses on; history and tabs off)
ACCOUNT_STORAGE = {"passwords": "passwords", "autofill": "addresses", "payments": "payment methods"}


def _account_types_off(prefs: dict) -> set[str] | None:
    """Chrome keys account preferences by the base64 SHA-256 of the primary Gaia ID.
    Only the data types leave this function. An unidentified account cannot establish an opt-out."""
    import base64
    import hashlib
    per = dig(prefs, "sync", "selected_types_per_account")
    if per is None or per == {}:
        return set()
    primary = dig(prefs, "google", "services", "account_id")
    if not isinstance(per, dict) or not isinstance(primary, str) or not primary.isascii() or not primary.isdigit():
        return None
    key = base64.b64encode(hashlib.sha256(primary.encode("ascii")).digest()).decode("ascii")
    entry = per.get(key, {})
    if not isinstance(entry, dict):
        return None
    return {k for k in ACCOUNT_STORAGE if entry.get(f"sync.{k}", entry.get(k)) is False}


def chromium_sync_state(d: BrowserDir, prefs: dict) -> tuple[str, str]:
    """(state, what is in words) of a Chromium-family profile's account: only whether one is signed in, never which."""
    accounts = prefs.get("account_info")
    signed_in = (bool(accounts) if isinstance(accounts, list) else False) or \
        bool(dig(prefs, "google", "services", "account_id"))
    setup = dig(prefs, "sync", "has_setup_completed") is True or dig(prefs, "sync", "requested") is True or \
        dig(prefs, "google", "services", "consented_to_sync") is True
    kind = dig(prefs, "sync", SYNC_PASSPHRASE)
    entered = dig(prefs, "sync", "encryption_bootstrap_token_per_account")
    # Helium's private sync (its settings page from 0.23; chrome/browser/sync/private_sync/private_sync_prefs.h): a
    # dictionary while set up, cleared when disconnected; an encrypted vault at a provider the user picks, its key kept
    # on the user's devices. Only that it is set up is said, never the provider or the vault's name
    private = dig(prefs, "helium", "private_sync", "configuration")
    if "helium" in d.ids and isinstance(private, dict) and private:
        return "e2e", "syncing to a private sync vault (end-to-end encrypted)"
    if setup:
        if d.browser.startswith(E2E_SYNC_BROWSERS):
            return "e2e", "syncing, end-to-end encrypted"
        if kind in E2E_PASSPHRASES or (isinstance(entered, dict) and any(entered.values())):
            return "passphrase", "syncing with a sync passphrase (end-to-end encrypted)"
        if kind == TRUSTED_VAULT:
            return "readable", ("syncing (the provider can read what is synced; passwords may be kept with on-device "
                                "encryption, which it says it can't read)")
        return "readable", "syncing (the provider can read what is synced)"
    b = _browser_of(d)
    if not signed_in:
        return "off", "not signed in"
    if b is not None and b.id == "chrome" and dig(prefs, "google", "services", "account_id") == "":
        # Chrome is signed in to the account named there and to no other (primary_account_manager.cc, its constructor):
        # one it only knows of is that of a website, Gmail say, and nothing is kept in it
        return "off", "not signed in to Chrome (only to a Google website in it)"
    if b is not None and b.id == "chrome" and not d.browser.startswith(E2E_SYNC_BROWSERS):
        off = _account_types_off(prefs)
        if off is None:
            return "signed_in", "signed in, sync off (the active account's storage settings couldn't be identified)"
        kept = [w for k, w in ACCOUNT_STORAGE.items() if k not in off]
        if kept:
            return "account", (f"signed in, sync off: {', '.join(kept)} are kept in the Google Account, which Google can "
                               "read")
        return "off", "signed in, sync off, and nothing kept in the account"
    return "signed_in", "signed in, sync not set up (what the browser keeps in the account couldn't be told)"


# what else tells how it is, once that it syncs, or that things are kept in the account, is known
SYNC_HOW = {"readable": {"sync.cached_passphrase_type", "sync.encryption_bootstrap_token_per_account"},
            "account": {"sync.selected_types_per_account", "google.services.account_id"}}
SYNC_PREFS = ("account_info", "google.services.consented_to_sync", "sync.has_setup_completed", "sync.requested",
              *sorted(set().union(*SYNC_HOW.values())))


def sync_states(scan: Scan, odd: list[tuple[str, FormatChanged]] | None = None) -> list[SyncState]:
    """Each browser profile's sync: whether the provider can read what it copies. Only whether an account is set
    up is read, never which."""
    firefox, chromium = _browsers(scan)
    out = []
    for p in firefox:
        signed_in = bool(firefox_prefs(scan.host, p.path).get("services.sync.username"))
        out.append(SyncState(p.label, p.app, "e2e" if signed_in else "off",
                             f"signed in to {'Firefox' if p.app == 'Firefox' else p.app} Sync (end-to-end encrypted)"
                             if signed_in else "not signed in"))
    for d, profiles in chromium:
        for prof in profiles:
            prefs, untold = chromium_prefs(scan, d, prof, *SYNC_PREFS, *(["helium.private_sync.configuration"] if "helium" in d.ids
                                                                         else []), odd=odd)
            state, detail = chromium_sync_state(d, prefs)
            # what is there still tells that it syncs; not how it is encrypted, or what else it keeps, where that is odd
            if untold & SYNC_HOW.get(state, untold) and state not in ("e2e", "passphrase"):
                state, detail = "untold", NOT_TOLD
            elif untold and state == "account":     # (whether it syncs is among these, and doesn't change what is kept there)
                detail = detail.replace("sync off", f"whether it syncs {NOT_TOLD}")
            out.append(SyncState(f"{d.label}, {prof.name}", d.browser, state, detail))
    return out


SYNC_WORDS = {"readable": "syncing (the provider can read what is synced)",
              "passphrase": "syncing with a sync passphrase (end-to-end encrypted)",
              "e2e": "syncing, end-to-end encrypted", "signed_in": "signed in, sync not set up", "off": "not signed in",
              "account": "signed in: passwords, addresses and payment methods kept in the account"}


@register
class AccountSync(ProfileCheck):
    id = "br.account_sync"

    def judge(self, scan: Scan, firefox, chromium) -> Outcome:
        odd: list[tuple[str, FormatChanged]] = []
        states = sync_states(scan, odd)
        notes = _odd_notes(scan, odd)
        ev = [Evidence.val(s.label, s.detail or SYNC_WORDS[s.state]) for s in states]
        readable = [s for s in states if s.state in ("readable", "account")]
        sealed = [s for s in states if s.state in ("e2e", "passphrase")]
        unsure = [s for s in states if s.state == "signed_in"]
        untold = [s for s in states if s.state == "untold"]
        if readable:
            return failed(f"{len(readable)} profile{'s copy' if len(readable) > 1 else ' copies'} history, passwords or "
                          "other browsing data to an online account whose provider can read them.", *ev, notes=notes,
                          partial=bool(untold) or any(NOT_TOLD in s.detail for s in readable))
        if sealed:
            # end-to-end encrypted: the provider holds only what it can't read, so a risk, not a problem
            return warned(f"{len(sealed)} profile{'s copy' if len(sealed) > 1 else ' copies'} history, passwords or "
                          "tabs to an online account, end-to-end encrypted: the provider can't read them.", *ev,
                          partial=bool(untold), notes=[*notes, Note("info", "What end-to-end encrypted sync still gives away",
                                      "The provider can't read what is synced, but it holds a copy, sees when and from "
                                      "where each device syncs, and anyone who learns the account's password (or the "
                                      "sync passphrase or code) can read everything. A strong password of its own, "
                                      "and two-step sign-in, keep it that way.")])
        if untold:
            return unknown(f"Couldn't tell whether {', '.join(s.label for s in untold)} sync{'s' if len(untold) == 1 else ''} to an "
                           "online account: the settings aren't in the form this check expects.", *ev, notes=notes)
        if unsure:
            return unknown(f"{', '.join(s.label for s in unsure)}: signed in to an account without sync; what the "
                           "browser keeps in that account couldn't be told.", *ev, notes=notes)
        return passed("No browser profile syncs to an online account.", *ev)


# Features that report what you browse: (Chromium Preferences key or Firefox pref, what it does, and for Chromium the
# policy that turns it off for every user); each browser's default comes from browsers.yaml (`defaults`), or False for
# what no browser turns on by itself (the Privacy Sandbox, "Make searches and browsing better", Enhanced Safe Browsing).
# Only a setting that is on in the profile itself counts as a finding. A browser default is listed in a note: counting
# it would make every stock Firefox and Chrome profile a finding.
# The Privacy Sandbox keys are written only once the user answers Chrome's ad privacy notice; Google announced in
# October 2025 that it is retiring Topics, Protected Audience and Attribution Reporting, and Chrome 154 and later clear
# the keys (PrivacySandboxAdPrivacyUxDeprecation): they count where an older Chrome still has them on.
ENHANCED_SAFE_BROWSING = "enhanced Safe Browsing (sends URLs)"
CHROMIUM_AD_PREFS = (("privacy_sandbox.m1.topics_enabled", "ad topics from your history", "PrivacySandboxAdTopicsEnabled"),
                     ("privacy_sandbox.m1.fledge_enabled", "site-suggested ads", "PrivacySandboxSiteEnabledAdsEnabled"),
                     ("privacy_sandbox.m1.ad_measurement_enabled", "ad measurement", "PrivacySandboxAdMeasurementEnabled"),
                     # "Make searches and browsing better": the address of every page visited, sent to Google; off
                     # until turned on, and turned on with history sync (unified_consent_service.cc)
                     ("url_keyed_anonymized_data_collection.enabled", "the address of every page you visit, sent to "
                      "Google (\"Make searches and browsing better\")", "UrlKeyedAnonymizedDataCollectionEnabled"),
                     ("search.suggest_enabled", "search suggestions as you type", "SearchSuggestEnabled"),
                     # a policy with a value rather than false: SafeBrowsingProtectionLevel 1 is standard protection
                     ("safebrowsing.enhanced", ENHANCED_SAFE_BROWSING, ("SafeBrowsingProtectionLevel", 1)))
REGION = "region"           # on by default in some countries only (Firefox Suggest, sponsored shortcuts)
FIREFOX_AD_PREFS = (("browser.search.suggest.enabled", "search suggestions as you type", None),
                    ("browser.urlbar.suggest.quicksuggest.sponsored", "sponsored address bar suggestions", None),
                    ("browser.newtabpage.activity-stream.showSponsoredTopSites", "sponsored shortcuts on the new tab page",
                     None),
                    # Firefox Suggest's online part: what you type goes to Mozilla's servers (Merino)
                    ("browser.urlbar.quicksuggest.online.enabled", "what you type in the address bar, sent to Mozilla "
                     "for suggestions", None))
AD_DEFAULTS_HOW = ("Firefox: Settings → Search → \"Show search suggestions\"; Settings → Home → \"Sponsored shortcuts\"; "
                   "Settings → Privacy & Security → Address Bar → \"Suggestions from sponsors\" and \"Improve the Firefox "
                   "Suggest experience\". Chrome: Settings → You and Google → Sync and Google services → \"Improve search "
                   "suggestions\", \"Autocomplete searches and URLs\" and \"Make searches and browsing better\".")
AI_NOTE = Note("info", "AI features send what you ask, and the page",
               "Chrome's Gemini, \"Help me write\" and tab comparison, and Firefox's AI chatbot in the sidebar, send what "
               "you ask them, with the page or text you give them, to their provider when you use them. The app doesn't "
               "read their settings: to see them, type AI into the search box of the browser's settings page.")


# policies that turn one of these on for every user, whatever the profile says (chromeenterprise.google/policies); the
# Privacy Sandbox's, set to true, only leave the choice to the user
FORCED_ON_BY = {"SearchSuggestEnabled": True, "UrlKeyedAnonymizedDataCollectionEnabled": True,
                "SafeBrowsingProtectionLevel": 2}


def _ad_settings(prefs: dict, table, policy: dict, get, default,
                 odd: Collection[str] = ()) -> tuple[list[str], list[str], list[str], list[str]]:
    """(features turned on in the profile, features on only as the browser's default, features whose default isn't
    known for this browser, features the profile says something of that the app can't make sense of: `odd`, or no yes or no)."""
    from ..browsers import UNKNOWN
    on, defaults, unsure, untold = [], [], [], []
    for key, what, policy_name in table:
        name, off = policy_name if isinstance(policy_name, tuple) else (policy_name, False)
        now = policy.get(name) if name else None
        if now is not None and type(now) is type(off) and now == off:
            continue                                        # turned off for every user
        if name in FORCED_ON_BY and type(now) is type(FORCED_ON_BY[name]) and now == FORCED_ON_BY[name]:
            on.append(f"{what}, by a policy")
            continue
        v = get(prefs, key)
        if v is True:
            on.append(what)
            continue
        if key in odd or v is not None and v is not False:
            untold.append(what)
            continue
        if v is False:
            continue
        d = default(key)
        if d is True:
            defaults.append(f"{what} (browser default)")
        elif d == REGION:
            defaults.append(f"{what} (browser default in some countries)")
        elif d is UNKNOWN:
            unsure.append(what)
    return on, defaults, unsure, untold


# what no browser turns on by itself
CHROMIUM_OFF_UNLESS_SET = frozenset({k for k, _, _ in CHROMIUM_AD_PREFS} - {"search.suggest_enabled"})


def chromium_ad_states(scan: Scan, chromium) -> list[tuple[BrowserDir, Path, list[str], list[str]]]:
    """(browser folder, profile, features turned on, features on as the browser's default) of each Chromium-based
    profile."""
    return [(d, prof, on, defaults) for d, prof, on, defaults, *_ in _chromium_ad_states(scan, chromium)]


# Brave has none of the others (the Privacy Sandbox, Google's page addresses and Enhanced Safe Browsing), whatever a profile brought
# over from Chrome says, and ships with this one off
BRAVE_AD_PREFS = tuple(x for x in CHROMIUM_AD_PREFS if x[0] == "search.suggest_enabled")


def _chromium_ad_states(scan: Scan, chromium, odd: list[tuple[str, FormatChanged]] | None = None):
    out = []
    installed = installed_ids(scan) if chromium else set()
    for d, profiles in chromium:
        policy, brave = chromium_policy(scan, d), d.browser.startswith("Brave")
        table = BRAVE_AD_PREFS if brave else CHROMIUM_AD_PREFS

        def default(key, d=d, brave=brave):
            return False if brave or key in CHROMIUM_OFF_UNLESS_SET else chromium_default(d, key, installed)
        for prof in profiles:
            prefs, bad = chromium_prefs(scan, d, prof, *(key for key, _, _ in table), odd=odd)
            out.append((d, prof, *_ad_settings(prefs, table, policy, lambda prefs, key: dig(prefs, *key.split(".")), default, bad)))
    return out


@register
class AdFeatures(ProfileCheck):
    id = "br.ad_features"

    def judge(self, scan: Scan, firefox, chromium) -> Outcome:
        ev, on, by_default, unsure, untold = [], [], [], [], []
        odd: list[tuple[str, FormatChanged]] = []

        def add(label: str, active: list[str], defaults: list[str], unknown_defaults: list[str], strange: list[str]) -> None:
            ev.append(Evidence.val(label, "; ".join([*([", ".join(active + defaults)] if active or defaults else []), *(
                [f"couldn't tell: {', '.join(strange)}" if len(strange) < 4 else NOT_TOLD] if strange else [])]) or "off"))
            if strange:
                untold.append(label)
            if active:
                on.append(label)
            elif defaults:
                by_default.append(label)
            if unknown_defaults:
                unsure.append(f"{label} ({', '.join(unknown_defaults)})")

        chat = []
        for p in firefox:
            prefs = firefox_prefs(scan.host, p.path)
            add(p.label, *_ad_settings(prefs, FIREFOX_AD_PREFS, {}, lambda prefs, key: prefs.get(key),
                                       lambda key, p=p: ff_value(p, {}, key)))
            if prefs.get("browser.ml.chat.provider"):
                chat.append(p.label)
        for d, prof, active, defaults, unknown_defaults, strange in _chromium_ad_states(scan, chromium, odd):
            add(f"{d.label}, {prof.name}", active, defaults, unknown_defaults, strange)
        notes = _odd_notes(scan, odd)
        if by_default:
            notes.append(Note("info", "Some are on as the browser's default",
                              f"In {', '.join(by_default)}, features that send what you type or browse are on because "
                              "that is how the browser ships, not because they were turned on. Most people have them, "
                              f"so they aren't counted as a finding. To turn them off: {AD_DEFAULTS_HOW}"))
        if unsure:
            notes.append(Note("limitation", "Defaults the app doesn't know",
                              f"{'; '.join(unsure)}: not set in the profile, and the app doesn't know whether this browser "
                              "ships it on: look in its settings."))
        if chat:
            ev.append(Evidence.val("An AI chatbot is set up in the sidebar", ", ".join(chat)))
        notes.append(AI_NOTE)
        if on:
            return failed(f"Ad or suggestion features that report what you browse are turned on in {len(on)} profile"
                          f"{'s' if len(on) > 1 else ''}.", *ev, notes=notes, partial=bool(untold))
        if untold:
            return unknown(f"Couldn't tell whether features that report what you browse are turned on in {', '.join(untold)}: a setting "
                           "isn't in the form this check expects.", *ev, notes=notes)
        return passed("Nothing that reports what you browse is turned on beyond the browsers' defaults."
                      if by_default or unsure else "Ad profiling and reporting suggestions are off.", *ev, notes=notes)


# ------------------------------------------------------------------ which browsers, and the default

# system application folders, and how what is in them was installed
SYSTEM_APP_DIRS = (("/usr/share/applications", "package"), ("/usr/local/share/applications", "installed by hand"),
                   ("/var/lib/flatpak/exports/share/applications", "Flatpak"),
                   ("/var/lib/snapd/desktop/applications", "Snap"))


@dataclass
class FoundBrowser:
    browser: Browser | None         # None for one the app doesn't know
    name: str
    installs: list[str]             # "package", "Flatpak", "Snap", "AppImage", "this account", ...
    desktop_ids: list[str]
    paths: list[Path]               # menu entries or AppImage files
    pinned: list[str]               # "GNOME dash", "Cinnamon panel", ...

    @property
    def key(self) -> str:
        return self.browser.id if self.browser else self.name

    def describe(self) -> str:
        out = ", ".join(dict.fromkeys(self.installs))
        return out + (f"; pinned to the {', '.join(dict.fromkeys(self.pinned))}" if self.pinned else "")


def _app_dirs(scan: Scan) -> list[tuple[Path, str]]:
    host, paths = scan.host, scan.paths
    out = [(paths.data_home / "flatpak/exports/share/applications", "Flatpak"),
           (paths.data_home / "applications", "this account")]
    out += [(host.sys_path(d), how) for d, how in SYSTEM_APP_DIRS]
    for d in (host.environ.get("XDG_DATA_DIRS") or "").split(":"):
        if d and not any(d.rstrip("/") + "/applications" == s for s, _ in SYSTEM_APP_DIRS):
            how = "Flatpak" if "flatpak" in d else "Snap" if "snapd" in d else "package"
            out.append((host.sys_path(f"{d.rstrip('/')}/applications"), how))
    return out


def _pins(scan: Scan) -> tuple[dict[str, list[str]], list[Path]]:
    """Desktop ids pinned to a dash, panel or favourites ({id: [where]}), and launcher files and
    AppImages pinned by path."""
    pinned: dict[str, list[str]] = {}
    files: list[Path] = []

    def add(ids: list, where: str) -> None:
        for i in ids:
            if isinstance(i, str):
                pinned.setdefault(i, []).append(where)

    for schema, where in (("org.gnome.shell", "GNOME dash"), ("org.cinnamon", "Cinnamon menu favourites")):
        v = scan.gnome.gsettings(schema, "favorite-apps")
        if isinstance(v, list):
            add(v, where)
    spices = scan.paths.config_home / "cinnamon/spices"
    for applet, key in (("grouped-window-list@cinnamon.org", "pinned-apps"), ("panel-launchers@cinnamon.org",
                                                                                "launcherList")):
        for f in children(spices / applet):
            data = read_json_quiet(f) if f.suffix == ".json" else None
            v = dig(data or {}, key, "value", default=[])
            if isinstance(v, list):
                add(v, "Cinnamon panel")
    plasma = read_text(scan.host, scan.paths.config_home / "plasma-org.kde.plasma.desktop-appletsrc") or ""
    for m in re.finditer(r"^launchers=(.*)$", plasma, re.M):
        for item in m.group(1).split(","):
            item = item.strip()
            if item.startswith("applications:"):
                add([item.split(":", 1)[1]], "KDE panel")
            elif item.startswith("file://"):
                files.append(Path(item[7:]))
    for launcher in children(scan.paths.config_home / "xfce4/panel"):
        if launcher.name.startswith("launcher-"):
            files += [f for f in children(launcher) if f.suffix == ".desktop"]
    return pinned, files


def installed_browsers(scan: Scan) -> list[FoundBrowser]:
    """Every browser on this computer: menu entries (native, Flatpak, Snap, this account's own), launchers
    and AppImages on the desktop and in the usual folders, and pins, matched against browsers.yaml."""
    from .. import browsers
    from .sandbox import APPIMAGE_DIRS
    data = browsers.load()
    found: dict[str, FoundBrowser] = {}
    pinned, pinned_files = _pins(scan)

    def add(b, name, how, desktop_id, path):
        f = found.setdefault(b.id if b else name, FoundBrowser(b, b.name if b else name, [], [], [], []))
        f.installs.append(how)
        if desktop_id:
            f.desktop_ids.append(desktop_id)
            f.pinned += pinned.get(desktop_id, [])
        f.paths.append(path)

    def entry(path: Path, how: str):
        text = read_text(scan.host, path)
        e = browsers.read_desktop_entry(path, text) if text else None
        if e is None:
            return
        b = data.by_desktop(e.id)
        appimage = e.appimage
        if appimage and b is None:
            b = data.by_appimage(Path(appimage).name)
        if b is None and (not e.is_browser or e.no_display):        # a hidden helper entry isn't a browser to list
            return
        add(b, e.name, "AppImage" if appimage else how, e.id, path)

    for d, how in _app_dirs(scan):
        for f in children(d):
            if f.suffix == ".desktop":
                entry(f, how)
    desktop_dir = xdg_user_dir(scan.host, scan.paths, "DESKTOP") or scan.host.home / "Desktop"
    for f in children(desktop_dir):
        if f.suffix == ".desktop":
            entry(f, "a launcher on the desktop")
    for f in pinned_files:
        if f.suffix == ".desktop":
            entry(f, "a panel launcher")
    appimage_dirs = [scan.host.home / d for d in APPIMAGE_DIRS] + [desktop_dir]
    for d in dict.fromkeys(appimage_dirs):
        for f in children(d):
            if f.suffix.lower() == ".appimage":
                b = data.by_appimage(f.name)
                if b is not None:
                    add(b, b.name, "AppImage", None, f)
    for f in pinned_files:
        if f.suffix.lower() == ".appimage":
            b = data.by_appimage(f.name)
            if b is not None:
                add(b, b.name, "AppImage", None, f)
                found[b.id].pinned.append("KDE panel")
    return sorted(found.values(), key=lambda f: f.name.lower())


def default_browser(scan: Scan) -> tuple[str | None, str]:
    """The default browser's menu entry id and how it was found, or (None, why not)."""
    from .. import browsers
    r = scan.host.run("xdg-settings", "get", "default-web-browser")
    if r.ok and r.stdout.strip().endswith(".desktop"):
        return r.stdout.strip(), "xdg-settings"
    desktops = [d.lower() for d in (scan.host.environ.get("XDG_CURRENT_DESKTOP") or "").split(":") if d]
    candidates = [scan.paths.config_home / f"{d}-mimeapps.list" for d in desktops]
    candidates += [scan.paths.config_home / "mimeapps.list", scan.host.sys_path("/etc/xdg/mimeapps.list"),
                   scan.paths.data_home / "applications/mimeapps.list",
                   scan.host.sys_path("/usr/share/applications/mimeapps.list")]
    for p in candidates:
        found = browsers.mimeapps_default(read_text(scan.host, p) or "")
        if found:
            return found, scan.host.display(p)
    if scan.context.desktop.is_kde:
        v = scan.kde.get("kdeglobals", "General", "BrowserApplication")
        if v and v.endswith(".desktop"):
            return v.lstrip("!"), "KDE's default applications"
    return None, "neither xdg-settings nor any mimeapps.list names a browser for web links"


def _default_of(scan: Scan, found: list[FoundBrowser]) -> tuple[FoundBrowser | None, str | None, str]:
    from .. import browsers
    did, how = default_browser(scan)
    if did is None:
        return None, None, how
    for f in found:
        if did in f.desktop_ids:
            return f, did, how
    b = browsers.load().by_desktop(did)
    return (FoundBrowser(b, b.name, ["not found among installed apps"], [did], [], []) if b else None), did, how


def _cite(f) -> str:
    return f"{f.text} (Source: {f.source}, checked {f.verified.isoformat()}.)"


def browser_notes(b: Browser, kind: Literal["info", "risk", "limitation"] = "info") -> list[Note]:
    """The app's view of a browser, then its receipts by topic."""
    from ..browsers import TOPIC_TITLES, TOPICS
    notes = [Note(kind, "DA Privacy Kit's view", b.why)] if b.why else []
    for topic in TOPICS:
        facts = [f for f in b.facts if f.topic == topic]
        if facts:
            notes.append(Note("info", TOPIC_TITLES[topic], " ".join(_cite(f) for f in facts)))
    return notes


EVERYDAY = Note("info", "Which browser to use",
                "For every day, Brave (better still, Brave Origin), LibreWolf, Waterfox or Zen, with history kept, are "
                "the most practical. Mullvad Browser and Tor Browser protect you far better, Tor Browser most of all, "
                "and best with a VPN on this computer too: your internet provider then can't see you use Tor. Never "
                "run a VPN on top of Tor.")


@register
class SurveillanceBrowsers(Check):
    id = "br.surveillance_browsers"

    def detect(self, scan: Scan) -> Outcome:
        from ..vpn import DataError
        try:
            found = installed_browsers(scan)
        except DataError as e:
            return unknown(f"The app's list of browsers couldn't be read: {e}")
        bad = [f for f in found if f.browser is not None and f.browser.cls == "surveillance"]
        default, did, how = _default_of(scan, found)
        known = did is not None
        bad_default = default.browser if known and default is not None and default.browser is not None and \
            default.browser.cls == "surveillance" else None
        is_bad_default = bad_default is not None
        findings = {
            "chrome_or_edge_installed": any(f.browser is not None and f.browser.no_ublock for f in bad),
            "surveillance_default": is_bad_default if known else None,
            "chrome_or_edge_default": (bad_default is not None and bad_default.no_ublock) if known else None,
        }
        ev = [Evidence.val(f.name, f.describe()) for f in bad]
        ev.append(Evidence.val("Default browser", default.name if default else (did or f"unknown ({how})")))
        if not bad:
            return passed("None of them was found on this computer.", *ev, findings=findings)
        notes = []
        for f in bad:
            if f.browser is not None:
                notes += [Note(n.kind if n.title != "DA Privacy Kit's view" else "risk", f"{f.name}: {n.title}", n.text)
                          for n in browser_notes(f.browser)]
        names = " and ".join(dict.fromkeys(f.name for f in bad))
        tail = f", and {default.name} is your default browser" if is_bad_default and default is not None else ""
        if not known:
            notes.append(Note("limitation", "The default browser couldn't be found", how[:200]))
        return failed(f"{names} {'is' if len(bad) == 1 else 'are'} installed{tail}.", *ev, notes=notes,
                      findings=findings)


@register
class DefaultBrowser(Check):
    id = "br.default_browser"

    def detect(self, scan: Scan) -> Outcome:
        from ..vpn import DataError
        try:
            found = installed_browsers(scan)
        except DataError as e:
            return unknown(f"The app's list of browsers couldn't be read: {e}")
        default, did, how = _default_of(scan, found)
        ev = [Evidence.val(f.name, f.describe()) for f in found[:20]]
        if did is None:
            return absent("No browser is installed.", *ev) if not found else \
                unknown(f"Couldn't tell which browser is the default: {how}.", *ev)
        b = default.browser if default else None
        name = default.name if default else did
        ev.insert(0, Evidence.val("Default browser", f"{name} (from {how})"))
        if b is not None and b.cls == "surveillance":
            return absent(f"Your default browser is {name}: see “Chrome, Edge, Opera or Yandex is installed”.",
                          *ev)
        findings = {"default_closed_ui": b is not None and b.cls == "closed_ui"}
        notes = (browser_notes(b) if b else []) + [EVERYDAY]
        if b is not None and b.cls == "privacy":
            return passed(f"Your default browser, {name}, is built for privacy.", *ev, notes=notes, findings=findings)
        return failed(f"Your default browser, {name}, isn't one built for privacy.", *ev, notes=notes,
                      findings=findings)


# other blockers people use: (name, Firefox add-on ids, Chrome Web Store ids, a pattern for its name, why it blocks
# less than uBlock Origin or "" when it blocks ads and trackers as fully)
OTHER_BLOCKERS = (
    ("AdGuard AdBlocker", ("adguardadblocker@adguard.com",), ("bgnkhhnnamicmpeenaelnjfhikgbkllg",),
     r"^AdGuard\b.*(Ad ?Blocker|Ad blocker)", ""),
    ("Ghostery", ("firefox@ghostery.com",), ("mlomiejdfkolichcflejclcbmpeaniij",), r"^Ghostery\b", ""),
    ("Privacy Badger", ("jid1-MnnxcxisBPnSXQ@jetpack",), ("pkehgijcmpdhfbdbbnkijodmdjhbjlgp",), r"^Privacy Badger\b",
     "it blocks the trackers it learns about, not ads as such"),
    ("Adblock Plus", ("{d10d0bf8-f5b5-c8b4-a8b2-2b3a1b6b0cc0}",), ("cfhdojbkjhnklbpkdaibdccddilifddb",),
     r"^Adblock Plus\b", "it lets \"acceptable ads\" through unless you turn that off in its settings"),
    ("AdBlock", ("jid1-NIfFY2CA8fy1tg@jetpack",), ("gighmmpiobklfepjocnamgkkbiglidom",), r"^AdBlock\b(?! Plus)",
     "it lets \"acceptable ads\" through unless you turn that off in its settings"),
)
NO_KNOWN_BLOCKER = "none"


def _blocker(exts: list[Extension], family: str) -> str:
    """What blocks ads and trackers in one profile: uBlock Origin, uBlock Origin Lite, another blocker the app knows
    (by its id or its name), or "none" (no blocker the app recognises)."""
    from ..browsers import UBO_CHROMIUM, UBO_FIREFOX, UBO_LITE
    ids = {e.id for e in exts}
    if (UBO_FIREFOX if family == "mozilla" else UBO_CHROMIUM) in ids:
        return "uBlock Origin"
    if family == "chromium" and UBO_LITE in ids:
        return "uBlock Origin Lite"
    for name, ff, cr, pattern, _less in OTHER_BLOCKERS:
        if ids & set(ff if family == "mozilla" else cr) or any(re.search(pattern, e.name, re.I) for e in exts):
            return name
    return NO_KNOWN_BLOCKER


def blocker_less(status: str) -> str:
    """Why a blocker blocks less than uBlock Origin, or ""."""
    if status == "uBlock Origin Lite":
        return "it can't block as much as uBlock Origin (Chrome's newer extension format limits it)"
    return next((less for name, *_, less in OTHER_BLOCKERS if name == status), "")


LIST_UNREAD = "its list of extensions couldn't be read"


def blocking_status(scan: Scan, b, odd: list[tuple[str, FormatChanged]]) -> list[tuple[str, str]]:
    """(profile, "uBlock Origin" | "uBlock Origin Lite" | another blocker's name | "none" | LIST_UNREAD) for each profile of a
    browser that needs an extension; [] when its profiles aren't known or it has none yet. `odd`: as broad_extensions has it."""
    def status(firefox: list, chromium: list, family: str) -> str:
        before = len(odd)
        found = _blocker(broad_extensions(scan, firefox, chromium, every=True, odd=odd), family)
        return LIST_UNREAD if found == NO_KNOWN_BLOCKER and len(odd) > before else found
    out = []
    if b.family == "chromium":
        for d in chromium_dirs(scan.paths):
            if b.id in d.ids:
                for prof in chromium_profiles(d):
                    out.append((f"{d.label}, {prof.name}", status([], [(d, [prof])], "chromium")))
    elif b.family == "mozilla":
        for p in mozilla_profiles(scan.host, scan.paths, tuple(f.name for f in b.folders)):
            out.append((p.label, status([p], [], "mozilla")))
    return out


@register
class ContentBlocking(Check):
    id = "br.content_blocking"

    def detect(self, scan: Scan) -> Outcome:
        from ..vpn import DataError
        try:
            found = installed_browsers(scan)
        except DataError as e:
            return unknown(f"The app's list of browsers couldn't be read: {e}")
        known = [f for f in found if f.browser is not None]
        if not known:
            return absent("No browser the app knows is installed.")
        default, did, _how = _default_of(scan, found)
        ev, lacking, partial, unused, blocks = [], [], [], [], False
        odd: list[tuple[str, FormatChanged]] = []
        unread: list[str] = []
        for f in known:
            b = f.browser
            if b is None:
                continue
            judged = default is not None and default.browser is b or (did is None)
            if b.blocking == "builtin":
                ev.append(Evidence.val(f.name, b.blocker))
                blocks |= judged
                continue
            if b.blocking == "none_allowed":
                ev.append(Evidence.val(f.name, "no extensions, by design"))
                blocks |= judged
                continue
            statuses = blocking_status(scan, b, odd)
            if judged and any(s == LIST_UNREAD for _, s in statuses):
                unread.append(f.name)
            if not statuses:
                ev.append(Evidence.val(f.name, "not used yet: no profile"))
                if judged:
                    unused.append(f.name)
            for where, status in statuses:
                ev.append(Evidence.val(where[:150], "no blocker the app recognises" if status == NO_KNOWN_BLOCKER
                                       else status))
            if judged and any(s == NO_KNOWN_BLOCKER for _, s in statuses):
                lacking.append(f.name)
            elif judged and any(blocker_less(s) for _, s in statuses):
                partial += [(f.name, s) for _, s in statuses if blocker_less(s)]
            elif judged and any(s != LIST_UNREAD for _, s in statuses):
                blocks = True
        notes = _odd_notes(scan, odd) + [Note("info", "Chrome and Edge can't block properly any more",
                      "Since 2025 Chrome and Edge can't run the full uBlock Origin, only the weaker uBlock Origin "
                      "Lite. Firefox-based browsers, ungoogled-chromium and Brave still can.")]
        if lacking:
            notes.append(Note("limitation", "Blockers the app recognises",
                              "uBlock Origin and Lite, AdGuard AdBlocker, Ghostery, Privacy Badger, Adblock Plus and "
                              "AdBlock, by their ids or names. If you use another blocker, it isn't counted here."))
            return failed(f"{' and '.join(dict.fromkeys(lacking))} has no ad blocker the app recognises: install uBlock "
                          "Origin.", *ev, notes=notes, partial=bool(unread))
        if partial:
            name, status = partial[0]
            return warned(f"{name} blocks with {status}, which blocks less: {blocker_less(status)}.", *ev, notes=notes,
                          partial=bool(unread))
        if unread:
            return unknown(f"Couldn't tell whether {' and '.join(dict.fromkeys(unread))} blocks ads and trackers: the list of "
                           "extensions isn't in the form this check expects.", *ev, notes=notes)
        if not blocks:
            # a fresh install (no profile yet: nothing to judge, and nothing blocks either), or a default the app
            # doesn't know: never a pass that claims blocking
            if unused:
                n = len(dict.fromkeys(unused))
                return absent(f"{' and '.join(dict.fromkeys(unused))} {'hasn' if n == 1 else 'haven'}'t been used yet, "
                              "so there is nothing to check: add uBlock Origin when you first open "
                              f"{'it' if n == 1 else 'them'}.", *ev, notes=notes)
            return absent("Your default browser isn't one the app knows.", *ev, notes=notes)
        return passed("Your browser blocks ads and trackers.", *ev,
                      notes=_odd_notes(scan, odd) + [Note("info", "Not used yet", f"{', '.join(dict.fromkeys(unused))}: no profile yet, so "
                                  "there is nothing to check there; add uBlock Origin when you first open it.")]
                      if unused else _odd_notes(scan, odd))


# ------------------------------------------------------------------ Tor Browser's and Mullvad Browser's start scripts

SHADER_BROWSERS = {"tor_browser": "Tor Browser", "mullvad_browser": "Mullvad Browser"}
START_SCRIPTS = {"Tor Browser": "start-tor-browser", "Mullvad Browser": "start-mullvad-browser"}
START_SCRIPT = re.compile(r"""(?:"(/[^"]+/start-(?:tor|mullvad)-browser)"|(/[^\s"']+/start-(?:tor|mullvad)-browser))(?=[\s"']|$)""")
SCRIPT_TURNS_OFF_NVIDIA = re.compile(r"^\s*export\s+__GL_SHADER_DISK_CACHE=0\s*$", re.M)
# the browser's own program, which the start script runs from the folder it is in
BROWSER_PROGRAM = re.compile(r"""(/[^\s"';|&]+)/(?:mullvadbrowser|firefox(?:\.real)?)(?=[\s"';|&]|$)""")
# where torbrowser-launcher keeps Tor Browser (in its data folder; tbb/<architecture>/tor-browser), natively and as a
# Flatpak (its id since 2023, and the earlier one); where Mullvad's package and Flatpak keep Mullvad Browser
LAUNCHER_FLATPAKS = ("org.torproject.torbrowser-launcher", "com.github.micahflee.torbrowser-launcher")
# the AUR's tor-browser-bin and tor-browser-alpha-bin: their /usr/bin/tor-browser unpacks the browser into
# ~/.local/opt/<package>/app whenever the package's version changes, emptying that folder first (rm -rf app/*), then
# runs its start script there (16.0.1-1 and 16.0a13-1). What the app puts in that folder lasts until the next update
LOCAL_OPT = ".local/opt"
UNPACKED_SCRIPT = "app/Browser/start-tor-browser"
UNPACKER_NAME = re.compile(r"^_T[AB]_PKGNAME_='([A-Za-z0-9._+-]{1,60})'\s*$", re.M)
MULLVAD_PACKAGE = "/usr/lib/mullvad-browser/start-mullvad-browser"
MULLVAD_FLATPAK = "net.mullvad.MullvadBrowser"
FLATPAK_FILES = "current/active/files/lib/mullvad-browser/start-mullvad-browser"
PROGRAM_DIRS = ("/usr/local/bin", "/usr/bin", "/bin")
# what the start scripts do that a browser started without them goes without (start-tor-browser and
# start-mullvad-browser, 15 and 16); the ones tested on the lab first
SCRIPT_PROTECTIONS = (
    "a home folder of its own, which keeps the files and caches the desktop's libraries write, the graphics driver's "
    "shader cache among them, out of yours",
    "GTK's list of recent files made impossible to write (files saved or uploaded through the browser's dialog are "
    "listed there otherwise)",
    "GTK's settings kept in memory, not written into yours (dconf)",
    "NVIDIA's shader cache turned off",
    "the browser's own messages sent nowhere, not to a terminal or the journal",
    "refusing to run as administrator",
)
SCRIPT_MARK = "# DA Privacy Kit: starts the browser through its own start script, which keeps its files out of yours"
SHADER_ENTRY_MARK = ("# DA Privacy Kit: starts the browser with the graphics drivers' shader caches off, which its "
                     "package's updates can't undo")


@dataclass
class BrowserCopy:
    """A Tor Browser or Mullvad Browser on this computer, as it is started."""
    name: str                   # Tor Browser, Mullvad Browser
    script: Path | None         # its start script (None: a Flatpak whose files weren't found)
    cache: Path | None          # where the graphics drivers keep its cache: the .cache of the home folder the script
                                # gives it, or a Flatpak's own; None when it is the one every program shares
    own: Path                   # its folder, where its profile is: a program with a file open there is the browser
    launcher: Path | None = None    # a program that starts it without its script (the AUR's /usr/bin/mullvad-browser)
    entry: Path | None = None       # the menu entry that runs that program, or `unpacked_by`
    unpacked_by: Path | None = None  # a package's program that unpacks it again at each update, emptying its folder
                                    # (the AUR's tor-browser-bin's /usr/bin/tor-browser): a block there lasts until then
    source: Path | None = None      # the menu entry the app's own is made from (the package's)

    def turns_off_nvidia(self, host) -> bool:
        if self.unpacked_by is not None and self.menu_entry_current(host):
            return True
        what = self.launcher or self.script
        return what is not None and bool(SCRIPT_TURNS_OFF_NVIDIA.search(read_text(host, what) or ""))

    def menu_entry_current(self, host) -> bool:
        """Whether the menu entry the desktop uses is the app's own, starting the browser with the drivers' caches off,
        and made from the package's entry as it is now."""
        if self.entry is None or self.source is None:
            return False
        text = read_text(host, self.entry) or ""
        return text.startswith(SHADER_ENTRY_MARK) and text == no_shader_cache_entry(read_text(host, self.source) or "")


def on_host(host, path: str | Path) -> Path:
    """A path a menu entry names, on the scanned system: one in the home folder as it is, a system one under the
    host's root (the same on the real computer)."""
    p = Path(path)
    return p if p.is_relative_to(host.home) or host.root == Path("/") else host.sys_path(p)


def real_path(host, p: Path) -> str:
    """A path as the computer knows it (a fixture's system files are under its root)."""
    return str(Path("/") / p.relative_to(host.root)) if host.root != Path("/") and p.is_relative_to(host.root) else str(p)


def _browser_home(host, script: Path, name: str) -> Path:
    """The home folder the start script gives the browser: its own folder, or one in the home folder for a packaged
    copy (is-packaged-app beside the script)."""
    if (script.parent / "is-packaged-app").exists():
        return host.home / (".tor-browser" if name == "Tor Browser" else ".mullvad-browser")
    return script.parent


def _copy_from_script(scan: Scan, script: Path, name: str, flatpak: str | None = None) -> BrowserCopy:
    host = scan.host
    if flatpak:                                   # a Flatpak's XDG_CACHE_HOME is its own, whatever the session's
        own = host.home / ".var/app" / flatpak
        return BrowserCopy(name, script, own / "cache", own)
    home = _browser_home(host, script, name)
    return BrowserCopy(name, script, None if host.environ.get("XDG_CACHE_HOME") else home / ".cache", home)


def _entry_program(scan: Scan, exec_line: str) -> str | None:
    """The program a menu entry's command runs (past env and its variables), as a path on the scanned system."""
    import shlex
    try:
        words = shlex.split(exec_line)
    except ValueError:
        return None
    if words and Path(words[0]).name == "env":
        words = [w for w in words[1:] if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*|-.*", w)]
    if not words:
        return None
    prog = words[0]
    if prog.startswith("/"):
        return prog
    if "/" in prog:
        return None
    return next((f"{d}/{prog}" for d in PROGRAM_DIRS if scan.host.sys_path(f"{d}/{prog}").exists()), None)


def _linked_script(scan: Scan, prog: str | None) -> Path | None:
    """The start script a program is a link to (/usr/bin/mullvad-browser in Mullvad's package)."""
    if not prog:
        return None
    try:
        target = os.readlink(on_host(scan.host, prog))
    except OSError:
        return None
    real = os.path.normpath(os.path.join(os.path.dirname(prog), target))
    return on_host(scan.host, real) if re.search(r"/start-(tor|mullvad)-browser$", real) else None


def _unpacker(scan: Scan, prog: str | None) -> tuple[Path, Path] | None:
    """(the program, the start script of the copy it unpacks) when `prog` is a package's script that unpacks Tor
    Browser into ~/.local/opt/<package>/app at each update, emptying that folder first, and starts it through its start
    script there (the AUR's tor-browser-bin and tor-browser-alpha-bin)."""
    if not prog:
        return None
    p = on_host(scan.host, prog)
    try:
        if p.is_symlink() or p.stat().st_size > 65536:
            return None
    except OSError:
        return None
    text = read_text(scan.host, p) or ""
    name = UNPACKER_NAME.search(text)
    if not text.startswith("#!") or name is None or not all(s in text for s in (".local/opt/", "/Browser/start-tor-browser",
                                                                                "tar -x")):
        return None
    return p, scan.host.home / LOCAL_OPT / name.group(1) / UNPACKED_SCRIPT


def no_shader_cache_entry(text: str) -> str:
    """A menu entry with each command run with Mesa's and NVIDIA's shader caches off (env and the two variables before
    it: what Tor or Mullvad Browser in memory sets, `sandbox.NO_SHADER_CACHE`), every other key kept; marked as the
    app's at its top. Applied to its own output, it gives the same."""
    from ..tools.sandbox import NO_SHADER_CACHE
    prefix = "env " + " ".join(f"{k}={v}" for k, v in sorted(NO_SHADER_CACHE.items())) + " "
    out = [SHADER_ENTRY_MARK]
    for line in text.splitlines():
        if line.startswith(SHADER_ENTRY_MARK):
            continue
        m = re.match(r"^Exec\s*=\s*(.*)$", line)
        if m:
            value = m.group(1)
            line = "Exec=" + (value if value.startswith(prefix) else prefix + value)
        out.append(line)
    return "\n".join(out) + "\n"


def _skipped_script(scan: Scan, prog: str | None) -> tuple[Path, Path, str] | None:
    """(the program, the start script it skips, the browser) when `prog` is a script of a package's own that runs the
    browser's program itself, from a folder that has the browser's start script (the AUR's mullvad-browser-bin)."""
    if not prog:
        return None
    p = on_host(scan.host, prog)
    try:
        if p.is_symlink() or p.stat().st_size > 65536:
            return None
    except OSError:
        return None
    text = read_text(scan.host, p) or ""
    if not text.startswith("#!") or "start-tor-browser" in text or "start-mullvad-browser" in text:
        return None
    for m in BROWSER_PROGRAM.finditer(text):
        for name, script in START_SCRIPTS.items():
            s = on_host(scan.host, f"{m.group(1)}/{script}")
            if isfile(s):
                return p, s, name
    return None


def effective_entries(scan: Scan, found: list[FoundBrowser]) -> list[tuple[str, Path, Path | None]]:
    """(browser, the menu entry the desktop uses, the one it overrides) for each of Tor Browser's and Mullvad
    Browser's menu entry ids: the account's own (~/.local/share/applications) over the system's."""
    mine = scan.paths.data_home / "applications"
    out = []
    for f in found:
        name = SHADER_BROWSERS.get(f.key)
        if not name:
            continue
        by_id: dict[str, list[Path]] = {}
        for p in f.paths:
            if p.suffix == ".desktop":
                by_id.setdefault(p.name, []).append(p)
        for paths in by_id.values():
            own = [p for p in paths if p.parent == mine]
            others = [p for p in paths if p.parent != mine]
            out.append((name, own[0] if own else others[0], others[0] if own and others else None))
    return out


def _entry_exec(scan: Scan, path: Path) -> str:
    from .. import browsers
    text = read_text(scan.host, path)
    e = browsers.read_desktop_entry(path, text) if text else None
    return e.exec if e else ""


def shader_copies(scan: Scan, found: list[FoundBrowser]) -> list[BrowserCopy]:
    """Every copy of Tor Browser and Mullvad Browser the app can find, as it is started: through its start script (a
    menu entry's command, or the program it links to), started by a package's program that skips it (`launcher`),
    torbrowser-launcher's copies, the copy the AUR's tor-browser-bin unpacks (`unpacked_by`, found through its menu
    entry even before its first start, else in ~/.local/opt), Mullvad's package and its Flatpak. Not the app's own in
    ~/TempBrowser (they start with the caches off)."""
    host, out, seen = scan.host, [], set()

    def add(script: Path, name: str, flatpak: str | None = None, skipped: tuple | None = None, entry: Path | None = None,
            unpacked: tuple[Path, Path] | None = None):
        if script in seen or not (isfile(script) or unpacked) or script.is_relative_to(host.home / "TempBrowser"):
            return
        seen.add(script)
        if skipped:                               # the real home folder, its cache the one every program shares
            out.append(BrowserCopy(name, script, None, profile_root(host, script.parent) or host.home, skipped[0], entry))
        else:
            c = _copy_from_script(scan, script, name, flatpak)
            if unpacked:
                c.unpacked_by, c.entry, c.source = unpacked[0], entry, unpacked[1]
            out.append(c)

    for name, entry, below in effective_entries(scan, found):
        exec_line = _entry_exec(scan, entry)
        for m in START_SCRIPT.finditer(exec_line):
            add(on_host(host, m.group(1) or m.group(2)), name)
        prog = _entry_program(scan, exec_line)
        linked = _linked_script(scan, prog)
        if linked is not None:
            add(linked, name)
        skipped = _skipped_script(scan, prog)
        if skipped is not None:
            add(skipped[1], skipped[2], skipped=skipped, entry=entry)
        unpacker = _unpacker(scan, prog)
        if unpacker is not None:
            mine = (read_text(host, entry) or "").startswith(SHADER_ENTRY_MARK)
            add(unpacker[1], name, entry=entry, unpacked=(unpacker[0], below if mine and below is not None else entry))
    for base, flatpak in [(scan.paths.data_home / "torbrowser", None)] + [
            (host.home / ".var/app" / i / "data/torbrowser", i) for i in LAUNCHER_FLATPAKS]:
        for arch in children(base / "tbb"):
            add(arch / "tor-browser/Browser/start-tor-browser", "Tor Browser", flatpak)
    for d in children(host.home / LOCAL_OPT):     # one whose menu entry the app didn't find: its block lasts until an update
        add(d / UNPACKED_SCRIPT, "Tor Browser")
    add(host.sys_path(MULLVAD_PACKAGE), "Mullvad Browser")
    for apps in (host.sys_path("/var/lib/flatpak/app"), scan.paths.data_home / "flatpak/app"):
        add(apps / MULLVAD_FLATPAK / FLATPAK_FILES, "Mullvad Browser", MULLVAD_FLATPAK)
    return out


# ------------------------------------------------------------------ the profile a copy started without its script uses

def profile_root(host, browser_dir: Path) -> Path | None:
    """Where the browser keeps its profiles when started with the real home folder: ~/.<vendor>/<name> from its
    application.ini (Mullvad Browser: ~/.mullvad/mullvadbrowser)."""
    from .. import ini
    app = ini.parse(read_text(host, browser_dir / "application.ini") or "").get(("App",), {})
    vendor, name = app.get("Vendor", "").strip(), app.get("Name", "").strip()
    if not re.fullmatch(r"[A-Za-z0-9 ._-]{1,40}", vendor) or not re.fullmatch(r"[A-Za-z0-9 ._-]{1,40}", name):
        return None
    return host.home / f".{vendor.lower()}" / name.lower()


def default_profile(host, root: Path | None) -> Path | None:
    """The profile the browser opens: this install's default in profiles.ini, else the one marked default, else the
    only one; None when there is none (never started)."""
    from .. import ini
    if root is None:
        return None
    groups = ini.parse(read_text(host, root / "profiles.ini") or "")
    installs = [g for k, g in groups.items() if k and k[0].startswith("Install") and g.get("Default")]
    profiles = [g for k, g in groups.items() if k and k[0].startswith("Profile") and g.get("Path")]
    pick = installs[0].get("Default") if len(installs) == 1 else None
    if pick is None:
        marked = [g for g in profiles if g.get("Default") == "1"]
        g = marked[0] if len(marked) == 1 else profiles[0] if len(profiles) == 1 else None
        if g is None:
            return None
        pick = g["Path"] if g.get("IsRelative", "1") == "1" else None
        if pick is None:
            return Path(g["Path"]) if isdir(Path(g["Path"])) else None
    p = Path(pick) if pick.startswith("/") else root / pick
    return p if isdir(p) and not p.is_symlink() else None


def started_by_script(text: str, script: str, profile: Path | None) -> str:
    """A menu entry with each command starting the browser through its start script (`script`, as the computer knows
    it) instead of the program it ran, with the profile it used (--profile) where one is known, every other key kept;
    marked as the app's at its top."""
    import shlex

    def quote(w: str) -> str:
        return f'"{w}"' if re.search(r"[\s\"'\\$`]", w) else w

    out = [SCRIPT_MARK]
    for line in text.splitlines():
        if line.startswith(SCRIPT_MARK):
            continue
        m = re.match(r"^(Exec|TryExec)\s*=\s*(.*)$", line)
        if m and m.group(1) == "TryExec":
            line = f"TryExec={script}"
        elif m:
            try:
                words = shlex.split(m.group(2))
            except ValueError:
                words = m.group(2).split()
            i = 0
            if words and Path(words[0]).name == "env":
                i = 1
                while i < len(words) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*|-.*", words[i]):
                    i += 1
            rest = words[i + 1:]
            extra = [] if profile is None or any(w in ("-P", "--ProfileManager", "-ProfileManager", "--profile",
                                                       "-profile") for w in rest) else ["--profile", str(profile)]
            line = "Exec=" + " ".join(quote(w) for w in [*words[:i], script, *extra, *rest])
        out.append(line)
    return "\n".join(out) + "\n"


@dataclass
class SkippedScript:
    name: str
    entry: Path                 # the menu entry the desktop uses now
    source: Path                # the entry the app's own is made from: that one, or the package's under the app's
    launcher: Path | None       # the program it runs (None: the app's entry, out of date)
    script: Path
    profile: Path | None
    old_cache: Path | None      # the local cache it kept in the shared one (~/.cache/mullvad/mullvadbrowser)

    @property
    def stale(self) -> bool:
        return self.launcher is None


def script_unusable(host, script: Path) -> str | None:
    """Why the start script can't start this copy as it is installed, or None: without is-packaged-app beside it, the
    script makes the browser's own folder its home, which must then be the user's to write to (the AUR's
    mullvad-browser-latest-bin 16.0.1-1 puts it in /opt with system-install alone)."""
    folder = script.parent
    if (folder / "is-packaged-app").exists() or os.access(folder, os.W_OK):
        return None
    return (f"its package puts it in {real_path(host, folder)} without is-packaged-app (an empty file) beside its start "
            "script, which then makes that folder, which isn't yours to write to, the browser's home: started through "
            "it, the browser couldn't save downloads or settings")


def skipped_scripts(scan: Scan, found: list[FoundBrowser]) -> list[SkippedScript]:
    """Tor Browser and Mullvad Browser menu entries that start the browser without its start script, and the app's own
    entries made from a package's that has changed since (out of date)."""
    host, out = scan.host, []
    for name, entry, below in effective_entries(scan, found):
        text = read_text(host, entry) or ""
        if text.startswith(SCRIPT_MARK) and below is not None:
            script = next((on_host(host, m.group(1) or m.group(2)) for m in START_SCRIPT.finditer(_entry_exec(scan, entry))),
                          None)
            if script is None or not isfile(script):
                continue
            prof = default_profile(host, profile_root(host, script.parent))
            want = started_by_script(read_text(host, below) or "", real_path(host, script), prof)
            if want != text:
                out.append(SkippedScript(name, entry, below, None, script, prof, None))
            continue
        skipped = _skipped_script(scan, _entry_program(scan, _entry_exec(scan, entry)))
        if skipped is None:
            continue
        launcher, script, name = skipped
        root = profile_root(host, script.parent)
        cache = Path(host.environ.get("XDG_CACHE_HOME") or host.home / ".cache") / root.parent.name.lstrip(".") / root.name \
            if root is not None else None
        out.append(SkippedScript(name, entry, entry, launcher, script, default_profile(host, root),
                                 cache if cache is not None and isdir(cache) and not cache.is_symlink() else None))
    return out


# where a browser keeps the graphics driver's cache itself: a Flatpak's and a Snap's in folders of their own; any other
# install (a package, an AppImage, one in the account) in the one every program shares
OWN_CACHE_INSTALLS = frozenset({"Flatpak", "Snap"})


def cache_sharing_browsers(everything: list[FoundBrowser]) -> list[str]:
    """The browsers here, other than Tor Browser and Mullvad Browser, installed so that they keep the graphics driver's
    shader cache in the folder every program shares: a website can have a shader compiled in one and time it in a
    Tor Browser or Mullvad Browser started without its script (tested on the lab against Mullvad Browser 15: Firefox ESR
    153 linked in all 6 runs, both ways; the regular Firefox 159 once in 12, Mozilla's build and CachyOS's package;
    which builds link depends on how each hands Mesa its shaders)."""
    return [f.name for f in everything if f.key not in SHADER_BROWSERS and set(f.installs) - OWN_CACHE_INSTALLS]


@register
class StartScript(Check):
    id = "br.start_script"

    def detect(self, scan: Scan) -> Outcome:
        from ..vpn import DataError
        host = scan.host
        try:
            everything = installed_browsers(scan)
        except DataError as e:
            return unknown(f"The app's list of browsers couldn't be read: {e}")
        found = [f for f in everything if f.key in SHADER_BROWSERS]
        if not found:
            return absent("Neither Tor Browser nor Mullvad Browser is installed.")
        skipped = skipped_scripts(scan, found)
        ev = []
        for name, entry, _ in effective_entries(scan, found):
            ev.append(Evidence.path(f"{name}'s menu entry", host.display(entry)))
        for s in skipped:
            if s.launcher is None:                       # stale: the app's entry, out of date
                ev.append(Evidence.val(f"{s.name}: the menu entry the app made", "out of date: the package's has "
                                                                                    "changed since"))
            else:
                ev.append(Evidence.val(f"{s.name} is started by", f"{host.display(s.launcher)}, which skips "
                                                                  f"{host.display(s.script)}"))
            if s.old_cache is not None:
                ev.append(Evidence.val(f"{s.name}'s cache in yours ({host.display(s.old_cache)})",
                                       tally(s.old_cache, limit=20_000).describe()))
        notes = [Note("info", "What the start script does",
                      "Tor Browser and Mullvad Browser start through a script of their own, which gives the browser "
                      + "; ".join(SCRIPT_PROTECTIONS) + ".", ("br.shader_cache", "desk.recent_files"))]
        bypass = [s for s in skipped if not s.stale]
        others = cache_sharing_browsers(everything) if bypass else []
        findings = {"shares_cache_with_browser": bool(others)}
        if bypass:
            names = " and ".join(dict.fromkeys(s.name for s in bypass))
            one = len(dict.fromkeys(s.name for s in bypass)) == 1
            if others:
                listed = ", ".join(others[:-1]) + (" and " if len(others) > 1 else "") + others[-1]
                ev.append(Evidence.val("Shares the graphics cache with", listed))
                notes.insert(0, Note("risk", "Linked with your other browsers",
                                     f"Started this way, {names} keeps the graphics driver's shader cache in the same "
                                     f"folder as {listed}. A website can have a shader of its own compiled in one "
                                     "browser and time the same shader in the other: ready much sooner, it shows the "
                                     "same computer, and links your private visits to your everyday ones. In the "
                                     "app's tests, between Mullvad Browser and Firefox ESR, a site found its shader "
                                     "ready in about 115 ms instead of 830, every time and both ways; with the "
                                     "regular Firefox release, now and then. Whether two browsers link depends on how "
                                     "each is built, so every browser that shares the cache counts."))
                return failed(f"{names} {'is' if one else 'are'} started without {'its' if one else 'their'} own start "
                              f"script: websites can link your visits in {'it' if one else 'them'} to your visits in "
                              f"{listed} through the graphics cache they share, and files you save or upload through "
                              f"{'it' if one else 'them'} are listed in your desktop's recent files.", *ev, notes=notes,
                              findings=findings)
            return failed(f"{names} {'is' if one else 'are'} started without {'its' if one else 'their'} own start "
                          "script: its shader cache is the one every program shares, where another browser could later "
                          "link your visits, and files you save or upload through it are listed in your desktop's "
                          "recent files.", *ev, notes=notes, findings=findings)
        if skipped:
            return failed(f"The menu entry the app made for {' and '.join(dict.fromkeys(s.name for s in skipped))} is "
                          "out of date: the package's own has changed since.", *ev, notes=notes, findings=findings)
        return passed("Tor Browser and Mullvad Browser start through their own start scripts.", *ev, notes=notes,
                      findings=findings)


# ------------------------------------------------------------------ the graphics drivers' shader caches

# what turns each driver's disk cache off for the whole session, and the values it reads as that: NVIDIA's
# __GL_SHADER_DISK_CACHE is a boolean (0 off); Mesa's MESA_SHADER_CACHE_DISABLE (MESA_GLSL_CACHE_DISABLE, its older
# name, which Mesa 25 still reads) is true to turn it off. The fix doesn't set them (it would cost every game and 3D
# program its cache): it blocks the cache of each browser alone
NVIDIA_CACHE, MESA_CACHE = "__GL_SHADER_DISK_CACHE", "MESA_SHADER_CACHE_DISABLE"
# Mesa's cache folders in $XDG_CACHE_HOME or $HOME/.cache (the single-file database's too): a file in a folder's
# place and Mesa runs without one ("Cannot use … for shader cache (not a directory)---disabling", Mesa 25 and 26)
MESA_CACHE_DIRS = ("mesa_shader_cache", "mesa_shader_cache_db")
SHADER_BLOCK_TEXT = ("DA Privacy Kit: while this file is here, Mesa keeps no shader cache for this browser, which "
                     "websites could time to link visits. Delete it to let Mesa keep one here again.\n")
MESA_LIBS = ("libGLX_mesa.so.0", "libEGL_mesa.so.0")
LIB_DIRS = ("/usr/lib/x86_64-linux-gnu", "/usr/lib64", "/usr/lib", "/usr/lib/aarch64-linux-gnu")
EGL_VENDORS = "/usr/share/glvnd/egl_vendor.d"


def _cache_off(env: Mapping[str, str], var: str) -> bool:
    v = env.get(var, "").strip().lower()
    if var == NVIDIA_CACHE:
        return v in ("0", "false", "no", "off")
    return v in ("1", "true", "yes", "y") or (var == MESA_CACHE and _cache_off(env, "MESA_GLSL_CACHE_DISABLE"))


def nvidia_loaded(host) -> bool:
    return host.sys_path("/proc/driver/nvidia/version").exists() or isdir(host.sys_path("/sys/module/nvidia"))


def mesa_installed(host) -> bool:
    if any("mesa" in p.name and p.suffix == ".json" for p in children(host.sys_path(EGL_VENDORS))):
        return True
    return any(host.sys_path(f"{d}/{lib}").exists() for d in LIB_DIRS for lib in MESA_LIBS)


def mesa_blocked(c: BrowserCopy) -> bool:
    """Whether Mesa can keep no cache for this copy: a file (or anything but a folder) where each of its cache
    folders would be, in the copy's own cache folder."""
    return c.cache is not None and all(os.path.lexists(c.cache / d) and not isdir(c.cache / d) for d in MESA_CACHE_DIRS)


def mesa_old_caches(c: BrowserCopy) -> list[tuple[Path, Tally]]:
    """Mesa's cache folders already in a copy's own cache folder (from before the session set XDG_CACHE_HOME too)."""
    out, bases = [], []
    if c.cache is not None:
        bases.append(c.cache)
    elif c.launcher is None:
        bases.append(c.own / ".cache")
    for base in bases:
        for d in MESA_CACHE_DIRS:
            root = base / d
            if isdir(root) and not root.is_symlink():
                out.append((root, tally(root, limit=20_000)))
    return out


@register
class ShaderCache(Check):
    id = "br.shader_cache"

    def detect(self, scan: Scan) -> Outcome:
        from ..vpn import DataError
        host = scan.host
        try:
            found = [f for f in installed_browsers(scan) if f.key in SHADER_BROWSERS]
        except DataError as e:
            return unknown(f"The app's list of browsers couldn't be read: {e}")
        copies = shader_copies(scan, found)
        names = list(dict.fromkeys([SHADER_BROWSERS[f.key] for f in found] + [c.name for c in copies]))
        if not names:
            return absent("Neither Tor Browser nor Mullvad Browser is installed (Tor or Mullvad Browser in memory, "
                          "in the Tools, keeps no shader cache).")
        ev = [Evidence.val(f.name, f.describe()) for f in found]
        on: list[str] = []                        # the browsers whose cache a driver keeps
        drivers_on: set[str] = set()
        old: list[tuple[BrowserCopy, Path, Tally]] = []
        lapsing: list[BrowserCopy] = []           # blocked only until the package unpacks the browser again
        lasting: list[BrowserCopy] = []           # started from the menu with the caches off, whatever the package does
        mesa, nvidia = mesa_installed(host), nvidia_loaded(host)
        mesa_off, nvidia_off = _cache_off(host.environ, MESA_CACHE), _cache_off(host.environ, NVIDIA_CACHE)
        if mesa:
            ev.append(Evidence.val("Mesa (Intel and AMD graphics, and drawing in software)",
                                   f"its shader cache off for every program ({MESA_CACHE}={host.environ[MESA_CACHE]})"
                                   if mesa_off else "installed"))
        if nvidia:
            ev.append(Evidence.val("NVIDIA's driver", f"its shader cache off for every program ({NVIDIA_CACHE}="
                                                       f"{host.environ[NVIDIA_CACHE]})" if nvidia_off else "loaded"))
        for c in copies:
            where = host.display(c.script) if c.script else c.name
            states = []
            caches = mesa_old_caches(c)
            entry_on = c.unpacked_by is not None and c.menu_entry_current(host)
            if entry_on:
                lasting.append(c)
            if mesa and not mesa_off:
                if c.launcher is not None:
                    states.append("Mesa's cache on, the one every program shares (started without its start script)")
                elif entry_on:
                    states.append("Mesa's cache off when started from the menu, also after its package unpacks it again"
                                  + ("; blocked in its folder too" if mesa_blocked(c) else ""))
                    old += [(c, r, t) for r, t in caches]
                elif c.cache is None:
                    states.append("Mesa's cache on, the one every program shares (your session sets XDG_CACHE_HOME)")
                elif mesa_blocked(c):
                    if c.unpacked_by is not None:
                        states.append("Mesa's cache blocked for it until its package unpacks it again, at its next update")
                        lapsing.append(c)
                    else:
                        states.append("Mesa's cache blocked for it")
                elif c.script is None or not isfile(c.script):
                    states.append("Mesa's cache on from its first start, in its own folder (not started yet)")
                else:
                    states.append("Mesa's cache on, in its own folder")
                if states[-1].startswith("Mesa's cache on"):
                    on.append(c.name)
                    drivers_on.add("Mesa")
            elif caches:
                old += [(c, r, t) for r, t in caches]
            if nvidia and not nvidia_off:
                if entry_on:
                    states.append("NVIDIA's cache off when started from the menu")
                elif c.turns_off_nvidia(host):
                    states.append("NVIDIA's cache off in its " + ("start script" if c.launcher is None else "package's program"))
                elif c.unpacked_by is not None and (c.script is None or not isfile(c.script)):
                    states.append("NVIDIA's cache: its start script decides, from its first start (not started yet)")
                else:
                    states.append("NVIDIA's cache on")
                    on.append(c.name)
                    drivers_on.add("NVIDIA")
            for r, t in caches:
                ev.append(Evidence.val(f"{c.name}'s shader cache ({host.display(r)})", t.describe()))
            if states:
                ev.append(Evidence.val(f"{c.name} ({where})", "; ".join(states)))
        unplaced = [n for n in names if not any(c.name == n for c in copies)]
        if unplaced and ((mesa and not mesa_off) or (nvidia and not nvidia_off)):
            on += unplaced                        # a copy the app couldn't find: as far as it can tell, on
            drivers_on |= {d for d, used in (("Mesa", mesa and not mesa_off), ("NVIDIA", nvidia and not nvidia_off)) if used}
            ev += [Evidence.val(n, "where it is installed couldn't be found: its cache counts as on") for n in unplaced]
        notes = [Note("info", "How a cache links visits",
                      "A website can have the graphics driver compile a shader of its own and time it: one from the "
                      "cache is ready much sooner, which tells a second site, or the same one after New Identity or a "
                      "restart, that this computer has drawn it before. Tor Browser's and Mullvad Browser's start "
                      "scripts turn NVIDIA's cache off, not Mesa's. At Tor Browser's Safest level JavaScript, and "
                      "with it WebGL, is off. Tor or Mullvad Browser in memory, in the Tools, starts them with both "
                      "caches off.")]
        if any(c.launcher is not None for c in copies) and mesa and not mesa_off:
            notes.append(Note("risk", "Started without its start script",
                              "A browser started without its own start script keeps Mesa's cache with every other "
                              "program's, your other browsers included, where a website can link your visits across "
                              "them and where it can't be blocked for the browser alone. Fix that first, where it can "
                              "be: then this check's fix blocks it in the browser's own folder.", ("br.start_script",)))
        if host.environ.get("XDG_CACHE_HOME") and mesa and not mesa_off and any(c.cache is None and c.launcher is None
                                                                              for c in copies):
            notes.append(Note("limitation", "Its cache is shared with your other programs",
                              "Your session sets XDG_CACHE_HOME, so Mesa keeps the browsers' shaders in "
                              f"{host.display(Path(host.environ['XDG_CACHE_HOME']))}/mesa_shader_cache with every other "
                              "program's, where the app can't block it for the browsers alone. Turning it off for every "
                              f"program is the way left: {MESA_CACHE}=true in ~/.config/environment.d (KDE Plasma, "
                              "GNOME) and `export MESA_SHADER_CACHE_DISABLE=true` in ~/.profile (Cinnamon), from your "
                              "next login; games and other 3D programs then work out their graphics again each time "
                              "they start."))
        for c in lasting:
            if c.unpacked_by is None:       # never: kept only with a package's program that unpacks it
                continue
            notes.append(Note("limitation", "Typed in a terminal",
                              f"{host.display(c.unpacked_by)} unpacks {c.name} again whenever its package is updated, "
                              "emptying its folder, and any block the app put there with it. Started from the menu, a "
                              "link or as your default browser, the app's menu entry keeps the drivers' caches off "
                              f"every time; typed in a terminal, {c.unpacked_by.name} starts it without that entry, and "
                              "from the next update on Mesa keeps a cache for it there. "
                              f"`MESA_SHADER_CACHE_DISABLE=true {c.unpacked_by.name}` keeps it off in a terminal too."))
        on = list(dict.fromkeys(on))
        findings = {"old_shader_cache_only": not on and not lapsing and bool(old),
                    "blocked_until_update": not on and bool(lapsing)}
        if on:
            drivers = " and ".join(d for d in ("Mesa", "NVIDIA") if d in drivers_on)
            return warned(f"Websites could link your visits in {' and '.join(on)}: the graphics driver ({drivers}) "
                          "keeps the shaders pages hand it in a cache on the disk.", *ev, notes=notes, findings=findings)
        if lapsing:
            what = " and ".join(dict.fromkeys(c.name for c in lapsing))
            return warned(f"Mesa's cache is blocked for {what} only until its package's next update, which unpacks the "
                          "browser again and removes the block.", *ev, notes=notes, findings=findings)
        if old:
            return warned(f"The graphics drivers' shader caches are off, but the old one is still on the disk: "
                          f"{', '.join(dict.fromkeys(c.name for c, _, _ in old))}.", *ev, notes=notes, findings=findings)
        if not (mesa or nvidia):
            return passed("No graphics driver with a shader cache was found.", *ev, notes=notes, findings=findings)
        return passed(f"The graphics drivers keep no shader cache for {' and '.join(names)}.", *ev, notes=notes,
                      findings=findings)
