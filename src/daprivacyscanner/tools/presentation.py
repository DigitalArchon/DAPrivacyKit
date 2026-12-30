"""Presentation mode (docs/TECHNICAL.md, Tools): before sharing the screen, notification banners and clipboard
history are turned off together, and put back together afterwards.

What it changes, on this desktop:

- GNOME: org.gnome.desktop.notifications show-banners (Do Not Disturb); clipboard-history
  extensions are added to org.gnome.shell disabled-extensions; GPaste stops tracking
  (org.gnome.GPaste track-changes).
- Cinnamon: org.cinnamon.desktop.notifications display-notifications.
- KDE Plasma: Do Not Disturb through the notification server's own Inhibit call on D-Bus, held by
  this process: it ends when Presentation mode is turned off, and by itself if the app stops. Klipper
  (Plasma's clipboard history, which records what is copied whether or not it is shown) is turned off
  for the duration through Plasma 6's system tray (PlasmaTraySet, the clipboard fix's step) and on
  again afterwards; where that isn't possible (Plasma 5, a Clipboard widget of its own, Plasma not
  running) a note says it keeps recording.
- Xfce: xfce4-notifyd's /do-not-disturb (xfconf).
- CopyQ, wherever it runs: `copyq disable` (it stops storing what is copied), `copyq enable` after.

Each change is a reversible action of fix.py's kind, recording the value before and after; the
records are kept in a state file of their own ($XDG_STATE_HOME/daprivacyscanner/presentation.json,
0600) only while it is on, so a crash or a reboot still leaves a way back (the page shows it is
still on). It isn't a fix: nothing goes in History. Turning it off puts each value back unless the
user changed it meanwhile (theirs is kept, and said so); quitting the app turns it off.

That it is on is no proof that nothing shows: banners can be turned back on in the desktop's own menu, CopyQ be started
since, and KDE's Do Not Disturb ends with the process that held it. So the status says what shows or records *now*
(`lapsed`: what turning it on would change again) and what couldn't be read, and `renew` turns those off again."""

from __future__ import annotations

import json
import os
import re
import shlex
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from ..desktop import GNOME, DesktopInfo, detect_desktop
from ..fix import (ACTION_KINDS, Action, FixContext, FixError, GSettingsSet, PlasmaTraySet, RevertResult, action, not_back, not_taken,
                   shell)
from ..history import locked
from ..host import CANT_RUN, TIMED_OUT, Host
from ..paths import PathResolver
from ..undo import owner_alive, owner_now

# GNOME Shell extensions that keep a clipboard history and show it in a panel menu.
# VERIFY: the UUIDs on extensions.gnome.org (Clipboard Indicator, Pano, Clipboard History).
CLIPBOARD_EXTENSIONS = {"clipboard-indicator@tudmotu.com": "Clipboard Indicator", "pano@elhan.io": "Pano",
                        "clipboard-history@alexsaveau.dev": "Clipboard History"}
READ_BACK = 2.0         # seconds a program that was told to change a setting has to say that it is so
XFCE_DND = ["xfconf-query", "-c", "xfce4-notifyd", "-p", "/do-not-disturb"]


# ------------------------------------------------------------------ actions of its own

@action
class CommandSetting(Action):
    """A setting read and written through a program (xfconf-query, copyq): `get` prints the value
    ("" when it isn't set); `set` maps each value to the command that sets it ("" resets it).
    `unread`: for a program whose `get` fails when it can't be asked (CopyQ, while it isn't running),
    rather than when the setting isn't set (xfconf-query), what to say then.
    VERIFY: xfconf-query's output for a bool, CopyQ's `monitoring` output, on real systems."""
    kind = "cmdsetting"

    def __init__(self, label: str, get: list[str], set_: dict[str, list[str]], value: str, unread: str = ""):
        self.label, self.get, self.set, self.value, self.unread = label, get, set_, value, unread

    def describe(self) -> str:
        return shell(self.set[self.value])

    @staticmethod
    def _read(host: Host, get: list[str]) -> str:
        r = host.run(*get)
        return r.stdout.strip().lower() if r.ok else ""

    @staticmethod
    def _read_back(host: Host, get: list[str], value: str) -> str:
        """What it is once it was set to `value`: asked again for READ_BACK seconds, for a program that takes a moment."""
        until = time.monotonic() + READ_BACK
        while (now := CommandSetting._read(host, get)) != value and time.monotonic() < until:
            time.sleep(0.2)
        return now

    def apply(self, ctx: FixContext) -> dict:
        r = ctx.host.run(*self.get)
        before = r.stdout.strip().lower() if r.ok else ""
        if self.unread and before not in self.set:      # turned off all the same, it couldn't be put back: nobody knew to what
            raise FixError(f"{self.label} couldn't be read just then, so it wasn't changed: try again")
        r = ctx.host.run(*self.set[self.value])
        if not r.ok:
            raise FixError(f"{shell(self.set[self.value])} failed: {(r.stderr or r.stdout).strip()[:200]}")
        record = {"kind": self.kind, "label": self.label, "get": self.get, "set": self.set, "before": before,
                  "after": self.value, "unread": self.unread, "text": f"{self.label}: {before or '(not set)'} → {self.value}"}
        after = self._read_back(ctx.host, self.get, self.value)
        if after != self.value:
            raise FixError(not_taken(self.label, self.value, after or None), record={**record, "after": after})
        return record

    @staticmethod
    def ran(record: dict) -> list[str]:
        return [shell(record["set"][record["after"]])] if record["after"] in record.get("set", {}) else []

    @staticmethod
    def undo_hint(record: dict) -> str:
        argv = record["set"].get(record["before"]) or record["set"].get("")
        return " ".join(shlex.quote(a) for a in argv) if argv else ""

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        r = ctx.host.run(*record["get"])
        if not r.ok and not r.missing and record.get("unread") and not force:
            # it couldn't be asked, which isn't the user changing it: the record stays, to be tried again, rather than
            # being forgotten with nothing left to turn CopyQ's recording back on
            return RevertResult(False, record["unread"])
        now = r.stdout.strip().lower() if r.ok else ""
        if now not in (record["after"], record["before"]) and not force:
            return RevertResult(False, f"{record['label']} has changed since (now {now or 'not set'})", True)
        argv = record["set"].get(record["before"]) or record["set"].get("")
        if not argv:
            return RevertResult(False, f"{record['label']} can't be put back to {record['before'] or 'not set'}")
        r = ctx.host.run(*argv)
        if not r.ok:
            return RevertResult(False, f"{record['label']} couldn't be put back: {(r.stderr or r.stdout).strip()[:200]}")
        wanted = record["before"] if record["before"] in record["set"] else ""
        now = CommandSetting._read_back(ctx.host, record["get"], wanted)
        if now != wanted:
            return not_back(record["label"], wanted or None, now or None)
        return RevertResult(True, f"{record['label']} back to {record['before'] or 'not set'}")


class Inhibitor(Protocol):
    def inhibit(self, reason: str) -> int: ...
    def release(self, cookie: int) -> None: ...
    def holds(self, cookie: int) -> bool: ...
    def forgotten(self) -> bool: ...


class GioInhibitor:
    """KDE Plasma's notification server: Inhibit(desktop_entry, reason, hints) -> cookie turns Do Not
    Disturb on for as long as the caller's D-Bus connection lives (or until UnInhibit). The
    connection is kept here, so it lasts while the app runs. VERIFY on Plasma 5 and 6: that
    popups stay hidden and the applet shows the reason."""

    def __init__(self):
        self.bus = None
        self.held: set[int] = set()         # cookies this process holds: a crash or restart ends the rest

    def _call(self, method: str, args):
        from gi.repository import Gio, GLib
        if self.bus is None:
            self.bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        return self.bus.call_sync("org.freedesktop.Notifications", "/org/freedesktop/Notifications",
                                  "org.freedesktop.Notifications", method, GLib.Variant(*args) if args else None,
                                  None, Gio.DBusCallFlags.NONE, 5000, None)

    def inhibit(self, reason: str) -> int:
        cookie = int(self._call("Inhibit", ("(ssa{sv})", ("daprivacyscanner", reason, {}))).unpack()[0])
        self.held.add(cookie)
        return cookie

    def release(self, cookie: int) -> None:
        self._call("UnInhibit", ("(u)", (cookie,)))
        self.held.discard(cookie)

    def holds(self, cookie: int) -> bool:
        return cookie in self.held

    def forgotten(self) -> bool:
        """Whether the notification server says that nothing holds notifications back now. plasmashell is that server, and one that
        was started again (it crashed, or was updated) knows nothing of who asked it before: banners showed, and it was said to be
        on (Plasma 6.7). Not where it can't be asked."""
        from gi.repository import Gio, GLib
        try:
            if self.bus is None:
                self.bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
            asked = GLib.Variant("(ss)", ("org.freedesktop.Notifications", "Inhibited"))
            said = self.bus.call_sync("org.freedesktop.Notifications", "/org/freedesktop/Notifications", "org.freedesktop.DBus.Properties",
                                      "Get", asked, None, Gio.DBusCallFlags.NO_AUTO_START, 3000, None)
            return said.unpack()[0] is False
        except GLib.Error:
            return False


INHIBITOR: Inhibitor = GioInhibitor()


@action
class NotificationInhibit(Action):
    kind = "notify-inhibit"

    def describe(self) -> str:
        return "Do Not Disturb, held by the app (org.freedesktop.Notifications Inhibit)"

    def apply(self, ctx: FixContext) -> dict:
        try:
            cookie = INHIBITOR.inhibit("Presentation mode")
        except Exception as e:  # noqa: BLE001 - D-Bus errors come in several types
            raise FixError(f"The notification server didn't accept Do Not Disturb: {e}") from None
        return {"kind": self.kind, "cookie": cookie, "process": owner_now(), "text": "Do Not Disturb (held by the app)"}

    @staticmethod
    def undo_hint(record: dict) -> str:
        return "It ends by itself when DA Privacy Kit stops."

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        try:
            INHIBITOR.release(int(record["cookie"]))
        except Exception:
            if not _lapsed([record]):
                return RevertResult(False, "The notification server could not release Do Not Disturb. "
                                    "Try turning it off in the window that enabled it.")
        return RevertResult(True, "Do Not Disturb ended")


# ------------------------------------------------------------------ what it would change here

@dataclass
class Plan:
    desktop: str
    changes: list[tuple[str, Action]] = field(default_factory=list)       # (what, in words; the action)
    notes: list[str] = field(default_factory=list)


def _gvariant_list(items: list[str]) -> str:
    return "[" + ", ".join("'" + x.replace("\\", "\\\\").replace("'", "\\'") + "'" for x in items) + "]" \
        if items else "@as []"


def _klipper(host: Host, info: DesktopInfo, p: Plan) -> None:
    """Klipper records every copy as it is made, shown or not: on Plasma 6 its system-tray entry is turned off
    through plasmashell's own scripting (as the clipboard fix does), which stops it at once, and turned on again
    when Presentation mode ends. What it kept before stays. Where the app can't reach it, the note says so."""
    from ..checks._util import processes
    from ..checks.desktop import KLIPPER_APPLET
    from ..desktop import APPLETSRC, KDE, tray_script
    from ..fix import PlasmaTraySet
    paths = PathResolver(host.home, host.environ)
    kde = KDE(host, paths, info)
    applet = kde.applet(KLIPPER_APPLET)
    if not applet.on:
        return
    if (kde.major or 0) >= 6 and applet.trays and not applet.widget and "plasmashell" in processes(host):
        tray = {state: kde.dbus("org.kde.plasmashell", "/PlasmaShell", "org.kde.PlasmaShell.evaluateScript",
                                tray_script(KLIPPER_APPLET, state == "on", applet.trays)) for state in ("on", "off")}
        scripts = {state: script for state, script in tray.items() if script is not None}
        if len(scripts) == len(tray):
            p.changes.append(("Klipper (Plasma's clipboard history) turned off; on again afterwards",
                              PlasmaTraySet(KLIPPER_APPLET, "Clipboard (Klipper)", paths.config_home / APPLETSRC,
                                            list(applet.trays), scripts, "off")))
            p.notes.append("What Klipper kept before stays, hidden while it is off: clear it from its menu first if you "
                           "might open it while sharing.")
            return
    p.notes.append("Klipper (Plasma's clipboard history) keeps recording what you copy: the app can only turn it off "
                   "through Plasma 6's system tray while Plasma runs"
                   + (" (a Clipboard widget of its own is out of its reach)" if applet.widget else "")
                   + ". Don't copy anything you wouldn't show, and clear its history from its menu afterwards.")


def plan(host: Host, info: DesktopInfo | None = None) -> Plan:
    """What turning it on would change on this desktop now. Changes nothing."""
    info = info or detect_desktop(host)
    gnome = GNOME(host, info)
    p = Plan(info.label)
    banners = False
    if info.is_gnome:
        if gnome.gsettings("org.gnome.desktop.notifications", "show-banners") is True:
            p.changes.append(("Notification banners off (Do Not Disturb)",
                              GSettingsSet("org.gnome.desktop.notifications", "show-banners", "false")))
        banners = True
        enabled = gnome.gsettings("org.gnome.shell", "enabled-extensions") or []
        disabled = gnome.gsettings("org.gnome.shell", "disabled-extensions") or []
        clip = [u for u in CLIPBOARD_EXTENSIONS if u in enabled and u not in disabled]
        if clip:
            names = ", ".join(CLIPBOARD_EXTENSIONS[u] for u in clip)
            p.changes.append((f"{names} turned off (its clipboard history menu disappears)",
                              GSettingsSet("org.gnome.shell", "disabled-extensions", _gvariant_list(disabled + clip))))
    if "x-cinnamon" in info.names or "cinnamon" in info.names:
        if gnome.gsettings("org.cinnamon.desktop.notifications", "display-notifications") is True:
            p.changes.append(("Notification banners off",
                              GSettingsSet("org.cinnamon.desktop.notifications", "display-notifications", "false")))
        banners = True
    if info.is_kde:
        p.changes.append(("Do Not Disturb on", NotificationInhibit()))
        banners = True
        _klipper(host, info, p)
    if "xfce" in info.names:
        r = host.run(*XFCE_DND)
        if not (r.ok and r.stdout.strip().lower() == "true"):
            p.changes.append(("Do Not Disturb on", CommandSetting(
                "Xfce Do Not Disturb", XFCE_DND, {"true": XFCE_DND + ["--create", "-t", "bool", "-s", "true"],
                                                  "false": XFCE_DND + ["-s", "false"], "": XFCE_DND + ["-r"]}, "true")))
        banners = True
    if gnome.gsettings("org.gnome.GPaste", "track-changes") is True:      # VERIFY: GPaste's key on GPaste 45
        p.changes.append(("GPaste stops recording what you copy",
                          GSettingsSet("org.gnome.GPaste", "track-changes", "false")))
    if host.runner.which("copyq"):
        r = host.run("copyq", "monitoring", timeout=3)
        if r.ok and r.stdout.strip().lower() == "true":
            p.changes.append(("CopyQ stops recording what you copy", CommandSetting(
                "CopyQ clipboard monitoring", ["copyq", "monitoring"],
                {"false": ["copyq", "disable"], "true": ["copyq", "enable"]}, "false",
                unread="CopyQ isn't running, so its recording of what you copy couldn't be put back: start CopyQ")))
    if not banners:
        p.notes.append(f"The app can't turn notification banners off on this desktop ({info.label}): GNOME, Cinnamon, "
                       "KDE Plasma and Xfce are the ones it knows. Use the desktop's own Do Not Disturb.")
    p.notes.append("Programs that show messages inside their own window (a chat app's preview, an email client's "
                   "list) aren't covered: close or minimise them before sharing.")
    return p


# ------------------------------------------------------------------ on and off

def state_file(host: Host) -> Path:
    return PathResolver(host.home, host.environ).state_home / "daprivacyscanner" / "presentation.json"


def _load(host: Host) -> dict | None:
    try:
        data = json.loads(state_file(host).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and isinstance(data.get("records"), list) else None


def _save(host: Host, data: dict) -> None:
    # whole or not at all (history.write_json): what Presentation mode turned off is put back from this file, so one
    # cut short by a power cut, or mixed by two windows writing one presentation.tmp, lost the way back
    from ..history import write_json
    write_json(state_file(host), data)


def _ctx(host: Host) -> FixContext:
    return FixContext(host, state_file(host).parent / "presentation-backups")       # no action here writes backups


PLASMA_SAVES = 30       # seconds: plasmashell writes its settings file a while after it took a change (10 s by its own timer; at once on 6.7)


def _same(a: dict, b: dict) -> bool:
    return all(a.get(k) == b.get(k) for k in ("kind", "schema", "key", "label", "plugin"))


def _back(host: Host, data: dict, p: Plan) -> list[tuple[str, Action]]:
    """What shows notifications or records what is copied now, though Presentation mode is on: whatever turning it on would change again. That is asked of the desktop, not
    of the records: banners turned back on in its own menu, a clipboard program started since (the review of 43020bf: "Notification banners off", while they showed)."""
    recs = data["records"]
    held = any(r.get("kind") == NotificationInhibit.kind for r in recs) and not _lapsed(recs)
    trays = [r for r in recs if r.get("kind") == PlasmaTraySet.kind and time.time() - (r.get("at") or 0) < PLASMA_SAVES]
    return [(what, a) for what, a in p.changes
            if not (isinstance(a, NotificationInhibit) and held or isinstance(a, PlasmaTraySet) and any(r.get("plugin") == a.plugin for r in trays))]


def back_text(what: str, action: Action, recs: list[dict]) -> str:
    """One of _back(), in words, for the page: what shows or is recorded now."""
    if isinstance(action, NotificationInhibit) and (gone := _lapsed(recs)):
        if any(_holder_runs(r) for r in gone):
            return "Do Not Disturb was turned off, or ended as Plasma's panel was started again, so notifications show"
        return "Do Not Disturb ended when the app stopped (it lasts only while the app runs), so notifications show again"
    if what.startswith(("Notification banners", "Do Not Disturb")):
        return "Notifications show"
    if m := re.match(r"(.+) turned off \(its clipboard history menu disappears\)$", what):
        return f"{m.group(1)} shows what you copied, in the panel"
    return f"{what.split(' stops recording')[0].split(' turned off')[0]} records what you copy"


def _unread(host: Host, recs: list[dict]) -> list[str]:
    """The settings it turned off that can't be read now: they may be on again. (CopyQ, while it isn't running, records nothing.)"""
    out = []
    for r in recs:
        if r.get("kind") == GSettingsSet.kind:
            unread = not host.run("gsettings", "get", r["schema"], r["key"], timeout=3).ok
        elif r.get("kind") == CommandSetting.kind:
            unread = host.run(*r["get"], timeout=3).returncode in (TIMED_OUT, CANT_RUN)
        else:
            unread = False
        if unread:
            out.append(r.get("what", r.get("text", "")))
    return out


def _holder_runs(r: dict) -> bool:
    """Whether the process that asked for this Do Not Disturb is there, with the connection it asked by."""
    # A second app has a separate D-Bus connection and cannot see the first one's local cookies.
    process = r.get("process") or {}
    if process.get("pid") != os.getpid() and owner_alive(process):
        return True
    try:
        return INHIBITOR.holds(int(r["cookie"]))
    except (KeyError, TypeError, ValueError):
        return False


def _lapsed(recs: list[dict]) -> list[dict]:
    """KDE's Do Not Disturb records whose hold ended: it lives only as long as the process that
    asked for it, so after a crash or a restart the state file says on while notifications are back; and as long as
    the notification server it was asked of."""
    return [r for r in recs if r.get("kind") == NotificationInhibit.kind and (not _holder_runs(r) or INHIBITOR.forgotten())]


def _shown(data: dict) -> dict:
    recs = data["records"]
    return {"on": True, "since": data.get("since"), "changed": [r.get("what", r.get("text", "")) for r in recs],
            "ran": [c for r in recs for c in ACTION_KINDS[r["kind"]].ran(r)],    # the commands it ran, to learn from
            "undo": [h for r in recs if (h := ACTION_KINDS[r["kind"]].undo_hint(r))], "plan": [], "desktop": data.get("desktop", "")}


def status(host: Host) -> dict:
    """{"on", "since", "changed": what it changed (while on), "plan": what it would change (when
    off), "undo": how to put each back by hand, "notes", "lapsed": what shows or records now, though it is on (_back)}; and
    "ending" where it was turned off and part of it couldn't be put back."""
    for _ in range(3):
        data = _load(host)
        said = _status(host, data)
        if _load(host) == data:                             # else turned on or off while it was looked at: "on, and notifications show"
            break
    return said


def _status(host: Host, data: dict | None) -> dict:
    if data is not None:
        recs = data["records"]
        if data.get("ending"):                              # (turned off, and not all of it could be put back: nothing is to be hidden any more)
            left = "; ".join(r.get("what", r.get("text", "")) for r in recs)
            return {**_shown(data), "notes": [f"It was turned off, but this couldn't be put back: {left}. Turn it off again to retry."], "lapsed": [], "ending": True}
        lapsed = [back_text(what, a, recs) for what, a in _back(host, data, plan(host))]
        notes = [f"{'; '.join(lapsed)}, although Presentation mode is on. Turn it on again before you share your screen."] if lapsed else []
        if unread := _unread(host, recs):
            notes.append(f"Whether this is still so couldn't be read: {'; '.join(unread)}. Look at it before you share your screen.")
        return {**_shown(data), "notes": notes, "lapsed": lapsed}
    p = plan(host)
    return {"on": False, "since": None, "changed": [], "ran": [], "undo": [], "desktop": p.desktop,
            "plan": [{"what": what, "text": a.describe()} for what, a in p.changes], "notes": p.notes, "lapsed": []}


class AlreadyOn(Exception):
    pass


def turn_on(host: Host, owner: str = "") -> dict:
    with locked(state_file(host).parent / "presentation-lock"):
        return _turn_on(host, owner)


def _turn_on(host: Host, owner: str) -> dict:
    """Applies every change of the plan; if one fails, those already made are put back and the
    error is raised (FixError)."""
    if _load(host) is not None:
        raise AlreadyOn("Presentation mode is already on.")
    p = plan(host)
    ctx = _ctx(host)
    records: list[dict] = []
    data = {"owner": owner, "since": time.time(), "desktop": p.desktop, "records": records}
    try:
        for what, a in p.changes:
            rec = a.apply(ctx)
            rec.update(what=what, at=time.time())
            records.append(rec)
            _save(host, data)   # kept as it goes
    except Exception as e:
        if isinstance(e, FixError) and e.record:
            records.append(e.record)
        left: list[dict] = []
        for rec in reversed(records):
            try:
                restored = ACTION_KINDS[rec["kind"]].revert(rec, ctx, force=True).ok
            except Exception:
                restored = False
            if not restored:
                left.insert(0, rec)
        if left:
            _save(host, {**data, "records": left, "ending": True})
            raise FixError(f"{e}. Some settings still need restoring. Turn Presentation mode off to retry.") from e
        state_file(host).unlink(missing_ok=True)
        raise e if isinstance(e, FixError) else FixError(f"{type(e).__name__}: {e}") from None
    if not records:
        _save(host, data)
    return status(host)


def renew(host: Host, owner: str = "") -> dict:
    with locked(state_file(host).parent / "presentation-lock"):
        return _renew(host, owner)


def _renew(host: Host, owner: str) -> dict:
    """Turns off again what shows or records now, while Presentation mode stayed on (_back). What each was before is kept as it was then, unless the user has made something
    else of it since: that is what turning it off puts back. Raises FixError where one doesn't take it; what was done until then is kept."""
    data = _load(host)
    if data is None or data.get("ending"):
        return status(host)
    ctx, recs = _ctx(host), data["records"]
    for what, a in _back(host, data, plan(host)):
        failed = None
        try:
            rec = a.apply(ctx)
        except FixError as e:
            if not e.record:
                raise
            rec, failed = e.record, e
        rec.update(what=what, at=time.time())
        n = next((i for i, r in enumerate(recs) if _same(r, rec)), len(recs))
        if n < len(recs) and rec.get("before") is not None and all(recs[n].get(k) == rec.get(k) for k in ("before", "after")):
            rec = {**recs[n], "at": rec["at"]}              # (gsettings: its default before, which is what goes back)
        recs[n:n + 1] = [rec]
        if rec["kind"] == NotificationInhibit.kind:
            data["owner"] = owner
        _save(host, data)
        if failed:
            raise failed
    return status(host)


def kept_text(what: str) -> str:
    """What turning it off says of a change the user changed again meanwhile (theirs is kept), in plain words: never
    the setting's key (org.cinnamon.desktop.notifications display-notifications), which tells them nothing."""
    if what.startswith("Notification banners"):
        return "Notification banners were changed meanwhile, so they are left as they are now."
    if what.startswith("Do Not Disturb"):
        return "Do Not Disturb was changed meanwhile, so it is left as it is now."
    if what.startswith("Klipper"):
        return "Klipper (Plasma's clipboard history) was changed meanwhile, so it is left as it is now."
    if what.startswith("GPaste"):
        return "GPaste's recording of what you copy was changed meanwhile, so it is left as it is now."
    if what.startswith("CopyQ"):
        return "CopyQ's recording of what you copy was changed meanwhile, so it is left as it is now."
    m = re.match(r"(.+) turned off \(its clipboard history menu disappears\)$", what)
    if m:
        return (f"The list of GNOME extensions turned off was changed meanwhile, so it is left as it is now: {m.group(1)} "
                "may still be off (turn it on again in Extensions).")
    return f"“{what}” was changed meanwhile, so it is left as it is now."


def end_session(host: Host, owner: str) -> None:
    if (_load(host) or {}).get("owner") == owner:
        with locked(state_file(host).parent / "presentation-lock"):
            data = _load(host)
            if data is not None and data.get("owner") == owner:
                _turn_off(host, data)


def turn_off(host: Host) -> dict:
    with locked(state_file(host).parent / "presentation-lock"):
        return _turn_off(host, _load(host))


def _turn_off(host: Host, data: dict | None) -> dict:
    """Puts back what it changed. A setting the user changed meanwhile keeps their value (said in
    `kept`). What couldn't be put back (`failed`) stays in the state file, so it is still shown as
    on and can be tried again; the rest is forgotten."""
    if data is None:
        return {**status(host), "messages": [], "kept": [], "failed": []}
    ctx = _ctx(host)
    messages: list[str] = []
    kept: list[str] = []
    failed: list[str] = []
    left: list[dict] = []
    for rec in reversed(data["records"]):
        try:
            res = ACTION_KINDS[rec["kind"]].revert(rec, ctx, force=False)
        except Exception as e:  # noqa: BLE001 - one failing doesn't stop the others
            res = RevertResult(False, str(e) if isinstance(e, FixError) else f"{type(e).__name__}: {e}")
        if res.ok:
            messages.append(res.message)
        elif res.conflict:
            kept.append(kept_text(rec.get("what") or rec.get("text", "")))
        else:
            failed.append(res.message)
            left.insert(0, rec)
    if left:
        _save(host, {**data, "records": left, "ending": True})
    else:
        state_file(host).unlink(missing_ok=True)
    return {**status(host), "messages": messages, "kept": kept, "failed": failed}


def is_on(host: Host) -> bool:
    return _load(host) is not None
