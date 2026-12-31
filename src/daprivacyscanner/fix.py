"""Fixes: a plan of actions shown to the user first (the dry run), applied after one
confirmation, and recorded in the undo log so every reversible change can be reverted from the UI.

Rules (docs/TECHNICAL.md, design rules 5 to 8):
- Every setting is read before it is changed; the undo record keeps the value before and after.
  A revert only puts the old value back if the setting still has the value the fix gave it,
  so a later change by the user is never silently overwritten (unless they force it).
- Deleting caches and history is the exception: it can't be undone, the plan says so, and the
  user confirms it separately. Deleted paths are not written to the log (that would keep the
  very history being removed); only how many files and from where.
- Plain unlink only: no shred or overwrite. Encryption is what protects deleted data.
- Reversible actions come first and deletions last, so a failure part-way can roll back fully.
- Root changes go through the privileged helper, which journals what was there before on its
  side; the undo record here only keeps the helper's change id (RootChange).
"""

from __future__ import annotations

import contextlib
import contextvars
import errno
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Callable, ClassVar

from . import trees
from .history import Busy
from .host import CANT_RUN, TIMED_OUT, Host, NoAnswer
from .nm import NmUnread, nm_get, nm_show

if TYPE_CHECKING:
    from .undo import UndoLog


class FixError(Exception):
    """A step that failed. `record`: the undo record of what it changed before failing (a root change the helper
    journalled part way), which apply_plan keeps with the attempt and puts back like the steps before it. `kept`: what History keeps of why, where the
    message names what it never holds (the user's files)."""

    def __init__(self, message: str = "", record: dict | None = None, data: dict | None = None, kept: str = ""):
        super().__init__(message)
        self.record, self.kept = record, kept
        self.data = dict(data or {})


# said with why a plan, or a step of one, is no longer what was shown (Action.outdated)
OPEN_AGAIN = "Open the fix again to see what it would do now."


@dataclass
class FixContext:
    host: Host
    backups: Path                       # where this entry's file backups go


@dataclass
class RevertResult:
    ok: bool
    message: str = ""
    conflict: bool = False
    ran: list[str] = field(default_factory=list)        # what putting it back ran as root (the helper's answer)
    # a conflict: what reverting anyway (force) would do, in words, said before the page offers it
    force_does: str = ""
    # entries applied after this one that changed the same settings or files and are still in place: reverting this
    # one first would put back a value or a file over theirs, so it is refused until they are reverted
    blocked_by: list[dict] = field(default_factory=list)


CHANGED_LINES = 40                                      # lines of a file's change shown, the rest counted


def made_dirs(path: Path) -> list[str]:
    """The folders on the way to `path` that aren't there yet, outermost first: what writing it makes,
    and what reverting removes again (remove_made_dirs)."""
    out, d = [], path.parent
    while d != d.parent and not os.path.lexists(d):
        out.append(str(d))
        d = d.parent
    return out[::-1]


def _shown(path: str) -> str:
    home = os.path.expanduser("~")
    return "~" + path[len(home):] if path.startswith(home + "/") else path


MOUNT_TABLE = "/proc/self/mounts"           # what DeleteFiles reads to keep out of other filesystems (tests replace it)
def remove_made_dirs(dirs: list[str]) -> list[str]:
    """The folders a fix made, removed again deepest first, each only while it is empty: one that holds
    anything added since stays, with everything in it, and the note says what (a folder that has become a
    link or a file is left alone too, and one that a share which doesn't answer is on, or mounted on). Returns the
    notes, for the revert's message."""
    from .remote import SHARE_WAIT, in_time
    notes: list[str] = []
    kept: list[str] = []
    for d in sorted(dict.fromkeys(dirs), key=lambda x: x.count("/"), reverse=True):
        if any(k.startswith(d + "/") for k in kept):
            kept.append(d)                                  # holds a folder that stays: said once, for that one
            continue
        try:
            st = in_time(os.lstat, d, timeout=SHARE_WAIT, name="made-folder")
        except (FileNotFoundError, NotADirectoryError):
            continue
        except (NoAnswer, OSError) as e:                    # (a share that is gone can say so itself: "Transport endpoint is not connected")
            notes.append(f"{_shown(d)} was left: " + ("it can't be looked at" if isinstance(e, PermissionError) else "the drive or network share there doesn't answer"))
            kept.append(d)
            continue
        if not stat.S_ISDIR(st.st_mode):
            notes.append(f"{_shown(d)} was left as it is: it isn't the folder this fix made any more")
            kept.append(d)
            continue
        try:
            in_time(os.rmdir, d, timeout=SHARE_WAIT, name="made-folder")
            did(shell(["rmdir", d]))
        except NoAnswer:
            kept.append(d)
            notes.append(f"{_shown(d)} was left: the drive or network share there doesn't answer")
        except OSError as e:
            kept.append(d)
            if e.errno in (errno.ENOTEMPTY, errno.EEXIST):
                try:
                    names = sorted(in_time(os.listdir, d, timeout=SHARE_WAIT, name="made-folder"))
                except (NoAnswer, OSError):
                    names = []
                listed = ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")
                notes.append(f"{_shown(d)} was left, with what is in it: this fix made it, but it now holds what was "
                             f"added since ({listed})")
            elif e.errno == errno.EBUSY:
                notes.append(f"{_shown(d)} was left: something is mounted on it")
            else:
                notes.append(f"{_shown(d)} was left: {e.strerror}")
    return notes


def _with_notes(message: str, notes: list[str]) -> str:
    return message + (". " + "; ".join(notes) if notes else "")


def _line_changes(old: str | None, new: str) -> list[str]:
    """Every line that writing `new` over `old` adds ("+line") or removes ("-line"): a diff without context."""
    import difflib
    diff = difflib.unified_diff((old or "").splitlines(), new.splitlines(), lineterm="", n=0)
    return [ln for i, ln in enumerate(diff) if i > 1 and not ln.startswith("@@")]       # the first two name the files


def changed_lines(old: str | None, new: str) -> list[str]:
    """What writing `new` over `old` changes, line by line, for the dry run: "+ line" added, "- line" removed, at most
    CHANGED_LINES of them."""
    out = [f"{ln[0]} {ln[1:]}"[:300] for ln in _line_changes(old, new)]
    if len(out) > CHANGED_LINES:
        out = out[:CHANGED_LINES] + [f"… and {len(out) - CHANGED_LINES} more changed lines"]
    return out


# ------------------------------------------------------------------ what must be closed when a plan is applied

@dataclass(frozen=True)
class InUse:
    """A program that must not be running when a step is applied, as the plan's builder found it closed when it showed
    the plan (its "Close X first" otherwise), and checked again just before the plan is applied (apply_plan's
    precheck): a plan is applied up to 15 minutes after it was shown, and a program started meanwhile would have its
    files deleted under it, or its settings written and then overwritten as it quits. `app`: its name as the user
    knows it. Running means any of: a process of the user's own named in `names` (comm), one holding a file in a folder
    of `held` (open, mapped or as its working folder: _util.holders), a lock link of `locks` there (Chromium's
    SingletonLock), a Flatpak app of `flatpaks` running, or `test` (what else the builder looked at) answering True."""
    app: str
    names: tuple[str, ...] = ()
    held: tuple[Path, ...] = ()
    locks: tuple[Path, ...] = ()
    flatpaks: tuple[str, ...] = ()
    test: Callable[["Precheck"], bool] | None = field(default=None, compare=False)


class Precheck:
    """The machine as it is just before a plan is applied, for the steps' prechecks: the user's processes, what they
    hold open and the Flatpak apps running, each read once for the plan."""

    def __init__(self, host: Host):
        self.host = host
        self._own: set[str] | None = None
        self._all: set[str] | None = None
        self._open: list | None = None
        self._flatpaks: set[str] | None = None

    def processes(self, own: bool = True) -> set[str]:
        from .checks._util import processes
        if own:
            if self._own is None:
                self._own = processes(self.host, own=True)
            return self._own
        if self._all is None:
            self._all = processes(self.host)
        return self._all

    def holders(self, folder: Path) -> set[str]:
        from .checks._util import open_files
        if self._open is None:
            self._open = open_files(self.host)
        try:
            root = str(Path(folder).resolve()).rstrip("/") + "/"
        except OSError:
            return set()
        return {name for name, paths in self._open if any(p.startswith(root) or p == root[:-1] for p in paths)}

    def flatpaks(self) -> set[str]:
        if self._flatpaks is None:
            r = self.host.run_flatpak("ps", "--columns=application")
            self._flatpaks = {ln.strip() for ln in r.stdout.splitlines() if ln.strip()} if r.ok else set()
        return self._flatpaks

    def busy(self, u: InUse) -> bool:
        if u.names and self.processes() & set(u.names):
            return True
        if any(self.holders(d) for d in u.held):
            return True
        if any(os.path.islink(p) for p in u.locks):
            return True
        if u.flatpaks and self.flatpaks() & set(u.flatpaks):
            return True
        return bool(u.test(self)) if u.test is not None else False


def guarded(actions: list, *uses: InUse) -> list:
    """`actions`, each checked again for these programs just before it is applied (Action.unless)."""
    for a in actions:
        a.unless(*uses)
    return actions


# ------------------------------------------------------------------ actions

class Action:
    kind: ClassVar[str]
    reversible: ClassVar[bool] = True
    destructive: ClassVar[bool] = False         # deletes data: confirmed separately, can't be undone
    needs_root: ClassVar[bool] = False          # goes through the privileged helper
    BACKUP_DAYS: ClassVar[int] = 0              # what it keeps to be undone by is deleted after this many days; 0: it isn't
    # order in a plan: 0 settings, 1 commands before deleting (stop a daemon), 2 deletions,
    # 3 commands after (start it again)
    phase: int = 0
    # programs that must still be closed when this is applied (InUse), as they were when the plan was shown
    in_use: tuple[InUse, ...] = ()
    # why it can't be done after all ("" while it can), for what the step itself doesn't look at (`provided`)
    holds: Callable[[Host], str] | None = None

    @property
    def asks_again(self) -> bool:
        """Whether the helper asks for the password again for this, each time, even with access held (helper.CONSENT):
        the page says so beforehand."""
        request = getattr(self, "request", None)
        if not self.needs_root or not isinstance(request, str):
            return False
        from . import helper
        return request in helper.CONSENT

    def unless(self, *uses: InUse) -> "Action":
        """This step, refused when one of these programs runs by the time it is applied (precheck)."""
        self.in_use = tuple(self.in_use) + tuple(uses)
        return self

    def provided(self, holds: Callable[[Host], str]) -> "Action":
        """This step, refused with what `holds` says when it says something: asked before the plan's first step, as `outdated`
        is (once for all the steps that share it), and again right before this one."""
        self.holds = holds
        return self

    def precheck(self, pc: Precheck) -> list[str]:
        """Why this step can't be applied now, as the plan would have said it ("Close CopyQ first"), read just before
        the plan's first step (apply_plan), so that nothing is applied when one step couldn't be. [] when nothing stops
        it."""
        return [f"Close {u.app} first: it is running now, and this can't be done while it runs." for u in self.in_use
                if pc.busy(u)]

    def outdated(self, host: Host) -> str:
        """Why this step is no longer what the dry run showed ("" while it still is), read just before the plan's first
        step (apply_plan), after the prechecks: what it was planned on (a program's database, a network's security) has
        changed since. Unlike a program to close, waiting doesn't help: the plan is dropped, and the fix opened again
        shows what it would do now. A step that has one asks again in its own `apply`, as the last thing before it
        changes anything (earlier steps, or the History entry, came between), and raises FixError with OPEN_AGAIN."""
        return ""

    def under_way(self) -> dict:
        """The record kept in History while this step runs, written before it starts (apply_plan): if the app stops
        part way (a crash, a power cut), History says this step was under way."""
        return {"kind": UnderWay.kind, "step_kind": self.kind, "text": self.describe_kept()}

    def describe_kept(self) -> str:
        """describe(), as History may keep it: without what the log never holds (a saved network's name)."""
        return self.describe()

    @staticmethod
    def resources(record: dict) -> list[str]:
        """What this step changed, named so that two steps changing the same thing (one file, one setting) are known to:
        reverting an entry while a later one that changed the same thing is still in place would put back a value or a
        file over that change (UndoLog.blocking). [] for a step that changes nothing that stays."""
        return [f"path:{record['path']}"] if isinstance(record.get("path"), str) else []

    def describe(self) -> str:
        """One line of the dry run: exactly what apply() does."""
        raise NotImplementedError

    def commands(self) -> list[str]:
        """The commands apply() runs besides the one describe() shows (the restarts a root change sets
        off), for the dry run."""
        return []

    def preview(self) -> list[str]:
        """The lines apply() would write into a file (changed_lines), for the dry run; [] when it
        writes none, or they can't be known yet."""
        return []

    @staticmethod
    def ran(record: dict) -> list[str]:
        """The commands applying ran, as History shows them, quoted for a shell. Rebuilt from the record,
        so entries made before this was kept show them too."""
        return list(record.get("ran") or [])

    def apply(self, ctx: FixContext) -> dict:
        """Make the change; return the undo record (JSON-able, includes "kind")."""
        raise NotImplementedError

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        raise NotImplementedError

    @staticmethod
    def describe_record(record: dict, host: Host | None = None) -> str:
        """The undo record as shown in History. `host` lets it look up names that are
        deliberately not written to the log."""
        return record.get("text", record["kind"])

    @staticmethod
    def undo_hint(record: dict) -> str:
        """How to put the change back by hand, without the app (for the export): a command, or
        what to do. Empty when there is nothing to undo."""
        return ""

    @staticmethod
    def changed_back(record: dict, host: Host) -> str | None:
        """What this step's setting holds now, in words, when it no longer holds what the fix set
        (someone or something changed it back); None while it still does, or when that can't be
        read. Reads only. Saved with the report, so without names (with_names adds them for showing)."""
        return None

    @staticmethod
    def with_names(record: dict, text: str, host: Host) -> str:
        """changed_back's text with the names that are deliberately not saved looked up, to show."""
        return text


ACTION_KINDS: dict[str, type[Action]] = {}
# nothing to revert in the undo log (a step under way when the app stopped: what it did isn't known)
IRREVERSIBLE_KINDS = frozenset({"delete", "clear", "clear-rows", "command", "clear-command", "root-clear",
                                "pending"})
ROOT_KINDS = frozenset({"root"})                                                 # reverting needs the helper


def action(cls):
    ACTION_KINDS[cls.kind] = cls
    return cls


@action
class UnderWay(Action):
    """Not a step of a plan: what History keeps of a step while it runs (Action.under_way), replaced by its record once
    it is done. One left in an entry means the app stopped part way through it, so it may or may not have been made."""
    kind = "pending"
    reversible = False

    @staticmethod
    def describe_record(record: dict, host: Host | None = None) -> str:
        return (f"Under way when the app stopped, so it may or may not have been made: {record.get('text', '')}. Check "
                "it by hand: the commands it runs are in the fix's dry run.")

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        return RevertResult(False, "What it did isn't known: check it by hand")


def bus_reload(host: Host) -> list[str]:
    """The command that has the session bus read its configuration and service files again. dbus-broker (Arch,
    CachyOS, Fedora) watches only the service folders that existed when it started: a service file of the user's own
    in a folder made since (an override starting /bin/false) is otherwise never seen, and the service starts on
    demand as before (tested with KDE Connect on CachyOS: it started again when Dolphin's context menu opened)."""
    if host.runner.which("busctl"):
        return ["busctl", "--user", "call", "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                "ReloadConfig"]
    return ["dbus-send", "--session", "--type=method_call", "--dest=org.freedesktop.DBus", "/org/freedesktop/DBus",
            "org.freedesktop.DBus.ReloadConfig"]


def shell(argv: list[str] | tuple[str, ...]) -> str:
    """A command as it can be pasted into a shell: every argument quoted where it needs to be. Paths shown
    as ~/... keep the ~ outside the quotes, so the shell still expands it."""
    return " ".join(shell_path(a) if a.startswith("~/") else shlex.quote(a) for a in argv)


def shell_path(shown: str) -> str:
    """A path as the page shows it (~/...) quoted for a shell, the ~ left outside the quotes."""
    return "~/" + shlex.quote(shown[2:]) if shown.startswith("~/") else shlex.quote(shown)


def _run(host: Host, *argv: str) -> str:
    r = host.run(*argv)
    if not r.ok:
        raise FixError(f"{shell(argv)} failed: {(r.stderr or r.stdout).strip()[:200]}")
    return r.stdout


# What applying or reverting one step did, as History shows it: every command that changed something, quoted
# for a shell, and the file operations as the commands that do the same (cp from the backup, rm, rmdir). Reads
# (gsettings get, is-enabled) aren't listed. Collected by apply_plan and revert_entry around each step.
_DID: contextvars.ContextVar[list[str] | None] = contextvars.ContextVar("fix_did", default=None)


def did(command: str) -> None:
    got = _DID.get()
    if got is not None:
        got.append(command)


def _change(host: Host, *argv: str) -> str:
    """_run for a command that changes something: listed in what the step did."""
    out = _run(host, *argv)
    did(shell(argv))
    return out


def not_taken(what: str, value: str, now: str | None) -> str:
    """A setting whose program said that all is well and which isn't what it was set to: it was recorded as applied, "true → true" (the review of 43020bf, group 3)."""
    return (f"{what} didn't take {value}: it is {now if now is not None else 'not set'}. It may be locked (by the administrator of this computer), or a program that is running puts "
            "it back")


def not_back(what: str, before, now, default: bool | None = False) -> RevertResult:
    """The same of putting one back: not done, so that it stays in History and can be tried again."""
    back = "its default" if default or before is None else str(before)
    return RevertResult(False, f"{what} couldn't be put back to {back}: it is {now if now is not None else 'not set'}, though the command that sets it said it was done. Try it again")


def _over(what: str, before, now, default: bool | None = False) -> str:
    """What reverting a setting anyway does, in words, for the page to say before it offers it."""
    back = "its default" if default or before is None else str(before)
    return (f"Sets {what} back to {back}, over the value it has now ({now if now is not None else 'not set'}): a change "
            "made since, by you or a program, is undone.")


def _doing(fn):
    """fn() with what it does collected: (its result, the commands)."""
    token = _DID.set([])
    try:
        return fn(), _DID.get()
    finally:
        _DID.reset(token)


_GVARIANT = re.compile(r"""'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|@[^\s'"]+|[A-Za-z_]\w*|[-+]?[.\d][\w.+-]*|\S""", re.S)
_GVARIANT_TYPES = frozenset({"boolean", "byte", "int16", "uint16", "int32", "uint32", "handle", "int64", "uint64", "double", "string", "objectpath", "signature"})


def _gvariant(text: str) -> list:
    """A value of gsettings' in parts that compare: 300 is set, and `uint32 300` read; [] and `@as []`; "x" and 'x'."""
    out: list = []
    for t in _GVARIANT.findall(text):
        if t[0] in "'\"":
            out.append(("text", re.sub(r"\\(.)", r"\1", t[1:-1], flags=re.S)))
        elif t[0] in "+-." or t[0].isdigit():
            try:
                out.append(float(t))
            except ValueError:
                out.append(t)
        elif t[0] != "@" and t not in _GVARIANT_TYPES:
            out.append(t)
    return out


@action
class GSettingsSet(Action):
    kind = "gsettings"

    @staticmethod
    def undo_hint(record: dict) -> str:
        if record.get("was_default"):
            return shell(["gsettings", "reset", record['schema'], record['key']])
        return shell(["gsettings", "set", record['schema'], record['key'], record['before']])

    def __init__(self, schema: str, key: str, value: str):
        self.schema, self.key, self.value = schema, key, value       # value in GVariant text, e.g. "true", "uint32 300"

    def describe(self) -> str:
        return shell(["gsettings", "set", self.schema, self.key, self.value])

    @staticmethod
    def was_default(host: Host, schema: str, key: str) -> bool | None:
        """Whether the key holds its default (nothing in the user's dconf database), so that reverting resets it
        rather than writing the default in as a value of the user's: None when that can't be told (no dconf,
        a schema without a fixed path)."""
        if not host.runner.which("dconf"):
            return None
        r = host.run("gsettings", "list-schemas", "--print-paths")
        path = next((ln.split(" ", 1)[1].strip() for ln in r.stdout.splitlines() if r.ok and ln.split(" ", 1)[0] == schema
                     and " " in ln), "")
        if not path.startswith("/") or not path.endswith("/"):
            return None
        got = host.run("dconf", "read", path + key)
        return got.stdout.strip() == "" if got.ok else None

    def apply(self, ctx: FixContext) -> dict:
        before = _run(ctx.host, "gsettings", "get", self.schema, self.key).strip()
        default = self.was_default(ctx.host, self.schema, self.key)
        _change(ctx.host, "gsettings", "set", self.schema, self.key, self.value)
        record = {"kind": self.kind, "schema": self.schema, "key": self.key, "before": before,
                  "after": self.value, "was_default": default, "ran": [self.describe()]}
        prefix = f"{self.schema} {self.key}: {before}{' (its default)' if default else ''} → "
        try:
            after = _run(ctx.host, "gsettings", "get", self.schema, self.key).strip()
        except Exception as e:
            record["text"] = prefix + self.value + " (write succeeded, verification failed)"
            raise FixError(str(e), record=record) from e
        if _gvariant(after) != _gvariant(self.value):
            raise FixError(not_taken(f"{self.schema} {self.key}", self.value, after), record={**record, "after": after, "text": prefix + f"{after} (it was set to {self.value})"})
        return {**record, "after": after, "text": prefix + after}

    @staticmethod
    def ran(record: dict) -> list[str]:
        return [shell(["gsettings", "set", record["schema"], record["key"], record["after"]])]

    @staticmethod
    def changed_back(record: dict, host: Host) -> str | None:
        r = host.run("gsettings", "get", record["schema"], record["key"])
        now = r.stdout.strip()
        return f"{record['schema']} {record['key']} is {now} again (the fix set {record['after']})" \
            if r.ok and now != record["after"] else None

    @staticmethod
    def resources(record: dict) -> list[str]:
        return [f"gsettings:{record['schema']}:{record['key']}"]

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        current = ctx.host.run("gsettings", "get", record["schema"], record["key"])
        if not current.ok and not force:
            return RevertResult(False, f"{record['schema']} {record['key']} couldn't be read. Try restoring it again.")
        now = current.stdout.strip()
        if now not in (record["after"], record["before"]) and not force:     # already back by hand: nothing to resolve
            return RevertResult(False, f"{record['schema']} {record['key']} has changed since (now {now})", True,
                                force_does=_over(f"{record['schema']} {record['key']}", record["before"], now,
                                                 record.get("was_default")))
        what, default = f"{record['schema']} {record['key']}", record.get("was_default")
        if default:
            _change(ctx.host, "gsettings", "reset", record["schema"], record["key"])
        else:
            _change(ctx.host, "gsettings", "set", record["schema"], record["key"], record["before"])
        got = ctx.host.run("gsettings", "get", record["schema"], record["key"])
        if not got.ok:
            return RevertResult(False, f"{what} was set back, but couldn't be read again to see that it is. Try restoring it again.")
        now = got.stdout.strip()
        # (a default can be another one by now: an update's)
        if _gvariant(now) != _gvariant(record["before"]) and not (default and GSettingsSet.was_default(ctx.host, record["schema"], record["key"])):
            return not_back(what, record["before"], now, default)
        return RevertResult(True, f"{what} back to " + (f"its default ({now})" if default else record["before"]))


@action
class XfconfSet(Action):
    """An Xfce setting, through xfconf-query (running apps are notified). "Before" is None when the
    property wasn't set (Xfce's default): reverting removes it again."""
    kind = "xfconf"

    @staticmethod
    def undo_hint(record: dict) -> str:
        base = ["xfconf-query", "-c", record['channel'], "-p", record['property']]
        return shell(base + ["-r"]) if record["before"] is None else shell(base + ["-s", record['before']])

    def __init__(self, channel: str, prop: str, type_: str, value: str):
        self.channel, self.prop, self.type, self.value = channel, prop, type_, value       # xfconf's: bool, int

    def describe(self) -> str:
        return shell(["xfconf-query", "-c", self.channel, "-p", self.prop, "-n", "-t", self.type, "-s", self.value])

    @staticmethod
    def _get(host: Host, channel: str, prop: str) -> str | None:
        r = host.run("xfconf-query", "-c", channel, "-p", prop)
        if r.returncode in (TIMED_OUT, CANT_RUN) and not r.missing:          # (not a setting that isn't set: undoing would have taken out the user's own)
            raise FixError(f"xfconf-query didn't answer when asked for {channel} {prop}")
        return r.stdout.strip() if r.ok else None

    def apply(self, ctx: FixContext) -> dict:
        before = self._get(ctx.host, self.channel, self.prop)
        if before is None:
            _change(ctx.host, "xfconf-query", "-c", self.channel, "-p", self.prop, "-n", "-t", self.type, "-s", self.value)
        else:
            _change(ctx.host, "xfconf-query", "-c", self.channel, "-p", self.prop, "-s", self.value)
        record = {"kind": self.kind, "channel": self.channel, "property": self.prop, "before": before, "type": self.type, "value": self.value}
        prefix = f"{self.channel} {self.prop}: {before if before is not None else '(default)'} → "
        try:
            after = self._get(ctx.host, self.channel, self.prop)
        except FixError as e:
            raise FixError(str(e), record={**record, "after": self.value, "text": prefix + self.value + " (changed; reading it back failed)"}) from None
        if after != self.value:
            raise FixError(not_taken(f"{self.channel} {self.prop}", self.value, after), record={**record, "after": after, "text": f"{prefix}{after} (it was set to {self.value})"})
        return {**record, "after": after, "text": prefix + after}

    @staticmethod
    def ran(record: dict) -> list[str]:
        base = ["xfconf-query", "-c", record["channel"], "-p", record["property"]]
        value = record.get("value", record["after"])
        new = ["-n", "-t", record["type"]] if record["before"] is None and record.get("type") else []
        return [shell(base + new + ["-s", value])] if value is not None else []

    @staticmethod
    def changed_back(record: dict, host: Host) -> str | None:
        now = XfconfSet._get(host, record["channel"], record["property"])
        return f"{record['channel']} {record['property']} is {now if now is not None else 'its default'} again " \
               f"(the fix set {record['after']})" if now != record["after"] else None

    @staticmethod
    def resources(record: dict) -> list[str]:
        return [f"xfconf:{record['channel']}:{record['property']}"]

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        now = XfconfSet._get(ctx.host, record["channel"], record["property"])
        if now not in (record["after"], record["before"]) and not force:
            return RevertResult(False, f"{record['channel']} {record['property']} has changed since (now {now})", True,
                                force_does=_over(f"{record['channel']} {record['property']}", record["before"], now))
        what = f"{record['channel']} {record['property']}"
        if record["before"] is None:
            if now is not None:                                 # (nothing to take out: xfconf-query fails then)
                _change(ctx.host, "xfconf-query", "-c", record["channel"], "-p", record["property"], "-r")
        else:
            _change(ctx.host, "xfconf-query", "-c", record["channel"], "-p", record["property"], "-s", record["before"])
        now = XfconfSet._get(ctx.host, record["channel"], record["property"])
        if now != record["before"]:
            return not_back(what, record["before"], now)
        return RevertResult(True, f"{what} back to " + (record["before"] if record["before"] is not None else "its default"))


# keys KDE writes into a settings file on its own: the version that last wrote it, and kconf_update's record
KDE_OWN_KEYS = frozenset({("General", "Version"), ("$Version", "update_info")})


@action
class KConfigSet(Action):
    """A KDE setting, written with kwriteconfig so running apps are notified. "Before" is the
    value in the user's file; a key that wasn't there (the default) is deleted again on revert.
    `then`: a command that has a program which reads its settings only when it starts, or when asked,
    read them again (kscreenlocker's configure call), run after writing and again after reverting, as
    WriteFile's; its failure doesn't fail the step."""
    kind = "kconfig"

    @staticmethod
    def undo_hint(record: dict) -> str:
        base = [record['tool'], "--file", record['file'], "--group", record['group'], "--key", record['key'], "--notify"]
        cmd = shell(base + ["--delete"]) if record["before"] is None else shell(base + [record['before']])
        return f"{cmd}; {shell(record['then'])}" if record.get("then") else cmd

    def __init__(self, tool: str, path: Path, file: str, group: str, key: str, value: str,
                 then: list[str] | None = None):
        self.tool, self.path, self.file, self.group, self.key, self.value = tool, path, file, group, key, value
        self.then = then

    def describe(self) -> str:
        return shell([self.tool, "--file", self.file, "--group", self.group, "--key", self.key, "--notify", self.value])

    def commands(self) -> list[str]:
        return [shell(self.then)] if self.then else []

    def _current(self, host: Host) -> str | None:
        from . import ini
        return ini.get(ini.parse(Host.read_file(self.path) or "", kde=True), self.group, self.key)

    def apply(self, ctx: FixContext) -> dict:
        before = self._current(ctx.host)
        created = not os.path.lexists(self.path)
        dirs = made_dirs(self.path)
        _change(ctx.host, self.tool, "--file", self.file, "--group", self.group, "--key", self.key, "--notify", self.value)
        record = {"kind": self.kind, "tool": self.tool, "path": str(self.path), "file": self.file, "group": self.group,
                  "key": self.key, "before": before, "after": self.value, "created_file": created, "dirs": dirs,
                  **({"then": self.then} if self.then else {}),
                  "text": f"{self.file} [{self.group}] {self.key}: {before if before is not None else '(default)'} → {self.value}"}
        now = self._current(ctx.host)                       # (kwriteconfig says nothing of a group or a file that is locked, KDE's [$i])
        if now != self.value and not (now is None and self._takes(ctx.host) == self.value):
            raise FixError(not_taken(f"{self.file} {self.key}", self.value, now), record={**record, "after": now, "text": f"{record['text']} (it wasn't taken)"})
        if self.then:
            ctx.host.run(*self.then)
            did(shell(self.then))
        return record

    def _takes(self, host: Host) -> str | None:
        """What KDE's programs find the setting to be, by every file that has a say: a value that is the one of the system's files needn't be written into the user's."""
        r = host.run(self.tool.replace("kwrite", "kread"), "--file", self.file, "--group", self.group, "--key", self.key)
        return r.stdout.strip() if r.ok else None

    @staticmethod
    def ran(record: dict) -> list[str]:
        return [shell([record["tool"], "--file", record["file"], "--group", record["group"], "--key", record["key"],
                       "--notify", record["after"]])] + ([shell(record["then"])] if record.get("then") else [])

    @staticmethod
    def changed_back(record: dict, host: Host) -> str | None:
        from . import ini
        now = ini.get(ini.parse(Host.read_file(Path(record["path"])) or "", kde=True), record["group"], record["key"])
        return f"{record['file']} {record['key']} is {now if now is not None else 'its default'} again " \
               f"(the fix set {record['after']})" if now != record["after"] else None

    @staticmethod
    def resources(record: dict) -> list[str]:
        return [f"kconfig:{record['path']}:{record['group']}:{record['key']}"]

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        from . import ini
        now = ini.get(ini.parse(Host.read_file(Path(record["path"])) or "", kde=True), record["group"], record["key"])
        if now not in (record["after"], record["before"]) and not force:
            return RevertResult(False, f"{record['file']} {record['key']} has changed since (now {now})", True,
                                force_does=_over(f"{record['file']} {record['key']}", record["before"], now))
        base = [record["tool"], "--file", record["file"], "--group", record["group"], "--key", record["key"], "--notify"]
        if record["before"] is None:
            _change(ctx.host, *base, "--delete")
        else:
            _change(ctx.host, *base, record["before"])
        now = ini.get(ini.parse(Host.read_file(Path(record["path"])) or "", kde=True), record["group"], record["key"])
        if now != record["before"]:
            return not_back(f"{record['file']} {record['key']}", record["before"], now)
        message = (f"{record['file']} {record['key']} back to "
                   f"{record['before'] if record['before'] is not None else 'its default'}")
        notes = []
        if record.get("created_file"):                  # kwriteconfig made the file: it goes, unless it holds more now
            p = Path(record["path"])
            left = ini.parse(Host.read_file(p) or "", kde=True)
            # what KDE writes into a settings file by itself isn't a setting of the user's: Plasma 6.7 left klipperrc
            # holding [General] Version=6.7.5 alone, which made this say "settings added since"
            if any(k for g, keys in left.items() for k in keys if (g[-1] if g else "", k) not in KDE_OWN_KEYS):
                notes.append(f"{_shown(str(p))} was left: the fix made it, but it now holds settings added since")
            elif p.is_file() and not p.is_symlink():
                p.unlink()
                did(shell(["rm", str(p)]))
                message += f"; {_shown(str(p))} removed (the fix made it)"
            notes += remove_made_dirs(record.get("dirs") or [])
        if record.get("then"):                          # the program reads the setting put back, now
            ctx.host.run(*record["then"])
            did(shell(record["then"]))
        return RevertResult(True, _with_notes(message, notes))


@action
class PlasmaTraySet(Action):
    """An entry of Plasma's system tray turned off or on through plasmashell's own scripting
    (desktop.tray_script, run with evaluateScript over D-Bus), as System Tray Settings → Entries does: the tray
    unloads or loads it at once and plasmashell writes its applets file, which is where "before" is read. `set`
    is the command for each state, built when the plan is ("on", "off"); `trays` are the tray applets' ids."""
    kind = "plasmatray"

    def __init__(self, plugin: str, label: str, path: Path, trays: list[str], set_: dict[str, list[str]], value: str,
                 phase: int = 0):
        self.plugin, self.label, self.path, self.trays, self.set, self.value = plugin, label, path, trays, set_, value
        self.phase = phase

    def describe(self) -> str:
        return f"Turn {self.value} {self.label} in the system tray: {shell(self.set[self.value])}"

    @staticmethod
    def _state(path: Path, plugin: str, trays: list[str]) -> str:
        from .desktop import tray_applet
        listed = tray_applet(Host.read_file(path) or "", plugin).trays
        return "on" if any(t in listed for t in trays) else "off"

    @staticmethod
    def _run_set(host: Host, argv: list[str], trays: list[str]) -> None:
        r = host.run(*argv)
        changed = set(re.findall(r"ok:(\d+)", r.stdout)) if r.ok else set()
        if not r.ok or not set(trays) <= changed:
            raise FixError(f"Plasma's system tray didn't take the change ({(r.stderr or r.stdout).strip()[:200] or 'no answer'})"
                           " — is Plasma running?")
        did(shell(argv))

    def apply(self, ctx: FixContext) -> dict:
        before = self._state(self.path, self.plugin, self.trays)
        self._run_set(ctx.host, self.set[self.value], self.trays)
        return {"kind": self.kind, "plugin": self.plugin, "label": self.label, "path": str(self.path), "trays": self.trays,
                "set": self.set, "before": before, "after": self.value,
                "text": f"{self.label} in the system tray: {before} → {self.value}"}

    @staticmethod
    def ran(record: dict) -> list[str]:
        return [shell(record["set"][record["after"]])]

    @staticmethod
    def undo_hint(record: dict) -> str:
        return (f"System Tray Settings → Entries → {record['label']}: "
                f"{'Shown when relevant' if record['before'] == 'on' else 'Disabled'}; "
                f"or {shell(record['set'][record['before']])}")

    @staticmethod
    def changed_back(record: dict, host: Host) -> str | None:
        now = PlasmaTraySet._state(Path(record["path"]), record["plugin"], record["trays"])
        return f"{record['label']} is {now} in the system tray again" if now != record["after"] else None

    @staticmethod
    def resources(record: dict) -> list[str]:
        return [f"plasmatray:{record['plugin']}"]

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        now = PlasmaTraySet._state(Path(record["path"]), record["plugin"], record["trays"])
        if now not in (record["after"], record["before"]) and not force:
            return RevertResult(False, f"{record['label']} in the system tray has changed since (now {now})", True,
                                force_does=f"Turns {record['label']} {record['before']} in the system tray again, though "
                                           f"it was turned {now} since.")
        # asked for whatever the file says: plasmashell can write it a while after it took a change, and one turned off and on again
        # within seconds stayed off, "on again" (the readers of the fixes for the review of 43020bf)
        from .checks._util import processes
        try:
            PlasmaTraySet._run_set(ctx.host, record["set"][record["before"]], record["trays"])
        except FixError:
            if now != record["before"] or "plasmashell" in processes(ctx.host):
                raise                                           # (where it doesn't run, the file is what it starts with)
        return RevertResult(True, f"{record['label']} is {record['before']} in the system tray again")


def COPYQ_IN_USE(path: Path) -> InUse:  # noqa: N802 - reads as the constant it is, per settings folder
    """CopyQ rewrites copyq.conf and its commands as it runs and quits: its settings are written only while it is
    closed (the plan's "Close CopyQ first"), checked again when they are."""
    return InUse("CopyQ", names=("copyq",), held=(path.parent,))


def copyq_tab_prop(text: str | None, tab: str, prop: str) -> str | None:
    """A property of a CopyQ tab in copyq.conf's [Tabs] array, as stored; None when it isn't set (its default)."""
    from . import ini
    entry = next((e for e in ini.qsettings_array(ini.parse(text or ""), "Tabs")
                  if ini.qsettings_value(e.get("name", "")) == tab), {})
    return entry.get(prop)


def copyq_set_tab_prop(text: str | None, tab: str, prop: str, value: str | None) -> str:
    """copyq.conf with a tab's property set (None: removed, and the tab's entry with it once only its name is
    left). Only the [Tabs] array is rewritten; CopyQ writes the same layout (tested with CopyQ 16)."""
    from . import ini
    entries = ini.qsettings_array(ini.parse(text or ""), "Tabs")
    entry = next((e for e in entries if ini.qsettings_value(e.get("name", "")) == tab), None)
    if entry is None:
        if value is None:
            return text or ""
        entry = {"name": ini.qsettings_quote(tab)}
        entries.append(entry)
    if value is None:
        entry.pop(prop, None)
        if set(entry) == {"name"}:
            entries.remove(entry)
    else:
        entry[prop] = value
    return ini.qsettings_set_array(text, "Tabs", entries)


@action
class CopyQCommand(Action):
    """A command of the app's own added to CopyQ (copyq-commands.ini, its [Commands] array: the layout CopyQ
    writes, tested with CopyQ 16), while CopyQ is closed. Known by its name: an older version of it is replaced.
    Reverting removes it, or puts the older version back, unless it was edited since."""
    kind = "copyq-command"

    def __init__(self, path: Path, display: str, name: str, script: str, label: str):
        self.path, self.display, self.name, self.script, self.label = path, display, name, script, label
        self.in_use = (COPYQ_IN_USE(path),)

    @staticmethod
    def resources(record: dict) -> list[str]:
        return [f"copyq-command:{record['path']}:{record['name']}"]

    @staticmethod
    def _entries(text: str | None) -> list[dict[str, str]]:
        from . import ini
        return ini.qsettings_array(ini.parse(text or ""), "Commands")

    @staticmethod
    def find(text: str | None, name: str) -> dict[str, str] | None:
        from . import ini
        return next((e for e in CopyQCommand._entries(text) if ini.qsettings_value(e.get("Name", "")) == name), None)

    def _added(self, old: str | None) -> str:
        from . import ini
        entries = self._entries(old)
        mine = {"Command": ini.qsettings_quote(self.script), "IsScript": "true", "Name": ini.qsettings_quote(self.name)}
        at = next((i for i, e in enumerate(entries) if ini.qsettings_value(e.get("Name", "")) == self.name), None)
        if at is None:
            entries.append(mine)
        else:
            entries[at] = {**entries[at], "Command": mine["Command"]}
        return ini.qsettings_set_array(old, "Commands", entries)

    def describe(self) -> str:
        return f"{self.label} ({self.display})"

    def preview(self) -> list[str]:
        old = Host.read_file(self.path)
        return changed_lines(old, self._added(old))

    def apply(self, ctx: FixContext) -> dict:
        old = Host.read_file(self.path)
        before = self.find(old, self.name)
        new = self._added(old)
        _write_atomic(self.path, new.encode(), None if old is not None else 0o644)
        return {"kind": self.kind, "path": str(self.path), "display": self.display, "name": self.name,
                "script_sha": _sha(self.script.encode()), "created_file": old is None,
                "before": before.get("Command") if before else None,
                "lines": changed_lines(old, new), "text": f"{self.label} ({self.display})"}

    @staticmethod
    def undo_hint(record: dict) -> str:
        return f"In CopyQ: Commands → remove \"{record['name']}\"; or remove its lines from {record['display']}"

    @staticmethod
    def _now(record: dict) -> tuple[str | None, dict[str, str] | None]:
        text = Host.read_file(Path(record["path"]))
        return text, CopyQCommand.find(text, record["name"])

    @staticmethod
    def changed_back(record: dict, host: Host) -> str | None:
        _, entry = CopyQCommand._now(record)
        return f"CopyQ's command \"{record['name']}\" was removed" if entry is None else None

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        from . import ini
        p = Path(record["path"])
        text, entry = CopyQCommand._now(record)
        if entry is None:
            return RevertResult(True, f"CopyQ's command \"{record['name']}\" was already removed")
        if _sha(ini.qsettings_value(entry.get("Command", "")).encode()) != record["script_sha"] and not force:
            return RevertResult(False, f"CopyQ's command \"{record['name']}\" has been edited since", True,
                                force_does=f"Removes CopyQ's command \"{record['name']}\" with the edits made to it since"
                                           + (", putting its older version back" if record.get("before") is not None
                                              else "") + ".")
        entries = CopyQCommand._entries(text)
        at = entries.index(entry)
        if record.get("before") is not None:            # it replaced an older version: that comes back
            entries[at] = {**entry, "Command": record["before"]}
        else:
            del entries[at]
        new = ini.qsettings_set_array(text, "Commands", entries)
        if record.get("created_file") and not new.strip():
            p.unlink()
            did(shell(["rm", str(p)]))
            return RevertResult(True, f"{record['display']} removed (the fix made it)")
        _write_atomic(p, new.encode())
        return RevertResult(True, f"CopyQ's command \"{record['name']}\" "
                                  + ("back to its older version" if record.get("before") is not None else "removed"))


@action
class CopyQTabSet(Action):
    """A property of one CopyQ tab (store_items: "Save Items" in its Preferences → Tabs), in copyq.conf while
    CopyQ is closed. Like a KDE setting, not the file: CopyQ rewrites the rest of copyq.conf as it runs (its
    tab list, tested), which mustn't stop the revert. "Before" is the property as stored, None for its default."""
    kind = "copyq-tab"

    def __init__(self, path: Path, display: str, tab: str, prop: str, value: str, label: str):
        self.path, self.display, self.tab, self.prop, self.value, self.label = path, display, tab, prop, value, label
        self.in_use = (COPYQ_IN_USE(path),)

    @staticmethod
    def resources(record: dict) -> list[str]:
        return [f"copyq-tab:{record['path']}:{record['tab']}:{record['prop']}"]

    def describe(self) -> str:
        return f"{self.label} ({self.display})"

    def preview(self) -> list[str]:
        old = Host.read_file(self.path)
        return changed_lines(old, copyq_set_tab_prop(old, self.tab, self.prop, self.value))

    def apply(self, ctx: FixContext) -> dict:
        old = Host.read_file(self.path)
        before = copyq_tab_prop(old, self.tab, self.prop)
        new = copyq_set_tab_prop(old, self.tab, self.prop, self.value)
        _write_atomic(self.path, new.encode(), None if old is not None else 0o644)
        return {"kind": self.kind, "path": str(self.path), "display": self.display, "tab": self.tab, "prop": self.prop,
                "before": before, "after": self.value, "created_file": old is None, "lines": changed_lines(old, new),
                "text": f"{self.label} ({self.display}): {self.prop} {before or '(default)'} → {self.value}"}

    @staticmethod
    def undo_hint(record: dict) -> str:
        return (f"In CopyQ: Preferences → Tabs → {record['tab']} → Save Items back as it was "
                f"({record['before'] or 'its default, on'}); or set {record['prop']} back in {record['display']}")

    @staticmethod
    def changed_back(record: dict, host: Host) -> str | None:
        now = copyq_tab_prop(Host.read_file(Path(record["path"])), record["tab"], record["prop"])
        return f"CopyQ's tab {record['tab']} has {record['prop']} {now or 'at its default'} again" \
            if now != record["after"] else None

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        p = Path(record["path"])
        old = Host.read_file(p)
        now = copyq_tab_prop(old, record["tab"], record["prop"])
        if now not in (record["after"], record["before"]) and not force:
            return RevertResult(False, f"CopyQ's tab {record['tab']} {record['prop']} has changed since (now {now})", True,
                                force_does=_over(f"CopyQ's tab {record['tab']} {record['prop']}", record["before"], now))
        new = copyq_set_tab_prop(old, record["tab"], record["prop"], record["before"])
        if record.get("created_file") and not new.strip():
            p.unlink()
            did(shell(["rm", str(p)]))
            return RevertResult(True, f"{record['display']} removed (the fix made it)")
        _write_atomic(p, new.encode())
        return RevertResult(True, f"CopyQ's tab {record['tab']} {record['prop']} back to {record['before'] or 'its default'}")


@action
class QSettingsSet(Action):
    """One key of a Qt program's settings file (QSettings' INI format: OpenSnitch's window keeps its own in
    ~/.config/opensnitch/settings.conf), written while the program is closed (it reads them when it starts). Like a
    KDE setting, not the file: the program rewrites the rest of the file as it runs (its window's size), which
    mustn't stop the revert. "Before" is the key as stored, None when it wasn't set."""
    kind = "qsettings"

    def __init__(self, path: Path, display: str, group: str, key: str, value: str, label: str, by_hand: str = ""):
        self.path, self.display, self.group, self.key, self.value = path, display, group, key, value
        self.label, self.by_hand = label, by_hand

    @staticmethod
    def resources(record: dict) -> list[str]:
        return [f"qsettings:{record['path']}:{record['group']}:{record['key']}"]

    def describe(self) -> str:
        return f"{self.label} ({self.display}: [{self.group}] {self.key}={self.value})"

    def _new(self, old: str | None) -> str:
        from . import ini
        return ini.qsettings_set(old, self.group, self.key, self.value)

    def preview(self) -> list[str]:
        old = Host.read_file(self.path)
        return changed_lines(old, self._new(old))

    def apply(self, ctx: FixContext) -> dict:
        from . import ini
        old = Host.read_file(self.path)
        before = ini.qsettings_get(old, self.group, self.key)
        new = self._new(old)
        dirs = made_dirs(self.path)
        for d in dirs:
            did(shell(["mkdir", d]))
        _write_atomic(self.path, new.encode(), None if old is not None else 0o600)
        return {"kind": self.kind, "path": str(self.path), "display": self.display, "group": self.group,
                "key": self.key, "before": before, "after": self.value, "created_file": old is None, "dirs": dirs,
                "lines": changed_lines(old, new), "by_hand": self.by_hand,
                "text": f"{self.label} ({self.display}: {self.key} {before if before is not None else '(not set)'} → {self.value})"}

    @staticmethod
    def undo_hint(record: dict) -> str:
        back = record["before"] if record["before"] is not None else "(remove the line)"
        return ((f"{record['by_hand']}; or " if record.get("by_hand") else "")
                + f"in {record['display']}, under [{record['group']}]: {record['key']}={back}, with the program closed")

    @staticmethod
    def changed_back(record: dict, host: Host) -> str | None:
        from . import ini
        now = ini.qsettings_get(Host.read_file(Path(record["path"])), record["group"], record["key"])
        return f"{record['display']} has {record['key']} {now if now is not None else 'unset'} again" \
            if now != record["after"] else None

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        from . import ini
        p = Path(record["path"])
        old = Host.read_file(p)
        now = ini.qsettings_get(old, record["group"], record["key"])
        if now not in (record["after"], record["before"]) and not force:
            return RevertResult(False, f"{record['display']}: {record['key']} has changed since (now {now})", True,
                                force_does=_over(f"{record['display']}: {record['key']}", record["before"], now))
        new = ini.qsettings_set(old, record["group"], record["key"], record["before"])
        if record.get("created_file") and not new.strip():
            p.unlink()
            did(shell(["rm", str(p)]))
            return RevertResult(True, _with_notes(f"{record['display']} removed (the fix made it)",
                                                  remove_made_dirs(record.get("dirs") or [])))
        _write_atomic(p, new.encode())
        return RevertResult(True, f"{record['display']}: {record['key']} back to "
                                  + (record["before"] if record["before"] is not None else "not set"))


@action
class SettingLines(Action):
    """Settings that are whole lines of a file its program rewrites as it quits (LibreOffice's registrymodifications.xcu,
    an <item> a line; GIMP's gimprc): each line is set, and put back, on its own, never the whole file. A whole-file
    backup (WriteFile) conflicted with every revert, the program having rewritten the file, and forced it put back an
    old file over everything changed since. Each entry: a pattern that finds its line, and the line to set; a line
    that isn't there yet goes before the first line holding `anchor`, else at the end. `new_file` is the file made
    when there is none (with `anchor` in it); reverting removes it again while it holds nothing more."""
    kind = "setting_lines"

    def __init__(self, path: Path, display: str, label: str, entries: list[tuple[str, str]], anchor: str = "",
                 new_file: str = "", by_hand: str = ""):
        self.path, self.display, self.label, self.entries = path, display, label, entries
        self.anchor, self.new_file, self.by_hand = anchor, new_file, by_hand

    @staticmethod
    def resources(record: dict) -> list[str]:
        return [f"lines:{record['path']}:{e['pattern']}" for e in record["entries"]]

    def describe(self) -> str:
        return f"{self.label} ({self.display}: {len(self.entries)} line{'s' if len(self.entries) != 1 else ''})"

    @staticmethod
    def _find(lines: list[str], pattern: str) -> int | None:
        rx = re.compile(pattern)
        return next((i for i, ln in enumerate(lines) if rx.search(ln)), None)

    @staticmethod
    def _put(text: str, pattern: str, line: str | None, anchor: str) -> tuple[str, str | None]:
        """`text` with the line `pattern` finds set to `line` (removed for None): (the new text, the line before)."""
        lines = text.split("\n")
        i = SettingLines._find(lines, pattern)
        before = lines[i] if i is not None else None
        if i is not None:
            if line is None:
                del lines[i]
            else:
                lines[i] = line
        elif line is not None:
            at = next((j for j, ln in enumerate(lines) if anchor and anchor in ln), None)
            if at is None:
                at = len(lines) - 1 if lines and lines[-1] == "" else len(lines)
            lines.insert(at, line)
        return "\n".join(lines), before

    def _new(self, old: str | None) -> str:
        text = old if old is not None else self.new_file
        for pattern, line in self.entries:
            text = self._put(text, pattern, line, self.anchor)[0]
        return text

    def preview(self) -> list[str]:
        old = Host.read_file(self.path)
        return changed_lines(old, self._new(old))

    def apply(self, ctx: FixContext) -> dict:
        old = Host.read_file(self.path)
        text, entries = old if old is not None else self.new_file, []
        for pattern, line in self.entries:
            text, before = self._put(text, pattern, line, self.anchor)
            entries.append({"pattern": pattern, "line": line, "before": before})
        dirs = made_dirs(self.path)
        for d in dirs:
            did(shell(["mkdir", d]))
        _write_atomic(self.path, text.encode(), None if old is not None else 0o600)
        return {"kind": self.kind, "path": str(self.path), "display": self.display, "entries": entries,
                "anchor": self.anchor, "new_file": self.new_file if old is None else None, "created_file": old is None,
                "dirs": dirs, "by_hand": self.by_hand, "lines": changed_lines(old, text),
                "text": f"{self.label} ({self.display})"}

    @staticmethod
    def undo_hint(record: dict) -> str:
        parts = [f"put back {e['before']}" if e["before"] is not None else f"delete the line {e['line']}"
                 for e in record["entries"]]
        return ((f"{record['by_hand']}; or " if record.get("by_hand") else "")
                + f"in {record['display']}, with the program closed: " + "; ".join(parts))

    @staticmethod
    def changed_back(record: dict, host: Host) -> str | None:
        lines = (Host.read_file(Path(record["path"])) or "").split("\n")
        for e in record["entries"]:
            i = SettingLines._find(lines, e["pattern"])
            if (lines[i] if i is not None else None) != e["line"]:
                return f"{record['display']} no longer has {e['line']}"
        return None

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        p = Path(record["path"])
        text = Host.read_file(p)
        if text is None:
            return RevertResult(True, f"{record['display']} isn't there any more: nothing to put back")
        for e in reversed(record["entries"]):
            i = SettingLines._find(text.split("\n"), e["pattern"])
            now = text.split("\n")[i] if i is not None else None
            if now not in (e["line"], e["before"]) and not force:
                return RevertResult(False, f"{record['display']}: {e['line']} has changed since (now {now})", True,
                                    force_does=f"Puts the lines this fix set in {record['display']} back as they were "
                                               "before it, over what they hold now: a change made since is undone.")
        for e in reversed(record["entries"]):
            text = SettingLines._put(text, e["pattern"], e["before"], record.get("anchor") or "")[0]
        if record.get("created_file") and text.strip() == (record.get("new_file") or "").strip():
            p.unlink()
            did(shell(["rm", str(p)]))
            return RevertResult(True, _with_notes(f"{record['display']} removed (the fix made it)",
                                                  remove_made_dirs(record.get("dirs") or [])))
        _write_atomic(p, text.encode())
        return RevertResult(True, f"{record['display']}: {len(record['entries'])} line"
                                  f"{'s' if len(record['entries']) != 1 else ''} put back")


@action
class KConfigLock(Action):
    """Marks one group of a KDE settings file immutable (`[Recent Files][$i]`, KConfig's Kiosk marker), so the program
    can't write it: an app's own list of recently opened files stays empty (tested on KDE Gear 26.08 with KolourPaint
    and Okular). Only the group's header line changes, and only it is put back: the program rewrites the rest of the
    file as it runs. Its entries are cleared first by a ClearInFile of the plan (`phase=4` puts this after it), so the
    record holds no file names."""
    kind = "kconfig_lock"

    def __init__(self, path: Path, display: str, group: str, label: str, phase: int = 4):
        self.path, self.display, self.group, self.label, self.phase = path, display, group, label, phase

    @staticmethod
    def resources(record: dict) -> list[str]:
        return [f"kconfig-lock:{record['path']}:{record['group']}"]

    def describe(self) -> str:
        return f"{self.label} ({self.display}: [{self.group}][$i])"

    @staticmethod
    def _header(group: str) -> re.Pattern:
        return re.compile(rf"^\[{re.escape(group)}\](\[\$i\])?[ \t]*$", re.M)

    @classmethod
    def state(cls, text: str | None, group: str) -> str:
        """locked | unlocked | absent (no such group, or no file)."""
        m = cls._header(group).search(text or "")
        return "absent" if not m else "locked" if m.group(1) else "unlocked"

    def _new(self, old: str | None) -> str:
        text = old or ""
        if self.state(text, self.group) == "unlocked":
            return self._header(self.group).sub(f"[{self.group}][$i]", text, count=1)
        if self.state(text, self.group) == "absent":
            return text + ("\n" if text and not text.endswith("\n") else "") + ("\n" if text.strip() else "") \
                + f"[{self.group}][$i]\n"
        return text

    def preview(self) -> list[str]:
        old = Host.read_file(self.path)
        return changed_lines(old, self._new(old))

    def apply(self, ctx: FixContext) -> dict:
        old = Host.read_file(self.path)
        before = "absent" if old is None else self.state(old, self.group)
        new = self._new(old)
        dirs = made_dirs(self.path)
        for d in dirs:
            did(shell(["mkdir", d]))
        if new != (old or ""):
            _write_atomic(self.path, new.encode(), None if old is not None else 0o600)
        return {"kind": self.kind, "path": str(self.path), "display": self.display, "group": self.group,
                "before": before, "created_file": old is None, "dirs": dirs, "lines": changed_lines(old, new),
                "text": f"{self.label} ({self.display}: [{self.group}] marked so the app can't write it)"}

    @staticmethod
    def undo_hint(record: dict) -> str:
        if record["before"] == "absent":
            return f"in {record['display']}, delete the line [{record['group']}][$i]"
        return f"in {record['display']}, change the line [{record['group']}][$i] to [{record['group']}]"

    @staticmethod
    def changed_back(record: dict, host: Host) -> str | None:
        now = KConfigLock.state(Host.read_file(Path(record["path"])), record["group"])
        return f"{record['display']}: [{record['group']}] can be written again" if now != "locked" else None

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        p, group = Path(record["path"]), record["group"]
        old = Host.read_file(p)
        if old is None or KConfigLock.state(old, group) != "locked":
            return RevertResult(True, f"{record['display']}: [{group}] isn't marked any more")
        if record["before"] == "locked":
            return RevertResult(True, "Nothing to undo")
        header = KConfigLock._header(group)
        if record["before"] == "absent":
            # the group the fix added, while it is still empty: removed with the blank line before it
            body = re.search(rf"{header.pattern}\n((?:(?!\[).*\n?)*)", old, re.M)
            if body and not body.group(2).strip():
                new = old[:body.start()].rstrip("\n") + ("\n" if old[:body.start()].strip() else "") + old[body.end():]
            else:
                new = header.sub(f"[{group}]", old, count=1)
        else:
            new = header.sub(f"[{group}]", old, count=1)
        if record.get("created_file") and not new.strip():
            p.unlink()
            did(shell(["rm", str(p)]))
            return RevertResult(True, _with_notes(f"{record['display']} removed (the fix made it)",
                                                  remove_made_dirs(record.get("dirs") or [])))
        _write_atomic(p, new.encode())
        return RevertResult(True, f"{record['display']}: the app can write [{group}] again")


def nm_same(a: str, b: str) -> bool:
    """Whether two values of a NetworkManager setting say one thing, whatever words they are in: what is set as "no" is read back
    as "0" where the setting became one of default, true and false (dhcp-send-hostname from NetworkManager 1.52 on, which had
    been yes or no), and a number is read back with what it means ("2 (enabled, prefer temporary IP)")."""
    def said(value: str) -> str:
        word = re.sub(r"^(-?\d+) \(.*\)$", r"\1", value.strip(), flags=re.S)
        return {"": "-1", "default": "-1", "no": "0", "false": "0", "yes": "1", "true": "1"}.get(word.lower(), word)
    return said(a) == said(b)


@action
class NmSet(Action):
    kind = "nmcli"
    UNNAMED = "Saved connection"            # what a connection is called wherever something is kept

    @staticmethod
    def undo_hint(record: dict) -> str:
        return shell(["nmcli", "connection", "modify", record['uuid'], record['prop'], record['before'] or ""])

    def __init__(self, uuid_: str, name: str, prop: str, value: str, seen: dict[str, str] | None = None):
        """`seen`: the settings this change was planned on (nm.nm_show's), as they were read: they are read again just
        before the plan is applied (outdated), and once more with the setting changed, right before this step changes
        it. nmcli has no "change it if it is still so": between that read and the change is the time one nmcli takes to
        start."""
        self.uuid, self.name, self.prop, self.value, self.seen = uuid_, name, prop, value, seen

    @staticmethod
    def resources(record: dict) -> list[str]:
        return [f"nmcli:{record['uuid']}:{record['prop']}"]

    def describe(self) -> str:
        return f"{self.describe_kept()}   ({self.name})"

    def describe_kept(self) -> str:
        return shell(["nmcli", "connection", "modify", self.uuid, self.prop, self.value])

    def _unnamed(self, e: FixError) -> FixError:
        """What nmcli said, without the connection's name, which it quotes ("Failed to modify connection 'Orchid
        Partners'"): the error goes into History."""
        return FixError(re.sub(r"(connection )'.*'", r"\1[its name]", str(e).replace(f"'{self.name}'", "[its name]"),
                               flags=re.S))

    def outdated(self, host: Host) -> str:
        if self.seen is None:
            return ""
        now = nm_get(host, self.uuid, *self.seen)
        if now is None:
            return "A saved network this would change couldn't be read again: it is gone, or NetworkManager didn't answer."
        return self._differs(now)

    def _differs(self, now: dict[str, str]) -> str:
        return "" if all(nm_same(now[f], v) for f, v in (self.seen or {}).items()) else \
            "A saved network this would change has been set differently since this was shown."

    def _get(self, host: Host, *fields: str) -> dict[str, str]:
        try:
            return nm_show(host, self.uuid, *fields)
        except NmUnread as e:
            raise FixError(str(e)) from None

    def apply(self, ctx: FixContext) -> dict:
        try:
            now = self._get(ctx.host, *(self.seen or {}), self.prop)        # one answer: all of the same moment
            why = self._differs(now)
            if why:
                raise FixError(f"{why} {OPEN_AGAIN}")
            before = now[self.prop]
            _change(ctx.host, "nmcli", "connection", "modify", self.uuid, self.prop, self.value)
        except FixError as e:
            raise self._unnamed(e) from None
        # the connection's name (usually the Wi-Fi network's) is not written to the log: it is a
        # record of where this machine has been. History looks it up by UUID when shown.
        record = {"kind": self.kind, "uuid": self.uuid, "prop": self.prop, "before": before, "after": self.value,
                  "value": self.value}
        try:
            after = self._get(ctx.host, self.prop)[self.prop]
        except FixError as e:
            # changed, but not read back: the record goes with the error, so it is put back and kept in History
            # (as GSettingsSet's: a change made, then lost to History, was the review of 2026-12-19's finding 3)
            raise FixError(str(self._unnamed(e)), record={
                **record, "text": f"{self.UNNAMED}: {self.prop} {before or '(default)'} "
                                  f"→ {self.value} (changed; reading it back failed)"}) from None
        if not nm_same(after, self.value):
            raise FixError(not_taken(f"{self.UNNAMED}: {self.prop}", self.value, after or "the default"), record={
                **record, "after": after, "text": f"{self.UNNAMED}: {self.prop} {before or '(default)'} → {after or '(default)'} (it was set to {self.value})"})
        return {**record, "after": after, "text": f"{self.UNNAMED}: {self.prop} {before or '(default)'} → {after}"}

    @staticmethod
    def ran(record: dict) -> list[str]:
        return [shell(["nmcli", "connection", "modify", record["uuid"], record["prop"],
                       record.get("value", record["after"])])]

    @staticmethod
    def name_of(host: Host | None, uuid_: str) -> str:
        saved = nm_get(host, uuid_) if host is not None else None
        return (saved or {}).get("connection.id") or NmSet.UNNAMED

    @staticmethod
    def describe_record(record: dict, host: Host | None = None) -> str:
        return f"{NmSet.name_of(host, record['uuid'])}: {record['prop']} {record['before'] or '(default)'} → {record['after']}"

    @staticmethod
    def changed_back(record: dict, host: Host) -> str | None:
        now = nm_get(host, record["uuid"], record["prop"])
        if now is None or nm_same(now[record["prop"]], record["after"]):
            return None
        return f"{NmSet.UNNAMED}: {record['prop']} is {now[record['prop']] or 'the default'} again " \
               f"(the fix set {record['after']})"

    @staticmethod
    def with_names(record: dict, text: str, host: Host) -> str:
        return text.replace(NmSet.UNNAMED, NmSet.name_of(host, record["uuid"]), 1)

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        saved = nm_get(ctx.host, record["uuid"], record["prop"])
        if saved is None and not force:
            return RevertResult(False, "That saved connection couldn't be read: it no longer exists, or NetworkManager "
                                "didn't answer")
        # forced (a failed fix put back, or the user's force): set it even when the read failed; a connection that is
        # gone makes the modify fail, and that is said
        name = (saved or {}).get("connection.id") or NmSet.UNNAMED
        now = saved[record["prop"]] if saved else ""
        if saved is not None and not nm_same(now, record["after"]) and not nm_same(now, record["before"]) and not force:
            return RevertResult(False, f"{name} {record['prop']} has changed since", True,
                                force_does=_over(f"{name}: {record['prop']}", record["before"] or "the default",
                                                 now or "the default"))
        _change(ctx.host, "nmcli", "connection", "modify", record["uuid"], record["prop"], record["before"])
        saved = nm_get(ctx.host, record["uuid"], record["prop"])
        if saved is None:
            return RevertResult(False, f"{name}: {record['prop']} was set back, but couldn't be read again to see that it is. Try it again")
        if not nm_same(saved[record["prop"]], record["before"]):
            return not_back(f"{name}: {record['prop']}", record["before"] or None, saved[record["prop"]] or "the default")
        return RevertResult(True, f"{name}: {record['prop']} back to {record['before'] or 'the default'}")


@action
class BluetoothSet(Action):
    """bluetoothctl settings: discoverable on/off, power on/off, alias."""
    kind = "bluetooth"
    FIELDS = {"discoverable": "Discoverable", "power": "Powered", "alias": "Alias"}

    @staticmethod
    def undo_hint(record: dict) -> str:
        if record["what"] == "alias":
            return "bluetoothctl reset-alias" if record.get("default_alias") else "bluetoothctl system-alias OLDNAME"
        return shell(["bluetoothctl", record['what'], record['before']])

    def __init__(self, what: str, value: str):
        self.what, self.value = what, value

    @staticmethod
    def resources(record: dict) -> list[str]:
        return [f"bluetooth:{record['what']}"]

    def describe(self) -> str:
        return shell(["bluetoothctl", "system-alias" if self.what == "alias" else self.what, self.value])

    @staticmethod
    def _show(host: Host) -> dict[str, str]:
        out = _run(host, "bluetoothctl", "show")
        return {k: v.strip() for k, v in re.findall(r"^\s*(\w+):\s*(.*)$", out, re.M)}

    @classmethod
    def _value(cls, show: dict, what: str) -> str:
        v = show.get(cls.FIELDS[what], "")
        return {"yes": "on", "no": "off"}.get(v, v) if what != "alias" else v

    def apply(self, ctx: FixContext) -> dict:
        show = self._show(ctx.host)
        before = self._value(show, self.what)
        default_alias = self.what == "alias" and show.get("Alias") == show.get("Name")
        _change(ctx.host, "bluetoothctl", "system-alias" if self.what == "alias" else self.what, self.value)
        # the old alias is needed to put it back, but it isn't repeated in the shown text
        record = {"kind": self.kind, "what": self.what, "before": before, "after": self.value,
                  "default_alias": default_alias,
                  "text": f"Bluetooth {self.what}: {before} → {self.value}" if self.what != "alias"
                  else f"Bluetooth name: changed to {self.value}"}
        now = self._settled(ctx.host, self.what, self.value)
        if now != self.value:
            said = now if now is None or self.what != "alias" else "another one"
            raise FixError(not_taken("Bluetooth's name" if self.what == "alias" else f"Bluetooth {self.what}", self.value, said), record={**record, "text": f"{record['text']} (it wasn't taken)"})
        return record

    @classmethod
    def _settled(cls, host: Host, what: str, want: str | None) -> str | None:
        """What a setting is, once it was set to `want` (None for the adapter's own name): bluetoothctl can answer before the adapter is there. None where it can't be read."""
        now = None
        for wait in (0, 0.3, 1):
            time.sleep(wait)
            try:
                show = cls._show(host)
            except FixError:
                continue
            now = cls._value(show, what)
            if now == (show.get("Name") if want is None else want):
                return want if want is not None else now
        return now

    @staticmethod
    def ran(record: dict) -> list[str]:
        return [shell(["bluetoothctl", "system-alias" if record["what"] == "alias" else record["what"], record["after"]])]

    @staticmethod
    def changed_back(record: dict, host: Host) -> str | None:
        now = BluetoothSet._value(BluetoothSet._show(host), record["what"])
        if now is None or now == record["after"]:
            return None
        return f"Bluetooth {record['what']} is {now} again" if record["what"] != "alias" else "The Bluetooth name was changed"

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        now = BluetoothSet._value(BluetoothSet._show(ctx.host), record["what"])
        if now not in (record["after"], record["before"]) and not force:
            return RevertResult(False, f"Bluetooth {record['what']} has changed since", True,
                                force_does=f"Sets Bluetooth {record['what']} back to what it was before the fix, over "
                                           "what it is now: a change made since is undone.")
        if record["what"] == "alias":
            if record.get("default_alias"):
                _change(ctx.host, "bluetoothctl", "reset-alias")
            else:
                _change(ctx.host, "bluetoothctl", "system-alias", record["before"])
        else:
            _change(ctx.host, "bluetoothctl", record["what"], record["before"])
        if BluetoothSet._settled(ctx.host, record["what"], record["before"]) != record["before"] and not (record["what"] == "alias" and record.get("default_alias")):
            return RevertResult(False, f"Bluetooth {record['what']} isn't back to {record['before']}, though bluetoothctl said it was done. Try it again")
        return RevertResult(True, f"Bluetooth {record['what']} back to {record['before']}")


@action
class UserUnitSet(Action):
    """A systemd user unit of the user's own session enabled and started, or disabled and stopped (e.g. systemd's daily user clean-up timer). Whether it is enabled and
    whether it runs are two things: each is recorded, looked at once the step is done, and put back by itself. One that was enabled and had stopped was left running by
    Undo, one that ran without being enabled was stopped, and one that failed as it was started counted as set up (the review of 43020bf, group 3)."""
    kind = "userunit"
    PUT_BACK = ("enabled", "disabled", "enabled-runtime")       # how one can have been for its change to be undone

    def __init__(self, unit: str, enable: bool, why: str = ""):
        self.unit, self.enable, self.why = unit, enable, why

    def precheck(self, pc: Precheck) -> list[str]:
        try:
            why = self.stuck(pc.host)
        except FixError as e:
            why = f"{e}."
        return [*super().precheck(pc), *([why] if why else [])]

    def stuck(self, host: Host) -> str:
        """Why a unit isn't changed, as it is now: it couldn't be put back in that state. ("" for one that isn't there: `apply` says so.) A guide says it as
        what stands in the way, with how it is done by hand. FixError where the state can't be told."""
        return self._stuck(self._state(host, self.unit)[0], host)

    def _stuck(self, state: str, host: Host) -> str:
        if state in (*self.PUT_BACK, "not-found"):
            return ""
        base = ["systemctl", "--user"]
        if state.startswith("masked"):
            own = Path(host.environ.get("XDG_CONFIG_HOME") or host.home / ".config") / "systemd/user" / self.unit
            if state == "masked" and not own.is_symlink() and os.path.islink(host.sys_path(f"/etc/systemd/user/{self.unit}")):
                return f"{self.unit} is masked for every user of this computer, which keeps it off: `{shell(['sudo', 'systemctl', '--global', 'unmask', self.unit])}` ends that."
            return f"{self.unit} is {state}, which keeps it off: `{shell([*base, 'unmask', *['--runtime'] * (state == 'masked-runtime'), self.unit])}` ends that."
        # (one that is static, say, has nothing to enable)
        by_hand = [*base, "enable" if self.enable else "disable", "--now"] if state in ("linked", "linked-runtime") else [*base, "start" if self.enable else "stop"]
        return (f"{self.unit} is {state}, which the app couldn't put back afterwards, so it leaves it as it is. By hand: `{shell([*by_hand, self.unit])}`"
                + (", until you log out." if by_hand[-1] == "start" else "."))

    @staticmethod
    def _was(record: dict, which: str) -> tuple[str, str]:
        """(enabled?, running?) as recorded `before` or `after`: by an earlier version, the first alone, which `--now` made the second go with."""
        enabled = record.get(which) or ("disabled" if record.get("before") == "enabled" else "enabled")
        return enabled, record.get(f"{which}_active") or ("active" if enabled in ("enabled", "enabled-runtime") else "inactive")

    @staticmethod
    def _to(unit: str, now: tuple[str, str], want: tuple[str, str]) -> list[list[str]]:
        """The commands that take a unit from how it is to how it was, as few as it takes. (One that is static, say, can't be enabled or disabled.) One that was
        enabled until the logout alone (`enable --runtime`) is that again once it is disabled: only the lasting link goes, and `disable --runtime` has the
        other one go (systemctl 255, tried)."""
        enable, run = want[0] == "enabled", want[1] == "active"
        flip = want[0] in UserUnitSet.PUT_BACK and want[0] != now[0] and not (want[0] == "enabled-runtime" and now[0] == "disabled")
        turn = run is not (now[1] == "active")
        base = ["systemctl", "--user"]
        verb = ["enable"] if enable else ["disable", *["--runtime"] * (now[0] == "enabled-runtime")]
        if flip and turn and enable is run:
            return [[*base, *verb, "--now", unit]]
        return [[*base, *verb, unit]] * flip + [[*base, "start" if run else "stop", unit]] * turn

    @staticmethod
    def _words(state: tuple[str, str]) -> str:
        enabled, active = state
        if enabled != "enabled-runtime" and (active == "active") is (enabled == "enabled") and active in ("active", "inactive"):
            return enabled
        return f"{enabled}, {'and running' if active == 'active' else 'and not running'}" + (f" ({active})" if active not in ("active", "inactive") else "")

    @staticmethod
    def undo_hint(record: dict) -> str:
        if record["before"] not in UserUnitSet.PUT_BACK:
            return ""
        return "; ".join(shell(c) for c in UserUnitSet._to(record["unit"], UserUnitSet._was(record, "after"), UserUnitSet._was(record, "before")))

    @staticmethod
    def resources(record: dict) -> list[str]:
        return [f"userunit:{record['unit']}"]

    def describe(self) -> str:
        return shell(["systemctl", "--user", "enable" if self.enable else "disable", "--now", self.unit]) + (
            f"   ({self.why})" if self.why else "")

    @staticmethod
    def _state(host: Host, unit: str) -> tuple[str, str]:
        """(enabled, active) in systemctl's words. FixError where it doesn't say: that is neither disabled nor stopped."""
        from .checks._util import systemctl_state
        try:
            return systemctl_state(host, "is-enabled", unit, user=True) or "not-found", systemctl_state(host, "is-active", unit, user=True) or "inactive"
        except NoAnswer as e:
            raise FixError(f"How {unit} is set up couldn't be read ({e})") from None

    @staticmethod
    def _unit_dirs(host: Host) -> set[str]:
        """The folders of the user's own systemd configuration (~/.config/systemd/user and the .wants folders
        in it): enabling a unit makes the ones it needs, and disabling it leaves them, empty."""
        base = Path(host.environ.get("XDG_CONFIG_HOME") or host.home / ".config") / "systemd"
        out = {str(d) for d in (base, base / "user") if d.is_dir() and not d.is_symlink()}
        try:
            out |= {str(d) for d in (base / "user").iterdir() if d.is_dir() and not d.is_symlink()}
        except OSError:
            pass
        return out

    def apply(self, ctx: FixContext) -> dict:
        before = self._state(ctx.host, self.unit)
        if before[0] == "not-found":
            raise FixError(f"There is no {self.unit} here, so it couldn't be turned {'on' if self.enable else 'off'}")
        if why := self._stuck(before[0], ctx.host):
            raise FixError(why)
        had, failed, after = self._unit_dirs(ctx.host), "", None
        try:
            _change(ctx.host, "systemctl", "--user", "enable" if self.enable else "disable", "--now", self.unit)
        except FixError as e:                           # (enabled, and then it didn't start: half of it is done)
            failed = str(e)
        try:
            after = self._state(ctx.host, self.unit)
        except FixError as e:
            failed = failed or f"{e}, once it was turned {'on' if self.enable else 'off'}"
        dirs = sorted(self._unit_dirs(ctx.host) - had)
        now = after or (("enabled", "active") if self.enable else ("disabled", "inactive"))
        record = {"kind": self.kind, "unit": self.unit, "before": before[0], "before_active": before[1], "after": now[0], "after_active": now[1], "enable": self.enable,
                  "dirs": dirs, "text": f"{self.unit}: {self._words(before)} → {self._words(now) if after else 'not known'}"}
        if not failed and now[0] != ("enabled" if self.enable else "disabled"):
            failed = f"{self.unit} is {now[0]}, though systemctl said that it was {'enabled' if self.enable else 'disabled'}"
        elif not failed and (now[1] == "active") is not self.enable:
            failed = f"{self.unit} {'does not run' if self.enable else 'still runs'} ({now[1]}), though systemctl said that all is well: systemctl --user status {self.unit} says why"
        if failed:
            raise FixError(failed, record=record if after != before or dirs else None)
        return record

    @staticmethod
    def ran(record: dict) -> list[str]:
        enable = record.get("enable", record["after"] == "enabled")
        return [shell(["systemctl", "--user", "enable" if enable else "disable", "--now", record["unit"]])]

    @staticmethod
    def changed_back(record: dict, host: Host) -> str | None:
        try:
            now = UserUnitSet._state(host, record["unit"])
        except FixError:
            return None
        after = UserUnitSet._was(record, "after")
        if now[0] != after[0]:
            return f"{record['unit']} is {now[0]} again (the fix left it {after[0]})"
        if "after_active" in record and (now[1] == "active") is not (after[1] == "active"):
            return f"{record['unit']} {'runs again' if now[1] == 'active' else 'does not run any more'} ({now[1]})"
        return None

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        unit, before, after = record["unit"], UserUnitSet._was(record, "before"), UserUnitSet._was(record, "after")
        try:
            now = UserUnitSet._state(ctx.host, unit)
        except FixError as e:
            return RevertResult(False, f"{e}, so it wasn't put back. Try it again")

        def as_before(state: tuple[str, str]) -> bool:
            # (one whose file is gone is off; one that couldn't be enabled or disabled then is left at that; and what was to last until the logout alone is
            # over once there was one)
            return (state[0] == before[0] or before[0] not in UserUnitSet.PUT_BACK or state[0] in ("not-found", "disabled") and before[0] != "enabled") \
                and (state[1] == "active") is (before[1] == "active")
        notes = remove_made_dirs(record.get("dirs") or []) if as_before(now) else []
        if as_before(now):
            return RevertResult(True, _with_notes(f"{unit} was already {UserUnitSet._words(before)}" if now != after else f"{unit} back to {UserUnitSet._words(before)}", notes))
        if (now[0] not in (after[0], before[0]) or (now[1] == "active") not in (after[1] == "active", before[1] == "active")) and not force:
            comes = unit == "systemd-tmpfiles-clean.timer" and (before[1] == "active" or before[0].startswith("enabled"))
            again = " It then goes by every rule there is, and deletes what those name." if comes else ""
            return RevertResult(False, f"{unit} has been changed since (now {UserUnitSet._words(now)})", True,
                                force_does=_over(unit, UserUnitSet._words(before), UserUnitSet._words(now)) + again)
        for command in UserUnitSet._to(unit, now, before):
            _change(ctx.host, *command)
        try:
            now = UserUnitSet._state(ctx.host, unit)
        except FixError as e:
            return RevertResult(False, f"{e}, once it was put back. Try it again")
        if not as_before(now):
            return RevertResult(False, f"{unit} couldn't be put back as it was ({UserUnitSet._words(before)}): it is {UserUnitSet._words(now)}. Try it again")
        return RevertResult(True, _with_notes(f"{unit} back to {UserUnitSet._words(before)}", remove_made_dirs(record.get("dirs") or [])))


def _sha(data: bytes | None) -> str | None:
    return None if data is None else hashlib.sha256(data).hexdigest()


def _read_bytes(p: Path) -> bytes | None:
    """A file's bytes, or None when there is no file there: missing, or a folder (one the plan deletes first, to put
    a file in its place: br.shader_cache's block, where Mesa's cache folder was)."""
    try:
        return p.read_bytes()
    except (FileNotFoundError, IsADirectoryError):
        return None


def _backup(ctx: "FixContext", name: str, data: bytes) -> Path:
    """A copy kept in this entry's backups folder (0700, the copy 0600), named so no two collide."""
    ctx.backups.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = ctx.backups / f"{uuid.uuid4().hex}-{name}"
    _write_atomic(path, data, 0o600)
    return path


def _umask() -> int:
    """The process's umask, read without changing it (os.umask would, for every thread at once)."""
    try:
        m = re.search(r"^Umask:\s*([0-7]+)", Path("/proc/self/status").read_text(encoding="utf-8", errors="replace"),
                      re.M)
    except OSError:
        m = None
    return int(m.group(1), 8) if m else 0o022


def fsync_dir(folder: Path) -> None:
    """A folder's entries on the disk: a file renamed into it is there after a power cut too (ext4 orders this by
    itself; XFS, f2fs and btrfs don't promise it). Best effort: a filesystem that can't is left as it is."""
    try:
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


# what a file keeps beside its contents, carried over to the copy written in its place: its SELinux label (a file
# relabelled by the policy's default for a new file can stop a program reading it) and its ACLs
KEPT_XATTRS = ("security.selinux", "system.posix_acl_access")


def _keep_as_it_was(fd: int, p: Path, st: os.stat_result) -> None:
    """The new copy of `p` (open as `fd`) given the old file's owner and group, where they differ and this account may
    set them, and its SELinux label, as far as they can be; and its ACL, or an OSError before anything is replaced:
    without it the file's group has what the ACL's widest entry had, and who was let in or kept out no longer is."""
    try:
        now = os.fstat(fd)
        if (now.st_uid, now.st_gid) != (st.st_uid, st.st_gid):
            os.fchown(fd, st.st_uid, st.st_gid)
    except OSError:
        pass
    label, acl = KEPT_XATTRS
    with contextlib.suppress(OSError):
        os.setxattr(fd, label, os.getxattr(p, label, follow_symlinks=False))
    try:
        had, has = _acl(p, acl), _acl(fd, acl)
        if had is not None and had != has:
            os.setxattr(fd, acl, had)
        elif had is None and has is not None:           # one its folder gives new files, which the old file didn't have
            os.removexattr(fd, acl)
    except OSError as e:
        raise OSError(e.errno, f"its access list (ACL) couldn't be kept on the new copy of it ({e.strerror}), so it was "
                               "left as it is") from None


def _acl(at: Path | int, name: str) -> bytes | None:
    """A file's ACL; None when it has none, or its filesystem keeps none."""
    try:
        return os.getxattr(at, name) if isinstance(at, int) else os.getxattr(at, name, follow_symlinks=False)
    except OSError as e:
        if e.errno in (errno.ENODATA, errno.ENOTSUP):
            return None
        raise


def _write_atomic(p: Path, data: bytes, mode: int | None = None) -> None:
    """Writes `p` whole, through a temporary file renamed over it, both on the disk before it counts (fsync of the file,
    then of its folder): after a power cut the file is the old one or the new one, never empty, as it could be on XFS
    or f2fs without. A link (a dotfiles manager's) stays a link: the file it points to is written, as an editor would.
    An existing file keeps its mode, owner, SELinux label and ACL (_keep_as_it_was). The temporary file is the user's alone until it has the
    final mode (a shell history being cleaned is never readable by others on the way), and one left by an interrupted
    write is replaced, never followed."""
    if p.is_symlink():
        p = p.resolve()
    made = made_dirs(p)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(f".{p.name}.daprivacyscanner-tmp")
    try:
        tmp.unlink()
    except FileNotFoundError:
        pass
    try:
        st = os.stat(p)
    except FileNotFoundError:
        st = None
    final = mode if mode is not None else (stat.S_IMODE(st.st_mode) if st is not None else None)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with open(fd, "wb") as f:
            f.write(data)
            f.flush()
            if final is None:                   # a new file: what the umask gives, as any program would make it
                final = 0o666 & ~_umask()
            if st is not None:
                _keep_as_it_was(f.fileno(), p, st)
            os.fchmod(f.fileno(), final)
            os.fsync(f.fileno())
        os.replace(tmp, p)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    fsync_dir(p.parent)
    for d in made:                              # a folder made on the way is an entry of its own folder
        fsync_dir(Path(d).parent)


def merge_back(before: str, after: str, now: str) -> str | None:
    """`now` with one change (`before` → `after`) taken back and everything else in it kept: the lines a fix changed
    in a file it doesn't own (~/.ssh/config, a shell's startup file, authorized_keys) put back as they were, while what
    was changed in the file since stays. Each run of lines the fix changed must still be in `now` as the fix left it,
    one after another; lines it removed go back between the same two lines they were between, which must still be
    beside each other. None when that isn't so (a change since overlaps the fix's): the file can then only be put back
    whole, which the page says before it offers it."""
    import difflib
    a, b, n = (t.splitlines(keepends=True) for t in (after, before, now))
    where: dict[int, int] = {}                  # line of `after` -> the same line in `now`, while it is still there
    for i, j, size in difflib.SequenceMatcher(None, a, n, autojunk=False).get_matching_blocks():
        for k in range(size):
            where[i + k] = j + k
    edits = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        if i2 > i1:                             # the fix's own lines: still there, together
            if any(k not in where for k in range(i1, i2)) or where[i2 - 1] - where[i1] != i2 - 1 - i1:
                return None
            start, end = where[i1], where[i2 - 1] + 1
        else:                                   # lines the fix removed: between the same two lines as before
            if i1 == 0 and i1 == len(a):
                if n:
                    return None
                start = end = 0
            elif i1 == 0:
                if i1 not in where:
                    return None
                start = end = where[i1]
                if start != 0:
                    return None
            elif i1 == len(a):
                if i1 - 1 not in where:
                    return None
                start = end = where[i1 - 1] + 1
            else:
                if i1 - 1 not in where or i1 not in where or where[i1] != where[i1 - 1] + 1:
                    return None
                start = end = where[i1]
        edits.append((start, end, b[j1:j2]))
    for start, end, lines in sorted(edits, key=lambda e: e[0], reverse=True):
        n[start:end] = lines
    return "".join(n)


@action
class WriteFile(Action):
    """Create or change a config file. The old content is backed up for the undo log, and the new one beside it: a
    file edited since (by the user, or by another program) has only the fix's lines put back (merge_back). A file that
    didn't exist is removed again on revert, or keeps only what was added to it since."""
    kind = "file"

    @staticmethod
    def undo_hint(record: dict) -> str:
        if record.get("backup"):
            return f"{shell(['cp', record['backup'], record['path']])}   (the copy is kept until the entry is forgotten)"
        dirs = sorted(record.get("dirs") or [], key=lambda d: d.count("/"), reverse=True)
        return f"{shell(['rm', record['path']])}" + "".join(f"; {shell(['rmdir', d])}" for d in dirs) + (
            "   (it didn't exist before" + (", nor did the folders, removed only if empty)" if dirs else ")"))

    def __init__(self, path: Path, content: Callable[[str | None], str], text: str, display: str,
                 mode: int | None = None, lines: list[str] | None = None, then: list[str] | None = None):
        self.path, self.content, self.text, self.display = path, content, text, display
        self.mode = mode                    # for a file created new (an existing file keeps its mode)
        # what the dry run and History show of the change in place of its lines, for a line that names someone
        # (an authorized key's comment is often an email address): the log is a record too
        self.lines = lines
        # the file as the dry run shows it: which one it is (a link's own), and what is in it (_look, once)
        self.shown: tuple[Path, bytes | None] | None = None
        # a command that has the program reading the file notice it, run after writing and again after reverting
        # (bus_reload: the session bus reads its service files again); its failure doesn't fail the step
        self.then = then

    def describe(self) -> str:
        # an existing file is copied into History's backups first, and the user should know the copy is there (a
        # shell profile can hold a token; the copy is 0600, like the undo log, and goes when the entry is forgotten)
        kept = (", its current contents kept in History's backups until the entry is forgotten"
                if self._look() is not None else "")
        if self.path.is_symlink():
            real = str(self.path.resolve())
            home = os.path.expanduser("~")
            real = "~" + real[len(home):] if real.startswith(home + "/") else real
            return f"{self.text} ({self.display}, a link: the file it points to, {real}, is the one changed{kept})"
        return f"{self.text} ({self.display}{kept})"

    def _new(self, old: bytes | None) -> tuple[str | None, str]:
        old_text = None if old is None else old.decode("utf-8", errors="surrogateescape")
        return old_text, self.content(old_text)

    def _real(self) -> Path:
        return self.path.resolve() if self.path.is_symlink() else self.path

    def _look(self) -> bytes | None:
        """What is in the file, read once: what the dry run shows is what applying is held to (_not_as_shown)."""
        if self.shown is None:
            self.shown = (self._real(), _read_bytes(self.path))
        return self.shown[1]

    def _not_as_shown(self, real: Path, now: bytes | None) -> str:
        """Why writing the file now isn't the change that was shown. An edit made since that this one leaves alone is no
        reason: the same lines come and go (a whole file of the app's own is written over whatever is there, and a rule the
        user had written since the dry run was; the review of 43020bf)."""
        was = self._look()
        if self.shown is None or (real, now) == self.shown:
            return ""
        if real == self.shown[0] and _line_changes(*self._new(was)) == _line_changes(*self._new(now)):
            return ""
        return f"{self.display} has been changed since this was shown, where it would change it too."

    def outdated(self, host: Host) -> str:
        return self._not_as_shown(self._real(), _read_bytes(self.path))

    def commands(self) -> list[str]:
        return [shell(["mkdir", d]) for d in made_dirs(self.path.resolve() if self.path.is_symlink() else self.path)] + \
            ([shell(self.then)] if self.then else [])

    def noop(self) -> bool:
        """Whether writing would leave the file exactly as it is (an option applied before): FixPlan leaves such a
        step out, so a guide doesn't offer again, nor History record, a change that changes nothing."""
        try:
            old_text, new_text = self._new(self._look())
        except Exception:  # noqa: BLE001 - unreadable or odd: apply() says what is wrong
            return False
        return old_text is not None and new_text == old_text

    def preview(self) -> list[str]:
        if self.lines is not None:
            return list(self.lines)
        try:
            return changed_lines(*self._new(self._look()))
        except (OSError, ValueError):
            return []

    def apply(self, ctx: FixContext) -> dict:
        # a link: the file it points to is the one written, and recorded (reverting a file made through a link whose
        # file wasn't there removed the link, and left the file)
        real = self._real()
        old = _read_bytes(real)
        why = self._not_as_shown(real, old)             # asked again: other steps came between
        if why:
            raise FixError(f"{why} {OPEN_AGAIN}")
        old_text, new_text = self._new(old)
        new = new_text.encode("utf-8", errors="surrogateescape")
        dirs = made_dirs(real)
        for d in dirs:
            did(shell(["mkdir", d]))                   # _write_atomic makes them, outermost first
        backup = old_mode = None
        if old is not None:
            backup = _backup(ctx, self.path.name, old)
            old_mode = real.stat().st_mode & 0o7777
        # what the fix wrote, kept beside it: a revert after the file was edited since puts back only the fix's lines
        after = _backup(ctx, self.path.name + ".after", new)
        _write_atomic(real, new, None if old is not None else self.mode)
        if self.then:
            ctx.host.run(*self.then)
            did(shell(self.then))
        display = self.display if real == self.path else f"{self.display} (→ {_shown(str(real))})"
        return {"kind": self.kind, "path": str(real), "display": display, "backup": str(backup) if backup else None,
                "after_backup": str(after), "mode": old_mode, **({"then": self.then} if self.then else {}),
                "after_sha": _sha(new), "text": f"{self.text} ({display})",
                "lines": list(self.lines) if self.lines is not None else changed_lines(old_text, new_text),
                "dirs": dirs}

    @staticmethod
    def resources(record: dict) -> list[str]:
        return [f"file:{record['path']}"]

    @staticmethod
    def changed_back(record: dict, host: Host) -> str | None:
        now = _read_bytes(Path(record["path"]))
        if _sha(now) == record["after_sha"]:
            return None
        return f"{record['display']} was removed" if now is None else f"{record['display']} was edited since"

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        p = Path(record["path"])
        now = _read_bytes(p)
        data = _read_bytes(Path(record["backup"])) if record["backup"] else None
        if record["backup"] and data is None:
            return RevertResult(False, f"The backup of {record['display']} is missing")
        if now == data:
            # already as it was before the fix (put back by hand, or the file it made deleted since): no conflict
            WriteFile._then(record, ctx)
            return RevertResult(True, _with_notes(f"{record['display']} was already as it was before",
                                                  remove_made_dirs(record.get("dirs") or [])))
        ours = _sha(now) == record["after_sha"]
        merged = WriteFile._merged(record, data, now) if not ours and not force else None
        again = "" if force else WriteFile._rule_again(p, data if ours or merged is None else merged, now, ctx.host)
        if again and (ours or merged is not None):
            return RevertResult(False, f"{record['display']} wasn't put back: {again}", True, force_does=(
                "Puts the rule back all the same" + ("" if ours else ", the whole of it as it was before this fix") + ": what it names is deleted by age, whatever it is."))
        if not ours and not force:
            if merged is not None:
                return WriteFile._put_merged(record, ctx, p, merged)
            does = (f"Puts back the whole of {record['display']} as it was before this fix: what was changed in it "
                    "since, by you or a program, is lost." if record["backup"] else
                    f"Deletes {record['display']}, which this fix made, with what was added to it since.")
            does += " What the rule in it names is then deleted by age, whatever it is." if again else ""
            why = f"{record['display']} " + ("was deleted since" if now is None else "has been edited since, where this fix changed it too")
            return RevertResult(False, why + (f". {again}" if again else ""), True, force_does=does)
        if data is not None:                    # the backup, read above (a missing one has returned)
            # the file's own mode, also when it was removed since (a backup is 0600 and a new file gets the umask's)
            _write_atomic(p, data, None if p.exists() or record.get("mode") is None else record["mode"])
            did(shell(["cp", record["backup"], record["path"]]))
            WriteFile._then(record, ctx)
            return RevertResult(True, f"{record['display']} restored")
        if now is not None:
            # the file, never a link to it (an entry from before the file a link points to was recorded names the link)
            p = p.resolve() if p.is_symlink() else p
            p.unlink()
            did(shell(["rm", str(p)]))
        WriteFile._then(record, ctx)
        return RevertResult(True, _with_notes(f"{record['display']} removed", remove_made_dirs(record.get("dirs") or [])))

    @staticmethod
    def _rule_again(p: Path, back: bytes | None, now: bytes | None, host: Host) -> str:
        """Why putting this file back is asked about first (guides.rule_put_back, of the app's own rule that deletes screenshots)."""
        from .checks.guides import rule_put_back
        text = [(b or b"").decode("utf-8", errors="surrogateescape") for b in (back, now)]
        return rule_put_back(host, p, *text) if back else ""

    @staticmethod
    def _merged(record: dict, before: bytes | None, now: bytes | None) -> bytes | None:
        """The file as it is now with only this fix's lines put back (merge_back), from the copy of what the fix wrote;
        None when that can't be done (no such copy: an entry from before it was kept, or the changes overlap)."""
        if now is None or not record.get("after_backup"):
            return None
        after = _read_bytes(Path(record["after_backup"]))
        if after is None or _sha(after) != record["after_sha"]:
            return None
        dec = lambda b: (b or b"").decode("utf-8", errors="surrogateescape")  # noqa: E731
        merged = merge_back(dec(before), dec(after), dec(now))
        return None if merged is None else merged.encode("utf-8", errors="surrogateescape")

    @staticmethod
    def _put_merged(record: dict, ctx: FixContext, p: Path, merged: bytes) -> RevertResult:
        kept = "what was changed in it since stays"
        if not record["backup"] and not merged.strip():
            p = p.resolve() if p.is_symlink() else p        # the file the fix made held only its lines, and still does
            p.unlink()
            did(shell(["rm", str(p)]))
            WriteFile._then(record, ctx)
            return RevertResult(True, _with_notes(f"{record['display']} removed", remove_made_dirs(record.get("dirs") or [])))
        _write_atomic(p, merged)
        did(f"# {record['path']}: the lines this fix changed put back as they were ({kept})")
        WriteFile._then(record, ctx)
        return RevertResult(True, f"{record['display']}: the lines this fix changed are back as they were; {kept}")

    @staticmethod
    def _then(record: dict, ctx: FixContext) -> None:
        if record.get("then"):
            ctx.host.run(*record["then"])
            did(shell(record["then"]))


def _open_way(base: str, names: list[str]) -> int:
    """A descriptor of the folder `names` below `base` (opened as it is: the home's real path, or /), each name opened
    without following a link: OSError when one is a link, missing or not a folder."""
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for name in names:
            nxt = os.open(name, trees.O_DIR, dir_fd=fd)
            os.close(fd)
            fd = nxt
    except BaseException:
        os.close(fd)
        raise
    return fd


def _tidy_at(rootfd: int, dev: int) -> None:
    """Below the folder open as `rootfd`: links unlinked (never what they point to), and programs' sockets and pipes,
    which hold nothing; empty folders removed, deepest first; files and what is mounted there left."""
    def enter(fd: int, _names: list[str]) -> list[str]:
        below = []
        try:
            names = os.listdir(fd)
        except OSError:
            return []
        for name in names:
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISLNK(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISFIFO(st.st_mode):
                    os.unlink(name, dir_fd=fd)
                elif stat.S_ISDIR(st.st_mode) and st.st_dev == dev:
                    below.append(name)
            except OSError:
                continue
        return below

    def leave(fd: int, name: str) -> None:
        try:
            os.rmdir(name, dir_fd=fd)                           # only while empty
        except OSError:
            pass
    try:
        trees.descend(".", enter, leave, dev, rootfd)
    except OSError:
        pass


def _still_there(path: Path) -> bool:
    """Whether something is at `path`, a link itself: also where that can't be told (a share that has gone)."""
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        pass
    return True


class Changed(Exception):
    """An item of a deletion that isn't what was listed any more (DeleteFiles)."""


TRASH_RECORD = ".trashinfo"             # <trash>/info/<item>.trashinfo, of <trash>/files/<item> (the freedesktop Trash spec)


@action
class DeleteFiles(Action):
    """Deletes exactly the files listed in the plan (as shown in the dry run), each of which
    must be a regular file inside `root`. Irreversible by design.

    With `whole`, each listed path is an entry inside `root` deleted whole, whatever it is: a file, a link (unlinked,
    never followed), or a folder with everything in it (links in it unlinked, never followed; refused when something
    is mounted in it). For the trash, whose items are files, folders and links alike.

    With `records_of`, the files are the trash's records of the items in that folder (<item>.trashinfo: where it was,
    and when it was deleted): the record of an item still there is kept, for without it the item can't be restored.

    What the user agrees to is what was there when the list was made: each item is known by what it was then (trees.stamp;
    a folder deleted whole by all that is in it, trees.survey). One replaced or written to since stays, and a plan with one
    isn't begun: after a preview, a file restored from the trash and another trashed under its name was deleted for it (the
    review of 43020bf). `live`: a program's own store (its history, its cache), which it writes as it goes and which is to
    be cleared of whatever it holds by then: only the names are the ones listed.

    `begins`: those listed for what is in them (macOS's "._" files, by their first bytes), each with those bytes, which it has to
    begin with still. Another file of the same size written over one, and dated as it was, went for it (the review of 9a60707).

    What is still there afterwards of what was to go is counted in the record's `left`."""
    kind = "delete"
    reversible = False
    destructive = True
    phase = 2

    def __init__(self, root: Path, files: list[Path], label: str, display_root: str, prune: bool = True,
                 remove_root: bool = False, about: dict[Path, str] | None = None, whole: bool = False,
                 records_of: Path | None = None, live: bool = False, looked: dict[Path, os.stat_result] | None = None,
                 begins: dict[Path, bytes] | None = None):
        self.root, self.files, self.label, self.display_root = root, files, label, display_root
        self.live = live
        self.begins = begins or {}
        self.prune = prune              # remove subfolders the deletion leaves empty
        self.remove_root = remove_root  # and the root itself (an uninstalled app's folder)
        self.about = about or {}        # what a folder's files are, for the dry run (VS Code's: the file they copy)
        self.whole = whole              # entries deleted whole: files, links and folders
        self.records_of = records_of    # the trash's files folder, for the records in its info folder
        # each item as it was when it was chosen (`looked`: its own stat then) or is now, which is what is shown and agreed to
        # (None: it couldn't be looked at)
        self.seen: dict[Path, tuple[int, ...] | None] = {}
        self.inside: dict[Path, trees.Survey] = {}              # and what is in the folders deleted whole
        for f in files:
            try:
                self.seen[f] = trees.stamp(looked[f] if looked and f in looked else trees.lstat(f))
            except OSError:
                self.seen[f] = None
                continue
            if whole and self._kind(f) == stat.S_IFDIR:
                self.inside[f] = trees.survey(f)

    def _kind(self, f: Path) -> int:
        """What the item was when the list was made (stat.S_IFREG, S_IFDIR, S_IFLNK...; 0: it couldn't be looked at)."""
        was = self.seen.get(f)
        return was[1] if was else 0

    @property
    def size(self) -> int:
        return sum(was[3] for was in self.seen.values() if was) + sum(s.size for s in self.inside.values())

    def _same(self, f: Path, st: os.stat_result, name: str | Path, dir_fd: int | None = None) -> bool:
        """Whether what is there now (`st`, its own; `name` in the folder open as `dir_fd`) is the item that was listed."""
        return self.live or trees.stamp(st) == self.seen.get(f) and (
            f not in self.inside or trees.survey(name, dir_fd).sign == self.inside[f].sign) and (
            f not in self.begins or self._begins(name, dir_fd, self.begins[f]))

    @staticmethod
    def _begins(name: str | Path, dir_fd: int | None, first: bytes) -> bool:
        try:
            return trees.begins(name, len(first), dir_fd) == first
        except OSError:                                         # can't be read any more: not known to be that one
            return False

    def outdated(self, host: Host) -> str:
        changed = 0
        for f in self.files:
            try:
                changed += not self._same(f, trees.lstat(f), f)
            except FileNotFoundError:
                continue                                        # gone since: nothing to delete
            except OSError:
                changed += 1
        if not changed:
            return ""
        what = "item" if self.whole else "file"
        return (f"{changed} of the {len(self.files)} {what}s of {self.label} in {self.display_root} "
                f"{'have' if changed != 1 else 'has'} been changed or replaced since they were listed."
                if len(self.files) != 1 else
                f"The {what} of {self.label} in {self.display_root} has been changed or replaced since it was listed.")

    def describe(self) -> str:
        from .checks._util import human_size, through_link
        n = len(self.files)
        what = ("item" if self.whole else "file") + ("s" if n != 1 else "")
        if through_link(self.root, Path(os.path.expanduser("~"))):    # apply deletes nothing then: said beforehand
            return (f"Delete nothing of {self.label} in {self.display_root}: it is reached through a link, and nothing "
                    "is deleted through one")
        if not n and self.remove_root:  # a folder emptied before (a drive's trash): not "Delete 0 files (0 bytes)"
            return f"Remove {self.display_root} ({self.label}), which holds no files: only empty folders or links"
        return f"Delete {n} {what} ({human_size(self.size)}) of {self.label} in {self.display_root}"

    LISTED = 25                         # files named one by one up to this many; beyond it, their folders

    def preview(self) -> list[str]:
        """Where the files are, for the dry run, so the user can look before deleting: each file when there are
        few, else each folder with how many are in it, the fullest first. Shown on this machine only: the undo log
        keeps the count and the folder the plan named, never these."""
        root = self.display_root.rstrip("/")
        def shown(p: Path) -> str:
            try:
                rel = p.relative_to(self.root)
            except ValueError:
                return str(p)
            return root + "/" + str(rel) if str(rel) != "." else root
        if self.whole:
            def entry(p: Path) -> str:
                if self._kind(p) == stat.S_IFLNK:
                    return shown(p) + "  (a link: the link only)"
                if p in self.inside:
                    n, _size, unseen, _sign = self.inside[p]
                    return shown(p) + (f"/  (a folder, with everything in it: {n} file{'s' if n != 1 else ''}"
                                       + (", and what couldn't be looked into" if unseen else "") + ")")
                return shown(p)
            items = sorted(self.files)
            return [entry(p) for p in items[:self.LISTED]] + (
                [f"… and {len(items) - self.LISTED} more"] if len(items) > self.LISTED else [])
        if len(self.files) <= self.LISTED and not self.about:
            return [shown(f) for f in sorted(self.files)]
        counts: dict[Path, int] = {}
        for f in self.files:
            counts[f.parent] = counts.get(f.parent, 0) + 1
        folders = sorted(counts.items(), key=lambda kv: (-kv[1], str(kv[0])))
        out = [f"{shown(d)}/  ({n} file{'s' if n != 1 else ''}" + (f": {self.about[d]}" if d in self.about else "") + ")"
               for d, n in folders[:self.LISTED]]
        if len(folders) > self.LISTED:
            rest = sum(n for _, n in folders[self.LISTED:])
            out.append(f"… and {rest} more files in {len(folders) - self.LISTED} more folders")
        return out

    @staticmethod
    def _mounted_under(path: Path) -> bool:
        """Something is mounted at or below `path` (a folder deleted whole must not reach into what is mounted in it)."""
        return trees.mounts_below(path, MOUNT_TABLE) != set()

    # How it deletes (the 2026-11-12 review): from a descriptor of the root folder, opened one name at a time without
    # following a link, each folder below it opened the same way and checked to be on the root's own filesystem, each
    # file unlinked by its name in its folder's descriptor (unlinkat). Checking a path and then deleting by the same
    # path left a gap: a Flatpak app started after the plan was made could swap a folder of its own cache for a link to
    # ~/.ssh between the two, and the listed names there were deleted. A folder swapped now is never followed: what is
    # done in it is done in the folder that was opened. And nothing in another filesystem mounted inside is touched.

    def under_way(self) -> dict:
        # what the dry run says, without its size (a walk over every file, done for the dry run already)
        n = len(self.files)
        return {"kind": UnderWay.kind, "step_kind": self.kind,
                "text": f"Delete {n} {'item' if self.whole else 'file'}{'s' if n != 1 else ''} of {self.label} in "
                        f"{self.display_root}"}

    def _way(self, home: Path) -> tuple[str, list[str]]:
        """Where the root is opened from, and the names on the way: the home's real path for a root under the home
        (the home itself may be a link: a home moved to another disk), else /."""
        p, h = os.path.normpath(self.root), os.path.normpath(home)
        if p == h or p.startswith(h.rstrip("/") + "/"):
            rel = os.path.relpath(p, h)
            return os.path.realpath(h), [] if rel == "." else rel.split("/")
        return "/", [x for x in p.split("/") if x]

    @staticmethod
    def _down(fd: int, names, dev: int) -> int:
        """A new descriptor of the folder `names` below the one open as `fd`: each opened without following a link and
        on the same mount, of the filesystem `dev`, or OSError."""
        cur = os.dup(fd)
        try:
            for name in names:
                nxt = os.open(name, trees.O_DIR, dir_fd=cur)
                os.close(cur)
                cur = nxt
                if os.fstat(cur).st_dev != dev or not trees.same_mount(cur, fd):
                    raise OSError(errno.EXDEV, "something else is mounted there")
        except BaseException:
            os.close(cur)
            raise
        return cur

    def _delete_at(self, dfd: int, name: str, dev: int, path: Path, listed: Path) -> bool | None:
        """One entry, `listed` in the plan (at `path`, its real one), by its name in its folder's descriptor: a regular file,
        or with `whole` anything (a link unlinked, never followed; a folder with everything in it, unless something is
        mounted in it). Whether it went; None when it wasn't there any more. Changed since it was listed: Changed."""
        try:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            return None
        if trees.elsewhere(st, name, dfd, dev):                 # a mount point
            return False
        if not self._same(listed, st, name, dfd):
            raise Changed
        if self.whole and stat.S_ISDIR(st.st_mode):
            if self._mounted_under(path) or trees.mounted_at(name, dfd):
                return False
            return trees.delete_at(dfd, name, dev)              # however deep it goes, with few descriptors open
        if not self.whole and not stat.S_ISREG(st.st_mode):
            return False
        os.unlink(name, dir_fd=dfd)                             # never follows a link: a link put here is unlinked itself
        return True

    def apply(self, ctx: FixContext) -> dict:
        from .checks._util import through_link
        # never through a link, as the helper's _check_path: resolved, a drive's .Trash-1000/files -> ~/Documents (or a
        # Flatpak app's cache -> ~/Documents, which it can make in its own ~/.var/app folder) passed the containment
        # checks below, and the plan deleted what the link points to. The home itself may be a link.
        if through_link(self.root, ctx.host.home):
            return {"kind": self.kind, "label": self.label, "root": self.display_root, "deleted": 0,
                    "skipped": len(self.files), "left": len(self.files),
                    "text": f"Deleted nothing of {self.label} in {self.display_root}: it is reached through a link, "
                            "and nothing is deleted through one"}
        base, way = self._way(ctx.host.home)
        try:
            rootfd = _open_way(base, way)
        except OSError:
            return {"kind": self.kind, "label": self.label, "root": self.display_root, "deleted": 0,
                    "skipped": len(self.files), "left": len(self.files) if _still_there(self.root) else 0,
                    "text": f"Deleted nothing of {self.label} in {self.display_root}: it isn't there as a folder of its "
                            "own any more (gone, or a link now)"}
        deleted = skipped = left = kept = changed = 0   # left: still there, of what was to go; kept: records kept
        try:
            dev = os.fstat(rootfd).st_dev
            groups: dict[tuple[str, ...], list[tuple[str, Path]]] = {}
            top = os.path.normpath(self.root)
            for f in self.files:
                rel = os.path.relpath(os.path.normpath(f), top)
                if rel in (".", "..") or rel.startswith("../"):
                    skipped += 1
                    continue
                parts = tuple(rel.split("/"))
                groups.setdefault(parts[:-1], []).append((parts[-1], f))
            emptied = set()
            for folder, names in groups.items():
                try:
                    dfd = self._down(rootfd, folder, dev)
                except OSError as e:
                    skipped += len(names)
                    left += len(names) if e.errno != errno.ENOENT else 0
                    continue
                try:
                    for name, listed in names:
                        if self.records_of is not None and name.endswith(TRASH_RECORD) and _still_there(
                                self.records_of / name.removesuffix(TRASH_RECORD)):
                            kept += 1
                            continue
                        try:
                            ok = self._delete_at(dfd, name, dev, Path(base, *way, *folder, name), listed)
                        except Changed:
                            ok, changed = False, changed + 1
                        except OSError:
                            ok = False
                        deleted, skipped, left = deleted + bool(ok), skipped + (not ok), left + (ok is False)
                finally:
                    os.close(dfd)
                emptied.add(folder)
            if self.remove_root:        # links (never what they point to) and empty folders below the root, then the root
                _tidy_at(rootfd, dev)
                self._remove_root(base, way, rootfd)
            elif self.prune:            # the subfolders the deletion left empty
                self._prune(rootfd, emptied, dev)
        finally:
            os.close(rootfd)
        stays = self.remove_root and bool(way) and _still_there(self.root)
        if not self.files and self.remove_root:
            text = (f"Removed {self.display_root} ({self.label}), which held no files" if not stays else
                    f"{self.display_root} ({self.label}) is still there: something was added to it, or couldn't be deleted")
            return {"kind": self.kind, "label": self.label, "root": self.display_root, "deleted": 0, "skipped": skipped,
                    "left": int(stays), "text": text}
        what = "item" if self.whole else "file"
        text = (f"Deleted {deleted} {what}{'s' if deleted != 1 else ''} of {self.label} in {self.display_root}"
                + (f" ({skipped - left} skipped)" if skipped > left else ""))
        if changed:
            text += (f". {changed} {what}{'s' if changed != 1 else ''} changed or replaced since the list was made: left as "
                     f"{'they are' if changed != 1 else 'it is'}")
        if left > changed:
            stuck = left - changed
            text += (f". {stuck} {what}{'s' if stuck != 1 else ''} couldn't be deleted"
                     + (" completely: what is left is still there" if self.whole else f", and {'are' if stuck != 1 else 'is'} "
                        "still there"))
        elif stays and not left:
            text += f". {self.display_root} itself is still there: something in it was added since, or couldn't be deleted"
        if kept:
            text += (f". {kept} record{'s' if kept != 1 else ''} kept: what {'they are' if kept != 1 else 'it is'} about is "
                     "still in the trash, and can be restored")
        return {"kind": self.kind, "label": self.label, "root": self.display_root, "deleted": deleted, "skipped": skipped,
                "left": left or int(stays), "text": text}

    def _prune(self, rootfd: int, emptied: set, dev: int) -> None:
        """Each folder a deletion emptied removed, then its folder while that is empty too, up to the root (kept)."""
        tried = set()
        for folder in sorted(emptied, key=len, reverse=True):
            while folder and folder not in tried:
                tried.add(folder)
                try:
                    pfd = self._down(rootfd, folder[:-1], dev)
                except OSError:
                    break
                try:
                    os.rmdir(folder[-1], dir_fd=pfd)            # only while empty; never a link (ENOTDIR)
                except OSError:
                    break
                finally:
                    os.close(pfd)
                folder = folder[:-1]

    @staticmethod
    def _remove_root(base: str, way: list[str], rootfd: int) -> None:
        """The root folder itself, once empty, by its name in its own folder, while that name is still this folder."""
        if not way:
            return                                              # the home (or /) is never removed
        try:
            pfd = _open_way(base, way[:-1])
        except OSError:
            return
        try:
            st, mine = os.stat(way[-1], dir_fd=pfd, follow_symlinks=False), os.fstat(rootfd)
            if (st.st_dev, st.st_ino) == (mine.st_dev, mine.st_ino):
                os.rmdir(way[-1], dir_fd=pfd)
        except OSError:
            pass
        finally:
            os.close(pfd)

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        return RevertResult(False, f"Deleted files can't be restored ({record['label']})")


@action
class Command(Action):
    """A command with no lasting state of its own, e.g. stopping a daemon that restarts on
    demand. Not undone; the plan lists it as a side effect."""
    kind = "command"
    reversible = False

    WAIT = 20.0                         # seconds a stopped program is given to exit (wait_gone)

    def __init__(self, argv: list[str], why: str, check_ok: bool = True, after: bool = False,
                 wait_gone: str | None = None):
        self.argv, self.why, self.check_ok = argv, why, check_ok
        self.phase = 3 if after else 1
        # a process name (comm, at most 15 characters) of the user's that must have exited before the plan goes on:
        # a daemon told to stop (balooctl6 disable, zeitgeist-daemon --quit) returns before it has, and what comes
        # next deletes the files it holds
        self.wait_gone = wait_gone

    def describe(self) -> str:
        return f"{shell(self.argv)}   ({self.why})"

    def apply(self, ctx: FixContext) -> dict:
        r = ctx.host.run(*self.argv)
        if self.check_ok and not r.ok:
            raise FixError(f"{shell(self.argv)} failed: {(r.stderr or r.stdout).strip()[:200]}")
        did(shell(self.argv))
        if self.wait_gone:
            self._wait(ctx.host, self.wait_gone, self.WAIT)
        return {"kind": self.kind, "argv": self.argv, "text": f"Ran {shell(self.argv)} ({self.why})"}

    @staticmethod
    def _wait(host: Host, name: str, seconds: float) -> None:
        from .checks._util import processes
        deadline = time.monotonic() + seconds
        while name in processes(host, own=True):
            if time.monotonic() > deadline:
                raise FixError(f"{name} was still running {seconds:g} seconds after it was asked to stop, so nothing "
                               "after this step was done (what it holds open would have been deleted under it). Try "
                               "again in a moment.")
            time.sleep(0.2)

    @staticmethod
    def ran(record: dict) -> list[str]:
        return [shell(record["argv"])] if record.get("argv") else []

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        return RevertResult(True, "Nothing to undo")


@action
class ClearCommand(Command):
    """Deleting what a running program keeps, through the program itself (Klipper's clearClipboardHistory over
    D-Bus), where deleting its files would pull them out from under it. Irreversible: confirmed like a deletion."""
    kind = "clear-command"
    destructive = True


# ------------------------------------------------------------------ plans

@dataclass
class FixPlan:
    check_id: str
    title: str
    actions: list[Action] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)       # why it can't be applied now ("Close Firefox first")
    side_effects: list[str] = field(default_factory=list)
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    created: float = field(default_factory=time.time)
    # how the plan was offered, kept with the History entry so it says where the change came from: a guide's
    # step and option ({"guide", "step", "step_title", "option", "options"}), an Easy fix ({"easy": True}); {}
    # for an auto fix opened from its row (Runner.plan_fix and plan_easy fill it)
    via: dict = field(default_factory=dict)
    # other checks this plan deals with too (a change two checks' Easy fixes share, applied once: merge_shared_easy):
    # checked again with its own after applying it, and after reverting it (the History entry keeps them)
    also: list[str] = field(default_factory=list)

    def __post_init__(self):
        # a file write that changes nothing isn't a step (an option applied before would be offered for ever)
        self.actions = [a for a in self.actions if not (isinstance(a, WriteFile) and a.noop())]
        # reversible changes first, deletions last (see the module docstring); stable within a phase
        self.actions.sort(key=lambda a: a.phase)

    def step_commands(self) -> list[list[str]]:
        """Each step's commands for the dry run, without the mkdir of a folder an earlier step makes: applying makes
        it once, at the first step that needs it."""
        made: set[str] = set()
        out = []
        for a in self.actions:
            cmds = [c for c in a.commands() if c not in made]
            made.update(c for c in cmds if c.startswith("mkdir "))
            if isinstance(a, MakeDir):
                made.add(shell(["mkdir", str(a.path)]))
            out.append(cmds)
        return out

    @property
    def irreversible(self) -> list[Action]:
        return [a for a in self.actions if a.destructive]

    @property
    def needs_root(self) -> bool:
        return any(a.needs_root for a in self.actions)

    @property
    def undo_days(self) -> int:
        """For how many days what this plan does can be undone, where a step's backup goes after that; 0: no such limit."""
        return min((a.BACKUP_DAYS for a in self.actions if a.BACKUP_DAYS), default=0)

    @property
    def empty(self) -> bool:
        return not self.actions

    def dry_run(self, indent: str = "  ") -> str:
        lines = [f"Fix for {self.check_id}: {self.title}"]
        for b in self.blockers:
            lines.append(f"{indent}BLOCKED: {b}")
        for a, cmds in zip(self.actions, self.step_commands()):
            tag = "can be undone" if a.reversible else "CANNOT be undone" if a.destructive else "side effect"
            lines.append(f"{indent}[{tag}{', as root' if a.needs_root else ''}] {a.describe()}")
            lines += [f"{indent}    also runs: {c}" for c in cmds]
            lines += [f"{indent}    {ln}" for ln in a.preview()]
        for s in self.side_effects:
            lines.append(f"{indent}Note: {s}")
        return "\n".join(lines)

    def to_dict(self) -> dict:
        return {"id": self.id, "check_id": self.check_id, "title": self.title, "blockers": self.blockers,
                "side_effects": self.side_effects, "needs_root": self.needs_root, "via": dict(self.via),
                "steps": [{"kind": a.kind, "text": a.describe(), "reversible": a.reversible,
                           "irreversible": a.destructive, "needs_root": a.needs_root, "commands": cmds,
                           "lines": a.preview(), "asks_again": a.asks_again}
                          for a, cmds in zip(self.actions, self.step_commands())],
                "irreversible_files": sum(len(a.files) for a in self.irreversible if isinstance(a, DeleteFiles))}


@dataclass
class ApplyResult:
    ok: bool
    entry_id: str | None
    applied: list[str]
    error: str = ""
    rolled_back: list[str] = field(default_factory=list)
    # refused before anything was changed, by what can change back (a program started since the plan was shown): the
    # same plan can be applied again once it is closed
    blocked: bool = False
    # applied, but not all of it done: the steps that left something to be deleted where it was, each as it says so
    left: list[str] = field(default_factory=list)


NOT_RECORDED = ("Nothing was changed: History's file couldn't be written ({why}), and the app makes no change it can't "
                "record first (it is what puts the change back). Free some space in your home folder, then try again.")


class NotRecorded(Exception):
    """History's file couldn't be written part way through a plan: it stops there, and what it changed is put back."""

    def __init__(self, why: str):
        super().__init__(f"Stopped part way: History's file couldn't be written ({why}), and the app makes no change it "
                         "can't record. What had been changed was put back. Free some space in your home folder, then "
                         "try again.")


def prechecks(plan: FixPlan, host: Host) -> list[str]:
    """Why the plan can't be applied now, from each step's precheck, read once, before anything is changed: a
    program the plan needs closed has been started since it was shown. A precheck that fails says so."""
    from .remote import SHARE_WAIT, is_remote, reachable
    pc, why = Precheck(host), []
    for a in plan.actions:
        # a deletion on a network share (a drive's trash on NFS, SMB, sshfs): asked first whether the share answers,
        # by a process of its own; deleting on one that has gone held the fix, the scan lock and quitting for good
        if isinstance(a, DeleteFiles) and is_remote(a.root) and not reachable(a.root):
            why.append(f"{a.display_root} didn't answer within {SHARE_WAIT:g} seconds (a network share that has gone "
                       "away?), so nothing was changed. Apply it again once it is back.")
            continue
        try:
            why += a.precheck(pc)
        except Exception as e:  # noqa: BLE001 - unsure is a reason not to go on
            why.append(f"Whether “{a.describe()}” can be done now couldn't be checked ({type(e).__name__}).")
    return list(dict.fromkeys(why))


def outdated(plan: FixPlan, host: Host) -> list[str]:
    """What the plan was made on that has changed since it was shown, from each step (Action.outdated, and what `provided` gave it), read once, before
    anything is changed. A step that can't be asked says so: unsure is a reason not to go on."""
    why, asked = [], set[Callable[[Host], str]]()
    for a in plan.actions:
        try:
            why.append(a.outdated(host))
            if a.holds is not None and a.holds not in asked:
                asked.add(a.holds)
                why.append(a.holds(host))
        except Exception as e:  # noqa: BLE001
            why.append(f"Whether “{a.describe()}” is still what was shown couldn't be checked ({type(e).__name__}).")
    return [w for w in dict.fromkeys(why) if w]


def apply_plan(plan: FixPlan, host: Host, log: "UndoLog", confirmed_irreversible: bool = False) -> ApplyResult:
    """Applies the plan's steps in order, recorded as they go (write-ahead, the owner's decision of 2026-11-12): the
    History entry is written, and on the disk, before the first step, with the step under way; each step's record is
    added as it completes; then the entry is marked applied, or failed with what was put back. The app stopped part way
    (killed, out of memory, a power cut) leaves an entry History shows as interrupted, revertible for the steps it
    records. A root step's change id is made here and recorded before the helper is asked, so one whose answer never
    came is known by it and settled later (UndoLog.reconcile). Before any of it, every step's precheck, and whether
    what it was planned on is still so (outdated); a step asks the second again itself, right before its change."""
    if plan.blockers:
        return ApplyResult(False, None, [], "Can't apply: " + "; ".join(plan.blockers))
    if plan.irreversible and not confirmed_irreversible:
        return ApplyResult(False, None, [], "This fix deletes files permanently; confirm that first.")
    why = prechecks(plan, host)
    if why:
        return ApplyResult(False, None, [], "Can't apply: " + " ".join(why), blocked=True)
    why = outdated(plan, host)
    if why:
        return ApplyResult(False, None, [], "Nothing was changed: " + " ".join(why) + f" {OPEN_AGAIN}")
    entry_id = uuid.uuid4().hex
    extra = {"via": dict(plan.via) or {"fix": True}, "also": list(plan.also) or None}
    try:
        log.begin(entry_id, plan.check_id, plan.title, extra)
    except Busy as e:                                                  # not begun, and it can be tried again
        return ApplyResult(False, None, [], f"Nothing was changed: {e.strerror}.", blocked=True)
    except OSError as e:
        return ApplyResult(False, None, [], NOT_RECORDED.format(why=e.strerror or type(e).__name__))
    ctx = FixContext(host, log.backup_dir(entry_id))
    records: list[dict] = []
    failed_at = None

    def record(now: list[dict]) -> None:
        try:
            log.progress(entry_id, now)
        except OSError as e:
            raise NotRecorded(e.strerror or type(e).__name__) from None

    try:
        for a in plan.actions:
            failed_at = a
            if a.holds is not None and (why_not := a.holds(host)):
                raise FixError(f"{why_not} {OPEN_AGAIN}", kept="What it was planned on had changed by then")
            record(records + [a.under_way()])
            rec, ran = _doing(lambda a=a: a.apply(ctx))
            if ran and not rec.get("ran"):
                rec["ran"] = ran
            records.append(rec)
            record(records)
    except BaseException as e:  # roll back whatever was changed, then report (and an exit goes on once recorded)
        error = (str(e) if isinstance(e, (FixError, NotRecorded)) else f"{type(e).__name__}: {e}")
        if isinstance(e, FixError) and e.record:       # the failing step had changed something: kept, and put back
            records.append(e.record)
        rolled = _roll_back(records, ctx)
        _drop_unrecorded(ctx.backups, records)
        try:
            if records:
                # the attempt changed something: History keeps it, as failed, with what each step did and what
                # putting it back did, so the user can see what happened (and revert a step that couldn't be)
                log.finish(entry_id, "failed", records, {"error": isinstance(e, FixError) and e.kept or error,
                                                         "failed_step": failed_at.describe_kept() if failed_at else ""})
            else:
                log.discard(entry_id)                   # an attempt that changed nothing leaves no entry
        except OSError:
            pass                                        # the entry stays as written so far: History shows it interrupted
        if not isinstance(e, Exception):
            raise
        return ApplyResult(False, entry_id if records else None, [], error, rolled)
    try:
        if records and all(r.get("noop") for r in records):
            # nothing needed changing (the helper found it already so): no History entry, which would be one with
            # nothing to revert (live on Mint: CUPS's option applied again)
            log.discard(entry_id)
            _drop_unrecorded(ctx.backups, [])
            return ApplyResult(True, None, [r["text"] for r in records])
        log.finish(entry_id, "applied", records)
    except OSError:
        pass                                            # every step is recorded already; the entry reads interrupted
    return ApplyResult(True, entry_id, [r["text"] for r in records], left=[r["text"] for r in records if r.get("left")])


def _roll_back(records: list[dict], ctx: FixContext) -> list[str]:
    """Each step of a failed attempt put back, newest first, and what putting it back ran kept with it, as a revert's
    is. A root step whose outcome isn't known (no answer came) is left for the helper's record to settle: asking it
    again now would wait on the same helper."""
    rolled = []
    for rec in reversed(records):
        if rec.get("outcome") == "unknown":
            rolled.append("NOT put back yet: " + rec["text"] + ". History settles it the next time administrator "
                          "access is given, from the helper's own record of its changes.")
            continue
        try:
            res, ran = _doing(lambda rec=rec: ACTION_KINDS[rec["kind"]].revert(rec, ctx, force=True))
        except Exception as e2:  # noqa: BLE001 - one step that can't be put back doesn't stop the others
            res, ran = RevertResult(False, str(e2) if isinstance(e2, FixError) else f"{type(e2).__name__}: {e2}"), []
        if rec["kind"] in IRREVERSIBLE_KINDS:
            continue
        rec["reverted"] = res.ok
        if res.ok and (res.ran or ran):
            rec["revert_ran"] = res.ran or ran
        rolled.append(res.message if res.ok else f"NOT put back: {res.message}")
    return rolled


def _drop_unrecorded(backups: Path, records: list[dict]) -> None:
    """A failed attempt's backups that no record names, deleted, and its backup folder once empty: a step that failed
    after taking its copy (ssh-keygen failing once the plain copy of known_hosts was taken) left one that neither
    History, its 7 days nor forgetting ever saw, kept for good when the attempt had no entry."""
    named = {r[k] for r in records for k in ("backup", "after_backup") if r.get(k)}
    try:
        found = list(backups.iterdir())
    except FileNotFoundError:
        return
    for p in found:
        if str(p) in named:
            continue
        if p.is_dir() and not p.is_symlink():
            trees.delete(p)
        else:
            p.unlink(missing_ok=True)
    try:
        backups.rmdir()
    except OSError:
        pass                                    # it holds the copies the attempt's records name


def _still_in(folder: str, records: list[dict]) -> str | None:
    """What one of these steps, not put back, still has inside `folder` (its display name), or None."""
    for r in records:
        path = r.get("path")
        if (not r.get("reverted") and r["kind"] not in IRREVERSIBLE_KINDS and isinstance(path, str)
                and path != folder and path.startswith(folder.rstrip("/") + "/")):
            return r.get("display") or path
    return None


def revert_entry(entry: dict, host: Host, log: "UndoLog", force: bool = False) -> list[RevertResult]:
    """Puts the entry's steps back, newest first. Refused, changing nothing, while it is still being applied, or while
    an entry applied after it changed one of the same settings or files and is still in place (UndoLog.blocking):
    reverting out of order puts back an old value or a whole old file over that later change (a key trusted again
    while the entry that removed it still reads applied), and Revert anyway doesn't lift this."""
    from .undo import UndoLog
    if UndoLog.applying(entry):
        return [RevertResult(False, "It is being applied right now, in this or another window of the app: revert it "
                                    "once that is done")]
    later = log.blocking(entry)
    if later:
        names = "; ".join(f"“{b['title']}”" for b in later)
        return [RevertResult(False, f"Not reverted: {names}, applied after this, changed the same "
                                    f"{'thing' if sum(len(b['what']) for b in later) == 1 else 'things'} again and is "
                                    "still in place. Reverting this first would put back what was there before over that "
                                    "change. Revert the later one first, then this.", blocked_by=later)]
    try:
        log.wait_free()                            # Busy now, before anything is put back, rather than after
    except Busy as e:
        return [RevertResult(False, f"Not reverted: {e.strerror}")]
    ctx = FixContext(host, log.backup_dir(entry["id"]))
    results = []
    for rec in reversed(entry["records"]):
        if rec.get("reverted") or rec["kind"] in IRREVERSIBLE_KINDS:
            continue
        if rec.get("backup_dropped"):              # kept only for a while, and gone: said, and left as it is
            results.append(RevertResult(True, ACTION_KINDS[rec["kind"]].undo_hint(rec)))
            continue
        inside = _still_in(rec["path"], entry["records"]) if rec["kind"] == MakeDir.kind and not force else None
        if inside:
            # a folder this change made that one of its own steps still has something in (a Box's copy of its
            # program, which a newer copy's entry stands over): left, and not counted as put back, so that reverting
            # this entry again, once that step can be, removes it too. Counted as put back, it stayed for good, empty
            results.append(RevertResult(False, f"{rec['display']} stays for now: {inside}, from this change, is still "
                                               "in it"))
            continue
        try:
            res, ran = _doing(lambda rec=rec: ACTION_KINDS[rec["kind"]].revert(rec, ctx, force))
        except Exception as e:  # noqa: BLE001 - one step failing doesn't stop the others
            res, ran = RevertResult(False, str(e) if isinstance(e, FixError) else f"{type(e).__name__}: {e}"), []
        rec["reverted"] = res.ok
        if res.ok and (res.ran or ran):
            rec["revert_ran"] = res.ran or ran
        results.append(res)
    try:
        log.update(entry)
    except Busy:
        # the answer that came was "Nothing was changed", with everything put back
        if any(r.ok for r in results):
            results.append(RevertResult(False, "It was put back, but History couldn't note it and still lists it as "
                                               "applied: another copy of DA Privacy Kit is changing what the app keeps. "
                                               "Revert it there once more in a moment, for the note"))
    return results


@action
class ClearInFile(Action):
    """Removes history from inside a file that also holds settings (e.g. a media player's recent
    list). Like deleting, it isn't backed up: a backup would keep the history being removed."""
    kind = "clear"
    reversible = False
    destructive = True
    phase = 2

    def __init__(self, path: Path, edit: Callable[[str], str], text: str, display: str, settings: bool = False):
        self.path, self.edit, self.text, self.display = path, edit, text, display
        # a settings file (key=value lines): the dry run shows which keys change, never their values. Off for
        # anything else, such as a shell history, whose lines can hold what is being removed.
        self.settings = settings

    def describe(self) -> str:
        what = f"{self.text}, in {self.display}"
        if self.path.is_symlink():
            real = str(self.path.resolve())
            home = os.path.expanduser("~")
            real = "~" + real[len(home):] if real.startswith(home + "/") else real
            what += f" (a link: the file it points to, {real}, is the one changed)"
        return what + ": only these lines change, the file and the rest of it stay"

    def preview(self) -> list[str]:
        """The keys whose lines change, values hidden ("- list=…", "+ list="): the history being cleared isn't shown.
        Lines that aren't a plain key=value are counted, never shown."""
        if not self.settings:
            return []
        old = _read_bytes(self.path)
        if old is None:
            return []
        text = old.decode("utf-8", errors="surrogateescape")
        out, other = [], 0
        for ln in changed_lines(text, self.edit(text)):
            m = re.match(r"([+-]) ([A-Za-z0-9_.\-\[\]\$/\\]+)=(.*)$", ln)
            if m:
                out.append(f"{m.group(1)} {m.group(2)}=" + ("…" if m.group(3) else ""))
            elif ln.startswith(("+ ", "- ")):
                other += 1
            else:
                out.append(ln)
        if other:
            out.append(f"… and {other} other line{'s' if other != 1 else ''}")
        return out

    def apply(self, ctx: FixContext) -> dict:
        old = _read_bytes(self.path)
        if old is not None:
            _write_atomic(self.path, self.edit(old.decode("utf-8", errors="surrogateescape")).encode(
                "utf-8", errors="surrogateescape"))
        return {"kind": self.kind, "text": f"{self.text} ({self.display})"}

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        return RevertResult(False, "Cleared history can't be restored")


def _file_stamp(p: Path) -> tuple[int, ...] | None:
    """What tells one state of a file from another; None when it isn't there."""
    try:
        st = os.stat(p, follow_symlinks=False)
    except (FileNotFoundError, NotADirectoryError):
        return None
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


@action
class ClearRows(Action):
    """Deletes every row of the named tables of a program's SQLite database, in one transaction, and nothing else in it:
    for a database that keeps a history beside what the user made (Zathura's, with their bookmarks). Deleting the file
    took a bookmark added after the plan was shown with it (the review of 2026-12-27, finding 1); these rows are the
    only thing this can take, whatever was added since. Not backed up: a backup would keep the history removed.

    `tables` are the app's own constants, never names read from the database."""
    kind = "clear-rows"
    reversible = False
    destructive = True
    phase = 2
    BUSY_SECONDS = 2.0              # how long a database the program is writing is waited for
    CHANGED = "{} has changed since this was shown."

    def __init__(self, path: Path, tables: tuple[str, ...], what: str, kept: str, display: str):
        self.path, self.tables, self.what, self.kept, self.display = path, tables, what, kept, display
        self.shown = self._stamps()

    def _stamps(self) -> tuple:
        return _file_stamp(self.path), _file_stamp(self.path.with_name(self.path.name + "-wal"))

    def describe(self) -> str:
        return f"Delete {self.what} from {self.display}: {self.kept}"

    # before and after the deletions: rows leave their text in the file's free pages otherwise, readable in the file
    # itself, and so do the program's own earlier deletions
    BEFORE, AFTER = "PRAGMA secure_delete = ON;", "VACUUM;"

    def _sql(self) -> list[str]:
        return [f"DELETE FROM {t};" for t in self.tables]

    def preview(self) -> list[str]:
        return [self.BEFORE, *self._sql(), self.AFTER]

    def outdated(self, host: Host) -> str:
        return "" if self._as_shown() else self.CHANGED.format(self.display)

    def _as_shown(self) -> bool:
        db, wal = self._stamps()
        if db is not None and wal is not None and self.shown[1] is None and wal[2] == 0:
            wal = None                              # an empty log, made by opening the database: nobody's change
        return (db, wal) == self.shown

    def apply(self, ctx: FixContext) -> dict:
        import sqlite3
        from urllib.parse import quote_from_bytes

        from .checks._util import through_link
        if through_link(self.path, ctx.host.home):
            raise FixError(f"{self.display} is reached through a link, and nothing is deleted through one")
        gone = 0
        try:
            # mode=rw: never makes the file, one deleted since is an error
            con = sqlite3.connect("file:" + quote_from_bytes(os.fsencode(self.path)) + "?mode=rw", uri=True,
                                  timeout=self.BUSY_SECONDS, isolation_level=None)
            try:
                con.execute(self.BEFORE)
                con.execute("PRAGMA temp_store = MEMORY")
                con.execute("BEGIN IMMEDIATE")
                try:
                    # nothing else can write to it from here on: what is deleted is what was shown, or nothing is
                    if not self._as_shown():
                        raise FixError(f"{self.CHANGED.format(self.display)} {OPEN_AGAIN}")
                    for sql in self._sql():
                        gone += con.execute(sql).rowcount
                    con.execute("COMMIT")
                except BaseException:
                    if con.in_transaction:
                        con.execute("ROLLBACK")
                    raise
                try:
                    con.execute(self.AFTER)
                except sqlite3.Error:
                    pass                            # the rows are gone all the same
            finally:
                con.close()
        except sqlite3.Error as e:
            raise FixError(f"{self.display} couldn't be changed, and is as it was: {e}. Close the program that uses it, "
                           "then open the fix again.") from e
        did(shell(["sqlite3", self.display, " ".join(self.preview())]))
        return {"kind": self.kind, "text": f"Deleted {self.what} ({gone} record{'s' if gone != 1 else ''}) from "
                                           f"{self.display}; {self.kept}"}

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        return RevertResult(False, "Deleted records can't be restored")


@action
class ChmodPath(Action):
    """A file or folder's permissions. A link (a dotfiles manager's ~/.netrc) is followed, as chmod follows it: the
    file it points to is the one changed, and the one recorded, so History and reverting read and set that file's
    mode, never the link's own (always 777, which reverting wrote back through the link: a world-writable file)."""
    kind = "chmod"

    @staticmethod
    def undo_hint(record: dict) -> str:
        return shell(["chmod", f"{record['before']:o}", record['path']])

    def __init__(self, path: Path, mode: int, display: str):
        self.path, self.mode, self.display = path, mode, display

    @staticmethod
    def resources(record: dict) -> list[str]:
        return [f"mode:{record['path']}"]

    def describe(self) -> str:
        cmd = shell(["chmod", f"{self.mode:o}", self.display])
        if self.path.is_symlink():
            return f"{cmd}   (a link: the file it points to, {_shown(str(self.path.resolve()))}, is the one changed)"
        return cmd

    def apply(self, ctx: FixContext) -> dict:
        real = self.path.resolve(strict=True) if self.path.is_symlink() else self.path
        before = stat.S_IMODE(os.stat(real).st_mode)
        os.chmod(real, (before & ~0o777) | self.mode)
        did(shell(["chmod", f"{self.mode:o}", str(real)]))
        after = stat.S_IMODE(os.stat(real).st_mode)
        display = self.display if real == self.path else f"{self.display} (→ {_shown(str(real))})"
        return {"kind": self.kind, "path": str(real), "display": display, "before": before, "after": after,
                "text": f"{display}: mode {before:o} → {after:o}"}

    @staticmethod
    def ran(record: dict) -> list[str]:
        return [shell(["chmod", f"{record['after'] & 0o777:o}", record["path"]])]

    @staticmethod
    def changed_back(record: dict, host: Host) -> str | None:
        try:
            now = stat.S_IMODE(os.stat(Path(record["path"])).st_mode)
        except FileNotFoundError:
            return f"{record['display']} no longer exists"
        return f"{record['display']} is mode {now:o} again (the fix set {record['after']:o})" \
            if now != record["after"] else None

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        p = Path(record["path"])
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            return RevertResult(False, f"{record['display']} no longer exists")
        if stat.S_ISLNK(st.st_mode):
            # the fix changed a file, never a link (an entry made before links were followed recorded the link, and
            # its own mode, 777): chmod would set the file it points to
            return RevertResult(False, f"{record['display']} is a link: left as it is")
        now = stat.S_IMODE(st.st_mode)
        if now not in (record["after"], record["before"]) and not force:
            return RevertResult(False, f"{record['display']}'s permissions have changed since (now {now:o})", True,
                                force_does=_over(f"{record['display']}'s permissions", f"{record['before']:o}", f"{now:o}"))
        os.chmod(p, record["before"])
        did(shell(["chmod", f"{record['before']:o}", record["path"]]))
        return RevertResult(True, f"{record['display']} back to mode {record['before']:o}")


@action
class MakeDir(Action):
    """A folder of the user's, created if missing (e.g. one for screenshots to go in). Reverting
    removes it if it is still empty, and leaves it, saying so, if not. `phase=4` creates it after
    the plan's deletions (a folder put where a file was, so nothing can write that file)."""
    kind = "mkdir"

    def __init__(self, path: Path, display: str, mode: int = 0o755, phase: int = 0, note: str = "",
                 owned: tuple[str, ...] = ()):
        self.path, self.display, self.mode, self.phase = path, display, mode, phase
        self.note = note                # what the folder is for, beside the command (never in it: it can be pasted)
        # names in it that are the app's own, not the user's (a Box's runs.json, the empty mount point bubblewrap
        # makes for its Exchange folder): reverting removes them first, a regular file or an empty folder only
        self.owned = tuple(owned)

    def describe(self) -> str:
        cmd = shell(["mkdir", *(["-m", f"{self.mode:o}"] if self.mode != 0o755 else []), self.display])
        return f"{cmd}   ({self.note})" if self.note else cmd

    @staticmethod
    def undo_hint(record: dict) -> str:
        if not record.get("created"):
            return ""
        first = [shell(["rmdir" if folder else "rm", os.path.join(record["path"], name)])
                 for name, folder in MakeDir._owned(record)]
        return "; ".join(first + [shell(["rmdir", record["path"]])]) + "   (if empty" + (
            ": the app's own files in it go first)" if first else ")")

    @staticmethod
    def _owned(record: dict) -> list[tuple[str, bool]]:
        """(name, is a folder) for each of the app's own names in it: "name/" is an empty folder, "name" a file."""
        out = []
        for entry in record.get("owned") or []:
            name = entry.rstrip("/")
            if isinstance(entry, str) and name and "/" not in name and name not in (".", ".."):
                out.append((name, entry.endswith("/")))
        return out

    def apply(self, ctx: FixContext) -> dict:
        created = not self.path.exists()
        if created:
            self.path.mkdir(parents=False, mode=self.mode)
            os.chmod(self.path, self.mode)                  # mkdir's mode is filtered by the umask
            did(shell(["mkdir", "-m", f"{self.mode:o}", str(self.path)]))
        elif not self.path.is_dir() or self.path.is_symlink():
            raise FixError(f"{self.display} exists and isn't a folder")
        return {"kind": self.kind, "path": str(self.path), "display": self.display, "created": created,
                "mode": self.mode, "text": f"Created {self.display}" if created else f"{self.display} (already there)",
                **({"owned": list(self.owned)} if self.owned and created else {})}

    @staticmethod
    def ran(record: dict) -> list[str]:
        if not record.get("created"):
            return []
        return [shell(["mkdir", "-m", f"{record.get('mode', 0o755):o}", record["path"]])]

    @staticmethod
    def resources(record: dict) -> list[str]:
        return [f"dir:{record['path']}"] if record.get("created") else []

    @staticmethod
    def changed_back(record: dict, host: Host) -> str | None:
        from .remote import SHARE_WAIT, in_time
        try:
            st = in_time(os.lstat, record["path"], timeout=SHARE_WAIT, name="made-folder")
        except (FileNotFoundError, NotADirectoryError):
            pass
        except (NoAnswer, OSError):                         # a share is mounted on it, and is gone: not known to be undone
            return None
        else:
            if stat.S_ISDIR(st.st_mode):
                return None
        return f"{record['display']} is no longer a folder"

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        from .remote import reachable
        if not record.get("created"):
            return RevertResult(True, "Nothing to undo")
        owned = MakeDir._owned(record)
        if owned and not reachable(record["path"]):         # said now: the folder itself would be waited for once more
            return RevertResult(True, f"{_shown(record['path'])} was left: the drive or network share there doesn't answer")
        for name, folder in owned:
            p = os.path.join(record["path"], name)
            try:
                st = os.lstat(p)
                if folder and stat.S_ISDIR(st.st_mode):
                    os.rmdir(p)                           # only while empty: what is in it is someone's
                    did(shell(["rmdir", p]))
                elif not folder and stat.S_ISREG(st.st_mode):
                    os.unlink(p)
                    did(shell(["rm", p]))
            except OSError:
                pass
        notes = remove_made_dirs([record["path"]])
        return RevertResult(True, "; ".join(notes) if notes else f"{record['display']} removed")


@action
class CopyTree(Action):
    """A folder copied to a new place of the user's (the program of a trial, kept in its Box). The place must
    not exist yet; links in it are copied as links. Reverting removes the copy, which is the fix's own: nothing
    of the user's is in it (a Box's data is in its home, another folder). `replace`: the folder there now (a Box's
    earlier copy of the program) is moved into History's backups first and put back on revert, so a newer copy of
    a program can be kept in its Box (found in the 2026-10-17 review: it was silently not copied). Reverting removes
    only the copy it made (its folder's device and inode): reverting the Box while a newer copy's entry stands removed
    that copy, and reverting that entry then made the Box's folders again to put the old one back."""
    kind = "copytree"

    def __init__(self, source: Path, dest: Path, display: str, what: str, replace: bool = False):
        self.source, self.dest, self.display, self.what, self.replace = source, dest, display, what, replace

    def describe(self) -> str:
        kept = (f"{shell(['mv', self.display, '<History backups>'])}; " if self.replace and self.dest.is_dir() else "")
        return f"{kept}{shell(['cp', '-a', str(self.source), self.display])}   ({self.what})"

    @staticmethod
    def undo_hint(record: dict) -> str:
        if record.get("backup"):
            return f"{shell(['rm', '-r', record['path']])} && {shell(['mv', record['backup'], record['path']])}"
        return shell(["rm", "-r", record["path"]])

    def apply(self, ctx: FixContext) -> dict:
        if not self.source.is_dir() or self.source.is_symlink():
            raise FixError(f"{self.what} isn't there any more")
        backup = None
        if self.replace and self.dest.is_dir() and not self.dest.is_symlink():
            ctx.backups.mkdir(parents=True, exist_ok=True, mode=0o700)
            backup = ctx.backups / f"{uuid.uuid4().hex}-{self.dest.name}"
            shutil.move(str(self.dest), str(backup))          # a rename where they are on one filesystem
            did(shell(["mv", str(self.dest), str(backup)]))
        if self.dest.exists() or self.dest.is_symlink():
            raise FixError(f"{self.display} is already there")
        try:
            shutil.copytree(self.source, self.dest, symlinks=True)
        except BaseException:                   # RecursionError too, for a tree deeper than copytree goes
            trees.delete(self.dest)
            if backup is not None:
                shutil.move(str(backup), str(self.dest))
            raise
        os.chmod(self.dest, 0o700)
        did(shell(["cp", "-a", str(self.source), str(self.dest)]))
        st = os.lstat(self.dest)                # which folder is this copy: a later one can take its place
        return {"kind": self.kind, "path": str(self.dest), "display": self.display, "backup": str(backup) if backup else None,
                "dev": st.st_dev, "ino": st.st_ino,
                "text": f"Copied {self.what} to {self.display}" + (", the copy there before kept in History's backups"
                                                                   if backup else "")}

    @staticmethod
    def changed_back(record: dict, host: Host) -> str | None:
        p = Path(record["path"])
        return None if p.is_dir() and not p.is_symlink() else f"{record['display']} is gone"

    @staticmethod
    def resources(record: dict) -> list[str]:
        return [f"tree:{record['path']}"]

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        p, backup = Path(record["path"]), Path(record["backup"]) if record.get("backup") else None
        if p.is_symlink():
            return RevertResult(False, f"{record['display']} is a link now: left as it is")
        there = p.exists()
        if there and record.get("ino") is not None and not force:
            st = os.lstat(p)
            if (st.st_dev, st.st_ino) != (record.get("dev"), record["ino"]):
                # a later copy took its place (a newer program kept in the Box), and its entry would put this one back
                return RevertResult(False, f"{record['display']} is a later copy, not this one: revert the later change "
                                           "first", True)
        if there:
            if not trees.delete(p):             # the program's own read-only folders too, copied with their modes
                return RevertResult(False, f"{record['display']} couldn't be removed completely")
            did(shell(["rm", "-r", str(p)]))
        if backup is not None and backup.is_dir() and not backup.is_symlink():
            # back where it was, never making the folders on the way again (the Box was removed since)
            if not p.parent.is_dir() or p.parent.is_symlink():
                return RevertResult(False, f"{record['display']} can't be put back: the folder it was in is gone")
            try:
                os.rename(backup, p)
            except OSError as e:
                if e.errno != errno.EXDEV:
                    raise
                shutil.move(str(backup), str(p))      # the backups on another filesystem: copied into its folder
            did(shell(["mv", str(backup), str(p)]))
            return RevertResult(True, f"{record['display']} put back as it was before")
        return RevertResult(True, f"{record['display']} removed" if there else f"{record['display']} was already gone")


@action
class FileCommand(Action):
    """A command whose only lasting effect is on one of the user's files (e.g. `flatpak override
    --user` writing ~/.local/share/flatpak/overrides/<app>). The file is backed up first and put
    back on revert, as WriteFile does."""
    kind = "filecmd"

    def __init__(self, argv: list[str], path: Path, text: str, display: str):
        self.argv, self.path, self.text, self.display = argv, path, text, display

    def describe(self) -> str:
        return f"{shell(self.argv)}   ({self.text})"

    def apply(self, ctx: FixContext) -> dict:
        old = _read_bytes(self.path)
        dirs = made_dirs(self.path)
        backup = old_mode = None
        if old is not None:
            backup = _backup(ctx, self.path.name, old)
            old_mode = self.path.stat().st_mode & 0o7777
        _change(ctx.host, *self.argv)
        after = _read_bytes(self.path)
        kept = _backup(ctx, self.path.name + ".after", after) if after is not None else None
        dec = lambda b: None if b is None else b.decode("utf-8", errors="surrogateescape")  # noqa: E731
        return {"kind": self.kind, "path": str(self.path), "display": self.display, "backup": str(backup) if backup else None,
                "after_backup": str(kept) if kept else None,
                "mode": old_mode, "after_sha": _sha(after), "text": f"{self.text} ({shell(self.argv)})", "argv": self.argv,
                "lines": changed_lines(dec(old), dec(after) or ""), "dirs": dirs}

    @staticmethod
    def ran(record: dict) -> list[str]:
        return [shell(record["argv"])] if record.get("argv") else []

    revert = WriteFile.revert
    undo_hint = WriteFile.undo_hint
    resources = WriteFile.resources


@action
class HashKnownHosts(Action):
    """`ssh-keygen -H` on a known_hosts file: the server names are replaced by hashes that ssh
    can still match. The plain copy ssh-keygen leaves beside it (known_hosts.old) is removed;
    the original is kept in the undo backups for BACKUP_DAYS, so revert can put the names back
    meanwhile, and then deleted (`UndoLog.expire_backups`): kept for good, it would be the very list
    the fix hides. History can delete it sooner (`UndoLog.drop_backups`)."""
    kind = "hashkh"
    BACKUP_DAYS = 7

    def __init__(self, path: Path, display: str):
        self.path, self.display = path, display

    def _real(self) -> Path:
        """The file itself where known_hosts is a link (into a folder of dotfiles): ssh-keygen puts a new file in the
        place of the name it is given, which replaced the link and left every name in the file it pointed to."""
        return self.path.resolve() if self.path.is_symlink() else self.path

    def describe(self) -> str:
        real = self._real()
        name = self.display
        if real != self.path:
            home = os.path.expanduser("~")
            name = "~" + str(real)[len(home):] if str(real).startswith(home + "/") else str(real)
        return (f"{shell(['ssh-keygen', '-H', '-f', name])}, then delete the plain copy {name}.old; "
                + (f"{self.display} is a link to it, and stays one; " if real != self.path else "") +
                f"a plain copy is kept in History's backups for {self.BACKUP_DAYS} days, so this can be reverted, "
                "then deleted")

    @staticmethod
    def undo_hint(record: dict) -> str:
        if record.get("backup_dropped"):
            return "Can't be undone: the plain copy kept for revert was deleted, and hashed names can't be turned back."
        until = time.strftime("%Y-%m-%d", time.localtime(record["backup_expires"])) if record.get("backup_expires") else ""
        if not until or not record.get("backup"):
            return WriteFile.undo_hint(record)
        # said once: the plain copy is kept only until then (not "until the entry is forgotten", as other backups are)
        return f"{shell(['cp', record['backup'], record['path']])}   (the plain copy is kept until {until}, then deleted)"

    def apply(self, ctx: FixContext) -> dict:
        real = self._real()
        old = _read_bytes(real)
        if old is None:
            raise FixError(f"{self.display} no longer exists")
        backup = _backup(ctx, real.name, old)
        _change(ctx.host, "ssh-keygen", "-H", "-f", str(real))
        plain = real.with_name(real.name + ".old")
        try:
            plain.unlink()
            did(shell(["rm", str(plain)]))
        except FileNotFoundError:
            pass
        after = _read_bytes(real)
        kept = _backup(ctx, real.name + ".after", after) if after is not None else None
        return {"kind": self.kind, "path": str(real), "display": self.display, "backup": str(backup),
                "after_backup": str(kept) if kept else None,
                "backup_expires": time.time() + self.BACKUP_DAYS * 86400, "mode": stat.S_IMODE(os.stat(real).st_mode),
                "after_sha": _sha(after), "text": f"Hashed the server names in {self.display}"}

    resources = WriteFile.resources

    @staticmethod
    def ran(record: dict) -> list[str]:
        # the file's lines aren't shown: they are the server names this hides
        return [shell(["ssh-keygen", "-H", "-f", record["path"]]), shell(["rm", "-f", record["path"] + ".old"])]

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        if record.get("backup_dropped"):
            return RevertResult(False, f"The server names in {record['display']} can't be put back: the plain copy kept "
                                       "for revert was deleted, as planned")
        return WriteFile.revert(record, ctx, force)


_PREF_LINE = re.compile(r'^\s*user_pref\(\s*"([^"]+)"\s*,\s*(.+?)\s*\)\s*;\s*$')


def read_prefs(path: Path) -> dict:
    out = {}
    for line in (Host.read_file(path) or "").splitlines():
        m = _PREF_LINE.match(line)
        if m:
            try:
                out[m.group(1)] = json.loads(m.group(2))
            except ValueError:
                out[m.group(1)] = m.group(2)
    return out


def set_pref(text: str, key: str, value) -> str:
    """prefs.js with `key` set to `value` (None removes it), changing no other line."""
    lines = text.splitlines(keepends=True)
    out, done = [], False
    for line in lines:
        m = _PREF_LINE.match(line)
        if m and m.group(1) == key:
            if value is not None and not done:
                out.append(f'user_pref("{key}", {json.dumps(value)});\n')
            done = True
            continue
        out.append(line)
    if value is not None and not done:
        if out and not out[-1].endswith("\n"):
            out[-1] += "\n"
        out.append(f'user_pref("{key}", {json.dumps(value)});\n')
    return "".join(out)


@action
class FirefoxPref(Action):
    """One preference in a Firefox or Thunderbird profile's prefs.js, changed while the app is
    closed (it rewrites prefs.js as it exits). Reverting puts back that one preference, leaving
    the rest of prefs.js as the browser has since written it."""
    kind = "ffpref"

    @staticmethod
    def undo_hint(record: dict) -> str:
        to = json.dumps(record["before"]) if record["before"] is not None else "its default (Reset)"
        return f"{record['label']}: about:config, set {record['key']} to {to} (with the browser open)"

    def __init__(self, profile: Path, label: str, key: str, value, display: str):
        self.profile, self.label, self.key, self.value, self.display = profile, label, key, value, display

    def describe(self) -> str:
        return f'{self.label}: set {self.key} to {json.dumps(self.value)} ({self.display}/prefs.js)'

    def preview(self) -> list[str]:
        return [f'+ user_pref("{self.key}", {json.dumps(self.value)});']

    def precheck(self, pc: Precheck) -> list[str]:
        # the plan's "Close Firefox first", asked again just before the plan is applied, before anything is changed
        why = [f"Close {self.label} first: it rewrites its settings as it exits."] \
            if _profile_in_use(pc.host, self.profile) else []
        return why + super().precheck(pc)

    @staticmethod
    def resources(record: dict) -> list[str]:
        return [f"ffpref:{record['profile']}:{record['key']}"]

    def apply(self, ctx: FixContext) -> dict:
        path = self.profile / "prefs.js"
        if _profile_in_use(ctx.host, self.profile):
            raise FixError(f"{self.label} is open; close it first")
        before = read_prefs(path).get(self.key)
        created = not os.path.lexists(path)
        _write_atomic(path, set_pref(Host.read_file(path) or "", self.key, self.value).encode())
        did(f'# {self.key} set to {json.dumps(self.value)} in {self.profile}/prefs.js (with {self.label} closed)')
        return {"kind": self.kind, "profile": str(self.profile), "label": self.label, "key": self.key,
                "before": before, "after": self.value, "created_file": created,
                "text": f"{self.label}: {self.key} {json.dumps(before) if before is not None else '(default)'} → "
                        f"{json.dumps(self.value)}",
                "lines": ([f'- user_pref("{self.key}", {json.dumps(before)});'] if before is not None else [])
                + [f'+ user_pref("{self.key}", {json.dumps(self.value)});']}

    @staticmethod
    def changed_back(record: dict, host: Host) -> str | None:
        now = read_prefs(Path(record["profile"]) / "prefs.js").get(record["key"])
        if now == record["after"]:
            return None
        shown = json.dumps(now) if now is not None else "its default"
        return f"{record['label']}: {record['key']} is {shown} again (the fix set {json.dumps(record['after'])})"

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        profile = Path(record["profile"])
        if _profile_in_use(ctx.host, profile):
            return RevertResult(False, f"{record['label']} is open; close it and revert again")
        path = profile / "prefs.js"
        now = read_prefs(path).get(record["key"])
        if now not in (record["after"], record["before"]) and not force:
            return RevertResult(False, f"{record['label']}: {record['key']} has changed since", True,
                                force_does=_over(f"{record['label']}: {record['key']}", json.dumps(record["before"])
                                                 if record["before"] is not None else None, json.dumps(now)))
        _write_atomic(path, set_pref(Host.read_file(path) or "", record["key"], record["before"]).encode())
        did(f'# {record["key"]} back to {json.dumps(record["before"]) if record["before"] is not None else "its default"} '
            f'in {record["profile"]}/prefs.js (with {record["label"]} closed)')
        if record.get("created_file") and not read_prefs(path) and not path.is_symlink():
            path.unlink()                               # the fix made prefs.js, and nothing else is in it
            did(shell(["rm", str(path)]))
        return RevertResult(True, f"{record['label']}: {record['key']} back to "
                                  f"{json.dumps(record['before']) if record['before'] is not None else 'its default'}")


FIREFOX_PROCESSES = frozenset({"firefox", "firefox-bin", "firefox-esr", "librewolf", "thunderbird", "thunderbird-bin",
                               "GeckoMain"})


def _profile_in_use(host: Host, profile: Path) -> bool:
    """Whether a Firefox-family program has this profile open: it keeps a `lock` symlink in the
    profile while it runs (left behind after a crash, so alone it isn't enough), and then either
    a known program is running or some process of the user's holds a file in the profile (what
    fuser would show: a fork under another name, Waterfox or Zen say, counts the same)."""
    from .checks._util import open_files, processes
    try:
        if not (profile / "lock").is_symlink():
            return False
    except OSError:
        return False
    if processes(host) & FIREFOX_PROCESSES:
        return True
    root = str(profile.resolve()).rstrip("/") + "/"
    return any(any(p.startswith(root) for p in paths) for _, paths in open_files(host))


def _helper(ctx: FixContext):
    if ctx.host.privileged is None:
        raise FixError("This step needs administrator access, which wasn't granted.")
    return ctx.host.privileged


# what the helper's connection says when no answer came: the request may have been carried out all the same (the
# app gives up after CHANGE_TIMEOUT while the helper finishes it; the helper killed part way)
UNANSWERED = ("no answer from the helper", "the helper has exited")


def _call(ctx: FixContext, request: str, args: dict):
    from .privileged import HelperBusy, HelperError
    try:
        return _helper(ctx).call(request, args)
    except HelperBusy as e:                     # never sent: nothing was done, and the words say why
        raise FixError(str(e), data=dict(e.data)) from None
    except HelperError as e:
        data = dict(getattr(e, "data", None) or {})
        if str(e).startswith(UNANSWERED):
            data["unanswered"] = True
            raise FixError(f"The administrator helper didn't answer ({e}), so whether it made the change isn't known "
                           "yet", data=data) from None
        raise FixError(f"The administrator helper refused: {e}", data=data) from None


def helper_changes(privileged) -> dict[str, dict] | None:
    """The administrator helper's record of the calling user's changes, by change id ({"change_id", "state": intent,
    applied, reverted or failed, "action", "time", "text"}): what History settles a step whose answer never came by, and
    finds changes it has no entry for in. None from a helper that can't list them (an older one): nothing is settled.
    None at once from a helper busy with another tool's request: History is settled next time. Waiting for it here
    (BUSY_WAIT) came before the fix's own wait, so a fix said the helper was busy only after a minute (seen on the lab's
    CachyOS VM)."""
    from .privileged import HelperError
    busy = getattr(privileged, "busy", None)
    if privileged is None or (callable(busy) and busy()):
        return None
    try:
        r = privileged.call("list_changes", {})
    except (HelperError, OSError):
        return None
    changes = r.get("changes") if isinstance(r, dict) else None
    if not isinstance(changes, list):
        return None
    return {c["change_id"]: c for c in changes if isinstance(c, dict) and isinstance(c.get("change_id"), str)
            and CHANGE_ID.match(c["change_id"]) and c.get("state") in ("intent", "applied", "reverted", "failed")}


CHANGE_ID = re.compile(r"^[0-9a-f]{32}$")


@action
class RootChange(Action):
    """A change made as root by the privileged helper, which keeps what was there before in its
    own journal. The undo record only holds the helper's change id."""
    kind = "root"
    needs_root = True

    @staticmethod
    def undo_hint(record: dict) -> str:
        if not record.get("change_id"):
            return ""
        return ("Revert it in the app; what was there before is kept in "
                f"/var/lib/daprivacyscanner/changes/{record['change_id']}.json (root only)")

    def __init__(self, request: str, args: dict, text: str, phase: int = 0, still: "Callable[[Host], str] | None" = None):
        """`still`: why this is no longer what was shown, "" while it is, for what the helper can't know: a firewall was started as it had been offered, minutes
        after the zone that let SSH in was taken away (the review of 43020bf, 1)."""
        self.request, self.args, self.text = request, args, text
        # 3: only after the plan's deletions (a mount over a folder hides its files; a journal limit deletes by itself)
        self.phase = phase
        self.still = still
        # the id the helper journals the change under, made here (under_way) and recorded before the helper is asked:
        # a change whose answer never came is still known by it, and settled later (UndoLog.reconcile)
        self.change_id: str | None = None

    def describe(self) -> str:
        return self.text

    def outdated(self, host: Host) -> str:
        return self.still(host) if self.still else ""

    def commands(self) -> list[str]:
        return planned_as_root(self.request, self.args)

    def _resources(self) -> list[str]:
        """What the request changes, by the arguments that name it (a unit, a setting, a drop-in): the files the helper
        wrote are added from its answer."""
        names = []
        for k in ("unit", "name", "key", "target", "browser", "set", "mount"):
            if isinstance(self.args.get(k), str):
                names.append(self.args[k])
        names += [u for u in self.args.get("units") or [] if isinstance(u, str)]
        return [f"root:{self.request}:{n}" for n in names] or [f"root:{self.request}"]

    @staticmethod
    def resources(record: dict) -> list[str]:
        return list(record.get("resources") or []) + [f"file:{p}" for p in record.get("files") or []]

    def under_way(self) -> dict:
        self.change_id = uuid.uuid4().hex
        return {"kind": self.kind, "change_id": self.change_id, "outcome": "unknown", "request": self.request,
                "text": f"{self.text} (under way)", "ran": [], "files": [], "lines": [], "dirs": [],
                "resources": self._resources()}

    def preview(self) -> list[str]:
        from . import helper
        try:
            files = helper.planned_files(self.request, self.args, home=os.path.realpath(os.path.expanduser("~")))
        except Exception:  # noqa: BLE001 - a dry run's extra detail, never a reason the plan fails
            return []
        if len(files) == 1:
            return changed_lines(files[0][1], files[0][2])
        return [ln for path, old, new in files for ln in [f"# {path}", *changed_lines(old, new)]]

    def apply(self, ctx: FixContext) -> dict:
        if why := self.outdated(ctx.host):              # (administrator access was given before the plan's first step: nothing waits for the user in between)
            raise FixError(f"{why} {OPEN_AGAIN}")
        lines = self.preview()                          # what the drop-in will hold, read before it is written
        cid = self.change_id or uuid.uuid4().hex
        self.change_id = None                           # one id per request: applying the plan again makes another
        resources = self._resources()
        try:
            r = _call(ctx, self.request, {**self.args, "change_id": cid})
        except FixError as e:
            if e.data.get("unanswered"):
                # the helper may have made it, under this id, after the app gave up waiting: kept as not known, and
                # settled from the helper's record of its changes (UndoLog.reconcile, RootChange.revert)
                e.record = {"kind": self.kind, "change_id": cid, "outcome": "unknown", "request": self.request,
                            "text": f"{self.text} (no answer from the administrator helper: it may have been made)",
                            "ran": [], "files": [], "lines": lines, "dirs": [], "resources": resources}
            elif e.data.get("change_id"):               # it changed something before failing, and the helper kept it
                e.record = {"kind": self.kind, "change_id": e.data["change_id"], "text": f"{self.text} (failed part way)",
                            "ran": list(e.data.get("ran") or []), "files": [], "lines": [], "dirs": [],
                            "resources": resources}
            raise
        warn = "; ".join(r.get("warnings") or [])
        if not r.get("changed"):
            return {"kind": self.kind, "change_id": None, "text": f"{self.text} (already so)", "noop": True}
        return {"kind": self.kind, "change_id": r.get("change_id") or cid,
                "text": self.text + (f" (warning: {warn})" if warn else ""),
                "ran": list(r.get("ran") or []), "files": list(r.get("files") or []), "lines": lines,
                "dirs": list(r.get("dirs") or []), "resources": resources}

    @staticmethod
    def settle(record: dict, change: dict | None) -> bool:
        """A step whose outcome wasn't known (no answer came), settled from the helper's record of that change
        (helper_changes): made, it can be reverted like any; never made, or failed, there is nothing to undo; reverted
        already, it is marked so. One the helper began and didn't finish ("intent": it stopped part way; or one that failed
        and "left" something, which was called never made, though firewalld was on) stays not known: reverting it asks the helper, which puts back what it journalled. Returns whether the record changed."""
        if record.get("outcome") != "unknown":
            return False
        state = (change or {}).get("state")
        if state == "intent" or state == "failed" and (change or {}).get("left"):
            return False
        if state == "applied":
            record.pop("outcome")
            record["text"] = record["text"].replace(" (under way)", "").replace(
                " (no answer from the administrator helper: it may have been made)", "") + " (made, as the helper's record says)"
        elif state == "reverted":
            record["outcome"], record["reverted"] = "reverted", True
        else:                                           # failed, or not in its record: never made
            record["outcome"] = "not made"
            record["text"] = record["text"].replace(" (under way)", "").replace(
                " (no answer from the administrator helper: it may have been made)", "") + " (never made, as the helper's record says)"
            record["change_id"] = None
            record["noop"] = True
        return True

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        if not record.get("change_id"):
            return RevertResult(True, "Nothing to undo")
        if record.get("outcome") == "unknown":
            # not known whether it was made: the helper's record says, first
            changes = helper_changes(_helper(ctx))
            if changes is not None and RootChange.settle(record, changes.get(record["change_id"])):
                if not record.get("change_id") or record.get("reverted"):
                    return RevertResult(True, "It was never made, as the administrator helper's record says: nothing to "
                                              "put back" if not record.get("reverted") else "It was put back already")
        r = _call(ctx, "revert", {"change_id": record["change_id"], "force": force})
        res = RevertResult(bool(r.get("ok")), r.get("message", ""), bool(r.get("conflict")), list(r.get("ran") or []))
        if res.conflict:
            res.force_does = ("Puts back what the administrator helper kept of the system files as they were before this "
                              "fix, over what was changed in them since.")
        return res


def planned_as_root(request: str, args: dict) -> list[str]:
    """What the helper will run for this change (helper.planned), for the dry run."""
    from . import helper
    return helper.planned(request, args, os.path.realpath(os.path.expanduser("~")))


@action
class RootClear(Action):
    """Deleting as root (old crash dumps, journal files). Irreversible, confirmed separately."""
    kind = "root-clear"
    reversible = False
    destructive = True
    needs_root = True
    phase = 2

    def __init__(self, request: str, args: dict, text: str):
        self.request, self.args, self.text = request, args, text

    def describe(self) -> str:
        return self.text

    def commands(self) -> list[str]:
        return planned_as_root(self.request, self.args)

    def apply(self, ctx: FixContext) -> dict:
        r = _call(ctx, self.request, self.args)
        done = f"{r['deleted']} files deleted" if "deleted" in r else f"{r.get('freed', '0B')} freed" if "freed" in r else "done"
        if r.get("emptied"):
            done = f"{r['emptied']} emptied, {done}"
        return {"kind": self.kind, "text": f"{self.text}: {done}", "ran": list(r.get("ran") or [])}

    @staticmethod
    def revert(record: dict, ctx: FixContext, force: bool = False) -> RevertResult:
        return RevertResult(False, "Deleted files can't be restored")
