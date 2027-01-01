"""What the app remembers between scans, in $XDG_STATE_HOME/daprivacyscanner (0700):

- the baseline: each check's status and severity from the last scan (never evidence), so a new
  scan can say what is new, what was resolved and what changed; for an inventory (what starts at
  login), a salted hash of each entry's name, never the name, so the next scan can say which
  entries are new. A hash can't be turned back into a name, but a guessed name can be tested
  against it, as with hashed known_hosts;
- accepted findings: checks the user has marked as a risk they accept, with their note, so the
  report converges on what is still to be done;
- the last report itself, so the app opens on it instead of a blank page. It holds the
  evidence (counts, settings, paths: never secrets or file contents, as evidence never does),
  readable by the user only (0600), less what the app says it doesn't keep between runs
  (`strip_for_saving`): an inventory's entries (what starts at login, which the baseline keeps only as
  hashes, so the saved report mustn't hold the names beside them), saved networks' names, and the
  addresses and lookup names the online tests saw, wherever in a result they stand. Each stripped
  result carries a note saying so, and the report lists what was left out in `not_kept`. History can
  forget it.

All are JSON files written atomically, each read-modify-write under the state folder's lock (`locked`)."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import re
import tempfile
import time
from pathlib import Path

from .model import cut_text
from .paths import PathResolver

ACTIVE = ("fail", "warn")
UNCHECKED = ("unknown", "error")            # couldn't be checked: neither a problem nor resolved


def state_dir(paths: PathResolver) -> Path:
    return paths.state_home / "daprivacyscanner"


def _load(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError, OSError):
        return {}
    return data if isinstance(data, dict) else {}


UNREADABLE = ".unreadable-"        # a file that couldn't be read, kept aside under its name, this and the time


def _load_to_change(path: Path) -> dict:
    """A file's data for a change made under the lock. One that is there but can't be parsed is kept aside, renamed and
    never written over (accepted findings hold the user's own notes), and the change starts from nothing, as the undo
    log does: before, the next change saved itself over it, and every other accepted finding was gone without a word.
    One that can't be read at all (its permissions) raises: it isn't replaced either."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except ValueError:
        data = None
    if isinstance(data, dict):
        return data
    stamp, n = time.strftime("%Y%m%d-%H%M%S"), 0
    aside = path.with_name(f"{path.name}{UNREADABLE}{stamp}")
    while os.path.lexists(aside):
        n += 1
        aside = path.with_name(f"{path.name}{UNREADABLE}{stamp}-{n}")
    os.rename(path, aside)
    return {}


def kept_aside(path: Path) -> list[Path]:
    """The copies of `path` kept aside as unreadable (_load_to_change)."""
    try:
        return sorted(path.parent.glob(f"{path.name}{UNREADABLE}*"))
    except OSError:
        return []


LOCK_WAIT = 10.0                # seconds a read-modify-write waits for another's to finish (each takes milliseconds)


class Busy(TimeoutError):
    """The state folder's lock wasn't free within LOCK_WAIT seconds: nothing was read or written."""


@contextlib.contextmanager
def locked(directory: Path, wait: float | None = None):
    """One read-modify-write of a file in the state folder at a time: the window, a scheduled scan, the Outbox and
    a second window are separate processes, and one that saved what it had read before another's change lost that
    change (a History entry). An flock on a lock file of the folder's own, held until the file is saved; not
    re-entrant, so nothing slow, and no other lock, is taken inside it. Waited for `wait` (LOCK_WAIT) seconds at most,
    then Busy, before anything is read or written: the flock had no limit, and a process holding it that had stopped
    (a copy of the app frozen, a state folder on a share that had gone) held every fix and revert with it."""
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(directory / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        deadline = time.monotonic() + (LOCK_WAIT if wait is None else wait)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise Busy(errno.EAGAIN, "another copy of DA Privacy Kit (or its scheduled scan, or the Outbox) is "
                                             "changing what the app keeps: try again in a moment") from None
                time.sleep(0.05)
            except OSError as e:
                if e.errno not in (errno.ENOLCK, errno.EOPNOTSUPP):
                    raise                           # a filesystem without locks (some FUSE ones): as before, unlocked
                break
        yield
    finally:
        os.close(fd)


def write_json(path: Path, data: dict, own_folder: bool = True) -> None:
    """`data` as `path`, whole or not at all (a temporary file of this write's own, 0600, on the disk before it is
    renamed into place, and the folder after). `own_folder`: the folder is the app's own (its state or config
    folder), made and kept 0700; False for a folder of the user's (a Box's), which is left as it is."""
    if own_folder:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(path.parent, 0o700)
    # a temporary file of this write's own (0600): one name for every writer let two writing at once mix theirs, and
    # the file renamed into place could be cut short or hold both
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with open(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
            # on the disk before it replaces the old one: after a crash or a power cut the file is the old one or the
            # new one, never an empty one (a rename can reach the disk before the data it names)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
    # and the rename itself: the folder's entry
    try:
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:                                 # a filesystem that can't sync a folder (some FUSE ones): it is saved
        pass
    finally:
        os.close(dfd)


# ------------------------------------------------------------------ baseline

def item_hash(salt: str, item: str) -> str:
    import hashlib
    import hmac
    return hmac.new(bytes.fromhex(salt), item.encode("utf-8", "surrogateescape"), hashlib.sha256).hexdigest()[:16]


def snapshot(report: dict, salt: str | None = None, previous: dict | None = None) -> dict:
    """What is kept of a report: per check, its status, severity and kind, and for an inventory the
    hashes of its entries (with `salt`). No evidence. A check that couldn't be checked this time (a scan
    without administrator access, an online test not run) keeps what it was when last checked, a problem
    or a risk, as `last` (from `previous`): it isn't resolved, and it isn't new when it is found again. An inventory
    that wasn't read, or only in part (your crontab didn't answer), keeps the hashes of the last scan that read it whole
    beside its own (`whole`): nothing says those entries have gone. One that gave no entries at all keeps the last ones
    seen too. Only a scan that read it whole says what it holds, an empty one too."""
    salt = salt or os.urandom(16).hex()
    before = (previous or {}).get("results") or {}
    results = {}
    for cid, r in report.get("results", {}).items():
        results[cid] = {"status": r["status"], "severity": r["effective_severity"], "kind": r.get("kind", "finding")}
        if "items" in r or r.get("kind") == "info" and r["status"] in ("pass", "warn", "fail"):
            results[cid]["items"] = sorted(item_hash(salt, i) for i in r.get("items") or [])
        if r["status"] in UNCHECKED or r.get("partial"):
            if r.get("partial"):
                results[cid]["partial"] = True
            was = before.get(cid) or {} if salt == (previous or {}).get("salt") else {}
            whole = was.get("whole") if "whole" in was or not _read_whole(was) else was.get("items")
            if whole is not None:
                results[cid]["whole"] = whole
            if "items" not in results[cid] and "items" in was:
                results[cid]["items"] = was["items"]
        if r["status"] in UNCHECKED and cid in before:
            was = _when_checked(before[cid], (previous or {}).get("taken"))
            if _active(was):
                results[cid]["last"] = {k: was[k] for k in ("status", "severity", "taken") if k in was}
    return {"taken": report.get("started", time.time()), "salt": salt, "results": results}


def _read_whole(r: dict) -> bool:
    return r.get("status") not in UNCHECKED and not r.get("partial")


def _known(r: dict) -> set[str] | None:
    """The hashes an inventory's entries are compared with; None: it was never read."""
    return {*r.get("items", ()), *r.get("whole", ())} if "items" in r or "whole" in r else None


def _active(r: dict) -> bool:
    return r.get("status") in ACTIVE and r.get("severity", 0) > 0


def _when_checked(r: dict, taken: float | None) -> dict:
    """A baseline's entry as of the last scan that could check it: itself (as of `taken`), or what it carried
    over the scans that couldn't."""
    if r.get("status") in UNCHECKED:
        return r.get("last") or r
    return {**r, "taken": taken}


def diff(previous: dict | None, current: dict) -> dict | None:
    """Findings and hygiene items new since `previous`, resolved since, and those whose severity
    changed; those that were a problem when last checked and couldn't be checked this time (`unchecked`,
    each with what it was and when: never resolved, which only a scan that checked them can say); and an
    inventory's entries that are new (`new_items`, by check, named as in the current report: the previous
    scan's names were never kept). `read_first`: the checks of those that no scan before had read whole:
    an entry may have been there all along, where they couldn't look. None without a previous scan."""
    if not previous or "results" not in previous:
        return None
    now = snapshot(current)["results"]
    before = {cid: _when_checked(r, previous.get("taken")) for cid, r in previous["results"].items()}
    checked = {cid: r for cid, r in now.items() if r["status"] not in UNCHECKED}

    new = sorted(cid for cid, r in now.items() if _active(r) and not (cid in before and _active(before[cid])))
    resolved = sorted(cid for cid, r in before.items() if _active(r) and cid in checked and not _active(checked[cid]))
    unchecked = [{"id": cid, "status": r["status"], "severity": r["severity"], "checked": r.get("taken")}
                 for cid, r in sorted(before.items()) if _active(r) and cid in now and cid not in checked]
    changed = [{"id": cid, "from": before[cid]["severity"], "to": r["severity"], "was": before[cid]["status"],
                "now": r["status"]}
               for cid, r in sorted(now.items()) if _active(r) and cid in before and _active(before[cid])
               and before[cid]["severity"] != r["severity"]]
    new_items, read_first = {}, []
    salt = previous.get("salt")
    for cid, r in current.get("results", {}).items():
        was = previous["results"].get(cid, {})
        known = _known(was)
        if salt and known is not None and r.get("items"):
            fresh = [i for i in r["items"] if item_hash(salt, i) not in known]
            if fresh:
                new_items[cid] = fresh
                if not _read_whole(was) and "whole" not in was:         # (whether or not this one did: it can be the first to read a part)
                    read_first.append(cid)
    return {"previous": previous.get("taken"), "new": new, "resolved": resolved, "unchecked": unchecked,
            "changed": changed, "new_items": new_items, "read_first": read_first}


class Baseline:
    def __init__(self, paths: PathResolver):
        self.file = state_dir(paths) / "last-scan.json"

    def load(self) -> dict | None:
        data = _load(self.file)
        return data or None

    def record(self, report: dict) -> dict | None:
        """Compares the report with the last one and stores it as the new baseline. Returns the
        differences (None on the first scan)."""
        with locked(self.file.parent):
            previous = self.load()
            changes = diff(previous, report)
            write_json(self.file, snapshot(report, (previous or {}).get("salt"), previous))
        return changes


# evidence that says where this computer has been: the online tests' addresses and lookup names, and saved Wi-Fi
# networks named by their checks (a café's, an airport's), shown on the page, never saved; label -> what it is
NOT_KEPT_LABELS = {"Public IPv4 address websites see": "addresses", "Public IPv6 address websites see": "addresses",
                   "Websites see you as": "addresses", "Looks like telemetry": "addresses", "Answered with": "addresses",
                   "Hidden network": "network names", "Open network that reconnects by itself": "network names",
                   "Saved Wi-Fi network": "network names"}
NOT_KEPT_VALUE = "not kept between runs: scan or run the test again to see it"
ADDRESS_NOT_KEPT = "[address not kept]"
NOT_KEPT_NOTE = "Not kept between runs"
# saved networks' names as versions before 0.1.0b14 wrote them into the saved report: what a fix changed back
# (NmSet.changed_back), and a connection of netplan's (netplan-<interface>-<network>)
_OLD_CHANGED_BACK = re.compile(r"^.*(: (?:connection|802-11-wireless|ipv4|ipv6)\.[\w-]+ is .* again \(the fix set .*\))$", re.S)
_OLD_NETPLAN = re.compile(r"\bnetplan-(\w+)-.*?(?= is set up by netplan)", re.S)
# and its MAC address setting's rows, with the network's name as the label (0.1.0b1 to b5; the values it could have)
_OLD_MAC_ROW = re.compile(r"default|preserve|permanent|random|stable|stable-ssid|([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")
# and the title of the hidden networks' guide's fix, in History and in the saved report both
_OLD_HIDDEN_TITLE = re.compile(r"^.*: stop probing for it$", re.S)


def title_kept(check_id: str, title):
    """A fix's title as History and the saved report keep it, and a redacted export gives it: without the network's
    name one from before 0.1.0b14 holds."""
    if check_id == "net.hidden_ssid" and isinstance(title, str) and _OLD_HIDDEN_TITLE.match(title):
        from .checks.guides.network import HIDDEN_KEPT
        return HIDDEN_KEPT
    return title


def undone_kept(u: dict) -> dict:
    """A fix undone since (UndoLog.undone) without the saved networks' names it is shown with: what the saved report
    keeps and a redacted export gives. Its own nameless words when it has them, else an older version's converted:
    never the names looked for in the shown ones, where a short one, or one of a network forgotten since, was missed."""
    out = {k: v for k, v in u.items() if k != "changed_back_kept"}
    if "title" in u:
        out["title"] = title_kept(str(u.get("check_id")), u["title"])
    out["changed_back"] = [_OLD_CHANGED_BACK.sub(r"Saved connection\1", t)
                           for t in u.get("changed_back_kept") or u.get("changed_back") or []]
    return out


def _without_addresses(r: dict) -> bool:
    """An online test's result with the addresses in its words taken out, wherever they stand (a summary that says which
    two addresses disagree, a command to run with this computer's own): whether there were any. Evidence stays as long as
    evidence can be: the words that stand for an address can be longer than it, and the guide is built from it again."""
    from .report import replace_addresses
    found = False

    def clean(text):
        nonlocal found
        out = replace_addresses(text, ADDRESS_NOT_KEPT, ADDRESS_NOT_KEPT) if isinstance(text, str) else text
        found |= out != text
        return out
    for holder, keys in [(r, ("summary", "error", "no_fix", "severity_reason")),
                         *((e, ("label", "value")) for e in r.get("evidence") or []),
                         *((n, ("title", "text")) for n in r.get("notes") or [])]:
        for k in keys:
            if k in holder:
                holder[k] = clean(holder[k])
    for e in r.get("evidence") or []:
        e.update({k: cut_text(e[k]) for k in ("label", "value") if isinstance(e.get(k), str)})
    return found


def strip_for_saving(report: dict) -> dict:
    """The report as the last report keeps it: without an inventory's entries (`items`, and the evidence that
    names them, or a file of theirs that couldn't be read: how many is in the note beside them), and without the online
    tests' addresses and lookup names or saved Wi-Fi networks' names
    (NOT_KEPT_LABELS, their values replaced; an online test's addresses wherever its words hold one). Each result
    stripped gets a note saying so; `not_kept` lists what was left out, for the page. Done again on what is saved
    already it changes nothing, unless an older version left something in."""
    from .checks import load_all
    from .checks._util import UNREAD_LABEL
    from .checks.online import OnlineCheck
    online = {cid for cid, c in load_all().items() if isinstance(c, type) and issubclass(c, OnlineCheck)}
    inventories = {cid for cid, c in load_all().items() if getattr(c, "inventory", False)}
    out = json.loads(json.dumps({k: v for k, v in report.items() if k != "restored"}))
    not_kept: list[str] = list(out.get("not_kept") or [])
    for cid, r in out.get("results", {}).items():
        stripped = False
        items = set(r.pop("items", None) or [])
        # by the check, not by its entries: a report saved already has none left to tell by
        left_out = items | {UNREAD_LABEL} if cid in inventories else items
        if items or any(e.get("label") in left_out for e in r.get("evidence", [])):
            r["evidence"] = [e for e in r.get("evidence", []) if e.get("label") not in left_out]
            stripped = True
            if f"the entries of {cid}" not in not_kept:
                not_kept.append(f"the entries of {cid}")
        for e in r.get("evidence", []):
            if cid == "net.mac_permanent" and e.get("label") not in ("Default for Wi-Fi", "Saved Wi-Fi network") \
                    and _OLD_MAC_ROW.fullmatch(str(e.get("value"))):
                e["label"] = "Saved Wi-Fi network"
            if e.get("label") in NOT_KEPT_LABELS and e.get("value") not in (None, "", NOT_KEPT_VALUE):
                e["value"] = NOT_KEPT_VALUE
                stripped = True
                what = (f"the addresses {cid} saw" if NOT_KEPT_LABELS[e["label"]] == "addresses"
                        else f"the network names {cid} listed")
                if what not in not_kept:
                    not_kept.append(what)
        if cid in online and _without_addresses(r):
            stripped = True
            if f"the addresses {cid} saw" not in not_kept:
                not_kept.append(f"the addresses {cid} saw")
        if isinstance(r.get("no_fix"), str):
            r["no_fix"] = _OLD_NETPLAN.sub(r"The saved connection of \1", r["no_fix"])
        if stripped and not any(n.get("title") == NOT_KEPT_NOTE for n in r.get("notes") or []):
            r.setdefault("notes", []).append({"kind": "limitation", "title": NOT_KEPT_NOTE,
                                              "text": "What this listed (names and addresses) is shown while the app "
                                                      "runs and never saved: scan again to see it."})
    if out.get("undone"):
        out["undone"] = [undone_kept(u) for u in out["undone"]]
    changes = out.get("changes")
    if isinstance(changes, dict) and changes.get("new_items"):
        changes["new_items"] = {}
    if not_kept:
        out["not_kept"] = not_kept
    return out


class LastReport:
    """The whole last report, for the next start, less what isn't kept between runs (`strip_for_saving`).
    `load` drops results of checks that are no longer in the catalogue (`known`) and marks the report as
    restored. Written and deleted under the state folder's lock, as the rest of what it holds."""

    CLEAN_WAIT = 1.0            # seconds `load` waits for the lock to clean the file: what it returns is clean anyway

    def __init__(self, paths: PathResolver):
        self.file = state_dir(paths) / "last-report.json"

    def save(self, report: dict) -> None:
        kept = strip_for_saving(report)
        with locked(self.file.parent):
            write_json(self.file, kept)

    def _read(self) -> tuple[dict, dict] | None:
        """The report as it is on the disk, and as it is kept (strip_for_saving); None without one."""
        data = _load(self.file)
        if not isinstance(data.get("results"), dict) or not isinstance(data.get("context"), dict):
            return None
        try:
            return data, strip_for_saving(data)
        except (AttributeError, KeyError, TypeError):       # not a report as the app writes it
            return None

    def load(self, known: set[str] | None = None) -> dict | None:
        found = self._read()
        if found is not None and found[0] != found[1]:
            # a report an older version saved with names or addresses in it: taken out, on the disk too. Read again
            # under the lock: one saved meanwhile (a scheduled scan's) is the report now, and one forgotten stays gone
            try:
                with locked(self.file.parent, self.CLEAN_WAIT):
                    found = self._read()
                    if found is not None and found[0] != found[1]:
                        write_json(self.file, found[1])
            except OSError:
                pass                                # shown without them all the same
        if found is None:
            return None
        data = found[1]
        if known is not None:
            data["results"] = {k: v for k, v in data["results"].items() if k in known}
            data["modifiers"] = {k: v for k, v in (data.get("modifiers") or {}).items() if k in known}
        return {**data, "restored": True}


def forget_scans(paths: PathResolver) -> int:
    """Deletes the saved report and the baseline. Returns how many files went."""
    gone = 0
    with locked(state_dir(paths)):
        for f in (LastReport(paths).file, Baseline(paths).file):
            try:
                f.unlink()
                gone += 1
            except FileNotFoundError:
                pass
    return gone


# ------------------------------------------------------------------ accepted findings
# An accepted finding is hidden: not listed (except under Accepted), not counted, not notified
# about. It is shown again by itself when its severity rises above what it was when accepted
# (the machine changed, or the app rates it higher now), with a note saying why, until the user
# accepts it again at the new severity or un-accepts it. The page applies the same rule.

class Accepted:
    def __init__(self, paths: PathResolver):
        self.file = state_dir(paths) / "accepted.json"

    def all(self) -> dict[str, dict]:
        return {k: v for k, v in _load(self.file).items() if isinstance(v, dict)}

    def damaged(self, display=str) -> str:
        """What the page says when the file couldn't be read: it is unreadable now, or copies were kept aside; ""."""
        try:
            data = json.loads(self.file.read_text(encoding="utf-8"))
            unreadable = not isinstance(data, dict)
        except FileNotFoundError:
            unreadable = False
        except (ValueError, OSError):
            unreadable = True
        said = []
        if unreadable:
            said.append(f"The list of findings you accepted, {display(self.file)}, can't be read, so they are shown "
                        "again. It is kept as it is: accepting a finding starts a new list beside it.")
        kept = kept_aside(self.file)
        if kept:
            said.append(f"The list of findings you accepted couldn't be read, so it was kept aside "
                        f"({', '.join(display(k) for k in kept)}): only what you accepted since is hidden.")
        return " ".join(said)

    def set(self, check_id: str, accept: bool, note: str = "", severity: int | None = None,
            reason: str = "") -> dict[str, dict]:
        """Accepts (or un-accepts) a finding at its severity now, and what decided that severity. Raises OSError when
        the list is there but can't be read: it is never written over then."""
        with locked(self.file.parent):
            data = {k: v for k, v in _load_to_change(self.file).items() if isinstance(v, dict)}
            if accept:
                data[check_id] = {"note": note.strip()[:300], "when": time.time(), "severity": severity,
                                  "severity_reason": reason}
            else:
                data.pop(check_id, None)
            write_json(self.file, data)
        return data


def resurfaced(record: dict | None, severity: int) -> bool:
    """An accepted finding whose severity rose above the one it was accepted at."""
    if not record:
        return False
    return isinstance(record.get("severity"), int) and severity > record["severity"]


def hidden(accepted: dict, check_id: str, result: dict) -> bool:
    """A finding the user accepted that stays hidden (its severity hasn't risen since)."""
    return check_id in accepted and not resurfaced(accepted[check_id], result.get("effective_severity", 0))


def why_resurfaced(record: dict, result: dict) -> str:
    """Why an accepted finding is shown again, in words."""
    when = time.strftime("%d %b %Y", time.localtime(record.get("when", 0)))
    then, now = record.get("severity_reason") or "", result.get("severity_reason") or ""
    text = (f"Shown again automatically: its severity rose from {record['severity']} to "
            f"{result['effective_severity']} since you accepted it on {when}")
    if then != now:
        return text + f" (then: {then or 'its base severity'}; now: {now or 'its base severity'})."
    return text + " (the app rates it higher now than when you accepted it)."
