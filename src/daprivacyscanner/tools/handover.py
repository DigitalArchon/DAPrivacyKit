"""Before you hand over a drive (docs/TECHNICAL.md, Tools): what a USB stick, SD card or external disk carries
besides the files on it, cleaned before it is given to someone.

- Only drives the kernel reports as removable or external (blockdev's `removable`: RM, a USB or
  FireWire transport, hot-pluggable other than SATA), mounted, chosen by their mount point from the
  list this module makes; never the system's or the home's filesystem, never a read-only one.
- The residue is found by exact names, never patterns deleted recursively: trash folders
  (.Trash-UID at the top, .Trash/UID, .Trashes, $RECYCLE.BIN, RECYCLER), thumbnails (.sh_thumbnails,
  .thumbnails, Thumbs.db), folder view settings (Dolphin's .directory, macOS's .DS_Store), macOS
  metadata (AppleDouble ._ files, checked by their magic number; .Spotlight-V100, .fseventsd...),
  Windows' System Volume Information, and lock or owner files that name the user (LibreOffice's
  .~lock.NAME#, Office's ~$NAME). The walk stays on the drive's filesystem and follows no links; what it couldn't
  look into is listed, never passed over. A drive with more on it than one look takes is gone on with from there (Rest).
- The plan lists every file it would delete (DeleteFiles: each a regular file inside its group's
  folder, and still the one that was listed), and deleting needs the user's confirmation. It is a tool, not a fix: nothing goes in
  History.
- Rule 8: the page says plainly that deleting doesn't erase. On flash storage, deleted files (these,
  and whatever was deleted from the drive before) usually stay recoverable with free tools: what
  protects them is encrypting the drive, or erasing all of it (Retire a drive)."""

from __future__ import annotations

import os
import re
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from .. import blockdev, trees
from ..fix import DeleteFiles, FixContext
from ..host import Host, Unreadable, unescape_mount

WALK_LIMIT = 200_000
WALK_TIME = 45.0                # seconds a drive is looked through, before what was found so far is shown
WALK_LEAST = 5.0                # and those the first of it has at the least, however long listing its folder took
LIST_LIMIT = 5_000              # paths listed per group (the rest are counted)
LIST_UNREAD = 50                # and of what couldn't be looked into
APPLEDOUBLE_MAGIC = b"\x00\x05\x16\x07"
LOST_FOUND = "lost+found"       # at an ext drive's top: where a disk check puts what it recovered, root's own
SYSTEM_MOUNTS = frozenset({"/", "/home", "/boot", "/boot/efi", "/efi", "/usr", "/var", "/tmp"})

GROUPS = {
    "own_trash": ("Your trash on this drive",
                  "Files you deleted from this drive in the file manager: they are still on it, whole, in its trash folder."),
    "other_trash": ("Trash from other computers or accounts",
                    "Files deleted on another computer or by another account (macOS, Windows, other Linux users), kept "
                    "whole in their trash folders."),
    "thumbnails": ("Thumbnails",
                   "Small copies of pictures and videos made when someone browsed the drive, often including ones "
                   "deleted since."),
    "views": ("Folder view settings",
              "Dolphin's .directory and macOS's .DS_Store files: how folders were shown, and for .DS_Store the names of "
              "files in them, deleted ones included."),
    "mac": ("macOS file metadata",
            "AppleDouble (._) files carry a file's extra attributes, such as the address it was downloaded from; "
            "Spotlight's index and the file-system event log list what was on the drive."),
    "windows": ("Windows system folder",
                "System Volume Information: Windows' index and restore data for the drive; Windows makes it again "
                "when the drive is next plugged in."),
    "owners": ("Lock and owner files",
               "Left by office programs that didn't close cleanly: they hold your user name and the computer's name."),
}

# folders deleted whole, at the drive's top only
TOP_FOLDERS = {".Trashes": "other_trash", "$RECYCLE.BIN": "other_trash", "RECYCLER": "other_trash",
               ".Spotlight-V100": "mac", ".fseventsd": "mac", ".TemporaryItems": "mac",
               ".DocumentRevisions-V100": "mac", "System Volume Information": "windows"}
TRASH_UID = re.compile(r"^\.Trash-(\d+)$")
# folders deleted whole, wherever they are
ANY_FOLDERS = {".sh_thumbnails": "thumbnails", ".thumbnails": "thumbnails"}
# single files, wherever they are
ANY_FILES = {".directory": "views", ".DS_Store": "views", "Thumbs.db": "thumbnails", "ehthumbs.db": "thumbnails",
             "ehthumbs_vista.db": "thumbnails"}
TOP_FILES = {".apdisk": "mac"}
LIBREOFFICE_LOCK = re.compile(r"^\.~lock\..+#$")
OFFICE_OWNER = re.compile(r"^~\$.+\.(docx?|docm|xlsx?|xlsm|pptx?|pptm|odt|ods|odp)$", re.I)
# files Remove metadata can show (photos, video, documents)
MEDIA = re.compile(r"\.(jpe?g|heic|heif|png|tiff?|webp|dng|cr2|nef|arw|mp4|mov|m4v|avi|mkv|pdf|docx|xlsx|pptx|odt|ods|"
                   r"odp|mp3|m4a|flac|ogg)$", re.I)


class Refused(Exception):
    pass


@dataclass
class Drive:
    mount: str
    device: str
    fstype: str
    label: str
    transport: str
    readonly: bool = False
    blocked: str = ""

    def to_dict(self) -> dict:
        return {"mount": self.mount, "device": self.device, "fstype": self.fstype, "label": self.label,
                "transport": self.transport, "readonly": self.readonly, "blocked": self.blocked}


def _mount_options(host: Host) -> dict[str, str]:
    try:
        text = host.read_sys("/proc/mounts") or ""
    except Exception:  # noqa: BLE001 - no mount table: options unknown
        text = ""
    out = {}
    for ln in text.splitlines():
        f = ln.split()
        if len(f) > 3:
            out[unescape_mount(f[1])] = f[3]
    return out


def drives(host: Host) -> list[Drive]:
    """Mounted filesystems on removable or external drives; Refused where they can't be listed."""
    try:
        devices = blockdev.read_devices(host)
    except blockdev.LsblkError as e:                    # "No removable drive is mounted" was said of it
        raise Refused(f"The drives of this computer couldn't be listed ({e}).") from None
    opts = _mount_options(host)
    home = str(host.home)
    out = []
    for mp, d in blockdev.mounted(devices):
        if not d.removable or d.is_image or mp in SYSTEM_MOUNTS:
            continue
        drv = Drive(mp, d.path, d.fstype or "", d.label or "", (blockdev.disk_of(d).transport or ""))
        drv.readonly = "ro" in (opts.get(mp, "").split(","))
        if home == mp or home.startswith(mp.rstrip("/") + "/"):
            drv.blocked = "Your home folder is on this drive."
        elif drv.readonly:
            drv.blocked = "It is mounted read-only, so nothing on it can be deleted."
        out.append(drv)
    return out


@dataclass
class Group:
    id: str
    folders: list[str] = field(default_factory=list)      # folders removed whole (relative to the drive)
    part: str = ""                                        # the one of them this look didn't see all of
    since: str = ""                                       # the one an earlier look had begun with: what that saw isn't listed
    shut: list[str] = field(default_factory=list)         # those of them with something that couldn't be looked into
    files: list[Path] = field(default_factory=list)       # every file to delete
    actions: list[DeleteFiles] = field(default_factory=list)
    bytes: int = 0

    def to_dict(self, top: Path) -> dict:
        title, text = GROUPS[self.id]
        rel = [str(f.relative_to(top)) for f in self.files[:LIST_LIMIT]]
        return {"id": self.id, "title": title, "text": text, "count": len(self.files), "bytes": self.bytes,
                "folders": self.folders, "part": self.part, "since": self.since, "shut": self.shut, "files": rel, "more": max(0, len(self.files) - LIST_LIMIT)}


@dataclass
class Rest:
    """Where a look at the drive ended before all of it was seen: the next one goes on from there. (To clean what was found and
    look again got no further on a drive whose own files are more than one look takes: the review of 43020bf's fixes.)"""
    folder: list[str]                   # the way from the drive's top to the folder that was being looked at
    name: str                           # the first name in it that wasn't, or
    within: Rest | None = None          # the folder deleted whole that was being gone through, and where in that
    drive: tuple = ()                   # which drive it was of (_which)


@dataclass
class Plan:
    drive: Drive
    top: Path
    groups: list[Group] = field(default_factory=list)
    media: list[str] = field(default_factory=list)          # files Remove metadata can show
    media_count: int = 0
    rest: Rest | None = None                                # more on the drive than was looked at
    begun: str = ""                                         # where this look went on from; "" from the start
    lost_found: bool = False                                # its lost+found is root's to look into
    unread: list[str] = field(default_factory=list)         # folders and files that couldn't be looked into
    in_use: list[str] = field(default_factory=list)         # programs holding a file this would delete
    ids: dict[str, tuple[int, int]] = field(default_factory=dict)   # each folder deleted from: (device, inode)
    which: tuple = ()                                       # the drive itself (_which)

    @property
    def truncated(self) -> bool:
        return self.rest is not None

    @property
    def actions(self) -> list[DeleteFiles]:
        return [a for g in self.groups for a in g.actions]

    def to_dict(self) -> dict:
        return {"drive": self.drive.to_dict(), "groups": [g.to_dict(self.top) for g in self.groups],
                "files": sum(len(g.files) for g in self.groups), "bytes": sum(g.bytes for g in self.groups),
                "media": self.media, "media_count": self.media_count, "truncated": self.truncated, "begun": self.begun,
                "lost_found": self.lost_found,
                "unreadable": self.unread[:LIST_UNREAD], "unreadable_count": len(self.unread),
                "in_use": self.in_use,
                "steps": [self._step(a) for a in self.actions]}

    def _step(self, a: DeleteFiles) -> str:
        if not a.files and a.root in {self.top / f for g in self.groups for f in (g.since, *g.shut) if f}:      # ("which holds no files" isn't known)
            return f"Remove {a.display_root} ({a.label}) if nothing is left in it, and the empty folders and links in it"
        return a.describe()


def find(host: Host, mount: str) -> Drive:
    """The drive mounted at `mount`, from the list (the page's choice is never trusted further)."""
    d = next((x for x in drives(host) if x.mount == mount), None)
    if d is None:
        raise Refused("That isn't a removable or external drive mounted now.")
    if d.blocked:
        raise Refused(d.blocked)
    return d


def _identity(folder: Path) -> tuple[int, int]:
    """(device, inode where the drive keeps it) of a real folder, never through a link: the same folder when deleting, or not."""
    st = os.stat(folder, follow_symlinks=False)
    if not stat.S_ISDIR(st.st_mode):
        raise OSError(f"{folder} isn't a folder")
    return st.st_dev, trees.number(st)


def _which(host: Host, d: Drive, top: Path) -> tuple:
    """What tells one drive from another mounted at the same place: a stick taken out and another put in gets the same device
    number again, and the top of a FAT one has no number of its own (0). So its UUID too (FAT has a short one), and its size."""
    r = host.run("lsblk", "-ndo", "UUID", d.device)
    return (*_identity(top), r.stdout.strip() if r.ok else "", d.fstype, d.label, os.statvfs(top).f_blocks)


def _same_folders(p: Plan) -> bool:
    for folder, ident in p.ids.items():
        try:
            if _identity(Path(folder)) != ident:
                return False
        except FileNotFoundError:
            continue                             # gone since: nothing in it to delete
        except OSError:
            return False
    return True


def _appledouble(name: str, dir_fd: int) -> bool | None:
    """Whether the file is macOS's, by its magic number; None where it can't be read."""
    try:
        return trees.begins(name, len(APPLEDOUBLE_MAGIC), dir_fd) == APPLEDOUBLE_MAGIC
    except OSError:
        return None


class _Enough(Exception):
    """More on the drive than is looked at (WALK_LIMIT, WALK_TIME)."""


def plan(host: Host, mount: str, on: Rest | None = None) -> Plan:
    """What cleaning the drive would delete now: every file, by group. Changes nothing. What couldn't be looked into is
    listed too: with a folder that can't be read, what is in it went unsaid, and the drive passed for clean (the review of
    43020bf). `on`: where an earlier look ended, to go on from. Each folder's own entries are looked at in the order of their
    names, then the folders in it in that order: everything before that place was seen."""
    drive = find(host, mount)
    top = host.sys_path(drive.mount)
    try:
        dev = os.stat(top, follow_symlinks=False).st_dev
        p = Plan(drive, top, begun="/".join([*on.folder, on.name]) if on else "", which=_which(host, drive, top))
        p.ids[str(top)] = _identity(top)
    except OSError as e:
        raise Refused(f"{drive.mount} can't be read: {e.strerror or e}") from None
    if on is not None and on.drive != p.which:                  # "Nothing more to clean" was said of a stick never looked at
        raise Refused(f"Another drive is at {drive.mount} than the one looked at before: look at the drive again.")
    groups: dict[str, Group] = {}
    looked, until = 0, time.monotonic() + WALK_TIME
    uid = str(host.uid)
    singles: dict[str, list[Path]] = {}
    begins: dict[Path, bytes] = {}                      # those listed for their first bytes, looked at again as each goes
    stats: dict[Path, os.stat_result] = {}              # each as it was when it was looked at: what the list is of

    def seen_before(way: list[str], n: str, at: Rest | None) -> bool:
        """Whether the entry `n` itself of the folder `way` was looked at last time, which ended `at` (what is in it: `to_go_into`)."""
        return at is not None and way == at.folder[:len(way)] and (len(way) < len(at.folder) or n < at.name)

    def to_go_into(fd: int, way: list[str], at: Rest | None) -> list[str]:
        """The folders in a folder on the way to where the last look ended, or in that one, that it hadn't gone into yet."""
        if at is None or way != at.folder[:len(way)]:
            return []
        there = len(way) == len(at.folder)
        try:
            with os.scandir(fd) as names:
                return [e.name for e in names if (e.name < at.name if there else e.name >= at.folder[len(way)])
                        and e.is_dir(follow_symlinks=False)]
        except OSError:
            return []                                           # `entries` says so

    def entries(fd: int, way: list[str], at: Rest | None) -> Iterator[tuple[str, os.stat_result]]:
        """What is in the folder open as `fd`, `way` there from the drive's top, with each one's own stat, one at a time: gathered
        first, all that was seen of the folder a look ended in was lost."""
        nonlocal looked, until
        try:
            names = sorted(os.listdir(fd))
        except OSError:
            p.unread.append("/".join(way) or ".")
            return
        for n in names:
            if seen_before(way, n, at):
                continue
            looked += at is None or n != at.name or way != at.folder    # the one gone on with isn't counted: there is always one more
            if looked == 1:                                     # nor is there none for time: a folder that takes longer to list than
                until = max(until, time.monotonic() + WALK_LEAST)       # a look has ended every look at the same place
            if looked > WALK_LIMIT or (looked and time.monotonic() > until):
                p.rest = Rest(way, n)
                raise _Enough
            try:
                st = os.stat(n, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            except OSError:
                p.unread.append("/".join([*way, n]))
                continue
            yield n, st

    def whole(fd: int, way: list[str], gid: str) -> None:
        """The folder `way`, the last of it in the folder open as `fd`: every file in it, however deep."""
        folder = top.joinpath(*way)
        files: list[Path] = []
        size, unread = 0, len(p.unread)
        at = on.within if on is not None and [*on.folder, on.name] == way else None

        def enter(sub: int, below: list[str]) -> list[str]:
            nonlocal size
            folders = to_go_into(sub, [*way, *below], at)
            for n, st in entries(sub, [*way, *below], at):
                if stat.S_ISDIR(st.st_mode):
                    folders.append(n)
                elif stat.S_ISREG(st.st_mode) and st.st_dev == dev:
                    files.append(f := folder.joinpath(*below, n))
                    stats[f] = st
                    size += st.st_size
            return sorted(folders, reverse=True)                # taken from the end
        full = False
        try:
            try:
                p.ids[str(folder)] = _identity(folder)
                missed = trees.descend(way[-1], enter, dev=dev, dir_fd=fd)
            except _Enough:
                missed, full = [], True
                p.rest = Rest(way[:-1], way[-1], within=p.rest)
        except OSError:                                         # another account's, say
            p.unread.append("/".join(way))
            return
        p.unread += ["/".join([*way, m]) for m in missed]
        if files or not full:                                   # (ended before its first file: nothing of it to show yet)
            g = groups.setdefault(gid, Group(gid))
            g.folders.append("/".join(way))
            g.part = g.folders[-1] if full else g.part
            g.since = g.folders[-1] if at is not None else g.since
            if len(p.unread) > unread:
                g.shut.append(g.folders[-1])
            g.files += files
            g.bytes += size
            # the folder itself, and the links and empty folders in it, once all of it was seen: what is past this look's end
            # wasn't, and went with the part that was
            g.actions.append(DeleteFiles(folder, files, GROUPS[gid][0].lower(), f"{drive.mount}/{'/'.join(way)}",
                                         prune=True, remove_root=not full, looked=stats))
        if full:
            raise _Enough

    def shared_trash(fd: int, way: list[str]) -> list[str]:
        """.Trash at the top: one folder per user inside."""
        for n, st in entries(fd, way, on):
            if n.isdigit() and stat.S_ISDIR(st.st_mode) and st.st_dev == dev:
                whole(fd, [*way, n], "own_trash" if n == uid else "other_trash")
        return []

    def whole_of(way: list[str], n: str) -> str | None:
        """The group of the folder `n`, when it is one that is deleted whole."""
        m = TRASH_UID.match(n)
        gid = (("own_trash" if m.group(1) == uid else "other_trash") if m else TOP_FOLDERS.get(n)) if not way else None
        return gid or ANY_FOLDERS.get(n)

    def roots_own(fd: int, way: list[str], n: str) -> bool:
        return not way and n == LOST_FOUND and not os.access(n, os.R_OK | os.X_OK, dir_fd=fd)

    def enter(fd: int, way: list[str]) -> list[str]:
        if way == [".Trash"]:
            return shared_trash(fd, way)
        # (one deleted whole was gone through where its name came: never as one of the user's)
        folders = [n for n in to_go_into(fd, way, on) if whole_of(way, n) is None and not roots_own(fd, way, n)]
        for n, st in entries(fd, way, on):
            path = top.joinpath(*way, n)
            if stat.S_ISDIR(st.st_mode):
                if st.st_dev != dev:                            # something else mounted there
                    continue
                if roots_own(fd, way, n):
                    p.lost_found = True                         # said for what it is: every ext4 drive has one
                    continue
                gid = whole_of(way, n)
                if gid is not None:
                    whole(fd, [*way, n], gid)
                else:
                    folders.append(n)
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            gid = ANY_FILES.get(n) or (TOP_FILES.get(n) if not way else None)
            if gid is None and (LIBREOFFICE_LOCK.match(n) or (OFFICE_OWNER.match(n) and st.st_size < 4096)):
                gid = "owners"
            if gid is None and n.startswith("._"):
                ours = _appledouble(n, fd)
                if ours is None:
                    p.unread.append("/".join([*way, n]))
                gid = "mac" if ours else None
                if ours:
                    begins[path] = APPLEDOUBLE_MAGIC
            if gid is not None:
                singles.setdefault(gid, []).append(path)
                stats[path] = st
                g = groups.setdefault(gid, Group(gid))
                g.files.append(path)
                g.bytes += st.st_size
            elif MEDIA.search(n):
                p.media_count += 1
                if len(p.media) < 50:
                    p.media.append(str(path))
        return sorted(folders, reverse=True)

    try:
        p.unread += trees.descend(top, enter, dev=dev)
    except _Enough:
        pass                                                    # p.rest says where
    except OSError as e:
        raise Refused(f"{drive.mount} can't be read: {e.strerror or e}") from None
    for gid, files in singles.items():
        groups[gid].actions.append(DeleteFiles(top, files, GROUPS[gid][0].lower(), drive.mount, prune=False,
                                               looked=stats, begins=begins))
    p.groups = [groups[g] for g in GROUPS if g in groups]          # in GROUPS' order
    if p.rest is not None:
        p.rest.drive = p.which
    p.in_use = _in_use(host, p)
    return p


def _in_use(host: Host, p: Plan) -> list[str]:
    """Programs of the user's holding a file (or working directory) this would delete."""
    from ..checks._util import open_files
    targets = {os.path.realpath(f) for g in p.groups for f in g.files}
    folders = [os.path.realpath(p.top / f).rstrip("/") + "/" for g in p.groups for f in g.folders]
    if not targets and not folders:
        return []
    return sorted({name for name, paths in open_files(host)
                   if any(x in targets or any(x.startswith(f) or x + "/" == f for f in folders) for x in paths)})


@dataclass
class Done:
    deleted: int = 0
    skipped: int = 0
    lines: list[str] = field(default_factory=list)
    left: list[str] = field(default_factory=list)       # folders that were to go whole, and are still there

    def to_dict(self) -> dict:
        return {"deleted": self.deleted, "skipped": self.skipped, "lines": self.lines, "left": self.left}


def _holds_more(a: DeleteFiles) -> bool:
    """Whether there are files in the folder that aren't in the list."""
    from ..checks._util import files_under
    try:
        return bool({*files_under(a.root, len(a.files) + 1)[0]} - {*a.files})
    except Unreadable:
        return True


def clean(host: Host, p: Plan) -> Done:
    """Deletes what the plan lists (each file checked again by DeleteFiles), then syncs."""
    drive = find(host, p.drive.mount)               # still the same, still mounted, still allowed
    try:
        same = _which(host, drive, p.top) == p.which and _same_folders(p)
    except OSError:
        same = False
    if not same:                                    # another drive mounted there, or a folder replaced by a link
        raise Refused("The drive or its folders changed since the list was made: look at the drive again.")
    changed = [w for a in p.actions if (w := a.outdated(host))]
    if changed:                                     # a file of the user's own by now, where macOS's was
        raise Refused(" ".join(changed) + " Nothing was deleted: look at the drive again.")
    busy = _in_use(host, p)
    if busy:
        raise Refused(f"Close {', '.join(busy)} first: {'it is' if len(busy) == 1 else 'they are'} using files "
                      "that would be deleted.")
    ctx = FixContext(host, Path(os.devnull))        # DeleteFiles keeps no backups
    out = Done()
    begun = {p.top / g.since for g in p.groups if g.since}
    whole = [a for a in p.actions if a.remove_root]
    for a in p.actions:
        if a.root in begun and a.remove_root and _holds_more(a):       # what an earlier list had of it wasn't deleted
            a.remove_root = False
            out.lines.append(f"{a.display_root} stays: what was listed of it before is still in it")
        rec = a.apply(ctx)
        out.deleted += rec["deleted"]
        out.skipped += rec["skipped"]
        out.lines.append(rec["text"])
    out.left = [a.display_root for a in whole if os.path.lexists(a.root)]
    os.sync()
    return out
