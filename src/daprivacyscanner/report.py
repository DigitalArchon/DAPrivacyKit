"""Exporting a report: as text or JSON, optionally redacted (hostname, account names, your
name, saved network names wherever they appear, addresses, paths under your home) so it can be shared when asking for help.
`export_all` adds everything else the app keeps (accepted findings, and every change in History with
what it was before and how to undo it by hand), for the user to keep as a backup."""

from __future__ import annotations

import errno
import ipaddress
import json
import os
import re
import shlex
import stat
import time
from bisect import bisect_left
from functools import lru_cache, wraps
from itertools import islice
from pathlib import Path
from typing import Any, Callable, Iterable, TypeVar, cast

from . import trees
from .catalogue import Catalogue, default_path
from .history import NOT_KEPT_LABELS, NOT_KEPT_VALUE, undone_kept
from .host import Host, Unreadable, unescape_mount
from .model import STATUS_WORD, severity_text
from .remote import network_fs

# evidence labels whose values name networks, accounts or devices: replaced whole when redacting
# (saved networks' labels are history.NOT_KEPT_LABELS's: _names_network). The second line's are automatic login's
# (context.detect_autologin): the login of whoever is let in, which can be another account's, or too short to be
# looked for as a name. The fingerprint is checks.online.ADDED_ROOT_PRINT: antivirus programs and proxies make a
# certificate for each computer, so it would tell whose report it is
NAMED_LABELS = re.compile(r"^(?:(?:Accounts|Empty password|Name|"
                          r"VPN interfaces|Interfaces with a public IPv6 address|Hostname|Contains your name|"
                          r"Paired devices|Passwordless rule|That certificate's fingerprint \(SHA-256\)|"
                          r"SDDM \[Autologin\] User|Plasma Login \[Autologin\] User|LXDM autologin|"
                          r"LightDM \[.*\] autologin-user|openSUSE DISPLAYMANAGER_AUTOLOGIN)$|"
                          r"GDM (?:AutomaticLogin|TimedLogin)Enable \(|greetd \[initial_session\] user \(|"
                          r"Logs in at the login screen with no password|Session started by )")
# the same logins in a line of a login screen's settings, as History shows what a fix changed
_ACCOUNT_LINE = re.compile(r"(?<![\w-])((?:autologin-user|autologin|AutomaticLogin|TimedLogin|DISPLAYMANAGER_AUTOLOGIN|User)"
                           r"\s*=\s*\"?)(?!root\b)[^\s\"]+")
# the Bluetooth name a fix replaced, or its revert put back, in the command that did
_ALIAS_COMMAND = re.compile(r"\A(bluetoothctl system-alias )(?!OLDNAME\Z).+\Z", re.S)
MAC = re.compile(r"\b([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")
# a disk's or volume's UUID (luks-<UUID> device names, NetworkManager connections): one identifies the machine
UUID = re.compile(r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b")
# where drives are mounted: what follows is the drive's label ("Taxes 2024"), or the folder named for it
MOUNT_ROOTS = r"(?:/run/media/[^/\s]+|/media/[^/\s]+|/mnt)/"
# a text that is a mount point: spaces and all (" /" starts another path)
_WHOLE_MOUNT = re.compile(rf"({MOUNT_ROOTS})(?!\[drive\])[^/,;:()]*[^/\s,;:()](/(?:(?! /)[^,;:()])*)?")
# in a sentence: as far as a label can go, over spaces, a separator with no space after it ("Backup,Jones"), or a pair of brackets. Where
# in that it ends is _label_end's to say
_IN_A_LABEL = r"(?:[^/\s,;:()]|\([^()/\n]*\)|[,;:()](?=[^/\s,;:()]))+"
_LABEL_WORDS = re.compile(rf"(?:{_IN_A_LABEL})?(?: {_IN_A_LABEL})*")
_MOUNT = re.compile(rf"({MOUNT_ROOTS})(?!\[drive\])(?=[^/\s,;:()]|\([^()/\n]*\)|[,;:()][^/\s,;:()])")
# in evidence: a list of paths, a label that says what is in one ("Unencrypted volumes in /mnt/x/Jones, Bob"), and what the app adds after a path
_NEXT_PATH = re.compile(r"(, (?=~?/)|; [^/~;]* in (?=~?/))")
_IS_IN = re.compile(r"([^/~]* in )(~?/.*)", re.S)
_COUNTED = re.compile(r"(?: \([\d.,]+ (?:files?|items?|folders?|bytes|[kKMGT]?i?B)\))?(?: and (?:\d+ )?more)?\Z")
# remote.gone_note's: the only place a share that has gone is named
_GONE = re.compile(r"(~?/.+?) didn't answer within \d")
_DRIVES_ROOT = re.compile(MOUNT_ROOTS)
# What a text calls "[redacted]" itself, before anything was taken out of it (a folder can have that name, and what was in it was shared: the review of 844b762), has this in it
# while the Redactor works on it (_marks_apart). Unicode keeps the character for a program's own use: no name has it.
_ITS_OWN = "\ufdd0"
# (or in the root folder, or in one of the system's: _hidden_drive)
_BELOW = re.compile(rf"(?:{MOUNT_ROOTS}|(?<![\w.~\]-])(?:/\w+)?/)\[drive{_ITS_OWN}?\]/(?!\[(?:redacted|profile)\])")
# where a drive is, in what is a path from start to end: its label is all of the name, whatever is in it
_DRIVE = re.compile(rf"(?:{MOUNT_ROOTS}[^/]+(?=/|\Z)|/media/(?!(?:cdrom|dvd|floppy|usb)\d*\Z)[^/]+\Z)", re.S)
# anywhere else, what is a drive is what is known to be mounted there ("/srv/archive/Jones", "/data"), for the folders themselves say nothing of it; but not
# where the system mounts its own, whose names are the same on every computer
_SYSTEM_MOUNT = re.compile(r"""/(?:(?:bin|boot|dev|efi|etc|gnu|lib(?:32|64|x32|exec)?|nix|ostree|proc|run|sbin|snap|swap|sys|sysroot|usr|var/(?:cache|crash|db|log|spool|
    lib/(?:containerd|containers|docker|flatpak|incus|kubelet|libvirt|lxc|lxd|machines|portables|private|snapd|waydroid)))(?:/.*)?|
    home|media(?:/(?:cdrom|dvd|floppy|usb)\d*)?|mnt|opt|root|srv|tmp|var(?:/lib)?(?:/[^/]+)?|(?:.*/)?\.snapshots)?""", re.S | re.X)
# what is mounted in a program's folder under home and is no drive or vault of the user's
_PROGRAMS_OWN = frozenset({"fuse.portal", "fuse.gvfsd-fuse", "fuse.fuse-overlayfs", "fuse.snapfuse"})
# the labels of evidence that says where a drive is mounted (enc.removable_unencrypted, context.detect_fde and _vm), and the trash folder at the top of one
_MOUNTED_AT = re.compile(r".* is mounted at|Not encrypted|Folder shared with the host|Its encryption couldn't be read \(.*\)", re.S)
_DRIVES_TRASH = re.compile(r"(/.+?)/\.Trash(?:-\d+|/\d+)(?:/.*)?", re.S)
# a text that starts with one, and may go on: ", /" starts the next path, for no name has a "/" in it
_DRIVE_FIRST = re.compile(rf"\A({MOUNT_ROOTS})(?!\[drive\])[^/]+?(?=, /|/|\Z)", re.S)
# the folder there is named for the account that is logged in (udisks), or for the drive itself where all share it
_MEDIA_OWNER = re.compile(r"((?<![\w.-])/(?:run/media/(?=[^/\s\[])|media/(?=[^/\s\[]+/)))[^/\s,;:()'\"]+")
# folders with one for each account, by its login; in a copy of a system too ("/timeshift/snapshots/2026-12-01/localhost/home/jo")
_ACCOUNT_FOLDERS = (r"/(?:(?:var/)?home|(?:run/)?media|var/mail|var/spool/(?:mail|cron(?:/crontabs|/tabs)?)|"
                    r"var/lib/AccountsService/(?:users|icons)|var/lib/systemd/linger)/")
# a Firefox-family profile's folder: a random prefix of the install's and the profile's name, in words ("Firefox
# profile k3j9x2ab.work-acme") and in a path (~/.mozilla/firefox/<it>/prefs.js, its cache ~/.cache/mozilla/firefox/<it>,
# the forks' and Thunderbird's, Flatpak's and Snap's copies of them)
# A NUL cannot occur in a Linux pathname. Keep the replacement a single component
# during path parsing, then render the human-readable placeholder.
_PROFILE_COMPONENT = "\0"
_MARKS = re.compile(r"\[(redacted|drive|profile)\]")


def _own(s: str) -> str:
    """A text or a name, with the marks it has itself told from the Redactor's."""
    return _MARKS.sub(rf"[\1{_ITS_OWN}]", s) if "[" in s else s


def _plain(s: str) -> str:
    """The same as it was."""
    return s.replace(_ITS_OWN, "")


# When a saved text has no structured profile name, its punctuation or spaces do not
# delimit the name. Keep only a recognized trailing install/closed annotation in prose.
FF_PROFILE = re.compile(r"( profile )[a-z0-9]{8}\..+?(?=(?:, (?:flatpak|snap)| closed\))?\Z)", re.S)
FF_PROFILE_PATH = re.compile(r"((?<![^/.])(?:mozilla/firefox|librewolf|waterfox|zen|floorp|thunderbird)/)"
                             r"[a-z0-9]{8}\.[^/]+")
# names a key file, keyring or wallet has when nobody chose one: left readable
DEFAULT_NAMES = frozenset({"login.keyring", "default.keyring", "Default_keyring.keyring", "user.keystore", "kdewallet.kwl",
                           "kdewallet.salt", "kdewallet", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk",
                           "id_ed25519_sk"})
# candidates only: each match is replaced only if it parses as an address (so a time like 14:26:05
# or a version like 1.2.3 stays as it is)
# A dot beside a number is a further part of it (a version, 1.2.3.4.5: no address) only with a digit on its other side;
# otherwise it is the sentence's ("Only used at 203.0.113.9.", which stayed readable). In the same way a colon after an
# IPv6 address, or one between a letter and it ("DNS:2001:db8::1"), is the sentence's, not the address's.
_QUAD = r"(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)"
_BEFORE_V6 = r"(?:(?<![0-9A-Za-z:])|(?<=[A-Za-z]:)(?=[0-9A-Fa-f]))"
_IPV4 = re.compile(r"(?<!\d)(?<!\d\.)" + _QUAD)
_IPV6 = re.compile(_BEFORE_V6 + r"(?:[0-9A-Fa-f]{0,4}:){2,8}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z:]|\.\d)")
_IPV6_QUAD = re.compile(_BEFORE_V6 + r"(?:[0-9A-Fa-f]{0,4}:){2,7}" + _QUAD)       # ::ffff:203.0.113.9


def replace_addresses(text: str, v4: str, v6: str) -> str:
    """IP addresses in `text` replaced by `v4` / `v6`, except loopback and unspecified ones
    (127.0.0.1, 0.0.0.0, ::1, ::), which say nothing about the machine."""
    def sub(m: re.Match, cls, repl: str) -> str:
        whole = m.group(0)
        for candidate in (whole, whole.removesuffix(":")):
            try:
                a = cls(candidate)
            except ValueError:
                continue
            a = getattr(a, "ipv4_mapped", None) or a
            return whole if a.is_loopback or a.is_unspecified else repl + whole[len(candidate):]
        return whole
    # the mixed form first, whole: its IPv4 part alone would leave the rest
    text = _IPV6_QUAD.sub(lambda m: sub(m, ipaddress.IPv6Address, v6), text)
    text = _IPV4.sub(lambda m: sub(m, ipaddress.IPv4Address, v4), text)
    return _IPV6.sub(lambda m: sub(m, ipaddress.IPv6Address, v6), text)


def _word(name: str) -> re.Pattern:
    """`name` as a whole word, any case: "user" matches in "user's", not in "users"."""
    return re.compile(rf"(?<![A-Za-z0-9]){re.escape(name)}(?![A-Za-z0-9])", re.I)


SHORT = 3                                        # letters a name has at least to be looked for as a word anywhere


def _quoted(name: str) -> re.Pattern:
    """A name too short for that ("qz", "jo", "is"), where a sentence quotes it, as every one that gives a name does
    (net.hostname_broadcast's: "The hostname 'qz' is announced"): taken out anywhere, it would take words with it."""
    return re.compile(rf"(?<=['\"“‘]){re.escape(name)}(?=['\"”’])", re.I)


def saved_network_names(host: Host) -> list[str]:
    """Names of NetworkManager's saved connections (usually Wi-Fi network names): some checks
    show them as evidence labels, and they say where the machine has been."""
    r = host.run("nmcli", "-g", "NAME", "connection", "show")
    if not r.ok:
        return []
    return [re.sub(r"\\(.)", r"\1", n) for n in r.stdout.splitlines() if n.strip() and n != "lo"]


def other_accounts(host: Host) -> list[str]:
    """The logins and full names of this computer's other people (/etc/passwd: the ids given to people), which a
    finding can name: who is logged in by itself, whose folder others can open, who is in a group."""
    from .checks._util import GENERIC_NAMES
    try:
        lines = (host.read_sys("/etc/passwd") or "").splitlines()
    except (OSError, Unreadable):
        return []
    names = []
    for f in (line.split(":") for line in lines):
        if len(f) >= 7 and f[2].isdigit() and 1000 <= int(f[2]) < 60000 and not f[6].endswith(("/nologin", "/false")):
            full = f[4].split(",")[0].strip()
            names += [f[0], full, *re.split(r"\s+", full), os.path.basename(f[5].rstrip("/"))]
    return [n for n in dict.fromkeys(names) if n and n.lower() not in GENERIC_NAMES]


# words that say what a volume is for, or what made it, and not whose it is: luks-…, vgmint-root, ubuntu--vg-ubuntu--lv, veracrypt1
_VOLUMES_WORDS = frozenset("""archive backup backups boot cache cr crypt cryptdata crypthome cryptlvm cryptroot cryptswap data disk dm drive enc encrypted external files
    log luks lv lvm media opt pool pv safe srv storage swap system tmp usb var vault veracrypt vg vgfedora vgkubuntu vgmint vgubuntu volume
    almalinux centos cl cs luksdata lukshome lukslvm luksroot lvdata lvhome lvroot lvswap neon ol opensuse part pop rhel rl rocky suse""".split())
# a disk's or a partition's own name (sda, sdab: no longer, "vdberg" is somebody), which Debian's and Ubuntu's installers call a volume after: sda3_crypt, nvme0n1p3_crypt
_DISKS_NAME = re.compile(r"(?:(?:sd|hd|vd|xvd)[a-z]{1,2}\d*|nvme\d+n\d+(?:p\d+)?|(?:mmcblk|md|dm-?)\d+(?:p\d+)?)(?![^\W_])")


def volume_names(host: Host) -> list[str]:
    """The names that encrypted and other mapped volumes are opened under (/dev/mapper/Taxes), of those open now and of crypttab's, where somebody chose one."""
    from .blockdev import dm_names
    from .checks._util import GENERIC_NAMES

    def words(name: str) -> set[str]:
        return {w for w in re.split(r"[\W\d_]+", _DISKS_NAME.sub("", name.lower())) if w}
    try:
        table = [line.split()[0] for line in (host.read_sys("/etc/crypttab") or "").split("\n") if line.split() and not line.lstrip().startswith("#")]
    except (OSError, Unreadable):
        table = []
    try:
        table += dm_names(host).values()
    except (OSError, Unreadable):
        pass
    return [n for n in dict.fromkeys(table) if not UUID.search(n) and not words(n) <= GENERIC_NAMES | _VOLUMES_WORDS]


@lru_cache(maxsize=1)
def _apps_words() -> frozenset[str]:
    """The words that the app's own texts use, by its catalogue (none where that can't be read)."""
    try:
        return frozenset(re.findall(r"[a-z]+", default_path().read_text(encoding="utf-8").lower()))
    except OSError:
        return frozenset()


def _where_a_volume_is(names: list[str]) -> re.Pattern:
    """These volumes' names where a volume is what is named: each is a word that the app uses itself ("private", "docker"), and taken out anywhere, it would
    take that with it. All the ways the checks and guides have: "/dev/mapper/private", "on encrypted private", "private (ext4)", "private: its key file is…"."""
    name = "(?:" + "|".join(map(re.escape, sorted(names, key=len, reverse=True))) + r")(?![\w-])"
    before = "|".join(map(re.escape, ("/dev/mapper/", "on encrypted ", "on unencrypted ", "encrypted (", "swap on ", "LUKS header of ", "TRIM through ", "TRIM stops at ", "refresh ",
                                      "the encrypted volume ", "the logical volume ", "a layer of the storage (",
                                      "luks-header-", "/etc/cryptsetup-keys.d/", "to the options (the fourth column) of ")))
    lists = "|".join(("TRIM is passed through ", "Whether TRIM passes through ", "Weak key derivation on "))
    return re.compile(rf"((?:{before})|(?:{lists})(?:[^\s,]+, )*){name}|\A{name}(?=\Z|: | \([^()]*\)(?:\Z|, (?:not )?encrypted)|, (?:not )?encrypted| is mounted at| keyslot )")


# what a check adds in brackets after a saved network's name: "Airport (Enhanced Open)", "Airport (permanent)"
_NETWORK_DETAIL = re.compile(r" \([^()]*\)$")


_COMPUTERS_NAME = ("Hostname", "Name")      # the evidence that gives it: on networks, and over Bluetooth


def _names_network(e: dict) -> bool:
    """Evidence whose value is a saved network's name, by its label: the same labels the saved report leaves out
    (history.NOT_KEPT_LABELS), so that one can't be kept from the disk and left in an export, or the other way round."""
    return NOT_KEPT_LABELS.get(str(e.get("label", ""))) == "network names"


# Paths under the home folder, redacted (Redactor.path):
# - in a folder of the user's own (Documents, Pictures, Desktop, a project's folder): everything after ~/ ("~/[redacted]"),
#   since every name there is one the user chose;
# - in a dot-folder (programs' settings, data and caches): its folders are kept, for what they say about which program
#   keeps what, up to the first name a person rather than a program chose (one with a space, or a character beyond
#   letters, digits and . _ + @ -, or anything in a trash folder's files), which goes with everything after it:
#   ~/.var/app/org.example.Notes/data/Client Jones/notes.txt -> ~/.var/app/org.example.Notes/data/[redacted].
PLAIN_PART = re.compile(r"^\.?[A-Za-z0-9][A-Za-z0-9._+@-]*$")
USER_CONTENT = re.compile(r"(?:^|/)(?:Trash|\.Trash-\d+|\.Trash/\d+)/(?:files|info|expunged)$")      # (a drive's own has the account's number)
# where a path in a sentence ends: a line's end, a bracket or a quote, a separator (":" ",", ";"), or the next path. A separator with a letter or a digit right after it is the
# name's ("Smith,Jones.pdf", which a shell needs no quotes for), but for a line's number, a mount's options and what a sandbox may do with it ("x:12", "a,upperdir=/b", "x:ro")
_SEPARATES = r"(?:[,;](?![\w%])|,(?=[\w.-]+=)|:(?![^\W\d]|%)|:(?=(?:ro|rw|create)(?!\w)))"
_PATH_END = re.compile(rf"[\n()\[\]{{}}\"`<>|]|{_SEPARATES}| (?=~/|/)")
# words a sentence goes on with after a path ("~/x.kdbx is readable by every account"), as written: lower-case, so a
# name in title case ("What Is Left") isn't cut at one. Only these: a word missing here leaves more of the sentence
# redacted, one too many leaves the rest of a name readable ("Holiday in Crete"). A word starting with "-" is a
# command's option ("--file ~/.config/kdeglobals --group General").
_STOP_WORDS = frozenset("""is isn't are aren't was wasn't were weren't has hasn't have haven't had hadn't holds keeps
    keep stays stay contains lists names says shows gets got can can't cannot could couldn't would wouldn't will won't
    should shouldn't may might must does doesn't do don't did didn't which that itself""".split())
_LINKING = frozenset("and or to into from in as than nor on at with".split())     # between two paths
_EXTENSION = re.compile(r"\.(?:(?=\d*[a-z])[a-z0-9]+|(?=\d*[A-Z])[A-Z0-9]+)$")          # ("Dr.Jones" and "v1.2" have none)
_BRACKETS = re.compile(r"\[[^\[\]/\n]{1,80}\]|\([^()/\n]{1,80}\)|\{[^{}/\n]{1,80}\}")
# and more of those a sentence goes on with after a drive, whose label is often said with nothing after it ("on /mnt/usb for now, not in the safe")
_SENTENCES = _STOP_WORDS | _LINKING | frozenset("""a an the this these those it its i we they he she you my your our their there here now then not no never
    nothing only also still already too again but so if when where while because since until before after by for about every each both all any some""".split())
_SHELLS = frozenset({"&&", "||", "|", ">", ">>", "<", "&"})
# a full stop in a name, not after it: "St. Mary's", "J. Jones", "Smith Inc. Backup"
_SHORTENED = re.compile(r"""(?:\A|[^\w])(?:St|Mt|Ft|Dr|Mr|Mrs|Ms|Mme|Prof|Rev|Hon|Sen|Gen|Col|Capt|Sgt|Lt|Jr|Sr|Inc|Ltd|Co|Corp|Bros|Assoc|Dept|Univ|No|Nr|Vol|Ave|
    Rd|Blvd|Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sept?|Oct|Nov|Dec|[^\W\d_a-z])\.\Z""", re.X)
# a small word in the middle of one: "Smith and Jones", "Photos of the House"
_IN_NAMES = _LINKING | {"a", "an", "the", "for", "by", "of", "&"}


def _a_names(word: str) -> bool:
    """Whether a word begins as a name does, and no word of a sentence of the app's, which are English: with a capital, or a letter that English has none of ("田中", "ʻŌlelo")."""
    return word[:1].isupper() or word[:1] > "\x7f" and word[:1].isalpha()


# those that are a sentence's as often, after a path ("~/x in Firefox", "~/x to Trash"), and a name's where a file's ending comes too ("Work in Paris.pdf", "Letters to Jones.pdf")
_PLACES = _LINKING - {"and"}


def _label_end(s: str, i: int, known: bool = False) -> int:
    """Where a drive's label ends in a sentence, which has it from s[i] on: at a separator, a full stop or a word the sentence goes on with (_SENTENCES).
    A "/" after all of its words is a folder's on the drive, so they are the label's ("/media/jo/my backup/jones").

    `known`: s[i] is after a drive the report itself names, and what is looked for is the rest of another one's label that begins the same ("Backup" is
    known, and a note is about "Backup 2024 Jones" or "backup-jones"). Mostly there is none, and what follows is the sentence's: "Kept on /mnt/backup.
    Nothing on it is encrypted yet" was shared without "Nothing". What is in brackets is its too (the filesystem), except where a folder follows it."""
    m = _LABEL_WORDS.match(s, i)
    end = m.end() if m else i
    words = s[i:end].split(" ")

    def letters(w: str) -> bool:
        return any(c.isalnum() for c in w)

    def stops(w: str) -> bool:
        """The word after a full stop, or the like, is the next sentence's."""
        return w.rstrip("'\"”’)")[-1:] in (".", "!", "?", "…") and not _SHORTENED.search(w)

    def sentences(w: str) -> bool:
        bare = w.strip(".!?…'\"“”‘’")
        return w in _SHELLS or (bare.lower() if known else bare) in _SENTENCES
    if known and words[0] and (not letters(words[0]) or words[0] in ("'s", "’s")):
        return i
    if s[end:end + 1] == "/" and s[end - 1:end] != " " and words != [""] and not any(
            stops(w) or (sentences(w) if known else w.strip("'\"") in _STOP_WORDS) for w in words[known and not words[0]:]):
        return end
    n = 1
    while n < len(words) and not stops(words[n - 1]):
        w = words[n]
        if not known and w in _IN_NAMES:
            on = next((k for k in range(n, len(words)) if words[k] not in _IN_NAMES), 0)
            if on and _a_names(words[on]):
                n = on + 1
                continue
        if not w or sentences(w) or w[0] in "-=" and len(w) > 1 or known and (w[0].islower() and not _a_names(w) or w[0] == "(" or not letters(w)):
            break
        n += 1
    while n > 1 and not letters(words[n - 1]):              # "/mnt/usb - not encrypted"
        n -= 1
    label = " ".join(words[:n])
    if s[i + len(label):i + len(label) + 1] in ("", " ", "\n") and not _SHORTENED.search(label):
        label = label.rstrip(".!?…") or label
    return i + len(label)


# what opens a quote, and what closes it
_QUOTES = {"'": "'", '"': '"', "“": "”", "‘": "’", "«": "»", "‹": "›", "„": "“”", "‚": "‘’"}


@lru_cache(maxsize=8)
def _closers(s: str, end: str) -> list[int]:
    """Where `end` closes a quote in s: not at an apostrophe in a name ("Bob's disk"), nor at one as Python shows it (\\'; a backslash of the name's own is
    two there)."""
    return [m.end() - 1 for m in re.finditer(rf"(?<!\\)(?:\\\\)*[{end}](?![^\W_])", s)]


_ANOTHER = re.compile(r"[‘\n]")


def _closing(s: str, i: int, quote: str) -> int:
    """Where what is quoted from s[i] on ends (`quote`, the character before it). -1 where it doesn't, or `quote` is no quote."""
    end = _QUOTES.get(quote, "")
    if not end or i < len(s) and s[i] in end and not s[i + 1:i + 2].isalnum():
        return i if end else -1
    found = _closers(s, end)
    at = bisect_left(found, i)
    while quote == "‘" and at + 1 < len(found) and s[found[at] - 1] in "sSxXzZ" and not _ANOTHER.search(s, found[at], found[at + 1]):
        at += 1                                         # ("‘The Smiths’ Jones’")
    return found[at] if at < len(found) else -1


def _quote_around(s: str, i: int, j: int, end: int) -> str:
    """The quote that what is at s[j:end] is in: the last one that opens on its line, from s[i] on, and closes after it. "" where there is none. (An unclosed ' or " counts where no
    other does; the others don't: "The ‘90s are in '/timeshift/…'".)"""
    i = max(i, s.rfind("\n", i, j) + 1)
    opened = []
    for quote, closes in _QUOTES.items():
        at = s.rfind(quote, i, j)
        if at < 0 or at > 0 and not (s[at - 1].isspace() or s[at - 1] in "=:([{,;>|–—-" or s[at - 1] in _QUOTES or s[at - 1] == "b" and at > i and not s[at - 2:at - 1].isalnum()) or quote != closes and any(not s[k + 1:k + 2].isalnum() for c in closes for k in _all(s, c, at, j)):
            continue
        opened.append((_closing(s, end, quote) >= 0, at, quote))
    opened = [o for o in opened if o[0] or o[2] in "'\""]
    return max(opened)[2] if opened else ""


def _all(s: str, c: str, i: int, j: int) -> Iterable[int]:
    while (i := s.find(c, i, j)) >= 0:
        yield i
        i += 1


# a word of a shell command that shlex.quote had to quote and that has an apostrophe in it ('Bob'"'"'s disk'), or fix.shell_path a path under home
# (~/'Jones (Zed)/x'): from start to end it is one argument, whatever is in it
_SHELL_WORD = re.compile(r"""~/'[^'\n]*'(?:"'"'[^'\n]*')*|'[^'\n]*'(?:"'"'[^'\n]*')+""")
# what an argument can have before its path: --file=~/x, file:///mnt/x, +e /x
_BEFORE_A_PATH = re.compile(r"(?:--?[\w.-]+=|[\w-]+://)?(?=~?/)")
# a path goes on after what looks like its end ("/mnt/Backup/Jones, Zed/Shots once ..."): what comes next is a name with a "/" after it, and no other path's start
# Not the next path's, nor "read/write", or "Input/output error"
_TO_A_SLASH = r"[^/\n\"]{0,80}?(?<![\s~:='‘“„‚«‹(\[{<`])(?!(?<=\bread)/write\b|(?<=\band)/or\b|(?<=\b[Ii]nput)/output\b|(?<=\bI)/O\b)/(?=[^/\s])"
# nor "3/4 of it": right after the separator, or after words in small letters, and with nothing after it that is a name's ("Jones, CD 1/02 Smith.mp3", "Rome, 5/12/Jones.jpg",
# "Rome, 5/12–Jones.jpg", "Rome, 5/12. Jones.mp3"), nor more of the path ("Rome, 5/12 old/Jones")
_A_FRACTION = r"""\d\d?/\d\d?\b(?!/|\.\w| ?[-–—]|['’+&]\w|[ ][^\W\d_a-z]|\.?[ ][^\n/:;,"]{0,80}(?:\.\w|(?<=[^\W_])/[^/\s]))"""
_GOES_ON = re.compile(rf" ?[()\[\]{{}}<>`|,;:](?! ?{_A_FRACTION})" + _TO_A_SLASH)
# the same after what is there on the disk, or named: more words, up to a "/" (a name that begins as another one's does, and is gone)
_MORE_WORDS = re.compile(rf" (?!(?:[a-z]+[,;:]? ){{0,8}}{_A_FRACTION})" + _TO_A_SLASH)
# where a name can end that a text gives: "notes" isn't what "notes.txt" names. At some marks whatever comes next, at others where no letter or digit does: "2023–2024 Jones",
# "O’Brien", "日記、田中" ("Bob's" is the sentence's as often: _longer_to)
_WHOSE = r"['’]s(?!\w)"
_ENDS = rf"(?:[\s\"“”„‘‚«»‹›()\[\]{{}}<>|`」』】》）]|['’!?…–—•→。、，；：！？](?!\w)|{_WHOSE}|{_SEPARATES})"
_NAME_ENDS = re.compile(rf"(?=/|{_ENDS}|\.(?:\W|\Z)|\Z)")
# the rest of a path that has been through path() before: nothing comes after its "[redacted]"
_DONE = re.compile(r"(?:/[^\s/\[\]]+)*/\[redacted\]")
_TRACK = re.compile(r"/\d{1,3}\.?\Z")
PATH_MAX = 4096                         # no path is longer than this: a line of thousands of words, each with a "/" in it, took half a minute
_IN_WORDS = re.compile(r"[^\W_]+(?:'[a-z]+)?")
# one more word, with no mark in it that ends a path (_PATH_END)
_A_WORD = re.compile(r"[ \u00a0]{1,3}([^\s/()\[\]{}\"`<>|:,;]+)")
# where the next path starts, or the next command, in what could be a name's words: " 'sftp://nas/x", " DEST='~/x", " && cp"
_ANOTHERS_START = re.compile(r""" (?:&&|\|\|)(?= )| (?:[\w.-]+=)?(?:['"‘“„«‹](?:[\w-]+://|~?/)|[\w-]+://|(?<==)~?/)""")
# what isn't a name's but the start of what comes next: "DEST='~/x", "'My copy: ..."
_NO_NAMES = re.compile(r"[=~‘“„«‹]|(?<!\w)'")
# a bracket in a file's name, and not one that the sentence puts after it: "Letters (Jones).pdf"
_IN_BRACKETS = re.compile(r"(?:[ \u00a0]?\([^()/\n]{1,80}\)){1,3}(?:\.[A-Za-z0-9]{1,10}){1,3}(?!\w|\.\w)")
# the paths in a record of History's: a string that is one, what is in quotes, and what stands between spaces
_NAMED_PATHS = re.compile(r"""(?:"(~?/(?:[^"\\\n]|\\.)*)"|'(~?/(?:[^'\\\n]|\\.)*)')(?![^\W_])|(?<![\w"'/~.-])(~?/[^\s"']+)(?=\s|\Z)""")
# what can come after a path that a text names exactly; anything else is more of a longer name
_AFTER = rf"(?={_ENDS}|\.(?!\w)|\Z)"
_GOES_INTO = re.compile(rf"(?!{_AFTER}).")


# where a path can start: not in the middle of another ("/usr/share/data", "backup~/x"), and after the "-" that systemd's settings have before one ("=-/home/jo/x")
_STARTS = r"(?:(?<==-)|(?<![\w.~-]))"
# where home does: after what a path is put after, and no folder's name ends in ("~/Old laptop (Jones)/home/jo", "~/Who?/home/jo"). After anything else it counts as a copy of
# home, and what is below it goes just the same (_below_copies)
_HOME_STARTS = r"""(?:(?<==-)|(?<![^\s(\[{<>|=:;,/+@`„‚«‹“‘•→—–])|(?<=\A["'])|(?<=[\s(\[{<>|=:;,]["']))"""


def _any_of(paths: Iterable[str]) -> re.Pattern:
    """Any of these paths in a text, the longest first."""
    return re.compile(_STARTS + "(" + "|".join(map(re.escape, sorted(paths, key=len, reverse=True))) + ")" + _AFTER)


# folders of the system's that a link of the user's can lead to, and what is in them isn't the user's for that
_SYSTEMS = frozenset("bin boot dev etc home lib lib64 media mnt opt proc root run sbin srv sys tmp usr var".split())


def _goes_on(s: str, i: int, words: bool = False) -> int:
    """Where the "/" is that shows that a path goes on though a separator comes at s[i] (`words`: or only more words); -1 where it ends there."""
    m = _GOES_ON.match(s, i) or (_MORE_WORDS.match(s, i) if words else None)
    if m and m.group(0).lstrip()[0] == "(" and ")" not in m.group(0):         # ("~/Documents (read/write)")
        return -1
    return -1 if m is None or (_STOP_WORDS | _LINKING if words else _STOP_WORDS).intersection(_IN_WORDS.findall(m.group(0))) else m.end() - 1


def _longer(s: str, i: int) -> int:
    """Where a name ends of which only the start is known, or there on the disk, and ends at s[i]: "Work Jones.pdf" where there is a "Work" (the file is gone, or in an older
    copy). The words that follow are the name's up to one with an extension, and those that start with a capital letter, with small ones between them ("Work for the
    Joneses"), or only up to one with an extension where the name seems to have one already ("Work.old Jones.pdf"). -1 where what follows is the sentence's."""
    end, at, place = -1, i, False
    ended = bool(_EXTENSION.search(s, max(0, i - 12), i))
    while m := _A_WORD.match(s, at):
        whole = m.group(1)
        word = whole.rstrip(".!?…'’”")
        at = m.end()
        if not word or word[0] in "-=" and word != "-" or _NO_NAMES.search(whole) or word.lower() in ("e.g", "i.e"):
            break
        if _EXTENSION.search(word):
            return m.start(1) + len(word)
        if (word in _IN_NAMES or _SHORTENED.search(whole)) and (nxt := _A_WORD.match(s, at)) and (nxt.group(1) in _IN_NAMES or _a_names(nxt.group(1))):
            place = place or word in _PLACES
            continue                                    # ("J. Jones", "St. Mary's")
        if word in _SHELLS or word.lower() in _SENTENCES:
            break
        if _a_names(word):
            end = end if place or ended else m.start(1) + len(word)
        elif ended:
            break
        if len(word) < len(whole):                      # (the sentence's end)
            break
    return m.end() if (m := _IN_BRACKETS.match(s, max(end, i))) else end


def _strings(obj) -> Iterable[str]:
    """Every string in what is made of lists and dictionaries, but a step's text, which is a sentence."""
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if k != "text":
                yield from _strings(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _strings(v)


def _paths_named(obj) -> set[str]:
    """The paths in History's records, each from start to end."""
    out = set()
    for s in _strings(obj):
        if m := _BEFORE_A_PATH.match(s):
            out.add(s[m.end():])
            continue
        for m in _SHELL_WORD.finditer(s):
            if at := _BEFORE_A_PATH.match(word := _unquoted(m.group(0))):
                out.add(word[at.end():])
        for m in _NAMED_PATHS.finditer(_SHELL_WORD.sub(" ", s)):
            p = m.group(1) or m.group(2) or m.group(3)
            once = re.sub(r"\\(.)", r"\1", p)
            # (a rule of systemd-tmpfiles has a name's brackets escaped, and that escaped once more in its quotes, and "%" twice)
            out |= {p, once, re.sub(r"\\(.)", r"\1", once).replace("%%", "%"), p.rstrip(",;:.)")}
    return out


def _unquoted(word: str) -> str:
    """A _SHELL_WORD as the command gets it, home still ~."""
    home = word.startswith("~/")
    return ("~/" if home else "") + word[2 * home + 1:-1].replace("""'"'"'""", "'")


class _Disk:
    """What is on this computer's own disks, so that a path in a sentence is taken to its end by the names there are, whatever is in them. Never on a
    network share, nor through a link to one: a look at one that has gone doesn't come back, and the export with it. The share that home itself is on, if any,
    is as good as a disk here: nothing of the app goes without it."""
    MOST = 20_000           # names of one folder

    def __init__(self, host: Host):
        self.home = str(host.home)
        try:
            lines = (host.read_sys("/proc/mounts") or "").splitlines()
        except (OSError, Unreadable):
            lines = []
        points = [(unescape_mount(f[1]).rstrip("/"), network_fs(f[2])) for f in map(str.split, lines) if len(f) > 2]
        at_home = max((p for p, _ in points if self.home.startswith(p + "/") or self.home == p), key=len, default="")
        self.shares = {p for p, network in points if network and p != at_home}
        self._names: dict[str, dict[str, list[str]]] = {}

    def real(self, path: str) -> tuple[str, bool]:
        """Where a path leads, by its links (as realpath has it), and whether no share is on the way there: from one on, it isn't looked at."""
        parts, at, links = _plain(path).split("/")[::-1], "", 0
        while parts:
            name = parts.pop()
            if name in ("", "."):
                continue
            if name == "..":
                at = at.rpartition("/")[0]
                continue
            there = f"{at}/{name}"
            try:
                to = os.readlink(there) if there not in self.shares and links < 40 else None
            except (OSError, ValueError):
                to = ""                                 # (no link, or nothing)
            if to is None:
                return "/".join([there, *(p for p in reversed(parts) if p not in ("", "."))]), False
            if to:
                links += 1
                at = "" if to.startswith("/") else at
                parts += to.split("/")[::-1]
            else:
                at = there
        return at or "/", True

    def there(self, path: str) -> bool:
        at, near = self.real(path.rpartition("/")[0] or "/")
        full = f"{at.rstrip('/')}/{_plain(path.rpartition('/')[2])}"
        try:
            return near and full not in self.shares and bool(os.lstat(full))
        except (OSError, ValueError):
            return False

    def names(self, folder: str) -> dict[str, list[str]]:
        """The names in a folder, by their first character, the longest first."""
        if folder not in self._names:
            at, near = self.real(folder)
            found: dict[str, list[str]] = {}
            if near:
                try:
                    with os.scandir(at) as entries:
                        for n in sorted((_own(e.name) for e in islice(entries, self.MOST)), key=len, reverse=True):
                            found.setdefault(n[0], []).append(n)
                except (OSError, ValueError):
                    pass
            self._names[folder] = found
        return self._names[folder]

    def along(self, folder: str, s: str, i: int) -> int:
        """How far s, from s[i] on, names what is in `folder`, what is in that, and so on, each by the whole of its name. (One with a separator in it, up to any mark: "Letters, Jones:Z"
        would end at the "," else.)"""
        def whole(n: str) -> bool:
            return s.startswith(n, i) and bool(_NAME_ENDS.match(s, i + len(n)) or _PATH_END.search(n) and not s[i + len(n)].isalnum())
        while name := next((n for n in self.names(folder).get(s[i:i + 1], ()) if whole(n)), ""):
            i += len(name)
            if s[i:i + 1] != "/":
                break
            folder, i = f"{folder}/{name}", i + 1
        return i


_Method = TypeVar("_Method", bound=Callable[..., Any])


def _marks_apart(method: _Method) -> _Method:
    """What the Redactor is given, whole (a text, an evidence, a report), with the marks it has itself told from the ones put there for what is taken out (_own), and as it was in what
    is given back. What it asks of itself meanwhile has both."""
    @wraps(method)
    def told(self: Redactor, what: Any, *args: Any, **kwargs: Any) -> Any:
        if self._at_work:
            return method(self, what, *args, **kwargs)
        self._at_work = True
        try:
            return _deep(method(self, _deep(what, _own), *args, **kwargs), _plain)
        finally:
            self._at_work = False
    return cast(_Method, told)


class Redactor:
    # the patterns of `known` and of `_on_drives`, each made once for all texts: by the text, a long History took a minute
    _known_at: re.Pattern | None = None
    _on_drives_at: re.Pattern | None = None
    _home: re.Pattern = re.compile(r"(?!)")
    _copy: re.Pattern = re.compile(r"(?!)")
    _at_work = False
    _below: frozenset[str] = frozenset()        # what comes after home, or a drive, in each path that the report or History names: "/Documents/Letters, Jones" (_named_to)
    _lengths: tuple[int, ...] = ()
    _no_start: tuple[str, ...] = ("[drive]", "[redacted]", "[profile]")          # what a path goes on after, as the drives do whose names end in what one can start after (_drives_known)

    def __init__(self, host: Host, chosen: Iterable[str] = ()):
        """`chosen`: names the user gave things (key files, wallets: evidence marked `named`), replaced wherever
        they appear; `report` adds a report's own."""
        from .checks._util import GENERIC_NAMES, user_names
        self.login, self.words = user_names(host)
        self.hostname = (host.read_sys("/proc/sys/kernel/hostname") or "").strip()
        self.home = str(host.home)
        # not /home/user in /home/username; and where it really is, should it be a link (/home -> /var/home)
        self.disk = _Disk(host)
        homes = dict.fromkeys(p.rstrip("/") for p in (self.home, self.disk.real(self.home)[0]) if p.strip("/"))
        if homes:           # (none where home is "/", as an account of a service's can have it)
            some = "|".join(re.escape(_own(p)) for p in sorted(homes, key=len, reverse=True))
            self._home = re.compile(f"{_HOME_STARTS}(?:{some})" + r"(?![\w-]|\.\w)")
            self._copy = re.compile(f"(?:{some})" + r"(?=/|\Z)")       # (a backup's, or on another computer: "/mnt/Backup/home/jo/x", "nas/home/jo/x")
        self._elsewhere: dict[str, str] = {}        # what stands for a folder of the user's own that is elsewhere, and where that is
        self._away = self._folders_away(host, list(homes))
        short = self.hostname.partition(".")[0]                 # ("jones-pc" of jones-pc.example.org is said by itself too)
        self._base = [self.hostname, *([short] if short.lower() not in GENERIC_NAMES else []), self.login, *self.words, *saved_network_names(host), *other_accounts(host)]
        volumes = volume_names(host)
        ordinary = [n for n in volumes if n.lower() in _apps_words()]
        self._base += [n for n in volumes if n not in ordinary]
        self._volumes = _where_a_volume_is(ordinary) if ordinary else None
        self._chosen: list[str] = []
        self.known: list[str] = []          # whole paths a report names (add_paths), replaced first, longest first
        self.drives: re.Pattern | None = None       # where drives are (add_drives): "/mnt/Backup, Jones & Co (old)"
        self._drives: set[str] = set()
        self._mounts: set[str] = set()              # the ones known to be mount points, however far down ("/mnt/nas/Jones")
        self._on_drives: set[str] = set()           # whole paths below one that a report or History names
        here = self._mounted_here(host)
        self.add_mounts(p for p, _ in here)
        self._vaults = {"~" + p[m.end():] for p, kind in ((_own(p), kind) for p, kind in here) if (m := self._home.match(p)) and p[m.end():] and kind not in _PROGRAMS_OWN and (kind.startswith("fuse") or network_fs(kind))}
        self.add_homes(p for p, _ in here)
        self.profiles: re.Pattern | None = None
        self._set_names(chosen)

    def _folders_away(self, host: Host, homes: list[str]) -> list[tuple[re.Pattern, str]]:
        """The user's own folders that aren't under home, or are a link to one that isn't (~/Pictures to /data/pics): what is in them is as private as what
        is, and is taken out the same way."""
        from .checks._util import xdg_user_dir
        from .paths import PathResolver
        out = {}
        for name in ("DESKTOP", "DOCUMENTS", "DOWNLOAD", "MUSIC", "PICTURES", "PUBLICSHARE", "TEMPLATES", "VIDEOS"):
            d = str(xdg_user_dir(host, PathResolver(host.home, host.environ), name) or host.home / {"DOWNLOAD": "Downloads", "PUBLICSHARE": "Public"}.get(name, name.capitalize()))
            for p in (d, self.disk.real(d)[0]):
                if not any(p == h or p.startswith(h + "/") or h.startswith(p.rstrip("/") + "/") for h in homes) and p.strip("/") not in _SYSTEMS and not _DRIVE.match(p):
                    out[p] = "~/" + _own(os.path.basename(d))
                    self._elsewhere.setdefault(_own(os.path.basename(d)), p)
        return [(re.compile(_STARTS + re.escape(_own(p)) + r"(?![\w-]|\.\w)"), out[p]) for p in sorted(out, key=len, reverse=True)]

    def _tilde(self, s: str) -> str:
        """A text with home as ~, and the user's folders that are elsewhere as if they were in it."""
        for at, name in ((self._home, "~"), *self._away):
            s = at.sub(lambda m, name=name: m.group(0) if m.string.endswith(self._no_start, 0, m.start()) else name, s)     # type: ignore[misc]
        return s

    def _below_copies(self, s: str) -> str:
        """The names below a copy of home in a text, wherever that is ("/timeshift/snapshots/…/localhost/home/jo/Divorce Jones", "sftp://nas/home/jo/…"), gone as they
        do under home. What is still home's path once home is ~ is one."""
        out: list[str] = []
        i = 0
        while (m := self._copy.search(s, i)) and m.end() < len(s):
            if s.startswith(("[redacted]", "[profile]"), m.end() + 1):
                out, i = [*out, s[i:m.end()]], m.end()
                continue
            before = _quote_around(s, i, m.start(), m.end())
            # a copy has the names that home has, and others: home's show how far one goes at least (as does one that the report has whole), never that it ends there
            end = max(self._extent(s, m.end() - 1, before, on_disk) for on_disk in (True, False))
            if self._known_at and (same := self._known_at.match("~" + s[m.end():])):
                end = max(end, m.end() + self._known_to(same) - 1)
            out += [s[i:m.end()], self.path("~" + s[m.end():end])[1:]]
            i = end
        return "".join(out) + s[i:]

    # ------------------------------------------------------------------ where drives are mounted

    @staticmethod
    def _mounted_here(host: Host) -> list[tuple[str, str]]:
        """The mount points this computer has now, and those of its own list (/etc/fstab), each with its filesystem."""
        out = []
        for file in ("/proc/mounts", "/etc/fstab"):
            try:
                lines = (host.read_sys(file) or "").split("\n")
            except (OSError, Unreadable):   # (fstab can hold a share's password, and be root's to read: the export goes on)
                continue
            # (at a space or a tab alone: any other, a no-break space say, is part of a name)
            out += [(unescape_mount(f[1]).rstrip("/"), "".join(f[2:3])) for f in (re.split(r"[ \t]+", line.strip(" \t")) for line in lines)
                    if len(f) > 1 and not f[0].startswith("#")]
        return out

    def add_mounts(self, points: Iterable[str]) -> None:
        """Mount points: each is a drive (or a share) whole, also one in a folder of them ("/mnt/nas/Jones", "/mnt/disks/2/Taxes"), and wherever else one is
        ("/srv/archive/Jones"), but the system's own. (Under home, it is redacted as what is there.)"""
        self._mounts |= {p for p in (_own(p.rstrip("/")) for p in points) if _DRIVE.match(p) or p.startswith("/") and not _SYSTEM_MOUNT.fullmatch(p) and not self._home.match(p)}
        self._drives_known(self._mounts)

    def add_mounted(self, report: dict | None) -> None:
        """Where `report` says that drives are mounted, which they may be no more."""
        results = [*((report or {}).get("results") or {}).values(), *(((report or {}).get("context") or {}).get("values") or {}).values()]
        said = [(str(e.get("label")), _own(e["value"])) for r in results for e in r.get("evidence") or [] if e.get("kind") == "path" and isinstance(e.get("value"), str)
                and _MOUNTED_AT.fullmatch(str(e.get("label")))]
        self.add_mounts(p for _, p in said)
        gone = [_own(m.group(1)) for r in results for n in r.get("notes") or [] if (m := _GONE.match(str(n.get("text"))))]
        self.add_mounts(gone)
        gone += [p for label, p in said if label != "Not encrypted"]        # (that is said of every filesystem that isn't: ~/.cache can be one)
        self._vaults = {*self._vaults, *(v for p in gone if (v := self._tilde(p)).startswith("~/"))}
        self.add_homes(gone)

    def add_drives(self, paths: Iterable[str]) -> None:
        """Each of `paths` is a path from start to end: the drive it is on goes from every text, whatever its label has in it ("Backup, Jones & Co"),
        and so do the names below it."""
        paths = [_own(p) for p in paths if isinstance(p, str)]
        self._named_below(p[at:] for p in paths if (at := self._in_an_address(p)))
        self.add_mounts(m.group(1) for p in paths if (m := _DRIVES_TRASH.fullmatch(p)))
        whole = [(p, d) for p in paths if (d := self._drive_of(p))]
        if not (found := {p for p, d in whole if p.rstrip("/") != d} | {p for p in paths if self._in_a_copy(p)}) <= self._on_drives:
            self._on_drives |= found
            self._on_drives_at = _any_of(self._on_drives)
            self._named_below(p[len(self._drive_of(p)) or self._in_a_copy(p):] for p in found)
        self._drives_known({d for p, d in whole if not any(p == k or p.startswith(k + "/") for k in self._mounts)})

    def _drives_known(self, found: set[str]) -> None:
        if not found <= self._drives:
            both = self._drives | found
            # (/media/Backup is one itself, where /media/jo is jo's folder of them: what is in it is no other, unless mounted there)
            self._drives = {d for d in both if d in self._mounts or d.rpartition("/")[0] not in both}
            self._no_start = (*type(self)._no_start, *(d for d in self._drives if not re.search(r"[\w.~-]\Z", d)))
            self.drives = re.compile("(" + "|".join(map(self._named, sorted(self._drives, key=len, reverse=True))) + r")(?!\w)")

    def _named(self, d: str) -> str:
        """The pattern of a drive in a text (that has home as ~): one that isn't in a folder of drives where a path starts ("/data", and not in
        "/usr/share/data"). Also as a line of the app's own rule for old screenshots has it, where a name's "[" is a "\\\\["."""
        from .checks.guides import tmpfiles_path
        rule = tmpfiles_path(_plain(d)) or d
        spelt = "|".join(map(re.escape, dict.fromkeys((rule[1:-1] if rule.startswith('"') else rule, d))))
        return ("" if _DRIVE.match(d) else _STARTS) + f"(?:{spelt})"

    def _drive_of(self, p: str) -> str:
        """The drive that a path from start to end is on: the nearest one known above it, or else the one its folder says. "" where it is on none, or what is home's
        is on it: that goes as what is under home does."""
        if self._home.match(p) or any(at.match(p) for at, _ in self._away):
            return ""
        m = _DRIVE.match(p)
        return max((d for d in self._drives if p == d or p.startswith(d + "/")), key=len, default=m.group(0) if m else "")

    @staticmethod
    def _hidden_drive(d: str) -> str:
        """A drive as it is shown: "/mnt/[drive]", whatever folder of drives it is in; elsewhere, "/srv/[drive]" or "/[drive]", for the folders above it can
        have been named by somebody too."""
        if m := _DRIVES_ROOT.match(d):
            return m.group(0) + "[drive]"
        first, _, more = d[1:].partition("/")
        return f"/{first}/[drive]" if more and first in _SYSTEMS else "/[drive]"

    def _without_drives(self, s: str) -> str:
        """The drives known here, or named by the report, gone from a text, whatever is in their labels; the paths on them that it names
        first, each exactly."""
        s = self._paths_on_drives(s)
        return self._labels(self.drives, s, known=True) if self.drives else s

    def _paths_on_drives(self, s: str) -> str:
        return self._known_out(self._on_drives_at, s, self._whole_on_a_drive) if self._on_drives_at and "/" in s else s

    def _known_out(self, paths: re.Pattern, s: str, hidden: Callable[[str], str]) -> str:
        """Each known path in a text as `hidden` has it, with what a longer name that begins as it does has after it."""
        out: list[str] = []
        i = 0
        while m := paths.search(s, i):
            itself = hidden(m.group(0))
            if "[redacted]" in itself:
                end = self._known_to(m)
                itself = hidden(s[m.start():end])
            else:                                           # (a program's folder, say: where a longer name ends is _extent's to say, as nothing marks its start)
                end = m.end()
            out += [s[i:m.start()], itself]
            i = end
        return "".join(out) + s[i:]

    def _known_to(self, m: re.Match) -> int:
        """Where a path that a text has ends, of which `m` is known, and hidden whatever comes next: there, at the quote that closes it, or where a longer name does that begins
        the same (it goes on past a separator, or with more words, to a "/"; or _longer)."""
        s, i, end = m.string, m.start(), m.end()
        if i and (closed := _closing(s, end, s[i - 1])) >= 0:
            return closed
        # another one that the report names, or that is there, can go on from this one's name: "Letters" and "Letters to Jones"
        home = s.startswith("~/", i)
        named = self._named_to(s, i + 1 if home else i + (len(self._drive_of(m.group(0))) or self._in_a_copy(m.group(0))))
        if named > end:
            end = self._stretch(s, named - 1, False) if _GOES_INTO.match(s, named) else named
        if home and (there := self._on_disk(s, i)) > end:
            end = self._stretch(s, there - 2, False) if s[there - 1] == "/" else self._stretch(s, there - 1, False) if _GOES_INTO.match(s, there) else there
        return self._on_to(s, end)

    def _on_to(self, s: str, end: int) -> int:
        """Where a path ends of which what is before s[end] is known."""
        end = self._stretch(s, on - 1, False) if (on := _goes_on(s, end, words=True)) > 0 else self._longer_to(s, end)
        while (on := _goes_on(s, end)) > 0:
            end = self._stretch(s, on - 1, False)
        return end

    def _longer_to(self, s: str, end: int) -> int:
        """_longer, and on through what is below it, where it is a folder; `end` where nothing goes on."""
        on = _longer(s, end)
        if on < 0 and (whose := re.compile(_WHOSE).match(s, end)):     # ("Bob's letters.pdf", where "Bob" is known)
            on = _longer(s, whose.end())
        if on < 0:
            return end
        end = on if s[on:on + 1] != "/" else self._stretch(s, on - 1, False)
        while (on := _goes_on(s, end)) > 0:
            end = self._stretch(s, on - 1, False)
        return end

    def _labels(self, drives: re.Pattern, s: str, known: bool = False) -> str:
        """Each drive `drives` finds in a text, with its label up to where that ends (_label_end), or in quotes up to the closing one."""
        out, i = [], 0
        while m := drives.search(s, i):
            end = _closing(s, m.end(), s[m.start() - 1:m.start()]) if m.start() > i else -1
            out += [s[i:m.start()], self._hidden_drive(m.group(1)) if known else m.group(1) + "[drive]"]
            if end < 0 or "\n" in s[m.end():end]:
                i = _label_end(s, m.end(), known)
                if not known or s[i:i + 1] in (",", ";") and _a_names(s[i + 1:i + 3].lstrip()):         # ("/mnt/usb, Jones/will.pdf")
                    i = max(i, _goes_on(s, i))
            else:
                below = s.find("/", m.end(), end)
                i = below if below >= 0 else end
        return "".join(out) + s[i:]

    def _drives_in(self, s: str) -> str:
        """Every drive in a text, known or not, and the names somebody gave below it, as under home: each path up to where it ends in
        a sentence (_extent)."""
        s = self._without_drives(s)
        whole = _WHOLE_MOUNT.fullmatch(s.strip()) if not _STOP_WORDS.intersection(s.split()) else None      # ("/mnt/usb isn't encrypted" is a sentence)
        s = f"{whole.group(1)}[drive]{whole.group(2) or ''}" if whole else self._labels(_MOUNT, s)
        out, i = [], 0
        while m := _BELOW.search(s, i):
            j = m.end() - 2                         # at "]/": where "~/" is for one under home
            end = self._extent(s, j, s[m.start() - 1:m.start()], on_disk=False)
            out += [s[i:j + 1], self.path("~" + s[j + 1:end])[1:]]
            i = end
        return "".join(out) + s[i:]

    def _in_a_copy(self, p: str) -> int:
        """Where the names in a copy of home start in a path from start to end that is on no drive known here ("/timeshift/snapshots/…/localhost/home/jo/x"); 0 in any other."""
        known = (self._home, *(at for at, _ in self._away), *([self.drives] if self.drives else []))        # (a drive, and what is said of it: "/data/home/jo: not read")
        m = self._copy.search(p, 1) if p.startswith("/") and not self._drive_of(p) and not any(at.match(p) for at in known) else None
        return m.end() if m and m.end() < len(p) else 0

    def _whole_on_a_drive(self, p: str) -> str:
        """A path from start to end, on a drive or not: the drive's label, and the names somebody gave below it, as under home (path)."""
        drive = self._drive_of(p)
        if not drive:
            i = self._in_a_copy(p)
            return p[:i] + self.path("~" + p[i:])[1:] if i else p
        rest = p[len(drive):]
        return self._hidden_drive(drive) + (self.path("~" + rest)[1:] if rest else "")

    # ------------------------------------------------------------------ paths under home

    _vaults: Iterable[str] = ()             # what the user has mounted under home, by names they gave: "~/.local/share/Cryptomator/mnt/Jones"

    def path(self, p: str) -> str:
        """A path under home ("~/…") redacted whole, by the rule above."""
        if p in ("~", "~/") or not p.startswith("~/"):
            return p
        if vault := next((v for v in self._vaults if p == v or p.startswith(v + "/")), ""):
            p = vault.rpartition("/")[0] + "/ "         # (no program's name)
        if copy := self._copy.search(p, 2):             # (what is in home, again)
            p = p[:copy.start()] + "/ "
        rest = p[2:]
        if not rest.startswith("."):
            return "~/[redacted]"
        parts, kept = rest.split("/"), []
        for i, part in enumerate(parts):
            if part == "" and i == len(parts) - 1:          # a trailing slash
                kept.append(part)
                continue
            if (part != _PROFILE_COMPONENT and not PLAIN_PART.match(part)) or USER_CONTENT.search("/".join(kept[-3:])):
                return "~/" + "/".join(kept + ["[redacted]"])
            kept.append(part)
        return p

    def _exists(self, p: str) -> bool:
        return self.disk.there(self.home + p[1:])

    def _on_disk(self, s: str, i: int) -> int:
        """How far the path at s[i] ("~/") goes by what is there on the disk (_Disk.along): i + 2 where nothing is."""
        end = self.disk.along(self.home, s, i + 2)
        first = s[i + 2:].partition("/")[0]
        if first in self._elsewhere:            # (there can be one of that name under home as well)
            end = max(end, self.disk.along(self._elsewhere[first], s, at) if s[(at := i + 3 + len(first)) - 1:at] == "/" else end)
        return end

    def _named_below(self, paths: Iterable[str]) -> None:
        self._below = self._below.union(p for p in paths if len(p) > 1)
        self._lengths = tuple(sorted(set(map(len, self._below)), reverse=True))

    def _named_to(self, s: str, i: int) -> int:
        """Where the longest path ends that the report names and that is at s[i] ("/", after home, a copy of it, or a drive); i where none is."""
        return next((i + n for n in self._lengths if s[i:i + n] in self._below), i)

    def _extent(self, s: str, i: int, before: str, on_disk: bool = True) -> int:
        """Where the path that starts at s[i] ("~/") ends in a sentence (_ends): never before the end of one that the report names, whatever follows that ("~/Letters, Jones/will.pdf",
        "~/Letters, Jones-old")."""
        end = self._ends(s, i, before, on_disk)
        if (named := self._named_to(s, i + 1)) <= end:
            return end
        end = self._stretch(s, named - 1, False) if _GOES_INTO.match(s, named) else self._on_to(s, named)
        while (on := _goes_on(s, end)) > 0:
            end = self._stretch(s, on - 1, False)
        return end

    def _ends(self, s: str, i: int, before: str, on_disk: bool) -> int:
        """Where the path that starts at s[i] ("~/") ends in a sentence. A quoted one (`before`, the character before it)
        at its quote; else what is on the disk (the longest stretch up to a word's end that names a file or folder there;
        not looked at for a drive, which may be a share that is gone); else up to the last word with a "/" in it (a
        folder's name can have spaces), and on through the words of its last name, up to a word a sentence goes on with
        (_STOP_WORDS), an option, or a name with an extension."""
        if done := _DONE.match(s, i + 1):
            return done.end()
        if before in _QUOTES and ((j := _closing(s, i, before)) > 0 or before in "'\""):
            return max(j, self._on_disk(s, i) if on_disk else 0) if j > 0 else len(s)
        there = self._on_disk(s, i) if on_disk else i + 2
        if there > i + 2 and s[there - 1] == "/":               # the folder is there, what it names in it isn't
            end = self._stretch(s, there - 2, False)
        elif there > i + 2 and _GOES_INTO.match(s, there):
            end = self._stretch(s, there - 1, False)
        elif there > i + 2:
            return self._on_to(s, there)
        else:
            end = self._stretch(s, i, on_disk)
        while (on := _goes_on(s, end)) > 0:
            end = self._stretch(s, on - 1, False)
        return end

    def _stretch(self, s: str, i: int, on_disk: bool) -> int:
        """_ends up to the first separator (but the brackets a name begins with)."""
        m, closed = _PATH_END.search(s, i + 2), -1
        while m and (b := _BRACKETS.match(s, m.start()) if s[m.start() - 1] == "/" or m.start() == closed else _IN_BRACKETS.match(s, m.start())):
            closed = b.end()
            m = _PATH_END.search(s, closed)
        last = m.start() if m else len(s)
        if (another := _ANOTHERS_START.search(s, i, last + 3)) and another.start() < last:      # (as far as its "://": a ":" is a separator)
            last, m = another.start(), None
        window = s[i:last]
        ends = [k for k, c in enumerate(window) if c == " "] + [len(window)]
        for k in reversed([k for k in ends if k < PATH_MAX]) if on_disk else ():
            cand = window[:k].rstrip(" .")
            if len(cand) > 2 and self._exists(cand):
                return i + len(cand)
        words = window.split(" ")
        if m is not None and m.group(0) == " " and len(words) > 1 and words[-1] in _LINKING:
            words.pop()                                 # "~/x and ~/y": the word between two paths is the sentence's
        n = max((k for k, w in enumerate(words) if "/" in w), default=0) + 1
        # ("02. Smith.mp3", "02 - the last song.mp3", as a disc's tracks are called: no sentence ends there)
        track = n < len(words) and bool(_TRACK.search(words[n - 1])) and ("/0" in words[n - 1] or any(_EXTENSION.search(w.rstrip(".!?")) for w in words[n:n + 12]))
        first = n
        while n < len(words) and (not words[n - 1].endswith(".") or _SHORTENED.search(words[n - 1]) or track and n == first) and not _EXTENSION.search(words[n - 1]):
            w = words[n]
            if not w or w.strip(".!?") in _STOP_WORDS or w == "&&" or w[0] in "-'\"=[" and not (w == "-" and words[n + 1:] and (_a_names(words[n + 1]) or track and n == first)):
                break
            n += 1
        cand = " ".join(words[:n]).rstrip(" ")
        if cand.endswith(".") and s[i + len(cand):i + len(cand) + 1] in ("", " ", "\n"):
            cand = cand[:-1]                            # the sentence's full stop
        return i + len(cand)

    def known_in(self, s: str) -> str:
        """The whole paths under home that the report names (add_paths) redacted, exactly, however their names run: each where it is that path itself, or how a
        longer name begins ("~/a, b" in "~/a, b Jones.pdf"), not a folder on the way to another ("~/a b" in "~/a b/c")."""
        return self._known_out(self._known_at, s, self.path) if self._known_at and "~/" in s else s

    def paths_in(self, s: str) -> str:
        """Every path under home in `s` redacted (after known_in), up to where it ends by _extent."""
        out, i = [], 0
        while True:
            j = s.find("~/", i)
            if j < 0:
                out.append(s[i:])
                break
            if s.startswith(("[redacted]", "[profile]"), j + 2) or (j > 0 and (s[j - 1].isalnum() or s[j - 1] in "_-.~") and s[j - 2:j] != "=-"):
                out.append(s[i:j + 2])
                i = j + 2
                continue
            end = self._extent(s, j, s[j - 1:j] if j else "")
            out.append(s[i:j])
            out.append(self.path(s[j:end]))
            i = end
        return "".join(out)

    def whole_path(self, s: str) -> bool:
        """`s` (home already ~), a value or a label, is one path from start to end: it starts with ~/ and holds nothing
        that would end a path in a sentence (a separator, bracket or quote: "~/x (3 files)"), or is on the disk as it
        is. Its spaces and words are its names then ("~/Documents/Bob and Alice")."""
        return s.startswith("~/") and (not _PATH_END.search(s) or self._exists(s))

    def _in_an_address(self, p: str) -> int:
        """Where the names start in a copy of home at another address, from start to end: "sftp://nas/home/jo/Letters, Jones"."""
        m = self._copy.search(p) if "://" in p else None
        return m.end() if m else 0

    def add_paths(self, report: dict | None) -> None:
        """The whole paths `report` names (evidence of the kind path, and labels, values and inventory entries that
        are a path from start to end), so a sentence that names one is redacted exactly, however its names run."""
        found = set(self.known)
        shown = [*((report or {}).get("results") or {}).values(), *(((report or {}).get("context") or {}).get("values") or {}).values()]
        labels = [e["label"] for r in shown for e in r.get("evidence") or [] if isinstance(e.get("label"), str)]
        self.add_mounted(report)
        self.add_drives([*labels, *(m.group(2) for v in labels if (m := _IS_IN.fullmatch(v))),
                         *(e.get("value") for r in shown for e in r.get("evidence") or [] if e.get("kind") == "path"),
                         *(i for r in shown for i in r.get("items") or [])])
        for r in shown:
            for e in r.get("evidence") or []:
                for key in ("label", "value"):
                    v = e.get(key)
                    if isinstance(v, str):
                        v = self._tilde(v)
                        if v.startswith("~/") and (e.get("kind") == "path" and key == "value" or self.whole_path(v)):
                            found.add(v)
                        elif key == "label" and (m := _IS_IN.fullmatch(v)) and m.group(2).startswith("~/"):
                            found.add(_COUNTED.sub("", m.group(2)))
            for v in r.get("items") or []:
                if isinstance(v, str):
                    v = self._tilde(v)
                    if self.whole_path(v):
                        found.add(v)
        self._known_too(found)

    def add_homes(self, paths: Iterable[str]) -> None:
        """Those of `paths` that are under home, each a path from start to end: a sentence that names one is redacted exactly."""
        self._known_too({v for p in paths if isinstance(p, str) and (v := self._tilde(_own(p))).startswith("~/")})

    def _known_too(self, found: set[str]) -> None:
        if new := {p for p in map(_own, found) if self.path(p) != p}.difference(self.known):
            self.known = sorted({*self.known, *new}, key=len, reverse=True)
            self._known_at = _any_of(self.known)
            self._named_below(p[1:] for p in new)

    def add_profiles(self, report: dict | None, entries: Iterable[dict] = ()) -> None:
        # Browser checks use MozProfile.label as an evidence label. Learn the
        # exact folder from the report itself, even after the profile has been removed.
        from .browsers import family_names
        prefixes = tuple(f"{name} profile " for name in (*family_names("mozilla"), "Thunderbird"))
        names = {Path(r["profile"]).name for entry in entries for r in entry.get("records", [])
                 if r.get("kind") == "ffpref" and r.get("profile")}
        results = (report or {}).get("results") or {}
        for result in results.values():
            for e in result.get("evidence", []):
                label = e.get("label", "")
                if isinstance(label, str) and label.startswith(prefixes):
                    name = label.split(" profile ", 1)[1]
                    folder, sep, install = name.rpartition(", ")
                    names.add(folder if sep and install in ("flatpak", "snap") else name)
        names.discard("")
        if names:
            choices = "|".join(re.escape(_own(n)) for n in sorted(names, key=len, reverse=True))
            self.profiles = re.compile(r"(?:^|(?<=/)|(?<= profile ))(?:" + choices + r")(?![\w-])")

    def _profile_names(self, s: str) -> str:
        if self.profiles:
            s = self.profiles.sub(lambda _: _PROFILE_COMPONENT, s)
        s = FF_PROFILE_PATH.sub(lambda m: m[1] + _PROFILE_COMPONENT, s)
        return FF_PROFILE.sub(lambda m: m[1] + _PROFILE_COMPONENT, s)

    def _set_names(self, chosen: Iterable[str]) -> None:
        # longest first, so "alice-laptop" goes before "alice"; and with each "-" twice, as device-mapper has a volume group's ("alice--laptop--vg-root")
        self._chosen += [c for c in chosen if c not in DEFAULT_NAMES]
        names = [_own(n) for n in dict.fromkeys([*self._base, *self._chosen]) if n]
        names += [n.replace("-", "--") for n in names if "-" in n.strip("-")]
        self.names = [_word(n) if len(n) >= SHORT else _quoted(n) for n in sorted(names, key=len, reverse=True)]
        short = "|".join(re.escape(n) for n in names if len(n) < SHORT)
        self.short = re.compile(rf"({_ACCOUNT_FOLDERS})(?:{short})(?![\w.-]*\w)") if short else None

    def add_names(self, report: dict | None) -> None:
        """The names evidence in `report` marks as the user's (`named`), the saved networks it lists, and the computer's
        name and Bluetooth name as they were then, redacted from then on, everywhere: a network forgotten or renamed
        since the scan is no longer among nmcli's, nor the computer's name before a fix changed it the one it has."""
        from .checks._util import GENERIC_NAMES
        shown = [e for r in ((report or {}).get("results") or {}).values() for e in r.get("evidence") or []]
        found = [e["label"] for e in shown if e.get("named") and isinstance(e.get("label"), str)]
        for e in shown:
            if _names_network(e) and isinstance(e.get("value"), str) and e["value"] != NOT_KEPT_VALUE:
                found += [e["value"], _NETWORK_DETAIL.sub("", e["value"])]
            if e.get("label") in _COMPUTERS_NAME and isinstance(e.get("value"), str) \
                    and e["value"].lower() not in GENERIC_NAMES | {"unknown"}:
                found.append(e["value"])
        if found:
            self._set_names(found)

    def add_aliases(self, entries: Iterable[dict]) -> None:
        """The Bluetooth names History's changes replaced (BluetoothSet keeps the old one, to put it back)."""
        found = [r["before"] for e in entries for r in e.get("records", [])
                 if r.get("kind") == "bluetooth" and r.get("what") == "alias" and isinstance(r.get("before"), str)]
        if found:
            self._set_names(found)

    @_marks_apart
    def text(self, s: str) -> str:
        """Prose (a summary, a note, a command line): the paths under home that are known, the drives in it and every other path under home redacted
        (known_in, _drives_in, paths_in), then names, hardware and network addresses, UUIDs and browser profiles. Home is ~ before a drive is looked for:
        it, or ~/Documents, can be on one, and what is there is looked up by its whole name, which nothing on a drive is. But first the paths on drives that
        are known, whole: a copy of home can be in one, whatever its drive's name ends in. Any other copy of home comes last (_below_copies)."""
        if not isinstance(s, str) or not s:
            return s
        s = _SHELL_WORD.sub(lambda m: self._shell_word(m.group(0)), s)
        return self._rest(self._below_copies(self.paths_in(self._profile_names(self._drives_in(self.known_in(self._tilde(self._paths_on_drives(s))))))))

    def _shell_word(self, word: str) -> str:
        """An argument of a command, taken out of its quotes, redacted as what it is, and quoted again; as it was where nothing in it is."""
        inner = _unquoted(word)
        m = _BEFORE_A_PATH.match(inner)
        out = inner[:m.end()] + self._whole(inner[m.end():]) if m else self.text(inner)
        return word if out == inner else out if word.startswith("~/") else shlex.quote(out)

    def _whole(self, p: str) -> str:
        """What is one path from start to end."""
        if self._drive_of(p) or self._in_a_copy(p):
            return self._whole_on_a_drive(p)
        t = self._profile_names(self._tilde(p))
        return self.path(t) if t.startswith("~/") else self.text(p)

    @_marks_apart
    def value(self, s):
        """A value or label: one that is a path from start to end is redacted as one (whole_path), however its names
        run; anything else as prose."""
        if not isinstance(s, str) or not s:
            return s
        s = _SHELL_WORD.sub(lambda m: self._shell_word(m.group(0)), s)          # (before a drive is looked for: "/mnt/Bob'" would take the quote)
        s = _DRIVE_FIRST.sub(r"\1[drive]", self._without_drives(self._tilde(self._paths_on_drives(s))))
        t = self._profile_names(s)
        return self._rest(self.path(t)) if self.whole_path(t) else self.text(s)

    @_marks_apart
    def listed(self, s: str, label: bool = False) -> str:
        """An evidence's value or label: each path on a drive in a list of them, or after "… in" (`label`), is one from start to end, for its names can
        have commas and brackets. Not for what else can hold a sentence after one (History's "Deleted 2 items in /mnt/x/files. 1 item changed since")."""
        s = self._tilde(s)
        said, rest = m.groups() if label and (m := _IS_IN.fullmatch(s)) else ("", s)

        def whole(p: str) -> str:
            if not self._drive_of(p) and not self._in_a_copy(p) and not (said and p.startswith("~/")):
                return p
            tail = m.start() if (m := _COUNTED.search(p)) else len(p)
            return (self._whole_on_a_drive(p[:tail]) if p.startswith("/") else self.path(self._profile_names(p[:tail]))) + p[tail:]
        return self.value(said + "".join(map(whole, _NEXT_PATH.split(rest))))

    def _rest(self, s: str) -> str:
        s = _ALIAS_COMMAND.sub(r"\1[redacted]", _ACCOUNT_LINE.sub(r"\1[redacted]", s))
        s = _MEDIA_OWNER.sub(r"\1[redacted]", s)
        for n in self.names:
            s = n.sub("[redacted]", s)
        s = self.short.sub(r"\1[redacted]", s) if self.short else s
        while self._volumes and (m := self._volumes.search(s)):             # (one after the other, for a list of them)
            s = f"{s[:m.start()]}{m.group(1) or ''}[redacted]{s[m.end():]}"
        s = MAC.sub("[mac]", s)
        s = UUID.sub("[uuid]", s)
        s = replace_addresses(s, "[ipv4]", "[ipv6]")
        return s.replace(_PROFILE_COMPONENT, "[profile]")

    @_marks_apart
    def evidence(self, e: dict) -> dict:
        out = dict(e)
        if NAMED_LABELS.match(str(e.get("label", ""))) or _names_network(e):
            out["value"] = "[redacted]" if e.get("value") not in (None, "", True, False, NOT_KEPT_VALUE) else e.get("value")
        elif isinstance(out.get("value"), str):
            v = self._profile_names(self._tilde(out["value"] if e.get("kind") != "path" else self._whole_on_a_drive(out["value"])))
            # evidence of the kind path is a path whole, whatever is in its names
            out["value"] = self._rest(self.path(v)) if e.get("kind") == "path" and v.startswith("~/") else self.listed(v, True)
        label = str(out["label"])
        out["label"] = "[redacted]" if e.get("named") and 0 < len(label) < SHORT else self.listed(label, True)
        return out

    @_marks_apart
    def result(self, r: dict) -> dict:
        # the computer's name this result quotes, however common: "laptop", "linux" or "unknown" is looked for nowhere
        # else, being an ordinary word there, and so it stayed in the sentence once the computer had another (the review
        # of e5c0dfc)
        named = {e["value"] for e in r.get("evidence", []) if e.get("label") in _COMPUTERS_NAME
                 and isinstance(e.get("value"), str) and e["value"] not in ("", NOT_KEPT_VALUE)}
        quoted = [_quoted(n) for v in named for n in {v, _own(repr(_plain(v))[1:-1])}]

        def said(s: str) -> str:
            for q in quoted if isinstance(s, str) else ():
                s = q.sub("[redacted]", s)
            return self.text(s)
        out = dict(r)
        out["summary"] = said(r.get("summary", ""))
        out["evidence"] = [self.evidence(e) for e in r.get("evidence", [])]
        out["notes"] = [{**n, "text": said(n["text"]), "title": said(n["title"])} for n in r.get("notes", [])]
        out["error"] = said(r.get("error", ""))
        # why the app can't fix it here, and what decided the severity: either can name a connection
        # (netplan-<interface>-<network>, net.ipv6_privacy's) or a file
        for key in ("no_fix", "severity_reason"):
            if key in r:
                out[key] = said(r[key])
        if "items" in r:
            out["items"] = [self.value(i) for i in r["items"]]
        return out

    @_marks_apart
    def report(self, report: dict, entries: Iterable[dict] = ()) -> dict:
        self.add_profiles(report, entries)
        self.add_aliases(entries)
        self.add_names(report)
        self.add_paths(report)
        out = json.loads(json.dumps(report))
        out["results"] = {k: self.result(v) for k, v in report.get("results", {}).items()}
        ctx = out.get("context", {})
        for c in ctx.get("values", {}).values():
            c["evidence"] = [self.evidence(e) for e in c.get("evidence", [])]
            c["note"] = self.text(c.get("note", ""))
            c["notes"] = [{**n, "text": self.text(n["text"]), "title": self.text(n.get("title", ""))} for n in c.get("notes", [])]
        # what a fix changed back: saved networks left out as the saved report leaves them out, files under home redacted
        out["undone"] = [{**u, "title": self.text(u.get("title", "")), "changed_back": [self.text(t) for t in u["changed_back"]]}
                         for u in map(undone_kept, report.get("undone") or [])]
        if isinstance(out.get("changes"), dict) and out["changes"].get("new_items"):
            out["changes"]["new_items"] = {k: [self.value(i) for i in v] for k, v in out["changes"]["new_items"].items()}
        out["redacted"] = True
        return out


def export(report: dict, catalogue: Catalogue, fmt: str = "text", host: Host | None = None, redact: bool = False,
           accepted: dict | None = None) -> str:
    """`accepted`: the accepted findings, whose notes the user wrote for themselves: redacted with the rest, since a
    note can name anything ("work laptop at Acme")."""
    accepted = accepted or {}
    if redact:
        if host is None:
            raise ValueError("redaction needs the host")
        red = Redactor(host)
        report = red.report(report)
        accepted = _deep(accepted, red.text)
    if fmt == "json":
        from .history import hidden
        return json.dumps({"format": "daprivacyscanner-report", "version": 1, "report": report, "accepted": accepted,
                           "hidden": sorted(c for c, r in report.get("results", {}).items()
                                            if r.get("is_finding") and hidden(accepted, c, r))}, indent=1)
    return render_text(report, catalogue, accepted or {})


def render_text(report: dict, catalogue: Catalogue, accepted: dict) -> str:
    from .history import hidden, resurfaced, why_resurfaced
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(report.get("started", time.time())))
    from . import about
    app = about.age()
    lines = [f"DA Privacy Kit report, {when}" + (" (redacted)" if report.get("redacted") else ""),
             f"Version {app['version']}" + (f", built {app['built']}" if app["built"] else ""),
             "Nothing in this report was sent anywhere by the app.", ""]
    if app["text"]:
        lines[3:3] = [app["text"]]
    lines += undone_text(report, catalogue)
    changes = report.get("changes") or {}
    for cid, items in (changes.get("new_items") or {}).items():
        spec = catalogue.checks.get(cid)
        since = "New since the last scan" + (", or not readable until now," if cid in (changes.get("read_first") or ()) else "")
        lines.append(f"{since} in \"{spec.title if spec else cid}\":")
        lines += [f"    + {i}" for i in items] + [""]
    ctx = report.get("context", {}).get("values", {})
    lines.append("Context: " + ", ".join(f"{k}={_v(c.get('value'))}" for k, c in ctx.items()))
    lines.append(f"Desktop: {report.get('context', {}).get('desktop', {}).get('label', '?')}")
    lines.append("")
    results = report.get("results", {})
    undone_ids = {u["check_id"] for u in report.get("undone") or []}
    # a problem when last checked that this scan couldn't check (history.diff's `unchecked`)
    was = {u["id"]: u for u in (report.get("changes") or {}).get("unchecked") or []}
    # what couldn't be checked comes straight after the findings: a problem there wouldn't show
    # as a finding, and the severity says what is at stake
    groups = [("Findings", lambda r: r.get("is_finding") and not hidden(accepted, r["id"], r)),
              ("Couldn't be checked: a problem here wouldn't show as a finding",
               lambda r: r["status"] in ("unknown", "error")),
              ("Accepted risks (hidden in the app)", lambda r: r.get("is_finding") and hidden(accepted, r["id"], r)),
              ("Hygiene", lambda r: r.get("is_hygiene")),
              ("Information", lambda r: r.get("kind") == "info" and r["status"] in ("fail", "warn")),
              ("Passed", lambda r: r["status"] == "pass")]
    # set-ups that last (tier feature) are listed apart, as the app's Tools panel lists them
    feature = lambda cid: cid in catalogue.checks and catalogue[cid].tier.value == "feature"  # noqa: E731
    def not_feature(keep: Callable[[dict], Any]) -> Callable[[dict], Any]:
        return lambda r: keep(r) and not feature(r["id"])
    groups = [(t, not_feature(k)) for t, k in groups]
    groups.append(("Set-ups in the Tools panel", lambda r: feature(r["id"]) and r["status"] in ("pass", "warn", "fail")))
    for title, keep in groups:
        rows = [dict(r, id=cid) for cid, r in results.items() if keep(dict(r, id=cid))]
        if not rows:
            continue
        rows.sort(key=lambda r: (-r["effective_severity"], r["status"] == "warn"))    # problems before risks
        lines.append(f"== {title} ({len(rows)})")
        if any(r.get("needs_admin") for r in rows):
            lines.append("   (those marked [admin] are checked by a scan with administrator access: --admin)")
        for r in rows:
            spec = catalogue.checks.get(r["id"])
            if feature(r["id"]):
                sev = "[set up] " if r["status"] == "pass" else "[not set up] "
            elif r["status"] in ("fail", "warn"):
                sev = f"[{severity_text(r['effective_severity'], r.get('severity_low'))}] {STATUS_WORD[r['status']]}: "
            elif r["status"] in ("unknown", "error"):
                sev = (f"[would be {severity_text(r['effective_severity'], r.get('severity_low'))}] "
                       if r["effective_severity"] else "") + \
                    ("[admin] " if r.get("needs_admin") else "[failed to run] " if r["status"] == "error" else "")
            else:
                sev = ""
            lines.append(f"{sev}{spec.title + ' (' + r['id'] + ')' if spec else r['id']}")
            if r.get("summary"):
                lines.append(f"    {r['summary']}")
            if r["status"] in ("fail", "warn", "unknown", "error") and not feature(r["id"]):
                said = uncertain_text(r, ctx)
                if said:
                    lines.append(f"    {said}")
            if r["id"] in was and r["status"] in ("unknown", "error"):
                u = was[r["id"]]
                lines.append(f"    {STATUS_WORD.get(u['status'], 'Problem')}, severity {u['severity']}, when it was last "
                             "checked" + (time.strftime(" (%Y-%m-%d)", time.localtime(u["checked"])) if u.get("checked") else "")
                             + ". This scan couldn't check it, so it isn't resolved.")
            if r.get("error"):
                lines.append(f"    error: {r['error']}")
            if spec and spec.remedy and r.get("is_finding") and not hidden(accepted, r["id"], r):
                lines.append(f"    What to do: {spec.remedy}")
                if r.get("no_fix"):
                    lines.append(f"    The app can't do this for you here: {r['no_fix']}")
            if r["id"] in undone_ids:
                lines.append("    !! You fixed this, and it has been undone since: see the top of this report.")
            record = accepted.get(r["id"])
            if record and r.get("is_finding") and resurfaced(record, r["effective_severity"]):
                lines.append(f"    {why_resurfaced(record, r)}")
            if record and record.get("note"):
                lines.append(f"    accepted: {record['note']}")
            for e in r.get("evidence", []):
                lines.append(f"    - {e['label']}" + (f": {e['value']}" if e.get("value") not in (None, "") else ""))
        lines.append("")
    return "\n".join(lines)


def uncertain_text(result: dict, context: dict) -> str:
    """Why a severity is a range, in words, with what would settle it ("" when it is certain): "Severity 6–10: it
    depends on TPM unlock without a PIN, which needs administrator access (a scan with administrator access, --admin,
    settles it). Ranked at 10, the highest it could be." `context`: the report's context values ({key: {"value",
    "needs_admin", ...}}). The page says the same (app.js, uncertainText)."""
    from .catalogue import CONTEXT_LABEL
    low, high = result.get("severity_low"), result.get("effective_severity", 0)
    names = result.get("uncertain_on") or []
    if low is None or low == high or not names:
        return ""
    parts, admin = [], False
    for n in names:
        label = CONTEXT_LABEL.get(n, n.replace("_", " "))
        if n in context:
            label = "whether " + label if label.startswith("the ") else label      # a clause: the disk unlocks…
            needs = bool((context.get(n) or {}).get("needs_admin"))
            admin |= needs
            parts.append(f"{label}, which " + ("needs administrator access" if needs else "couldn't be determined"))
        else:
            parts.append(f"whether {label}, which couldn't be checked")
    zero = " (0: not applicable)" if low == 0 else ""
    return (f"Severity {severity_text(high, low)}{zero}: it depends on {'; and on '.join(parts)}"
            + (" (a scan with administrator access, --admin, settles it)" if admin else "")
            + f". Ranked at {high}, the highest it could be.")


def undone_text(report: dict, catalogue: Catalogue) -> list[str]:
    """The loudest part of a report: fixes the user applied that have been undone since."""
    undone = report.get("undone") or []
    if not undone:
        return []
    day = lambda t: time.strftime("%d %b %Y", time.localtime(t))  # noqa: E731
    n = len(undone)
    lines = ["!" * 78, f"!! {n} FIX{'ES' if n > 1 else ''} UNDONE: {'problems' if n > 1 else 'a problem'} you fixed "
             f"{'are' if n > 1 else 'is'} back", "!" * 78]
    for u in undone:
        spec = catalogue.checks.get(u["check_id"])
        lines.append(f"[{u['severity']}] {spec.title if spec else u['check_id']}")
        lines.append(f"    Fixed on {day(u['applied'])} ({u['title']}); found undone on {day(u['undone_since'])}.")
        for step in u.get("changed_back") or []:
            lines.append(f"    - changed back: {step}")
    lines += ["Something changed these back: an update, another program, a sync, or someone using this computer. "
              "Fix them again, and if it keeps happening, find what does it. If you changed one back on purpose, "
              "accept the finding.", ""]
    return lines


def _v(v: Any) -> str:
    return "unknown" if v is None else "yes" if v is True else "no" if v is False else str(v)


def _deep(obj, fn):
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, (list, tuple)):
        return [_deep(v, fn) for v in obj]
    if isinstance(obj, dict):
        return {k: _deep(v, fn) for k, v in obj.items()}
    return obj


NOT_INCLUDED = ("The copies of files taken before they were changed (in ~/.local/state/daprivacyscanner/backups): they "
                "can hold exactly what a fix removed, such as server names in known_hosts.",
                "What the administrator helper kept of system files it changed (/var/lib/daprivacyscanner/changes, "
                "root only).",
                "Anything deleted: deletions are never recorded, only how many files and from where.")


def changes_of(entries: list[dict], catalogue: Catalogue, host: Host | None) -> list[dict]:
    """The undo log as exported: each entry and its steps, what each one changed (before and
    after) and how to undo it by hand. `host` names the Wi-Fi connections the log keeps by UUID."""
    from .fix import ACTION_KINDS
    from .undo import UndoLog
    out = []
    for e in entries:
        steps = []
        for r in e["records"]:
            kind = ACTION_KINDS.get(r["kind"])
            undoable = UndoLog.can_undo(r)
            shown = UndoLog.step(r)                 # the same as History shows: commands, lines, files, folders
            steps.append({"text": UndoLog.describe(r, host), "reversible": undoable, "reverted": bool(r.get("reverted")),
                          "undo_by_hand": kind.undo_hint(r) if kind and undoable and not r.get("reverted") else "",
                          "ran": shown["commands"], "as_root": shown["as_root"], "lines": shown["lines"],
                          "files": shown["files"], "dirs": shown["dirs"], "revert_ran": shown["revert_ran"],
                          "record": {k: v for k, v in r.items() if k != "text"}})
        spec = catalogue.checks.get(e["check_id"])
        at = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t))  # noqa: E731
        out.append({"id": e["id"], "check_id": e["check_id"], "check": spec.title if spec else e["check_id"],
                    "title": e["title"], "applied": e["applied"], "applied_at": at(e["applied"]), "state": UndoLog.state_of(e),
                    "reverted_at": at(e["reverted"]) if e.get("reverted") else "", "via": UndoLog.via_text(e),
                    "error": e.get("error", ""), "failed_step": e.get("failed_step", ""), "steps": steps})
    return out


def export_all(report: dict | None, catalogue: Catalogue, entries: list[dict], accepted: dict, fmt: str = "text",
               host: Host | None = None, redact: bool = False) -> str:
    """Everything the app keeps, in one file: the last report, accepted findings, and every change
    in History. Redacted, Wi-Fi connections stay as UUIDs and the rest goes through the Redactor."""
    if redact and host is None:
        raise ValueError("redaction needs the host")
    if redact:
        from .undo import without_names
        entries = [without_names(e) for e in entries]       # an older version's, where the log couldn't be rewritten
    changes = changes_of(entries, catalogue, None if redact else host)
    if redact:
        assert host is not None                     # refused above
        red = Redactor(host)
        red.add_mounted(report)
        # (what a step changed is a path from start to end where it is one: its words and commands name the same)
        named = _paths_named([e.get("records", []) for e in entries])
        red.add_drives(named)
        red.add_homes(named)
        if report:
            report = red.report(report, entries)
        else:
            red.add_profiles(None, entries)
            red.add_aliases(entries)
        changes = _deep(changes, red.value)         # a record's path whole, a step's words and commands as prose
        for record in (s["record"] for c in changes for s in c["steps"]):
            if record.get("kind") == "bluetooth" and record.get("what") == "alias":
                record["before"] = "[redacted]"     # however short, or common a word
        accepted = _deep(accepted, red.text)
    if fmt == "json":
        return json.dumps({"format": "daprivacyscanner-export", "version": 1, "exported": time.time(),
                           "redacted": redact, "report": report, "accepted": accepted, "changes": changes,
                           "not_included": list(NOT_INCLUDED)}, indent=1)
    when = time.strftime("%Y-%m-%d %H:%M")
    lines = [f"DA Privacy Kit: everything it keeps, exported {when}" + (" (redacted)" if redact else ""),
             "Keep it with your backups. Nothing in it was sent anywhere by the app.", "",
             f"== Changes made by DA Privacy Kit ({len(changes)})"]
    if not changes:
        lines.append("None.")
    for c in changes:
        lines.append(f"{c['applied_at']}  {c['title']}  [{c['state']}]"
                     + (f"  (reverted {c['reverted_at']})" if c["reverted_at"] else ""))
        lines.append(f"    for {c['check_id']}: {c['check']}")
        if c["via"]:
            lines.append(f"    {c['via']}")
        if c["state"] == "failed":
            lines.append(f"    FAILED: {c['error']}" + (f" (at: {c['failed_step']})" if c["failed_step"] else ""))
            lines.append("    What could be put back was, as listed under each step.")
        for st in c["steps"]:
            tag = "reverted" if st["reverted"] else "can be undone" if st["reversible"] else "permanent"
            root = ", as root" if st["as_root"] else ""
            lines.append(f"    - ({tag}) {st['text']}")
            lines += [f"        ran{root}: {x}" for x in st["ran"]]
            lines += [f"        wrote{root}: {x}" for x in st["files"]]
            lines += [f"        made folder: {x}" for x in st["dirs"]]
            lines += [f"        line: {x}" for x in st["lines"]]
            if st["undo_by_hand"]:
                lines.append(f"        undo by hand: {st['undo_by_hand']}")
            lines += [f"        putting it back ran{root}: {x}" for x in st["revert_ran"]]
    lines.append("")
    lines.append(f"== Accepted findings ({len(accepted)})")
    for cid, rec in sorted(accepted.items()):
        lines.append(f"{cid}: accepted at severity {rec.get('severity', '?')}" + (f": {rec['note']}" if rec.get("note") else ""))
    if not accepted:
        lines.append("None.")
    lines += ["", "== Not included"] + [f"- {x}" for x in NOT_INCLUDED] + [""]
    lines.append(render_text(report, catalogue, accepted) if report else "== No scan is saved: run one to include its report.")
    return "\n".join(lines)


def file_name(what: str, fmt: str) -> str:
    """What an export saved from the page is called: for the app as its users know it, with the day it is saved, here
    (as its own "exported" line has it). `what` is "report" or "everything", `fmt` "text" or "json"."""
    return f"DAPrivacyKit-{what}-{time.strftime('%Y-%m-%d')}.{'json' if fmt == 'json' else 'txt'}"


def save(folder: Path, name: str, text: str) -> tuple[str, int]:
    """`text` written into `folder` (its real path) as a new file readable by the user alone, 0600 as --export writes
    it: an export describes this machine, and can hold every change in History and the notes of accepted findings.
    Never over a file there, nor through a link: the next free name, "NAME (2).txt" and so on. A file name in it that
    isn't UTF-8 goes in as the bytes it has, as the export routes send it (TextResponse). Returns the name written and
    its mode, which a disk without permissions (FAT, NTFS) sets for every file whatever was asked."""
    data = text.encode("utf-8", "surrogateescape")
    stem, ext = os.path.splitext(name)
    dfd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for i in range(1, 1000):
            target = name if i == 1 else f"{stem} ({i}){ext}"
            try:
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                             dir_fd=dfd)
            except FileExistsError:
                continue
            with trees.own_or_none(fd, target, dfd), os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
                mode = stat.S_IMODE(os.fstat(f.fileno()).st_mode)
            return target, mode
    finally:
        os.close(dfd)
    raise FileExistsError(errno.EEXIST, f"there are too many files named like {name} there already")
