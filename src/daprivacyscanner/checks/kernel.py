"""Kernel and physical attack surface (kern.*)."""

from __future__ import annotations

import csv
import datetime as dt
import gzip
import io
import json
import os
import re
import time
from contextlib import contextmanager
from dataclasses import dataclass

from .. import ini
from ..host import Unreadable
from ..model import Evidence, Note, Outcome, Status
from . import Check, Scan, register
from ._util import (PROC_HIDDEN, absent, failed, installed, isfile, passed, proc_hidepid, read_text, sys_children, unknown,
                    warned)


# The packages the running system's core is made of: the kernel (on Debian and Ubuntu a meta package
# such as linux-generic moves to the new one) and CPU microcode, which fixes the processor's own flaws.
KERNEL_PACKAGE = re.compile(
    r"^(?!.*-(?:headers|docs)$)(?:"
    r"linux-(?:image|generic|signed-image|modules|virtual|lowlatency|oem)\S*"      # Debian, Ubuntu, Mint
    r"|linux(?:-lts|-zen|-hardened|-rt|-rt-lts|-cachyos[\w-]*)?"                   # Arch, CachyOS
    r"|kernel(?:-core|-default|-modules\S*)?"                                      # Fedora, openSUSE
    r"|intel-microcode|amd64-microcode|intel-ucode|amd-ucode|microcode_ctl|ucode-intel|ucode-amd)$")


def package_names(pm: str, out: str) -> list[str]:
    """The names of the packages in `apt list --upgradable`, `dnf check-update`, `pacman -Qu` or
    `zypper list-updates` output."""
    if pm == "apt":
        return [ln.split("/", 1)[0] for ln in out.splitlines() if "/" in ln and "[upgradable" in ln]
    if pm == "dnf":
        return [ln.split()[0].rsplit(".", 1)[0] for ln in out.splitlines() if re.match(r"^\S+\.\S+\s+\S+\s+\S+$", ln)]
    if pm == "pacman":
        return [ln.split()[0] for ln in out.splitlines() if ln.strip()]
    if pm == "zypper":
        return [f[2].strip() for f in (ln.split("|") for ln in out.splitlines() if ln.startswith("v ")) if len(f) > 2]
    return []


def _release_key(release: str) -> tuple:
    return tuple(int(t) if t.isdigit() else t for t in re.findall(r"\d+|[^\d.\-_+~]+", release))


def kernel_restart(scan: Scan) -> tuple[bool | None, list[Evidence]]:
    """Whether a newer kernel is installed than the one running (it takes a restart), from the
    kernels in /usr/lib/modules: one of the same build (generic, arch, fc41...) with a higher
    version, or the running one's modules gone (updated in place, as on Arch). None when there
    is no kernel of the machine's own to compare with (a container)."""
    host = scan.host
    if scan.context["virtualization"] == "container":
        return False, []
    running = (host.read_sys("/proc/sys/kernel/osrelease") or "").strip()
    dirs = {d.name: d for base in ("/usr/lib/modules", "/lib/modules") for d in sys_children(host, base)
            if d.is_dir()}
    # a folder in /usr/lib/modules that holds no kernel of its own (Omarchy keeps a ".old" one) is looked up in /boot,
    # which may be root's alone (0700 there): pathlib's exists() raises for that and failed the whole check, where a
    # kernel that can't be seen is simply not counted (none counted at all is "can't tell", below)
    kernels = [n for n, d in dirs.items() if isfile(d / "vmlinuz") or isfile(host.sys_path(f"/boot/vmlinuz-{n}"))]
    if not running or not kernels:
        return None, []
    ev = [Evidence.val("Running kernel", running)]
    if running not in dirs:
        return True, ev + [Evidence.val("Its modules", "gone: the kernel was updated since it started")]
    shape = re.sub(r"\d+", "#", running)
    try:
        newest = max((k for k in kernels if re.sub(r"\d+", "#", k) == shape), key=_release_key, default=None)
        newer = newest is not None and _release_key(newest) > _release_key(running)
    except TypeError:
        return None, ev
    if newer:
        return True, ev + [Evidence.val("Newest installed kernel", newest)]
    return False, ev


def updates_outcome(pm: str, names: list[str] | None, security: int | None, ev: list[Evidence],
                    restart: bool | None, *, fresh: bool = False, extra: int = 0, notes=()) -> Outcome:
    """kern.updates and kern.updates_refreshed: what is waiting, graded by what it is. A kernel
    (or microcode) update, or a newer kernel installed than the one running, matters most:
    everything else, including the isolation between programs and accounts, runs on it. Then
    updates marked as security fixes. Other updates are worth installing, but rarely urgent.
    The severity comes from the catalogue's modifiers on the findings set here."""
    notes = list(notes)
    if names is None:
        return unknown(f"Couldn't list pending updates with {pm}.", *ev, notes=notes)
    kernel = sorted({n for n in names if KERNEL_PACKAGE.match(n)})
    total = len(names) + extra
    ev = [Evidence.count("Pending updates", len(names)), *ev]
    if security is None:
        ev.insert(1, Evidence.val("Security updates", f"{pm} doesn't say which updates are security fixes"))
    else:
        ev.insert(1, Evidence.count("Security updates", security))
    if kernel:
        ev.insert(2, Evidence.val("Kernel or microcode updates", ", ".join(kernel[:6])))
    findings = {"kernel_update_pending": bool(kernel), "kernel_restart_pending": restart,
                "security_updates_pending": (security > 0) if security is not None else (None if names else False)}
    plural = lambda n, word: f"{n} {word}{'s are' if n > 1 else ' is'}"   # noqa: E731
    if kernel:
        head = "A kernel update is waiting to be installed"
    elif security:
        head = plural(security, "security update") + " waiting to be installed"
    elif total:
        head = plural(total, "update") + " waiting to be installed"
    else:
        head = ""
    more = []
    if (kernel and total > 1) or (security and not kernel and total > security):
        more.append(f"{total} updates in all")
    if kernel and security:
        more.append(f"{security} of them security fixes" if total > 1 else "marked as a security fix")
    if more:
        head += f" ({', '.join(more)})"
    summary = head + "." if head else ""
    if head and not (kernel or security):
        summary += " None is marked as a security fix." if security == 0 else \
            f" {pm} doesn't say whether any are security fixes."
    if restart:
        summary = "A newer kernel is installed than the one running: restart to use it." + (" " + summary if summary else "")
    if fresh and summary:
        summary += " Checked against fresh package lists."
    if not summary:
        return passed("Everything is up to date" + (", checked against fresh package lists." if fresh else "."),
                      *ev, findings=findings, notes=notes)
    if kernel or restart or security:
        return failed(summary, *ev, findings=findings, notes=notes)
    return warned(summary, *ev, findings=findings, notes=notes)


# kern.updates passes only on package lists refreshed this recently: "nothing waiting" in lists months old says
# nothing (pacman -Qu compares with sync databases only pacman -Sy refreshes; an Arch machine not updated since the
# spring said "Everything is up to date")
FRESH_DAYS = 7


@dataclass(frozen=True)
class Refreshed:
    """When the package lists were last refreshed, as far as can be shown: `at` exactly (`exact`, a stamp written
    after a successful refresh) or at the latest (the newest list's own date, which is the server's: apt and pacman
    give a downloaded file the server's Last-Modified time, so it was downloaded after that)."""
    at: float
    exact: bool

    @property
    def days(self) -> float:
        return max(0.0, (time.time() - self.at) / 86400)

    @property
    def fresh(self) -> bool:
        return self.days <= FRESH_DAYS

    def words(self) -> str:
        d = int(self.days)
        if self.exact:
            return "today" if d == 0 else f"{d} day{'s' if d != 1 else ''} ago"
        n = d + 1
        return f"within the last {'day' if n == 1 else f'{n} days'}" if self.fresh else \
            f"when, couldn't be told: the newest list is {d} days old"

    def evidence(self) -> Evidence:
        return Evidence.val("Package lists last refreshed", self.words())


def _newest(paths) -> float | None:
    times = []
    for p in paths:
        try:
            times.append(p.stat().st_mtime)
        except OSError:
            continue
    return max(times) if times else None


def lists_refreshed(host, pm: str) -> Refreshed | None:
    """When `pm`'s package lists were last refreshed (Refreshed), or None when nothing says. apt: Ubuntu's
    update-success-stamp (APT::Update::Post-Invoke-Success in 15update-stamp, update-notifier-common; Mint has none),
    else the newest list file's date (tested on Mint 22.3 and Ubuntu 26.04: whole seconds, the server's); pkgcache.bin
    is rebuilt by an install too, so it proves nothing. pacman: the sync databases' dates (libalpm sets the server's),
    offline.db left out. dnf: each repository's repodata/repomd.xml (DNF4's /var/cache/dnf, DNF5's /var/cache/libdnf5;
    local times of the last download or check, seen on Fedora 44). zypper: its raw cache's repomd.xml. VERIFY: zypper's
    cache times."""
    if pm == "apt":
        stamp = _newest([host.sys_path("/var/lib/apt/periodic/update-success-stamp")])
        lists = _newest([p for p in sys_children(host, "/var/lib/apt/lists") if p.name != "lock" and p.is_file()])
        if stamp is not None and (lists is None or stamp >= lists):
            return Refreshed(stamp, True)
        return Refreshed(lists, False) if lists is not None else None
    if pm == "pacman":
        t = _newest([p for p in sys_children(host, "/var/lib/pacman/sync") if p.suffix == ".db" and p.stem != "offline"])
        return Refreshed(t, False) if t is not None else None
    if pm == "dnf":
        folder = "/var/cache/libdnf5" if is_dnf5(host) else "/var/cache/dnf"
        t = _newest(host.sys_path(folder).glob("*/repodata/repomd.xml"))
        return Refreshed(t, False) if t is not None else None
    if pm == "zypper":
        t = _newest(host.sys_path("/var/cache/zypp/raw").glob("*/repodata/repomd.xml"))
        return Refreshed(t, False) if t is not None else None
    return None


REFRESH_COMMAND = {"apt": "sudo apt update", "pacman": "sudo pacman -Syu", "dnf": "sudo dnf check-update --refresh",
                   "zypper": "sudo zypper refresh"}


@dataclass
class Pending:
    """What kern.updates found waiting, from the package lists already on disk."""
    pm: str
    names: list[str] | None                 # the pending updates' package names; None: couldn't list them
    security: int | None                    # how many are security fixes; None: the package manager doesn't say
    evidence: list[Evidence]
    why: str = ""                           # why they couldn't be listed
    refreshed: Refreshed | None = None      # when the lists were last refreshed, as far as can be shown


def _pending(scan: Scan) -> Pending | None:
    """The pending updates from the package lists already on disk, with when those were last refreshed (first in the
    evidence)."""
    p = _pending_lists(scan)
    if p is not None:
        p.refreshed = lists_refreshed(scan.host, p.pm)
        if p.refreshed is not None:
            p.evidence.insert(0, p.refreshed.evidence())
    return p


def _pending_lists(scan: Scan) -> Pending | None:
    """The pending updates from the package lists already on disk: nothing is downloaded (the app never goes online),
    and nothing is written (rule 4: dnf5 gets a cache of its own in memory)."""
    from ._util import systemctl_state
    host = scan.host
    if installed(host, "apt"):
        r = host.run("apt", "list", "--upgradable")
        lines = [ln for ln in r.stdout.splitlines() if "/" in ln and "[upgradable" in ln]
        security: int | None = sum(1 for ln in lines if "-security" in ln)
        ev = []
        # Mint's Update Manager installs them itself when its automation is on (Edit → Preferences → Automation)
        mint = systemctl_state(host, "is-enabled", "mintupdate-automation-upgrade.timer") == "enabled"
        ev.append(Evidence.val("Automatic security updates", "on" if apt_unattended(scan) or mint else "off"))
        if mint:
            ev.append(Evidence.val("Update Manager's automatic updates", "on"))
        return Pending("apt", package_names("apt", r.stdout) if r.ok else None, security, ev)
    if installed(host, "dnf", "dnf5"):
        return _dnf_pending(scan)
    if installed(host, "pacman"):
        return _pacman_pending(scan)
    if installed(host, "zypper"):
        r = host.run("zypper", "--non-interactive", "--no-refresh", "list-updates")
        p = host.run("zypper", "--non-interactive", "--no-refresh", "list-patches", "--category", "security")
        security = len([ln for ln in p.stdout.splitlines() if re.search(r"\|\s*security\s*\|", ln)]) if p.ok else None
        return Pending("zypper", package_names("zypper", r.stdout) if r.ok else None, security, [])
    return None


def dnf_automatic(host) -> bool:
    """dnf-automatic installs updates by itself: its -install timer (DNF4), or dnf-automatic.timer or DNF5's
    dnf5-automatic.timer with apply_updates = yes ([commands] in /etc/dnf/automatic.conf, over DNF5's defaults)."""
    from ._util import systemctl_state
    if systemctl_state(host, "is-enabled", "dnf-automatic-install.timer") == "enabled":
        return True
    if not any(systemctl_state(host, "is-enabled", t) == "enabled" for t in ("dnf-automatic.timer", "dnf5-automatic.timer")):
        return False
    layers = []
    for path in ("/usr/share/dnf5/dnf5-plugins/automatic.conf", "/etc/dnf/automatic.conf"):
        try:
            layers.append(ini.parse(host.read_sys(path) or ""))
        except Unreadable:
            continue
    return ini.truthy(ini.get(ini.merge(*layers), "commands", "apply_updates")) is True


def is_dnf5(host) -> bool:
    """dnf is DNF5 from Fedora 41 (/usr/bin/dnf a link to dnf5); before, dnf5 could be installed beside DNF4, whose
    cache it doesn't use. Told from the link, never by running it: even `dnf --version` writes ~/.local/state/dnf5.log."""
    dnf_link = next((host.sys_path(f"{d}/dnf") for d in ("/usr/bin", "/bin") if host.sys_path(f"{d}/dnf").exists()), None)
    return installed(host, "dnf5") and (dnf_link is None or os.path.basename(os.path.realpath(dnf_link)) == "dnf5")


DNF5_NO_RUNTIME = ("dnf5 needs a folder of its own to read the package lists in, and there is no runtime folder "
                   "($XDG_RUNTIME_DIR) to keep it in memory")


@contextmanager
def dnf5_away_from_home(host, cache_only: bool = True):
    """dnf5's options for a run as the user that writes nothing in the home folder, or None without a runtime folder.
    Run as a user, DNF5 copies the system's metadata into its own cache (~/.cache/libdnf5: 105 MB on Fedora 44) and
    writes ~/.local/state/dnf5.log, at every scan, scheduled ones too: a scan never writes (rule 4), and the online
    test, which downloads the lists afresh, would leave them there. It gets a cache and a log folder of its own in the
    runtime folder, in memory, removed at once (tested on Fedora 44: nothing in the home folder; with the system's
    cache folder itself it can't run, needing to rewrite its .solv files)."""
    import shutil
    import tempfile
    runtime = host.environ.get("XDG_RUNTIME_DIR") or ""
    if not runtime or not os.path.isdir(runtime):
        yield None
        return
    tmp = tempfile.mkdtemp(prefix="daprivacyscanner-dnf.", dir=runtime)
    try:
        yield ((("-C",) if cache_only else ()) + (f"--setopt=cachedir={tmp}/cache", f"--setopt=logdir={tmp}/log"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _dnf_pending(scan: Scan) -> Pending:
    """DNF5 reads the lists away from the home folder (dnf5_away_from_home); DNF4 run with -C reads the system's cache
    as it is."""
    host = scan.host
    ev = [Evidence.val("Automatic updates", "on" if dnf_automatic(host) else "off")]
    if is_dnf5(host):
        with dnf5_away_from_home(host) as opts:
            if opts is None:
                return Pending("dnf", None, None, ev, DNF5_NO_RUNTIME)
            r = host.run("dnf5", *opts, "-q", "check-update", timeout=300)
            security = dnf_security(scan, *opts, program="dnf5")
    else:
        r = host.run("dnf", "-C", "-q", "check-update")
        security = dnf_security(scan, "-C")
    return Pending("dnf", package_names("dnf", r.stdout) if r.returncode in (0, 100) else None, security, ev)


def pacman_repositories(host) -> list[str]:
    """The repositories /etc/pacman.conf names ([core], [extra]...; [options] isn't one)."""
    try:
        text = host.read_sys("/etc/pacman.conf") or ""
    except Unreadable:
        return []
    return [m.group(1) for m in re.finditer(r"^\s*\[([^\]]+)\]", text, re.M) if m.group(1) != "options"]


def _pacman_pending(scan: Scan) -> Pending:
    """pacman -Qu exits 1 both when nothing is waiting and on an error: on a fresh Omarchy, which has only
    sync/offline.db, it warned "database file for 'core' does not exist" and the check said up to date while 12 updates
    waited. Without the repositories' lists it couldn't check. pacman marks nothing as a security fix (arch-audit
    would, but it goes online)."""
    host = scan.host
    have = {p.stem for p in sys_children(host, "/var/lib/pacman/sync") if p.suffix == ".db"}
    missing = [repo for repo in pacman_repositories(host) if repo not in have]
    ev: list[Evidence] = []
    r = host.run("pacman", "-Qu")
    gone = re.findall(r"database file for '([^']+)' does not exist", r.stderr)
    if missing or gone:
        names = ", ".join(dict.fromkeys(missing + gone))
        return Pending("pacman", None, None, ev, f"the package lists of {names} have never been downloaded here "
                       "(sudo pacman -Syu does, and installs what is waiting)")
    if r.returncode not in (0, 1) or "error:" in r.stderr:
        return Pending("pacman", None, None, ev, (r.stderr.strip().splitlines() or ["pacman -Qu failed"])[-1][:150])
    return Pending("pacman", package_names("pacman", r.stdout), None, ev)


def firmware_updates(scan: Scan) -> list[str] | None:
    """The devices with a firmware update waiting, from the metadata fwupd already has (nothing is refreshed);
    None where it can't be asked: no fwupd, or a virtual machine, which has no firmware of its own to update."""
    host = scan.host
    if scan.context["virtualization"] != "none" or not installed(host, "fwupdmgr"):
        return None
    r = host.run("fwupdmgr", "get-updates", "--json", "--no-metadata-check", "--no-unreported-check",
                 "--no-reboot-check", timeout=30)
    try:
        data = json.loads(r.stdout[r.stdout.index("{"):])
    except ValueError:
        return None
    devices = data.get("Devices") if isinstance(data, dict) else None
    if not isinstance(devices, list):
        return None
    return [str(d.get("Name") or "a device") for d in devices if isinstance(d, dict) and d.get("Releases")]


def apt_unattended(scan: Scan) -> bool:
    """APT::Periodic::Unattended-Upgrade as apt sees it: apt.conf, then apt.conf.d in name order, the
    last value winning (so the app's own 52daprivacyscanner-auto-upgrades counts as well as 20auto-upgrades)."""
    host, value = scan.host, None
    files = ["/etc/apt/apt.conf"] + [f"/etc/apt/apt.conf.d/{p.name}" for p in sys_children(host, "/etc/apt/apt.conf.d")
                                     if not p.name.endswith((".dpkg-old", ".dpkg-dist", ".bak", "~"))]
    for f in files:
        try:
            text = host.read_sys(f) or ""
        except Unreadable:
            continue
        for m in re.finditer(r'^\s*APT::Periodic::Unattended-Upgrade\s+"(\w+)"', text, re.M):
            value = m.group(1)
    return value not in (None, "0", "false")


ARCHES = frozenset({"x86_64", "noarch", "i686", "aarch64", "ppc64le", "s390x", "armv7hl", "riscv64", "src"})
_NEVRA = re.compile(r"^(?P<name>.+)-(?:\d+:)?[^-]+-[^-]+\.(?P<arch>[A-Za-z0-9_]+)$")


def security_packages(out: str) -> set[tuple[str, str]]:
    """(name, arch) of each package `updateinfo list --security` names: DNF4's lines (ADVISORY SEVERITY/Sec. NEVRA)
    and DNF5's (ADVISORY security SEVERITY NEVRA ISSUED-DATE ISSUED-TIME, whose last field is a time: 244 package
    lines were counted as 60 on Fedora 44). A package fixed by several advisories, or several versions of it, is one
    update to install."""
    out_ = set()
    for ln in out.splitlines():
        if not re.search(r"/Sec\.|\bsecurity\b", ln, re.I):
            continue
        for field in ln.split()[1:]:
            m = _NEVRA.match(field)
            if m and m.group("arch") in ARCHES:
                out_.add((m.group("name"), m.group("arch")))
                break
    return out_


def dnf_security(scan: Scan, *opts: str, program: str = "dnf") -> int | None:
    """How many pending updates dnf's advisories mark as security fixes, or None when it can't say
    (no advisory data in its cache)."""
    r = scan.host.run(program, *opts, "-q", "updateinfo", "list", "--security", timeout=300)
    if not r.ok:
        return None
    return len(security_packages(r.stdout))


def no_pass_when_unsupported(scan: Scan, o: Outcome) -> Outcome:
    """On a release that no longer gets security updates, "nothing is waiting" isn't a pass: there is nothing left
    to wait for. What is waiting is still worth installing, and says so."""
    ended = support_ended(scan)
    if not ended:
        return o
    if o.status is Status.PASS:
        return unknown(f"No updates are waiting, but that says nothing here: {ended}, so fixes for what has been "
                       "found since never arrive (see kern.release_unsupported).", *o.evidence, notes=o.notes)
    o.notes.append(Note("risk", "These are the last updates this release gets",
                        f"{ended}. Installing what is waiting doesn't bring it up to date.",
                        related=("kern.release_unsupported",)))
    return o


@register
class Updates(Check):
    id = "kern.updates"
    reads_context = ("virtualization",)

    def detect(self, scan: Scan) -> Outcome:
        result = _pending(scan)
        if result is None:
            return unknown("No supported package manager (apt, dnf, pacman, zypper) was found.")
        pm, names, security, ev = result.pm, result.names, result.security, result.evidence
        restart, kev = kernel_restart(scan)
        note = Note("limitation", "Based on the package lists already on this machine",
                    "The app never goes online, so it doesn't refresh the lists first; updates published since your "
                    "last refresh aren't counted. Flatpak and Snap updates aren't checked for the same reason.")
        if names is None and result.why:
            return unknown(f"Couldn't list pending updates with {pm}: {result.why}.", *ev, *kev, notes=[note])
        firmware = firmware_updates(scan) or []
        if firmware:
            ev.append(Evidence.val("Firmware updates", ", ".join(firmware[:6])))
        o = updates_outcome(pm, names, security, ev + kev, restart, extra=len(firmware), notes=[note])
        if firmware and o.status in (Status.FAIL, Status.WARN):
            n = len(firmware)
            o.summary += f" {n} of them {'are' if n > 1 else 'is'} firmware, which the system's updater may not install."
        o = stale_lists(o, pm, result.refreshed)
        return no_pass_when_unsupported(scan, o)


def stale_lists(o: Outcome, pm: str, refreshed: Refreshed | None) -> Outcome:
    """A pass may only claim what was read (the review of 2026-11-12): "nothing waiting" in package lists that weren't
    refreshed in the last FRESH_DAYS, or of an age nothing shows, says nothing (pacman -Qu compares with sync databases
    only pacman -Sy refreshes: an Arch machine not updated for months said "Everything is up to date"), so it is
    couldn't tell, pointing at the online test, which downloads fresh lists. What is waiting is still waiting: the
    finding stays, with a note that more may be."""
    if refreshed is not None and refreshed.fresh:
        if o.status is Status.PASS:
            o.summary = f"Nothing is waiting in the package lists, refreshed {refreshed.words()}."
        return o
    when = ("when they were last refreshed couldn't be told" if refreshed is None
            else f"they were last refreshed {refreshed.words()}" if refreshed.exact
            else f"nothing shows they were refreshed in the last {FRESH_DAYS} days (the newest is {int(refreshed.days)} "
                 "days old)")
    how = f"refresh them ({REFRESH_COMMAND[pm]})" if pm in REFRESH_COMMAND else "refresh them"
    if o.status is Status.PASS:
        return unknown(f"Nothing is waiting in the package lists on this computer, but {when}, so updates published "
                       f"since aren't known. The online test kern.updates_refreshed downloads fresh lists and counts "
                       f"again; or {how}.", *o.evidence, notes=o.notes)
    o.notes.append(Note("limitation", "More may be waiting",
                        f"The package lists are what this count is made from, and {when}: updates published since "
                        f"aren't in them. The online test kern.updates_refreshed counts against fresh lists; or {how}.",
                        related=("kern.updates_refreshed",)))
    return o


# ------------------------------------------------------------------ the release's end of support

SOON_DAYS = 90
ROLLING = frozenset({"arch", "opensuse-tumbleweed", "opensuse-slowroll", "void", "gentoo", "solus"})
DISTRO_INFO = "/usr/share/distro-info"


def _today() -> dt.date:
    return dt.date.today()


def _date(text: str | None) -> dt.date | None:
    try:
        return dt.date.fromisoformat((text or "").strip())
    except ValueError:
        return None


def long_date(d: dt.date) -> str:
    return f"{d.day} {d:%B %Y}"


def os_release_fields(host) -> dict[str, str]:
    text = host.read_sys("/etc/os-release") or host.read_sys("/usr/lib/os-release") or ""
    out = {}
    for ln in text.splitlines():
        k, sep, v = ln.partition("=")
        if sep and re.fullmatch(r"[A-Z0-9_]+", k.strip()):
            out[k.strip()] = v.strip().strip("\"'")
    return out


@dataclass(frozen=True)
class Support:
    """Until when a release gets security updates, as this computer's own records say."""
    name: str                           # "Linux Mint 22.3", as os-release names it
    end: dt.date | None = None          # the distribution's own security support
    source: str = ""                    # where the date was read
    base: str = ""                      # "Ubuntu 24.04 LTS", for what is built on another's release
    family: str = ""                    # ubuntu | debian | devuan, when read from distro-info
    own: bool = True                    # the distribution itself, not one built on it
    extended: dt.date | None = None     # Ubuntu Pro's ESM, Debian's LTS
    applies: bool = True                # False: a rolling or development release
    why: str = ""                       # for `applies` False, or no `end`: what to tell the user


def release_support(host) -> Support:
    """SUPPORT_END from os-release where the distribution sets it; for Ubuntu, Debian, Devuan and what is built on
    them, the release's row in distro-info-data. Never a date of the app's own: one that isn't on the machine is
    unknown."""
    rel = os_release_fields(host)
    ident, like = rel.get("ID", "").lower(), set(rel.get("ID_LIKE", "").lower().split())
    name = rel.get("PRETTY_NAME") or rel.get("NAME") or ident or "This system"
    if not rel:
        return Support(name, why="/etc/os-release couldn't be read, so the app can't tell which release this is.")
    end = _date(rel.get("SUPPORT_END"))
    if end:
        return Support(name, end, "SUPPORT_END in /etc/os-release")
    if rel.get("BUILD_ID", "").lower() == "rolling" or ident in ROLLING or "arch" in like:
        return Support(name, applies=False, why=f"{name} is a rolling release: it has no end of support, only updates "
                       "to keep installing.")
    for key, family in (("UBUNTU_CODENAME", "ubuntu"), ("DEBIAN_CODENAME", "debian"),
                        ("VERSION_CODENAME", ident if ident in ("ubuntu", "debian", "devuan") else "")):
        series = rel.get(key, "").lower()
        if not (series and family):
            continue
        path = f"{DISTRO_INFO}/{family}.csv"
        text = host.read_sys(path)
        if text is None:
            # Debian 13's GNOME, KDE and Xfce desktops don't install it (its Cinnamon one does, and Debian 12's did;
            # Ubuntu and Mint have it): the package is small and the distribution's own
            return Support(name, why=f"The list of {family.capitalize()} releases and their end dates ({path}) isn't on "
                           "this computer, so the app can't tell when support for this one ends. It comes with a small "
                           "package of the distribution's own: sudo apt install distro-info-data, then scan again.")
        row = next((r for r in csv.DictReader(io.StringIO(text)) if (r.get("series") or "").lower() == series), None)
        if row is None:
            return Support(name, why=f"{path} doesn't list this release ({series}), so the app can't tell when its "
                           "support ends.")
        own = ident == family
        base = f"{family.capitalize()} {row.get('version') or series}".strip()
        released = _date(row.get("release"))
        if series in ("sid", "testing", "unstable", "ceres") or released is None or released > _today():
            return Support(name, applies=False, base="" if own else base,
                           why=f"{name if own else base} is a development release: it has no end of support of its "
                           "own, and gets its fixes as they arrive.")
        end = _date(row.get("eol"))
        if end is None:
            return Support(name, base="" if own else base, why=f"{path} gives no end date for {base}.")
        # Ubuntu Pro is for Ubuntu itself, not for what is built on it; Debian's LTS comes through the same archive
        extended = _date(row.get("eol-lts") if family == "debian" else row.get("eol-esm") if own else None)
        return Support(name, end, path, "" if own else base, family, own,
                       extended if extended and extended > end else None)
    if not rel.get("VERSION_ID"):
        return Support(name, applies=False, why=f"{name} has no numbered releases: it has no end of support, only "
                       "updates to keep installing.")
    return Support(name, why=f"Nothing on this computer says when {name} stops getting security updates. Look for "
                   "its end of support (end of life) date on the distribution's site.")


def ubuntu_pro(host) -> bool:
    """Ubuntu Pro's extended security updates in use: its apt source is written when the machine is attached."""
    return any(host.sys_path(f"/etc/apt/sources.list.d/ubuntu-esm-infra.{ext}").is_file() for ext in ("list", "sources"))


def support_ended(scan: Scan) -> str:
    """For the update checks: "X stopped getting security updates on ..." when nothing more will come, else ""."""
    s = release_support(scan.host)
    if not (s.applies and s.end) or _today() <= s.end:
        return ""
    if s.extended and _today() <= s.extended and (s.family == "debian" or (s.own and ubuntu_pro(scan.host))):
        return ""
    return f"{s.base or s.name} stopped getting security updates on {long_date(s.end)}"


@register
class ReleaseUnsupported(Check):
    id = "kern.release_unsupported"

    def detect(self, scan: Scan) -> Outcome:
        host = scan.host
        s = release_support(host)
        ev = [Evidence.val("Release", s.name)]
        if s.base:
            ev.append(Evidence.val("Built on", s.base))
        if not s.applies:
            return absent(s.why, *ev)
        if s.end is None:
            return unknown(s.why, *ev)
        today = _today()
        what = s.base or s.name
        built = f"{s.name} is built on {s.base}, and gets its security updates for as long as it does. " if s.base else ""
        ev += [Evidence.val("Security updates until", long_date(s.end)), Evidence.val("Read from", s.source)]
        if s.extended:
            ev.append(Evidence.val("Ubuntu Pro's updates until" if s.family == "ubuntu" else "Long Term Support until",
                                   long_date(s.extended)))
        if today <= s.end:
            left = (s.end - today).days
            if left <= SOON_DAYS:
                when = "today" if left == 0 else f"on {long_date(s.end)}, in {left} day{'' if left == 1 else 's'}"
                return warned(f"{built}{what} stops getting security updates {when}. Plan the move to a newer "
                              "release.", *ev)
            return passed(f"{built}{what} gets security updates until {long_date(s.end)}.", *ev)
        ended = f"{built}{what} stopped getting security updates on {long_date(s.end)}."
        if s.extended and today <= s.extended:
            if s.family == "debian":
                return warned(f"{ended} Until {long_date(s.extended)} it gets Debian's Long Term Support: security fixes "
                              "from a separate team, for fewer packages and often later. Plan the move to a newer "
                              "release.", *ev)
            if s.own and ubuntu_pro(host):
                ev.append(Evidence.val("Ubuntu Pro", "in use"))
                return passed(f"{what}'s own updates ended on {long_date(s.end)}, and this computer gets Ubuntu Pro's "
                              f"security updates instead, until {long_date(s.extended)}.", *ev)
            if s.own:
                return failed(ended, *ev, notes=[Note(
                    "info", "Ubuntu Pro would extend it",
                    f"Ubuntu Pro (free for personal use on up to five computers) keeps security updates coming for "
                    f"this release until {long_date(s.extended)}. It needs an Ubuntu account, and the computer is "
                    "registered with Canonical. Moving to a newer release needs neither.")])
        return failed(ended, *ev)


SYSCTL_DIRS = ("/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d")


def sysctl_files(host) -> list[str]:
    """The files systemd-sysctl applies at boot, in its order: every *.conf of these folders by file name (one of the
    same name in /etc hides /run's, which hides /usr's), later ones winning; then /etc/sysctl.conf, which procps reads
    last (Debian and Ubuntu link it in as 99-sysctl.conf)."""
    names: dict[str, str] = {}
    for d in reversed(SYSCTL_DIRS):
        for p in sys_children(host, d):
            if p.name.endswith(".conf"):
                names[p.name] = f"{d}/{p.name}"
    out = [names[n] for n in sorted(names)]
    if host.sys_path("/etc/sysctl.conf").is_file() and not any(
            host.sys_path(f).is_symlink() and os.path.basename(os.readlink(host.sys_path(f))) == "sysctl.conf" for f in out):
        out.append("/etc/sysctl.conf")
    return out


def sysctl_set_after(host, key: str, dropin: str) -> list[tuple[str, str]]:
    """(file, value) for each file read after the app's drop-in (its name) that sets `key`: what is in force after the
    next start is the last of them, not the drop-in's."""
    files = sysctl_files(host)
    after = files[next((i for i, f in enumerate(files) if f.endswith("/" + dropin)), -1) + 1:] if any(
        f.endswith("/" + dropin) for f in files) else [f for f in files if os.path.basename(f) > dropin]
    out = []
    for f in after:
        try:
            text = host.read_sys(f) or ""
        except Unreadable:
            continue
        for line in text.splitlines():
            k, sep, v = line.strip().lstrip("-").partition("=")
            if sep and not line.lstrip().startswith(("#", ";")) and k.strip().replace("/", ".") == key:
                out.append((f, v.strip()))
    return out


def sysctl_undone_note(host, key: str, want: str, dropin: str) -> tuple[str | None, Note | None]:
    """The value a file read after the app's drop-in sets at the next start, when it isn't `want`, and a note saying
    so: the drop-in alone doesn't decide (an /etc/sysctl.conf with the opposite would undo the fix at the restart)."""
    later = sysctl_set_after(host, key, dropin)
    if not later or later[-1][1] == want:
        return None, None
    f, v = later[-1]
    return v, Note("risk", "A file read later sets it back at the next start",
                   f"{f} sets {key} = {v}, and is read after the app's own setting (/etc/sysctl.d/{dropin}): at the "
                   f"next start {key} is {v} again. Change it there (sudoedit {f}), or delete that line.")


PTRACE_DROPIN = "60-daprivacyscanner.conf"
DMESG_DROPIN = "60-daprivacyscanner-dmesg.conf"


@register
class PtraceScope(Check):
    id = "kern.ptrace_scope"

    def detect(self, scan: Scan) -> Outcome:
        v = (scan.host.read_sys("/proc/sys/kernel/yama/ptrace_scope") or "").strip()
        if not v:
            return failed("The Yama security module isn't active, so any process can read the memory of others you run.",
                          Evidence.val("ptrace_scope", "not available"))
        ev = [Evidence.val("ptrace_scope", v)]
        if v == "0":
            return failed("Any process you run can read the memory of your other processes.", *ev)
        later, note = sysctl_undone_note(scan.host, "kernel.yama.ptrace_scope", v, PTRACE_DROPIN)
        if note is not None and later == "0":
            return warned("Processes can't read each other's memory now, but at the next start a setting read later "
                          "lets them again.", *ev, notes=[note])
        return passed("Processes can't read each other's memory unless one started the other.", *ev)


def cmdline_value(cmdline: str, param: str) -> str | None:
    """The value of param= the kernel uses: the last one on its command line (its parsers keep overwriting, and
    arch/x86's cmdline_find_option returns the last instance)."""
    values = re.findall(rf"(?:^|\s){re.escape(param)}=(\S*)", cmdline)
    return values[-1] if values else None


def kstrtobool(value: str) -> bool | None:
    """A boolean boot option as the kernel reads it (lib/kstrtox.c kstrtobool, by its first characters): y, t, e, 1 and
    "on" are on; n, f, d, 0 and "off" off; anything else isn't taken (the built-in default stays)."""
    v = value.lower()
    if v[:1] in ("y", "t", "e", "1"):
        return True
    if v[:1] in ("n", "f", "d", "0"):
        return False
    if v[:1] == "o" and v[1:2] in ("n", "f"):
        return v[1:2] == "n"
    return None


def _kernel_option(scan: Scan, param: str, config: str) -> tuple[bool | None, Evidence]:
    cmdline = scan.host.read_sys("/proc/cmdline") or ""
    value = cmdline_value(cmdline, param)
    on = kstrtobool(value) if value is not None else None
    if on is not None:
        return on, Evidence.val(f"{param} on the command line", value)
    release = (scan.host.read_sys("/proc/sys/kernel/osrelease") or "").strip()
    text = None
    try:
        text = scan.host.read_sys(f"/boot/config-{release}") if release else None
    except Unreadable:
        text = None
    if text is None:
        try:
            with gzip.open(scan.host.sys_path("/proc/config.gz"), "rt") as f:
                text = f.read()
        except OSError:
            text = None
    if text is None:
        return None, Evidence.val("Kernel config", "not readable")
    on = re.search(rf"^{config}=y", text, re.M) is not None
    return on, Evidence.val(config, "y" if on else "not set")


class _InitOn(Check):
    param = config = on_text = off_text = cost_title = cost_text = ""

    def detect(self, scan: Scan) -> Outcome:
        on, ev = _kernel_option(scan, self.param, self.config)
        if on is None:
            return unknown(f"Couldn't tell whether {self.param} is on.", ev)
        if on:
            return passed(f"{self.param} is on: {self.on_text}.", ev)
        if ev.label.endswith("on the command line"):
            why = (f" Here a boot option turns it off ({self.param}={ev.value}); look in /etc/default/grub "
                   "(GRUB_CMDLINE_LINUX) or /etc/kernel/cmdline for where it is set.")
        else:
            why = f" Here the kernel is built with {self.config} off, so it is off unless the command line turns it on."
        return failed(f"{self.param} is off: {self.off_text}.", ev,
                      notes=[Note("info", self.cost_title, f"Adding {self.param}=1 to the kernel command line "
                                  + self.cost_text + why)])


@register
class InitOnFree(_InitOn):
    id = "kern.init_on_free"
    param, config = "init_on_free", "CONFIG_INIT_ON_FREE_DEFAULT_ON"
    on_text, off_text = "freed memory is wiped", "freed memory keeps its old contents until reused"
    cost_title = "Off by default almost everywhere"
    cost_text = ("wipes memory as it is freed. It costs noticeably more than init_on_alloc (several percent on "
                 "memory-heavy workloads), which is why distributions leave it off; worth it mainly on machines "
                 "that hold high-value secrets.")


@register
class InitOnAlloc(_InitOn):
    id = "kern.init_on_alloc"
    param, config = "init_on_alloc", "CONFIG_INIT_ON_ALLOC_DEFAULT_ON"
    on_text, off_text = "kernel memory is zeroed when allocated", "kernel memory isn't zeroed when allocated"
    cost_title = "Unusual to find off"
    cost_text = ("turns it back on. Being off isn't a serious threat in itself, but almost every distribution "
                 "kernel enables it: it costs almost nothing and meaningfully improves security. Off usually means a "
                 "custom kernel or a boot option (init_on_alloc=0) turned it off; worth finding out which.")


LANDLOCK_SCOPES = 6                     # Landlock ABI with scopes (abstract sockets, signals): Linux 6.12


def landlock_state(scan: Scan) -> tuple[str, int | None, list[Evidence]]:
    """("scopes" | "old" | "off" | "missing" | "unknown", ABI, evidence): whether this kernel's Landlock
    can keep a sandbox from abstract sockets and signals outside it. On the running system the kernel
    is asked (the ABI, or EOPNOTSUPP when it is built in but not turned on at boot); otherwise the
    active security modules and the kernel's version decide."""
    import errno
    from pathlib import Path
    host = scan.host
    release = (host.read_sys("/proc/sys/kernel/osrelease") or "").strip()
    lsm_text = host.read_sys("/sys/kernel/security/lsm")
    lsm = [m for m in (lsm_text or "").strip().split(",") if m] if lsm_text is not None else None
    ev = [Evidence.val("Running kernel", release or "unknown")]
    if lsm is not None:
        ev.append(Evidence.val("Active security modules", ",".join(lsm)))
    abi = None
    if host.root == Path("/"):
        from ..tools.sandbox import landlock_abi_errno
        abi, err = landlock_abi_errno()
        if abi is None and err == errno.EOPNOTSUPP:
            return "off", None, ev + [Evidence.val("Landlock", "built in, not turned on at boot")]
        if abi is None and err == errno.ENOSYS:
            return "missing", None, ev + [Evidence.val("Landlock", "not in this kernel")]
    if abi is None and lsm is not None and "landlock" not in lsm:
        built, cev = _kernel_option(scan, "landlock", "CONFIG_SECURITY_LANDLOCK")
        if built:
            return "off", None, ev + [Evidence.val("Landlock", "built in, not turned on at boot")]
        return ("missing" if built is False else "unknown"), None, ev + [cev]
    if abi is None:
        m = re.match(r"(\d+)\.(\d+)", release)
        if not m or lsm is None:
            return "unknown", None, ev
        abi = LANDLOCK_SCOPES if (int(m.group(1)), int(m.group(2))) >= (6, 12) else 1
        ev.append(Evidence.val("Landlock", "on" + (", with scopes (6.12 or later)" if abi >= LANDLOCK_SCOPES
                                                 else ", without scopes (before 6.12)")))
    else:
        ev.append(Evidence.val("Landlock ABI", abi))
    return ("scopes" if abi >= LANDLOCK_SCOPES else "old"), abi, ev


@register
class Landlock(Check):
    id = "kern.landlock"
    reads_context = ("virtualization",)

    def detect(self, scan: Scan) -> Outcome:
        if scan.context["virtualization"] == "container":
            return absent("In a container the host's kernel decides.")
        state, abi, ev = landlock_state(scan)
        if state == "scopes":
            return passed("Sandboxes can be kept from other programs' hidden sockets and signals (Landlock).", *ev)
        if state == "unknown":
            return unknown("Couldn't tell what this kernel's Landlock can do.", *ev)
        summary = {"old": "This kernel's Landlock is too old to keep a sandbox from the session's hidden sockets "
                          "(that needs Linux 6.12).",
                   "off": "Landlock is built into this kernel but not turned on at boot.",
                   "missing": "This kernel has no Landlock."}[state]
        return failed(summary, *ev)


# ------------------------------------------------------------------ kernel log and /proc

def _kernel_log(scan: Scan) -> str | None:
    """This boot's kernel messages, if this user may read them (dmesg, or the journal for members
    of adm / systemd-journal)."""
    r = scan.host.run("dmesg")
    if r.ok and r.stdout:
        return r.stdout
    r = scan.host.run("journalctl", "-k", "-b", "-q", "--no-pager", "-o", "cat")
    return r.stdout if r.ok and r.stdout else None


@register
class DmesgRestrict(Check):
    id = "kern.dmesg_restrict"

    def detect(self, scan: Scan) -> Outcome:
        v = (scan.host.read_sys("/proc/sys/kernel/dmesg_restrict") or "").strip()
        if not v:
            return unknown("Couldn't read kernel.dmesg_restrict.")
        ev = [Evidence.val("dmesg_restrict", v)]
        notes = []
        groups = _groups_of(scan)
        log_groups = sorted(groups & {"adm", "systemd-journal", "wheel"})       # journald's ACL names adm and wheel
        if log_groups:
            notes.append(Note("info", "You can read it through the journal anyway",
                              f"As a member of {', '.join(log_groups)}, you can read kernel messages with journalctl "
                              "whatever this setting says; it is about other accounts and programs that aren't."))
        if v == "0":
            return failed("Every account and program can read the kernel log, which records devices plugged in "
                          "and drives mounted.", *ev, notes=notes)
        later, note = sysctl_undone_note(scan.host, "kernel.dmesg_restrict", v, DMESG_DROPIN)
        if note is not None and later == "0":
            return warned("Only administrators can read the kernel log now, but at the next start a setting read later "
                          "lets every account read it again.", *ev, notes=notes + [note])
        return passed("Only administrators can read the kernel log.", *ev, notes=notes)


def _groups_of(scan: Scan) -> set[str]:
    from ._util import user_names
    login, _ = user_names(scan.host)
    out = set()
    for line in (scan.host.read_sys("/etc/group") or "").splitlines():
        f = line.split(":")
        if len(f) >= 4 and login and login in f[3].split(","):
            out.add(f[0])
    return out


@register
class ProcHidepid(Check):
    id = "kern.proc_hidepid"

    def detect(self, scan: Scan) -> Outcome:
        hidepid = proc_hidepid(scan.host)
        if hidepid is None:
            return unknown("Couldn't find the /proc mount.")
        ev = [Evidence.val("/proc hidepid", hidepid or "0 (default)")]
        if hidepid in PROC_HIDDEN:
            return passed("Other users can't see your processes or their command lines.", *ev)
        return failed("Every account can list the programs you run, with their full command lines.", *ev,
                      notes=[Note("info", "Why the app doesn't change this",
                                  "hidepid is a mount option for /proc in /etc/fstab (hidepid=invisible,gid=proc). "
                                  "systemd-logind, polkit and monitoring tools then need to be in that group, or "
                                  "logins and admin prompts can break, so it is left to you. Meanwhile, avoid "
                                  "passing passwords as command arguments.", ("auth.shell_history_secrets",))])


# ------------------------------------------------------------------ memory encryption

def memory_encryption(scan: Scan) -> tuple[str, str] | None:
    """(name, state) when the CPU can encrypt memory: state "on", "off" or "unknown". None when it
    can't, or in a VM (the host's memory is what matters)."""
    if scan.context["virtualization"] == "vm":
        return None
    flags = set()
    for line in (scan.host.read_sys("/proc/cpuinfo") or "").splitlines():
        if line.startswith("flags"):
            flags = set(line.split(":", 1)[1].split())
            break
    if "sme" in flags:
        # the last mem_encrypt= (cmdline_find_option), "on" or "off" exactly; anything else leaves the built-in default
        value = cmdline_value(scan.host.read_sys("/proc/cmdline") or "", "mem_encrypt")
        if value in ("on", "off"):
            return "AMD SME", value
        on, _ = _kernel_option(scan, "mem_encrypt", "CONFIG_AMD_MEM_ENCRYPT_ACTIVE_BY_DEFAULT")
        return "AMD SME", "unknown" if on is None else "on" if on else "off"
    if "tme" in flags:
        log = _kernel_log(scan) or ""
        if "x86/tme: enabled by BIOS" in log:
            return "Intel TME", "on"
        if "x86/tme: not enabled by BIOS" in log:
            return "Intel TME", "off"
        return "Intel TME", "unknown"
    return None


def memory_encryption_note(scan: Scan, for_dma: bool = False) -> Note | None:
    me = memory_encryption(scan)
    if me is None:
        return None
    name, state = me
    if for_dma:
        return Note("info", f"Memory encryption ({name}) doesn't stop this",
                    "It protects what can be read off the memory chips; a device with DMA access reads memory "
                    "through the memory controller instead. The IOMMU is what stops that.")
    if state == "on":
        return Note("info", f"Memory is encrypted ({name})",
                    "Reading the memory chips directly (a cold-boot attack) gets only ciphertext.")
    how = ("add mem_encrypt=on to the kernel command line; a few older devices and drivers don't work with it, "
           "so try it before relying on it" if name.startswith("AMD") else
           "turn it on in the firmware settings (often called Total Memory Encryption)")
    if state == "off":
        return Note("risk", f"This CPU can encrypt memory, but {name} is off",
                    f"With it on, reading the memory chips of a sleeping or just-switched-off machine gets only "
                    f"ciphertext. To use it, {how}.", ("kern.init_on_free",))
    return Note("info", f"This CPU can encrypt memory ({name})",
                f"Whether it is on couldn't be seen (the kernel log isn't readable). If it isn't, {how}.")


# Debian's and Ubuntu's cryptsetup-suspend: a drop-in that has systemd-suspend run its wrapper, which locks the LUKS
# volumes and wipes their keys before the computer sleeps (the package's file list, Ubuntu 26.04)
CRYPTSETUP_SUSPEND = ("/usr/lib/systemd/system/systemd-suspend.service.d/cryptsetup-suspend.conf",
                      "/lib/systemd/system/systemd-suspend.service.d/cryptsetup-suspend.conf")
# Plasma 6's PowerDevil: "When sleeping, enter" (powerdevilrc [Battery|AC][SuspendAndShutdown] SleepMode; its
# SleepMode enum: 1 standby, 2 hybrid sleep, 3 standby then hibernate) and the lid's action (LidAction: 1 sleep,
# 2 hibernate, 4 hybrid sleep, 0 nothing...). VERIFY: the enum's numbers, on a laptop with Plasma 6.
PLASMA_SLEEP_THEN_HIBERNATE, PLASMA_SLEEP, PLASMA_HIBERNATE = "3", "1", "2"


def sleep_setup(scan: Scan) -> tuple[str | None, str, list[Evidence]]:
    """What takes the disk keys out of memory when this computer sleeps, as set up: "cryptsetup-suspend" (locks the
    disk while asleep), "hibernate" (closing the lid hibernates), "suspend-then-hibernate", or None; where that is set,
    in words, and the evidence. The desktop handles the lid itself where it can: Plasma's PowerDevil and Cinnamon's
    settings daemon hold logind's lid inhibitor (seen on Mint 22.3: inhibit-lid-switch), so logind's HandleLidSwitch
    counts only elsewhere."""
    from ..context import systemd_config
    host = scan.host
    ev = []
    if any(host.sys_path(p).is_file() for p in CRYPTSETUP_SUSPEND):
        return "cryptsetup-suspend", "cryptsetup-suspend", [Evidence.val("cryptsetup-suspend", "installed")]
    desk = scan.context.desktop
    names = set(desk.names)
    if desk.is_kde:
        mode = scan.kde.get("powerdevilrc", ("Battery", "SuspendAndShutdown"), "SleepMode") or PLASMA_SLEEP
        lid = scan.kde.get("powerdevilrc", ("Battery", "SuspendAndShutdown"), "LidAction") or PLASMA_SLEEP
        ev.append(Evidence.val("Plasma, on battery", f"lid action {lid}, sleep mode {mode}"))
        if lid == PLASMA_HIBERNATE:
            return "hibernate", "Plasma's power settings", ev
        if lid == PLASMA_SLEEP and mode == PLASMA_SLEEP_THEN_HIBERNATE:
            return "suspend-then-hibernate", "Plasma's power settings", ev
        return None, "Plasma's power settings", ev
    if names & {"x-cinnamon", "cinnamon"}:
        schema = "org.cinnamon.settings-daemon.plugins.power"
        lid = scan.gnome.gsettings(schema, "lid-close-battery-action")
        inhibit = scan.gnome.gsettings(schema, "inhibit-lid-switch")
        if lid is not None:
            ev.append(Evidence.val("Cinnamon, lid closed on battery", str(lid)))
        if lid == "hibernate":
            return "hibernate", "Cinnamon's power settings", ev
        if inhibit is not False:
            return None, "Cinnamon's power settings", ev
    cfg, _ = systemd_config(host, "logind.conf")
    action = (ini.get(cfg, "Login", "HandleLidSwitch") or "suspend").strip()
    ev.append(Evidence.val("logind HandleLidSwitch", action))
    if action in ("hibernate", "suspend-then-hibernate"):
        return action, "logind's settings", ev
    return None, "logind's settings", ev


def hibernate_delay(scan: Scan) -> str:
    """How long suspend-then-hibernate sleeps first, in words: sleep.conf's HibernateDelaySec, or systemd's own
    estimate from the battery (sleep.conf(5), systemd 252 and later)."""
    from ..context import systemd_config
    from .encryption import timespan
    cfg, _ = systemd_config(scan.host, "sleep.conf")
    delay = (ini.get(cfg, "Sleep", "HibernateDelaySec") or "").strip()
    seconds = timespan(delay) if delay else None
    if not seconds:
        return "when the battery runs low"
    if seconds >= 3600 and seconds % 3600 == 0:
        n, unit = int(seconds // 3600), "hour"
    else:
        n, unit = round(seconds / 60), "minute"
    return f"after {n} {unit}{'s' if n != 1 else ''}"


@register
class SuspendKeysInRam(Check):
    id = "kern.suspend_keys_in_ram"
    reads_context = ("hibernation", "virtualization")

    def detect(self, scan: Scan) -> Outcome:
        from .encryption import hibernation_encrypted
        read = scan.host.read_sys("/sys/power/state")
        if read is None:                                    # (a kernel that can't suspend has the file, with "disk" alone or nothing in it)
            return unknown("/sys/power/state isn't there, so whether this machine can suspend isn't known.")
        state = read.split()
        # suspend-to-idle (freeze) and standby keep memory powered, keys included, as suspend to RAM (mem) does
        if not {"mem", "freeze", "standby"} & set(state):
            if set(state) - {"disk"}:
                return unknown(f"/sys/power/state says something the app doesn't know ({' '.join(state)[:60]}), so whether this machine can suspend isn't known.")
            return passed("This machine can't suspend, so no key is left in memory while it sleeps.")
        me = memory_encryption_note(scan)
        travel = Note("info", "Shut down when travelling",
                      "A stolen laptop that is asleep can have its keys read from memory by DMA or cold-boot attacks. "
                      "Shutting down (or hibernating to encrypted swap) clears them.", ("kern.dma",))
        how, where, ev = sleep_setup(scan)
        ev = [Evidence.val("Sleep states", " ".join(state)), *ev]
        if how == "cryptsetup-suspend":
            return passed("While asleep, the disk is locked and its key wiped from memory (cryptsetup-suspend).", *ev)
        if how in ("hibernate", "suspend-then-hibernate"):
            does = ("closing the lid hibernates the computer" if how == "hibernate" else
                    f"closing the lid suspends, then hibernates {hibernate_delay(scan)}")
            ok = hibernation_encrypted(scan)
            ev.append(Evidence.val("Closing the lid", f"{how} ({where})"))
            if ok:
                return passed(f"In {where}, {does}: the keys leave memory, and the hibernation image is encrypted.", *ev,
                              notes=[Note("info", "Suspend from the menu still keeps them",
                                          "Choosing Suspend (Sleep) in the power menu, or the suspend key, suspends as "
                                          "before, keys in memory." + (" Until the computer hibernates, they are in "
                                                                       "memory too." if how != "hibernate" else ""))])
            why = ("the hibernation image would go to unencrypted storage" if ok is False and scan.context["hibernation"]
                   else "hibernation doesn't work here" if scan.context["hibernation"] is False
                   else "whether hibernation works here couldn't be told")
            return failed(f"In {where}, {does}, but {why}: asleep, the disk encryption keys stay in memory.", *ev,
                          notes=[travel] + ([me] if me else []))
        return failed("While suspended, disk encryption keys stay in memory.", *ev,
                      notes=[travel] + ([me] if me else []))


@register
class Dma(Check):
    id = "kern.dma"
    reads_context = ("virtualization",)

    def detect(self, scan: Scan) -> Outcome:
        host = scan.host
        domains = [d for d in sys_children(host, "/sys/bus/thunderbolt/devices") if d.name.startswith("domain")]
        if not domains:
            return absent("No Thunderbolt or USB4 controller.")
        iommu = bool(sys_children(host, "/sys/class/iommu"))
        ev, weak = [Evidence.val("IOMMU", "active" if iommu else "not active")], []
        for d in domains:
            sec = (read_text(host, d / "security") or "unknown").strip()
            prot = (read_text(host, d / "iommu_dma_protection") or "0").strip() == "1"
            ev.append(Evidence.val(d.name, f"security level {sec}, DMA protection {'on' if prot else 'off'}"))
            if sec in ("dponly", "nopcie"):
                continue            # no PCIe tunnel at all (DisplayPort and USB only; PCIe off in the firmware): no DMA
            if not prot and sec in ("none", "unknown"):
                weak.append(d.name)
            elif not prot and not iommu:
                weak.append(d.name)         # user, secure, usbonly (a dock's own USB controller is tunnelled)
        if weak:
            me = memory_encryption_note(scan, for_dma=True)
            return failed("Thunderbolt devices can read memory directly (no DMA protection).", *ev,
                          notes=[me] if me else [])
        return passed("Thunderbolt DMA is protected.", *ev)


# ------------------------------------------------------------------ USB devices

USBGUARD_DAEMONS = ("/usr/sbin/usbguard-daemon", "/usr/bin/usbguard-daemon")


@register
class UsbTrusted(Check):
    id = "kern.usb_trusted"

    def detect(self, scan: Scan) -> Outcome:
        from ._util import systemctl_state
        host = scan.host
        hubs = [d for d in sys_children(host, "/sys/bus/usb/devices") if re.match(r"^usb\d+$", d.name)]
        if not hubs:
            return absent("No USB controllers.")
        ev = []
        policy = {(read_text(host, d / "authorized_default") or "").strip() for d in hubs}
        names = {"1": "every device", "0": "no device until allowed", "2": "built-in devices only", "-1": "every device "
                 "except wireless ones"}
        ev.append(Evidence.val("The kernel authorises", ", ".join(sorted(names.get(v, v or "unknown") for v in policy))))
        daemon = any(host.sys_path(d).exists() for d in USBGUARD_DAEMONS) or installed(host, "usbguard")
        state = systemctl_state(host, "is-active", "usbguard.service") if daemon else ""
        ev.append(Evidence.val("USBGuard", "running" if state == "active" else
                               f"installed, not running ({state or 'unknown'})" if daemon else "not installed"))
        notes = []
        if scan.context.desktop.is_gnome:
            on = scan.gnome.gsettings("org.gnome.desktop.privacy", "usb-protection")
            level = scan.gnome.gsettings("org.gnome.desktop.privacy", "usb-protection-level")
            if on is not None:
                ev.append(Evidence.val("GNOME's USB protection", f"on ({level})" if on else "off"))
                if on and state != "active":
                    notes.append(Note("limitation", "GNOME's USB protection needs USBGuard",
                                      "It is switched on, but does nothing until the USBGuard service runs."))
        if state == "active":
            return passed("USBGuard decides which USB devices may connect.", *ev, notes=notes)
        if policy and policy <= {"0", "2"}:
            return passed("The kernel doesn't let new USB devices in until they are allowed.", *ev, notes=notes)
        return warned("Any USB device plugged in is trusted at once, keyboards included.", *ev, notes=notes)


# ------------------------------------------------------------------ package signatures

@dataclass(frozen=True)
class Unsigned:
    """One place where a package manager has been told not to check signatures."""
    path: str                   # the file, as on the system
    what: str                   # the setting, as written ("trusted=yes", "gpgcheck=0", "SigLevel = Never")
    name: str = ""              # the repository or remote, when the file names it
    http: bool = False          # its address is plain http://
    manager: str = ""           # apt | dnf | zypper | pacman | flatpak


_APT_OPTS = ("trusted", "allow-insecure", "allow-weak", "allow-downgrade-to-insecure")
_APT_822 = {"trusted": "Trusted", "allow-insecure": "Allow-Insecure", "allow-weak": "Allow-Weak",
            "allow-downgrade-to-insecure": "Allow-Downgrade-To-Insecure"}
_APT_CONF = re.compile(r'^\s*(?!//|#)[^\n]*?\b(AllowUnauthenticated|AllowInsecureRepositories|'
                       r'AllowDowngradeToInsecureRepositories|AllowWeakRepositories)\b\s*"?\s*(true|yes|1|on)\b',
                       re.M | re.I)
_DEB_LINE = re.compile(r"^\s*deb(?:-src)?\s+\[([^\]]*)\]\s+(\S+)", re.M)
_FALSE = ("0", "false", "no", "off")


def _sys_text(scan: Scan, path: str) -> tuple[str | None, bool]:
    """(text or None, whether it couldn't be read)."""
    try:
        return scan.host.read_sys(path), False
    except Unreadable:
        return None, True


def _sys_files(scan: Scan, folder: str, suffixes: tuple[str, ...]) -> list[str]:
    return sorted(f"{folder}/{f.name}" for f in sys_children(scan.host, folder) if f.name.endswith(suffixes))


def apt_unsigned(scan: Scan) -> tuple[list[Unsigned], bool, bool]:
    """(apt's settings that skip signature checks, whether the legacy shared keyring holds keys,
    whether a file couldn't be read)."""
    out, unreadable = [], False
    for path in ["/etc/apt/sources.list"] + _sys_files(scan, "/etc/apt/sources.list.d", (".list", ".sources")):
        text, bad = _sys_text(scan, path)
        unreadable |= bad
        if not text:
            continue
        if path.endswith(".sources"):
            for stanza in re.split(r"\n\s*\n", text):
                fields = {m.group(1).lower(): m.group(2).strip() for m in re.finditer(r"^([A-Za-z-]+):\s*(.*)$", stanza, re.M)}
                if not fields or ini.truthy(fields.get("enabled", "yes")) is False:
                    continue
                for key, title in _APT_822.items():
                    if ini.truthy(fields.get(key)):
                        uris = fields.get("uris", "")
                        out.append(Unsigned(path, f"{title}: yes", uris.split()[0] if uris else "",
                                            "http://" in uris, "apt"))
            continue
        for m in _DEB_LINE.finditer(text):
            opts = dict((o.split("=", 1) + [""])[:2] for o in m.group(1).split())
            for key in _APT_OPTS:
                if ini.truthy(opts.get(key)):
                    out.append(Unsigned(path, f"{key}=yes", m.group(2), m.group(2).startswith("http://"), "apt"))
    for path in ["/etc/apt/apt.conf"] + _sys_files(scan, "/etc/apt/apt.conf.d", ("",)):
        text, bad = _sys_text(scan, path)
        unreadable |= bad
        for m in _APT_CONF.finditer(text or ""):
            out.append(Unsigned(path, f"{m.group(1)} true", manager="apt"))
    legacy = scan.host.sys_path("/etc/apt/trusted.gpg")
    try:
        has_legacy = legacy.is_file() and legacy.stat().st_size > 0
    except OSError:
        has_legacy = False
    return out, has_legacy, unreadable


# packages that ship a distribution's own archive keys into /etc/apt/trusted.gpg.d
DISTRO_KEYRINGS = frozenset({"ubuntu-keyring", "ubuntu-dbgsym-keyring", "ubuntu-cloud-keyring", "debian-archive-keyring",
                             "debian-ports-archive-keyring", "linuxmint-keyring", "neon-archive-keyring",
                             "raspberrypi-archive-keyring", "devuan-keyring", "kali-archive-keyring", "pureos-keyring",
                             "pop-default-settings", "elementary-os-keyring", "zorin-os-keyring", "tuxedo-archive-keyring"})


def apt_shared_keys(scan: Scan) -> list[str]:
    """Keys in /etc/apt/trusted.gpg.d that aren't the distribution's: apt trusts each for every repository that names
    no signed-by key, as it does /etc/apt/trusted.gpg. The distribution's are owned by its keyring package, or named
    after it (Mint's installer leaves linuxmint.key.asc, which no package owns; seen on Mint 22)."""
    from .guides import os_release
    ident, like = os_release(scan)
    prefixes = tuple(x for x in {ident, *like} if x)
    out = []
    for f in sys_children(scan.host, "/etc/apt/trusted.gpg.d"):
        if f.suffix not in (".gpg", ".asc") or (prefixes and f.name.lower().startswith(prefixes)):
            continue
        r = scan.host.run("dpkg-query", "-S", f"/etc/apt/trusted.gpg.d/{f.name}")
        owner = r.stdout.split(":", 1)[0].strip() if r.ok else ""
        if owner not in DISTRO_KEYRINGS:
            out.append(f.name)
    return out


def _rpm_repos(scan: Scan, folder: str, main_files: tuple[str, ...], manager: str) -> tuple[list[Unsigned], bool]:
    """dnf/yum and zypper: gpgcheck (or pkg_gpgcheck) off in an enabled repository, or in [main]."""
    out, unreadable = [], False
    main_off = None
    for path in main_files:
        text, bad = _sys_text(scan, path)
        unreadable |= bad
        keys = ini.parse(text or "").get(("main",), {})
        for k in ("gpgcheck", "pkg_gpgcheck"):
            if keys.get(k, "").strip().lower() in _FALSE:
                main_off = (path, f"{k} = {keys[k]}")
    if main_off:
        out.append(Unsigned(main_off[0], main_off[1] + " (for every repository that doesn't set it)", manager=manager))
    for path in _sys_files(scan, folder, (".repo",)):
        text, bad = _sys_text(scan, path)
        unreadable |= bad
        for group, keys in ini.parse(text or "").items():
            if not group or ini.truthy(keys.get("enabled", "1")) is False:
                continue
            off = next((k for k in ("gpgcheck", "pkg_gpgcheck") if keys.get(k, "").strip().lower() in _FALSE), None)
            if off:
                url = keys.get("baseurl", "") or keys.get("mirrorlist", "") or keys.get("metalink", "")
                out.append(Unsigned(path, f"{off}={keys[off]}", group[0], url.strip().startswith("http://"), manager))
    return out, unreadable


# DNF5 (dnf5.conf(5)): [main] from the drop-ins of both folders (one in /etc hides the same name in /usr/share), in
# name order, then /etc/dnf/dnf.conf last; repositories from these folders; then repos.override.d of both folders the
# same way, whose sections are repository ids or globs of them (`dnf config-manager setopt repo.gpgcheck=0` writes
# /etc/dnf/repos.override.d/99-config_manager.repo), the last value winning
DNF5_MAIN_DROPINS = ("/usr/share/dnf5/libdnf.conf.d", "/etc/dnf/libdnf5.conf.d")
DNF5_REPOS_DIRS = ("/etc/yum.repos.d", "/etc/distro.repos.d", "/usr/share/dnf5/repos.d")
DNF5_OVERRIDES = ("/usr/share/dnf5/repos.override.d", "/etc/dnf/repos.override.d")
_CHECK_KEYS = ("gpgcheck", "pkg_gpgcheck")


def _masked(scan: Scan, folders: tuple[str, ...], suffix: str) -> list[str]:
    """The files of these folders in name order, one of a name in a later folder hiding the earlier's."""
    by_name: dict[str, str] = {}
    for folder in folders:
        for path in _sys_files(scan, folder, (suffix,)):
            by_name[path.rsplit("/", 1)[1]] = path
    return [by_name[n] for n in sorted(by_name)]


def dnf5_unsigned(scan: Scan) -> tuple[list[Unsigned], bool]:
    """DNF5's effective gpgcheck (pkg_gpgcheck, its new name) for every enabled repository: [main] as its drop-ins and
    dnf.conf leave it, then the repository's own file, then every override that matches its id. Fedora 41 and later:
    `dnf config-manager setopt fedora.gpgcheck=0` changed nothing DNF4's files show."""
    import fnmatch
    unreadable = False
    main_val, main_at = None, ""
    for path in _masked(scan, DNF5_MAIN_DROPINS, ".conf") + ["/etc/dnf/dnf.conf"]:
        text, bad = _sys_text(scan, path)
        unreadable |= bad
        keys = ini.parse(text or "").get(("main",), {})
        for k in _CHECK_KEYS:
            if k in keys:
                main_val, main_at = (f"{k} = {keys[k].strip()}", path)
    repos: dict[str, dict] = {}                      # id -> {"keys": {...}, "check": (what, path), ...}
    for folder in DNF5_REPOS_DIRS:
        for path in _sys_files(scan, folder, (".repo",)):
            text, bad = _sys_text(scan, path)
            unreadable |= bad
            for group, keys in ini.parse(text or "").items():
                if not group:
                    continue
                r = repos.setdefault(group[0], {"enabled": "1", "check": None, "url": ""})
                r["enabled"] = keys.get("enabled", r["enabled"])
                r["url"] = keys.get("baseurl", "") or keys.get("mirrorlist", "") or keys.get("metalink", "") or r["url"]
                for k in _CHECK_KEYS:
                    if k in keys:
                        r["check"] = (f"{k}={keys[k].strip()}", path)
    for path in _masked(scan, DNF5_OVERRIDES, ".repo"):
        text, bad = _sys_text(scan, path)
        unreadable |= bad
        for group, keys in ini.parse(text or "").items():
            for repo_id, r in repos.items():
                if not group or not fnmatch.fnmatchcase(repo_id, group[0]):
                    continue
                r["enabled"] = keys.get("enabled", r["enabled"])
                for k in _CHECK_KEYS:
                    if k in keys:
                        r["check"] = (f"{k}={keys[k].strip()}", path)
    out = []
    for repo_id, r in repos.items():
        if ini.truthy(r["enabled"]) is False:
            continue
        what, path = r["check"] or (main_val, main_at)
        if what and what.replace(" ", "").split("=", 1)[1].lower() in _FALSE:
            out.append(Unsigned(path, what + ("" if r["check"] else " (for every repository that doesn't set it)"),
                                repo_id, r["url"].strip().startswith("http://"), "dnf"))
    return out, unreadable


def pacman_sections(scan: Scan, path: str = "/etc/pacman.conf") -> tuple[list[tuple[str, str, str, str]], bool]:
    """pacman.conf as pacman reads it: (section, key, value, file) for every setting, an Include's file(s) (a glob)
    read in place, in the section it is in (a mirror list may carry a SigLevel of its own); at most 8 deep. With
    whether a file couldn't be read."""
    import fnmatch
    out, unreadable = [], False

    def read(p: str, section: str, depth: int) -> str:
        nonlocal unreadable
        text, bad = _sys_text(scan, p)
        unreadable |= bad
        for line in (text or "").splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1].strip()
                continue
            key, _, value = (x.strip() for x in line.partition("="))
            if key == "Include" and depth < 8 and value.startswith("/"):
                folder, pattern = value.rsplit("/", 1)
                folder = folder or "/"
                if any(c in pattern for c in "*?["):
                    try:
                        names = [f"{folder}/{f.name}" for f in sys_children(scan.host, folder)
                                 if fnmatch.fnmatchcase(f.name, pattern)]
                    except Unreadable:
                        unreadable, names = True, []
                else:
                    names = [value]
                for n in names:
                    section = read(n, section, depth + 1)
                continue
            out.append((section, key, value, p))
        return section

    read(path, "", 0)
    return out, unreadable


def pacman_unsigned(scan: Scan) -> tuple[list[Unsigned], bool]:
    settings, bad = pacman_sections(scan)
    out = []
    levels: dict[str, tuple[str, str]] = {}           # section -> (its last SigLevel, the file it is in)
    servers: dict[str, str] = {}
    for section, key, value, path in settings:
        if key == "SigLevel" and section:
            levels[section] = (value, path)
        elif key == "Server" and section not in servers:
            servers[section] = value
    for section, (level, path) in levels.items():
        if set(level.split()) & {"Never", "PackageNever", "Optional", "PackageOptional"}:
            out.append(Unsigned(path, f"SigLevel = {level}", "" if section == "options" else section,
                                servers.get(section, "").startswith("http://"), "pacman"))
    return out, bad


def flatpak_unsigned(scan: Scan) -> list[Unsigned]:
    out = []
    for path, shown in ((scan.host.sys_path("/var/lib/flatpak/repo/config"), "/var/lib/flatpak/repo/config"),
                        (scan.paths.data_home / "flatpak" / "repo" / "config", None)):
        for group, keys in ini.parse(read_text(scan.host, path) or "").items():
            m = re.match(r'^remote "(.+)"$', group[0]) if group else None
            if m and ini.truthy(keys.get("gpg-verify")) is False:
                out.append(Unsigned(shown or scan.host.display(path), "gpg-verify=false", m.group(1),
                                    keys.get("url", "").startswith("http://"), "flatpak"))
    return out


def unsigned_repositories(scan: Scan) -> tuple[list[Unsigned], bool, bool, bool]:
    """(where checks are off, the legacy apt keyring holds keys, a file couldn't be read, any package
    manager was found)."""
    apt, legacy, bad1 = apt_unsigned(scan)
    if is_dnf5(scan.host):
        dnf, bad2 = dnf5_unsigned(scan)
    else:
        dnf, bad2 = _rpm_repos(scan, "/etc/yum.repos.d", ("/etc/dnf/dnf.conf", "/etc/yum.conf"), "dnf")
    zyp, bad3 = _rpm_repos(scan, "/etc/zypp/repos.d", ("/etc/zypp/zypp.conf",), "zypper")
    pac, bad4 = pacman_unsigned(scan)
    found = any(scan.host.sys_path(p).exists() for p in ("/etc/apt", "/etc/yum.repos.d", "/etc/zypp", "/etc/pacman.conf",
                                                         "/var/lib/flatpak/repo"))
    return apt + dnf + zyp + pac + flatpak_unsigned(scan), legacy, bad1 or bad2 or bad3 or bad4, found


@register
class PackageSignatures(Check):
    id = "kern.package_signatures"

    def detect(self, scan: Scan) -> Outcome:
        found, legacy, unreadable, any_manager = unsigned_repositories(scan)
        if not any_manager and not found:
            return absent("No apt, dnf, zypper, pacman or Flatpak configuration was found.")
        ev = [Evidence.val(f"{u.path}" + (f" ({u.name})" if u.name else ""), u.what + (", over plain HTTP" if u.http else ""))
              for u in found[:20]]
        if legacy:
            ev.append(Evidence.path("Keys in apt's old shared keyring, trusted for every repository", "/etc/apt/trusted.gpg"))
        shared = apt_shared_keys(scan)
        ev += [Evidence.path("Key in /etc/apt/trusted.gpg.d, trusted for every repository", f"/etc/apt/trusted.gpg.d/{n}")
               for n in shared[:10]]
        findings: dict[str, bool | None] = {"signature_checks_off": bool(found),
                                            "unsigned_over_http": any(u.http for u in found)}
        if unreadable and not found:
            findings = {"signature_checks_off": None, "unsigned_over_http": None}
        if found:
            n = len(found)
            return failed(f"Signature checks are off in {n} place{'s' if n > 1 else ''}: packages from there are "
                          "installed without checking who made them.", *ev, findings=findings, partial=unreadable)
        if legacy or shared:
            return warned(("apt's old shared keyring (/etc/apt/trusted.gpg) holds keys" if legacy else
                           f"{len(shared)} key{'s' if len(shared) > 1 else ''} of other publishers in /etc/apt/trusted.gpg.d "
                           f"{'are' if len(shared) > 1 else 'is'}") + " trusted for every repository.", *ev,
                          findings=findings, partial=unreadable)
        if unreadable:
            return unknown("Some package manager settings couldn't be read, so this couldn't be checked fully.")
        return passed("Package managers check signatures for every repository.", findings=findings)
