"""The context keys, computed once per scan before any check runs (docs/TECHNICAL.md, design rule 1).

Each key is a value plus the evidence it came from. A key that can't be determined (a
command is missing, a file needs root) is None, never a guess: a severity that depends on it
is the range of what its values could give, ranked at the highest (catalogue.effective_severity),
and the result says what would settle it (ContextValue.needs_admin)."""

from __future__ import annotations

import fnmatch
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import blockdev, ini, network
from .catalogue import CONTEXT_KEYS
from .desktop import DesktopInfo, detect_desktop
from .host import TIMED_OUT, Host, NoAnswer, Stopped, Unreadable, unescape_mount
from .model import Evidence, Note
from .procnames import comm


@dataclass
class ContextValue:
    key: str
    value: str | bool | None
    evidence: list[Evidence] = field(default_factory=list)
    note: str = ""            # how it was determined, or why it is unknown
    partial: bool = False     # some sources couldn't be read without root
    notes: list[Note] = field(default_factory=list)   # information for the user beyond the value
    # unknown only because this scan has no administrator access: a scan with it would tell (what would settle a
    # severity that depends on it, catalogue.Severity)
    needs_admin: bool = False
    # fde 'partial' because / itself is only partly encrypted (spread over an encrypted device and a plain one), not
    # because another filesystem isn't: enc.fde_missing says so, where a separate one is enc.partial_fde's alone
    mixed_root: bool = False

    def to_dict(self) -> dict:
        return {"key": self.key, "value": self.value, "evidence": [e.to_dict() for e in self.evidence],
                "note": self.note, "partial": self.partial, "notes": [n.to_dict() for n in self.notes],
                **({"needs_admin": True} if self.needs_admin else {})}


@dataclass
class Context:
    values: dict[str, ContextValue]
    desktop: DesktopInfo
    devices: list[blockdev.Device] | None = None     # from lsblk, for checks that need it again
    listeners: list[network.Listener] | None = None  # from ss, likewise

    def __getitem__(self, key: str) -> str | bool | None:
        return self.values[key].value

    def vars(self) -> dict[str, Any]:
        """Values for `when` expressions."""
        return {k: v.value for k, v in self.values.items()}

    def to_dict(self) -> dict:
        return {"values": {k: v.to_dict() for k, v in self.values.items()}, "desktop": self.desktop.to_dict()}


# How long one context key's detection may take (seconds), and all of them together: what a key reads may not answer (a
# system bus that hangs, a disk that has gone), and detection ran before every scan, plan and rescan with no limit, the
# scan lock held meanwhile. A key not determined in time is unknown, never the benign case (rule 1).
KEY_DEADLINE = 45.0
CONTEXT_DEADLINE = 120.0


def detect_context(host: Host, stop: Callable[[], bool] | None = None, key_deadline: float | None = None,
                   deadline: float | None = None) -> Context:
    """Every context key, each on a thread of its own waited for KEY_DEADLINE seconds at most (CONTEXT_DEADLINE for
    all), as unknown when it didn't answer in time; host.Stopped as soon as `stop()` says so."""
    import time as _time

    from .remote import in_time
    until = _time.monotonic() + (CONTEXT_DEADLINE if deadline is None else deadline)
    per_key = KEY_DEADLINE if key_deadline is None else key_deadline

    def bounded(fn: Callable[[], Any]) -> Any:
        left = min(per_key, until - _time.monotonic())
        if left <= 0:
            raise NoAnswer("no time was left")
        return in_time(fn, timeout=left, stop=stop, name="context")

    devices, lsblk_error = None, ""
    try:
        devices = bounded(lambda: blockdev.read_devices(host))
    except blockdev.LsblkError as e:
        lsblk_error = str(e)
    except NoAnswer:
        lsblk_error = "lsblk didn't answer in time"

    values: dict[str, ContextValue] = {}

    def add(key: str, fn: Callable[[], ContextValue]):
        try:
            values[key] = bounded(fn)
        except Stopped:
            raise
        except NoAnswer:
            values[key] = ContextValue(key, None, note="Couldn't be determined: what it reads didn't answer in time "
                                                       "(a program or a disk that hangs)")
        except Exception as e:  # noqa: BLE001 - one broken detector must not stop the scan
            values[key] = ContextValue(key, None, note=f"Detection failed: {type(e).__name__}: {e}")

    add("fde", lambda: detect_fde(devices, lsblk_error, host))
    add("virtualization", lambda: detect_virtualization(host))
    def device() -> ContextValue:
        virt = values["virtualization"].value
        return detect_device(host, virt if isinstance(virt, str) else None)
    add("device", device)
    add("multi_user", lambda: detect_multi_user(host))
    add("session", lambda: detect_session(host))
    add("hibernation", lambda: detect_hibernation(host))
    add("tpm_unlock_no_pin", lambda: detect_tpm_unlock_no_pin(host, devices, lsblk_error))
    add("autologin", lambda: detect_autologin(host))
    listeners: list[network.Listener] = []
    add("exposed_services", lambda: detect_exposed_services(host, listeners))
    add("vpn_active", lambda: detect_vpn_active(host))
    add("ipv6_global", lambda: detect_ipv6_global(host))
    assert set(values) == set(CONTEXT_KEYS)
    # two commands at most, each with its timeout (host.run): bounded as it is
    return Context(values, detect_desktop(host), devices, listeners if values["exposed_services"].value is not None else None)


# ------------------------------------------------------------------ fde

def detect_fde(devices: list[blockdev.Device] | None, lsblk_error: str = "", host: Host | None = None) -> ContextValue:
    """'none', 'home' (/ isn't encrypted, the home folder is), 'partial' or 'full'."""
    if devices is None:
        return ContextValue("fde", None, note=lsblk_error or "lsblk gave no devices")
    a = blockdev.assess_fde(devices)
    ev = []
    if a.root is not None:
        ev.append(Evidence.val("Root filesystem device", f"{a.root.name} ({a.root.fstype or 'unknown'})"))
    if a.value == "none" and host is not None:
        method, home_ev = home_encryption(host, devices)
        if method:
            return ContextValue("fde", "home", ev + home_ev,
                                f"/ is not encrypted; the home folder is ({HOME_ENCRYPTION[method]})")
    value, reason, unencrypted = a.value, a.reason, list(a.unencrypted)
    if host is not None:
        # ZFS datasets and bcachefs never show in lsblk's mount points: LUKS under / and an unencrypted ZFS /home was
        # "full", and every data-at-rest finding was lowered for it
        native = native_filesystems(host, devices)
        root = native.get("/")
        plain, unsure = set(unencrypted), {mp: "spread over several devices" for mp in a.unsure}
        protected = value in ("full", "partial") or bool(a.unsure)      # / is encrypted, wholly or in part
        if value is None and root is not None:
            ev.append(Evidence.val("Root filesystem", f"{root[1]} ({root[2]})"))
            if root[0] is False:
                value, reason, unencrypted = "none", f"/ is {root[1]} without its own encryption", ["/"]
            elif root[0] is True:
                protected, reason = True, f"/ is {root[1]} with its own encryption"
                plain = set(blockdev.plain_data_mounts(devices))
                unsure = {mp: "spread over several devices" for mp in blockdev.unsure_data_mounts(devices)}
        if protected:
            for mp, (encrypted, what, _) in native.items():
                if mp != "/" and encrypted is False:
                    plain.add(mp)
                elif mp != "/" and encrypted is None:
                    unsure[mp] = what
            for mp, what in unlisted_mounts(host, devices).items():
                if mp not in native:
                    unsure[mp] = what
            head = reason if root is not None and root[0] else "/ is encrypted"
            unencrypted = sorted(plain)
            if a.mixed_root:
                pass
            elif plain:
                value, reason = "partial", head + "; some other mounted filesystems are not"
            elif unsure:
                # (the mount point by itself: a report that is shared leaves its label out, whatever that has in it)
                ev += [Evidence.path(f"Its encryption couldn't be read ({what})", mp) for mp, what in sorted(unsure.items())]
                return ContextValue("fde", None, ev, f"{head}, but whether {', '.join(sorted(unsure))} is couldn't be told (lsblk doesn't "
                                                     "show it, or which devices it is spread over couldn't all be read)")
            else:
                value = "full"
    for mp in unencrypted:
        ev.append(Evidence.path("Not encrypted", mp))
    return ContextValue("fde", value, ev, reason, mixed_root=a.mixed_root)


def unlisted_mounts(host: Host, devices: list[blockdev.Device]) -> dict[str, str]:
    """{mount point: its device} for the mounted filesystems on a device of their own that lsblk's list leaves out (it
    can, and still exit with success): whether they are encrypted isn't known, where they went unnoticed."""
    shown = {mp for mp, _ in blockdev.mounted(devices)}
    out = {}
    for line in (host.read_sys("/proc/mounts") or "").splitlines():
        f = line.split()
        if len(f) < 3 or not f[0].startswith("/dev/") or f[0] in ("/dev/root", "/dev/fuse"):
            continue
        source, mp = unescape_mount(f[0]), unescape_mount(f[1])
        if mp in shown or mp in blockdev.BOOT_MOUNTS or f[2] in blockdev.IMAGE_FSTYPES | NATIVE_FS or mp.startswith("/run/"):
            continue
        d = blockdev.find(devices, host, source)            # (one it lists, and not where it is mounted: just now, perhaps)
        if d is None or not d.encrypted and blockdev.holds_data(devices, d, mp):
            out[mp] = source
    return out


NATIVE_FS = frozenset({"zfs", "bcachefs"})


def native_filesystems(host: Host, devices: list[blockdev.Device]) -> dict[str, tuple[bool | None, str, str]]:
    """{mount point: (encrypted or None, filesystem, how it was told)} for the mounted ZFS datasets and bcachefs
    filesystems lsblk shows no mount point for (boot ones left out): ZFS by `zfs get encryption` (any user may ask:
    off, or aes-…), bcachefs by whether every device it is on sits on dm-crypt, else not known (its own encryption
    needs bcachefs's tools as root). VERIFY: on a real ZFS install, zfs get as a user."""
    shown = {mp for mp, _ in blockdev.mounted(devices)}
    out: dict[str, tuple[bool | None, str, str]] = {}
    for line in (host.read_sys("/proc/mounts") or "").splitlines():
        f = line.split()
        if len(f) < 3 or f[2] not in NATIVE_FS:
            continue
        source, mp, fs = unescape_mount(f[0]), unescape_mount(f[1]), f[2]
        if mp in shown or mp in blockdev.BOOT_MOUNTS or mp.startswith("/boot/") or "/.zfs/snapshot/" in mp + "/":
            continue
        if fs == "zfs":
            r = host.run("zfs", "get", "-H", "-o", "value", "encryption", source)
            v = r.stdout.strip() if r.ok else ""
            out[mp] = (False if v == "off" else True if v.startswith("aes") else None, "ZFS", f"zfs encryption: {v or '?'}")
        else:
            parts = [blockdev.find(devices, host, p) for p in source.split(":")]
            enc = all(p is not None and p.encrypted for p in parts)
            out[mp] = (True if enc else None, "bcachefs", "on dm-crypt" if enc else "its own encryption not readable")
    return out


# how a home folder can be encrypted on a disk that isn't, best first
HOME_ENCRYPTION = {
    "luks": "a LUKS-encrypted volume of its own: a /home partition, or a systemd-homed image",
    "fscrypt": "fscrypt, the filesystem's own per-folder encryption",
    "ecryptfs": "eCryptfs, a stacked filesystem that is no longer recommended",
}


def home_encryption(host: Host, devices: list[blockdev.Device] | None) -> tuple[str | None, list[Evidence]]:
    """How the user's home folder is encrypted, if it is: "luks" (on dm-crypt), "fscrypt" (ext4 or F2FS
    native encryption: lsattr shows E), "ecryptfs" (mounted over it at login), or None."""
    home = str(host.home)
    m = max((ln.split() for ln in (host.read_sys("/proc/mounts") or "").splitlines() if len(ln.split()) >= 3
             and (home == unescape_mount(ln.split()[1])
                  or home.startswith(unescape_mount(ln.split()[1]).rstrip("/") + "/"))),
            key=lambda f: len(f[1]), default=None)
    if m is not None and m[2] == "ecryptfs":
        return "ecryptfs", [Evidence.val("Home folder", "eCryptfs, mounted at login")]
    d = blockdev.holding(devices or [], home)
    if d is not None and d.encrypted:
        return "luks", [Evidence.val("Home folder", f"on encrypted {d.name}")]
    r = host.run("lsattr", "-d", home)
    flags = r.stdout.split()[0] if r.ok and r.stdout.split() else ""
    if "E" in flags:
        return "fscrypt", [Evidence.val("Home folder", "fscrypt (the filesystem's own encryption)")]
    return None, []


# ------------------------------------------------------------------ virtualization

# DMI vendor and product strings of common hypervisors, for when systemd-detect-virt is absent
VM_DMI = {"qemu": "QEMU/KVM", "kvm": "KVM", "vmware": "VMware", "virtualbox": "VirtualBox", "innotek": "VirtualBox",
          "xen": "Xen", "parallels": "Parallels", "bochs": "Bochs", "bhyve": "bhyve",
          "microsoft corporation virtual machine": "Hyper-V"}
# processes that connect the guest to the host, and what each lets the host do
GUEST_AGENTS = {
    "qemu-ga": "QEMU guest agent (the host can run commands and read and write files in this VM, if allowed)",
    "spice-vdagent": "SPICE agent (shared clipboard with the host)",
    "spice-vdagentd": "SPICE agent (shared clipboard with the host)",
    "VBoxService": "VirtualBox Guest Additions (shared folders; guest control lets the host run commands)",
    "VBoxClient": "VirtualBox Guest Additions (shared clipboard and drag and drop)",
    "vmtoolsd": "VMware Tools (guest operations let the host run commands and copy files)",
    "hv_kvp_daemon": "Hyper-V key-value exchange (the host can read system details)",
}
SHARED_FS = {"vboxsf", "9p", "virtiofs", "fuse.vmhgfs-fuse", "vmhgfs"}


def detect_virtualization(host: Host) -> ContextValue:
    r = host.run("systemd-detect-virt", "--container")
    if r.ok and r.stdout.strip() not in ("", "none"):
        return _container(r.stdout.strip())
    if not r.missing:
        r = host.run("systemd-detect-virt", "--vm")
        tech = r.stdout.strip()
        if r.ok and tech not in ("", "none"):
            return _vm(host, tech)
        if tech == "none":
            return ContextValue("virtualization", "none", [Evidence.val("systemd-detect-virt", "none")],
                                "Running directly on hardware")
    # no systemd-detect-virt: look for the signs ourselves
    for marker in ("/run/.containerenv", "/.dockerenv", "/run/systemd/container"):
        if host.sys_path(marker).exists():
            return _container(marker)
    if "microsoft" in (host.read_sys("/proc/version") or "").lower():
        return _vm(host, "wsl")
    dmi = " ".join((host.read_sys(f"/sys/class/dmi/id/{f}") or "").strip().lower()
                   for f in ("sys_vendor", "product_name"))
    for needle, name in VM_DMI.items():
        if needle in dmi:
            return _vm(host, name)
    if re.search(r"^flags\s*:.*\bhypervisor\b", host.read_sys("/proc/cpuinfo") or "", re.M):
        return _vm(host, "unknown hypervisor")
    return ContextValue("virtualization", "none", [Evidence.note("No hypervisor or container found")],
                        "No sign of a virtual machine or container")


def _container(tech: str) -> ContextValue:
    return ContextValue("virtualization", "container", [Evidence.val("Container", tech)], "Running inside a container",
                        notes=[Note("limitation", "The scan sees the container, not the computer",
             "Disk encryption, firmware, the kernel's settings, other users and most system services belong to the "
             "host and can't be checked from in here. Run the scan on the host for those.")])


def _vm(host: Host, tech: str) -> ContextValue:
    ev = [Evidence.val("Hypervisor", tech)]
    agents = _guest_agents(host)
    shared = _shared_folders(host)
    ev += [Evidence.val("Guest agent running", a) for a in agents]
    ev += [Evidence.path("Folder shared with the host", m) for m in shared]

    notes = [
        Note("risk", "The host can see everything in this VM",
             "Whoever controls the host (its administrator, or the cloud provider) can read this VM's memory and "
             "disks while it runs, including disk encryption keys and unlocked passwords. Encryption inside the VM "
             "protects its disk image when the VM is off and the image is copied; it doesn't protect against the host."),
        Note("risk", "Saved states and snapshots contain memory",
             "Suspending (saving) a VM, or taking a snapshot that includes its running state, writes all of its memory "
             "to files on the host: disk encryption keys, open documents and unlocked secrets, like hibernation does. "
             "Those files are only as safe as the host's own disk.",
             ("enc.hibernate_unencrypted",)),
    ]
    if agents or shared:
        what = list(dict.fromkeys(GUEST_AGENTS[a] for a in agents)) + ([f"shared folders ({', '.join(shared)})"] if shared else [])
        notes.append(Note("risk", "Channels between this VM and the host",
                          "These let data cross between the VM and the host: " + "; ".join(what) + ". "
                          "Turn off what you don't use in the VM's settings on the host."))
    notes.append(Note("limitation", "What a scan inside a VM can't see",
                      "The host's disk encryption, its backups and snapshots of this VM, and its own settings are "
                      "invisible from in here. Secure Boot, the TPM and Thunderbolt are virtual devices: their "
                      "protection depends on how the host provides them. Whether the host is a laptop is unknown.",
                      ("enc.boot_no_secureboot", "enc.tpm_no_pin", "kern.dma")))
    return ContextValue("virtualization", "vm", ev, "Running in a virtual machine", notes=notes)


def _guest_agents(host: Host) -> list[str]:
    found = set()
    try:
        procs = [p for p in host.sys_path("/proc").iterdir() if p.name.isdigit()]
    except OSError:
        return []
    for p in procs:
        try:
            name = comm(p)
        except OSError:
            continue
        if name in GUEST_AGENTS:
            found.add(name)
    return sorted(found)


def _shared_folders(host: Host) -> list[str]:
    out = []
    for line in (host.read_sys("/proc/mounts") or "").splitlines():
        f = line.split()
        if len(f) >= 3 and f[2] in SHARED_FS:
            out.append(unescape_mount(f[1]))
    return out[:10]


# ------------------------------------------------------------------ device

# SMBIOS chassis types (DMTF DSP0134, 7.4.1)
LAPTOP_CHASSIS = frozenset({8, 9, 10, 11, 14, 30, 31, 32})
DESKTOP_CHASSIS = frozenset({3, 4, 5, 6, 7, 13, 15, 16, 17, 23, 24, 25, 28, 33, 34, 35, 36})
LAPTOP_HOSTNAMECTL = frozenset({"laptop", "convertible", "tablet", "handset", "watch"})
DESKTOP_HOSTNAMECTL = frozenset({"desktop", "server", "vm", "container", "embedded"})


def detect_device(host: Host, virtualization: str | None = None) -> ContextValue:
    if virtualization == "vm":
        # the virtual chassis says nothing about the computer the VM runs on
        return ContextValue("device", None, [Evidence.note("Running in a virtual machine")],
                            "Inside a VM the host computer's form factor can't be seen, so laptop-level "
                            "severities apply. If the host is a desktop, some findings matter less.")
    raw = (host.read_sys("/sys/class/dmi/id/chassis_type") or "").strip()
    if raw.isdigit():
        n = int(raw)
        if n in LAPTOP_CHASSIS:
            return ContextValue("device", "laptop", [Evidence.val("SMBIOS chassis type", n)], "From the firmware's chassis type")
        if n in DESKTOP_CHASSIS:
            return ContextValue("device", "desktop", [Evidence.val("SMBIOS chassis type", n)], "From the firmware's chassis type")
    r = host.run("hostnamectl", "chassis")
    chassis = r.stdout.strip().lower() if r.ok else ""
    if chassis in LAPTOP_HOSTNAMECTL:
        return ContextValue("device", "laptop", [Evidence.val("hostnamectl chassis", chassis)], "From systemd's chassis type")
    if chassis in DESKTOP_HOSTNAMECTL - {"vm", "container"}:
        return ContextValue("device", "desktop", [Evidence.val("hostnamectl chassis", chassis)],
                            "From systemd's chassis type")
    if _has_system_battery(host):
        return ContextValue("device", "laptop", [Evidence.note("A system battery is present")], "From the battery")
    return ContextValue("device", None, [Evidence.val("SMBIOS chassis type", raw or "unavailable")],
                        "The chassis type doesn't say whether this is a laptop")


def _has_system_battery(host: Host) -> bool:
    base = host.sys_path("/sys/class/power_supply")
    try:
        supplies = list(base.iterdir())
    except OSError:
        return False
    for s in supplies:
        kind = (host.read_file(s / "type") or "").strip()
        scope = (host.read_file(s / "scope") or "System").strip()  # "Device": a mouse or headset battery
        if kind == "Battery" and scope == "System":
            return True
    return False


# ------------------------------------------------------------------ multi_user

NO_LOGIN = re.compile(r"(?:^|/)(?:nologin|false|sync|shutdown|halt)$")


def detect_multi_user(host: Host) -> ContextValue:
    r = host.run("getent", "passwd")
    source = "getent passwd"
    text = r.stdout if r.ok else None
    if text is None:
        text, source = host.read_sys("/etc/passwd"), "/etc/passwd"
    if text is None:
        return ContextValue("multi_user", None, note="Neither getent nor /etc/passwd is available")
    uid_min, uid_max = _uid_range(host)
    humans = []
    for line in text.splitlines():
        f = line.split(":")
        if len(f) < 7 or not f[2].isdigit():
            continue
        uid, shell = int(f[2]), f[6].strip()
        # systemd-homed's accounts take UIDs 60001-60513, above login.defs' UID_MAX (60000 by default)
        if (uid_min <= uid <= uid_max or HOMED_UIDS[0] <= uid <= HOMED_UIDS[1]) and uid != 65534 \
                and not NO_LOGIN.search(shell):
            humans.append(f[0])
    humans = sorted(set(humans))
    ev = [Evidence.count("Accounts with a login shell", len(humans))]
    if humans:
        ev.append(Evidence.val("Accounts", ", ".join(humans)[:200]))
    how = f"User accounts (UID {uid_min}-{uid_max}, and systemd-homed's) with a login shell, from {source}"
    remote = _network_accounts(host)
    if remote and len(humans) <= 1:
        # SSSD, LDAP, winbind and NIS don't list their accounts by default (sssd's enumerate = false): who else can log
        # in isn't known here
        ev.append(Evidence.val("Accounts also come from", ", ".join(remote)))
        return ContextValue("multi_user", None, ev, how + f"; accounts also come from {', '.join(remote)}, which don't "
                            "list them", notes=[Note("limitation", "Accounts from the network aren't listed",
                                                     f"This computer also takes accounts from {', '.join(remote)} "
                                                     "(/etc/nsswitch.conf), which don't list them: whether other "
                                                     "people can log in here couldn't be told.")])
    return ContextValue("multi_user", len(humans) > 1, ev, how)


HOMED_UIDS = (60001, 60513)
# nsswitch.conf's sources for passwd that take accounts from elsewhere, by what they are
NETWORK_ACCOUNTS = {"sss": "SSSD (a directory such as Active Directory, FreeIPA or LDAP)", "ldap": "LDAP",
                    "winbind": "Windows domain (winbind)", "nis": "NIS"}


def _network_accounts(host: Host) -> list[str]:
    """The sources of accounts beyond the computer's own that /etc/nsswitch.conf's passwd line names."""
    try:
        text = host.read_sys("/etc/nsswitch.conf") or ""
    except Unreadable:
        return []
    m = re.search(r"^\s*passwd\s*:\s*(.*)$", text, re.M)
    words = re.sub(r"\[[^\]]*\]", " ", m.group(1)).split() if m else []
    return [NETWORK_ACCOUNTS[w] for w in dict.fromkeys(words) if w in NETWORK_ACCOUNTS]


def _uid_range(host: Host) -> tuple[int, int]:
    lo, hi = 1000, 60000
    try:
        text = host.read_sys("/etc/login.defs") or ""
    except Unreadable:
        text = ""
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 2 and f[1].isdigit():
            if f[0] == "UID_MIN":
                lo = int(f[1])
            elif f[0] == "UID_MAX":
                hi = int(f[1])
    return lo, hi


# ------------------------------------------------------------------ session

def detect_session(host: Host) -> ContextValue:
    env = host.environ
    t = env.get("XDG_SESSION_TYPE", "").strip().lower()
    if t in ("wayland", "x11"):
        return ContextValue("session", t, [Evidence.val("XDG_SESSION_TYPE", t)], "From the session type")
    if env.get("WAYLAND_DISPLAY"):
        return ContextValue("session", "wayland", [Evidence.val("WAYLAND_DISPLAY", "set")], "From the display variables")
    if env.get("DISPLAY"):
        return ContextValue("session", "x11", [Evidence.val("DISPLAY", "set")], "From the display variables")
    return ContextValue("session", None, [Evidence.val("XDG_SESSION_TYPE", t or "unset")], "No graphical session found")


# ------------------------------------------------------------------ hibernation

_RESUME = re.compile(r"(?:^|\s)resume=(\S+)")
# systemd's configuration folders, highest precedence first (systemd.syntax(7): a drop-in of the same name in an earlier
# one hides the later ones'; the main file is the first one found)
SYSTEMD_CONF_DIRS = ("/etc/systemd", "/run/systemd", "/usr/local/lib/systemd", "/usr/lib/systemd")


def systemd_config(host: Host, name: str) -> tuple[dict, list[str]]:
    """A systemd configuration file (sleep.conf, journald.conf, coredump.conf...) as systemd reads it: the first of
    /etc, /run, /usr/local/lib and /usr/lib that has NAME, then every NAME.d/*.conf in file name order whatever its
    folder (one of the same name in /etc hides /run's, which hides /usr/lib's), later ones winning. With the files that
    were read, in that order. Unreadable files are left out."""
    def text(path: str) -> str | None:
        try:
            return host.read_sys(path)
        except Unreadable:
            return None
    used, layers = [], []
    main = next((f"{d}/{name}" for d in SYSTEMD_CONF_DIRS if host.sys_path(f"{d}/{name}").is_file()), None)
    dropins: dict[str, str] = {}
    for d in reversed(SYSTEMD_CONF_DIRS):                       # later (higher precedence) folders replace
        try:
            found = sorted(p.name for p in host.sys_path(f"{d}/{name}.d").iterdir() if p.name.endswith(".conf"))
        except OSError:
            found = []
        for f in found:
            dropins[f] = f"{d}/{name}.d/{f}"
    for path in ([main] if main else []) + [dropins[f] for f in sorted(dropins)]:
        t = text(path)
        if t is not None:
            layers.append(ini.parse(t))
            used.append(path)
    return ini.merge(*layers), used


def _sd_bool(value: str | None) -> bool | None:
    """systemd's booleans (parse_boolean): yes/no, true/false, on/off, 1/0, y/n, t/f."""
    v = (value or "").strip().lower()
    return True if v in ("1", "yes", "y", "true", "t", "on") else False if v in ("0", "no", "n", "false", "f", "off") \
        else None


# systemd's sleep modes that write memory to the disk, by their sleep.conf switch and logind's method
HIBERNATING_MODES = (("AllowHibernation", "CanHibernate", "hibernate"),
                     ("AllowSuspendThenHibernate", "CanSuspendThenHibernate", "suspend-then-hibernate"),
                     ("AllowHybridSleep", "CanHybridSleep", "hybrid sleep"))


def sleep_modes(host: Host) -> tuple[list[str], list[str]]:
    """Which of hibernate, suspend-then-hibernate and hybrid sleep systemd's sleep.conf (and its drop-ins) allows, as
    logind's methods (CanHibernate...); with the files that turned the others off. sleep.conf(5): every mode is allowed
    unless switched off; AllowHibernation=no or AllowSuspend=no also turns the other two off, unless they are set to
    yes themselves."""
    cfg, used = systemd_config(host, "sleep.conf")
    get = lambda k: _sd_bool(ini.get(cfg, "Sleep", k))       # noqa: E731
    both = get("AllowHibernation") is not False and get("AllowSuspend") is not False
    allowed = {"AllowHibernation": get("AllowHibernation") is not False}
    for key in ("AllowSuspendThenHibernate", "AllowHybridSleep"):
        value = get(key)
        allowed[key] = value if value is not None else both
    return [method for key, method, _ in HIBERNATING_MODES if allowed[key]], used


LOGIND = ("org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager")


def logind_can(host: Host, method: str) -> str | None:
    """logind's answer to CanHibernate (or CanSuspendThenHibernate, CanHybridSleep) for this user: "yes", "challenge"
    (with an administrator's password), "no" (the system's policy refuses it: Ubuntu's com.ubuntu.desktop.rules does for
    hibernating, tested on 26.04), "na" (not available: sleep.conf, not enough swap, no resume device). Asked on the
    system bus with busctl, gdbus or dbus-send, which only reads. None when it can't be asked."""
    dest, path, iface = LOGIND
    for argv in (("busctl", "--system", "call", dest, path, iface, method),
                 ("gdbus", "call", "--system", "--dest", dest, "--object-path", path, "--method", f"{iface}.{method}"),
                 ("dbus-send", "--system", "--print-reply", f"--dest={dest}", path, f"{iface}.{method}")):
        if not host.runner.which(argv[0]):
            continue
        r = host.run(*argv, timeout=10)
        if r.returncode == TIMED_OUT:           # the bus didn't answer: the next tool asks the same bus
            return None
        m = re.search(r"""["'](yes|no|na|challenge)["']""", r.stdout) if r.ok else None
        if m:
            return m.group(1)
    return None


def detect_hibernation(host: Host) -> ContextValue:
    """Hibernation is possible: the kernel supports it, it isn't locked out, systemd's sleep settings allow it, a resume
    device is configured, disk-backed swap can hold the image, and logind lets this user do it (Ubuntu's policy refuses
    it: then it is one step away, as an administrator can still hibernate). When logind can't be asked, a machine that
    could hibernate as far as the rest goes is unknown, never a guess.
    VERIFY: the size test uses /sys/power/image_size (the kernel's target image size, 2/5 of
    RAM by default) as the threshold; confirm against real hibernation attempts."""
    state = host.read_sys("/sys/power/state")
    if state is None:
        return ContextValue("hibernation", None, note="/sys/power/state is not available")
    ev = []
    if "disk" not in state.split():
        return ContextValue("hibernation", False, [Evidence.val("/sys/power/state", state.strip())],
                            "The kernel doesn't support hibernation")
    disk = (host.read_sys("/sys/power/disk") or "").strip()
    if "[disabled]" in disk:
        return ContextValue("hibernation", False, [Evidence.val("/sys/power/disk", disk)],
                            "Hibernation is disabled (kernel lockdown, usually Secure Boot)")

    swap_bytes = sum(size for name, kind, size in read_swaps(host) if not _is_zram(name))
    ev.append(Evidence.val("Disk-backed swap", _gib(swap_bytes)))
    if swap_bytes == 0:
        return ContextValue("hibernation", False, ev, "No disk-backed swap to write the image to")

    methods, sleep_files = sleep_modes(host)
    if not methods:
        where = ", ".join(f for f in sleep_files if "sleep.conf" in f)
        return ContextValue("hibernation", False, ev + [Evidence.val(
            "systemd's sleep settings", "hibernate, suspend-then-hibernate and hybrid sleep turned off"
            + (f" ({where})" if where else ""))], "Hibernation is turned off in systemd's sleep settings")
    own = _hibernation_by_config(host, ev, swap_bytes)
    answers: dict[str, str | None] = {}
    for m in methods:                       # one that can't be asked ends the asking: 3 tools x 3 methods x 10 s before
        answers[m] = logind_can(host, m)
        if answers[m] is None:
            break
    if any(a is None for a in answers.values()):
        if own.value is True:
            return ContextValue("hibernation", None, own.evidence,
                                "Couldn't ask the system's login manager (logind) whether hibernating is allowed "
                                "here", notes=[Note("limitation", "Whether this computer may hibernate couldn't be told",
                                                    "The kernel, the swap and the resume settings allow it, but the "
                                                    "login manager (logind) that decides who may couldn't be asked "
                                                    "(busctl, gdbus or dbus-send on the system bus).",
                                                    ("enc.hibernate_unencrypted",))])
        return own
    ev = own.evidence + [Evidence.val(f"logind {m}", a) for m, a in answers.items()]
    if any(a in ("yes", "challenge") for a in answers.values()):
        # logind knows best what systemctl hibernate would do (its own resume and swap checks)
        how = own.note if own.value is True else "The system's login manager (logind) says it is available"
        return ContextValue("hibernation", True, ev, how + (", with an administrator's password"
                                                             if "yes" not in answers.values() else ""))
    if "no" in answers.values():
        return ContextValue("hibernation", False, ev, "The system's policy doesn't let users hibernate (logind says no)",
                            notes=[_one_step_away(
                                "The kernel, the swap and the resume settings allow hibernating, but the system's policy "
                                "refuses it to users (Ubuntu's does). An administrator can still hibernate the computer "
                                "(sudo systemctl hibernate), and a change of policy would allow it: then")]
                            if own.value is True else own.notes)
    if own.value is True or own.value is None:
        return ContextValue("hibernation", False, ev, "The system's login manager (logind) says hibernation isn't "
                            "available here")
    return ContextValue("hibernation", False, ev, own.note, notes=own.notes)


def _hibernation_by_config(host: Host, ev: list[Evidence], swap_bytes: int) -> ContextValue:
    """Whether the resume settings and the size of the swap allow hibernating (logind not asked)."""
    ev = list(ev)

    cmdline = host.read_sys("/proc/cmdline") or ""
    resume_dev = (host.read_sys("/sys/power/resume") or "").strip()
    m = _RESUME.search(cmdline)
    configured, how = False, ""
    if m:
        configured, how = True, "resume= on the kernel command line"
        ev.append(Evidence.val("Kernel resume=", m.group(1)[:120]))
    elif resume_dev and resume_dev != "0:0":
        configured, how = True, "a resume device is set"
        ev.append(Evidence.val("/sys/power/resume", resume_dev))
    elif systemd_version(host) >= 255 and host.sys_path("/sys/firmware/efi").is_dir():
        # systemd 255+ finds the resume swap itself through the HibernateLocation EFI variable
        configured, how = True, "systemd 255+ on EFI can resume without resume="
        ev.append(Evidence.note("systemd 255+ on an EFI system"))
    image = _int(host.read_sys("/sys/power/image_size"))
    if image is None:
        mem = _meminfo_bytes(host)
        image = mem * 2 // 5 if mem else None
    if image is not None:
        ev.append(Evidence.val("Hibernation image size", _gib(image)))

    if not configured:
        notes = []
        if image is not None and swap_bytes >= image:
            notes.append(_one_step_away(
                f"Swap ({_gib(swap_bytes)}) is large enough to hold a hibernation image, but no resume device "
                "is configured, so hibernation isn't set up. If it is set up later"))
        return ContextValue("hibernation", False, ev, "No resume device is configured", notes=notes)
    if image is None:
        return ContextValue("hibernation", None, ev, "Couldn't tell how big the hibernation image would be")
    if swap_bytes < image:
        return ContextValue("hibernation", False, ev, f"Resume is configured ({how}) but swap is smaller than the image",
                            notes=[_one_step_away(
                                f"Hibernation is configured ({how}), but swap ({_gib(swap_bytes)}) is smaller than "
                                f"the hibernation image ({_gib(image)}), so hibernating would fail today. If swap "
                                f"grows to {_gib(image)} or more")])
    return ContextValue("hibernation", True, ev, f"Resume is configured ({how}) and swap is large enough")


def _one_step_away(condition: str) -> Note:
    return Note("risk", "Hibernation is one step away",
                f"{condition}, each hibernation writes a copy of all memory to swap: disk encryption keys, open "
                "documents and unlocked passwords. Make sure swap is on an encrypted device before that happens.",
                ("enc.hibernate_unencrypted", "enc.swap_unencrypted"))


def read_swaps(host: Host) -> list[tuple[str, str, int]]:
    """(name, type, bytes) from /proc/swaps."""
    out = []
    for line in (host.read_sys("/proc/swaps") or "").splitlines()[1:]:
        f = line.split()
        if len(f) >= 3 and f[2].isdigit():
            out.append((unescape_mount(f[0]), f[1], int(f[2]) * 1024))
    return out


def _is_zram(name: str) -> bool:
    return name.startswith("/dev/zram")


def systemd_version(host: Host) -> int:
    """systemd's version, 0 where it can't be read."""
    r = host.run("systemctl", "--version")
    m = re.match(r"systemd (\d+)", r.stdout) if r.ok else None
    return int(m.group(1)) if m else 0


def _meminfo_bytes(host: Host) -> int | None:
    m = re.search(r"^MemTotal:\s+(\d+) kB", host.read_sys("/proc/meminfo") or "", re.M)
    return int(m.group(1)) * 1024 if m else None


def _int(text: str | None) -> int | None:
    try:
        return int((text or "").strip())
    except ValueError:
        return None


def _gib(n: int) -> str:
    return f"{n / 2**30:.1f} GiB"


# ------------------------------------------------------------------ tpm_unlock_no_pin

# the evidence labels of what opens a volume with nothing typed (enc.tpm_no_pin's guide reads TPM_NO_PIN's)
TPM_NO_PIN = "Unlocks from the TPM without a PIN"
KEY_FILE_READABLE = "Unlocks with a key file anyone holding the disk can read"
EMPTY_PASSPHRASE = "Unlocks with an empty passphrase"
SECURITY_KEY_ALONE = "Unlocks with a security key that asks for no PIN or touch"
UNATTENDED = (TPM_NO_PIN, KEY_FILE_READABLE, EMPTY_PASSPHRASE, SECURITY_KEY_ALONE)
NOT_TOLD = "Couldn't tell how it unlocks"


@dataclass
class CryptEntry:
    """A line of /etc/crypttab: the mapping's name, its device, its key file ("" for none) and options."""
    name: str
    device: str
    keyfile: str
    options: list[str]


def crypttab_entries(text: str) -> list[CryptEntry]:
    out = []
    for line in text.splitlines():
        f = line.split()
        if not f or f[0].startswith("#"):
            continue
        key = f[2] if len(f) > 2 and f[2] not in ("none", "-") else ""
        out.append(CryptEntry(f[0], f[1] if len(f) > 1 else "", key, f[3].split(",") if len(f) > 3 else []))
    return out


def _crypt_names(d: blockdev.Device | None) -> set[str]:
    """The dm-crypt mappings `d` sits on (a filesystem on LVM on LUKS: the LUKS mapping's name)."""
    out = set()
    while d is not None:
        if d.type == "crypt":
            out.add(d.name)
        d = d.parent
    return out


def _on_plain_storage(devices: list[blockdev.Device], path: str) -> bool | None:
    """Whether `path` is on a mounted filesystem that isn't encrypted (None: on none lsblk knows)."""
    d = blockdev.holding(devices, path)
    return None if d is None else not d.encrypted


def unattended_key_files(host: Host, devices: list[blockdev.Device], crypttab: str | None,
                         cmdline: str) -> tuple[list[Evidence], list[Evidence]]:
    """What opens a volume with nothing typed that the system's own files say, without the LUKS headers: a key file
    on storage that isn't encrypted (anyone holding the disk reads it), one the initramfs carries on a /boot that isn't
    encrypted (rd.luks.key= or cryptkey= naming a file in it, or Debian's KEYFILE_PATTERN copying the root volume's),
    a key systemd loads by itself for a volume with none named (/etc/cryptsetup-keys.d/NAME.key),
    an empty passphrase (try-empty-password, or /dev/null as the key file). A key file on another device
    (rd.luks.key=FILE:DEVICE, cryptkey=DEVICE:FS:FILE, crypttab's FILE:UUID=...) is that device's to keep, a random key
    (swap, /tmp) keeps nothing. Returns (unattended, couldn't tell)."""
    found, unsure = [], []
    root_crypt = _crypt_names(blockdev.holding(devices, "/"))
    boot_plain = _on_plain_storage(devices, "/boot")
    try:
        conf_hook = host.read_sys("/etc/cryptsetup-initramfs/conf-hook") or ""
    except Unreadable:
        conf_hook = ""
    in_initramfs = bool(re.search(r'^\s*KEYFILE_PATTERN\s*=\s*"?[^"\s]', conf_hook, re.M))
    for e in crypttab_entries(crypttab or ""):
        if e.keyfile in ("/dev/urandom", "/dev/random") or "swap" in e.options or "tmp" in e.options:
            continue
        if e.keyfile == "/dev/null" or any(o in ("try-empty-password", "try-empty-password=yes",
                                                  "try-empty-password=true", "try-empty-password=1") for o in e.options):
            # an empty key is tried first, then a passphrase is asked for: whether the empty one opens it takes trying
            unsure.append(Evidence.val(NOT_TOLD, f"{e.name}: /etc/crypttab tries an empty passphrase first"))
            continue
        keyfile = e.keyfile
        if not keyfile:
            # none named: systemd takes /etc/cryptsetup-keys.d/NAME.key by itself where there is one (crypttab(5)), and
            # a passphrase is asked for only without it
            auto = f"/etc/cryptsetup-keys.d/{e.name}.key"
            try:
                os.lstat(host.sys_path(auto))
                keyfile = auto
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError:
                unsure.append(Evidence.val(NOT_TOLD, f"{e.name}: whether systemd finds a key for it in "
                                           "/etc/cryptsetup-keys.d couldn't be read"))
                continue
        if not keyfile.startswith("/") or ":" in keyfile:
            continue                                    # one on a device of its own (a USB stick)
        if e.name in root_crypt:
            # the root volume's key can only come from the initramfs, which is kept on /boot
            if boot_plain and in_initramfs:
                found.append(Evidence.val(KEY_FILE_READABLE, f"{e.name}: Debian's KEYFILE_PATTERN copies its key file "
                                          "into the initramfs, on an unencrypted /boot"))
            elif boot_plain:
                unsure.append(Evidence.val(NOT_TOLD, f"{e.name}: /etc/crypttab names a key file, which the "
                                           "initramfs on the unencrypted /boot may carry" if e.keyfile else
                                           f"{e.name}: {keyfile} opens it, and the initramfs on the unencrypted /boot "
                                           "may carry that file"))
            continue
        plain = _on_plain_storage(devices, keyfile)
        if plain:
            found.append(Evidence.val(KEY_FILE_READABLE, f"{e.name}: its key file is on unencrypted storage"))
        elif plain is None:
            unsure.append(Evidence.val(NOT_TOLD, f"{e.name}: where its key file is couldn't be told"))
    for m in re.finditer(r"(?:^|\s)(rd\.luks\.key|luks\.key|cryptkey)=(\S+)", cmdline):
        param, value = m.group(1), m.group(2)
        if param == "cryptkey":
            # Arch's encrypt hook: rootfs:PATH is a file in the initramfs; DEVICE:FSTYPE:PATH and DEVICE:OFFSET:SIZE
            # read it from a device
            in_image = value.startswith("rootfs:")
        else:
            # systemd-cryptsetup-generator: [UUID=]FILE[:DEVICE]; FILE alone is in the initramfs
            path = value.split("=", 1)[1] if re.match(r"^[0-9a-fA-F-]{36}=", value) else value
            in_image = ":" not in path
        if in_image and boot_plain:
            found.append(Evidence.val(KEY_FILE_READABLE, f"{param}= on the kernel command line: a key in the "
                                      "initramfs, on an unencrypted /boot"))
        elif in_image and boot_plain is None:
            unsure.append(Evidence.val(NOT_TOLD, f"{param}= on the kernel command line names a key in the initramfs"))
    return found, unsure


def detect_tpm_unlock_no_pin(host: Host, devices: list[blockdev.Device] | None, lsblk_error: str = "") -> ContextValue:
    """Whether an encrypted volume opens at boot with nothing typed: from the TPM alone (a systemd-tpm2 token with no
    PIN, a Clevis tpm2 binding, on LUKS2 or LUKS1, Ubuntu's TPM-backed encryption without a passphrase or PIN), a
    security key that asks for no PIN or touch, an empty passphrase, or a key file anyone holding the disk can read
    (unattended_key_files). Tokens and bindings live in the LUKS header, which only root can read: without the helper,
    what the system's files say is all there is, and the rest is unknown. Kept under its first name, which the
    catalogue's modifiers use; it is shown as "the disk unlocks with nothing typed".
    Not tested: a keyslot whose passphrase is empty, with nothing in the files saying so (it takes trying it)."""
    key = "tpm_unlock_no_pin"
    if devices is None:
        return ContextValue(key, None, note=lsblk_error or "lsblk gave no devices")
    luks = blockdev.luks_devices(devices)
    if not luks and not any(d.type == "crypt" for d in devices):
        return ContextValue(key, False, [Evidence.note("No open encrypted volumes")],
                            "No encrypted volumes, so nothing unlocks by itself")

    ev, partial = [], False
    try:
        crypttab = host.read_sys("/etc/crypttab")
    except Unreadable:
        crypttab, partial = None, True
        ev.append(Evidence.path("Needs administrator access", "/etc/crypttab"))
    if crypttab is not None:
        tpm = [e.name for e in crypttab_entries(crypttab) if any(o.startswith("tpm2-device=") for o in e.options)]
        ev.append(Evidence.count("Volumes with tpm2-device= in /etc/crypttab", len(tpm)))
    try:
        cmdline = host.read_sys("/proc/cmdline") or ""
    except Unreadable:
        cmdline = ""
    found, unsure = unattended_key_files(host, devices, crypttab, cmdline)
    ev += found + unsure

    if host.privileged is None:
        if found:
            return ContextValue(key, True, ev, "From /etc/crypttab and the kernel command line", partial)
        return ContextValue(key, None, ev, "Needs administrator access to read the LUKS headers, where TPM unlock "
                            "and PINs are recorded", partial, needs_admin=True, notes=[Note(
                                "limitation", "Scan with administrator access to check how the disk unlocks",
                                "Whether this disk unlocks from the TPM alone, with no PIN, or with a security key that "
                                "asks for nothing, is recorded in the LUKS header, which only an administrator can "
                                "read. Until then, findings that depend on it (such as automatic login) are rated at "
                                "the highest they could be, and say so.", ("enc.tpm_no_pin", "auth.autologin"))])

    from .privileged import HelperError

    unread = []
    for dev in luks:
        try:
            verdicts = _unlocks_unattended(host, dev.path)
        except HelperError as e:
            unread.append(dev.name)
            ev.append(Evidence.val(f"Couldn't read the LUKS header of {dev.name}", str(e)[:120]))
            continue
        for label, how in verdicts:
            item = Evidence.val(label, f"{dev.name} ({how})")
            (found if label in UNATTENDED else unsure).append(item)
            ev.append(item)
    ev.append(Evidence.count("Encrypted volumes checked", len(luks) - len(unread)))
    if found:
        return ContextValue(key, True, ev, "From the LUKS headers (read with administrator access), /etc/crypttab and "
                            "the kernel command line")
    if unread or unsure:
        return ContextValue(key, None, ev, "Some LUKS headers couldn't be read" if unread
                            else "How some volumes unlock couldn't be told", True)
    return ContextValue(key, False, ev, "No volume unlocks with nothing typed (from the LUKS headers, /etc/crypttab "
                        "and the kernel command line)")


def _unlocks_unattended(host: Host, device: str) -> list[tuple[str, str]]:
    """How `device` opens with nothing typed, from its header: (TPM_NO_PIN or SECURITY_KEY_ALONE, how), or (NOT_TOLD,
    what) where the header doesn't say. Empty when nothing does."""
    from .privileged import HelperError
    helper = host.privileged
    assert helper is not None, "asked only with administrator access"
    dump = helper.luks_dump(device)
    out = []
    for token in dump["tokens"]:
        t, auth = token["type"], token.get("auth") or {}
        if t == "systemd-tpm2":
            pin = token.get("tpm2_pin")
            if pin is None and token.get("described"):
                pin = False                     # systemd's plugin before 251 printed no tpm2-pin: it had no PINs
            if pin is False:
                out.append((TPM_NO_PIN, f"systemd-tpm2 token {token['id']}"))
            elif pin is None:
                # cryptsetup without systemd's token plugin prints only the keyslot: no tpm2-pin line is no answer
                out.append((NOT_TOLD, f"systemd-tpm2 token {token['id']}: whether it asks for a PIN isn't printed "
                                      "without systemd's cryptsetup plugin"))
        elif t == "systemd-fido2":
            if not auth:
                out.append((NOT_TOLD, f"systemd-fido2 token {token['id']}: whether it asks for a PIN or a touch"))
            elif not any(auth.get(k) for k in ("fido2-clientPin-required", "fido2-up-required", "fido2-uv-required")):
                out.append((SECURITY_KEY_ALONE, f"systemd-fido2 token {token['id']}"))
        elif t == "ubuntu-fde":
            # Ubuntu's TPM-backed encryption (snapd's secboot): no passphrase or PIN unless one was set up
            mode = token.get("ubuntu_auth")
            if mode == "none":
                out.append((TPM_NO_PIN, f"Ubuntu's TPM-backed encryption, token {token['id']}"))
            elif mode is None:
                out.append((NOT_TOLD, f"Ubuntu's TPM-backed encryption, token {token['id']}: whether it asks for a "
                                      "passphrase or PIN"))
    # Clevis binds through a LUKS2 token, or through luksmeta on LUKS1, which has no tokens
    if dump.get("version") == 1 or any(t["type"] == "clevis" for t in dump["tokens"]):
        try:
            bindings = helper.clevis_list(device)
        except HelperError:
            bindings = None
            if dump.get("version") != 1:          # LUKS1 without Clevis installed has no bindings to list
                out.append((NOT_TOLD, "its Clevis binding couldn't be listed"))
        for b in bindings or []:
            # Clevis has no TPM PIN; an sss policy with a TPM pin may still need the other pins
            if b["pin"] == "tpm2" or (b["pin"] == "sss" and '"tpm2"' in b["config"] and '"t":1' in b["config"].replace(" ", "")):
                out.append((TPM_NO_PIN, f"Clevis {b['pin']} binding in keyslot {b['slot']}"))
    return out


# ------------------------------------------------------------------ autologin

DM_UNITS = {"gdm": "gdm", "gdm3": "gdm", "sddm": "sddm", "plasmalogin": "plasmalogin", "lightdm": "lightdm",
            "greetd": "greetd", "cosmic-greeter": "greetd", "lxdm": "lxdm"}


def active_display_manager(host: Host) -> str | None:
    link = host.sys_path("/etc/systemd/system/display-manager.service")
    try:
        target = link.readlink()
    except OSError:
        return None
    return DM_UNITS.get(target.name.removesuffix(".service"), target.name.removesuffix(".service"))


class _Reader:
    """Reads config files for one detection, remembering which needed root."""

    def __init__(self, host: Host):
        self.host = host
        self.unreadable: list[str] = []

    def text(self, path: str | Path) -> str | None:
        try:
            return self.host.read_sys(path)
        except Unreadable:
            self.unreadable.append(str(path))
            return None

    def listed(self, directory: str, *patterns: str) -> list[str]:
        """The names in a system folder that fit one of these patterns, sorted. A folder that can't be listed isn't an empty one, which Path.glob takes it for: a drop-in
        that logs somebody in went unseen, and "nobody is logged in by itself" (the review of 43020bf)."""
        try:
            return sorted(n for n in os.listdir(self.host.sys_path(directory)) if any(fnmatch.fnmatchcase(n, p) for p in patterns))
        except (FileNotFoundError, NotADirectoryError):
            return []
        except OSError:
            if directory not in self.unreadable:
                self.unreadable.append(directory)
            return []

    def glob(self, directory: str, pattern: str) -> list[str]:
        return [f"{directory}/{n}" for n in self.listed(directory, pattern) if not os.path.isdir(self.host.sys_path(f"{directory}/{n}"))]

    def layered(self, paths: list[str]) -> tuple[dict, list[str]]:
        layers, used = [], []
        for p in paths:
            t = self.text(p)
            if t is not None:
                layers.append(ini.parse(t))
                used.append(p)
        return ini.merge(*layers), used


def _gdm(r: _Reader) -> list[Evidence]:
    ev = []
    for p in ("/etc/gdm3/custom.conf", "/etc/gdm3/daemon.conf", "/etc/gdm/custom.conf"):
        t = r.text(p)
        if t is None:
            continue
        cfg = ini.parse(t)
        for key in ("AutomaticLoginEnable", "TimedLoginEnable"):
            if ini.truthy(ini.get(cfg, "daemon", key)):
                user = ini.get(cfg, "daemon", "AutomaticLogin" if key.startswith("Automatic") else "TimedLogin")
                ev.append(Evidence.val(f"GDM {key} ({p})", user or "enabled"))
    return ev


def _sddm(r: _Reader) -> list[Evidence]:
    paths = (r.glob("/usr/lib/sddm/sddm.conf.d", "*.conf") + r.glob("/etc/sddm.conf.d", "*.conf") + ["/etc/sddm.conf"])
    cfg, _ = r.layered(paths)
    user = ini.get(cfg, "Autologin", "User")
    return [Evidence.val("SDDM [Autologin] User", user)] if user else []


def _plasmalogin(r: _Reader) -> list[Evidence]:
    """Plasma Login Manager (KDE's successor to SDDM, a fork of it): SDDM's [Autologin] User=, in its own files,
    read in SDDM's order (the packaged defaults, the drop-ins, then the main file)."""
    paths = (["/usr/lib/plasmalogin/defaults.conf"] + r.glob("/usr/lib/plasmalogin/plasmalogin.conf.d", "*.conf")
             + r.glob("/etc/plasmalogin.conf.d", "*.conf") + ["/etc/plasmalogin.conf"])
    cfg, _ = r.layered(paths)
    user = ini.get(cfg, "Autologin", "User")
    return [Evidence.val("Plasma Login [Autologin] User", user)] if user else []


def _lightdm(r: _Reader) -> list[Evidence]:
    # LightDM's order (lightdm.conf's header): the packaged drop-ins, /usr/local's, XDG_CONFIG_DIRS' (/etc/xdg), /etc's,
    # then the main file
    paths = (r.glob("/usr/share/lightdm/lightdm.conf.d", "*.conf") + r.glob("/usr/local/share/lightdm/lightdm.conf.d", "*.conf")
             + r.glob("/etc/xdg/lightdm/lightdm.conf.d", "*.conf") + r.glob("/etc/lightdm/lightdm.conf.d", "*.conf")
             + ["/etc/lightdm/lightdm.conf"])
    cfg, _ = r.layered(paths)
    ev = []
    for group, keys in cfg.items():
        if group and group[0].startswith("Seat") and keys.get("autologin-user"):
            ev.append(Evidence.val(f"LightDM [{group[0]}] autologin-user", keys["autologin-user"]))
        if group and group[0].startswith("Seat") and ini.truthy(keys.get("autologin-guest")):
            ev.append(Evidence.val(f"LightDM [{group[0]}] autologin-guest", keys["autologin-guest"]))
    return ev


GREETD_CONFIGS = ("/etc/greetd/config.toml", "/etc/greetd/cosmic-greeter.toml")
GREETD_UNITS = ("greetd.service", "cosmic-greeter.service")


def _greetd_configs(r: _Reader) -> list[str]:
    """The files greetd reads: the --config (or -c) its unit gives it (COSMIC's cosmic-greeter.service runs greetd
    --config /etc/greetd/cosmic-greeter.toml), else greetd's default and COSMIC's."""
    for d in ("/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"):
        for unit in GREETD_UNITS:
            t = r.text(f"{d}/{unit}") or ""
            m = re.search(r"^\s*ExecStart=.*?\s(?:--config|-c)[=\s]+(/\S+)", t, re.M)
            if m:
                return [m.group(1)]
    return list(GREETD_CONFIGS)


def _greetd(r: _Reader) -> list[Evidence]:
    ev = []
    for path in _greetd_configs(r):
        t = r.text(path)
        if not t:
            continue
        try:
            cfg = tomllib.loads(t)
        except tomllib.TOMLDecodeError:
            ev.append(Evidence.note(f"{path} could not be parsed"))
            continue
        session = cfg.get("initial_session")
        if isinstance(session, dict):
            ev.append(Evidence.val(f"greetd [initial_session] user ({path})", str(session.get("user", "set"))))
    return ev


def _sysconfig(r: _Reader) -> list[Evidence]:
    """openSUSE: YaST's DISPLAYMANAGER_AUTOLOGIN (a user logged in at once) and DISPLAYMANAGER_PASSWORD_LESS_LOGIN (no
    password at the login screen) in /etc/sysconfig/displaymanager, which its display managers take up."""
    t = r.text("/etc/sysconfig/displaymanager") or ""
    vals = {m.group(1): m.group(2) for m in re.finditer(r'^\s*(DISPLAYMANAGER_\w+)\s*=\s*"?([^"\n]*)"?', t, re.M)}
    ev = []
    if vals.get("DISPLAYMANAGER_AUTOLOGIN", "").strip():
        ev.append(Evidence.val("openSUSE DISPLAYMANAGER_AUTOLOGIN", vals["DISPLAYMANAGER_AUTOLOGIN"].strip()))
    if vals.get("DISPLAYMANAGER_PASSWORD_LESS_LOGIN", "").strip().lower() == "yes":
        ev.append(Evidence.val("openSUSE DISPLAYMANAGER_PASSWORD_LESS_LOGIN", "yes"))
    return ev


# the login screens' PAM files, where Mint's and Ubuntu's "no password required" (Users and Groups) lets members of
# nopasswdlogin in with no password: auth sufficient pam_succeed_if.so user ingroup nopasswdlogin
DM_PAM = {"lightdm": ("lightdm",), "gdm": ("gdm-password",), "sddm": ("sddm",), "plasmalogin": ("plasmalogin",)}
NOPASSWD = re.compile(r"^\s*auth\s+(?:sufficient|\[[^\]]*success=(?:done|ok)[^\]]*\])\s+pam_succeed_if\.so\s.*"
                      r"\buser\s+ingroup\s+(\S+)", re.M)


def _no_password_group(r: _Reader, dm: str | None) -> list[Evidence]:
    """Accounts the login screen lets in without a password: members of a group its PAM file passes with
    pam_succeed_if (nopasswdlogin on Mint and Ubuntu). Not automatic, but anyone at the login screen gets their session."""
    files = DM_PAM.get(dm or "", tuple(f for fs in DM_PAM.values() for f in fs))
    groups = {m.group(1) for f in files for m in NOPASSWD.finditer(r.text(f"/etc/pam.d/{f}") or "")}
    if not groups:
        return []
    members = []
    for line in (r.text("/etc/group") or "").splitlines():
        f = line.split(":")
        if len(f) >= 4 and f[0] in groups:
            members += [m for m in f[3].split(",") if m]
    return [Evidence.val("Logs in at the login screen with no password (group "
                         f"{', '.join(sorted(groups))})", ", ".join(sorted(set(members)))[:200])] if members else []


SYSTEMD_UNIT_DIRS = ("/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")


def _session_units(r: _Reader) -> list[Evidence]:
    """Sessions systemd starts by itself: an enabled service with PAMName= and a User= that isn't root opens that
    account's session at boot with no login (kiosks, cage@tty1, a Wayland compositor started as a unit)."""
    ev, base = [], "/etc/systemd/system"
    wanted = {n for d in r.listed(base, "*.wants") for n in r.listed(f"{base}/{d}", "*.service")}
    for name in sorted(wanted):
        template = re.sub(r"@[^.]+\.service$", "@.service", name)
        text = next((t for d in SYSTEMD_UNIT_DIRS for n in dict.fromkeys((name, template))
                     if (t := r.text(f"{d}/{n}"))), "")
        keys = {m.group(1): m.group(2).strip() for m in re.finditer(r"^\s*(PAMName|User)=(.*)$", text, re.M)}
        if keys.get("PAMName") and keys.get("User") not in (None, "", "root", "0"):
            ev.append(Evidence.val(f"Session started by {name}", keys["User"]))
    return ev


def _getty(r: _Reader) -> list[Evidence]:
    """A console that logs an account in by itself: agetty --autologin (-a) in a getty unit's drop-in, or in the unit
    itself where the system writes its units whole (NixOS's services.getty.autologinUser, in /etc/systemd/system)."""
    ev = []
    autologin = re.compile(r"^\s*ExecStart=.*\s(--autologin|-a)(\s|=)", re.M)
    base = "/etc/systemd/system"
    drop_ins = [f for d in r.listed(base, "getty@*.service.d", "autovt@*.service.d", "serial-getty@*.service.d") for f in r.glob(f"{base}/{d}", "*.conf")]
    for f in [*drop_ins, *r.glob(base, "*getty@*.service"), *r.glob(base, "autovt@*.service")]:
        if autologin.search((r.text(f) or "") + " "):
            ev.append(Evidence.path("Console autologin", f))
    return ev


def _lxdm(r: _Reader) -> list[Evidence]:
    t = r.text("/etc/lxdm/lxdm.conf")
    user = ini.get(ini.parse(t), "base", "autologin") if t else None
    return [Evidence.val("LXDM autologin", user)] if user else []


AUTOLOGIN_SOURCES: dict[str, Callable[[_Reader], list[Evidence]]] = {
    "gdm": _gdm, "sddm": _sddm, "plasmalogin": _plasmalogin, "lightdm": _lightdm, "greetd": _greetd, "lxdm": _lxdm,
}


def detect_autologin(host: Host) -> ContextValue:
    r = _Reader(host)
    dm = active_display_manager(host)
    ev: list[Evidence] = []
    if dm in AUTOLOGIN_SOURCES:
        ev.append(Evidence.val("Display manager", dm))
        found = AUTOLOGIN_SOURCES[dm](r)
        note = f"From {dm}'s configuration and console getty overrides"
    else:
        # unknown or no display manager unit: look at every one we know
        if dm:
            ev.append(Evidence.val("Display manager", dm))
        found = [e for fn in AUTOLOGIN_SOURCES.values() for e in fn(r)]
        note = "From every known display manager's configuration and console getty overrides"
    found += _getty(r) + _sysconfig(r) + _no_password_group(r, dm) + _session_units(r)
    ev += found
    for p in r.unreadable:
        ev.append(Evidence.path("Needs administrator access", p))
    if found:
        return ContextValue("autologin", True, ev, note, bool(r.unreadable))
    if r.unreadable:
        return ContextValue("autologin", None, ev, "Some display manager files need administrator access", True,
                            needs_admin=host.privileged is None)
    return ContextValue("autologin", False, ev, note)


# ------------------------------------------------------------------ exposed_services

def detect_exposed_services(host: Host, listeners: list | None = None) -> ContextValue:
    """`listeners`, if given, is filled with every listening socket ss reported."""
    r = host.run(*network.SS_ARGS)
    if r.missing:
        return ContextValue("exposed_services", None, note="ss (iproute2) is not installed")
    if not r.ok:
        return ContextValue("exposed_services", None, note=f"ss failed: {r.stderr.strip()[:200]}")
    parsed = network.parse_ss(r.stdout)
    if r.stdout.strip() and not parsed:                 # (nothing in it is a socket: that isn't "nothing listens")
        return ContextValue("exposed_services", None, note="ss answered in a way the app doesn't know")
    if listeners is not None:
        listeners[:] = parsed
    found = network.exposed(parsed, network.ephemeral_range(host), network.address_interfaces(host))
    ev = [Evidence.count("Services listening for other machines", len(found))]
    ev += [Evidence.val("Listening", s.label()) for s in found[:20]]
    notes = []
    if any(s.port == 5355 for s in found) and _llmnr_answers(host) is not False:
        notes.append(Note(
            "risk", "LLMNR answers name queries from any network",
            "systemd-resolved listens for LLMNR (Link-Local Multicast Name Resolution) on port 5355 on every network "
            "this machine joins, a questionable default on Fedora and some other distributions. Anyone on the same "
            "network can learn the machine's name, and on networks with Windows machines LLMNR is a well-known "
            "target for name-spoofing attacks. mDNS covers the same need. It can be turned off with LLMNR=no in a "
            "drop-in under /etc/systemd/resolved.conf.d/.",
            ("net.hostname_broadcast", "net.exposed_services")))
    return ContextValue("exposed_services", bool(found), ev,
                        "Sockets bound to all interfaces, or to an address other machines reach (DHCP, mDNS and "
                        "ephemeral UDP ports aside)", notes=notes)


def _llmnr_answers(host: Host) -> bool | None:
    """Whether systemd-resolved answers LLMNR queries on a network link, or only asks (Fedora's LLMNR=resolve still
    listens on 5355, and answers no one); None when resolvectl can't say."""
    from .checks.network import resolved_announces, resolved_links
    from .host import NoAnswer
    try:
        links = resolved_links(host)
    except NoAnswer:
        return None
    return resolved_announces(links, "llmnr") if links else None


# ------------------------------------------------------------------ vpn_active, ipv6_global

def detect_vpn_active(host: Host) -> ContextValue:
    tunnels = network.vpn_links(host)
    if not tunnels:
        return ContextValue("vpn_active", False, [], "No WireGuard or tun interface is up")
    carrying = network.carrying_vpn_links(host, tunnels)
    ev = [Evidence.val("VPN interfaces", ", ".join(tunnels)),
          Evidence.val("Carrying internet traffic", ", ".join(carrying) or "none")]
    nm = host.run("nmcli", "-t", "-f", "TYPE", "connection", "show", "--active")
    if nm.ok:
        kinds = [t for t in nm.stdout.split() if t in ("vpn", "wireguard")]
        if kinds:
            ev.append(Evidence.count("VPN connections active in NetworkManager", len(kinds)))
    if carrying:
        return ContextValue("vpn_active", True, ev, "A VPN tunnel carries this machine's internet traffic")
    unread = network.routes_unread(host)
    if unread:
        return ContextValue("vpn_active", None, ev, f"A tunnel is up, but which way {' and '.join(unread)} internet traffic "
                                                    "goes couldn't be read")
    notes = [Note("info", "A tunnel is up but carries only some traffic",
                  "The tunnels listed carry traffic for some networks only (a split tunnel, or a mesh network such as "
                  "Tailscale or ZeroTier without an exit node). Websites see this machine's own internet connection, "
                  "so the checks for VPN leaks treat it as having no VPN.")]
    return ContextValue("vpn_active", False, ev, "A tunnel is up, but internet traffic doesn't go through it", notes=notes)


def detect_ipv6_global(host: Host) -> ContextValue:
    addrs = network.global_ipv6(host)
    if host.read_sys("/proc/net/if_inet6") is None:
        return ContextValue("ipv6_global", False, [], "IPv6 is off")
    # a VPN's address inside its tunnel (Proton gives one) is shared by its users and reached only through the
    # provider, which doesn't pass incoming connections on unless it forwards ports
    tunnels = set(network.vpn_links(host)) & set(addrs)
    addrs = {k: v for k, v in addrs.items() if k not in tunnels}
    if not addrs:
        ev = [Evidence.val("VPN interfaces with an IPv6 address", ", ".join(sorted(tunnels)))] if tunnels else []
        return ContextValue("ipv6_global", False, ev, "No internet-routable IPv6 address" +
                            (" outside the VPN tunnel" if tunnels else ""))
    notes = [Note("info", "This machine has a public IPv6 address",
                  "Unlike IPv4 behind a home router, a public IPv6 address can usually be reached from the internet "
                  "directly, unless the router's own firewall blocks incoming connections. The host firewall is "
                  "what's left between your services and the internet.", ("net.exposed_services", "net.firewall_off"))]
    return ContextValue("ipv6_global", True, [Evidence.val("Interfaces with a public IPv6 address",
                                                           ", ".join(sorted(addrs)))],
                        "An internet-routable IPv6 address is assigned", notes=notes)
