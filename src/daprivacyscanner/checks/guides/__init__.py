"""Guided fixes for the `guided` tier checks, one module per category (as the checks) (and the explanations that go with them). Each guide
is built from the machine as it is now; building it changes nothing. Options the app can apply
are FixPlans, so they have a dry run, go in the undo log and can be reverted like any fix.
Changes as root go through the privileged helper (RootChange); changes that need the user's own
input (passphrases, PINs) or are too risky to automate (sudoers, fstab, crypttab) are given as
commands for the user to run.

As with auto fixes, apps the user runs are never stopped: a step that needs one closed is
blocked until it is ("Close Firefox first")."""

from __future__ import annotations

import functools
import math
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Collection, Iterable

from ... import network as net
from ...context import read_swaps
from ...fix import FIREFOX_PROCESSES, FirefoxPref, FixPlan, RootChange
from ...guide import Guide, Option, Step
from ...model import Outcome
from .. import Check, No, Scan
from .._util import children, chromium_dirs, isfile, listed, mozilla_profiles, processes, read_text, systemctl_state, user_unit_off

if TYPE_CHECKING:
    from ...blockdev import Device
    from ...fix import Action
    from ...host import Host


@dataclass
class GuideEntry:
    plan: Callable[[Check, Scan, Outcome], Guide]
    can: Callable[[Scan], bool | No] | None = None
    keys: frozenset[str] = frozenset()       # the option keys the guide gives (the catalogue's easy.option)


GUIDES: dict[str, GuideEntry] = {}


def guide(check_id: str, can: Callable[[Scan], bool | No] | None = None, keys: tuple[str, ...] = ()):
    def register(fn):
        GUIDES[check_id] = GuideEntry(fn, can, frozenset(keys))
        return fn
    return register


# ------------------------------------------------------------------ helpers

def option(check: Check, label: str, actions: list, detail: str = "", side_effects=(), blockers=(),
           recommended: bool = False, key: str = "", kept: str = "") -> Option:
    """`kept`: the plan's title, and what History calls the option, for a label that names a saved network: History
    never holds those (the step shows it, looked up)."""
    return Option(label, FixPlan(check.id, kept or label, list(actions), list(blockers), list(side_effects)), detail,
                  recommended, key, kept)


def evidence(outcome: Outcome, label: str | None = None, value: str | None = None) -> list:
    """Evidence values (or labels, with `value`) of the check's own outcome."""
    if value is not None:
        return [e.label for e in outcome.evidence if isinstance(e.value, str) and value in e.value]
    return [e.value for e in outcome.evidence if e.label == label]


def unit_exists(scan: Scan, unit: str, user: bool = False) -> bool:
    r = scan.host.run("systemctl", *(["--user"] if user else []), "show", "--property=LoadState", "--value", unit)
    return r.ok and r.stdout.strip() not in ("", "not-found")


def service_off(scan: Scan, *units: str, mask: bool = False) -> list[RootChange]:
    """Stop and disable the units that exist and are enabled or running, together in one step and one systemctl call:
    stopped one at a time, a socket's service could be started again on demand in between (Avahi on Mint, by
    cups-browsed over D-Bus, cancelled the socket's stop), and disabling the service too removes the name it is
    started by. `mask`: masked too, for a unit another one wants (cups-browsed's Wants=avahi-daemon.service started a
    disabled Avahi at every boot). One unit without masking keeps the request's earlier form. Another name of one of
    them (sshd.service, on Debian and Ubuntu, of ssh.service while that is enabled) is left out: it goes with it, and
    stopping it by that name then failed, with SSH turned off and nothing of it in History."""
    on = []
    for u in units:
        if unit_exists(scan, u):
            enabled = systemctl_state(scan.host, "is-enabled", u)
            if enabled != "alias" and (enabled == "enabled" or systemctl_state(scan.host, "is-active", u) == "active"):
                on.append(u)
    if not on:
        return []
    args = {**({"unit": on[0]} if len(on) == 1 and not mask else {"units": on}), "enable": False, "start": False,
            **({"mask": True} if mask else {})}
    return [RootChange("set_service", args,
                       f"Stop and disable {' and '.join(on)} (systemctl disable --now {' '.join(on)})"
                       + (f", and mask {'them' if len(on) > 1 else 'it'} so that nothing starts "
                          f"{'them' if len(on) > 1 else 'it'} again (systemctl mask {' '.join(on)})" if mask else ""))]


def firefox_policy_start(scan: Scan) -> str:
    """What the helper adds to Firefox's policy file when it makes one: the policies the distribution gave Firefox,
    which it stops reading once there is one in /etc (helper._distribution_policies). "" when there is nothing to add."""
    from .._util import FIREFOX_POLICY_FILES
    system, *distribution = FIREFOX_POLICY_FILES
    if os.path.lexists(scan.host.sys_path(system)):
        return ""
    where = next((p for p in distribution if isfile(scan.host.sys_path(p))), None)
    return f", beginning with your distribution's policies ({where}): Firefox reads only one of the two" if where else ""


def dropin(name: str, settings: dict[str, str], path: str, phase: int = 0, plan: str = "") -> RootChange:
    """`plan`: an id this step has in common with a deletion of the same plan, whose consent covers it
    (helper._journal_consent)."""
    shown = ", ".join(f"{k}={v}" for k, v in settings.items())
    return RootChange("write_dropin", {"name": name, "settings": settings, **({"plan": plan} if plan else {})},
                      f"Write {path} with {shown}", phase=phase)


def os_release(scan: Scan) -> tuple[str, set[str]]:
    text = scan.host.read_sys("/etc/os-release") or ""

    def get(k: str) -> str:
        m = re.search(rf'^{k}="?([^"\n]*)', text, re.M)
        return m.group(1).lower() if m else ""
    return get("ID"), set(get("ID_LIKE").split())


def family(scan: Scan) -> str | None:
    i, like = os_release(scan)
    for fam, names in (("debian", {"debian", "ubuntu", "linuxmint"}), ("fedora", {"fedora", "rhel", "centos"}),
                       ("arch", {"arch"}), ("suse", {"suse", "opensuse", "opensuse-tumbleweed", "opensuse-leap"})):
        if i in names or like & names:
            return fam
    return None


def install(scan: Scan, **packages: str) -> str | None:
    """The command that installs a package on this distribution (packages by family). On Arch, -Syu: the documented
    form (a partial upgrade isn't supported), and the one that works where the package lists were never downloaded
    (a fresh Omarchy has only sync/offline.db: pacman -S fails there)."""
    fam = family(scan)
    pkg = packages.get(fam or "")
    cmd = {"debian": "sudo apt install", "fedora": "sudo dnf install", "arch": "sudo pacman -Syu",
           "suse": "sudo zypper install"}.get(fam or "")
    return f"{cmd} {pkg}" if cmd and pkg else None


def remove(scan: Scan, **packages: str) -> str | None:
    """The command that removes a package on this distribution (packages by family)."""
    fam = family(scan)
    pkg = packages.get(fam or "")
    cmd = {"debian": "sudo apt remove", "fedora": "sudo dnf remove", "arch": "sudo pacman -R",
           "suse": "sudo zypper remove"}.get(fam or "")
    return f"{cmd} {pkg}" if cmd and pkg else None


def firefox_open(scan: Scan) -> bool:
    return bool(processes(scan.host, own=True) & FIREFOX_PROCESSES)


MOZILLA_PROGRAMS = {"firefox": "Firefox", "firefox-bin": "Firefox", "firefox-esr": "Firefox", "librewolf": "LibreWolf",
                    "zen": "Zen", "zen-bin": "Zen", "waterfox": "Waterfox", "waterfox-bin": "Waterfox", "floorp": "Floorp",
                    "thunderbird": "Thunderbird", "thunderbird-bin": "Thunderbird"}


def firefox_family() -> tuple[str, ...]:
    """The Firefox-family browsers whose profiles the checks read (browsers.yaml's registry)."""
    from ...browsers import family_names
    return family_names("mozilla")


def mozilla_open(scan: Scan, only=None) -> list[str]:
    """Which of these Firefox-family programs are running, by name; a GeckoMain process whose
    program isn't known counts as all of them (it rewrites its prefs.js as it exits, whichever it is).
    The user's own only: another account's Firefox has profiles of its own, and blocked this user's."""
    only = (*firefox_family(), "Thunderbird") if only is None else only
    procs = processes(scan.host, own=True)
    names = [n for n in only if any(label == n and p in procs for p, label in MOZILLA_PROGRAMS.items())]
    if not names and "GeckoMain" in procs:
        names = list(only)
    return names


@dataclass(frozen=True)
class RemoteProgram:
    name: str                               # what remote_session() calls it
    label: str                              # as the user knows it
    ports: tuple[str, ...]                  # where it takes connections by default ("5900/tcp", "47998-48000/udp")
    # "fixed": it always listens there, so nothing there means it isn't taking connections; "any": its port can be
    # changed (x11vnc -rfbport, a VNC display number); "relay": it reaches out to its maker's servers and needs no
    # incoming connection, unless it listens for direct ones too
    how: str


VNC = ("5900-5909/tcp",)
# remote access programs by process name (comm, at most 15 characters: gnome-remote-desktop-daemon is
# "gnome-remote-de", as is its configuration daemon; RealVNC's vncserver-x11-core is "vncserver-x11-c"). TigerVNC's
# are Xvnc, x0vncserver and w0vncserver on Fedora and Arch, Xtigervnc, X0tigervnc and x0tigervncserver
# ("x0tigervncserve") on Debian and Ubuntu (their package file lists)
REMOTE_PROGRAMS = {
    **{comm: RemoteProgram("vnc", f"VNC ({comm})", VNC, "any")
       for comm in ("x11vnc", "wayvnc", "krfb", "x0vncserver", "w0vncserver", "Xvnc", "Xtigervnc", "X0tigervnc",
                    "x0tigervncserve", "Xtightvnc", "vncserver-x11", "vncserver-x11-c", "vino-server")},
    "krdpserver": RemoteProgram("krdp", "KDE's remote desktop", ("3389/tcp",), "any"),
    # (the next free one from 3389 on, where the desktop's own and the system's Remote Login are both on; either can be given another)
    "gnome-remote-de": RemoteProgram("gnome-remote-desktop", "GNOME Remote Desktop", ("3389-3399/tcp",), "any"),
    "nxd": RemoteProgram("nomachine", "NoMachine", ("4000/tcp", "4000/udp"), "any"),
    "nxserver.bin": RemoteProgram("nomachine", "NoMachine", ("4000/tcp", "4000/udp"), "any"),
    "nxnode.bin": RemoteProgram("nomachine", "NoMachine", ("4000/tcp", "4000/udp"), "any"),
    "sunshine": RemoteProgram("sunshine", "Sunshine", ("47984/tcp", "47989/tcp", "47990/tcp", "48010/tcp",
                                                       "47998-48000/udp", "48002/udp", "48010/udp"), "fixed"),
    "rustdesk": RemoteProgram("rustdesk", "RustDesk", ("21118/tcp",), "relay"),
    "anydesk": RemoteProgram("anydesk", "AnyDesk", ("7070/tcp",), "relay"),
    "teamviewerd": RemoteProgram("teamviewer", "TeamViewer", ("5938/tcp",), "relay"),
    "TeamViewer": RemoteProgram("teamviewer", "TeamViewer", ("5938/tcp",), "relay"),
    **{comm: RemoteProgram("chrome-remote-desktop", "Chrome Remote Desktop", (), "relay") for comm in ("remoting_me2me_", "chrome-remote-d")},
}


@dataclass(frozen=True)
class RemoteAccess:
    """A way this machine is being used from another one, now: this session's own (SSH, xrdp, from the session's
    environment), or a remote desktop program running here. `ports`: the incoming ports it needs ("22/tcp"), which a
    firewall turned on must let in; `unknown`: it needs some, and which couldn't be told. `families`: the versions of IP the
    connection can be over, one where that is known: a firewall can block all of one. `link`: the network interface it came in by,
    where that is known, "lo" for one from this computer itself: a VPN's needs what the VPN itself does (net.tunnel_links). `taken`: that it comes
    through SSH is taken to be so, from what listens on this computer alone."""
    name: str
    label: str
    ports: tuple[str, ...] = ()
    unknown: bool = False
    session: bool = False                   # this session came in through it
    families: frozenset[int] = frozenset({4, 6})
    relay: bool = False                     # it can come through its maker's servers, which this machine connects to
    link: str = ""
    taken: bool = False
    itself: bool = False                    # its other end is this computer: another program here is what others connect to
    # known for sure, else "": the card it came in by, the other end's address and this computer's. Only for the firewall's own rules to
    # be held against, never kept
    card: str = ""
    client: str = ""
    server: str = ""


def _in_range(port: int, proto: str, spec: str) -> bool:
    numbers, p = spec.split("/")
    lo, _, hi = numbers.partition("-")
    return p == proto and int(lo) <= port <= int(hi or lo)


def _reachable(listeners) -> list:
    """Listening sockets other machines can reach: not only on loopback."""
    return [s for s in listeners or [] if not (s.interface == "lo" or s.host_part.startswith("127.")
                                               or s.host_part in ("[::1]", "::1"))]


SSHD = frozenset({"sshd", "sshd-session", "dropbear"})      # (OpenSSH 9.8's second, one for each connection)


def _may_be(s, *names: str) -> bool:
    """Whether a socket can be one of these programs': ss names the program of the user's own sockets alone (or every one's, as root), and
    systemd holds some for others. One with another program's name isn't theirs, whatever its port."""
    return not s.process or s.process == "systemd" or s.process in names


def _reloaded(host, pid: str, units: tuple[str, ...]) -> float:
    """When the server `pid`, the main process of one of these units, was last told to read its settings again, by systemd: it stays the same process then (OpenSSH's; tried on
    systemd 259 and 262). 0 where that isn't known, or it didn't work (Debian's asks `sshd -t` first: with a mistake in the file the server is never told, and keeps
    what it had)."""
    from datetime import datetime, timezone
    from .._util import output
    if not units:
        return 0
    said = output(host.run("systemctl", "show", "--property=ActiveState,MainPID,ReloadResult,StateChangeTimestamp", "--timestamp=us+utc", *units)) or ""
    when = [0.0]
    for unit in said.split("\n\n"):
        have = dict(ln.partition("=")[::2] for ln in unit.splitlines())
        m = re.fullmatch(r"\w+ (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{6}) UTC", have.get("StateChangeTimestamp", ""))
        if m and have.get("ActiveState") == "active" and have.get("ReloadResult") == "success" and have.get("MainPID") == pid:
            when.append(datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc).timestamp())
    return max(when)


def _read_as_it_is(host, name: str, *files: str, units: tuple[str, ...] = ()) -> bool | None:
    """Whether a server called `name` runs with its settings as these files have them now: it was started, or as one of `units` reloaded, after the last of them was changed
    (ctime: a file put in place of another, or copied with its old date, counts). None where that can't be told. Edited since, they say nothing of the port it is on, whatever
    listens at the one they give: xrdp was on 3390, its file said 3391, which another program had, and that one was let in (the review of 43020bf, 5)."""
    from .._util import children, comm
    boot = re.search(r"^btime (\d+)$", read_text(host, host.sys_path("/proc/stat")) or "", re.M)
    started = []
    for p in children(host.sys_path("/proc")):
        try:
            if p.name.isdigit() and comm(p) == name:        # (the oldest: one is started for each connection)
                started.append((int((p / "stat").read_text(errors="replace").rpartition(")")[2].split()[19]), p.name))
        except (OSError, ValueError, IndexError):
            return None
    if not boot or not started:
        return None
    try:
        changed = max(os.stat(host.sys_path(f)).st_ctime for f in files)
    except OSError:
        return None
    ticks, pid = min(started)
    return changed < int(boot.group(1)) + ticks / os.sysconf("SC_CLK_TCK") or changed < _reloaded(host, pid, units)


def _sshd_files(host) -> list[str]:
    """Where SSH's server has its settings, the folder too (one taken out of it changes that)."""
    from ...host import Unreadable
    from .._util import sys_children
    at = "/etc/ssh/sshd_config.d"
    try:
        more = [f"{at}/{p.name}" for p in sys_children(host, at)]
    except (Unreadable, OSError):
        more = []
    return ["/etc/ssh/sshd_config", *([at, *more] if os.path.isdir(host.sys_path(at)) else [])]


def _ssh_ports(scan: Scan, reach: list) -> tuple[list[str], bool]:
    """The ports SSH's server takes connections at, and whether that couldn't be told: the sockets with its name, else the ports its settings
    give, 22 without one. Where they can be read and 22 listens beside another one, or in its place, which it is isn't known: they count from
    its next start, or from when it is told to read them again. Where nothing else listens that could be its, it is there whenever that was."""
    from ..network import sshd_lines
    named = sorted({f"{s.port}/tcp" for s in reach if s.proto == "tcp" and s.process in SSHD})
    if named:
        return named, False
    lines = sshd_lines(scan.host) or []
    given = {v for k, v in lines if k == "port" and v.isdigit()} | {m.group(1) for k, v in lines if k == "listenaddress" and (
        m := re.fullmatch(r"(?:\[[^\]]*\]|[^:\s]+):(\d+)(?:\s.*)?", v))}
    free = {str(s.port) for s in reach if s.proto == "tcp" and _may_be(s)}
    at = sorted((given or {"22"}) & free) or sorted({"22"} & free)
    also = {"22"} & free if given else set()
    return [f"{p}/tcp" for p in sorted({*at, *also})], not at or bool(also - given) or not free <= {*at} and _read_as_it_is(
        scan.host, "sshd", *_sshd_files(scan.host), units=("ssh.service", "sshd.service")) is False


def _xrdp_as_set(scan: Scan) -> bool:
    """Whether the xrdp that runs is sure to be on the ports its settings have now: it was started since those were changed, and not told of a port, or of other settings, as it was."""
    from .._util import children, comm
    for p in children(scan.host.sys_path("/proc")):
        try:
            if p.name.isdigit() and comm(p) == "xrdp" and {*(p / "cmdline").read_bytes().lower().split(b"\0")} & {b"-p", b"-port", b"--port", b"-c", b"-config", b"--config"}:
                return False
        except OSError:
            continue
    return _read_as_it_is(scan.host, "xrdp", XRDP_INI) is True


XRDP_INI = "/etc/xrdp/xrdp.ini"


def _xrdp_ports(scan: Scan) -> tuple[list[str], bool, bool]:
    """By the first port= of xrdp.ini: 3389, tcp://:3389, tcp://.:3389 (this computer alone), tcp6://…, several with a space between. And
    whether it takes connections by none, only from the machine this virtual one runs on (vsock://-1:3389, or use_vsock with a number
    alone: Hyper-V's enhanced session): nothing `ss -tuln` lists, and no firewall here is in its way. And whether the file could be read:
    one that is root's and xrdp's to read passed for one without a port, and 3389 for the port it has."""
    from ...host import Unreadable
    try:
        text = scan.host.read_sys(XRDP_INI) or ""
    except (Unreadable, OSError):
        return [], False, False
    m = re.search(r"^[ \t]*port[ \t]*=(.*)$", text, re.M | re.I)
    all_ = [x for x in re.split(r"[\s,]+", m.group(1) if m else "") if x]
    by_number = bool(re.search(r"^[ \t]*use_vsock[ \t]*=[ \t]*(?:true|yes|on|1)\b", text, re.M | re.I))
    outside = [x for x in all_ if not (x.lower().startswith("vsock:") or by_number and x.isdigit())]
    return [f"{p.group(1)}/tcp" for x in outside if (p := re.search(r"(?:^|:)(\d+)$", x))], bool(all_) and not outside, True


def is_address(text: str) -> bool:
    import ipaddress
    try:
        return "%" not in text and bool(ipaddress.ip_address(text))
    except ValueError:
        return False


def _came_by(scan: Scan, client: str, server: str) -> tuple[str, bool]:
    """The interface a connection from `client` to `server`, an address of this computer's, came in by, "" where that isn't known. By
    the way back to the client too: one through a VPN can be to the address on the home network. And whether both say so: with two on
    one network, what comes in by one can go back by the other."""
    from ..network import route_link
    client, server = (a.lower().removeprefix("::ffff:") for a in (client, server))
    if client == "::1" or client.startswith("127."):
        return "lo", True                                       # from this computer itself: the end of a tunnel, whichever that is
    if not client:
        return "", False
    addresses = net.address_interfaces(scan.host)
    back = client.partition("%")[2] or route_link(scan.host, client) or ""
    at = (addresses or {}).get(server.partition("%")[0], "")
    return (at if back != "lo" and at in net.tunnel_links(scan.host, addresses) else back), at == back    # (from here to the VPN's address: from here)


TAILSCALE = re.compile(r"tailscale\d+$")         # (its own rules let in what comes over it, before ufw's and firewalld's)


def _started_by(host, name: str) -> bool:
    """Whether a program called so is among those that started this one, and still run."""
    pid = "self"
    for _ in range(64):
        called, _, rest = (read_text(host, host.sys_path(f"/proc/{pid}/stat")) or "").partition("(")[2].rpartition(")")
        if called == name:
            return True
        pid = (rest.split() + ["", ""])[1]
        if not pid.isdigit() or int(pid) < 2:
            break
    return False


def _system_grd(host) -> bool:
    """Whether GNOME's Remote Login runs, the system's own server, which is another account's (`gnome-remote-desktop-daemon --system`): not
    only the desktop's own, nor the program that keeps its settings, which has the same name in /proc."""
    from .._util import children, comm
    for p in children(host.sys_path("/proc")):
        try:
            if p.name.isdigit() and comm(p) == "gnome-remote-de" and b"--system" in (p / "cmdline").read_bytes().split(b"\0"):
                return True
        except OSError:
            continue
    return False


def remote_access(scan: Scan) -> list[RemoteAccess]:
    """Every way this machine is used from elsewhere now, with the incoming ports each needs. SSH: the port this
    session came in on (SSH_CONNECTION's fourth field; its server's when only SSH_TTY says so, _ssh_ports, else `unknown`).
    xrdp: its listener by name, which nobody but root is told of another account's; else what listens on the port in xrdp.ini or 3389, `unknown` but where it was started
    since that file was changed (_xrdp_as_set), or nothing that can be its takes connections from elsewhere. A remote desktop program running here: its own listening sockets (ss names a process for the
    user's own sockets only), else what listens on its usual ports. What ss says is another program's is never taken for any of
    these. A program that needs incoming connections and
    runs as another account, with nothing on its usual ports, may listen elsewhere: `unknown`. One that goes through
    its maker's relay servers (TeamViewer, AnyDesk, RustDesk) needs no incoming port unless it listens for direct
    connections. One that takes connections on this computer alone (xrdp too), where SSH's server runs, is taken to be used through SSH, and
    needs its port. Whether it is over IPv4 or IPv6 is told by the other end's address, or by what listens on those ports. A desktop or a tmux that
    was started over SSH keeps the SSH_CONNECTION of that day: one that isn't there any more says nothing of who is connected now, and its port counts beside
    SSH's others where one that may be SSH's still listens there."""
    from ...peer import TABLES, connected
    env = scan.host.environ
    out: list[RemoteAccess] = []
    reach = _reachable(scan.context.listeners)

    def over(ports) -> frozenset[int]:
        return frozenset().union(*(s.families for s in reach if f"{s.port}/{s.proto}" in ports)) or frozenset({4, 6})
    ssh, no_ssh = _ssh_ports(scan, reach)
    procs, own = processes(scan.host), processes(scan.host, own=True)
    if env.get("SSH_CONNECTION") or env.get("SSH_TTY") or env.get("SSH_CLIENT"):
        # SSH_CONNECTION: "client address, client port, server address, server port"; SSH_CLIENT, the older one,
        # has no server address
        # (sshd writes UNKNOWN for one that doesn't come over a network: a virtual machine's own way in)
        conn, client = ([] if not is_address(next(iter(x), "").partition("%")[0]) else x for x in ((env.get("SSH_CONNECTION") or "").split(), (env.get("SSH_CLIENT") or "").split()))
        port = conn[3] if len(conn) == 4 else client[2] if len(client) == 3 else ""
        port = port if port.isdecimal() else ""                 # (whatever somebody wrote in it)
        # (Tailscale's own SSH server takes them itself, at port 22 of its network: the kernel has none of them. In a tmux it isn't among those that started
        # this one: told by that where no other server of SSH's runs here)
        if len(conn) == 4 and conn[1].isdecimal() and port and not _started_by(scan.host, "tailscaled") and connected(
                (conn[0], int(conn[1])), (conn[2], int(port)), [str(scan.host.sys_path(x)) for x in TABLES]) is False and (
                ssh or port != "22" or "tailscaled" not in procs or any(p in procs for p in SSHD) or not TAILSCALE.match(_came_by(scan, conn[0], conn[2])[0])):
            may = {f"{s.port}/tcp" for s in reach if s.proto == "tcp" and _may_be(s, *SSHD)}
            if f"{port}/tcp" in may:            # (known, then, unless there is another one that nothing says whose it is)
                ssh = sorted({*ssh, f"{port}/tcp"})
                no_ssh = no_ssh and not may <= {*ssh}
            conn, client, port = [], [], ""
        ports = [f"{port}/tcp"] if port else ssh or ["22/tcp"]
        other = next(iter(conn or client), "").lower()          # (::ffff:10.0.0.2 is IPv4's)
        # (from this computer itself: the end of a tunnel, over whichever that is)
        families = over(ports) if not other else frozenset({4, 6}) if other == "::1" or other.startswith(("127.", "::ffff:127.")) \
            else frozenset({6} if ":" in other and not other.startswith("::ffff:") else {4})
        link, surely = _came_by(scan, other, conn[2] if len(conn) == 4 else "")
        itself = link == "lo"                                   # (or by its address on the network)
        out.append(RemoteAccess("ssh", "SSH", tuple(ports), session=True, families=frozenset({4, 6}) if itself else families,
                                unknown=not port and no_ssh, link="" if itself else link, itself=itself,
                                card=link if surely else "", client=other.removeprefix("::ffff:").partition("%")[0],
                                server=conn[2].lower().removeprefix("::ffff:").partition("%")[0] if len(conn) == 4 else ""))
    by_ssh = any(p in procs for p in SSHD)
    if env.get("XRDP_SESSION") or "xrdp" in procs:
        (configured, by_none, read), session, label = _xrdp_ports(scan), bool(env.get("XRDP_SESSION")), "xrdp (remote desktop)"

        named = any(s.process == "xrdp" for s in scan.context.listeners or [])

        def at(s, ports=tuple(configured) or (() if by_none else ("3389/tcp",))) -> bool:
            return s.process == "xrdp" if named else f"{s.port}/{s.proto}" in ports and _may_be(s)
        known = sorted({f"{s.port}/{s.proto}" for s in reach if at(s)})
        # it listens where it did until it is started again: at the usual port, perhaps, though its settings have another one by now. (Not
        # where that is another remote desktop's, which has its own port let in.) Or at any other
        none = not named and scan.context.listeners is not None and not any(
            s.proto == "tcp" and _may_be(s, "xrdp") and (no_ssh or f"{s.port}/tcp" not in ssh) for s in reach)
        sure = named or none or read and _xrdp_as_set(scan)
        usual = {"3389/tcp"} - {*known} if not sure and any(at(s, ("3389/tcp",)) for s in reach) and not (
            "krdpserver" in procs or "gnome-remote-de" in procs and _system_grd(scan.host)) else set()
        here = not known and not usual and any(at(s) for s in scan.context.listeners or [])       # on this computer alone
        unsure = not sure or not known and not by_none and (session or not here and not none)
        known = sorted({*known, *usual})
        if here and by_ssh and session:
            known, unsure, label = ssh, no_ssh or not sure, f"{label}, through SSH"
        elif not known and not here and scan.context.listeners is None:
            known, unsure = configured, not sure or not configured and not by_none
        out.append(RemoteAccess("xrdp", label, tuple(known), unknown=unsure, session=session, families=over(known), taken="SSH" in label))
    seen: dict[str, RemoteAccess] = {}
    for comm, prog in REMOTE_PROGRAMS.items():
        if comm not in procs:
            continue
        mine = sorted({f"{s.port}/{s.proto}" for s in reach if s.process == comm})
        names = {c for c, p in REMOTE_PROGRAMS.items() if p.name == prog.name}
        likely = sorted({f"{s.port}/{s.proto}" for s in reach for spec in prog.ports if _in_range(s.port, s.proto, spec) and _may_be(s, *names)})
        others = comm == "gnome-remote-de" and _system_grd(scan.host)       # (whose sockets have no name here)
        if comm == "gnome-remote-de" and not others and comm not in own:
            continue                                                        # only what keeps its settings
        ports = sorted({*mine, *likely}) if others else mine or likely
        # the user's own program shows its sockets: none means it takes no connections. Another account's (a
        # system service) doesn't, and one whose port can be changed may be listening elsewhere; on its usual port
        # on loopback only, it is reached through a tunnel: SSH's, where its server runs
        local = any(s.process == comm or _in_range(s.port, s.proto, spec) and _may_be(s, *names) for s in scan.context.listeners or [] for spec in prog.ports)
        unknown = others and not set(likely) - set(mine) or not ports and ((prog.how == "any" and comm not in own and not local)
                                 or (scan.context.listeners is None and prog.how != "relay"))
        prev = seen.get(prog.name)
        label = prog.label if prev is None else prev.label
        if not ports and local and prog.how != "relay" and by_ssh and prev is None:
            ports, unknown, label = ssh or ["22/tcp"], no_ssh, f"{label}, through SSH"
        if prev is not None:
            ports = sorted(set(prev.ports) | set(ports))
            unknown = (prev.unknown or unknown) and not ports
        # (a relay's connection is one this computer made, over whichever)
        seen[prog.name] = RemoteAccess(prog.name, label, tuple(ports), unknown, relay=prog.how == "relay",
                                       families=frozenset({4, 6}) if prog.how == "relay" else over(ports), taken="through SSH" in label)
    return out + list(seen.values())


def remote_session(scan: Scan) -> set[str]:
    """How this machine is used from another one now: "ssh" (ssh sets SSH_CONNECTION in this session), "xrdp" (this
    session is xrdp's: xrdp-sesman sets XRDP_SESSION), and the remote desktop programs running here ("vnc",
    "krdp", "gnome-remote-desktop", "nomachine", "sunshine", "rustdesk", "anydesk", "teamviewer", "chrome-remote-desktop"). Turning off the service
    that carries the session, or a firewall that doesn't let it in, would cut it mid-step, so such an option is
    blocked, or keeps it open (remote_access gives the ports)."""
    return {r.name for r in remote_access(scan) if r.session or r.name not in ("ssh", "xrdp")}


def remote_ports_text(remote: list[RemoteAccess]) -> str:
    return ", ".join(f"{r.label} ({', '.join(r.ports)})" for r in remote if r.ports)


def ff_prefs(check: Check, scan: Scan, label: str, prefs: dict | Callable, side_effects=(), only=None,
             want: Callable | None = None, recommended: bool = False, key: str = "") -> list[Option]:
    """One option per Firefox-family profile that doesn't have these prefs yet (prefs.js,
    changed while the browser is closed). `prefs` may be a function of the profile and its prefs
    giving the ones that matter for it (Thunderbird's differ from Firefox's). An option is blocked
    only while its own program runs: a running Thunderbird doesn't hold up Firefox's profiles."""
    from .._util import firefox_prefs
    out = []
    only = firefox_family() if only is None else only
    running = mozilla_open(scan, only)
    for p in mozilla_profiles(scan.host, scan.paths, only):
        current = firefox_prefs(scan.host, p.path)
        if want is not None and not want(current, p):
            continue
        wanted = prefs(p, current) if callable(prefs) else prefs
        actions = [FirefoxPref(p.path, p.label, k, v, scan.host.display(p.path))
                   for k, v in wanted.items() if current.get(k) != v]
        blockers = [f"Close {p.app} first: it rewrites its settings as it exits."] if p.app in running else []
        user_js = read_text(scan.host, p.path / "user.js") or ""
        clash = [k for k in wanted if f'"{k}"' in user_js]
        effects = list(side_effects) + ([f"user.js in this profile also sets {', '.join(clash)}, and wins at "
                                         "startup: edit it there too."] if clash else [])
        if actions:
            out.append(option(check, f"{label}: {p.label}", actions, side_effects=effects, blockers=blockers,
                              recommended=recommended, key=key))
    return out


POLICY_KEYS = {"Google Chrome": "chrome", "Chromium": "chromium", "Brave": "brave", "Microsoft Edge": "edge",
               "Vivaldi": "vivaldi"}


# Flathub is added where it isn't (Fedora without third-party repositories has only its own Flatpak remotes);
# --if-not-exists makes it a no-op where it is
FLATHUB_ADD = "flatpak remote-add --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo"


def flathub_install(app: str) -> str:
    """The command that installs a Flathub app, adding Flathub first where it isn't there."""
    return f"{FLATHUB_ADD} && flatpak install flathub {app}"


def append_line(line: str, path: str) -> str:
    """The command that adds `line` at the end of a system file (/etc/fstab, /etc/crypttab, /etc/default/limine), as
    root. A file whose last line has no newline (an editor or an installer can leave one so) would get the new line
    glued onto it, breaking that entry and adding none: a newline goes in first then. `$(tail -c1 FILE)` is empty when
    the file ends with a newline (the shell drops it), is empty or missing; sudo reads it, since /etc/crypttab can be
    root's alone."""
    import shlex
    q = shlex.quote(path)
    return (f'[ -z "$(sudo tail -c1 {q} 2>/dev/null)" ] || echo | sudo tee -a {q} >/dev/null; '
            f"echo {shlex.quote(line)} | sudo tee -a {q}")


def chromium_step(scan: Scan, how: str, options: list, done: bool, policy: str = "Or, for every user:") -> Step:
    """A guide's step for Chromium-based browsers: `how` (the settings page), then `policy` when policy options follow.
    "None is installed." where there is none: a done step shows no instructions, and a text ending "Or, for every
    user:" with nothing after it read as broken (seen on Fedora and Ubuntu, where only Firefox is installed)."""
    if not chromium_dirs(scan.paths):
        return Step("Chromium-based browsers", "None is installed.", done=True)
    return Step("Chromium-based browsers", how + (f" {policy}" if options else ""), options=options, done=done)


def chromium_policy_options(check: Check, scan: Scan, settings: dict, label: str, skip=None,
                            side_effects=()) -> list[Option]:
    """A policy file per natively installed Chromium-based browser (Flatpak and Snap installs
    don't read /etc), with only the settings its policies don't have yet: a browser whose policies
    already have them all (applied before, or set by someone else) gets no option, so a step is
    offered once, not again after it was applied. `skip` leaves out browsers that don't need it."""
    from .._util import chromium_policies
    out, seen = [], set()
    for d in chromium_dirs(scan.paths):
        key = next((v for k, v in POLICY_KEYS.items() if d.browser == k), None)
        if key is None or d.root.install != "native" or key in seen or (skip and skip(d)):
            continue
        seen.add(key)
        s = dict(settings)
        if key != "brave":
            s = {k: v for k, v in s.items() if not k.startswith("Brave")}
        have = chromium_policies(scan.host, d.browser)
        s = {k: v for k, v in s.items() if have.get(k) != v}
        if not s:
            continue
        from ...helper import POLICY_FILES
        out.append(option(check, f"{label}: {d.browser}, for every user (policy)",
                          [RootChange("browser_policy", {"browser": key, "settings": s},
                                      f"Write {POLICY_FILES[key]} with " + ", ".join(f"{k}={v}" for k, v in s.items()))],
                          side_effects=[*side_effects, f"{d.browser} shows \"Managed by your organization\" and the "
                                        "setting can no longer be changed in its settings page until this is "
                                        "reverted."]))
    return out


# ------------------------------------------------------------------ expiring files (user tmpfiles.d)
# A rule of the app's own in ~/.config/user-tmpfiles.d, applied by systemd's daily clean-up timer of
# the user's session (`systemd-tmpfiles --user --clean`). Mint and others ship the timer disabled:
# it is enabled as a listed, reversible step.

TMPFILES_TIMER = "systemd-tmpfiles-clean.timer"
TMPFILES_HEADER = "# Written by DA Privacy Kit. Revert the fix in the app's History to remove it.\n"


def tmpfiles_path(path) -> str | None:
    """A path as a tmpfiles.d field that means that folder and no other: an `e` rule's path is a pattern (glob, braces
    too), so ~/Project[12]/Screenshots cleaned ~/Project1/Screenshots and left its own (the review of 43020bf). What a
    pattern gives a meaning to is escaped, then the specifiers (%), and the whole quoted when it has spaces, quotes or
    backslashes (34 odd names tried with systemd-tmpfiles itself). None for a name no rule can be trusted with (a line
    break or another control character in it, or bytes that aren't text). Any other goes: a no-break space, or the joiner
    that isn't seen in a Persian name, isn't "printable" either, and is a name like any other."""
    p = str(path)
    if re.search(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]", p) or not p.startswith("/"):
        return None
    p = re.sub(r"([\\*?\[\]{}])", r"\\\1", p).replace("%", "%%")
    if re.search(r"""[\s"'\\]""", p):
        p = '"' + p.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return p


def _tmpfiles_line(line: str) -> tuple[str, str]:
    """What a line of a rule of the app's own is: ("folder", its path, as systemd has it: no "/" at its end, nor two in a row), ("pattern", what
    it is) for one that empties whatever fits it (written before the names were escaped), or ("other", "") for all else: of another kind
    ("X", "e!"), with more in it than the app writes (after `x PATH`, "# my recordings" is a mode and a user, and systemd passes the whole line over),
    that keeps what fits a pattern, or whose path is escaped as in a shell (`My\\ Shots`, which systemd refuses) or has a ".." in it."""
    import shlex
    try:
        kind, field, *rest = shlex.split(line)
    except ValueError:
        return "other", ""
    if not (kind == "x" and all(f == "-" for f in rest[:5]) and not rest[5:]
            or kind == "e" and rest[:3] == ["-"] * 3 and rest[4:] in ([], ["-"]) and days_of(line) is not None):
        return "other", ""
    path = re.sub(r"%%|\\(.)", lambda m: m[1] or "%", field)
    own = tmpfiles_path(path) or "''"
    # (systemd's escapes aren't a shell's: a field with one is read only if it is as the app writes it)
    if "\\" in line and line.split(None, 1)[1][:len(own)] != own or ".." in path.split("/"):
        return "other", ""
    if field == shlex.split(own)[0]:
        return "folder", "/" + "/".join(p for p in path.split("/") if p not in ("", "."))
    return ("pattern", field) if kind == "e" else ("other", "")


def _tmpfiles_lines(rule: str) -> list[str]:
    # (as systemd's: not at the other marks Python ends a line at)
    return [ln for ln in rule.split("\n") if ln.strip() and ln.lstrip()[0] not in "#;"]


def tmpfiles_folders(rule: str) -> tuple[dict[str, str], list[str]]:
    """What the lines of a rule of the app's own clean: each folder one names, with its line, and the patterns that empty whatever fits them. The lines
    it can't judge are by_hand's."""
    folders: dict[str, str] = {}
    patterns: list[str] = []
    for line in _tmpfiles_lines(rule):
        what, path = _tmpfiles_line(line)
        if what == "pattern":
            patterns.append(path)
        elif what == "folder" and (path not in folders or empties(line) and not empties(folders[path])):
            folders[path] = line                        # (the first counts; one that keeps it keeps it from an outer one's)
    return folders, patterns


def by_hand(rule: str) -> list[str]:
    """The lines of a rule of the app's own that somebody wrote and the app can't judge ("x ~/Pictures/Screenshots/keep-*.png"): what they keep or
    delete isn't known, so nothing is claimed of a rule with one, and it isn't changed."""
    return [ln.strip() for ln in _tmpfiles_lines(rule) if _tmpfiles_line(ln)[0] == "other"]


def empties(line: str) -> bool:
    """Whether a line of a rule of the app's own empties its folder (`e`), or keeps an outer one's from it (`x`)."""
    return not line.lstrip().startswith("x")


_AGE = re.compile(r"(\d+)(w|d|h|min|m|s|)")
_AGE_SECONDS = {"w": 604800, "d": 86400, "h": 3600, "min": 60, "m": 60, "s": 1, "": 1}


def days_of(line: str) -> int | None:
    """After how many days a line of a rule of the app's own empties its folder, one begun counted whole; None for one that keeps it, or whose age isn't
    of the kind the app writes (by when a file was made or changed: one that counts when it was looked at too can keep a file for good)."""
    m = re.search(r"\scmM:((?:\d+(?:w|d|h|min|m|s|))+)(?:\s+-)?\s*$", line)
    return -(-sum(int(n) * _AGE_SECONDS[u] for n, u in _AGE.findall(m.group(1))) // 86400) if m and empties(line) else None


def in_place(folder) -> Path:
    """A folder by its one path: the links above it followed, not the folder itself, which systemd-tmpfiles goes into only if it is none. ~/Pictures can
    be a link to another drive's, and Spectacle save by that one's path: a folder of the rule inside another then was in neither."""
    p = Path(folder)
    return Path(os.path.realpath(p.parent)) / p.name


def as_known(scan: Scan, path) -> Path:
    """A path of in_place as its user knows it: by ~/Pictures, or by home, where that is a link to where it is. It is shown so, and what it is
    called is then left out of a shared report as everything under home is."""
    p = Path(path)
    return next(iter(by_links(p, _known_folders(scan))), p) if not p.is_relative_to(scan.host.home) else p


def _known_folders(scan: Scan) -> list[Path]:
    from .._util import xdg_user_dir
    home = scan.host.home
    return [*(xdg_user_dir(scan.host, scan.paths, n) or home / n.capitalize() for n in ("PICTURES", "VIDEOS")), home]


def by_links(path, folders) -> list[Path]:
    """The other paths a file or folder has through those of `folders` that are links, or have one above them."""
    p, out = Path(path), list[Path]()
    for base in folders:
        real = os.path.realpath(base)
        if str(base) != real and p.is_relative_to(real) and (q := base / p.relative_to(real)) not in (p, *out):
            out.append(q)
    return out


def rule_over(folders: dict[str, str], path) -> str | None:
    """The folder of tmpfiles_folders whose line decides what becomes of the files in a folder (or of a file): the nearest at or above it,
    as systemd-tmpfiles has it (tried with it: what has a line of its own, `e` or `x`, is left out of the outer one's,
    in whatever order they are). None where no line reaches: it goes through no link, nor into another filesystem.
    It knows what is inside by its path's words: one named by another path (`in_place`) isn't left out, and both lines reach it. Then the one that
    empties it soonest decides."""
    real, reach = in_place(path), []
    for c, line in folders.items():
        top = in_place(c)
        if os.path.islink(top) or not real.is_relative_to(top):
            continue
        named, there = Path(c), top
        for part in real.relative_to(top).parts:
            named, there = named / part, there / part
            if str(named) in folders or os.path.islink(there) or os.path.ismount(there):
                break
        else:
            reach.append((not empties(line), days_of(line) or 0, c))
    return min(reach)[2] if reach else None


def emptied_by(rule: dict[str, str], path) -> Path | None:
    """The folder whose line has the rule empty this one: itself, or one it is in (None where none does)."""
    over = rule_over(rule, path)
    return in_place(over) if over and empties(rule[over]) else None


def go_with(folder: Path, files: Iterable[Path], rule: dict[str, str]) -> list[Path]:
    """Those of the files in a folder that go by its line: a folder inside with a line of its own is left to that one (a recording the rule kept for
    90 days went at once with the screenshots around it that were over 30 days old), nor does a file a line keeps, written by hand."""
    names, files = {Path(c).name for c in rule}, list(files)
    goes = {d: emptied_by(rule, d) == folder for d in {f.parent for f in files}}
    return [f for f in files if goes[f.parent] and (f.name not in names or emptied_by(rule, f))]


def not_to_empty(folder: Path, rule: dict[str, str], shown: str, goes_now: Callable[[Path], bool] = lambda f: False) -> str:
    """Why the rule mustn't empty a folder: it goes by age alone, and takes whatever else is in there. "" where only screenshots and recordings are, or
    what goes already (`goes_now`)."""
    from ...host import NoAnswer
    from ...remote import SHARE_WAIT, in_time, reachable
    from ..desktop import not_captures
    if not reachable(folder):
        return f"{shown} didn't answer within {SHARE_WAIT:g} seconds (a network share that has gone away?), so what is in it isn't known."
    try:
        others, unseen = in_time(not_captures, folder, timeout=LOOK_WAIT)
    except NoAnswer:
        return f"{shown} couldn't be looked through within {LOOK_WAIT:g} seconds, so what is in it isn't known."
    try:                                    # (another folder of the rule can be on a share that has gone: its links are followed to tell whose each file is)
        others = in_time(lambda: [f for f in go_with(folder, others, rule) if not goes_now(f)], timeout=SHARE_WAIT) if others else []
    except NoAnswer:
        return (f"{shown} also holds files that aren't screenshots or recordings, and which of them the rule would delete couldn't be told within {SHARE_WAIT:g} "
                "seconds: another folder that it names didn't answer (a network share that has gone away?).")
    if others:
        n = len(others)
        named = ", ".join(str(f.relative_to(folder)) for f in others[:3]) + (f" and {n - 3} more" if n > 3 else "")
        return (f"{shown} also holds {n} file{'s' if n != 1 else ''} that {'aren' if n != 1 else 'isn'}'t screenshots or recordings ({named}), and the "
                f"rule would delete {'them' if n != 1 else 'it'} too. Move {'them' if n != 1 else 'it'} somewhere else first.")
    return f"Some of {shown} can't be looked through, and the rule would delete what is in there too." if unseen else ""


LOOK_WAIT = 60.0                            # seconds a folder that answers is looked through for at most, before a rule empties it


def _emptied(rule: dict[str, str], unlike: dict[str, str] | None = None) -> dict[Path, str]:
    """The folders a rule empties by a line of their own (in_place), each with its name in the rule: `unlike` another rule, those alone that a line has a
    say in, or in what is inside, that isn't the same in both. Raises NoAnswer where a folder is on a network share that has gone away: following the
    links above it waits for that share."""
    from ...remote import SHARE_WAIT, in_time

    def look() -> dict[Path, str]:
        out = {d: c for d in dict.fromkeys(map(in_place, rule)) if (c := rule_over(rule, d)) and empties(rule[c]) and in_place(c) == d}
        if unlike is None:
            return out
        other = [in_place(c) for c in {**unlike, **rule} if unlike.get(c) != rule.get(c)]
        return {d: c for d, c in out.items() if any(at.is_relative_to(d) or d.is_relative_to(at) for at in other)}
    return in_time(look, timeout=SHARE_WAIT)


def _no_answer(host: Host, rule: dict[str, str]) -> str:
    """What is said where _emptied got no answer: which folders are on a share, by the mount table alone."""
    from ...remote import SHARE_WAIT, is_remote
    away = [host.display(Path(c)) for c in rule if is_remote(c)]
    return (f"{', '.join(away) or 'A folder that it names'} didn't answer within {SHARE_WAIT:g} seconds (a network share that has gone away?), so what is in "
            f"{'them' if len(away) > 1 else 'it'} isn't known.")


def _rule_file(scan: Scan, name: str) -> Path:
    return scan.paths.config_home / "user-tmpfiles.d" / f"60-daprivacyscanner-{name}.conf"


def clean_up_begins(scan: Scan, name: str, rule: dict[str, str] | None = None, asked: Collection[Path] = ()) -> tuple[Callable[[Host], list[str]], list[str]]:
    """What turning systemd's daily clean-up on has it begin with besides what is asked for, since it goes by every rule there is: why it can't be turned
    on (asked again as it is), and what to say of it beforehand. `name`: the rule the change is for; `rule`: the one for screenshots as that change leaves
    it, else the one that is there; `asked`: the folders the change is about. A rule from before named a folder that recordings of the user's were kept in
    since the clean-up was off: "Delete thumbnails not used for 30 days" had them deleted (the review of 9a60707)."""
    from ...host import NoAnswer
    from ...remote import SHARE_WAIT
    gone = [-math.inf]                          # when a share of the rule's didn't answer: it isn't waited for again right away
    known, screenshots, thumbnails = _known_folders(scan), _rule_file(scan, "screenshots"), _rule_file(scan, "thumbnails")
    home, on = scan.host.home, "This turns systemd's daily clean-up on for good, and that goes by the app's rule for old"

    def shown(host: Host, path: Path) -> str:
        return host.display(path if path.is_relative_to(home) else next(iter(by_links(path, known)), path))

    def lines(host: Host) -> tuple[dict[str, str], list[str], list[str]]:
        text = "" if rule is not None else read_text(host, screenshots) or ""
        return (rule or {}, [], []) if rule is not None else (*tmpfiles_folders(text), by_hand(text))

    def emptied(rule: dict[str, str]) -> dict[Path, str]:
        if time.monotonic() - gone[0] < SHARE_WAIT:
            raise NoAnswer
        try:
            return _emptied(rule)
        except NoAnswer:
            gone[0] = time.monotonic()
            raise

    def why_not(host: Host) -> list[str]:
        (folders, patterns, unknown), conf = lines(host), host.display(screenshots)
        out = [f"{on} screenshots too, which has a line that the app can't judge ({ln}): change {conf} by hand first." for ln in unknown[:1]]
        out += [f"{on} screenshots too, which names a folder in a way that reaches others beside it ({p}): set it again in the guide about screenshots, or "
                f"change {conf} by hand, first." for p in patterns[:1]]
        try:
            out += [f"{on} screenshots too. {why} Or take the folder out of that rule first: “Stop deleting what is in {shown(host, d)}” in the guide about "
                    f"screenshots, or its line in {conf}."
                    for d in emptied(folders) if d not in asked and (why := not_to_empty(d, folders, shown(host, d)))]
        except NoAnswer:
            out.append(f"{on} screenshots too. {_no_answer(host, folders)}")
        odd = [ln.strip() for ln in _tmpfiles_lines(read_text(host, thumbnails) or "") if not _THUMBNAILS_LINE.fullmatch(ln.strip())] if name != "thumbnails" else []
        return out + [f"{on} thumbnails too, which has a line that the app didn't write ({ln}): change {host.display(thumbnails)} by hand first." for ln in odd[:1]]
    host, too = scan.host, []
    folders = lines(host)[0]
    try:
        if places := {d: c for d, c in emptied(folders).items() if d not in asked}:
            too.append("empties " + ", ".join(f"{shown(host, d)} (after {days_of(folders[c])} days)" for d, c in places.items()))
    except NoAnswer:
        pass                                    # (why_not says so)
    if name != "thumbnails" and expire_rule(scan, "thumbnails"):
        too.append("deletes thumbnails not used for 30 days")
    theirs = _others_rules(scan)
    say = [f"By the app's own, it then {' and '.join(too)} too."] * bool(too) + [
        f"Those of yours or of other programs apply as well: {', '.join(theirs[:4])}" + (f" and {len(theirs) - 4} more." if len(theirs) > 4 else ".")] * bool(theirs)
    return why_not, [" ".join(["This turns systemd's daily clean-up on for good, and that goes by every rule there is.", *say])] if say else []


def clean_up_state(host: Host) -> str:
    """How systemd's daily clean-up of the user's files is: "on", "until logout" (it runs, and isn't enabled), "next login" (enabled, and doesn't run now),
    "off", or "" where that can't be told."""
    from ...host import NoAnswer
    try:
        stays, runs = systemctl_state(host, "is-enabled", TMPFILES_TIMER, user=True) == "enabled", systemctl_state(host, "is-active", TMPFILES_TIMER, user=True) == "active"
    except NoAnswer:
        return ""
    return ("on" if stays else "until logout") if runs else "next login" if stays else "off"


def rule_put_back(host: Host, path: Path, back: str, now: str) -> str:
    """Why the rule for old screenshots isn't put back without being asked again, for the undo of a change to it: it would delete something that isn't a
    screenshot or a recording, and that the rule as it is now doesn't ("" for any other file). What was put there since relied on that."""
    from ...host import NoAnswer
    if path.name != "60-daprivacyscanner-screenshots.conf" or clean_up_state(host) == "off":
        return ""
    (folders, patterns), (was, _) = tmpfiles_folders(back), tmpfiles_folders(now)
    if unknown := [p for p in patterns if p not in tmpfiles_folders(now)[1]] + [ln for ln in by_hand(back) if ln not in by_hand(now)]:
        return f"The rule as it was has a line that the app can't judge ({unknown[0]}), so what it would delete isn't known."

    @functools.cache
    def sooner(at: Path) -> bool:
        old, new = rule_over(was, at), rule_over(folders, at)
        return not old or not empties(was[old]) or new is not None and (days_of(was[old]) or 0) > (days_of(folders[new]) or 0)

    def goes_now(f: Path) -> bool:              # (and no later than it would then)
        return not sooner(f if any(Path(c).name == f.name for c in was) else f.parent)

    try:
        places = _emptied(folders, was)
    except NoAnswer:
        return _no_answer(host, {**was, **folders})
    return " ".join(why for d, c in places.items() if (why := not_to_empty(d, folders, host.display(Path(c)), goes_now)))


_THUMBNAILS_LINE = re.compile(r'e\s+("?)/.*/thumbnails\1 - - - 30d')


def _others_rules(scan: Scan) -> list[str]:
    """The files of rules for the user's clean-up that aren't the app's own, as shown: from every folder that `systemd-tmpfiles --user` reads (tried with
    `--cat-config`), those of one name once, as it does."""
    host, env, found = scan.host, scan.host.environ, dict[str, str]()
    runtime = env.get("XDG_RUNTIME_DIR") or f"/run/user/{host.uid}"
    for d in (str(scan.paths.config_home), *(env.get("XDG_CONFIG_DIRS") or "/etc/xdg").split(":"), runtime, str(scan.paths.data_home),
              *(env.get("XDG_DATA_DIRS") or "/usr/local/share:/usr/share").split(":")):
        mine = d.startswith(f"{host.home}/")
        folder = Path(d) / "user-tmpfiles.d"
        for f in (children(folder) if mine else listed(host, str(folder), ".conf") or []) if folder.is_absolute() else []:
            if f.name.endswith(".conf") and not f.name.startswith("60-daprivacyscanner-"):
                try:
                    there = f.stat().st_size > 0        # (an empty one, or a link to /dev/null, turns another of its name off)
                except OSError:
                    there = True
                found.setdefault(f.name, "" if not there else host.display(f) if mine else f"{folder}/{f.name}")
    return [shown for shown in found.values() if shown]


def rule_with(folders: dict[str, str], folder: Path, days: int | None, also=()) -> dict[str, str]:
    """The lines of a rule with one folder (in_place) emptied after so many days, or kept (None). Every line keeps the words it was written with: a
    link on the way can be a folder again, or the other way round, and systemd goes by the words (written anew by where they led just then, what was to be
    kept went once ~/Pictures/Screenshots was no link any more). All lines that are for this folder now are changed; one that keeps it is
    written by every path it is known by (`also`), and stays where no line around it is for now. And what is inside a folder that a line empties, with a gentler line of its own, has
    that one by the outer line's words too: by its own alone, both would reach it, and the sooner one decide."""
    out = dict(folders)
    names = [c for c in out if in_place(c) == folder]
    if not names or days is None:
        names += [n for n in dict.fromkeys(map(str, (folder, *also))) if n not in names]
    for n in names:
        if (field := tmpfiles_path(n)) is not None:
            out[n] = f"x {field}" if days is None else expiry_line(field, days)
    more = True
    while more:                             # (it ends: what is added is always gentler than the line it is added for)
        more = False
        for c, line in [*out.items()]:
            if not empties(line):
                continue
            top = os.path.realpath(c)
            for inner, own in [*out.items()]:
                place = in_place(inner)
                if str(place) == top or not place.is_relative_to(top) or empties(own) and (days_of(own) or 0) <= (days_of(line) or 0):
                    continue
                name = str(Path(c) / place.relative_to(top))
                if name not in out and (field := tmpfiles_path(name)) is not None:
                    out[name], more = f"x {field}" if not empties(own) else expiry_line(field, days_of(own) or 0), True
    return out


def expiry_line(path: str, days: int) -> str:
    """The line that empties a folder (as tmpfiles_path has it) of what was neither made nor changed for so many days."""
    return f"e {path} - - - cmM:{days}d"


def tmpfiles_available(scan: Scan) -> bool | No:
    return (bool(scan.host.runner.which("systemd-tmpfiles")) and unit_exists(scan, TMPFILES_TIMER, user=True)) or No(
        f"Files are set to expire with systemd's user clean-up timer ({TMPFILES_TIMER}), which this system doesn't "
        "have: delete old ones by hand from time to time.")


def expire_actions(scan: Scan, name: str, lines: list[str], text: str, timer: bool = True, unless: Callable[[Host], list[str]] | None = None) -> list:
    """Writes ~/.config/user-tmpfiles.d/60-daprivacyscanner-<name>.conf with `lines` (unless it has
    them already) and, with `timer`, turns the daily clean-up timer on where it isn't enabled, or doesn't run. `unless`: why neither may be done, asked
    again as each is."""
    from ...fix import UserUnitSet, WriteFile
    path = _rule_file(scan, name)
    content = TMPFILES_HEADER + "".join(ln + "\n" for ln in lines)
    acts: list[Action] = []
    if read_text(scan.host, path) != content:
        acts.append(WriteFile(path, lambda old: content, text, scan.host.display(path)))
    if timer and user_unit_off(scan.host, TMPFILES_TIMER):
        acts.append(UserUnitSet(TMPFILES_TIMER, True, "systemd's daily clean-up of your files, which applies the rule"))

    def holds(host: Host) -> str:               # (one for all steps: the folders are looked through once for the plan)
        return " ".join(unless(host)) if unless else ""
    return [a.provided(holds) for a in acts] if unless else acts


def units_stuck(host: Host, acts: list) -> list[str]:
    """Why a unit that these steps turn on can't be (UserUnitSet.stuck: masked, say), for the option to say beforehand."""
    from ...fix import FixError, UserUnitSet
    out = []
    for a in acts:
        if isinstance(a, UserUnitSet):
            try:
                out.append(a.stuck(host))
            except FixError as e:
                out.append(f"{e}.")
    return [why for why in out if why]


def expire_rule(scan: Scan, name: str) -> str | None:
    """The app's rule of that name, as written (None if there is none, or nothing is left in it)."""
    text = read_text(scan.host, _rule_file(scan, name)) or ""
    return text if any(ln.strip() and ln.lstrip()[0] not in "#;" for ln in text.split("\n")) else None


SWAP_SIZE_NOTE = "Without swap on disk, hibernation isn't possible."
ZRAM_GENERATOR = "/usr/lib/systemd/system-generators/zram-generator"


def _zram_commands(scan: Scan) -> list[str]:
    pkg = install(scan, debian="systemd-zram-generator", arch="zram-generator", suse="zram-generator")
    cmds = [pkg] if pkg else []
    if family(scan) != "fedora":
        cmds += ["printf '[zram0]\\nzram-size = min(ram / 2, 8192)\\n' | sudo tee /etc/systemd/zram-generator.conf",
                 "sudo systemctl daemon-reload && sudo systemctl start /dev/zram0"]
    return cmds


ZRAM_CONFIG_FILES = ("/etc/systemd/zram-generator.conf", "/run/systemd/zram-generator.conf",
                     "/usr/local/lib/systemd/zram-generator.conf", "/usr/lib/systemd/zram-generator.conf")


def _zram_state(scan: Scan) -> tuple[str, list[str]]:
    """("active" | "configured" | "installed" | "missing", the zram swaps in use or the configuration files): zram
    already swapping (Omarchy: /dev/zram0 at priority 100), zram-generator set up but no zram in use yet, installed
    with no configuration, or not installed. Writing a configuration over one in use, or someone else's, is never
    offered."""
    host = scan.host
    active = [n for n, _, _ in read_swaps(host) if n.startswith("/dev/zram")]
    if active:
        return "active", active
    if not host.sys_path(ZRAM_GENERATOR).exists():
        return "missing", []
    conf = [f for f in ZRAM_CONFIG_FILES if host.sys_path(f).exists()]
    for d in (f + ".d" for f in ZRAM_CONFIG_FILES):
        found = listed(host, d, ".conf")
        conf += [d] if found is None else [f"{d}/{c.name}" for c in found]      # (one that can't be listed may hold somebody's)
    return ("configured", conf) if conf else ("installed", [])


def _zram_option(check: Check, scan: Scan) -> list[Option]:
    """zram-generator's configuration, written by the helper: only when zram-generator is installed,
    no zram is in use, and there is no configuration already (someone else's). Never with a
    writeback device."""
    if _zram_state(scan)[0] != "installed":
        return []
    return [option(check, "Turn on zram (half of the memory, at most 8 GB)", [dropin(
        "zram", {"zram-size": "min(ram / 2, 8192)"}, "/etc/systemd/zram-generator.conf")],
        detail="zram-generator makes a compressed swap in memory, now and at every boot, and is used before the "
               "disk swap (it has the higher priority). Pages never go from it to the disk: no writeback device.",
        side_effects=["The disk swap stays set up until you take it out (the commands below): until then it is "
                      "still used once zram is full.", "Reverting leaves zram on until the next reboot."],
        recommended=True)]


@dataclass
class DiskSwap:
    """A swap on a disk, as the guides name it: its device node (/dev/mapper/NAME for a logical volume or an
    encrypted one, never /dev/dm-N, whose number can change between boots) or its file."""
    shown: str                              # what swapoff and the user see
    kind: str                               # "file" or "partition" (as /proc/swaps says)
    device: Device | None = None            # the lsblk device under it, when found


def disk_swaps(scan: Scan) -> list[DiskSwap]:
    from ... import blockdev
    out = []
    for name, kind, _ in read_swaps(scan.host):
        if name.startswith("/dev/zram"):
            continue
        if kind == "partition":
            d = blockdev.find(scan.context.devices or [], scan.host, name)
            out.append(DiskSwap(d.path if d is not None else name, kind, d))
        else:
            out.append(DiskSwap(name, kind, blockdev.holding(scan.context.devices or [], name)))
    return out


def _swap_removal(scan: Scan, swaps: list[DiskSwap]) -> tuple[list[str], list[str]]:
    """The commands that take the disk swap away for good once it is off and out of /etc/fstab, and what they do and
    don't do (rule 8): a swap file is deleted; a partition keeps the old pages until it is reused."""
    import shlex
    cmds, notes = [], []
    files = [s for s in swaps if s.kind == "file"]
    for s in files:
        cmds.append(f"sudo rm {shlex.quote(s.shown)}     # once it is off and out of /etc/fstab")
    if files:
        notes.append("A swap file keeps the pages that were swapped out in it until it is deleted, and deleting it "
                     "doesn't erase them: they stay on the disk until the space is reused or trimmed. Disk encryption "
                     "is what keeps them unreadable to someone who has the disk.")
    if any(s.kind == "partition" for s in swaps):
        notes.append("A swap partition or volume keeps the old pages until something else is written there. Format "
                     "it with a password (LUKS), or reuse it for something else; with disk encryption under it, they "
                     "stay unreadable to someone who has the disk.")
    return cmds, notes


def _swap_steps(check: Check, scan: Scan) -> list[Step]:
    import shlex
    swaps = disk_swaps(scan)
    if not swaps:
        return []
    zram = _zram_option(check, scan)
    state, where = _zram_state(scan)
    off = [f"sudo swapoff {shlex.quote(s.shown)}" for s in swaps] + \
          ["sudoedit /etc/fstab     # put a # in front of the swap line"]
    remove, removal_notes = _swap_removal(scan, swaps)
    delete = ", and delete it" if remove else ""
    effects = [SWAP_SIZE_NOTE, "Memory-hungry workloads have less room than with a large swap partition.",
               "Never configure zram with a writeback device (writeback-device=): it writes pages back to a disk, "
               "which is what this avoids.", *removal_notes]
    if state == "active":
        text = (f"zram is on already ({', '.join(where)}), and used before the disk swap. What is left is the swap on "
                "the disk: turn it off and take it out of /etc/fstab, so it isn't used again at the next boot"
                f"{delete}.")
        cmds = off + remove
    elif state == "configured":
        text = (f"zram-generator is installed and set up ({', '.join(where)}), but no zram swap is in use: start it "
                "(or restart). Then turn the disk swap off and take it out of /etc/fstab, so it isn't used again at "
                f"the next boot{delete}.")
        cmds = ["sudo systemctl daemon-reload", "sudo systemctl start /dev/zram0"] + off + remove
    else:
        text = ("zram keeps swapped-out pages compressed in RAM, so nothing is written to the disk. Then turn the disk "
                f"swap off and take it out of /etc/fstab, so it isn't used again at the next boot{delete}.")
        cmds = (_zram_commands(scan) if not zram else []) + off + remove
    steps = [Step("Use compressed memory (zram) instead of swap on disk", text, options=zram, commands=cmds,
                  side_effects=effects)]
    random_key = [s for s in swaps if s.kind == "partition" and s.device is not None]
    if random_key:
        cmds, texts, n = [], [], 0
        debian = family(scan) == "debian" and scan.host.runner.which("update-initramfs")
        for s in random_key:
            d = s.device
            if d is None:                       # never: those are the ones with a device
                continue
            if d.type == "part":
                r = scan.host.run("lsblk", "-no", "PARTUUID", s.shown)
                if not (r.ok and r.stdout.strip()):
                    continue
                source = f"PARTUUID={r.stdout.strip()}"
                texts.append(f"Check that PARTUUID={r.stdout.strip()} really is the swap partition ({s.shown}): it is "
                             "overwritten at every boot.")
            elif d.type == "crypt" and d.parent is not None and d.parent.type == "part":
                r = scan.host.run("lsblk", "-no", "PARTUUID", d.parent.path)
                if not (r.ok and r.stdout.strip()):
                    continue
                source = f"PARTUUID={r.stdout.strip()}"
                texts.append(f"This swap is the encrypted volume {d.name}, unlocked with the same key at every boot: "
                             f"replace its line in /etc/crypttab with the one below (its LUKS header on {d.parent.path} "
                             "is overwritten at the next boot).")
            elif d.type == "lvm":
                source = s.shown
                texts.append(f"This swap is a logical volume ({s.shown})"
                             + (" inside the encrypted disk, so it is encrypted while the computer is off already. "
                                "What is left is that it keeps earlier sessions' pages, readable whenever the disk is "
                                "unlocked: a second layer with a new random key at every boot makes them unreadable "
                                "after a restart." if d.encrypted else ". A logical volume has no PARTUUID: crypttab "
                                "names it by its /dev/mapper path, which stays the same."))
            else:
                continue
            # a name of its own for each: two swap partitions were both made "cryptswap" in crypttab and fstab
            n += 1
            name = "cryptswap" if n == 1 else f"cryptswap{n}"
            line = f"{name} {source} /dev/urandom swap,cipher=aes-xts-plain64,size=512,sector-size=4096"
            cmds += [f"sudo swapoff {shlex.quote(s.shown)}",
                     f"sudoedit /etc/crypttab     # replace {d.name}'s line with: {line}" if d.type == "crypt" else
                     append_line(line, "/etc/crypttab"),
                     f"sudoedit /etc/fstab     # replace the swap line with: /dev/mapper/{name} none swap defaults 0 0"]
        if cmds:
            effects = [SWAP_SIZE_NOTE]
            if debian:
                cmds.append("sudo update-initramfs -u     # it stops looking for a hibernation image there")
            steps.append(Step("Or: encrypt the swap with a new random key at each boot",
                              "The swap is set up afresh with a random key every time the machine starts, so what was "
                              "swapped out before a reboot can never be read again. " + " ".join(texts),
                              commands=cmds, side_effects=effects))
    return steps


def _hibernate_off(check: Check, scan: Scan, recommended: bool = True) -> Step:
    from ...context import sleep_modes
    if not sleep_modes(scan.host)[0]:
        # systemd's sleep settings already allow none of the modes that write memory to the disk
        return Step("Turn hibernation off", "systemd's sleep settings allow no hibernation here.", done=True)
    return Step("Turn hibernation off",
                "Stops the machine from ever writing its memory to the swap device. Suspend (sleep) still works.",
                options=[option(check, "Turn hibernation off", [dropin(
                    "sleep", {"AllowHibernation": "no", "AllowSuspendThenHibernate": "no", "AllowHybridSleep": "no"},
                    "/etc/systemd/sleep.conf.d/60-daprivacyscanner.conf")], recommended=recommended)],
                side_effects=["Hibernate stops working and leaves the power menu (on some desktops only after "
                              "you log in again); a laptop whose battery runs flat while suspended loses unsaved "
                              "work."])




# the guides themselves, one module per category; importing them registers them
from . import advice, apps, auth, browser, desktop, encryption, kernel, network, sandbox, telemetry  # noqa: E402


MODULES = (advice, apps, auth, browser, desktop, encryption, kernel, network, sandbox, telemetry)
