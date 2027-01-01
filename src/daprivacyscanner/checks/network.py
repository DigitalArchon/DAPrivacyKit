"""Network exposure and tracking (net.*)."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import os
import re
import socket
import time
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator
from pathlib import Path
from typing import NamedTuple
from urllib.parse import unquote_to_bytes

from ..procnames import comm
from .. import ini
from .. import network as net
from ..blockdev import sys_text
from ..context import systemd_version
from ..host import CANT_RUN, TIMED_OUT, Host, NoAnswer, Unreadable
from ..model import Evidence, Note, Outcome, cut_text
from ..network import carrying_vpn_links, vpn_links
from ..nm import NmSaved, nm_connections, nm_saved
from ..privileged import HelperError
from . import Check, Scan, register
from ._util import (absent, children, cups_not_asked, failed, files_under, installed, isdir, mentions_name, passed,
                    proc_hides_others, processes, read_text, removed_while_running, sys_children, system_program,
                    systemctl_state, unknown, user_names, warned)


# ------------------------------------------------------------------ NetworkManager

def nm_unread_note(n: int) -> Note:
    """`n` saved connections couldn't be read (nm.NmSaved.unread), said beside what was found in the others."""
    return Note("limitation", f"{n} saved network{'s' if n != 1 else ''} couldn't be read",
                f"NetworkManager (nmcli) didn't answer in full for {'them' if n != 1 else 'it'}, so what "
                f"{'they are' if n != 1 else 'it is'} set to isn't known and isn't counted here. Scan again; "
                "nmcli connection show UUID says what goes wrong.")


def nm_unread(saved: NmSaved, what: str, *ev: Evidence, notes=()) -> Outcome:
    """Nothing found in the saved networks that could be read, and some couldn't be: not a pass. `what` isn't known."""
    return unknown(f"{saved.unread} of {saved.total} saved networks couldn't be read, so {what} isn't known.", *ev,
                   notes=[*notes, nm_unread_note(saved.unread)])


def nm_config_read(host: Host) -> dict | None:
    """NetworkManager's merged configuration (`NetworkManager --print-config`), by its full path where the user's
    PATH has no /usr/sbin (Debian, openSUSE): run by name there, every default read as unset, and the checks of them
    failed again right after the fixes that set them. None when it couldn't be run: its defaults are then unknown,
    never unset."""
    r = host.run(system_program(host, "NetworkManager"), "--print-config")
    return ini.parse(r.stdout) if r.ok else None


def nm_config(host: Host) -> dict:
    """nm_config_read, {} when it couldn't be read: for what only looks for a value that is set."""
    return nm_config_read(host) or {}


NM_UNREAD = "unknown (NetworkManager's settings couldn't be read: NetworkManager --print-config failed)"


NM_TYPES = {"wifi": ("wifi", "802-11-wireless"), "ethernet": ("ethernet", "802-3-ethernet")}


def _nm_spec_covers(spec: str, kind: str) -> bool:
    """Whether a match-device value (NetworkManager.conf(5), "Device List Format") covers every device of a kind
    ("wifi", "ethernet"): "*", "type:KIND", or only negative specs ("except:...") that don't leave the kind out.
    A spec naming particular devices (interface-name:, driver:, mac:) covers those alone, not the kind."""
    specs = [s.strip() for s in re.split(r"(?<!\\)[,;]", spec) if s.strip()]
    types = NM_TYPES[kind]
    negative = [s[len("except:"):] for s in specs if s.startswith("except:")]
    positive = [s for s in specs if not s.startswith("except:")]
    if any(n == "*" or (n.startswith("type:") and n[5:] in types) for n in negative):
        return False
    return not positive or any(p == "*" or (p.startswith("type:") and p[5:] in types) for p in positive)


def nm_default(cfg: dict, key: str, kind: str, prefix: str = "connection") -> tuple[str | None, str | None]:
    """The default NetworkManager gives a connection of a kind ("wifi", "ethernet") that doesn't set `key` itself
    (with `prefix` "device": a device's setting): (value, the section it comes from), or (None, None) when no section
    sets it. The [connection*] sections are searched in NetworkManager's order (NetworkManager.conf(5)): later files'
    first, top to bottom within a file, as --print-config lists them, and [connection] last; the first that applies to
    the kind and has the key wins, and one that applies with stop-match=yes ends the search. Fedora 40 and later set
    Wi-Fi's MAC address default in [connection.22-wifi-mac-addr] (match-device=type:wifi), not in [connection]."""
    named = [g[0] for g in cfg if len(g) == 1 and g[0].startswith(prefix) and g[0] != prefix]
    for section in named + [prefix]:
        values = cfg.get((section,))
        if values is None:
            continue
        spec = values.get("match-device")
        if spec is not None and not _nm_spec_covers(spec, kind):
            continue
        if values.get(key, "").strip():
            return values[key].strip(), section
        if ini.truthy(values.get("stop-match")):
            return None, section
    return None, None


def nm_version(host: Host) -> tuple[int, int] | None:
    """NetworkManager's version (major, minor): the daemon's (`NetworkManager --version`), else nmcli's."""
    for argv in ((system_program(host, "NetworkManager"), "--version"), ("nmcli", "--version")):
        r = host.run(*argv)
        m = re.search(r"(\d+)\.(\d+)\.\d+", r.stdout) if r.ok else None
        if m:
            return int(m.group(1)), int(m.group(2))
    return None


def wifi_hardware(host: Host) -> bool:
    return any(isdir(p / "wireless") or isdir(p / "phy80211") for p in children(host.sys_path("/sys/class/net")))


# ------------------------------------------------------------------ exposed services

def sshd_config(host: Host) -> dict[str, str] | None:
    """The first value of each keyword in sshd_config (sshd keeps the first one it reads); None as sshd_lines."""
    lines = sshd_lines(host)
    if lines is None:
        return None
    out: dict[str, str] = {}
    for key, value in lines:
        out.setdefault(key, value)
    return out


def sshd_lines(host: Host) -> list[tuple[str, str]] | None:
    """Every (keyword, value) in sshd_config that applies to all connections, in the order sshd reads them: following
    Include, each file as far as its first Match block (one in an included file ends with that file:
    sshd's servconf.c restores what was active before it). None when a file or a folder it includes can't be
    read without root (Fedora and RHEL keep them root-only): nothing is assumed then."""
    out: list[tuple[str, str]] = []
    unreadable = []

    def read(path: str, depth: int = 0) -> None:
        try:
            text = host.read_sys(path) or ""
        except Unreadable:
            unreadable.append(path)
            return
        for line in text.splitlines():
            # sshd splits a keyword from its value at white space or one "=" ("PasswordAuthentication=no",
            # "PasswordAuthentication = no"); keywords and yes/no values are read regardless of case
            m = re.match(r"\s*([^\s=#]\S*?)(?:\s*=\s*|\s+|$)(.*)$", line)
            if not m or not m.group(1):
                continue
            # a "#" after white space starts a comment, but not inside quotes
            key, value = m.group(1).lower(), re.sub(r'^((?:"[^"]*"|[^"#]|(?<=\S)#)*?)\s+#.*$', r"\1", m.group(2)).strip()
            if len(value) >= 2 and value[0] == value[-1] == '"' and '"' not in value[1:-1]:
                value = value[1:-1]
            if key == "match":
                return
            if key == "include" and depth < 4:
                for pattern in value.split():
                    pattern = pattern if pattern.startswith("/") else f"/etc/ssh/{pattern}"
                    d, _, glob = pattern.rpartition("/")
                    try:
                        names = sorted(p.name for p in sys_children(host, d) if Path(p.name).match(glob))
                    except Unreadable:
                        unreadable.append(d)
                        continue
                    for f in names:
                        read(f"{d}/{f}", depth + 1)
                continue
            out.append((key, value))

    # openSUSE keeps the main file in /usr/etc until the administrator makes one; where neither is there, the drop-ins
    # every distribution's main file includes are still what will count
    main = next((f for f in ("/etc/ssh/sshd_config", "/usr/etc/ssh/sshd_config")
                 if os.path.lexists(host.sys_path(f))), None)
    if main is not None:
        read(main)
    else:
        try:
            for name in sorted(p.name for p in sys_children(host, "/etc/ssh/sshd_config.d") if p.suffix == ".conf"):
                read(f"/etc/ssh/sshd_config.d/{name}")
        except Unreadable:
            unreadable.append("/etc/ssh/sshd_config.d")
    return None if unreadable else out


def ufw_active(host: Host) -> bool:
    conf = host.read_sys("/etc/ufw/ufw.conf") or ""
    return bool(re.search(r"^\s*ENABLED\s*=\s*yes", conf, re.M)) and systemctl_state(host, "is-active", "ufw") == "active"


def _firewall_cmd_error(r) -> str:
    """What firewall-cmd said when it failed, in a few words (polkit's "Authorization failed", INVALID_ZONE...)."""
    text = (r.stderr or r.stdout or "").strip().splitlines()
    return text[0].strip()[:120] if text else f"exit status {r.returncode}"


def _firewalld_service_ports(host: Host, svc: str, seen: set[str] | None = None) -> list[str] | None:
    """The ports a firewalld service opens (`firewall-cmd --info-service`), with those of the services it includes
    (samba-client includes netbios-ns, 137/udp); ["0/none"] for a service that opens none, None when it can't be
    read."""
    seen = set() if seen is None else seen
    if svc in seen or len(seen) > 20:
        return []
    seen.add(svc)
    info = host.run("firewall-cmd", f"--info-service={svc}")
    if not info.ok:
        return None
    pm = re.search(r"^\s*ports:[ \t]*(.*)$", info.stdout, re.M)
    if pm is None:
        return None
    ports = pm.group(1).split()
    im = re.search(r"^\s*includes:[ \t]*(.*)$", info.stdout, re.M)
    for inc in (im.group(1).split() if im else []):
        more = _firewalld_service_ports(host, inc, seen)
        if more is None:
            return None
        ports += [p for p in more if p != "0/none"]
    return ports or ["0/none"]                          # a service with no ports (e.g. a helper only): opens nothing


def _firewalld_rules(host: Host) -> tuple[net.FirewallRules | None, str]:
    """What firewalld's active zones let in, and why not when that couldn't be read. firewalld 2.x marks the
    default zone in `--get-active-zones` ("FedoraWorkstation (default)"): a zone's name is the first word."""
    r = host.run("firewall-cmd", "--get-active-zones")
    if r.missing:
        return None, "firewall-cmd isn't installed"
    if not r.ok:                                    # the default zone alone isn't all there is
        return None, f"firewall-cmd couldn't list its active zones ({_firewall_cmd_error(r)})"
    zones = [ln.split()[0] for ln in r.stdout.splitlines() if ln.strip() and not ln[0].isspace()]
    default = next((ln.split()[0] for ln in r.stdout.splitlines() if ln.rstrip().endswith("(default)")), "")
    if not default:
        d = host.run("firewall-cmd", "--get-default-zone")
        default = next(iter(d.stdout.split()), "") if d.ok else ""
        if not default:
            return None, f"firewall-cmd didn't name its default zone ({_firewall_cmd_error(d)})"
    merged, vpn, assigned, links = None, [], set(), net.outside_links(host)
    for zone in [*zones, *([default] if default not in zones else [])]:
        # the default zone is for whatever comes in by an interface no zone names, and isn't among the active ones then
        # (only a zone for some addresses may be): it counts wherever there may be such an interface
        if zone not in zones and merged is not None and links and assigned.issuperset(links):
            break
        z = host.run("firewall-cmd", f"--zone={zone}", "--list-all")
        if not z.ok:
            return None, f"firewall-cmd couldn't list the zone {zone} ({_firewall_cmd_error(z)})"
        reach, ifaces = net.firewalld_zone_reach(z.stdout)
        assigned |= set(net.firewalld_field(z.stdout, "interfaces"))
        if reach != "lan" and zone != default:      # libvirt's and Docker's zones, a VPN's: nothing to the network
            vpn += ifaces if reach == "vpn" else []
            continue
        m = re.search(r"^\s*services:[ \t]*(.*)$", z.stdout, re.M)
        ports = {}
        for svc in (m.group(1).split() if m else []):
            ports[svc] = _firewalld_service_ports(host, svc) or []       # [] when unreadable: counted as unparsed
        rules = net.parse_firewalld_zone(z.stdout, ports)
        rules.open_ports = [p for p in rules.open_ports if p[2] != "none"]
        if merged is None:
            merged = rules
        else:
            merged.default_allows = merged.default_allows or rules.default_allows
            merged.open_ports += rules.open_ports
            merged.unparsed += rules.unparsed
    if merged is None:
        return None, "firewall-cmd didn't name its default zone"
    merged.vpn = vpn
    return merged, ""


def firewall_rules(scan: Scan) -> tuple[str | None, net.FirewallRules | None, str]:
    """The active host firewall, what it lets in (None if that can't be read) and why not."""
    host = scan.host
    if ufw_active(host):
        if scan.privileged is None:
            return "ufw", None, "ufw's rules can only be read with administrator access"
        try:
            rules = net.parse_ufw_status(scan.privileged.ufw_status())
        except HelperError as e:
            return "ufw", None, f"couldn't read ufw's rules: {e}"
        return ("ufw", rules, "") if rules else (None, None, "")
    if systemctl_state(host, "is-active", "firewalld") == "active":
        rules, why = _firewalld_rules(host)
        return "firewalld", rules, "" if rules else f"its zones couldn't be read: {why}"
    for unit in ("nftables", "netfilter-persistent", "iptables"):
        if systemctl_state(host, "is-active", unit) == "active":
            return unit, None, f"{unit} rules aren't read by the app yet"
    return None, None, ""


@register
class ExposedServices(Check):
    id = "net.exposed_services"
    reads_context = ("exposed_services",)
    FINDING = "firewall_blocks_exposed"

    def detect(self, scan: Scan) -> Outcome:
        c = scan.context.values["exposed_services"]
        if c.value is None:
            return unknown(f"Couldn't list listening services: {c.note}")
        ev, notes = list(c.evidence), list(c.notes)
        listeners, eph = scan.context.listeners or [], net.ephemeral_range(scan.host)
        addresses = net.address_interfaces(scan.host)
        exposed = net.exposed(listeners, eph, addresses)
        quiet = [s for s in net.exposed(listeners, eph, addresses, with_silent=True) if net.silent(s)]
        if quiet:
            ev.append(Evidence.val("Answering only their peers", ", ".join(f"{s.label()}: {net.silent(s)}" for s in quiet)))
            notes.append(Note("info", "VPN ports that answer only their peers",
                              f"{', '.join(dict.fromkeys(net.silent(s) or '' for s in quiet))} listen{'s' if len(quiet) == 1 else ''} "
                              "for other machines, but answer only a peer holding one of its keys and stay silent to "
                              "everyone else: not counted here."))
        findings: dict[str, bool | None] = {self.FINDING: False}
        reachable = exposed
        # Docker forwards the ports its containers publish before the firewall's input rules see them (net.docker_bypass)
        docker = docker_published(scan.host) if exposed else set()
        if exposed:
            tool, rules, why = firewall_rules(scan)
            if tool and rules is None:
                findings[self.FINDING] = None
                # only ufw's rules are read through the helper: for the others administrator access changes nothing
                text = (f"It may block these services, but {why}. Scan with administrator access to see which of them "
                        "it lets through." if tool == "ufw" and scan.privileged is None else
                        f"It may block these services, but {why}, so the app can't tell which of them it lets through.")
                notes.append(Note("limitation", f"A firewall ({tool}) is active", text, ("net.firewall_off",)))
            elif tool and rules:
                # Docker's proxy is root's: a socket whose program is named is someone else's
                past = [there[0] for s in exposed if (there := by_containers(docker or set(), listeners, s, addresses)[0])]
                exposed = [next((p for p in past if (p.proto, p.port) == (s.proto, s.port)), s) for s in exposed]     # (at the address that stays open)
                verdict = {s: True if s in past
                           else None if docker is None and not s.process else rules.allows(s.port, s.proto)
                           for s in exposed}
                if past:
                    ev.append(Evidence.val("Published by Docker, past the firewall", ", ".join(s.label() for s in past)))
                elif docker is None:
                    notes.append(Note("limitation", "The ports containers publish couldn't be listed",
                                      "Docker is running, or Podman may be running containers as root, but which ports "
                                      "the containers publish couldn't be read: those can get past the firewall's rules, "
                                      "so the app can't tell whether it blocks a service whose program isn't named here.",
                                      ("net.docker_bypass",)))
                blocked = [s for s, v in verdict.items() if v is False]
                unsure = [s for s, v in verdict.items() if v is None]
                reachable = [s for s, v in verdict.items() if v is not False]
                ev.append(Evidence.val(f"Blocked by {tool}", ", ".join(s.label() for s in blocked) or "none"))
                if unsure:
                    ev.append(Evidence.val(f"Not sure whether {tool} lets in", ", ".join(s.label() for s in unsure)))
                if rules.vpn:
                    on = " and ".join(rules.vpn)
                    notes.append(Note("info", "A VPN's machines are let in",
                                      f"{tool} has rules for {on} alone: the other machines on that VPN reach what those "
                                      "rules let in, whatever is blocked for the network this computer is on.",
                                      ("net.firewall_off",)))
                allowed = [s for s, v in verdict.items() if v]
                # all blocked: lower severity; some let in: as before; only unsure ones left: can't tell
                findings[self.FINDING] = False if allowed else None if unsure else True
                if blocked:
                    them = "them" if len(blocked) > 1 else "it"
                    notes.append(Note("info", f"{tool} blocks {len(blocked)} of them",
                                      f"{', '.join(s.label() for s in blocked)}: listening, but the firewall doesn't "
                                      f"let other machines reach {them}. They become reachable if the firewall is "
                                      "turned off or a rule opens their port, so stop the ones you don't use anyway.",
                                      ("net.firewall_off",)))
        partial = False
        if any(s.port == 22 and s.proto == "tcp" for s in exposed) or any(s.process == "sshd" for s in exposed):
            settings: dict[str, str] | None = {}
            if scan.privileged is not None:
                try:
                    settings = {k: v[0] for k, v in scan.privileged.sshd_settings().items()}
                except HelperError:
                    settings = {}
            if not settings:
                settings = sshd_config(scan.host)
            if settings is None:
                # the config is root-only here: say so rather than claim the defaults
                partial = True
                ev += [Evidence.val("SSH password logins", "unknown (sshd_config needs administrator access)"),
                       Evidence.val("SSH root login", "unknown (sshd_config needs administrator access)")]
                notes.append(Note("limitation", "SSH settings couldn't be read",
                                  "Whether sshd accepts passwords and root logins is in /etc/ssh/sshd_config, which "
                                  "only an administrator can read on this system. Scan with administrator access."))
            else:
                pw = settings.get("passwordauthentication", "yes (default)")
                root = settings.get("permitrootlogin", "prohibit-password (default)")
                ev += [Evidence.val("SSH password logins", pw), Evidence.val("SSH root login", root)]
                if pw.lower().startswith("yes"):
                    notes.append(Note("risk", "SSH accepts passwords",
                                      "Anyone who can reach port 22 can try to guess passwords. Use SSH keys and set "
                                      "PasswordAuthentication no in /etc/ssh/sshd_config.d/."))
        r = scan.host.run("cupsctl") if cups_not_asked(scan.host) is None else None
        if r is not None and r.ok and "_share_printers=1" in r.stdout:
            ev.append(Evidence.val("CUPS printer sharing", "on"))
        if docker:
            notes.append(Note("risk", "Docker's ports get past the firewall",
                              "Docker forwards the ports its containers publish before the firewall's rules for "
                              "incoming connections see them: whatever those rules say, other machines reach them.",
                              ("net.docker_bypass",)))
        if not exposed:
            notes.append(Note("limitation", "What isn't counted",
                              f"UDP sockets on ports {eph[0]}-{eph[1]} are left out: programs use those for their own "
                              "lookups and calls, and a server on one (a game server) can't be told from them."))
            return passed("No service accepts connections from other machines.", *ev, notes=notes, findings=findings)
        if findings[self.FINDING]:
            return warned(f"{len(exposed)} service{'s listen' if len(exposed) != 1 else ' listens'} for other machines, "
                          "but the firewall blocks them.", *ev, notes=notes, findings=findings, partial=partial)
        if len(reachable) < len(exposed):
            return failed(f"{len(reachable)} of {len(exposed)} services listening for other machines "
                          f"{'are' if len(reachable) != 1 else 'is'} reachable through the firewall.", *ev,
                          notes=notes, findings=findings, partial=partial)
        return failed(f"{len(exposed)} service{'s are' if len(exposed) != 1 else ' is'} reachable from other "
                      "machines.", *ev, notes=notes, findings=findings, partial=partial)


@register
class DockerBypass(Check):
    id = "net.docker_bypass"

    ROOTLESS = Note("info", "Rootless containers are different",
                    "Rootless Docker and Podman bind ports as your user, so they show up with the other listening "
                    "services instead, where the host firewall filters them.", ("net.exposed_services",))

    def detect(self, scan: Scan) -> Outcome:
        host = scan.host
        if not installed(host, "docker"):
            if installed(host, "podman"):
                return self._podman_outcome(host, shim=False)
            return absent("Docker isn't installed.")
        if self._podman(host):                          # `docker --version` asks the program, not the daemon
            return self._podman_outcome(host, shim=True)
        if not self._docker_running(host):
            # never `docker ps` then: through docker.socket it would start the service (and the containers set to
            # restart with it), and a scan changes nothing
            return passed("Docker's service isn't running, so no container is running and no port is published. It "
                          "starts the first time something uses Docker (docker.socket starts it), with the containers "
                          "set to restart: scan again after using Docker.",
                          Evidence.val("docker.service", systemctl_state(host, "is-active", "docker.service")))
        r = host.run(*self._daemon(host), "ps", "--format", "{{.Names}}\t{{.Ports}}", env=self.LOCAL)
        if r.missing:
            return absent("Docker isn't installed.")
        if not r.ok:
            if "permission denied" in r.stderr.lower():
                return unknown("Couldn't list containers: you aren't in the docker group.")
            return unknown(f"Couldn't list containers: {r.stderr.strip()[:150]}")
        ev, public = [], []
        for line in r.stdout.splitlines():
            name, _, ports = line.partition("\t")
            for mapping in ports.split(","):
                m = re.match(r"\s*(0\.0\.0\.0|\[?::\]?):(\d+)->(\S+)", mapping)
                if m:
                    public.append(f"{name}:{m.group(2)}")
                    ev.append(Evidence.val(name, f"{m.group(2)} → {m.group(3)} on all interfaces"))
        ev = list({(e.label, e.value): e for e in ev}.values())   # IPv4 and IPv6 bindings of one port
        if public and self._rootless_docker(host):
            return passed("Docker here is rootless: the ports its containers publish are ordinary listening sockets, "
                          "which the host firewall filters.", *ev, notes=[self.ROOTLESS])
        if public:
            # VERIFY: rootful Podman (netavark) isn't listed by `docker ps`, and may bypass the firewall too
            return failed("Containers publish ports on all interfaces, past the host firewall.", *ev,
                          notes=[self.ROOTLESS, self.DOCKER_USER])
        return passed("No container publishes a port on all interfaces.")

    DOCKER_USER = Note("limitation", "Rules in DOCKER-USER aren't read",
                       "Firewall rules you add to Docker's DOCKER-USER chain apply before Docker's own, but reading "
                       "them needs administrator access and what they block depends on what they match, so the app "
                       "keeps listing these ports. Once your rules cover them, accept this finding (with a note naming "
                       "the rules).")

    SERVICE_UP = ("", "active", "activating", "reloading", "deactivating")      # "": no systemctl, taken as running

    @staticmethod
    def _docker_running(host: Host) -> bool:
        """Whether Docker's daemon runs, or containers it left running do (live-restore keeps them when it stops:
        their containerd shims run on). Unknown is taken as running."""
        state = systemctl_state(host, "is-active", "docker.service")
        if state in DockerBypass.SERVICE_UP:
            return True
        return any(p.startswith(("dockerd", "containerd-shim", "com.docker")) for p in processes(host))

    @staticmethod
    def _podman(host: Host) -> bool:
        """Whether `docker` is Podman (podman-docker's shim, which prints Podman's version). Nothing more is asked of
        it: any other podman command (info, ps) goes where CONTAINER_HOST, CONTAINER_CONNECTION or containers.conf
        say, which can be another machine over SSH or TCP (--version contacts nothing, tested with 4.9.3)."""
        r = host.run("docker", "--version")
        return r.ok and r.stdout.lower().startswith("podman")

    def _podman_outcome(self, host: Host, shim: bool) -> Outcome:
        """Podman, as `docker` (`shim`) or without Docker: rootless containers publish ordinary sockets; rootful ones
        (sudo podman) are forwarded by its network rules, which the app can't read without root. Read from this
        computer's processes, never asked of podman (see _podman)."""
        root = rootful_podman(host)
        ev = [Evidence.val("docker", "Podman (podman-docker)") if shim else
              Evidence.val("Podman", "installed, without Docker"),
              Evidence.val("Containers running as root", {True: "yes", False: "none", None: "unknown"}[root])]
        which = "docker here is Podman, which runs" if shim else "Podman runs"
        if root:
            return unknown(f"{which} containers as root here: the ports they publish are forwarded by Podman's own "
                           "network rules, and whether those get past the host firewall depends on rules the app can't "
                           "read without administrator access. sudo podman ps shows which ports they publish.", *ev)
        if root is None:
            return unknown(f"{'docker here is Podman' if shim else 'Podman is installed'}, and whether it runs containers "
                           "as root couldn't be told: this account can't see root's processes.", *ev)
        return passed(f"{which} no container as root now: the ports your own containers publish are ordinary "
                      "listening sockets, which the host firewall filters.", *ev, notes=[self.ROOTLESS])

    # what the docker CLI would otherwise follow to another daemon, set empty (-H overrides them too)
    LOCAL = {"DOCKER_HOST": "", "DOCKER_CONTEXT": ""}

    @staticmethod
    def _daemon(host: Host) -> list[str]:
        """`docker`, kept to this computer's own daemon: its CLI follows DOCKER_HOST, DOCKER_CONTEXT and the context
        ~/.docker/config.json chooses, which can be another machine over SSH or TCP (a scan reaches no network, and that
        machine's containers aren't this one's). The system's socket, unless docker.service is stopped and rootless
        Docker's socket is in the runtime folder: asked then, docker.socket would start the system's service."""
        runtime = host.environ.get("XDG_RUNTIME_DIR", "")
        rootless = (runtime if runtime.startswith("/") else f"/run/user/{host.uid}") + "/docker.sock"
        stopped = systemctl_state(host, "is-active", "docker.service") not in DockerBypass.SERVICE_UP
        sock = rootless if stopped and os.path.exists(host.sys_path(rootless)) else "/run/docker.sock"
        return ["docker", "-H", f"unix://{sock}"]

    @staticmethod
    def _rootless_docker(host: Host) -> bool:
        """Whether the Docker daemon `docker` talks to is rootless Docker (its security options name rootless)."""
        r = host.run(*DockerBypass._daemon(host), "info", "--format", "{{json .SecurityOptions}}",
                     env=DockerBypass.LOCAL)
        return r.ok and "rootless" in r.stdout


_PUBLISHED = re.compile(r"(?:^|,\s*)(\d+\.\d+\.\d+\.\d+|\[?[0-9a-fA-F:]*\]?):(\d+)(?:-(\d+))?->[^/,\s]*(?:/(\w+))?")


class Published(NamedTuple):
    """A port a container publishes on this computer: on one address of it, or on all of one version of IP (0.0.0.0, ::)."""
    proto: str
    port: int
    address: str

    def takes(self, s: net.Listener, family: int) -> bool:
        """Whether what comes to that listener over IPv4 or IPv6 (`family`) goes to the container."""
        return (self.proto, self.port) == (s.proto, s.port) and self.address in (s.ip.lower(), "::" if family == 6 else "0.0.0.0")


def by_containers(published: set[Published], listeners: list[net.Listener], one: net.Listener,
                  addresses: dict[str, str] | None = None) -> tuple[list[net.Listener], list[net.Listener]]:
    """(the sockets behind a service that are a container's, which Docker lets in before the firewall is asked; those that aren't, which a
    firewall closes). A service is one of net.exposed(), which has each port once: a program of the user's can have the same number on
    another address, or over the other version of IP, and then it is both. (Told as one, a container's open port was said to be closed.)"""
    containers, own = [], []
    for s in net.reached(listeners, one, addresses) or [one]:
        taken = [s.process == "docker-proxy" or any(p.takes(s, f) for p in published) for f in s.families]
        containers += [s] if any(taken) else []
        own += [s] if not all(taken) else []
    return containers, own


def docker_published(host: Host) -> set[Published] | None:
    """What rootful Docker's containers publish (`docker ps`, as net.docker_bypass asks it: never when its
    service isn't running, which through docker.socket would start it), forwarded before the firewall's input rules;
    empty without Docker running, with rootless Docker, or with Podman running no container as root (their ports are
    ordinary sockets); None when they couldn't be listed (Podman's containers as root: only root can list them)."""
    docker = installed(host, "docker")
    if DockerBypass._podman(host) if docker else installed(host, "podman"):
        return set() if rootful_podman(host) is False else None
    if not docker or not DockerBypass._docker_running(host):
        return set()
    r = host.run(*DockerBypass._daemon(host), "ps", "--format", "{{.Ports}}", env=DockerBypass.LOCAL)
    if r.missing:
        return set()
    if not r.ok:
        return None
    ports: set[Published] = set()
    for line in r.stdout.splitlines():
        for m in _PUBLISHED.finditer(line):
            lo, hi = int(m.group(2)), int(m.group(3) or m.group(2))
            ports.update(Published(m.group(4) or "tcp", n, m.group(1).strip("[]").lower()) for n in range(lo, min(hi, lo + 1000) + 1))
    if ports and DockerBypass._rootless_docker(host):
        return set()
    return ports


def rootful_podman(host: Host) -> bool | None:
    """Whether Podman runs containers as root here: a conmon (Podman's per-container monitor) of root's, read from
    /proc (no root needed); None when /proc can't be read, or hides other accounts' processes (hidepid)."""
    proc = host.sys_path("/proc")
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return None
    for pid in pids:
        try:
            status = (proc / pid / "status").read_text(encoding="utf-8", errors="replace")    # its name: any bytes
        except OSError:
            continue
        if re.search(r"^Name:\s*conmon\s*$", status, re.M) and re.search(r"^Uid:\s*0\s", status, re.M):
            return True
    return None if proc_hides_others(host) else False


def iptables_in_nft(host: Host) -> bool:
    """Whether iptables here is its nf_tables variant (`iptables --version`, which needs no root), whose rules nft's
    ruleset shows: the legacy variant's it doesn't."""
    r = host.run(system_program(host, "iptables"), "--version")
    return r.ok and "(nf_tables)" in r.stdout


@register
class FirewallOff(Check):
    id = "net.firewall_off"

    # running, these load rules from a file, whatever is in it: Debian's and Fedora's own /etc/nftables.conf hooks
    # input with policy accept and no rules
    RULE_FILES = {"nftables": "nftables is running", "iptables rules": "iptables rules are loaded"}

    def detect(self, scan: Scan) -> Outcome:
        host = scan.host
        ev, active, idle, fw = [], [], [], {}
        ufw_conf = host.read_sys("/etc/ufw/ufw.conf") or ""
        if re.search(r"^\s*ENABLED\s*=\s*yes", ufw_conf, re.M) and systemctl_state(host, "is-active", "ufw") == "active":
            active.append("ufw")
        for unit, label in (("firewalld", "firewalld"), ("nftables", "nftables"), ("netfilter-persistent", "iptables rules"),
                            ("iptables", "iptables rules")):
            if systemctl_state(host, "is-active", unit) == "active":
                active.append(label)
        if scan.privileged is not None:
            try:
                fw = scan.privileged.firewall_summary()
            except HelperError:
                fw = {}
            if fw.get("nft_rules") is not None:
                ev.append(Evidence.count("nftables rules loaded", fw["nft_rules"]))
            # only chains that filter what comes in count: Docker's, libvirt's and Tailscale's rules don't.
            # (A helper from before this was counted doesn't say: then rules alone aren't taken as a firewall.)
            if fw.get("nft_input_filters") is not None:
                ev.append(Evidence.count("nftables chains filtering incoming connections", fw["nft_input_filters"]))
                if fw["nft_input_filters"] > 0 and not active:
                    active.append("nftables rules")
                elif fw["nft_input_filters"] == 0:
                    # nothing filters what comes in, though a unit that loads rules runs: the iptables units' rules
                    # are in nft's ruleset only where iptables is its nf_tables variant
                    idle = [a for a in active if a == "nftables" or (a == "iptables rules" and iptables_in_nft(host))]
                    active = [a for a in active if a not in idle]
            if fw.get("ufw"):
                ev.append(Evidence.val("ufw", fw["ufw"]))
                if fw["ufw"].endswith("inactive"):
                    active = [a for a in active if a != "ufw"]
        ev.insert(0, Evidence.val("Active firewall", ", ".join(active) or "none found"))
        said = lambda units: " and ".join(dict.fromkeys(self.RULE_FILES[a] for a in units))  # noqa: E731
        if active:
            # resting on a unit that runs alone, a pass says nothing of its rules until they are read
            unread = set(active) <= set(self.RULE_FILES) and fw.get("nft_input_filters") is None
            return passed(f"A host firewall is active ({', '.join(active)}).", *ev, partial=unread, notes=[Note(
                "limitation", "Its rules weren't read",
                f"{said(active)}, but what the rules let in can only be read with administrator access: Debian's and "
                "Fedora's own /etc/nftables.conf lets everything in. A scan with administrator access tells.")]
                if unread else [])
        if idle:
            return failed(f"No host firewall is active: {said(idle)}, but no rule filters connections coming in.", *ev)
        return failed("No host firewall is active.", *ev, partial=scan.privileged is None)


# ------------------------------------------------------------------ Wi-Fi

RANDOM_MACS = ("stable", "random", "stable-ssid")
# DHCPv6's identifier: "lease" (NetworkManager's default) keeps the one in a lease file, else makes one from the
# machine id, the same on every network; ll and llt are made from the current hardware address (random when it is);
# the stable ones per network (from connection.stable-id); a value of its own is the same everywhere
# (nm-settings-nmcli(5), ipv6.dhcp-duid)
DUID_PER_NETWORK = ("ll", "llt", "stable-ll", "stable-llt", "stable-uuid")
# DHCPv4's client identifier: mac is the current hardware address (NetworkManager's internal client's default), stable
# per network, none sends none; perm-mac is the permanent one; duid and ipv6-duid come from the DUID
CLIENT_ID_OK = ("mac", "stable", "none")
NO_DHCPV6 = ("ignore", "disabled", "link-local", "manual")
IWD_CONF = "/etc/iwd/main.conf"


def iwd_randomisation(host: Host) -> tuple[str, bool]:
    """(iwd's [General] AddressRandomization: disabled, its default, once or network; whether it randomises the
    address while scanning: unless [Scan] DisableMacAddressRandomization=true), from /etc/iwd/main.conf
    (iwd.config(5))."""
    try:
        conf = ini.parse(host.read_sys(IWD_CONF) or "")
    except Unreadable:
        conf = {}
    mode = (ini.get(conf, "General", "AddressRandomization") or "disabled").strip().lower()
    return mode, ini.truthy(ini.get(conf, "Scan", "DisableMacAddressRandomization")) is not True


DHCP_IDENTIFIERS = ("ipv6.dhcp-duid", "ipv6.method", "ipv4.dhcp-client-id")


def dhcp_identifiers(saved: NmSaved, cfg: dict | None, kind: str) -> tuple[list[str], list[str], str, str]:
    """(connections whose DHCPv6 DUID is the same on every network, those whose DHCPv4 client ID is, the defaults in
    words) of saved connections of a kind ("wifi"), read with DHCP_IDENTIFIERS. DHCPv6 counts on connections whose
    IPv6 can use it."""
    duid_default = ((nm_default(cfg or {}, "ipv6.dhcp-duid", kind)[0]) or "lease").lower()
    cid_default = ((nm_default(cfg or {}, "ipv4.dhcp-client-id", kind)[0]) or "").lower()
    backend = (ini.get(cfg or {}, "main", "dhcp") or "internal").strip().lower()
    same_duid, same_cid = [], []
    for uuid, v in saved.read:
        name = v["connection.id"] or uuid
        duid = (v["ipv6.dhcp-duid"].strip().lower() or duid_default)
        global_duid = duid not in DUID_PER_NETWORK
        if global_duid and v["ipv6.method"].strip().lower() not in NO_DHCPV6:
            same_duid.append(name)
        cid = v["ipv4.dhcp-client-id"].strip().lower() or cid_default or ("mac" if backend == "internal" else "")
        if cid and cid not in CLIENT_ID_OK and (cid == "perm-mac" or cid not in ("duid", "ipv6-duid") or global_duid):
            same_cid.append(name)
    duid_text = (f"{duid_default} (from NetworkManager's settings)" if duid_default != "lease" else
                 "lease (NetworkManager's default: made from the machine id, the same on every network)")
    cid_text = cid_default or ("mac (the current hardware address)" if backend == "internal" else
                               f"left to {backend}")
    return same_duid, same_cid, duid_text, cid_text


@register
class MacPermanent(Check):
    id = "net.mac_permanent"

    def detect(self, scan: Scan) -> Outcome:
        host = scan.host
        wifi = nm_saved(host, "802-11-wireless", "802-11-wireless.cloned-mac-address", *DHCP_IDENTIFIERS)
        if wifi is None:
            return unknown("NetworkManager (nmcli) isn't available; other network managers aren't supported yet.") \
                if wifi_hardware(host) else absent("No Wi-Fi hardware.")
        if not wifi.total:
            return absent("No saved Wi-Fi networks.")
        cfg = nm_config_read(host)
        default, where = nm_default(cfg or {}, "wifi.cloned-mac-address", "wifi")
        default = default or ""
        backend = (nm_default(cfg or {}, "wifi.backend", "wifi", "device")[0] or "wpa_supplicant").lower()
        iwd = backend == "iwd"
        scan_rand = (nm_default(cfg or {}, "wifi.scan-rand-mac-address", "wifi", "device")[0] or "").lower()
        ev = [Evidence.val("Default for Wi-Fi", NM_UNREAD if cfg is None else (
                  (f"{default} (from NetworkManager's [{where}] section)" if where != "connection" else default)
                  if default else "not set (the hardware address)"))]
        iwd_mode, iwd_scan = iwd_randomisation(host) if iwd else ("", True)
        if iwd:
            ev.append(Evidence.val("Wi-Fi backend", f"iwd, with AddressRandomization={iwd_mode} ({IWD_CONF})"))
            ev.append(Evidence.val("Random address while scanning for networks", "yes (iwd's own)" if iwd_scan else
                                   "no (iwd's DisableMacAddressRandomization=true)"))
        else:
            ev.append(Evidence.val("Random address while scanning for networks", NM_UNREAD if cfg is None else
                                   "no" if scan_rand in ("no", "false", "0") else "yes (default)"))
        permanent: list[str] = []
        modes: Counter[str] = Counter()
        for uuid, v in wifi.read:
            value = v["802-11-wireless.cloned-mac-address"] or "default"
            modes["an address of its own" if ":" in value else value] += 1
            effective = default if value == "default" and default else value
            # one that follows a default that couldn't be read uses what isn't known; with iwd, NetworkManager's
            # random and stable addresses apply only where iwd's own AddressRandomization is "network"
            if effective in ("preserve", "permanent") or (cfg is not None and effective in ("default", "")) or \
                    (iwd and iwd_mode != "network"):
                permanent.append(v["connection.id"])
            # under a label of its own, never as the label: the saved report leaves the names out (NOT_KEPT_LABELS)
            ev.append(Evidence.val("Saved Wi-Fi network", f"{v['connection.id'] or uuid} ({value})"))
        # what the networks are set to, without their names: stays in the saved report and in a redacted export
        if wifi.unread:
            modes["couldn't be read"] = wifi.unread
        ev.insert(1, Evidence.val("Saved networks are set to", ", ".join(f"{m}: {n}" for m, n in sorted(modes.items()))))
        same_duid, same_cid, duid_text, cid_text = dhcp_identifiers(wifi, cfg, "wifi")
        ev += [Evidence.val("DHCPv6 identifier (DUID) by default", NM_UNREAD if cfg is None else duid_text),
               Evidence.val("DHCPv4 client identifier by default", NM_UNREAD if cfg is None else cid_text)]
        problems = []
        if iwd and iwd_mode != "network":
            problems.append(f"Wi-Fi goes through iwd here, whose AddressRandomization is {iwd_mode}: every network sees "
                            + ("the same random address until iwd restarts" if iwd_mode == "once" else
                               "the device's permanent MAC address") + ", whatever NetworkManager is set to")
        elif permanent:
            problems.append(f"{len(permanent)} of {wifi.total} saved Wi-Fi network{'s use' if wifi.total > 1 else ' uses'} "
                            "the device's permanent MAC address")
        if cfg is not None and default not in RANDOM_MACS and not (iwd and iwd_mode != "network"):
            problems.append("networks joined from now on will too (no default is set for new connections)" if permanent
                            else "networks joined from now on will use the device's permanent MAC address (no default "
                                 "is set for new connections)")
        if not iwd and scan_rand in ("no", "false", "0") or iwd and not iwd_scan:
            problems.append("scanning for networks uses the permanent address (" +
                            ("iwd's DisableMacAddressRandomization=true" if iwd else "wifi.scan-rand-mac-address=no")
                            + "), which is what trackers see most")
        notes = []
        if same_cid and cfg is not None:
            notes.append(Note("risk", "The same DHCP client identifier on every network",
                              f"{len(same_cid)} saved Wi-Fi network{'s send' if len(same_cid) > 1 else ' sends'} a DHCPv4 "
                              "client identifier set to the permanent hardware address or a fixed value: networks "
                              "can recognise this computer by it, whatever its MAC address. nmcli connection modify "
                              "NAME ipv4.dhcp-client-id stable makes it one per network."))
        if iwd:
            notes.append(Note("info", "iwd decides the address",
                              f"NetworkManager hands Wi-Fi to iwd here (wifi.backend=iwd): its per-network and random "
                              f"addresses apply only with [General] AddressRandomization=network in {IWD_CONF}, and "
                              "wifi.scan-rand-mac-address doesn't apply (iwd randomises scans itself). To set it: "
                              f"sudo mkdir -p /etc/iwd, then add AddressRandomization=network under [General] in "
                              f"{IWD_CONF}, and restart iwd (sudo systemctl restart iwd)."))
        duid_note = Note("risk", "The same DHCPv6 identifier on every network",
                         "On a network that hands out IPv6 addresses by DHCPv6 (some offices, universities and "
                         "providers; most home and public Wi-Fi don't), NetworkManager sends an identifier made from "
                         "this computer's machine id, the same everywhere, whatever its hardware address. "
                         "ipv6.dhcp-duid=stable-uuid makes it one per network: nmcli connection modify NAME "
                         "ipv6.dhcp-duid stable-uuid, or for every network a NetworkManager drop-in with "
                         "[connection] ipv6.dhcp-duid=stable-uuid.", ("net.hostname_broadcast",))
        unread = "What the saved networks that follow NetworkManager's default use, and networks joined from now on, " \
                 "isn't known: its settings couldn't be read (NetworkManager --print-config failed)."
        # the DHCP identifiers are said with the address, as risks: the guide changes the address, and a check failing
        # again right after its own fix would say nothing useful
        if same_duid and cfg is not None:
            notes.insert(0, duid_note)
        if problems:
            text = "; ".join(problems)
            return failed(text[0].upper() + text[1:] + ".", *ev[:24], notes=notes + ([
                Note("limitation", "NetworkManager's settings couldn't be read", unread)] if cfg is None else []) + (
                [nm_unread_note(wifi.unread)] if wifi.unread else []), partial=bool(wifi.unread))
        if cfg is None:
            return unknown(unread, *ev[:24], notes=notes + ([nm_unread_note(wifi.unread)] if wifi.unread else []))
        if wifi.unread:
            return nm_unread(wifi, "which address they use", *ev[:24], notes=notes)
        return passed("Wi-Fi networks, saved and new, use a random or per-network MAC address.", *ev[:24], notes=notes)


@register
class HiddenSsid(Check):
    id = "net.hidden_ssid"

    def detect(self, scan: Scan) -> Outcome:
        wifi = nm_saved(scan.host, "802-11-wireless", "802-11-wireless.hidden")
        if wifi is None:
            return unknown("NetworkManager (nmcli) isn't available.") if wifi_hardware(scan.host) else absent("No Wi-Fi hardware.")
        hidden = [v["connection.id"] or uuid for uuid, v in wifi.read if v["802-11-wireless.hidden"] == "yes"]
        if hidden:
            # named in the evidence only, which the saved report leaves out (NOT_KEPT_LABELS): never in the summary
            return failed(f"{len(hidden)} saved hidden network{'s are' if len(hidden) > 1 else ' is'} probed for "
                          "everywhere.", *(Evidence.val("Hidden network", h) for h in hidden[:20]),
                          notes=[nm_unread_note(wifi.unread)] if wifi.unread else [], partial=bool(wifi.unread))
        if wifi.unread:
            return nm_unread(wifi, "whether they are probed for everywhere as hidden networks")
        return passed("No saved hidden networks.") if wifi.total else absent("No saved Wi-Fi networks.")


# ------------------------------------------------------------------ names on the network

DHCP_HOSTNAME = ("ipv4.dhcp-send-hostname", "ipv6.dhcp-send-hostname")
NM_DEFAULT = ("-1", "default", "unknown", "")


NM_KINDS = {"802-11-wireless": "wifi", "802-3-ethernet": "ethernet"}
NM_HOSTNAME_DEFAULT = (1, 52)       # the first NetworkManager that takes dhcp-send-hostname's default from its config


def nm_reads_hostname_default(host: Host, values=()) -> bool:
    """Whether this NetworkManager takes a default for dhcp-send-hostname from its configuration (1.52 and later):
    by its version, else by a saved connection showing -1 (older ones have only yes and no)."""
    version = nm_version(host)
    if version is not None:
        return version >= NM_HOSTNAME_DEFAULT
    return any(v.strip().lower() in ("-1", "default") for v in values)


class DhcpHostname(NamedTuple):
    sending: int                    # saved Wi-Fi and Ethernet connections that send it, of those that could be read
    future: bool | None             # whether a network joined from now on would
    supported: bool                 # whether NetworkManager takes a default for it from its configuration
    unread: int                     # saved connections that couldn't be read


def dhcp_hostname(host: Host) -> DhcpHostname | None:
    """NetworkManager and the hostname in DHCP requests. None without nmcli. It takes a default for it from its
    configuration from 1.52 on, where a connection that doesn't set it shows -1.
    Where the default counts and NetworkManager's settings couldn't be read, a network joined from now on is None
    (unknown), and the saved ones that take the default aren't counted.
    Tested on NetworkManager 1.58: with [connection] ipv4.dhcp-send-hostname=0, the request carried no hostname."""
    saved = {kind: nm_saved(host, kind, *DHCP_HOSTNAME) for kind in NM_KINDS}
    if None in saved.values():
        return None
    conns = [(NM_KINDS[kind], {p: v[p] for p in DHCP_HOSTNAME}) for kind, s in saved.items() if s for _, v in s.read]
    cfg = nm_config_read(host)
    default = {(kind, p): (nm_default(cfg or {}, p, kind)[0] or "").lower() for kind in NM_TYPES for p in DHCP_HOSTNAME}
    supported = nm_reads_hostname_default(host, [v for _, values in conns for v in values.values()])

    def sends(kind: str, prop: str, value: str) -> bool | None:
        value = value.strip().lower()
        if value in NM_DEFAULT:
            if supported and cfg is None:
                return None
            return not supported or default[(kind, prop)] not in ("0", "false", "no")
        return value not in ("no", "false", "0")
    sending = sum(1 for kind, values in conns if any(sends(kind, p, v) for p, v in values.items()))
    future = (True if not supported else None if cfg is None
              else any(v not in ("0", "false", "no") for v in default.values()))
    return DhcpHostname(sending, future, supported, sum(s.unread for s in saved.values() if s))


# lowest priority first: a file of the same name in a later folder replaces an earlier one (systemd.network(5))
NETWORKD_DIRS = ("/usr/lib/systemd/network", "/usr/local/lib/systemd/network", "/run/systemd/network",
                 "/etc/systemd/network")
CONTAINER_VIRT = ("container", "docker", "podman", "lxc", "lxc-libvirt", "systemd-nspawn", "openvz", "rkt", "wsl",
                  "proot", "pouch")


def _networkd_conf(host: Host, path: Path) -> dict:
    """A .network file with its drop-ins (NAME.network.d/*.conf in each folder, by name; a later folder's file of the
    same name replaces an earlier one's), each read over what came before."""
    conf = ini.parse(read_text(host, path) or "")
    dropins: dict[str, Path] = {}
    for d in NETWORKD_DIRS:
        for f in children(host.sys_path(d) / f"{path.name}.d"):
            if f.suffix == ".conf":
                dropins[f.name] = f
    for name in sorted(dropins):
        conf = ini.merge(conf, ini.parse(read_text(host, dropins[name]) or ""))
    return conf


def _virt_matches(value: str, virt: str | None) -> bool:
    """systemd.network's [Match] Virtualization= against the context's virtualization ('none', 'vm', 'container');
    unknown: it may match."""
    value = value.strip().lower()
    invert = value.startswith("!")
    value = value.lstrip("!")
    if virt is None:
        return True
    if value in ("yes", "true", "1", "on"):
        hit = virt != "none"
    elif value in ("no", "false", "0", "off"):
        hit = virt == "none"
    else:
        hit = virt == ("container" if value in CONTAINER_VIRT else "vm")
    return hit != invert


def _networkd_matches(conf: dict, ifname: str, virt: str | None) -> bool:
    """Whether a .network file's [Match] section takes this interface: Name= (shell globs, "!" inverting the list)
    and Virtualization= are judged; other conditions are taken as met."""
    from fnmatch import fnmatchcase
    m = conf.get(("Match",), {})
    names = (m.get("Name") or "").split()
    if names:
        invert = names[0].startswith("!")
        hit = any(fnmatchcase(ifname, n.lstrip("!")) for n in names)
        if hit == invert:
            return False
    if m.get("Virtualization") and not _virt_matches(m["Virtualization"], virt):
        return False
    return True


def networkd_sending(host: Host, virt: str | None = None) -> list[tuple[str, str]]:
    """The .network files systemd-networkd applies to this computer's interfaces that run DHCP and send the hostname
    ([DHCPv4] SendHostname, on by default, systemd.network(5)): (file name, its folder). Each interface takes the
    first file, by name, whose [Match] takes it, so systemd's own 80-container-host0.network ([Match] Name=host0,
    Virtualization=container) applies inside a container alone."""
    files: dict[str, tuple[str, Path]] = {}
    for d in NETWORKD_DIRS:
        for f in children(host.sys_path(d)):
            if f.suffix == ".network":
                files[f.name] = (d, f)
    confs = [(name, files[name][0], _networkd_conf(host, files[name][1])) for name in sorted(files)]
    out: list[tuple[str, str]] = []
    for iface in sorted(p.name for p in children(host.sys_path("/sys/class/net")) if p.name != "lo"):
        name, folder, conf = next(((n, d, c) for n, d, c in confs if _networkd_matches(c, iface, virt)),
                                  (None, None, None))
        if conf is None or name is None or folder is None or (name, folder) in out:
            continue
        dhcp = (ini.get(conf, "Network", "DHCP") or "no").strip().lower()
        if dhcp in ("yes", "true", "ipv4", "1", "on") and \
                ini.truthy(ini.get(conf, "DHCPv4", "SendHostname")) is not False:
            out.append((name, folder))
    return out


def dhcp_hostname_elsewhere(host: Host, virt: str | None = None) -> list[str]:
    """DHCP clients other than NetworkManager's that send the hostname: systemd-networkd, for a .network file it
    applies with DHCP= on and [DHCPv4] SendHostname not off (on by default, systemd.network(5)); dhcpcd, whose
    dhcpcd.conf has a hostname line (Arch's has one)."""
    out = []
    if systemctl_state(host, "is-active", "systemd-networkd") == "active" and networkd_sending(host, virt):
        out.append("systemd-networkd")
    if systemctl_state(host, "is-active", "dhcpcd") == "active":
        try:
            conf = host.read_sys("/etc/dhcpcd.conf") or ""
        except Unreadable:
            conf = ""
        if re.search(r"^\s*hostname\b", conf, re.M):
            out.append("dhcpcd")
    return out


# names many computers have: distributions' own and generic words (a hostname made only of these and the device words
# identifies no one), on top of _util's GENERIC_NAMES
COMMON_HOSTNAME_WORDS = frozenset({
    "cachyos", "omarchy", "endeavouros", "endeavour", "garuda", "opensuse", "suse", "tumbleweed", "leap", "pop", "popos",
    "nixos", "archlinux", "elementary", "zorin", "neon", "kde", "gnome", "void", "gentoo", "alpine", "rocky", "alma",
    "almalinux", "centos", "rhel", "silverblue", "kinoite", "bazzite", "aurora", "bluefin", "steamdeck", "localdomain",
    "linuxmint", "lmde", "deepin", "solus", "mx", "antix", "pc", "laptop", "notebook", "box", "host", "machine", "my"})


# words that only say what kind of computer it is: one of them beside a common name keeps it common ("ubuntu-pc",
# Fedora's "localhost-live")
DEVICE_WORDS = frozenset({"pc", "laptop", "desktop", "notebook", "computer", "box", "machine", "host", "workstation",
                          "server", "live", "localdomain"})


def common_hostname(hostname: str) -> bool:
    """Whether a hostname is one many computers share: one common name, with at most words for the kind of computer
    ("fedora", "localhost", "ubuntu-pc", "localhost-live"). Anything else sets it apart: digits ("t14-7q2",
    "fedora-2"), another word, or two common words run together ("ArchDev")."""
    from ._util import GENERIC_NAMES, _WORDS
    words = [w.lower() for part in re.split(r"[^A-Za-z0-9]+", hostname) for w in _WORDS.findall(part)]
    named = [w for w in words if w not in DEVICE_WORDS]
    return bool(words) and len(named) <= 1 and all(w in GENERIC_NAMES or w in COMMON_HOSTNAME_WORDS for w in named)


@register
class HostnameBroadcast(Check):
    id = "net.hostname_broadcast"
    reads_context = ("exposed_services", "virtualization")

    def detect(self, scan: Scan) -> Outcome:
        host = scan.host
        hostname = (host.read_sys("/proc/sys/kernel/hostname") or "").strip()
        if not hostname:                        # said in the sentence: a word here in its place would be taken for the name
            return unknown("This computer's name (/proc/sys/kernel/hostname) couldn't be read.")
        login, words = user_names(host)
        named = mentions_name(hostname, login, words)
        ev = [Evidence.val("Hostname", hostname)]
        if named:
            ev.append(Evidence.val("Contains your name", named))
        channels = []
        # Wi-Fi and Ethernet only, as the guide changes: DHCP never runs on VPN tunnels, a VPN app's dummy
        # interfaces or loopback, whatever their (default) setting says
        dhcp = dhcp_hostname(host)
        if dhcp is not None:
            sending, future, supported, unread = dhcp
            if unread:
                ev.append(Evidence.count("Saved connections that couldn't be read", unread))
            if sending:
                channels.append("DHCP")
                ev.append(Evidence.count("Connections that send the hostname over DHCP", sending))
            if future:
                if not sending:
                    channels.append("DHCP (networks joined from now on)")
                ev.append(Evidence.val("Networks joined from now on", "send the hostname" + (
                    "" if supported else " (this NetworkManager has no default for it: before 1.52)")))
            elif future is None:
                ev.append(Evidence.val("Networks that take NetworkManager's default", NM_UNREAD))
        virt = scan.context["virtualization"]
        other = dhcp_hostname_elsewhere(host, virt if isinstance(virt, str) else None)
        if other:
            channels.append(f"DHCP ({', '.join(other)})")
        if systemctl_state(host, "is-active", "avahi-daemon") == "active":
            conf = ini.parse(host.read_sys("/etc/avahi/avahi-daemon.conf") or "")
            if not ini.truthy(ini.get(conf, "publish", "disable-publishing")):
                channels.append("mDNS (Avahi)")
        links = resolved_links(host)
        if resolved_announces(links, "mdns"):
            channels.append("mDNS (systemd-resolved)")
        # LLMNR: systemd-resolved's own word where it answers (with LLMNR=resolve, Fedora's default, it listens on
        # port 5355 but only asks, announcing nothing); the listening port where resolvectl can't say
        if resolved_announces(links, "llmnr") if links else \
                any(s.port == 5355 and s.wildcard for s in scan.context.listeners or []):
            channels.append("LLMNR")
        ev.append(Evidence.val("Announced via", ", ".join(channels) or "nothing found"))
        common = common_hostname(hostname)
        partly = [nm_unread_note(dhcp.unread)] if dhcp is not None and dhcp.unread else []
        if named and channels:
            return failed(f"The hostname contains your name and is announced via {', '.join(channels)}.", *ev,
                          notes=partly, partial=bool(partly))
        if not channels and not common and dhcp is not None and (dhcp.future is None or dhcp.unread):
            why = ("NetworkManager's settings couldn't be read (NetworkManager --print-config failed)"
                   if dhcp.future is None else "some saved connections couldn't be read")
            return unknown(("The hostname contains your name; whether" if named else "Whether") + " networks send it over "
                           f"DHCP isn't known: {why}.", *ev, notes=partly)
        if named:
            return passed("The hostname contains your name, but it doesn't seem to be announced.", *ev)
        if channels and not common:
            # a name few others have is a label networks can know this computer by, whatever its hardware address
            return warned(f"The hostname {hostname!r} is announced via {', '.join(channels)}: a name few computers "
                          "share, it lets the networks you join recognise this computer from visit to visit, even with "
                          "a random hardware address.", *ev, partial=bool(partly),
                          notes=[*partly, Note("info", "Recognised across networks", "Networks can tell a computer apart by its "
                                      "hardware address, its DHCP identifiers and the name it sends; a random address "
                                      "hides the first only.", ("net.mac_permanent",))])
        if common:
            return passed(f"The hostname is a common one ({hostname!r}), and doesn't contain your name.", *ev)
        return passed("The hostname doesn't contain your name, and doesn't seem to be announced.", *ev)


@register
class KdeConnect(Check):
    id = "net.kdeconnect"
    reads_context = ("exposed_services",)

    def detect(self, scan: Scan) -> Outcome:
        host = scan.host
        ev, active, notes = [], [], []
        # the user's own daemon: another account's is theirs to stop (the fixes act on this user's alone)
        mine = "kdeconnectd" in processes(host, own=True)
        if not mine and "kdeconnectd" in processes(host):
            notes.append(Note("info", "Another account has KDE Connect running",
                              "Someone else logged in to this computer has KDE Connect running, and it listens on the "
                              "local network for their paired phones. It stops when they log out; removing KDE Connect "
                              "keeps it from starting again for every account."))
        if mine:
            active.append("KDE Connect")
            text = read_text(host, scan.paths.config_home / "kdeconnect" / "trusted_devices") or ""
            ev.append(Evidence.count("Paired devices", len(re.findall(r"^\[", text, re.M))))
        r = host.run("gnome-extensions", "list", "--enabled")
        if r.ok and "gsconnect@andyholmes.github.io" in r.stdout:
            active.append("GSConnect")
        ports = sorted({s.port for s in scan.context.listeners or [] if 1714 <= s.port <= 1764})
        if ports:
            ev.append(Evidence.val("Listening on", ", ".join(map(str, ports))))
        if active == ["KDE Connect"] and removed_while_running(host, "kdeconnectd"):
            # removing the package left the daemon running from memory: still listening, until logout
            return failed("KDE Connect was removed, but the copy started before that is still running and reachable "
                          "on the local network until you log out or stop it.", *ev)
        if active:
            return failed(f"{' and '.join(active)} {'is' if len(active) == 1 else 'are'} running and reachable on the "
                          "local network.", *ev)
        if installed(host, "kdeconnectd", "kdeconnect-cli"):
            return passed("KDE Connect is installed but not running for you.", *ev, notes=notes)
        if notes:
            return passed("KDE Connect isn't running for you.", *ev, notes=notes)
        return absent("Neither KDE Connect nor GSConnect is in use.")


# ------------------------------------------------------------------ VPN and DNS

# what resolvectl says where systemd-resolved doesn't run and nothing can start it: not installed (Unit dbus-org.freedesktop.resolve1.service not found; The
# name org.freedesktop.resolve1 was not provided by any .service files), masked, or it doesn't start. Any other failure says nothing of the kind
NOT_RESOLVED = re.compile(r"\bnot found\b|not provided by any|not activatable|\bunknown unit\b|\bmasked\b|startup job failed", re.I)
# and where there is no system bus to ask on (a container, a system without systemd), by itself or with the reason after it
NO_BUS = re.compile(r"\bsd_bus_(?:open|default)_system|Failed to (?:connect to|get|open) (?:the )?(?:system )?(?:scope )?(?:D-?)?bus\b", re.I)


def nameservers(host: Host) -> list[str] | None:
    """The DNS servers /etc/resolv.conf names, in the order they are asked: the first, and each other when those before it don't answer or answer with a
    failure. As the C library reads the file: an indented line, or one whose address isn't one, doesn't count, and it asks no more than three (MAXNS). None
    where it can't be read, or isn't there."""
    conf = host.read_sys("/etc/resolv.conf")
    return None if conf is None else [a for a in re.findall(r"^nameserver[ \t]+(\S+)", conf, re.M) if _an_address(a)][:3]


def _an_address(text: str) -> bool:
    try:
        ipaddress.IPv6Address(text.split("%")[0]) if ":" in text else socket.inet_aton(text)
    except (OSError, ValueError):
        return False
    return True


def file_servers(host: Host) -> set[str]:
    """Every DNS server /etc/resolv.conf names, also those past the third, each address written one way (one_way)."""
    return {one_way(a) for a in re.findall(r"^\s*nameserver[ \t]+(\S+)", host.read_sys("/etc/resolv.conf") or "", re.M)}


def one_way(server: str) -> str:
    """An address as it is written shortest, without its link: "FD00:0::1%eth0" is fd00::1."""
    try:
        return str(ipaddress.ip_address(server.partition("%")[0]))
    except ValueError:
        return server.lower()


def is_stub(server: str) -> bool:
    """Whether a DNS server's address is one of systemd-resolved's own on this computer."""
    return server in ("127.0.0.53", "127.0.0.54")


def _stub_named(host: Host) -> bool | None:
    """Whether /etc/resolv.conf names systemd-resolved's stub; None where it can't be read."""
    found = nameservers(host)
    return None if found is None else any(map(is_stub, found))


def _hosts_sources(line: str) -> list[tuple[str, set[str]]]:
    """nsswitch.conf's hosts line: each source, and what it can answer for the next one to be asked as well (nsswitch.conf(5): "[NOTFOUND=return]")."""
    out: list[tuple[str, set[str]]] = []
    for actions, source in re.findall(r"\[([^\]]*)\]|([^\s\[]+)", line):
        if source:
            out.append((source, {"notfound", "unavail", "tryagain"}))
            continue
        for others, status, action in re.findall(r"(!?)\s*(\w+)\s*=\s*(\w+)", actions.lower()):
            which = {"success", "notfound", "unavail", "tryagain"} - {status} if others else {status}
            if out:
                (out[-1][1].difference_update if action == "return" else out[-1][1].update)(which)
    return out


class Lookups(NamedTuple):
    """Whom programs' lookups ask, as the C library does it: nsswitch.conf's hosts line in its order ("resolve" is systemd-resolved, "dns" the servers in
    resolv.conf), and those servers in theirs."""
    resolved: bool | None           # systemd-resolved is asked first; None where that can't be told
    servers: tuple[str, ...]        # resolv.conf's servers that are asked: first, or after systemd-resolved, for what it doesn't answer or doesn't know
    after: bool = False             # systemd-resolved is asked after them, for what they don't answer or don't know


def _resolved_runs(host: Host) -> bool | None:
    """Whether systemd-resolved answers here; None when that isn't known."""
    try:
        return bool(resolved_links(host))
    except NoAnswer:
        return None


def _nobody_at_53(host: Host) -> bool:
    """Whether nothing answers DNS at 127.0.0.1 here, by the kernel's lists of its sockets; False where that can't be told."""
    lists = [host.read_sys(f"/proc/net/{t}") for t in ("udp", "tcp")]
    if None in lists:
        return False
    lists += [host.read_sys(f"/proc/net/{t}6") for t in ("udp", "tcp")]         # (not there where IPv6 is off)
    # (127.0.0.1, any address, or either as IPv6 has them; the bytes of each four are in the computer's own order)
    at = {line.split()[1] for text in lists if text for line in text.splitlines()[1:] if len(line.split()) > 1}
    return not any(a in ("0100007F:0035", "7F000001:0035") or re.fullmatch(r"0+:0035|0{16}(?:0000FFFF|FFFF0000)(?:0100007F|7F000001|0{8}):0035", a) for a in at)


def lookups(host: Host) -> Lookups:
    named = nameservers(host)
    # (a file that names none has the C library ask this computer: resolv.conf(5))
    own = tuple(a for a in named or [] if not is_stub(a)) if named or named is None else ("127.0.0.1",)
    # (a stub that is named though systemd-resolved doesn't run answers nothing: the next one is asked)
    stub = len(own) < len(named or []) and not (own and _resolved_runs(host) is False)
    stub_first = stub and is_stub((named or [""])[0])
    # (the last hosts line counts; "#" in the middle of one starts no comment to the C library since 2.33, and does to others)
    lines = re.findall(r"^\s*hosts\s*:(.*)$", host.read_sys("/etc/nsswitch.conf") or "", re.M)
    whole, cut = (_hosts_sources(text) for text in ((lines[-1], lines[-1].partition("#")[0]) if lines else ("", "")))
    if _resolve_first(whole) != _resolve_first(cut) and (own or named is None):
        return Lookups(None, own)
    first, goes_on = _resolve_first(whole)
    if first:
        runs = stub_first or _resolved_runs(host)       # (Arch's names it as it comes: without it the lookups go to resolv.conf's servers)
        if runs and not goes_on:
            return Lookups(True, ())
        if runs and named == [] and _nobody_at_53(host):        # (nothing answers there: "also asks 127.0.0.1" would be said for nothing)
            return Lookups(True, ())
        if runs or runs is None:
            return Lookups(True if runs and named is not None else None, own)
    if named is None:
        return Lookups(None, ())
    if stub_first:
        return Lookups(True, own)
    return Lookups(False, own, stub or any(s == "resolve" for s, _ in whole) and _resolved_runs(host) is not False)


def _resolved_asked(host: Host) -> bool:
    """Whether systemd-resolved's settings say where lookups go: all of them, or what resolv.conf's servers before it don't answer."""
    asks = lookups(host)
    return asks.resolved is not False or asks.after and bool(_resolved_runs(host))


def _resolve_first(sources: list[tuple[str, set[str]]]) -> tuple[bool, bool]:
    """(systemd-resolved is asked before resolv.conf's servers, those are asked after it though it runs)."""
    names = [s for s, _ in sources]
    if "resolve" not in names or "dns" in names[:names.index("resolve")]:
        return False, False
    at = names.index("resolve")
    return True, "dns" in names[at:] and bool(sources[at][1] - {"unavail"})


def _never_there(host: Host, path: str) -> bool:
    """Whether nothing is at `path`; False where that can't be told."""
    try:
        os.lstat(host.sys_path(path))
    except FileNotFoundError:
        return True
    except OSError:
        pass
    return False


def resolved_links(host: Host) -> dict[str, dict]:
    """Per-link DNS state from `resolvectl status`: {"Global" | link: {"servers", "default_route", "dot", "domains"
    ("." for "~.", the others whether for searching or routing: both take the names under them), "fallback"}}; {} where
    systemd-resolved doesn't run. Raises NoAnswer when resolvectl timed out, couldn't reach it, or failed for any other reason (it does where one link has gone
    while it lists them, and is asked again then): an empty answer then read as "nothing announced, nothing leaking"."""
    r = host.run("resolvectl", "status")
    went = not r.ok and re.search(r"Failed to get (?:link|delegate) data", r.stderr or "")
    if went:
        r = host.run("resolvectl", "status")
        went = not r.ok and re.search(r"Failed to get (?:link|delegate) data", r.stderr or "")
    if not r.ok and (not r.missing and r.returncode not in (TIMED_OUT, CANT_RUN) and NOT_RESOLVED.search(r.stderr or "")
                     # (one that resolv.conf names runs somewhere, whether or not there is a resolvectl here to ask it: the computer's, where this
                     # is a container that shares its network)
                     or (r.missing or r.returncode not in (TIMED_OUT, CANT_RUN) and NO_BUS.search(r.stderr or ""))
                     and _never_there(host, "/run/systemd/resolve") and (_stub_named(host) is False or _never_there(host, "/etc/resolv.conf"))):
        return {}
    if r.missing:
        raise NoAnswer("resolvectl, which says what systemd-resolved does, isn't there")
    if went:                    # (its words have the name of the delegate, which can be an employer's: reports redact only what they know to be one)
        raise NoAnswer("resolvectl status didn't answer (a connection, or a DNS delegate, went while it listed them)")
    if not r.ok:
        raise NoAnswer(f"resolvectl status didn't answer ({(r.stderr or '').strip()[:100] or 'no answer'})")
    out: dict[str, dict] = {}
    name: str | None = None
    label = ""
    for line in r.stdout.splitlines():
        if section := net.resolved_section(line):
            name, label = section, ""
            # (a delegate's lookups are encrypted as the global settings say, which come first)
            dot = out.get("Global", {}).get("dot") if name != "Global" and net.by_route(name) else None
            out[name] = {"servers": False, "default_route": False, "route_all": False, "dot": dot, "mdns": None,
                         "llmnr": None, "domains": [], "fallback": []}
            continue
        if name is None:
            continue
        s = out[name]
        # a list too long for one line goes on in the next ones, under the first
        m = re.match(r"\s*([A-Za-z][^:]*):(?:\s+(.*))?$", line)
        label, words = (m.group(1), (m.group(2) or "").split()) if m else (label if line.strip() else "", line.split())
        if label == "DNS Domain":
            s["domains"] += [d for w in words if (d := w.removeprefix("~").strip(".").lower() or ".") not in s["domains"]]
        elif label == "Fallback DNS Servers":
            s["fallback"] += [w.split("#")[0] for w in words]
        # LLMNR and mDNS: "+LLMNR" (answers, announcing the hostname), "-LLMNR", "LLMNR=resolve" (asks only); older
        # output has "LLMNR setting: yes|no|resolve" and "MulticastDNS setting: ..."
        for proto, key, setting in (("LLMNR", "llmnr", "LLMNR"), ("mDNS", "mdns", "MulticastDNS")):
            m = re.search(rf"(?:^|\s)([+-]){proto}\b", line)
            if m:
                s[key] = "yes" if m.group(1) == "+" else "no"
            m = re.search(rf"(?:^|\s){proto}=(\w+)", line) or re.search(rf"{setting} setting:\s*(\w+)", line)
            if m:
                s[key] = m.group(1).lower()
        # not "Fallback DNS Servers:", which are asked only where there is no other (then one is the current server)
        if re.match(r"\s*(Current )?DNS Servers?:\s*\S", line):
            s["servers"] = True
        if "+DefaultRoute" in line or re.search(r"Default Route:\s*yes", line):
            s["default_route"] = True
        if "." in s["domains"]:                    # "~.": every query goes here, and not to other links, but for names
            s["default_route"] = s["route_all"] = True              # under a longer domain of theirs (names_apart)
        m = re.search(r"([+-])DNSOverTLS", line)
        if m:
            s["dot"] = "yes" if m.group(1) == "+" else "no"
        m = re.search(r"DNSOverTLS=(\w+)", line) or re.search(r"DNSOverTLS setting:\s*(\w+)", line)
        if m:
            s["dot"] = m.group(1)
    return out


def resolved_destinations(links: dict[str, dict]) -> list[str]:
    """The links (and "Global") systemd-resolved sends a lookup to: those with a "~." routing domain, which keeps the
    others out, else every link with DefaultRoute and the global servers (systemd-resolved(8)); only those with
    servers. Names under a domain of another link go there instead (names_apart)."""
    captured = [n for n, s in links.items() if s["route_all"] and s["servers"]]
    if captured:
        return captured
    return [n for n, s in links.items() if s["servers"] and (s["default_route"] or n == "Global")]


def _servers_by_route(host: Host, asked: list[str]) -> list[str]:
    """The DNS servers of those among `asked` that have no link of their own (net.by_route)."""
    from ..vpn import resolver_addresses
    return [a for name, found in resolver_addresses(host).items() if name in asked and net.by_route(name) for a in found]


# endings no internet site has: kept for local names (RFC 6761, 6762 appendix G and 8375, ICANN's .internal), those of
# containers (LXD's, Incus's), "invalid" (domain_not_set.invalid, a router's without one), and the ones home routers and
# Windows' connection sharing give the network they make (none is in the root zone: IANA's list of 2026-12-29)
LOCAL_NAMES = {"lan", "home", "local", "localdomain", "localhost", "internal", "intranet", "private", "corp", "home.arpa",
               "test", "invalid", "lxd", "incus", "fritz.box", "speedport.ip", "attlocal.net", "mshome.net", "router", "gateway", "station",
               "wlan", "intern", "workgroup", "homenet", "localnet", "modem"}
# the addresses of private networks, looked up backwards ("whose is 192.168.1.5?")
_PRIVATE_REVERSE = re.compile(r"(?:^|\.)(?:(?:10|127|168\.192|254\.169|(?:1[6-9]|2\d|3[01])\.172|(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])"
                              r"\.100)\.in-addr|(?:[cd]\.f|[89ab]\.e\.f)\.ip6)\.arpa$")
# endings that internet sites of all kinds have, beside the two letters of a country
_SITES = {"com", "net", "org", "info", "biz", "edu", "gov", "mil", "int", "name", "pro", "app", "dev", "cloud", "online", "shop",
          "site", "store", "tech", "xyz", "top", "club", "live", "news", "blog", "page", "website", "space", "social"}

# the endings of two words that anybody's sites are under, by their first (the Public Suffix List's, publicsuffix.org, of 2026-12-23), as countries have
# them: "co.uk", "com.au". No rule tells them: go.jp is one, and go.de is somebody's, as any other that isn't here
_SHARED = {k: frozenset(v.split()) for k, v in {
    "ac": "ae at bd be bw ci cn cr cy eg fj gn id il im in ir jp ke kr lk ls ma me ml mu mw mz ni nz pa pk pr rs rw se sz th tz ug uk vn za zm zw",
    "co": "ae ag am ao at az bb bd bi bj bw bz ci cl cm cr dm gg gl gy hu id il im in io ir it je jp ke kr lc ls ma me mg mu mw mz na ni nz om pn rs rw ss st "
          "sz th tj tm tt tz ug uk us uz ve vi za zm zw",
    "com": "ac af ag ai al am ar au aw az ba bb bd bh bi bj bm bn bo br bs bt by bz ci cm cn co cu cv cw cy dm do dz ec ee eg es et fj fm fr ge gh gi gl gn gp "
           "gr gt gu gy hk hn hr ht im in io iq jo kg kh ki km kp kw ky kz la lb lc lk lr lv ly mg mk ml mo ms mt mu mv mw mx my na nf ng ni nr om pa pe pf ph pk pl pr "
           "ps pt py qa re ro sa sb sc sd sg sh sl sn so ss st sv sy tj tm tn to tr tt tw ua ug uy uz vc ve vi vn vu ws ye zm",
    "edu": "ac af al ao ar au az ba bb bd bh bi bj bm bn bo br bs bt bz ci cn co cu cv cw dm do dz ec ee eg es et fj fm gd ge gh gi gl gn gp gr gt gu gy hk hn "
           "ht in io iq it jo kg kh ki km kn kp kw ky kz la lb lc lk lr ls lv ly me mg mk ml mn mo ms mt mv mw mx my mz ng ni nr om pa pe pf ph pk pl pn pr ps pt py qa "
           "rs sa sb sc sd sg sl sn so ss st sv sy tj tm to tr tt tw ua ug uy vc ve vg vn vu ws ye za zm",
    "go": "ci cr id it jp ke kr th tj tz ug",
    "gob": "ar bo cl cu do ec es gt hn mx ni pa pe pk sv ve",
    "gov": "ac ae af al ao ar as au az ba bb bd bf bh bm bn br bs bt bw by bz cd cl cm cn co cx cy cz dm do dz ec ee eg et fj gd ge gh gi gn gr gu gy hk ie il "
           "in io iq ir it jo kg kh ki km kn kp kw kz la lb lc lk lr ls lt lv ly ma me mg mk ml mn mo mr ms mu mv mw my mz na ng nr om ph pk pl pn pr ps pt pw py qa rs "
           "rw sa sb sc sd sg sh sl so ss sx sy tj tl tm tn to tr tt tw ua ug uk vc ve vn ws ye za zm zw",
    "ne": "jp ke kr tz ug us",
    "net": "ac ae af ag ai al am ar au az ba bb bd bh bj bm bn bo br bs bt bw bz ci cm cn co cu cv cw cy dm do dz ec eg et fj fm ge gg gh gl gn gp gr gt gu gy "
           "hk hn ht id il im in io iq ir je jo kg kh ki kn kw ky kz la lb lc lk lr ls lv ly ma me mk ml mo ms mt mu mv mw mx my mz na nf ng ni nr nz om pa pe ph pk pl "
           "pn pr ps pt py qa rw sa sb sc sd sg sh sl so ss st sy th tj tm tn to tr tt tw ua uk uy uz vc ve vi vn vu ws ye za zm",
    "or": "at bi ci cr id it jp ke kr mu th tz ug us",
    "org": "ac ae af ag ai al am ao ar au az ba bb bd bh bi bj bm bn bo br bs bt bw bz ci cn co cu cv cw cy dm do dz ec ee eg es et fj fm ge gg gh gi gl gn gp "
           "gr gt gu gy hk hn ht hu il im in io iq ir je jo kg kh ki km kn kp kw ky kz la lb lc lk lr ls lv ly ma me mg mk ml mn mo ms mt mu mv mw mx my mz na ng ni nr "
           "nz om pa pe pf ph pk pl pn pr ps pt py qa ro rs rw sa sb sc sd se sg sh sk sl sn so ss st sv sy sz tj tm tn to tr tt tw ua ug uk uy uz vc ve vi vn vu ws ye "
           "za zm zw",
}.items()}


def local_names_only(domain: str) -> bool:
    """Whether no internet site's name can be under a domain ("lan", "192.168.0.0's names backwards"): what is looked up
    there is a device of the network's own."""
    return any(domain == d or domain.endswith("." + d) for d in LOCAL_NAMES) or bool(_PRIVATE_REVERSE.search(domain))


def somebodys(domain: str) -> bool:
    """Whether a domain can say whose it is, a company's or a household's: "acme.com", and "acme.local" or "corp.acme.internal", as workplaces name what no internet
    site has; not "lan", "com" or a network's addresses backwards."""
    return domain not in LOCAL_NAMES and not _PRIVATE_REVERSE.search(domain) and not anybodys_sites(domain)


def anybodys_sites(domain: str) -> bool:
    """Whether internet sites of all kinds have names under a domain: "com", "au", "co.uk"."""
    *second, top = domain.split(".")
    return not second and (top in _SITES or len(top) == 2) or len(second) == 1 and top in _SHARED.get(second[0], ())


class NamesApart(NamedTuple):
    """Names that systemd-resolved doesn't ask where it asks every other: under a domain another link (or the global
    settings) has, for searching or for routing, which counts before a shorter one and before "~."."""
    domain: str
    links: tuple[str, ...]          # the links that have it
    ways: tuple[str, ...]           # where that is known to leave outside the VPN: "wlan0", "192.168.1.1 (through wlan0)"
    local: bool                     # no internet site's name is under it (local_names_only)


def names_apart(host: Host, vpns: list[str], full: list[str]) -> list[NamesApart]:
    """The names looked up elsewhere than in the VPN though it takes every other (`full`: the tunnels that carry the
    traffic; without a VPN, elsewhere than every other): a home router's "lan", a company's own domain, or one a network
    gives out to have those lookups. Not those a VPN's servers have, reached in the tunnel."""
    if not _resolved_asked(host):
        return []                                       # (its nameservers are asked everything)
    from ..vpn import resolver_addresses
    links = resolved_links(host)
    all_of_it, servers = set(resolved_destinations(links)), resolver_addresses(host)
    found: dict[str, tuple[list[str], list[str]]] = {}
    for name, s in links.items():
        domains = [d for d in s["domains"] if d != "."]
        if not domains or not s["servers"] or name in all_of_it or name in full:
            continue
        if name in vpns or net.by_route(name):          # each server by the way to it
            by = {a: _tunnels_server_by(host, name, a) if name in vpns else _resolver_by(host, a) for a in servers.get(name, [])}
            if by and all(via in vpns for via in by.values()):
                continue
            ways = [f"{a} (through {via})" for a, via in by.items() if via not in (None, "lo", *vpns)]
        else:
            ways = [] if net.HOST_ONLY_IFACES.match(name) else [name]
        for d in domains:
            on, out = found.setdefault(d, ([], []))
            on.append(name)
            out += ways
    return [NamesApart(d, tuple(on), tuple(out), local_names_only(d)) for d, (on, out) in found.items()]


def names_under(apart: list[NamesApart]) -> str:
    """"names under lan", "names under lan and corp.example", with no more than three of them."""
    domains = [a.domain for a in apart]
    shown = domains if len(domains) < 4 else [*domains[:3], f"{len(domains) - 3} more"]
    return "names under " + (", ".join(shown[:-1]) + " and " + shown[-1] if len(shown) > 1 else shown[0])


def _ways(apart: list[NamesApart]) -> str:
    return ", ".join(dict.fromkeys(w for a in apart for w in a.ways))


def apart_evidence(apart: list[NamesApart]) -> list[Evidence]:
    """A line for each, by its domain; a company's is a name, left out of a report that hides names, where it is known from here alone: so
    each of those is in it, and first (the eleventh was left out here, and stood in the text)."""
    ours = [a for a in apart if somebodys(a.domain)]
    return [Evidence.val(a.domain if named else f"Names under {a.domain}", ("names under it are " if named else "") +
                         (f"asked of {', '.join(a.ways)[:200]}" if a.ways else "answered on this computer, or by a server whose route isn't known"),
                         named=named)
            for a in [*ours, *[a for a in apart if a not in ours][:10]] for named in [a in ours]]


def apart_notes(apart: list[NamesApart], vpn: bool = True) -> list[Note]:
    """What names_apart found, said beside a result about where lookups go (`vpn`: into a VPN, but for these)."""
    near, away = [a for a in apart if a.local], [a for a in apart if not a.local]
    out = []
    if away:
        ways = _ways(away)
        out.append(Note("risk", "Some names are looked up outside the VPN" if vpn else "Some names are looked up elsewhere",
                        f"systemd-resolved sends lookups for {names_under(away)} " + (f"out via {ways}" if ways else "to a server on this computer, or one whose "
                        "route isn't known") + ", whatever takes the others: the network you're on, or this computer's settings, gave that domain, and the "
                        "most specific one counts. That is meant for names only a company's or a home's own server knows, and right if you know the domain. "
                        "Whoever answers there sees which of those names you look up, and a network can give out any domain to see them. `resolvectl domain` "
                        "lists them all.", ("net.vpn_leaks",)))
    if near:
        out.append(Note("info", "Names of your own network are looked up there",
                        f"Lookups for {names_under(near)} go " + (f"out via {ways}" if (ways := _ways(near)) else "to a server on this computer") +
                        ", as they have to: only a server there knows them. No internet site has a name like that."))
    return out


def resolved_announces(links: dict[str, dict], proto: str) -> bool:
    """Whether systemd-resolved answers LLMNR ("llmnr") or mDNS ("mdns") queries for this computer's name on a
    network link: its per-link state is the one in effect (the global setting caps it: Fedora's LLMNR=resolve shows
    on each link as LLMNR=resolve), and "resolve" only asks."""
    return any(s.get(proto) == "yes" for name, s in links.items() if name != "Global")


def resolved_answers(host: Host) -> bool | None:
    """Whether programs' lookups go to systemd-resolved before any other server: the first server in /etc/resolv.conf is
    its stub (127.0.0.53, or 127.0.0.54), or nsswitch.conf's hosts line asks it (nss-resolve) before "dns", and it runs.
    None when resolv.conf can't be read, or that isn't known. `lookups` says who else is asked."""
    return lookups(host).resolved


def route_link(host: Host, address: str) -> str | None:
    """The interface the kernel would send a packet to `address` through (`ip route get`, which follows policy
    routing; it sends nothing), or None."""
    r = host.run("ip", "route", "get", address)
    first = r.stdout.strip().splitlines()[0] if r.ok and r.stdout.strip() else ""
    m = re.search(r"\bdev (\S+)", first)
    return m.group(1) if m else None


def _protection_notes(host: Host, prov) -> list[Note]:
    """What the VPN app in use does about leaks on its own, and its lockdown setting, in place of the general note
    that kill switches can't be seen."""
    from ..vpn import lockdown_on
    lp = prov.leak_protection
    notes = [Note("info", f"{prov.name} blocks leaks itself",
                  f"{lp.text} (Source: {lp.source}, checked {lp.verified.isoformat()}.)")]
    if lp.lockdown:
        on = lockdown_on(host, prov)
        state = {True: "on here", False: "off here", None: "its state couldn't be read"}[on]
        notes.append(Note("info", f"Lockdown mode is {state}" if on is not None else "Lockdown mode",
                          f"Lockdown mode ({lp.lockdown.where}) also blocks the internet after you disconnect or quit "
                          f"the app; without it, traffic goes out directly then. Turning it on: {lp.lockdown.where}, or "
                          f"the command {lp.lockdown.command}. What it costs: {lp.lockdown.cost}"))
    return notes


# IPsec has no tunnel interface: the kernel's policies carry the traffic (strongSwan's charon, Libreswan's pluto)
IPSEC_DAEMONS = ("charon", "charon-nm", "charon-systemd", "pluto", "iked", "racoon")


def ipsec_signs(host: Host) -> list[str]:
    """What shows an IPsec VPN may be up, which vpn_links can't see: its daemon running, the routes strongSwan
    installs in table 220 (`ip route show table 220`, readable without root)."""
    procs = processes(host)
    out = [f"{p} running" for p in IPSEC_DAEMONS if p in procs]
    r = host.run("ip", "route", "show", "table", "220")
    if r.ok and r.stdout.strip():
        out.append("routes in strongSwan's table 220")
    return out


def traffic_around(host: Host, vpns: list[str], family: int) -> list[str] | None:
    """The interfaces this computer's internet traffic of one IP version leaves by, outside the VPN, while the VPN
    carries the other's (a tunnel set up for IPv4 alone, AllowedIPs = 0.0.0.0/0, on a network with IPv6): for IPv6,
    only one with a global IPv6 address of its own. None when its route couldn't be read and it could leave there. A
    route lookup sends nothing."""
    if not net.internet_route(host, 10 - family) & set(vpns):
        return []
    links = net.route_links(host, family)
    have = set(net.global_ipv6(host)) - set(vpns) if family == 6 else None
    if links is None:
        return None if have is None or have else []
    return sorted(i for i in links if i not in vpns and (have is None or i in have))


def _link_by_number(host: Host, number: str) -> str | None:
    """The interface that has a number (systemd-resolved writes a server's as one in /etc/resolv.conf: fe80::1%2)."""
    return next((p.name for p in children(host.sys_path("/sys/class/net")) if sys_text(host, f"/sys/class/net/{p.name}/ifindex") == number), None)


# what Tailscale's own program on this computer answers at (MagicDNS), though the route to it is its tunnel's
TAILSCALES_DNS = ("100.100.100.100", "fd7a:115c:a1e0::53")


def _address(server: str) -> tuple[str, int]:
    """A DNS server's address, without a scope, and its port: "[fe80::1]:53%2", "127.0.0.1:5353"."""
    a, port = server, ""
    if server.startswith("["):
        a, _, port = server[1:].partition("]")
        port = port.lstrip(":").partition("%")[0]
    elif server.count(":") == 1:
        a, _, port = server.partition(":")
    return a.partition("%")[0], int(port) if port.isdigit() else 53


def _of_a_private_kind(server: str) -> bool:
    """Whether a DNS server's address is one that no server on the internet has."""
    try:
        return not ipaddress.ip_address(_address(server)[0]).is_global
    except ValueError:
        return False


def _resolver_by(host: Host, server: str) -> str | None:
    """The interface a DNS server is asked through ("1.1.1.1", "192.168.1.1:5353", "[2001:db8::1]:53", "fe80::1%eth0", "fe80::1%2", "[fe80::1]:53%2"), None where that can't be told; "lo"
    for one on this computer, in a container or a virtual machine of its own too: whom that one asks in turn is in settings of its own, which aren't read."""
    a, scope = _address(server)[0], server.partition("%")[2].partition("]")[0]
    if a.startswith("127.") or a == "::1":
        return "lo"
    # (by its number too: a router's own, asked by the route alone, was one in the tunnel, which can have addresses of the kind as well)
    via = _link_by_number(host, scope) if scope.isdigit() else scope or route_link(host, a)
    return "lo" if via and net.HOST_ONLY_IFACES.match(via) else via


def _asked_by(host: Host, server: str) -> str | None:
    """_resolver_by for a server that is asked every name. Tailscale's own answers for the user's devices and sends the rest on, to the network's servers or
    those its settings name: "lo" where its tunnel doesn't carry the traffic, or a router was a tunnel's server."""
    via = _resolver_by(host, server)
    if via and _address(server)[0] in TAILSCALES_DNS and via in (vpns := vpn_links(host)) and via not in carrying_vpn_links(host, vpns):
        return "lo"
    return via


def _tunnels_server_by(host: Host, link: str, server: str) -> str | None:
    """The interface a DNS server set on a VPN's link is asked through. systemd-resolved asks a link's servers through that link since version 248
    (resolved-dns-scope.c; measured with 259 and a tunnel's policy routes), whatever the route to one says, but for one at an address of this computer:
    a WireGuard file's DNS = 192.168.1.1 is asked of whoever has that address in the tunnel. Before 248 it was asked by the route."""
    via = _resolver_by(host, server)
    return link if via not in (None, "lo") and systemd_version(host) >= 248 else via


def tunnel_dns_outside(host: Host, tunnels: list[str], vpns: list[str], app=None) -> list[str]:
    """The DNS servers set on a VPN's own link (systemd-resolved) that are reached outside every tunnel, "server (through link)": by an older systemd, a
    WireGuard file's DNS = 192.168.1.1; and by any, a custom server on the local network in a VPN app that rejects other lookups (`app`), whose firewall
    lets that one be asked outside its tunnel alone."""
    from ..vpn import tunnel_resolvers
    out = []
    for link, servers in tunnel_resolvers(host, tunnels).items():
        for a in servers:
            via = _resolver_by(host, a) if app else _tunnels_server_by(host, link, a)
            if via is not None and via not in vpns and via != "lo":
                out.append(f"{a} (through {via})")
    return out


LOCAL_ANSWERS = "Lookups answered by a program on this computer"
NO_ROUTE = "DNS servers whose route couldn't be read"
NO_SERVER = "DNS servers systemd-resolved sends lookups to"


def asked_tunnels(host: Host, vpns: list[str], full: list[str]) -> list[str]:
    """The VPN links whose DNS servers get lookups of every kind: those that carry the traffic, and one that doesn't but
    that systemd-resolved asks (Tailscale's, set to take them all)."""
    asked = resolved_destinations(resolved_links(host)) if len(vpns) > len(full) else []
    return [t for t in vpns if t in full or t in asked]


def protecting_app(host: Host, full: list[str]):
    """The provider whose own app is connected here and rejects every lookup but to the servers it set, or None."""
    from ..vpn import DataError, load, protecting
    try:
        match = protecting(host, load(), processes(host))
    except DataError:
        return None
    return match.provider if match and any(match.provider.matches_interface(t) for t in full) else None


def app_servers_unsure(host: Host, prov, full: list[str]) -> list[str] | None:
    """The DNS servers such an app may have set whose way can't be told, its own in the tunnel (vpn-providers.yaml) aside:
    a custom one can be on the local network, asked outside the tunnel. None when which it set couldn't be read."""
    from ..vpn import tunnel_resolvers
    asks = lookups(host)
    if asks.after and _resolved_runs(host) is None:         # (it tells systemd-resolved, which couldn't be asked)
        return None
    servers = [a for found in tunnel_resolvers(host, full).values() for a in found] if asks.resolved is not False or asks.after else []
    if asks.resolved is False:
        servers = servers or [*asks.servers]
    return [a for a in servers if a not in prov.resolvers and _resolver_by(host, a) is None] if servers else None


def app_unsure(host: Host) -> str:
    """The VPN app that lets lookups out to its own server alone, where which way that one is reached can't be told, or ""."""
    vpns = vpn_links(host)
    full = carrying_vpn_links(host, vpns) if vpns else []
    app = protecting_app(host, full) if full else None
    return app.name if app and app_servers_unsure(host, app, full) != [] else ""


@register
class VpnLeaks(Check):
    id = "net.vpn_leaks"

    def detect(self, scan: Scan) -> Outcome:
        from ..vpn import DataError, load, protecting
        host = scan.host
        vpns = vpn_links(host)
        try:
            match = protecting(host, load(), processes(host))
        except DataError:
            match = None
        prov = match.provider if match else None
        limit = Note("limitation", "Kill switches aren't checked",
                     "Whether traffic stops when the VPN drops depends on the VPN app and can't be seen from its "
                     "configuration. Check your VPN client's kill switch setting.")
        notes = _protection_notes(host, prov) if prov else [limit]
        if not vpns:
            ipsec = ipsec_signs(host)
            if ipsec:
                return unknown("An IPsec VPN may be connected (" + ", ".join(ipsec) + "): it has no tunnel interface "
                               "of its own, so where its traffic and lookups go can't be read from this computer's "
                               "routes. The online tests (DNS leak, where traffic leaves) show what it does.",
                               Evidence.val("IPsec", ", ".join(ipsec)), notes=notes)
            return absent("No VPN is connected now. Connect it and scan again to check for DNS leaks.", notes=notes)
        full = carrying_vpn_links(host, vpns)
        ev = [Evidence.val("VPN interfaces", ", ".join(vpns)), Evidence.val("Carrying all traffic", ", ".join(full) or "none")]
        unread = net.routes_unread(host) if not full else []
        if unread:
            return unknown(f"A VPN's tunnel is up ({', '.join(vpns)}), but which way {' and '.join(unread)} internet traffic "
                           "goes couldn't be read, so whether anything leaves around it isn't known.", *ev, notes=notes)
        if not full:
            return passed("The VPN only carries traffic for some networks (split tunnel), so DNS leaks don't apply.",
                          *ev, notes=notes)
        mine = prov if prov is not None and any(prov.matches_interface(t) for t in full) else None
        if mine:
            ev.append(Evidence.val("VPN app", mine.name))
        ways = {f"IPv{f}": traffic_around(host, vpns, f) for f in (6, 4)}
        around = {v: links for v, links in ways.items() if links}
        ev += [Evidence.val(f"{v} internet traffic leaves by", ", ".join(links) if links else "couldn't be read")
               for v, links in ways.items() if links is None or links]
        apart = names_apart(host, vpns, full)                       # (an app that rejects lookups to others' servers rejects these)
        leaking = self._leaking(host, vpns, full, ev, bool(apart) and not mine)
        outside = tunnel_dns_outside(host, asked_tunnels(host, vpns, full), vpns, mine) if _resolved_asked(host) else []
        if outside:
            ev.append(Evidence.val("The VPN's own DNS servers, reached outside it", ", ".join(outside)))
        ev += apart_evidence(apart)
        sites = [a for a in apart if a.ways and anybodys_sites(a.domain)]
        if not mine:
            notes = [*apart_notes(apart), *notes]
        known = bool(leaking or outside or around or sites)         # what does leave outside the VPN, whatever else can't be told
        local = [e.value for e in ev if e.label == LOCAL_ANSWERS]
        if leaking is None and local and not mine and not known:
            return unknown("Couldn't tell where DNS lookups go: a program on this computer answers them, and whether it sends them into the "
                           "VPN or to your router is in its own settings. The online DNS leak test shows whose resolvers they reach.", *ev, notes=notes)
        if leaking is None and not mine and not known:
            no_route = [str(e.value) for e in ev if e.label == NO_ROUTE]
            why = ("whether systemd-resolved is asked before the servers in /etc/resolv.conf isn't known" if (
                       lookups(host).resolved is None and nameservers(host) is not None) else
                   f"the route to {no_route[0]} couldn't be read" if no_route else
                   "systemd-resolved has no DNS server that lookups are sent to" if any(e.label == NO_SERVER for e in ev) else
                   "neither systemd-resolved's settings nor the servers in /etc/resolv.conf could be read")
            return unknown(f"Couldn't tell where DNS lookups go: {why}.", *ev, notes=notes)
        if mine:
            # its daemon's firewall rejects every lookup but to the servers it set, and all traffic outside the tunnel;
            # a server it was set to on the local network (a custom DNS server) is asked outside the tunnel, as chosen
            chosen = [*dict.fromkeys(outside + _named_first(host, leaking, full))]
            for v, links in around.items():
                notes.insert(1, Note("info", f"{mine.name} blocks {v} outside the tunnel",
                                     f"This computer's {v} route leaves by {', '.join(links)}, outside the tunnel: "
                                     f"{mine.name}'s app blocks traffic outside it while it is connected. The online "
                                     f"test of {'IPv6' if v == 'IPv6' else 'where traffic leaves'} confirms it."))
            elsewhere = [*(a for a in leaking or [] if a not in chosen), *(f"{', '.join(a.ways)} (for names under {a.domain})" for a in apart[:3] if a.ways)]
            if elsewhere:
                notes.insert(1, Note("info", f"{mine.name} rejects lookups that would leave outside it",
                                     f"Left to itself, this computer's resolver would also ask {', '.join(elsewhere)}: "
                                     f"{mine.name}'s app rejects those lookups while it is connected, so they never "
                                     "leave. The online DNS leak test confirms it."))
            if chosen:
                return warned(f"{mine.name} is connected, but its DNS server is on your local network "
                              f"({', '.join(chosen)}): lookups go there outside the tunnel, as its settings ask, and "
                              "whatever that server sends them on to sees them unless it uses a VPN or encryption of "
                              "its own.", *ev, notes=notes)
            unsure = app_servers_unsure(host, mine, full)
            if unsure or unsure is None:
                return unknown(f"{mine.name} is connected, but " + (
                    f"which way its DNS server ({', '.join(unsure)[:150]}) is reached couldn't be read" if unsure else
                    "which DNS server its app set couldn't be read") + ". The app lets lookups out to that one alone: if it is a "
                    "server of your own on your local network, they go there outside the tunnel. The online DNS leak test "
                    "shows whose resolvers they reach.", *ev, notes=notes)
            if local:                           # (its custom DNS server, a Pi-hole in a container say, or the user's own dnscrypt-proxy)
                notes.insert(0, Note("info", "A program on this computer answers lookups",
                                     f"Whom the one at {local[0]} asks is in its own settings. {mine.name}'s app lets it out to the internet through "
                                     "the tunnel alone while it is connected, so whoever it asks there sees the VPN's address, not yours. If it asks "
                                     "another device on your local network, and the app's local network sharing is on, that one asks around the "
                                     "tunnel. The online DNS leak test shows whose resolvers they reach."))
            return passed(f"{mine.name} is connected, and its app keeps DNS lookups inside the tunnel.", *ev, notes=notes)
        problems = []
        if leaking or outside:
            problems.append(f"DNS queries can go out via {', '.join([*(leaking or []), *outside])} instead of the VPN")
        go = "can go" if lookups(host).resolved is False else "go"      # (systemd-resolved is asked what the servers before it don't answer)
        if sites:
            problems.append(f"Lookups for {names_under(sites)} {go} out via {_ways(sites)} instead of the VPN")
        for v, links in around.items():
            problems.append(f"{v} traffic leaves by {', '.join(links)}, around the VPN, which carries "
                            f"{'IPv4' if v == 'IPv6' else 'IPv6'} only: sites reachable over {v} see your real address")
        if problems:
            if leaking is None:
                notes.insert(0, Note("limitation", "Where DNS lookups go couldn't all be told",
                                     "A program on this computer answers them, and whether it sends them into the VPN or to your router is in its own "
                                     "settings." if local else "The settings or the route of some DNS servers couldn't be read."))
            text = "; ".join(problems)
            return failed(text + ".", *ev, notes=notes)
        but = f", except for {names_under(apart)}" if apart else ""
        unsure = [v for v, links in ways.items() if links is None]
        if unsure:
            return unknown(f"DNS queries go through the VPN{but}, but whether {unsure[0]} traffic goes around it couldn't be "
                           "read.", *ev, notes=notes)
        if away := [a for a in apart if a.ways and not a.local]:
            return warned(f"Lookups for {names_under(away)} {go} out via {_ways(away)}, not through the VPN. That is right for a domain "
                          "you know, such as your workplace's; one you don't know may be the network's way to see those lookups. "
                          "Every other lookup goes through the VPN" + (f", except for {names_under(rest)}" if (
                              rest := [a for a in apart if a not in away]) else "") + ".", *ev, notes=notes)
        if untold := [a for a in apart if not a.local]:
            return unknown(f"Where lookups for {names_under(untold)} go couldn't be told: a program on this computer answers them, or the "
                           "route to their server couldn't be read. Every other DNS query goes through the VPN"
                           + (f", except for {names_under(near)}" if (near := [a for a in apart if a.local]) else "") + ".", *ev, notes=notes)
        if apart:
            return passed(f"DNS queries go through the VPN, except for {names_under(apart)}: devices of your own network, not internet "
                          "sites. No IPv6 traffic goes around it.", *ev, notes=notes)
        return passed("DNS queries go through the VPN, and no IPv6 traffic goes around it.", *ev, notes=notes)

    @staticmethod
    def _leaking(host: Host, vpns: list[str], full: list[str], ev: list, apart: bool = False) -> list[str] | None:
        """The links (or the servers, by the link they are reached through) lookups can go out by, other than the
        VPN's; None when that can't be told. Names under a domain of their own aside (names_apart; `apart`: there are
        some)."""
        asks = lookups(host)
        # the servers in /etc/resolv.conf that are asked, whatever systemd-resolved's settings say: in its place, or as well, for what it doesn't answer
        ways = {a: _asked_by(host, a) for a in asks.servers}
        here = [a for a, link in ways.items() if link == "lo"]
        lost = [a for a, link in ways.items() if link is None]
        beside = [f"{a} (through {link})" for a, link in ways.items() if link not in (None, "lo", *vpns)]
        if ways:
            ev.append(Evidence.val("Nameservers in /etc/resolv.conf", ", ".join((nameservers(host) or [])[:4]) or "none"))
        if asks.resolved is False and not _resolved_asked(host):
            if not ways and not asks.after:
                return None
            here += ["systemd-resolved, asked after them"] if asks.after else []        # (and what it is set to couldn't be read)
            if here:
                ev.append(Evidence.val(LOCAL_ANSWERS, ", ".join(here[:4])))
            if lost:
                ev.append(Evidence.val(NO_ROUTE, ", ".join(lost[:4])))
            ev.append(Evidence.val("Nameservers reached outside the VPN", ", ".join(beside) or "none"))
            return None if (here or lost) and not beside else beside
        if ways:
            ev.append(Evidence.val("Nameservers reached outside the VPN", ", ".join(beside) or "none"))
        links = resolved_links(host)
        if not links or asks.resolved is None:
            return beside or None
        # A "~." routing domain on the VPN's link (or the global settings) sends every query there and keeps the
        # other links out, unless they carry "~." too (systemd-resolved(8)); without one, every link with
        # DefaultRoute is asked as well. One without a DNS server is asked nothing, and keeps nothing out.
        from ..vpn import tunnel_resolvers
        asked = resolved_destinations(links)
        captured = [name for name in asked if links[name]["route_all"]]
        # (a container's or a virtual machine's link: its server is on this computer, and whom that asks isn't read)
        own = [name for name in asked if name not in vpns and net.HOST_ONLY_IFACES.match(name)]
        here += own
        leaking = [name for name in asked if name not in (*vpns, *own) and not net.by_route(name)]
        # the global settings' servers, and a DNS delegate's, have no link of their own: each is reached by whatever route leads to it, and one
        # on the local network (DNS=192.168.1.1 in resolved.conf, or a nameserver it took from resolv.conf) is outside.
        # So are the fallback servers it was built with, asked where no link and no setting has one to ask
        servers = _servers_by_route(host, asked) if asked else links.get("Global", {}).get("fallback") or []
        global_out: list[str] = []
        for a in servers:
            via = _asked_by(host, a)
            if via is None:
                lost.append(a)
            elif via == "lo":
                here.append(a)
            elif via not in vpns:
                global_out.append(f"{a} (through {via})")
        if servers:
            ev.append(Evidence.val("Global DNS servers reached outside the VPN" if asked else "Fallback DNS servers reached outside the VPN",
                                   ", ".join(global_out) or ("couldn't be told" if lost or here else "none")))
        elif not asked:
            ev.append(Evidence.val(NO_SERVER, "none"))
            return beside or (None if here or lost or asks.resolved else [])            # (asked after others that answer, it has nothing to add)
        by = {a: _asked_by(host, a) for found in tunnel_resolvers(host, asked_tunnels(host, vpns, full)).values() for a in found}
        here += [a for a, via in by.items() if via == "lo"]
        lost += [a for a, via in by.items() if via is None]
        if here:
            ev.append(Evidence.val(LOCAL_ANSWERS, ", ".join(here[:4])))
        if lost:
            ev.append(Evidence.val(NO_ROUTE, ", ".join(lost[:4])))
        if captured:
            ev.append(Evidence.val("Every other lookup routed to" if apart else "Every lookup routed to",
                                   ", ".join(map(net.shown_section, captured)) + " (~.)"))
        ev.append(Evidence.val("Other links answering any DNS query", ", ".join(leaking) or "none"))
        out = [*leaking, *global_out, *(a for a in beside if a not in global_out)]
        return None if (lost or here) and not out else out


# local resolvers that always encrypt what they send out (cloudflared only as a DNS proxy: `cloudflared proxy-dns`; its
# usual job is a tunnel, which answers no lookups), and ones that may not (unbound resolves recursively in plain DNS by
# default; the others forward to whatever upstream they are given)
ENCRYPTING_RESOLVERS = {"dnscrypt-proxy", "stubby", "cloudflared"}
LOCAL_RESOLVERS = ENCRYPTING_RESOLVERS | {"unbound", "AdGuardHome", "dnsproxy", "blocky", "kresd"}
# other programs that answer DNS on this computer: one of them may be the one at 127.0.0.1, whatever else runs
OTHER_DNS_SERVERS = {"dnsmasq", "named", "pdns_recursor", "pihole-FTL", "coredns", "docker-proxy", "systemd-resolve",
                     "unbound", "AdGuardHome", "dnsproxy", "blocky", "kresd", "rootlesskit", "pasta"}


def command_lines(host: Host, name: str) -> list[list[str]]:
    """The command lines of the processes called `name` (/proc/PID/cmdline)."""
    out = []
    for p in children(host.sys_path("/proc")):
        if not p.name.isdigit():
            continue
        try:
            if comm(p).strip() != name:
                continue
            out.append([a for a in (p / "cmdline").read_bytes().decode(errors="replace").split("\0") if a])
        except OSError:
            continue
    return out


def _links_server_by(host: Host, link: str, server: str) -> str | None:
    """What a DNS server set on a link is asked through: "lo" for one at an address of this computer, or on a container's link; else that link since systemd 248, whatever the route to it says (a Wi-Fi's
    server whose address a tunnel carries, or that is in the range of the containers here); by the route before, and on a VPN's link where that can't be told, None."""
    a, vpn = _address(server)[0], link in vpn_links(host)
    if vpn and a in TAILSCALES_DNS:
        return _asked_by(host, server)
    if a.startswith("127.") or a == "::1" or net.HOST_ONLY_IFACES.match(link) or route_link(host, a) == "lo":
        return "lo"
    if vpn:
        via = _tunnels_server_by(host, link, server)
        return link if via == "lo" and systemd_version(host) >= 248 else via
    return link if (systemd_version(host) or 248) >= 248 else _asked_by(host, server) or link


def _resolveds_ways(host: Host, sections: list[str]) -> list[tuple[str, str | None]]:
    """The DNS servers systemd-resolved has in these sections, each with what it is reached through: one set on a link by _links_server_by, any other as programs' are
    (_asked_by). The same one can be on two links, and is asked through both."""
    from ..vpn import resolver_addresses
    return [(a, _asked_by(host, a) if net.by_route(name) else _links_server_by(host, name, a))
            for name, found in resolver_addresses(host).items() if name in sections for a in found]


def local_dns_answerer(scan: Scan, servers: list[str], by_resolved: bool = False) -> tuple[str | None, str]:
    """Which program answers the DNS servers at this computer's own addresses that resolv.conf names, or systemd-resolved asks: (its name, how that was
    told), or (None, why not). One that answers at all of them: known for each address and port by itself, for one whose program was known passed for
    another's that wasn't (the review of 9a60707). By the socket listening at the port there when ss names its program (it names only the user's own,
    without root); else, at a loopback address, the only DNS server running here, when it is an encrypting resolver and nothing else that
    answers DNS runs (dnsmasq, a container's proxy, Pi-hole...): at another address of this computer it may be a VPN's own (NetBird's). One in a container or a
    virtual machine is none of this computer's programs. `by_resolved`: systemd-resolved asks them, and isn't one of them itself."""
    if any(net.HOST_ONLY_IFACES.match(route_link(scan.host, _address(s)[0]) or "") for s in servers):
        return None, "it is in a container or a virtual machine of this computer"
    wanted = {_address(s): s for s in reversed(servers)}

    def at(address: str, port: int) -> set[str | None]:
        """The programs listening there (None: one that ss doesn't name). A socket at the address itself comes before one at every address."""
        found = set[str | None]()
        for proto in ("udp", "tcp"):
            heard = [s for s in scan.context.listeners or [] if s.port == port and s.proto == proto]
            own = [s for s in heard if s.ip == address]
            if port != 5353:                            # (on every address that is a browser's or Avahi's, for names of the local network)
                own = own or [s for s in heard if s.wildcard and (6 if ":" in address else 4) in s.families]
            found |= {s.process for s in own}
        return found
    listening = {end: at(*end) for end in wanted}
    named = {p for found in listening.values() for p in found if p}
    if len(named) > 1:
        return None, f"several programs listen on port {', '.join(map(str, sorted({port for _, port in wanted})))} ({', '.join(sorted(named))})"
    unseen = [end for end, found in listening.items() if not found or None in found]
    if not unseen:
        return named.pop(), "the program listening there"
    there = "there" if len(unseen) == len(wanted) else "at " + ", ".join(sorted(wanted[end] for end in unseen))
    if not all(a.startswith("127.") or a == "::1" for a, _ in unseen):
        return None, f"which program answers {there} couldn't be seen"
    procs = processes(scan.host)
    encrypting = {p for p in procs & ENCRYPTING_RESOLVERS if p != "cloudflared"}
    if "cloudflared" in procs and any("proxy-dns" in argv for argv in command_lines(scan.host, "cloudflared")):
        encrypting.add("cloudflared")
    others = (procs & OTHER_DNS_SERVERS) - encrypting - ({"systemd-resolve"} if by_resolved else set())
    if len(encrypting) == 1 and not others and named <= encrypting:
        return next(iter(encrypting)), "the only DNS server running here"
    if (silent := [wanted[end] for end in unseen if not listening[end]]) and scan.context.listeners:
        return None, f"nothing was seen listening {'there' if len(silent) == len(wanted) else 'at ' + ', '.join(sorted(silent))}"
    if len(may := sorted(encrypting | others)) == 1:
        return None, f"{may[0]} may answer {there}, which couldn't be seen"
    if may:
        return None, f"which of {', '.join(may)} answers {there} couldn't be seen"
    return None, f"no program the app recognises answers {there}"


def cite(f) -> str:
    """A fact with its receipt."""
    return f"{f.text} (Source: {f.source}, checked {f.verified.isoformat()}.)"


def rating_note(p) -> Note:
    from ..vpn import rate
    r = rate(p)
    why = p.why or ("The app has no rating for it yet: the facts below are what is on record." if r.tier == "unrated"
                    else "")
    return Note("info" if not r.concern else "risk", f"DA Privacy Kit's rating: {r.label}", why,
                ("net.vpn_trust",) if r.concern else ())


def provider_notes(p) -> list[Note]:
    """The app's rating of a VPN provider, then what is publicly known about it, by topic, each fact with its
    source and date."""
    from ..vpn import TOPIC_TITLES, TOPICS, stale
    notes = [rating_note(p)]
    for topic in TOPICS:
        facts = [f for f in p.facts if f.topic == topic]
        if facts:
            notes.append(Note("info", TOPIC_TITLES[topic], " ".join(cite(f) for f in facts)))
    if p.group_facts:
        notes.append(Note("info", f"Its owner, {p.group_name}", " ".join(cite(f) for f in p.group_facts)))
    if p.leak_test:
        notes.append(Note("info", f"{p.name}'s own connection check",
                          f"With the VPN on, open {p.leak_test} to see whether {p.name} sees your traffic as its own."))
    old = stale(p)
    if old:
        notes.append(Note("limitation", "These facts may be out of date",
                          f"Some were last checked on {old.isoformat()}. Ownership in this industry changes often: "
                          "follow the sources to see whether they still hold."))
    return notes


def vpn_state(scan: Scan):
    """(the provider data, tunnels, those carrying traffic, providers recognised, the one in use or running)."""
    from ..vpn import identify, load
    data = load()
    tunnels = vpn_links(scan.host)
    carrying = carrying_vpn_links(scan.host, tunnels)
    matches = identify(scan.host, data, processes(scan.host))
    in_use = [m for m in matches if m.in_use]
    if in_use and (carrying or not tunnels):
        current = in_use[0]
    elif matches and not carrying:
        current = matches[0]
    else:
        current = None
    return data, tunnels, carrying, matches, current


@register
class VpnProvider(Check):
    id = "net.vpn_provider"

    def detect(self, scan: Scan) -> Outcome:
        from ..vpn import DataError, rate
        try:
            data, tunnels, carrying, matches, current = vpn_state(scan)
        except DataError as e:
            return unknown(f"The app's list of VPN providers couldn't be read: {e}")
        ev = []
        if tunnels:
            ev.append(Evidence.val("VPN interfaces", ", ".join(tunnels)))
            ev.append(Evidence.val("Carrying internet traffic", ", ".join(carrying) or "none"))
        for m in matches:
            ev.append(Evidence.val(f"{m.provider.name} recognised by",
                                   ", ".join(f"{k} {w}" for k, w in m.signs)[:200]))
            if m.relay:
                ev.append(Evidence.val(f"{m.provider.name} server in use", m.relay))
        if current is not None:
            p = current.provider
            ev.append(Evidence.val("DA Privacy Kit's rating", rate(p).label))
            if current.in_use:
                owner = f", owned by {p.group_name}" if p.group_name else ""
                return passed(f"Your VPN is {p.name}{owner}.", *ev, notes=provider_notes(p))
            return passed(f"{p.name}'s app is installed and running, but not connected now.", *ev,
                          notes=provider_notes(p))
        if carrying:
            return passed(f"A VPN carries this computer's traffic ({', '.join(carrying)}); its provider wasn't "
                          "recognised.", *ev,
                          notes=[Note("info", "Finding out who runs it",
                                      "The app recognises the Linux apps of the best-known providers. A tunnel set up "
                                      "by hand (WireGuard or OpenVPN files) carries no name: the provider is whoever "
                                      "gave you its configuration. The online test \u201cTraffic doesn't leave "
                                      "through the VPN\u201d shows which network your traffic exits from.",
                                      ("net.vpn_exit",))])
        return absent("No VPN is in use.", *ev)


@register
class VpnTrust(Check):
    id = "net.vpn_trust"

    def detect(self, scan: Scan) -> Outcome:
        from ..vpn import DataError, rate
        try:
            _data, _tunnels, carrying, _matches, current = vpn_state(scan)
        except DataError as e:
            return unknown(f"The app's list of VPN providers couldn't be read: {e}")
        if current is None:
            return (passed("The VPN in use wasn't recognised, so it isn't rated.") if carrying
                    else absent("No VPN is in use."))
        p, r = current.provider, rate(current.provider)
        state = "Your VPN" if current.in_use else "The VPN app running here"
        ev = [Evidence.val("Provider", p.name), Evidence.val("Rating", r.label)]
        if not r.concern:
            return passed(f"{state}, {p.name}, is rated {r.label}.", *ev, notes=[rating_note(p)],
                          findings=r.findings())
        reasons = []
        for title, what in (("Harm on record", "harm"), ("Its Linux app is closed source", "closed_client"),
                            (f"Its owner, {r.owner}", "ownership")):
            facts = [f for f in r.reasons if what in f.supports]
            if facts:
                reasons.append(Note("risk", title, " ".join(cite(f) for f in facts)))
        if p.why:
            reasons.append(Note("info", "DA Privacy Kit's view", p.why))
        reasons.append(rated_providers_note(_data))
        return failed(f"{state}, {p.name}, is rated {r.label}.", *ev, notes=reasons, findings=r.findings())


def rated_providers_note(data) -> Note:
    """The providers rated Recommended and Good, from the data as shipped (never a list written into the
    catalogue's text, which would go stale as the ratings change)."""
    from ..vpn import rate
    tiers: dict[str, list[str]] = {"recommended": [], "good": []}
    for p in data:
        r = rate(p)
        if r.tier in tiers:
            tiers[r.tier].append(p.name)
    parts = [f"{label}: {', '.join(sorted(names)) or 'none'}"
             for label, names in (("Recommended", tiers["recommended"]), ("Good", tiers["good"]))]
    return Note("info", "Providers rated Recommended or Good",
                ". ".join(parts) + ". Only the Linux app is judged; the facts behind each rating are under "
                "“Which VPN this computer uses, and who runs it” once that provider is in use, and in the app's "
                "vpn-providers.yaml with each fact's source and date.")


def dns_in_tunnel(host: Host) -> list[str]:
    """The VPN tunnels every DNS lookup goes into, names of devices on the local network aside, when a tunnel carries
    this computer's traffic and no lookup can go out another way; empty otherwise, or when it can't be told."""
    tunnels, apart = dns_ways(host)
    return tunnels if all(a.local for a in apart) else []


def _named_first(host: Host, leaking: list[str] | None, full: list[str]) -> list[str]:
    """Those of VpnLeaks._leaking that are resolv.conf's own servers, asked before systemd-resolved, and that a VPN's app which rejects every lookup but to
    the server it was set to lets out."""
    asks = lookups(host)
    return [a for a in leaking or [] if asks.resolved is False and a.split(" ")[0] in _let_out(host, asks.servers, full)]


def _let_out(host: Host, servers: tuple[str, ...], full: list[str]) -> tuple[str, ...]:
    """Those of resolv.conf's servers that such an app lets lookups out to: the ones it set. It tells systemd-resolved, for its tunnel's link, or else writes
    resolv.conf (192.168.1.1, from before the VPN, was "its DNS server ... as its settings ask", though systemd-resolved had the app's own)."""
    from ..vpn import tunnel_resolvers
    if not lookups(host).after:         # (with no systemd-resolved to ask after it, no lookup at all would work if it was rejected: then it isn't)
        return servers
    own = {a for found in tunnel_resolvers(host, full).values() for a in found}
    return tuple(a for a in servers if a in own) if own or _resolved_runs(host) is None else servers


def dns_ways(host: Host) -> tuple[list[str], list[NamesApart]]:
    """The VPN tunnels DNS lookups go into, as net.vpn_leaks judges it (a "~." routing domain on the tunnel's link, as
    Mullvad VPN's app sets, or nameservers reached only through it), or [], and the names that are looked up elsewhere."""
    vpns = vpn_links(host)
    full = carrying_vpn_links(host, vpns) if vpns else []
    if not full:
        return [], names_apart(host, vpns, [])
    app = protecting_app(host, full) if _resolved_asked(host) or lookups(host).after else None
    return _tunnels_asked(host, vpns, full, app), [] if app else names_apart(host, vpns, full)


def _servers_tunnels(host: Host, servers: tuple[str, ...]) -> list[str]:
    """The VPN tunnels the nameservers in /etc/resolv.conf are reached through, each by its route; [] where one of them isn't (a local
    resolver's own lookups aren't followed)."""
    vpns = vpn_links(host)
    through = {_asked_by(host, a) for a in servers}
    return [n for n in vpns if n in through] if through <= {*vpns} else []


def _tunnels_asked(host: Host, vpns: list[str], full: list[str], app) -> list[str]:
    asks, first = lookups(host), []
    if asks.resolved is False:
        # (what the VPN's app rejects isn't asked: the next server is, and then systemd-resolved)
        servers = _let_out(host, asks.servers, full) if app else asks.servers
        first = _servers_tunnels(host, servers)
        if servers and not first or not asks.after:
            return first
        if not _resolved_asked(host):                       # whom it asks for what they don't answer isn't known
            return []
    links, tunnels = resolved_links(host), asked_tunnels(host, vpns, full)
    leaking = VpnLeaks._leaking(host, vpns, full, []) if links else None
    if leaking is None or leaking and not app or tunnel_dns_outside(host, tunnels, vpns, app) or app and app_servers_unsure(host, app, full) != []:
        return []
    of_all = _servers_by_route(host, resolved_destinations(links))
    return [n for n in vpns if n in first or n in tunnels and links.get(n, {}).get("servers") or n in {_asked_by(host, a) for a in of_all}]


def dns_outside_tunnel(host: Host) -> list[str] | None:
    """Where this computer's lookups leave outside a VPN that carries its traffic, as net.vpn_leaks judges it (other
    links answering, nameservers or the VPN's own servers reached outside it), "server (through link)" or a link;
    [] when every lookup goes into the tunnel, names with a server of their own aside (dns_ways); None without a full
    tunnel, or when it can't be told."""
    vpns = vpn_links(host)
    full = carrying_vpn_links(host, vpns) if vpns else []
    if not full:
        return None
    leaking = VpnLeaks._leaking(host, vpns, full, [])
    resolved = _resolved_asked(host)
    app = protecting_app(host, full) if resolved or lookups(host).after else None
    own = tunnel_dns_outside(host, asked_tunnels(host, vpns, full), vpns, app) if resolved else []
    if leaking is None:                     # but for the VPN's own servers that are known to be asked outside it
        return own or None
    if app:
        if app_servers_unsure(host, app, full) != []:
            return own or None
        leaking = _named_first(host, leaking, full)     # its app rejects lookups to other links' servers
    return leaking + own


def firefox_doh(scan: Scan) -> tuple[int, list[str]]:
    """Firefox-family profiles (every one browsers.yaml lists), and those that encrypt their own lookups with DNS over
    HTTPS (network.trr.mode 2, falling back to the system's DNS, or 3, only; Waterfox ships with 2): (profiles, those
    using it, by label)."""
    from ..browsers import family_names
    from ._util import firefox_prefs, mozilla_profiles
    from .browser import ff_value
    profiles = mozilla_profiles(scan.host, scan.paths, family_names("mozilla"))
    return len(profiles), [p.label for p in profiles
                           if ff_value(p, firefox_prefs(scan.host, p.path), "network.trr.mode") in (2, 3)]


OTHERS_ENCRYPTED = "Every other lookup"            # the evidence beside names that go elsewhere: the guide is about those then


@register
class DnsUnencrypted(Check):
    id = "net.dns_unencrypted"
    reads_context = ("exposed_services",)           # the listeners, for which program answers at 127.0.0.1

    def detect(self, scan: Scan) -> Outcome:
        host = scan.host
        servers, asks = nameservers(host) or [], lookups(host)
        asked = list(asks.servers)
        ev = [Evidence.val("Nameservers in /etc/resolv.conf", ", ".join(servers[:4]) or "none")]
        profiles, doh = firefox_doh(scan)
        if profiles:
            ev.append(Evidence.val("Firefox profiles using DNS over HTTPS", ", ".join(doh) if doh else
                                   f"none of {profiles}"))
        notes = [Note("limitation", "Browsers can encrypt their own lookups",
                      "Firefox's DNS over HTTPS setting is read from each profile (above): it covers Firefox's own "
                      "lookups, not other programs'. Chromium-based browsers have one too (Settings → Privacy and "
                      "security → Security → Use secure DNS), which the app doesn't read. Only the system's DNS, which "
                      "every program uses, decides this result.")]
        def here(ways: list[tuple[str, str | None]], text: Callable[..., Outcome], over_tls: Collection[str] = (), may_be: Collection[str] = ()) -> Outcome | None:
            """What becomes of lookups that go to programs on this computer (`ways`: each server, and what it is reached through); None where one of the servers is
            elsewhere, or all are a VPN's, or nothing is known of any. `text`: a pass, with what else there is to say. `over_tls`: the servers elsewhere that are
            asked encrypted, which say nothing of the ones here. `may_be`: the ones that can be a VPN's or here, though which way they are reached couldn't be told."""
            own, vpns = [*dict.fromkeys(a for a, _ in ways)], vpn_links(host)
            theirs = [a for a in own if _address(a)[0] in TAILSCALES_DNS and (a, "lo") in ways]
            local = [a for a in own if (a, "lo") in ways and a not in theirs]
            unsure = [a for a, w in ways if w is None]
            if any(w not in ("lo", None, *vpns) for _, w in ways) or len(unsure) == len(ways) and not {*may_be}.intersection(unsure):
                return None
            if unsure:                  # (a VPN's second one, over IPv6 on a computer without it)
                return unknown(f"Couldn't tell which way {'a DNS server is' if len(unsure) == 1 else 'some DNS servers are'} reached that lookups go to ({', '.join(unsure[:3])}), so "
                               "not whether all of them are encrypted on their way" + (": the others are in a VPN's tunnel or on this computer." if len(unsure) < len(ways) else "."),
                               *ev, notes=notes)
            if not theirs and not local:
                return None
            if theirs == own:
                return tailscales(own)
            if local != own:
                inside, programs = [a for a, w in ways if w != "lo"], [*theirs, *local]
                whose = ", one of them Tailscale's" if theirs and local else ", Tailscale's" if theirs else ""
                return unknown(f"DNS lookups go to {'programs' if len(programs) > 1 else 'a program'} on this computer ({', '.join(programs)}){whose}"
                               + (f", and to a VPN's server ({', '.join(inside)})" if inside else "") + ". Whom a program here asks, its own settings say, "
                               "so whether that is encrypted can't be told from here.", *ev, notes=notes)
            who, how = local_dns_answerer(scan, own, by_resolved=bool(asks.resolved and not asks.servers))
            ev.append(Evidence.val("Answering at " + ", ".join(own[:3]), who or "couldn't be told"))
            goes, rest = "DNS goes", ""
            if over_tls:
                ev.append(Evidence.val("Asked with DNS over TLS", ", ".join([*over_tls][:4])))
                goes, rest = "Some DNS lookups go", ", and the others to servers that are asked with DNS over TLS"
            if who in ENCRYPTING_RESOLVERS:
                return text(f"{goes} through a local encrypting resolver ({who}: {how}){rest}")
            if who in LOCAL_RESOLVERS:
                return unknown(f"{goes} through a local resolver ({who}), which encrypts only if it is set to: check "
                               "that its upstream servers use DNS over TLS or HTTPS.", *ev, notes=notes)
            if who:
                return unknown(f"{goes} through a local resolver the app doesn't recognise ({who}).", *ev, notes=notes)
            if not asks.resolved and not servers:
                return unknown(f"/etc/resolv.conf names no DNS server, so programs ask one on this computer ({own[0]}): {how}.", *ev, notes=notes)
            return unknown(f"{goes} through a local resolver at {', '.join(own[:3])}: {how}, so whether it "
                           "encrypts what it sends on isn't known.", *ev, notes=notes)

        def tailscales(asked: Iterable[str]) -> Outcome:
            return unknown(f"DNS lookups go to Tailscale's program on this computer ({', '.join(asked)}), which asks the servers that its own settings name, or "
                           "else your network's: whether that is encrypted can't be told from here. The DNS page of Tailscale's admin console names them.", *ev, notes=notes)
        # in the VPN's tunnel, lookups are encrypted on the way like the rest of the traffic; some names' may go elsewhere
        # (a home router's "lan", a company's domain), as plain as that link's are
        tunnel, apart = dns_ways(host)
        links = resolved_links(host) if asks.resolved or asks.after and _resolved_asked(host) else {}
        apart = [a for a in apart if not all(links.get(n, {}).get("dot") == "yes" for n in a.links)]
        away = [a for a in apart if not a.local]
        but = f", except for {names_under(apart)}" if apart else ""
        tunnel_note = Note("info", "Lookups go inside the VPN",
                           f"Every {'other ' if apart else ''}lookup goes into the VPN tunnel ({', '.join(tunnel)}), encrypted with the rest of "
                           "the traffic, so the network you're on and your internet provider can't read them; the VPN "
                           "provider can, as it sees your traffic. If the VPN drops, they go out unencrypted unless its "
                           "kill switch stops them.", ("net.vpn_leaks",))

        def encrypted(text: str, *more: Evidence, first: tuple[Note, ...] = (), others: str = "encrypted") -> Outcome:
            """`text`, a pass, but for the names that go elsewhere unencrypted."""
            shown, said = [*ev, *more, *apart_evidence(apart)], [*first, *apart_notes(apart, bool(tunnel)), *notes]
            if not away:
                return passed(f"{text}{but}.", *shown, notes=said)
            if not tunnel:
                shown.append(Evidence.val(OTHERS_ENCRYPTED, others))
            if ways := _ways(away):
                return warned(f"{text}, except for {names_under(away)}: those are sent unencrypted, via {ways}.", *shown, notes=said)
            return unknown(f"{text}, except for {names_under(away)}: whether those are encrypted couldn't be told.", *shown, notes=said)

        def unencrypted(text: str, warn: bool = False) -> Outcome:
            if tunnel:
                return encrypted(f"DNS lookups go inside the VPN tunnel ({', '.join(tunnel)}), encrypted on their way",
                                 Evidence.val(f"{OTHERS_ENCRYPTED} goes into" if apart else "Every lookup goes into", ", ".join(tunnel)), first=(tunnel_note,))
            if app := app_unsure(host):
                return unknown(f"Couldn't tell whether lookups go into the VPN's tunnel, encrypted on their way: which way the DNS server that {app}'s app "
                               "set is reached couldn't be read. One on your local network is asked outside the tunnel, unencrypted.", *ev, notes=notes)
            if carrying_vpn_links(host, vpn_links(host)) and dns_outside_tunnel(host) is None:
                return unknown("Couldn't tell whether every lookup goes into the VPN's tunnel, encrypted on its way: a program on this computer answers some, or "
                               "which way a DNS server is reached couldn't be read.", *ev, notes=notes)
            if not warn and profiles and len(doh) == profiles:
                # what a browser looks up is the most of it: a risk, below the problem
                return warned("Firefox encrypts its own lookups (DNS over HTTPS), but other programs' are sent "
                              "unencrypted.", *ev, notes=notes)
            return (warned if warn else failed)(text, *ev, notes=notes)

        # its stub at 127.0.0.53 or 127.0.0.54, or nss-resolve: as the VPN checks judge it (the second stub alone was
        # "a local resolver the app doesn't recognise")
        if asks.resolved is None:
            return unknown("Couldn't tell which DNS servers this computer's lookups go to: " + (
                "/etc/resolv.conf couldn't be read." if nameservers(host) is None else
                "whether systemd-resolved is asked before those in /etc/resolv.conf isn't known."), *ev, notes=notes)
        if asks.resolved:
            if not links:
                return unknown("Couldn't read systemd-resolved's settings.", *ev, notes=notes)
            # judged on the links lookups go to (a "~." routing domain's, else those with DefaultRoute, and the global
            # servers), not any link: DNS over TLS on a VPN's link left the Wi-Fi's lookups unencrypted, and passed
            dest = resolved_destinations(links)
            dot = {n: links[n]["dot"] for n in dest}
            ev.append(Evidence.val("systemd-resolved DNSOverTLS", "; ".join(
                f"{net.shown_section(n).removeprefix('the ').replace('DNS settings', 'settings')}: {d or 'unknown'}" for n, d in dot.items()) or "unknown"))
            if not dest:
                return unknown("Couldn't tell which DNS servers systemd-resolved asks: no link with servers takes the "
                               "lookups.", *ev, notes=notes)
            values = set(dot.values())
            if values == {"yes"} and asks.servers and not tunnel:
                return warned("systemd-resolved encrypts DNS (DNS over TLS), but " + (
                              "/etc/resolv.conf also names " if servers else "programs also ask this computer itself, since /etc/resolv.conf names no server, at ")
                              + ", ".join(asks.servers[:3]) + ": whatever "
                              "systemd-resolved doesn't answer is asked there, unencrypted" + (
                                  " unless the program there encrypts what it sends on" if all(a.startswith("127.") or a == "::1" for a in asks.servers) else "")
                              + ".", *ev, notes=notes)
            if not tunnel:                                  # (a program's here, sent on by that, or a tunnel's, on whose link it is asked)
                vpns, found = vpn_links(host), [(a, w, n) for n in dest for a, w in _resolveds_ways(host, [n])]
                # (one elsewhere that is asked with DNS over TLS is encrypted whichever way it goes; a program here sends lookups on as it is set to. Where which
                # way one is reached couldn't be told, it can be a VPN's on that one's link, and here, in a container say, at an address of a private kind)
                may_be = set() if app_unsure(host) else {a for a, w, n in found if w is None and (dot[n] != "yes" if n in vpns else dot[n] == "yes" and _of_a_private_kind(a))}
                asked_here = [(a, w) for a, w, n in found if dot[n] != "yes" or w == "lo" or a in may_be]
                ways = asked_here + [(a, _asked_by(host, a)) for a in asks.servers]
                if judged := here(ways, encrypted, [*dict.fromkeys(a for a, w, _ in found if (a, w) not in asked_here)], may_be):
                    return judged
                # (a section whose servers are all here or a VPN's says nothing of how the ones elsewhere are asked)
                apart_from_these = {dot[n] for n in dest if any(w not in ("lo", *vpns) for _, w, m in found if m == n) or not any(m == n for _, _, m in found)}
                if ways and values != {"yes"} and (apart_from_these == {"yes"} or not carrying_vpn_links(host, vpns)) and all(w in vpns for _, w in ways):
                    to = ", ".join([*dict.fromkeys(a for a, _ in ways)][:2])
                    tls = ", ".join([*dict.fromkeys(a for a, w, _ in found if (a, w) not in asked_here)][:2])
                    return encrypted(f"DNS lookups go inside the VPN tunnel ({', '.join(dict.fromkeys(w for _, w in ways if w))}), encrypted on their way, to {to}"
                                     + (f", or with DNS over TLS to {tls}" if tls else ""), others=f"goes to {to}" + (f" or {tls}" if tls else ""))
                values = apart_from_these if apart_from_these - {"yes"} else values
            if values == {"yes"}:
                return encrypted("DNS is encrypted (DNS over TLS) on every link lookups go to")
            if "no" in values or values - {"yes", "opportunistic", None}:
                return unencrypted("DNS queries are sent unencrypted.")
            if "opportunistic" in values:
                return unencrypted("DNS over TLS is opportunistic: it falls back to plain DNS without telling you.",
                                   warn=True)
            if tunnel:
                return unencrypted("")
            return unknown("Couldn't tell whether DNS over TLS is on for every link lookups go to.", *ev, notes=notes)
        ways = [(a, _asked_by(host, a)) for a in asked]
        if asked and all(w == "lo" for _, w in ways) and any(_address(a)[0] not in TAILSCALES_DNS for a in asked) and asks.after:
            return unknown(f"DNS goes through a local resolver at {', '.join(asked[:2])}, and to systemd-resolved for what that one doesn't "
                           "answer: whether all of it is encrypted can't be told.", *ev, notes=notes)
        if not tunnel and (judged := here(ways, lambda text: passed(text + ".", *ev, notes=notes))):
            return judged
        if not tunnel and (first := _servers_tunnels(host, asks.servers)):
            if not asks.after:                              # (the VPN carries some networks only, that server's among them)
                return passed(f"DNS lookups go inside the VPN tunnel ({', '.join(first)}), encrypted on their way, to {', '.join(asked[:2])}.", *ev, notes=notes)
            # the VPN's own server first, and systemd-resolved, set to ask elsewhere, only for what that one doesn't answer
            dots = {links[n]["dot"] for n in resolved_destinations(links)}
            text, rest = f"DNS lookups go inside the VPN tunnel first ({', '.join(first)}), encrypted on their way", "What the VPN's server doesn't answer"
            if dots == {"yes"}:
                return encrypted(f"{text}. {rest} is asked by systemd-resolved, which encrypts it (DNS over TLS)")
            if not dots or None in dots and not dots & {"no", "opportunistic"}:
                return unknown(f"{text}. {rest} is asked by systemd-resolved: whether that is encrypted couldn't be told.", *ev, notes=notes)
            return warned(f"{text}. {rest} is asked by systemd-resolved, which can send it outside the tunnel, unencrypted.", *ev, notes=notes)
        return unencrypted("DNS queries are sent unencrypted.")


PRIVACY_ON = ("2", "enabled (prefer temporary address)")


def ip6_privacy_defaults(host: Host) -> dict[str, tuple[str | None, str, str | None]] | None:
    """What a NetworkManager connection of each kind ("wifi", "ethernet") that doesn't set ipv6.ip6-privacy gets
    (NetworkManager.conf(5)): the [connection*] sections' default, else the kernel's default for new interfaces.
    {kind: (value, where from, the section)}, the value None when NetworkManager's settings couldn't be read; None
    without nmcli."""
    if nm_connections(host) is None:
        return None
    cfg = nm_config_read(host)
    kernel = (host.read_sys("/proc/sys/net/ipv6/conf/default/use_tempaddr") or "").strip()
    out: dict[str, tuple[str | None, str, str | None]] = {}
    for kind in NM_TYPES:
        v, section = nm_default(cfg or {}, "ipv6.ip6-privacy", kind)
        if cfg is None:
            out[kind] = (None, "NetworkManager's settings couldn't be read", None)       # unknown, never unset
        elif v and v != "-1":
            out[kind] = (v, "NetworkManager's default" if section == "connection" else
                         f"NetworkManager's [{section}] section", section)
        else:
            out[kind] = (kernel, "the kernel's default", None)
    return out


def _defaults_text(defaults: dict[str, tuple[str | None, str, str | None]]) -> str:
    values = {(v, w) for v, w, _ in defaults.values()}
    if len(values) == 1:
        v, w = values.pop()
        return f"{v or 'unknown'} ({w})"
    return "; ".join(f"{'Wi-Fi' if k == 'wifi' else 'wired'}: {v or 'unknown'} ({w})" for k, (v, w, _) in defaults.items())


@register
class Ipv6Privacy(Check):
    id = "net.ipv6_privacy"

    def detect(self, scan: Scan) -> Outcome:
        host = scan.host
        defaults = ip6_privacy_defaults(host)
        connected = net.global_ipv6(host)
        ev, off = [], []
        for p in children(host.sys_path("/sys/class/net")):
            if p.name == "lo" or not (p / "device").exists():          # physical interfaces only
                continue
            conf = f"/proc/sys/net/ipv6/conf/{p.name}"
            if (host.read_sys(f"{conf}/disable_ipv6") or "0").strip() == "1":
                ev.append(Evidence.val(p.name, "IPv6 off"))
                continue
            in_use = (read_text(host, p / "operstate") or "").strip() == "up" and p.name in connected
            if defaults is not None and not in_use:
                # NetworkManager sets it as the interface connects, from the connection or its default (below): an
                # unplugged port keeps the kernel's value until then, which says nothing
                ev.append(Evidence.val(p.name, "not on an IPv6 network now (it takes the setting below when it "
                                               "connects)"))
                continue
            temp = (host.read_sys(f"{conf}/use_tempaddr") or "").strip()
            ev.append(Evidence.val(f"{p.name} use_tempaddr", temp or "unknown"))
            if temp in ("0", "1", "-1"):
                off.append(p.name)
        if not ev:
            return absent("No physical network interfaces.")
        saved_off, unread = [], NmSaved()
        if defaults is not None:
            for kind in NM_KINDS:
                nets = nm_saved(host, kind, "ipv6.ip6-privacy") or NmSaved(unread=1)     # listed a moment ago
                unread = NmSaved(unread.read + nets.read, unread.unread + nets.unread)
                for uuid, values in nets.read:
                    v = values["ipv6.ip6-privacy"].lower()
                    if v not in NM_DEFAULT and v not in PRIVACY_ON:
                        saved_off.append(uuid)
            ev.append(Evidence.count("Saved networks that turn them off", len(saved_off)))
            if unread.unread:
                ev.append(Evidence.count("Saved networks that couldn't be read", unread.unread))
            ev.append(Evidence.val("Networks joined from now on", _defaults_text(defaults)))
        later = [d for d in (defaults or {}).values() if d[0] not in ("2", "", None)]
        notes = [nm_unread_note(unread.unread)] if unread.unread else []
        if off:
            return failed(f"IPv6 privacy addresses aren't used on {', '.join(off)}: on a network that offers IPv6, "
                          "every site you visit sees the same address for as long as you stay on it (and on every "
                          "network, where the address is made from the hardware address).", *ev, notes=notes, partial=bool(notes))
        n = len(saved_off)
        saved = (f"{n} saved network{'s turn' if n != 1 else ' turns'} them off for {'themselves' if n != 1 else 'itself'}"
                 if n else "")
        if later:
            text = ("IPv6 privacy addresses are used now, but networks joined from now on won't use them"
                    if any(e.label.endswith(" use_tempaddr") for e in ev) else
                    "No network in use now has IPv6, but networks joined from now on won't use IPv6 privacy addresses")
            return failed(f"{text}: {later[0][1]} is {later[0][0]}" + (f"; and {saved}." if saved else "."), *ev,
                          notes=notes, partial=bool(notes))
        if saved:
            return failed(f"{saved[0].upper()}{saved[1:].replace('them off', 'IPv6 privacy addresses off')}: on "
                          f"{'those networks' if n != 1 else 'that network'}, every site you visit sees the same address "
                          "for as long as you stay.", *ev, notes=notes, partial=bool(notes))
        if any(d[0] is None for d in (defaults or {}).values()):
            return unknown("What networks joined from now on use isn't known: NetworkManager's settings couldn't be "
                           "read (NetworkManager --print-config failed).", *ev, notes=notes)
        if unread.unread:
            return nm_unread(unread, "whether they turn IPv6 privacy addresses off", *ev)
        return passed("IPv6 privacy addresses are preferred, on networks joined from now on too.", *ev)


@register
class Bluetooth(Check):
    id = "net.bluetooth"

    def detect(self, scan: Scan) -> Outcome:
        host = scan.host
        if not children(host.sys_path("/sys/class/bluetooth")):
            return absent("No Bluetooth adapter.")
        if systemctl_state(host, "is-active", "bluetooth") != "active":
            return passed("The Bluetooth service isn't running.")
        r = host.run("bluetoothctl", "show", timeout=5)
        if not r.ok or "No default controller" in r.stdout:
            return unknown("Couldn't read the Bluetooth adapter's state.")
        def field(name):
            m = re.search(rf"^\s*{name}:\s*(.+)$", r.stdout, re.M)
            return m.group(1).strip() if m else ""
        powered, discoverable, alias = field("Powered") == "yes", field("Discoverable") == "yes", field("Alias")
        login, words = user_names(host)
        named = mentions_name(alias, login, words)
        ev = [Evidence.val("Powered", powered), Evidence.val("Discoverable", discoverable), Evidence.val("Name", alias)]
        problems = (["discoverable"] if discoverable else []) + ([f"named after you ({named})"] if named and powered else [])
        if problems:
            return failed(f"Bluetooth is {' and '.join(problems)}.", *ev)
        if powered:
            return passed("Bluetooth is on, but hidden from devices nearby and not named after you.", *ev,
                          notes=[Note("info", "While it is connected",
                                      "When it is talking to headphones or a mouse, its address can be picked up by "
                                      "someone nearby with the right equipment. Turning it off when you don't use it "
                                      "stops that.")])
        return passed("Bluetooth is off.", *ev)


@register
class ConnectivityCheck(Check):
    id = "net.connectivity_check"

    def detect(self, scan: Scan) -> Outcome:
        if not installed(scan.host, system_program(scan.host, "NetworkManager")):
            return absent("NetworkManager isn't installed.")
        cfg = nm_config_read(scan.host)
        if cfg is None:
            return unknown("NetworkManager's settings couldn't be read (NetworkManager --print-config failed), so "
                           "whether it checks connectivity isn't known.")
        uri = ini.get(cfg, "connectivity", "uri")
        enabled = ini.truthy(ini.get(cfg, "connectivity", "enabled"))
        # interval=0 turns checking off too (NetworkManager.conf(5))
        if (ini.get(cfg, "connectivity", "interval") or "").strip() == "0":
            return passed("NetworkManager's connectivity check is off (interval=0).")
        if uri and enabled is not False:
            host = re.sub(r"^\w+://([^/]+).*", r"\1", uri)
            return failed(f"NetworkManager checks connectivity by contacting {host}.", Evidence.val("URI", uri[:150]))
        return passed("NetworkManager's connectivity check is off.")


# ------------------------------------------------------------------ saved Wi-Fi networks

STALE_DAYS = 90


def wifi_last_used(host: Host) -> tuple[list[tuple[str, str, float | None]], NmSaved] | None:
    """(uuid, name, days since last used or None) per saved Wi-Fi network that could be read, and what nmcli answered;
    None without nmcli."""
    wifi = nm_saved(host, "802-11-wireless", "connection.timestamp")
    if wifi is None:
        return None
    out, now = [], time.time()
    for uuid, v in wifi.read:
        ts = v["connection.timestamp"]
        out.append((uuid, v["connection.id"] or uuid, (now - int(ts)) / 86400 if ts.isdigit() and int(ts) > 0 else None))
    return out, wifi


@register
class WifiHistory(Check):
    id = "net.wifi_history"

    def detect(self, scan: Scan) -> Outcome:
        found = wifi_last_used(scan.host)
        if found is None:
            return unknown("NetworkManager (nmcli) isn't available.") if wifi_hardware(scan.host) else absent("No Wi-Fi hardware.")
        nets, wifi = found
        if not wifi.total:
            return absent("No saved Wi-Fi networks.")
        ages = [a for _, _, a in nets if a is not None]
        stale = [n for _, n, a in nets if a is not None and a >= STALE_DAYS]
        ev = [Evidence.count("Saved Wi-Fi networks", wifi.total), Evidence.count("With a last-used time", len(ages))]
        if ages:
            ev.append(Evidence.val("Longest ago used", f"{max(ages):.0f} days"))
        ev.append(Evidence.count(f"Not used for {STALE_DAYS} days or more", len(stale)))
        note = Note("info", "Where the passwords live",
                    "Saved Wi-Fi passwords are in /etc/NetworkManager/system-connections, readable by root and by "
                    "anyone who boots the disk elsewhere unless it is encrypted.", ("enc.fde_missing",))
        if stale:
            return failed(f"{len(stale)} saved network{'s' if len(stale) > 1 else ''} haven't been used for "
                          f"{STALE_DAYS} days or more; together, saved networks are a history of places.", *ev,
                          notes=[note] + ([nm_unread_note(wifi.unread)] if wifi.unread else []), partial=bool(wifi.unread))
        if wifi.unread:
            return nm_unread(wifi, "when they were last used", *ev, notes=[note])
        if len(ages) < len(nets):
            return passed(f"Every saved network with a last-used time was used in the last {STALE_DAYS} days "
                          f"({len(nets) - len(ages)} {'have' if len(nets) - len(ages) > 1 else 'has'} none).", *ev,
                          notes=[note])
        return passed(f"Every saved network was used in the last {STALE_DAYS} days.", *ev, notes=[note])


class OpenNetwork(NamedTuple):
    uuid: str
    name: str
    enhanced: bool                  # Enhanced Open (key-mgmt owe)
    seen: dict[str, str]            # the settings that make it one, as read: asked again before the fix changes it


KEY_MGMT = "802-11-wireless-security.key-mgmt"


def open_autoconnect(host: Host) -> tuple[list[OpenNetwork], NmSaved] | None:
    """The saved networks without a password that connect on their own, and what nmcli answered. An open network has no
    security setting at all: nmcli prints no key-mgmt line for it. Enhanced Open (key-mgmt owe) encrypts the traffic,
    but with no password nothing proves which hotspot it is: an evil twin of the same name is joined as an open
    network's is."""
    wifi = nm_saved(host, "802-11-wireless", KEY_MGMT, "connection.autoconnect")
    if wifi is None:
        return None
    out = []
    for uuid, v in wifi.read:
        km = v[KEY_MGMT].lower()
        if km in ("", "owe") and v["connection.autoconnect"] not in ("no", "false"):
            out.append(OpenNetwork(uuid, v["connection.id"] or uuid, km == "owe",
                                   {f: v[f] for f in (KEY_MGMT, "connection.autoconnect")}))
    return out, wifi


@register
class OpenAutoconnect(Check):
    id = "net.open_autoconnect"

    def detect(self, scan: Scan) -> Outcome:
        answer = open_autoconnect(scan.host)
        if answer is None:
            return unknown("NetworkManager (nmcli) isn't available.") if wifi_hardware(scan.host) else absent("No Wi-Fi hardware.")
        found, wifi = answer
        if not wifi.total:
            return absent("No saved Wi-Fi networks.")
        ev = [Evidence.val("Open network that reconnects by itself", w.name + (" (Enhanced Open)" if w.enhanced else ""))
              for w in found[:20]]
        if found:
            n, owe = len(found), sum(1 for w in found if w.enhanced)
            text = (f"{n} saved open network{'s' if n > 1 else ''} reconnect{'' if n > 1 else 's'} automatically: any "
                    "hotspot with the same name is joined without asking.")
            if owe:
                text += (f" {'It uses' if n == 1 else f'{owe} of them use'} Enhanced Open (OWE), which encrypts the "
                         "traffic but doesn't prove which hotspot it is.")
            return failed(text, *ev, notes=[nm_unread_note(wifi.unread)] if wifi.unread else [], partial=bool(wifi.unread))
        if wifi.unread:
            return nm_unread(wifi, "whether they are open networks that connect on their own")
        return passed("No saved open network connects on its own.")

# ------------------------------------------------------------------ the outgoing firewall (a feature)

def opensnitch_notes(s) -> list[Note]:
    """What OpenSnitch, as it is set here, keeps on the disk or lets through: shown with the feature, and its guide
    deals with each."""
    from ..opensnitch import LOG_LEVELS
    notes = []
    if s.config is not None and (s.log_level is None or s.log_level < 3):
        level = "isn't set (so 1, info)" if s.config.get("LogLevel") is None else \
            f"is {s.log_level} ({LOG_LEVELS.get(s.log_level, '?')})" if s.log_level is not None else "isn't a number"
        notes.append(Note("risk", "Your answers are written to a log",
                          f"OpenSnitch's log level {level}: every question you answer, every one left unanswered and "
                          "every rule you delete is a line in /var/log/opensnitchd.log naming the website or program, "
                          "kept for weeks and readable by every account on this computer. Connections a rule decides "
                          "aren't logged. The guide sets the level to 3 (warnings only)."))
    if s.database_file:
        notes.append(Note("risk", "Every connection is saved to a file",
                          f"OpenSnitch's window keeps its list of connections in {s.database_file} rather than in "
                          "memory: every program and website, with the time. The guide puts it back in memory."))
    if s.loggers:
        notes.append(Note("risk", "Connections are sent to another log",
                          "OpenSnitch's settings forward its events (Server.Loggers) to syslog or a log server, which "
                          "keeps every connection it reports."))
    return notes


@register
class OutgoingFirewall(Check):
    id = "net.outgoing_firewall"

    def detect(self, scan: Scan) -> Outcome:
        from .. import opensnitch
        s = opensnitch.read(scan.host, scan.paths)
        if not s.daemon:
            return warned("Not set up: OpenSnitch, an outgoing firewall that asks you before a program connects out, "
                          "isn't installed.",
                          notes=[Note("info", "What it is for",
                                      "Most firewalls stop other computers connecting in. OpenSnitch watches the other "
                                      "way: it asks you, program by program, before anything on this computer connects "
                                      "out, so you see what phones home and can stop it, even in programs with no "
                                      "setting for it. The guide explains it, gives the commands to install it and sets "
                                      "up a gentle start.")])
        starter = opensnitch.starter_state(scan.host, s)
        # what it does with a question nobody answers, as a fact only where it was read: in the evidence, and in the note
        unanswered, now = {
            "set": (s.window_action, f"{s.window_action} now"),
            "unset": (f"{s.window_action} (nothing is set: the window's own default)", f"nothing is set, which it takes as {s.window_action}"),
            "unreadable": ("unknown (the window's settings can't be read)", "unknown: its settings can't be read"),
            "missing": ("nobody is asked: the window isn't installed", "the window isn't installed here")}[s.window_known]
        ev = [Evidence.val("Version", s.version or "unknown"),
              Evidence.val("Daemon", ("running" if s.active else "not running")
                           + (", starts at boot" if s.enabled else ", doesn't start at boot")),
              Evidence.val("Its window", "running" if s.window_running else "not running"),
              Evidence.val("A question nobody answers", unanswered),
              Evidence.val("A connection while the window isn't running", s.daemon_action or "unknown"),
              Evidence.val("Log level", s.log_level if s.log_level is not None else "unknown"),
              Evidence.val("Its list of connections", "in a file" if s.database_file else
                           "unknown (the window's settings can't be read)" if s.settings_unreadable else "in memory"),
              Evidence.val("The app's starter rules", {"current": "in place", "outdated": "in place, out of date",
                                                       "missing": "not added"}[starter]),
              Evidence.val("Connectivity checks", "blocked" if opensnitch.PREFIX + "deny-connectivity-checks"
                           in s.own_rules else "allowed")]
        if s.rules is not None:
            ev.append(Evidence.count("Rules of your own", s.other_rules))
        notes = opensnitch_notes(s)
        if not s.window_running and s.active:
            notes.append(Note("info", "Nobody is asked",
                              f"OpenSnitch's window isn't running, so a connection without a rule is "
                              f"{'blocked' if s.daemon_action in ('deny', 'reject') else 'allowed'} without asking. It "
                              "can start at login: its tray menu's Autostart."))
        if s.queue_bypass and s.active:
            notes.append(Note("info", "If OpenSnitch stops",
                              "Connections then flow unchecked until it is back (QueueBypass, its default): a crash "
                              "doesn't cut the network, and doesn't block anything either."))
        if s.config is None:
            what = "can't be read" if s.config_unreadable else "isn't there or isn't valid JSON"
            return unknown(f"OpenSnitch is installed, but its settings ({opensnitch.CONFIG}) {what}.", *ev, notes=notes)
        if not s.active:
            return warned("OpenSnitch is installed, but its daemon isn't running: nothing is filtered.", *ev, notes=notes)
        if s.deny_mode is None:
            return unknown("OpenSnitch is on, but its window's settings can't be read, so whether a question you don't answer "
                           "is allowed couldn't be told.", *ev, notes=notes)
        if s.deny_mode:
            return passed("OpenSnitch is on, in deny mode: nothing without a rule gets out"
                          + {"missing": ". Its window isn't installed, so you aren't asked.",
                             "unset": f" unless you allow it ({opensnitch.WINDOW_UNSET})."}.get(s.window_known, " unless you allow it."),
                          *ev, notes=notes)
        # allow mode is either default not being deny: which connections get through depends on which of the two it is
        notes.insert(0, Note("risk", "Allow mode",
                             "Two settings decide what happens without an answer from you. The window's default "
                             f"({now}) is for a question you don't answer, and for anything new that "
                             f"connects while a question is open. The daemon's default ({s.daemon_action or 'unknown'} "
                             "now) is for any connection while OpenSnitch's window isn't running. Deny mode needs both "
                             "to deny. Allowing is good while you learn what your programs do; once questions have "
                             "become rare, turn on deny mode in the guide (Set up…)."))
        return warned("OpenSnitch is on, in allow mode: some connections are let through without an answer from you.",
                      *ev, notes=notes)


# ------------------------------------------------------------------ root certificates added to the system's store

LOCAL_ANCHORS = ("/usr/local/share/ca-certificates", "/etc/pki/ca-trust/source/anchors",
                 "/etc/ca-certificates/trust-source/anchors", "/etc/pki/trust/anchors")
# `trust anchor FILE` (p11-kit: Arch's documented way, and Fedora's and openSUSE's tool too) writes NAME.p11-kit
# beside the anchors folder, not in it (seen on CachyOS). Only files directly there: blocklist/ holds distrust.
LOCAL_SOURCES = ("/etc/ca-certificates/trust-source", "/etc/pki/ca-trust/source", "/etc/pki/trust")
ROOT_SUFFIXES = (".crt", ".pem", ".cer", ".p11-kit")
# update-ca-certificates takes only *.crt from /usr/local/share/ca-certificates (update-ca-certificates(8))
DEBIAN_LOCAL = "/usr/local/share/ca-certificates"
ROOTS_SHOWN = 20                # how many of the added ones the evidence names, and the guides give commands for


def _added_file(host: Host, p: Path) -> Path | None:
    """The file a trust-store entry is, its links followed within the scanned system (a few deep); None when a link
    leads into /usr, where the distribution's packages keep their files (Fedora's
    /etc/pki/ca-trust/source/ca-bundle.legacy.crt, a link to ca-certificates' empty legacy bundle), or nowhere."""
    for _ in range(8):
        if not p.is_symlink():
            return p
        target = Path(os.readlink(p))
        on_system = Path(os.path.normpath(target if target.is_absolute()
                                          else Path("/") / p.parent.relative_to(host.root) / target))
        if on_system.parts[1:2] == ("usr",):
            return None
        p = host.sys_path(on_system)
    return None


def _holds_certificate(p: Path) -> bool:
    """Whether a file holds a certificate p11-kit would load: PEM (BEGIN CERTIFICATE, OpenSSL's BEGIN TRUSTED
    CERTIFICATE), DER (an ASN.1 sequence) or a p11-kit object. An empty file (Fedora's legacy bundle) holds none;
    one that can't be read is counted."""
    try:
        head = Host.read_head(p, 1 << 20)
    except Unreadable:
        return True
    if not head or not head.strip():
        return False
    return (b"-----BEGIN CERTIFICATE-----" in head or b"-----BEGIN TRUSTED CERTIFICATE-----" in head
            or b"[p11-kit-object-v1]" in head or head[:1] == b"\x30")


def local_roots(scan: Scan) -> list[str]:
    """The certificate files an administrator added to the system's trust store, as paths on the system: not the
    distribution's own (links into /usr), nor files holding no certificate."""
    host, out = scan.host, []
    for d in LOCAL_ANCHORS:
        stack = [host.sys_path(d)]
        while stack:
            for p in children(stack.pop()):
                if p.is_dir():
                    stack.append(p)
                elif (p.suffix == ".crt" if d == DEBIAN_LOCAL else p.suffix in ROOT_SUFFIXES) and \
                        (f := _added_file(host, p)) is not None and _holds_certificate(f):
                    out.append(f"{d}/{p.relative_to(host.sys_path(d))}")
    for d in LOCAL_SOURCES:
        for p in children(host.sys_path(d)):
            f = _added_file(host, p) if p.suffix in ROOT_SUFFIXES else None
            if f is not None and f.is_file() and _holds_certificate(f) and \
                    "x-distrusted: true" not in (read_text(host, f) or ""):
                out.append(f"{d}/{p.name}")
    return sorted(out)


# where the distributions keep the roots they ship: Debian's, Arch's (trust-source), Fedora's and openSUSE's
SHIPPED_ROOTS = ("/usr/share/ca-certificates", "/usr/share/pki/ca-trust-source", "/usr/share/pki/trust")
# (base64 has no "-": looked for up to an END alone, each BEGIN without one read the rest of the file)
_PEM = re.compile(rb"-----BEGIN (TRUSTED )?CERTIFICATE-----([^-]*)-----END (?:TRUSTED )?CERTIFICATE-----")
CERTIFICATES_READ = 1 << 23         # as much of a trust-store file as is read
_REMARK = re.compile(rb"#[\t -~]*")
# a p11-kit object that is a certificate: its head, and what its lines can say that isn't in the certificate itself. Not
# `value`, which can hold another, nor that it is distrusted: removing that file would trust it again
_P11_KIT = b"[p11-kit-object-v1]"
_P11_KIT_SAYS: dict[bytes, tuple[bytes, ...]] = {
    b"class": (b"certificate",), b"certificate-type": (b"x-509",), b"trusted": (b"true",), b"x-distrusted": (b"false",),
    b"private": (b"true", b"false"), b"modifiable": (b"true", b"false"), b"nss-mozilla-ca-policy": (b"true", b"false"),
    b"certificate-category": (b"0", b"1", b"2", b"3", b"unspecified", b"token-user", b"authority", b"other-entity"),
    b"java-midp-security-domain": (b"0", b"1", b"2", b"3")}
_P11_KIT_NAMES = (b"label", b"id")      # given to it: any text
_P11_KIT_TEXT = re.compile(rb'"((?:[ !#$&-~]|%[0-9A-Fa-f]{2})*)"')


def _der_parts(data: bytes) -> Iterator[tuple[int, bytes, bytes]]:
    """The ASN.1 values that `data` is, one after another, each as its kind, what it holds and the whole of it, as long as
    its own head says. A ValueError where it isn't that, to its last byte: DER gives every length, so one left open (80,
    which BER ends with a mark) isn't read, whether its mark is there or not."""
    at, end = 0, len(data)
    while at < end:
        size, held = data[at + 1] if at + 1 < end else 0x80, at + 2
        if size == 0x80:
            raise ValueError("no length")
        if size > 0x80:
            held += size & 0x7f
            size = int.from_bytes(data[at + 2:held], "big")
        if held + size > end:
            raise ValueError("cut short")
        yield data[at], data[held:held + size], data[at:held + size]
        at = held + size


def _first_der(data: bytes) -> bytes:
    """The ASN.1 sequence `data` starts with; b"" when it doesn't hold one whole."""
    try:
        kind, _, whole = next(_der_parts(data), (0, b"", b""))
    except ValueError:
        return b""
    return whole if kind == 0x30 else b""


def _trust_settings(data: bytes) -> bool:
    """Whether `data` is what OpenSSL writes after the certificate in a TRUSTED CERTIFICATE (X509_CERT_AUX) and nothing
    more: what it is trusted for, what it isn't (lists of object ids), a name and a key id, each there or not, in that
    order. It is a sequence, as another certificate is."""
    in_order = iter((0x30, 0xa0, 0x0c, 0x04))           # (looked through up to the one asked for, and never again)
    try:
        [(outer, settings, _)] = _der_parts(data)
        return outer == 0x30 and all(
            kind in in_order and (kind in (0x0c, 0x04) or all(k == 0x06 for k, _, _ in _der_parts(held)))
            for kind, held, _ in _der_parts(settings))
    except ValueError:
        return False


def _in_certificate(cert: bytes) -> dict[bytes, bytes]:
    """What a p11-kit object can repeat of its certificate, by the name of the line that does, read from the certificate
    (RFC 5280, 4.1); nothing for a place to fetch it from, which one that is there has no use for, nor for the hash of its
    issuer's key. The hash of its own is of all of the key's field, as `trust anchor --store` writes it (Arch and Fedora,
    2027-01-01: tests/samples). A ValueError where `cert` isn't one."""
    [(_, held, _)] = _der_parts(cert)
    [(_, body, _), _, _] = _der_parts(held)                         # (its signature's kind and the signature follow)
    fields = [f for f in _der_parts(body) if f[0] != 0xa0][:6]      # (the version, which it may leave out)
    if [kind for kind, _, _ in fields] != [0x02, 0x30, 0x30, 0x30, 0x30, 0x30]:
        raise ValueError("not a certificate")
    serial, _, issuer, valid, subject, key = fields
    # as YYYYMMDD: a UTCTime (17) has two figures for the year, from 1950 on (4.1.2.5.1)
    start, end = ((((b"19" if text >= b"5" else b"20") if kind == 0x17 else b"") + text)[:8] for kind, text, _ in _der_parts(valid[1]))
    return {b"serial-number": serial[2], b"issuer": issuer[2], b"subject": subject[2], b"public-key-info": key[2],
            b"start-date": start, b"end-date": end, b"check-value": hashlib.sha1(cert, usedforsecurity=False).digest()[:3],
            b"url": b"", b"hash-of-subject-public-key": hashlib.sha1(key[2], usedforsecurity=False).digest(),
            b"hash-of-issuer-public-key": b""}


def _p11_kit_object(lines: Iterator[bytes], cert: bytes) -> bool:
    """Whether `lines`, those before the block of `cert` in its file, make it one p11-kit object and say nothing else: its
    head, then lines it can have, each once, with a value they can have, and where the certificate says it too, what it
    says, or nothing. Any other isn't known to be this certificate's."""
    try:
        own = _in_certificate(cert)
    except ValueError:
        return False
    if next(lines, b"") != _P11_KIT:
        return False
    seen = set()
    for line in lines:
        name, _, value = (x.strip() for x in line.partition(b":"))
        if name in seen:
            return False
        seen.add(name)
        if value in _P11_KIT_SAYS.get(name, ()):
            continue
        text = _P11_KIT_TEXT.fullmatch(value)
        if text is None or not (name in _P11_KIT_NAMES or name in own and unquote_to_bytes(text[1]) in (b"", own[name])):
            return False
    return True


def _said(text: bytes) -> Iterator[bytes]:
    """The lines of `text`, but for empty ones and remarks."""
    return (ln for m in re.finditer(rb"[^\n]+", text) if (ln := m[0].strip(b" \t\r")) and not _REMARK.fullmatch(ln))


def certificates(p: Path) -> tuple[list[bytes], str]:
    """The certificates in a trust-store file, as DER, and in words what it holds beside them, "" only where every byte of
    it is theirs, a remark's or an empty line's: there can be more of it than is read, a part that can't be decoded,
    another kind of block, or something around a certificate, in its block or out of it (an OpenSSL TRUSTED CERTIFICATE's
    trust settings, which follow its own, are part of it, and so are the lines of the p11-kit object that it is)."""
    strange = "something the app doesn't recognise"
    try:
        data = Host.read_head(p, CERTIFICATES_READ + 1) or b""
    except (Unreadable, OSError):
        return [], strange
    more = f"more than the {CERTIFICATES_READ >> 20} MB the app reads of it" if len(data) > CERTIFICATES_READ else ""
    if data[:1] == b"\x30":
        cert = _first_der(data)
        return [cert] if cert else [], more or ("" if cert == data else strange)
    blocks = list(_PEM.finditer(data))
    out, whole, around, at = [], data.count(b"-----BEGIN ") == len(blocks), [], 0
    for m in blocks:
        around.append(data[at:m.start()])
        at = m.end()
        text = b"".join(m.group(2).split())
        try:
            held = base64.b64decode(text)
        except ValueError:
            held = b""
        cert = _first_der(held)
        after = held[len(cert):]
        # (decoding passes over what isn't base64, and ends at the first "=")
        whole = whole and bool(cert) and base64.b64encode(held) == text and (not after or bool(m.group(1)) and _trust_settings(after))
        if cert:
            out.append(cert)
    if whole and not more:
        before, later = b"".join(around[:1]), b"\n".join([*around[1:], data[at:]])
        whole = not any(_said(later)) and (not any(_said(before)) or len(out) == 1 and _p11_kit_object(_said(before), out[0]))
    return out, more or ("" if whole else strange)


def fingerprint(der: bytes) -> str:
    """A certificate's SHA-256 fingerprint, as `openssl x509 -fingerprint -sha256` gives it but for the colons."""
    return hashlib.sha256(der).hexdigest().upper()


def roots_holding(scan: Scan, prints: Collection[str]) -> tuple[list[str], dict[str, str]]:
    """The files of local_roots that hold a certificate with one of these fingerprints: those that hold it and nothing
    else, the ones to remove for this computer to stop trusting it, and those that hold something else with it, or may
    (certificates), with what that is. Each certificate by itself: one that the distribution ships too is left out (it
    would be trusted all the same), and the others aren't. A certificate is told by what it is, never by its names,
    which anybody can give to another, nor by its file's, which can hold another since."""
    host = scan.host
    holding: dict[str, tuple[set[str], str]] = {}       # file -> the fingerprints of all it holds, and what else there is
    for f in local_roots(scan) if prints else []:
        p = _added_file(host, host.sys_path(f))
        held, more = certificates(p) if p is not None else ([], "")
        if not (marks := {fingerprint(c) for c in held}).isdisjoint(prints):
            holding[f] = marks, more
    shipped = {fingerprint(c) for d in SHIPPED_ROOTS for p in files_under(host.sys_path(d))[0]
               for c in certificates(p)[0]} if holding else set()
    alone: list[str] = []
    beside: dict[str, str] = {}
    for f, (marks, more) in holding.items():
        if marks.intersection(prints) <= shipped:
            continue
        others = len(marks) - 1
        if others or more:
            beside[f] = " and ".join(x for x in (f"{others} other certificates" if others > 1 else "another certificate"
                                                 if others else "", more) if x)
        else:
            alone.append(f)
    return alone, beside


def shown_path(path: str) -> str:
    """A certificate file's path as evidence can hold it: one longer than that allows is cut, and says so. To show,
    never to use as a path."""
    return cut_text(path)


def root_names(scan: Scan, path: str) -> tuple[str, str]:
    """A certificate's organisation and common name ("" for one it doesn't give), when openssl is there to read it."""
    if not installed(scan.host, "openssl"):
        return "", ""
    r = scan.host.run("openssl", "x509", "-noout", "-subject", "-nameopt", "RFC2253", "-in", str(scan.host.sys_path(path)))
    if not r.ok:
        return "", ""

    def name(key: str) -> str:
        m = re.search(rf"(?:^|[=,]){key}=((?:\\.|[^,])+)", r.stdout)
        return m.group(1).replace("\\", "").strip() if m else ""
    return name("O"), name("CN")


def root_subject(scan: Scan, path: str) -> str:
    """Who a certificate says it is (its common name, else its organisation), when openssl is there to read it."""
    organisation, common = root_names(scan, path)
    return (common or organisation)[:80]


@register
class LocalRootCerts(Check):
    id = "net.local_root_certs"

    def detect(self, scan: Scan) -> Outcome:
        roots = local_roots(scan)
        limit = Note("limitation", "Browsers' own lists aren't read",
                     "Firefox and the Chromium family keep certificates added inside the browser in stores of "
                     "their own (Firefox: Settings, Privacy & Security, Certificates, View Certificates, "
                     "Authorities). This check reads the system's store, which every program uses.")
        if not roots:
            return passed("No root certificate was added to this computer's store.", notes=[limit])
        ev = []
        for path in roots[:ROOTS_SHOWN]:
            who = root_subject(scan, path)
            ev.append(Evidence.val(shown_path(path), f"issued to {who}" if who else "a certificate file", named=True))
        n = len(roots)
        return warned(f"{n} root certificate{'s were' if n > 1 else ' was'} added to this computer's store: whoever "
                      f"holds {'their keys' if n > 1 else 'its key'} can read and change what you send to any website, "
                      "with no warning. Fine if you know what each is for.",
                      Evidence.count("Added root certificates", n), *ev, notes=[limit])

