"""Guided fixes: network (see the package docstring)."""

from __future__ import annotations

import os
import re
import shlex
from dataclasses import replace
from ipaddress import ip_address, ip_network
from typing import Any, NamedTuple

from .. import No
from ... import helper
from ... import network as net
from ...fix import BluetoothSet, Command, GSettingsSet, NmSet, RootChange, WriteFile, bus_reload, shell
from ...guide import Guide, Option, Step
from .._util import human_size, installed, isfile, processes, read_text, removed_while_running, systemctl_state
from ..network import OTHERS_ENCRYPTED, by_containers, docker_published
from . import (TAILSCALE, RemoteAccess, guide, is_address, option, evidence, unit_exists, service_off, dropin, flathub_install, install, remove, remote_access,
               remote_ports_text, remote_session)


LLMNR_DROPIN = "/etc/systemd/resolved.conf.d/60-daprivacyscanner-llmnr.conf"


def _resolved_dropin(scan, key: str, value: str):
    """The app's systemd-resolved drop-in for LLMNR and mDNS, with one of them set: the helper writes the whole file,
    so the other's value, when the file has it, is written again with it (turning off LLMNR keeps mDNS's setting)."""
    from ... import ini
    have = ini.parse(read_text(scan.host, scan.host.sys_path(LLMNR_DROPIN)) or "").get(("Resolve",), {})
    settings = {k: have[k] for k in ("LLMNR", "MulticastDNS") if have.get(k) in ("no", "resolve")}
    settings[key] = value
    return dropin("resolved-llmnr", {k: settings[k] for k in ("LLMNR", "MulticastDNS") if k in settings}, LLMNR_DROPIN)


def _llmnr_off(check, scan) -> Option:
    return option(check, "Turn off LLMNR in systemd-resolved", [_resolved_dropin(scan, "LLMNR", "no")],
                  side_effects=["Windows-style name lookups of other machines on the local network stop; mDNS "
                                "(.local names) is unaffected."])


def _mdns_resolve_only(check, scan) -> Option:
    return option(check, "Stop announcing it, and keep finding .local names", [
        _resolved_dropin(scan, "MulticastDNS", "resolve")], side_effects=[
            "systemd-resolved stops answering for this computer's name (MulticastDNS=resolve): other machines can no "
            "longer reach it as NAME.local. It still looks up .local names of printers and other machines.",
            "Avahi, if it runs, announces on its own: the step for it is separate."])


MAC_DROPIN = "/etc/NetworkManager/conf.d/99-daprivacyscanner-mac.conf"
MAC_DROPIN_ETHERNET = "/etc/NetworkManager/conf.d/99-daprivacyscanner-mac-ethernet.conf"
MAC_MODES = (("stable", "A random address for each network, kept for it (stable)",
              "Each network sees its own made-up address, the same at every visit, so you stay signed in to "
              "captive portals and keep your usual IP address at home.", True),
             ("random", "A new random address at every connection (random)",
              "No network recognises the machine between connections; captive portals ask you to sign in each "
              "time and a router hands out a new IP address each time.", False))


@guide("net.mac_permanent", can=lambda scan: bool(scan.host.runner.which("nmcli")) or No(
    "The guide changes NetworkManager's settings with nmcli, which isn't installed."), keys=("stable",))
def mac_permanent(check, scan, outcome):
    from ...nm import NmSaved, nm_saved
    from ..network import RANDOM_MACS, nm_config, nm_default
    host = scan.host
    cfg = nm_config(host)
    # what NetworkManager gives Wi-Fi now: Fedora's own [connection.22-wifi-mac-addr] says stable-ssid, already a
    # per-network address, which the app's default must not replace
    default, where = nm_default(cfg, "wifi.cloned-mac-address", "wifi")
    default = default or ""
    scan_rand = (nm_default(cfg, "wifi.scan-rand-mac-address", "wifi", "device")[0] or "").lower()
    eth_default, eth_where = nm_default(cfg, "ethernet.cloned-mac-address", "ethernet")
    eth_default = eth_default or ""
    mac = "802-11-wireless.cloned-mac-address"
    wifi = nm_saved(host, "802-11-wireless", mac) or NmSaved()
    saved = [(uuid, v["connection.id"] or uuid, v[mac] or "default") for uuid, v in wifi.read]
    effects = ["NetworkManager reloads its settings; connections stay up. Each network sees the new address the next "
               "time it connects: you may need to sign in to a captive portal again, and networks that only let in "
               "known devices (MAC filtering) need the new address.",
               "Wi-Fi drivers that can't change their address (Broadcom's wl and eagle_sdio, the ones NetworkManager's "
               "own files list) are left out and keep the hardware one, so Wi-Fi keeps working on them.",
               "If Wi-Fi stops finding networks or connecting after this, the driver can't change its address and "
               "isn't on that list: revert this from History, and it works again."]
    # the app's default goes in NetworkManager's [connection] section, which it searches last: a section of its own
    # files that sets Wi-Fi's default comes first, and keeps its value
    shadowed = where not in (None, "connection")
    scan_off = scan_rand in ("no", "false", "0")
    opts = []
    for mode, label, detail, rec in MAC_MODES:
        acts = []
        if (default != mode and not shadowed) or scan_off:
            acts.append(dropin("nm-mac", {**({} if shadowed else {"connection:wifi.cloned-mac-address": mode}),
                                          "device:wifi.scan-rand-mac-address": "yes"}, MAC_DROPIN))
        opts.append(option(check, label, acts, detail=detail, recommended=rec, side_effects=effects,
                           key="stable" if mode == "stable" else ""))
    # a saved network that sets the hardware address itself doesn't follow the default. Someone set it so, perhaps on
    # purpose (a network that lets in only known devices, an address the router reserves): an option of its own,
    # never part of the Easy fix, which changes nothing a person chose
    kept = [(uuid, name, value) for uuid, name, value in saved if value in ("preserve", "permanent")]
    if kept:
        follow = default if default in RANDOM_MACS else "stable"
        n = len(kept)
        opts.append(option(
            check, f"Also give the {n} saved network{'s' if n != 1 else ''} set to the hardware address a made-up one "
                   f"({follow})", [NmSet(uuid, name, mac, follow, seen={mac: value}) for uuid, name, value in kept],
            detail=f"{n} saved Wi-Fi network{'s are' if n != 1 else ' is'} set to keep the hardware address "
                   f"({', '.join(name for _, name, _ in kept[:5])}{' and more' if n > 5 else ''}), which the default "
                   "doesn't change. That may have been done on purpose: a network that lets in only known devices "
                   "(MAC filtering), or one where the router reserves an address for this machine, then needs the new "
                   "address added. Leave this if so.",
            side_effects=[f"Each of these networks sees a made-up address ({follow}) from the next time it connects.",
                          "Revert it from History, or set the network back to its hardware address in its settings "
                          "(Wi-Fi → the network → Identity → Cloned address), if it stops letting this machine in."]))
    text = ("The default for new connections is set for the whole machine, and scanning for networks uses random "
            "addresses too. Saved networks that use the default follow it; those set to the hardware address keep it "
            "unless you change them too, with their own option.")
    if wifi.unread:
        text += (f" {wifi.unread} saved network{'s' if wifi.unread != 1 else ''} couldn't be read: what "
                 f"{'they use' if wifi.unread != 1 else 'it uses'} isn't known.")
    if shadowed:
        text += (f" Networks joined from now on take NetworkManager's [{where}] section: {default}"
                 + (", already a made-up address for each network." if default in RANDOM_MACS else
                    ", the hardware address. That section comes before the app's default, so change it to stable "
                    "in the file that has it (the command below finds it), with a file of the same name in "
                    "/etc/NetworkManager/conf.d for one in /usr/lib."))
    steps = [Step("Wi-Fi: every network, including the ones you join later", text, options=opts,
                  commands=["grep -rl cloned-mac-address /etc/NetworkManager /usr/lib/NetworkManager"]
                  if shadowed and default not in RANDOM_MACS else [],
                  done=default in RANDOM_MACS and not scan_off and not wifi.unread
                  and not any(v in ("preserve", "permanent") for _, _, v in saved))]
    eth = [option(check, f"Wired networks too: {label[0].lower() + label[1:]}",
                  [dropin("nm-mac-ethernet", {"connection:ethernet.cloned-mac-address": mode}, MAC_DROPIN_ETHERNET)],
                  detail=detail, side_effects=[
                      "Your router sees a new device: an address it reserves for this machine (DHCP reservation), port "
                      "forwarding to it and wired networks that check MAC addresses (802.1X, MAC filtering) need "
                      "updating."]) for mode, label, detail, _ in MAC_MODES if eth_default != mode]
    eth_shadowed = eth_where not in (None, "connection")
    steps.append(Step("Optional: wired networks",
                      "Mostly matters for networks you plug into away from home (hotels, offices). Leave it if this "
                      "machine only ever plugs into your own router." + (
                          f" Here NetworkManager's [{eth_where}] section sets it ({eth_default}), and comes before the "
                          "app's default: change it in the file that has it." if eth_shadowed else ""),
                      options=[] if eth_shadowed else eth, done=eth_default in RANDOM_MACS))
    return Guide(check.id, "Use made-up MAC addresses on every network",
                 "The hardware (MAC) address is the same everywhere, so every network and its operator can recognise "
                 "this machine across visits.", steps)


def _unit_of(scan, pid: int) -> tuple[str, str] | None:
    """("user" or "system", unit) of the systemd service a process runs in, from /proc/PID/cgroup;
    None for programs started from the desktop or a terminal (a scope, not a service)."""
    text = scan.host.read_sys(f"/proc/{pid}/cgroup") or ""
    m = re.search(r"^0::(\S*)$", text, re.M)
    parts = (m.group(1) if m else "").split("/")
    unit = parts[-1]                  # its own cgroup: user@UID.service above it is the user manager
    if not unit.endswith(".service") or unit.startswith("user@"):
        return None
    return ("user" if any(p.startswith("user@") for p in parts[:-1]) else "system", unit)


def _autostart_step(scan, s, title: str, unit: str, tail: str) -> Step:
    """A listener started from an XDG autostart entry: GNOME and Plasma 6 run each one as a unit systemd makes from it
    at every login (app-<the entry's name, escaped>@autostart.service), which systemctl can't disable. What keeps it
    from starting is the entry: the user's own is deleted, the system's hidden by a file of the same name in the
    user's folder (which a copy of it there, being read instead, gives way to)."""
    from ...fix import shell_path
    host, d, names = scan.host, scan.context.desktop, set(scan.context.desktop.names)
    name = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)),
                  unit.removeprefix("app-").removesuffix("@autostart.service")) + ".desktop"
    mine = scan.paths.config_home / "autostart" / name
    system = next((str(p) for p in (c / "autostart" / name for c in scan.paths.config_dirs())
                   if isfile(host.sys_path(str(p)))), None)
    if d.is_kde:
        where, cmds = (" Turn it off in System Settings → Autostart: select it and Remove it.",
                       ["systemsettings kcm_autostart"])
    elif names & {"x-cinnamon", "cinnamon"}:
        where, cmds = " Turn it off in System Settings → Startup Applications.", ["cinnamon-settings startup"]
    elif d.is_gnome:
        where, cmds = (" Turn it off in GNOME Tweaks → Startup Applications (install GNOME Tweaks if it's missing).",
                       ["gnome-tweaks"])
    else:
        where, cmds = "", []
    entry = host.display(mine) if isfile(mine) else system or name     # the name alone: gone since the session started
    if system:
        where += (" Or hide it for your account: a file of the same name in your own autostart folder that says "
                  "Hidden=true takes the place of the system's" + (", and of your copy of it" if isfile(mine) else "")
                  + ".")
        cmds += [shell(["mkdir", "-p", host.display(mine.parent)]),
                 "printf '[Desktop Entry]\\nHidden=true\\n' > " + shell_path(host.display(mine))]
    elif isfile(mine):
        where += f" Or delete {entry}: the program stays installed."
        cmds.append(f"rm {shell_path(entry)}")
    return Step(title, f"{s.process} starts with your desktop, from the autostart entry {entry}: systemd makes {unit} "
                "from it at every login, so the entry is what keeps it from starting." + where
                + " The last command stops it now." + tail,
                commands=[*cmds, shell(["systemctl", "--user", "stop", unit])])


def _other_service(scan, s) -> Step:
    """What a listening program is, and how to stop it."""
    title = f"Port {s.port}/{s.proto}" + (f" ({s.process})" if s.process else "")
    tail = (" If you need it only on this computer, its settings may let it listen on 127.0.0.1 (localhost) only, "
            "which other machines can't reach.")
    unit = _unit_of(scan, s.pid) if s.pid else None
    if unit and unit[0] == "user" and re.fullmatch(r"app-.+@autostart\.service", unit[1]):
        return _autostart_step(scan, s, title, unit[1], tail)
    if unit and unit[0] == "user":
        return Step(title, f"{s.process} runs as your own service {unit[1]}. If you don't use it, stop it and keep it "
                    "from starting at login." + tail,
                    commands=[shell(["systemctl", "--user", "disable", "--now", unit[1]])])
    if unit:
        return Step(title, f"It is the system service {unit[1]}. If you don't use it, stop it and keep it from starting "
                    "at boot." + tail, commands=[shell(["sudo", "systemctl", "disable", "--now", unit[1]])])
    if s.pid:
        return Step(title, f"{s.process} is a program you started (from the desktop or a terminal). Close it if you "
                    "don't need it; a development server can usually be started on 127.0.0.1 instead (for example "
                    "--host 127.0.0.1).")
    return Step(title, "A program of another account (usually a system service) is listening. The app lists what "
                "listens as you, and the system doesn't name other accounts' programs to you. The first command, as "
                "administrator, shows the program and its process number (pid=); the second shows which service it "
                "belongs to (the first line); the third stops that service, if you don't use it." + tail,
                commands=[f"sudo ss -l{'t' if s.proto == 'tcp' else 'u'}np 'sport = :{s.port}'",
                          "systemctl status PID     # the number after pid=",
                          "sudo systemctl disable --now SERVICE.service"])


@guide("net.dns_encryption_in_use")
def dns_encryption_in_use(check, scan, outcome):
    """DNS over TLS is set, but the server doesn't speak it: the same choice of providers as net.dns_unencrypted's
    guide, with their drop-in. The test only ever finds this with systemd-resolved in use."""
    g = dns_unencrypted(check, scan, outcome, resolved=True)
    if not any(s.options for s in g.steps):         # what it asks encrypts already: another server is asked beside it
        return g
    g.intro = ("DNS over TLS is turned on, but the server it is pointed at doesn't answer over TLS, so lookups go out "
               "unencrypted anyway. Choose a provider that does: the same setting as “Encrypt DNS”, written for "
               "that provider. Then run the online test again.")
    return g


@guide("net.ipv6_reachable")
def ipv6_reachable(check, scan, outcome):
    """The services the internet reaches over IPv6 are the ones listening on all interfaces that the host firewall
    lets through: net.exposed_services' guide closes each, and applies here as it is."""
    g = exposed_services(check, scan, outcome)
    g.title = "Close the services the internet reaches over IPv6"
    g.intro = ("With a public IPv6 address there is no home router's NAT in the way: each service below listens on "
               "every interface, so anyone on the internet can reach it unless the router blocks incoming IPv6. "
               "Turn off what you don't use, or keep it to this computer; a host firewall (net.firewall_off) covers "
               "the rest. Then run the online test again.")
    return g


SSHD_DROPIN = "/etc/ssh/sshd_config.d/10-daprivacyscanner.conf"
SSHD_KEYS = {"PasswordAuthentication": "no", "KbdInteractiveAuthentication": "no", "PermitRootLogin": "no"}


def _keys_only_blockers(scan) -> list[str]:
    """Keys only, while this session came in over SSH: refused when this account has no key that could log in, or
    once the connection closes nobody could get back in over SSH with a password, this user included."""
    if "ssh" not in remote_session(scan):
        return []
    from ..auth import authorized_keys
    if authorized_keys(scan.host):
        return []
    return ["You are connected over SSH now, and this account has no key in ~/.ssh/authorized_keys: with passwords "
            "off you couldn't log in again once this connection closes. Add your key first, from the computer you "
            "connect from (ssh-copy-id you@this-machine), log in with it, then come back here."]


def _keys_only_effects(scan) -> list[str]:
    effects = ["Check you can log in with a key first (ssh -o PasswordAuthentication=no you@this-machine): passwords "
               "stop working for everyone.", "Root can no longer log in over SSH."]
    if "ssh" in remote_session(scan):
        from ..auth import authorized_keys
        effects.insert(0, "You are connected over SSH now: before you close this connection, log in again from a "
                          "second terminal with your key (ssh -o PasswordAuthentication=no you@this-machine). If that "
                          "fails, revert this from History while you are still connected.")
        if all(k.restricted for k in authorized_keys(scan.host)):
            effects.insert(1, "Every key in ~/.ssh/authorized_keys is limited (from=, command= or restrict): make sure "
                              "one of them lets you in from where you connect.")
    return effects


def _firewall_step(scan, listeners) -> Step:
    """What the firewall in use does about these ports. With none, net.firewall_off's guide; with one that lets them in
    (Fedora Workstation's own zone opens every port from 1025 to 65535, and SSH), that, with the commands."""
    from ..network import firewall_rules
    tool, rules, why = firewall_rules(scan)
    if tool is None:
        return Step("Firewall", "A host firewall blocks what you didn't mean to expose; see net.firewall_off.")
    if rules is None:
        return Step("Firewall", f"{tool} is on, but what it lets in couldn't be read ({why}).")
    let_in = sorted({f"{s.port}/{s.proto}" for s in listeners if rules.allows(s.port, s.proto) is not False},
                    key=lambda x: (int(x.split("/")[0]), x))
    if not let_in:
        return Step("Firewall", f"{tool} keeps these ports closed to other machines.", done=True)
    text, cmds = f"{tool} is on, but lets in {', '.join(let_in)}.", []
    if tool == "firewalld":
        r = scan.host.run("firewall-cmd", "--get-active-zones")
        zones = [ln.split()[0] for ln in r.stdout.splitlines() if ln.strip() and not ln[0].isspace()] if r.ok else []
        if "FedoraWorkstation" in zones:
            text += (" Fedora Workstation's own zone, FedoraWorkstation, lets in every port from 1025 to 65535, and SSH. "
                     "The public zone lets in only SSH, mDNS and DHCPv6 (what this computer needs to get an address): "
                     "make it the default, or take the range out of FedoraWorkstation. A program you want to reach from "
                     "other machines then needs its port opened (sudo firewall-cmd --permanent --add-port=PORT/tcp).")
            cmds = ["sudo firewall-cmd --set-default-zone=public",
                    "# or keep the zone, without the range:",
                    "sudo firewall-cmd --permanent --zone=FedoraWorkstation --remove-port=1025-65535/tcp "
                    "--remove-port=1025-65535/udp && sudo firewall-cmd --reload"]
        else:
            text += " Remove the ports or services you don't need from its zone."
            cmds = ["firewall-cmd --get-active-zones", "sudo firewall-cmd --zone=ZONE --list-all"]
    elif tool == "ufw":
        text += " Remove the rules you don't need."
        cmds = ["sudo ufw status numbered", "sudo ufw delete NUMBER"]
    return Step("Firewall", text, commands=cmds)


@guide("net.exposed_services")
def exposed_services(check, scan, outcome):
    listeners = net.exposed(scan.context.listeners or [], net.ephemeral_range(scan.host), net.address_interfaces(scan.host))
    steps = []
    ports = lambda *ps: [s for s in listeners if s.port in ps]  # noqa: E731
    procs = lambda *ns: [s for s in listeners if s.process in ns]  # noqa: E731
    if ports(22) or procs("sshd"):
        opts = []
        off = service_off(scan, "ssh.socket", "ssh.service", "sshd.service")
        if off:
            opts.append(option(check, "Turn off the SSH server", off,
                               side_effects=["You can no longer log in to this machine over SSH.",
                                             "Anyone logged in over SSH right now is cut off."],
                               blockers=["You are connected over SSH now: turning it off would cut this connection. "
                                         "Do it from the machine itself."] if "ssh" in remote_session(scan) else []))
        # the app's own file, as the helper writes it: once it is there, applying it again changes nothing (Fedora
        # keeps sshd_config.d root-only: read through the helper with administrator access, else it is offered)
        from ...helper import dropin_content
        from ...host import Unreadable
        try:
            in_place = scan.host.read_sys(SSHD_DROPIN) == dropin_content("sshd", SSHD_KEYS).decode()
        except Unreadable:
            in_place = False
        still = [str(v) for v in evidence(outcome, "SSH password logins") if str(v).lower().startswith("yes")]
        if not in_place:
            keys = dropin("sshd", SSHD_KEYS, SSHD_DROPIN)
            keys.still = lambda host: " ".join(_keys_only_blockers(replace(scan, host=host)))       # (the only key, taken out since)
            opts.append(option(check, "Keep SSH, but only with keys", [keys],
                               side_effects=_keys_only_effects(scan),
                               blockers=_keys_only_blockers(scan)))
            # as the scan read sshd's settings: it said passwords could be tried where they were turned off already
            off = any(str(v).lower().startswith("no") for v in evidence(outcome, "SSH password logins"))
            text, cmds = ("Anyone who can reach port 22 can try passwords." if still else
                          "sshd's settings turn passwords off already (PasswordAuthentication no). The app's file makes "
                          "sure of it, also for keyboard-interactive logins, which can ask for a password too, and "
                          "turns root logins off." if off else
                          "If sshd takes passwords, anyone who can reach port 22 can try them."), []
        elif still:
            text = (f"The app's file {SSHD_DROPIN} turns passwords and root logins off, but sshd still accepts "
                    "passwords: it keeps the first value it reads, and a setting read before this file says yes. The "
                    "commands show the setting in effect, then where it is set: change that line to no, then restart "
                    "sshd.")
            cmds = ["sudo sshd -T | grep -i -E 'passwordauthentication|permitrootlogin'",
                    "sudo grep -rn -i passwordauthentication /etc/ssh/sshd_config /etc/ssh/sshd_config.d"]
        else:
            text = (f"SSH takes keys only: the app's file {SSHD_DROPIN} turns passwords and root logins off. If you "
                    "don't use SSH at all, it can be turned off too.")
            cmds = []
        steps.append(Step("SSH server (port 22)", text, options=opts, commands=cmds, done=in_place and not still))
    xrdp_effect = ("Anyone connected over RDP is disconnected at once, you included if you are using this machine "
                   "remotely now, and can't connect again until xrdp is started.")
    xrdp_blockers = ["You are using this machine over xrdp now: turning it off would end this session. Do it from "
                     "the machine itself."] if "xrdp" in remote_session(scan) else []
    for label, match, units, effect in (
            ("Remote desktop (xrdp, port 3389)", ports(3389) + procs("xrdp"), ("xrdp.service", "xrdp-sesman.service"),
             xrdp_effect),
            ("Windows file sharing (Samba)", ports(139, 445) + procs("smbd", "nmbd"), ("smbd.service", "nmbd.service"),
             "Folders you share from this machine are no longer reachable."),
            ("rpcbind (NFS)", ports(111) + procs("rpcbind"), ("rpcbind.socket", "rpcbind.service"),
             "Older (v3) NFS mounts need it."),
            ("Cockpit web console (port 9090)", ports(9090), ("cockpit.socket",), ""),
            ("Avahi (mDNS)", procs("avahi-daemon"), ("avahi-daemon.socket", "avahi-daemon.service"),
             "Printers and shares on the local network are no longer found automatically.")):
        if match:
            # Avahi masked: cups-browsed (on by default on Mint) wants it, and started it again at every boot
            acts = service_off(scan, *units, mask=units[0] == "avahi-daemon.socket")
            steps.append(Step(label, options=[option(check, f"Turn off {label.split(' (')[0]}", acts,
                                                     side_effects=[effect] if effect else [],
                                                     blockers=xrdp_blockers if "xrdp" in units[0] else [])]
                              if acts else [], text="" if acts else "Stop it, or uninstall it, if you don't use it."))
    if ports(5355):
        from ..network import resolved_announces, resolved_links
        links = resolved_links(scan.host)
        # Fedora's LLMNR=resolve: systemd-resolved asks other machines and answers nobody, yet listens on the port
        resolve_only = bool(links) and not resolved_announces(links, "llmnr") and any(
            s.get("llmnr") == "resolve" for n, s in links.items() if n != "Global")
        steps.append(Step("LLMNR (port 5355)", "systemd-resolved listens for Windows-style name queries from the whole "
                          "network. " + ("Here it only asks other machines (LLMNR=resolve) and answers no one, but "
                                         "the port is open on every network you join; turning LLMNR off closes it."
                                         if resolve_only else "It answers them, which announces this machine's name."),
                          options=[_llmnr_off(check, scan)]))
    if ports(631) or procs("cupsd"):
        steps.append(Step("CUPS printing (port 631)", "CUPS listens on the network, e.g. to share printers.",
                          commands=["sudo cupsctl --no-share-printers --no-remote-admin --no-remote-any"]))
    kde = sorted({s.port for s in listeners if 1714 <= s.port <= 1764})
    if kde:
        steps.append(Step(f"KDE Connect or GSConnect (port{'s' if len(kde) > 1 else ''} {', '.join(map(str, kde))})",
                          "KDE Connect, or GSConnect on GNOME, waits on the local network for paired phones, which can "
                          "send files, read notifications and, with its plugin on, run commands here. The check "
                          "net.kdeconnect deals with it: its guide shows which phones are paired, or turns it off."))
    known = {22, 3389, 139, 445, 111, 9090, 5355, 631}
    other_listeners = [s for s in listeners if s.port not in known and not 1714 <= s.port <= 1764
                       and s.process not in ("sshd", "xrdp", "smbd", "nmbd", "rpcbind", "avahi-daemon", "cupsd")]
    for s in other_listeners:
        steps.append(_other_service(scan, s))
    steps.append(_firewall_step(scan, listeners))
    return Guide(check.id, "Close services other machines can reach", "", steps)


@guide("net.bluetooth", can=lambda scan: bool(scan.host.runner.which("bluetoothctl")) or No(
    "The guide changes the adapter with bluetoothctl, which isn't installed (it comes with BlueZ)."), keys=("hide",))
def bluetooth(check, scan, outcome):
    from .._util import mentions_name, user_names
    r = scan.host.run("bluetoothctl", "show", timeout=5)
    show = dict(re.findall(r"^\s*(\w+):\s*(.*)$", r.stdout, re.M)) if r.ok else {}
    login, words = user_names(scan.host)
    acts, effects = [], []
    if show.get("Discoverable") == "yes":
        acts.append(BluetoothSet("discoverable", "off"))
        effects.append("New devices can't find this computer until you make it discoverable again while pairing.")
    if show.get("Alias") and mentions_name(show["Alias"], login, words):
        acts.append(BluetoothSet("alias", "Computer"))
        effects.append("Paired devices will show this computer as \"Computer\".")
    steps = [Step("Stop advertising this machine",
                  "A discoverable adapter answers anyone scanning nearby, and a name like yours ties it to you.",
                  options=[option(check, "Turn off discoverable mode and use a generic name", acts,
                                  side_effects=effects, recommended=True, key="hide")] if acts else [],
                  done=not acts)]
    if show.get("Powered") == "yes":
        steps.append(Step("Turn Bluetooth off when you don't use it",
                          "Even non-discoverable, a powered adapter can be tracked by its address. This is your call: "
                          "it disconnects whatever is connected now.",
                          options=[option(check, "Turn Bluetooth off now", [BluetoothSet("power", "off")], side_effects=[
                              "Connected Bluetooth devices (headphones, mouse, keyboard) disconnect at once.",
                              "The desktop's Bluetooth switch turns it back on; so does revert from History."])]))
    return Guide(check.id, "Make Bluetooth harder to track",
                 "Phones and shops track Bluetooth adapters that announce themselves.", steps)


@guide("net.docker_bypass")
def docker_bypass(check, scan, outcome):
    return Guide(check.id, "Keep container ports private",
                 "Docker writes its own firewall rules, so published ports are reachable even when ufw or "
                 "firewalld would block them.", [
                     Step("Publish on 127.0.0.1",
                          "In docker run or compose, write the port as 127.0.0.1:8080:80 instead of 8080:80, then "
                          "recreate the container.", commands=["docker compose up -d --force-recreate"]),
                     Step("Or filter in DOCKER-USER",
                          "Rules in the DOCKER-USER chain apply before Docker's own (ufw-docker sets this up for ufw). "
                          "The app can't read them (that needs administrator access, and what they block depends on "
                          "what they match), so this check keeps listing the ports: once your rules cover them, "
                          "accept the finding, with a note naming the rules."),
                 ])


FIREWALLD_CONF = "/etc/firewalld/firewalld.conf"


def firewalld_start(stops: tuple[str, ...] = ()) -> str:
    """The command that turns firewalld on. It starts with settings it can't load too, without any of the administrator's: not then, and not left on where only firewalld itself
    noticed (helper._firewalld_runs). `stops`: the units that systemd stops as it starts, which are started again then."""
    return ("sudo firewall-offline-cmd --check-config && sudo sh -c 'systemctl enable --now firewalld && firewall-cmd --state && exit; systemctl disable --now firewalld; "
            + "".join(f"systemctl start {u}; " for u in stops) + "systemctl is-active --quiet firewalld && echo \"firewalld is STILL ON, maybe without your settings: sudo systemctl stop firewalld\" || "
            "echo \"firewalld is off, now and at the next start: it did not start, or not with your settings. See above, and /var/log/firewalld.\"; exit 1'")
FIREWALLD_DIRS = ("/etc/firewalld", "/usr/lib/firewalld")      # the administrator's files first, then the package's


def _firewalld_file(scan, kind: str, name: str) -> tuple[bool, str | None]:
    """(could be read, the text) of a zone or service file of firewalld's: /etc/firewalld's copy where there is one,
    else the package's. Not read: /etc/firewalld is root's alone on Fedora (0750), and a copy there would win."""
    from ...host import Unreadable
    if not re.fullmatch(r"[\w.+-]+", name):
        return False, None
    for d in FIREWALLD_DIRS:
        try:
            text = scan.host.read_file(scan.host.sys_path(f"{d}/{kind}/{name}.xml"))
        except (Unreadable, OSError):
            return False, None
        if text is not None:
            return True, text
    return True, None


def _firewalld_all_of(root) -> list[str]:
    """Every port of the protocols a zone, a rule or a service names whole."""
    names = ((p.get("value") or "").strip().lower() for p in root.findall("protocol"))
    return [f"{ALL_OF}{ {'6': 'tcp', '17': 'udp'}.get(x, x)}" for x in names]


def _firewalld_to(service, r: RemoteAccess | None, may: bool) -> bool:
    """Whether a service is for what comes to the address of this computer's that a connection came to: one with a destination lets in (or turns away) nothing at another, nor
    over the version of IP it names none for (the review of 43020bf, 3). `may`: the answer where that can't be told."""
    named: dict[str, str] = {}
    for d in service.iter("destination"):
        for version in ("ipv4", "ipv6"):
            if at := d.get(version):
                named.setdefault(version, at)               # (firewalld keeps the first)
    if not named:
        return True
    if r is None or not r.server:
        return may
    try:
        here = ip_address(r.server)
        return f"ipv{here.version}" in named and here in ip_network(named[f"ipv{here.version}"], strict=False)
    except ValueError:
        return may


def _firewalld_service_ports(scan, name: str, seen: set, sure: bool = False, r: RemoteAccess | None = None, may: bool = False) -> list[str] | None:
    """The ports of a service, with those it includes, each by its own destination (_firewalld_to: `r`, `may`); None where one can't be read, or isn't there: which it had
    isn't known. `sure`: none of one that isn't there, as it is once it has been made (_Firewalld.gone)."""
    import xml.etree.ElementTree as ET
    ok, text = _firewalld_file(scan, "services", name)
    if text is None or name in seen:
        return [] if ok and (sure or name in seen) else None
    seen.add(name)
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    # (a `source-port`: for whoever comes from that one, which can be anybody)
    out = [f"{p.get('port')}/{p.get('protocol')}" for p in root.iter("port")] + _firewalld_all_of(root) + (
        [f"{ALL_OF}{p.get('protocol')}" for p in root.iter("source-port")] if may else []) if _firewalld_to(root, r, may) else []
    for inc in root.iter("include"):
        more = _firewalld_service_ports(scan, inc.get("service") or "", seen, sure, r, may)
        if more is None:
            return None
        out += more
    return out


def firewalld_default_zone(scan) -> tuple[str | None, list[str] | None]:
    """(the default zone, what it lets in as port/proto ranges, ["*"] for every port) from firewalld's files, as it
    would start; (zone or None, None) when that can't be read (firewalld's settings are root's alone on Fedora)."""
    from ...host import Unreadable
    try:
        conf = scan.host.read_file(scan.host.sys_path(FIREWALLD_CONF))
    except (Unreadable, OSError):
        return None, None
    m = re.search(r"^\s*DefaultZone\s*=\s*(\S+)\s*$", conf or "", re.M)
    zone = m.group(1) if m else "public"                  # firewalld's own default
    return zone, _firewalld_zone(scan, zone)


def _firewalld_zone(scan, zone: str, r: RemoteAccess | None = None, may: bool = False) -> list[str] | None:
    """What a zone lets in (firewalld_default_zone), None where that can't be read, or is in a folder's files (which its own file has no part in). For `r`, what it lets in at
    the address that one came to, too; with `may`, at any of this computer's."""
    import xml.etree.ElementTree as ET
    if _zone_in_folder(scan, zone):
        return None
    ok, text = _firewalld_file(scan, "zones", zone)
    if not ok or text is None:
        return None
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    return ["*"] if (root.get("target") or "").upper() == "ACCEPT" else _firewalld_ports(scan, root, True, r, may)


class Elsewhere(NamedTuple):
    """What a connection can meet with firewalld on, other than what the default zone lets in."""
    kind: str                       # "zone", "policy", "out" (one for what goes out), "direct", "folder" (a zone put together from several files), or "" for settings that couldn't be read
    name: str
    why: str
    turns: bool = False             # it has rules that turn some away: they are asked before the ports it lets in
    whose: tuple[RemoteAccess, ...] = ()        # the connections it can be for
    sent: tuple[str, ...] = ()                  # what takes out where it sends some of them on to, which no rule lets in: "" for one of its rules
    to_all: bool = False                        # a zone of network cards alone that keeps nobody out, nor a VPN's own port to some: that can be let in there for everyone
    here: bool = False                          # only this computer's own containers and virtual machines come by it


def _firewalld_among(address: str, r: RemoteAccess) -> bool | None:
    """Whether who is connected is among these addresses; None where that can't be told."""
    try:
        return ip_address(r.client.partition("%")[0]) in ip_network(address, strict=False) if r.client else None
    except ValueError:
        return None


def _firewalld_by_source(root, r: RemoteAccess) -> bool | None:
    """Whether a zone is a connection's by the addresses it is for: those are asked before the zone of its network card. (None for a MAC address, or a list kept elsewhere)"""
    each = [_firewalld_among(x.get("address"), r) if x.get("address") else None for x in root.findall("source")]
    return True if True in each else None if None in each else False


def _firewalld_from(rule, r: RemoteAccess) -> bool | None:
    """Whether a rule is for who is connected: not one for another address or version of IP."""
    is_so: bool | None = True
    if rule.get("family"):
        if r.client and (rule.get("family") == "ipv6") is not (":" in r.client):
            return False
        is_so = True if r.client else None
    for source in rule.findall("source"):
        inside = _firewalld_among(source.get("address") or "", r)
        if inside is ((source.get("invert") or "").lower() in ("true", "yes")):
            return False
        is_so = None if inside is None else is_so
    return is_so


ALL_OF = "0-65535/"


def _firewalld_ports(scan, root, sure: bool = False, r: RemoteAccess | None = None, may: bool = False) -> list[str] | None:
    """The ports a zone or a rule names, by its services too; None where one of those can't be read, or isn't there (`sure`: only those that are sure to be let in, without
    what a service that isn't there had). Every one of a protocol it names (ALL_OF). A service for some of this computer's addresses alone counts for a connection
    (`r`) that came to one of those, and with `may` where that isn't known."""
    out = [f"{p.get('port')}/{p.get('protocol')}" for p in root.findall("port")] + _firewalld_all_of(root)
    for service in root.findall("service"):
        ports = _firewalld_service_ports(scan, service.get("name") or "", set(), sure, r, may)
        if ports is None:
            return None
        out += ports
    return out


def _firewalld_lets(scan, root, port: str, r: RemoteAccess | None, whole: bool = True, often: bool = True) -> bool:
    """Whether a zone is sure to let this port in for a connection, by its rules for some addresses too; for `r` None, whether it does for anyone, or may. `whole`: by letting
    in whatever the port, too. `often`: however many there are (a rule can let in so many a minute)."""
    def covered(ports: list[str]) -> bool:
        return _covered(port, [x for x in ports if whole or not x.startswith(ALL_OF)])
    if whole and (root.get("target") or "").upper() == "ACCEPT" or covered(_firewalld_ports(scan, root, True, r, r is None) or []):
        return True
    for rule in root.findall("rule"):
        accept, named = rule.find("accept"), {x.tag for x in rule}
        if accept is None or r is not None and (often and accept.find("limit") is not None or not _firewalld_from(rule, r)) \
                or not named <= {"source", "port", "service", "protocol", "accept", "log", "nflog", "audit", *(("destination", "source-port") if r is None else ())}:
            continue
        ports = _firewalld_ports(scan, rule, False, r, r is None)
        if whole if not named & {"port", "service", "protocol"} else r is None if ports is None else covered(ports):
            return True
    return False


def _firewalld_may(scan, root, port: str, whole: bool) -> bool:
    """Whether a zone or policy that is for some lets this port in for any of those, or may: by a service that can't be read or isn't there, too, or the other end's port."""
    return _firewalld_ports(scan, root) is None or whole and any(port.endswith(f"/{x.get('protocol')}") for x in root.findall("source-port")) or _firewalld_lets(scan, root, port, None, whole)


def _firewalld_sent(root, r: RemoteAccess) -> list[tuple[str, str]]:
    """Where a zone or policy sends a connection's port on to another place, or port: what is on that one isn't what answers any more, whatever lets it in (as firewalld
    2.5 does it). (the port, what takes that out: --remove-forward-port, or "" for a rule)."""
    out = []
    for f, rule in [(f, None) for f in root.findall("forward-port")] + [(f, x) for x in root.iter("rule") for f in x.findall("forward-port")]:
        port, proto, to_port, to = (f.get(k) or "" for k in ("port", "protocol", "to-port", "to-addr"))
        # (one that isn't in a rule is for IPv4, but where it goes to an address of IPv6)
        if (_firewalld_from(rule, r) is not False if rule is not None else not r.client or (":" in r.client) is (":" in to)):
            out += [(p, f"--remove-forward-port=port={port}:proto={proto}" + (f":toport={to_port}" if to_port else "") + (f":toaddr={to}" if to else "") if rule is None else "")
                    for p in r.ports if _covered(p, [f"{port}/{proto}"])]
    return out


def _firewalld_turned(scan, rule, r: RemoteAccess) -> bool:
    """Whether a rule that turns some away can be for a connection: not one for another address, port or version of IP."""
    if rule.find("reject") is None and rule.find("drop") is None or rule.find("icmp-type") is not None or _firewalld_from(rule, r) is False:
        return False
    if any(x.get("value") in ("icmp", "ipv6-icmp", "igmp", "esp", "ah", "gre", "sctp") for x in rule.findall("protocol")):
        return False
    ports = _firewalld_ports(scan, rule, False, r, True)
    return ports is None or not ports and rule.find("service") is None or any(_covered(p, ports) for p in r.ports)


class _Firewalld(NamedTuple):
    """What firewalld on would do with the connections there are now."""
    missing: list[str]                          # the ports the default zone doesn't let in, for those that come by it
    limited: dict[str, list[tuple[str, str]]]   # ... and those among them that are let in for some, by which zones and policies (_firewalld_some)
    others: list[Elsewhere]
    left: dict[str, list[tuple[str, str]]]      # those let in for some that nobody is known to use: not in `missing`
    # what it can't load its settings for: it starts all the same, with those it came with, and leaves out every one of the administrator's (2.5)
    gone: dict[str, str]                        # the services its zones and policies name that aren't there, and which does
    broken: list[str]                           # its files that aren't right


def _firewalld_some(scan, default: str, zones: dict[str, Any], policies: dict[str, Any], named: set[str], port: str, vpn: bool) -> list[tuple[str, str]]:
    """The zones and policies that let a port in for some, the default zone's own rules too: opened there, it would be open to all. One that lets some in whatever the port
    (trusted, a policy that accepts) says nothing of this one where it is about this computer's own containers and virtual machines (docker0), or what is let through
    to another place; nor of a VPN's own port (`vpn`), as what is let in from inside a VPN isn't what brings it here. `named`: the zones of NetworkManager's
    connections (_nm_named)."""
    from ...network import HOST_ONLY_IFACES
    cards = {name: [x.get("name") or "" for x in root.findall("interface")] for name, root in zones.items()}
    from_outside = {name for name, root in zones.items() if root.find("source") is not None or any(not HOST_ONLY_IFACES.match(x) for x in cards[name])} | named
    out = []
    for name in dict.fromkeys([default, *(x for x in zones if x in from_outside or cards[x]), *sorted(named)]):
        whole, lets = not vpn and (name == default or name in from_outside), _firewalld_zone(scan, name, None, True) or []
        # (the default one's own ports are for everyone: only its rules are for some)
        if _covered(port, [x for x in lets if whole or x != "*" and not x.startswith(ALL_OF)]) or name in zones and (
                _firewalld_lets(scan, zones[name], port, None, whole) if name == default else _firewalld_may(scan, zones[name], port, whole)):
            out.append(("zone", name))
    for name, root in policies.items():
        into, whose = ({e.get("name") or "" for e in root.findall(x)} for x in ("egress-zone", "ingress-zone"))
        inside = {"docker", "libvirt", "libvirt-routed", *(x for x in zones if cards[x] and x not in from_outside)}
        if "HOST" in into and _firewalld_may(scan, root, port, not vpn and not whose <= inside):
            out.append(("policy", name))
    return out


def _nm_named(host) -> set[str]:
    """The zones NetworkManager's saved connections are given, but for those of containers and virtual machines here."""
    from ...nm import nm_saved
    from ...network import HOST_ONLY_IFACES
    saved = nm_saved(host, None, "connection.zone")
    return {v["connection.zone"] for _, v in saved.read if not HOST_ONLY_IFACES.match(v.get("connection.id") or "")} - {""} if saved else set()


def _firewalld_now(scan, default: str, lets: list[str] | None, remote: list[RemoteAccess], relay: bool) -> _Firewalld:
    """What the connections there are now (_in_use) would meet: the zone each comes by, by who is connected before by the network card, in firewalld's files
    or NetworkManager's connections, and the default one where that isn't known or there is none; whether that one lets it in; and a rule of the administrator's that
    turns some away, in that zone, for what comes in to this computer from any (or goes out from it, for a `relay`), or beside them all (the review of 90f51be, 7).
    What is known to be for others alone isn't counted: neither a zone's own rules, nor that it doesn't let a port in (nobody comes by it, and SSH was let in there
    for everyone, that was kept to the home network). `lets`: what the default zone lets in, None where that can't be read."""
    import xml.etree.ElementTree as ET
    from ...host import Unreadable
    from ...network import HOST_ONLY_IFACES
    from .._util import sys_children
    now = [x for x in _in_use(remote) if x.ports]
    out: list[Elsewhere] = []
    policies: dict[str, Any] = {}
    zones: dict[str, Any] = {}
    direct: str | None = ""
    apart: set[str] = set()                                # (the zones that are a folder)
    services: dict[str, str] = {}                          # (those named, and which zone or policy does)
    gone: dict[str, str] = {}
    broken: list[str] = []
    try:
        direct = scan.host.read_file(scan.host.sys_path("/etc/firewalld/direct.xml"))
        for kind, roots in (("policies", policies), ("zones", zones)):
            for at in sys_children(scan.host, f"/etc/firewalld/{kind}") if remote else []:
                name = at.stem
                if at.suffix != ".xml":
                    # (zones/public/web.xml: all of a folder's are one zone, in place of public.xml and of firewalld's own)
                    if kind == "zones" and _zone_in_folder(scan, at.name):
                        apart.add(at.name)
                        if now or relay or at.name == default:
                            out.append(Elsewhere("folder", at.name, f"its zone {at.name} is put together from the files in /etc/firewalld/zones/{at.name}, which weren't looked at", True))
                    continue
                if not _named_right(name):
                    broken.append(f"{at.name} in /etc/firewalld/{kind} ({ITS_NAME})")
                    continue
                ok, text = (True, "") if _is_no_file(at) else _firewalld_file(scan, kind, name)
                try:
                    if not ok:
                        raise ET.ParseError
                    roots[name] = ET.fromstring(text or "")
                    services.update({s.get("name") or "": f"its {'policy' if kind == 'policies' else 'zone'} {name}" for s in roots[name].iter("service")})
                except ET.ParseError:
                    broken += [f"{name}.xml in /etc/firewalld/{kind}"] if ok else []
                    if now or relay:
                        out.append(Elsewhere("policy" if kind == "policies" else "zone", name, f"{name}.xml in /etc/firewalld/{kind} couldn't be read", True, tuple(now)))
        files = {p.stem: p for p in sys_children(scan.host, "/etc/firewalld/services") if p.suffix == ".xml"} if remote else {}
        looked = [*services, *sorted(files)] if remote else []
        for i, name in enumerate(looked):                   # (which grows by those a service includes)
            if name in looked[:i]:
                continue
            ok, text = _firewalld_file(scan, "services", name)
            if name in files and not _named_right(name):
                broken.append(f"{name}.xml in /etc/firewalld/services ({ITS_NAME})")
            elif name in files and _is_no_file(files[name]):
                broken.append(f"the file of its service {name}")
            elif text is None:
                gone.update({name: services[name]} if ok else {})
            else:
                try:
                    for inc in ET.fromstring(text).iter("include"):
                        services.setdefault(inc.get("service") or "", f"its service {name}")
                        looked.append(inc.get("service") or "")
                except ET.ParseError:
                    broken.append(f"the file of its service {name}")
    except (Unreadable, OSError) as e:
        out = [Elsewhere("", "", "its settings in /etc/firewalld, which can have more zones and rules, " + ("can only be read as administrator" if isinstance(e, Unreadable) else "couldn't be read"))] \
            if now or relay else []
        policies, zones, direct = {}, {}, ""
    zones = {name: root for name, root in zones.items() if name not in apart}
    # (2.0 on, a zone of a network card's can be asked before one of an address)
    by_priority = any((root.get("ingress-priority") or "0") != "0" for root in zones.values())
    ways: dict[RemoteAccess, set[str]] = {}
    whom: dict[str, str] = {}
    unsure = False
    for r in now:
        by_source = {name: is_so for name, root in zones.items() if (is_so := _firewalld_by_source(root, r)) is not False}
        cards: set[str] = set()
        if True not in by_source.values() or by_priority:
            named, whole, its_own = _nm_zones(scan.host, {r.card} if r.card else set())
            by_file = {name for name, root in zones.items() if any(not r.card or (r.card.startswith(n[:-1]) if n.endswith("+") else r.card == n)
                                                                   for n in (x.get("name") or "" for x in root.findall("interface")))}
            for name in sorted(named - {""}):
                whom.setdefault(name, "the NetworkManager connection it comes by" if its_own else "some of NetworkManager's connections")
            unsure = unsure or not whole
            # (NetworkManager has its own say of its connections' zones. Without it the files do)
            cards = {x or default for x in named} if its_own and whole and "" not in named else \
                by_file if r.card and by_file and not its_own and not named and "NetworkManager" not in processes(scan.host) else {x or default for x in named} | by_file | {default}
        ways[r] = {*by_source, *cards}

    def lets_in(name: str, r: RemoteAccess, port: str) -> bool:
        kept = lets if name == default and lets is None else _firewalld_zone(scan, name, r)
        return kept is not None and _covered(port, kept) or name in zones and _firewalld_lets(scan, zones[name], port, r, often=r in ways)

    def to_all(name: str, those: list[RemoteAccess]) -> bool:
        """Whether a zone keeps nobody out by itself, by address or altogether (drop, block), and those VPNs' ports to nobody."""
        import contextlib
        root = zones.get(name)
        if root is None:                                    # (one of firewalld's own)
            with contextlib.suppress(ET.ParseError):
                root = ET.fromstring(_firewalld_file(scan, "zones", name)[1] or "")
        return root is not None and _firewalld_ports(scan, root) is not None and root.find("source") is None and (root.get("target") or "default").lower() in ("default", "accept") and not any(
            _firewalld_lets(scan, root, p, None, False) for r in those if r.name == "wireguard" for p in r.ports)

    def only_here(root) -> bool:
        cards = [x.get("name") or "" for x in root.findall("interface")]
        return bool(cards) and root.find("source") is None and all(map(HOST_ONLY_IFACES.match, cards))

    def met(root, on: list[RemoteAccess]) -> tuple[tuple[RemoteAccess, ...], tuple[str, ...], str]:
        """Which of these one of its rules turns away, and what takes out where it sends some on to."""
        sent = [(port, how) for r in on for port, how in _firewalld_sent(root, r)]
        return tuple(r for r in on if any(_firewalld_turned(scan, x, r) for x in root.iter("rule"))), tuple(dict.fromkeys(how for _, how in sent)), \
            f"sends {', '.join(dict.fromkeys(port for port, _ in sent))} on to another place"
    for name, root in policies.items():
        into, from_here = ({e.get("name") or "" for e in root.findall(x)} for x in ("egress-zone", "ingress-zone"))
        away = (root.get("target") or "").upper() in ("DROP", "REJECT")
        on = [r for r in now if unsure or from_here & {"ANY", *ways[r]}]
        turned, sent, sends = met(root, on)
        mine = (tuple(on) if away else turned) if "HOST" in into else ()        # (ANY is every zone, and not this computer)
        if sent or mine:
            out.append(Elsewhere("policy", name, f"its policy {name} " + " and ".join(["turns some connections away"] * bool(mine) + [sends] * bool(sent)), bool(mine), mine, sent))
        elif relay and "HOST" in from_here and (away or any(x.find("reject") is not None or x.find("drop") is not None for x in root.iter("rule"))):
            out.append(Elsewhere("out", name, f"its policy {name} turns away some of what this computer connects to", True))
    if _firewalld_direct(direct or ""):
        out.append(Elsewhere("direct", "", "its direct rules (/etc/firewalld/direct.xml) turn some connections away, or send them on to another place", True))
    if unsure:
        out.append(Elsewhere("", "", "the zone of one of NetworkManager's connections couldn't be read"))
    for name in dict.fromkeys(x for x in [default, *zones, *sorted(whom)] if x not in apart):
        on = [r for r in now if name in ways[r]]
        turned, sent, sends = met(zones[name], on) if name in zones else ((), (), "")
        closed = [r for r in on if not all(lets_in(name, r, p) for p in r.ports)] if name != default else []
        if name == default and (turned or sent):
            out.append(Elsewhere("zone", name, f"the zone {name} " + " and ".join(["has rules that turn some connections away"] * bool(turned) + [sends] * bool(sent)),
                                 bool(turned), turned, sent))
        elif turned or sent or closed:
            out.append(Elsewhere("zone", name, f"the zone {name} is for {whom.get(name, 'some networks, addresses or network cards')}" + (
                ", and has rules that turn some connections away" if turned else "") + (f", and {sends}" if sent else "") + (
                "" if turned or not closed else ", and what it lets in couldn't be read" if _firewalld_zone(scan, name) is None else ", and doesn't let that in"),
                bool(turned), tuple(r for r in on if r in turned or r in closed), sent, to_all(name, closed), name not in whom and name in zones and only_here(zones[name])))
    missing: dict[str, bool] = {}                           # and whether one there is now needs it. (One that isn't known to be used by anyone is let in for those
    for r in remote:                                        # the administrator lets in, which is said: SSH's too, for what is only taken to come through it)
        for p in r.ports:
            if default in ways.get(r, {default}) and not lets_in(default, r, p):
                missing[p] = missing.get(p, False) or r in ways
    vpns = {p for r in remote if r.name == "wireguard" for p in r.ports}
    from_nm = _nm_named(scan.host) if missing else set()
    limited = {p: some for p in missing if (some := _firewalld_some(scan, default, zones, policies, from_nm, p, p in vpns))}
    return _Firewalld([p for p, used in missing.items() if used or p not in limited], {p: some for p, some in limited.items() if missing[p]}, out,
                      {p: some for p, some in limited.items() if not missing[p]}, gone, broken)


ITS_NAME = "its name: firewalld takes letters, digits, - and _ alone"


def _named_right(name: str) -> bool:
    """Whether firewalld takes a file of such a name (its check_name): a copy called "public copy.xml" is one more that it can't load its settings for."""
    return all(c.isalnum() or c in "_-" for c in name)


def _zone_in_folder(scan, name: str) -> bool:
    """Whether a zone is a folder of files beside firewalld's (zones/public/web.xml), in place of public.xml: one with some in it, or that can't be looked into."""
    import errno
    from ...host import Unreadable
    from .._util import sys_children
    try:
        if not any(p.name == name for p in sys_children(scan.host, "/etc/firewalld/zones")):
            return False
    except (Unreadable, OSError):                           # (none of them can be read: said of them all)
        return False
    try:
        return any(p.suffix == ".xml" for p in sys_children(scan.host, f"/etc/firewalld/zones/{name}"))
    except Unreadable:
        return True
    except OSError as e:
        return e.errno != errno.ELOOP                       # (a link to itself is nothing to firewalld)


def _is_no_file(path) -> bool:
    """Whether what is called so is a folder, or a link that leads to nothing or to itself: firewalld can't load that."""
    import errno
    import stat
    try:
        return stat.S_ISDIR(path.stat().st_mode)
    except OSError as e:
        return e.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP)


class StillSo:
    """What turning a firewall on was offered on: who is connected and through what, and what its rules and settings do with that (`about`). Asked again right before it is
    started (RootChange.still), of the computer as it is then: a plan is kept for a quarter of an hour, and one that let SSH in when it was shown started firewalld once the zone
    let nothing in any more (the review of 43020bf, 1)."""

    def __init__(self, check, scan, about: tuple):
        self.check, self.scan, self.about = check, scan, about

    def __call__(self, host) -> str:
        from ...context import detect_exposed_services
        heard: list = []
        known = detect_exposed_services(host, heard).value is not None
        scan = replace(self.scan, host=host, context=replace(self.scan.context, listeners=heard if known else None))
        now = next((o.plan for s in firewall_off(self.check, scan, None).steps for o in s.options
                    if isinstance(a := o.plan.actions[0], RootChange) and isinstance(a.still, StillSo)), None)
        if now is None:
            return "How this computer's firewall is set up has changed since this was shown."
        if now.blockers:
            return "What was shown isn't so any more. " + " ".join(now.blockers)
        return "" if now.actions[0].still.about == self.about else \
            "What this computer is used through from elsewhere, or what the firewall does with that, has changed since this was shown."


def _firewalld_direct(text: str) -> bool:
    """Whether one of the direct rules turns some away, or sends them on: any it goes to but what lets on, leaves it to the next, or is a chain there."""
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    chains = {*re.findall(r"""\bchain\s*=\s*["']([^"']+)""", text), *re.findall(r"(?:-N|--new-chain)\s+([^\s<]+)", text)}
    return any(x not in chains and x not in ("ACCEPT", "RETURN", "CONTINUE") and not helper.UFW_GOES_ON.fullmatch(x)
               for x in re.findall(r"(?:^|[\s>])(?:-j|--jump|-g|--goto)[ =]*([^\s<]+)", text))


def _nm_zones(host, cards: set[str]) -> tuple[set[str], bool, bool]:
    """The zones NetworkManager's connections are given ("" for none), of any kind (a bridge, WireGuard), whether all could be read, and whether these are only those in
    use on `cards` now, as they are where that is known: a café's Wi-Fi in the zone drop has nothing to do with who is connected by cable."""
    from ...nm import nm_saved
    saved = nm_saved(host, None, "connection.zone")
    if saved is None:                                       # (without NetworkManager there are none)
        return set(), "NetworkManager" not in processes(host), False
    active = host.run("nmcli", "-t", "-f", "UUID,TYPE,DEVICE", "connection", "show", "--active") if cards else None
    now = {u: (kind, card) for u, kind, card in (x.split(":") for x in active.stdout.splitlines() if x.count(":") == 2)} if active and active.ok else {}
    mine = {u for u, (kind, card) in now.items() if card in cards and kind != "vpn"}
    if any(kind == "tun" for u, (kind, _) in now.items() if u in mine):                     # (a VPN's: its zone is the one of the connection beside it, listed with the card below)
        mine |= {u for u, (kind, _) in now.items() if kind == "vpn"}
    if mine and cards <= {card for _, card in now.values()}:
        read = [v["connection.zone"] for u, v in saved.read if u in mine]
        return {*read}, len(read) == len(mine), True
    return {v["connection.zone"] for _, v in saved.read}, not saved.unread, False


def _covered(need: str, lets: list[str]) -> bool:
    if lets == ["*"]:
        return True
    numbers, proto = need.split("/")
    lo, _, hi = numbers.partition("-")
    for spec in lets:
        try:
            n, p = spec.split("/")
            a, _, b = n.partition("-")
            if p == proto and int(a) <= int(lo) and int(hi or lo) <= int(b or a):
                return True
        except ValueError:
            continue
    return False


class ByVpn(NamedTuple):
    """What remote access here needs where it may come through a VPN or tunnel that others connect to this computer for."""
    needs: list[RemoteAccess] = []              # WireGuard's own ports
    unsure: str = ""                            # said where not every one's is known
    this_session: bool = False                  # ... and this session is known to have come in by one


def _by_vpn(host, remote: list[RemoteAccess], listeners: list, services: list, addresses: dict[str, str] | None, docker: set | None) -> ByVpn:
    """A firewall that lets in SSH's port alone cuts a session through such a VPN: at once, or once it has been quiet. WireGuard's port is told by
    its usual number alone, and which of two has it by nothing: known only where there are as many as WireGuard's interfaces, but for what containers
    publish (`docker`; None where that couldn't be listed): one of those isn't this computer's own."""
    tunnels = {t: wireguard for t, wireguard in net.tunnel_links(host, addresses).items() if not TAILSCALE.match(t)}
    ways = {r.link for r in remote if r.ports}
    through = [t for t in tunnels if ways & {"", t}]
    ports = [s for s in services if net.silent(s) == "WireGuard" and by_containers(docker or set(), listeners, s, addresses)[1]] if through else []
    needs = [RemoteAccess("wireguard", "WireGuard, which it may come through", tuple(f"{s.port}/{s.proto}" for s in ports),
                          families=frozenset().union(*(net.families(listeners, s, addresses) for s in ports)))] if ports else []
    known = not through or docker is not None and all(tunnels[t] for t in through) and len(ports) >= sum(tunnels.values())
    # (IPsec has no interface where it goes by the kernel's policies: its port is where others connect for it)
    ipsec = ["IPsec"] if ways and any(s.proto == "udp" and s.port == 4500 for s in services) else []
    # one whose other end is this computer: what it came in by takes connections at a port of its own (sslh at 443, a program's VPN)
    itself = " and ".join(r.label for r in remote if r.itself)
    inside = (f"{itself} is used from this computer itself, by way of another program: if that one takes connections at a port that isn't let in, the "
              "connection is cut.") if itself else ""
    if known and not ipsec:
        return ByVpn(needs, inside, bool(inside))
    return ByVpn(needs, f"{inside + ' ' if inside else ''}One that comes through a VPN ({', '.join([*([] if known else through), *ipsec])}) can be cut off where others connect to this "
                        "computer for that VPN: let its port in too, then.", bool(inside) or any(r.session and r.link in tunnels for r in remote))


def _in_use(remote: list[RemoteAccess]) -> list[RemoteAccess]:
    """What others use this machine through now, from elsewhere: not a server nobody is known to use (remote_session). Nor one that is only taken to come through SSH, where
    it is known who is connected by that: somebody else there would be somebody nobody knows of, for whom SSH was opened to all. That those aren't let in is said (`left`, _aside)."""
    ssh = {p for r in remote if r.name == "ssh" and r.client and not r.itself for p in r.ports}
    now = [r for r in remote if not r.itself and (r.session or r.name not in ("xrdp", "wireguard")) and not (r.taken and not r.session and not r.relay and {*r.ports} <= ssh)]
    return now + [r for r in remote if r.name == "wireguard" and any(x.ports for x in now)]


def _aside(remote: list[RemoteAccess]) -> list[RemoteAccess]:
    """What is taken to come through SSH and isn't counted (_in_use)."""
    now = _in_use(remote)
    return [r for r in remote if r.taken and r not in now and not r.itself]


ALONE = "at some of this computer's addresses alone"


def _firewalld_remote(scan, remote, stops: tuple[str, ...] = ()) -> tuple[list[str], list[str], list[str]]:
    """(blockers, commands, what else to know) for turning firewalld on while this machine is used from another one: refused unless its
    default zone lets in what that remote access needs, and nothing else it may meet turns it away, with the commands that let it in first and then start it
    (firewall-offline-cmd, which changes firewalld's settings while it isn't running): one command, so that it isn't started where a step before that fails."""
    if not remote:
        return [], [], []
    keep = list(dict.fromkeys(p for r in remote for p in r.ports))
    unknown = [r.label for r in remote if r.unknown]
    zone, lets = firewalld_default_zone(scan)
    relays = [r.label for r in _in_use(remote) if r.relay]
    missing, limited, others, left, gone, broken = _firewalld_now(scan, zone or "", lets, remote, bool(relays))
    # (what firewall-offline-cmd lets in there goes to a file beside the folder, which firewalld doesn't use: the command turned it on, and SSH was cut)
    if folder := any(o.kind == "folder" and o.name == zone for o in others):
        missing, limited, left = [], {}, {}
    offline = ["sudo", "firewall-offline-cmd"]

    def by(some: list[tuple[str, str]]) -> str:
        return " and ".join(f"its {kind} {name}" for kind, name in some)

    def whom(p: str, some: list[tuple[str, str]]) -> str:
        """For some: or by a service that is for some of this computer's own addresses alone (_firewalld_to)."""
        at_some = [name for kind, name in some if kind == "zone" and _covered(p, _firewalld_zone(scan, name, None, True) or []) and not _covered(p, _firewalld_zone(scan, name) or [])]
        return ALONE if len(at_some) == len(some) else "for some alone"

    def others_than(p: str, some: list[tuple[str, str]]) -> str:
        return "connects to another one" if whom(p, some) == ALONE else "isn't among those"
    # (nobody is known to be connected there now, and somebody can be)
    know = [f"{p} ({' and '.join(r.label for r in remote if p in r.ports)}) is let in {whom(p, some)}, by {by(some)}, and stays so: who {others_than(p, some)} can't connect there any more. "
            f"To let it in for everyone: {shell([*offline, f'--add-port={p}'])}" for p, some in left.items()]
    # (who comes through SSH from elsewhere can meet more than whoever is connected now)
    if aside := _aside(remote):
        meets = _firewalld_now(scan, zone or "", lets, [replace(r, taken=False, session=True) for r in aside], False).others
        if whys := [o.why for o in meets if not o.here and (o.kind, o.name) not in {(x.kind, x.name) for x in others}]:
            know.append(f"Somebody who uses {' or '.join(r.label for r in aside)} from another address than yours can be kept out: {'; '.join(whys)}.")
    if not (missing or unknown or others or gone or broken):
        return [], [], know
    used = remote_ports_text(remote) or " and ".join(unknown or relays)
    if unknown:
        why = (f"This machine is being used remotely through {' and '.join(unknown)}, and the port it takes connections "
               "on couldn't be found")
    elif lets is None and keep and not folder:
        # (its files are root's alone on Fedora; else one is broken, or isn't there)
        there = zone is not None and _firewalld_file(scan, "zones", zone)[0]
        why = f"This machine is being used remotely ({used}), and " + (
            f"what firewalld's default zone, {zone}, lets in couldn't be read (its file, or that of a service it names, is broken, isn't there or is the administrator's alone to read)" if there else
            "firewalld's settings, which say what its default zone lets in, can only be read as administrator")
    elif missing:
        why = (f"This machine is being used remotely ({used}), and firewalld's default zone, {zone}, doesn't let "
               f"{', '.join(missing)} in")
    else:
        why = f"This machine is being used remotely ({used})"
    beside = [*(f"{p} is let in {whom(p, some)}, by {by(some)}" for p, some in limited.items()), *(o.why for o in others if o.kind or not (lets is None and keep))]
    why += f"; {'and ' if why.endswith(')') else ''}{'; '.join(beside)}" if beside else ""
    # let in for that address alone where a rule or a zone keeps it to some: a port let in there would be for everyone. (A VPN's own port is for whoever comes from
    # anywhere: let in for all in a zone that has nothing against it)
    def by_address(o: Elsewhere, r: RemoteAccess) -> bool:
        return r.name != "wireguard" or not o.to_all or o.turns or any(p in limited for p in r.ports)
    all_in = [(o.name, p) for o in others for r in o.whose if not by_address(o, r) for p in r.ports]
    alone = [("zone", zone or "", r, p) for p in limited for r in _in_use(remote) if p in r.ports]
    before = {r for _, _, r, _ in alone} | {r for o in others if o.kind in ("zone", "policy") for r in o.whose if by_address(o, r)}
    # (what the default zone gets by --add-port is for everyone as well. Where it can't be read that is said below)
    for_all = list(dict.fromkeys([p for _, p in all_in] + ([p for p in missing if p not in limited] + ["PORT/tcp"] * bool(unknown) if lets is not None else [])))
    whose = ", a VPN's own," if not unknown and all(r.name == "wireguard" for r in remote if {*r.ports} & {*for_all}) else ""
    helpless = [o for o in others if o.kind in ("direct", "out")]
    blockers = [why + ": starting firewalld could cut that connection off. " + (
        "The commands below show those, and let the address you connect from in there"
        + (" (put it in place of ADDRESS, with ipv6 for ipv4 if it is one of those" + ("; for WireGuard, the one its packets come from, outside the VPN" if any(r.name == "wireguard" for r in before)
           else "") + ")" if any(not r.client for r in before) else "")
        + (", and no other: once yours is another one, you aren't let in" if alone else "")
        + (f"; {' and '.join(for_all)}{whose} {'is' if len(for_all) == 1 else 'are'} let in for everyone" + " but those such a rule turns away" * any(o.turns for o in others) if for_all else "")
        + (". A rule you don't need can be taken out instead (--remove-rich-rule)" if any(o.turns and o.whose for o in others) else "") + ". Start firewalld with the last one, or from the machine itself."
        if before else "Look first with the commands below whether what you are connected by is among what they show, then start firewalld with the last one (or from the machine itself)."
        if others and not missing and (folder or not unknown) and not all_in else
        "Let it in first with the commands below, then start firewalld with them (or from the machine itself).")
        + (f" That doesn't help against {' and '.join('its direct rules, which it asks first' if o.kind == 'direct' else f'its policy {o.name}, for what goes out' for o in helpless)}: look at "
           "those before that with the commands below, and take out what is about yours." if helpless and (before or missing or unknown) else "")
        # (no rule for it helps: another place than the one it came to answers)
        + (" What is sent on to another place can't be let in. The last command takes that out first (--remove-forward-port), and the port is then this computer's own again, "
           "for everyone its settings let in: to keep it sent on, start firewalld from the machine itself."
           if any(x for o in others for x in o.sent) else "")
        + (" What is let in by --add-port is let in for everyone: where one of your own rules or zones keeps it to some, leave that part out, and see that you are among those."
           if lets is None and [p for p in missing if p not in limited] else "")
        + (" A rule that sends it on to another place has to be taken out first (--remove-rich-rule, and the rule as it is listed)." if any("" in o.sent for o in others) else "")
        + "".join(f" Where its zone {o.name} doesn't let that in, put it in one of the files in /etc/firewalld/zones/{o.name} yourself: what firewall-offline-cmd lets in there goes to a file beside "
                  "that folder, which firewalld doesn't use." for o in others if o.kind == "folder")] \
        if missing or unknown or others else []
    make = [x for x in gone if re.fullmatch(r"[A-Za-z0-9_-]+", x)]      # (firewalld takes no other name)
    if gone or broken:
        them = [x for x in gone if x not in make]
        blockers.append(f"firewalld can't load its settings: {'; '.join([*(f'{whose} names the service {x}, which is not there' for x, whose in gone.items()), *(f'{x} is broken' for x in broken)])}. "
                        f"Started like this it leaves out all of yours, and uses the ones it came with, which may not let in what this machine is used through ({used})."
                        + (f" The last command makes {'that service' if len(gone) == 1 else ' and '.join(make) if them else 'those services'} first, with nothing in {'it' if len(make) == 1 else 'them'} (or take {'it' if len(make) == 1 else 'them'} out of the file)." if make else "")
                        + (f" Take {' and '.join(them)} out of the file first: firewalld takes no service of such a name. The last command does nothing before that." if them else "")
                        + (" Put what is broken right first, or move it away: the last command does nothing before that." if broken else ""))
    cmds = [shell([*offline, "--get-default-zone"]), shell([*offline, "--list-all"]) + "     # what it lets in"]
    if lets is None or any(not o.kind for o in others):
        cmds += [shell([*offline, "--list-all-zones"]) + "     # does one for your network card or address turn you away?", shell([*offline, "--list-all-policies"])]

    def rich(kind: str, name: str, r: RemoteAccess, p: str) -> str:
        number, _, proto = p.partition("/")
        return shell([*offline, f"--{kind}={name}", "--add-rich-rule="                          # (the first that is asked: 0.7 on. For that address alone: the zone
                      f'rule priority="-32768" family="{"ipv6" if ":" in r.client else "ipv4"}" source address="{r.client.partition("%")[0] or "ADDRESS"}" '      # can be
                      f'port port="{number}" protocol="{proto}" accept'])                       # for those kept out)
    steps = [shell([*offline, f"--add-port={p}"]) for p in missing if p not in limited] + [rich(*x) for x in alone] + [shell([*offline, f"--zone={name}", f"--add-port={p}"]) for name, p in all_in]
    for kind, name in dict.fromkeys(x for some in limited.values() for x in some if x != ("zone", zone)):
        if not any((o.kind, o.name) == (kind, name) for o in others):
            cmds.append(shell([*offline, f"--{kind}={name}", "--list-all"]) + "     # whom it lets in")
    # (not by --new-service: it does nothing where another one is missing too)
    steps[:0] = ["sudo mkdir -p /etc/firewalld/services", "echo '<service/>' | sudo tee " + " ".join(f"/etc/firewalld/services/{x}.xml" for x in make)] if make else []
    if broken:
        cmds.append(shell([*offline, "--check-config"]) + "     # what is wrong with its settings")
    if unknown and not folder:
        steps.append("sudo firewall-offline-cmd --add-port=PORT/tcp")
    for o in others:
        if o.kind in ("zone", "policy"):
            cmds.append(shell([*offline, f"--{o.kind}={o.name}", "--list-all"]) + "     # and its rules: is what you are connected by among those?")
        elif o.kind == "out":
            cmds.append(shell([*offline, f"--policy={o.name}", "--list-all"]) + "     # does it turn away what your remote desktop connects to?")
        elif o.kind == "folder":
            cmds.append(shell(["sudo", "sh", "-c", "cat " + shell([f"/etc/firewalld/zones/{o.name}"]) + "/*.xml"]) + "     # does that zone let in what you are connected by?")
        elif o.kind == "direct":
            cmds.append("sudo cat /etc/firewalld/direct.xml     # is what you are connected by among those? firewalld asks these first: take out one that is")
        steps += [shell([*offline, f"--{o.kind}={o.name}", x]) for x in o.sent if x]
        steps += [rich(o.kind, o.name, r, p) for r in o.whose if by_address(o, r) for p in r.ports]
    if unknown and not folder:
        cmds.append("# PORT: the port your remote desktop listens on")
    cmds.append(" && ".join([*dict.fromkeys(steps), firewalld_start(stops)]))
    return blockers, cmds, know


def ufw_used(remote: list[RemoteAccess]) -> list[dict]:
    """What this machine is used through now, for the helper to hold ufw's own rules against, which only root can read. Not one from this
    computer itself: ufw lets in all that comes over loopback. `vpn`: a VPN's own port, which is for whoever comes from anywhere."""
    now = _in_use(remote)
    return [{"port": p, "from": r.client, "to": r.server, "on": r.card, **({"vpn": True} if r.name == "wireguard" else {})} for r in now for p in r.ports] + (
        [{"out": True}] if any(r.relay for r in now) else [])


def ufw_by_hand(ports: list[str], unit: list[str] | None = None, used: list[dict] | None = None) -> list[str]:
    """The commands that turn ufw on with more ports let in than the app can (helper.UFW_PORTS), as the helper does it:
    `ufw allow` replaces the rule there is for a port, so the rules are looked at first. Nothing is changed where one
    keeps a port closed, or may (a list or range of ports, an app's profile), lets it in for IPv4 alone, or where ufw doesn't list
    its rules or say whether it is on, and a port let in already (limited, say) stays as it is. What it would do is asked before the
    first change (`ufw enable` asks after the rules are in). Set to be on and not loaded, ufw can't add a rule: it is turned off
    first (and only then: `ufw disable` resets the kernel's own policies, another firewall's perhaps, where it is off already). When
    it can't be done to the end, ufw is turned off again where it was (one that fails to load all of its rules says it is active, 0.36.2),
    the rules it added are taken out and ufw's settings put back; those that can't be are named, with the command for each; and none
    is taken out where it was off and may be on now: one could be the connection's. `unit`: the commands that have ufw's service
    start with the computer. They are the script's last step, not commands of their own: starting the service of a ufw set to be on
    turns it on, after the script had refused to. `used`: what the machine is used through (ufw_used). A rule for some addresses or a network card
    that turns away can be about that: it stops at any, and says which."""
    at_start = " && ".join(c.removeprefix("sudo ") for c in unit or ())
    enable = " && ".join(["sudo ufw enable", *(c if c.startswith("sudo ") else f"sudo {c}" for c in unit or ())])
    ways = ["input"] * any("port" in u for u in used or []) + ["output"] * any("out" in u for u in used or [])
    # what is in before.rules for the other way, and for what this can't be. (What answers whoever is connected goes out: `answers`)
    aside = ["FORWARD", "ufw6?-(before|after)-(logging-)?forward", "ufw6?-after-(logging-)?input"]
    aside += ["ufw6?-after-(logging-)?output"] if "output" not in ways else []
    own = "|".join([f"ports? +{p} " for p in dict.fromkeys(u["port"].split("/")[0] for u in used or [] if "port" in u)] + ["OUTPUT .*ports? +[0-9]+ "] * ("output" in ways))   # (which one it goes out to isn't known)
    protos = ["icmp", "icmpv6", "ipv6-icmp", "igmp", *(["udp"] if used and all((u.get("port") or "/").endswith("/tcp") for u in used) else [])]
    four = used and all(is_address(u.get("from") or "") and ":" not in u["from"] for u in used)
    files = " ".join(f"/etc/ufw/{x}{v}.rules" for v in ([""] if four else ["", "6"]) for x in ("before", "after"))     # (after.rules is loaded before ufw's own rules are)
    line, does = "^[^#]*(-[AIR]|--append|--insert|--replace) *", "(-j|--jump|-g|--goto)[ =]*"
    theirs = f'{line}({"|".join(aside)}) |[^! ] +(-p|--protocol)[ =]*({"|".join(protos)}) '
    into, out = f"{line}(PREROUTING|INPUT|ufw6?-before-(logging-)?input) ", f"{line}(OUTPUT|POSTROUTING|ufw6?-before-(logging-)?output) "
    answers, its = ("", "") if len(ways) != 1 else (out, "OUTPUT") if ways == ["input"] else (into, "INPUT")
    # (who answers a relay isn't known: a line for some of them, by their address or another way, isn't taken to be about it)
    some_of = "" if ways != ["output"] else (r" (-[sd]|--(source|src|destination|dst|match-set|mac-source|src-cc|src-range|dst-range|[sd]ports?|ports|(source|destination)-ports?))[ =]"
                                             r"|[^! ] +-i lo |[^! ] +--(ct)?state (NEW|INVALID|NEW,INVALID|INVALID,NEW) ")
    # each line as it is asked (t: its table, a: one that lets on what answers has been), without its comment: `--comment "not -p udp"`. k: 1 for one that sends on, 2 for one that turns away
    awk = "\n".join([
        r'    { s = \$0 \" \"; gsub(/--comment[ =]+(\"[^\"]*\"|\047[^\047]*\047|[^ \"\047]+)/, \"\", s) }',
        r'    /^[*]/ { t = \$1 }',
        r'    t != \"*filter\" && s ~ /^(:|(-P|--policy) +)(PREROUTING|INPUT|OUTPUT|POSTROUTING) +DROP/ && k == 2 { print; next }',
        *([f'    s ~ /{answers}/ {{ if (t == \\"*nat\\" || t == \\"*filter\\" && s !~ /(^| )(-[IR]|--insert|--replace)/ && (a && s !~ /-logging-/ || s ~ /{line}{its} /)) next }}',
           rf'    s ~ /ufw6?-before-{its.lower()} .*state [^ ]*ESTABLISHED[^ ]* +(-j|--jump) +ACCEPT/ {{ a = 1 }}'] if its else []),
        *([f'    s ~ /{into}/ && s ~ /{some_of}/ && (t != \\"*raw\\" || s !~ /INVALID/) {{ next }}'] if some_of else []),
        f'    s ~ /{theirs}/ || seen[\\$0]++ {{ next }}',
        # (one that sends a port on: to that place, whatever lets it in. Not one for another port alone: 80 to 8080 is a common one)
        f'    k == 1 && s ~ /{line}.*{does}({"|".join(helper.UFW_SENDS)})/ && (s ~ /{own}/ || s !~ /[^! ] +--(dport|destination-port)s? +[0-9]+ /)',
        # (in a chain of one's own too; ufw's own lines are for what is broken, or isn't for this computer. In the table raw every packet is INVALID)
        f'    k == 2 && (t == \\"*raw\\" || s !~ /[^! ] +--(ct)?state INVALID |[^! ] +--rt-type 0 |ufw-not-local -j DROP/) && (s ~ /{line}.*{does}(DROP|REJECT|TARPIT|NFQUEUE|QUEUE|ufw6?-skip-to-policy|ufw6?-user-limit )/ ||',
        # (one that leaves ufw's chains early goes past its own line that lets it on)
        f'      s ~ /{line}(INPUT|OUTPUT|ufw6?-before-(input|output)) .*((-j|--jump)[ =]*RETURN|-g|--goto)/)'])
    # a rule for some that lets the port in ($p, by its number, in a list, a range or an app), or every port where it is one in use (u)
    some = "\n".join([
        r'    { s = \$0; sub(/ comment .*/, \"\", s) }',
        r'    s !~ /^ufw (allow|limit) ((log|log-all) )?(in on|from|to) / || s ~ / (to|from) any( proto [a-z]+)?\$/ && s !~ / (in on|from [^a]|to [^a])/ { next }',
        r'    s ~ / proto / && s !~ \" proto \" q \"( |\$)\" { next }',
        r'    s ~ / to [^ ]+ app / { print; next }',
        r'    match(s, / to [^ ]+ port [0-9:,]+/) { l = substr(s, RSTART, RLENGTH); sub(/.* /, \"\", l); n = split(l, x, \",\")',
        r'      for (i = 1; i <= n; i++) { m = split(x[i], y, \":\"); if (p + 0 >= y[1] + 0 && p + 0 <= y[m] + 0) { print; next } }; next }',
        # (whoever is connected from elsewhere doesn't come by a card for what runs on this computer alone)
        r'    u && s !~ / in on (lo|docker[0-9]*|br-' + "[0-9a-f]" * 12 + r'|(virbr|lxcbr|lxdbr|incusbr|podman|vnet)[0-9]+|(cni|veth)[^ ]*)( |\$)/'])
    in_use = " ".join(dict.fromkeys(u["port"] for u in used or [] if "port" in u and "vpn" not in u))
    let_in = list(dict.fromkeys(f"sudo ufw prepend allow from {u['from'] if is_address(u['from']) else 'ADDRESS'} to any port {u['port'].replace('/', ' proto ')}"
                                for u in used or [] if "port" in u))
    script = "\n".join([
        'export LC_ALL=C LANGUAGE=',                                    # ufw's translations look at LANGUAGE first
        f'ports="{" ".join(ports)}"',
        'first=; no() { echo "Nothing was changed: $1"; [ -z "$first" ] || echo "$first"; exit 1; }',
        'rules=$(ufw show added) && conf=$(cat /etc/ufw/ufw.conf) || no "ufw or its settings could not be read."',
        'list="^Added user rules[^[:cntrl:]]*[[:cntrl:]](ufw |[(]None[)])"',
        '[[ $rules =~ $list ]] || no "ufw did not list its rules."',
        'case $(ufw status) in "Status: active"*) on=1;; "Status: inactive"*) on=;;',
        '  *) no "ufw does not say whether it is on.";; esac',
        'set_on=; if [ -z "$on" ] && echo "$conf" | grep -Eiq "^[[:space:]]*ENABLED[[:space:]]*=[^[:alnum:]]*yes"; then',
        '  first="ufw is set to be on, and its rules are not loaded: it can change none of them before you run sudo ufw disable."; set_on=1; fi',
        'rule() { echo "$rules" | grep -E "^ufw ($1)( log| log-all)? ($2)( comment .*)?\\$"; }',
        'may="[0-9]+[:,][^ ]*|to any.*|[^[:alnum:]].*|[[:alpha:]][^ ]*"',
        'for p in $ports; do may="$may|${p%/*}(/${p#*/})?"; done',
        'rule "deny|reject" "$may" && no "the rules above keep ports closed, yours perhaps among them."',
        *([f'[ -z "$on" ] && echo "$rules" | grep -E "^ufw (deny|reject) ({turns})" && no "the rules above turn some away, what you are connected through '
           'perhaps among them. If one is, ' + (f'let that in first: {" && ".join(let_in)}' + (' (ADDRESS: the one you connect from)' if any("ADDRESS" in x for x in let_in) else '')
           + '. ufw skips that where you have a rule for the same already: take yours out before it (sudo ufw delete, and the rule). Or ' if let_in else '')
           + 'take the rule out: sudo ufw delete, and what is behind ufw above. '
           f'When none is any more, let the ports in one by one, then: {enable}"']
          if (turns := "|".join([*(["in on |((log|log-all) )?(from |to ([^a]|a[^n]))"] if any("port" in u for u in used or []) else []),
                                 *(["out "] if {"out": True} in (used or []) else [])])) else []),
        *([f'lines() {{ for v in ""{"" if four else " 6"}; do {{ cat /etc/ufw/before$v.rules; echo; cat /etc/ufw/after$v.rules; }} 2>/dev/null | awk -v k=$1 "\n{awk}"; done | grep .; }}',
           '[ -z "$on" ] && lines 1 && '
           f'no "the rules above, in {files.replace(" ", ", ")}, send some of it on to another place before any other is asked, what you are connected through perhaps among them. '
           f'If none is for that, or none is any more, let the ports in one by one, then: {enable}"'] if ways else []),
        *(['[ -z "$on" ] && lines 2 && '
           f'no "the rules above, in {files.replace(" ", ", ")}, turn some away before any other is asked, what you are connected through perhaps among them. '
           f'If none is for that, or none is any more, let the ports in one by one, then: {enable}"',
           '[ -z "$on" ] && ls /etc/ufw/before.init /etc/ufw/after.init 2>/dev/null | while read -r f; do [ -x "$f" ] && echo "$f"; done | grep . && '
           'no "ufw runs the scripts above, which can add any rule, one that turns away what you are connected through too. '
           f'If none is for that, or none is any more, let the ports in one by one, then: {enable}"'] if ways else []),
        'both=; [ $on ] || [ ! -e /proc/sys/net/ipv6 ] || case $(IPV6=; { . /etc/default/ufw; . /etc/ufw/ufw.conf; } >/dev/null 2>&1; echo "$IPV6") in yes|YES)',      # as ufw reads it: both ways
        '  grep -hE "^IPV6=\\"?[[:alnum:]_-]" /etc/default/ufw /etc/ufw/ufw.conf | tail -n 1 | grep -Eiq "^IPV6=\\"?yes\\"?[[:space:]]*\\$" && both=1;; esac',
        # (what is left of a rule whose other half was taken out by its number is listed as any other)
        'whole() { grep -Eq "^### tuple ### (allow|limit)[^ ]* (any|${p#*/}) ${p%/*} $1 any $1( in)?( comment=.*)?\\$" "$2" ||',
        '    no "your rule for $p is for $3 alone: nothing would get in there over $4. To keep it so, let the other ports in one by one, then: '
        f'{enable}. To have it for both, make it again first: sudo $(rule "allow|limit" "${{p%/*}}(/${{p#*/}})?" | head -n 1)"; }}',
        'new=; for p in $ports; do',
        '  rule "allow|limit" "${p%/*}(/${p#*/})?" >/dev/null || {',
        f'    case " {in_use} " in *" $p "*) u=1;; *) u=0;; esac',
        f'    echo "$rules" | awk -v p="${{p%/*}}" -v q="${{p#*/}}" -v u=$u "\n{some}" | grep . && no "the rules above let $p in for some alone, or may: letting it in here would open it to all.',
        f'      To keep it so, see that they are for you too if you are connected by it, and let the other ports in one by one, then: {enable}"',
        '    new="$new $p"; continue; }',
        '  [ -z "$both" ] || whole ::/0 /etc/ufw/user6.rules IPv4 IPv6',
        '  [ "$on" ] || whole 0.0.0.0/0 /etc/ufw/user.rules IPv6 IPv4',
        'done',
        '[ $on ] && also= || also=", and turn ufw on"',
        *(['also="$also, and have it start with the computer"'] if at_start else []),
        'first=; echo "Let in${new:- no other port}$also? Type y for yes:"; read -r yes',
        '[ "$yes" = y ] || no "that was not a y."',
        'end() {',
        '  trap "" INT HUP TERM; [ $ok ] && return',
        '  [ -z "$tried" ] || ufw --force disable >/dev/null 2>&1',
        '  case $on/$(ufw status) in 1/*|/"Status: inactive"*)',
        '    for p in $added; do ufw delete allow $p >/dev/null 2>&1; done',
        '    [ $on ] || echo "$conf" >/etc/ufw/ufw.conf;; esac',
        '  rules=$(ufw show added); left=',
        '  for p in $added; do [[ $rules =~ $list ]] && ! rule allow $p >/dev/null || left="$left $p"; done',
        '  [ "$left" ] && echo "It was not done to the end. To take out the rules it added:" || echo "It was not done: your rules are as they were."',
        '  for p in $left; do echo "  sudo ufw delete allow $p"; done',
        '  case $(ufw status) in "Status: active"*) echo "ufw is on.";; "Status: inactive"*) echo "ufw is not on.";;',
        '  *) echo "ufw does not say whether it is on now: sudo ufw status";; esac',
        '}',
        'trap end EXIT; ok=; added=; tried=',
        'if [ $set_on ]; then tried=1; ufw --force disable || exit 1; fi',
        'for p in $new; do added="$added $p"; ufw allow $p || exit 1; done',
        '[ $on ] || { tried=1; ufw --force enable; } || exit 1',
        'case $(ufw status) in "Status: active"*) ok=1;; *) exit 1;; esac',
        *([f'{at_start} || echo "ufw is on, but could not be set to start with the computer. To try that again: '
           f'sudo {at_start.replace("&& ", "&& sudo ")}"'] if at_start else [])])
    return ["sudo ufw show added     # your rules so far", f"sudo bash -c '\n{script}\n'"]


class UfwDefaults(NamedTuple):
    """What ufw will do by its own settings, None each where that can't be told."""
    ipv6: bool | None = True                    # what it lets in is let in over IPv6 too
    blocks_ipv6: bool | None = False            # it blocks IPv6 whole, out as well as in
    incoming: bool | None = True                # it blocks what comes in and no rule is for
    outgoing: bool | None = False               # ... and what goes out
    wrong: str = ""                             # the setting it doesn't start with: its own program can't read it, or takes IPv6 for on, and its start script doesn't
    places: tuple[str, str, str] = ("/etc/default/ufw",) * 3    # the file with the last word on IPv6, on what comes in, and what goes out


def _ufw_defaults(host) -> UfwDefaults:
    """By /etc/default/ufw, then ufw.conf: ufw reads them in that order, in two ways (helper.ufw_ipv6). As its package has them where the
    first isn't there (it stops then)."""
    paths = ("/etc/default/ufw", helper.UFW_CONF)
    default, conf = (read_text(host, host.sys_path(p)) for p in paths)
    if default is None and not os.path.lexists(host.sys_path(paths[0])):
        return UfwDefaults()
    unread = next((p for p, t in zip(paths, (default, conf), strict=True) if t is None and os.path.lexists(host.sys_path(p))), "")
    if unread:
        return UfwDefaults(None, None, None, None, "", (unread,) * 3)
    text = f"{default}\n{conf or ''}"
    keys = ("IPV6", "DEFAULT_INPUT_POLICY", "DEFAULT_OUTPUT_POLICY")
    says = [helper.shell_setting(text, k) for k in keys]
    incoming, outgoing = [{"DROP": True, "REJECT": True, "ACCEPT": False}.get(x or "") for x in says[1:]]
    wrong = next((k for k in (*keys[1:], "DEFAULT_FORWARD_POLICY") if helper.ufw_setting(text, k) not in ("accept", "drop", "reject")), "")
    if not wrong and says[0] not in ("yes", "YES", None) and helper.ufw_setting(text, "IPV6") == "yes":
        wrong = "IPV6"                          # (IPV6=Yes: Could not load logging rules, 0.36.2, with IPv6 blocked and part of the rules in)
    return UfwDefaults(helper.ufw_ipv6(text), None if says[0] is None else says[0] not in ("yes", "YES"), incoming, outgoing, wrong,
                       (paths["IPV6" in (conf or "")], paths["DEFAULT_INPUT" in (conf or "")], paths["DEFAULT_OUTPUT" in (conf or "")]))


@guide("net.firewall_off")
def firewall_off(check, scan, outcome):
    host = scan.host
    addresses = net.address_interfaces(host)
    # (the same socket's port on another address than Tailscale's counts)
    listeners = [s for s in scan.context.listeners or [] if not TAILSCALE.match(s.interface or (addresses or {}).get(s.ip.lower(), ""))]
    exposed = [s for s in net.exposed(listeners, net.ephemeral_range(host), addresses, with_silent=True) if net.silent(s) != "Tailscale"]
    steps = []
    has_ufw = isfile(host.sys_path("/usr/sbin/ufw")) or isfile(host.sys_path("/etc/ufw/ufw.conf"))
    has_firewalld = unit_exists(scan, "firewalld.service")
    # with both installed, the one the machine already uses (running, or set to start) is the one to turn
    # on: two firewalls with different defaults would get in each other's way
    firewalld_first = has_firewalld and (systemctl_state(host, "is-active", "firewalld.service") == "active"
                                         or systemctl_state(host, "is-enabled", "firewalld.service") == "enabled"
                                         or not has_ufw)
    docker = docker_published(host) if exposed else set()
    if has_ufw and not firewalld_first:
        ipv6, whole, incoming, outgoing, wrong, places = _ufw_defaults(host)
        no_ipv6 = ipv6 is not True              # ... or may: then it is taken for one that does
        v4 = " over IPv4" if no_ipv6 else ""
        effects = [{True: f"Incoming connections are blocked{v4}", False: f"ufw's default incoming policy is set to ACCEPT here, so it won't "
                    f"block anything{v4} until you run: sudo ufw default deny incoming",
                    None: f"Whether incoming connections are blocked{v4} couldn't be told from {places[1]} "
                    "(DEFAULT_INPUT_POLICY)"}[incoming] + (f"; outgoing ones{v4} are unaffected." if incoming and outgoing is False else ".")]
        if outgoing is False and not incoming:
            effects.append(f"Outgoing connections{v4} are unaffected.")
        elif outgoing:
            effects.append(f"ufw's default outgoing policy blocks here (DEFAULT_OUTPUT_POLICY in {places[2]}): what this computer "
                           f"connects to{v4}, websites and name lookups included, is blocked but for what your rules let out. To let "
                           "it all out: sudo ufw default allow outgoing.")
        elif outgoing is None:
            effects.append(f"Whether outgoing connections{v4} are blocked too couldn't be told from {places[2]} "
                           "(DEFAULT_OUTPUT_POLICY). To let them all out: sudo ufw default allow outgoing.")
        # ufw-init-functions: DROP for all three of ip6tables' chains, but on loopback
        v6_why = f"{places[0]} doesn't say IPV6=yes" if whole else f"whether it does couldn't be told from {places[0]}" if whole is None else \
            f"IPV6 in {places[0]} isn't written the one way all of ufw reads: IPV6=yes, alone on its line"
        if no_ipv6:
            effects.append((f"ufw is set to leave IPv6 out here ({v6_why}), and then blocks it whole: nothing "
                            "gets in or out over IPv6, whatever its rules say." if whole else
                            f"Whether ufw leaves IPv6 out couldn't be told from {places[0]}. If it does, it blocks "
                            "it whole: nothing gets in or out over IPv6, whatever its rules say." if whole is None else
                            f"ufw makes its rules for IPv4 alone here ({v6_why}): nothing it lets in gets in over IPv6.")
                           + f" If you use IPv6, put IPV6=yes in {places[0]} first.")
        if has_firewalld:
            effects.append("firewalld is installed too, but off: leave it off. Two firewalls with different "
                           "defaults get in each other's way.")
        # ufw's rules are loaded at boot by ufw.service; Arch's package enables nothing, so the helper enables it too
        enabled = systemctl_state(host, "is-enabled", "ufw.service")      # "" without systemd or the unit
        unit = (", and start ufw.service now and at every boot (systemctl enable --now ufw), which loads its rules"
                if enabled == "disabled" or (enabled == "enabled"
                                             and systemctl_state(host, "is-active", "ufw.service") != "active") else "")
        if unit:
            effects.append("ufw.service isn't set to start at boot here: without it ufw's rules are gone after a "
                           "restart, so it is turned on too, and turned off again by a revert.")
        # used from another machine now (SSH, a remote desktop): what that needs is let in by every option, or the
        # option is refused when it can't be told
        remote = remote_access(scan)
        by_vpn = _by_vpn(host, remote, listeners, exposed, addresses, docker)
        remote += by_vpn.needs
        keep = list(dict.fromkeys(p for r in remote for p in r.ports))
        unknown = [r.label for r in remote if r.unknown]
        most = helper.UFW_PORTS
        blocked = [f"This machine is being used remotely through {' and '.join(unknown)}, and the port it takes "
                   "connections on couldn't be found: turning ufw on could cut that connection off. Do it from the "
                   "machine itself, or let its port in first: look at the rules you have (sudo ufw show added), then sudo ufw "
                   "allow PORT/tcp, which takes the place of a rule you have for that port."] if unknown else []
        masked = helper.ufw_masked(enabled)
        if masked:                              # the helper refuses it too: the mask is the user's, or the distribution's
            blocked.append(f"ufw.service, which loads ufw's rules when the computer starts, is {masked[0]}. Allow it first "
                           f"({masked[1]}), then choose this again.")
        # what no port let in helps: then no commands for it either, they would cut the connection too
        lost_v6 = [r for r in remote if no_ipv6 and r.families == {6}]
        relays = [r.label for r in remote if r.relay]
        used = ufw_used(remote)
        cut_off = bool(lost_v6 or relays and outgoing is not False or wrong)
        if wrong:                               # (Missing policy for 'input', 0.36.2)
            place, only = (places[0], "all of ufw reads: IPV6=yes (or IPV6=no)") if wrong == "IPV6" else \
                ("/etc/default/ufw", f'its own program reads: {wrong}="DROP" (or ACCEPT, or REJECT)')
            blocked.append(f"ufw doesn't start here: {wrong} isn't written in {place} the one way {only}, alone on its line. Put that right first.")
        if lost_v6:
            they = " and ".join(r.label for r in lost_v6)
            blocked.append((f"You are connected over IPv6 ({they})" if any(r.session for r in lost_v6) else
                            f"This machine takes connections over IPv6 alone for {they}") + f", which ufw {'lets' if whole is not None else 'may let'} "
                           f"nothing in over here ({v6_why}): turning it on would cut that connection off. Connect over IPv4, or put "
                           "IPV6=yes in that file first.")
        elif len(keep) > most and not cut_off:  # none left out without a word: the connection could be one of those
            blocked.append(f"Remote access to this machine uses {len(keep)} ports, and the app can let {most} in at most: turning "
                           "ufw on could cut a connection off. Let them in first with the commands below, then turn it on with them.")
        if relays and outgoing is not False:
            blocked.append(f"This machine is being used remotely through {' and '.join(relays)}, which this computer connects out for, and ufw's "
                           f"default outgoing policy {'blocks' if outgoing else 'may block'} that: turning ufw on could cut that connection off. "
                           "Let what goes out through first: sudo ufw default allow outgoing.")
        kept = []
        either = no_ipv6 and any(r.families != {4} for r in remote if r.ports or r.relay)
        if 0 < len(keep) <= most and not cut_off and not unknown:
            but = [f"If you are connected over IPv6, which couldn't be told, that connection {'is' if whole is not None else 'may be'} cut off."] if either else []
            if outgoing is not False:
                but.append("One that comes through a VPN can be cut off, by what isn't let out.")
            elif by_vpn.unsure:
                but.append(by_vpn.unsure)
            kept = [f"It keeps letting in what remote access here uses ({remote_ports_text(remote)})" + (
                (", so one made that way isn't cut." if any(r.taken for r in remote) else ", so the connection isn't cut.") if not but else (", over IPv4. " if either else ", so one made straight to this computer isn't cut. ") + " ".join(but))]
            if used:
                kept.append("If a rule of yours turns away the address or the network card it comes by, or may, nothing is changed, and that rule is named.")
            kept.append("Where a rule of yours lets some in whatever the port (allow from 192.168.1.0/24), these ports are let in for everyone beside it, unless that rule is what lets "
                        "in the connection there is now. Where it may be, nothing is changed.")
            if aside := _aside(remote):
                kept.append(f"Your rules are held against the address you are connected from. Somebody who uses {' or '.join(r.label for r in aside)} from another one, which one of them "
                            "turns away or none lets in, can't connect any more.")
        elif either and not cut_off and not keep:
            kept = [f"If {' or '.join(relays)} is connected over IPv6, which couldn't be told, that connection {'is' if whole is not None else 'may be'} cut off."]
        as_shown = StillSo(check, scan, (*remote, *effects, *kept))
        plain = (f"ufw allow {', '.join(keep[:most])}, then ufw --force enable" if keep else "ufw --force enable") + unit
        # what containers publish is let in by Docker's own rules, before ufw's are looked at (net.docker_bypass)
        split = [by_containers(docker or set(), listeners, s, addresses) for s in exposed]
        past = [c[0] for c, _ in split if c]
        if past:
            kept.append(f"What containers publish stays reachable, whatever ufw blocks: {', '.join(s.label() for s in past)}.")
        elif docker is None and exposed:
            kept.append("What containers publish may stay reachable, whatever ufw blocks: which ports those are couldn't be listed.")
        exposed = [own[0] for _, own in split if own]
        reached = {(own[0].proto, own[0].port): frozenset().union(*(s.families for s in own)) for _, own in split if own}
        only_v6 = [s for s in exposed if no_ipv6 and reached[s.proto, s.port] == {6}]       # no rule keeps these
        if only_v6:
            kept.append(f"These are reached over IPv6 alone, and stop being reachable: {', '.join(s.label() for s in only_v6)}.")
        others = [s for s in exposed if s not in only_v6]

        def named(what: list) -> str:
            return ", ".join(s.label() + (f" ({net.silent(s)})" if net.silent(s) else "") for s in what)

        def stops(what: list) -> str:
            """Of what no rule lets in: nothing where ufw's own policy does."""
            return ("" if not what else ("These stop being reachable" if incoming else "Once you do, these stop being reachable" if incoming is False
                                         else "If they are, these stop being reachable") + f": {named(what)}.")
        cut = [s for s in others if f"{s.port}/{s.proto}" not in keep]
        opts = [option(check, "Turn on ufw, still allowing your remote access" if keep and not cut_off else "Turn on ufw",
                       [RootChange("ufw_enable", {"allow": keep[:most], "used": used}, plain, still=as_shown)],
                       side_effects=[x for x in (*effects, *kept, stops(cut)) if x], blockers=blocked, recommended=not cut and not only_v6 and not by_vpn.this_session)]
        if cut:
            allow = list(dict.fromkeys([*keep, *(f"{s.port}/{s.proto}" for s in others)]))[:most]
            still = [s for s in others if f"{s.port}/{s.proto}" in allow]
            lost = [s for s in others if s not in still]
            opts.append(option(check, "Turn on ufw, still allowing " + named(still),
                               [RootChange("ufw_enable", {"allow": allow, "used": used},
                                           f"ufw allow {', '.join(allow)}, then ufw --force enable" + unit, still=as_shown)],
                               side_effects=effects + kept + (
                                   [f"The app can let {most} ports in at most. {stops(lost)}"
                                    + ("" if cut_off else " To keep them, let them in first (the commands below).")] if lost else []),
                               blockers=blocked, recommended=not lost and not only_v6 and not by_vpn.this_session))
        every = list(dict.fromkeys([*keep, *(f"{s.port}/{s.proto}" for s in exposed)]))
        by_hand = ufw_by_hand(every, [*([masked[1]] if masked else []), "sudo systemctl enable --now ufw.service"] if unit or masked else [], used)
        by_hand = by_hand if len(every) > most and not cut_off else []
        steps.append(Step("Turn on ufw", f"To let in more than the {most} ports the app can: look at the rules you have first. The "
                          "second command then lets in each port that no rule of yours is for, and turns ufw on"
                          + (", at every start of the computer too" if unit or masked else "") + ". It says which ports "
                          "those are and asks first, and takes the rules it added out again if ufw can't be turned on. It stops, "
                          "changing nothing, when one of your rules (deny or reject) keeps some of them closed, or may, and shows that rule. "
                          + ("The same where one turns some addresses or a network card away, which can be about what you are connected through. " if used else "")
                          + "You decide whether to remove it (sudo ufw delete, then the rule as shown after ufw) or, "
                          "if it is for other ports, let yours in one by one (sudo ufw allow PORT/tcp, then sudo ufw enable)."
                          if by_hand else "", options=opts, commands=by_hand))
    elif firewalld_first:
        remote = remote_access(scan)
        by_vpn = _by_vpn(host, remote, listeners, exposed, addresses, docker)
        # (its unit's Conflicts=; nftables.service clears every rule as it stops: those that filter nothing coming in can forward for this network)
        beside = tuple(u for u in helper.FIREWALLD_STOPS if systemctl_state(host, "is-active", u) == "active")
        blocked, cmds, know = _firewalld_remote(scan, [*remote, *by_vpn.needs], beside)
        if beside:
            # (its ExecStop=: nft flush ruleset)
            know.append(f"firewalld stops {' and '.join(beside)} as it starts, and " + (
                "nftables.service then clears every rule there is, other programs' too (a VPN's, Docker's): start those programs again afterwards, or this computer." if "nftables.service" in beside else
                f"the rules {'that one' if len(beside) == 1 else 'those'} loaded are gone then.") + " Some can be for what this computer passes on for others, not only for what comes in. "
                "Undoing this here starts what was stopped again, with its own rules alone.")
        steps.append(Step("Turn on firewalld", options=[option(check, "Start and enable firewalld", [RootChange(
            "set_service", {"unit": "firewalld.service", "enable": True, "start": True},
            "systemctl enable --now firewalld, and off again if it then says (firewall-cmd --state) that it couldn't load its settings",
            still=StillSo(check, scan, (*remote, *by_vpn.needs, by_vpn.unsure, *know)))], recommended=not by_vpn.this_session, blockers=blocked)],
            commands=cmds,
            side_effects=["Fedora Workstation's default zone still allows ports 1025-65535; for a stricter one: "
                          "sudo firewall-cmd --set-default-zone=public"]
            + ([f"This machine is used through {remote_ports_text(remote)}. {by_vpn.unsure}"] if by_vpn.unsure else []) + know
            + (["ufw is installed too: leave it off. Two firewalls with different defaults get in each other's way."]
               if has_ufw else [])))
    else:
        cmd = install(scan, debian="ufw", arch="ufw", fedora="firewalld", suse="firewalld")
        steps.append(Step("Install a firewall", "ufw is the simplest (Gufw gives it a window); Fedora and openSUSE "
                          "use firewalld. Then scan again and come back here.", commands=[cmd] if cmd else []))
    return Guide(check.id, "Turn on the firewall", "", steps)


@guide("net.hostname_broadcast")
def hostname_broadcast(check, scan, outcome):
    from ...nm import NmSaved, nm_saved
    from ..fixes import _nm_left_out
    from ..network import (DHCP_HOSTNAME, NM_DEFAULT, NM_KINDS, NM_TYPES, dhcp_hostname, nm_config, nm_default,
                           resolved_announces, resolved_links)
    host = scan.host
    steps = []
    acts = []
    dhcp = dhcp_hostname(host)
    supported = bool(dhcp and dhcp.supported)
    # the app's default is NetworkManager's [connection] section, searched last: a section of the distribution's that
    # sets it for a kind of network comes first, and its connections are changed one by one instead
    cfg = nm_config(host) if dhcp else {}
    shadow = {kind: [(s, v) for p in DHCP_HOSTNAME for v, s in [nm_default(cfg, p, kind)]
                     if s not in (None, "connection") and (v or "").lower() not in ("0", "false", "no")]
              for kind in NM_TYPES}
    if dhcp and dhcp.future is not False and supported:          # None: NetworkManager's settings couldn't be read
        acts.append(dropin("nm-hostname", {f"connection:{p}": "0" for p in DHCP_HOSTNAME},
                           "/etc/NetworkManager/conf.d/99-daprivacyscanner-hostname.conf"))
    for nm_kind, kind in NM_KINDS.items():
        for uuid, v in (nm_saved(host, nm_kind, *DHCP_HOSTNAME) or NmSaved()).read:
            for prop in DHCP_HOSTNAME:
                value = v[prop].lower()
                if value not in ("no", "false", "0") and not (supported and value in NM_DEFAULT and not shadow[kind]):
                    acts.append(NmSet(uuid, v["connection.id"] or uuid, prop, "no", seen={prop: v[prop]}))
    if acts:
        effects = ["Routers list this machine without a name; local names served by the router's DNS for it stop "
                   "working.", "Takes effect when each network reconnects.", *_nm_left_out(dhcp.unread if dhcp else 0)]
        effects.append("Networks joined later don't send it either: NetworkManager's default, for every account on "
                       "this computer." if supported else
                       "This NetworkManager (before 1.52) has no default for it, so a network joined later sends the "
                       "hostname until it is changed here too: renaming the machine (below) covers those.")
        effects += [f"NetworkManager's [{sections[0][0]}] section has {'Wi-Fi' if kind == 'wifi' else 'wired'} "
                    "networks send it, and comes before the app's default: the saved ones are changed one by one, and "
                    "one joined later sends it until that section is changed by hand." for kind, sections in shadow.items()
                    if sections and supported]
        steps.append(Step("Don't send the hostname over DHCP", options=[option(check, "Stop sending it", acts,
                          side_effects=effects)]))
    from ..network import networkd_sending
    files = networkd_sending(host, scan.context["virtualization"]) \
        if systemctl_state(host, "is-active", "systemd-networkd") == "active" else []
    if files:
        cmds = []
        for name, _folder in files:
            d = f"/etc/systemd/network/{name}.d"
            cmds += [shell(["sudo", "mkdir", "-p", d]),
                     "printf '[DHCPv4]\\nSendHostname=no\\n' | " + shell(["sudo", "tee", f"{d}/60-no-hostname.conf"])]
        steps.append(Step("systemd-networkd: don't send the hostname",
                          "systemd-networkd sends it from " + ", ".join(f"{f}/{n}" for n, f in files) + ". A drop-in "
                          "file beside each, in /etc/systemd/network, adds [DHCPv4] SendHostname=no and leaves the file "
                          "itself as its package or you wrote it. The commands write it, then have systemd-networkd "
                          "read its files again, which renews the address without the name.",
                          commands=cmds + ["sudo networkctl reload"],
                          side_effects=["To undo it: sudo rm the drop-in file, then sudo networkctl reload."]))
    from ..network import dhcp_hostname_elsewhere
    other = dhcp_hostname_elsewhere(host, scan.context["virtualization"])
    if "dhcpcd" in other:
        steps.append(Step("dhcpcd: don't send the hostname",
                          "Comment out the hostname line in /etc/dhcpcd.conf (put # in front of it), then restart dhcpcd.",
                          commands=["sudoedit /etc/dhcpcd.conf", "sudo systemctl restart dhcpcd"]))
    if systemctl_state(host, "is-active", "avahi-daemon") == "active":
        # masked: cups-browsed (on by default on Mint) wants it, and started it again at every boot and restart
        acts = service_off(scan, "avahi-daemon.socket", "avahi-daemon.service", mask=True)
        steps.append(Step("Stop announcing it with mDNS (Avahi)", options=[option(check, "Turn off Avahi", acts,
                          side_effects=["Printers and shares on the local network are no longer found "
                                        "automatically.",
                                        "It is masked, so that nothing starts it again (printer discovery, "
                                        "cups-browsed, would at every start). Revert from History to have it back."])]
                          if acts else []))
    links = resolved_links(host)
    if resolved_announces(links, "mdns"):
        steps.append(Step("Stop announcing it with mDNS (systemd-resolved)",
                          "systemd-resolved answers mDNS queries for this computer's name (NAME.local) on the local "
                          "network. Set to resolve only, it goes on finding other machines' .local names.",
                          options=[_mdns_resolve_only(check, scan)]))
    # as the check judges it: systemd-resolved's own word where it can say, the listening port otherwise
    if resolved_announces(links, "llmnr") if links else \
            any(s.port == 5355 and s.wildcard for s in scan.context.listeners or []):
        steps.append(Step("Stop answering LLMNR", options=[_llmnr_off(check, scan)]))
    steps.append(Step("Or rename the machine", "A name that doesn't identify you (like \"laptop\") makes all of the "
                      "above harmless. Update the 127.0.1.1 line in /etc/hosts to match, if there is one.",
                      commands=["sudo hostnamectl set-hostname NEWNAME", "sudoedit /etc/hosts"],
                      side_effects=["Log out and back in afterwards: until then, some apps (X11 ones especially) may "
                                    "fail to open new windows, since their access is tied to the old name."]))
    return Guide(check.id, "Stop announcing your name on networks", "", steps)


DOT_PROVIDERS = (("quad9", "Quad9", "Non-profit, blocks known malicious domains."),
                 ("cloudflare", "Cloudflare (1.1.1.1)", "Fast; logs are kept for 25 hours."),
                 ("mullvad", "Mullvad DNS", "Run by the VPN provider; no logging."))


@guide("net.dns_unencrypted")
def dns_unencrypted(check, scan, outcome, resolved: bool | None = None):
    from ...helper import DOT_PROVIDERS as SERVERS
    # what encrypted DNS doesn't hide, said wherever it is offered: users take it for hiding their browsing
    limits = (" Encrypting it hides the names you look up, not which sites you visit: the network and your internet "
              "provider still see the address of every server you connect to and, for most sites, its name, which "
              "the browser sends unencrypted as each connection starts (Encrypted Client Hello hides it, where both "
              "the site and the browser use it). A VPN or Tor hides those too.")
    from .advice import _names_apart_steps, order_steps
    from ..network import resolved_answers, resolved_destinations, resolved_links
    if resolved is None and any(e.label.startswith(OTHERS_ENCRYPTED) for e in outcome.evidence) and (names := _names_apart_steps(scan.host)):
        return Guide(check.id, "Encrypt DNS", "Every other lookup is encrypted on its way. Those for the names under a domain that has a DNS server of its own "
                     "go there as that server takes them.", [*names, Step("Check again", "Scan again: no names should be left out of what it says then.")])
    if resolved is None:
        resolved = resolved_answers(scan.host) is True
    beside = order_steps(scan.host) if resolved else []
    if beside:
        links = resolved_links(scan.host)
        if {links[n]["dot"] for n in resolved_destinations(links)} == {"yes"}:
            return Guide(check.id, "Encrypt DNS", "systemd-resolved encrypts what it looks up. Another server is asked as well, unencrypted: whoever is on the way "
                         "sees those names, and can make systemd-resolved fail to have all of them asked there.",
                         [*beside, Step("Check again", "Scan again: DNS should then be encrypted on every way lookups go.")])
    path = "/etc/systemd/resolved.conf.d/60-daprivacyscanner-dot.conf"
    if not resolved:
        return Guide(check.id, "Encrypt DNS", "Plain DNS shows the name of every site you look up to the network "
                     "and your internet provider." + limits + " Programs here don't look names up through systemd-resolved, which can "
                     "encrypt it for every program; browsers can encrypt their own.", _dns_without_resolved(check, scan))
    effects = ["The provider sees every name you look up, instead of your internet provider, which still sees the "
               "addresses you connect to and most sites' names (see above).",
               "Names only your router knows (printer.lan, a NAS) may stop resolving, unless the router announces "
               "that local domain.",
               "Some hotel and airport Wi-Fi sign-in pages don't load until this is reverted.",
               "With a VPN on, lookups go to this provider (through the tunnel) instead of the VPN's own DNS; VPN apps "
               "that block other DNS servers stop lookups working until this is reverted."]
    opts = [option(check, f"Encrypt DNS, using {label}", [dropin(
        "resolved-dot", {"DNS": SERVERS[key], "DNSOverTLS": "yes", "Domains": "~."}, path)], detail=detail,
        side_effects=effects, recommended=key == "quad9") for key, label, detail in DOT_PROVIDERS]
    opts.append(option(check, "Encrypt only when your current DNS server supports it (opportunistic)", [dropin(
        "resolved-dot", {"DNSOverTLS": "opportunistic"}, path)],
        side_effects=["Falls back to unencrypted DNS without saying so; most home routers don't support it."]))
    return Guide(check.id, "Encrypt DNS", "Plain DNS shows the name of every site you look up to the network and your "
                 "internet provider." + limits + " systemd-resolved can send DNS over TLS instead.", [
                     Step("Choose a DNS-over-TLS provider", options=opts,
                          text="Every name is looked up through the provider, not the servers each network hands "
                               "out; only names under a local domain a network announces (such as .lan) still go "
                               "to its own server."), *beside])


FIREFOX_DOH = "https://dns.quad9.net/dns-query"


def _dns_without_resolved(check, scan) -> list[Step]:
    from .._util import mozilla_profiles
    from . import ff_prefs
    steps = []
    if unit_exists(scan, "systemd-resolved.service"):
        steps.append(Step("Switch to systemd-resolved, for every program",
                          "It comes with systemd but isn't in use here. These commands start it, point "
                          "/etc/resolv.conf at it (NetworkManager then hands it each network's DNS servers), and "
                          "restart NetworkManager. Then scan again: this guide then offers encrypted DNS for the whole "
                          "computer.",
                          commands=["sudo systemctl enable --now systemd-resolved",
                                    "sudo ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf",
                                    "sudo systemctl restart NetworkManager",
                                    "resolvectl status     # shows each network's DNS servers"],
                          side_effects=["To go back: sudo systemctl disable --now systemd-resolved; sudo rm "
                                        "/etc/resolv.conf; sudo systemctl restart NetworkManager (it writes the file "
                                        "again)."]))
    else:
        steps.append(Step("An encrypting resolver, for every program",
                          "dnscrypt-proxy runs on this computer and encrypts every DNS lookup; its documentation "
                          "covers pointing /etc/resolv.conf at it.",
                          commands=[c for c in [install(scan, debian="dnscrypt-proxy", arch="dnscrypt-proxy",
                                                        fedora="dnscrypt-proxy", suse="dnscrypt-proxy")] if c]))
    opts = ff_prefs(check, scan, "Use DNS over HTTPS (Quad9) in Firefox",
                    {"network.trr.mode": 2, "network.trr.uri": FIREFOX_DOH, "network.trr.custom_uri": FIREFOX_DOH},
                    want=lambda prefs, p: prefs.get("network.trr.mode") not in (2, 3),
                    side_effects=["Only Firefox's own lookups are encrypted. If Quad9 can't be reached, Firefox falls "
                                  "back to the normal DNS, so sites keep working (Settings → Privacy & Security → DNS "
                                  "over HTTPS → Max Protection never falls back)."], recommended=True)
    if opts or mozilla_profiles(scan.host, scan.paths, ("Firefox", "LibreWolf")):
        steps.append(Step("Firefox", options=opts, done=not opts))
    steps.append(Step("Chromium-based browsers", "Settings → Privacy and security → Security → Use secure DNS: "
                      "choose a provider (Quad9, Cloudflare). Brave: Settings → Privacy and security → Security."))
    return steps


HIDDEN_KEPT = "Stop probing for a hidden network"


@guide("net.hidden_ssid")
def hidden_ssid(check, scan, outcome):
    from ...nm import NmSaved, nm_saved
    opts, names, hidden = [], [], "802-11-wireless.hidden"
    for uuid, v in (nm_saved(scan.host, "802-11-wireless", hidden) or NmSaved()).read:
        if v[hidden] == "yes":
            names.append((uuid, v["connection.id"]))
            opts.append(option(check, f"{v['connection.id']}: stop probing for it",
                               [NmSet(uuid, v["connection.id"], hidden, "no", seen={hidden: "yes"})], kept=HIDDEN_KEPT,
                               side_effects=["Only once the network is made visible on its router: otherwise this "
                                             "machine no longer finds it."]))
    return Guide(check.id, "Stop probing for hidden networks",
                 "A hidden network's name is called out wherever you go, so others can see which networks you use.", [
                     Step("Make the network visible", "In the router's Wi-Fi settings, turn off \"hide SSID\". Then "
                          "this machine can stop calling it out.", options=opts),
                     # by UUID: a network's name may hold quotes, $ or backticks a shell would act on
                     Step("Or forget networks you no longer use",
                          "Forgetting a network also deletes its saved password. Each command names the network in a "
                          "comment after it.",
                          commands=[f"nmcli connection delete {u}     # {n}" for u, n in names]),
                 ])


@guide("net.wifi_history")
def wifi_history(check, scan, outcome):
    from ..network import STALE_DAYS, wifi_last_used
    nets, _ = wifi_last_used(scan.host) or ([], None)
    stale = sorted(((a, u, n) for u, n, a in nets if a is not None and a >= STALE_DAYS), reverse=True)
    steps = []
    if stale:
        steps.append(Step(f"Forget networks not used for {STALE_DAYS} days or more",
                          "Forgetting a network also deletes its saved password, so this is for you to run. From "
                          f"longest ago: {', '.join(f'{n} ({a:.0f} days)' for a, _, n in stale[:8])}"
                          + (" and more." if len(stale) > 8 else "."),
                          commands=[f"nmcli connection delete {u}     # {n}" for _, u, n in stale],
                          side_effects=["Each must be chosen again, with its password, the next time you use it."]))
    steps.append(Step("Keep the list short from now on",
                      "Public networks you won't see again can be forgotten right after use (the Wi-Fi settings' "
                      "Forget button). Networks that matter stay."))
    steps.append(Step("Protect what stays", "Saved passwords live in /etc/NetworkManager/system-connections. With "
                      "the disk encrypted, only root reads them; without, anyone with the drive does.",
                      done=scan.context["fde"] in ("full", "partial")))
    return Guide(check.id, "Thin out saved Wi-Fi networks",
                 "Each saved network keeps the time it was last used, and the list as a whole says where this "
                 "machine has been.", steps)


@guide("net.connectivity_check")
def connectivity_check(check, scan, outcome):
    return Guide(check.id, "Turn off the connectivity check",
                 "NetworkManager contacts a distribution server every few minutes to see whether you're online.", [
                     Step("Turn it off", options=[option(check, "Turn off the connectivity check", [dropin(
                         "nm-connectivity", {"enabled": "false"},
                         "/etc/NetworkManager/conf.d/60-daprivacyscanner-connectivity.conf")])],
                         side_effects=["Hotel and airport Wi-Fi sign-in pages no longer open by themselves; open "
                                       "any http:// site to reach them."])])


# ------------------------------------------------------------------ KDE Connect and GSConnect

GSCONNECT = "gsconnect@andyholmes.github.io"
# KDE Connect's daemon is started at login (XDG autostart) and on demand (D-Bus activation, when
# the panel applet or Dolphin asks): both are overridden for this user, so it stays off
KDECONNECT_AUTOSTART = "org.kde.kdeconnect.daemon.desktop"
KDECONNECT_DBUS = "org.kde.kdeconnect.service"


def _gvariant_list(items) -> str:
    return "[" + ", ".join("'" + i.replace("\\", "\\\\").replace("'", "\\'") + "'" for i in items) + "]"


@guide("net.kdeconnect")
def kdeconnect(check, scan, outcome):
    host, paths = scan.host, scan.paths
    running = "kdeconnectd" in processes(host, own=True)
    enabled = scan.gnome.gsettings("org.gnome.shell", "enabled-extensions")
    gsconnect = isinstance(enabled, list) and GSCONNECT in enabled
    steps = []
    stop = ["pkill", "-TERM", "-x", "-u", str(host.uid), "kdeconnectd"]
    if running and removed_while_running(host, "kdeconnectd"):
        # removed, and the daemon the session started before that still listens: nothing starts it again
        steps.append(Step("Stop the copy that is still running",
                          "KDE Connect has been removed, but removing a program doesn't stop it where it is already "
                          "running: the copy your session started keeps listening until you log out. Once stopped, "
                          "nothing starts it again. Other accounts logged in now keep theirs until they log out.",
                          options=[option(check, "Stop it now", [Command(stop, "stop KDE Connect's daemon, left running "
                                                                          "from before it was removed", check_ok=False)],
                                          recommended=True, side_effects=[
                                              "Phones can no longer connect. Install KDE Connect again to use it."])]))
    elif running:
        autostart = paths.config_home / "autostart" / KDECONNECT_AUTOSTART
        dbus = paths.data_home / "dbus-1" / "services" / KDECONNECT_DBUS
        off = [WriteFile(autostart, lambda old: "[Desktop Entry]\nType=Application\nName=KDE Connect\n"
                         "Exec=kdeconnectd\nHidden=true\n", "Don't start KDE Connect at login", host.display(autostart)),
               WriteFile(dbus, lambda old: "[D-BUS Service]\nName=org.kde.kdeconnect\nExec=/bin/false\n",
                         "Don't start it when something asks for it", host.display(dbus), then=bus_reload(host)),
               Command(stop, "stop it now: the override above keeps it from starting again on demand",
                       check_ok=False)]
        steps.append(Step("Check which phones are paired",
                          "If you use KDE Connect, keep only phones you own, and turn off plugins you don't use "
                          "(running commands, sharing the clipboard, reading notifications).",
                          commands=["kdeconnect-app"]))
        steps.append(Step("Or turn KDE Connect off", options=[option(
            check, "Turn KDE Connect off for you", off, recommended=True, side_effects=[
                "Phones can no longer connect: file sharing, notifications and the remote control stop.",
                "The KDE Connect icon in the panel shows it as not running. Revert from History to use it again."])]))
        cmd = remove(scan, debian="kdeconnect", fedora="kdeconnectd", arch="kdeconnect", suse="kdeconnect-kde")
        if cmd:
            steps.append(Step("Or remove it for every account",
                              "If nobody on this computer uses it. Removing it doesn't stop the copy already running in "
                              "each account's session, which keeps listening until that account logs out: the second "
                              "command stops yours now.", commands=[cmd, shell(stop)]))
    if gsconnect:
        disabled = scan.gnome.gsettings("org.gnome.shell", "disabled-extensions")
        disabled = disabled if isinstance(disabled, list) else []
        acts = [GSettingsSet("org.gnome.shell", "enabled-extensions", _gvariant_list([e for e in enabled if e != GSCONNECT]))]
        if GSCONNECT not in disabled:
            acts.append(GSettingsSet("org.gnome.shell", "disabled-extensions", _gvariant_list([*disabled, GSCONNECT])))
        steps.append(Step("Check which phones are paired",
                          "If you use GSConnect, keep only phones you own, and turn off plugins you don't use.",
                          commands=[f"gnome-extensions prefs {GSCONNECT}"]))
        steps.append(Step("Or turn GSConnect off", options=[option(
            check, "Turn the GSConnect extension off", acts, recommended=True, side_effects=[
                "Phones can no longer connect. Turn it back on in Extensions, or revert from History."])]))
    return Guide(check.id, "Stop phones connecting over the network",
                 "KDE Connect and GSConnect listen on the local network for paired phones, and paired phones can "
                 "send files, read notifications and, with the plugin on, run commands here.", steps)


# ------------------------------------------------------------------ the outgoing firewall (OpenSnitch, a feature)
# As much an explanation as a set-up: each step says what that part of OpenSnitch does, and the app's changes (rule
# files, two settings) are reverted from History. Installing, and the practice, are commands the user runs. Steps
# refer to each other by title: which are done varies.

OPENSNITCH_RELEASES = "https://github.com/evilsocket/opensnitch/releases"
STARTER = "Start with rules that keep the computer working"
DENY_MODE = "Deny mode, once you're confident"


def _home_display(scan, p) -> str:
    try:
        return "~/" + str(p.relative_to(scan.host.home))
    except ValueError:
        return str(p)


def _os_window_setting(scan, key: str, value: str, label: str, by_hand: str, group: str = "global"):
    from ...fix import InUse, QSettingsSet
    from ...opensnitch import settings_file
    p = settings_file(scan.paths)
    # written while the window is closed (it reads it when it starts, and writes it as it quits): asked again just
    # before applying, as _os_close_window asks when the plan is shown
    return QSettingsSet(p, _home_display(scan, p), group, key, value, label, by_hand).unless(
        InUse("OpenSnitch's window", test=lambda pc: "opensnitch-ui" in pc.processes(own=False)))


def _os_let_through(s) -> str:
    """What allow mode lets through without an answer: by the two defaults that decide it (the window's and the daemon's),
    as they are set here; not installed, as the starter rules leave them. All of it was said whichever was at allow."""
    from ...opensnitch import WINDOW_UNSET
    question = ("a connection whose question you don't answer, and anything new that connects while a question is open (the "
                "program it asks about included, trying another address)")
    closed = "any connection while OpenSnitch's window isn't running"
    unread = ", if its window's default is to allow (the window's settings can't be read)" if s.settings_unreadable else ""
    if s.daemon and s.window_action == "deny" and not unread:
        return (f"Let through without an answer from you: {closed}"
                + ("" if s.daemon_action else " (unless its settings, which couldn't be read, say otherwise)")
                + "." + {"set": " A question you don't answer is denied already.",
                         "unset": f" A question you don't answer is denied already: {WINDOW_UNSET}."}.get(s.window_known, ""))
    if s.daemon and s.daemon_action in ("deny", "reject"):
        return (f"Let through without an answer from you: {question}{unread}. While OpenSnitch's window isn't running, connections "
                "are blocked already.")
    return f"Let through without an answer from you: {question}{unread}; and {closed}."


def _os_window_default(scan, s) -> str:
    """What the window's default is here: as a fact only where it was read, or where nothing is set and it is the window's own."""
    if not s.daemon:
        return ""
    return {"missing": "The window isn't installed here yet. ", "unset": "Nothing is set here, which the window takes as deny. ",
            "unreadable": f"What it is here can't be told: the window's settings ({_os_settings(scan)}) can't be read. ",
            "set": f"Here it is {s.window_action} now. "}[s.window_known]


def _os_settings(scan) -> str:
    """The window's settings file, as it is shown."""
    from ...opensnitch import settings_file
    return _home_display(scan, settings_file(scan.paths))


def _os_folder(scan) -> str:
    """The folder they are in, as a shell takes it."""
    from ...opensnitch import settings_file
    shown = _home_display(scan, settings_file(scan.paths).parent)
    return "~/" + shlex.quote(shown[2:]) if shown.startswith("~/") else shlex.quote(shown)


def _os_untold(scan, s) -> str:
    """Where whether deny mode is on can't be told: which settings that is for."""
    from ...opensnitch import CONFIG
    return f"OpenSnitch's settings ({CONFIG}) can't be read, or aren't valid" if s.config is None else \
        f"its window's settings ({_os_settings(scan)}) can't be read"


def _os_make_readable(scan, s) -> str:
    """Where the window's settings can't be read, so that the app can't change them either: why not, and what to do."""
    return "" if not s.settings_unreadable else (
        f" The app can't set that here: this account isn't allowed to read the window's settings, {_os_settings(scan)}. OpenSnitch's "
        "window started with sudo, or a copy from a backup, can leave them to another account, or to nobody. These two make them yours "
        f'to read again: sudo chown -R "$USER": {_os_folder(scan)}, then chmod -R u+rwX {_os_folder(scan)}. Then press Check again.')


def _os_close_window(s) -> list[str]:
    return ["Close OpenSnitch's window first: right-click its icon in the system tray and choose Close (or run: "
            "pkill -x opensnitch-ui). It reads this setting when it starts: start it again afterwards."] \
        if s.window_running else []


def _os_browser(scan) -> tuple[str, str | None, str | None]:
    """(the browser, how to install it, how to remove it) for the practice."""
    from . import os_release
    if installed(scan.host, "flatpak"):
        app = "io.github.ungoogled_software.ungoogled_chromium"
        return ("Ungoogled Chromium (Chromium without Google's services, from Flathub)",
                flathub_install(app), f"flatpak uninstall {app}")
    if os_release(scan)[0] == "ubuntu":
        return "Chromium", "sudo snap install chromium", "sudo snap remove chromium"
    return ("Chromium", install(scan, debian="chromium", arch="chromium", fedora="chromium", suse="chromium"),
            remove(scan, debian="chromium", arch="chromium", fedora="chromium", suse="chromium"))


@guide("net.outgoing_firewall")
def outgoing_firewall(check, scan, outcome):
    from ... import helper
    from ... import opensnitch as osn
    from ...fix import RootClear, shell
    from ..network import nm_config
    from . import family
    from ... import ini
    host = scan.host
    s = osn.read(host, scan.paths)
    fam = family(scan)
    unit = s.unit or ("opensnitch.service" if fam == "debian" else "opensnitchd.service")
    daemon = unit.removesuffix(".service")
    first = [] if s.daemon else ["Install OpenSnitch first (the step “Install OpenSnitch”), then press Check again."]
    unreadable = [] if s.config is not None or not s.daemon else [
        f"OpenSnitch's settings ({osn.CONFIG}) can't be read, so the app can't change them."]
    restart = ("OpenSnitch restarts to apply it: for a few seconds connections pass unchecked, and answers you gave for "
               "a while or until reboot are forgotten (rules you made forever stay). It then asks again, also about this "
               "app's own window reaching the app on 127.0.0.1 (WebKitNetworkProcess, or your web browser): allow it, "
               "or the page waits until the question times out.") if s.active else \
        "OpenSnitch isn't running: this applies from when it starts."
    starter = osn.starter_state(host, s) if s.daemon else "missing"
    steps = []

    # 1. what it is
    steps.append(Step("What OpenSnitch is, and what it can and can't do", parts=[
        ("What it does", "Most firewalls, ufw for one, stop other computers connecting in. OpenSnitch watches the other "
         "way. Each time a program on this computer opens a new connection out, OpenSnitch checks its rules; when none "
         "matches, a window asks you whether to allow or deny it, once, for a while, or for ever. It works for every "
         "program, including the ones with no privacy settings at all."),
        ("How it helps your privacy", "You see which programs contact which servers, and how often: telemetry, crash "
         "reports, update checks, trackers built into apps. You can block what has no setting to turn off (closed-source "
         "and Electron apps, games), notice a program connecting that shouldn't, and check that a setting you turned "
         "off really stopped the traffic."),
        ("What it can't do", "It doesn't hide your address from the sites you visit: that is a VPN's or Tor's job. It "
         "can't see inside encrypted connections, so a program you allow to reach a server can send it anything. A "
         "browser using DNS over HTTPS hides the names it looks up, so rules by website don't work for it: allow or "
         "deny a browser as a whole, and block trackers inside it (br.content_blocking). python3, bash, node and java "
         "are each one program to OpenSnitch: allowing one allows every script it runs. And anything running as root "
         "can turn it off."),
        ("What it costs", "A service running as root that sees every connection. At first it asks a lot, and the usual "
         "way it fails is people clicking Allow on everything to make the questions stop: the starter rules below take "
         "the system's own questions away. A program you deny may fail without saying why: OpenSnitch's Events tab is "
         "where to look."),
        ("Settings first, blocking second", "Where a program has a setting for it, turning the setting off is better "
         "than blocking it: a blocked program keeps trying, and its setting is still wrong. The scan's own checks do "
         "that (tel.browser_telemetry, tel.crash_reporters, tel.devtools); OpenSnitch is for everything else."),
    ]))

    # 2. install
    if s.daemon and s.window:
        steps.append(Step("Install OpenSnitch", f"OpenSnitch {s.version or ''} is installed: its daemon and its window."
                          .replace("  ", " "), done=True))
    else:
        missing_window = s.daemon and not s.window
        cmd = install(scan, debian="python3-opensnitch-ui" if missing_window else "opensnitch python3-opensnitch-ui",
                      arch="opensnitch", suse="opensnitch")
        text = ("Its daemon is installed, but not its window, which asks the questions. " if missing_window else
                "OpenSnitch is two parts: a daemon that filters (it runs as root) and a window that asks you. ")
        if cmd:
            text += "Install them in a terminal (the app never runs your package manager), then press Check again."
            if fam == "debian":
                text += (" The distribution's version may be older than upstream's (1.5.8 on Ubuntu 24.04 and Linux "
                         "Mint 22, 1.6.9 on Ubuntu 26.04), but it is fine for everything here. The package starts the "
                         "daemon at once; nothing is asked until its window runs.")
        else:
            text += (f"This distribution's repositories don't carry it: download the packages for it from the project's "
                     f"releases page, {OPENSNITCH_RELEASES} (check them with Verify a download), and install both, "
                     "opensnitch and opensnitch-ui; then press Check again.")
        cmds = [cmd] if cmd else (["sudo dnf install ./opensnitch-*.rpm ./opensnitch-ui-*.rpm"] if fam == "fedora" else [])
        steps.append(Step("Install OpenSnitch", text, commands=cmds))

    # 3. the starter rules, and allow mode
    programs = helper.opensnitch_programs(str(host.root))
    acts = []
    if starter != "current":
        acts.append(RootChange("opensnitch_rules", {"set": "starter"},
                               "Add the starter rules to /etc/opensnitchd/rules (000-daprivacyscanner-allow-system and "
                               "000-daprivacyscanner-deny-telemetry)" + (", up to date with the programs installed now"
                                                                         if starter == "outdated" else "")))
    sets_window = s.window_action != "allow" and not s.settings_unreadable       # (what can't be read isn't written either)
    if sets_window:
        acts.append(_os_window_setting(scan, "default_action", "1", "A question you don't answer is allowed",
                                       "In OpenSnitch: Preferences → Pop-ups, its default action back to deny"))
    steps.append(Step(STARTER,
                      "Before OpenSnitch starts asking, these rules answer the questions about the system's own services, "
                      "and block phone-home servers whose blocking breaks nothing. Without them the first questions are "
                      "about DNS and NetworkManager, and OpenSnitch's window denies a question you don't answer (for 12 "
                      "hours in version 1.7): every program loses the internet. That happened in the app's own tests.",
                      parts=[("Allowed, by program (found on this computer)",
                              "\n".join([f"{what}: {', '.join(p for w, p in programs if w == what)}"
                                         for what in dict.fromkeys(w for w, _ in programs)]
                                        + [f"{helper.OPENSNITCH_KERNEL[0]} (OpenSnitch shows them as "
                                           f"“{helper.OPENSNITCH_KERNEL[1]}”)"])),
                             ("Blocked, by website", "\n".join(f"{h} ({what})" for h, what in helper.OPENSNITCH_TELEMETRY)
                              + "\nA name starting with a dot stands for every name under it."),
                             ("A question you don't answer", "OpenSnitch's window denies it, by its own default, and "
                              "with it whatever connects while a question is open. "
                              + ("Set to allow them instead (allow mode), a question you miss changes nothing while you learn."
                                 if s.settings_unreadable else
                                 "This step makes it allow them: allow mode, so a question you miss changes nothing while you "
                                 f"learn. “{DENY_MODE}” turns that around later.") + _os_make_readable(scan, s)),
                             ("Undoing it", "From History: the rule files are removed"
                              + (". " if s.settings_unreadable else " and the window's setting put back. ") +
                              "The rules appear in OpenSnitch's Rules tab named 000-daprivacyscanner-…; you can edit them "
                              "there, and History then asks before undoing.")],
                      options=[option(check, "Add the starter rules" + ("" if s.settings_unreadable else ", and allow what you don't answer"), acts,
                                      blockers=first + (_os_close_window(s) if sets_window else []),
                                      side_effects=([restart] if starter != "current" else []) + (
                                          ["What happens to a question you don't answer isn't changed: the window's settings "
                                           "can't be read."] if s.settings_unreadable else []), recommended=True)]
                      if acts else [],
                      done=not acts and not s.settings_unreadable))

    # 4. turn it on
    if s.active and s.enabled:
        steps.append(Step("Turn it on", f"OpenSnitch's daemon ({unit}) is running, and starts at every boot.", done=True))
    else:
        steps.append(Step("Turn it on",
                          "OpenSnitch's daemon does the filtering. "
                          + ("" if starter != "missing" else f"Add the starter rules first (“{STARTER}”), so its first "
                             "questions aren't about the network itself."),
                          options=[option(check, "Start OpenSnitch, and at every boot", [RootChange(
                              "set_service", {"unit": unit, "enable": True, "start": True},
                              f"systemctl enable --now {daemon}")], blockers=first, recommended=True,
                              side_effects=["Undo it from History: OpenSnitch is stopped and no longer starts at boot."])],
                          commands=[f"sudo systemctl enable --now {daemon}"]))

    # 5. its window, part by part
    steps.append(Step("Open OpenSnitch's window, and what each part is for",
                      "The window asks the questions and shows what is happening. Open it from the menu (OpenSnitch) "
                      "or with the command below; it then sits in the system tray, and clicking its icon shows the main "
                      "window. Its tray menu's Autostart starts it at every login: without the window nobody is asked, "
                      "and the daemon's own default decides.",
                      parts=[("The question", "Appears when a program with no rule connects. It names the program, its "
                              "command line, where it is connecting (website, address, port) and the user. Along the "
                              "bottom: what the rule matches (from this executable, from this command line, this "
                              "destination port, this user, this destination ip, from this PID, or the website itself), "
                              "for how long (once, 30s to 1h, until reboot, forever), Deny (the arrow beside it gives "
                              "Reject) and Allow; the default button counts down. Deny drops the connection silently, so "
                              "the program waits and gives up; Reject refuses it at once, so it fails fast. Narrow rules "
                              "mean more questions, each answer meaning more. Only forever is saved to the disk."),
                             ("While a question is open", "The connection that asked waits for your answer, or until the "
                              "question times out (30 seconds), its retries with it. Anything else new, from another "
                              "program or the same program's tries at another address, gets the window's default straight "
                              "away (the daemon's own is for when the window isn't running): where that is allow it goes "
                              "through, so a program reaching a website with several addresses may connect before you "
                              "answer; where it is deny, nothing without a rule gets out until you answer. "
                              + _os_window_default(scan, s) + "(Version 1.7.2, tested.)"),
                             ("Events", "Every connection, as it happens, with the rule that decided it. Look here first "
                              "when something stops working."),
                             ("Rules", "Your decisions, and the starter rules (000-daprivacyscanner-…). Double-click one to "
                              "edit it; delete one to be asked again."),
                             ("Hosts, Applications, Addresses, Ports, Users", "The same connections grouped five ways. "
                              "Applications shows which program talks to which servers: the place to see what phones "
                              "home."),
                             ("Nodes", "The computers this window shows: just this one, unless you set up more."),
                             ("Preferences", "Pop-ups: how long a question waits and what happens when you don't answer. "
                              "Nodes: the daemon's own settings, its log level among them. Database: where the window "
                              "keeps its list of connections (In memory: leave it there)."),
                             ("Firewall", "OpenSnitch's own rules for connections coming in, apart from the rules for "
                              "programs. If ufw or firewalld is on (net.firewall_off), leave it alone: two firewalls "
                              "with different defaults get in each other's way.")],
                      commands=["opensnitch-ui &"] if s.window else [], done=s.window_running))

    # 6. what it keeps on the disk: the log level
    level = s.log_level
    level_text = "can't be read" if s.config is None else \
        f"isn't set, so 1 ({osn.LOG_LEVELS[1]})" if s.config.get("LogLevel") is None else \
        f"is {level} ({osn.LOG_LEVELS.get(level, '?')})" if level is not None else "isn't a number"
    low = s.config is not None and (level is None or level < 3)
    steps.append(Step("What OpenSnitch keeps on the disk, and the log level",
                      f"Here, OpenSnitch's log level {level_text}." if s.daemon else "",
                      parts=[("Kept in memory only", "The list of connections in the window (Events and the tabs "
                              "beside it), at its default, In memory: gone when the window closes or the computer "
                              "restarts. A connection a rule decides, allowed or blocked, is written nowhere else."),
                             ("Kept on the disk", "Each rule you make forever is a file in /etc/opensnitchd/rules named "
                              "after the website or program (deny-always-simple-www-example-org.json): only root can "
                              "read what is in it, but every account on this computer can list the names. And at the "
                              "log level OpenSnitch ships with (2), every answer you give, for whatever time (once "
                              "included: each later attempt asks, and is logged, again), every question left unanswered "
                              "and every rule you delete is a line in /var/log/opensnitchd.log naming the website or "
                              "program. The log is kept about seven weeks and every account can read it."),
                             ("Log level 3", "Warnings and errors only. In the app's tests the log stayed empty while "
                              "OpenSnitch blocked, allowed and saved rules, and the rules worked as before. If OpenSnitch "
                              "misbehaves, Preferences → Nodes → Log level IMPORTANT brings those lines back while you "
                              "look into it."),
                             ("Elsewhere", "A question that times out is also a desktop notification naming the "
                              "program and its command line (which can hold a web address): Plasma 6.7 kept no copy on "
                              "the disk in the app's tests, and Presentation mode turns banners off while you share "
                              "your screen. Snapshots (Snapper, Timeshift) keep rule files you delete later.")],
                      options=[option(check, "Set the log level to 3 (warnings only)", [RootChange(
                          "edit_config", {"target": "opensnitch", "values": {"LogLevel": "3"}},
                          f'Set "LogLevel": 3 in {osn.CONFIG}')], blockers=first + unreadable, recommended=True,
                          side_effects=[restart, "Undo it from History to put the level back."])] if low else [],
                      commands=[f"sudoedit {osn.CONFIG}", f"sudo systemctl restart {daemon}"] if low else [],
                      side_effects=['By hand: in the file, set the line "LogLevel": 3, then restart OpenSnitch (the '
                                    "commands below); or in OpenSnitch: Preferences → Nodes → Log level, WARNING."]
                      if low else [],
                      done=s.daemon and s.config is not None and not low))

    # 7. what the log already holds
    held = (s.log_size or 0) > 0 or s.old_logs > 0
    what = " and ".join(x for x in (f"{human_size(s.log_size)} in its log" if s.log_size else "",
                                    f"{s.old_logs} older cop{'ies' if s.old_logs != 1 else 'y'}" if s.old_logs else "") if x)
    steps.append(Step("Delete what the log already holds",
                      (f"OpenSnitch has {what}, written before the log level was raised: they can name websites and "
                       "programs you answered for." if held else "OpenSnitch's log is empty.") if s.daemon else
                      f"OpenSnitch isn't installed, but an earlier installation left {what}: they can name websites and "
                      "programs you answered for." if held else "OpenSnitch isn't installed, and no log of it was found.",
                      options=[option(check, "Empty the log and delete its older copies", [RootClear(
                          "clear_opensnitch_log", {}, "Empty /var/log/opensnitchd.log and delete its older copies")],
                          side_effects=(["Set the log level to 3 first (the step above), or the log fills again."]
                                        if low else []) + (["OpenSnitch keeps writing to the same file: at log level 3, "
                                                            "only warnings and errors."] if s.daemon else []))]
                      if held else [],
                      done=not held))

    # 8. the window's list of connections
    if s.database_file:
        steps.append(Step("Keep the list of connections in memory",
                          f"OpenSnitch's window saves every connection it shows to {s.database_file}: each program and "
                          "website, with the time, kept until it is purged.",
                          options=[option(check, "Keep it in memory", [
                              _os_window_setting(scan, "type", "0", "The list of connections in memory", "In OpenSnitch: "
                                                 "Preferences → Database, File", group="database"),
                              _os_window_setting(scan, "file", "file::memory:", "Not in a file", "", group="database")],
                              blockers=_os_close_window(s), recommended=True,
                              side_effects=[f"The file {s.database_file} stays until you delete it, once the window is "
                                            f"closed: {shell(['rm', s.database_file])}"])]))

    # 9. practice
    browser, get, drop = _os_browser(scan)
    steps.append(Step("Try it: watch OpenSnitch ask",
                      "With the window running, a few things to try. Nothing here changes the app's set-up; delete the "
                      "rules you make at the end.",
                      parts=[("A command that connects", "In a terminal, run the first command below. OpenSnitch asks "
                              "about curl. example.com has more than one address: where the window's default is allow, "
                              "curl gets through on the next one while the first waits for you, so it has usually "
                              "finished before you answer; where it is deny, curl waits for you, 10 seconds at most "
                              "(see “While a question is open” above). Choose from this executable, 30s, and Deny. Run it again within the 30 seconds: "
                              "now curl waits and gives up after 10 seconds, because Deny drops the connection without a "
                              "word. Next time choose Reject (the arrow beside Deny): curl fails at once. Then find them "
                              "all in the Events tab."),
                             ("A browser you haven't used yet", f"Install {browser} with the second command, start it "
                              "and open a page. It connects to several servers at once: allow it from this executable, "
                              "until reboot. Then try a rule for one website only and watch it ask again for the next "
                              "one, and the next: browsers contact dozens of servers, so allow a browser as a whole and "
                              "block trackers inside it (br.content_blocking)."),
                             ("The starter rules at work", "In the Events tab, a connection the starter rules blocked "
                              "shows the rule's name, 000-daprivacyscanner-deny-telemetry."),
                             ("Clean up", "In the Rules tab, delete the rules you made for curl and the browser, then "
                              "remove the browser with the last command.")],
                      commands=["curl -4 -m 10 https://example.com"] + [c for c in (get, drop) if c]))

    # 10. connectivity checks
    uri = ini.get(nm_config(host), "connectivity", "uri") if installed(host, "NetworkManager") else None
    nm_host = re.sub(r"^\w+://([^/:]+).*", r"\1", uri).lower() if uri else None
    listed = [h for h, _ in helper.OPENSNITCH_CONNECTIVITY]
    conn = osn.PREFIX + "deny-connectivity-checks" in s.own_rules
    here = (f" This computer's NetworkManager checks with {nm_host}, " + ("which the rule covers." if nm_host in listed
            else "which the rule doesn't cover: it serves a website too, so blocking it would block that." if nm_host ==
            "fedoraproject.org" else "which the rule doesn't cover.")) if nm_host else ""
    steps.append(Step("Connectivity checks: allowed unless you choose",
                      "Desktops and Firefox fetch a small page from a fixed server every few minutes to see whether "
                      "you're online and whether a Wi-Fi login page is in the way: that server, and your network, see "
                      "when this computer is online. They're allowed unless you block them here." + here
                      + (" Blocked now: undo it from History to allow them again." if conn else ""),
                      parts=[("Blocking them", "\n".join(f"{h} ({what})" for h, what in helper.OPENSNITCH_CONNECTIVITY)
                              + "\nThe dry run shows the rule file exactly as it is written.")] if not conn else [],
                      options=[option(check, "Block the connectivity checks", [RootChange(
                          "opensnitch_rules", {"set": "connectivity"},
                          "Add 000-daprivacyscanner-deny-connectivity-checks to /etc/opensnitchd/rules")],
                          blockers=first, side_effects=[
                              "NetworkManager then reports limited connectivity (a warning on the network icon), and "
                              "programs that ask it whether you're online may act as if you weren't (tested).",
                              "Wi-Fi login pages (hotels, trains) aren't detected: open any http:// page to reach one.",
                              "Turning NetworkManager's check off instead (net.connectivity_check) stops it without "
                              "the limited warning; this rule also covers Firefox's.", restart])] if not conn else [],
                      done=conn))

    # 11. deny mode
    acts = []
    if s.daemon_action not in ("deny", "reject"):
        acts.append(RootChange("edit_config", {"target": "opensnitch", "values": {"DefaultAction": "deny"}},
                               f'Set "DefaultAction": "deny" in {osn.CONFIG} (while the window isn\'t running)'))
    if s.window_action != "deny":
        acts.append(_os_window_setting(scan, "default_action", "0", "A question you don't answer is denied",
                                       "In OpenSnitch: Preferences → Pop-ups, its default action back to allow"))
    blockers = first + unreadable
    if s.settings_unreadable:
        blockers.append(f"The window's settings ({_os_settings(scan)}) can't be read, so the app can't tell whether a question you "
                        f"don't answer is denied, nor set it: “{STARTER}” says how to make them yours again.")
    if s.daemon and starter == "missing":
        blockers.append(f"Add the starter rules first (“{STARTER}”): without them deny mode cuts DNS and the network "
                        "the first time a question about them goes unanswered.")
    elif s.daemon and starter == "outdated":
        blockers.append(f"Bring the starter rules up to date first (“{STARTER}”): programs they allow were installed or "
                        "removed since, and one installed since, a VPN's service say, would be cut off in deny mode.")
    if any(a.kind == "qsettings" for a in acts):
        blockers += _os_close_window(s)
    # (deny mode goes by the window's default too: where that wasn't read, how it is known goes with it)
    inferred = {"unset": f"{osn.WINDOW_UNSET[0].upper()}{osn.WINDOW_UNSET[1:]}. ",
                "missing": "Its window isn't installed, so you aren't asked. "}.get(s.window_known, "")
    steps.append(Step(DENY_MODE,
                      ("Deny mode is on: nothing without a rule gets out unless you allow it. " + inferred + "Undo it from "
                       "History to go back to allow mode." if s.deny_mode else
                       (f"Whether it is on can't be told: {_os_untold(scan, s)}"
                        + (f" (“{STARTER}” says how to make them readable)." if s.settings_unreadable else ".")
                        if s.deny_mode is None else
                        "Now: allow mode." if s.daemon else "The starter rules leave OpenSnitch in allow mode.")
                       + f" {_os_let_through(s)} Deny mode blocks them instead. Turn it on once questions have become rare: "
                       "a week or two of normal use, answering forever for what you use every day."),
                      options=[option(check, "Turn on deny mode", acts, blockers=blockers, side_effects=[
                          "Until OpenSnitch's window is running after you log in, every connection without a rule is "
                          "blocked: your browser, mail, anything you haven't made a rule for."
                          + ("" if s.autostart else " Its tray menu's Autostart starts the window at login."),
                          "A question you miss blocks that connection: the program may fail without saying why "
                          "(look in the Events tab).",
                          "A VPN's service with no rule can't connect, and its kill switch then blocks everything: the "
                          "starter rules allow Mullvad's and OpenVPN; give another VPN's service a rule first (“Living "
                          "with it”, With a VPN).", restart, "Undo it from History to go back to allow mode."])]
                      if acts else [],
                      done=not acts and s.deny_mode is not None))

    # 12. living with it
    gone = remove(scan, debian="opensnitch python3-opensnitch-ui", arch="opensnitch", suse="opensnitch")
    steps.append(Step("Living with it", parts=[
        ("When something stops working", "Look in the Events tab for a denied connection and the rule that denied it; "
         "edit or delete that rule in the Rules tab."),
        ("After an update", "A program that moves, or (with checksums on) changes, may be asked about again: answer as "
         "before."),
        ("Pausing it", f"sudo systemctl stop {daemon}: connections then flow unchecked until it starts again "
         f"(sudo systemctl start {daemon})."),
        ("Removing it", "Undo the app's changes in History first (the rule files, the settings), then remove the "
         "package" + (f": {gone}" if gone else "") + "."),
        ("With a VPN", "Tested with Mullvad VPN. OpenSnitch decides before the VPN's own firewall, so the VPN's kill "
         "switch and lockdown mode work as before, also when OpenSnitch stops or crashes. The VPN's service and its "
         "tunnel need rules: the starter rules allow Mullvad's service and OpenVPN, and the kernel's connections, which "
         "is what a WireGuard tunnel is to OpenSnitch. Without them deny mode stopped Mullvad connecting, and its kill "
         "switch then kept the computer offline. Another VPN's service needs a rule (from this executable, forever) "
         "before you turn on deny mode. While the VPN itself blocks traffic (reconnecting, or lockdown mode while "
         "disconnected) OpenSnitch can still ask, and the Events tab shows as allowed a connection the VPN then "
         "dropped. Split tunnelling works as before: the programs it keeps out of the tunnel are asked about like any "
         "other. A website blocked by a rule is blocked at its lookup too, inside the tunnel: the program waits a few "
         "seconds for the lookup to time out rather than failing at once (Mullvad's own DNS blockers answer at once)."),
        ("Tor or Mullvad Browser in memory", "The app's own browsers run in a sandbox. Tor Browser reaches the "
         "internet only through tor, its own program, so tor is what OpenSnitch asks about. Mullvad Browser's "
         "connections, when its panel runs it through pasta (its sandbox's network), come from pasta: the question "
         "names /usr/bin/passt.avx2 (or passt), the program pasta runs, with pasta's command line, never the browser "
         "(tested). Allowing it allows whatever else runs through pasta (Podman's containers, for one), so allow it "
         "until reboot rather than forever; a rule for one website still works."),
    ]))

    state = ("" if not s.daemon else
             f" It is in deny mode now. {inferred}".rstrip() if s.deny_mode else
             f" Whether it is in deny mode can't be told: {_os_untold(scan, s)}." if s.deny_mode is None else
             " It is in allow mode now: " + ("while its window isn't running, connections" if s.window_action == "deny" and s.daemon_action
                                             and not s.settings_unreadable else "some connections")
             + " are let through without an answer from you, until you turn on deny mode (the step near the end, which says "
             "which).")
    return Guide(check.id, "Set up OpenSnitch, an outgoing firewall",
                 "OpenSnitch asks you before a program on this computer connects out. This guide explains it as it goes, "
                 "part by part. The app installs nothing itself (the commands are yours to run), and what it changes "
                 "here is undone from History, except emptying OpenSnitch's log." + state, steps)
