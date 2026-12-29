"""Listening sockets from `ss`: shared by the exposed_services context key and the network checks."""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field

from .host import Host

SS_ARGS = ("ss", "-tulpnH")
WILDCARDS = frozenset({"0.0.0.0", "[::]", "*", "[::ffff:0.0.0.0]"})
# expected UDP listeners: DHCP clients (68, 546). mDNS (5353) is net.hostname_broadcast's.
EXPECTED_UDP = frozenset({68, 546, 5353})
DEFAULT_EPHEMERAL = (32768, 60999)
_PROCESS = re.compile(r'\(\("([^"]+)"(?:,pid=(\d+))?')
# what usually listens on a port, to say in plain words what is exposed (a guess: the process
# name, when ss can see it, is shown too)
PORT_NAMES = {
    22: "SSH", 23: "Telnet", 53: "DNS", 80: "web server", 111: "rpcbind (NFS)", 139: "Windows file sharing (SMB)",
    443: "web server", 445: "Windows file sharing (SMB)", 631: "CUPS printing", 2049: "NFS", 3000: "development server",
    3306: "MySQL/MariaDB", 3389: "remote desktop (RDP)", 5000: "development server", 5355: "LLMNR name resolution",
    5432: "PostgreSQL", 5900: "VNC remote desktop", 5901: "VNC remote desktop", 6379: "Redis", 8000: "development server",
    8080: "web server", 9090: "Cockpit web console", 27017: "MongoDB",
}
for _p in range(1714, 1765):
    PORT_NAMES.setdefault(_p, "KDE Connect / GSConnect")


@dataclass(frozen=True)
class Listener:
    proto: str               # tcp | udp
    address: str             # as ss prints it, e.g. 0.0.0.0, [::], 127.0.0.53%lo
    port: int
    process: str | None = None
    pid: int | None = None   # ss names the process only for the user's own sockets, or as root

    @property
    def interface(self) -> str | None:
        """The interface a socket is bound to (127.0.0.53%lo -> lo)."""
        return self.address.split("%", 1)[1] if "%" in self.address else None

    @property
    def host_part(self) -> str:
        return self.address.split("%", 1)[0]

    @property
    def wildcard(self) -> bool:
        return self.host_part in WILDCARDS and self.interface in (None, "")

    @property
    def families(self) -> frozenset[int]:
        """The versions of IP it can be reached over: ss writes * for a socket that takes both, [::] for one of IPv6 alone."""
        if self.host_part.lower().startswith("[::ffff:"):
            return frozenset({4})
        return frozenset({6}) if self.host_part.startswith("[") else frozenset({4, 6}) if self.host_part in ("*", "::") else frozenset({4})

    @property
    def ip(self) -> str:
        """The address alone: [2001:db8::5] -> 2001:db8::5, 192.168.1.5 -> 192.168.1.5."""
        return self.host_part.strip("[]")

    @property
    def loopback(self) -> bool:
        """Bound to this computer alone: a loopback address, or the loopback interface."""
        if self.interface == "lo":
            return True
        try:
            a = ipaddress.ip_address(self.ip)
        except ValueError:
            return False
        return a.is_loopback or (isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped is not None
                                 and a.ipv4_mapped.is_loopback)

    def label(self) -> str:
        parts = [p for p in (PORT_NAMES.get(self.port), self.process) if p]
        where = "" if self.wildcard else f" on {self.ip}" + (f" ({self.interface})" if self.interface else "")
        return f"{self.port}/{self.proto}" + (f" ({', '.join(parts)})" if parts else "") + where


def parse_ss(text: str) -> list[Listener]:
    out = []
    for line in text.splitlines():
        f = line.split()
        if len(f) < 5 or f[0] not in ("tcp", "udp"):
            continue
        addr, _, port = f[4].rpartition(":")
        if not port.isdigit():
            continue
        proc = _PROCESS.search(line)
        out.append(Listener(f[0], addr, int(port), proc.group(1) if proc else None,
                            int(proc.group(2)) if proc and proc.group(2) else None))
    return out


def ephemeral_range(host: Host) -> tuple[int, int]:
    try:
        text = host.read_sys("/proc/sys/net/ipv4/ip_local_port_range")
        lo, hi = (int(x) for x in (text or "").split())
        return lo, hi
    except Exception:  # noqa: BLE001 - unreadable or malformed: the kernel default
        return DEFAULT_EPHEMERAL


# the sections of `resolvectl status`: the settings for all of it, each link's, and since systemd 258 each DNS delegate's (a domain
# with servers of its own, dns-delegate.d), which come last and were taken for more of the last link's, a VPN's mostly
RESOLVED_SECTION = re.compile(r"^(?:Global|Link \d+ \((\S+)\)|(Delegate \S.*?)\s*$)")


def resolved_section(line: str) -> str | None:
    """Whose settings follow a line of `resolvectl status`: "Global", an interface's name, "Delegate corp"; None for any other line."""
    m = RESOLVED_SECTION.match(line)
    return (m.group(1) or m.group(2) or "Global") if m else None


def shown_section(section: str) -> str:
    """A section as it is said: a delegate's name is its file's, a company's perhaps."""
    return "the global DNS settings" if section == "Global" else "a DNS delegate" if by_route(section) else section


def by_route(section: str) -> bool:
    """Whether systemd-resolved asks the servers of a section by the route to each: they have no link of their own."""
    return section == "Global" or section.startswith("Delegate ")


# interfaces that reach only this computer's own containers and virtual machines (Docker's, Podman's, libvirt's, LXC's
# bridges and the virtual cables to them): a service bound to their address isn't offered to other machines
HOST_ONLY_IFACES = re.compile(r"^(docker\d*|br-[0-9a-f]{12}|virbr\d+|lxcbr\d+|lxdbr\d+|podman\d+|cni-?\w*|veth\w*|vnet\d+|"
                              r"incusbr\d+)$")
# a VPN's own: what a firewall lets in on one is open to the machines on that VPN, not to the network this one is on
VPN_IFACES = re.compile(r"^(tailscale\d+|wg[\w-]*|tun\d+|tap\d+|zt\w+|nordlynx|netbird\d*|wt\d+)$")
# servers in the ephemeral range that answer nobody who doesn't hold a peer's key: WireGuard's port and Tailscale's.
# Reachable, but silent to everyone else; listed, never counted as an exposed service
SILENT_UDP = {51820: "WireGuard", 41641: "Tailscale"}
SILENT_PROCESSES = {"tailscaled": "Tailscale", "wireguard-go": "WireGuard", "boringtun": "WireGuard"}


def address_interfaces(host: Host) -> dict[str, str] | None:
    """{address: interface} of this computer's own addresses (`ip -o addr show`, which needs no root), or None
    without `ip`."""
    r = host.run("ip", "-o", "addr", "show")
    if not r.ok:
        return None
    out = {}
    for line in r.stdout.splitlines():
        m = re.match(r"^\d+:\s+(\S+?)(?:@\S+)?\s+inet6?\s+([0-9a-fA-F:.]+)/", line)
        if m:
            out[m.group(2).lower()] = m.group(1)
    return out


def silent(s: Listener) -> str | None:
    """What a listener is when it is one of the servers that answer only their peers (WireGuard, Tailscale)."""
    if s.proto != "udp":
        return None
    return SILENT_PROCESSES.get(s.process or "") or (SILENT_UDP.get(s.port) if s.process in (None, "") else None)


def _bound_to_others(s: Listener, addresses: dict[str, str] | None) -> bool:
    """Whether other machines can reach a listener's address: every interface, or an address of one of this
    computer's network interfaces other than loopback and the host-only bridges of containers and virtual machines (a
    LAN address, a public IPv6 one, a link-local one on its interface). An address no interface has is bound ahead of
    one (systemd-resolved's extra stub on Docker's 172.17.0.1, IP_FREEBIND, seen on Omarchy): nothing reaches it.
    Without the list of addresses, only sockets bound to every interface count."""
    if s.loopback:
        return False
    if s.wildcard:
        return True
    if addresses is None:
        return False
    iface = s.interface or addresses.get(s.ip.lower())
    if not iface:
        return False
    return iface != "lo" and not HOST_ONLY_IFACES.match(iface)


def reached(listeners: list[Listener], one: Listener, addresses: dict[str, str] | None = None) -> list[Listener]:
    """The sockets behind a service (one of exposed(), which has each port once): on each address other machines reach it at."""
    return [s for s in listeners if (s.proto, s.port) == (one.proto, one.port) and _bound_to_others(s, addresses)]


def families(listeners: list[Listener], one: Listener, addresses: dict[str, str] | None = None) -> frozenset[int]:
    """The versions of IP a service is reached over, on any address."""
    return frozenset().union(*(s.families for s in reached(listeners, one, addresses)))


def exposed(listeners: list[Listener], ephemeral: tuple[int, int] = DEFAULT_EPHEMERAL,
            addresses: dict[str, str] | None = None, with_silent: bool = False) -> list[Listener]:
    """Services reachable from other machines: bound to all interfaces, or to an address other machines can reach
    (a LAN or public address: Samba, CUPS or sshd bound to one), except the expected UDP listeners and UDP sockets
    on ephemeral ports (clients, such as browsers and DNS lookups, which ss -u lists alongside servers). WireGuard's
    and Tailscale's ports answer only their peers: left out, or with `with_silent` included. The same port on IPv4
    and IPv6 counts once."""
    out, seen = [], set()
    for s in listeners:
        if not _bound_to_others(s, addresses):
            continue
        quiet = silent(s)
        if quiet and not with_silent:
            continue
        if s.proto == "udp" and not quiet and (s.port in EXPECTED_UDP or ephemeral[0] <= s.port <= ephemeral[1]):
            continue
        if (s.proto, s.port) in seen:
            continue
        seen.add((s.proto, s.port))
        out.append(s)
    return sorted(out, key=lambda s: (s.proto, s.port))


# ------------------------------------------------------------------ firewall rules

def _port_set(spec: str) -> list[tuple[int, int, str | None]]:
    """"22/tcp", "80,443/tcp", "1714:1764/udp", "1025-65535/tcp", "8080" -> [(lo, hi, proto or None)]."""
    ports, _, proto = spec.partition("/")
    out = []
    for part in ports.split(","):
        lo, _, hi = part.replace("-", ":").partition(":")
        if not lo.isdigit() or (hi and not hi.isdigit()):
            return []
        out.append((int(lo), int(hi or lo), proto or None))
    return out


@dataclass
class FirewallRules:
    """Which incoming ports a firewall lets through. `allows` answers True, False, or None when
    it can't tell (a rule that names an app profile, a rich rule, an unknown policy)."""
    tool: str
    default_allows: bool | None                         # the incoming policy: accept or not
    open_ports: list[tuple[int, int, str | None]]
    unparsed: int = 0                                   # allow rules this couldn't read
    vpn: list[str] = field(default_factory=list)        # VPNs' interfaces it lets something in on, and nowhere else

    def allows(self, port: int, proto: str) -> bool | None:
        if self.default_allows:
            return True
        if any(lo <= port <= hi and p in (None, proto) for lo, hi, p in self.open_ports):
            return True
        if self.default_allows is None or self.unparsed:
            return None
        return False


# ufw application profiles that are only a port, for the common ones; others are left unknown
UFW_PROFILES = {"openssh": "22/tcp", "ssh": "22/tcp", "cups": "631", "samba": "137,138/udp",
                "kde connect": "1714:1764", "gsconnect": "1714:1764"}


_UFW_RULE = re.compile(r"^(.+?)\s+(ALLOW|LIMIT|DENY|REJECT)(?:\s+(IN|OUT|FWD))?(?:\s+|$)")
# the application profile ufw prints after a rule's ports, "(KDE Connect)" or "(KDE Connect (v6))", and "(v6)" alone
_UFW_ON = re.compile(r"\s+on\s+(\S+)$")
_UFW_TAIL = re.compile(r"\s*\((?:[^()]|\([^()]*\))*\)$")


def parse_ufw_status(text: str) -> FirewallRules | None:
    """`ufw status verbose`, or None when ufw is inactive. The columns are padded to a width, and a To column wider
    than it is followed by one space: CachyOS's "1714:1764/udp (KDE Connect) ALLOW IN    Anywhere"."""
    if not re.search(r"^Status: active", text, re.M):
        return None
    m = re.search(r"^Default: (\w+) \(incoming\)", text, re.M)
    rules = FirewallRules("ufw", None if not m else m.group(1) == "allow", [])
    body = text.split("----", 1)[1] if "----" in text else ""
    for line in body.splitlines():
        m = _UFW_RULE.match(line)
        if not m or m.group(2) not in ("ALLOW", "LIMIT") or m.group(3) in ("OUT", "FWD"):
            continue
        to = m.group(1).strip()
        on = _UFW_ON.search(to)                         # "22/tcp on eth0", "Anywhere (v6) on tailscale0"
        if on:
            # a rule for one interface opens nothing to the network when that is a VPN's, or this computer's own
            # virtual machines' (`ufw allow in on tailscale0` read as every port open to everyone)
            if on.group(1) == "lo" or HOST_ONLY_IFACES.match(on.group(1)):
                continue
            if VPN_IFACES.match(on.group(1)):
                rules.vpn += [on.group(1)] if on.group(1) not in rules.vpn else []
                continue
            to = to[:on.start()]
        profile = UFW_PROFILES.get(re.sub(r"\s*\(v6\)$", "", to).lower())
        while profile is None and _UFW_TAIL.search(to):
            to = _UFW_TAIL.sub("", to)
        to = profile or UFW_PROFILES.get(to.lower(), to)
        if to.lower() == "anywhere":
            rules.open_ports.append((0, 65535, None))
            continue
        ports = _port_set(to.split()[-1]) if to.split() else []
        if ports:
            rules.open_ports += ports
        else:
            rules.unparsed += 1
    return rules


def firewalld_field(text: str, name: str) -> list[str]:
    """A line of `firewall-cmd --zone=Z --list-all`, its words."""
    m = re.search(rf"^\s*{name}:[ \t]*(.*)$", text, re.M)
    return m.group(1).split() if m else []


def outside_links(host: Host) -> list[str]:
    """This computer's interfaces something can come in by from a network now: not its own, its containers' and virtual
    machines', nor a VPN's; nor one with no cable or network on it, or that is part of a bridge or a bond that is listed
    itself (what comes in by it comes in by that one; a network card in a container's or a virtual machine's bridge lets
    the network into that). One whose state can't be read is."""
    tunnels = vpn_links(host)

    def idle(name: str) -> bool:
        try:
            state = host.sys_path(f"/sys/class/net/{name}/operstate").read_text().strip()
        except (OSError, ValueError):
            state = ""
        return state in ("down", "lowerlayerdown", "notpresent")

    def part_of(name: str) -> str:
        try:
            return os.path.basename(os.readlink(host.sys_path(f"/sys/class/net/{name}/master")))
        except (OSError, ValueError):
            return ""
    found = [i for i in _ifaces(host) if i != "lo" and i not in tunnels and not HOST_ONLY_IFACES.match(i)
             and not VPN_IFACES.match(i) and not idle(i)]
    return [i for i in found if part_of(i) not in found]


def firewalld_zone_reach(text: str) -> tuple[str, list[str]]:
    """Who reaches the interfaces a firewalld zone is for (`--list-all`): "lan"; "host" when they are all this
    computer's own containers' and virtual machines' bridges (libvirt's and Docker's own zones, which accept
    everything); "vpn" when they are VPNs' too. And their names."""
    ifaces = firewalld_field(text, "interfaces")
    others = [i for i in ifaces if i != "lo" and not HOST_ONLY_IFACES.match(i)]
    if not ifaces or firewalld_field(text, "sources") or any(not VPN_IFACES.match(i) for i in others):
        return "lan", ifaces
    return ("vpn" if others else "host"), others or ifaces


def parse_firewalld_zone(text: str, service_ports: dict[str, list[str]]) -> FirewallRules:
    """`firewall-cmd --zone=Z --list-all`; `service_ports` maps a service name to its ports
    (from `firewall-cmd --info-service`), or to [] when unknown."""
    target = (firewalld_field(text, "target") or ["default"])[0]
    rules = FirewallRules("firewalld", target.upper() == "ACCEPT", [])
    for spec in firewalld_field(text, "ports"):
        rules.open_ports += _port_set(spec)
    for svc in firewalld_field(text, "services"):
        ports = service_ports.get(svc)
        if not ports:
            rules.unparsed += 1
        for spec in ports or []:
            rules.open_ports += _port_set(spec)
    # a port of this computer's own that another one leads to, whether or not it is open itself; one that leads on to
    # another computer (toaddr) opens nothing here
    for port, proto, to_port, to_addr in re.findall(r"\bport=([\d-]+):proto=(\w+):toport=([\d-]*):toaddr=(\S*)", text):
        if not to_addr or to_addr.startswith(("127.", "::1")):
            rules.open_ports += _port_set(f"{to_port or port}/{proto}")
    # what lets in by more than a port: rich rules, a whole protocol, whatever comes from a port
    if re.search(r"^\s*rich rules:[ \t]*\n\s+\S", text, re.M) or {"tcp", "udp"} & set(firewalld_field(text, "protocols")) \
            or firewalld_field(text, "source-ports"):
        rules.unparsed += 1
    return rules


# ------------------------------------------------------------------ VPN and IPv6 (context keys)

def _ifaces(host: Host) -> list[str]:
    try:
        return sorted(os.listdir(host.sys_path("/sys/class/net")))
    except OSError:
        return []


IFF_TUN, IFF_TAP = 0x0001, 0x0002


def vpn_links(host: Host) -> list[str]:
    """Interfaces that are VPN tunnels: WireGuard, or TUN devices (OpenVPN and most VPN apps).
    TAP devices are left out: they carry Ethernet frames, as libvirt's vnetN do for virtual machines.
    Whether a tunnel carries this machine's internet traffic is `internet_links`'."""
    out = []
    for name in _ifaces(host):
        p = host.sys_path(f"/sys/class/net/{name}")
        try:
            uevent = (p / "uevent").read_text()
        except OSError:
            uevent = ""
        if "DEVTYPE=wireguard" in uevent:
            out.append(name)
            continue
        try:
            flags = (p / "tun_flags").read_text().strip()
        except OSError:
            continue
        try:
            if int(flags, 16) & (IFF_TUN | IFF_TAP) == IFF_TAP:
                continue
        except ValueError:
            pass
        out.append(name)
    return out


# /sys/class/net/NAME/type, linux/if_arp.h: IPv4 or IPv6 in IP, 6in4, GRE, and none of its own (TUN, WireGuard, IPsec's)
_IN_OTHER_PACKETS = {"768", "769", "776", "778", "823", "65534"}


def tunnel_links(host: Host, addresses: dict[str, str] | None = None) -> dict[str, bool]:
    """Every interface that a connection can come in by inside another one (a VPN's, or a tunnel's), and whether it is WireGuard's: what
    brings those in needs a port or protocol of its own. More than vpn_links: a TAP device with an address (OpenVPN's, ZeroTier's; a
    virtual machine's has none), PPP that isn't this computer's own way to the internet, and tunnels of the kernel's."""
    named = {i for a, i in (addresses or {}).items() if not a.lower().startswith("fe80:")}
    out = {}
    for name in _ifaces(host):
        p = f"/sys/class/net/{name}"
        event, kind = host.read_sys(f"{p}/uevent") or "", (host.read_sys(f"{p}/type") or "").strip()
        wireguard, ppp = "DEVTYPE=wireguard" in event, "DEVTYPE=ppp" in event or kind == "512"
        tun = (host.read_sys(f"{p}/tun_flags") or "").strip()
        if not wireguard and not tun and not ppp and kind not in _IN_OTHER_PACKETS or HOST_ONLY_IFACES.match(name):
            continue
        idle = addresses is not None and name not in named          # (sit0 and tunl0 are there as soon as their module is)
        if idle and not wireguard and (not tun or name not in vpn_links(host)) or ppp and name in internet_links(host):
            continue
        out[name] = wireguard
    return out


# any public address will do: a route lookup sends nothing
PUBLIC_PROBE = {4: "1.1.1.1", 6: "2606:4700:4700::1111"}


# how `ip route get` fails where there is no way out: no route, or one that refuses (unreachable, prohibit, blackhole),
# or no such protocol. Any other failure (no answer in time, a sandbox that lets nothing ask) says nothing of the route
_NO_WAY_OUT = re.compile(r"RTNETLINK answers: (?:Network is unreachable|No route to host|Invalid argument|Permission denied|"
                         r"Operation not supported|Address family not supported)", re.I)


def route_links(host: Host, family: int) -> set[str] | None:
    """The interface the kernel would send this machine's internet traffic through, for IPv4 or IPv6
    (empty when there is no route; None when that couldn't be read, which isn't the same). Asked with `ip route get`, which follows policy routing: wg-quick,
    NetworkManager's WireGuard and VPN apps such as Mullvad's route everything into the tunnel with
    rules and a table of their own, leaving the main table's default route on the LAN. Without `ip`,
    the main table's default routes."""
    r = host.run("ip", f"-{family}", "route", "get", PUBLIC_PROBE[family])
    if r.missing:
        return default_route_links_v6(host) if family == 6 else default_route_links_v4(host)
    first = r.stdout.strip().splitlines()[0] if r.ok and r.stdout.strip() else ""
    m = re.search(r"\bdev (\S+)", first)
    if re.match(r"(unreachable|prohibit|blackhole|throw)\b", first) or _NO_WAY_OUT.search(r.stderr) \
            or m and m.group(1) == "lo":
        return set()
    if not m:
        return set() if family == 6 and host.read_sys("/proc/net/if_inet6") is None else None       # IPv6 is off
    return {m.group(1)}


def internet_route(host: Host, family: int) -> set[str]:
    """route_links, with what couldn't be read as none: for a caller that says nothing for sure from an empty one."""
    return route_links(host, family) or set()


def routes_unread(host: Host) -> list[str]:
    """The IP versions whose way to the internet couldn't be read."""
    return [f"IPv{f}" for f in (4, 6) if route_links(host, f) is None]


def internet_links(host: Host) -> set[str]:
    """The interfaces carrying this machine's internet traffic, IPv4 and IPv6."""
    return internet_route(host, 4) | internet_route(host, 6)


def carrying_vpn_links(host: Host, tunnels: list[str] | None = None) -> list[str]:
    """The VPN tunnels that carry this machine's internet traffic (not a split tunnel or a mesh
    network such as Tailscale without an exit node)."""
    tunnels = vpn_links(host) if tunnels is None else tunnels
    if not tunnels:
        return []
    routed = internet_links(host)
    return [t for t in tunnels if t in routed]


def default_route_links_v4(host: Host) -> set[str]:
    """Interfaces with an IPv4 route to 0.0.0.0 in the main table (a default route, or OpenVPN's
    0.0.0.0/1). Policy routing isn't seen here: see `internet_route`."""
    out = set()
    for line in (host.read_sys("/proc/net/route") or "").splitlines()[1:]:
        f = line.split()
        if len(f) > 2 and f[1] == "00000000":
            out.add(f[0])
    return out


def default_route_links_v6(host: Host) -> set[str]:
    out = set()
    for line in (host.read_sys("/proc/net/ipv6_route") or "").splitlines():
        f = line.split()
        if len(f) >= 10 and f[0] == "0" * 32 and f[1] == "00" and f[9] != "lo":
            out.add(f[9])
    return out


def global_ipv6(host: Host) -> dict[str, list[str]]:
    """Global (internet-routable) IPv6 addresses per interface, from /proc/net/if_inet6: scope 0,
    excluding unique-local fc00::/7."""
    out: dict[str, list[str]] = {}
    for line in (host.read_sys("/proc/net/if_inet6") or "").splitlines():
        f = line.split()
        if len(f) < 6 or f[3] != "00" or f[0][:2].lower() in ("fc", "fd"):
            continue
        addr = ":".join(f[0][i:i + 4] for i in range(0, 32, 4))
        out.setdefault(f[5], []).append(addr)
    return out
