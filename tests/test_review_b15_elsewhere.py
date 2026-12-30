"""What the last reader found in the firewalls' advice (2026-12-30): somebody else than who is connected now, a VPN's own port in a zone that keeps it to some, and
rules for what runs on this computer alone."""

from __future__ import annotations

import socket

import pytest

from conftest import make_host, make_scan
from daprivacyscanner import helper, peer
from daprivacyscanner import network as net
from daprivacyscanner.checks.guides import network, remote_access
from daprivacyscanner.fix import RootChange
from daprivacyscanner.network import Listener
from fakes import FakeSystem
from test_review_b14_helper import request, write
from test_review_b15_answers import ALONE, CARDS, LINK, ONE_OF_THEM, SHUT, VNC, WIRED, trusted
from test_review_b15_helper import root, ufw  # noqa: F401 - fixtures
from test_review_b15_lockout import KNOWN, OFFLINE, RICH, START, STOCK, firewalld, listed  # noqa: F401
from test_review_b15_narrow import FROM_LAN, NONE
from test_review_b15_policies import POLICIES
from test_review_b15_rules import HERE, MINE, SSHD, UNTOLD, UUID, ZONE, use
from test_review_b15_ufw import FEW, by_hand

SSH = {"SSH_CONNECTION": "10.0.0.2 5000 10.0.0.1 22"}
BY_SSH = {"env": SSH, "listeners": [SSHD, VNC], "procs": ["sshd", "x11vnc"]}
HOME = {f"{MINE}home.xml": '<zone><source address="10.0.0.0/8"/><service name="ssh"/></zone>'}


# ------------------------------------------------------------------ who else comes by SSH

@pytest.fixture
def also(monkeypatch):
    """What else there is to know that the guide says."""
    real, know = network._firewalld_remote, []
    monkeypatch.setattr(network, "_firewalld_remote", lambda *a: know.append(real(*a)) or know[-1])
    return lambda: know[-1][2]


@pytest.mark.parametrize("files, by", [({f"{MINE}public.xml": NONE.format(FROM_LAN)}, "public"), ({**SHUT, **HOME}, "home")])
def test_a_desktop_through_ssh_is_kept_out_with_a_word(firewalld, also, files, by):  # noqa: F811
    """SSH from the home network alone, and VNC through SSH: firewalld was started without a word, or a rule was given that did nothing (that address is let in by the zone `home`)."""
    assert firewalld(files, KNOWN, **BY_SSH) == ("", [])
    assert also() == [f"22/tcp (SSH and VNC (x11vnc), through SSH) is let in for some alone, by its zone {by}, and stays so: who isn't among those can't connect there any more. "
                      "To let it in for everyone: sudo firewall-offline-cmd --add-port=22/tcp"]
    assert firewalld({}, KNOWN, **BY_SSH) == ("", []) and not also()                     # (SSH let in for everyone)
    said, cmds = firewalld(SHUT, KNOWN, **BY_SSH)
    assert cmds[-1] == OFFLINE + "--add-port=22/tcp && " + START and not also()
    said, cmds = firewalld({**SHUT, **trusted('<source address="10.9.0.0/16"/>')}, KNOWN, **BY_SSH)     # (who is there now isn't let in either)
    assert cmds[-1] == ALONE and not also()


@pytest.mark.parametrize("files, why", [
    ({f"{MINE}drop.xml": '<zone target="DROP"><source address="198.51.100.0/24"/></zone>'}, "the zone drop is for some networks, addresses or network cards, and doesn't let that in"),
    ({f"{MINE}public.xml": ZONE.format('<rule family="ipv4"><source address="198.51.100.0/24"/><reject/></rule>')}, "the zone public has rules that turn some connections away"),
    ({f"{MINE}block.xml": '<zone target="%%REJECT%%"><interface name="wlan0"/></zone>'}, "the zone block is for some networks, addresses or network cards, and doesn't let that in"),
    ({f"{MINE}lan.xml": '<zone><source address="10.9.0.0/16"/><service name="ssh"/></zone>'}, "")])
def test_what_else_can_keep_those_out(firewalld, also, files, why):  # noqa: F811
    assert firewalld(files, KNOWN, **BY_SSH) == ("", [])
    assert also() == ([f"Somebody who uses VNC (x11vnc), through SSH from another address than yours can be kept out: {why}."] if why else [])
    assert firewalld(files, KNOWN, env=SSH, listeners=[SSHD]) == ("", []) and not also()
    # said once, where it is in the way of who is connected now as well
    said, _ = firewalld({f"{MINE}drop.xml": '<zone target="DROP"><source address="10.0.0.0/8"/></zone>'}, KNOWN, **BY_SSH)
    assert "the zone drop is for" in said and not also()


def test_and_with_ufw(cat, tmp_path, monkeypatch):
    from test_guides import build, options, rooted
    said = "Somebody who uses VNC (x11vnc), through SSH from another one, which one of them turns away or none lets in, can't connect any more."
    for n, (env, listeners) in enumerate([(SSH, [SSHD, VNC]), (SSH, [SSHD]), ({}, [SSHD, VNC])]):
        host = rooted(make_host(tmp_path / str(n), files={"/etc/ufw/ufw.conf": "ENABLED=no\n", "/etc/default/ufw": f"IPV6=yes\n{POLICIES}",
                                                          "/proc/50/comm": "sshd\n", "/proc/51/comm": ("x11vnc" if VNC in listeners else "bash") + "\n"}, env=env, commands=LINK),
                      FakeSystem(), monkeypatch)
        o = options(build(cat, host, "net.firewall_off", listeners=listeners))["Turn on ufw, still allowing your remote access"]
        assert (said in " ".join(o.side_effects)) is (n == 0) and not o.blockers


def table(*pairs, state="01"):
    return "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" + "".join(
        f"   {n}: {peer._keys(*here)[0]} {peer._keys(*there)[0]} {state} 00000000:00000000 02:000A0000 00000000     0        0 4711 2 0 20 4 30 10 -1\n" for n, (here, there) in enumerate(pairs))


ME, THEY = ("10.0.0.1", 22), ("10.0.0.2", 5000)


@pytest.mark.parametrize("files, uses", [
    ({"/proc/net/tcp": table((ME, THEY))}, [HERE]), ({}, [HERE]),
    ({"/proc/net/tcp": table((ME, ("10.0.0.9", 5000)))}, [UNTOLD, UNTOLD]), ({"/proc/net/tcp": table((ME, ("10.0.0.2", 5001)))}, [UNTOLD, UNTOLD]),
    ({"/proc/net/tcp": table((ME, THEY), state="06")}, [UNTOLD, UNTOLD]), ({"/proc/net/tcp": table((THEY, ME))}, [UNTOLD, UNTOLD]),
    ({"/proc/net/tcp": table(), "/proc/net/tcp6": table((("::ffff:10.0.0.1", 22), ("::ffff:10.0.0.2", 5000)))}, [HERE])])
def test_the_ssh_of_the_day_a_desktop_was_started(tmp_path, files, uses):
    """`vncserver -localhost` or tmux started over SSH from the home network, and used today from elsewhere: SSH_CONNECTION is still that day's, and ufw's rules were held against it."""
    host = make_host(tmp_path, files={"/proc/50/comm": "sshd\n", "/proc/51/comm": "x11vnc\n", **files}, env=SSH, commands=LINK)
    remote = remote_access(make_scan(host, listeners=[SSHD, VNC]))
    assert network.ufw_used(remote) == uses and remote[0].session and remote[0].ports == ("22/tcp",)


def test_and_the_port_it_was_at(tmp_path):
    """sshd has been moved to another port since: the old one was let in, and the new one shut."""
    moved = Listener("tcp", "0.0.0.0", 2222, "sshd")
    for n, (files, port) in enumerate((({"/proc/net/tcp": table()}, "2222/tcp"), ({"/proc/net/tcp": table((ME, THEY))}, "22/tcp"))):
        host = make_host(tmp_path / str(n), files={"/proc/50/comm": "sshd\n", **files}, env=SSH, commands=LINK)
        assert [r.ports for r in remote_access(make_scan(host, listeners=[moved]))] == [(port,)]
    host = make_host(tmp_path / "x", files={"/proc/net/tcp": table()}, env=SSH, commands=LINK)
    assert remote_access(make_scan(host, listeners=[]))[0].unknown


NAMELESS = [Listener("tcp", "0.0.0.0", p) for p in (22, 2222)]          # (as `ss` shows root's to anybody else)


@pytest.mark.parametrize("config, mode, listeners, ports", [
    ("Port 2222\n", 0, NAMELESS, ("22/tcp", "2222/tcp")), ("# Port 22\n", 0o644, NAMELESS, ("22/tcp", "2222/tcp")), ("Port 2222\n", 0o644, NAMELESS, ("22/tcp", "2222/tcp")),
    ("Port 2222\n", 0, NAMELESS[1:], ("2222/tcp",)),
    # one more that nothing says whose it is: it can be the one
    ("Port 2222\n", 0, [NAMELESS[1], Listener("tcp", "0.0.0.0", 3333)], ("2222/tcp", "?")), ("Port 3333\n", 0o644, [*NAMELESS, Listener("tcp", "0.0.0.0", 4444)], ("22/tcp", "2222/tcp", "?")),
    ("Port 2222\n", 0, [NAMELESS[1], Listener("tcp", "0.0.0.0", 3333, "node")], ("2222/tcp",)), ("Port 2222\n", 0, [NAMELESS[0], Listener("tcp", "0.0.0.0", 2222, "node")], ("22/tcp",)),
    ("Port 2222\n", 0, [NAMELESS[0], Listener("tcp", "127.0.0.1", 2222)], ("22/tcp",)), ("Port 2222\n", 0, [NAMELESS[0], Listener("udp", "0.0.0.0", 2222)], ("22/tcp",))])
def test_the_port_of_that_day_counts_where_ssh_may_still_be_there(tmp_path, config, mode, listeners, ports):
    """sshd at 2222 and a container's at 22, settings that only root reads: 22 was let in, and 2222 shut, by which one is connected."""
    host = make_host(tmp_path, files={"/proc/50/comm": "sshd\n", "/proc/51/comm": "x11vnc\n", "/proc/net/tcp": table(), "/etc/ssh/sshd_config": config}, env={"SSH_CONNECTION": "10.0.0.2 5000 10.0.0.1 2222"}, commands=LINK)
    path = host.sys_path("/etc/ssh/sshd_config")
    path.chmod(mode)
    try:
        remote = remote_access(make_scan(host, listeners=[*listeners, VNC]))
    finally:
        path.chmod(0o644)
    assert [(r.name, r.ports, r.unknown, r.client) for r in remote] == [(name, tuple(p for p in ports if p != "?"), "?" in ports, "") for name in ("ssh", "vnc")]


@pytest.mark.parametrize("said", ["10.0.0.2 x 10.0.0.1 22", "10.0.0.2 5000 10.0.0.1 y", "10.0.0.2 \u00b2 10.0.0.1 22", "10.0.0.2 5000 10.0.0.1 \u00b2", "10.0.0.2 99999 10.0.0.1 22", "10.0.0.2 5000 10.0.0.1"])
def test_a_variable_somebody_wrote(tmp_path, said):
    host = make_host(tmp_path, files={"/proc/50/comm": "sshd\n", "/proc/net/tcp": table()}, env={"SSH_CONNECTION": said}, commands=LINK)
    assert [r.ports for r in remote_access(make_scan(host, listeners=[SSHD]))] == [("22/tcp",)]


def test_tailscales_own_ssh_isnt_in_the_kernels_table(tmp_path):
    """It ends in tailscaled, which writes SSH_CONNECTION as sshd does."""
    ours = {"/proc/self/stat": "90 (python3) S 80 90 90 0 -1", "/proc/80/stat": "80 (a) (b) S 70 80 80 0 -1", "/proc/70/stat": "70 (tailscaled) S 1 70 70 0 -1"}
    commands = {k: v.replace("10.0.0.2", "100.64.0.2").replace("10.0.0.1", "100.64.0.1").replace("eth0", "tailscale0") for k, v in LINK.items()}
    commands = {tuple(x.replace("10.0.0.2", "100.64.0.2") for x in k): v for k, v in commands.items()}
    # (and a desktop started over Tailscale's network, by it or by sshd: that program isn't among those that started this one any more)
    for n, (files, there) in enumerate(((ours, True), ({**ours, "/proc/80/stat": "80 (tmux: server) S 1 80 80 0 -1"}, False), ({**ours, "/proc/70/stat": "70 (sshd) S 70 70 70 0 -1"}, False), ({}, False))):
        host = make_host(tmp_path / str(n), files={"/proc/50/comm": "tailscaled\n", "/proc/net/tcp": table(), **files}, env={"SSH_CONNECTION": "100.64.0.2 5000 100.64.0.1 22"}, commands=commands)
        assert network.ufw_used(remote_access(make_scan(host, listeners=[SSHD]))) == [use("22/tcp", "100.64.0.2", "100.64.0.1", "tailscale0") if there else UNTOLD], n
    # in a tmux, where no other server of SSH's is here: it is that one, and there is no port to look for
    at = [Listener("tcp", "0.0.0.0", p) for p in (80, 2222)]
    for n, (files, listeners, port, there) in enumerate((({}, [], 22, True), ({}, at[:1], 22, True), ({}, [SSHD], 22, False), ({"/proc/50/comm": "bash\n"}, [], 22, False),
                                                         # (sshd runs, at a port of its own that isn't known: who is there now can have come by that one)
                                                         ({"/proc/51/comm": "sshd\n"}, at, 22, False), ({"/proc/51/comm": "sshd\n"}, at[1:], 2222, False), ({}, at[1:], 2222, False))):
        host = make_host(tmp_path / f"t{n}", files={"/proc/50/comm": "tailscaled\n", "/proc/net/tcp": table(), **files}, env={"SSH_CONNECTION": f"100.64.0.2 5000 100.64.0.1 {port}"}, commands=commands)
        r = remote_access(make_scan(host, listeners=listeners))[0]
        assert (r.ports, r.unknown, bool(r.client)) == ((f"{port}/tcp",), not there and port == 22 and listeners != [SSHD], there), n


def test_a_connection_there_is_now():
    """By the kernel's own table."""
    with socket.create_server(("127.0.0.1", 0)) as server, socket.create_connection(server.getsockname(), timeout=5) as client:
        there, _ = server.accept()
        with there:
            assert peer.connected(client.getsockname(), server.getsockname()) is True
            assert peer.connected(("127.0.0.2", client.getsockname()[1]), server.getsockname()) is False
    assert peer.connected(("127.0.0.1", 1), ("127.0.0.1", 2), tables=("/nowhere",)) is None


# ------------------------------------------------------------------ a VPN's own port, in a zone that has its say

def wireguard(address="ADDRESS"):
    return RICH.format(address).replace("22", "51820").replace("tcp", "udp")


LETS = {f"{MINE}public.xml": ZONE.format('<port port="51820" protocol="udp"/>')}


@pytest.mark.parametrize("files, steps", [
    # kept to some there, or keeping some out: for that address alone
    ({**LETS, f"{MINE}lan.xml": f'<zone><interface name="eth0"/><service name="ssh"/>{ONE_OF_THEM}</zone>'}, ["--zone=lan " + wireguard()]),
    ({**LETS, f"{MINE}drop.xml": '<zone target="DROP"><source address="198.51.100.0/24"/></zone>'}, ["--zone=drop " + wireguard()]),
    ({**LETS, f"{MINE}drop.xml": '<zone target="DROP"><interface name="eth0"/></zone>'}, ["--zone=drop " + wireguard()]),
    ({**LETS, f"{MINE}block.xml": '<zone target="%%REJECT%%"><interface name="eth0"/></zone>'}, ["--zone=block " + wireguard()]),
    ({**LETS, f"{MINE}office.xml": '<zone><source address="198.51.100.0/24"/></zone>'}, ["--zone=office " + wireguard()]),
    # the default zone keeps it to some, and the other one says nothing of it: open there, it would be open to all
    ({f"{MINE}public.xml": NONE.format('<service name="ssh"/>' + ONE_OF_THEM), f"{MINE}lan.xml": '<zone><interface name="eth0"/><service name="ssh"/></zone>'},
     ["--zone=public " + wireguard(), "--zone=lan " + wireguard()]),
    # a rule there that turns some away is asked before the ports it lets in
    ({**LETS, f"{MINE}lan.xml": '<zone><interface name="eth0"/><rule family="ipv4"><source address="198.51.100.0/24"/><reject/></rule></zone>'}, ["--zone=lan " + wireguard()]),
    # a zone with nothing against it
    ({**LETS, f"{MINE}lan.xml": '<zone target="default"><interface name="eth0"/><service name="ssh"/></zone>'}, ["--zone=lan --add-port=51820/udp"])])
def test_a_vpns_port_isnt_opened_in_a_zone_that_keeps_it_to_some(firewalld, files, steps):  # noqa: F811
    """WireGuard's port was let in for everyone in a zone that lets one network use it, and in one that is there to keep an address out."""
    said, cmds = firewalld({**CARDS, **files}, WIRED, env={"SSH_CONNECTION": "10.8.0.2 5000 10.8.0.1 22"}, listeners=[SSHD, Listener("udp", "0.0.0.0", 51820)], procs=["sshd"])
    assert cmds[-1] == " && ".join([*(OFFLINE + x for x in steps), START])
    assert ("the one its packets come from, outside the VPN" in said) is ("ADDRESS" in cmds[-1])


def test_what_is_let_in_for_everyone_is_said_beside_the_address(firewalld):  # noqa: F811
    """"Let the address you connect from in there", and WireGuard's port for everyone in the same line."""
    files = {f"{MINE}public.xml": NONE.format(FROM_LAN.replace("10.0.0.0/8", "10.9.0.0/16") + '<port port="51820" protocol="udp"/>'), f"{MINE}lan.xml": '<zone><interface name="eth0"/></zone>'}
    said, cmds = firewalld({**CARDS, **files}, WIRED, env={"SSH_CONNECTION": "10.8.0.2 5000 10.8.0.1 22"}, listeners=[SSHD, Listener("udp", "0.0.0.0", 51820)], procs=["sshd"])
    assert "--zone=lan --add-port=51820/udp" in cmds[-1] and "source address" in cmds[-1] and "; 51820/udp, a VPN's own, is let in for everyone" in said


@pytest.mark.parametrize("rule, limited", [
    ('<rule><service name="ssh"/><accept><limit value="10/m"/></accept></rule>', False), ('<rule><service name="ssh"/><accept/></rule>', False),
    ('<rule family="ipv4"><source address="10.9.0.0/16"/><service name="ssh"/><accept><limit value="10/m"/></accept></rule>', True)])
def test_so_many_a_minute_is_everyone(firewalld, also, rule, limited):  # noqa: F811
    assert firewalld({f"{MINE}public.xml": NONE.format(rule), **HOME}, KNOWN, **BY_SSH) == ("", [])
    assert bool(also()) is limited


@pytest.mark.parametrize("rule", ['<source address="10.9.0.0/16"/><destination address="10.0.0.1"/><service name="ssh"/>', '<destination address="10.0.0.1"/><service name="ssh"/>', '<source address="10.9.0.0/16"/><service name="cut"/>', '<source address="10.9.0.0/16"/><service name="gone"/>',
                                  '<source address="10.9.0.0/16"/><source-port port="5000" protocol="tcp"/>'])
def test_a_rule_that_may_let_some_in_is_for_some(firewalld, rule):  # noqa: F811
    """One with a <destination> was passed over, and SSH opened to everyone beside it."""
    said, cmds = firewalld({f"{MINE}public.xml": NONE.format(f'<rule family="ipv4">{rule}<accept/></rule>'), "/etc/firewalld/services/other.xml": "<service/>"}, KNOWN)
    cmds[-1] = cmds[-1].removeprefix(MADE)
    assert cmds[-1] == ALONE and "is let in for some alone, by its zone public" in said


@pytest.mark.parametrize("zone, text, step", [
    ("home", '<zone><service name="ssh"/></zone>', "--zone=home --add-port=51820/udp"), ("home", '<zone><service name="cut"/></zone>', "--zone=home " + wireguard()), ("home", '<zone><service name="gone"/></zone>', "--zone=home " + wireguard()), ("drop", '<zone target="DROP"/>', "--zone=drop " + wireguard()), ("mine", None, "--zone=mine " + wireguard())])
def test_nor_in_one_of_firewallds_own_zones(firewalld, zone, text, step):  # noqa: F811
    """A network card's zone, as NetworkManager has it, with no file in /etc/firewalld."""
    commands = {**WIRED, **listed({UUID: ("802-3-ethernet", zone)}, {UUID: "eth0"})}
    said, cmds = firewalld({**CARDS, **LETS, **({f"/usr/lib/firewalld/zones/{zone}.xml": text} if text else {})}, commands,
                           env={"SSH_CONNECTION": "10.8.0.2 5000 10.8.0.1 22"}, listeners=[SSHD, Listener("udp", "0.0.0.0", 51820)], procs=["sshd"])
    assert OFFLINE + step in cmds[-1].split(" && ") and cmds[-1].count("51820") == 1


def test_networkmanager_is_asked_once(monkeypatch, firewalld):  # noqa: F811
    """Eleven ports that aren't let in were eleven times all of its connections."""
    from daprivacyscanner import nm
    real, asked = nm.nm_saved, []
    monkeypatch.setattr(nm, "nm_saved", lambda *a, **kw: asked.append(a) or real(*a, **kw))
    counts = []
    for ports in ((47990,), range(47984, 47995)):
        asked.clear()
        firewalld(SHUT, KNOWN, env={}, listeners=[SSHD, *(Listener("tcp", "0.0.0.0", p, "sunshine") for p in ports)], procs=["sunshine"])
        counts.append(len(asked))
    assert counts[0] == counts[1] > 0


# ------------------------------------------------------------------ ufw: rules for what runs on this computer alone

ROUTES = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" + "".join(
    f"{card}\t{peer._hex4(to)}\t{peer._hex4(by)}\t0001\t0\t0\t0\t{peer._hex4(mask)}\t0\t0\t0\n" for card, to, by, mask in (
        ("eth0", "0.0.0.0", "10.0.0.254", "0.0.0.0"), ("docker0", "172.17.0.0", "0.0.0.0", "255.255.0.0"), ("br-0123456789ab", "172.18.0.0", "0.0.0.0", "255.255.0.0"),
        ("eth0", "10.0.0.0", "0.0.0.0", "255.255.255.0")))
REMOTE = use("5900/tcp", "", "", "")


@pytest.mark.parametrize("rule, here", [
    ("allow in on lo", True), ("allow in on docker0", True), ("allow in on virbr0", True), ("allow from 172.17.0.0/16", True), ("allow from 172.18.0.5", True),
    ("allow from 127.0.0.0/8", True), ("allow in on tailscale0", False), ("allow in on eth0", False), ("allow from 10.0.0.0/8", False), ("allow from 192.168.1.0/24", False), ("allow from 0.0.0.0/1", False),
    # a whole company's network, of which a container's here is a part; and what comes by another card
    ("allow from 172.16.0.0/12", False), ("allow in on eth0 from 172.17.0.0/16", False), ("allow in on docker0 from 172.17.0.0/16", True),
    # IPv6, whose networks here aren't looked up
    ("allow from fd00::/8", False), ("allow from fd00:1::5", False), ("allow from ::1", True)])
def test_what_runs_here_isnt_who_is_connected(ufw, root, rule, here):  # noqa: F811
    """`allow in on docker0`, as Docker's guides have it, and VNC in use by nobody knows whom: ufw wasn't turned on, for that rule may be what lets them in."""
    write(root, "/proc/net/route", ROUTES)
    write(root, "/etc/default/ufw", "IPV6=yes\n" if ":" in rule else "IPV6=no\n")
    s = ufw(rules=[rule])
    r = request("ufw_enable", allow=["5900/tcp"], used=[REMOTE])
    assert r["ok"] is s.ufw_active is here and s.rules == [f"ufw {rule}", *["ufw allow 5900/tcp"] * here]
    assert here or "none of ufw's rules is sure to let in" in r["error"], r


def routes(*ways):
    return ROUTES.splitlines()[0] + "\n" + "".join(f"{card}\t{peer._hex4(to)}\t{peer._hex4(by[0]) if by else '00000000'}\t0001\t0\t0\t0\t{peer._hex4(mask)}\t0\t0\t0\n" for card, to, mask, *by in ways)


DOCKERS = ("docker0", "172.17.0.0", "255.255.0.0")


@pytest.mark.parametrize("ways, rule, here", [
    # an office's Wi-Fi in the middle of Docker's network, the same one, a VPN's, one computer's
    ([DOCKERS, ("eth0", "172.17.5.0", "255.255.255.0")], "allow from 172.17.5.0/24", False), ([DOCKERS, ("eth0", "172.17.5.0", "255.255.255.0")], "allow from 172.17.0.0/16", False),
    ([DOCKERS, ("eth0", "172.17.5.0", "255.255.255.0")], "allow from 172.17.6.0/24", True), ([("eth0", "172.17.0.0", "255.255.0.0"), DOCKERS], "allow from 172.17.0.0/16", False),
    ([DOCKERS, ("wg0", "172.17.9.7", "255.255.255.255")], "allow from 172.17.9.7", False), ([DOCKERS, ("wg0", "172.17.9.7", "255.255.255.255")], "allow from 172.17.9.8", True),
    # a VPN's clients behind its server, which is in a container
    ([DOCKERS, ("docker0", "10.8.0.0", "255.255.255.0", "172.17.0.3")], "allow from 10.8.0.0/24", False), ([DOCKERS, ("docker0", "172.17.8.0", "255.255.255.0", "172.17.0.3")], "allow from 172.17.8.0/24", False),
    ([DOCKERS, ("docker0", "10.8.0.0", "255.255.255.0", "172.17.0.3")], "allow from 172.17.0.0/16", True),
    # Docker's in the middle of a company's, and a container's own in Docker's
    ([("eth0", "172.16.0.0", "255.240.0.0"), DOCKERS], "allow from 172.17.0.0/16", True), ([("eth0", "172.16.0.0", "255.240.0.0"), DOCKERS], "allow from 172.18.0.0/16", False),
    ([DOCKERS, ("eth0", "172.17.0.0", "255.255.240.0"), ("br-0123456789ab", "172.17.1.0", "255.255.255.0")], "allow from 172.17.1.0/24", True)])
def test_the_narrowest_way_there_is_taken(ufw, root, ways, rule, here):  # noqa: F811
    """`allow from 172.17.5.0/24`, an office's: VNC was let in for everyone beside it, as if it were a container's."""
    write(root, "/proc/net/route", routes(*ways))
    s = ufw(rules=[rule])
    assert request("ufw_enable", allow=["5900/tcp"], used=[REMOTE])["ok"] is s.ufw_active is here and s.rules == [f"ufw {rule}", *["ufw allow 5900/tcp"] * here]


def test_one_beside_it_may_be(ufw, root):  # noqa: F811
    s = ufw(rules=["allow in on lo", "allow in on docker0", "allow from 10.0.0.0/8"])
    assert not request("ufw_enable", allow=["5900/tcp"], used=[REMOTE])["ok"] and not s.ufw_active
    for routes in (None, "nothing\nlike\tit\n", ROUTES.replace("172", "x")):                    # its networks can't be told
        if routes:
            write(root, "/proc/net/route", routes)
        s = ufw(rules=["allow from 172.17.0.0/16"])
        assert request("ufw_enable", allow=["5900/tcp"], used=[REMOTE])["ok"] is (routes is not None and "docker0" in routes)


def test_by_hand_as_well(tmp_path, monkeypatch):
    import test_review_b15_ufw
    monkeypatch.setattr(test_review_b15_ufw, "ufw_by_hand", lambda ports, unit=None: network.ufw_by_hand(ports, unit, [REMOTE]))
    for n, (rule, on) in enumerate((("allow in on docker0", True), ("allow in on lo", True), ("allow in on br-0123456789ab", True), ("allow in on veth1a2b", True), ("allow in on docker0 to any port 5900", False),
                                    ("allow in on eth0", False), ("allow in on loan0", False), ("allow in on br-100", False), ("allow from 10.0.0.0/8", False))):
        (tmp_path / str(n)).mkdir()
        assert by_hand(tmp_path / str(n), [f"ufw {rule}"], [*FEW, "5900/tcp"])[1] is on, rule


def test_the_helper_knows_the_same_cards():
    assert helper.HOST_ONLY.pattern == net.HOST_ONLY_IFACES.pattern


# ------------------------------------------------------------------ ufw: the words

def test_what_ends_the_advice(ufw, root):  # noqa: F811
    """"If that rule isn't in its way, turn ufw on yourself", for a rule about somebody else, with none that lets in who is connected."""
    ufw(rules=["deny from 198.51.100.0/24", "allow from 10.0.0.0/8"])
    said = request("ufw_enable", allow=["22/tcp"], used=[UNTOLD])["error"]
    assert "If that rule isn't in its way, or isn't any more, and one lets it in, turn ufw on yourself: sudo ufw enable" in said
    ufw(rules=["deny from 198.51.100.0/24"])
    said = request("ufw_enable", allow=["22/tcp"], used=[UNTOLD])["error"]
    assert "and one lets it in" not in said and said.endswith("sudo ufw allow 22/tcp && sudo ufw enable")


def test_for_everyone_is_no_way_out_of_what_is_asked_before(ufw, root):  # noqa: F811
    """"Or, for everyone: sudo ufw allow 22/tcp, and choose this again", which is refused again for the line in before.rules."""
    ufw(rules=["allow from 10.0.0.0/8"])
    assert "for everyone" in request("ufw_enable", allow=["22/tcp"], used=[UNTOLD])["error"]
    write(root, "/etc/ufw/before.rules", STOCK.replace("COMMIT", "-A ufw-before-input -p tcp --dport 22 -j DROP\nCOMMIT"))
    said = request("ufw_enable", allow=["22/tcp"], used=[UNTOLD])["error"]
    assert "for everyone" not in said and "-A ufw-before-input -p tcp --dport 22 -j DROP" in said and "sudo ufw prepend allow from ADDRESS" in said


def test_one_before_it_may_let_it_in(ufw, root):  # noqa: F811
    """(which card it comes by isn't known)"""
    for rules, sure in ((["allow in on wlan0", "allow 80/tcp", "deny from 10.0.0.0/8"], False), (["allow 80/tcp", "deny from 10.0.0.0/8"], True)):
        ufw(rules=rules)
        said = request("ufw_enable", allow=["22/tcp"], used=[use(card="")])["error"]
        assert ("of yours that blocks" in said) is sure and ("of yours that may block" in said) is (not sure)


def test_once_it_is_turned_away_what_comes_after_says_nothing(ufw, root):  # noqa: F811
    ufw(rules=["deny from 10.0.0.2", "allow in on wlan0", "deny 22/tcp"])
    assert "ufw has rules of yours that block what this computer is used through" in request("ufw_enable", allow=["22/tcp"], used=[use(card="")])["error"]


def test_another_computers_rule_is_left_there(ufw, root):  # noqa: F811
    """ufw takes no second rule for one address and port, so the one there is taken out first: not one that is for somebody else, or for one of this computer's addresses."""
    said = {}
    for whose in ("from 10.0.0.2 to any", "from 10.0.0.9 to any", "from 10.0.0.2 to 10.0.0.1", "out from 10.0.0.2 to any"):
        ufw(rules=["deny from 10.0.0.0/24", f"allow {whose} port 22 proto tcp"])
        said[whose] = request("ufw_enable", allow=["22/tcp"], used=[HERE])["error"]
        assert "sudo ufw prepend allow from 10.0.0.2 to any port 22 proto tcp" in said[whose]
    assert ["sudo ufw delete allow" in x for x in said.values()] == [True, False, False, False]


@pytest.mark.parametrize("lines, named, used", [
    # the other end's port, which isn't known; a word this doesn't know, that says of which packets it is; a "!" that is the next one's
    (["-A ufw-before-input -p tcp --sport 1024:65535 -j DROP"], [0], HERE), (["-A ufw-before-input -m conntrack --ctdir REPLY -j ACCEPT", "-A ufw-before-input -p tcp --dport 22 -j DROP"], [1], HERE),
    (["-A ufw-before-input -f ! -s 10.0.0.2 -j DROP"], [], HERE), ([":ufw-mine", "-A ufw-before-input -p tcp --dport 80 -j DROP"], [], HERE),
    # a chain that lets it in: what comes after it isn't asked
    ([":mine - [0:0]", "-A mine -p tcp --dport 22 -j ACCEPT", "-A ufw-before-input -j mine", "-A ufw-before-input -p tcp --dport 22 -j DROP"], [], HERE),
    # who isn't known may be among those that leave the chain before it is let in, and meet the policy
    (["COMMIT", "*mangle", ":INPUT DROP [0:0]", ":mine - [0:0]", "-A mine -j ACCEPT", "-A INPUT -s 198.51.100.0/24 -j RETURN", "-A INPUT -j mine"], [2], UNTOLD),
    (["COMMIT", "*mangle", ":INPUT DROP [0:0]", ":mine - [0:0]", "-A mine -j ACCEPT", "-A INPUT -s 198.51.100.0/24 -j RETURN", "-A INPUT -j mine"], [], HERE)])
def test_more_of_what_a_line_can_ask(ufw, root, lines, named, used):  # noqa: F811
    write(root, "/etc/ufw/before.rules", STOCK.replace("COMMIT", "\n".join(lines) + "\nCOMMIT"))
    s = ufw()
    r = request("ufw_enable", allow=["22/tcp"], used=[used])
    assert r["ok"] is s.ufw_active is (not named), r
    assert not named or "nothing was changed: " + "; ".join(f"{lines[n]} (in /etc/ufw/before.rules" for n in named) in r["error"]


def test_ipv6s_lines_with_ipv6_off(ufw, root):  # noqa: F811
    write(root, "/etc/ufw/before.rules", STOCK)
    write(root, "/etc/ufw/before6.rules", STOCK.replace("ufw-", "ufw6-").replace("COMMIT", "-A ufw6-before-input -p tcp --dport 22 -j DROP\nCOMMIT"))
    for ipv6, on in (("yes", False), ("no", True)):
        write(root, "/etc/default/ufw", f"IPV6={ipv6}\n")
        s = ufw()
        assert request("ufw_enable", allow=["22/tcp"], used=[UNTOLD])["ok"] is s.ufw_active is on


def test_the_address_a_vpn_comes_from(ufw, root):  # noqa: F811
    vpn = {**use("51820/udp", "", "", ""), "vpn": True}
    ufw(rules=["allow 22/tcp", "allow from 203.0.113.0/24 to any port 51820 proto udp"])
    assert "in place of ADDRESS; for 51820/udp, a VPN's own, the one its packets come from, outside the VPN" in request("ufw_enable", allow=["22/tcp", "51820/udp"], used=[HERE, vpn])["error"]
    ufw(rules=["allow from 10.9.0.0/16"])
    assert "outside the VPN" not in request("ufw_enable", allow=["22/tcp"], used=[UNTOLD])["error"]


def test_one_let_in_by_address_isnt_beside_a_port_open_to_all(ufw, root):  # noqa: F811
    """Two at SSH's port, one from an address no rule is for and one that isn't known: `ufw allow 22/tcp` for the first, before the second's own address."""
    ufw(rules=["allow from 192.168.1.0/24"])
    said = request("ufw_enable", allow=["22/tcp"], used=[HERE, UNTOLD])["error"]
    assert "Let it in first: sudo ufw prepend allow from 10.0.0.2 to any port 22 proto tcp && sudo ufw prepend allow from ADDRESS to any port 22 proto tcp (" in said
    assert "or, for everyone: sudo ufw allow 22/tcp, and choose this again" in said


# ------------------------------------------------------------------ conditions no test noticed the lack of

def test_a_default_zone_that_lets_a_network_in_whatever_the_port(firewalld):  # noqa: F811
    said, cmds = firewalld({f"{MINE}public.xml": NONE.format('<rule family="ipv4"><source address="10.9.0.0/16"/><accept/></rule>')}, KNOWN)
    assert "22/tcp is let in for some alone, by its zone public" in said and cmds[-1] == ALONE


SOME = '<source address="10.9.0.0/16"/>'
MADE = "sudo mkdir -p /etc/firewalld/services && echo '<service/>' | sudo tee /etc/firewalld/services/gone.xml && "


@pytest.mark.parametrize("zone, for_some", [
    # (a service whose file is broken, or that isn't there: what else it lets in is known, and what that one does, or did, isn't)
    ('<service name="ssh"/><service name="gone"/>', True), ('<port port="22" protocol="tcp"/><service name="gone"/>', True), ('<service name="gone"/>', True),
    ('<service name="ssh"/><service name="cut"/>', True), ('<port port="22" protocol="tcp"/><service name="cut"/>', True), ('<service name="cut"/>', True),
    ('<protocol value="tcp"/>', True), ('<protocol value="6"/>', True), ('<source-port port="5000" protocol="tcp"/>', True),
    ('<protocol value="udp"/>', False), ('<source-port port="5000" protocol="udp"/>', False), ('<port port="80" protocol="tcp"/>', False)])
def test_a_zone_that_may_let_some_in(firewalld, zone, for_some):  # noqa: F811
    """SSH was let in for everyone beside it."""
    said, cmds = firewalld({**SHUT, f"{MINE}home.xml": f"<zone>{SOME}{zone}</zone>"}, KNOWN)
    assert ("22/tcp is let in for some alone, by its zone home" in said) is for_some and cmds[-1] == MADE * ("gone" in zone) + (ALONE if for_some else OFFLINE + "--add-port=22/tcp && " + START)
    # the same said by a rule, and by the default zone for everyone, which isn't for some
    if "protocol value" in zone:
        said, cmds = firewalld({f"{MINE}public.xml": NONE.format(f'<rule family="ipv4">{SOME}{zone}<accept/></rule>')}, KNOWN)
        assert ("22/tcp is let in for some alone, by its zone public" in said) is for_some and cmds[-1] == (ALONE if for_some else OFFLINE + "--add-port=22/tcp && " + START)
    if "cut" in zone or "gone" in zone:
        assert "for some alone" not in firewalld({f"{MINE}public.xml": f"<zone>{zone}</zone>"}, KNOWN)[0]


def test_a_policy_that_may(firewalld):  # noqa: F811
    policy = '<policy target="CONTINUE"><ingress-zone name="lan"/><egress-zone name="HOST"/>{}</policy>'
    for inside, for_some in (('<protocol value="tcp"/>', True), ('<service name="cut"/>', True), ('<service name="gone"/>', True), ('<protocol value="udp"/>', False)):
        said, cmds = firewalld({**SHUT, "/etc/firewalld/policies/p.xml": policy.format(inside)}, KNOWN)
        assert ("22/tcp is let in for some alone, by its policy p" in said) is for_some and (cmds[-1] == MADE * ("gone" in inside) + ALONE) is for_some


def test_a_vpns_port_that_nobody_lets_in(firewalld):  # noqa: F811
    """SSH kept to some, and WireGuard's port let in nowhere: "that address, and no other", over a command that lets it in for everyone."""
    wired = {"env": {"SSH_CONNECTION": "10.8.0.2 5000 10.8.0.1 22"}, "listeners": [SSHD, Listener("udp", "0.0.0.0", 51820)]}
    said, cmds = firewalld({**CARDS, f"{MINE}public.xml": NONE.format(FROM_LAN.replace("10.0.0.0/8", "10.9.0.0/16"))}, WIRED, **wired)
    assert "--add-port=51820/udp" in cmds[-1] and "once yours is another one, you aren't let in; 51820/udp, a VPN's own, is let in for everyone." in said
    # (and what isn't a VPN's)
    said, cmds = firewalld({f"{MINE}public.xml": NONE.format(FROM_LAN.replace("10.0.0.0/8", "10.9.0.0/16"))}, KNOWN, env=SSH, listeners=[SSHD, Listener("tcp", "0.0.0.0", 5900, "x11vnc")], procs=["sshd", "x11vnc"])
    assert "--add-port=5900/tcp" in cmds[-1] and "; 5900/tcp is let in for everyone." in said
    # (beside a rule that is asked before it)
    said, cmds = firewalld({f"{MINE}public.xml": NONE.format('<rule family="ipv4"><source address="10.0.0.0/8"/><reject/></rule>')}, KNOWN)
    assert "--add-port=22/tcp" in cmds[-1] and "let the address you connect from in there; 22/tcp is let in for everyone but those such a rule turns away. " in said


def test_a_port_that_isnt_known_is_for_everyone_too(monkeypatch, firewalld):  # noqa: F811
    from daprivacyscanner.checks import guides
    real = guides.processes
    monkeypatch.setattr(guides, "processes", lambda host, own=False: real(host, own=own) - ({"x11vnc"} if own else set()))        # (another account's)
    some = {f"{MINE}public.xml": NONE.format(FROM_LAN.replace("10.0.0.0/8", "10.9.0.0/16"))}
    said, cmds = firewalld(some, KNOWN, env=SSH, listeners=[SSHD], procs=["sshd", "x11vnc"])
    assert "--add-port=PORT/tcp" in cmds[-1] and "you aren't let in; PORT/tcp is let in for everyone." in said
    said, cmds = firewalld({**CARDS, **some}, WIRED, env={"SSH_CONNECTION": "10.8.0.2 5000 10.8.0.1 22"}, listeners=[SSHD, Listener("udp", "0.0.0.0", 51820)], procs=["sshd", "x11vnc"])
    assert "; 51820/udp and PORT/tcp are let in for everyone." in said


def test_a_zone_lets_a_whole_protocol_in(firewalld):  # noqa: F811
    """"5900/tcp is let in for some alone, by its zone home; the zone home is for some networks ... and doesn't let that in"."""
    home = {**SHUT, f"{MINE}home.xml": '<zone><interface name="eth0"/><protocol value="tcp"/></zone>'}
    said, _ = firewalld(home, KNOWN, env={}, listeners=[Listener("tcp", "0.0.0.0", 5900, "x11vnc")], procs=["x11vnc"])
    assert "5900/tcp is let in for some alone, by its zone home" in said and "doesn't let that in" not in said
    home = {**SHUT, f"{MINE}home.xml": '<zone><source address="10.0.0.0/8"/><protocol value="{}"/></zone>'}
    for value, on in (("tcp", True), ("6", True), ("udp", False), ("17", False)):
        assert bool(firewalld({k: v.replace("{}", value) for k, v in home.items()}, KNOWN)[0]) is (not on)
        rule = f'<rule family="ipv4"><source address="10.0.0.0/8"/><protocol value="{value}"/><{{}}/></rule>'
        assert bool(firewalld({f"{MINE}public.xml": NONE.format(rule.format("accept"))}, KNOWN)[0]) is (not on)
        assert bool(firewalld({f"{MINE}public.xml": ZONE.format(rule.format("drop"))}, KNOWN)[0]) is on


# ------------------------------------------------------------------ firewalld: settings it can't load, which it starts without

GONE = '<service name="gone"/>'


@pytest.mark.parametrize("files, whose", [
    ({f"{MINE}lan.xml": f'<zone><source address="10.9.0.0/16"/>{GONE}</zone>'}, "zone lan"), ({f"{MINE}public.xml": ZONE.format(GONE)}, "zone public"),
    ({f"{MINE}lan.xml": f'<zone><rule family="ipv4"><source address="10.9.0.0/16"/>{GONE}<accept/></rule></zone>'}, "zone lan"),
    ({"/etc/firewalld/policies/p.xml": f'<policy target="CONTINUE"><ingress-zone name="lan"/><egress-zone name="HOST"/>{GONE}</policy>'}, "policy p")])
def test_a_service_that_isnt_there(firewalld, files, whose):  # noqa: F811
    """A zone that names the service of a package that was removed: firewalld started, with none of the user's settings, and SSH's other port was shut (2.5.2, lab/firewalld.py)."""
    said, cmds = firewalld(files, KNOWN)
    assert said == (f"firewalld can't load its settings: its {whose} names the service gone, which is not there. Started like this it leaves out all of yours, and uses the ones it came with, "
                    "which may not let in what this machine is used through (SSH (22/tcp)). The last command makes that service first, with nothing in it (or take it out of the file).")
    assert cmds[-1] == MADE + START
    assert firewalld({**files, "/etc/firewalld/services/gone.xml": "<service/>"}, KNOWN) == ("", [])
    assert firewalld(files, {}, env={}, listeners=[SSHD]) == ("", [])                                   # (used by nobody from elsewhere: the helper asks firewalld itself)


def test_two_of_them_beside_what_else_there_is(firewalld):  # noqa: F811
    said, cmds = firewalld({**SHUT, f"{MINE}lan.xml": f'<zone>{GONE}<service name="old"/></zone>'}, KNOWN)
    assert "public, doesn't let 22/tcp in" in said and "The last command makes those services first, with nothing in them (or take them out of the file)." in said
    # (--new-service does nothing where another one is missing too. And that zone is for a network card alone, or for nobody: what it lets in may be SSH's)
    both = MADE.replace("gone.xml", "gone.xml /etc/firewalld/services/old.xml")
    assert cmds[-1] == both + OFFLINE + "--add-port=22/tcp && " + START
    # a name firewalld takes for none can't be made
    said, cmds = firewalld({f"{MINE}lan.xml": f'<zone>{GONE}<service name="my.service"/></zone>'}, KNOWN)
    assert "The last command makes gone first, with nothing in it (or take it out of the file). Take my.service out of the file first: firewalld takes no service of such a name." in said
    assert cmds[-1] == MADE + START
    said, cmds = firewalld({f"{MINE}lan.xml": '<zone><service name="my.service"/></zone>'}, KNOWN)
    assert "The last command makes" not in said and "Take my.service out of the file first" in said and cmds[-1] == START


CORP = "/etc/firewalld/services/corp.xml"


def test_a_service_that_includes_one_that_isnt_there(firewalld):  # noqa: F811
    """firewalld doesn't load that either, and nothing was said of it. Which ports that one had isn't known."""
    corp = {CORP: '<service><port port="22" protocol="tcp"/><include service="gone"/></service>'}
    for files in ({}, {f"{MINE}public.xml": ZONE.format('<service name="corp"/>')}):
        said, cmds = firewalld({**corp, **files}, KNOWN)
        assert said.startswith("firewalld can't load its settings: its service corp names the service gone, which is not there. ") and cmds[-1] == MADE + START
    said, cmds = firewalld({**SHUT, **corp, f"{MINE}home.xml": f'<zone>{SOME}<service name="corp"/></zone>'}, KNOWN)
    assert "22/tcp is let in for some alone, by its zone home" in said and cmds[-1] == MADE + ALONE
    # two that include each other
    round_ = {CORP: '<service><include service="it"/></service>', CORP.replace("corp", "it"): '<service><port port="22" protocol="tcp"/><include service="corp"/></service>'}
    assert firewalld(round_, KNOWN) == firewalld({**round_, f"{MINE}public.xml": '<zone><service name="corp"/></zone>'}, KNOWN) == ("", [])


def test_a_link_that_leads_nowhere(cat, tmp_path, monkeypatch):
    """`KeyError` in the guide, for a service's file that is a link to one that was removed; and for a link to itself."""
    from test_guides import build, options, rooted
    from test_review_b15_lockout import FILES
    for kind, whose in (("services", "the file of its service corp"), ("zones", "corp.xml in /etc/firewalld/zones")):
        for to in ("/nowhere/corp.xml", "corp.xml", "ssh.xml"):
            host = rooted(make_host(tmp_path / f"{kind}{to.strip('/')[:3]}", files={**FILES, "/etc/firewalld/services/ssh.xml": FILES["/usr/lib/firewalld/services/ssh.xml"],
                                                                                 "/etc/firewalld/zones/ssh.xml": "<zone/>"}, env=SSH, commands=KNOWN),
                          FakeSystem({"firewalld.service": ["disabled", "inactive"]}), monkeypatch)
            host.sys_path(f"/etc/firewalld/{kind}/corp.xml").symlink_to(to)
            said = " ".join(options(build(cat, host, "net.firewall_off", listeners=[SSHD]))["Start and enable firewalld"].blockers)
            assert (f"firewalld can't load its settings: {whose} is broken. " in said) is (to != "ssh.xml"), (kind, to, said)


def test_a_folder_a_file_only_root_reads_and_a_zone_in_place_of_the_packages(cat, tmp_path, monkeypatch):
    """`KeyError` for a folder called like a service's file, or a link through a file; a zone's file that is the administrator's alone was "broken", and one that
    leads nowhere wasn't noticed where firewalld has a zone of that name."""
    from test_guides import build, options, rooted
    from test_review_b15_lockout import FILES

    def said(do, **files):
        host = rooted(make_host(tmp_path / f"h{len(list(tmp_path.iterdir()))}", files={**FILES, "/etc/firewalld/services/mine.xml": "<service/>", f"{MINE}lan.xml": "<zone/>", **files}, env=SSH, commands=KNOWN),
                      FakeSystem({"firewalld.service": ["disabled", "inactive"]}), monkeypatch)
        do(lambda p: host.sys_path(f"/etc/firewalld/{p}"))
        return " ".join(options(build(cat, host, "net.firewall_off", listeners=[SSHD]))["Start and enable firewalld"].blockers)
    broken = "firewalld can't load its settings: {} is broken. "
    assert said(lambda at: None) == ""
    assert broken.format("the file of its service corp") in said(lambda at: at("services/corp.xml").mkdir())
    assert broken.format("the file of its service corp") in said(lambda at: at("services/corp.xml").symlink_to("mine.xml/corp.xml"))
    assert broken.format("public.xml in /etc/firewalld/zones") in said(lambda at: at("zones/public.xml").symlink_to("/nowhere/public.xml"))
    assert broken.format("the file of its service ssh") in said(lambda at: at("services/ssh.xml").symlink_to("/nowhere/ssh.xml"))
    # what this account can't read isn't broken: a zone is said, whose rules can be about this connection. Of a service, that what the zone lets in isn't known
    alone = said(lambda at: at("zones/lan.xml").chmod(0))
    assert "lan.xml in /etc/firewalld/zones couldn't be read" in alone and "broken" not in alone
    assert said(lambda at: at("services/mine.xml").chmod(0)) == ""
    # (nor is a folder of a zone's files that can't be looked into an empty one)
    folder = {f"{MINE}public/web.xml": "<zone/>"}
    assert "its zone public is put together from the files in /etc/firewalld/zones/public, which weren't looked at" in said(lambda at: at("zones/public").chmod(0), **folder)
    next(tmp_path.glob("h*/root/etc/firewalld/zones/public")).chmod(0o700)
    for name in ("mine", "has"):
        alone = said(lambda at: at("services/mine.xml").chmod(0), **{f"{MINE}public.xml": f'<zone><service name="{name}"/></zone>', "/etc/firewalld/services/has.xml": '<service><include service="mine"/></service>'})
        assert "public, lets in couldn't be read (its file, or that of a service it names, is broken, isn't there or is the administrator's alone to read)" in alone


def test_a_zone_put_together_from_a_folder(firewalld):  # noqa: F811
    """zones/public/web.xml is in place of public.xml: SSH was shut, and nothing said of it (firewalld 2.1.1's own code)."""
    web = {f"{MINE}public/web.xml": '<zone><port port="80" protocol="tcp"/></zone>'}
    said, cmds = firewalld(web, KNOWN)
    assert "its zone public is put together from the files in /etc/firewalld/zones/public, which weren't looked at: starting firewalld could cut that connection off. Look first" in said
    assert "Where its zone public doesn't let that in, put it in one of the files in /etc/firewalld/zones/public yourself: what firewall-offline-cmd lets in there goes to a file beside" in said
    assert "sudo sh -c 'cat /etc/firewalld/zones/public/*.xml'     # does that zone let in what you are connected by?" in cmds and cmds[-1] == START
    assert "its zone public is put together from the files" in firewalld(web, KNOWN, env={}, listeners=[], procs=["anydesk"])[0]
    assert firewalld({f"{MINE}public/readme.txt": "x"}, KNOWN) == ("", []) and firewalld(web, {}, env={}, listeners=[SSHD]) == ("", [])


def test_what_is_sure_beside_a_service_that_isnt_there(firewalld):  # noqa: F811
    """SSH is let in by name: that another one's service isn't there takes nothing from it."""
    both = f'<service name="ssh"/>{GONE}'
    for files in ({f"{MINE}public.xml": f"<zone>{both}</zone>"}, {**SHUT, f"{MINE}near.xml": f'<zone><source address="10.0.0.0/8"/>{both}</zone>'}):
        said, cmds = firewalld(files, KNOWN)
        assert said.startswith("firewalld can't load its settings: ") and cmds[-1] == MADE + START
    # (what lets containers in by a whole protocol says nothing of SSH's port)
    for all_of in ('<protocol value="tcp"/>', '<source-port port="5000" protocol="tcp"/>'):
        assert "for some alone" not in firewalld({**SHUT, f"{MINE}pods.xml": f'<zone><interface name="docker0"/>{all_of}</zone>'}, KNOWN)[0]


@pytest.mark.parametrize("files, what", [
    ({f"{MINE}lan.xml": "<zone"}, "lan.xml in /etc/firewalld/zones"), ({"/etc/firewalld/services/unused.xml": "<service"}, "the file of its service unused"),
    ({"/etc/firewalld/services/empty.xml": ""}, "the file of its service empty"),
    ({f"{MINE}lan.xml": '<zone><service name="cut"/></zone>'}, "the file of its service cut")])
def test_a_file_that_is_broken(firewalld, files, what):  # noqa: F811
    said, cmds = firewalld(files, KNOWN)
    assert f"firewalld can't load its settings: {what} is broken. Started like this" in said and "Put what is broken right first, or move it away: the last command does nothing before that." in said
    assert OFFLINE + "--check-config     # what is wrong with its settings" in cmds and cmds[-1].endswith(START)


@pytest.mark.parametrize("answer, says", [
    ((0, "", ""), ""), ((127, "", "no such program"), ""), ((2, "usage: see firewall-offline-cmd man page", "unrecognized arguments: --check-config"), ""), ((124, "", "timed out"), ""),
    ((101, "", "Configuration error: INVALID_SERVICE: Zone 'lan': 'gone' not among existing services\n"),
     "firewalld says that its settings aren't right (INVALID_SERVICE: Zone 'lan': 'gone' not among existing services). With most such faults it starts all the same, leaves out all of "
     "yours and uses the ones it came with, so nothing was changed. Make that service first, with nothing in it: echo '<service/>' | sudo tee /etc/firewalld/services/gone.xml (or take it "
     "out of the file). Then choose this again"),
    ((101, "", "Configuration error: INVALID_SERVICE: Service 'corp': Included service 'gone1' not found.\n"), "sudo tee /etc/firewalld/services/gone1.xml (or"),
    ((101, "", "Configuration error: INVALID_SERVICE: Zone 'lan': 'a.b' not among existing services\n"), "it came with, so nothing was changed. Take it out of the file first. Then choose this again"),
    ((112, "Configuration error: INVALID_ZONE: not a valid zone file: unclosed token: line 2, column 0\n", ""), "Put that right first (sudo firewall-offline-cmd --check-config says nothing once it is).")])
def test_the_helper_asks_firewalld_first(root, monkeypatch, answer, says):  # noqa: F811
    class System(FakeSystem):
        def __call__(self, argv):
            if argv[0] == "firewall-offline-cmd":
                self.calls.append(list(argv))
                return answer
            return super().__call__(argv)
    s = System({"firewalld.service": ["disabled", "inactive"], "fstrim.timer": ["disabled", "inactive"]})
    monkeypatch.setattr(helper, "RUN", s)
    r = request("set_service", unit="firewalld.service", enable=True, start=True)
    assert r["ok"] is (not says) and s.units["firewalld.service"] == (["disabled", "inactive"] if says else ["enabled", "active"]) and says in r.get("error", "")
    assert "set to start with this computer" not in r.get("error", "")
    # (where it runs already as well: they are what it starts with the next time. And not for another unit)
    s.units["firewalld.service"] = ["disabled", "active"]
    assert request("set_service", unit="firewalld.service", enable=True, start=True)["ok"] is (not says) and s.units["firewalld.service"] == ["disabled" if says else "enabled", "active"]
    s.calls.clear()
    assert request("set_service", unit="fstrim.timer", enable=True, start=True)["ok"] and not any("firewall" in c[0] for c in s.calls)


@pytest.mark.parametrize("answer, why", [
    ((251, "", "failed\n"), "it couldn't load your settings, and used the ones it came with (sudo tail /var/log/firewalld says why)"),
    ((124, "", "timed out"), "it didn't say that it runs with your settings"), ((252, "", "not running\n"), "it didn't say that it runs with your settings")])
@pytest.mark.parametrize("enabled", ["disabled", "enabled"])
def test_and_whether_it_took_them_once_it_runs(root, monkeypatch, answer, why, enabled):  # noqa: F811
    """A zone for a list of addresses that isn't there: --check-config says nothing of it, and SSH's own port was shut (firewalld 2.1.1 and 2.5.2)."""
    class System(FakeSystem):
        def __call__(self, argv):
            real = super().__call__(argv)
            return answer if argv == ["firewall-cmd", "--state"] else (0, "", "") if argv[0] == "firewall-offline-cmd" else real
    s = System({"firewalld.service": [enabled, "inactive"]})
    monkeypatch.setattr(helper, "RUN", s)
    r = request("set_service", unit="firewalld.service", enable=True, start=True)
    assert not r["ok"] and r["error"] == f"firewalld was started, and turned off again: {why}" + (
        ". It is set to start with this computer, and does the same then: sudo systemctl disable firewalld" if enabled == "enabled" else "")
    assert s.units["firewalld.service"] == [enabled, "inactive"] and "change_id" not in r
    # it can't be turned off again: that is in History, to be put back
    monkeypatch.setattr(System, "__call__", lambda self, argv: (1, "", "Job failed") if argv[:2] in (["systemctl", "disable"], ["systemctl", "stop"]) else answer if argv[0] == "firewall-cmd"
                        else (0, "", "") if argv[0] == "firewall-offline-cmd" else FakeSystem.__call__(self, argv))
    r = request("set_service", unit="firewalld.service", enable=True, start=True)
    assert r["error"].startswith(f"firewalld is on, and couldn't be turned off again (systemctl failed: Job failed): {why}") and "Turn it off yourself: sudo systemctl disable --now firewalld (what" in r["error"]
    assert "recorded, so it can be put back" in r["error"] and r["change_id"] and s.units["firewalld.service"] == ["enabled", "active"]
    # (History says the same of it, if the app wasn't there any more to hear it)
    [c] = [c for c in request("list_changes")["result"]["changes"] if c["change_id"] == r["change_id"]]
    assert (c["state"], c["left"]) == ("failed", True) and not RootChange.settle({"outcome": "unknown", "text": "x (under way)", "change_id": c["change_id"]}, c)
    # one that runs already isn't turned off
    s = FakeSystem({"firewalld.service": ["disabled", "active"]})
    s.loads = False
    monkeypatch.setattr(helper, "RUN", lambda argv: (0, "", "") if argv[0] == "firewall-offline-cmd" else s(argv))
    assert request("set_service", unit="firewalld.service", enable=True, start=True)["ok"] and s.units["firewalld.service"] == ["enabled", "active"]


class Beside(FakeSystem):
    """systemd, with nftables.service, which firewalld's unit doesn't run beside; and a start that takes its time."""
    state, slow, busy = (0, "running\n", ""), False, ""

    def __call__(self, argv):
        if argv[0] in ("firewall-offline-cmd", "firewall-cmd"):
            self.calls.append(list(argv))
            return (0, "", "") if argv[0] != "firewall-cmd" else self.state.pop(0) if isinstance(self.state, list) else self.state
        if self.busy and argv[:2] == ["systemctl", "start"] and argv[-1] == self.busy:
            return 1, "", "Job failed"
        real = super().__call__(argv)
        if argv[-1] == FWD and argv[1] in ("enable", "start") and self.units[FWD][1] == "active":
            self.units["nftables.service"][1] = "inactive"
            if self.slow:
                self.units[FWD][1] = "activating"
                return 124, "", "systemctl timed out"
        return real


FWD = "firewalld.service"


def test_what_firewalld_stops_is_started_again(root, monkeypatch):  # noqa: F811
    """nftables.service was left off, and every rule of its gone: by a start that failed, and by one that was put back."""
    def there(**kw):
        s = Beside({FWD: ["disabled", "inactive"], "nftables.service": ["enabled", "active"], **kw.pop("units", {})})
        s.__dict__.update(kw)
        monkeypatch.setattr(helper, "RUN", s)
        return s, request("set_service", unit=FWD, enable=True, start=True)
    s, r = there(state=(251, "", "failed\n"))
    assert not r["ok"] and "change_id" not in r and s.units == {FWD: ["disabled", "inactive"], "nftables.service": ["enabled", "active"]}
    s, r = there(state=(251, "", "failed\n"), busy="nftables.service")
    assert r["error"].startswith("firewalld was started, and turned off again: ") and "nftables.service couldn't be started again (systemctl failed: Job failed), so the rules it loads aren't on" in r["error"]
    s.busy = ""
    assert request("revert", change_id=r["change_id"])["ok"] and s.units["nftables.service"] == ["enabled", "active"]
    s, r = there()
    assert r["ok"] and s.units == {FWD: ["enabled", "active"], "nftables.service": ["enabled", "inactive"]}
    back = request("revert", change_id=r["result"]["change_id"])["result"]
    assert back["ok"] and "nftables.service enabled and running again" in back["message"] and s.units == {FWD: ["disabled", "inactive"], "nftables.service": ["enabled", "active"]}
    s, r = there(units={"nftables.service": ["disabled", "inactive"]})
    assert r["ok"] and [x["unit"] for x in helper._load_change(r["result"]["change_id"])["services"]] == [FWD]


@pytest.mark.parametrize("enabled", ["disabled", "enabled"])
def test_a_start_that_takes_too_long_is_stopped(root, monkeypatch, enabled):  # noqa: F811
    """It was "enabled again", and firewalld came on after that: "activating" was no reason to stop it."""
    s = Beside({FWD: [enabled, "inactive"], "nftables.service": ["enabled", "inactive"]})
    s.slow = True
    monkeypatch.setattr(helper, "RUN", s)
    r = request("set_service", unit=FWD, enable=True, start=True)
    assert not r["ok"] and s.units[FWD] == ["enabled", "activating"]
    assert request("revert", change_id=r["change_id"])["result"]["ok"] and s.units[FWD] == [enabled, "inactive"]


def test_firewalld_is_asked_twice(root, monkeypatch):  # noqa: F811
    """It answers once it has loaded all it has, which can take longer than one question waits."""
    for state, on in (([(124, "", "firewall-cmd timed out"), (0, "running\n", "")], True), ([(124, "", ""), (251, "", "failed\n")], False), ([(124, "", ""), (124, "", "")], False)):
        s = Beside({FWD: ["disabled", "inactive"], "nftables.service": ["disabled", "inactive"]})
        s.state = state
        monkeypatch.setattr(helper, "RUN", s)
        assert request("set_service", unit=FWD, enable=True, start=True)["ok"] is on and s.units[FWD] == (["enabled", "active"] if on else ["disabled", "inactive"]) and not state


def test_nftables_is_said_to_be_stopped(cat, tmp_path, monkeypatch):
    from test_guides import build, options, rooted
    from test_review_b15_lockout import FILES
    for state in ("active", "inactive"):
        host = rooted(make_host(tmp_path / state, files={**FILES, f"{MINE}public.xml": "<zone/>"}, env=SSH, commands=KNOWN),
                      FakeSystem({FWD: ["disabled", "inactive"], "nftables.service": ["enabled", state]}), monkeypatch)
        g = build(cat, host, "net.firewall_off", listeners=[SSHD])
        assert ("firewalld stops nftables.service as it starts, and nftables.service then clears every rule there is, other programs' too (a VPN's, Docker's)" in " ".join(g.steps[0].side_effects)) is (state == "active")
        assert options(g) and g.steps[0].commands[-1].endswith(network.firewalld_start(("nftables.service",) if state == "active" else ()))
        assert ("systemctl start nftables.service; " in g.steps[0].commands[-1]) is (state == "active")


def test_the_command_by_hand_turns_it_off_again(tmp_path):
    """What is shown, run by sh: with programs that write down what they are asked."""
    import subprocess
    (tmp_path / "bin").mkdir()
    for name, body in (("sudo", 'exec "$@"'), ("firewall-offline-cmd", "exit $CHECK"), ("firewall-cmd", 'echo "state"; exit $STATE'), ("systemctl", '[ "$1" = is-active ] && exit $IS; echo "$1 $2"; case $1 in enable) exit $START;; esac')):
        (tmp_path / "bin" / name).write_text(f"#!/bin/sh\n{body}\n")
        (tmp_path / "bin" / name).chmod(0o755)
    off = "firewalld is off, now and at the next start: it did not start, or not with your settings. See above, and /var/log/firewalld.\n"
    still = "firewalld is STILL ON, maybe without your settings: sudo systemctl stop firewalld\n"
    for check, start, state, there, said in ((0, 0, 0, 0, "enable --now\nstate\n"), (1, 0, 0, 0, ""), (0, 0, 251, 3, "enable --now\nstate\ndisable --now\nstart nftables.service\n" + off),
                                             (0, 0, 251, 0, "enable --now\nstate\ndisable --now\nstart nftables.service\n" + still), (0, 1, 0, 3, "enable --now\ndisable --now\nstart nftables.service\n" + off)):
        env = {"PATH": f"{tmp_path}/bin:/usr/bin:/bin", "CHECK": str(check), "START": str(start), "STATE": str(state), "IS": str(there)}
        ran = subprocess.run(["sh", "-c", network.firewalld_start(("nftables.service",))], env=env, capture_output=True, text=True, timeout=20)
        assert ran.stdout == said and (ran.returncode == 0) is (not check and not start and not state)


@pytest.mark.parametrize("zone, said", [
    ('<zone target="ACCEPT"><interface name="virbr0"/><rule priority="32767"><reject/></rule></zone>', False), ('<zone><interface name="podman0"/><interface name="docker0"/></zone>', False),
    ('<zone><interface name="podman0"/><interface name="wlan0"/></zone>', True), ('<zone><interface name="podman0"/><source address="198.51.100.0/24"/></zone>', True)])
def test_nobody_from_elsewhere_comes_by_a_containers_zone(firewalld, also, zone, said):  # noqa: F811
    """"Somebody who uses VNC from another address than yours can be kept out": by libvirt's zone, which is for what runs here."""
    assert firewalld({f"{MINE}pods.xml": zone}, KNOWN, **BY_SSH) == ("", [])
    assert ("can be kept out: the zone pods" in "".join(also())) is said


@pytest.mark.parametrize("closed, says", [
    ("zones/public.xml", "can only be read as administrator"), ("zones", "can only be read as administrator"), ("", "couldn't be read (its file, or that of a service it names, is broken, isn't there or is the administrator's alone to read)")])
def test_why_a_zone_couldnt_be_read(cat, tmp_path, monkeypatch, closed, says):
    from test_guides import build, options, rooted
    from test_review_b15_lockout import FILES
    host = rooted(make_host(tmp_path / "h", files={**FILES, f"{MINE}public.xml": ZONE.format("") if closed else "<zone>"}, env=SSH, commands=KNOWN),
                  FakeSystem({"firewalld.service": ["disabled", "inactive"]}), monkeypatch)
    path = host.sys_path(f"/etc/firewalld/{closed}")
    path.chmod(0 if closed else 0o755)
    try:
        said = " ".join(options(build(cat, host, "net.firewall_off", listeners=[SSHD]))["Start and enable firewalld"].blockers)
    finally:
        path.chmod(0o755)
    assert says in said, said


def test_which_files_a_line_was_found_in():
    for used, six in ((HERE, False), (UNTOLD, True)):
        script = network.ufw_by_hand(["22/tcp"], None, [used])[1]
        assert ("/etc/ufw/before6.rules, /etc/ufw/after6.rules" in script) is six and "/etc/ufw/before.rules, /etc/ufw/after.rules" in script
