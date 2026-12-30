"""The review of 9a60707, on DNS servers at this computer's own addresses: each has to be known, whichever comes first; and one that sends lookups on as it is set to is judged
though the others are asked with DNS over TLS."""

from __future__ import annotations

import pytest
import test_online
from conftest import detect, make_scan
from daprivacyscanner.host import CommandResult
from daprivacyscanner.model import Status
from daprivacyscanner.network import parse_ss
from daprivacyscanner.online import FakeNet
from test_review_b15_asked_first import OWN, ROUTER, WG_LINK, WIFI_LINK, globally, running, split_tunnel
from test_review_b15_lookups import STUB, said
from test_vpn_dns import tunnel_host

TLS = OWN.replace("-DNSOverTLS", "+DNSOverTLS")


def ss(*sockets: str) -> list:
    """Each "address:port", or "address:port program"."""
    out = ""
    for s in sockets:
        at, _, program = s.partition(" ")
        out += "".join(f"{proto} {'UNCONN' if proto == 'udp' else 'LISTEN'} 0 0 {at} 0.0.0.0:*" + (f' users:(("{program}",pid=900,fd=5))' if program else "") + "\n"
                       for proto in ("udp", "tcp"))
    return parse_ss(out)


def judged(cat, tmp_path, servers: str, sockets=(), own=OWN, program="dnscrypt-proxy", conf=STUB, others=()):
    status = globally(servers, own).replace("Current DNS Server: " + servers, "Current DNS Server: " + servers.split()[0])
    h = running(tmp_path, status, conf=conf, program=program)
    for i, name in enumerate(others):
        d = h.sys_path(f"/proc/{910 + i}")
        d.mkdir()
        (d / "comm").write_text(name + "\n")
        (d / "cmdline").write_bytes(name.encode() + b"\0")
    return detect(cat, "net.dns_unencrypted", make_scan(h, listeners=ss(*sockets)))


KNOWN, UNNAMED = "127.0.0.1:53 dnscrypt-proxy", "127.0.0.2:53"


@pytest.mark.parametrize("servers", ["127.0.0.1 127.0.0.2", "127.0.0.2 127.0.0.1"])
def test_one_known_program_doesnt_speak_for_another(cat, tmp_path, servers):
    o = judged(cat, tmp_path, servers, (KNOWN, UNNAMED), others=("unbound",))
    assert o.status is Status.UNKNOWN and "answers at 127.0.0.2" in o.summary and "127.0.0.1" not in o.summary.split("couldn't be seen")[0].split("answers")[1], o.summary


@pytest.mark.parametrize("sockets, others, status, words", [
    ((KNOWN, "127.0.0.2:53 dnscrypt-proxy"), (), Status.PASS, "the program listening there"),
    ((KNOWN, "127.0.0.2:53 unbound"), (), Status.UNKNOWN, "several programs listen on port 53 (dnscrypt-proxy, unbound)"),
    # nothing else that answers DNS runs: the unnamed one is its too
    ((KNOWN, UNNAMED), (), Status.PASS, "the only DNS server running here"),
    # one socket at every address answers at both, but where another program has one at the address itself
    (("0.0.0.0:53 dnscrypt-proxy",), ("unbound",), Status.PASS, "the program listening there"),
    (("0.0.0.0:53 dnscrypt-proxy", UNNAMED), ("unbound",), Status.UNKNOWN, "answers at 127.0.0.2 couldn't be seen"),
    # another port, or IPv6 alone, isn't it
    (("127.0.0.1:53 dnscrypt-proxy", "127.0.0.2:5300 dnscrypt-proxy"), ("unbound",), Status.UNKNOWN, "nothing was seen listening at 127.0.0.2, so"),
    ((KNOWN, "[::]:53 dnscrypt-proxy"), ("unbound",), Status.UNKNOWN, "nothing was seen listening at 127.0.0.2, so"),
    (("127.0.0.1:5300",), ("unbound",), Status.UNKNOWN, "nothing was seen listening there, so"),
    ((), ("unbound",), Status.UNKNOWN, "which of dnscrypt-proxy, unbound answers there couldn't be seen")])
def test_each_address_is_known_by_itself(cat, tmp_path, sockets, others, status, words):
    o = judged(cat, tmp_path, "127.0.0.1 127.0.0.2", sockets, others=others)
    assert o.status is status and words in o.summary, o.summary


def test_and_each_port(cat, tmp_path):
    o = judged(cat, tmp_path, "127.0.0.1 127.0.0.1:5353", (KNOWN, "127.0.0.1:5353"), others=("unbound",))
    assert o.status is Status.UNKNOWN, o.summary


@pytest.mark.parametrize("servers", ["127.0.0.1 192.168.1.1", "192.168.1.1 127.0.0.1"])
@pytest.mark.parametrize("program, status, words", [
    ("dnscrypt-proxy", Status.PASS, "Some DNS lookups go through a local encrypting resolver (dnscrypt-proxy"),
    ("unbound", Status.UNKNOWN, "Some DNS lookups go through a local resolver at 127.0.0.1")])
def test_a_local_one_beside_one_asked_over_tls(cat, tmp_path, servers, program, status, words):
    o = judged(cat, tmp_path, servers, own=TLS, program=program)
    assert o.status is status and words in o.summary, o.summary
    assert [e.value for e in o.evidence if e.label == "Asked with DNS over TLS"] == ["192.168.1.1"]
    if status is Status.PASS:
        assert "the others to servers that are asked with DNS over TLS" in o.summary


def test_beside_one_that_isnt_nothing_changed(cat, tmp_path):
    o = judged(cat, tmp_path, "127.0.0.1 192.168.1.1", program="unbound")
    assert o.status is Status.FAIL, o.summary
    assert judged(cat, tmp_path / "2", "192.168.1.1", own=TLS).status is Status.PASS


# ------------------------------------------------------------------ what a fresh look at that found

def over_tls(h) -> str:
    """systemd-resolved set to DNS over TLS everywhere: what resolvectl then says of it."""
    out = h.runner.outputs["resolvectl", "status"].stdout.replace("-DNSOverTLS", "+DNSOverTLS")
    h.runner.outputs["resolvectl", "status"] = CommandResult(("resolvectl", "status"), 0, out)
    return out


def test_a_program_heres_section_says_nothing_of_how_others_are_asked(cat, tmp_path):
    """dnscrypt-proxy in the global section, without DNS over TLS, and the Wi-Fi's own server asked opportunistically: "sent unencrypted"."""
    wifi = WIFI_LINK.format("+", ROUTER).replace("-DNSOverTLS", "DNSOverTLS=opportunistic")
    assert "opportunistic" in wifi
    o = said(cat, split_tunnel(tmp_path / "a", wifi, top="       DNS Servers: 127.0.0.1\n"))[1]
    assert o.status is Status.WARN and "opportunistic" in o.summary, o.summary
    assert said(cat, split_tunnel(tmp_path / "b", WIFI_LINK.format("+", ROUTER), top="       DNS Servers: 127.0.0.1\n"))[1].status is Status.FAIL


@pytest.mark.parametrize("way, status, words", [("docker0", Status.UNKNOWN, "it is in a container"), ("", Status.UNKNOWN, "Couldn't tell which way a DNS server is reached that lookups go to (172.17.0.2), "
                                                                                                         "so not whether all of them are encrypted on their way."), ("wlp0s20f3", Status.PASS, "")])
def test_one_that_can_be_here_isnt_passed_for_being_asked_over_tls(cat, tmp_path, way, status, words):
    h = split_tunnel(tmp_path, "", {"172.17.0.2": way}, top="       DNS Servers: 172.17.0.2#adguard\n")
    over_tls(h)
    o = said(cat, h)[1]
    assert o.status is status and words in o.summary, o.summary


def test_a_containers_link_is_this_computer(cat, tmp_path):
    links = WIFI_LINK.format("-", ROUTER) + WG_LINK.replace("wg0", "docker0").format("+", "172.17.0.2")
    o = said(cat, split_tunnel(tmp_path, links, {"172.17.0.2": "docker0"}))[1]
    assert o.status is Status.UNKNOWN and "it is in a container" in o.summary, o.summary


@pytest.mark.parametrize("wifi, status, words", [("yes", Status.PASS, "inside the VPN tunnel (wg0), encrypted on their way, to 10.2.0.1, or with DNS over TLS to 192.168.1.1."),
                                                 ("no", Status.FAIL, "sent unencrypted"), ("opportunistic", Status.WARN, "opportunistic")])
@pytest.mark.parametrize("all_of_it", [True, False])
def test_a_vpns_servers_beside_ones_asked_over_tls(cat, tmp_path, wifi, status, words, all_of_it):
    """The VPN's own settings say no DNS over TLS, for there is no need of it in its tunnel: "sent unencrypted", where the VPN carries everything."""
    mode = {"yes": "+DNSOverTLS", "no": "-DNSOverTLS", "opportunistic": "DNSOverTLS=opportunistic"}[wifi]
    links = WIFI_LINK.format("+", ROUTER).replace("-DNSOverTLS", mode) + WG_LINK.format("+", "10.2.0.1")
    h = tunnel_host(tmp_path, f"Global\n         Protocols: {OWN}\n  resolv.conf mode: stub\n" + links, files={"/etc/resolv.conf": f"nameserver {STUB}\n", "/etc/nsswitch.conf": "hosts: files dns\n"},
                    commands={"ip route get 192.168.1.1": "192.168.1.1 dev wlp0s20f3\n", "systemctl --version": "systemd 259 (259.1)\n"}) if all_of_it else split_tunnel(tmp_path, links)
    o = said(cat, h)[1]
    assert o.status is status and words in o.summary, o.summary


@pytest.mark.parametrize("servers, words", [("fd42::1", "a DNS server is reached that lookups go to (fd42::1)"), ("fd42::1 fd42::2", "some DNS servers are reached that lookups go to (fd42::1, fd42::2)")])
def test_a_tunnels_servers_none_of_which_can_be_reached(cat, tmp_path, servers, words):
    links = WIFI_LINK.format("-", ROUTER) + WG_LINK.format("+", servers)
    o = said(cat, split_tunnel(tmp_path, links, dict.fromkeys(servers.split(), "")))[1]
    assert o.status is Status.UNKNOWN and words in o.summary and o.summary.endswith("encrypted on their way."), o.summary


def test_what_is_said_where_nothing_listens_or_one_program_may(cat, tmp_path):
    assert "nothing was seen listening at 127.0.0.1:5300, so" in judged(cat, tmp_path / "a", "127.0.0.1 127.0.0.1:5300", (KNOWN,), others=("unbound",)).summary
    assert "at 127.0.0.1: unbound may answer there, which couldn't be seen, so" in judged(cat, tmp_path / "b", "127.0.0.1", ("127.0.0.1:53",), program="unbound").summary
    o = judged(cat, tmp_path / "c", "127.0.0.1 127.0.0.2 127.0.0.3", (KNOWN, "127.0.0.2:53 dnscrypt-proxy", "127.0.0.3:53"), others=("unbound",))
    assert "at 127.0.0.1, 127.0.0.2, 127.0.0.3: which of" in o.summary and "answers at 127.0.0.3 couldn't" in o.summary, o.summary


def test_the_online_check_knows_a_links_own_server_too(cat, tmp_path):
    """A router whose address is in the range of the containers here isn't one of them, for it is asked through the Wi-Fi."""
    h = split_tunnel(tmp_path, WIFI_LINK.format("+", "172.17.0.9"), {"172.17.0.9": "docker0"})
    status = over_tls(h)
    answer = "x: 1.2.3.4\n\n-- Information acquired via protocol DNS in 1ms.\n-- Data is authenticated: no; Data was acquired via local or encrypted transport: yes\n-- Data from: network\n"
    h.runner.handlers["resolvectl"] = lambda argv: CommandResult(argv, 0, answer if argv[1] == "query" else status)
    assert test_online.run(cat, "net.dns_encryption_in_use", h, FakeNet()).status is Status.PASS
