"""What the review of 777a024 found in the network checks: a firewall's default zone left out, a route that couldn't be
read taken for none, and a router's error taken for the end of its list."""

from __future__ import annotations

import pytest

import test_online as T
from conftest import detect, ev, make_host, make_scan
from daprivacyscanner import network
from daprivacyscanner.checks.guides.network import ufw_by_hand
from daprivacyscanner.checks.network import _firewalld_rules
from daprivacyscanner.context import detect_vpn_active
from daprivacyscanner.host import TIMED_OUT, CommandResult
from daprivacyscanner.model import Status
from daprivacyscanner.network import Listener
from daprivacyscanner.online import FakeNet, HttpResult
from test_review_b14_small import exposed, firewalld, zone
from test_review_b14_system import END, FAULT, MINE, router
from test_vpn_dns import IF_INET6, V4_TUNNEL, V6_LAN, tunnel_host

LATE, NO_ANSWER = HttpResult(None, b"", "timed out"), CommandResult((), TIMED_OUT, "", "timed out")
GET4, GET6 = "ip -4 route get 1.1.1.1", "ip -6 route get 2606:4700:4700::1111"

# ------------------------------------------------------------------ firewalld

OFFICE = "office (active)\n  target: default\n  interfaces: \n  sources: 192.0.2.0/24\n  services: \n  ports: \n  rich rules: \n"
PUBLIC = zone("public", "default", "", "8080/tcp")
FROM_OFFICE = "office\n  sources: 192.0.2.0/24\n"


def links(host, *names):
    """"enp3s0:down": its state; "enp3s0>br0": the bridge it is a port of."""
    for name in names:
        n, _, master = name.partition(">")
        n, _, state = n.partition(":")
        folder = host.sys_path("/sys/class/net") / n
        folder.mkdir(parents=True)
        if state:
            (folder / "operstate").write_text(state + "\n")
        if master:
            (folder / "master").symlink_to(f"../{master}")
    return host


def test_the_default_zone_counts_beside_one_for_some_addresses(cat, tmp_path):
    """Whatever comes in by an interface no zone names is judged by the default zone, which isn't listed then."""
    host = firewalld(tmp_path, FROM_OFFICE, office=OFFICE, public=PUBLIC)
    assert _firewalld_rules(host)[0].allows(8080, "tcp") is True
    host.runner.handlers["systemctl"] = lambda argv: CommandResult(tuple(argv), 0, "active\n") if "firewalld" in argv \
        else CommandResult(tuple(argv), 3, "inactive\n")
    out = detect(cat, "net.exposed_services", make_scan(host, listeners=[Listener("tcp", "0.0.0.0", 8080, None)],
                                                        exposed_services=exposed()))
    assert ev(out)["Blocked by firewalld"] == "none" and out.status is not Status.PASS


@pytest.mark.parametrize("there, allowed", [
    (("lo", "wlp2s0"), False), (("lo", "wlp2s0", "virbr0", "tun0", "docker0"), False), (("lo", "wlp2s0", "enp3s0:up"), True), ((), True),
    (("lo", "wlp2s0", "enp3s0:down"), False), (("lo", "wlp2s0", "enp3s0:lowerlayerdown"), False), (("wlp2s0", "enp3s0:unknown"), True),
    (("lo", "wlp2s0", "enp3s0:up>wlp2s0"), False)],
    ids=["none left", "only its own and a VPN's", "a cable's", "not known", "no cable in it", "nothing under it", "it doesn't say",
         "a part of the bridge a zone names"])
def test_the_default_zone_counts_only_where_an_interface_is_left_to_it(tmp_path, there, allowed):
    host = links(firewalld(tmp_path, "home\n  interfaces: wlp2s0\n", public=PUBLIC, home=zone("home", "default", "wlp2s0")), *there)
    assert _firewalld_rules(host)[0].allows(8080, "tcp") is allowed


@pytest.mark.parametrize("command", ["--get-active-zones", "--get-default-zone"])
def test_zones_that_couldnt_be_listed_leave_it_unknown(cat, tmp_path, command):
    host = firewalld(tmp_path, FROM_OFFICE, office=OFFICE, public=zone("public", "default", ""))
    host.runner.outputs[("firewall-cmd", command)] = CommandResult((), 1, "", "Authorization failed.")
    rules, why = _firewalld_rules(host)
    assert rules is None and "Authorization failed" in why


@pytest.mark.parametrize("forward, port, allowed", [
    ("port=80:proto=tcp:toport=8080:toaddr=", 8080, True), ("port=8080:proto=tcp:toport=:toaddr=", 8080, True),
    ("port=80:proto=tcp:toport=8000-8100:toaddr=127.0.0.1", 8080, True), ("port=80:proto=udp:toport=8080:toaddr=", 8080, False),
    ("port=8080:proto=tcp:toport=8080:toaddr=192.168.122.5", 8080, False)],
    ids=["another port leads to it", "it leads to itself", "a range", "of the other kind", "to a virtual machine"])
@pytest.mark.parametrize("apart", [" ", "\n\t"], ids=["on the line", "on lines of their own"])
def test_a_port_another_one_leads_to_is_open(tmp_path, forward, port, allowed, apart):
    text = zone("public", "default", "wlp2s0").replace("  rich rules:", f"  forward-ports: {apart}{forward}\n  rich rules:")
    assert forward in text
    host = firewalld(tmp_path, "public (default)\n  interfaces: wlp2s0\n", public=text)
    assert _firewalld_rules(host)[0].allows(port, "tcp") is allowed


@pytest.mark.parametrize("line", ["  protocols: tcp\n", "  source-ports: 123/udp\n"])
def test_what_a_zone_lets_in_by_more_than_a_port_isnt_nothing(tmp_path, line):
    host = firewalld(tmp_path, "public (default)\n  interfaces: wlp2s0\n",
                     public=zone("public", "default", "wlp2s0").replace("  protocols: \n", line))
    assert _firewalld_rules(host)[0].allows(8080, "tcp") is None


# ------------------------------------------------------------------ routes

@pytest.mark.parametrize("said, expected", [
    (CommandResult((), 2, "", "RTNETLINK answers: Network is unreachable\n"), set()),
    (CommandResult((), 2, "", "RTNETLINK answers: Permission denied\n"), set()),
    ("unreachable 1.1.1.1 dev lo\n", set()), ("1.1.1.1 dev wg0 src 10.2.0.2\n", {"wg0"}),
    (NO_ANSWER, None), (CommandResult((), 1, "", "Cannot open netlink socket: Permission denied\n"), None), ("", None)])
def test_no_route_and_no_answer_are_told_apart(tmp_path, said, expected):
    host = make_host(tmp_path, commands={GET4: said, GET6: said}, files={"/proc/net/if_inet6": IF_INET6})
    assert network.route_links(host, 4) == expected and network.route_links(host, 6) == expected
    assert network.internet_route(host, 4) == (expected or set())
    assert network.routes_unread(host) == ([] if expected is not None else ["IPv4", "IPv6"])


def test_with_ipv6_off_there_is_no_route_to_read(tmp_path):
    assert network.route_links(make_host(tmp_path, commands={GET6: NO_ANSWER}), 6) == set()


def silent_routes(tmp_path, **commands):
    return tunnel_host(tmp_path, files={"/proc/net/if_inet6": IF_INET6}, commands={GET4: NO_ANSWER, GET6: NO_ANSWER, **commands})


def test_a_tunnel_whose_routes_couldnt_be_read_may_carry_everything(cat, tmp_path):
    host = silent_routes(tmp_path)
    nobody = FakeNet(http={"https://api.ipify.org": LATE, "https://api6.ipify.org": LATE})
    out = T.run(cat, "net.vpn_ipv6_leak", host, nobody)
    assert out.status is Status.UNKNOWN and "No VPN" not in out.summary and "wg0" in out.summary
    leaks = detect(cat, "net.vpn_leaks", make_scan(host))
    assert leaks.status is Status.UNKNOWN and "couldn't be read" in leaks.summary
    exit_ = T.run(cat, "net.vpn_exit", host, T.exit_net("198.51.100.7"))
    assert exit_.status is Status.UNKNOWN and "wg0" in exit_.summary
    assert detect_vpn_active(host).value is None


def test_no_tunnel_at_all_needs_no_routes(cat, tmp_path):
    host = make_host(tmp_path, commands={GET4: NO_ANSWER, GET6: NO_ANSWER}, files={"/proc/net/if_inet6": IF_INET6})
    assert T.run(cat, "net.vpn_ipv6_leak", host, FakeNet(http={})).summary == "No VPN is connected."
    assert detect_vpn_active(host).value is False


def test_an_ipv6_route_that_couldnt_be_read_may_go_around_the_vpn(cat, tmp_path):
    host = silent_routes(tmp_path, **{GET4: V4_TUNNEL})
    refused = FakeNet(http={"https://api.ipify.org": HttpResult(200, b"203.0.113.9"),
                            "https://api6.ipify.org": HttpResult(None, b"", "[Errno 111] Connection refused")})
    seen = FakeNet(http={"https://api.ipify.org": HttpResult(200, b"203.0.113.9"),
                         "https://api6.ipify.org": HttpResult(200, b"2001:db8:9::1")})
    for net in (refused, seen):
        assert T.run(cat, "net.vpn_ipv6_leak", host, net).status is Status.UNKNOWN
    own = FakeNet(http={"https://api6.ipify.org": HttpResult(200, b"2001:db8::5")})
    assert T.run(cat, "net.vpn_ipv6_leak", host, own).status is Status.FAIL             # this computer's own address
    leaks = detect(cat, "net.vpn_leaks", make_scan(host))
    assert leaks.status is Status.UNKNOWN and "whether IPv6 traffic goes around it couldn't be read" in leaks.summary
    # with no IPv6 address outside the tunnel, there is nothing to go around with
    host.sys_path("/proc/net/if_inet6").write_text(IF_INET6.replace("wlp0s20f3", "wg0"))
    assert detect(cat, "net.vpn_leaks", make_scan(host)).status is Status.PASS


V6_TUNNEL = "2606:4700:4700::1111 from :: dev wg0 table 51820 src 2001:db8:1::7 metric 1024 pref medium\n"
V4_LAN = "1.1.1.1 via 192.168.1.1 dev wlp0s20f3 src 192.168.1.20 uid 1000\n"
HOSTING = {"v4": ("203.0.113.9", None), "v6": (None, "2001:db8:26::12")}


@pytest.mark.parametrize("through, routes", [("v4", {GET4: V4_TUNNEL, GET6: V6_LAN}), ("v6", {GET4: V4_LAN, GET6: V6_TUNNEL}),
                                             ("v6", {GET4: NO_ANSWER, GET6: V6_TUNNEL})],
                         ids=["IPv6 beside the tunnel", "IPv4 beside the tunnel", "IPv4's way not known"])
def test_the_other_ip_version_unanswered_beside_the_tunnel_isnt_through_it(cat, tmp_path, monkeypatch, through, routes):
    """Only IPv6's was looked at: with the two swapped the test passed."""
    monkeypatch.setitem(T.OWNERS, HOSTING["v6"][1], T.OWNERS[HOSTING["v4"][0]])
    host = tunnel_host(tmp_path, files={"/proc/net/if_inet6": IF_INET6}, commands=routes)
    silent = {u: LATE for u in (("https://api6.ipify.org", "https://ipv6.icanhazip.com") if through == "v4" else
                                ("https://api.ipify.org", "https://ipv4.icanhazip.com"))}
    out = T.run(cat, "net.vpn_exit", host, T.exit_net(*HOSTING[through], **silent))
    assert out.status is Status.UNKNOWN and "it could go around the VPN" in out.summary, out.summary


def test_ipv4_around_a_tunnel_for_ipv6_alone_is_said_offline_too(cat, tmp_path):
    host = tunnel_host(tmp_path, files={"/proc/net/if_inet6": IF_INET6}, commands={GET4: V4_LAN, GET6: V6_TUNNEL})
    out = detect(cat, "net.vpn_leaks", make_scan(host))
    assert out.status is Status.FAIL and "IPv4 traffic leaves by wlp0s20f3" in out.summary


# ------------------------------------------------------------------ a router's list of forwards

def entry(body: bytes):
    """A router whose first entry is `body`, answered with success, and then the end of its list."""
    net = router()

    def soap(url, posted):
        i = int(posted.decode().split("<NewPortMappingIndex>")[1].split("<")[0])
        return HttpResult(200, body) if i == 0 else END
    net.http["http://192.168.1.1:5000/ctl/IPConn"] = soap
    return net


OTHERS, OURS = T.mapping(0, "192.168.1.30", 51413, 51413, "x"), T.mapping(0, "192.168.1.20", 51413, 51413, "x")


@pytest.mark.parametrize("net, status, says", [
    (router("192.168.1.30"), Status.PASS, ""), (router("192.168.1.30", end=HttpResult(500, FAULT % b"714")), Status.PASS, ""),
    (router(end=HttpResult(500, b"<errorDescription>SpecifiedArrayIndexInvalid</errorDescription>")), Status.PASS, ""),
    (router(end=HttpResult(500, FAULT % b"501")), Status.UNKNOWN, "fault 501"),
    (router(end=HttpResult(500, FAULT % b"402")), Status.UNKNOWN, "fault 402"),
    (router("192.168.1.30", end=HttpResult(500, FAULT % b"501")), Status.UNKNOWN, "entry 2"),
    (router(end=HttpResult(200, FAULT % b"501")), Status.UNKNOWN, "fault 501"),
    (router(end=HttpResult(500, b"")), Status.UNKNOWN, "HTTP 500"), (router(end=HttpResult(404, b"")), Status.UNKNOWN, "HTTP 404"),
    (entry(b""), Status.UNKNOWN, "couldn't be read"), (entry(OTHERS[:140]), Status.UNKNOWN, "couldn't be read"),
    (entry(OTHERS.replace(b"192.168.1.30", b"")), Status.UNKNOWN, "doesn't give the address"),
    (entry(OTHERS.replace(b"192.168.1.30", b"xbox")), Status.UNKNOWN, "doesn't give the address"),
    (entry(OURS), Status.FAIL, ""), (router("192.168.1.20", end=HttpResult(500, FAULT % b"501")), Status.FAIL, ""),
    (router(*["192.168.1.30"] * 128), Status.PASS, ""), (router(*["192.168.1.30"] * 129), Status.UNKNOWN, "more than the 128"),
], ids=["713", "714", "in words", "501", "402", "501 later", "a fault with success", "no fault", "404", "empty", "cut short",
        "no address", "a name", "ours", "ours, then 501", "128", "129"])
def test_only_the_end_of_a_routers_list_ends_it(cat, tmp_path, net, status, says):
    out = T.run(cat, "net.upnp_forwards", make_host(tmp_path, commands=MINE), net)
    assert out.status is status and says in out.summary, out.summary


def test_a_router_that_answers_everything_with_nothing_is_left_alone(cat, tmp_path):
    asked = []
    net = router()
    net.http["http://192.168.1.1:5000/ctl/IPConn"] = lambda url, posted: asked.append(1) or HttpResult(200, b"")
    assert T.run(cat, "net.upnp_forwards", make_host(tmp_path, commands=MINE), net).status is Status.UNKNOWN
    assert len(asked) == 3


@pytest.mark.parametrize("change", [("WANIPConnection", "Layer3Forwarding"), ("<controlURL>/ctl", "<controlURL>http://192.0.2.9/ctl")],
                         ids=["no list", "elsewhere"])
def test_a_router_with_no_list_to_ask_for_isnt_one_with_none(cat, tmp_path, change):
    net = router(desc=HttpResult(200, T.IGD_XML.replace(*change).encode()))
    assert T.run(cat, "net.upnp_forwards", make_host(tmp_path, commands=MINE), net).status is Status.UNKNOWN


@pytest.mark.parametrize("resolver", ["AS1221 Telstra", "AS9009 M247", "AS13335 CLOUDFLARENET"])
def test_a_leak_test_with_an_unknown_vpn_doesnt_say_there_is_none(cat, tmp_path, resolver):
    """Not knowing whether a VPN is on was read as "no VPN on", a pass with nothing to leak around."""
    out = T.run(cat, "net.dns_leak", silent_routes(tmp_path), T.leak_net(resolver), vpn_active=None)
    assert out.status is Status.UNKNOWN and "no VPN" not in out.summary and resolver in out.summary
    assert T.run(cat, "net.dns_leak", silent_routes(tmp_path / "off"), T.leak_net(resolver),
                 vpn_active=False).status is Status.PASS


@pytest.mark.parametrize("port_of, outside", [("incusbr0", ["enp3s0"]), ("virbr0", ["enp3s0"]), ("br0", ["br0"]), ("bond0", ["bond0"])])
def test_a_card_in_a_containers_bridge_lets_the_network_in(tmp_path, port_of, outside):
    """It was left out as a part of the bridge, and the bridge as a container's: the network came in by neither."""
    host = links(make_host(tmp_path), "lo", f"enp3s0:up>{port_of}", f"{port_of}:up", "vnet0:unknown>virbr0")
    assert network.outside_links(host) == outside


@pytest.mark.parametrize("body", [b"", b"203.0.113.9", b"<!doctype html><title>Sign in</title>", b"\xff\xfe", b"2001:db8::5 "
                                  b"2001:db8::6", b"::1", b"::", b"fe80::1", b"fe80::1%eth0", b"fd00::2", b"ff02::1", b"::ffff:198.51.100.7",
                                  b"64:ff9b::c633:6407", b"2001:db8:9::1%eth0"],
                         ids=["empty", "an IPv4 address", "a page", "not text", "two", "this computer", "no address", "a link's", "a link's, named",
                              "a local network's", "multicast", "an IPv4 one as IPv6", "a gateway's for IPv4", "one with a link"])
@pytest.mark.parametrize("way, said", [(V6_TUNNEL, "sends IPv6 traffic into the VPN"), (V6_LAN, "outside the VPN"),
                                       (NO_ANSWER, "couldn't be read"), ("unreachable 2606:4700:4700::1111 dev lo\n", "no way out")])
def test_an_answer_that_isnt_an_ipv6_address_says_nothing_of_the_vpn(cat, tmp_path, body, way, said):
    """Whatever answered in the address service's place (the review of e5c0dfc): "IPv6 traffic goes through the VPN", or
    "websites see your real address", was said from the route alone."""
    host = silent_routes(tmp_path, **{GET4: V4_TUNNEL, GET6: way})
    net = FakeNet(http={"https://api.ipify.org": HttpResult(200, b"<html>"), "https://api6.ipify.org": HttpResult(200, body)})
    out = T.run(cat, "net.vpn_ipv6_leak", host, net)
    assert out.status is Status.UNKNOWN and "other than a public IPv6 address" in out.summary and said in out.summary
    assert "real address" not in out.summary
    assert T.val(out, "Public IPv4 address websites see") == T.val(out, "Public IPv6 address websites see") == "the answer wasn't a public address"


def test_an_ipv6_address_seen_says_where_it_leaves(cat, tmp_path):
    def run(way, body):
        host = silent_routes(tmp_path / str(abs(hash((way, body)))), **{GET4: V4_TUNNEL, GET6: way})
        return T.run(cat, "net.vpn_ipv6_leak", host, FakeNet(http={"https://api6.ipify.org": HttpResult(200, body)})).status
    assert run(V6_TUNNEL, b" 2001:DB8:1::7\n") is Status.PASS and run(V6_LAN, b"2001:db8:9::1") is Status.FAIL
    assert run(V6_TUNNEL, b"2001:0db8:0:0::5") is Status.FAIL           # this computer's own, however it is written
    assert run("unreachable 2606:4700:4700::1111 dev lo\n", b"2001:db8:9::1") is Status.UNKNOWN     # the two disagree


@pytest.mark.parametrize("way, said", [(NO_ANSWER, "couldn't be read"), ("unreachable 2606:4700:4700::1111 dev lo\n", "no way out")])
def test_no_way_out_isnt_one_that_couldnt_be_read(cat, tmp_path, way, said):
    host = silent_routes(tmp_path, **{GET4: V4_TUNNEL, GET6: way})
    out = T.run(cat, "net.vpn_ipv6_leak", host, FakeNet(http={"https://api6.ipify.org": HttpResult(200, b"2001:db8:9::1")}))
    assert out.status is Status.UNKNOWN and said in out.summary


@pytest.mark.parametrize("body", [b"127.0.0.1", b"192.168.1.7", b"100.100.0.1", b"0.0.0.0", b"169.254.1.1", b"239.1.1.1"])
def test_a_local_ipv4_address_isnt_where_a_vpn_leaves(cat, tmp_path, body):
    from daprivacyscanner.checks import online
    assert online._address(body.decode(), 4) is None and online._address("203.0.113.9", 4) == "203.0.113.9"


# ------------------------------------------------------------------ more ports than the helper lets in

def listening(ports, **kw):
    return [Listener("tcp", "0.0.0.0", p, **kw) for p in ports]


def turn_on(cat, tmp_path, monkeypatch, listeners, env=None):
    from fakes import FakeSystem
    from test_guides import build, rooted
    system = FakeSystem({"ufw.service": ["enabled", "active"]})
    host = rooted(make_host(tmp_path, files={"/etc/ufw/ufw.conf": "ENABLED=no\n"}, env=env or {}), system, monkeypatch)
    from daprivacyscanner import helper
    monkeypatch.setattr(helper, "RUN", system)
    g = build(cat, host, "net.firewall_off", listeners=listeners)
    return system, host, next(s for s in g.steps if s.title == "Turn on ufw")


@pytest.mark.parametrize("many", [19, 20, 21, 40])
def test_the_firewall_option_names_only_the_ports_it_keeps(cat, tmp_path, monkeypatch, many):
    """Of 21 ports it named all, said they stay reachable, and let in 20 (the review of e5c0dfc)."""
    from test_guides import apply
    ports = range(8000, 8000 + many)
    system, host, step = turn_on(cat, tmp_path, monkeypatch, listening(ports))
    keeps = step.options[1]
    apply(host, keeps.plan)
    kept, lost = [f"{p}/tcp" for p in ports[:20]], [f"{p}/tcp" for p in ports[20:]]
    assert system.ufw_active and system.ufw_rules == kept
    said = " ".join(keeps.plan.side_effects)
    assert all(p in keeps.label for p in kept) and not any(p in keeps.label for p in lost) and all(p in said for p in lost)
    assert keeps.recommended is not bool(lost) and ("20 ports in at most" in said) is bool(lost)
    assert step.commands == (ufw_by_hand(kept + lost) if lost else [])


def test_remote_access_over_more_ports_than_that_isnt_cut(cat, tmp_path, monkeypatch):
    from daprivacyscanner.checks import guides
    from daprivacyscanner.checks.guides import network as guide
    for many, blocked in ((20, False), (21, True)):
        monkeypatch.setattr(guide, "remote_access", lambda scan, many=many: [
            guides.RemoteAccess("x", "Some program", tuple(f"{p}/tcp" for p in range(8000, 8000 + many)))])
        _, _, step = turn_on(cat, tmp_path / str(many), monkeypatch, listening([22, *range(8000, 8000 + many)]))
        for o in step.options:
            assert any("uses 21 ports, and the app can let 20 in at most" in b for b in o.plan.blockers) is blocked
            assert any("isn't cut" in e for e in o.plan.side_effects) is not blocked
        assert ("8020/tcp" in "".join(step.commands)) is blocked
