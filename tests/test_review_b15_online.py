"""What the second look at the fixes of d98ddb0's review found in the online tests: an internet provider's own resolvers taken
for the VPN's when the test's page was reached round the tunnel too, a router that answered said not to be there, and an odd
answer about an address's owner that ended a test."""

from __future__ import annotations

import json
import re

import pytest

import test_online as T
from conftest import make_host
from daprivacyscanner.model import Status
from daprivacyscanner.online import FakeNet, HttpResult
from test_checks_network import RESOLVECTL_LEAK
from test_checks_network import RESOLVECTL_ROUTED as ROUTED
from test_review_b14_system import MINE, router
from test_review_b15_network import GET4, GET6, NO_ANSWER, V6_TUNNEL, silent_routes
from test_vpn_dns import V4_TUNNEL, V6_LAN

TELSTRA, M247, CLOUDFLARE, MULLVAD = "AS1221 Telstra", "AS9009 M247", "AS13335 CLOUDFLARENET", "AS39351 31173 Services AB"
PROTON = "AS62371 Proton AG"


def report(address, you, *resolvers):
    said = [{"ip": address, "country_name": "X", "asn": you, "type": "ip"},
            *({"ip": "198.51.101.1", "country_name": "X", "asn": r, "type": "dns"} for r in resolvers)]
    return FakeNet(http={"https://bash.ws/id": HttpResult(200, b"z7hij91nf410831q"),
                         "https://bash.ws/dnsleak/test/z7hij91nf410831q?json": HttpResult(200, json.dumps(said).encode())})


def leak(cat, tmp_path, net, **way):
    return T.run(cat, "net.dns_leak", silent_routes(tmp_path, **{GET4: V4_TUNNEL, GET6: V6_LAN, **way}), net, vpn_active=True)


def test_the_providers_own_resolvers_arent_the_vpns_because_the_page_went_round_it_too(cat, tmp_path):
    """The service was asked over IPv6, which the tunnel doesn't carry: it saw the provider's own address, and the provider's
    resolvers were in "the exit's own network"."""
    out = leak(cat, tmp_path, report("2001:8003:1::7", TELSTRA, TELSTRA))
    assert out.status is Status.FAIL and "Telstra" in out.summary
    assert any("reached outside the VPN too" in n.title for n in out.notes)
    # over IPv4, inside the tunnel, the same resolvers are found as before, and nothing is said of the page
    out = leak(cat, tmp_path / "4", report("9.9.9.9", M247, TELSTRA))
    assert out.status is Status.FAIL and not any("reached outside" in n.title for n in out.notes)


@pytest.mark.parametrize("resolver, status", [(MULLVAD, Status.PASS), (M247, Status.PASS), (CLOUDFLARE, Status.PASS), (TELSTRA, Status.FAIL)])
def test_round_the_vpn_each_resolver_is_judged_by_its_own_network(cat, tmp_path, resolver, status):
    assert leak(cat, tmp_path, report("2001:8003:1::7", TELSTRA, resolver)).status is status


def test_a_vpn_of_ones_own_comes_out_in_an_ordinary_network(cat, tmp_path):
    """Home's router, or work's: everything goes into the tunnel, and out in the same provider's network as its resolvers."""
    out = leak(cat, tmp_path, report("203.0.114.7", TELSTRA, TELSTRA))
    assert out.status is Status.PASS and "the network it comes out in (AS1221 Telstra)" in out.summary
    assert leak(cat, tmp_path / "6", report("2001:8003:1::7", TELSTRA, TELSTRA), **{GET6: V6_TUNNEL}).status is Status.PASS


@pytest.mark.parametrize("other, note", [(CLOUDFLARE, "A public DNS service answers inside the tunnel"), (M247, "Resolvers in another hosting network")])
def test_a_vpn_of_ones_own_with_another_resolver_beside_it(cat, tmp_path, other, note):
    """All of them were said to be in the network it comes out in, and what is said of a public DNS service was left out."""
    out = leak(cat, tmp_path, report("203.0.114.7", TELSTRA, TELSTRA, other))
    assert out.status is Status.PASS and f"the network it comes out in ({TELSTRA}), or in {other}." in out.summary and [n.title for n in out.notes] == [note]
    out = leak(cat, tmp_path / "2", report("", TELSTRA, TELSTRA, other))
    assert out.status is Status.UNKNOWN and f"websites see you in ({TELSTRA}), or in {other}. Whether the first is" in out.summary


@pytest.mark.parametrize("name", ["no route", "no address", "lookups outside", "lookups not told"])
def test_the_same_ordinary_network_is_no_proof_of_a_vpn(cat, tmp_path, name):
    from daprivacyscanner.host import CommandResult
    net = report("" if name == "no address" else "203.0.114.7", TELSTRA, TELSTRA)
    way = {"no route": {GET4: NO_ANSWER, GET6: V6_TUNNEL}, "no address": {},
           "lookups outside": {"resolvectl status": CommandResult((), 0, RESOLVECTL_LEAK, "")},
           "lookups not told": {"resolvectl status": NO_ANSWER}}[name]
    out = leak(cat, tmp_path, net, **way)
    assert out.status is Status.UNKNOWN and "couldn't be told" in out.summary and TELSTRA in out.summary, out.summary


@pytest.mark.parametrize("exit_", [M247, MULLVAD, CLOUDFLARE])
def test_a_vpns_or_hosting_network_is_still_its_exit(cat, tmp_path, exit_):
    out = leak(cat, tmp_path, report("203.0.114.7", exit_, exit_))
    assert out.status is Status.PASS and "DNS goes through the VPN" in out.summary


@pytest.mark.parametrize("exit_, sure", [(M247, False), (CLOUDFLARE, False), (MULLVAD, False), (PROTON, True)])
@pytest.mark.parametrize("others", [(), (CLOUDFLARE,)])
def test_a_resolver_in_the_exits_own_network_may_have_been_asked_beside_the_tunnel(cat, tmp_path, exit_, sure, others):
    """Cloudflare, or a hosting network, that both the VPN comes out in and the router asks: it was the VPN's, "DNS goes through the VPN",
    with a note that some lookups don't (the review of 2a4b87b). Mullvad's own too: it answers anybody, a router set to it as well."""
    from daprivacyscanner.host import CommandResult
    net = report("203.0.114.7", exit_, exit_, *others)
    sure = sure and CLOUDFLARE not in others
    out = leak(cat, tmp_path, net, **{"resolvectl status": CommandResult((), 0, RESOLVECTL_LEAK, "")})
    assert out.status is (Status.PASS if sure else Status.UNKNOWN) and "DNS goes through the VPN" not in out.summary
    assert "wlp0s20f3" in str(out.notes) if sure else (CLOUDFLARE if exit_ == PROTON else exit_) in out.summary and "wlp0s20f3" in out.summary
    out = T.run(cat, "net.dns_leak", make_host(tmp_path / "bare"), net, vpn_active=True)      # and where they don't say
    assert out.status is (Status.PASS if sure else Status.UNKNOWN) and "DNS goes through the VPN" not in out.summary
    assert "settings" in out.summary


@pytest.mark.parametrize("exit_", [PROTON, M247, "AS14061 DigitalOcean, LLC"])
def test_another_vpn_companys_resolver_isnt_ones_own_vpns(cat, tmp_path, exit_):
    """Mullvad answers anybody's lookups (the app offers that itself): it was "your VPN's own network" with any VPN."""
    from daprivacyscanner.host import CommandResult
    beside = {"resolvectl status": CommandResult((), 0, RESOLVECTL_LEAK, "")}
    out = leak(cat, tmp_path / "1", report("203.0.114.7", exit_, MULLVAD), **beside)
    assert out.status is Status.UNKNOWN and "another VPN company's" in out.summary and "your VPN's own" not in out.summary
    out = leak(cat, tmp_path / "2", report("203.0.114.7", exit_, MULLVAD))                  # every lookup goes into the tunnel
    assert out.status is Status.PASS and not out.notes
    host = silent_routes(tmp_path / "3", **{GET4: V4_TUNNEL, GET6: V6_LAN, **beside})       # its own tunnel is up here
    (host.sys_path("/sys/class/net/wg0-mullvad")).mkdir()
    (host.sys_path("/sys/class/net/wg0-mullvad/uevent")).write_text("DEVTYPE=wireguard\n")
    out = T.run(cat, "net.dns_leak", host, report("203.0.114.7", M247, MULLVAD), vpn_active=True)
    assert out.status is Status.UNKNOWN and "your VPN's own, which answers anybody's lookups" in out.summary and "another VPN" not in out.summary


STUB = "Global\n         Protocols: -LLMNR -mDNS\n  resolv.conf mode: stub\n       DNS Servers: {}\n\nLink 5 (wg0)\n    Current Scopes: none\n         Protocols: -DefaultRoute\n"
HERE = "local 192.168.1.20 dev lo src 192.168.1.20 uid 1000\n    cache <local>\n"


def resolving(tmp_path, conf, status, **ways):
    from daprivacyscanner.host import CommandResult
    host = silent_routes(tmp_path, **{GET4: V4_TUNNEL, GET6: V6_TUNNEL, "resolvectl status": CommandResult((), 0, status, ""), "ip route get 192.168.1.20": HERE,
                                      "ip route get 0.0.0.0": "local 0.0.0.0 dev lo\n", "ip route get ::ffff:127.0.0.1": "local 127.0.0.1 dev lo\n", "ip route get ::1": "local ::1 dev lo\n",
                                      "ip route get 172.17.0.2": "172.17.0.2 dev docker0 src 172.17.0.1\n", "ip route get 192.168.1.1": "192.168.1.1 dev wlp0s20f3\n", **ways})
    path = host.sys_path("/etc/resolv.conf")
    path.parent.mkdir(exist_ok=True)
    path.write_text(f"nameserver {conf}\n")
    return host


@pytest.mark.parametrize("server", ["192.168.1.20", "0.0.0.0", "::ffff:127.0.0.1", "172.17.0.2"])
@pytest.mark.parametrize("how", ["resolv.conf", "global", "the tunnel's own"])
def test_a_resolver_on_an_address_of_this_computers_own_is_on_this_computer(cat, tmp_path, server, how):
    """AdGuard Home or Pi-hole at the address the other devices use, in a container too: only 127.x counted, and the rest was "into the VPN"."""
    from conftest import detect, ev, make_scan
    status = {"resolv.conf": STUB.format("10.2.0.1"), "global": STUB.format(server), "the tunnel's own": ROUTED.replace("10.2.0.1", server)}[how]
    assert how != "the tunnel's own" or server in status
    host = resolving(tmp_path, server if how == "resolv.conf" else "127.0.0.53", status)
    out = detect(cat, "net.vpn_leaks", make_scan(host))
    assert out.status is Status.UNKNOWN and "a program on this computer answers them" in out.summary and ev(out)["Lookups answered by a program on this computer"] == server
    for exit_, resolver in ((M247, M247), (CLOUDFLARE, CLOUDFLARE), (M247, MULLVAD)):
        out = T.run(cat, "net.dns_leak", host, report("203.0.114.7", exit_, resolver), vpn_active=True)
        assert out.status is Status.UNKNOWN and "DNS goes through" not in out.summary


@pytest.mark.parametrize("server, via", [("192.168.1.1:5353", "wlp0s20f3"), ("fe80::1%wlp0s20f3", "wlp0s20f3"), ("[2001:db8::1]:53", "wlp0s20f3"), ("127.0.0.1:5353", "lo"), ("[::1]:5353", "lo"),
                                         ("10.2.0.1", "wg0"), ("10.9.9.9", None)])
def test_a_resolvers_way_is_told_however_its_address_is_written(tmp_path, server, via):
    from daprivacyscanner.checks.network import _resolver_by
    assert _resolver_by(resolving(tmp_path, "x", "", **{"ip route get 2001:db8::1": "2001:db8::1 dev wlp0s20f3\n"}), server) == via


@pytest.mark.parametrize("server, via", [("fe80::1%2", "wlp0s20f3"), ("[fe80::1]:53%2", "wlp0s20f3"), ("[fe80::1%5]:53", "wg0"), ("[fe80::1]:53%wlp0s20f3", "wlp0s20f3"), ("fe80::1%99", None)])
def test_a_routers_own_address_is_told_by_the_number_of_its_link(cat, tmp_path, server, via):
    """systemd-resolved writes fe80::1%2 in /etc/resolv.conf. The number was left out, and the route for fe80::1 alone is the tunnel's where that has
    such an address of its own: the router's answers were lookups "through the VPN", also for net.dns_unencrypted, with the name as well."""
    from conftest import detect, make_scan
    from daprivacyscanner.checks.network import _resolver_by, dns_in_tunnel, dns_outside_tunnel
    host = resolving(tmp_path, server, "", **{"ip route get fe80::1": "fe80::1 from :: dev wg0 proto kernel src fe80::9 metric 256 pref medium\n"})
    for name, number in (("wlp0s20f3", 2), ("wg0", 5)):
        host.sys_path(f"/sys/class/net/{name}/ifindex").write_text(f"{number}\n")
    host.sys_path("/etc/nsswitch.conf").write_text("hosts: files dns\n")
    assert _resolver_by(host, server) == via
    if "]:" in server:
        return                                          # (not how /etc/resolv.conf writes one)
    out, plain = detect(cat, "net.vpn_leaks", make_scan(host)), detect(cat, "net.dns_unencrypted", make_scan(host))
    assert dns_in_tunnel(host) == [] and plain.status is (Status.FAIL if via else Status.UNKNOWN) and (not via or "VPN" not in plain.summary)
    assert out.status is (Status.FAIL if via else Status.UNKNOWN) and (not via or bool(dns_outside_tunnel(host)))


@pytest.mark.parametrize("server, route, status", [
    ("172.17.0.2", "172.17.0.2 dev docker0 src 172.17.0.1\n", "here"), ("192.168.122.10", "192.168.122.10 dev virbr0 src 192.168.122.1\n", "here"),
    ("127.0.0.1", "local 127.0.0.1 dev lo\n", "here"), ("192.168.1.20", HERE, "here"),
    ("192.168.1.1", "192.168.1.1 dev wlp0s20f3\n", Status.WARN), ("10.2.0.1", "10.2.0.1 dev wg0-mullvad\n", Status.PASS)])
def test_a_custom_dns_server_that_is_on_this_computer_is_said_beside_what_mullvads_app_blocks(cat, tmp_path, server, route, status):
    """Mullvad's app, set to a Pi-hole in a container here: its firewall lets that one out through the tunnel alone (its forward chain as its
    output one: only the tunnel, and no lookup but to the server that was set), and whom it asks is in its settings: said, once "inside the
    tunnel" and nothing else, once as if where they go weren't known."""
    import test_vpn_dns as V
    from conftest import detect, ev, make_scan
    link = V.RESOLVECTL_ROUTED.replace("Link 5 (wg0)", "Link 5 (wg0-mullvad)").replace("10.2.0.1", server)
    out = detect(cat, "net.vpn_leaks", make_scan(V.mullvad(tmp_path, link, commands={f"ip route get {server}": route})))
    assert out.status is (Status.PASS if status == "here" else status) and ("inside the tunnel" in out.summary) is (status is not Status.WARN)
    said = [x for x in out.notes if x.title == "A program on this computer answers lookups"]
    assert len(said) == (status == "here") == ("Lookups answered by a program on this computer" in ev(out))
    assert not said or f"the one at {server} asks is in its own settings" in said[0].text


@pytest.mark.parametrize("how", ["global", "global, all of it", "resolv.conf"])
def test_the_users_own_resolver_beside_mullvads_app_isnt_the_one_the_app_is_set_to(cat, tmp_path, how):
    """dnscrypt-proxy at 127.0.0.1, set in resolved.conf or resolv.conf: "the DNS server Mullvad VPN is set to is a program on this computer"."""
    import test_vpn_dns as V
    from conftest import detect, make_scan
    links = V.RESOLVECTL_ROUTED.replace("Link 5 (wg0)", "Link 5 (wg0-mullvad)")
    own = "Global\n         Protocols: -LLMNR -mDNS\n  resolv.conf mode: stub\nCurrent DNS Server: 127.0.0.1\n       DNS Servers: 127.0.0.1\n"
    own += "        DNS Domain: ~.\n\n" if "all" in how else "\n"
    files = {"/etc/resolv.conf": "nameserver 127.0.0.1\n", "/etc/nsswitch.conf": "hosts: files dns\n"} if how == "resolv.conf" else {}
    out = detect(cat, "net.vpn_leaks", make_scan(V.mullvad(tmp_path, own + links[links.index("Link "):], files=files,
                                                          commands={"ip route get 127.0.0.1": "local 127.0.0.1 dev lo\n"})))
    assert out.status is Status.PASS and "inside the tunnel" in out.summary and "it is set to" not in " ".join(x.text for x in out.notes)


def test_a_catch_all_on_a_link_without_a_server_catches_nothing(cat, tmp_path):
    """systemd-resolved asks a link nothing without a server: the Wi-Fi's router answered, and it was "routed to wg0 (~.)"."""
    from conftest import detect, ev, make_scan
    host = resolving(tmp_path, "127.0.0.53", ROUTED.replace("       DNS Servers: 10.2.0.1\n", ""))
    out = detect(cat, "net.vpn_leaks", make_scan(host))
    assert out.status is Status.FAIL and "wlp0s20f3" in out.summary and "Every lookup routed to" not in ev(out)


def test_what_leaks_is_said_though_a_resolver_here_cant_be_told(cat, tmp_path):
    """What leaves outside the VPN for sure was hidden behind "couldn't tell where lookups go"."""
    from conftest import detect, make_scan
    from daprivacyscanner.checks.network import dns_outside_tunnel
    for n, (conf, status) in enumerate((("127.0.0.1", STUB.format("127.0.0.1")), ("127.0.0.53", STUB.format("127.0.0.1")))):
        out = detect(cat, "net.vpn_leaks", make_scan(resolving(tmp_path / str(n), conf, status, **{GET6: V6_LAN})))
        assert out.status is Status.FAIL and "IPv6 traffic leaves by wlp0s20f3" in out.summary and "DNS queries" not in out.summary
        assert [x.title for x in out.notes][0] == "Where DNS lookups go couldn't all be told" and "in its own settings" in out.notes[0].text
    host = resolving(tmp_path / "3", "127.0.0.53", ROUTED.replace("10.2.0.1", "127.0.0.1 192.168.1.1"))
    out = detect(cat, "net.vpn_leaks", make_scan(host))
    assert out.status is Status.FAIL and "192.168.1.1 (through wlp0s20f3)" in out.summary and dns_outside_tunnel(host) == ["192.168.1.1 (through wlp0s20f3)"]


def test_the_vpns_own_server_whose_way_isnt_told_is_unknown(cat, tmp_path):
    from conftest import detect, make_scan
    out = detect(cat, "net.vpn_leaks", make_scan(resolving(tmp_path, "127.0.0.53", ROUTED.replace("10.2.0.1", "10.9.9.9"))))
    assert out.status is Status.UNKNOWN and "Couldn't tell where DNS lookups go" in out.summary


@pytest.mark.parametrize("exit_, resolver", [(M247, CLOUDFLARE), (M247, M247), (CLOUDFLARE, CLOUDFLARE), (TELSTRA, TELSTRA)])
@pytest.mark.parametrize("how", ["resolv.conf", "resolved"])
def test_a_resolver_on_this_computer_may_ask_the_router(cat, tmp_path, exit_, resolver, how):
    """dnsmasq, unbound or AdGuard Home at 127.0.0.1: whom it asks isn't known, and it was "every lookup into the tunnel"."""
    from conftest import detect, ev, make_scan
    from daprivacyscanner.host import CommandResult
    status = "Global\n         Protocols: -LLMNR -mDNS\n  resolv.conf mode: stub\n       DNS Servers: 127.0.0.1\n\nLink 5 (wg0)\n    Current Scopes: none\n         Protocols: -DefaultRoute\n"
    host = silent_routes(tmp_path, **{GET4: V4_TUNNEL, GET6: V6_TUNNEL, "resolvectl status": CommandResult((), 0, status, "")})
    conf = host.sys_path("/etc/resolv.conf")
    conf.parent.mkdir(exist_ok=True)
    conf.write_text("nameserver 127.0.0.1\n" if how == "resolv.conf" else "nameserver 127.0.0.53\n")
    out = T.run(cat, "net.dns_leak", host, report("203.0.114.7", exit_, resolver), vpn_active=True)
    assert out.status is Status.UNKNOWN and "DNS goes through" not in out.summary
    out = detect(cat, "net.vpn_leaks", make_scan(host))
    assert out.status is Status.UNKNOWN and "a program on this computer answers them" in out.summary
    assert ev(out)["Lookups answered by a program on this computer"] == "127.0.0.1"


# ------------------------------------------------------------------ a router that answers oddly

@pytest.mark.parametrize("said", [{"location": "http://192.168.1.254:5000/d.xml"}, {"location": "https://192.168.1.1/d.xml"}, {"location": ""}, {},
                                  {"location": "http://["}, {"location": "http://203.0.113.5/d.xml"}],
                         ids=["another address", "https", "empty", "none", "not an address", "the internet's"])
def test_a_router_that_answers_oddly_is_there_all_the_same(cat, tmp_path, said):
    net = FakeNet(ssdp=[{"_from": "192.168.1.1", **said}])
    out = T.run(cat, "net.upnp_forwards", make_host(tmp_path, commands=MINE), net)
    assert out.status is Status.UNKNOWN and "No router" not in out.summary and T.val(out, "UPnP router") == "192.168.1.1"
    assert net.contacted == ["ssdp"]                                    # and isn't asked anywhere else


@pytest.mark.parametrize("where", ["http://[", "//[", "http://192.168.1.1:x/ctl", "https://192.168.1.1/ctl"])
def test_a_router_that_describes_itself_oddly_ends_no_test(cat, tmp_path, where):
    text = T.IGD_XML if isinstance(T.IGD_XML, str) else T.IGD_XML.decode()
    odd = re.sub("<controlURL>[^<]*</controlURL>", f"<controlURL>{where}</controlURL>", text)
    assert odd != text
    net = router("192.168.1.30", desc=HttpResult(200, odd.encode()))
    out = T.run(cat, "net.upnp_forwards", make_host(tmp_path, commands=MINE), net)
    assert out.status is Status.UNKNOWN and T.val(out, "UPnP router") == "192.168.1.1"


@pytest.mark.parametrize("where", ["http://[", "//[", "http://10.9.9.9/ctl", "", "  ", "KIND", "KIND<controlURL/>", "<controlURL>/ctl</controlURL>", "<serviceType/>"])
def test_one_of_a_routers_two_lists_that_cant_be_asked_is_no_pass(cat, tmp_path, where):
    """It has one for each way it can be connected. The one that could be asked had nothing, and nothing was said of the other."""
    kind = "<serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>"
    second = f"<service>{where if where.startswith('<') else f'{kind}<controlURL>{where}</controlURL>'}</service>".replace("KIND", kind)
    text = T.IGD_XML if isinstance(T.IGD_XML, str) else T.IGD_XML.decode()
    both = text.replace("</service>", f"</service>{second}", 1)
    assert both != text
    out = T.run(cat, "net.upnp_forwards", make_host(tmp_path, commands=MINE), router("192.168.1.30", desc=HttpResult(200, both.encode())))
    assert out.status is Status.UNKNOWN and "names no list" in out.summary
    out = T.run(cat, "net.upnp_forwards", make_host(tmp_path / "2", commands=MINE), router("192.168.1.20", desc=HttpResult(200, both.encode())))
    assert out.status is Status.FAIL and "forwards 1 internet port " in out.summary                 # what the other says still counts


def test_a_routers_other_services_are_no_lists(cat, tmp_path):
    second = "<service><serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType><controlURL/></service>"
    net = router("192.168.1.30", desc=HttpResult(200, T.IGD_XML.replace("</service>", f"</service>{second}", 1).encode()))
    assert T.run(cat, "net.upnp_forwards", make_host(tmp_path, commands=MINE), net).status is Status.PASS


@pytest.mark.parametrize("address, reached", [("[2a02:1234::5]", True), ("[::]", True), ("*", True), ("[2a02:1234::6]", False), ("[fe80::5]%eth0", False), ("0.0.0.0", False),
                                              ("[::ffff:192.168.1.20]", False), ("[::1]", False)])
def test_a_service_on_the_public_address_alone_is_reached_there(cat, tmp_path, address, reached):
    """Only those on every address were counted: "No service listens on IPv6 on all interfaces", and a pass."""
    from daprivacyscanner.network import Listener
    host = make_host(tmp_path, files={"/proc/net/if_inet6": "2a021234000000000000000000000005 02 40 00 00   eth0\n"},
                     commands={"ip -o addr show": "2: eth0    inet6 2a02:1234::5/64 scope global\n2: eth0    inet6 fe80::5/64 scope link\n"})
    out = T.run(cat, "net.ipv6_reachable", host, FakeNet(), listeners=[Listener("tcp", address, 8080, "web")], ipv6_global=True)
    assert out.status is (Status.WARN if reached else Status.PASS)
    silent = make_host(tmp_path / "2", files={"/proc/net/if_inet6": "2a021234000000000000000000000005 02 40 00 00   eth0\n"})     # `ip` says nothing
    assert T.run(cat, "net.ipv6_reachable", silent, FakeNet(), listeners=[Listener("tcp", address, 8080, "web")], ipv6_global=True).status is out.status


@pytest.mark.parametrize("listens, open_at, asked, status", [
    (["[2a02:1234::6]"], "::6", ["::6"], Status.FAIL), (["[2a02:1234::5]", "[2a02:1234::6]"], "::6", ["::5", "::6"], Status.FAIL), (["[2a02:1234::6]"], "::5", ["::6"], Status.PASS),
    (["[::]"], "::5", ["::5"], Status.FAIL), (["[2a02:1234::6]", "[2a02:1234::5]"], "", ["::6", "::5"], Status.PASS), (["192.168.1.20", "[2a02:1234::6]"], "::6", ["::6"], Status.FAIL),
    (["[::]%eth0"], "::5", ["::5"], Status.FAIL), (["[2a02:9::9]"], "", [], Status.PASS), (["[2a02:1234::5]", "[2a02:1234::6]"], None, ["::5", "::6"], Status.WARN)])
def test_a_service_is_probed_where_it_listens(cat, tmp_path, listens, open_at, asked, status):
    """Only this computer's first address was asked: a service on another one, open there, was "not reachable"."""
    from daprivacyscanner.network import Listener
    table = "2a021234000000000000000000000005 02 40 00 00   eth0\n2a021234000000000000000000000006 02 40 00 00   eth0\n2a020009000000000000000000000009 03 40 00 00   wg0\n"
    host = make_host(tmp_path, files={"/proc/net/if_inet6": table, "/sys/class/net/wg0/uevent": "DEVTYPE=wireguard\n", "/sys/class/net/eth0/uevent": "INTERFACE=eth0\n"},
                     commands={"ip -o addr show": "2: eth0    inet 192.168.1.20/24 scope global\n"})
    seen = []
    def answer(url, body):                                                                          # noqa: E301
        address = url.split("host=")[1].split("&")[0].replace("%3A", ":")
        seen.append("::" + address.rsplit("::")[1])
        return HttpResult(200, json.dumps({"open": seen[-1] == open_at} if open_at is not None else {}).encode())
    probe = "https://probe.example.net/check"
    out = T.run(cat, "net.ipv6_reachable", host, FakeNet(http={probe + "*": answer}), {**T.SETTINGS, "port_probe": probe},
                listeners=[Listener("tcp", a, 8080, "web") for a in listens], ipv6_global=True)
    assert (out.status, seen) == (status, asked)
    if status is Status.FAIL:
        assert "192.168" not in out.summary


def test_a_second_router_that_answers_oddly_is_no_pass(cat, tmp_path):
    net = router("192.168.1.30")
    assert T.run(cat, "net.upnp_forwards", make_host(tmp_path, commands=MINE), net).status is Status.PASS
    net = router("192.168.1.30")
    net.ssdp.append({"_from": "192.168.1.2", "location": "https://192.168.1.2/d.xml"})
    out = T.run(cat, "net.upnp_forwards", make_host(tmp_path / "2", commands=MINE), net)
    assert out.status is Status.UNKNOWN and "192.168.1.2" in T.val(out, "UPnP router")
    # one router that gives both: the good one is enough
    net = router("192.168.1.30")
    net.ssdp.insert(0, {"_from": "192.168.1.1", "location": "https://192.168.1.1/d.xml"})
    assert T.run(cat, "net.upnp_forwards", make_host(tmp_path / "3", commands=MINE), net).status is Status.PASS


def test_what_isnt_a_router_isnt_said_to_be_one(cat, tmp_path):
    """A television that answers every search with what it is."""
    net = FakeNet(ssdp=[{"_from": "192.168.1.9", "st": "urn:dial-multiscreen-org:service:dial:1", "location": "https://192.168.1.9/tv"}])
    assert T.run(cat, "net.upnp_forwards", make_host(tmp_path, commands=MINE), net).summary.startswith("No router")


@pytest.mark.parametrize("body", [b'{"data": "x"}', b'{"data": ["x"]}', b"[]", b'{"data": {"asns": {"a": 1}}}', b'{"data": {"asns": "x"}}',
                                  b'{"data": {"asns": ["x"]}}', b'{"data": null}', b"\xff"])
def test_an_odd_answer_about_an_addresss_owner_is_no_answer(cat, tmp_path, body):
    host = silent_routes(tmp_path, **{GET4: V4_TUNNEL, GET6: V6_TUNNEL})
    net = FakeNet(http={"https://api.ipify.org": HttpResult(200, b"9.9.9.9"), "*": HttpResult(200, body)})
    out = T.run(cat, "net.vpn_exit", host, net)
    assert out.status is Status.UNKNOWN and T.val(out, "IPv4 exit network") == "couldn't be looked up"
