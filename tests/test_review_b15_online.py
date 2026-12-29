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
from test_review_b14_system import MINE, router
from test_review_b15_network import GET4, GET6, NO_ANSWER, V6_TUNNEL, silent_routes
from test_vpn_dns import V4_TUNNEL, V6_LAN

TELSTRA, M247, CLOUDFLARE, MULLVAD = "AS1221 Telstra", "AS9009 M247", "AS13335 CLOUDFLARENET", "AS39351 31173 Services AB"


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
    assert leak(cat, tmp_path, report("203.0.114.7", exit_, exit_)).status is Status.PASS
    assert T.run(cat, "net.dns_leak", make_host(tmp_path / "bare"), report("203.0.114.7", exit_, exit_),
                 vpn_active=True).status is Status.PASS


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


@pytest.mark.parametrize("where", ["http://[", "//[", "http://10.9.9.9/ctl"])
def test_one_of_a_routers_two_lists_that_cant_be_asked_is_no_pass(cat, tmp_path, where):
    """It has one for each way it can be connected. The one that could be asked had nothing, and nothing was said of the other."""
    second = f"<service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>{where}</controlURL></service>"
    text = T.IGD_XML if isinstance(T.IGD_XML, str) else T.IGD_XML.decode()
    both = text.replace("</service>", f"</service>{second}", 1)
    assert both != text
    out = T.run(cat, "net.upnp_forwards", make_host(tmp_path, commands=MINE), router("192.168.1.30", desc=HttpResult(200, both.encode())))
    assert out.status is Status.UNKNOWN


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
