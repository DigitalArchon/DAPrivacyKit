"""What the review of 7acb1d8 found in the online tests: a request over IPv6 that failed taken for proof that IPv6 reaches
nowhere, and addresses set aside for documentation or measuring taken for ones a website sees."""

from __future__ import annotations

import ipaddress

import pytest

import test_online as T
from daprivacyscanner.checks import online
from daprivacyscanner.host import CommandResult
from daprivacyscanner.model import Status
from daprivacyscanner.online import FakeNet, HttpResult
from test_review_b15_network import GET4, GET6, V6_TUNNEL, silent_routes
from test_vpn_dns import V4_TUNNEL, V6_LAN

NO_WAY = CommandResult((), 2, "", "RTNETLINK answers: Network is unreachable\n")
NOT_ASKED = "not known (the address service couldn't be asked)"
LATE = "not known (the address service didn't answer in time)"

RESET = "[Errno 104] Connection reset by peer"
REFUSED = "[Errno 111] Connection refused"
CERTIFICATE = "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate (_ssl.c:1000)"
NAME = "[Errno -3] Temporary failure in name resolution"


FOUR = HttpResult(200, b"9.9.9.9")


def leak(cat, tmp_path, way, error, v4=FOUR):
    host = silent_routes(tmp_path, **{GET4: V4_TUNNEL, GET6: way})
    return T.run(cat, "net.vpn_ipv6_leak", host, FakeNet(http={
        "https://api.ipify.org": v4, "https://api6.ipify.org": HttpResult(None, b"", error)}))


@pytest.mark.parametrize("error", [RESET, REFUSED, CERTIFICATE, NAME, "Remote end closed connection without response", ""],
                         ids=["reset", "refused", "certificate", "name", "closed", "no reason"])
@pytest.mark.parametrize("way, said", [(V6_TUNNEL, "routed into the VPN"), (V6_LAN, "routed outside the VPN"),
                                       (V6_TUNNEL.replace("wg0", "wlp0s20f3"), "routed outside the VPN")])
def test_a_request_that_failed_doesnt_show_that_ipv6_goes_nowhere(cat, tmp_path, way, said, error):
    out = leak(cat, tmp_path, way, error)
    assert out.status is Status.UNKNOWN and said in out.summary and "couldn't be asked" in out.summary
    assert (error or "no reason given")[:60] in out.summary and "doesn't reach the internet" not in out.summary
    assert T.val(out, "Public IPv6 address websites see") == NOT_ASKED


@pytest.mark.parametrize("error", ["[Errno 101] Network is unreachable", "[Errno 1] Operation not permitted",
                                   "[Errno 126] Required key not available", "[Errno 89] Destination address required"])
@pytest.mark.parametrize("way", [V6_TUNNEL, V6_LAN])
def test_one_that_couldnt_leave_does(cat, tmp_path, way, error):
    """The last two: a WireGuard tunnel that takes IPv6 traffic and has nowhere to send it."""
    out = leak(cat, tmp_path, way, error)
    assert out.status is Status.PASS and "IPv6 doesn't reach the internet" in out.summary
    assert T.val(out, "Public IPv6 address websites see") == "none (no IPv6)"


@pytest.mark.parametrize("error", ["[Errno 13] Permission denied", "[Errno 113] No route to host"])
@pytest.mark.parametrize("way, status", [(V6_TUNNEL, Status.PASS), (NO_WAY, Status.PASS), (V6_LAN, Status.UNKNOWN),
                                         (CommandResult((), 1, "", "something else"), Status.UNKNOWN)])
def test_what_a_router_further_on_can_say_too(cat, tmp_path, monkeypatch, way, status, error):
    """A router's "administratively prohibited" and "address unreachable" (tried between two network namespaces): the request had left by
    then, around the VPN, and was said to have gone nowhere."""
    out = leak(cat, tmp_path, way, error)
    assert out.status is status and ("doesn't reach the internet" in out.summary) is (status is Status.PASS)
    assert T.val(out, "Public IPv6 address websites see") == ("none (no IPv6)" if status is Status.PASS else NOT_ASKED)
    monkeypatch.setattr(online, "_blocking_app", lambda host: "Some VPN")               # whose own firewall says the same
    assert leak(cat, tmp_path / "app", way, error).status is Status.PASS


@pytest.mark.parametrize("error, unsure", [("[Errno 13] Permission denied", True), ("[Errno 113] No route to host", True),
                                           ("[Errno 101] Network is unreachable", False)])
def test_nor_is_it_said_that_all_leaves_through_the_vpn_then(cat, tmp_path, error, unsure):
    host = silent_routes(tmp_path, **{GET4: V4_TUNNEL, GET6: V6_LAN})
    late = HttpResult(None, b"", error)
    out = T.run(cat, "net.vpn_exit", host, T.exit_net("9.9.9.9", **{"https://api6.ipify.org": late}))
    assert T.val(out, "Public IPv6 address websites see") == ("no address service answered" if unsure else "none")
    assert ("no IPv6 address service answered, though it is routed outside the VPN" in out.summary) is unsure
    assert (out.status is Status.PASS) is not unsure


@pytest.mark.parametrize("error", [NAME, "[Errno -5] No address associated with hostname", REFUSED])
def test_nor_does_ipv6_leave_a_computer_with_no_way_out_for_it(cat, tmp_path, error):
    """An internet connection without IPv6 has no route for it, and the service's name, which has only an IPv6 address, may
    not even resolve there."""
    out = leak(cat, tmp_path, NO_WAY, error)
    assert out.status is Status.PASS and T.val(out, "IPv6 internet traffic goes via") == "none"
    late = leak(cat, tmp_path / "late", NO_WAY, "timed out")
    assert late.status is Status.UNKNOWN and T.val(late, "Public IPv6 address websites see") == LATE


@pytest.mark.parametrize("v4, said", [(HttpResult(None, b"", RESET), NOT_ASKED), (HttpResult(503, b"", "busy"), "not known (the address service answered with an error)"),
                                      (HttpResult(None, b"", "timed out"), LATE), (HttpResult(200, b"hello"), "the answer wasn't a public address"),
                                      (HttpResult(None, b"", "[Errno 13] Permission denied"), NOT_ASKED),
                                      (HttpResult(None, b"", "[Errno 101] Network is unreachable"), "none")])
def test_an_ipv4_address_that_wasnt_seen_isnt_none(cat, tmp_path, v4, said):
    assert T.val(leak(cat, tmp_path, V6_TUNNEL, RESET, v4), "Public IPv4 address websites see") == said


@pytest.mark.parametrize("error, status", [(REFUSED, Status.PASS), (RESET, Status.UNKNOWN), (CERTIFICATE, Status.UNKNOWN),
                                           (NAME, Status.UNKNOWN)])
def test_a_vpn_app_that_blocks_explains_a_refusal_alone(cat, tmp_path, monkeypatch, error, status):
    monkeypatch.setattr(online, "_blocking_app", lambda host: "Some VPN")
    out = leak(cat, tmp_path, V6_LAN, error)
    assert out.status is status and ("Some VPN blocks" in out.summary) is (status is Status.PASS)


# ------------------------------------------------------------------ addresses

RESERVED = ["198.18.0.10", "198.19.255.254", "192.0.2.1", "198.51.100.7", "203.0.113.9", "192.0.0.8", "192.0.0.170", "192.88.99.1", "240.0.0.1",
            "255.255.255.255", "100.64.0.1", "2001:2::1", "2001:db8::1", "3fff::1", "3fff:fff:ffff::1", "2001:10::1", "2001:1ff::1",
            "2001:1::4", "5f00::1", "100::1", "64:ff9b::1", "3ffe::1", "3ffe:831f::1234", "3fff:1000::1", "3000::1", "3fe0::1", "2d00::1", "2fff::1"]
PUBLIC = ["1.1.1.1", "9.9.9.9", "198.17.255.255", "198.20.0.1", "192.0.1.1", "192.0.3.1", "192.0.0.9", "192.88.98.1", "203.0.112.1",
          "100.128.0.1", "223.255.255.254", "2620:fe::fe", "2606:4700:4700::1111", "2001:200::1", "2001:4860:4860::8888", "2001:db7::1",
          "2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001:20::1", "2001:4:112::1", "2002:101:101::1", "2003::1", "2410::1", "2803::1", "2a00:1450::1",
          "2a10::1", "2c0f:fb50::1"]


@pytest.mark.parametrize("address", RESERVED)
def test_an_address_set_aside_isnt_where_anybody_comes_from(cat, tmp_path, address):
    family = ipaddress.ip_address(address).version
    assert online._address(address, family) is None
    if family == 6:
        for way in (V6_TUNNEL, V6_LAN):                                 # a pass, and a leak, were said of them
            host = silent_routes(tmp_path / way.split()[4], **{GET4: V4_TUNNEL, GET6: way})
            net = FakeNet(http={"https://api6.ipify.org": HttpResult(200, address.encode())})
            out = T.run(cat, "net.vpn_ipv6_leak", host, net)
            assert out.status is Status.UNKNOWN and "other than a public IPv6 address" in out.summary


@pytest.mark.parametrize("address", PUBLIC)
def test_one_beside_those_is(address):
    """The same whatever Python's own tables say, which follow IANA's list as it was when each version was made."""
    assert online._address(f" {address}\n", ipaddress.ip_address(address).version) == str(ipaddress.ip_address(address))
